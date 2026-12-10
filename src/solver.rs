use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use crate::Result;
use crate::check::Database;
use crate::control::{
    Atom, Record, arch_matches, field, package_records, records, split_package, version_cmp,
};
use crate::policy::{Policy, compare};
use crate::removal_policy::{Intent, Policy as RemovalPolicy, protected};
use crate::repo::{Archive, IndexSource};

#[path = "solver_catalog.rs"]
mod catalog;

type PackageId = usize;
const MAX_DECISIONS: usize = 256;
const MAX_ATTEMPTS: usize = 25_000;
const MAX_JOINT_TARGETS: usize = 8;
const REMOVAL_BATCH: PackageId = PackageId::MAX;

pub struct Package {
    pub name: Arc<str>,
    pub arch: Arc<str>,
    pub version: Arc<str>,
    source: Arc<str>,
    pub archive: Option<Archive>,
    pub priority: i32,
    protected: bool,
    multi_arch: Arc<str>,
    depends: Arc<str>,
    pre_depends: Arc<str>,
    recommends: Arc<str>,
    phased_percentage: Option<u32>,
    conflicts: Arc<str>,
    breaks: Arc<str>,
    replaces: Arc<str>,
    provides: Arc<str>,
    held: bool,
    state: LocalState,
    slot: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LocalState {
    Configured,
    Pending,
    Unavailable,
}

impl Package {
    fn read(record: &Record<'_>, archive: Option<Archive>, priority: i32) -> Result<Self> {
        Self::read_shared(record, archive, priority, |text| Arc::from(text))
    }

    fn read_shared(
        record: &Record<'_>,
        archive: Option<Archive>,
        priority: i32,
        mut share: impl FnMut(&str) -> Arc<str>,
    ) -> Result<Self> {
        let value = |key| record.get(key).copied().unwrap_or_default();
        let name = share(field(record, "Package")?);
        let source = record
            .get("Source")
            .and_then(|source| source.split_whitespace().next())
            .filter(|source| *source != name.as_ref())
            .map_or_else(|| name.clone(), &mut share);
        Ok(Self {
            name,
            arch: share(field(record, "Architecture")?),
            version: share(field(record, "Version")?),
            source,
            multi_arch: share(value("Multi-Arch")),
            depends: share(value("Depends")),
            pre_depends: share(value("Pre-Depends")),
            recommends: share(value("Recommends")),
            phased_percentage: record
                .get("Phased-Update-Percentage")
                .and_then(|value| value.trim().parse::<u32>().ok())
                .filter(|percentage| *percentage <= 100),
            conflicts: share(value("Conflicts")),
            breaks: share(value("Breaks")),
            replaces: share(value("Replaces")),
            provides: share(value("Provides")),
            held: record
                .get("Status")
                .is_some_and(|status| status.starts_with("hold ")),
            state: LocalState::Configured,
            archive,
            priority,
            protected: protected(record, Intent::Automatic),
            slot: 0,
        })
    }

    pub fn label(&self) -> String {
        format!("{}:{}={}", self.name, self.arch, self.version)
    }

    pub fn relationship_fields(&self) -> [(&'static str, &str); 7] {
        [
            ("Depends", &self.depends),
            ("Pre-Depends", &self.pre_depends),
            ("Breaks", &self.breaks),
            ("Conflicts", &self.conflicts),
            ("Replaces", &self.replaces),
            ("Provides", &self.provides),
            ("Multi-Arch", &self.multi_arch),
        ]
    }
}

#[derive(Default)]
struct Slot {
    installed: Option<PackageId>,
    versions: Vec<PackageId>,
}

struct Provider {
    id: PackageId,
    version: Option<Arc<str>>,
}

fn provided_versions(text: &str) -> impl Iterator<Item = Result<(&str, Option<&str>)>> {
    text.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            let provided = Atom::parse(value)?;
            let version = match provided.version {
                None => None,
                Some(("=", version)) => Some(version),
                Some(_) => return Err(format!("invalid versioned Provides: {value}").into()),
            };
            Ok((provided.name, version))
        })
}

struct Dependency {
    expression: String,
    pre: bool,
    providers: Vec<PackageId>,
}

impl Dependency {
    fn same_recommendation(&self, old: &Self) -> bool {
        if self.expression == old.expression {
            return true;
        }
        // Compare alternatives by target. A changed version bound can still
        // be an existing recommendation the user did not install.
        fn targets(expression: &str) -> impl Iterator<Item = &str> + Clone {
            expression
                .split('|')
                .map(|alternative| alternative.split('(').next().unwrap_or_default().trim())
        }
        let current = targets(&self.expression);
        let mut previous = targets(&old.expression);
        current
            .clone()
            .all(|target| previous.clone().any(|old| target == old))
            && previous.all(|old| current.clone().any(|target| target == old))
    }
}

struct Rules {
    requires: Vec<Dependency>,
    recommends: Vec<Dependency>,
    excludes: HashSet<PackageId>,
    replaces: HashSet<PackageId>,
}

pub struct Stage {
    pub unpack: Vec<Vec<PackageId>>,
}

impl Stage {
    pub fn packages(&self) -> impl Iterator<Item = &PackageId> {
        self.unpack.iter().flatten()
    }
}

pub struct Plan {
    pub targets: Vec<PackageId>,
    pub stages: Vec<Stage>,
    pub reasons: HashMap<PackageId, String>,
    pub attempts: usize,
    pub removals: Vec<PackageId>,
    pub remove_after: usize,
    pub kept_back: Vec<PackageId>,
    /// Why a package was left at its installed version, when known.
    pub kept_back_reasons: HashMap<PackageId, String>,
    pub retained_kernels: Vec<String>,
}

pub struct Solver {
    native: Arc<str>,
    slots: Vec<Slot>,
    slot_ids: HashMap<(Arc<str>, Arc<str>), usize>,
    pub packages: Vec<Package>,
    providers: HashMap<Arc<str>, Vec<Provider>>,
    rules: HashMap<PackageId, Rules>,
    allowed: Vec<bool>,
    phased: Vec<bool>,
    attempts: usize,
    install_recommends: bool,
    reinstall: bool,
    phased_policy: crate::phased::Policy,
    machine_id: Option<String>,
    repair_reserved: Option<HashSet<String>>,
}

#[derive(Clone)]
struct Selection<'a> {
    selected: Vec<Option<PackageId>>,
    reasons: Vec<Option<String>>,
    active: Vec<usize>,
    removed: Vec<PackageId>,
    removable: &'a [bool],
    repair_targets: HashSet<PackageId>,
    skipped_recommends: HashSet<(PackageId, usize)>,
}

impl Selection<'_> {
    fn new(slots: &[Slot]) -> Self {
        let selected: Vec<_> = slots.iter().map(|slot| slot.installed).collect();
        let active = selected
            .iter()
            .enumerate()
            .filter_map(|(slot, id)| id.is_some().then_some(slot))
            .collect();
        Self {
            selected,
            reasons: vec![None; slots.len()],
            active,
            removed: Vec::new(),
            removable: &[],
            repair_targets: HashSet::new(),
            skipped_recommends: HashSet::new(),
        }
    }

    fn choose(
        &mut self,
        slot: usize,
        id: PackageId,
        reason: &str,
    ) -> (Option<PackageId>, Option<String>) {
        let previous = self.selected[slot].replace(id);
        if previous.is_none() {
            self.active.push(slot);
        }
        (previous, self.reasons[slot].replace(reason.to_owned()))
    }

    fn undo(&mut self, slot: usize, (previous, reason): (Option<PackageId>, Option<String>)) {
        if previous.is_none() {
            debug_assert_eq!(self.active.last(), Some(&slot));
            self.active.pop();
        }
        self.selected[slot] = previous;
        self.reasons[slot] = reason;
    }

    fn remove(&mut self, slot: usize, id: PackageId) {
        self.selected[slot] = None;
        self.reasons[slot] = Some("system upgrade removal".to_owned());
        self.removed.push(id);
    }

    fn restore(&mut self, slot: usize, id: PackageId) {
        self.removed.pop();
        self.reasons[slot] = None;
        self.selected[slot] = Some(id);
    }
}

struct Issue {
    reason: String,
    choices: Vec<PackageId>,
    held: BTreeSet<PackageId>,
    removals: Vec<PackageId>,
    /// Set for an unsatisfied Recommends group, which may be skipped.
    recommend: Option<(PackageId, usize)>,
}

struct Target {
    slot: usize,
    versions: Vec<PackageId>,
}

enum Outcome {
    Planned(Schedule),
    Blocked(Blocker),
    Limited(String),
}

impl Outcome {
    fn diagnostic(self) -> String {
        match self {
            Self::Blocked(reason) => reason.to_string(),
            Self::Limited(reason) => reason,
            Self::Planned(_) => unreachable!("a completed plan has no failure diagnostic"),
        }
    }
}

enum Blocker {
    Dependencies(String),
    Ordering(String),
}

impl Blocker {
    fn remember(last: &mut Option<Self>, next: Self) {
        if !matches!(last, Some(Self::Ordering(_))) || matches!(next, Self::Ordering(_)) {
            *last = Some(next);
        }
    }

    fn prepend(&mut self, context: &str) {
        let (Self::Dependencies(reason) | Self::Ordering(reason)) = self;
        if reason != context {
            *reason = format!("{context} -> {reason}");
        }
    }

    fn held(&mut self, names: &[String]) {
        let (Self::Dependencies(reason) | Self::Ordering(reason)) = self;
        reason.push_str(&format!(" (on hold: {})", names.join(", ")));
    }
}

impl std::fmt::Display for Blocker {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dependencies(reason) => write!(output, "dependency conflict: {reason}"),
            Self::Ordering(reason) => write!(output, "no supported dpkg ordering: {reason}"),
        }
    }
}

#[derive(Default)]
struct Schedule {
    stages: Vec<Stage>,
    remove_after: usize,
}

impl Solver {
    #[cfg(test)]
    pub fn new(native: &str, status: &str) -> Result<Self> {
        Self::with_policy(native, status, &Policy::default())
    }

    pub fn with_policy(native: &str, status: &str, policy: &Policy) -> Result<Self> {
        policy.prepare(status, None)?;
        let mut solver = Self::empty(native);
        for record in records(status) {
            let state: Vec<_> = field(&record, "Status")?.split_whitespace().collect();
            match state.as_slice() {
                [_, "ok", "installed"] => solver.add(Package::read(
                    &record,
                    None,
                    policy.priority(&record, None, native)?,
                )?)?,
                [_, "ok", "not-installed" | "config-files"] => {}
                _ => {
                    return Err(format!(
                        "dpkg has unfinished work for {}; resolve it before installing",
                        field(&record, "Package")?
                    )
                    .into());
                }
            }
        }
        Ok(solver)
    }

    fn empty(native: &str) -> Self {
        Self {
            native: native.into(),
            slots: Vec::new(),
            slot_ids: HashMap::new(),
            packages: Vec::new(),
            providers: HashMap::new(),
            rules: HashMap::new(),
            allowed: Vec::new(),
            phased: Vec::new(),
            attempts: 0,
            install_recommends: true,
            reinstall: false,
            phased_policy: crate::phased::Policy::default(),
            machine_id: crate::phased::machine_id(),
            repair_reserved: None,
        }
    }

    pub fn for_repair(
        native: &str,
        status: &str,
        policy: &Policy,
        database: &Database<'_>,
        blockers: &[Vec<String>],
    ) -> Result<Self> {
        policy.prepare(status, None)?;
        let mut solver = Self::empty(native);
        let mut reserved = HashSet::new();
        // A hold remains effective even when the package has never been installed.
        for record in records(status) {
            if record
                .get("Status")
                .is_some_and(|state| state.starts_with("hold "))
            {
                reserved.insert(field(&record, "Package")?.to_owned());
            }
        }
        for (local, blocked) in database.packages.iter().zip(blockers) {
            let record = local.record();
            reserved.insert(field(record, "Package")?.to_owned());
            if !record
                .get("Architecture")
                .is_some_and(|value| !value.is_empty())
                || local.version().is_none()
            {
                continue;
            }
            let mut package = Package::read(record, None, policy.priority(record, None, native)?)?;
            package.state = if local.configured() {
                LocalState::Configured
            } else if local.pending_configuration() && blocked.is_empty() {
                LocalState::Pending
            } else {
                LocalState::Unavailable
            };
            solver.add(package)?;
        }
        solver.repair_reserved = Some(reserved);
        // Repair installs missing dependencies only, never recommendations.
        solver.install_recommends = false;
        Ok(solver)
    }

    fn effective_arch<'a>(&'a self, arch: &'a str) -> &'a str {
        if arch == "all" { &self.native } else { arch }
    }

    /// Recommendations are installed by default; disabled for repair and by
    /// the `--no-install-recommends` option.
    pub fn set_recommends(&mut self, enabled: bool) {
        self.install_recommends = enabled;
    }

    /// Reinstall the installed version instead of upgrading it.
    pub fn set_reinstall(&mut self, enabled: bool) {
        self.reinstall = enabled;
    }

    /// Force or suppress phased updates for this transaction.
    pub fn set_phased(&mut self, policy: crate::phased::Policy) {
        self.phased_policy = policy;
    }

    #[cfg(test)]
    pub fn set_machine_id(&mut self, machine_id: Option<&str>) {
        self.machine_id = machine_id.map(str::to_owned);
    }

    fn add(&mut self, mut package: Package) -> Result<()> {
        let slot_key = (
            package.name.clone(),
            if package.arch.as_ref() == "all" {
                self.native.clone()
            } else {
                package.arch.clone()
            },
        );
        let slot_id = *self.slot_ids.entry(slot_key).or_insert_with(|| {
            self.slots.push(Slot::default());
            self.slots.len() - 1
        });
        package.slot = slot_id;
        let slot = &mut self.slots[slot_id];
        let id = self.packages.len();
        if package.archive.is_none() {
            if slot.installed.replace(id).is_some() {
                return Err(
                    format!("multiple installed versions occupy {}", package.label()).into(),
                );
            }
        } else if !package.archive.as_ref().is_some_and(Archive::is_local)
            && slot.versions.iter().any(|&other| {
                let other = &self.packages[other];
                other.archive.is_some()
                    && other.arch == package.arch
                    && other.version == package.version
                    && other.priority == package.priority
            })
        {
            return Ok(());
        }
        self.providers
            .entry(package.name.clone())
            .or_default()
            .push(Provider {
                id,
                version: Some(package.version.clone()),
            });
        for provide in provided_versions(&package.provides) {
            let (name, version) = provide?;
            self.providers
                .entry(Arc::from(name))
                .or_default()
                .push(Provider {
                    id,
                    version: version.map(Arc::from),
                });
        }
        slot.versions.push(id);
        self.packages.push(package);
        Ok(())
    }

    #[cfg(test)]
    pub fn add_index(
        &mut self,
        text: &str,
        suite: &'static str,
        mirror: &'static str,
    ) -> Result<()> {
        for record in records(text) {
            if matches!(field(&record, "Architecture")?, "all")
                || field(&record, "Architecture")? == self.native.as_ref()
            {
                self.add(Package::read(
                    &record,
                    Some(Archive::from_record(&record, suite.into(), mirror.into())?),
                    500,
                )?)?;
            }
        }
        Ok(())
    }

    pub fn add_catalog(
        &mut self,
        text: &str,
        source: &IndexSource<'_>,
        policy: &Policy,
    ) -> Result<()> {
        policy.prepare(text, Some(&source.origin))?;
        let empty: Arc<str> = "".into();
        let mut strings = HashSet::<Arc<str>>::new();
        let mut share = |text: &str| {
            if text.is_empty() {
                return empty.clone();
            }
            if let Some(shared) = strings.get(text) {
                return shared.clone();
            }
            let shared: Arc<str> = text.into();
            strings.insert(shared.clone());
            shared
        };
        for record in package_records(text) {
            let arch = field(&record, "Architecture")?;
            if arch == "all" || arch == self.native.as_ref() {
                let priority = policy.priority(&record, Some(&source.origin), &self.native)?;
                self.add(Package::read_shared(
                    &record,
                    Some(Archive::from_record(
                        &record,
                        source.suite.clone(),
                        source.mirror.clone(),
                    )?),
                    priority,
                    &mut share,
                )?)?;
            }
        }
        Ok(())
    }

    pub fn add_local(&mut self, record: &Record<'_>, archive: Archive) -> Result<PackageId> {
        let package = Package::read(record, Some(archive), 500)?;
        split_package(&package.name)?;
        if package.arch != self.native && package.arch.as_ref() != "all" {
            return Err(format!("unsupported local archive architecture: {}", package.arch).into());
        }
        let id = self.packages.len();
        self.add(package)?;
        Ok(id)
    }

    fn prepare(&mut self) {
        self.rules.clear();
        let foreign: HashSet<_> = self
            .packages
            .iter()
            .filter(|package| {
                package.archive.is_none()
                    && self.effective_arch(&package.arch) != self.native.as_ref()
            })
            .map(|package| package.name.as_ref())
            .collect();
        self.allowed = self
            .packages
            .iter()
            .map(|candidate| {
                if candidate.archive.is_none() {
                    return candidate.state != LocalState::Unavailable;
                }
                if candidate.priority <= 0 || foreign.contains(candidate.name.as_ref()) {
                    return false;
                }
                if let Some(reserved) = &self.repair_reserved {
                    return !reserved.contains(candidate.name.as_ref());
                }
                self.slots[candidate.slot].installed.is_none_or(|id| {
                    let installed = &self.packages[id];
                    let compared = version_cmp(&candidate.version, &installed.version);
                    !installed.held
                        && (compared.is_gt()
                            || (compared.is_lt() && candidate.priority >= 1000)
                            || (compared.is_eq()
                                && candidate.archive.as_ref().is_some_and(Archive::is_local)))
                })
            })
            .collect();
        for slot in &mut self.slots {
            slot.versions.sort_by(|&left, &right| {
                let left = &self.packages[left];
                let right = &self.packages[right];
                compare(right.priority, &right.version, left.priority, &left.version)
            });
        }
        self.phased = vec![false; self.packages.len()];
        for (id, package) in self.packages.iter().enumerate() {
            let Some(percentage) = package.phased_percentage else {
                continue;
            };
            // Phasing only defers updates of packages that are already installed.
            if package.archive.is_none() || self.slots[package.slot].installed.is_none() {
                continue;
            }
            self.phased[id] = match self.phased_policy {
                crate::phased::Policy::Always => false,
                crate::phased::Policy::Never => percentage < 100,
                crate::phased::Policy::Auto => crate::phased::deferred(
                    self.machine_id.as_deref(),
                    &package.source,
                    &package.version,
                    percentage,
                ),
            };
        }
    }

    fn installed_priority(&self, slot: usize) -> i32 {
        let Some(id) = self.slots[slot].installed else {
            return 0;
        };
        let installed = &self.packages[id];
        self.slots[slot]
            .versions
            .iter()
            .map(|&id| &self.packages[id])
            .filter(|candidate| version_cmp(&candidate.version, &installed.version).is_eq())
            .map(|candidate| candidate.priority)
            .max()
            .unwrap_or(installed.priority)
    }

    fn matching(&self, atom: &Atom<'_>, parent_arch: &str, negative: bool) -> Vec<PackageId> {
        let mut result: Vec<_> = self
            .providers
            .get(atom.name)
            .into_iter()
            .flatten()
            .filter_map(|provider| {
                let package = &self.packages[provider.id];
                let arch = self.effective_arch(&package.arch);
                let compatible = match atom.qualifier {
                    Some("any") => negative || package.multi_arch.as_ref() == "allowed",
                    Some("native") => arch == self.native.as_ref(),
                    Some(architecture) => arch == architecture,
                    None => {
                        negative || package.multi_arch.as_ref() == "foreign" || arch == parent_arch
                    }
                };
                (compatible && atom.accepts(provider.version.as_deref())).then_some(provider.id)
            })
            .collect();
        result.sort_by(|&left, &right| {
            let a = &self.packages[left];
            let b = &self.packages[right];
            if self.repair_reserved.is_some() && !negative {
                let local_first = a.archive.is_some().cmp(&b.archive.is_some());
                if !local_first.is_eq() {
                    return local_first;
                }
            }
            compare(b.priority, &b.version, a.priority, &a.version).then(left.cmp(&right))
        });
        result.dedup();
        result
    }

    fn compile_rules(&self, id: PackageId) -> Result<Rules> {
        let package = &self.packages[id];
        let arch = self.effective_arch(&package.arch);
        let mut requires = Vec::new();
        for (field, pre) in [(&package.pre_depends, true), (&package.depends, false)] {
            self.expand_groups(&mut requires, field, arch, pre)?;
        }
        let mut recommends = Vec::new();
        self.expand_groups(&mut recommends, &package.recommends, arch, false)?;
        let mut excludes = HashSet::new();
        for expression in [&package.breaks, &package.conflicts]
            .into_iter()
            .flat_map(|field| field.split(','))
            .map(str::trim)
            .filter(|expression| !expression.is_empty())
        {
            for excluded in self.matching(&Atom::parse(expression)?, arch, true) {
                if self.packages[excluded].name != package.name {
                    excludes.insert(excluded);
                }
            }
        }
        let mut replaces = HashSet::new();
        if self.repair_reserved.is_some() && package.archive.is_some() {
            for expression in package
                .replaces
                .split(',')
                .map(str::trim)
                .filter(|expression| !expression.is_empty())
            {
                replaces.extend(
                    self.matching(&Atom::parse(expression)?, arch, true)
                        .into_iter()
                        .filter(|&other| self.packages[other].name != package.name),
                );
            }
        }
        Ok(Rules {
            requires,
            recommends,
            excludes,
            replaces,
        })
    }

    fn expand_groups(
        &self,
        target: &mut Vec<Dependency>,
        field: &str,
        arch: &str,
        pre: bool,
    ) -> Result<()> {
        for group in field
            .split(',')
            .map(str::trim)
            .filter(|group| !group.is_empty())
        {
            let mut providers = Vec::new();
            for alternative in group.split('|') {
                providers.extend(self.matching(&Atom::parse(alternative)?, arch, false));
            }
            let mut seen = HashSet::new();
            providers.retain(|id| seen.insert(*id));
            target.push(Dependency {
                expression: group.split_whitespace().collect::<Vec<_>>().join(" "),
                pre,
                providers,
            });
        }
        Ok(())
    }

    fn ensure_rules(&mut self, id: PackageId) -> Result<()> {
        if !self.rules.contains_key(&id) {
            let mut rules = self.compile_rules(id)?;
            if !rules.recommends.is_empty()
                && let Some(installed) = self.slots[self.packages[id].slot].installed
                && installed != id
            {
                self.ensure_rules(installed)?;
                let previous = &self.rules[&installed].recommends;
                rules.recommends.retain(|group| {
                    let mut existing = previous
                        .iter()
                        .filter(|old| group.same_recommendation(old))
                        .peekable();
                    existing.peek().is_none()
                        || existing.any(|old| {
                            old.providers.iter().any(|&provider| {
                                self.slots[self.packages[provider].slot].installed == Some(provider)
                            })
                        })
                });
            }
            self.rules.insert(id, rules);
        }
        Ok(())
    }

    fn picked(&self, selection: &Selection<'_>, id: PackageId) -> bool {
        selection.selected[self.packages[id].slot] == Some(id)
    }

    fn selectable(&self, selection: &Selection<'_>, id: PackageId) -> bool {
        let slot = self.packages[id].slot;
        self.allowed[id]
            && !self.phased[id]
            && selection.selected[slot] != Some(id)
            && selection.reasons[slot].is_none()
            && (self.packages[id].archive.is_none()
                || self.packages[id].priority >= self.installed_priority(slot))
    }

    fn removable(&self, selection: &Selection<'_>, id: PackageId) -> bool {
        selection.removable.get(id) == Some(&true)
            && selection.reasons[self.packages[id].slot].is_none()
    }

    fn validate(&mut self, selection: &Selection<'_>) -> Result<Option<Issue>> {
        for &slot in &selection.active {
            let Some(id) = selection.selected[slot] else {
                continue;
            };
            self.ensure_rules(id)?;
            let rules = &self.rules[&id];
            if let Some(other) = rules
                .excludes
                .iter()
                .chain(&rules.replaces)
                .copied()
                .filter(|&other| {
                    self.picked(selection, other)
                        && (self.repair_reserved.is_none()
                            || self.packages[id].archive.is_some()
                            || self.packages[other].archive.is_some())
                })
                .min()
            {
                let other_slot = self.packages[other].slot;
                let choices = self.slots[other_slot]
                    .versions
                    .iter()
                    .chain(&self.slots[slot].versions)
                    .copied()
                    .filter(|&id| self.selectable(selection, id))
                    .collect();
                return Ok(Some(Issue {
                    reason: format!(
                        "{} conflicts with or breaks {}",
                        self.packages[id].label(),
                        self.packages[other].label()
                    ),
                    choices,
                    held: [id, other]
                        .into_iter()
                        .filter(|&id| self.packages[id].held)
                        .collect(),
                    removals: [other, id]
                        .into_iter()
                        .filter(|&candidate| self.removable(selection, candidate))
                        .collect(),
                    recommend: None,
                }));
            }
            if self.repair_reserved.is_some()
                && self.packages[id].archive.is_none()
                && self.packages[id].state == LocalState::Configured
                && !selection.repair_targets.contains(&id)
            {
                continue;
            }
            for group in &rules.requires {
                if group
                    .providers
                    .iter()
                    .any(|&provider| self.picked(selection, provider))
                {
                    continue;
                }
                let mut seen = HashSet::new();
                let choices = group
                    .providers
                    .iter()
                    .chain(&self.slots[slot].versions)
                    .copied()
                    .filter(|&candidate| {
                        self.selectable(selection, candidate) && seen.insert(candidate)
                    })
                    .collect();
                return Ok(Some(Issue {
                    reason: format!(
                        "{} {} {}",
                        self.packages[id].label(),
                        if group.pre {
                            "Pre-Depends:"
                        } else {
                            "Depends:"
                        },
                        group.expression
                    ),
                    choices,
                    held: group
                        .providers
                        .iter()
                        .filter_map(|&candidate| {
                            let installed = self.slots[self.packages[candidate].slot].installed?;
                            (self.packages[installed].held
                                && version_cmp(
                                    &self.packages[candidate].version,
                                    &self.packages[installed].version,
                                )
                                .is_gt())
                            .then_some(installed)
                        })
                        .collect(),
                    removals: self
                        .removable(selection, id)
                        .then_some(id)
                        .into_iter()
                        .collect(),
                    recommend: None,
                }));
            }
        }
        if !self.install_recommends {
            return Ok(None);
        }
        // Resolve required relationships before looking for optional packages.
        for &slot in &selection.active {
            let Some(id) = selection.selected[slot] else {
                continue;
            };
            if self.slots[slot].installed == Some(id) {
                continue;
            }
            for (index, group) in self.rules[&id].recommends.iter().enumerate() {
                if group
                    .providers
                    .iter()
                    .any(|&provider| self.picked(selection, provider))
                    || selection.skipped_recommends.contains(&(id, index))
                {
                    continue;
                }
                let mut seen = HashSet::new();
                let choices = group
                    .providers
                    .iter()
                    .copied()
                    .filter(|&candidate| {
                        self.selectable(selection, candidate) && seen.insert(candidate)
                    })
                    .collect();
                return Ok(Some(Issue {
                    reason: format!(
                        "{} Recommends: {}",
                        self.packages[id].label(),
                        group.expression
                    ),
                    choices,
                    held: BTreeSet::new(),
                    removals: Vec::new(),
                    recommend: Some((id, index)),
                }));
            }
        }
        Ok(None)
    }

    fn satisfy(&mut self, selection: &mut Selection<'_>, depth: usize) -> Result<Outcome> {
        let Some(issue) = self.validate(selection)? else {
            return Ok(self
                .schedule(selection, MAX_ATTEMPTS)
                .unwrap_or_else(|error| Outcome::Blocked(Blocker::Ordering(error.to_string()))));
        };
        if depth >= MAX_DECISIONS || self.attempts >= MAX_ATTEMPTS {
            return Ok(Outcome::Limited(format!(
                "dependency resolution exceeded the search limit while checking {}",
                issue.reason
            )));
        }
        let mut last = None;
        for id in issue.choices {
            self.attempts += 1;
            if self.attempts > MAX_ATTEMPTS {
                return Ok(Outcome::Limited(format!(
                    "dependency resolution exceeded the search limit while checking {}",
                    issue.reason
                )));
            }
            let slot = self.packages[id].slot;
            let previous = selection.choose(slot, id, &issue.reason);
            match self.satisfy(selection, depth + 1)? {
                planned @ Outcome::Planned(_) => return Ok(planned),
                Outcome::Blocked(reason) => Blocker::remember(&mut last, reason),
                limited @ Outcome::Limited(_) => return Ok(limited),
            }
            selection.undo(slot, previous);
        }
        for id in issue.removals {
            if self.attempts >= MAX_ATTEMPTS {
                return Ok(Outcome::Limited(format!(
                    "removal search limit reached: {}",
                    issue.reason
                )));
            }
            self.attempts += 1;
            let slot = self.packages[id].slot;
            selection.remove(slot, id);
            match self.satisfy(selection, depth + 1)? {
                planned @ Outcome::Planned(_) => return Ok(planned),
                Outcome::Blocked(reason) => Blocker::remember(&mut last, reason),
                limited @ Outcome::Limited(_) => return Ok(limited),
            }
            selection.restore(slot, id);
        }
        if let Some(marker) = issue.recommend {
            // Nothing can satisfy this recommendation, so leave it out.
            if self.attempts >= MAX_ATTEMPTS {
                return Ok(Outcome::Limited(format!(
                    "dependency resolution exceeded the search limit while checking {}",
                    issue.reason
                )));
            }
            self.attempts += 1;
            selection.skipped_recommends.insert(marker);
            let outcome = self.satisfy(selection, depth + 1)?;
            selection.skipped_recommends.remove(&marker);
            return Ok(outcome);
        }
        let mut reason = last.unwrap_or_else(|| Blocker::Dependencies(issue.reason.clone()));
        reason.prepend(&issue.reason);
        if !issue.held.is_empty() {
            let names: Vec<_> = issue
                .held
                .into_iter()
                .map(|id| self.packages[id].label())
                .collect();
            reason.held(&names);
        }
        Ok(Outcome::Blocked(reason))
    }

    fn install_target(&self, request: &str) -> Result<Target> {
        let (target, version) = request
            .split_once('=')
            .map_or((request, None), |(target, version)| (target, Some(version)));
        if version == Some("") {
            return Err("expected a version after '='".into());
        }
        let (name, arch) = split_package(target)?;
        let arch = arch.unwrap_or(&self.native);
        let key = (Arc::from(name), Arc::from(self.effective_arch(arch)));
        let slot = self.slot_ids.get(&key).copied().ok_or_else(|| format!("{target} has no real package in the installed state or supported repository indexes"))?;
        let installed = self.slots[slot].installed;
        let reinstall_only = self.reinstall && installed.is_some() && version.is_none();
        let versions: Vec<_> = self.slots[slot]
            .versions
            .iter()
            .copied()
            .filter(|&id| {
                let package = &self.packages[id];
                let archived_same = self.reinstall
                    && package.archive.is_some()
                    && installed.is_some_and(|installed| {
                        version_cmp(&package.version, &self.packages[installed].version).is_eq()
                    });
                (self.allowed[id] || archived_same)
                    && (version.is_some() || archived_same || !self.phased[id])
                    && (version.is_some()
                        || package.archive.is_none()
                        || package.priority >= self.installed_priority(slot))
                    && (!reinstall_only || archived_same)
                    && arch_matches(&self.native, Some(arch), &package.arch)
                    && version.is_none_or(|wanted| version_cmp(&package.version, wanted).is_eq())
            })
            .collect();
        if versions.is_empty() {
            if reinstall_only && let Some(installed) = installed {
                return Err(format!(
                    "{request} is installed at {}, but that version is not in the supported indexes; reinstall from a local .deb instead",
                    self.packages[installed].label()
                )
                .into());
            }
            return Err(format!(
                "no eligible version of {request}: check pin priorities, package hold, architecture and downgrade policy"
            )
            .into());
        }
        Ok(Target { slot, versions })
    }

    #[cfg(test)]
    pub fn solve(&mut self, request: &str) -> Result<Plan> {
        self.solve_many(&[request])
    }

    pub fn solve_many(&mut self, requests: &[&str]) -> Result<Plan> {
        if requests.is_empty() || requests.len() > MAX_DECISIONS {
            return Err(format!("install requires 1 to {MAX_DECISIONS} package targets").into());
        }
        self.prepare();
        self.attempts = 0;
        let mut slots = HashSet::new();
        let mut targets = Vec::with_capacity(requests.len());
        for &request in requests {
            let target = self.install_target(request)?;
            if !slots.insert(target.slot) {
                return Err(format!("duplicate install target {request}").into());
            }
            targets.push(target);
        }
        let mut selection = Selection::new(&self.slots);
        let stages = match self.choose_installs(&targets, &mut selection, 0)? {
            Outcome::Planned(stages) => stages,
            Outcome::Limited(reason) => return Err(reason.into()),
            Outcome::Blocked(reason) => {
                return Err(
                    format!("no install plan for {}: {reason}", requests.join(", ")).into(),
                );
            }
        };
        let selected = targets
            .iter()
            .map(|target| selection.selected[target.slot].expect("install target was selected"))
            .collect();
        Ok(self.plan(&selection, selected, stages))
    }

    fn choose_installs(
        &mut self,
        targets: &[Target],
        selection: &mut Selection<'_>,
        depth: usize,
    ) -> Result<Outcome> {
        let Some((target, rest)) = targets.split_first() else {
            return self.satisfy(selection, depth);
        };
        let mut last = None;
        for &id in &target.versions {
            self.attempts += 1;
            if self.attempts > MAX_ATTEMPTS {
                return Ok(Outcome::Limited(format!(
                    "install resolution exceeded the search limit while selecting {}",
                    self.packages[id].label()
                )));
            }
            let previous = selection.choose(target.slot, id, "explicit request");
            match self.choose_installs(rest, selection, depth + 1)? {
                planned @ Outcome::Planned(_) => return Ok(planned),
                Outcome::Blocked(reason) => Blocker::remember(&mut last, reason),
                limited @ Outcome::Limited(_) => return Ok(limited),
            }
            selection.undo(target.slot, previous);
        }
        Ok(Outcome::Blocked(last.unwrap_or_else(|| {
            Blocker::Dependencies("no eligible install versions".to_owned())
        })))
    }

    fn plan(&self, selection: &Selection<'_>, targets: Vec<PackageId>, schedule: Schedule) -> Plan {
        let reasons = selection
            .active
            .iter()
            .filter_map(|&slot| Some((selection.selected[slot]?, selection.reasons[slot].clone()?)))
            .collect();
        Plan {
            targets,
            stages: schedule.stages,
            reasons,
            attempts: self.attempts,
            removals: selection.removed.clone(),
            remove_after: schedule.remove_after,
            kept_back: Vec::new(),
            kept_back_reasons: HashMap::new(),
            retained_kernels: Vec::new(),
        }
    }

    fn upgrade_target(&self, request: &str) -> Result<Target> {
        let (name, arch) = split_package(request)?;
        let key = (
            Arc::from(name),
            Arc::from(self.effective_arch(arch.unwrap_or(&self.native))),
        );
        let slot = self
            .slot_ids
            .get(&key)
            .copied()
            .filter(|&slot| self.slots[slot].installed.is_some())
            .ok_or_else(|| format!("upgrade target {request} is not installed"))?;
        let installed_id = self.slots[slot]
            .installed
            .expect("upgrade target has an installed version");
        let installed = &self.packages[installed_id];
        if !arch_matches(&self.native, arch, &installed.arch) {
            return Err(format!("upgrade target {request} is not installed").into());
        }
        if key.1 != self.native {
            return Err(format!(
                "foreign architecture upgrade target {request} is outside the supported indexes"
            )
            .into());
        }
        let newer: Vec<_> = self.slots[slot]
            .versions
            .iter()
            .copied()
            .filter(|&id| self.preferred_change(slot, installed_id, id))
            .collect();
        if newer.is_empty() {
            return Ok(Target {
                slot,
                versions: vec![installed_id],
            });
        }
        if installed.held {
            return Err(format!("upgrade target {} is on hold", installed.label()).into());
        }
        let versions: Vec<_> = newer.into_iter().filter(|&id| self.allowed[id]).collect();
        if versions.is_empty() {
            return Err(format!(
                "upgrade target {} is blocked by a co-installed foreign architecture",
                installed.label()
            )
            .into());
        }
        // A phased-out update leaves the installed version in place.
        let versions: Vec<_> = versions
            .into_iter()
            .filter(|&id| !self.phased[id])
            .collect();
        if versions.is_empty() {
            return Ok(Target {
                slot,
                versions: vec![installed_id],
            });
        }
        Ok(Target { slot, versions })
    }

    fn choose_upgrades(
        &mut self,
        targets: &[Target],
        selection: &mut Selection<'_>,
        depth: usize,
        system: bool,
    ) -> Result<Outcome> {
        let Some((target, rest)) = targets.split_first() else {
            return self.satisfy(selection, depth);
        };
        let mut last = None;
        for &id in &target.versions {
            self.attempts += 1;
            if self.attempts > MAX_ATTEMPTS {
                return Ok(Outcome::Limited(format!(
                    "upgrade resolution exceeded the search limit while selecting {}",
                    self.packages[id].label()
                )));
            }
            let reason = if system {
                "system upgrade"
            } else if selection.selected[target.slot] == Some(id) {
                "requested upgrade, no newer version in the supported indexes"
            } else {
                "requested upgrade"
            };
            let previous = selection.choose(target.slot, id, reason);
            match self.choose_upgrades(rest, selection, depth + 1, system)? {
                planned @ Outcome::Planned(_) => return Ok(planned),
                Outcome::Blocked(reason) => Blocker::remember(&mut last, reason),
                limited @ Outcome::Limited(_) => return Ok(limited),
            }
            selection.undo(target.slot, previous);
        }
        Ok(Outcome::Blocked(last.unwrap_or_else(|| {
            Blocker::Dependencies("no eligible upgrade versions".to_owned())
        })))
    }

    pub fn upgrade(&mut self, requests: &[&str]) -> Result<Plan> {
        if requests.is_empty() || requests.len() > MAX_DECISIONS {
            return Err(
                format!("upgrade requires 1 to {MAX_DECISIONS} installed package targets").into(),
            );
        }
        self.prepare();
        self.attempts = 0;
        let mut slots = HashSet::new();
        let mut targets = Vec::with_capacity(requests.len());
        for &request in requests {
            let target = self.upgrade_target(request)?;
            if !slots.insert(target.slot) {
                return Err(format!("duplicate upgrade target {request}").into());
            }
            targets.push(target);
        }
        let mut selection = Selection::new(&self.slots);
        let stages = match self.choose_upgrades(&targets, &mut selection, 0, false)? {
            Outcome::Planned(stages) => stages,
            Outcome::Limited(reason) => return Err(reason.into()),
            Outcome::Blocked(reason) => {
                return Err(
                    format!("no upgrade plan for {}: {reason}", requests.join(", ")).into(),
                );
            }
        };
        let selected_targets = targets
            .iter()
            .map(|target| selection.selected[target.slot].expect("upgrade target was selected"))
            .collect();
        Ok(self.plan(&selection, selected_targets, stages))
    }

    fn preferred_change(&self, slot: usize, installed: PackageId, candidate: PackageId) -> bool {
        let candidate = &self.packages[candidate];
        let installed = &self.packages[installed];
        if candidate.archive.is_none()
            || candidate.priority <= 0
            || candidate.priority < self.installed_priority(slot)
        {
            return false;
        }
        match version_cmp(&candidate.version, &installed.version) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => candidate.priority >= 1000,
            std::cmp::Ordering::Equal => false,
        }
    }

    pub fn full_upgrade(&mut self, policy: &RemovalPolicy<'_>, allow_remove: bool) -> Result<Plan> {
        self.prepare();
        let mut removable = Vec::new();
        if allow_remove {
            removable.resize(self.packages.len(), false);
            for id in self.slots.iter().filter_map(|slot| slot.installed) {
                let package = &self.packages[id];
                removable[id] = policy
                    .refusal(
                        &package.name,
                        &package.arch,
                        package.held,
                        package.protected,
                        Intent::Automatic,
                    )
                    .is_none();
            }
        }
        let mut candidates = Vec::new();
        let mut kept_back = Vec::new();
        let mut kept_back_reasons = HashMap::new();
        for (slot, versions) in self.slots.iter().enumerate() {
            let Some(installed) = versions.installed else {
                continue;
            };
            let mut preferred = versions
                .versions
                .iter()
                .copied()
                .filter(|&id| self.preferred_change(slot, installed, id))
                .peekable();
            if preferred.peek().is_none() {
                continue;
            }
            let allowed: Vec<_> = preferred.filter(|&id| self.allowed[id]).collect();
            let ready: Vec<_> = allowed
                .iter()
                .copied()
                .filter(|&id| !self.phased[id])
                .collect();
            if ready.is_empty() {
                if let Some(percentage) = allowed
                    .iter()
                    .filter_map(|&id| self.packages[id].phased_percentage)
                    .max()
                {
                    kept_back_reasons.insert(installed, format!("phased {percentage}%"));
                }
                kept_back.push(installed);
            } else {
                candidates.push(Target {
                    slot,
                    versions: ready,
                });
            }
        }
        candidates.sort_by(|a, b| {
            let a = &self.packages[a.versions[0]];
            let b = &self.packages[b.versions[0]];
            a.name.cmp(&b.name).then(a.arch.cmp(&b.arch))
        });
        let mut selection = Selection::new(&self.slots);
        selection.removable = &removable;
        let mut stages = Schedule::default();
        let mut attempts = 0;
        let mut batches = vec![candidates.as_slice()];
        while let Some(batch) = batches.pop() {
            if batch.is_empty() {
                continue;
            }
            let mut trial = selection.clone();
            for target in batch {
                if trial.selected[target.slot].is_some() {
                    trial.choose(target.slot, target.versions[0], "system upgrade");
                }
            }
            self.attempts = 0;
            let mut outcome = self.satisfy(&mut trial, 0)?;
            attempts += self.attempts;
            if !matches!(outcome, Outcome::Planned(_))
                && (2..=MAX_JOINT_TARGETS).contains(&batch.len())
                && batch.iter().any(|target| target.versions.len() > 1)
                && batch
                    .iter()
                    .all(|target| selection.selected[target.slot].is_some())
            {
                trial = selection.clone();
                self.attempts = 0;
                outcome = self.choose_upgrades(batch, &mut trial, 0, true)?;
                attempts += self.attempts;
            }
            if !matches!(outcome, Outcome::Planned(_))
                && let [target] = batch
            {
                let mut limit = None;
                for &id in &target.versions[1..] {
                    if let Outcome::Limited(reason) = &outcome {
                        limit = Some(reason.clone());
                    }
                    trial = selection.clone();
                    if trial.selected[target.slot].is_none() {
                        break;
                    }
                    self.attempts = 0;
                    trial.choose(target.slot, id, "system upgrade");
                    outcome = self.satisfy(&mut trial, 0)?;
                    attempts += self.attempts;
                    if matches!(outcome, Outcome::Planned(_)) {
                        break;
                    }
                }
                if let Some(reason) = limit
                    && matches!(outcome, Outcome::Blocked(_))
                {
                    outcome = Outcome::Limited(reason);
                }
            }
            match outcome {
                Outcome::Planned(next) => {
                    stages = next;
                    selection = trial;
                }
                failed => {
                    if let [target] = batch {
                        if let Some(installed) = self.slots[target.slot].installed {
                            kept_back_reasons.insert(installed, failed.diagnostic());
                        }
                    } else {
                        let (first, second) = batch.split_at(batch.len() / 2);
                        batches.push(second);
                        batches.push(first);
                    }
                }
            }
        }
        let mut targets = Vec::new();
        for target in &candidates {
            let installed = self.slots[target.slot].installed.unwrap();
            match selection.selected[target.slot] {
                Some(id) if id != installed => targets.push(id),
                Some(_) => kept_back.push(installed),
                None => {}
            }
        }
        kept_back.sort_by_key(|id| (&self.packages[*id].name, &self.packages[*id].arch));
        self.attempts = attempts;
        let mut plan = self.plan(&selection, targets, stages);
        plan.kept_back = kept_back;
        plan.kept_back_reasons = kept_back_reasons;
        plan.retained_kernels = policy.kernels.notes().collect();
        Ok(plan)
    }

    pub fn installed_version(&self, id: PackageId) -> Option<&str> {
        self.slots[self.packages[id].slot]
            .installed
            .map(|id| self.packages[id].version.as_ref())
    }

    pub fn install_local(&mut self, id: PackageId) -> Result<Plan> {
        self.prepare();
        self.attempts = 0;
        let package = &self.packages[id];
        if !self.allowed[id] {
            return Err(format!("local install of {} is blocked by a hold, downgrade, or co-installed foreign architecture", package.label()).into());
        }
        let target = package.label();
        let mut selection = Selection::new(&self.slots);
        selection.choose(package.slot, id, "explicit local archive");
        match self.satisfy(&mut selection, 1)? {
            Outcome::Planned(stages) => Ok(self.plan(&selection, vec![id], stages)),
            failed => Err(format!(
                "no install plan for local {target}: {}",
                failed.diagnostic()
            )
            .into()),
        }
    }

    pub fn repair(&mut self) -> Result<(Plan, Vec<String>)> {
        self.prepare();
        let mut selection = Selection::new(&self.slots);
        selection.active.retain(|&slot| {
            if selection.selected[slot]
                .is_some_and(|id| self.packages[id].state == LocalState::Configured)
            {
                true
            } else {
                selection.selected[slot] = None;
                false
            }
        });

        let mut roots = Vec::new();
        for id in 0..self.packages.len() {
            if self.packages[id].archive.is_some()
                || self.packages[id].state == LocalState::Unavailable
            {
                continue;
            }
            if self.needs_repair(&selection, id)? {
                roots.push(id);
            }
        }
        // Try all roots together so their version constraints can guide one search.
        // Fall back to independent progress when some roots cannot be repaired.
        let mut trial = selection.clone();
        for &id in &roots {
            self.activate_repair_root(&mut trial, id);
        }
        self.attempts = 0;
        if let Outcome::Planned(schedule) = self.satisfy(&mut trial, 0)? {
            return Ok((self.plan(&trial, Vec::new(), schedule), Vec::new()));
        }

        let mut schedule = Schedule::default();
        let mut blocked = Vec::new();
        for id in roots {
            if !self.needs_repair(&selection, id)? {
                continue;
            }
            let mut trial = selection.clone();
            self.activate_repair_root(&mut trial, id);
            self.attempts = 0;
            match self.satisfy(&mut trial, 0)? {
                Outcome::Planned(stages) => {
                    selection = trial;
                    schedule = stages;
                }
                failed => blocked.push((id, failed.diagnostic())),
            }
        }
        let mut diagnostics = Vec::new();
        for (id, reason) in blocked {
            if self.needs_repair(&selection, id)? {
                diagnostics.push(format!("{}: {reason}", self.packages[id].label()));
            }
        }
        Ok((self.plan(&selection, Vec::new(), schedule), diagnostics))
    }

    fn activate_repair_root(&self, selection: &mut Selection<'_>, id: PackageId) {
        if self.packages[id].state == LocalState::Pending {
            selection.choose(self.packages[id].slot, id, "resume configuration");
        } else {
            selection.repair_targets.insert(id);
        }
    }

    fn needs_repair(&mut self, selection: &Selection<'_>, id: PackageId) -> Result<bool> {
        if self.packages[id].state == LocalState::Pending {
            return Ok(!self.picked(selection, id));
        }
        self.ensure_rules(id)?;
        Ok(self.rules[&id].requires.iter().any(|group| {
            !group
                .providers
                .iter()
                .any(|&provider| self.picked(selection, provider))
        }))
    }

    fn schedule(&mut self, selection: &Selection<'_>, max_attempts: usize) -> Result<Outcome> {
        let installed: Vec<_> = self
            .slots
            .iter()
            .filter_map(|slot| slot.installed)
            .collect();
        for &id in &installed {
            self.ensure_rules(id)?;
        }
        let mut changes: Vec<_> = selection
            .active
            .iter()
            .filter_map(|&slot| {
                selection.selected[slot].filter(|&id| {
                    Some(id) != self.slots[slot].installed
                        || self.packages[id].state == LocalState::Pending
                })
            })
            .collect();
        let real_changes = changes.len();
        if !selection.removed.is_empty() {
            changes.push(REMOVAL_BATCH);
        }
        let positions: HashMap<_, _> = changes
            .iter()
            .enumerate()
            .map(|(position, &id)| (id, position))
            .collect();
        let mut edges = vec![Vec::new(); changes.len()];
        let mut alternatives = Vec::new();
        for (position, &id) in changes[..real_changes].iter().enumerate() {
            let rules = &self.rules[&id];
            for group in &rules.requires {
                let selected: Vec<_> = group
                    .providers
                    .iter()
                    .copied()
                    .filter(|&provider| self.picked(selection, provider))
                    .collect();
                if selected
                    .iter()
                    .any(|provider| !positions.contains_key(provider))
                {
                    continue;
                }
                let providers = selected
                    .iter()
                    .map(|provider| positions[provider])
                    .collect();
                add_ordering(
                    &mut edges,
                    &mut alternatives,
                    position,
                    providers,
                    group.pre,
                    group.pre,
                )
                .map_err(|_| "lost a dependency while scheduling")?;
            }
            for &previous in &installed {
                let slot = self.packages[previous].slot;
                if slot == self.packages[id].slot {
                    continue;
                }
                if rules.excludes.contains(&previous)
                    || rules.replaces.contains(&previous)
                    || self.rules[&previous].excludes.contains(&id)
                {
                    if self.repair_reserved.is_some() {
                        if self.packages[id].archive.is_some() {
                            return Err(format!(
                                "{} conflicts with, breaks, or replaces existing package {}",
                                self.packages[id].label(),
                                self.packages[previous].label()
                            )
                            .into());
                        }
                        continue;
                    }
                    let replacement = selection.selected[slot].unwrap_or(REMOVAL_BATCH);
                    let dependency = *positions
                        .get(&replacement)
                        .ok_or("a conflicting installed version would remain")?;
                    edges[position].push(Edge {
                        dependency,
                        needs_configuration: replacement == REMOVAL_BATCH,
                        ordered: true,
                    });
                }
            }
        }
        if let Some(&removal_position) = positions.get(&REMOVAL_BATCH) {
            for &id in &installed {
                let slot = self.packages[id].slot;
                let Some(consumer) = selection.selected[slot] else {
                    continue;
                };
                for group in &self.rules[&id].requires {
                    let mut current = group
                        .providers
                        .iter()
                        .copied()
                        .filter(|&provider| {
                            self.slots[self.packages[provider].slot].installed == Some(provider)
                        })
                        .peekable();
                    if current.peek().is_none()
                        || current.any(|provider| {
                            selection.selected[self.packages[provider].slot].is_some()
                        })
                    {
                        continue;
                    }
                    let mut safe_before: Vec<_> = group
                        .providers
                        .iter()
                        .filter(|&&provider| self.picked(selection, provider))
                        .filter_map(|provider| positions.get(provider).copied())
                        .collect();
                    if consumer != id {
                        safe_before.extend(positions.get(&consumer).copied());
                    }
                    safe_before.sort_unstable();
                    safe_before.dedup();
                    add_ordering(
                        &mut edges,
                        &mut alternatives,
                        removal_position,
                        safe_before,
                        true,
                        true,
                    )
                    .map_err(|_| {
                        format!(
                            "removing packages would leave {} without {}",
                            self.packages[id].label(),
                            group.expression
                        )
                    })?;
                }
            }
        }
        let mut indices = vec![0; alternatives.len()];
        let label = |id: PackageId| {
            if id == REMOVAL_BATCH {
                "removal batch".to_owned()
            } else {
                self.packages[id].label()
            }
        };
        let mut attempts = 0;
        let combined = loop {
            attempts += 1;
            let (package, dependency) = match schedule_stages(&changes, &edges) {
                Ok(stages) => break stages,
                Err(cycle) => cycle,
            };
            let mut advanced = false;
            for ((node, edge, providers), index) in alternatives.iter().zip(&mut indices).rev() {
                *index += 1;
                if *index == providers.len() {
                    *index = 0;
                    edges[*node][*edge].dependency = providers[0];
                    continue;
                }
                edges[*node][*edge].dependency = providers[*index];
                advanced = true;
                break;
            }
            if !advanced {
                return Ok(Outcome::Blocked(Blocker::Ordering(format!(
                    "{} and {} form a Pre-Depends or replacement ordering cycle",
                    label(package),
                    label(dependency)
                ))));
            }
            if attempts >= max_attempts {
                return Ok(Outcome::Limited(format!(
                    "dpkg ordering exceeded the search limit while checking {} and {}",
                    label(package),
                    label(dependency)
                )));
            }
        };
        let mut schedule = Schedule::default();
        let mut unpack_batches = vec![0; changes.len()];
        let mut batch_number = 0;
        for mut stage in combined {
            if let Some(marker) = stage.iter().position(|&id| id == REMOVAL_BATCH) {
                stage.remove(marker);
                schedule.remove_after = schedule.stages.len();
            }
            if !stage.is_empty() {
                let mut unpack = Vec::new();
                let mut batch = Vec::new();
                batch_number += 1;
                for id in stage {
                    let node = positions[&id];
                    // A dry run still sees the old versions of the other
                    // archives in its invocation. Apply those first.
                    if edges[node]
                        .iter()
                        .any(|edge| edge.ordered && unpack_batches[edge.dependency] == batch_number)
                    {
                        unpack.push(std::mem::take(&mut batch));
                        batch_number += 1;
                    }
                    unpack_batches[node] = batch_number;
                    batch.push(id);
                }
                unpack.push(batch);
                schedule.stages.push(Stage { unpack });
            }
        }
        Ok(Outcome::Planned(schedule))
    }
}

fn add_ordering(
    edges: &mut [Vec<Edge>],
    alternatives: &mut Vec<(usize, usize, Vec<usize>)>,
    position: usize,
    providers: Vec<usize>,
    needs_configuration: bool,
    ordered: bool,
) -> std::result::Result<(), ()> {
    let dependency = *providers.first().ok_or(())?;
    if providers.len() > 1 {
        alternatives.push((position, edges[position].len(), providers));
    }
    edges[position].push(Edge {
        dependency,
        needs_configuration,
        ordered,
    });
    Ok(())
}

#[derive(Clone, Copy)]
struct Edge {
    dependency: usize,
    needs_configuration: bool,
    ordered: bool,
}

fn visit(node: usize, graph: &[Vec<usize>], visited: &mut [bool], order: &mut Vec<usize>) {
    if visited[node] {
        return;
    }
    visited[node] = true;
    for &next in &graph[node] {
        visit(next, graph, visited, order);
    }
    order.push(node);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnpackVisit {
    Pending,
    Visiting,
    Ordered,
}

fn order_unpack(
    node: usize,
    edges: &[Vec<Edge>],
    component_of: &[usize],
    visited: &mut [UnpackVisit],
    order: &mut Vec<usize>,
) -> std::result::Result<(), (usize, usize)> {
    if visited[node] == UnpackVisit::Ordered {
        return Ok(());
    }
    visited[node] = UnpackVisit::Visiting;
    for edge in &edges[node] {
        let dependency = edge.dependency;
        if !edge.ordered || component_of[node] != component_of[dependency] {
            continue;
        }
        if visited[dependency] == UnpackVisit::Visiting {
            return Err((node, dependency));
        }
        order_unpack(dependency, edges, component_of, visited, order)?;
    }
    visited[node] = UnpackVisit::Ordered;
    order.push(node);
    Ok(())
}

fn schedule_stages(
    changes: &[PackageId],
    edges: &[Vec<Edge>],
) -> std::result::Result<Vec<Vec<PackageId>>, (PackageId, PackageId)> {
    // dpkg unpacks a batch in argument order, then configures the packages together.
    // Configuration barriers split batches, and unpack constraints order the archives inside them.
    let graph: Vec<Vec<_>> = edges
        .iter()
        .map(|row| row.iter().map(|edge| edge.dependency).collect())
        .collect();
    let mut reversed = vec![Vec::new(); graph.len()];
    for (node, row) in graph.iter().enumerate() {
        for &dependency in row {
            reversed[dependency].push(node);
        }
    }
    let mut order = Vec::new();
    let mut visited = vec![false; graph.len()];
    for node in 0..graph.len() {
        visit(node, &graph, &mut visited, &mut order);
    }
    visited.fill(false);
    let mut component_of = vec![0; graph.len()];
    let mut components = Vec::new();
    for &node in order.iter().rev() {
        if visited[node] {
            continue;
        }
        let mut component = Vec::new();
        visit(node, &reversed, &mut visited, &mut component);
        for &member in &component {
            component_of[member] = components.len();
        }
        components.push(component);
    }
    let mut stages: Vec<Vec<_>> = Vec::new();
    let mut levels = vec![0; components.len()];
    let mut unpack_visits = vec![UnpackVisit::Pending; graph.len()];
    let mut unpack_order = Vec::new();
    for (index, component) in components.iter().enumerate().rev() {
        let mut level = 0;
        for &node in component {
            for &edge in &edges[node] {
                let dependency = component_of[edge.dependency];
                if index == dependency {
                    if edge.needs_configuration {
                        return Err((changes[node], changes[edge.dependency]));
                    }
                } else {
                    level = level.max(levels[dependency] + usize::from(edge.needs_configuration));
                }
            }
        }
        levels[index] = level;
        if stages.len() <= level {
            stages.resize_with(level + 1, Vec::new);
        }
        unpack_order.clear();
        for &node in component {
            order_unpack(
                node,
                edges,
                &component_of,
                &mut unpack_visits,
                &mut unpack_order,
            )
            .map_err(|(package, dependency)| (changes[package], changes[dependency]))?;
        }
        stages[level].extend(unpack_order.iter().map(|&node| changes[node]));
    }
    Ok(stages)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIRROR: &str = "https://example.invalid";

    fn installed(name: &str, relations: &str) -> String {
        format!(
            "Package: {name}\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n{relations}\n\n"
        )
    }

    fn available(name: &str, version: &str, relations: &str) -> String {
        format!(
            "Package: {name}\nVersion: {version}\nArchitecture: amd64\nFilename: pool/{name}_{version}.deb\nSHA256: {}\nSize: 10\n{relations}\n\n",
            "a".repeat(64)
        )
    }

    fn installed_all(name: &str, relations: &str) -> String {
        installed(name, relations).replace("Architecture: amd64", "Architecture: all")
    }

    fn available_all(name: &str, version: &str, relations: &str) -> String {
        available(name, version, relations).replace("Architecture: amd64", "Architecture: all")
    }

    #[test]
    fn catalog_preserves_candidates_and_rejects_partial_imports() -> Result<()> {
        let installed = installed("aa-live", "");
        let index = available("aa-live", "2", "Depends: aa-virtual (>= 2),\n bb-extra")
            + &available_all("bb-provider", "2", "Provides: aa-virtual (= 2)")
            + &available("bb-extra", "1", "");
        let mut original = Solver::new("amd64", &installed)?;
        original.add_index(&index, "trixie", MIRROR)?;
        let data = original
            .cached_catalog(4096)
            .expect("cacheable candidates")
            .concat();
        assert!(original.cached_catalog((data.len() - 1) as u64).is_none());
        let mut restored = Solver::new("amd64", &installed)?;
        assert!(!restored.restore_catalog(data[..data.len() - 1].to_vec(), false)?);
        assert_eq!(restored.packages.len(), 1);
        assert!(restored.restore_catalog(data.clone(), false)?);
        assert!(Arc::ptr_eq(
            &restored.packages[1].arch,
            &restored.packages[3].arch
        ));
        assert!(Arc::ptr_eq(
            &restored.packages[1].version,
            &restored.packages[2].version
        ));
        assert!(Arc::ptr_eq(
            &restored.packages[1].pre_depends,
            &restored.packages[2].conflicts
        ));
        assert_eq!(
            restored
                .cached_catalog(4096)
                .expect("cacheable candidates")
                .concat(),
            data,
        );
        let from_index = original.solve("aa-live")?;
        let from_cache = restored.solve("aa-live")?;
        assert_eq!(names(&original, &from_index), names(&restored, &from_cache));
        assert_eq!(from_index.reasons, from_cache.reasons);
        Ok(())
    }

    fn phased_available(name: &str, version: &str, percentage: u64) -> String {
        available(name, version, "").replace(
            "\n\n",
            &format!("\nPhased-Update-Percentage: {percentage}\n\n"),
        )
    }

    fn names(solver: &Solver, plan: &Plan) -> Vec<Vec<String>> {
        plan.stages
            .iter()
            .map(|stage| {
                stage
                    .packages()
                    .map(|&id| solver.packages[id].label())
                    .collect()
            })
            .collect()
    }

    fn repair_solver(status: &str, index: &str) -> Result<Solver> {
        let policy = Policy::default();
        let database = Database::read(status, "amd64")?;
        let blockers = database.configuration_breaks()?;
        let mut solver = Solver::for_repair("amd64", status, &policy, &database, &blockers)?;
        solver.add_index(index, "trixie", MIRROR)?;
        Ok(solver)
    }

    #[test]
    fn repair_schedules_new_predependencies_and_cycles_with_unpacked_packages() -> Result<()> {
        let status = installed("aa-client", "Pre-Depends: aa-bootstrap\nDepends: aa-lib")
            .replace("ok installed", "ok unpacked");
        let index =
            available("aa-bootstrap", "1", "") + &available("aa-lib", "1", "Depends: aa-client");
        let mut solver = repair_solver(&status, &index)?;
        let (plan, blocked) = solver.repair()?;
        let mut stages = names(&solver, &plan);
        stages[1].sort();
        assert_eq!(
            stages,
            [
                vec!["aa-bootstrap:amd64=1"],
                vec!["aa-client:amd64=1", "aa-lib:amd64=1"]
            ]
        );
        assert!(blocked.is_empty());
        assert!(plan.removals.is_empty());
        Ok(())
    }

    #[test]
    fn repair_chooses_a_missing_alternative_without_upgrading_or_replacing_existing_packages()
    -> Result<()> {
        let status = installed(
            "aa-client",
            "Depends: aa-present (>= 2) | aa-held | aa-unsafe | aa-safe",
        )
        .replace("ok installed", "ok unpacked")
            + &installed("aa-present", "")
            + "Package: aa-held\nStatus: hold ok not-installed\n\n";
        let index = available("aa-present", "2", "")
            + &available("aa-held", "1", "")
            + &available("aa-unsafe", "1", "Replaces: aa-present")
            + &available("aa-safe", "1", "");
        let mut solver = repair_solver(&status, &index)?;
        let (plan, blocked) = solver.repair()?;
        let archives: Vec<_> = plan
            .stages
            .iter()
            .flat_map(Stage::packages)
            .filter_map(|&id| {
                let package = &solver.packages[id];
                package.archive.as_ref().map(|_| package.name.as_ref())
            })
            .collect();
        assert_eq!(archives, ["aa-safe"]);
        assert!(blocked.is_empty());
        Ok(())
    }

    #[test]
    fn repairs_compatible_roots_together_with_an_alternate_version() -> Result<()> {
        let status = installed("aa-one", "Depends: aa-lib (>= 1)")
            + &installed("aa-two", "Depends: aa-lib (<< 2)");
        let index = available("aa-lib", "2", "") + &available("aa-lib", "1", "");
        let mut solver = repair_solver(&status, &index)?;
        let (plan, blocked) = solver.repair()?;
        assert_eq!(names(&solver, &plan), [vec!["aa-lib:amd64=1"]]);
        assert!(blocked.is_empty());
        Ok(())
    }

    #[test]
    fn tries_a_versioned_virtual_alternative_after_conflict() -> Result<()> {
        let mut solver = Solver::new("amd64", &installed("bb-system", ""))?;
        let index = available("aa-app", "1", "Depends: cap-a (>= 2) | cap-b (>= 2)")
            + &available(
                "aa-provider",
                "3",
                "Provides: cap-a (= 3)\nConflicts: bb-system",
            )
            + &available("bb-provider", "4", "Provides: cap-b")
            + &available("cc-provider", "3", "Provides: cap-b (= 1)")
            + &available("dd-provider", "2", "Provides: cap-b (= 2)");
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.solve("aa-app")?;
        assert_eq!(
            names(&solver, &plan),
            [["dd-provider:amd64=2", "aa-app:amd64=1"]]
        );
        assert!(plan.attempts >= 2);
        Ok(())
    }

    #[test]
    fn installs_several_targets_with_shared_dependencies() -> Result<()> {
        let mut solver = Solver::new("amd64", "")?;
        let index = available("aa-one", "1", "Depends: aa-shared (>= 1)")
            + &available("aa-two", "1", "Depends: aa-shared")
            + &available("aa-shared", "2", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.solve_many(&["aa-one", "aa-two"])?;
        assert_eq!(plan.targets.len(), 2);
        let mut stages = names(&solver, &plan);
        assert_eq!(stages.len(), 1);
        stages[0].sort();
        assert_eq!(
            stages,
            [["aa-one:amd64=1", "aa-shared:amd64=2", "aa-two:amd64=1"]]
        );
        assert!(solver.solve_many(&["aa-one", "aa-one:amd64"]).is_err());
        Ok(())
    }

    #[test]
    fn rejects_several_targets_that_need_different_versions() -> Result<()> {
        let mut solver = Solver::new("amd64", "")?;
        let index = available("aa-one", "1", "Depends: aa-lib (= 1)")
            + &available("aa-two", "1", "Depends: aa-lib (= 2)")
            + &available("aa-lib", "1", "")
            + &available("aa-lib", "2", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        let error = solver
            .solve_many(&["aa-one", "aa-two"])
            .err()
            .expect("conflicting versions must be rejected");
        assert!(error.to_string().contains("aa-lib"));
        Ok(())
    }

    #[test]
    fn installs_recommended_packages_by_default() -> Result<()> {
        let mut solver = Solver::new("amd64", "")?;
        let index =
            available("aa-app", "1", "Recommends: aa-extra") + &available("aa-extra", "1", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.solve("aa-app")?;
        let mut stages = names(&solver, &plan);
        assert_eq!(stages.len(), 1);
        stages[0].sort();
        assert_eq!(stages, [["aa-app:amd64=1", "aa-extra:amd64=1"]]);
        Ok(())
    }

    #[test]
    fn skips_a_recommendation_that_cannot_be_installed() -> Result<()> {
        let mut solver = Solver::new("amd64", "")?;
        let index = available("aa-app", "1", "Recommends: aa-conflicting")
            + &available("aa-conflicting", "1", "Conflicts: aa-app");
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.solve("aa-app")?;
        assert_eq!(names(&solver, &plan), [["aa-app:amd64=1"]]);
        Ok(())
    }

    #[test]
    fn leaves_out_recommendations_when_disabled() -> Result<()> {
        let mut solver = Solver::new("amd64", "")?;
        solver.set_recommends(false);
        let index =
            available("aa-app", "1", "Recommends: aa-extra") + &available("aa-extra", "1", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.solve("aa-app")?;
        assert_eq!(names(&solver, &plan), [["aa-app:amd64=1"]]);
        Ok(())
    }

    #[test]
    fn does_not_add_recommendations_of_installed_packages() -> Result<()> {
        let status = installed("aa-existing", "Recommends: aa-extra");
        let mut solver = Solver::new("amd64", &status)?;
        let index = available("aa-app", "1", "") + &available("aa-extra", "1", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.solve("aa-app")?;
        assert_eq!(names(&solver, &plan), [["aa-app:amd64=1"]]);
        Ok(())
    }

    #[test]
    fn upgrades_add_new_recommendations_and_keep_previously_satisfied_ones() -> Result<()> {
        let status = installed(
            "aa-app",
            "Recommends: bb-fallback | bb-omitted (>= 1), bb-omitted-also, cc-kept (>= 1)",
        ) + &installed("cc-kept", "");
        let index = available(
            "aa-app",
            "2",
            "Recommends: bb-omitted (>= 2) | bb-fallback, bb-omitted-also, cc-kept (>= 2), dd-new",
        ) + &available("bb-fallback", "1", "")
            + &available("bb-omitted", "2", "")
            + &available("bb-omitted-also", "1", "")
            + &available("cc-kept", "2", "")
            + &available("dd-new", "1", "");
        let mut solver = Solver::new("amd64", &status)?;
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.upgrade(&["aa-app"])?;
        let changes: BTreeSet<_> = names(&solver, &plan).into_iter().flatten().collect();
        assert_eq!(
            changes,
            BTreeSet::from(
                ["aa-app:amd64=2", "cc-kept:amd64=2", "dd-new:amd64=1"].map(str::to_owned)
            )
        );
        Ok(())
    }

    #[test]
    fn picks_a_satisfiable_recommendation_alternative() -> Result<()> {
        let mut solver = Solver::new("amd64", "")?;
        let index = available("aa-app", "1", "Recommends: aa-broken | aa-fine")
            + &available("aa-broken", "1", "Depends: aa-missing")
            + &available("aa-fine", "1", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.solve("aa-app")?;
        let mut stages = names(&solver, &plan);
        assert_eq!(stages.len(), 1);
        stages[0].sort();
        assert_eq!(stages, [["aa-app:amd64=1", "aa-fine:amd64=1"]]);
        Ok(())
    }

    #[test]
    fn repair_does_not_install_recommendations() -> Result<()> {
        let status =
            installed("aa-client", "Depends: aa-missing").replace("ok installed", "ok unpacked");
        let index =
            available("aa-missing", "1", "Recommends: aa-extra") + &available("aa-extra", "1", "");
        let mut solver = repair_solver(&status, &index)?;
        let (plan, blocked) = solver.repair()?;
        assert!(blocked.is_empty());
        let archives: Vec<_> = plan
            .stages
            .iter()
            .flat_map(Stage::packages)
            .filter_map(|&id| {
                let package = &solver.packages[id];
                package.archive.as_ref().map(|_| package.name.as_ref())
            })
            .collect();
        assert_eq!(archives, ["aa-missing"]);
        Ok(())
    }

    #[test]
    fn phased_policy_overrides_the_machine_selection() -> Result<()> {
        let status = installed("aa-live", "").replace("Version: 1", "Version: 2");
        let machine = "0123456789abcdef0123456789abcdef";
        let percentage = crate::phased::bucket(&format!("aa-live-3-{machine}"));

        let mut solver = Solver::new("amd64", &status)?;
        solver.set_machine_id(Some(machine));
        solver.add_index(
            &phased_available("aa-live", "3", percentage),
            "trixie",
            MIRROR,
        )?;
        let plan = solver.upgrade(&["aa-live"])?;
        assert!(plan.stages.is_empty());

        let mut solver = Solver::new("amd64", &status)?;
        solver.set_machine_id(Some(machine));
        solver.add_index(
            &phased_available("aa-live", "3", percentage),
            "trixie",
            MIRROR,
        )?;
        solver.set_phased(crate::phased::Policy::Always);
        let plan = solver.upgrade(&["aa-live"])?;
        assert_eq!(names(&solver, &plan), [["aa-live:amd64=3"]]);

        let mut solver = Solver::new("amd64", &status)?;
        solver.set_machine_id(Some(machine));
        solver.add_index(&phased_available("aa-live", "3", 50), "trixie", MIRROR)?;
        solver.set_phased(crate::phased::Policy::Never);
        let plan = solver.upgrade(&["aa-live"])?;
        assert!(plan.stages.is_empty());

        let mut solver = Solver::new("amd64", &status)?;
        solver.set_machine_id(Some(machine));
        solver.add_index(&phased_available("aa-live", "3", 100), "trixie", MIRROR)?;
        solver.set_phased(crate::phased::Policy::Never);
        let plan = solver.upgrade(&["aa-live"])?;
        assert_eq!(names(&solver, &plan), [["aa-live:amd64=3"]]);
        Ok(())
    }

    #[test]
    fn reinstalls_the_installed_version_on_request() -> Result<()> {
        let status = installed("aa-app", "");
        let index = available("aa-app", "1", "") + &available("aa-app", "2", "");
        let mut solver = Solver::new("amd64", &status)?;
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.solve("aa-app")?;
        assert_eq!(names(&solver, &plan), [["aa-app:amd64=2"]]);

        let mut solver = Solver::new("amd64", &status)?;
        solver.add_index(&index, "trixie", MIRROR)?;
        solver.set_reinstall(true);
        let plan = solver.solve("aa-app")?;
        assert_eq!(names(&solver, &plan), [["aa-app:amd64=1"]]);
        Ok(())
    }

    #[test]
    fn reinstall_requires_the_installed_version_in_the_indexes() -> Result<()> {
        let status = installed("aa-app", "");
        let mut solver = Solver::new("amd64", &status)?;
        solver.add_index(&available("aa-app", "2", ""), "trixie", MIRROR)?;
        solver.set_reinstall(true);
        assert!(solver.solve("aa-app").is_err());
        Ok(())
    }

    #[test]
    fn defers_a_phased_update_until_this_machine_is_included() -> Result<()> {
        let (machine, percentage) = (0..100)
            .map(|index| format!("0123456789abcdef0123456789abc{index:03}"))
            .find_map(|machine| {
                let value = crate::phased::bucket(&format!("aa-live-3-{machine}"));
                (value > 0).then_some((machine, value))
            })
            .expect("a machine id with a non-zero bucket");
        let status = installed("aa-live", "").replace("Version: 1", "Version: 2");
        let deferred = percentage - 1;

        let mut solver = Solver::new("amd64", &status)?;
        solver.set_machine_id(Some(&machine));
        solver.add_index(
            &phased_available("aa-live", "3", deferred),
            "trixie",
            MIRROR,
        )?;
        let plan = solver.upgrade(&["aa-live"])?;
        assert!(plan.stages.is_empty());

        let mut solver = Solver::new("amd64", &status)?;
        solver.set_machine_id(Some(&machine));
        solver.add_index(
            &phased_available("aa-live", "3", percentage + 1),
            "trixie",
            MIRROR,
        )?;
        let plan = solver.upgrade(&["aa-live"])?;
        assert_eq!(names(&solver, &plan), [["aa-live:amd64=3"]]);

        // An explicit version request is not held back by phasing.
        let mut solver = Solver::new("amd64", &status)?;
        solver.set_machine_id(Some(&machine));
        solver.add_index(
            &phased_available("aa-live", "3", deferred),
            "trixie",
            MIRROR,
        )?;
        let plan = solver.solve("aa-live=3")?;
        assert_eq!(names(&solver, &plan), [["aa-live:amd64=3"]]);
        Ok(())
    }

    #[test]
    fn installs_a_new_package_even_when_the_version_is_phased() -> Result<()> {
        let mut solver = Solver::new("amd64", "")?;
        solver.set_machine_id(Some("0123456789abcdef"));
        solver.add_index(&phased_available("aa-new", "1", 0), "trixie", MIRROR)?;
        let plan = solver.solve("aa-new")?;
        assert_eq!(names(&solver, &plan), [["aa-new:amd64=1"]]);
        Ok(())
    }

    #[test]
    fn includes_phased_updates_without_a_machine_id() -> Result<()> {
        let status = installed("aa-live", "").replace("Version: 1", "Version: 2");
        let mut solver = Solver::new("amd64", &status)?;
        solver.set_machine_id(None);
        solver.add_index(&phased_available("aa-live", "3", 0), "trixie", MIRROR)?;
        let plan = solver.upgrade(&["aa-live"])?;
        assert_eq!(names(&solver, &plan), [["aa-live:amd64=3"]]);
        Ok(())
    }

    #[test]
    fn full_upgrade_keeps_back_a_phased_update() -> Result<()> {
        let (machine, percentage) = (0..100)
            .map(|index| format!("0123456789abcdef0123456789abc{index:03}"))
            .find_map(|machine| {
                let value = crate::phased::bucket(&format!("aa-live-3-{machine}"));
                (value > 0).then_some((machine, value))
            })
            .expect("a machine id with a non-zero bucket");
        let status = (installed("aa-live", "") + &installed("aa-other", ""))
            .replace("Version: 1", "Version: 2");
        let mut solver = Solver::new("amd64", &status)?;
        solver.set_machine_id(Some(&machine));
        let index =
            phased_available("aa-live", "3", percentage - 1) + &available("aa-other", "3", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.full_upgrade(
            &RemovalPolicy::without_kernels(&HashSet::new(), &HashSet::new(), "amd64"),
            false,
        )?;
        assert_eq!(names(&solver, &plan), [["aa-other:amd64=3"]]);
        assert_eq!(
            plan.kept_back
                .iter()
                .map(|&id| solver.packages[id].label())
                .collect::<Vec<_>>(),
            ["aa-live:amd64=2"]
        );
        let reason = format!("phased {}%", percentage - 1);
        assert_eq!(
            plan.kept_back_reasons
                .get(&plan.kept_back[0])
                .map(String::as_str),
            Some(reason.as_str())
        );
        Ok(())
    }

    #[test]
    fn backtracks_to_avoid_breaking_an_installed_reverse_dependency() -> Result<()> {
        let status =
            installed("aa-library", "") + &installed("aa-existing", "Depends: aa-library (= 1)");
        let mut solver = Solver::new("amd64", &status)?;
        let index = available("aa-app", "1", "Depends: aa-library (>= 2) | aa-extra")
            + &available("aa-library", "2", "")
            + &available("aa-extra", "1", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.solve("aa-app")?;
        assert_eq!(
            names(&solver, &plan),
            [["aa-extra:amd64=1", "aa-app:amd64=1"]]
        );
        Ok(())
    }

    #[test]
    fn schedules_pre_depends_and_ordinary_cycles() -> Result<()> {
        let mut solver = Solver::new("amd64", "")?;
        let index = available("aa-app", "1", "Pre-Depends: aa-prep")
            + &available("aa-prep", "1", "Depends: aa-peer")
            + &available("aa-peer", "1", "Depends: aa-prep");
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.solve("aa-app")?;
        let mut stages = names(&solver, &plan);
        stages[0].sort();
        assert_eq!(
            stages,
            vec![
                vec!["aa-peer:amd64=1", "aa-prep:amd64=1"],
                vec!["aa-app:amd64=1"]
            ]
        );
        Ok(())
    }

    #[test]
    fn tries_another_provider_if_pre_depends_cannot_be_ordered() -> Result<()> {
        let mut solver = Solver::new("amd64", "")?;
        let index = available("aa-app", "1", "Pre-Depends: aa-prep | bb-prep")
            + &available("aa-prep", "1", "Depends: aa-app")
            + &available("bb-prep", "1", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.solve("aa-app")?;
        assert_eq!(
            names(&solver, &plan),
            vec![vec!["bb-prep:amd64=1"], vec!["aa-app:amd64=1"]]
        );
        Ok(())
    }

    #[test]
    fn orders_the_other_predependency_when_both_providers_are_selected() -> Result<()> {
        let mut solver = Solver::new("amd64", "")?;
        let index = available(
            "aa-app",
            "1",
            "Pre-Depends: aa-prep | bb-prep\nDepends: aa-prep, bb-prep",
        ) + &available("aa-prep", "1", "Depends: aa-app")
            + &available("bb-prep", "1", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        solver.prepare();
        let mut selection = Selection::new(&solver.slots);
        for name in ["aa-app", "aa-prep", "bb-prep"] {
            let target = solver.install_target(name)?;
            selection.choose(target.slot, target.versions[0], "test target");
        }
        assert!(solver.validate(&selection)?.is_none());
        assert!(matches!(
            solver.schedule(&selection, 1)?,
            Outcome::Limited(reason) if reason.starts_with("dpkg ordering exceeded the search limit")
        ));
        let plan = solver.solve("aa-app")?;
        let stages = names(&solver, &plan);
        assert_eq!(stages[0], ["bb-prep:amd64=1"]);
        assert_eq!(stages[1].len(), 2);
        Ok(())
    }

    #[test]
    fn system_upgrade_removes_only_when_allowed_and_keeps_protected_packages() -> Result<()> {
        let status = installed("aa-app", "")
            + &installed_all("bb-old", "")
            + &installed("cc-independent", "");
        let index =
            available("aa-app", "2", "Conflicts: bb-old") + &available("cc-independent", "2", "");
        let mut solver = Solver::new("amd64", &status)?;
        solver.add_index(&index, "trixie", MIRROR)?;
        let manual = solver.full_upgrade(
            &RemovalPolicy::without_kernels(&HashSet::new(), &HashSet::new(), "amd64"),
            true,
        )?;
        assert!(manual.removals.is_empty());
        assert_eq!(solver.packages[manual.kept_back[0]].name.as_ref(), "aa-app");
        assert_eq!(
            solver.packages[manual.targets[0]].name.as_ref(),
            "cc-independent"
        );
        assert_eq!(
            manual.kept_back_reasons[&manual.kept_back[0]],
            "dependency conflict: aa-app:amd64=2 conflicts with or breaks bb-old:all=1"
        );

        let automatic = HashSet::from(["bb-old"]);
        let full = solver.full_upgrade(
            &RemovalPolicy::without_kernels(&HashSet::new(), &automatic, "amd64"),
            true,
        )?;
        assert_eq!(solver.packages[full.removals[0]].name.as_ref(), "bb-old");
        assert_eq!(full.targets.len(), 2);
        let safe = solver.full_upgrade(
            &RemovalPolicy::without_kernels(&HashSet::new(), &automatic, "amd64"),
            false,
        )?;
        assert!(safe.removals.is_empty());
        assert_eq!(solver.packages[safe.kept_back[0]].name.as_ref(), "aa-app");
        assert_eq!(
            solver.packages[safe.targets[0]].name.as_ref(),
            "cc-independent"
        );
        let protected = solver.full_upgrade(
            &RemovalPolicy::without_kernels(&HashSet::from(["bb-old:all"]), &automatic, "amd64"),
            true,
        )?;
        assert!(protected.removals.is_empty());
        assert_eq!(
            solver.packages[protected.kept_back[0]].name.as_ref(),
            "aa-app"
        );
        Ok(())
    }

    #[test]
    fn full_upgrade_keeps_an_automatic_running_kernel_when_it_conflicts() -> Result<()> {
        let kernel = "linux-image-6.12-amd64";
        let status = installed("aa-app", "") + &installed(kernel, "");
        let kernels = crate::removal_policy::Kernels::detect(
            std::path::Path::new("/"),
            &status,
            "amd64",
            Some("6.12-amd64"),
        )?;
        let mut solver = Solver::new("amd64", &status)?;
        solver.add_index(
            &available("aa-app", "2", "Conflicts: linux-image-6.12-amd64"),
            "trixie",
            MIRROR,
        )?;
        let plan = solver.full_upgrade(
            &RemovalPolicy {
                keep: &HashSet::new(),
                automatic: &HashSet::from([kernel]),
                native: "amd64",
                kernels: &kernels,
            },
            true,
        )?;
        assert!(plan.removals.is_empty());
        assert_eq!(plan.kept_back.len(), 1);
        assert_eq!(
            plan.retained_kernels,
            ["linux-image-6.12-amd64:amd64 [running kernel]"]
        );
        Ok(())
    }

    #[test]
    fn system_upgrade_configures_an_alternative_before_removal() -> Result<()> {
        let status = installed("aa-app", "")
            + &installed("bb-old", "")
            + &installed("cc-client", "Depends: bb-old | dd-new");
        let index = available("aa-app", "2", "Conflicts: bb-old\nDepends: dd-new")
            + &available("dd-new", "1", "");
        let mut solver = Solver::new("amd64", &status)?;
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.full_upgrade(
            &RemovalPolicy::without_kernels(&HashSet::new(), &HashSet::from(["bb-old"]), "amd64"),
            true,
        )?;
        assert_eq!(plan.remove_after, 1);
        assert_eq!(solver.packages[plan.removals[0]].name.as_ref(), "bb-old");
        assert_eq!(
            names(&solver, &plan),
            [vec!["dd-new:amd64=1"], vec!["aa-app:amd64=2"]]
        );
        Ok(())
    }

    #[test]
    fn full_upgrade_finds_a_feasible_joint_upgrade_below_the_latest_version() -> Result<()> {
        let status = installed("aa-app", "") + &installed("zz-lib", "");
        let index = available("aa-app", "3", "Depends: zz-lib (= 1)")
            + &available("aa-app", "2", "Depends: zz-lib (= 2)")
            + &available("zz-lib", "2", "Depends: aa-app (= 2)");
        let solutions: Vec<_> = (1..=3)
            .flat_map(|app| (1..=2).map(move |lib| (app, lib)))
            .filter(|&(app, lib)| {
                let app_accepts = match app {
                    2 => lib == 2,
                    3 => lib == 1,
                    _ => true,
                };
                let lib_accepts = lib == 1 || app == 2;
                app > 1 && lib > 1 && app_accepts && lib_accepts
            })
            .collect();
        assert_eq!(solutions, [(2, 2)]);

        let mut solver = Solver::new("amd64", &status)?;
        solver.add_index(&index, "trixie", MIRROR)?;
        let empty = HashSet::new();
        let policy = RemovalPolicy::without_kernels(&empty, &empty, "amd64");
        let plan = solver.full_upgrade(&policy, true)?;
        assert!(plan.kept_back.is_empty());
        assert!(plan.removals.is_empty());
        assert_eq!(
            plan.targets
                .iter()
                .map(|&id| solver.packages[id].label())
                .collect::<Vec<_>>(),
            ["aa-app:amd64=2", "zz-lib:amd64=2"]
        );
        Ok(())
    }

    #[test]
    fn virtual_provider_choices_agree_with_exhaustive_search() -> Result<()> {
        for first in 1..=2 {
            for second in 1..=2 {
                for blocked in 0..4 {
                    let versions = [first, second];
                    let feasible = (1..4).any(|chosen| {
                        chosen & blocked == 0
                            && versions
                                .iter()
                                .enumerate()
                                .any(|(item, &version)| chosen & (1 << item) != 0 && version >= 2)
                    });
                    let relation = |version, bit| {
                        let conflict = if blocked & bit != 0 {
                            "\nConflicts: aa-guard"
                        } else {
                            ""
                        };
                        format!("Provides: aa-feature (= {version}){conflict}")
                    };
                    let mut solver = Solver::new("amd64", &installed("aa-guard", ""))?;
                    let index = available("aa-app", "1", "Depends: aa-feature (>= 2)")
                        + &available("bb-first", "1", &relation(first, 1))
                        + &available("cc-second", "1", &relation(second, 2));
                    solver.add_index(&index, "trixie", MIRROR)?;
                    match solver.solve("aa-app") {
                        Ok(plan) => {
                            assert!(feasible && plan.removals.is_empty());
                            assert!(plan.stages.iter().flat_map(Stage::packages).any(|&id| {
                                match solver.packages[id].name.as_ref() {
                                    "bb-first" => first >= 2 && blocked & 1 == 0,
                                    "cc-second" => second >= 2 && blocked & 2 == 0,
                                    _ => false,
                                }
                            }));
                        }
                        Err(error) => {
                            assert!(!feasible);
                            assert!(error.to_string().contains("dependency conflict:"));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn distinguishes_missing_dependencies_pre_depends_cycles_and_search_limits() -> Result<()> {
        let mut solver = Solver::new("amd64", "")?;
        solver.add_index(
            &(available("aa-cycle", "1", "Pre-Depends: bb-cycle")
                + &available("bb-cycle", "1", "Pre-Depends: aa-cycle")
                + &available("aa-missing", "1", "Depends: zz-absent")),
            "trixie",
            MIRROR,
        )?;
        let ordering = solver
            .solve("aa-cycle")
            .err()
            .expect("the cycle cannot be ordered");
        assert!(ordering.to_string().contains("no supported dpkg ordering:"));
        assert!(ordering.to_string().contains("Pre-Depends"));
        let conflict = solver
            .solve("aa-missing")
            .err()
            .expect("the dependency is absent");
        assert!(conflict.to_string().contains("dependency conflict:"));
        assert!(conflict.to_string().contains("zz-absent"));

        let mut selection = Selection::new(&solver.slots);
        let target = solver.install_target("aa-cycle")?;
        selection.choose(target.slot, target.versions[0], "test target");
        solver.attempts = MAX_ATTEMPTS;
        let outcome = solver.satisfy(&mut selection, 0)?;
        assert!(matches!(outcome, Outcome::Limited(ref reason) if reason.contains("bb-cycle")));
        Ok(())
    }

    #[test]
    fn upgrades_a_breaking_dependency_before_its_consumer() -> Result<()> {
        let mut solver = Solver::new("amd64", &installed("aa-library", ""))?;
        let index = available(
            "aa-app",
            "1",
            "Depends: aa-library\nBreaks: aa-library (<<2)",
        ) + &available("aa-library", "2", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.solve("aa-app")?;
        assert_eq!(
            names(&solver, &plan),
            [["aa-library:amd64=2", "aa-app:amd64=1"]]
        );
        Ok(())
    }

    #[test]
    fn full_upgrade_unpacks_the_broken_package_first_and_configures_the_pair_together() -> Result<()>
    {
        let status =
            installed("zz-client", "Depends: aa-common (= 1)") + &installed_all("aa-common", "");
        let index = available("zz-client", "2", "Depends: aa-common (= 2)")
            + &available_all("aa-common", "2", "Breaks: zz-client (<< 2)");
        let mut solver = Solver::new("amd64", &status)?;
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.full_upgrade(
            &RemovalPolicy::without_kernels(&HashSet::new(), &HashSet::new(), "amd64"),
            true,
        )?;
        assert!(plan.removals.is_empty());
        assert!(plan.kept_back.is_empty());
        assert_eq!(
            names(&solver, &plan),
            [["zz-client:amd64=2", "aa-common:all=2"]]
        );
        let unpacked: Vec<Vec<_>> = plan.stages[0]
            .unpack
            .iter()
            .map(|batch| {
                batch
                    .iter()
                    .map(|&id| solver.packages[id].label())
                    .collect()
            })
            .collect();
        assert_eq!(unpacked, [["zz-client:amd64=2"], ["aa-common:all=2"]]);
        Ok(())
    }

    #[test]
    fn refuses_a_cycle_in_unpack_order() -> Result<()> {
        let status = installed("aa-app", "") + &installed("bb-app", "");
        let index = available("aa-app", "2", "Breaks: bb-app (<< 2)")
            + &available("bb-app", "2", "Breaks: aa-app (<< 2)");
        let mut solver = Solver::new("amd64", &status)?;
        solver.add_index(&index, "trixie", MIRROR)?;
        let error = solver
            .upgrade(&["aa-app", "bb-app"])
            .err()
            .expect("cyclic unpack order");
        assert!(error.to_string().contains("no supported dpkg ordering"));
        Ok(())
    }

    #[test]
    fn refuses_to_upgrade_held_packages() -> Result<()> {
        let status = installed("aa-library", "").replace("Status: install", "Status: hold");
        let mut solver = Solver::new("amd64", &status)?;
        let index = available("aa-app", "1", "Depends: aa-library (>= 2)")
            + &available("aa-library", "2", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        assert!(
            solver
                .solve("aa-app")
                .err()
                .unwrap()
                .to_string()
                .contains("aa-library (>= 2)")
        );
        assert!(solver.solve("aa-library=2").is_err());
        Ok(())
    }

    #[test]
    fn co_upgrades_targets_and_backtracks_across_target_versions() -> Result<()> {
        let status =
            installed("aa-app", "Depends: aa-library (= 1)") + &installed("aa-library", "");
        let mut solver = Solver::new("amd64", &status)?;
        let index = available("aa-app", "2", "Depends: aa-library (= 2)")
            + &available("aa-library", "2", "")
            + &available("aa-library", "3", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        let plan = solver.upgrade(&["aa-app", "aa-library"])?;
        assert_eq!(
            names(&solver, &plan),
            [["aa-library:amd64=2", "aa-app:amd64=2"]]
        );
        assert_eq!(
            plan.targets
                .iter()
                .map(|&id| solver.packages[id].label())
                .collect::<Vec<_>>(),
            ["aa-app:amd64=2", "aa-library:amd64=2"]
        );
        assert!(solver.upgrade(&["aa-app", "aa-app:amd64"]).is_err());
        Ok(())
    }

    #[test]
    fn reports_a_held_target_and_held_dependency() -> Result<()> {
        let status = installed("aa-app", "Depends: aa-library (= 1)")
            + &installed("aa-library", "").replace("Status: install", "Status: hold");
        let mut solver = Solver::new("amd64", &status)?;
        let index = available("aa-app", "2", "Depends: aa-library (= 2)")
            + &available("aa-library", "2", "")
            + &available("aa-other", "2", "");
        solver.add_index(&index, "trixie", MIRROR)?;
        for targets in [vec!["aa-app", "aa-library"], vec!["aa-app"]] {
            let error = solver
                .upgrade(&targets)
                .err()
                .expect("held upgrade must be rejected");
            let reason = error.to_string();
            assert!(reason.contains("aa-library:amd64=1") && reason.contains("on hold"));
        }
        assert!(
            solver
                .upgrade(&["aa-other"])
                .err()
                .expect("requires an installed package")
                .to_string()
                .contains("not installed")
        );
        Ok(())
    }

    #[test]
    fn keeps_a_requested_package_if_the_repository_only_has_an_older_version() -> Result<()> {
        let status = installed("aa-live", "").replace("Version: 1", "Version: 2");
        let mut solver = Solver::new("amd64", &status)?;
        solver.add_index(&available("aa-live", "1", ""), "trixie", MIRROR)?;
        let plan = solver.upgrade(&["aa-live"])?;
        assert!(plan.stages.is_empty());
        assert_eq!(solver.packages[plan.targets[0]].label(), "aa-live:amd64=2");
        Ok(())
    }

    #[test]
    fn resolves_architecture_independent_packages_by_native_qualifier() -> Result<()> {
        let mut solver = Solver::new("amd64", "")?;
        solver.add_index(&available_all("aa-tools", "1", ""), "trixie", MIRROR)?;
        let plan = solver.solve("aa-tools:amd64")?;
        assert_eq!(names(&solver, &plan), [["aa-tools:all=1"]]);
        let plan = solver.solve("aa-tools")?;
        assert_eq!(names(&solver, &plan), [["aa-tools:all=1"]]);
        assert!(solver.solve("aa-tools:i386").is_err());
        Ok(())
    }

    #[test]
    fn upgrades_architecture_independent_packages_by_native_qualifier() -> Result<()> {
        let status = installed_all("aa-tools", "");
        let mut solver = Solver::new("amd64", &status)?;
        solver.add_index(&available_all("aa-tools", "2", ""), "trixie", MIRROR)?;
        let plan = solver.upgrade(&["aa-tools:amd64"])?;
        assert_eq!(names(&solver, &plan), [["aa-tools:all=2"]]);
        assert!(solver.upgrade(&["aa-tools:i386"]).is_err());
        Ok(())
    }
}
