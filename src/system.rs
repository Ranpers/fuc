use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::control::{Atom, arch_matches, field, records, split_package, virtual_provides};
use crate::marks::Marks;
use crate::removal_policy::{Intent, Kernels, Policy, protected};
use crate::{Result, capture, command};

pub use crate::removal_policy::is_automatic;

struct Package<'a> {
    name: &'a str,
    arch: &'a str,
    version: &'a str,
    multi: &'a str,
    protected: bool,
    protected_automatically: bool,
    held: bool,
}

impl Package<'_> {
    fn key(&self) -> String {
        format!("{}:{}", self.name, self.arch)
    }

    fn refusal(&self, policy: &Policy<'_>, intent: Intent) -> Option<&'static str> {
        policy.refusal(
            self.name,
            self.arch,
            self.held,
            match intent {
                Intent::Explicit => self.protected,
                Intent::Automatic => self.protected_automatically,
            },
            intent,
        )
    }
}

struct Group<'a> {
    parent: usize,
    field: &'static str,
    relation: &'a str,
    providers: BTreeSet<usize>,
}

impl Group<'_> {
    fn required(&self) -> bool {
        matches!(self.field, "Depends" | "Pre-Depends")
    }
}

struct Graph<'a> {
    native: &'a str,
    packages: Vec<Package<'a>>,
    groups: Vec<Group<'a>>,
    outgoing: Vec<Vec<usize>>,
    reverse: Vec<Vec<usize>>,
}

impl<'a> Graph<'a> {
    fn read(data: &'a str, native: &'a str) -> Result<Self> {
        let installed: Vec<_> = records(data)
            .filter(|record| {
                record
                    .get("Status")
                    .is_some_and(|status| status.split_whitespace().nth(2) == Some("installed"))
            })
            .collect();
        let mut packages = Vec::with_capacity(installed.len());
        let mut provides: HashMap<&str, Vec<(usize, Option<&str>)>> = HashMap::new();
        for record in &installed {
            let name = field(record, "Package")?;
            let version = field(record, "Version")?;
            let id = packages.len();
            packages.push(Package {
                name,
                arch: field(record, "Architecture")?,
                version,
                multi: record.get("Multi-Arch").copied().unwrap_or("no"),
                protected: protected(record, Intent::Explicit),
                protected_automatically: protected(record, Intent::Automatic),
                held: field(record, "Status")?.starts_with("hold "),
            });
            provides.entry(name).or_default().push((id, Some(version)));
            if let Some(relation) = record.get("Provides") {
                for item in virtual_provides(relation) {
                    let (name, version) = item?;
                    provides.entry(name).or_default().push((id, version));
                }
            }
        }
        let mut graph = Self {
            native,
            outgoing: vec![Vec::new(); packages.len()],
            reverse: vec![Vec::new(); packages.len()],
            packages,
            groups: Vec::new(),
        };
        for (parent, record) in installed.iter().enumerate() {
            for field in ["Pre-Depends", "Depends", "Recommends", "Suggests"] {
                let Some(relations) = record.get(field) else {
                    continue;
                };
                for relation in relations.split(',').map(str::trim) {
                    let mut providers = BTreeSet::new();
                    for alternative in relation.split('|') {
                        let atom = Atom::parse(alternative)?;
                        for &(id, version) in provides.get(atom.name).into_iter().flatten() {
                            let dependent = &graph.packages[parent];
                            let provider = &graph.packages[id];
                            let compatible = atom.accepts_architecture(
                                native,
                                dependent.arch,
                                provider.arch,
                                provider.multi,
                            );
                            if compatible && atom.accepts(version) {
                                providers.insert(id);
                            }
                        }
                    }
                    let id = graph.groups.len();
                    graph.outgoing[parent].push(id);
                    for &provider in &providers {
                        graph.reverse[provider].push(id);
                    }
                    graph.groups.push(Group {
                        parent,
                        field,
                        relation,
                        providers,
                    });
                }
            }
        }
        Ok(graph)
    }

    fn find(&self, text: &str) -> Result<usize> {
        let (name, arch) = split_package(text)?;
        let mut matches = self.packages.iter().enumerate().filter(|(_, package)| {
            package.name == name && arch_matches(self.native, arch, package.arch)
        });
        let (id, _) = matches
            .next()
            .ok_or_else(|| format!("{text} is not installed"))?;
        if matches.next().is_some() {
            return Err(format!(
                "{text} is installed for multiple architectures; specify name:arch"
            )
            .into());
        }
        Ok(id)
    }

    fn explain(&self, id: usize) -> Result<()> {
        let mut rows = BTreeSet::new();
        for &index in &self.reverse[id] {
            let group = &self.groups[index];
            if group.parent == id {
                continue;
            }
            let dependent = self.packages[group.parent].key();
            let alternatives: Vec<_> = group
                .providers
                .iter()
                .copied()
                .filter(|provider| *provider != id)
                .map(|provider| self.packages[provider].key())
                .collect();
            let detail = if alternatives.is_empty() {
                "only matching installed provider".to_owned()
            } else {
                format!("other installed providers: {}", alternatives.join(", "))
            };
            rows.insert(format!(
                "  {dependent} {} {} ({detail})",
                group.field, group.relation
            ));
        }
        for row in rows {
            outln!("{row}")?;
        }
        Ok(())
    }

    fn reachable(
        &self,
        policy: &Policy<'_>,
        excluded: &[bool],
        previously_reached: Option<&[bool]>,
    ) -> Vec<bool> {
        let mut reached = vec![false; self.packages.len()];
        let mut queue = VecDeque::new();
        for (id, package) in self.packages.iter().enumerate() {
            if !excluded[id]
                && (package.refusal(policy, Intent::Automatic).is_some()
                    || previously_reached.is_some_and(|before| !before[id]))
            {
                reached[id] = true;
                queue.push_back(id);
            }
        }
        while let Some(id) = queue.pop_front() {
            for &group in &self.outgoing[id] {
                // Suggestions do not keep a package installed; APT's autoremove
                // ignores them, while the removal report still lists the impact.
                if self.groups[group].field == "Suggests" {
                    continue;
                }
                for &provider in &self.groups[group].providers {
                    if !excluded[provider] && !reached[provider] {
                        reached[provider] = true;
                        queue.push_back(provider);
                    }
                }
            }
        }
        reached
    }

    fn labels(&self, selected: impl Iterator<Item = usize>) -> Vec<InstalledPackage> {
        let mut packages: Vec<_> = selected
            .map(|id| InstalledPackage::from(&self.packages[id]))
            .collect();
        packages.sort_by(|left, right| (&left.name, &left.arch).cmp(&(&right.name, &right.arch)));
        packages
    }

    fn unreachable(&self, policy: &Policy<'_>) -> Vec<String> {
        let reached = self.reachable(policy, &vec![false; self.packages.len()], None);
        self.labels(
            reached
                .into_iter()
                .enumerate()
                .filter_map(|(id, reached)| (!reached).then_some(id)),
        )
        .into_iter()
        .map(|package| package.key())
        .collect()
    }

    fn removal_impacts(&self, removed: &[bool]) -> Result<Vec<String>> {
        let mut effects = BTreeSet::new();
        for group in &self.groups {
            if removed[group.parent] || !group.providers.iter().any(|&id| removed[id]) {
                continue;
            }
            let parent = self.packages[group.parent].key();
            let relation = group
                .relation
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let mut remaining: Vec<_> = group
                .providers
                .iter()
                .copied()
                .filter(|&id| !removed[id])
                .map(|id| self.packages[id].key())
                .collect();
            remaining.sort();
            if remaining.is_empty() && group.required() {
                let mut lost: Vec<_> = group
                    .providers
                    .iter()
                    .map(|&id| self.packages[id].key())
                    .collect();
                lost.sort();
                return Err(format!(
                    "cannot remove {}: {parent} {} {relation} would have no installed provider",
                    lost.join(", "),
                    group.field
                )
                .into());
            }
            let provider = if remaining.is_empty() {
                "no remaining optional provider".to_owned()
            } else {
                format!("remaining installed providers: {}", remaining.join(", "))
            };
            effects.insert(format!("{parent} {} {relation} ({provider})", group.field));
        }
        Ok(effects.into_iter().collect())
    }

    fn removal_batch(&self, target: Option<usize>, removed: &[bool]) -> Vec<InstalledPackage> {
        let mut ids: Vec<_> = removed
            .iter()
            .enumerate()
            .filter_map(|(id, &remove)| remove.then_some(id))
            .collect();
        ids.sort_by_key(|&id| {
            (
                Some(id) != target,
                self.packages[id].name,
                self.packages[id].arch,
            )
        });
        let mut edges = vec![Vec::new(); self.packages.len()];
        let mut incoming = vec![0; self.packages.len()];
        for group in &self.groups {
            if !group.required()
                || !removed[group.parent]
                || group.providers.iter().any(|&id| !removed[id])
            {
                continue;
            }
            for &provider in &group.providers {
                if provider != group.parent {
                    edges[group.parent].push(provider);
                    incoming[provider] += 1;
                }
            }
        }
        let mut ready: VecDeque<_> = ids
            .iter()
            .copied()
            .filter(|&id| incoming[id] == 0)
            .collect();
        let mut batch = Vec::new();
        while let Some(id) = ready.pop_front() {
            batch.push(InstalledPackage::from(&self.packages[id]));
            for &provider in &edges[id] {
                incoming[provider] -= 1;
                if incoming[provider] == 0 {
                    ready.push_back(provider);
                }
            }
        }
        // Cycles are passed to dpkg as part of the same explicit removal batch.
        batch.extend(
            ids.into_iter()
                .filter(|&id| incoming[id] != 0)
                .map(|id| InstalledPackage::from(&self.packages[id])),
        );
        batch
    }

    fn removal(
        &self,
        targets: &[usize],
        policy: &Policy<'_>,
        cleanup: bool,
    ) -> Result<RemovalPlan> {
        let mut removed = vec![false; self.packages.len()];
        let before = self.reachable(policy, &removed, None);
        for &id in targets {
            let package = &self.packages[id];
            if let Some(reason) = package.refusal(policy, Intent::Explicit) {
                return Err(format!("cannot remove {} [{reason}]", package.key()).into());
            }
            removed[id] = true;
        }
        self.removal_impacts(&removed)?;
        // Keep pre-existing orphans and their providers when walking the post-removal graph.
        let after = self.reachable(policy, &removed, Some(&before));
        let newly_unreachable: Vec<_> = self
            .packages
            .iter()
            .enumerate()
            .filter_map(|(i, _)| (before[i] && !after[i] && !removed[i]).then_some(i))
            .collect();
        let candidates = self.labels(newly_unreachable.iter().copied());
        if cleanup {
            for candidate in newly_unreachable {
                removed[candidate] = true;
            }
        }
        let impacts = self.removal_impacts(&removed)?;
        let preferred = if targets.len() == 1 {
            targets.first().copied()
        } else {
            None
        };
        let batch = self.removal_batch(preferred, &removed);
        let targets = targets
            .iter()
            .map(|&id| InstalledPackage::from(&self.packages[id]))
            .collect();
        Ok(RemovalPlan {
            targets,
            batch,
            candidates,
            impacts,
            retained_kernels: policy.kernels.notes().collect(),
        })
    }

    /// Removes every automatically installed package that nothing retained
    /// depends on, including orphans that predate this command.
    fn autoremove(&self, policy: &Policy<'_>) -> Result<RemovalPlan> {
        let reached = self.reachable(policy, &vec![false; self.packages.len()], None);
        let removed: Vec<bool> = reached.iter().map(|reached| !reached).collect();
        let impacts = self.removal_impacts(&removed)?;
        let batch = self.removal_batch(None, &removed);
        Ok(RemovalPlan {
            targets: Vec::new(),
            batch,
            candidates: Vec::new(),
            impacts,
            retained_kernels: policy.kernels.notes().collect(),
        })
    }
}

#[derive(Clone)]
pub struct InstalledPackage {
    pub name: String,
    pub arch: String,
    pub version: String,
}

impl From<&Package<'_>> for InstalledPackage {
    fn from(package: &Package<'_>) -> Self {
        Self {
            name: package.name.to_owned(),
            arch: package.arch.to_owned(),
            version: package.version.to_owned(),
        }
    }
}

impl InstalledPackage {
    pub fn key(&self) -> String {
        format!("{}:{}", self.name, self.arch)
    }

    pub fn label(&self) -> String {
        format!("{}={}", self.key(), self.version)
    }
}

pub struct RemovalPlan {
    pub targets: Vec<InstalledPackage>,
    pub batch: Vec<InstalledPackage>,
    pub candidates: Vec<InstalledPackage>,
    pub impacts: Vec<String>,
    pub retained_kernels: Vec<String>,
}

fn is_auto(package: &Package<'_>, automatic: &HashSet<&str>, native: &str) -> bool {
    is_automatic(package.name, package.arch, automatic, native)
}

pub fn keep_policy(root: &Path) -> Result<String> {
    let mut policy = String::new();
    for path in ["etc/fuc/keep", "etc/debgraph/keep"] {
        match fs::read_to_string(root.join(path)) {
            Ok(text) => {
                policy.push_str(&text);
                policy.push('\n');
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(policy)
}

pub fn dpkg(root: &Path) -> std::process::Command {
    let mut dpkg = command("dpkg");
    if root != Path::new("/") {
        dpkg.arg("--root").arg(root);
    }
    dpkg
}

pub const STATUS_PATH: &str = "var/lib/dpkg/status";

pub fn automatic_marks(root: &Path) -> Result<String> {
    let status = fs::read_to_string(root.join(STATUS_PATH))?;
    let native = capture(dpkg(root).arg("--print-architecture"))?;
    Ok(Marks::read(root, native.trim(), &status)?.canonical(native.trim()))
}

pub struct Snapshot {
    pub status: String,
    pub native: String,
    pub policy: String,
    pub automatic: String,
    pub kernels: Kernels,
}

impl Snapshot {
    pub fn read(root: &Path) -> Result<Self> {
        let status = fs::read_to_string(root.join(STATUS_PATH))?;
        let native = capture(dpkg(root).arg("--print-architecture"))?
            .trim()
            .to_owned();
        let policy = keep_policy(root)?;
        let automatic = Marks::read(root, &native, &status)?.canonical(&native);
        let kernels = Kernels::read(root, &status, &native)?;
        Ok(Self {
            status,
            native,
            policy,
            automatic,
            kernels,
        })
    }

    fn keeps(&self) -> Result<HashSet<&str>> {
        keep_entries(&self.policy)
    }

    pub fn removal(&self, targets: &[&str], cleanup: bool, purge: bool) -> Result<RemovalPlan> {
        let graph = Graph::read(&self.status, &self.native)?;
        let policy = Policy {
            keep: &self.keeps()?,
            automatic: &self.automatic.split_whitespace().collect(),
            native: &self.native,
            kernels: &self.kernels,
        };
        let mut installed = Vec::new();
        let mut leftovers = Vec::new();
        let mut seen = HashSet::new();
        for target in targets {
            match graph.find(target) {
                Ok(id) => {
                    let package = &graph.packages[id];
                    if !seen.insert((package.name.to_owned(), package.arch.to_owned())) {
                        return Err(format!("duplicate remove target {target}").into());
                    }
                    installed.push(id);
                }
                Err(error) if purge => match self.leftover(target)? {
                    Some(leftover) => {
                        if self.is_kept(&leftover)? {
                            return Err(
                                format!("{} is listed in the keep policy", leftover.key()).into()
                            );
                        }
                        if !seen.insert((leftover.name.clone(), leftover.arch.clone())) {
                            return Err(format!("duplicate remove target {target}").into());
                        }
                        leftovers.push(leftover);
                    }
                    None => return Err(error),
                },
                Err(error) => return Err(error),
            }
        }
        let mut plan = graph.removal(&installed, &policy, cleanup)?;
        plan.targets.extend(leftovers.iter().cloned());
        plan.batch.extend(leftovers);
        Ok(plan)
    }

    pub fn autoremove(&self) -> Result<RemovalPlan> {
        let graph = Graph::read(&self.status, &self.native)?;
        graph.autoremove(&Policy {
            keep: &self.keeps()?,
            automatic: &self.automatic.split_whitespace().collect(),
            native: &self.native,
            kernels: &self.kernels,
        })
    }

    /// Finds a package left in the removed state, so its configuration files
    /// can still be purged after the package itself is gone.
    pub fn leftover(&self, target: &str) -> Result<Option<InstalledPackage>> {
        let (name, arch) = split_package(target)?;
        for record in records(&self.status) {
            let Some(package) = record.get("Package") else {
                continue;
            };
            if *package != name {
                continue;
            }
            let Some(architecture) = record.get("Architecture") else {
                continue;
            };
            if !arch_matches(&self.native, arch, architecture) {
                continue;
            }
            if record
                .get("Status")
                .and_then(|status| status.split_whitespace().nth(2))
                != Some("config-files")
            {
                continue;
            }
            let Some(version) = record.get("Version") else {
                continue;
            };
            return Ok(Some(InstalledPackage {
                name: (*package).to_owned(),
                arch: (*architecture).to_owned(),
                version: (*version).to_owned(),
            }));
        }
        Ok(None)
    }

    pub fn is_kept(&self, package: &InstalledPackage) -> Result<bool> {
        let keep = self.keeps()?;
        Ok(keep.contains(package.name.as_str()) || keep.contains(package.key().as_str()))
    }
}

pub fn keep_entries(policy: &str) -> Result<HashSet<&str>> {
    let keep: HashSet<_> = policy
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
        .collect();
    for package in &keep {
        split_package(package)?;
    }
    Ok(keep)
}

pub fn query(target: Option<&str>, root: &Path) -> Result<()> {
    let snapshot = Snapshot::read(root)?;
    let graph = Graph::read(&snapshot.status, &snapshot.native)?;
    let keep = snapshot.keeps()?;
    let automatic = snapshot.automatic.split_whitespace().collect();
    let policy = Policy {
        keep: &keep,
        automatic: &automatic,
        native: &snapshot.native,
        kernels: &snapshot.kernels,
    };
    let Some(target) = target else {
        for package in graph.unreachable(&policy) {
            outln!("{package}")?;
        }
        return Ok(());
    };
    let id = graph.find(target)?;
    let package = &graph.packages[id];
    outln!(
        "{} {} ({})",
        package.key(),
        package.version,
        if is_auto(package, &automatic, &snapshot.native) {
            "automatic"
        } else {
            "manual"
        }
    )?;
    if let Some(reason) = package.refusal(&policy, Intent::Automatic) {
        outln!("  Kept [{reason}]")?;
    }
    graph.explain(id)?;
    Ok(())
}

/// Lists packages dpkg still knows about, with their unfinished state and
/// installation marks.
pub fn list(prefix: Option<&str>, root: &Path) -> Result<()> {
    let snapshot = Snapshot::read(root)?;
    for line in listed(&snapshot, prefix)? {
        outln!("{line}")?;
    }
    Ok(())
}

fn listed(snapshot: &Snapshot, prefix: Option<&str>) -> Result<Vec<String>> {
    let automatic: HashSet<&str> = snapshot.automatic.split_whitespace().collect();
    let mut lines = Vec::new();
    for record in records(&snapshot.status) {
        let (Some(name), Some(arch), Some(status)) = (
            record.get("Package").copied(),
            record.get("Architecture").copied(),
            record.get("Status"),
        ) else {
            continue;
        };
        if prefix.is_some_and(|prefix| !name.starts_with(prefix)) {
            continue;
        }
        let mut words = status.split_whitespace();
        let Some(selection) = words.next() else {
            continue;
        };
        let Some(state) = words.nth(1) else {
            continue;
        };
        if state == "not-installed" {
            continue;
        }
        let mut label = format!("{name}:{arch}");
        if let Some(version) = record.get("Version").filter(|version| !version.is_empty()) {
            label.push('=');
            label.push_str(version);
        }
        let mut flags = Vec::new();
        if state != "installed" {
            flags.push(state);
        }
        if is_automatic(name, arch, &automatic, &snapshot.native) {
            flags.push("automatic");
        }
        if selection == "hold" {
            flags.push("hold");
        }
        if flags.is_empty() {
            lines.push(label);
        } else {
            lines.push(format!("{label} [{}]", flags.join(", ")));
        }
    }
    lines.sort();
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remove::{autoremove, remove};
    use crate::{plan_file::Action, run};

    fn record(name: &str, other: &str) -> String {
        format!(
            "Package: {name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2\n{other}\n\n"
        )
    }

    #[test]
    fn installed_alternative_can_replace_a_versioned_virtual_provider() -> Result<()> {
        let text = record("viewer", "Depends: virtual-api (>= 2) |\n helper")
            + &record("lib-older", "Provides: virtual-api (= 1)")
            + &record("lib-provider", "Provides: virtual-api (= 2)")
            + &record("helper", "Description: sample");
        let graph = Graph::read(&text, "amd64")?;
        assert_eq!(graph.groups[0].providers, BTreeSet::from([2, 3]));
        Ok(())
    }

    #[test]
    fn finds_architecture_independent_packages_by_native_qualifier() -> Result<()> {
        let text = record("aa-tools", "Description: sample")
            .replace("Architecture: amd64", "Architecture: all");
        let graph = Graph::read(&text, "amd64")?;
        assert_eq!(graph.find("aa-tools:amd64")?, 0);
        assert_eq!(graph.find("aa-tools")?, 0);
        assert!(graph.find("aa-tools:i386").is_err());
        Ok(())
    }

    #[test]
    fn disconnected_dependency_cycle_is_collectable() -> Result<()> {
        let text = record("desktop", "Depends: toolkit")
            + &record("toolkit", "Description: sample")
            + &record("lib-foo", "Depends: lib-bar")
            + &record("lib-bar", "Depends: lib-foo");
        let graph = Graph::read(&text, "amd64")?;
        let automatic = HashSet::from(["toolkit", "lib-foo", "lib-bar"]);
        assert_eq!(
            graph.unreachable(&Policy::without_kernels(
                &HashSet::new(),
                &automatic,
                "amd64"
            )),
            ["lib-bar:amd64", "lib-foo:amd64"]
        );
        assert!(
            graph
                .unreachable(&Policy::without_kernels(
                    &HashSet::from(["lib-foo"]),
                    &automatic,
                    "amd64"
                ))
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn lists_installed_packages_with_marks_and_prefix() -> Result<()> {
        let status = record("aa-app", "Description: app")
            + &record("aa-lib", "")
            + &record("aa-held", "").replace("Status: install", "Status: hold")
            + "Package: aa-gone\nStatus: deinstall ok config-files\nArchitecture: amd64\nVersion: 1\n\n";
        let snapshot = Snapshot {
            status,
            native: "amd64".to_owned(),
            policy: String::new(),
            automatic: "aa-lib".to_owned(),
            kernels: Kernels::default(),
        };
        assert_eq!(
            listed(&snapshot, None)?,
            [
                "aa-app:amd64=2",
                "aa-gone:amd64=1 [config-files]",
                "aa-held:amd64=2 [hold]",
                "aa-lib:amd64=2 [automatic]",
            ]
        );
        assert_eq!(
            listed(&snapshot, Some("aa-l"))?,
            ["aa-lib:amd64=2 [automatic]"]
        );
        Ok(())
    }

    #[test]
    fn cleanup_only_selects_new_orphans_and_keeps_old_orphan_dependencies() -> Result<()> {
        let text = record(
            "desktop",
            "Depends: lib-leaf, lib-shared, lib-keep, lib-manual",
        ) + &record("lib-leaf", "Depends: aa-deep")
            + &record("aa-deep", "Description: deep")
            + &record("lib-shared", "Description: shared")
            + &record("lib-old", "Depends: lib-shared")
            + &record("lib-keep", "Description: kept")
            + &record("lib-manual", "Description: explicit");
        let graph = Graph::read(&text, "amd64")?;
        let automatic = HashSet::from(["lib-leaf", "aa-deep", "lib-shared", "lib-old", "lib-keep"]);
        let keep = HashSet::from(["lib-keep"]);
        let desktop = graph.find("desktop")?;
        let preview = graph.removal(
            &[desktop],
            &Policy::without_kernels(&keep, &automatic, "amd64"),
            false,
        )?;
        assert_eq!(
            preview
                .batch
                .iter()
                .map(InstalledPackage::key)
                .collect::<Vec<_>>(),
            ["desktop:amd64"]
        );
        assert_eq!(
            preview
                .candidates
                .iter()
                .map(InstalledPackage::key)
                .collect::<Vec<_>>(),
            ["aa-deep:amd64", "lib-leaf:amd64"]
        );
        let cleanup = graph.removal(
            &[desktop],
            &Policy::without_kernels(&keep, &automatic, "amd64"),
            true,
        )?;
        assert_eq!(
            cleanup
                .batch
                .iter()
                .map(InstalledPackage::key)
                .collect::<Vec<_>>(),
            ["desktop:amd64", "lib-leaf:amd64", "aa-deep:amd64"]
        );
        Ok(())
    }

    #[test]
    fn autoremove_selects_every_unreachable_automatic_package() -> Result<()> {
        let text = record("desktop", "Depends: lib-leaf")
            + &record("lib-leaf", "Depends: aa-deep")
            + &record("aa-deep", "Description: deep")
            + &record("lib-old", "Depends: lib-shared")
            + &record("lib-shared", "Description: shared")
            + &record("lib-keep", "Description: kept");
        let graph = Graph::read(&text, "amd64")?;
        let automatic = HashSet::from(["lib-leaf", "aa-deep", "lib-old", "lib-shared", "lib-keep"]);
        let keep = HashSet::from(["lib-keep"]);
        let plan = graph.autoremove(&Policy::without_kernels(&keep, &automatic, "amd64"))?;
        assert!(plan.targets.is_empty());
        assert!(plan.candidates.is_empty());
        assert!(plan.impacts.is_empty());
        assert_eq!(
            plan.batch
                .iter()
                .map(InstalledPackage::key)
                .collect::<Vec<_>>(),
            ["lib-old:amd64", "lib-shared:amd64"]
        );
        Ok(())
    }

    #[test]
    fn kernel_protection_keeps_the_running_image_and_newest_complete_backup() -> Result<()> {
        let work = crate::Scratch::new(&std::env::temp_dir())?;
        fs::create_dir(work.path.join("boot"))?;
        let images = [
            "6.1.9-amd64",
            "6.1.10-amd64",
            "6.1.11-amd64",
            "6.1.12-amd64",
        ];
        let mut status = String::new();
        for release in images {
            let version = release.split_once('-').unwrap().0;
            status.push_str(
                &record(&format!("linux-image-{release}"), "")
                    .replace("Version: 2", &format!("Version: {version}")),
            );
            fs::write(work.path.join(format!("boot/vmlinuz-{release}")), b"image")?;
            if release != "6.1.12-amd64" {
                fs::write(
                    work.path.join(format!("boot/initrd.img-{release}")),
                    b"initrd",
                )?;
            }
        }
        let mut snapshot = Snapshot {
            kernels: Kernels::detect(&work.path, &status, "amd64", Some("6.1.9-amd64"))?,
            status,
            native: "amd64".into(),
            policy: String::new(),
            automatic: images
                .map(|release| format!("linux-image-{release}"))
                .join("\n"),
        };
        let plan = snapshot.autoremove()?;
        assert_eq!(
            plan.batch
                .iter()
                .map(InstalledPackage::key)
                .collect::<Vec<_>>(),
            ["linux-image-6.1.10-amd64:amd64"]
        );
        for reason in ["running kernel", "backup kernel", "boot files are complete"] {
            assert!(
                plan.retained_kernels
                    .iter()
                    .any(|note| note.contains(reason))
            );
        }
        let error = snapshot
            .removal(&["linux-image-6.1.11-amd64"], false, false)
            .err()
            .expect("backup is protected");
        assert!(error.to_string().contains("backup kernel"));
        let before = snapshot.kernels.binding("");
        snapshot.kernels =
            Kernels::detect(&work.path, &snapshot.status, "amd64", Some("wsl-kernel"))?;
        assert!(snapshot.autoremove()?.batch.is_empty());
        assert_ne!(before, snapshot.kernels.binding(""));
        Ok(())
    }

    #[test]
    fn removal_orders_several_targets_before_their_dependencies() -> Result<()> {
        let text = record("app", "Depends: lib")
            + &record("lib", "Description: library")
            + &record("other", "Description: other");
        let graph = Graph::read(&text, "amd64")?;
        let app = graph.find("app")?;
        let lib = graph.find("lib")?;
        let other = graph.find("other")?;
        let plan = graph.removal(
            &[app, other, lib],
            &Policy::without_kernels(&HashSet::new(), &HashSet::new(), "amd64"),
            false,
        )?;
        assert_eq!(plan.targets.len(), 3);
        let keys: Vec<_> = plan.batch.iter().map(InstalledPackage::key).collect();
        assert_eq!(keys.len(), 3);
        assert!(
            keys.iter().position(|key| key == "app:amd64")
                < keys.iter().position(|key| key == "lib:amd64")
        );
        assert!(keys.contains(&"other:amd64".to_owned()));
        Ok(())
    }

    #[test]
    fn autoremove_ignores_suggests_but_removal_reports_it() -> Result<()> {
        let text = record("desktop", "Suggests: helper, tool | other")
            + &record("helper", "Description: suggested")
            + &record("tool", "Description: suggested tool")
            + &record("other", "Description: suggested alternative");
        let graph = Graph::read(&text, "amd64")?;
        let automatic = HashSet::from(["helper", "tool", "other"]);
        assert_eq!(
            graph.unreachable(&Policy::without_kernels(
                &HashSet::new(),
                &automatic,
                "amd64"
            )),
            ["helper:amd64", "other:amd64", "tool:amd64"]
        );
        let helper = graph.find("helper")?;
        let plan = graph.removal(
            &[helper],
            &Policy::without_kernels(&HashSet::new(), &automatic, "amd64"),
            false,
        )?;
        assert!(
            plan.impacts
                .iter()
                .any(|impact| impact.contains("Suggests"))
        );

        let recommended =
            record("desktop", "Recommends: helper") + &record("helper", "Description: recommended");
        let graph = Graph::read(&recommended, "amd64")?;
        assert!(
            graph
                .unreachable(&Policy::without_kernels(
                    &HashSet::new(),
                    &HashSet::from(["helper"]),
                    "amd64"
                ))
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn removal_reports_the_surviving_alternative() -> Result<()> {
        let text = record("viewer", "Depends: lib-first | lib-second (>= 2)")
            + &record("lib-first", "Description: first")
            + &record("lib-second", "Description: second");
        let graph = Graph::read(&text, "amd64")?;
        let lib_first = graph.find("lib-first")?;
        let plan = graph.removal(
            &[lib_first],
            &Policy::without_kernels(&HashSet::new(), &HashSet::new(), "amd64"),
            true,
        )?;
        assert_eq!(plan.batch.len(), 1);
        assert!(plan.impacts[0].contains("remaining installed providers: lib-second:amd64"));
        let older = text.replace(
            "Package: lib-second\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2",
            "Package: lib-second\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1",
        );
        let graph = Graph::read(&older, "amd64")?;
        let lib_first = graph.find("lib-first")?;
        let error = graph
            .removal(
                &[lib_first],
                &Policy::without_kernels(&HashSet::new(), &HashSet::new(), "amd64"),
                false,
            )
            .err()
            .expect("versioned alternative is too old");
        assert!(error.to_string().contains("viewer:amd64 Depends"));
        Ok(())
    }

    #[test]
    #[ignore = "requires root to exercise dpkg against an isolated temporary root"]
    fn dpkg_transaction_keeps_the_dependent_package() -> Result<()> {
        crate::root_required()?;
        let work = crate::Scratch::new(&std::env::temp_dir())?;
        let root = work.path.join("root");
        let database = root.join("var/lib/dpkg");
        fs::create_dir_all(database.join("updates"))?;
        fs::write(database.join("status"), "")?;

        let build = |name: &str, extra: &str| -> Result<_> {
            let input = work.path.join(name);
            fs::create_dir_all(input.join("DEBIAN"))?;
            fs::write(
                input.join("DEBIAN/control"),
                format!(
                    "Package: {name}\nVersion: 1\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: Transaction fixture\n{extra}"
                ),
            )?;
            let archive = work.path.join(format!("{name}.deb"));
            run(command("dpkg-deb").arg("--build").arg(input).arg(&archive))?;
            Ok(archive)
        };
        let first = build("fuc-fixture-first", "")?;
        let second = build("fuc-fixture-second", "")?;
        let viewer = build(
            "fuc-fixture-viewer",
            "Depends: fuc-fixture-first | fuc-fixture-second\n",
        )?;
        run(dpkg(&root).arg("--install").arg(first).arg(viewer))?;
        assert!(remove(&["fuc-fixture-first"], false, false, Action::Preview, &root).is_err());

        run(dpkg(&root).arg("--install").arg(second))?;
        for path in ["etc/fuc", "etc/debgraph"] {
            fs::create_dir_all(root.join(path))?;
            let keep = root.join(path).join("keep");
            fs::write(&keep, "fuc-fixture-first # protection survives the rename")?;
            let error = remove(&["fuc-fixture-first"], false, false, Action::Preview, &root)
                .expect_err("protected package cannot be removed");
            assert!(error.to_string().contains("listed in the keep policy"));
            fs::remove_file(keep)?;
        }
        remove(&["fuc-fixture-first"], false, false, Action::Preview, &root)?;
        assert!(
            Graph::read(&fs::read_to_string(database.join("status"))?, "amd64")?
                .find("fuc-fixture-first")
                .is_ok()
        );

        remove(&["fuc-fixture-first"], false, false, Action::Apply, &root)?;
        let status = fs::read_to_string(database.join("status"))?;
        let graph = Graph::read(&status, "amd64")?;
        assert!(graph.find("fuc-fixture-first").is_err());
        assert!(graph.find("fuc-fixture-viewer").is_ok());
        assert!(graph.find("fuc-fixture-second").is_ok());
        Ok(())
    }

    #[test]
    #[ignore = "requires root to exercise dpkg against an isolated temporary root"]
    fn dpkg_autoremove_purges_orphans_and_leftover_configuration() -> Result<()> {
        crate::root_required()?;
        let work = crate::Scratch::new(&std::env::temp_dir())?;
        let root = work.path.join("root");
        let database = root.join("var/lib/dpkg");
        fs::create_dir_all(database.join("updates"))?;
        fs::write(database.join("status"), "")?;
        let native = capture(dpkg(&root).arg("--print-architecture"))?
            .trim()
            .to_owned();

        let build = |name: &str| -> Result<_> {
            let input = work.path.join(name);
            fs::create_dir_all(input.join("DEBIAN"))?;
            fs::create_dir_all(input.join("etc"))?;
            fs::write(
                input.join("DEBIAN/control"),
                format!(
                    "Package: {name}\nVersion: 1\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: Purge fixture\n"
                ),
            )?;
            fs::write(input.join("etc").join(format!("{name}.conf")), "sample\n")?;
            fs::write(
                input.join("DEBIAN/conffiles"),
                format!("/etc/{name}.conf\n"),
            )?;
            let archive = work.path.join(format!("{name}.deb"));
            run(command("dpkg-deb").arg("--build").arg(input).arg(&archive))?;
            Ok(archive)
        };

        let tool = build("fuc-fixture-tool")?;
        let library = build("fuc-fixture-library")?;
        run(dpkg(&root).arg("--install").arg(&tool).arg(&library))?;
        let status = fs::read_to_string(database.join("status"))?;
        let mut marks = Marks::read(&root, &native, &status)?;
        marks.set("fuc-fixture-library", "all", &native, true);
        marks.write(&root)?;

        let plan = Snapshot::read(&root)?.autoremove()?;
        assert_eq!(
            plan.batch
                .iter()
                .map(InstalledPackage::key)
                .collect::<Vec<_>>(),
            ["fuc-fixture-library:all"]
        );
        autoremove(true, Action::Apply, &root)?;
        let status = fs::read_to_string(database.join("status"))?;
        assert!(!status.contains("Package: fuc-fixture-library"));
        assert!(status.contains("Package: fuc-fixture-tool"));
        assert!(!root.join("etc/fuc-fixture-library.conf").exists());
        assert!(root.join("etc/fuc-fixture-tool.conf").exists());

        remove(&["fuc-fixture-tool"], false, false, Action::Apply, &root)?;
        assert!(
            Snapshot::read(&root)?
                .leftover("fuc-fixture-tool")?
                .is_some()
        );
        remove(&["fuc-fixture-tool"], false, true, Action::Apply, &root)?;
        let status = fs::read_to_string(database.join("status"))?;
        assert!(!status.contains("Package: fuc-fixture-tool"));
        assert!(!root.join("etc/fuc-fixture-tool.conf").exists());
        Ok(())
    }
}
