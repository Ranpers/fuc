use std::collections::HashMap;
use std::io::{self, Write};
use std::path::Path;

use crate::control::{Atom, Record, architecture, field, package_records, virtual_provides};
use crate::system::dpkg;
use crate::{Result, capture, command};

pub struct Package<'a> {
    record: Record<'a>,
    name: &'a str,
    arch: Option<&'a str>,
    version: Option<&'a str>,
    state: &'a str,
    selection: &'a str,
    reinstreq: bool,
}

impl<'a> Package<'a> {
    fn read(record: Record<'a>) -> Result<Option<Self>> {
        let name = field(&record, "Package")?;
        let status = field(&record, "Status")?;
        let mut words = status.split_whitespace();
        let (Some(selection), Some(flag), Some(state), None) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return Err(format!("invalid dpkg status for {name}: {status}").into());
        };
        let reinstreq = flag == "reinstreq";
        if !reinstreq && matches!(state, "not-installed" | "config-files") {
            return Ok(None);
        }
        let arch = record
            .get("Architecture")
            .copied()
            .filter(|arch| !arch.is_empty());
        let version = record
            .get("Version")
            .copied()
            .filter(|version| !version.is_empty());
        Ok(Some(Self {
            record,
            name,
            arch,
            version,
            state,
            selection,
            reinstreq,
        }))
    }

    pub fn label(&self) -> String {
        match (self.arch, self.version) {
            (Some(arch), Some(version)) => format!("{}:{arch}={version}", self.name),
            (Some(arch), None) => format!("{}:{arch}", self.name),
            (None, Some(version)) => format!("{}={version}", self.name),
            (None, None) => self.name.to_owned(),
        }
    }

    fn issues(&self) -> Vec<&'static str> {
        let mut issues = Vec::new();
        if self.reinstreq {
            issues.push("reinstallation required");
        }
        if self.arch.is_none() {
            issues.push("missing architecture");
        }
        if self.version.is_none() {
            issues.push("missing version");
        }
        issues
    }

    pub fn configured(&self) -> bool {
        // dpkg can use a configured package with its own triggers still pending.
        matches!(self.state, "installed" | "triggers-pending")
            && !self.reinstreq
            && self.arch.is_some()
            && self.version.is_some()
    }

    pub fn pending_configuration(&self) -> bool {
        matches!(self.state, "unpacked" | "half-configured")
            && self.selection == "install"
            && self.issues().is_empty()
    }

    pub fn key(&self) -> String {
        match self.arch {
            Some(arch) if arch != "all" => format!("{}:{arch}", self.name),
            _ => self.name.to_owned(),
        }
    }

    pub fn version(&self) -> Option<&str> {
        self.version
    }

    pub fn record(&self) -> &Record<'a> {
        &self.record
    }

    fn state_issue(&self) -> Option<String> {
        let mut issues = self.issues();
        if matches!(self.state, "unpacked" | "half-configured") && self.selection != "install" {
            issues.push(match self.selection {
                "hold" => "held",
                "deinstall" | "purge" => "selected for removal",
                _ => "not selected for installation",
            });
        }
        if self.state == "installed" && issues.is_empty() {
            return None;
        }
        issues.insert(0, self.state);
        Some(format!("{} [{}]", self.label(), issues.join(", ")))
    }
}

struct Provider<'a> {
    package: usize,
    version: Option<&'a str>,
    virtual_package: bool,
}

struct DependencyIssue {
    package: String,
    field: &'static str,
    relation: String,
    details: Vec<String>,
}

pub struct Requirement<'a> {
    pub field: &'static str,
    relation: &'a str,
    alternatives: Vec<(&'a str, Atom<'a>)>,
}

pub struct Database<'a> {
    native: &'a str,
    pub packages: Vec<Package<'a>>,
    pub requirements: Vec<Vec<Requirement<'a>>>,
    providers: HashMap<&'a str, Vec<Provider<'a>>>,
}

impl<'a> Database<'a> {
    pub fn read(data: &'a str, native: &'a str) -> Result<Self> {
        let mut packages = Vec::new();
        for record in package_records(data) {
            if let Some(package) = Package::read(record)? {
                packages.push(package);
            }
        }
        packages.sort_by_key(|package| (package.name, package.arch));

        let mut providers: HashMap<&str, Vec<Provider<'_>>> = HashMap::new();
        for (id, package) in packages.iter().enumerate() {
            providers.entry(package.name).or_default().push(Provider {
                package: id,
                version: package.version,
                virtual_package: false,
            });
            if let Some(relation) = package.record.get("Provides") {
                for item in virtual_provides(relation) {
                    let (name, version) = item.map_err(|error| {
                        format!("{} has invalid Provides: {error}", package.label())
                    })?;
                    providers.entry(name).or_default().push(Provider {
                        package: id,
                        version,
                        virtual_package: true,
                    });
                }
            }
        }

        let requirements = packages
            .iter()
            .map(|package| {
                let mut result = Vec::new();
                if package.arch.is_none()
                    || matches!(
                        package.state,
                        "not-installed" | "config-files" | "half-installed"
                    )
                {
                    return Ok(result);
                }
                for field in ["Pre-Depends", "Depends"] {
                    let Some(relations) = package.record.get(field) else {
                        continue;
                    };
                    for relation in relations.split(',') {
                        let alternatives = relation
                            .split('|')
                            .map(|alternative| {
                                Atom::parse(alternative)
                                    .map(|atom| (alternative, atom))
                                    .map_err(|error| {
                                        format!("{} has invalid {field}: {error}", package.label())
                                    })
                            })
                            .collect::<std::result::Result<Vec<_>, _>>()?;
                        result.push(Requirement {
                            field,
                            relation,
                            alternatives,
                        });
                    }
                }
                Ok(result)
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            native,
            packages,
            requirements,
            providers,
        })
    }

    pub fn matching_providers(&self, parent: usize, group: &Requirement<'_>) -> Vec<usize> {
        let parent_arch = self.packages[parent].arch.unwrap_or(self.native);
        let mut ids = Vec::new();
        for (_, atom) in &group.alternatives {
            for candidate in self.providers.get(atom.name).into_iter().flatten() {
                let provider = &self.packages[candidate.package];
                if accepts_architecture(atom, provider, parent_arch, self.native)
                    && atom.accepts(candidate.version)
                {
                    ids.push(candidate.package);
                }
            }
        }
        ids
    }

    pub fn configuration_breaks(&self) -> Result<Vec<Vec<String>>> {
        let mut blocked = vec![Vec::new(); self.packages.len()];
        for (parent, package) in self.packages.iter().enumerate() {
            if matches!(package.state, "not-installed" | "config-files") {
                continue;
            }
            let Some(relations) = package.record.get("Breaks") else {
                continue;
            };
            for relation in relations.split(',') {
                let atom = Atom::parse(relation)
                    .map_err(|error| format!("{} has invalid Breaks: {error}", package.label()))?;
                for candidate in self.providers.get(atom.name).into_iter().flatten() {
                    let target = &self.packages[candidate.package];
                    if candidate.package == parent
                        || !target.pending_configuration()
                        || !atom.accepts(candidate.version)
                        || (candidate.virtual_package && !atom.accepts(target.version))
                    {
                        continue;
                    }
                    if !matches!(atom.qualifier, None | Some("any"))
                        && !accepts_architecture(&atom, target, self.native, self.native)
                    {
                        continue;
                    }
                    blocked[candidate.package].push(format!(
                        "{} is blocked by {} (Breaks: {})",
                        target.label(),
                        package.label(),
                        one_line(relation)
                    ));
                }
            }
        }
        for reasons in &mut blocked {
            reasons.sort_unstable();
            reasons.dedup();
        }
        Ok(blocked)
    }

    fn unmet(
        &self,
        parent: usize,
        group: &Requirement<'_>,
        ready: impl Fn(usize) -> bool,
    ) -> Option<DependencyIssue> {
        let mut details = Vec::new();
        let parent_arch = self.packages[parent].arch.unwrap_or(self.native);
        for (alternative, atom) in &group.alternatives {
            let Some(candidates) = self.providers.get(atom.name) else {
                details.push(format!("{}: no package present", one_line(alternative)));
                continue;
            };
            for candidate in candidates {
                let provider = &self.packages[candidate.package];
                let why = candidate_problem(
                    atom,
                    candidate,
                    provider,
                    parent_arch,
                    self.native,
                    ready(candidate.package),
                )?;
                details.push(format!(
                    "{}: {} ({why})",
                    one_line(alternative),
                    provider.label()
                ));
            }
        }
        details.dedup();
        Some(DependencyIssue {
            package: self.packages[parent].label(),
            field: group.field,
            relation: one_line(group.relation),
            details,
        })
    }
}

#[derive(Default)]
pub struct Report {
    package_states: Vec<String>,
    dependencies: Vec<DependencyIssue>,
    configuration_blockers: Vec<String>,
}

impl Report {
    fn read(data: &str, native: &str) -> Result<Self> {
        let database = Database::read(data, native)?;
        Ok(Self::project(&database, |_| false))
    }

    pub fn project(database: &Database<'_>, configured_by_plan: impl Fn(usize) -> bool) -> Self {
        let mut report = Self::default();
        for (id, package) in database.packages.iter().enumerate() {
            if !configured_by_plan(id)
                && let Some(issue) = package.state_issue()
            {
                report.package_states.push(issue);
            }
            for group in &database.requirements[id] {
                if let Some(issue) = database.unmet(id, group, |id| {
                    configured_by_plan(id) || database.packages[id].configured()
                }) {
                    report.dependencies.push(issue);
                }
            }
        }
        report
    }

    pub fn healthy(&self) -> bool {
        self.package_states.is_empty()
            && self.dependencies.is_empty()
            && self.configuration_blockers.is_empty()
    }

    pub fn has_unmet_dependencies(&self) -> bool {
        !self.dependencies.is_empty()
    }

    pub fn with_configuration_blockers(mut self, blockers: impl Iterator<Item = String>) -> Self {
        self.configuration_blockers = blockers.collect();
        self
    }

    pub fn write(&self, output: &mut impl Write) -> Result<()> {
        if self.healthy() {
            writeln!(
                output,
                "No unfinished packages or unmet dependencies found."
            )?;
            return Ok(());
        }
        if !self.package_states.is_empty() {
            writeln!(output, "Unfinished package states:")?;
            for state in &self.package_states {
                writeln!(output, "  {state}")?;
            }
        }
        if !self.dependencies.is_empty() {
            writeln!(output, "Unmet dependencies:")?;
            for issue in &self.dependencies {
                issue.write(output)?;
            }
        }
        if !self.configuration_blockers.is_empty() {
            writeln!(output, "Configuration blockers:")?;
            for issue in &self.configuration_blockers {
                writeln!(output, "  {issue}")?;
            }
        }
        Ok(())
    }
}

impl DependencyIssue {
    fn write(&self, output: &mut impl Write) -> Result<()> {
        writeln!(
            output,
            "  {} {}: {}",
            self.package, self.field, self.relation
        )?;
        for detail in &self.details {
            writeln!(output, "    {detail}")?;
        }
        Ok(())
    }
}

fn accepts_architecture(
    atom: &Atom<'_>,
    provider: &Package<'_>,
    parent_arch: &str,
    native: &str,
) -> bool {
    let multi = provider.record.get("Multi-Arch").copied().unwrap_or("no");
    provider
        .arch
        .is_some_and(|arch| atom.accepts_architecture(native, parent_arch, arch, multi))
}

fn candidate_problem(
    atom: &Atom<'_>,
    candidate: &Provider<'_>,
    provider: &Package<'_>,
    parent_arch: &str,
    native: &str,
    ready: bool,
) -> Option<String> {
    let multi = provider.record.get("Multi-Arch").copied().unwrap_or("no");
    if provider.arch.is_some() && !accepts_architecture(atom, provider, parent_arch, native) {
        return Some(format!(
            "incompatible architecture or Multi-Arch setting ({multi})"
        ));
    }

    if let Some((op, version)) = atom.version
        && !atom.accepts(candidate.version)
    {
        let offered = match (candidate.virtual_package, candidate.version) {
            (true, Some(offered)) => format!("provides version {offered}"),
            (true, None) => "provides an unversioned virtual package".to_owned(),
            (false, Some(offered)) => format!("has version {offered}"),
            (false, None) => "package version is unknown".to_owned(),
        };
        return Some(format!("{offered}, requires {op} {version}"));
    }

    if ready {
        return None;
    }
    let issues = provider.issues();
    Some(if issues.is_empty() {
        provider.state.to_owned()
    } else {
        issues.join(", ")
    })
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn read_status(root: &Path) -> Result<(String, String)> {
    let native = capture(dpkg(root).arg("--print-architecture"))?;
    let native = native.trim();
    if !architecture(native) {
        return Err("invalid native Debian architecture".into());
    }

    let mut query = command("dpkg-query");
    if root != Path::new("/") {
        query.arg("--root").arg(root);
    }
    // dpkg-query reads the effective state, including pending dpkg journal updates.
    let data = capture(query.args(["--no-pager", "--status"]))?;
    Ok((data, native.to_owned()))
}

pub fn read(root: &Path) -> Result<Report> {
    let (data, native) = read_status(root)?;
    Report::read(&data, &native)
}

pub fn run(root: &Path) -> Result<()> {
    let report = read(root)?;
    report.write(&mut io::stdout().lock())?;
    if report.healthy() {
        Ok(())
    } else {
        Err(format!(
            "check found {} unfinished package state(s) and {} unmet dependency group(s)",
            report.package_states.len(),
            report.dependencies.len()
        )
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(name: &str, status: &str, arch: &str, version: &str, relations: &str) -> String {
        format!(
            "Package: {name}\nStatus: {status}\nArchitecture: {arch}\nVersion: {version}\nMaintainer: Fixture <test@example.invalid>\nDescription: Package check fixture\n{relations}\n\n"
        )
    }

    #[test]
    fn accepts_alternatives_and_configured_multiarch_providers() -> Result<()> {
        let data = package(
            "aa-client",
            "hold ok installed",
            "all",
            "2",
            "Pre-Depends: nonexistent | aa-capability (>= 2)\nDepends: aa-native:native, aa-any:any\nRecommends: missing",
        ) + &package(
            "aa-provider",
            "install ok installed",
            "arm64",
            "9",
            "Multi-Arch: foreign\nProvides: aa-capability (= 2)",
        ) + &package("aa-native", "install ok installed", "amd64", "1", "")
            + &package(
                "aa-any",
                "install ok installed",
                "arm64",
                "1",
                "Multi-Arch: allowed",
            )
            + "Package: aa-removed\nStatus: deinstall ok config-files\n\n";
        let report = Report::read(&data, "amd64")?;
        assert!(report.package_states.is_empty());
        assert!(report.dependencies.is_empty());
        Ok(())
    }

    #[test]
    fn explains_unsatisfied_groups_and_incomplete_package_states() -> Result<()> {
        let data = package(
            "aa-client",
            "install ok installed",
            "amd64",
            "2",
            "Pre-Depends: aa-absent | aa-capability (>= 3)\nDepends: aa-library (>= 2) |\n aa-foreign, aa-unpacked, aa-pending, aa-awaiting",
        ) + &package(
            "aa-provider",
            "install ok installed",
            "amd64",
            "4",
            "Provides: aa-capability",
        ) + &package("aa-library", "install ok installed", "amd64", "1", "")
            + &package("aa-foreign", "install ok installed", "arm64", "9", "")
            + &package(
                "aa-unpacked",
                "install ok unpacked",
                "all",
                "1",
                "Depends: aa-required",
            )
            + &package(
                "aa-pending",
                "install ok triggers-pending",
                "amd64",
                "1",
                "",
            )
            + &package(
                "aa-awaiting",
                "install ok triggers-awaited",
                "amd64",
                "1",
                "",
            )
            + &package(
                "aa-incomplete",
                "install reinstreq half-installed",
                "amd64",
                "1",
                "",
            );
        let report = Report::read(&data, "amd64")?;
        assert_eq!(
            report.package_states,
            [
                "aa-awaiting:amd64=1 [triggers-awaited]",
                "aa-incomplete:amd64=1 [half-installed, reinstallation required]",
                "aa-pending:amd64=1 [triggers-pending]",
                "aa-unpacked:all=1 [unpacked]",
            ]
        );
        assert_eq!(report.dependencies.len(), 5);
        assert_eq!(report.dependencies[0].field, "Pre-Depends");
        assert_eq!(
            report.dependencies[1].relation,
            "aa-library (>= 2) | aa-foreign"
        );
        let mut output = Vec::new();
        report.write(&mut output)?;
        let output = String::from_utf8(output)?;
        for detail in [
            "aa-absent: no package present",
            "aa-provider:amd64=4 (provides an unversioned virtual package, requires >= 3)",
            "aa-library:amd64=1 (has version 1, requires >= 2)",
            "aa-foreign:arm64=9 (incompatible architecture",
            "aa-unpacked:all=1 (unpacked)",
            "aa-awaiting:amd64=1 (triggers-awaited)",
            "aa-unpacked:all=1 Depends: aa-required",
        ] {
            assert!(output.contains(detail), "{detail} missing from {output}");
        }
        Ok(())
    }

    #[test]
    fn reads_pending_dpkg_updates_without_changing_the_database() -> Result<()> {
        let scratch = crate::Scratch::new(&std::env::temp_dir())?;
        let status = scratch.path.join(crate::system::STATUS_PATH);
        let updates = status.with_file_name("updates");
        std::fs::create_dir_all(&updates)?;
        let stable = package("aa-pending", "install ok installed", "all", "1", "");
        let pending = package("aa-pending", "install ok half-configured", "all", "2", "");
        let update = updates.join("0000");
        std::fs::write(&status, &stable)?;
        std::fs::write(&update, &pending)?;

        let report = read(&scratch.path)?;
        assert_eq!(
            report.package_states,
            ["aa-pending:all=2 [half-configured]"]
        );
        assert!(report.dependencies.is_empty());
        assert_eq!(std::fs::read_to_string(&status)?, stable);
        assert_eq!(std::fs::read_to_string(&update)?, pending);
        Ok(())
    }
}
