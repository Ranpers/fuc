use std::collections::HashMap;
use std::io::{self, Write};
use std::path::Path;

use crate::control::{Atom, Record, architecture, field, package_records, virtual_provides};
use crate::system::dpkg;
use crate::{Result, capture, command};

struct Package<'a> {
    record: Record<'a>,
    name: &'a str,
    arch: Option<&'a str>,
    version: Option<&'a str>,
    state: &'a str,
    reinstreq: bool,
}

impl<'a> Package<'a> {
    fn read(record: Record<'a>) -> Result<Option<Self>> {
        let name = field(&record, "Package")?;
        let status = field(&record, "Status")?;
        let mut words = status.split_whitespace();
        let (Some(_selection), Some(flag), Some(state), None) =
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
            reinstreq,
        }))
    }

    fn label(&self) -> String {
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

    fn configured(&self) -> bool {
        // dpkg can use a configured package with its own triggers still pending.
        matches!(self.state, "installed" | "triggers-pending")
            && !self.reinstreq
            && self.arch.is_some()
            && self.version.is_some()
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

#[derive(Default)]
struct Report {
    package_states: Vec<String>,
    dependencies: Vec<DependencyIssue>,
}

impl Report {
    fn read(data: &str, native: &str) -> Result<Self> {
        let mut packages = Vec::new();
        for record in package_records(data) {
            if let Some(package) = Package::read(record)? {
                packages.push(package);
            }
        }
        packages.sort_by_key(|package| (package.name, package.arch));

        let mut report = Self::default();
        let mut providers: HashMap<&str, Vec<Provider<'_>>> = HashMap::new();
        for (id, package) in packages.iter().enumerate() {
            let issues = package.issues();
            if package.state != "installed" || !issues.is_empty() {
                let details = if issues.is_empty() {
                    package.state.to_owned()
                } else {
                    format!("{}, {}", package.state, issues.join(", "))
                };
                report
                    .package_states
                    .push(format!("{} [{details}]", package.label()));
            }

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

        for package in &packages {
            let Some(parent_arch) = package.arch else {
                continue;
            };
            if matches!(
                package.state,
                "not-installed" | "config-files" | "half-installed"
            ) {
                continue;
            }
            for field in ["Pre-Depends", "Depends"] {
                let Some(relations) = package.record.get(field) else {
                    continue;
                };
                for relation in relations.split(',') {
                    let details = unmet(relation, parent_arch, native, &packages, &providers)
                        .map_err(|error| {
                            format!("{} has invalid {field}: {error}", package.label())
                        })?;
                    if let Some(details) = details {
                        report.dependencies.push(DependencyIssue {
                            package: package.label(),
                            field,
                            relation: one_line(relation),
                            details,
                        });
                    }
                }
            }
        }
        Ok(report)
    }

    fn write(&self, output: &mut impl Write) -> Result<()> {
        if self.package_states.is_empty() && self.dependencies.is_empty() {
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
                writeln!(
                    output,
                    "  {} {}: {}",
                    issue.package, issue.field, issue.relation
                )?;
                for detail in &issue.details {
                    writeln!(output, "    {detail}")?;
                }
            }
        }
        Ok(())
    }
}

fn unmet(
    relation: &str,
    parent_arch: &str,
    native: &str,
    packages: &[Package<'_>],
    providers: &HashMap<&str, Vec<Provider<'_>>>,
) -> Result<Option<Vec<String>>> {
    let mut details = Vec::new();
    for alternative in relation.split('|') {
        let atom = Atom::parse(alternative)?;
        let Some(candidates) = providers.get(atom.name) else {
            details.push(format!("{}: no package present", one_line(alternative)));
            continue;
        };
        for candidate in candidates {
            let provider = &packages[candidate.package];
            let why = if let Some(reason) =
                candidate_problem(&atom, candidate, provider, parent_arch, native)
            {
                reason
            } else {
                return Ok(None);
            };
            details.push(format!(
                "{}: {} ({why})",
                one_line(alternative),
                provider.label()
            ));
        }
    }
    details.dedup();
    Ok(Some(details))
}

fn candidate_problem(
    atom: &Atom<'_>,
    candidate: &Provider<'_>,
    provider: &Package<'_>,
    parent_arch: &str,
    native: &str,
) -> Option<String> {
    let multi = provider.record.get("Multi-Arch").copied().unwrap_or("no");
    if let Some(arch) = provider.arch
        && !atom.accepts_architecture(native, parent_arch, arch, multi)
    {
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

    if provider.configured() {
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

fn read(root: &Path) -> Result<Report> {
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
    Report::read(&data, native)
}

pub fn run(root: &Path) -> Result<()> {
    let report = read(root)?;
    report.write(&mut io::stdout().lock())?;
    if report.package_states.is_empty() && report.dependencies.is_empty() {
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
