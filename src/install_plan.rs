use std::fmt::Write as _;
use std::path::Path;

use crate::Result;
use crate::control::{architecture, split_package, version_cmp};
use crate::plan_file::{Operation, PlanFile, check_size, digest, header};
use crate::solver::{Plan, Solver};

pub enum Request<'a> {
    Install {
        packages: Vec<&'a str>,
        recommends: bool,
        reinstall: bool,
        phased: crate::phased::Policy,
    },
    Local {
        path: &'a str,
        recommends: bool,
        phased: crate::phased::Policy,
    },
    Upgrade {
        packages: Vec<&'a str>,
        recommends: bool,
        phased: crate::phased::Policy,
    },
    FullUpgrade {
        allow_remove: bool,
        recommends: bool,
        phased: crate::phased::Policy,
    },
}

impl Request<'_> {
    pub fn operation(&self) -> Operation {
        match self {
            Self::Install { .. } => Operation::Install,
            Self::Local { .. } => Operation::LocalInstall,
            Self::Upgrade { .. } => Operation::Upgrade,
            Self::FullUpgrade { .. } => Operation::FullUpgrade,
        }
    }

    pub fn recommends(&self) -> bool {
        match self {
            Self::Install { recommends, .. }
            | Self::Local { recommends, .. }
            | Self::Upgrade { recommends, .. }
            | Self::FullUpgrade { recommends, .. } => *recommends,
        }
    }

    pub fn reinstall(&self) -> bool {
        match self {
            Self::Install { reinstall, .. } => *reinstall,
            _ => false,
        }
    }

    pub fn phased(&self) -> crate::phased::Policy {
        match self {
            Self::Install { phased, .. }
            | Self::Local { phased, .. }
            | Self::Upgrade { phased, .. }
            | Self::FullUpgrade { phased, .. } => *phased,
        }
    }

    pub fn check(&self) -> Result<()> {
        match self {
            Self::Install { packages, .. } => {
                if packages.is_empty() {
                    return Err("install requires one or more package names".into());
                }
                for package in packages {
                    check_install_request(package)?;
                }
                Ok(())
            }
            Self::Local { path, .. } => {
                if !Path::new(path).is_absolute() || path.chars().any(char::is_control) {
                    return Err(
                        "local plan requires an absolute .deb path without control characters"
                            .into(),
                    );
                }
                Ok(())
            }
            Self::Upgrade { packages, .. } => {
                if packages.is_empty() {
                    return Err("upgrade requires one or more installed package names".into());
                }
                for name in packages {
                    split_package(name)?;
                }
                Ok(())
            }
            Self::FullUpgrade { .. } => Ok(()),
        }
    }
}

pub struct Binding {
    pub native: String,
    pub status_sha256: String,
    pub indexes_sha256: String,
    pub automatic_sha256: Option<String>,
    pub local_sha256: Option<String>,
    pub configuration_sha256: Option<String>,
}

impl Binding {
    pub fn check(&self, current: &Self, operation: Operation) -> Result<()> {
        let name = operation.name();
        for (label, expected, observed) in [
            ("native architecture", &self.native, &current.native),
            (
                "dpkg package state",
                &self.status_sha256,
                &current.status_sha256,
            ),
            (
                "repository indexes",
                &self.indexes_sha256,
                &current.indexes_sha256,
            ),
        ] {
            if expected != observed {
                return Err(format!("stale {name} plan: {label} changed; save a new plan").into());
            }
        }
        if self.automatic_sha256 != current.automatic_sha256 {
            return Err(
                format!("stale {name} plan: install marks changed; save a new plan").into(),
            );
        }
        if self.configuration_sha256 != current.configuration_sha256 {
            return Err(format!(
                "stale {name} plan: repository, pin or keep configuration changed; save a new plan"
            )
            .into());
        }
        if self.local_sha256 != current.local_sha256 {
            return Err("local archive changed; save a new plan".into());
        }
        Ok(())
    }
}

pub struct SavedPlan<'a> {
    pub request: Request<'a>,
    pub binding: Binding,
    document: &'a PlanFile,
}

pub fn check_install_request(request: &str) -> Result<()> {
    let (package, version) = request
        .split_once('=')
        .map_or((request, None), |(package, version)| {
            (package, Some(version))
        });
    if request.len() > 512
        || version.is_some_and(|version| {
            version.is_empty()
                || !version
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".+~:-".contains(&byte))
        })
    {
        return Err("invalid package version in install plan request".into());
    }
    split_package(package)?;
    Ok(())
}

fn recommends<'a>(lines: &mut impl Iterator<Item = &'a str>) -> Result<bool> {
    choice(lines, "recommends")
}

fn phased_choice<'a>(lines: &mut impl Iterator<Item = &'a str>) -> Result<crate::phased::Policy> {
    crate::phased::Policy::parse(header(lines, "phased")?)
        .ok_or_else(|| "invalid phased choice in plan".into())
}

fn choice<'a>(lines: &mut impl Iterator<Item = &'a str>, key: &str) -> Result<bool> {
    match header(lines, key)? {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(format!("invalid {key} choice in plan").into()),
    }
}

impl<'a> SavedPlan<'a> {
    pub fn parse(document: &'a PlanFile) -> Result<Self> {
        let mut lines = document.fields();
        let request = match document.operation {
            Operation::Install => Request::Install {
                packages: header(&mut lines, "requests")?.split('\t').collect(),
                recommends: recommends(&mut lines)?,
                reinstall: choice(&mut lines, "reinstall")?,
                phased: phased_choice(&mut lines)?,
            },
            Operation::LocalInstall => Request::Local {
                path: header(&mut lines, "path")?,
                recommends: recommends(&mut lines)?,
                phased: phased_choice(&mut lines)?,
            },
            Operation::Upgrade => Request::Upgrade {
                packages: header(&mut lines, "requests")?.split('\t').collect(),
                recommends: recommends(&mut lines)?,
                phased: phased_choice(&mut lines)?,
            },
            Operation::FullUpgrade => Request::FullUpgrade {
                allow_remove: match header(&mut lines, "mode")? {
                    "allow-remove" => true,
                    "no-remove" => false,
                    _ => return Err("invalid full-upgrade removal mode".into()),
                },
                recommends: recommends(&mut lines)?,
                phased: phased_choice(&mut lines)?,
            },
            Operation::Remove
            | Operation::Purge
            | Operation::Autoremove
            | Operation::AutoremovePurge
            | Operation::Repair => {
                return Err("expected an install or upgrade plan".into());
            }
        };
        request.check()?;
        let native = header(&mut lines, "architecture")?.to_owned();
        if !architecture(&native) {
            return Err("invalid architecture in install plan".into());
        }
        let status_sha256 = digest(header(&mut lines, "status-sha256")?)?;
        let index = header(&mut lines, "indexes-sha256")?;
        let indexes_sha256 = if document.operation == Operation::LocalInstall && index == "-" {
            "-".to_owned()
        } else {
            digest(index)?
        };
        let automatic_sha256 = if matches!(
            document.operation,
            Operation::Upgrade | Operation::FullUpgrade
        ) {
            Some(digest(header(&mut lines, "automatic-sha256")?)?)
        } else {
            None
        };
        let local_sha256 = if document.operation == Operation::LocalInstall {
            Some(digest(header(&mut lines, "local-sha256")?)?)
        } else {
            None
        };
        let configuration_sha256 = lines
            .next()
            .and_then(|line| line.strip_prefix("configuration-sha256\t"))
            .map(digest)
            .transpose()?;
        let binding = Binding {
            native,
            status_sha256,
            indexes_sha256,
            automatic_sha256,
            local_sha256,
            configuration_sha256,
        };
        Ok(Self {
            request,
            binding,
            document,
        })
    }

    pub fn verify_document(&self, expected: &str) -> Result<()> {
        self.document.check(expected)
    }
}

pub fn render(
    request: &Request<'_>,
    binding: &Binding,
    solver: &Solver,
    plan: &Plan,
) -> Result<String> {
    let mut document = request.operation().format().to_owned();
    match request {
        Request::Install { packages, .. } => {
            writeln!(&mut document, "\nrequests\t{}", packages.join("\t"))?
        }
        Request::Local { path, .. } => writeln!(&mut document, "\npath\t{path}")?,
        Request::Upgrade { packages, .. } => {
            writeln!(&mut document, "\nrequests\t{}", packages.join("\t"))?
        }
        Request::FullUpgrade { allow_remove, .. } => {
            let mode = if *allow_remove {
                "allow-remove"
            } else {
                "no-remove"
            };
            writeln!(&mut document, "\nmode\t{mode}")?;
        }
    }
    writeln!(
        &mut document,
        "recommends\t{}",
        if request.recommends() { "yes" } else { "no" }
    )?;
    if matches!(request, Request::Install { .. }) {
        writeln!(
            &mut document,
            "reinstall\t{}",
            if request.reinstall() { "yes" } else { "no" }
        )?;
    }
    writeln!(&mut document, "phased\t{}", request.phased().as_str())?;
    writeln!(
        &mut document,
        "architecture\t{}\nstatus-sha256\t{}\nindexes-sha256\t{}",
        binding.native, binding.status_sha256, binding.indexes_sha256
    )?;
    if let Some(automatic) = &binding.automatic_sha256 {
        writeln!(&mut document, "automatic-sha256\t{automatic}")?;
    }
    if let Some(local) = &binding.local_sha256 {
        writeln!(&mut document, "local-sha256\t{local}")?;
    }
    if let Some(configuration) = &binding.configuration_sha256 {
        writeln!(&mut document, "configuration-sha256\t{configuration}")?;
    }
    for &target in &plan.targets {
        writeln!(&mut document, "target\t{}", solver.packages[target].label())?;
    }
    for &id in &plan.kept_back {
        writeln!(
            &mut document,
            "kept-back\t{}\t{}",
            solver.packages[id].label(),
            plan.kept_back_reasons
                .get(&id)
                .map_or("held or no compatible plan", String::as_str)
        )?;
    }
    if !plan.removals.is_empty() {
        writeln!(&mut document, "remove-after-stage\t{}", plan.remove_after)?;
    }
    for kernel in &plan.retained_kernels {
        writeln!(&mut document, "keep-kernel\t{kernel}")?;
    }
    for &id in &plan.removals {
        writeln!(&mut document, "remove\t{}", solver.packages[id].label())?;
    }
    for (step, stage) in plan.stages.iter().enumerate() {
        writeln!(&mut document, "stage\t{}", step + 1)?;
        for (batch_index, batch) in stage.unpack.iter().enumerate() {
            if stage.unpack.len() > 1 {
                writeln!(&mut document, "unpack\t{}", batch_index + 1)?;
            }
            for &id in batch {
                let package = &solver.packages[id];
                let archive = package
                    .archive
                    .as_ref()
                    .ok_or("planned package lacks a download archive")?;
                writeln!(
                    &mut document,
                    "{}\t{}\t{}\t{}\t{}",
                    solver.installed_version(id).map_or_else(
                        || "install".to_owned(),
                        |version| match version_cmp(&package.version, version) {
                            std::cmp::Ordering::Equal => format!("reinstall={version}"),
                            std::cmp::Ordering::Greater => format!("upgrade-from={version}"),
                            std::cmp::Ordering::Less => format!("downgrade-from={version}"),
                        }
                    ),
                    package.label(),
                    archive.sha256(),
                    archive.url(),
                    plan.reasons[&id]
                )?;
            }
        }
    }
    check_size(&document)?;
    Ok(document)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Scratch, plan_file::save};

    #[test]
    fn saved_plan_is_exclusive_and_checked_byte_for_byte() -> Result<()> {
        let dir = Scratch::new(&std::env::temp_dir())?;
        let path = dir.path.join("install.plan");
        let format = Operation::Install.format();
        let document = format!(
            "{format}\nrequests\tjq\nrecommends\tyes\nreinstall\tno\nphased\tauto\narchitecture\tamd64\nstatus-sha256\t{}\nindexes-sha256\t{}\ntarget\tjq:amd64=1\n",
            "a".repeat(64),
            "b".repeat(64)
        );
        save(&path, &document)?;
        assert!(save(&path, "replacement").is_err());
        let file = PlanFile::read(&path)?;
        let saved = SavedPlan::parse(&file)?;
        assert!(
            matches!(&saved.request, Request::Install { packages, .. } if packages.as_slice() == ["jq"])
        );
        assert!(
            saved
                .verify_document(&document.replace("jq:amd64=1", "jq:amd64=2"))
                .is_err()
        );
        saved.verify_document(&document)?;
        Ok(())
    }
}
