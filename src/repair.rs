use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::path::Path;

use crate::check::{self, Database, Report};
use crate::plan_file::{self, Action, Journal, Operation, PlanFile};
use crate::system::dpkg;
use crate::transaction::FrontendLock;
use crate::{Result, capture, run as run_command, sha256_bytes};

struct RequiredProviders {
    pre: bool,
    packages: Vec<usize>,
}

fn configuration_order(database: &Database<'_>, blockers: &[Vec<String>]) -> Vec<Vec<usize>> {
    let mut ready: Vec<_> = database
        .packages
        .iter()
        .map(|package| package.configured())
        .collect();
    let mut pending: Vec<_> = database
        .packages
        .iter()
        .zip(blockers)
        .map(|(package, blocked)| package.pending_configuration() && blocked.is_empty())
        .collect();
    let requirements: Vec<Vec<_>> = database
        .requirements
        .iter()
        .enumerate()
        .map(|(id, groups)| {
            if pending[id] {
                groups
                    .iter()
                    .map(|group| RequiredProviders {
                        pre: group.field == "Pre-Depends",
                        packages: database.matching_providers(id, group),
                    })
                    .collect()
            } else {
                Vec::new()
            }
        })
        .collect();

    let mut batches = Vec::new();
    loop {
        // A pre-dependency needs a configured provider from before this batch.
        let mut batch: Vec<_> = pending
            .iter()
            .enumerate()
            .map(|(id, &candidate)| {
                candidate
                    && requirements[id]
                        .iter()
                        .filter(|dependency| dependency.pre)
                        .all(|dependency| {
                            dependency.packages.iter().any(|&provider| ready[provider])
                        })
            })
            .collect();

        // dpkg can configure ordinary Depends cycles within a batch. Remove packages
        // that have no remaining provider before handing the batch to dpkg.
        loop {
            let mut changed = false;
            for (id, requirements) in requirements.iter().enumerate() {
                if batch[id]
                    && requirements
                        .iter()
                        .filter(|dependency| !dependency.pre)
                        .any(|dependency| {
                            !dependency
                                .packages
                                .iter()
                                .any(|&provider| ready[provider] || batch[provider])
                        })
                {
                    batch[id] = false;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        let selected: Vec<_> = batch
            .iter()
            .enumerate()
            .filter_map(|(id, &selected)| selected.then_some(id))
            .collect();
        if selected.is_empty() {
            return batches;
        }
        for &id in &selected {
            ready[id] = true;
            pending[id] = false;
        }
        batches.push(selected);
    }
}

struct Target {
    key: String,
    label: String,
}

struct RepairPlan {
    batches: Vec<Vec<Target>>,
    unresolved: Report,
    versions: BTreeMap<String, String>,
    document: String,
}

impl RepairPlan {
    fn read(root: &Path, saved: Option<&PlanFile>) -> Result<Self> {
        let (status, native) = check::read_status(root)?;
        Self::prepare(&status, &native, saved)
    }

    fn prepare(status: &str, native: &str, saved: Option<&PlanFile>) -> Result<Self> {
        let mut records: Vec<_> = status
            .split("\n\n")
            .map(str::trim)
            .filter(|record| !record.is_empty())
            .collect();
        records.sort_unstable();
        let digest = sha256_bytes(records.join("\n\n").as_bytes())?;
        if let Some(saved) = saved {
            let mut fields = saved.fields();
            if plan_file::header(&mut fields, "architecture")? != native
                || plan_file::digest(plan_file::header(&mut fields, "status-sha256")?)? != digest
            {
                return Err(
                    "stale repair plan: architecture or dpkg state changed; save a new plan".into(),
                );
            }
        }

        let database = Database::read(status, native)?;
        let blockers = database.configuration_breaks()?;
        let order = configuration_order(&database, &blockers);
        let mut scheduled = vec![false; database.packages.len()];
        let mut document = String::new();
        writeln!(document, "{}", Operation::Repair.format())?;
        writeln!(document, "architecture\t{native}\nstatus-sha256\t{digest}")?;
        let mut batches = Vec::new();
        for (step, ids) in order.iter().enumerate() {
            writeln!(document, "batch\t{}", step + 1)?;
            let mut targets = Vec::new();
            for &id in ids {
                let package = &database.packages[id];
                let key = package.key();
                let label = package.label();
                writeln!(document, "configure\t{key}\t{label}")?;
                scheduled[id] = true;
                targets.push(Target { key, label });
            }
            batches.push(targets);
        }

        let unresolved = Report::project(&database, |id| scheduled[id])
            .with_configuration_blockers(blockers.into_iter().flatten());
        if !unresolved.healthy() {
            let mut details = Vec::new();
            unresolved.write(&mut details)?;
            writeln!(document, "unresolved")?;
            document.push_str(&String::from_utf8(details)?);
        }
        plan_file::check_size(&document)?;
        if let Some(saved) = saved {
            saved.check(&document)?;
        }

        Ok(Self {
            batches,
            unresolved,
            versions: versions(&database),
            document,
        })
    }

    fn print(&self) -> Result<()> {
        for (step, batch) in self.batches.iter().enumerate() {
            println!("Configuration batch {}", step + 1);
            for package in batch {
                println!("  Configure {}", package.label);
            }
        }
        if self.batches.is_empty() || !self.unresolved.healthy() {
            if !self.batches.is_empty() {
                println!("Issues expected to remain after repair");
            }
            self.unresolved.write(&mut io::stdout().lock())?;
        }
        Ok(())
    }

    fn execute(&self, root: &Path) -> Result<()> {
        if self.batches.is_empty() {
            return if self.unresolved.healthy() {
                Ok(())
            } else {
                Err(
                    "no pending packages can be configured with the current local package state"
                        .into(),
                )
            };
        }

        let mut journal = Journal::open(root, Operation::Repair, &self.document)?;
        println!("Transaction journal: {}", journal.path.display());
        match self.configure(root, &mut journal) {
            Err(error) => journal.finish(Err(error)),
            Ok(report) => {
                journal.event(if report.healthy() {
                    "check\tclean"
                } else {
                    "check\tissues-remain"
                })?;
                journal.finish(Ok(()))?;
                report.write(&mut io::stdout().lock())?;
                if report.healthy() {
                    Ok(())
                } else {
                    Err(
                        "repair applied the planned configuration, but package issues remain"
                            .into(),
                    )
                }
            }
        }
    }

    fn configure(&self, root: &Path, journal: &mut Journal) -> Result<Report> {
        for (step, batch) in self.batches.iter().enumerate() {
            let number = step + 1;
            let packages: Vec<_> = batch.iter().map(|target| &target.key).collect();
            let configure = |preview| {
                let mut command = dpkg(root);
                command.env("DPKG_FRONTEND_LOCKED", "1").args([
                    "--refuse-configure-any",
                    "--refuse-depends",
                    "--refuse-depends-version",
                    "--refuse-breaks",
                    "--refuse-conflicts",
                    "--triggers",
                ]);
                if preview {
                    command.args(["--no-act", "--log=/dev/null"]);
                }
                command.args(["--configure", "--"]).args(&packages);
                command
            };
            capture(&mut configure(true))
                .map_err(|error| format!("dpkg rejected repair batch {number}: {error}"))?;
            journal.event(&format!("batch\t{number}\tstarted"))?;
            run_command(&mut configure(false)).map_err(|error| {
                format!("dpkg stopped during repair batch {number}: {error}. Run fuc check before retrying.")
            })?;

            let (status, native) = check::read_status(root)?;
            let database = Database::read(&status, &native)?;
            if versions(&database) != self.versions {
                return Err(
                    "package versions changed during repair. Run fuc check before retrying.".into(),
                );
            }
            for target in batch {
                if !database
                    .packages
                    .iter()
                    .any(|package| package.configured() && package.key() == target.key)
                {
                    return Err(format!("{} is still unconfigured after repair batch {number}. Run fuc check before retrying.", target.label).into());
                }
            }
            journal.event(&format!("batch\t{number}\tcompleted"))?;
            if number == self.batches.len() {
                return Ok(
                    Report::project(&database, |_| false).with_configuration_blockers(
                        database.configuration_breaks()?.into_iter().flatten(),
                    ),
                );
            }
        }
        unreachable!("an empty repair plan is handled before creating a journal")
    }
}

fn versions(database: &Database<'_>) -> BTreeMap<String, String> {
    database
        .packages
        .iter()
        .filter_map(|package| Some((package.key(), package.version()?.to_owned())))
        .collect()
}

pub fn run(action: Action<'_>, root: &Path) -> Result<()> {
    let _lock = if matches!(action, Action::Apply) {
        Some(FrontendLock::acquire(root)?)
    } else {
        None
    };
    let plan = RepairPlan::read(root, None)?;
    plan.print()?;
    match action {
        Action::Preview => Ok(()),
        Action::Save(path) => {
            plan_file::save(path, &plan.document)?;
            println!("Saved repair plan: {}", path.display());
            Ok(())
        }
        Action::Apply => plan.execute(root),
    }
}

pub fn apply(file: &PlanFile, root: &Path) -> Result<()> {
    let _lock = FrontendLock::acquire(root)?;
    let plan = RepairPlan::read(root, Some(file))?;
    plan.print()?;
    plan.execute(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(name: &str, status: &str, version: &str, relations: &str) -> String {
        format!(
            "Package: {name}\nStatus: {status}\nArchitecture: all\nVersion: {version}\n{relations}\n\n"
        )
    }

    #[test]
    fn stages_predependencies_and_keeps_unrepairable_packages_out_of_batches() -> Result<()> {
        let data = package(
            "aa-client",
            "install ok unpacked",
            "1",
            "Pre-Depends: aa-provider",
        ) + &package(
            "aa-provider",
            "install ok half-configured",
            "1",
            "Depends: aa-capability (>= 2) | aa-missing",
        ) + &package(
            "aa-backend",
            "install ok unpacked",
            "1",
            "Depends: aa-provider\nProvides: aa-capability (= 2)",
        ) + &package("aa-library", "install ok installed", "1", "")
            + &package(
                "aa-blocked",
                "install ok unpacked",
                "1",
                "Depends: aa-library (>= 2)",
            )
            + &package("aa-held", "hold ok unpacked", "1", "")
            + &package("aa-removing", "deinstall ok half-configured", "1", "")
            + &package("aa-reinstall", "install reinstreq unpacked", "1", "")
            + &package(
                "aa-cycle",
                "install ok unpacked",
                "1",
                "Pre-Depends: aa-cycle",
            );
        let plan = RepairPlan::prepare(&data, "amd64", None)?;
        let batches: Vec<Vec<_>> = plan
            .batches
            .iter()
            .map(|batch| batch.iter().map(|package| package.key.as_str()).collect())
            .collect();
        assert_eq!(
            batches,
            [vec!["aa-backend", "aa-provider"], vec!["aa-client"]]
        );
        assert!(!plan.unresolved.healthy());
        assert!(
            plan.document
                .contains("aa-blocked:all=1 Depends: aa-library (>= 2)")
        );
        assert!(plan.document.contains("aa-held:all=1 [unpacked, held]"));
        assert!(
            plan.document
                .contains("aa-removing:all=1 [half-configured, selected for removal]")
        );
        assert!(
            plan.document
                .contains("aa-reinstall:all=1 [unpacked, reinstallation required]")
        );
        assert!(
            plan.document
                .contains("aa-cycle:all=1 Pre-Depends: aa-cycle")
        );
        Ok(())
    }

    #[test]
    fn binds_saved_plans_to_effective_state_and_validates_the_full_document() -> Result<()> {
        let scratch = crate::Scratch::new(&std::env::temp_dir())?;
        let first = package("aa-library", "install ok installed", "1", "");
        let second = package(
            "aa-client",
            "install ok unpacked",
            "1",
            "Depends: aa-library",
        );
        let plan = RepairPlan::prepare(&format!("{first}{second}"), "amd64", None)?;
        let path = scratch.path.join("repair.plan");
        plan_file::save(&path, &plan.document)?;
        let file = PlanFile::read(&path)?;
        assert!(file.operation == Operation::Repair);
        RepairPlan::prepare(&format!("{second}{first}"), "amd64", Some(&file))?;
        let changed = second.replace("ok unpacked", "ok half-configured");
        let stale = RepairPlan::prepare(&format!("{first}{changed}"), "amd64", Some(&file))
            .err()
            .unwrap();
        assert!(stale.to_string().contains("stale repair plan"));

        let modified = scratch.path.join("modified.plan");
        plan_file::save(
            &modified,
            &plan
                .document
                .replace("configure\taa-client", "configure\taa-library"),
        )?;
        let modified = PlanFile::read(&modified)?;
        assert!(
            RepairPlan::prepare(&format!("{first}{second}"), "amd64", Some(&modified)).is_err()
        );
        Ok(())
    }

    #[test]
    fn keeps_breaks_out_of_the_batch_without_blocking_independent_packages() -> Result<()> {
        let data = package(
            "aa-breaker",
            "install ok installed",
            "1",
            "Breaks: aa-broken (<< 2), aa-fixed (<< 2)",
        ) + &package("aa-broken", "install ok unpacked", "1", "")
            + &package(
                "aa-dependent",
                "install ok unpacked",
                "1",
                "Depends: aa-broken",
            )
            + &package("aa-fixed", "install ok unpacked", "2", "")
            + &package("aa-independent", "install ok unpacked", "1", "");
        let plan = RepairPlan::prepare(&data, "amd64", None)?;
        let targets: Vec<_> = plan
            .batches
            .iter()
            .flatten()
            .map(|target| target.key.as_str())
            .collect();
        assert_eq!(targets, ["aa-fixed", "aa-independent"]);
        assert!(
            plan.document.contains(
                "aa-broken:all=1 is blocked by aa-breaker:all=1 (Breaks: aa-broken (<< 2))"
            )
        );
        assert!(
            plan.document
                .contains("aa-dependent:all=1 Depends: aa-broken")
        );
        Ok(())
    }
}
