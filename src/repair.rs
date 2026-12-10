use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{fs, io};

use crate::check::{self, Database, Report};
use crate::config::Sources;
use crate::install::index_catalog;
use crate::marks::Marks;
use crate::plan_file::{self, Action, Journal, Operation, PlanFile};
use crate::policy::Policy;
use crate::solver::{Package, Solver, Stage};
use crate::system::dpkg;
use crate::transaction::FrontendLock;
use crate::{Result, Scratch, capture, repo, run as run_command, sha256_bytes};

const REPOSITORY_MODE: &str = "mode\twith-deps";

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
    download: Option<Package>,
}

struct Repository<'a> {
    cache: &'a Path,
    root: &'a Path,
}

struct RepositoryBinding {
    indexes: String,
    configuration: String,
    automatic: String,
}

impl RepositoryBinding {
    fn saved(file: &PlanFile) -> Result<Option<Self>> {
        let mut fields = file.fields().skip(3).peekable();
        if !uses_repository(file)
            || !fields
                .peek()
                .is_some_and(|line| line.starts_with("indexes-sha256\t"))
        {
            return Ok(None);
        }
        Ok(Some(Self {
            indexes: plan_file::digest(plan_file::header(&mut fields, "indexes-sha256")?)?,
            configuration: plan_file::digest(plan_file::header(
                &mut fields,
                "configuration-sha256",
            )?)?,
            automatic: plan_file::digest(plan_file::header(&mut fields, "automatic-sha256")?)?,
        }))
    }

    fn configuration(native: &str, policy: &Policy) -> Result<String> {
        let trust = Sources::load(native)?.trust()?;
        sha256_bytes(format!("{trust}\n{}", policy.digest().unwrap_or("")).as_bytes())
    }

    fn automatic(root: &Path, native: &str, status: &str) -> Result<String> {
        sha256_bytes(
            Marks::read(root, native, status)?
                .canonical(native)
                .as_bytes(),
        )
    }

    fn check(&self, repository: &Repository<'_>, native: &str, status: &str) -> Result<()> {
        if self.indexes != repo::bundle_digest(repository.cache)?
            || self.configuration != Self::configuration(native, &Policy::load()?)?
            || self.automatic != Self::automatic(repository.root, native, status)?
        {
            return Err("stale repair plan: repository indexes, pin policy, keys or package marks changed; save a new plan".into());
        }
        Ok(())
    }
}

struct RepairPlan {
    batches: Vec<Vec<Target>>,
    unresolved: Report,
    versions: BTreeMap<String, String>,
    diagnostics: Vec<String>,
    native: String,
    status_digest: String,
    repository: Option<RepositoryBinding>,
    document: String,
}

impl RepairPlan {
    fn read(
        root: &Path,
        saved: Option<&PlanFile>,
        repository: Option<&Repository<'_>>,
    ) -> Result<Self> {
        let (status, native) = check::read_status(root)?;
        Self::prepare(&status, &native, saved, repository)
    }

    fn prepare(
        status: &str,
        native: &str,
        saved: Option<&PlanFile>,
        repository: Option<&Repository<'_>>,
    ) -> Result<Self> {
        let digest = status_digest(status)?;
        if let Some(saved) = saved {
            let mut fields = saved.fields();
            if plan_file::header(&mut fields, "architecture")? != native
                || plan_file::digest(plan_file::header(&mut fields, "status-sha256")?)? != digest
            {
                return Err(
                    "stale repair plan: architecture or dpkg state changed; save a new plan".into(),
                );
            }
            if let Some(binding) = RepositoryBinding::saved(saved)? {
                binding.check(
                    repository.ok_or("repair plan requires a repository cache")?,
                    native,
                    status,
                )?;
            }
        }

        let database = Database::read(status, native)?;
        let blockers = database.configuration_breaks()?;
        let order = configuration_order(&database, &blockers);
        let mut batches: Vec<Vec<_>> = order
            .into_iter()
            .map(|ids| {
                ids.into_iter()
                    .map(|id| {
                        let package = &database.packages[id];
                        Target {
                            key: package.key(),
                            label: package.label(),
                            download: None,
                        }
                    })
                    .collect()
            })
            .collect();
        let mut unresolved = projected_report(status, native, &batches)?;
        let mut binding = None;
        let mut diagnostics = Vec::new();
        if let Some(repository) = repository
            && unresolved.has_unmet_dependencies()
        {
            let policy = Policy::load()?;
            let configuration = RepositoryBinding::configuration(native, &policy)?;
            let automatic = RepositoryBinding::automatic(repository.root, native, status)?;
            let mut solver = Solver::for_repair(native, status, &policy, &database, &blockers)?;
            let work = Scratch::new(&std::env::temp_dir())?;
            let indexes =
                index_catalog(repository.cache, &work.path, native, &mut solver, &policy)?;
            let (plan, reasons) = solver.repair()?;
            diagnostics = reasons;
            batches = repository_batches(solver, plan.stages);
            unresolved = projected_report(status, native, &batches)?;
            binding = Some(RepositoryBinding {
                indexes,
                configuration,
                automatic,
            });
        }

        let mut document = String::new();
        writeln!(document, "{}", Operation::Repair.format())?;
        writeln!(document, "architecture\t{native}\nstatus-sha256\t{digest}")?;
        if repository.is_some() {
            writeln!(document, "{REPOSITORY_MODE}")?;
        }
        if let Some(binding) = &binding {
            writeln!(
                document,
                "indexes-sha256\t{}\nconfiguration-sha256\t{}\nautomatic-sha256\t{}",
                binding.indexes, binding.configuration, binding.automatic
            )?;
        }
        for (step, batch) in batches.iter().enumerate() {
            writeln!(document, "batch\t{}", step + 1)?;
            for target in batch {
                if let Some(package) = &target.download {
                    let archive = package
                        .archive
                        .as_ref()
                        .ok_or("repair package lacks an archive")?;
                    writeln!(
                        document,
                        "unpack\t{}\t{}\t{}\t{}",
                        target.key,
                        target.label,
                        archive.sha256(),
                        archive.url()
                    )?;
                }
            }
            for target in batch {
                writeln!(document, "configure\t{}\t{}", target.key, target.label)?;
            }
        }

        if !unresolved.healthy() {
            let mut details = Vec::new();
            unresolved.write(&mut details)?;
            writeln!(document, "unresolved")?;
            document.push_str(&String::from_utf8(details)?);
        }
        for reason in &diagnostics {
            writeln!(document, "blocked\t{reason}")?;
        }
        plan_file::check_size(&document)?;
        if let Some(saved) = saved {
            saved.check(&document)?;
        }

        Ok(Self {
            batches,
            unresolved,
            versions: versions(&database),
            diagnostics,
            native: native.to_owned(),
            status_digest: digest,
            repository: binding,
            document,
        })
    }

    fn print(&self) -> Result<()> {
        for (step, batch) in self.batches.iter().enumerate() {
            if self.repository.is_some() {
                outln!("Repair batch {}", step + 1)?;
            } else {
                outln!("Configuration batch {}", step + 1)?;
            }
            for package in batch.iter().filter(|target| target.download.is_some()) {
                outln!("  Unpack {}", package.label)?;
            }
            for package in batch {
                outln!("  Configure {}", package.label)?;
            }
        }
        for reason in &self.diagnostics {
            outln!("  Blocked {reason}")?;
        }
        if self.batches.is_empty() || !self.unresolved.healthy() {
            if !self.batches.is_empty() {
                outln!("Issues expected to remain after repair")?;
            }
            self.unresolved.write(&mut io::stdout().lock())?;
        }
        Ok(())
    }

    fn execute(&self, root: &Path, repository: Option<&Repository<'_>>) -> Result<()> {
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

        let work = self
            .batches
            .iter()
            .flatten()
            .any(|target| target.download.is_some())
            .then(|| Scratch::new(&std::env::temp_dir()))
            .transpose()?;
        let staged = self.stage_downloads(work.as_ref().map(|work| work.path.as_path()))?;
        let _lock = FrontendLock::acquire(root)?;
        let (status, native) = check::read_status(root)?;
        if native != self.native || status_digest(&status)? != self.status_digest {
            return Err(
                "stale repair plan: architecture or dpkg state changed; save a new plan".into(),
            );
        }
        if let Some(binding) = &self.repository {
            binding.check(
                repository.ok_or("repair plan requires a repository cache")?,
                &native,
                &status,
            )?;
        }

        let mut journal = Journal::open(root, Operation::Repair, &self.document)?;
        outln!("Transaction journal: {}", journal.path.display())?;
        match self.configure(root, &staged, &mut journal) {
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

    fn stage_downloads(&self, work: Option<&Path>) -> Result<Vec<Vec<PathBuf>>> {
        let mut staged = Vec::new();
        for (step, batch) in self.batches.iter().enumerate() {
            let mut files = Vec::new();
            for (index, target) in batch.iter().enumerate() {
                let Some(package) = &target.download else {
                    continue;
                };
                let archive = package
                    .archive
                    .as_ref()
                    .ok_or("repair package lacks an archive")?;
                let dir = work
                    .ok_or("missing repair staging directory")?
                    .join(format!("{step}-{index}"));
                fs::create_dir(&dir)?;
                let file = archive.stage_package(
                    &dir,
                    &package.name,
                    &package.version,
                    &package.arch,
                    &package.relationship_fields(),
                )?;
                outln!("Verified {} [{}]", target.label, archive.suite)?;
                files.push(file);
            }
            staged.push(files);
        }
        Ok(staged)
    }

    fn configure(
        &self,
        root: &Path,
        staged: &[Vec<PathBuf>],
        journal: &mut Journal,
    ) -> Result<Report> {
        let mut expected_versions = self.versions.clone();
        for (step, (batch, archives)) in self.batches.iter().zip(staged).enumerate() {
            let number = step + 1;
            if !archives.is_empty() {
                unpack(
                    root,
                    number,
                    batch,
                    archives,
                    &mut expected_versions,
                    journal,
                )?;
            }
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
            if versions(&database) != expected_versions {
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

fn unpack(
    root: &Path,
    number: usize,
    batch: &[Target],
    archives: &[PathBuf],
    expected: &mut BTreeMap<String, String>,
    journal: &mut Journal,
) -> Result<()> {
    let command = |preview| {
        let mut command = dpkg(root);
        command.env("DPKG_FRONTEND_LOCKED", "1").args([
            "--refuse-downgrade",
            "--refuse-depends",
            "--refuse-depends-version",
            "--refuse-breaks",
            "--refuse-conflicts",
            "--refuse-overwrite",
            "--no-triggers",
        ]);
        if preview {
            command.args(["--no-act", "--log=/dev/null"]);
        }
        command.args(["--unpack", "--"]).args(archives);
        command
    };
    capture(&mut command(true))
        .map_err(|error| format!("dpkg rejected unpack in repair batch {number}: {error}"))?;
    journal.event(&format!("unpack\t{number}\tstarted"))?;
    let result = run_command(&mut command(false)).map_err(|error| {
        format!(
            "dpkg stopped unpacking repair batch {number}: {error}. Run fuc check before retrying."
        )
    });
    // Persist automatic marks for archives dpkg actually unpacked, including after a partial failure.
    let reconcile: Result<()> = (|| {
        let (status, native) = check::read_status(root)?;
        let actual = versions(&Database::read(&status, &native)?);
        let mut marks = Marks::read(root, &native, &status)?;
        let mut changed = false;
        for target in batch {
            let Some(package) = &target.download else {
                continue;
            };
            if actual.get(&target.key).map(String::as_str) == Some(package.version.as_ref()) {
                marks.set(&package.name, &package.arch, &native, true);
                changed = true;
            }
            if result.is_ok() {
                expected.insert(target.key.clone(), package.version.to_string());
            }
        }
        if changed {
            marks.write(root)?;
            journal.event(&format!("package-marks\t{number}\tcompleted"))?;
        }
        if result.is_ok() && actual != *expected {
            return Err("package versions after unpack differ from the repair plan. Run fuc check before retrying.".into());
        }
        Ok(())
    })();
    match (result, reconcile) {
        (Ok(()), Ok(())) => journal.event(&format!("unpack\t{number}\tcompleted")),
        (Ok(()), Err(error)) => Err(error),
        (Err(error), Ok(())) => Err(error.into()),
        (Err(error), Err(marks)) => {
            Err(format!("{error} Could not reconcile package marks: {marks}").into())
        }
    }
}

fn status_digest(status: &str) -> Result<String> {
    let mut records: Vec<_> = status
        .split("\n\n")
        .map(str::trim)
        .filter(|record| !record.is_empty())
        .collect();
    records.sort_unstable();
    sha256_bytes(records.join("\n\n").as_bytes())
}

fn repository_batches(solver: Solver, order: Vec<Stage>) -> Vec<Vec<Target>> {
    let mut packages: Vec<_> = solver.packages.into_iter().map(Some).collect();
    order
        .into_iter()
        .map(|stage| {
            stage
                .packages()
                .map(|&id| {
                    let package = packages[id]
                        .take()
                        .expect("each package has one repair batch");
                    let key = if package.arch.as_ref() == "all" {
                        package.name.to_string()
                    } else {
                        format!("{}:{}", package.name, package.arch)
                    };
                    Target {
                        key,
                        label: package.label(),
                        download: package.archive.is_some().then_some(package),
                    }
                })
                .collect()
        })
        .collect()
}

fn projected_report(status: &str, native: &str, batches: &[Vec<Target>]) -> Result<Report> {
    let scheduled: HashSet<_> = batches
        .iter()
        .flatten()
        .map(|target| target.key.as_str())
        .collect();
    let mut projected = status.to_owned();
    for package in batches
        .iter()
        .flatten()
        .filter_map(|target| target.download.as_ref())
    {
        write!(
            projected,
            "\n\nPackage: {}\nVersion: {}\nArchitecture: {}\nStatus: install ok installed\n",
            package.name, package.version, package.arch
        )?;
        for (field, value) in package.relationship_fields() {
            if !value.is_empty() {
                writeln!(projected, "{field}: {value}")?;
            }
        }
    }
    let database = Database::read(&projected, native)?;
    let blockers = database.configuration_breaks()?;
    Ok(Report::project(&database, |id| {
        scheduled.contains(database.packages[id].key().as_str())
    })
    .with_configuration_blockers(blockers.into_iter().flatten()))
}

fn versions(database: &Database<'_>) -> BTreeMap<String, String> {
    database
        .packages
        .iter()
        .filter_map(|package| Some((package.key(), package.version()?.to_owned())))
        .collect()
}

pub fn run(action: Action<'_>, root: &Path, cache: Option<&Path>) -> Result<()> {
    let repository = cache.map(|cache| Repository { cache, root });
    let plan = RepairPlan::read(root, None, repository.as_ref())?;
    plan.print()?;
    match action {
        Action::Preview => Ok(()),
        Action::Save(path) => {
            plan_file::save(path, &plan.document)?;
            outln!("Saved repair plan: {}", path.display())?;
            Ok(())
        }
        Action::Apply => plan.execute(root, repository.as_ref()),
    }
}

pub fn uses_repository(file: &PlanFile) -> bool {
    file.fields().nth(2) == Some(REPOSITORY_MODE)
}

pub fn apply(file: &PlanFile, root: &Path, cache: Option<&Path>) -> Result<()> {
    let repository = cache.map(|cache| Repository { cache, root });
    let plan = RepairPlan::read(root, Some(file), repository.as_ref())?;
    plan.print()?;
    plan.execute(root, repository.as_ref())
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
        let plan = RepairPlan::prepare(&data, "amd64", None, None)?;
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
        let plan = RepairPlan::prepare(&format!("{first}{second}"), "amd64", None, None)?;
        let path = scratch.path.join("repair.plan");
        plan_file::save(&path, &plan.document)?;
        let file = PlanFile::read(&path)?;
        assert!(file.operation == Operation::Repair);
        RepairPlan::prepare(&format!("{second}{first}"), "amd64", Some(&file), None)?;
        let changed = second.replace("ok unpacked", "ok half-configured");
        let stale = RepairPlan::prepare(&format!("{first}{changed}"), "amd64", Some(&file), None)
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
            RepairPlan::prepare(&format!("{first}{second}"), "amd64", Some(&modified), None)
                .is_err()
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
        let plan = RepairPlan::prepare(&data, "amd64", None, None)?;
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
