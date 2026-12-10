use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::config::Sources;
use crate::control::{records, version_cmp};
use crate::derived::{Identity, Spec};
use crate::install_plan::{self, Binding, Request, SavedPlan};
use crate::marks::Marks;
use crate::plan_file::{self, Action, Journal, Operation, PlanFile};
use crate::policy::Policy;
use crate::removal_policy::{Kernels, Policy as RemovalPolicy};
use crate::solver::{Package, Plan, Solver, Stage};
use crate::system::{automatic_marks, is_automatic, keep_entries, keep_policy};
use crate::transaction::{FrontendLock, status_versions};
use crate::{Result, Scratch, capture, command, repo, run, sha256_bytes, sha256_file};

const STATUS: &str = "/var/lib/dpkg/status";
const PREVIEW_CATALOG: Spec = Spec {
    file: "install-catalog",
    format: "fuc-install-catalog-2",
    limit: 64 * 1024 * 1024,
};

struct Installation {
    solver: Solver,
    plan: Plan,
    binding: Binding,
    status: String,
    automatic: Option<String>,
    operation: Operation,
    document: String,
}

fn stage_archives(solver: &Solver, plan: &Plan, work: &Path) -> Result<HashMap<usize, PathBuf>> {
    let mut files = HashMap::new();
    for &id in plan.stages.iter().flat_map(Stage::packages) {
        let package = &solver.packages[id];
        let directory = work.join(id.to_string());
        fs::create_dir(&directory)?;
        let archive = package
            .archive
            .as_ref()
            .ok_or("planned package lacks a download archive")?;
        let file = archive.stage_package(
            &directory,
            &package.name,
            &package.version,
            &package.arch,
            &[],
        )?;
        outln!("Verified {} [{}]", package.label(), archive.suite)?;
        files.insert(id, file);
    }
    Ok(files)
}

fn dpkg_package(package: &Package) -> String {
    if package.arch.as_ref() == "all" {
        package.name.to_string()
    } else {
        format!("{}:{}", package.name, package.arch)
    }
}

fn apply_dpkg(
    action: &str,
    options: &[&str],
    targets: &[impl AsRef<OsStr>],
    context: &str,
) -> Result<()> {
    run(command("dpkg")
        .env("DPKG_FRONTEND_LOCKED", "1")
        .args(["--no-act", "--log=/dev/null"])
        .args(options)
        .args([action, "--"])
        .args(targets))
    .map_err(|error| format!("dpkg rejected {context}: {error}"))?;
    run(command("dpkg")
        .env("DPKG_FRONTEND_LOCKED", "1")
        .args(options)
        .args([action, "--"])
        .args(targets))
    .map_err(|error| {
        format!("dpkg stopped during {context}: {error}. Inspect dpkg status before retrying.")
            .into()
    })
}

fn execute_stages(
    transaction: &Installation,
    files: &HashMap<usize, PathBuf>,
    journal: &mut Journal,
) -> Result<()> {
    let Installation {
        solver,
        plan,
        status,
        automatic,
        operation,
        binding,
        ..
    } = transaction;
    let native = &binding.native;
    let operation_name = operation.name();
    for step in 0..=plan.stages.len() {
        if step == plan.remove_after && !plan.removals.is_empty() {
            let packages: Vec<_> = plan
                .removals
                .iter()
                .map(|&id| dpkg_package(&solver.packages[id]))
                .collect();
            run(command("dpkg")
                .env("DPKG_FRONTEND_LOCKED", "1")
                .args(["--no-act", "--log=/dev/null", "--remove", "--"])
                .args(&packages))
            .map_err(|error| format!("dpkg rejected the full-upgrade removals: {error}"))?;
            journal.event("removals\tstarted")?;
            run(command("dpkg").env("DPKG_FRONTEND_LOCKED", "1")
            .args(["--remove", "--"]).args(&packages))
            .map_err(|error| format!("dpkg stopped during full-upgrade removals: {error}. Inspect dpkg status before retrying."))?;
            journal.event("removals\tcompleted")?;
        }
        let Some(stage) = plan.stages.get(step) else {
            break;
        };
        let downgrade = if stage.packages().any(|&id| {
            solver
                .installed_version(id)
                .is_some_and(|version| version_cmp(&solver.packages[id].version, version).is_lt())
        }) {
            "--force-downgrade"
        } else {
            "--refuse-downgrade"
        };
        outln!("Applying stage {}/{}", step + 1, plan.stages.len())?;
        journal.event(&format!("stage\t{}\tstarted", step + 1))?;
        let context = format!("{operation_name} stage {}", step + 1);
        if let [batch] = stage.unpack.as_slice() {
            let paths: Vec<_> = batch.iter().map(|id| &files[id]).collect();
            apply_dpkg("--install", &[downgrade], &paths, &context)?;
        } else {
            for (index, batch) in stage.unpack.iter().enumerate() {
                let paths: Vec<_> = batch.iter().map(|id| &files[id]).collect();
                let unpack_context = format!("{context} unpack batch {}", index + 1);
                journal.event(&format!("unpack\t{}\t{}\tstarted", step + 1, index + 1))?;
                apply_dpkg("--unpack", &[downgrade], &paths, &unpack_context)?;
                journal.event(&format!("unpack\t{}\t{}\tcompleted", step + 1, index + 1))?;
            }
            let packages: Vec<_> = stage
                .packages()
                .map(|&id| dpkg_package(&solver.packages[id]))
                .collect();
            apply_dpkg(
                "--configure",
                &[],
                &packages,
                &format!("{context} configuration"),
            )?;
        }
        journal.event(&format!("stage\t{}\tcompleted", step + 1))?;
    }
    let installed = status_versions(status, native)?;
    let mut expected = installed.clone();
    for &id in &plan.removals {
        let package = &solver.packages[id];
        let arch = if package.arch.as_ref() == "all" {
            native.as_str()
        } else {
            package.arch.as_ref()
        };
        expected.remove(&(package.name.to_string(), arch.to_owned()));
    }
    for &id in plan.stages.iter().flat_map(Stage::packages) {
        let package = &solver.packages[id];
        let arch = if package.arch.as_ref() == "all" {
            native.as_str()
        } else {
            package.arch.as_ref()
        };
        expected.insert(
            (package.name.to_string(), arch.to_owned()),
            package.version.to_string(),
        );
    }
    let current = fs::read_to_string(STATUS)?;
    if status_versions(&current, native)? != expected {
        return Err(
            "installed package state differs from the fuc plan; inspect dpkg status".into(),
        );
    }
    let dependencies = plan
        .stages
        .iter()
        .flat_map(Stage::packages)
        .copied()
        .filter(|&id| !plan.targets.contains(&id) && solver.installed_version(id).is_none())
        .map(|id| &solver.packages[id]);
    journal.event("package-marks\tstarted")?;
    let root = Path::new("/");
    let mut marks = Marks::read(root, native, &current)?;
    for dependency in dependencies {
        marks.set(&dependency.name, &dependency.arch, native, true);
    }
    if let Some(before) = automatic {
        let after = marks.canonical(native);
        let before = before.split_whitespace().collect();
        let after = after.split_whitespace().collect();
        for (name, arch) in installed.keys().filter(|key| expected.contains_key(*key)) {
            if is_automatic(name, arch, &before, native) != is_automatic(name, arch, &after, native)
            {
                return Err(format!(
                    "dpkg finished, but the existing install mark for {name}:{arch} changed"
                )
                .into());
            }
        }
    } else {
        for &target in &plan.targets {
            let requested = &solver.packages[target];
            marks.set(&requested.name, &requested.arch, native, false);
        }
    }
    marks
        .write(root)
        .map_err(|error| format!("dpkg finished, but writing fuc package marks failed: {error}"))?;
    journal.event("package-marks\tcompleted")?;
    Ok(())
}

impl Installation {
    fn prepare(
        cache: &Path,
        request: &Request<'_>,
        work: &Path,
        saved: Option<&SavedPlan<'_>>,
        preview: bool,
    ) -> Result<Self> {
        request.check()?;
        let started = Instant::now();
        let operation = request.operation();
        let native = repo::native_arch()?;
        let status = fs::read_to_string(STATUS)?;
        let policy = Policy::load()?;
        let keep = (operation == Operation::FullUpgrade)
            .then(|| keep_policy(Path::new("/")))
            .transpose()?;
        let kernels = if keep.is_some() {
            Kernels::read(Path::new("/"), &status, &native)?
        } else {
            Kernels::default()
        };
        let removal_binding = keep.as_ref().map(|keep| kernels.binding(keep));
        let automatic = upgrades_system(operation)
            .then(|| {
                Marks::read(Path::new("/"), &native, &status).map(|marks| marks.canonical(&native))
            })
            .transpose()?;
        let mut binding = Binding {
            native: native.clone(),
            status_sha256: sha256_bytes(status.as_bytes())?,
            indexes_sha256: "-".to_owned(),
            automatic_sha256: marks_digest(automatic.as_deref())?,
            local_sha256: None,
            configuration_sha256: configuration(&native, &policy, removal_binding.as_deref())?,
        };
        let mut solver = Solver::with_policy(&binding.native, &status, &policy)?;
        solver.set_recommends(request.recommends());
        solver.set_reinstall(request.reinstall());
        solver.set_phased(request.phased());
        let plan = match request {
            Request::Local { path, .. } => {
                let local = work.join("input.deb");
                let archive = repo::Archive::read_local(Path::new(path), &local)?;
                binding.local_sha256 = Some(archive.sha256().to_owned());
                if saved.is_some_and(|saved| saved.binding.local_sha256 != binding.local_sha256) {
                    return Err("local archive changed; save a new plan".into());
                }
                let control = capture(command("dpkg-deb").arg("--field").arg(&local))?;
                let record = records(&control).next().ok_or("empty .deb control data")?;
                let id = solver.add_local(&record, archive)?;
                match solver.install_local(id) {
                    Ok(plan) => plan,
                    Err(local_error) => {
                        binding.indexes_sha256 = index_catalog(
                            cache,
                            work,
                            &native,
                            &mut solver,
                            &policy,
                        )
                        .map_err(|indexes| {
                            format!("{local_error}. Cannot load repository dependencies: {indexes}")
                        })?;
                        solver.install_local(id)?
                    }
                }
            }
            Request::Install { .. } | Request::Upgrade { .. } | Request::FullUpgrade { .. } => {
                binding.indexes_sha256 = if preview {
                    preview_catalog(cache, work, &native, &mut solver, &policy)?
                } else {
                    index_catalog(cache, work, &native, &mut solver, &policy)?
                };
                if let Some(saved) = saved {
                    saved.binding.check(&binding, operation)?;
                }
                let solve_started = Instant::now();
                if profile() {
                    errln!(
                        "State and repository: {:.3}s",
                        started.elapsed().as_secs_f64()
                    );
                }
                let plan = match request {
                    Request::Install { packages, .. } => solver.solve_many(packages)?,
                    Request::Upgrade { packages, .. } => solver.upgrade(packages)?,
                    Request::FullUpgrade { allow_remove, .. } => solver.full_upgrade(
                        &RemovalPolicy {
                            keep: &keep_entries(keep.as_deref().unwrap_or_default())?,
                            automatic: &automatic
                                .as_deref()
                                .unwrap_or_default()
                                .split_whitespace()
                                .collect(),
                            native: &native,
                            kernels: &kernels,
                        },
                        *allow_remove,
                    )?,
                    Request::Local { .. } => unreachable!("handled above"),
                };
                if profile() {
                    errln!(
                        "Dependency resolution: {:.3}s",
                        solve_started.elapsed().as_secs_f64()
                    );
                }
                plan
            }
        };
        let document = install_plan::render(request, &binding, &solver, &plan)?;
        if let Some(saved) = saved {
            saved.binding.check(&binding, operation)?;
            saved.verify_document(&document)?;
        }
        Ok(Self {
            solver,
            plan,
            binding,
            status,
            automatic,
            operation,
            document,
        })
    }

    fn print(&self) -> Result<()> {
        let Self { solver, plan, .. } = self;
        if upgrades_system(self.operation) {
            outln!(
                "Upgrade targets (fuc solver, {} choices tried)",
                plan.attempts
            )?;
            for &target in &plan.targets {
                outln!(
                    "  {} [{}]",
                    solver.packages[target].label(),
                    plan.reasons[&target]
                )?;
            }
        } else if plan.targets.len() == 1 {
            outln!(
                "Target: {} (fuc solver, {} dependency choices tried)",
                solver.packages[plan.targets[0]].label(),
                plan.attempts
            )?;
        } else {
            outln!("Targets (fuc solver, {} choices tried)", plan.attempts)?;
            for &target in &plan.targets {
                outln!(
                    "  {} [{}]",
                    solver.packages[target].label(),
                    plan.reasons[&target]
                )?;
            }
        }
        for &id in &plan.removals {
            outln!(
                "  Remove {} [{}]",
                solver.packages[id].label(),
                if plan.remove_after == 0 {
                    "before installation".to_owned()
                } else {
                    format!("after stage {}", plan.remove_after)
                }
            )?;
        }
        for &id in &plan.kept_back {
            outln!(
                "  Keep back {} [{}]",
                solver.packages[id].label(),
                plan.kept_back_reasons
                    .get(&id)
                    .map_or("held or no compatible plan", String::as_str)
            )?;
        }
        for kernel in &plan.retained_kernels {
            outln!("  Keep {kernel}")?;
        }
        for (step, stage) in plan.stages.iter().enumerate() {
            outln!("Stage {}", step + 1)?;
            for (batch_index, batch) in stage.unpack.iter().enumerate() {
                if stage.unpack.len() > 1 {
                    outln!("  Unpack batch {}", batch_index + 1)?;
                }
                for &id in batch {
                    let package = &solver.packages[id];
                    let operation = solver.installed_version(id).map_or_else(
                        || "Install".to_owned(),
                        |version| match version_cmp(&package.version, version) {
                            std::cmp::Ordering::Equal => "Reinstall".to_owned(),
                            std::cmp::Ordering::Greater => format!("Upgrade from {version} to"),
                            std::cmp::Ordering::Less => format!(
                                "Downgrade from {version} to [pin priority {}]",
                                package.priority
                            ),
                        },
                    );
                    outln!("  {operation} {} [{}]", package.label(), plan.reasons[&id])?;
                }
            }
        }
        if plan.stages.is_empty() && self.operation == Operation::Install {
            outln!("The selected version is already installed.")?;
        } else if plan.stages.is_empty() {
            outln!("No upgrades in the supported indexes for the requested packages.")?;
        }
        Ok(())
    }

    fn execute(&self, cache: &Path, work: &Path) -> Result<()> {
        let files = stage_archives(&self.solver, &self.plan, work)?;
        let root = Path::new("/");
        let _lock = FrontendLock::acquire(root)?;
        let native = repo::native_arch()?;
        let marks = upgrades_system(self.operation)
            .then(|| automatic_marks(root))
            .transpose()?;
        let keep = (self.operation == Operation::FullUpgrade)
            .then(|| -> Result<String> {
                let status = fs::read_to_string(STATUS)?;
                Ok(Kernels::read(root, &status, &native)?.binding(&keep_policy(root)?))
            })
            .transpose()?;
        self.binding.check(
            &Binding {
                configuration_sha256: configuration(&native, &Policy::load()?, keep.as_deref())?,
                native,
                status_sha256: sha256_file(Path::new(STATUS))?,
                indexes_sha256: if self.binding.indexes_sha256 == "-" {
                    "-".to_owned()
                } else {
                    repo::bundle_digest(cache)?
                },
                automatic_sha256: marks_digest(marks.as_deref())?,
                // The staged local archive was checked against this digest before taking the lock.
                local_sha256: self.binding.local_sha256.clone(),
            },
            self.operation,
        )?;
        if self.operation == Operation::FullUpgrade
            && self.plan.stages.is_empty()
            && self.plan.removals.is_empty()
        {
            return Ok(());
        }
        let mut journal = Journal::open(root, self.operation, &self.document)?;
        outln!("Transaction journal: {}", journal.path.display())?;
        let result = execute_stages(self, &files, &mut journal);
        journal.finish(result)
    }
}

pub fn index_catalog(
    cache: &Path,
    work: &Path,
    native: &str,
    solver: &mut Solver,
    policy: &Policy,
) -> Result<String> {
    read_catalog(cache, work, native, solver, policy, CatalogInput::Snapshot).map(|(hash, _)| hash)
}

fn preview_catalog(
    cache: &Path,
    work: &Path,
    native: &str,
    solver: &mut Solver,
    policy: &Policy,
) -> Result<String> {
    let identity = Identity::read(cache, native, policy)?;
    let started = Instant::now();
    if let Ok((hash, contents)) = PREVIEW_CATALOG.read(cache, &identity) {
        if profile() {
            errln!(
                "Catalog read and validation: {:.3}s",
                started.elapsed().as_secs_f64()
            );
        }
        if solver.restore_catalog(contents, profile())? {
            identity.check(cache)?;
            return Ok(hash);
        }
    }
    let (hash, validity) = read_catalog(cache, work, native, solver, policy, CatalogInput::Stream)?;
    identity.check(cache)?;
    let started = Instant::now();
    if let Some([strings, rows]) = solver.cached_catalog(PREVIEW_CATALOG.limit) {
        let _ = PREVIEW_CATALOG.write_parts(cache, &identity, &hash, validity, &[&strings, &rows]);
    }
    if profile() {
        errln!(
            "Catalog encoding and storage: {:.3}s",
            started.elapsed().as_secs_f64()
        );
    }
    Ok(hash)
}

enum CatalogInput {
    Snapshot,
    Stream,
}

fn read_catalog(
    cache: &Path,
    work: &Path,
    native: &str,
    solver: &mut Solver,
    policy: &Policy,
    input: CatalogInput,
) -> Result<(String, repo::ScanValidity)> {
    let started = Instant::now();
    let watermark = crate::trust::Watermark::load(cache)?;
    let mut parse = std::time::Duration::ZERO;
    let mut visit = |text: &str, source: &repo::IndexSource<'_>| {
        let started = Instant::now();
        let result = solver.add_catalog(text, source, policy);
        parse += started.elapsed();
        result
    };
    let (hash, validity, scan_started) = match input {
        CatalogInput::Snapshot => {
            let hash = repo::snapshot_bundle(cache, &work.join(repo::INDEX_BUNDLE))?;
            if profile() {
                errln!(
                    "Repository snapshot: {:.3}s",
                    started.elapsed().as_secs_f64()
                );
            }
            let scan_started = Instant::now();
            let validity = repo::visit_indexes(work, work, native, &watermark, &mut visit)?;
            (hash, validity, scan_started)
        }
        CatalogInput::Stream => {
            let (hash, validity) =
                repo::visit_indexes_and_digest(cache, work, native, &watermark, &mut visit)?;
            (hash, validity, started)
        }
    };
    if profile() {
        errln!(
            "Repository verification: {:.3}s",
            scan_started.elapsed().saturating_sub(parse).as_secs_f64()
        );
        errln!("Repository catalog parsing: {:.3}s", parse.as_secs_f64());
    }
    Ok((hash, validity))
}

fn profile() -> bool {
    std::env::var_os("FUC_PROFILE").is_some_and(|value| value == "1")
}

fn upgrades_system(operation: Operation) -> bool {
    matches!(operation, Operation::Upgrade | Operation::FullUpgrade)
}

fn configuration(native: &str, policy: &Policy, keep: Option<&str>) -> Result<Option<String>> {
    let sources = Sources::load(native)?;
    if !sources.custom && policy.digest().is_none() && keep.is_none() {
        return Ok(None);
    }
    let trust = if sources.custom || keep.is_some() {
        sources.trust()?
    } else {
        String::new()
    };
    sha256_bytes(
        format!(
            "{trust}\n{}\n{}",
            policy.digest().unwrap_or(""),
            keep.unwrap_or("")
        )
        .as_bytes(),
    )
    .map(Some)
}

fn marks_digest(marks: Option<&str>) -> Result<Option<String>> {
    marks
        .map(|marks| sha256_bytes(marks.as_bytes()))
        .transpose()
}

pub fn install(
    cache: &Path,
    requests: &[&str],
    recommends: bool,
    reinstall: bool,
    phased: crate::phased::Policy,
    action: Action<'_>,
) -> Result<()> {
    let local: Vec<_> = requests
        .iter()
        .filter(|request| request.contains('/') || request.ends_with(".deb"))
        .collect();
    if !local.is_empty() {
        if requests.len() != 1 {
            return Err("a local archive must be the only install target".into());
        }
        let path = fs::canonicalize(requests[0])?;
        let path = path.to_str().ok_or("local .deb path must be UTF-8")?;
        return run_transaction(
            cache,
            &Request::Local {
                path,
                recommends,
                phased,
            },
            action,
        );
    }
    run_transaction(
        cache,
        &Request::Install {
            packages: requests.to_vec(),
            recommends,
            reinstall,
            phased,
        },
        action,
    )
}

pub fn upgrade(
    cache: &Path,
    packages: &[&str],
    recommends: bool,
    phased: crate::phased::Policy,
    action: Action<'_>,
) -> Result<()> {
    run_transaction(
        cache,
        &Request::Upgrade {
            packages: packages.to_vec(),
            recommends,
            phased,
        },
        action,
    )
}

pub fn full_upgrade(
    cache: &Path,
    allow_remove: bool,
    recommends: bool,
    phased: crate::phased::Policy,
    action: Action<'_>,
) -> Result<()> {
    run_transaction(
        cache,
        &Request::FullUpgrade {
            allow_remove,
            recommends,
            phased,
        },
        action,
    )
}

fn run_transaction(cache: &Path, request: &Request<'_>, action: Action<'_>) -> Result<()> {
    let scratch = Scratch::new(&std::env::temp_dir())?;
    // Plans that reach dpkg are always rebuilt from the signed indexes.
    let preview = !matches!(action, Action::Apply);
    let installation = Installation::prepare(cache, request, &scratch.path, None, preview)?;
    installation.print()?;
    let name = if request.operation() == Operation::LocalInstall {
        "install"
    } else {
        request.operation().name()
    };
    match action {
        Action::Preview => {
            outln!("Preview only. Use {name} with --plan-out FILE to save this plan.")?
        }
        Action::Save(path) => {
            plan_file::save(path, &installation.document)?;
            outln!("Saved {name} plan: {}", path.display())?;
        }
        Action::Apply => installation.execute(cache, &scratch.path)?,
    }
    Ok(())
}

pub fn apply(cache: &Path, file: &PlanFile) -> Result<()> {
    let saved = SavedPlan::parse(file)?;
    let scratch = Scratch::new(&std::env::temp_dir())?;
    let installation =
        Installation::prepare(cache, &saved.request, &scratch.path, Some(&saved), false)?;
    installation.print()?;
    installation.execute(cache, &scratch.path)
}
