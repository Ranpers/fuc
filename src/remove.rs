use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::control::{architecture, split_package};
use crate::marks::Marks;
use crate::plan_file::{self, Action, Journal, Operation, PlanFile, digest, header};
use crate::system::{RemovalPlan, STATUS_PATH, Snapshot, dpkg};
use crate::transaction::{FrontendLock, status_versions};
use crate::{Result, Scratch, root_required, run, sha256_file};

enum Selection<'a> {
    Package { name: &'a str, cleanup: bool },
    Orphans,
}

struct Request<'a> {
    selection: Selection<'a>,
    purge: bool,
}

impl<'a> Request<'a> {
    fn operation(&self) -> Operation {
        match (&self.selection, self.purge) {
            (Selection::Package { .. }, false) => Operation::Remove,
            (Selection::Package { .. }, true) => Operation::Purge,
            (Selection::Orphans, false) => Operation::Autoremove,
            (Selection::Orphans, true) => Operation::AutoremovePurge,
        }
    }

    fn command(&self) -> &'static str {
        match &self.selection {
            Selection::Package { .. } => "remove",
            Selection::Orphans => "autoremove",
        }
    }

    fn parse(file: &'a PlanFile) -> Result<(Self, Binding)> {
        let mut fields = file.fields();
        let purge = matches!(
            file.operation,
            Operation::Purge | Operation::AutoremovePurge
        );
        let selection = match file.operation {
            Operation::Remove | Operation::Purge => {
                let package = header(&mut fields, "request")?;
                split_package(package)?;
                let cleanup = match header(&mut fields, "with-new-orphans")? {
                    "yes" => true,
                    "no" => false,
                    _ => return Err("invalid cleanup choice in remove plan".into()),
                };
                Selection::Package {
                    name: package,
                    cleanup,
                }
            }
            Operation::Autoremove | Operation::AutoremovePurge => Selection::Orphans,
            _ => return Err("expected a remove, purge, or autoremove plan".into()),
        };
        let native = header(&mut fields, "architecture")?.to_owned();
        if !architecture(&native) {
            return Err("invalid architecture in remove plan".into());
        }
        let binding = Binding {
            native,
            status_sha256: digest(header(&mut fields, "status-sha256")?)?,
            automatic_sha256: digest(header(&mut fields, "automatic-sha256")?)?,
            keep_sha256: digest(header(&mut fields, "keep-sha256")?)?,
        };
        Ok((Self { selection, purge }, binding))
    }

    fn prepare(&self, root: &Path, work: &Path, saved: Option<&Binding>) -> Result<Removal> {
        let snapshot = Snapshot::read(root)?;
        let binding = Binding::from_snapshot(&snapshot, work)?;
        if let Some(saved) = saved {
            saved.check(&binding, self.operation())?;
        }
        let plan = match &self.selection {
            Selection::Package { name, cleanup } => {
                let leftover = if self.purge {
                    snapshot.leftover(name)?
                } else {
                    None
                };
                match leftover {
                    // The package is gone but its configuration files remain.
                    Some(leftover) => {
                        if snapshot.is_kept(&leftover)? {
                            return Err(
                                format!("{} is listed in the keep policy", leftover.key()).into()
                            );
                        }
                        RemovalPlan {
                            target: Some(leftover.clone()),
                            batch: vec![leftover],
                            candidates: Vec::new(),
                            impacts: Vec::new(),
                        }
                    }
                    None => snapshot.removal(name, *cleanup)?,
                }
            }
            Selection::Orphans => snapshot.autoremove()?,
        };
        let cleanup = match &self.selection {
            Selection::Package { cleanup, .. } => *cleanup,
            Selection::Orphans => false,
        };
        let mut document = format!("{}\n", self.operation().format());
        if let Selection::Package { name, cleanup } = &self.selection {
            writeln!(
                &mut document,
                "request\t{name}\nwith-new-orphans\t{}",
                if *cleanup { "yes" } else { "no" }
            )?;
        }
        writeln!(
            &mut document,
            "architecture\t{}\nstatus-sha256\t{}\nautomatic-sha256\t{}\nkeep-sha256\t{}",
            binding.native, binding.status_sha256, binding.automatic_sha256, binding.keep_sha256
        )?;
        writeln!(&mut document, "stage\t1")?;
        for package in &plan.batch {
            let reason = if plan
                .target
                .as_ref()
                .is_some_and(|target| target.key() == package.key())
            {
                "explicit request"
            } else if matches!(&self.selection, Selection::Orphans) {
                "no longer required"
            } else {
                "new orphan"
            };
            writeln!(&mut document, "remove\t{}\t{reason}", package.label())?;
        }
        for package in &plan.candidates {
            writeln!(
                &mut document,
                "new-orphan\t{}\tno remaining path from retained packages",
                package.label()
            )?;
        }
        for impact in &plan.impacts {
            writeln!(&mut document, "impact\t{impact}")?;
        }
        plan_file::check_size(&document)?;
        Ok(Removal {
            snapshot,
            binding,
            plan,
            document,
            operation: self.operation(),
            command: self.command(),
            purge: self.purge,
            cleanup,
        })
    }
}

struct Binding {
    native: String,
    status_sha256: String,
    automatic_sha256: String,
    keep_sha256: String,
}

impl Binding {
    fn from_snapshot(snapshot: &Snapshot, work: &Path) -> Result<Self> {
        let staged = work.join("removal-binding");
        let hash = |contents: &str| -> Result<String> {
            fs::write(&staged, contents)?;
            sha256_file(&staged)
        };
        Ok(Self {
            native: snapshot.native.clone(),
            status_sha256: hash(&snapshot.status)?,
            automatic_sha256: hash(&snapshot.automatic)?,
            keep_sha256: hash(&snapshot.policy)?,
        })
    }

    fn check(&self, current: &Self, operation: Operation) -> Result<()> {
        for (field, expected, actual) in [
            ("native architecture", &self.native, &current.native),
            (
                "dpkg package state",
                &self.status_sha256,
                &current.status_sha256,
            ),
            (
                "install marks",
                &self.automatic_sha256,
                &current.automatic_sha256,
            ),
            ("keep policy", &self.keep_sha256, &current.keep_sha256),
        ] {
            if expected != actual {
                return Err(format!(
                    "stale {} plan: {field} changed; save a new plan",
                    operation.name()
                )
                .into());
            }
        }
        Ok(())
    }
}

struct Removal {
    snapshot: Snapshot,
    binding: Binding,
    plan: RemovalPlan,
    document: String,
    operation: Operation,
    command: &'static str,
    purge: bool,
    cleanup: bool,
}

impl Removal {
    fn action(&self) -> &'static str {
        if self.purge { "--purge" } else { "--remove" }
    }

    fn print(&self) {
        if self.plan.batch.is_empty() {
            if matches!(
                self.operation,
                Operation::Autoremove | Operation::AutoremovePurge
            ) {
                println!("No automatically installed packages are no longer required.");
            } else {
                println!("Nothing to remove.");
            }
            return;
        }
        let verb = if self.purge { "Purge" } else { "Remove" };
        for package in &self.plan.batch {
            println!("{verb} {}", package.label());
        }
        for impact in &self.plan.impacts {
            println!("  {impact}");
        }
        if !self.cleanup && !self.plan.candidates.is_empty() {
            println!("New orphans kept by this plan (use --with-new-orphans to include):");
            for package in &self.plan.candidates {
                println!("  {}", package.label());
            }
        }
    }

    fn keys(&self) -> Vec<String> {
        self.plan
            .batch
            .iter()
            .map(|package| package.key())
            .collect()
    }

    fn preflight(&self, root: &Path, locked: bool) -> Result<()> {
        if self.plan.batch.is_empty() {
            return Ok(());
        }
        let mut preview = dpkg(root);
        if locked {
            preview.env("DPKG_FRONTEND_LOCKED", "1");
        }
        run(preview
            .args(["--no-act", "--log=/dev/null", self.action(), "--"])
            .args(self.keys()))
        .map_err(|error| {
            format!("dpkg rejected the {} plan: {error}", self.operation.name()).into()
        })
    }

    fn execute_locked(&self, root: &Path, work: &Path) -> Result<()> {
        if self.plan.batch.is_empty() {
            return Ok(());
        }
        self.preflight(root, true)?;
        self.binding.check(
            &Binding::from_snapshot(&Snapshot::read(root)?, work)?,
            self.operation,
        )?;
        let mut expected = status_versions(&self.snapshot.status, &self.snapshot.native)?;
        for package in &self.plan.batch {
            let arch = if package.arch == "all" {
                &self.snapshot.native
            } else {
                &package.arch
            };
            expected.remove(&(package.name.clone(), arch.clone()));
        }
        let mut journal = Journal::open(root, self.operation, &self.document)?;
        println!("Transaction journal: {}", journal.path.display());
        journal.event("stage\t1\tstarted")?;
        let result = (|| {
            run(dpkg(root)
                .env("DPKG_FRONTEND_LOCKED", "1")
                .args([self.action(), "--"])
                .args(self.keys()))
            .map_err(|error| {
                format!(
                    "dpkg stopped during {} stage 1: {error}. Inspect dpkg status before retrying.",
                    self.operation.name()
                )
            })?;
            let current = fs::read_to_string(root.join(STATUS_PATH))?;
            if status_versions(&current, &self.snapshot.native)? != expected {
                return Err(format!(
                    "installed package state differs from the {} plan; inspect dpkg status",
                    self.operation.name()
                )
                .into());
            }
            journal.event("stage\t1\tcompleted")?;
            journal.event("package-marks\tstarted")?;
            Marks::read(root, &self.snapshot.native, &current)?.write(root)?;
            journal.event("package-marks\tcompleted")
        })();
        journal.finish(result)
    }
}

pub fn remove(
    package: &str,
    cleanup: bool,
    purge: bool,
    action: Action<'_>,
    root: &Path,
) -> Result<()> {
    split_package(package)?;
    transact(
        &Request {
            selection: Selection::Package {
                name: package,
                cleanup,
            },
            purge,
        },
        action,
        root,
    )
}

pub fn autoremove(purge: bool, action: Action<'_>, root: &Path) -> Result<()> {
    transact(
        &Request {
            selection: Selection::Orphans,
            purge,
        },
        action,
        root,
    )
}

fn transact(request: &Request<'_>, action: Action<'_>, root: &Path) -> Result<()> {
    let scratch = Scratch::new(&std::env::temp_dir())?;
    let lock = if matches!(action, Action::Apply) {
        Some(FrontendLock::acquire(root)?)
    } else {
        None
    };
    let removal = request.prepare(root, &scratch.path, None)?;
    removal.print();
    match action {
        Action::Preview => {
            removal.preflight(root, false)?;
            println!(
                "Preview only. Use {} with --plan-out FILE to save this plan.",
                removal.command
            );
        }
        Action::Save(path) => {
            removal.preflight(root, false)?;
            plan_file::save(path, &removal.document)?;
            println!(
                "Saved {} plan: {}",
                removal.operation.name(),
                path.display()
            );
        }
        Action::Apply => removal.execute_locked(root, &scratch.path)?,
    }
    drop(lock);
    Ok(())
}

pub fn apply(file: &PlanFile, root: &Path) -> Result<()> {
    let (request, binding) = Request::parse(file)?;
    let scratch = Scratch::new(&std::env::temp_dir())?;
    let _lock = FrontendLock::acquire(root)?;
    let removal = request.prepare(root, &scratch.path, Some(&binding))?;
    file.check(&removal.document)?;
    removal.print();
    removal.execute_locked(root, &scratch.path)
}

pub fn dispatch(package: &str, mut options: &[&str], root: &Path) -> Result<()> {
    let mut action = Action::Preview;
    let mut cleanup = false;
    let mut purge = false;
    let mut preview = false;
    while let Some((option, rest)) = options.split_first() {
        options = rest;
        match *option {
            "--plan" if !preview && matches!(action, Action::Preview | Action::Save(_)) => {
                preview = true
            }
            "--with-new-orphans" if !cleanup => cleanup = true,
            "--purge" if !purge => purge = true,
            "--plan-out" if matches!(action, Action::Preview) => {
                let (file, rest) = options
                    .split_first()
                    .ok_or("missing file after --plan-out")?;
                action = Action::Save(Path::new(file));
                options = rest;
            }
            "--apply" if !preview && matches!(action, Action::Preview) => action = Action::Apply,
            _ => return Err(format!("invalid or repeated remove option: {option}").into()),
        }
    }
    if matches!(action, Action::Apply) {
        root_required()?;
    }
    remove(package, cleanup, purge, action, root)
}

pub fn dispatch_autoremove(mut options: &[&str], root: &Path) -> Result<()> {
    let mut action = Action::Preview;
    let mut purge = false;
    let mut preview = false;
    while let Some((option, rest)) = options.split_first() {
        options = rest;
        match *option {
            "--plan" if !preview && matches!(action, Action::Preview | Action::Save(_)) => {
                preview = true
            }
            "--purge" if !purge => purge = true,
            "--plan-out" if matches!(action, Action::Preview) => {
                let (file, rest) = options
                    .split_first()
                    .ok_or("missing file after --plan-out")?;
                action = Action::Save(Path::new(file));
                options = rest;
            }
            "--apply" if !preview && matches!(action, Action::Preview) => action = Action::Apply,
            _ => return Err(format!("invalid or repeated autoremove option: {option}").into()),
        }
    }
    if matches!(action, Action::Apply) {
        root_required()?;
    }
    autoremove(purge, action, root)
}
