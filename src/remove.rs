use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::control::{architecture, split_package};
use crate::marks::Marks;
use crate::plan_file::{self, Action, Journal, Operation, PlanFile, digest, header};
use crate::system::{RemovalPlan, STATUS_PATH, Snapshot, dpkg};
use crate::transaction::{FrontendLock, status_versions};
use crate::{Result, Scratch, root_required, run, sha256_file};

const FORMAT: &str = Operation::Remove.format();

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

    fn check(&self, current: &Self) -> Result<()> {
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
                return Err(format!("stale remove plan: {field} changed; save a new plan").into());
            }
        }
        Ok(())
    }
}

struct Request<'a> {
    package: &'a str,
    cleanup: bool,
}

impl<'a> Request<'a> {
    fn parse(file: &'a PlanFile) -> Result<(Self, Binding)> {
        let mut fields = file.fields();
        let package = header(&mut fields, "request")?;
        split_package(package)?;
        let cleanup = match header(&mut fields, "with-new-orphans")? {
            "yes" => true,
            "no" => false,
            _ => return Err("invalid cleanup choice in remove plan".into()),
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
        Ok((Self { package, cleanup }, binding))
    }

    fn prepare(&self, root: &Path, work: &Path, saved: Option<&Binding>) -> Result<Removal> {
        let snapshot = Snapshot::read(root)?;
        let binding = Binding::from_snapshot(&snapshot, work)?;
        if let Some(saved) = saved {
            saved.check(&binding)?;
        }
        let plan = snapshot.removal(self.package, self.cleanup)?;
        let mut document = format!(
            "{FORMAT}\nrequest\t{}\nwith-new-orphans\t{}\narchitecture\t{}\nstatus-sha256\t{}\nautomatic-sha256\t{}\nkeep-sha256\t{}\n",
            self.package,
            if self.cleanup { "yes" } else { "no" },
            binding.native,
            binding.status_sha256,
            binding.automatic_sha256,
            binding.keep_sha256,
        );
        writeln!(&mut document, "stage\t1")?;
        for package in &plan.batch {
            let reason = if package.key() == plan.target.key() {
                "explicit request"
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
            cleanup: self.cleanup,
        })
    }
}

struct Removal {
    snapshot: Snapshot,
    binding: Binding,
    plan: RemovalPlan,
    document: String,
    cleanup: bool,
}

impl Removal {
    fn print(&self) {
        for package in &self.plan.batch {
            println!("Remove {}", package.label());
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
        let mut preview = dpkg(root);
        if locked {
            preview.env("DPKG_FRONTEND_LOCKED", "1");
        }
        run(preview
            .args(["--no-act", "--log=/dev/null", "--remove", "--"])
            .args(self.keys()))
        .map_err(|error| format!("dpkg rejected the remove plan: {error}").into())
    }

    fn execute_locked(&self, root: &Path, work: &Path) -> Result<()> {
        self.preflight(root, true)?;
        self.binding
            .check(&Binding::from_snapshot(&Snapshot::read(root)?, work)?)?;
        let mut expected = status_versions(&self.snapshot.status, &self.snapshot.native)?;
        for package in &self.plan.batch {
            let arch = if package.arch == "all" {
                &self.snapshot.native
            } else {
                &package.arch
            };
            expected.remove(&(package.name.clone(), arch.clone()));
        }
        let mut journal = Journal::open(root, Operation::Remove, &self.document)?;
        println!("Transaction journal: {}", journal.path.display());
        journal.event("stage\t1\tstarted")?;
        let result = (|| {
            run(dpkg(root).env("DPKG_FRONTEND_LOCKED", "1").args(["--remove", "--"]).args(self.keys()))
                .map_err(|error| format!("dpkg stopped during remove stage 1: {error}. Inspect dpkg status before retrying."))?;
            let current = fs::read_to_string(root.join(STATUS_PATH))?;
            if status_versions(&current, &self.snapshot.native)? != expected {
                return Err(
                    "installed package state differs from the remove plan; inspect dpkg status"
                        .into(),
                );
            }
            journal.event("stage\t1\tcompleted")?;
            journal.event("package-marks\tstarted")?;
            Marks::read(root, &self.snapshot.native, &current)?.write(root)?;
            journal.event("package-marks\tcompleted")
        })();
        journal.finish(result)
    }
}

pub fn remove(package: &str, cleanup: bool, action: Action<'_>, root: &Path) -> Result<()> {
    split_package(package)?;
    let scratch = Scratch::new(&std::env::temp_dir())?;
    let lock = if matches!(action, Action::Apply) {
        Some(FrontendLock::acquire(root)?)
    } else {
        None
    };
    let removal = Request { package, cleanup }.prepare(root, &scratch.path, None)?;
    removal.print();
    match action {
        Action::Preview => {
            removal.preflight(root, false)?;
            println!("Preview only. Use remove PACKAGE --plan-out FILE to save this plan.");
        }
        Action::Save(path) => {
            removal.preflight(root, false)?;
            plan_file::save(path, &removal.document)?;
            println!("Saved remove plan: {}", path.display());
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
    let mut preview = false;
    while let Some((option, rest)) = options.split_first() {
        options = rest;
        match *option {
            "--plan" if !preview && matches!(action, Action::Preview | Action::Save(_)) => {
                preview = true
            }
            "--with-new-orphans" if !cleanup => cleanup = true,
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
    remove(package, cleanup, action, root)
}
