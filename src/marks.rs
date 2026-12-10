use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Stdio;

use crate::control::{architecture, field, records, split_package};
use crate::system::{STATUS_PATH, dpkg};
use crate::transaction::{FrontendLock, status_versions};
use crate::{Result, Scratch, capture, root_required};

const STORE: &str = "var/lib/fuc/auto-installed";
const APT_MARKS: &str = "var/lib/apt/extended_states";
const FORMAT: &str = "fuc-auto-installed";

#[derive(Default)]
pub struct Marks {
    automatic: BTreeSet<(String, String)>,
}

fn effective_arch<'a>(arch: &'a str, native: &'a str) -> &'a str {
    if arch == "all" { native } else { arch }
}

impl Marks {
    pub fn read(root: &Path, native: &str, status: &str) -> Result<Self> {
        let mut marks = match fs::read_to_string(root.join(STORE)) {
            Ok(text) => Self::parse(&text, native)?,
            Err(error) if error.kind() == ErrorKind::NotFound => Self::default(),
            Err(error) => return Err(error.into()),
        };
        marks.retain_present(native, status);
        Ok(marks)
    }

    fn retain_present(&mut self, native: &str, status: &str) {
        // An interrupted unpack or configuration must not lose an automatic mark.
        let present: BTreeSet<_> = records(status)
            .filter_map(|record| {
                let state = record.get("Status")?.split_whitespace().nth(2)?;
                if matches!(state, "not-installed" | "config-files") {
                    return None;
                }
                Some((
                    (*record.get("Package")?).to_owned(),
                    effective_arch(record.get("Architecture")?, native).to_owned(),
                ))
            })
            .collect();
        self.automatic.retain(|key| present.contains(key));
    }

    fn parse(text: &str, native: &str) -> Result<Self> {
        let mut lines = text.lines();
        if lines.next() != Some(FORMAT) {
            return Err("invalid fuc package-mark file header".into());
        }
        let mut marks = Self::default();
        for line in lines {
            let (name, arch) = split_package(line)?;
            let arch = arch.ok_or("architecture missing in fuc package-mark file")?;
            marks.set(name, arch, native, true);
        }
        Ok(marks)
    }

    pub fn set(&mut self, name: &str, arch: &str, native: &str, automatic: bool) {
        let key = (name.to_owned(), effective_arch(arch, native).to_owned());
        if automatic {
            self.automatic.insert(key);
        } else {
            self.automatic.remove(&key);
        }
    }

    pub fn canonical(&self, native: &str) -> String {
        self.automatic
            .iter()
            .map(|(name, arch)| display_name(name, arch, native))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn write(&self, root: &Path) -> Result<()> {
        let destination = root.join(STORE);
        let directory = destination.parent().ok_or("missing fuc state directory")?;
        fs::create_dir_all(directory)?;
        let scratch = Scratch::new(directory)?;
        let staged = scratch.path.join("marks");
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o644)
            .open(&staged)?;
        writeln!(file, "{FORMAT}")?;
        for (name, arch) in &self.automatic {
            writeln!(file, "{name}:{arch}")?;
        }
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.sync_all()?;
        fs::rename(staged, &destination)?;
        File::open(directory)?.sync_all()?;
        Ok(())
    }
}

fn import_apt(root: &Path, native: &str, status: &str) -> Result<()> {
    let destination = root.join(STORE);
    if destination.try_exists()? {
        outln!("Existing fuc package marks: {}", destination.display())?;
        return Ok(());
    }

    let input = match fs::read_to_string(root.join(APT_MARKS)) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err("APT package-mark file was not found".into());
        }
        Err(error) => return Err(error.into()),
    };
    let mut marks = Marks::default();
    for record in records(&input) {
        let Some(value) = record.get("Auto-Installed") else {
            continue;
        };
        let (name, qualifier) = split_package(field(&record, "Package")?)?;
        let arch = record
            .get("Architecture")
            .copied()
            .or(qualifier)
            .unwrap_or(native);
        let arch = if arch == "any" { native } else { arch };
        if !architecture(arch) {
            return Err(
                format!("invalid architecture in the APT installation mark for {name}").into(),
            );
        }
        match *value {
            "1" => marks.set(name, arch, native, true),
            "0" => marks.set(name, arch, native, false),
            _ => return Err(format!("invalid APT installation mark for {name}: {value}").into()),
        }
    }
    marks.retain_present(native, status);
    marks.write(root)?;
    outln!(
        "Imported {} automatic package marks into {}",
        marks.automatic.len(),
        destination.display()
    )?;
    Ok(())
}

fn display_name(name: &str, arch: &str, native: &str) -> String {
    if effective_arch(arch, native) == native {
        name.to_owned()
    } else {
        format!("{name}:{arch}")
    }
}

fn selections(root: &Path, packages: &[String], selection: &str) -> Result<()> {
    let mut child = dpkg(root)
        .env("DPKG_FRONTEND_LOCKED", "1")
        .arg("--set-selections")
        .stdin(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().ok_or("missing dpkg input")?;
    let result = packages
        .iter()
        .try_for_each(|package| writeln!(input, "{package}\t{selection}"));
    drop(input);
    let status = child.wait()?;
    result?;
    if !status.success() {
        return Err(format!("dpkg --set-selections exited with {status}").into());
    }
    Ok(())
}

pub fn dispatch(mode: &str, requests: &[&str], root: &Path) -> Result<()> {
    let mut lock = None;
    match mode {
        "showauto" | "showmanual" | "showhold" | "import-apt" if !requests.is_empty() => {
            return Err(format!("mark {mode} takes no package names").into());
        }
        "auto" | "manual" | "hold" | "unhold" if requests.is_empty() => {
            return Err(format!("mark {mode} requires installed package names").into());
        }
        "showauto" | "showmanual" | "showhold" => {}
        "import-apt" | "auto" | "manual" | "hold" | "unhold" => {
            root_required()?;
            lock = Some(FrontendLock::acquire(root)?);
        }
        _ => return Err(format!("unknown mark operation {mode}").into()),
    }
    let status = fs::read_to_string(root.join(STATUS_PATH))?;
    let native = capture(dpkg(root).arg("--print-architecture"))?
        .trim()
        .to_owned();
    if mode == "import-apt" {
        return import_apt(root, &native, &status);
    }
    let mut marks = Marks::read(root, &native, &status)?;
    let installed = status_versions(&status, &native)?;
    match mode {
        "showauto" => {
            let names: BTreeSet<_> = installed
                .keys()
                .filter(|key| marks.automatic.contains(*key))
                .map(|(name, arch)| display_name(name, arch, &native))
                .collect();
            for name in names {
                outln!("{name}")?;
            }
        }
        "showmanual" => {
            let names: BTreeSet<_> = installed
                .keys()
                .filter(|key| !marks.automatic.contains(*key))
                .map(|(name, arch)| display_name(name, arch, &native))
                .collect();
            for name in names {
                outln!("{name}")?;
            }
        }
        "showhold" => {
            let mut names = BTreeSet::new();
            for record in records(&status).filter(|record| {
                record
                    .get("Status")
                    .is_some_and(|value| value.starts_with("hold "))
            }) {
                names.insert(display_name(
                    field(&record, "Package")?,
                    field(&record, "Architecture")?,
                    &native,
                ));
            }
            for name in names {
                outln!("{name}")?;
            }
        }
        "auto" | "manual" | "hold" | "unhold" => {
            let mut selected = BTreeSet::new();
            for request in requests {
                let (name, arch) = split_package(request)?;
                let mut matching = installed.keys().filter(|(candidate, candidate_arch)| {
                    candidate == name
                        && arch.is_none_or(|arch| effective_arch(arch, &native) == candidate_arch)
                });
                let key = matching
                    .next()
                    .ok_or_else(|| format!("{request} is not installed"))?;
                if matching.next().is_some() {
                    return Err(format!(
                        "multiple architectures of {request} are installed; specify name:arch"
                    )
                    .into());
                }
                selected.insert(key);
            }
            if mode == "auto" || mode == "manual" {
                for (name, arch) in &selected {
                    marks.set(name, arch, &native, mode == "auto");
                }
                marks.write(root)?;
                for (name, arch) in selected {
                    outln!("{name}:{arch} {mode}")?;
                }
            } else {
                let packages: Vec<_> = selected
                    .into_iter()
                    .map(|(name, arch)| display_name(name, arch, &native))
                    .collect();
                selections(
                    root,
                    &packages,
                    if mode == "hold" { "hold" } else { "install" },
                )?;
                for package in packages {
                    outln!("{package} {mode}")?;
                }
            }
        }
        _ => unreachable!("all mark operations are validated"),
    }
    drop(lock);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_apt_marks_only_on_request() -> Result<()> {
        let work = Scratch::new(&std::env::temp_dir())?;
        let root = &work.path;
        fs::create_dir_all(root.join("var/lib/apt"))?;
        fs::write(
            root.join(APT_MARKS),
            "Package: aa-all\nArchitecture: amd64\nAuto-Installed: 1\n\nPackage: aa-foreign\nArchitecture: i386\nAuto-Installed: 1\n\nPackage: aa-gone\nArchitecture: amd64\nAuto-Installed: 1\n",
        )?;
        fs::create_dir_all(root.join("var/lib/fuc"))?;
        fs::write(
            root.join("var/lib/fuc/auto-installed-v1"),
            "fuc-auto-installed-v1\naa-foreign:i386\n",
        )?;
        let status = "Package: aa-all\nArchitecture: all\nStatus: install ok installed\nVersion: 1\n\nPackage: aa-foreign\nArchitecture: i386\nStatus: install ok installed\nVersion: 1\n";
        assert!(
            Marks::read(root, "amd64", status)?
                .canonical("amd64")
                .is_empty()
        );
        assert!(!root.join(STORE).exists());

        import_apt(root, "amd64", status)?;
        let mut marks = Marks::read(root, "amd64", status)?;
        assert_eq!(marks.canonical("amd64"), "aa-all\naa-foreign:i386");
        marks.set("aa-all", "all", "amd64", false);
        marks.write(root)?;
        import_apt(root, "amd64", status)?;
        assert_eq!(
            Marks::read(root, "amd64", status)?.canonical("amd64"),
            "aa-foreign:i386"
        );
        fs::write(root.join(STORE), "fuc-auto-installed-v1\naa-all:amd64\n")?;
        assert!(Marks::read(root, "amd64", status).is_err());
        Ok(())
    }

    #[test]
    fn retains_automatic_marks_during_unfinished_configuration() -> Result<()> {
        let work = Scratch::new(&std::env::temp_dir())?;
        let mut marks = Marks::default();
        marks.set("aa-repair", "all", "amd64", true);
        marks.set("aa-removed", "amd64", "amd64", true);
        marks.write(&work.path)?;

        let status = "Package: aa-repair\nArchitecture: all\nStatus: install ok half-configured\nVersion: 1\n\nPackage: aa-removed\nArchitecture: amd64\nStatus: deinstall ok config-files\nVersion: 1\n";
        let marks = Marks::read(&work.path, "amd64", status)?;
        assert_eq!(marks.canonical("amd64"), "aa-repair");
        marks.write(&work.path)?;
        let configured = status.replace("ok half-configured", "ok installed");
        assert_eq!(
            Marks::read(&work.path, "amd64", &configured)?.canonical("amd64"),
            "aa-repair"
        );
        Ok(())
    }
}
