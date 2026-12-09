use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{Result, Scratch};

const MAX_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Install,
    LocalInstall,
    Remove,
    Purge,
    Autoremove,
    AutoremovePurge,
    Upgrade,
    FullUpgrade,
    Repair,
}

impl Operation {
    pub fn name(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::LocalInstall => "local-install",
            Self::Remove => "remove",
            Self::Purge => "purge",
            Self::Autoremove => "autoremove",
            Self::AutoremovePurge => "autoremove-purge",
            Self::Upgrade => "upgrade",
            Self::FullUpgrade => "full-upgrade",
            Self::Repair => "repair",
        }
    }

    pub const fn format(self) -> &'static str {
        match self {
            Self::Install => "fuc-install-plan-v1",
            Self::LocalInstall => "fuc-local-install-plan-v1",
            Self::Remove => "fuc-remove-plan-v1",
            Self::Purge => "fuc-purge-plan-v1",
            Self::Autoremove => "fuc-autoremove-plan-v1",
            Self::AutoremovePurge => "fuc-autoremove-purge-plan-v1",
            Self::Upgrade => "fuc-upgrade-plan-v1",
            Self::FullUpgrade => "fuc-full-upgrade-plan-v1",
            Self::Repair => "fuc-repair-plan-v1",
        }
    }
}

pub enum Action<'a> {
    Preview,
    Save(&'a Path),
    Apply,
}

pub struct PlanFile {
    pub operation: Operation,
    document: String,
}

impl PlanFile {
    pub fn read(path: &Path) -> Result<Self> {
        check_file(&fs::metadata(path)?)?;
        let file = File::open(path)?;
        check_file(&file.metadata()?)?;
        let mut document = String::new();
        file.take(MAX_BYTES + 1).read_to_string(&mut document)?;
        check_size(&document)?;
        let format = document.lines().next();
        let operation = [
            Operation::Install,
            Operation::LocalInstall,
            Operation::Remove,
            Operation::Purge,
            Operation::Autoremove,
            Operation::AutoremovePurge,
            Operation::Upgrade,
            Operation::FullUpgrade,
            Operation::Repair,
        ]
        .into_iter()
        .find(|operation| format == Some(operation.format()))
        .ok_or("unsupported plan format")?;
        Ok(Self {
            operation,
            document,
        })
    }

    pub fn fields(&self) -> impl Iterator<Item = &str> {
        self.document.lines().skip(1)
    }

    pub fn check(&self, expected: &str) -> Result<()> {
        if self.document != expected {
            return Err(
                "saved plan content does not match the validated transaction; save a new plan"
                    .into(),
            );
        }
        Ok(())
    }
}

fn check_file(metadata: &fs::Metadata) -> Result<()> {
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return Err("plan must be a regular file within the size limit".into());
    }
    Ok(())
}

pub fn check_size(document: &str) -> Result<()> {
    if document.len() as u64 > MAX_BYTES {
        return Err("plan exceeds the size limit".into());
    }
    Ok(())
}

pub fn header<'a>(lines: &mut impl Iterator<Item = &'a str>, name: &str) -> Result<&'a str> {
    let line = lines
        .next()
        .ok_or_else(|| format!("missing {name} in plan"))?;
    match line.split_once('\t') {
        Some((field, value)) if field == name && !value.is_empty() => Ok(value),
        _ => Err(format!("invalid {name} in plan").into()),
    }
}

pub fn digest(value: &str) -> Result<String> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("invalid SHA-256 in plan".into());
    }
    Ok(value.to_owned())
}

pub fn save(path: &Path, document: &str) -> Result<()> {
    check_size(document)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let scratch = Scratch::new(parent)?;
    let staged = scratch.path.join("plan");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)?;
    file.write_all(document.as_bytes())?;
    file.sync_all()?;
    fs::hard_link(&staged, path)
        .map_err(|error| format!("cannot save plan to {}: {error}", path.display()))?;
    Ok(())
}

pub struct Journal {
    pub path: PathBuf,
    file: File,
}

impl Journal {
    pub fn open(root: &Path, operation: Operation, document: &str) -> Result<Self> {
        let directory = root.join("var/lib/fuc/transactions");
        fs::create_dir_all(&directory)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let name = operation.name();
        let path = directory.join(format!("{name}-{now}-{}.log", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        writeln!(
            &mut file,
            "fuc-{name}-journal-v1\nbegin-plan\n{document}end-plan"
        )?;
        file.sync_all()?;
        File::open(directory)?.sync_all()?;
        Ok(Self { path, file })
    }

    pub fn event(&mut self, event: &str) -> Result<()> {
        writeln!(&mut self.file, "{}", event.replace(['\n', '\r'], " "))?;
        self.file.sync_all()?;
        Ok(())
    }

    pub fn finish(&mut self, result: Result<()>) -> Result<()> {
        match result {
            Ok(()) => self.event("transaction\tcompleted"),
            Err(error) => {
                self.event(&format!("transaction\tfailed\t{error}"))
                    .map_err(|log_error| {
                        format!("{error}; could not finish transaction journal: {log_error}")
                    })?;
                Err(error)
            }
        }
    }
}
