use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::control::{Record, field, records, version_cmp};
use crate::{Result, capture, command};

#[derive(Clone, Copy)]
pub enum Intent {
    Explicit,
    Automatic,
}

pub fn protected(record: &Record<'_>, intent: Intent) -> bool {
    record.get("Essential") == Some(&"yes")
        || record.get("Protected") == Some(&"yes")
        || record.get("Priority") == Some(&"required")
        || (matches!(intent, Intent::Automatic) && record.get("Priority") == Some(&"important"))
}

pub fn is_automatic(name: &str, arch: &str, automatic: &HashSet<&str>, native: &str) -> bool {
    ((arch == native || arch == "all") && automatic.contains(name))
        || automatic.contains(format!("{name}:{arch}").as_str())
}

pub struct Policy<'a> {
    pub keep: &'a HashSet<&'a str>,
    pub automatic: &'a HashSet<&'a str>,
    pub native: &'a str,
    pub kernels: &'a Kernels,
}

impl Policy<'_> {
    pub fn refusal(
        &self,
        name: &str,
        arch: &str,
        held: bool,
        protected: bool,
        intent: Intent,
    ) -> Option<&'static str> {
        if held {
            Some("on hold")
        } else if protected {
            Some("protected system package")
        } else if self.keep.contains(name) || self.keep.contains(format!("{name}:{arch}").as_str())
        {
            Some("listed in the keep policy")
        } else if let Some(reason) = self.kernels.reason(name, arch) {
            Some(reason)
        } else if matches!(intent, Intent::Automatic)
            && !is_automatic(name, arch, self.automatic, self.native)
        {
            Some("manually installed")
        } else {
            None
        }
    }
}

#[cfg(test)]
impl<'a> Policy<'a> {
    pub fn without_kernels(
        keep: &'a HashSet<&'a str>,
        automatic: &'a HashSet<&'a str>,
        native: &'a str,
    ) -> Self {
        static EMPTY: std::sync::LazyLock<Kernels> = std::sync::LazyLock::new(Kernels::default);
        Self {
            keep,
            automatic,
            native,
            kernels: &EMPTY,
        }
    }
}

#[derive(Default)]
pub struct Kernels(BTreeMap<String, &'static str>);

impl Kernels {
    pub fn read(root: &Path, status: &str, native: &str) -> Result<Self> {
        let running = (root == Path::new("/"))
            .then(|| capture(command("uname").arg("-r")).ok())
            .flatten();
        Self::detect(root, status, native, running.as_deref().map(str::trim))
    }

    pub fn detect(root: &Path, status: &str, native: &str, running: Option<&str>) -> Result<Self> {
        let mut images = Vec::new();
        for record in records(status) {
            if !record
                .get("Status")
                .is_some_and(|status| status.ends_with(" ok installed"))
            {
                continue;
            }
            let name = field(&record, "Package")?;
            let Some(release) = kernel_release(name) else {
                continue;
            };
            let arch = field(&record, "Architecture")?;
            images.push((name, arch, field(&record, "Version")?, release));
        }
        let native_image = |arch: &str| arch == native || arch == "all";
        let running = running.filter(|running| {
            images
                .iter()
                .any(|&(_, arch, _, release)| native_image(arch) && release == *running)
        });
        let mut backup = None;
        if let Some(running) = running {
            for &(_, arch, version, release) in &images {
                if native_image(arch)
                    && release != running
                    && boot_files(root, release)?
                    && backup.is_none_or(|(current, abi)| {
                        version_cmp(version, current).then(release.cmp(abi)).is_gt()
                    })
                {
                    backup = Some((version, release));
                }
            }
        }
        let mut protected = BTreeMap::new();
        for (name, arch, version, release) in images {
            let reason = match (running, backup) {
                (Some(running), _) if release == running => "running kernel",
                (_, Some((_, backup))) if release == backup => "backup kernel",
                (None, _) => "kernel retained because the running kernel is unknown",
                (_, None) => "kernel retained because no complete backup is available",
                (_, Some((backup_version, _))) if version_cmp(version, backup_version).is_gt() => {
                    "newer kernel retained until its boot files are complete"
                }
                _ => continue,
            };
            protected.insert(format!("{name}:{arch}"), reason);
        }
        Ok(Self(protected))
    }

    fn reason(&self, name: &str, arch: &str) -> Option<&'static str> {
        self.0.get(format!("{name}:{arch}").as_str()).copied()
    }

    pub fn notes(&self) -> impl Iterator<Item = String> + '_ {
        self.0
            .iter()
            .map(|(package, reason)| format!("{package} [{reason}]"))
    }

    pub fn binding(&self, keep: &str) -> String {
        let mut binding = keep.to_owned();
        for note in self.notes() {
            binding.push('\0');
            binding.push_str(&note);
        }
        binding
    }
}

fn kernel_release(name: &str) -> Option<&str> {
    let release = name
        .strip_prefix("linux-image-")
        .or_else(|| name.strip_prefix("linux-binary-"))?;
    let release = release.strip_prefix("unsigned-").unwrap_or(release);
    let release = release.strip_suffix("-unsigned").unwrap_or(release);
    (release.starts_with(|c: char| c.is_ascii_digit())
        && release.contains('-')
        && !release.ends_with("-dbg")
        && !release.ends_with("-dbgsym")
        && crate::control::package_name(release))
    .then_some(release)
}

fn boot_files(root: &Path, release: &str) -> Result<bool> {
    let present = |name| match fs::metadata(root.join(format!("boot/{name}-{release}"))) {
        Ok(meta) => Ok(meta.is_file() && meta.len() > 0),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::PermissionDenied
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    };
    Ok((present("vmlinuz")? || present("vmlinux")?) && present("initrd.img")?)
}
