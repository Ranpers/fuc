use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Stdio};

use crate::control::{field, records};
use crate::{Result, command};

pub struct FrontendLock(Child);

impl FrontendLock {
    pub fn acquire(root: &Path) -> Result<Self> {
        // OFD byte-range locks conflict with the POSIX record locks used by dpkg.
        let child = command("flock")
            .args(["--fcntl", "--exclusive", "--nonblock"])
            .arg(root.join("var/lib/dpkg/lock-frontend"))
            .args(["/bin/sh", "-c", "printf 'locked\\n'; read -r release || :"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut guard = Self(child);
        let stdout = guard.0.stdout.take().ok_or("missing dpkg lock handshake")?;
        let mut ready = String::new();
        BufReader::new(stdout).read_line(&mut ready)?;
        if ready != "locked\n" {
            return Err(
                "cannot acquire dpkg frontend lock; check for another package manager".into(),
            );
        }
        Ok(guard)
    }
}

impl Drop for FrontendLock {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

pub fn status_versions(text: &str, native: &str) -> Result<HashMap<(String, String), String>> {
    let arch = |value: &str| {
        if value == "all" {
            native.to_owned()
        } else {
            value.to_owned()
        }
    };
    records(text)
        .filter(|record| {
            record
                .get("Status")
                .is_some_and(|status| status.ends_with(" ok installed"))
        })
        .map(|record| {
            Ok((
                (
                    field(&record, "Package")?.to_owned(),
                    arch(field(&record, "Architecture")?),
                ),
                field(&record, "Version")?.to_owned(),
            ))
        })
        .collect()
}
