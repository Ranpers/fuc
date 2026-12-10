//! Rollback protection and cache-file hygiene.
//!
//! Signed repository metadata can be genuine and still be old. The watermark
//! records the newest Release date accepted for each source so that a replayed
//! index is refused even after the bundle cache is lost or damaged, and so that
//! the refusal does not depend on the signatures still verifying.
//!
//! The cache holds the watermark, so the directory and its files must not be
//! writable by other users. Everything here fails closed.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::{Result, Scratch, sha256_bytes};

const WATERMARK: &str = "release-watermark";
const FORMAT: &str = "fuc-release-watermark";
const MAX_BYTES: u64 = 64 * 1024;
const MAX_ENTRIES: usize = 1024;

type Key = (String, String);

/// Creates the cache directory when it is missing and checks the result.
pub fn prepare_cache(cache: &Path) -> Result<()> {
    match fs::metadata(cache) {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(cache)?;
        }
        Err(error) => return Err(error.into()),
    }
    verify_cache(cache)
}

/// Rejects a cache directory that other users can replace files in.
pub fn verify_cache(cache: &Path) -> Result<()> {
    let metadata = fs::metadata(cache).map_err(|error| {
        format!(
            "cannot read cache {}: {error}; run fuc update",
            cache.display()
        )
    })?;
    if !metadata.is_dir() {
        return Err(format!("cache {} is not a directory", cache.display()).into());
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(format!(
            "cache directory {} is writable by other users; run chmod go-w on it",
            cache.display()
        )
        .into());
    }
    Ok(())
}

/// Opens a regular file that no other user can have replaced.
///
/// Returns `Ok(None)` when the file does not exist. Symbolic links, shared
/// write permission, oversized files, and a file that changed between the
/// metadata check and the open are all refused.
pub fn open_private(path: &Path, limit: u64) -> Result<Option<File>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.file_type().is_file() {
        return Err(format!("{} must be a regular file", path.display()).into());
    }
    if metadata.len() > limit {
        return Err(format!(
            "{} exceeds the {limit} byte limit; run fuc update",
            path.display()
        )
        .into());
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(format!(
            "{} is writable by other users; run chmod go-w on it",
            path.display()
        )
        .into());
    }
    let file = File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
        return Err(format!("{} was replaced while it was opened", path.display()).into());
    }
    Ok(Some(file))
}

pub fn stamp(file: &File) -> Result<String> {
    let meta = file.metadata()?;
    Ok(format!(
        "{}:{}:{}:{}:{}:{}:{}",
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec()
    ))
}

pub fn watermark_file(cache: &Path) -> Result<Option<File>> {
    open_private(&cache.join(WATERMARK), MAX_BYTES)
}

/// The newest signed Release date accepted for each source.
pub struct Watermark {
    path: PathBuf,
    dates: BTreeMap<Key, u64>,
    bundle: Option<String>,
}

impl Watermark {
    pub fn load(cache: &Path) -> Result<Self> {
        let path = cache.join(WATERMARK);
        let Some(file) = watermark_file(cache)? else {
            return Ok(Self {
                path,
                dates: BTreeMap::new(),
                bundle: None,
            });
        };
        let mut document = String::new();
        file.take(MAX_BYTES + 1).read_to_string(&mut document)?;
        if document.len() as u64 > MAX_BYTES {
            return Err(unusable(&path, "the file exceeds the size limit"));
        }
        let (dates, bundle) = parse(&document, &path)?;
        Ok(Self {
            path,
            dates,
            bundle,
        })
    }

    /// Refuses a Release that is older than the one already accepted.
    pub fn check(&self, uri: &str, suite: &str, date: u64) -> Result<()> {
        let Some(&recorded) = self.dates.get(&(uri.to_owned(), suite.to_owned())) else {
            return Ok(());
        };
        if date >= recorded {
            return Ok(());
        }
        Err(format!(
            "refusing to roll back signed metadata for {uri} {suite}: the Release is dated {date} \
             but {recorded} was already accepted; check the system clock"
        )
        .into())
    }

    /// Records a date, keeping whichever value is newer.
    pub fn record(&mut self, uri: &str, suite: &str, date: u64) {
        let recorded = self
            .dates
            .entry((uri.to_owned(), suite.to_owned()))
            .or_insert(date);
        *recorded = (*recorded).max(date);
    }

    /// The digest of the bundle written with the recorded dates.
    pub fn bundle(&self) -> Option<&str> {
        self.bundle.as_deref()
    }

    pub fn set_bundle(&mut self, digest: &str) {
        self.bundle = Some(digest.to_owned());
    }

    pub fn store(&self) -> Result<()> {
        if self.dates.len() > MAX_ENTRIES {
            return Err(format!(
                "package index watermark {} lists more than {MAX_ENTRIES} sources",
                self.path.display()
            )
            .into());
        }
        let header = format!("{FORMAT}\n");
        let mut body = String::new();
        for ((uri, suite), date) in &self.dates {
            writeln!(body, "{date}\t{uri}\t{suite}")?;
        }
        if let Some(bundle) = &self.bundle {
            writeln!(body, "bundle\t{bundle}")?;
        }
        let checksum = sha256_bytes(format!("{header}{body}").as_bytes())?;
        if (header.len() + checksum.len() + body.len() + 1) as u64 > MAX_BYTES {
            return Err(format!(
                "package index watermark {} exceeds the size limit",
                self.path.display()
            )
            .into());
        }
        let directory = self.path.parent().ok_or("missing watermark directory")?;
        let scratch = Scratch::new(directory)?;
        let staged = scratch.path.join(WATERMARK);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&staged)?;
        write!(file, "{header}{checksum}\n{body}")?;
        file.sync_all()?;
        fs::rename(&staged, &self.path)?;
        File::open(directory)?.sync_all()?;
        Ok(())
    }
}

fn parse(document: &str, path: &Path) -> Result<(BTreeMap<Key, u64>, Option<String>)> {
    let (header, rest) = document
        .split_once('\n')
        .ok_or_else(|| unusable(path, "missing header"))?;
    if header != FORMAT {
        return Err(unusable(path, "unsupported format"));
    }
    let (checksum, body) = rest
        .split_once('\n')
        .ok_or_else(|| unusable(path, "missing checksum"))?;
    if checksum.len() != 64
        || !checksum
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(unusable(path, "invalid checksum"));
    }
    if sha256_bytes(format!("{header}\n{body}").as_bytes())? != checksum {
        return Err(unusable(path, "checksum mismatch"));
    }
    let mut dates = BTreeMap::new();
    let mut bundle = None;
    for line in body.lines() {
        let mut fields = line.split('\t');
        let (first, second, third, fourth) =
            (fields.next(), fields.next(), fields.next(), fields.next());
        if fourth.is_some() {
            return Err(unusable(path, "malformed entry"));
        }
        if first == Some("bundle") {
            let (Some(digest), None) = (second, third) else {
                return Err(unusable(path, "malformed entry"));
            };
            if !valid_digest(digest) {
                return Err(unusable(path, "invalid bundle digest"));
            }
            if bundle.replace(digest.to_owned()).is_some() {
                return Err(unusable(path, "duplicate bundle digest"));
            }
            continue;
        }
        let (Some(date), Some(uri), Some(suite)) = (first, second, third) else {
            return Err(unusable(path, "malformed entry"));
        };
        let date = date
            .parse::<u64>()
            .map_err(|_| unusable(path, "invalid date"))?;
        if uri.is_empty()
            || suite.is_empty()
            || uri.chars().chain(suite.chars()).any(char::is_control)
        {
            return Err(unusable(path, "invalid source"));
        }
        if dates
            .insert((uri.to_owned(), suite.to_owned()), date)
            .is_some()
        {
            return Err(unusable(path, "duplicate source"));
        }
        if dates.len() > MAX_ENTRIES {
            return Err(unusable(path, "too many sources"));
        }
    }
    Ok((dates, bundle))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn unusable(path: &Path, detail: &str) -> Box<dyn std::error::Error> {
    format!(
        "package index watermark {} is unusable: {detail}; delete it only to reset rollback protection",
        path.display()
    )
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const SOURCE: &str = "https://example.invalid";

    fn private_file(path: &Path, contents: &str) -> Result<()> {
        fs::write(path, contents)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
        Ok(())
    }

    #[test]
    fn refuses_a_replayed_release_and_keeps_the_newest_date() -> Result<()> {
        let work = Scratch::new(&std::env::temp_dir())?;
        let cache = work.path.join("cache");
        prepare_cache(&cache)?;
        let mut watermark = Watermark::load(&cache)?;
        assert!(watermark.check(SOURCE, "trixie", 10).is_ok());
        watermark.record(SOURCE, "trixie", 200);
        watermark.record(SOURCE, "trixie", 100);
        let digest = "b".repeat(64);
        watermark.set_bundle(&digest);
        watermark.store()?;

        let stored = Watermark::load(&cache)?;
        assert_eq!(
            stored.dates.get(&(SOURCE.to_owned(), "trixie".to_owned())),
            Some(&200)
        );
        assert_eq!(stored.bundle(), Some(digest.as_str()));
        assert!(stored.check(SOURCE, "trixie", 200).is_ok());
        assert!(stored.check(SOURCE, "trixie", 201).is_ok());
        assert!(stored.check(SOURCE, "trixie", 199).is_err());
        assert!(stored.check(SOURCE, "trixie-updates", 1).is_ok());
        Ok(())
    }

    #[test]
    fn rejects_a_damaged_watermark() -> Result<()> {
        let work = Scratch::new(&std::env::temp_dir())?;
        let cache = work.path.join("cache");
        prepare_cache(&cache)?;
        let path = cache.join(WATERMARK);
        let header = format!("{FORMAT}\n");
        let body = format!("200\t{SOURCE}\ttrixie\n");
        let checksum = sha256_bytes(format!("{header}{body}").as_bytes())?;
        private_file(&path, &format!("{header}{checksum}\n{body}"))?;
        assert!(Watermark::load(&cache)?.bundle().is_none());

        private_file(
            &path,
            &format!("{header}{checksum}\n201\t{SOURCE}\ttrixie\n"),
        )?;
        assert!(Watermark::load(&cache).is_err());
        private_file(&path, "garbage")?;
        assert!(Watermark::load(&cache).is_err());

        let invalid = "bundle\tnot-a-digest\n";
        let checksum = sha256_bytes(format!("{header}{invalid}").as_bytes())?;
        private_file(&path, &format!("{header}{checksum}\n{invalid}"))?;
        assert!(Watermark::load(&cache).is_err());
        Ok(())
    }

    #[test]
    fn refuses_a_symlinked_or_shared_watermark() -> Result<()> {
        let work = Scratch::new(&std::env::temp_dir())?;
        let cache = work.path.join("cache");
        prepare_cache(&cache)?;
        let target = work.path.join("outside");
        private_file(&target, "not a watermark")?;
        symlink(&target, cache.join(WATERMARK))?;
        assert!(Watermark::load(&cache).is_err());
        fs::remove_file(cache.join(WATERMARK))?;

        let mut watermark = Watermark::load(&cache)?;
        watermark.record(SOURCE, "trixie", 1);
        watermark.store()?;
        let path = cache.join(WATERMARK);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666))?;
        assert!(Watermark::load(&cache).is_err());
        Ok(())
    }

    #[test]
    fn creates_a_private_cache_and_refuses_a_shared_one() -> Result<()> {
        let work = Scratch::new(&std::env::temp_dir())?;
        let cache = work.path.join("nested").join("cache");
        prepare_cache(&cache)?;
        assert_eq!(fs::metadata(&cache)?.mode() & 0o777, 0o700);
        assert!(verify_cache(&cache).is_ok());
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o777))?;
        assert!(verify_cache(&cache).is_err());
        Ok(())
    }
}
