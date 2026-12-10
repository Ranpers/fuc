//! Advisory data rebuilt from authenticated indexes for queries and previews.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::Sources;
use crate::policy::Policy;
use crate::repo::{self, ScanValidity};
use crate::{Result, Scratch, capture, command, sha256_bytes, sha256_chunks, trust};

#[derive(PartialEq, Eq)]
pub struct Identity<'a> {
    native: &'a str,
    generation: String,
    configuration: String,
}

impl<'a> Identity<'a> {
    pub fn read(cache: &Path, native: &'a str, policy: &Policy) -> Result<Self> {
        let trust = Sources::load(native)?.trust()?;
        let configuration = match policy.digest() {
            Some(pin) => sha256_bytes(format!("{trust}\n{pin}").as_bytes())?,
            None => trust,
        };
        Ok(Self {
            native,
            generation: repo::cache_generation(cache)?,
            configuration,
        })
    }

    pub fn check(&self, cache: &Path) -> Result<()> {
        if &Self::read(cache, self.native, &Policy::load()?)? != self {
            return Err("repository indexes, keys or pins changed; rerun the command".into());
        }
        Ok(())
    }
}

pub struct Spec {
    pub file: &'static str,
    pub format: &'static str,
    pub limit: u64,
}

impl Spec {
    pub fn open(&self, cache: &Path) -> Result<File> {
        let path = cache.join(self.file);
        let file = trust::open_private(&path, self.limit)?.ok_or("derived cache is missing")?;
        let uid: u32 = capture(command("id").arg("-u"))?.trim().parse()?;
        let owner = file.metadata()?.uid();
        if owner != uid && owner != 0 {
            return Err("derived cache has an unsupported owner".into());
        }
        Ok(file)
    }

    pub fn read(&self, cache: &Path, identity: &Identity<'_>) -> Result<(String, Vec<u8>)> {
        let file = self.open(cache)?;
        let mut contents = Vec::new();
        file.take(self.limit + 1).read_to_end(&mut contents)?;
        if contents.len() as u64 > self.limit {
            return Err("derived cache exceeds the size limit".into());
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let (digest, offset) = self.decode(&contents, identity, now)?;
        contents.drain(..offset);
        Ok((digest, contents))
    }

    fn decode(
        &self,
        contents: &[u8],
        identity: &Identity<'_>,
        now: u64,
    ) -> Result<(String, usize)> {
        let mut parts = contents.splitn(3, |&byte| byte == b'\n');
        let header = parts.next().ok_or("missing derived cache header")?;
        let checksum = parts.next().ok_or("missing derived cache checksum")?;
        let body = parts.next().ok_or("missing derived cache body")?;
        let digest = self.check_header(header, identity, now)?;
        if sha256_chunks(&[header, b"\n", body])?.as_bytes() != checksum {
            return Err("derived cache checksum mismatch".into());
        }
        Ok((digest, contents.len() - body.len()))
    }

    pub fn check_header(&self, header: &[u8], identity: &Identity<'_>, now: u64) -> Result<String> {
        let mut fields = std::str::from_utf8(header)?.split('\t');
        if fields.next() != Some(self.format)
            || fields.next() != Some(identity.native)
            || fields.next() != Some(identity.generation.as_str())
            || fields.next() != Some(identity.configuration.as_str())
        {
            return Err("derived cache belongs to a different format or snapshot".into());
        }
        let digest = crate::plan_file::digest(fields.next().ok_or("missing index digest")?)?;
        let latest: u64 = fields
            .next()
            .ok_or("missing cached Release date")?
            .parse()?;
        let expiry: u64 = fields
            .next()
            .ok_or("missing cached Release expiry")?
            .parse()?;
        if fields.next().is_some() || latest > now.saturating_add(10) || now > expiry {
            return Err("derived cache is outside its repository validity window".into());
        }
        Ok(digest)
    }

    pub fn header(&self, identity: &Identity<'_>, bundle: &str, validity: &ScanValidity) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{bundle}\t{}\t{}",
            self.format,
            identity.native,
            identity.generation,
            identity.configuration,
            validity.latest_release,
            validity.valid_until
        )
    }

    pub fn write(
        &self,
        cache: &Path,
        identity: &Identity<'_>,
        bundle: &str,
        validity: ScanValidity,
        body: &[u8],
    ) -> Result<()> {
        self.write_parts(cache, identity, bundle, validity, &[body])
    }

    pub fn write_parts(
        &self,
        cache: &Path,
        identity: &Identity<'_>,
        bundle: &str,
        validity: ScanValidity,
        body: &[&[u8]],
    ) -> Result<()> {
        let header = self.header(identity, bundle, &validity) + "\n";
        let size = header.len() + 65 + body.iter().map(|part| part.len()).sum::<usize>();
        if size as u64 > self.limit {
            return Err("generated cache exceeds the size limit".into());
        }
        let chunks: Vec<_> = std::iter::once(header.as_bytes())
            .chain(body.iter().copied())
            .collect();
        let checksum = sha256_chunks(&chunks)?;
        self.publish(cache, |file| {
            writeln!(file, "{header}{checksum}")?;
            for part in body {
                file.write_all(part)?;
            }
            Ok(())
        })
    }

    pub fn publish(&self, cache: &Path, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
        let scratch = Scratch::new(cache)?;
        let staged = scratch.path.join(self.file);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&staged)?;
        write(&mut file)?;
        file.sync_all()?;
        fs::rename(staged, cache.join(self.file))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_an_expired_corrupt_or_replaced_snapshot() -> Result<()> {
        let cache = Scratch::new(&std::env::temp_dir())?;
        let spec = Spec {
            file: "fixture",
            format: "fixture-1",
            limit: 4096,
        };
        let raw = cache.path.join(repo::INDEX_BUNDLE);
        fs::write(&raw, b"FUCIDX\noriginal index")?;
        let mut identity = Identity {
            native: "amd64",
            generation: repo::cache_generation(&cache.path)?,
            configuration: "configuration".to_owned(),
        };
        let expected = "b".repeat(64);
        let body = b"one\ntwo\x00";
        spec.write(
            &cache.path,
            &identity,
            &expected,
            ScanValidity {
                latest_release: 100,
                valid_until: 200,
            },
            body,
        )?;
        let mut contents = fs::read(cache.path.join(spec.file))?;
        let (digest, offset) = spec.decode(&contents, &identity, 200)?;
        assert_eq!(digest, expected);
        assert_eq!(&contents[offset..], body);
        assert!(spec.decode(&contents, &identity, 201).is_err());
        fs::write(&raw, b"FUCIDX\nmodified index")?;
        let updated = repo::cache_generation(&cache.path)?;
        let old = std::mem::replace(&mut identity.generation, updated);
        assert!(spec.decode(&contents, &identity, 150).is_err());
        identity.generation = old;
        contents[offset] ^= 1;
        assert!(spec.decode(&contents, &identity, 150).is_err());
        Ok(())
    }
}
