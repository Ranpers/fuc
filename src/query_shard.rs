//! Seekable, advisory index for queries by binary package name.
//!
//! The header binds the index to a repository generation, policy and validity
//! window. A fixed-size directory maps a name hash to one checksummed shard.
//! Plain Packages paragraphs are referenced by their offsets in the bundle.

use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Result;
use crate::derived::{Identity, Spec};
use crate::repo::ScanValidity;

const SPEC: Spec = Spec {
    file: "query-shards",
    format: "fuc-query-shards-1",
    limit: 256 * 1024 * 1024,
};
const SHARDS: usize = 1024;
const HEADER_MAX: usize = 1024;
const SHARD_MAX: usize = 8 * 1024 * 1024;
const SLOT: usize = 16;
const BODY_MAX: usize = SPEC.limit as usize - HEADER_MAX - SHARDS * SLOT;

// FNV-1a for distribution and accidental corruption detection. Only the
// repository verifier can establish the authenticity of package metadata.
fn checksum(chunks: &[&[u8]]) -> u32 {
    chunks
        .iter()
        .flat_map(|chunk| chunk.iter())
        .fold(0x811c_9dc5u32, |hash, &byte| {
            (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
        })
}

fn shard(name: &str) -> usize {
    (checksum(&[name.as_bytes()]) as usize) % SHARDS
}

pub struct Build {
    shards: Option<Vec<String>>,
    size: usize,
}

impl Build {
    pub fn new() -> Self {
        Self {
            shards: Some(vec![String::new(); SHARDS]),
            size: 0,
        }
    }

    pub fn append(&mut self, name: &str, entry: fmt::Arguments<'_>, inline: &str) -> Result<()> {
        let Some(shards) = &mut self.shards else {
            return Ok(());
        };
        let shard = &mut shards[shard(name)];
        let start = shard.len();
        shard.write_fmt(entry)?;
        self.size += shard.len() - start;
        if inline.len() + shard.len() > SHARD_MAX || inline.len() + self.size > BODY_MAX {
            self.shards = None;
            return Ok(());
        }
        shard.push_str(inline);
        self.size += inline.len();
        Ok(())
    }

    pub fn take(mut self, name: &str) -> Result<String> {
        let shards = self
            .shards
            .as_mut()
            .ok_or("generated query shards exceed the size limit")?;
        Ok(std::mem::take(&mut shards[shard(name)]))
    }

    pub fn write(
        &self,
        cache: &Path,
        identity: &Identity<'_>,
        bundle: &str,
        validity: &ScanValidity,
    ) -> Result<()> {
        let shards = self
            .shards
            .as_ref()
            .ok_or("generated query shards exceed the size limit")?;
        let header = SPEC.header(identity, bundle, validity) + "\n";
        if header.len() > HEADER_MAX {
            return Err("generated query shard header exceeds the size limit".into());
        }
        let mut offset = header.len() + SHARDS * SLOT;
        let mut directory = Vec::with_capacity(SHARDS * SLOT);
        for (number, bytes) in shards.iter().map(String::as_bytes).enumerate() {
            let start = directory.len();
            directory.extend_from_slice(&(offset as u64).to_le_bytes());
            directory.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            let digest = checksum(&[
                header.as_bytes(),
                &(number as u32).to_le_bytes(),
                &directory[start..],
                bytes,
            ]);
            directory.extend_from_slice(&digest.to_le_bytes());
            offset += bytes.len();
        }
        SPEC.publish(cache, |file| {
            file.write_all(header.as_bytes())?;
            file.write_all(&directory)?;
            for bytes in shards {
                file.write_all(bytes.as_bytes())?;
            }
            Ok(())
        })
    }
}

fn header(file: &File) -> Result<Vec<u8>> {
    let mut header = Vec::new();
    BufReader::new(file.take(HEADER_MAX as u64)).read_until(b'\n', &mut header)?;
    if header.last() != Some(&b'\n') {
        return Err("invalid query shard header".into());
    }
    Ok(header)
}

pub fn read(cache: &Path, identity: &Identity<'_>, name: &str) -> Result<String> {
    let file = SPEC.open(cache)?;
    let header = header(&file)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    SPEC.check_header(&header[..header.len() - 1], identity, now)?;

    let number = shard(name);
    let mut slot = [0; SLOT];
    file.read_exact_at(&mut slot, (header.len() + number * SLOT) as u64)?;
    let offset = u64::from_le_bytes(slot[..8].try_into()?);
    let length = u32::from_le_bytes(slot[8..12].try_into()?) as usize;
    let end = offset
        .checked_add(length as u64)
        .ok_or("query shard range overflow")?;
    if offset < (header.len() + SHARDS * SLOT) as u64
        || length > SHARD_MAX
        || end > file.metadata()?.len()
    {
        return Err("invalid query shard location".into());
    }

    let mut bytes = vec![0; length];
    file.read_exact_at(&mut bytes, offset)?;
    if checksum(&[&header, &(number as u32).to_le_bytes(), &slot[..12], &bytes]).to_le_bytes()
        != slot[12..]
    {
        return Err("query shard checksum mismatch".into());
    }
    Ok(String::from_utf8(bytes)?)
}
