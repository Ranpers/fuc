use std::collections::{HashMap, hash_map::Entry};
use std::sync::Arc;
use std::time::Instant;

use super::{LocalState, Package, Solver, provided_versions};
use crate::Result;
use crate::repo::Archive;

// Counts, a shared UTF-8 string table, then the candidates in insertion order.
// Archive paths and hashes are stored inline because they are usually unique.
const FIELD_COUNT: usize = 14;
const HEADER_LEN: usize = 8;
const MIN_ROW_LEN: usize = 14 + 4 * FIELD_COUNT + 8;
const NO_PHASE: u8 = u8::MAX;

impl Solver {
    pub fn cached_catalog(&self, limit: u64) -> Option<[Vec<u8>; 2]> {
        if limit < HEADER_LEN as u64 {
            return None;
        }
        let mut body = vec![0; HEADER_LEN];
        let mut rows = Vec::new();
        let mut strings = HashMap::<&str, u32>::new();
        let mut count = 0u32;
        for package in &self.packages {
            let Some(archive) = package
                .archive
                .as_ref()
                .filter(|archive| !archive.is_local())
            else {
                continue;
            };
            let (mirror, path, size, hash) = archive.index_fields();
            let fields: [&str; FIELD_COUNT] = [
                &package.name,
                &package.arch,
                &package.version,
                &package.source,
                &package.multi_arch,
                &package.depends,
                &package.pre_depends,
                &package.recommends,
                &package.conflicts,
                &package.breaks,
                &package.replaces,
                &package.provides,
                &archive.suite,
                mirror,
            ];
            let table_limit =
                limit.checked_sub((rows.len() + MIN_ROW_LEN + path.len() + hash.len()) as u64)?;
            if body.len() as u64 > table_limit {
                return None;
            }
            rows.extend_from_slice(&package.priority.to_le_bytes());
            rows.extend_from_slice(&size.to_le_bytes());
            rows.push(
                package
                    .phased_percentage
                    .map_or(NO_PHASE, |value| value as u8),
            );
            rows.push(u8::from(package.held) | (u8::from(package.protected) << 1));
            for field in fields {
                let next = u32::try_from(strings.len()).ok()?;
                let id = match strings.entry(field) {
                    Entry::Occupied(entry) => *entry.get(),
                    Entry::Vacant(entry) => {
                        if (body.len() + 4 + field.len()) as u64 > table_limit {
                            return None;
                        }
                        push_text(&mut body, field)?;
                        *entry.insert(next)
                    }
                };
                rows.extend_from_slice(&id.to_le_bytes());
            }
            push_text(&mut rows, path)?;
            push_text(&mut rows, hash)?;
            count = count.checked_add(1)?;
        }
        body[..4].copy_from_slice(&u32::try_from(strings.len()).ok()?.to_le_bytes());
        body[4..HEADER_LEN].copy_from_slice(&count.to_le_bytes());
        Some([body, rows])
    }

    /// A malformed body is a cache miss. Validate all rows before changing the solver.
    pub fn restore_catalog(&mut self, body: Vec<u8>, profile: bool) -> Result<bool> {
        let started = Instant::now();
        let Ok(packages) = decode_catalog(&body, &self.native) else {
            return Ok(false);
        };
        drop(body);
        if profile {
            errln!("Catalog decode: {:.3}s", started.elapsed().as_secs_f64());
        }
        let started = Instant::now();
        self.packages.reserve_exact(packages.len());
        for package in packages {
            self.add(package)?;
        }
        if profile {
            errln!(
                "Candidate indexing: {:.3}s",
                started.elapsed().as_secs_f64()
            );
        }
        Ok(true)
    }
}

fn decode_catalog(mut input: &[u8], native: &str) -> Result<Vec<Package>> {
    let string_count = read_u32(&mut input)? as usize;
    let row_count = read_u32(&mut input)? as usize;
    let min_rows = row_count
        .checked_mul(MIN_ROW_LEN)
        .ok_or("invalid catalog row count")?;
    if min_rows > input.len()
        || string_count > (input.len() - min_rows) / 4
        || string_count > row_count * FIELD_COUNT
    {
        return Err("invalid catalog counts".into());
    }
    let empty: Arc<str> = "".into();
    let mut strings = Vec::<Arc<str>>::with_capacity(string_count);
    for _ in 0..string_count {
        let value = read_text(&mut input)?;
        strings.push(if value.is_empty() {
            empty.clone()
        } else {
            value.into()
        });
    }
    if input.len() < min_rows {
        return Err("truncated package catalog".into());
    }
    let mut packages = Vec::with_capacity(row_count);
    for _ in 0..row_count {
        let priority = i32::from_le_bytes(take(&mut input, 4)?.try_into()?);
        let size = u64::from_le_bytes(take(&mut input, 8)?.try_into()?);
        let phase = take(&mut input, 1)?[0];
        let flags = take(&mut input, 1)?[0];
        let mut ids = [0; FIELD_COUNT];
        for id in &mut ids {
            *id = read_u32(&mut input)? as usize;
            if *id >= strings.len() {
                return Err("invalid shared string ID in package catalog".into());
            }
        }
        let [
            name,
            arch,
            version,
            source,
            multi_arch,
            depends,
            pre_depends,
            recommends,
            conflicts,
            breaks,
            replaces,
            provides,
            suite,
            mirror,
        ] = ids.map(|id| &strings[id]);
        let path = read_text(&mut input)?;
        let hash = read_text(&mut input)?;
        if (arch.as_ref() != native && arch.as_ref() != "all")
            || flags > 3
            || (phase != NO_PHASE && phase > 100)
        {
            return Err("invalid cached package candidate".into());
        }
        for provide in provided_versions(provides) {
            provide?;
        }
        packages.push(Package {
            name: name.clone(),
            arch: arch.clone(),
            version: version.clone(),
            source: source.clone(),
            multi_arch: multi_arch.clone(),
            depends: depends.clone(),
            pre_depends: pre_depends.clone(),
            recommends: recommends.clone(),
            phased_percentage: (phase != NO_PHASE).then_some(u32::from(phase)),
            conflicts: conflicts.clone(),
            breaks: breaks.clone(),
            replaces: replaces.clone(),
            provides: provides.clone(),
            held: flags & 1 != 0,
            state: LocalState::Configured,
            archive: Some(Archive::from_index(
                suite.clone(),
                mirror.clone(),
                path,
                size,
                hash,
            )?),
            priority,
            protected: flags & 2 != 0,
            slot: 0,
        });
    }
    if !input.is_empty() {
        return Err("unexpected trailing data in package catalog".into());
    }
    Ok(packages)
}

fn push_text(out: &mut Vec<u8>, value: &str) -> Option<()> {
    out.extend_from_slice(&u32::try_from(value.len()).ok()?.to_le_bytes());
    out.extend_from_slice(value.as_bytes());
    Some(())
}

fn read_u32(input: &mut &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(take(input, 4)?.try_into()?))
}

fn read_text<'a>(input: &mut &'a [u8]) -> Result<&'a str> {
    let size = read_u32(input)? as usize;
    Ok(std::str::from_utf8(take(input, size)?)?)
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Result<&'a [u8]> {
    let (field, rest) = input
        .split_at_checked(size)
        .ok_or("truncated package catalog")?;
    *input = rest;
    Ok(field)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_out_of_range_catalog_ids_and_counts() -> Result<()> {
        let mut catalog = Vec::new();
        catalog.extend_from_slice(&1u32.to_le_bytes());
        catalog.extend_from_slice(&1u32.to_le_bytes());
        push_text(&mut catalog, "amd64").ok_or("string is too long")?;
        let start = catalog.len();
        catalog.resize(start + MIN_ROW_LEN, 0);
        catalog[start + 14..start + 18].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            decode_catalog(&catalog, "amd64").err().unwrap().to_string(),
            "invalid shared string ID in package catalog"
        );
        catalog[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            decode_catalog(&catalog, "amd64").err().unwrap().to_string(),
            "invalid catalog counts"
        );
        Ok(())
    }
}
