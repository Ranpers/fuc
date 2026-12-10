use std::collections::HashMap;
use std::sync::Arc;

use super::{LocalState, Package, Solver, provided_versions};
use crate::Result;
use crate::repo::Archive;

// Each candidate has a fixed numeric prefix plus length-prefixed UTF-8 fields.
// Lengths preserve folded dependency fields without another control-file parse.
const FIELD_COUNT: usize = 16;
const NO_PHASE: u8 = u8::MAX;

impl Solver {
    pub fn cached_catalog(&self, limit: u64) -> Option<Vec<u8>> {
        let mut body = Vec::new();
        for package in &self.packages {
            let Some(archive) = package
                .archive
                .as_ref()
                .filter(|archive| !archive.is_local())
            else {
                continue;
            };
            let (mirror, path, size, hash) = archive.index_fields();
            let fields = [
                package.name.as_str(),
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
                path,
                hash,
            ];
            let row_size = 14 + fields.iter().map(|field| 4 + field.len()).sum::<usize>();
            if (body.len() + row_size) as u64 > limit {
                return None;
            }
            body.extend_from_slice(&package.priority.to_le_bytes());
            body.extend_from_slice(&size.to_le_bytes());
            body.push(
                package
                    .phased_percentage
                    .map_or(NO_PHASE, |value| value as u8),
            );
            body.push(u8::from(package.held) | (u8::from(package.protected) << 1));
            for field in fields {
                body.extend_from_slice(&(field.len() as u32).to_le_bytes());
                body.extend_from_slice(field.as_bytes());
            }
        }
        Some(body)
    }

    /// A malformed body is a cache miss. Validate all rows before changing the solver.
    pub fn restore_catalog(&mut self, body: &[u8]) -> Result<bool> {
        let Ok(packages) = decode_catalog(body, &self.native) else {
            return Ok(false);
        };
        for package in packages {
            self.add(package)?;
        }
        Ok(true)
    }
}

fn decode_catalog(mut input: &[u8], native: &str) -> Result<Vec<Package>> {
    let mut origins = HashMap::<&str, Arc<str>>::new();
    let mut intern = |value| {
        origins
            .entry(value)
            .or_insert_with(|| Arc::from(value))
            .clone()
    };
    let mut packages = Vec::new();
    while !input.is_empty() {
        let priority = i32::from_le_bytes(take(&mut input, 4)?.try_into()?);
        let size = u64::from_le_bytes(take(&mut input, 8)?.try_into()?);
        let phase = take(&mut input, 1)?[0];
        let flags = take(&mut input, 1)?[0];
        let mut fields = [""; FIELD_COUNT];
        for field in &mut fields {
            let size = u32::from_le_bytes(take(&mut input, 4)?.try_into()?) as usize;
            *field = std::str::from_utf8(take(&mut input, size)?)?;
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
            path,
            hash,
        ] = fields;
        if (arch != native && arch != "all") || flags > 3 || (phase != NO_PHASE && phase > 100) {
            return Err("invalid cached package candidate".into());
        }
        for provide in provided_versions(provides) {
            provide?;
        }
        packages.push(Package {
            name: name.to_owned(),
            arch: arch.to_owned(),
            version: version.to_owned(),
            source: source.to_owned(),
            multi_arch: multi_arch.to_owned(),
            depends: depends.to_owned(),
            pre_depends: pre_depends.to_owned(),
            recommends: recommends.to_owned(),
            phased_percentage: (phase != NO_PHASE).then_some(u32::from(phase)),
            conflicts: conflicts.to_owned(),
            breaks: breaks.to_owned(),
            replaces: replaces.to_owned(),
            provides: provides.to_owned(),
            held: flags & 1 != 0,
            state: LocalState::Configured,
            archive: Some(Archive::from_index(
                intern(suite),
                intern(mirror),
                path,
                size,
                hash,
            )?),
            priority,
            protected: flags & 2 != 0,
            slot: 0,
        });
    }
    Ok(packages)
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Result<&'a [u8]> {
    let (field, rest) = input
        .split_at_checked(size)
        .ok_or("truncated package catalog")?;
    *input = rest;
    Ok(field)
}
