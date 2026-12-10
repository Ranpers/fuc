use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::FileExt;
use std::path::Path;

use crate::control::{arch_matches, field, records, split_package, version_cmp};
use crate::derived::{Identity, Spec};
use crate::policy::{Policy, compare};
use crate::query_shard;
use crate::repo::{self, INDEX_BUNDLE, ScanValidity};
use crate::system::STATUS_PATH;
use crate::{Result, Scratch};

const QUERY_INDEX: Spec = Spec {
    file: "query-index",
    format: "fuc-query-index-2",
    limit: 32 * 1024 * 1024,
};

#[derive(Clone, Copy)]
struct Row<'a> {
    name: &'a str,
    arch: &'a str,
    version: &'a str,
    suite: &'a str,
    priority: i32,
    repository: &'a str,
    source: &'a str,
    phased: Option<u32>,
    synopsis: &'a str,
}

fn rows(body: &str) -> impl Iterator<Item = Row<'_>> {
    body.lines().filter_map(|line| {
        let mut fields = line.split('\t');
        let row = Row {
            name: fields.next()?,
            arch: fields.next()?,
            version: fields.next()?,
            suite: fields.next()?,
            priority: fields
                .next()
                .map_or(Some(500), |value| value.parse().ok())?,
            repository: fields.next()?,
            source: fields.next()?,
            phased: match fields.next()? {
                "-" => None,
                value => Some(value.parse().ok()?),
            },
            synopsis: fields.next()?,
        };
        fields.next().is_none().then_some(row)
    })
}

struct BuiltIndex {
    body: String,
    shards: query_shard::Build,
    bundle: String,
    validity: ScanValidity,
}

fn build_index(cache: &Path, native: &str, policy: &Policy) -> Result<BuiltIndex> {
    let watermark = crate::trust::Watermark::load(cache)?;
    let scratch = Scratch::new(&std::env::temp_dir())?;
    let bundle = repo::snapshot_bundle(cache, &scratch.path.join(INDEX_BUNDLE))?;
    struct Entry {
        version: String,
        arch: String,
        suite: std::sync::Arc<str>,
        repository: std::sync::Arc<str>,
        priority: i32,
        source: String,
        phased: Option<u32>,
        synopsis: String,
    }
    let mut entries: BTreeMap<String, Vec<Entry>> = BTreeMap::new();
    let mut shards = query_shard::Build::new();
    let validity = repo::visit_indexes(
        &scratch.path,
        &scratch.path,
        native,
        &watermark,
        &mut |text, source| {
            policy.prepare(text, Some(&source.origin))?;
            for (offset, paragraph, record) in crate::control::package_paragraphs(text) {
                let arch = field(&record, "Architecture")?;
                let name = field(&record, "Package")?;
                let version = field(&record, "Version")?;
                let priority = policy.priority(&record, Some(&source.origin), native)?;
                if priority > 0 {
                    let length = paragraph.len();
                    let suite = source.suite;
                    if let Some(start) = source.bundle_offset {
                        let position = start + offset as u64;
                        shards.append(name, format_args!("R\t{name}\t{arch}\t{version}\t{priority}\t{suite}\t{position}\t{length}\n"), "")?;
                    } else {
                        shards.append(
                            name,
                            format_args!(
                                "R\t{name}\t{arch}\t{version}\t{priority}\t{suite}\t-\t{length}\n"
                            ),
                            paragraph,
                        )?;
                    }
                }
                if arch != native && arch != "all" {
                    continue;
                }
                let source_name = record
                    .get("Source")
                    .and_then(|value| value.split_whitespace().next())
                    .unwrap_or(name);
                let phased = record
                    .get("Phased-Update-Percentage")
                    .and_then(|value| value.trim().parse::<u32>().ok())
                    .filter(|percentage| *percentage <= 100);
                let versions = entries.entry(name.to_owned()).or_default();
                if let Some(other) = versions.iter_mut().find(|other| {
                    other.arch == arch
                        && other.version == version
                        && &other.suite == source.suite
                        && &other.repository == source.mirror
                }) {
                    if priority > other.priority {
                        other.priority = priority;
                        other.suite = source.suite.clone();
                    }
                } else {
                    versions.push(Entry {
                        version: version.to_owned(),
                        arch: arch.to_owned(),
                        suite: source.suite.clone(),
                        repository: source.mirror.clone(),
                        priority,
                        source: source_name.to_owned(),
                        phased,
                        synopsis: record
                            .get("Description")
                            .and_then(|description| description.lines().next())
                            .map_or_else(String::new, |line| line.trim().replace('\t', " ")),
                    });
                }
            }
            Ok(())
        },
    )?;
    let mut body = String::new();
    for (name, mut versions) in entries {
        versions.sort_by(|a, b| compare(b.priority, &b.version, a.priority, &a.version));
        for entry in versions {
            let start = body.len();
            writeln!(
                &mut body,
                "{name}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                entry.arch,
                entry.version,
                entry.suite,
                entry.priority,
                entry.repository,
                entry.source,
                entry
                    .phased
                    .map_or_else(|| "-".to_owned(), |value| value.to_string()),
                entry.synopsis
            )?;
            shards.append(&name, format_args!("P\t"), &body[start..])?;
        }
    }
    Ok(BuiltIndex {
        body,
        shards,
        bundle,
        validity,
    })
}

fn rebuild(
    cache: &Path,
    native: &str,
    policy: &Policy,
    identity: &Identity<'_>,
) -> Result<BuiltIndex> {
    let built = build_index(cache, native, policy)?;
    identity.check(cache)?;
    let _ = QUERY_INDEX.write(
        cache,
        identity,
        &built.bundle,
        built.validity,
        built.body.as_bytes(),
    );
    let _ = built
        .shards
        .write(cache, identity, &built.bundle, &built.validity);
    Ok(built)
}

fn load(cache: &Path, native: &str, policy: &Policy) -> Result<String> {
    let identity = Identity::read(cache, native, policy)?;
    if let Ok((_, bytes)) = QUERY_INDEX.read(cache, &identity)
        && let Ok(index) = String::from_utf8(bytes)
    {
        identity.check(cache)?;
        return Ok(index);
    }
    Ok(rebuild(cache, native, policy, &identity)?.body)
}

pub fn warm(cache: &Path) -> Result<()> {
    let native = repo::native_arch()?;
    let policy = Policy::load()?;
    let identity = Identity::read(cache, &native, &policy)?;
    indexed_shard(cache, &native, &policy, &identity, "")?;
    Ok(())
}

fn indexed_shard(
    cache: &Path,
    native: &str,
    policy: &Policy,
    identity: &Identity<'_>,
    name: &str,
) -> Result<String> {
    match query_shard::read(cache, identity, name) {
        Ok(shard) => Ok(shard),
        Err(_) => rebuild(cache, native, policy, identity)?.shards.take(name),
    }
}

enum Paragraph<'a> {
    Inline(&'a str),
    Bundle { offset: u64, length: usize },
}

struct Located<'a> {
    arch: &'a str,
    version: &'a str,
    priority: i32,
    suite: &'a str,
    paragraph: Paragraph<'a>,
}

#[derive(Default)]
struct Matches<'a> {
    policy_rows: String,
    candidate: Option<Located<'a>>,
}

fn shard_matches<'a>(
    mut body: &'a str,
    name: &str,
    native: &str,
    arch: Option<&str>,
) -> Result<Matches<'a>> {
    let mut matches = Matches::default();
    while !body.is_empty() {
        let (line, rest) = body
            .split_once('\n')
            .ok_or("incomplete query shard entry")?;
        body = rest;
        if let Some(row) = line.strip_prefix("P\t") {
            if row
                .split_once('\t')
                .is_some_and(|(package, _)| package == name)
            {
                writeln!(matches.policy_rows, "{row}")?;
            }
            continue;
        }
        let mut fields = line.split('\t');
        let [
            Some("R"),
            Some(package),
            Some(record_arch),
            Some(version),
            Some(priority),
            Some(suite),
            Some(offset),
            Some(length),
            None,
        ] = std::array::from_fn(|_| fields.next())
        else {
            return Err("invalid candidate in query shard".into());
        };
        let length: usize = length.parse()?;
        let paragraph = if offset == "-" {
            let (paragraph, rest) = body
                .split_at_checked(length)
                .ok_or("invalid inline paragraph")?;
            body = rest;
            Paragraph::Inline(paragraph)
        } else {
            Paragraph::Bundle {
                offset: offset.parse()?,
                length,
            }
        };
        if package != name || !arch_matches(native, arch, record_arch) {
            continue;
        }
        let priority = priority.parse()?;
        if matches.candidate.as_ref().is_none_or(|current| {
            compare(priority, version, current.priority, current.version).is_gt()
        }) {
            matches.candidate = Some(Located {
                arch: record_arch,
                version,
                priority,
                suite,
                paragraph,
            });
        }
    }
    Ok(matches)
}

fn indexed_available(
    cache: &Path,
    name: &str,
    native: &str,
    arch: Option<&str>,
    policy: &Policy,
) -> Result<Option<(String, String)>> {
    let identity = Identity::read(cache, native, policy)?;
    let shard = indexed_shard(cache, native, policy, &identity, name)?;
    let selected = shard_matches(&shard, name, native, arch)?
        .candidate
        .map(|entry| -> Result<_> {
            let text = match entry.paragraph {
                Paragraph::Inline(text) => text.to_owned(),
                Paragraph::Bundle { offset, length } => {
                    let bundle = repo::open_bundle(cache)?;
                    let size = bundle.metadata()?.len();
                    if length > 8 * 1024 * 1024
                        || offset
                            .checked_add(length as u64)
                            .is_none_or(|end| end > size)
                    {
                        return Err("invalid package paragraph location".into());
                    }
                    let mut bytes = vec![0; length];
                    bundle.read_exact_at(&mut bytes, offset)?;
                    String::from_utf8(bytes)?
                }
            };
            let record = records(&text).next().ok_or("missing indexed paragraph")?;
            if field(&record, "Package")? != name
                || field(&record, "Architecture")? != entry.arch
                || field(&record, "Version")? != entry.version
            {
                return Err("indexed paragraph does not match its candidate".into());
            }
            Ok((text, entry.suite.to_owned()))
        })
        .transpose()?;
    identity.check(cache)?;
    Ok(selected)
}

fn available(
    cache: &Path,
    name: &str,
    native: &str,
    arch: Option<&str>,
) -> Result<Option<(String, String)>> {
    let policy = Policy::load()?;
    if let Ok(result) = indexed_available(cache, name, native, arch, &policy) {
        return Ok(result);
    }
    let watermark = crate::trust::Watermark::load(cache)?;
    let work = Scratch::new(&std::env::temp_dir())?;
    let mut selected: Option<(i32, String, String, String)> = None;
    repo::visit_indexes(
        cache,
        &work.path,
        native,
        &watermark,
        &mut |text, source| {
            policy.prepare(text, Some(&source.origin))?;
            for paragraph in crate::control::named_paragraphs(text, name) {
                let Some(record) = records(paragraph).next() else {
                    continue;
                };
                if !arch_matches(native, arch, field(&record, "Architecture")?) {
                    continue;
                }
                let version = field(&record, "Version")?;
                let priority = policy.priority(&record, Some(&source.origin), native)?;
                if priority > 0
                    && selected
                        .as_ref()
                        .is_none_or(|(current_priority, current_version, _, _)| {
                            compare(priority, version, *current_priority, current_version).is_gt()
                        })
                {
                    selected = Some((
                        priority,
                        version.to_owned(),
                        paragraph.to_owned(),
                        source.suite.to_string(),
                    ));
                }
            }
            Ok(())
        },
    )?;
    Ok(selected.map(|(_, _, paragraph, suite)| (paragraph, suite)))
}

pub fn search(cache: &Path, needle: &str) -> Result<()> {
    let body = load(cache, &repo::native_arch()?, &Policy::load()?)?;
    let needle = needle.to_lowercase();
    let mut previous = None;
    for row in rows(&body)
        .filter(|row| row.priority > 0)
        .filter(|row| matches(row, &needle))
        .filter(|row| {
            if previous == Some(row.name) {
                return false;
            }
            previous = Some(row.name);
            true
        })
        .take(100)
    {
        if row.synopsis.is_empty() {
            outln!("{}:{} {} [{}]", row.name, row.arch, row.version, row.suite)?;
        } else {
            outln!(
                "{}:{} {} [{}] - {}",
                row.name,
                row.arch,
                row.version,
                row.suite,
                row.synopsis
            )?;
        }
    }
    Ok(())
}

/// Matches the name or the description synopsis, ignoring case.
fn matches(row: &Row<'_>, needle: &str) -> bool {
    row.name.to_lowercase().contains(needle) || row.synopsis.to_lowercase().contains(needle)
}

const SHOW_FIELDS: [&str; 21] = [
    "Package",
    "Source",
    "Version",
    "Architecture",
    "Essential",
    "Protected",
    "Priority",
    "Section",
    "Installed-Size",
    "Maintainer",
    "Multi-Arch",
    "Pre-Depends",
    "Depends",
    "Recommends",
    "Suggests",
    "Conflicts",
    "Breaks",
    "Replaces",
    "Provides",
    "Homepage",
    "Description",
];

fn show_fields(record: &crate::control::Record<'_>) -> Vec<(&'static str, String)> {
    SHOW_FIELDS
        .iter()
        .filter_map(|&field| record.get(field).map(|value| (field, value.to_string())))
        .collect()
}

fn print_fields(fields: &[(&'static str, String)]) -> Result<()> {
    for (field, value) in fields {
        outln!("{field}: {value}")?;
    }
    Ok(())
}

/// Prints the installed control fields, or the best available version when
/// the package is not installed.
pub fn show(cache: &Path, target: &str) -> Result<()> {
    let (name, requested_arch) = split_package(target)?;
    let native = repo::native_arch()?;
    let status = fs::read_to_string(Path::new("/").join(STATUS_PATH))?;
    let relevant = |arch: &str| arch_matches(&native, requested_arch, arch);
    for record in crate::control::records_named(&status, name) {
        let arch = field(&record, "Architecture")?;
        if relevant(arch) && field(&record, "Status")?.ends_with(" ok installed") {
            return print_fields(&show_fields(&record));
        }
    }
    let Some((paragraph, _)) = available(cache, name, &native, requested_arch)? else {
        return Err(format!(
            "{target} is neither installed nor available in the supported repository indexes"
        )
        .into());
    };
    let record = records(&paragraph)
        .next()
        .ok_or("missing package paragraph")?;
    print_fields(&show_fields(&record))
}

pub fn package_policy(cache: &Path, target: &str) -> Result<()> {
    let (name, requested_arch) = split_package(target)?;
    let native = repo::native_arch()?;
    let status = fs::read_to_string(Path::new("/").join(STATUS_PATH))?;
    let policy = Policy::load()?;
    let indexed = || -> Result<String> {
        let identity = Identity::read(cache, &native, &policy)?;
        let shard = indexed_shard(cache, &native, &policy, &identity, name)?;
        let matched = shard_matches(&shard, name, &native, requested_arch)?;
        identity.check(cache)?;
        Ok(matched.policy_rows)
    };
    let body = indexed().or_else(|_| load(cache, &native, &policy))?;
    let relevant = |arch: &str| arch_matches(&native, requested_arch, arch);
    outln!("{target}")?;
    for record in crate::control::records_named(&status, name) {
        let arch = field(&record, "Architecture")?;
        if relevant(arch) && field(&record, "Status")?.ends_with(" ok installed") {
            outln!("Installed: {}", field(&record, "Version")?)?;
        }
    }
    outln!("VERSION\tARCHITECTURE\tPRIORITY\tSUITE\tREPOSITORY\tPHASED")?;
    let machine = crate::phased::machine_id();
    for row in rows(&body)
        .skip_while(|row| row.name < name)
        .take_while(|row| row.name == name)
    {
        if relevant(row.arch) {
            let phased = row.phased.map_or_else(
                || "-".to_owned(),
                |percentage| phase_detail(machine.as_deref(), row.source, row.version, percentage),
            );
            outln!(
                "{}\t{}\t{}\t{}\t{}\t{phased}",
                row.version,
                row.arch,
                row.priority,
                row.suite,
                row.repository
            )?;
        }
    }
    Ok(())
}

/// Lists the relationship groups of a record in a stable field order.
fn relationships(record: &crate::control::Record<'_>) -> Vec<(&'static str, String)> {
    let mut result = Vec::new();
    for field in [
        "Pre-Depends",
        "Depends",
        "Recommends",
        "Suggests",
        "Conflicts",
        "Breaks",
        "Replaces",
        "Provides",
    ] {
        let Some(value) = record.get(field) else {
            continue;
        };
        for group in value.split(',') {
            let group = group.split_whitespace().collect::<Vec<_>>().join(" ");
            if !group.is_empty() {
                result.push((field, group));
            }
        }
    }
    result
}

fn print_relationships(relationships: &[(&str, String)]) -> Result<()> {
    for (field, group) in relationships {
        outln!("  {field}: {group}")?;
    }
    Ok(())
}

/// Prints the relationships of an installed package, or of the best available
/// version when the package is not installed.
pub fn depends(cache: &Path, target: &str) -> Result<()> {
    let (name, arch) = split_package(target)?;
    let native = repo::native_arch()?;
    let status = fs::read_to_string(Path::new("/").join(STATUS_PATH))?;
    for record in crate::control::records_named(&status, name) {
        let Some(record_arch) = record.get("Architecture").copied() else {
            continue;
        };
        if !arch_matches(&native, arch, record_arch) {
            continue;
        }
        let installed = record
            .get("Status")
            .is_some_and(|status| status.ends_with(" ok installed"));
        if !installed {
            continue;
        }
        let version = record.get("Version").copied().unwrap_or_default();
        outln!("{name}:{record_arch}={version} [installed]")?;
        print_relationships(&relationships(&record))?;
        return Ok(());
    }
    let Some((paragraph, suite)) = available(cache, name, &native, arch)? else {
        return Err(format!(
            "{target} is neither installed nor available in the supported repository indexes"
        )
        .into());
    };
    let record = records(&paragraph)
        .next()
        .ok_or("missing package paragraph")?;
    let record_arch = field(&record, "Architecture")?;
    let version = field(&record, "Version")?;
    outln!("{name}:{record_arch}={version} [{suite}]")?;
    print_relationships(&relationships(&record))
}

struct Upgrade<'a> {
    current: Row<'a>,
    candidate: Row<'a>,
    state: &'static str,
    phase: Option<Phase>,
}

struct Phase {
    deferred: bool,
    detail: String,
}

/// Describes the phase of one version for this machine.
fn phase_detail(machine: Option<&str>, source: &str, version: &str, percentage: u32) -> String {
    let Some(machine) = machine else {
        return format!("{percentage}% (machine id unavailable)");
    };
    let placement = crate::phased::placement(machine, source, version);
    let deferred = placement >= u64::from(percentage);
    format!(
        "{percentage}% (machine {placement}, {})",
        if deferred { "deferred" } else { "included" }
    )
}

fn upgrades<'a>(
    body: &'a str,
    status: &'a str,
    native: &str,
    policy: &Policy,
    machine: Option<&str>,
) -> Result<Vec<Upgrade<'a>>> {
    policy.prepare(status, None)?;
    let mut installed = HashMap::new();
    let mut foreign = HashSet::new();
    for record in records(status) {
        let state = field(&record, "Status")?;
        let mut parts = state.split_whitespace();
        let selection = parts.next();
        match (parts.next(), parts.next(), parts.next()) {
            (Some("ok"), Some("not-installed" | "config-files"), None) => continue,
            (Some("ok"), Some("installed"), None) => {}
            _ => {
                return Err(format!(
                    "dpkg has unfinished work for {}; resolve it before scanning",
                    field(&record, "Package")?
                )
                .into());
            }
        }
        let name = field(&record, "Package")?;
        let arch = field(&record, "Architecture")?;
        if arch != native && arch != "all" {
            foreign.insert(name);
            continue;
        }
        let row = Row {
            name,
            arch,
            version: field(&record, "Version")?,
            suite: "",
            priority: policy.priority(&record, None, native)?,
            repository: "",
            source: "",
            phased: None,
            synopsis: "",
        };
        if installed
            .insert(name, (row, selection == Some("hold")))
            .is_some()
        {
            return Err(format!("multiple installed versions occupy {name}:{native}").into());
        }
    }
    for candidate in rows(body) {
        if let Some((current, _)) = installed.get_mut(candidate.name)
            && version_cmp(candidate.version, current.version).is_eq()
        {
            current.priority = current.priority.max(candidate.priority);
        }
    }
    let mut result = Vec::new();
    for candidate in rows(body) {
        let Some(&(current, held)) = installed.get(candidate.name) else {
            continue;
        };
        if candidate.priority <= 0 || candidate.priority < current.priority {
            continue;
        }
        let downgrade = match version_cmp(candidate.version, current.version) {
            std::cmp::Ordering::Equal => continue,
            std::cmp::Ordering::Less if candidate.priority < 1000 => continue,
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Greater => false,
        };
        installed.remove(candidate.name);
        let phase = candidate.phased.map(|percentage| Phase {
            deferred: crate::phased::deferred(
                machine,
                candidate.source,
                candidate.version,
                percentage,
            ),
            detail: phase_detail(machine, candidate.source, candidate.version, percentage),
        });
        let state = if held {
            "hold"
        } else if foreign.contains(candidate.name) {
            "co-installed foreign architecture"
        } else if downgrade {
            "pinned downgrade"
        } else if phase.as_ref().is_some_and(|phase| phase.deferred) {
            "phased"
        } else {
            "candidate"
        };
        result.push(Upgrade {
            current,
            candidate,
            state,
            phase,
        });
    }
    Ok(result)
}

pub fn upgradable(cache: &Path) -> Result<()> {
    let native = repo::native_arch()?;
    let status = fs::read_to_string(Path::new("/").join(STATUS_PATH))?;
    let policy = Policy::load()?;
    let body = load(cache, &native, &policy)?;
    let machine = crate::phased::machine_id();
    let rows = upgrades(&body, &status, &native, &policy, machine.as_deref())?;
    if rows.is_empty() {
        outln!("No newer versions for installed packages in the supported indexes.")?;
        return Ok(());
    }
    outln!("PACKAGE\tINSTALLED\tCANDIDATE\tSUITE\tSTATUS\tPHASED")?;
    for Upgrade {
        current,
        candidate,
        state,
        phase,
    } in rows
    {
        let phased = phase.map_or_else(|| "-".to_owned(), |phase| phase.detail);
        outln!(
            "{}:{}\t{}\t{}\t{}\t{state}\t{phased}",
            current.name,
            current.arch,
            current.version,
            candidate.version,
            candidate.suite
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shard_keeps_exact_names_architectures_and_order_for_tied_candidates() -> Result<()> {
        let inline = "Package: jq\nArchitecture: all\nVersion: 2\nDescription: résumé\n continued";
        let body = format!(
            "R\tjq-extra\tamd64\t9\t990\tother\t10\t10\n\
             R\tjq\ti386\t9\t990\tother\t10\t10\n\
             R\tjq\tamd64\t3\t100\tlow\t10\t10\n\
             R\tjq\tall\t2\t500\tfirst\t-\t{}\n{inline}\
             R\tjq\tamd64\t2\t500\tsecond\t10\t10\n\
             P\tjq-extra\tamd64\t9\tother\t990\trepo\tjq-extra\t-\ttext\n\
             P\tjq\tall\t2\tfirst\t500\trepo\tjq\t-\ttext\n",
            inline.len(),
        );
        let result = shard_matches(&body, "jq", "amd64", Some("amd64"))?;
        let candidate = result.candidate.ok_or("missing candidate")?;
        assert_eq!(candidate.suite, "first");
        assert!(matches!(candidate.paragraph, Paragraph::Inline(text) if text == inline));
        assert_eq!(
            rows(&result.policy_rows)
                .map(|row| row.name)
                .collect::<Vec<_>>(),
            ["jq"]
        );
        assert_eq!(
            shard_matches(&body, "jq", "amd64", Some("i386"))?
                .candidate
                .unwrap()
                .arch,
            "i386"
        );
        assert!(
            shard_matches(&body, "jq", "amd64", Some("arm64"))?
                .candidate
                .is_none()
        );
        assert!(shard_matches("R\tjq\tall\t2\t500\tfirst\t-\t2\n你", "jq", "amd64", None).is_err());
        Ok(())
    }

    #[test]
    fn scans_only_installed_packages_and_reports_holds() -> Result<()> {
        let installed = |name, state| {
            format!(
                "Package: {name}\nVersion: 1\nArchitecture: amd64\nStatus: {state} ok installed\n\n"
            )
        };
        let status = installed("aa-held", "hold") + &installed("aa-normal", "install");
        let body = "aa-held\tamd64\t2\ttrixie\t500\trepo\taa-held\t-\ttext\n\
                    aa-normal\tamd64\t3\ttrixie\t500\trepo\taa-normal\t-\ttext\n\
                    aa-uninstalled\tamd64\t2\ttrixie\t500\trepo\taa-uninstalled\t-\ttext\n";
        let results = upgrades(body, &status, "amd64", &Policy::default(), None)?;
        let found: Vec<_> = results
            .iter()
            .map(|row| (row.current.name, row.candidate.version, row.state))
            .collect();
        assert_eq!(
            found,
            [("aa-held", "2", "hold"), ("aa-normal", "3", "candidate")]
        );
        Ok(())
    }

    #[test]
    fn describes_phased_updates_for_this_machine() {
        let machine = [
            "0123456789abcdef",
            "fedcba9876543210",
            "0123456789abcdef0123456789abcdef",
        ]
        .into_iter()
        .find(|machine| crate::phased::placement(machine, "aa", "1") > 0)
        .expect("a machine with a non-zero placement");
        let placement = crate::phased::placement(machine, "aa", "1");
        assert_eq!(
            phase_detail(Some(machine), "aa", "1", placement as u32 + 1),
            format!("{}% (machine {placement}, included)", placement + 1)
        );
        assert_eq!(
            phase_detail(Some(machine), "aa", "1", placement as u32),
            format!("{placement}% (machine {placement}, deferred)")
        );
        assert_eq!(
            phase_detail(Some(machine), "aa", "1", 0),
            format!("0% (machine {placement}, deferred)")
        );
        assert_eq!(
            phase_detail(Some(machine), "aa", "1", 100),
            format!("100% (machine {placement}, included)")
        );
        assert_eq!(
            phase_detail(None, "aa", "1", 10),
            "10% (machine id unavailable)"
        );
    }

    #[test]
    fn reports_a_phased_candidate_in_the_upgrade_scan() -> Result<()> {
        let machine = [
            "0123456789abcdef",
            "fedcba9876543210",
            "0123456789abcdef0123456789abcdef",
        ]
        .into_iter()
        .find(|machine| crate::phased::placement(machine, "aa-live", "2") > 0)
        .expect("a machine with a non-zero placement");
        let placement = crate::phased::placement(machine, "aa-live", "2");
        let status =
            "Package: aa-live\nVersion: 1\nArchitecture: amd64\nStatus: install ok installed\n\n";
        let deferred = format!(
            "aa-live\tamd64\t2\ttrixie\t500\trepo\taa-live\t{}\ttext\n",
            placement - 1
        );
        let results = upgrades(
            &deferred,
            status,
            "amd64",
            &Policy::default(),
            Some(machine),
        )?;
        assert_eq!(results[0].state, "phased");
        let expected = format!("{}% (machine {placement}, deferred)", placement - 1);
        assert_eq!(
            results[0].phase.as_ref().map(|phase| phase.detail.as_str()),
            Some(expected.as_str())
        );
        let included = format!(
            "aa-live\tamd64\t2\ttrixie\t500\trepo\taa-live\t{}\ttext\n",
            placement + 1
        );
        let results = upgrades(
            &included,
            status,
            "amd64",
            &Policy::default(),
            Some(machine),
        )?;
        assert_eq!(results[0].state, "candidate");
        Ok(())
    }

    #[test]
    fn renders_dependency_groups_in_field_order() {
        let text = "Package: demo\nPre-Depends: bootstrap\nDepends: a, b | c (>= 2)\nRecommends: d\nProvides: v\n";
        let record = records(text).next().unwrap();
        assert_eq!(
            relationships(&record),
            [
                ("Pre-Depends", "bootstrap".to_owned()),
                ("Depends", "a".to_owned()),
                ("Depends", "b | c (>= 2)".to_owned()),
                ("Recommends", "d".to_owned()),
                ("Provides", "v".to_owned()),
            ]
        );
    }
}
