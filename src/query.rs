use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::Sources;
use crate::control::{arch_matches, field, records, split_package, version_cmp};
use crate::policy::{Policy, compare};
use crate::repo::{self, INDEX_BUNDLE, ScanValidity};
use crate::system::STATUS_PATH;
use crate::{Result, Scratch, capture, command, sha256_bytes};

const QUERY_FILE: &str = "query-index";
const MAX_QUERY: u64 = 32 * 1024 * 1024;
const FORMAT: &str = "fuc-query-index";
/// Column names of a query row, checked as a schema so an index written by an
/// incompatible fuc is rebuilt instead of being misread.
const COLUMNS: &str = "name,arch,version,suite,priority,repository,source,phased,synopsis";

struct Identity<'a> {
    native: &'a str,
    bundle: String,
    keyring: String,
}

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

fn decode(document: &str, identity: &Identity<'_>, now: u64) -> Result<usize> {
    let (header, checksum_body) = document
        .split_once('\n')
        .ok_or("missing query index header")?;
    let (checksum, body) = checksum_body
        .split_once('\n')
        .ok_or("missing query index checksum")?;
    let mut fields = header.split('\t');
    if fields.next() != Some(FORMAT) {
        return Err("query index has an unknown format".into());
    }
    if fields.next() != Some(COLUMNS) {
        return Err("query index was written by an incompatible fuc; run update".into());
    }
    if fields.next() != Some(identity.native)
        || fields.next() != Some(identity.bundle.as_str())
        || fields.next() != Some(identity.keyring.as_str())
    {
        return Err("query index belongs to a different repository snapshot".into());
    }
    let latest = fields
        .next()
        .ok_or("missing cached Release date")?
        .parse::<u64>()?;
    let expiry = fields
        .next()
        .ok_or("missing cached Release expiry")?
        .parse::<u64>()?;
    if fields.next().is_some() || latest > now.saturating_add(10) || now > expiry {
        return Err("query index is outside its repository validity window".into());
    }
    // The checksum covers both the header (including the cached validity window) and the body.
    let mut authenticated = String::with_capacity(header.len() + 1 + body.len());
    authenticated.push_str(header);
    authenticated.push('\n');
    authenticated.push_str(body);
    if sha256_bytes(authenticated.as_bytes())? != checksum {
        return Err("query index checksum mismatch".into());
    }
    Ok(document.len() - body.len())
}

fn read_index(cache: &Path, identity: &Identity<'_>) -> Result<String> {
    let path = cache.join(QUERY_FILE);
    if !fs::metadata(&path)?.is_file() {
        return Err("query index must be a regular file".into());
    }
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    let uid = capture(command("id").arg("-u"))?.trim().parse::<u32>()?;
    if !metadata.is_file()
        || metadata.len() > MAX_QUERY
        || metadata.mode() & 0o022 != 0
        || (metadata.uid() != uid && metadata.uid() != 0)
    {
        return Err("query index has an unsupported owner, mode, or size".into());
    }
    let mut document = String::new();
    file.take(MAX_QUERY + 1).read_to_string(&mut document)?;
    if document.len() as u64 > MAX_QUERY {
        return Err("query index exceeds the size limit".into());
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let body = decode(&document, identity, now)?;
    document.drain(..body);
    Ok(document)
}

fn save_index(
    cache: &Path,
    identity: &Identity<'_>,
    validity: ScanValidity,
    body: &str,
) -> Result<()> {
    let header = format!(
        "{FORMAT}\t{COLUMNS}\t{}\t{}\t{}\t{}\t{}\n",
        identity.native,
        identity.bundle,
        identity.keyring,
        validity.latest_release,
        validity.valid_until
    );
    let digest = sha256_bytes(format!("{header}{body}").as_bytes())?;
    if (header.len() + digest.len() + body.len() + 1) as u64 > MAX_QUERY {
        return Err("generated query index exceeds the size limit".into());
    }
    let scratch = Scratch::new(cache)?;
    let staged = scratch.path.join(QUERY_FILE);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&staged)?;
    write!(file, "{header}{digest}\n{body}")?;
    file.sync_all()?;
    fs::rename(staged, cache.join(QUERY_FILE))?;
    Ok(())
}

fn build_index<'a>(
    cache: &Path,
    native: &'a str,
    configuration: String,
    policy: &Policy,
) -> Result<(String, Identity<'a>, ScanValidity)> {
    let watermark = crate::trust::Watermark::load(cache)?;
    let scratch = Scratch::new(&std::env::temp_dir())?;
    let bundle = repo::snapshot_bundle(cache, &scratch.path.join(INDEX_BUNDLE))?;
    let identity = Identity {
        native,
        bundle,
        keyring: configuration,
    };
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
    let validity = repo::visit_indexes(
        &scratch.path,
        &scratch.path,
        native,
        &watermark,
        &mut |text, source| {
            policy.prepare(text, Some(&source.origin))?;
            for record in crate::control::package_records(text) {
                let arch = field(&record, "Architecture")?;
                if arch != native && arch != "all" {
                    continue;
                }
                let name = field(&record, "Package")?;
                let version = field(&record, "Version")?;
                let source_name = record
                    .get("Source")
                    .and_then(|value| value.split_whitespace().next())
                    .unwrap_or(name);
                let phased = record
                    .get("Phased-Update-Percentage")
                    .and_then(|value| value.trim().parse::<u32>().ok())
                    .filter(|percentage| *percentage <= 100);
                let priority = policy.priority(&record, Some(&source.origin), native)?;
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
    if query_configuration(native, &Policy::load()?)? != identity.keyring {
        return Err("repository configuration or pins changed; rerun the command".into());
    }
    let mut body = String::new();
    for (name, mut versions) in entries {
        versions.sort_by(|a, b| compare(b.priority, &b.version, a.priority, &a.version));
        for entry in versions {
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
        }
    }
    Ok((body, identity, validity))
}

fn query_configuration(native: &str, policy: &Policy) -> Result<String> {
    let trust = Sources::load(native)?.trust()?;
    if let Some(pin) = policy.digest() {
        sha256_bytes(format!("{trust}\n{pin}").as_bytes())
    } else {
        Ok(trust)
    }
}

fn load(cache: &Path, native: &str, policy: &Policy) -> Result<String> {
    let identity = Identity {
        native,
        bundle: repo::bundle_digest(cache)?,
        keyring: query_configuration(native, policy)?,
    };
    if let Ok(index) = read_index(cache, &identity) {
        return Ok(index);
    }
    let (body, identity, validity) = build_index(cache, native, identity.keyring, policy)?;
    let _ = save_index(cache, &identity, validity, &body);
    Ok(body)
}

pub fn warm(cache: &Path) -> Result<()> {
    load(cache, &repo::native_arch()?, &Policy::load()?)?;
    Ok(())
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

struct Shown {
    priority: i32,
    version: String,
    fields: Vec<(&'static str, String)>,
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
    let policy = Policy::load()?;
    let watermark = crate::trust::Watermark::load(cache)?;
    let work = Scratch::new(&std::env::temp_dir())?;
    let mut selected: Option<Shown> = None;
    repo::visit_indexes(
        cache,
        &work.path,
        &native,
        &watermark,
        &mut |text, source| {
            policy.prepare(text, Some(&source.origin))?;
            for record in crate::control::records_named(text, name) {
                let record_arch = field(&record, "Architecture")?;
                if !relevant(record_arch) {
                    continue;
                }
                let version = field(&record, "Version")?;
                let priority = policy.priority(&record, Some(&source.origin), &native)?;
                if priority <= 0 {
                    continue;
                }
                let better = selected.as_ref().is_none_or(|current| {
                    compare(priority, version, current.priority, &current.version).is_gt()
                });
                if better {
                    selected = Some(Shown {
                        priority,
                        version: version.to_owned(),
                        fields: show_fields(&record),
                    });
                }
            }
            Ok(())
        },
    )?;
    let Some(shown) = selected else {
        return Err(format!(
            "{target} is neither installed nor available in the supported repository indexes"
        )
        .into());
    };
    print_fields(&shown.fields)
}

pub fn package_policy(cache: &Path, target: &str) -> Result<()> {
    let (name, requested_arch) = split_package(target)?;
    let native = repo::native_arch()?;
    let status = fs::read_to_string(Path::new("/").join(STATUS_PATH))?;
    let policy = Policy::load()?;
    let body = load(cache, &native, &policy)?;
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
    let policy = Policy::load()?;
    let watermark = crate::trust::Watermark::load(cache)?;
    let work = Scratch::new(&std::env::temp_dir())?;
    struct Candidate {
        priority: i32,
        version: String,
        arch: String,
        suite: String,
        relationships: Vec<(&'static str, String)>,
    }
    let mut selected: Option<Candidate> = None;
    repo::visit_indexes(
        cache,
        &work.path,
        &native,
        &watermark,
        &mut |text, source| {
            policy.prepare(text, Some(&source.origin))?;
            for record in crate::control::records_named(text, name) {
                let record_arch = field(&record, "Architecture")?;
                if !arch_matches(&native, arch, record_arch) {
                    continue;
                }
                let version = field(&record, "Version")?;
                let priority = policy.priority(&record, Some(&source.origin), &native)?;
                if priority <= 0 {
                    continue;
                }
                let better = selected.as_ref().is_none_or(|current| {
                    compare(priority, version, current.priority, &current.version).is_gt()
                });
                if !better {
                    continue;
                }
                selected = Some(Candidate {
                    priority,
                    version: version.to_owned(),
                    arch: record_arch.to_owned(),
                    suite: source.suite.to_string(),
                    relationships: relationships(&record),
                });
            }
            Ok(())
        },
    )?;
    let Some(candidate) = selected else {
        return Err(format!(
            "{target} is neither installed nor available in the supported repository indexes"
        )
        .into());
    };
    outln!(
        "{name}:{}={} [{}]",
        candidate.arch,
        candidate.version,
        candidate.suite
    )?;
    print_relationships(&candidate.relationships)?;
    Ok(())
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
    fn expires_and_rejects_corrupted_query_rows() -> Result<()> {
        let identity = Identity {
            native: "amd64",
            bundle: "b".repeat(64),
            keyring: "k".repeat(64),
        };
        let header = format!(
            "{FORMAT}\t{COLUMNS}\tamd64\t{}\t{}\t100\t200\n",
            identity.bundle, identity.keyring
        );
        let body = "jq\tamd64\t1.2\ttrixie\t500\trepo\tjq\t-\n";
        let digest = sha256_bytes(format!("{header}{body}").as_bytes())?;
        let document = format!("{header}{digest}\n{body}");
        assert_eq!(&document[decode(&document, &identity, 200)?..], body);
        assert!(decode(&document, &identity, 201).is_err());
        let edited = document.replace("1.2", "1.3");
        assert!(decode(&edited, &identity, 150).is_err());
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
