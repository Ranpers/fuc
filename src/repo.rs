use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{Source, Sources};
use crate::control::{Record, arch_matches, architecture, field, records, split_package};
use crate::policy::{Policy, ReleaseOrigin, compare};
use crate::trust::{self, Watermark};
use crate::{Result, Scratch, capture, command, launch_error, sha256_file, sha256_input};

const RELEASE_MAX: u64 = 1024 * 1024;
const INDEX_MAX: u64 = 48 * 1024 * 1024;
const UNPACKED_MAX: u64 = 192 * 1024 * 1024;
pub const INDEX_BUNDLE: &str = "indexes";
const BUNDLE_MAGIC: &[u8] = b"FUCIDX\n";
const DETACHED: u64 = 1 << 63;
const BUNDLE_MAX: u64 = 4 * 1024 * 1024 * 1024;
const COMPARE_MAX: usize = 8 * 1024 * 1024;
const FETCH_PARALLEL: usize = 4;

#[derive(Clone)]
struct FileInfo {
    path: String,
    size: u64,
    hash: String,
}

impl FileInfo {
    fn new(path: &str, size: &str, hash: &str) -> Result<Self> {
        if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid SHA-256 in repository metadata".into());
        }
        if path.is_empty()
            || path
                .split('/')
                .any(|item| item.is_empty() || matches!(item, "." | ".."))
            || !path
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/-_.+~".contains(&byte))
        {
            return Err(format!("unsupported relative repository path: {path}").into());
        }
        Ok(Self {
            path: path.to_owned(),
            size: size.parse()?,
            hash: hash.to_ascii_lowercase(),
        })
    }

    fn verify(&self, file: &Path) -> Result<()> {
        if fs::metadata(file)?.len() != self.size {
            return Err(format!("size mismatch for {}", self.path).into());
        }
        if sha256_file(file)? != self.hash {
            return Err(format!("SHA-256 mismatch for {}", self.path).into());
        }
        Ok(())
    }
}

struct Release {
    date: u64,
    valid_until: u64,
    by_hash: bool,
    indexes: Vec<(String, FileInfo)>,
    suite: String,
    codename: String,
    origin: String,
    label: String,
    version: String,
    not_automatic: bool,
    automatic_upgrades: bool,
}

pub struct IndexSource<'a> {
    pub suite: &'a Arc<str>,
    pub mirror: &'a Arc<str>,
    pub origin: ReleaseOrigin<'a>,
}

fn timestamp(date: &str) -> Result<u64> {
    Ok(
        capture(command("date").args(["-u", "--date", date, "+%s"]))?
            .trim()
            .parse()?,
    )
}

impl Release {
    fn parse(text: &str, source: &Source, arch: &str, enforce_expiry: bool) -> Result<Self> {
        let suite = &source.suite;
        let record = records(text).next().ok_or("empty Release")?;
        let get = |key| record.get(key).copied().unwrap_or("");
        if source.official && (get("Origin") != "Debian" || get("Codename") != suite) {
            return Err(format!("unexpected Origin or Codename for {suite}").into());
        }
        if !source.official
            && !source.flat()
            && [get("Suite"), get("Codename")] != ["", ""]
            && ![get("Suite"), get("Codename")].contains(&suite.as_str())
        {
            return Err(format!("signed suite or codename does not match {suite}").into());
        }
        let date = timestamp(field(&record, "Date")?)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        if date > now.saturating_add(10) {
            return Err(format!("Release date for {suite} is in the future").into());
        }
        let valid_until = if let Some(until) = record.get("Valid-Until") {
            timestamp(until)?
        } else if source.official && suite != "trixie" {
            return Err(format!("missing Valid-Until for {suite}").into());
        } else {
            u64::MAX
        };
        if enforce_expiry && now > valid_until {
            return Err(format!("Release for {suite} has expired; run update").into());
        }
        let by_hash = record.get("Acquire-By-Hash") == Some(&"yes");
        let advertised = get("Architectures");
        let paths = field(&record, "SHA256")?
            .lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                let (hash, size, path) = (parts.next()?, parts.next()?, parts.next()?);
                (parts.next().is_none()).then_some((path, (size, hash)))
            })
            .collect::<HashMap<_, _>>();
        let mut indexes = Vec::new();
        let find = |base: &str| -> Result<Option<FileInfo>> {
            for extension in [".xz", ".gz", ""] {
                let path = format!("{base}{extension}");
                if source.official && extension != ".xz" {
                    break;
                }
                if let Some(&(size, hash)) = paths
                    .get(path.as_str())
                    .or_else(|| paths.get(format!("./{path}").as_str()))
                {
                    let index = FileInfo::new(&path, size, hash)?;
                    if index.size > INDEX_MAX {
                        return Err(format!("index exceeds the size limit: {path}").into());
                    }
                    return Ok(Some(index));
                }
            }
            Ok(None)
        };
        if source.flat() {
            let index = find("Packages")?.ok_or("flat source has no signed Packages index")?;
            indexes.push((String::new(), index));
        } else {
            for component in &source.components {
                let start = indexes.len();
                for architecture in [arch, "all"] {
                    if architecture == "all"
                        && (arch == "all" && indexes.len() > start
                            || source.official
                                && !advertised.split_whitespace().any(|item| item == "all"))
                    {
                        continue;
                    }
                    let base = format!("{component}/binary-{architecture}/Packages");
                    if let Some(index) = find(&base)? {
                        indexes.push((component.clone(), index));
                    } else if source.official {
                        return Err(format!("{suite} lacks {base}.xz").into());
                    }
                }
                if indexes.len() == start {
                    return Err(format!(
                        "{suite}/{component} has no signed index for {arch} or all"
                    )
                    .into());
                }
            }
        }
        Ok(Self {
            date,
            valid_until,
            by_hash,
            indexes,
            suite: get("Suite").to_owned(),
            codename: get("Codename").to_owned(),
            origin: get("Origin").to_owned(),
            label: get("Label").to_owned(),
            version: get("Version").to_owned(),
            not_automatic: get("NotAutomatic") == "yes",
            automatic_upgrades: get("ButAutomaticUpgrades") == "yes",
        })
    }
}

pub struct Archive {
    pub suite: Arc<str>,
    mirror: Arc<str>,
    local: Option<PathBuf>,
    file: FileInfo,
}

impl Archive {
    pub fn from_record(record: &Record<'_>, suite: Arc<str>, mirror: Arc<str>) -> Result<Self> {
        let filename = field(record, "Filename")?;
        let file = FileInfo::new(
            filename.strip_prefix("./").unwrap_or(filename),
            field(record, "Size")?,
            field(record, "SHA256")?,
        )?;
        Ok(Self {
            suite,
            mirror,
            local: None,
            file,
        })
    }

    fn filename(&self) -> &str {
        self.file.path.rsplit('/').next().unwrap_or(&self.file.path)
    }

    pub fn url(&self) -> String {
        if let Some(path) = &self.local {
            return format!("file:{}", path.display());
        }
        format!("{}/{}", self.mirror, self.file.path)
    }

    pub fn read_local(path: &Path, snapshot: &Path) -> Result<Self> {
        if !fs::metadata(path)?.is_file() {
            return Err("local .deb must be a regular file".into());
        }
        let source = File::open(path)?;
        let metadata = source.metadata()?;
        if !metadata.is_file() {
            return Err("local .deb must be a regular file".into());
        }
        let size = metadata.len();
        copy_archive(source, size, snapshot)?;
        Ok(Self {
            suite: "local archive".into(),
            mirror: "".into(),
            local: Some(path.to_owned()),
            file: FileInfo {
                path: "local.deb".to_owned(),
                size,
                hash: sha256_file(snapshot)?,
            },
        })
    }

    pub fn is_local(&self) -> bool {
        self.local.is_some()
    }

    pub fn sha256(&self) -> &str {
        &self.file.hash
    }

    pub fn stage(&self, directory: &Path) -> Result<PathBuf> {
        let local = directory.join(self.filename());
        if let Some(path) = &self.local {
            if !fs::metadata(path)?.is_file() {
                return Err("local .deb must be a regular file".into());
            }
            let source = File::open(path)?;
            let metadata = source.metadata()?;
            if !metadata.is_file() || metadata.len() != self.file.size {
                return Err("local archive changed; save a new plan".into());
            }
            copy_archive(source, self.file.size, &local)?;
        } else {
            fetch(&self.url(), &local, self.file.size)?;
        }
        self.file.verify(&local)?;
        Ok(local)
    }

    pub fn stage_package(
        &self,
        directory: &Path,
        name: &str,
        version: &str,
        arch: &str,
        relationships: &[(&str, &str)],
    ) -> Result<PathBuf> {
        let file = self.stage(directory)?;
        let control = capture(command("dpkg-deb").arg("--field").arg(&file))?;
        let record = records(&control).next().ok_or("empty .deb control data")?;
        for (key, expected) in [
            ("Package", name),
            ("Version", version),
            ("Architecture", arch),
        ] {
            if field(&record, key)? != expected {
                return Err(format!(
                    "{key} of verified archive disagrees with the index for {name}:{arch}={version}"
                )
                .into());
            }
        }
        for &(key, expected) in relationships {
            let actual = record.get(key).copied().unwrap_or("");
            if key == "Multi-Arch" && matches!(actual, "" | "no") && matches!(expected, "" | "no") {
                continue;
            }
            if !actual.split_whitespace().eq(expected.split_whitespace()) {
                return Err(format!(
                    "{key} of verified archive disagrees with the index for {name}:{arch}={version}"
                )
                .into());
            }
        }
        Ok(file)
    }
}

fn copy_archive(source: File, expected: u64, destination: &Path) -> Result<()> {
    if io::copy(
        &mut source.take(expected.saturating_add(1)),
        &mut File::create(destination)?,
    )? != expected
    {
        return Err("local archive changed while reading it".into());
    }
    Ok(())
}

struct Candidate {
    version: String,
    arch: String,
    archive: Archive,
    priority: i32,
}

fn fetch(url: &str, destination: &Path, limit: u64) -> Result<()> {
    if fetch_optional(url, destination, limit)? {
        Ok(())
    } else {
        Err(format!("repository file not found: {url}").into())
    }
}

fn fetch_optional(url: &str, destination: &Path, limit: u64) -> Result<bool> {
    let curl_limit = limit.max(1).to_string();
    let protocol = match url.split_once("://").map(|(scheme, _)| scheme) {
        Some("https") => "=https",
        Some("http") => "=http,https",
        Some("file") => "=file",
        _ => return Err(format!("unsupported repository URL: {url}").into()),
    };
    let mut curl = command("curl");
    curl.args([
        "--disable",
        "--proto",
        protocol,
        "--proto-redir",
        protocol,
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--connect-timeout",
        "20",
        "--max-time",
        "180",
        "--retry",
        "2",
        "--max-filesize",
        &curl_limit,
        "--write-out",
        "%{response_code}",
        "--output",
    ])
    .arg(destination)
    .arg("--")
    .arg(url);
    let output = curl.output().map_err(|error| launch_error(&curl, error))?;
    if output.status.success() {
        if fs::metadata(destination)?.len() > limit {
            return Err(format!("repository file exceeds the size limit: {url}").into());
        }
        return Ok(true);
    }
    if (output.status.code() == Some(22) && output.stdout == b"404")
        || (protocol == "=file" && output.status.code() == Some(37))
    {
        return Ok(false);
    }
    Err(format!(
        "curl failed for {url}: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    )
    .into())
}

fn authenticated_release(
    file: &Path,
    signature: Option<&Path>,
    work: &Path,
    source: &Source,
    arch: &str,
    expiry: bool,
) -> Result<Release> {
    let mut verify = command("gpgv");
    verify.arg("--homedir").arg(work);
    if !source.fingerprints.is_empty() {
        verify.arg("--status-fd=2");
    }
    for (number, keyring) in source.keyrings.iter().enumerate() {
        if keyring
            .extension()
            .is_some_and(|extension| extension == "asc")
        {
            let decoded = work.join(format!("keyring-{number}.gpg"));
            decode_keyring(&fs::read_to_string(keyring)?, &decoded, work)
                .map_err(|error| format!("keyring {}: {error}", keyring.display()))?;
            verify.arg("--keyring").arg(decoded);
        } else {
            verify.arg("--keyring").arg(keyring);
        }
    }
    if let Some(key) = &source.inline_key {
        let decoded = work.join("inline-keyring.gpg");
        decode_keyring(key, &decoded, work)?;
        verify.arg("--keyring").arg(decoded);
    }
    if let Some(signature) = signature {
        verify.arg(signature).arg(file);
    } else {
        verify.args(["--output", "-"]).arg(file);
    }
    let output = verify
        .output()
        .map_err(|error| launch_error(&verify, error))?;
    if !output.status.success() {
        return Err(format!(
            "signature check failed for {} {}: {}",
            source.uri,
            source.suite,
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    if !source.fingerprints.is_empty()
        && !String::from_utf8_lossy(&output.stderr).lines().any(|line| {
            let Some(fields) = line.strip_prefix("[GNUPG:] VALIDSIG ") else {
                return false;
            };
            let mut fields = fields.split_whitespace();
            let signing = fields.next().unwrap_or("");
            let primary = fields.nth(8).unwrap_or("");
            source
                .fingerprints
                .iter()
                .any(|fingerprint| match fingerprint.strip_suffix('!') {
                    Some(exact) => signing.eq_ignore_ascii_case(exact),
                    None => {
                        signing.eq_ignore_ascii_case(fingerprint)
                            || primary.eq_ignore_ascii_case(fingerprint)
                    }
                })
        })
    {
        return Err(format!(
            "signature check failed for {} {}: signer does not match Signed-By",
            source.uri, source.suite
        )
        .into());
    }
    let text = if signature.is_some() {
        fs::read_to_string(file)?
    } else {
        String::from_utf8(output.stdout)?
    };
    Release::parse(&text, source, arch, expiry)
}

fn decode_keyring(text: &str, decoded: &Path, work: &Path) -> Result<()> {
    let mut lines = text.lines();
    if lines.next() != Some("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        return Err("invalid ASCII keyring".into());
    }
    let encoded = work.join("keyring-base64");
    let body = lines
        .by_ref()
        .skip_while(|line| !line.is_empty())
        .skip(1)
        .take_while(|line| !line.starts_with(['=', '-']))
        .collect::<Vec<_>>()
        .join("\n");
    if body.is_empty() {
        return Err("empty ASCII keyring".into());
    }
    fs::write(&encoded, body)?;
    crate::run(
        command("base64")
            .arg("--decode")
            .arg(&encoded)
            .stdout(File::create(decoded)?),
    )
}

fn unpack(file: &Path, index: &FileInfo) -> Result<String> {
    let mut decompress = if index.path.ends_with(".xz") {
        let mut command = command("xz");
        command.arg("--memlimit-decompress=64MiB");
        command
    } else if index.path.ends_with(".gz") {
        command("gzip")
    } else {
        return Ok(fs::read_to_string(file)?);
    };
    let mut child = decompress
        .args(["--decompress", "--stdout", "--"])
        .arg(file)
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| launch_error(&decompress, error))?;
    let mut bytes = Vec::new();
    let result = child
        .stdout
        .take()
        .ok_or("missing xz stdout")?
        .take(UNPACKED_MAX + 1)
        .read_to_end(&mut bytes);
    let status = child.wait()?;
    result?;
    if !status.success() || bytes.len() as u64 > UNPACKED_MAX {
        return Err(format!("cannot decompress {} within size limit", index.path).into());
    }
    Ok(String::from_utf8(bytes)?)
}

fn exact_copy(input: &mut impl Read, destination: &Path, size: u64) -> Result<()> {
    if io::copy(&mut input.take(size), &mut File::create(destination)?)? != size {
        return Err("truncated index cache; run update".into());
    }
    Ok(())
}

type IndexVisitor<'a> = dyn FnMut(&str, &IndexSource<'_>) -> Result<()> + 'a;

pub struct ScanValidity {
    pub latest_release: u64,
    pub valid_until: u64,
}

struct BundleInfo {
    dates: Vec<u64>,
    /// Raw Release and signature blocks, kept to detect an unchanged update.
    releases: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    blocks: HashMap<String, (u64, u64)>,
    validity: ScanValidity,
}

fn unavailable(error: impl std::fmt::Display) -> String {
    format!("cannot read repository indexes; run fuc update: {error}")
}

fn open_bundle(cache: &Path) -> Result<File> {
    trust::verify_cache(cache)?;
    let path = cache.join(INDEX_BUNDLE);
    let Some(file) = trust::open_private(&path, BUNDLE_MAX).map_err(unavailable)? else {
        return Err(unavailable(format!("{} is missing", path.display())).into());
    };
    Ok(file)
}

pub fn bundle_digest(cache: &Path) -> Result<String> {
    sha256_input(open_bundle(cache)?.into())
}

fn read_bundle(
    cache: &Path,
    work: &Path,
    arch: &str,
    sources: &Sources,
    watermark: &Watermark,
    mut visitor: Option<&mut IndexVisitor<'_>>,
) -> Result<(File, BundleInfo)> {
    let file = open_bundle(cache)?;
    let size = file.metadata()?.len();
    let mut bundle = BufReader::new(file);
    let mut marker = vec![0; BUNDLE_MAGIC.len()];
    bundle.read_exact(&mut marker)?;
    if marker.as_slice() == BUNDLE_MAGIC {
        let mut layout = [0; 64];
        bundle.read_exact(&mut layout)?;
        if layout.as_slice() != sources.layout()?.as_bytes() {
            return Err("configured repositories changed; run fuc update".into());
        }
    } else if !sources.custom {
        bundle.rewind()?;
    } else {
        return Err("configured repositories changed; run fuc update".into());
    }
    let mut info = BundleInfo {
        dates: Vec::with_capacity(sources.entries.len()),
        releases: Vec::new(),
        blocks: HashMap::new(),
        validity: ScanValidity {
            latest_release: 0,
            valid_until: u64::MAX,
        },
    };
    let release_file = work.join("verified-Release");
    let signature_file = work.join("verified-Release.gpg");
    for source in &sources.entries {
        let mut size = [0; 8];
        bundle.read_exact(&mut size)?;
        let size = u64::from_le_bytes(size);
        let signed_size = size & !DETACHED;
        if signed_size == 0 || signed_size > RELEASE_MAX {
            return Err("invalid Release size in repository cache; run update".into());
        }
        exact_copy(&mut bundle, &release_file, signed_size)?;
        let signature = if size & DETACHED != 0 {
            let mut size = [0; 8];
            bundle.read_exact(&mut size)?;
            let size = u64::from_le_bytes(size);
            if size == 0 || size > RELEASE_MAX {
                return Err("invalid detached Release signature size; run update".into());
            }
            exact_copy(&mut bundle, &signature_file, size)?;
            Some(signature_file.as_path())
        } else {
            None
        };
        let release = authenticated_release(
            &release_file,
            signature,
            work,
            source,
            arch,
            visitor.is_some(),
        )?;
        watermark.check(&source.uri, &source.suite, release.date)?;
        info.dates.push(release.date);
        if visitor.is_none() {
            let signature = signature.map(fs::read).transpose()?;
            info.releases.push((fs::read(&release_file)?, signature));
        }
        info.validity.latest_release = info.validity.latest_release.max(release.date);
        info.validity.valid_until = info.validity.valid_until.min(release.valid_until);
        let suite: Arc<str> = Arc::from(source.suite.as_str());
        let mirror: Arc<str> = Arc::from(source.uri.as_str());
        if let Some(visit) = visitor.as_deref_mut() {
            let parallelism =
                std::thread::available_parallelism().map_or(1, |cpus| cpus.get().min(2));
            for indexes in release.indexes.chunks(parallelism) {
                std::thread::scope(|scope| -> Result<()> {
                    let mut jobs = Vec::new();
                    for (number, (component, index)) in indexes.iter().enumerate() {
                        let path = work.join(format!("verified-Packages-{number}"));
                        exact_copy(&mut bundle, &path, index.size)?;
                        let job = scope.spawn(move || {
                            (|| {
                                index.verify(&path)?;
                                unpack(&path, index)
                            })()
                            .map_err(|error| error.to_string())
                        });
                        jobs.push((component, job));
                    }
                    for (component, job) in jobs {
                        let text = job.join().map_err(|_| "repository index worker failed")??;
                        visit(
                            &text,
                            &IndexSource {
                                suite: &suite,
                                mirror: &mirror,
                                origin: ReleaseOrigin {
                                    host: source.host(),
                                    suite: &release.suite,
                                    codename: &release.codename,
                                    origin: &release.origin,
                                    label: &release.label,
                                    version: &release.version,
                                    component,
                                    not_automatic: release.not_automatic,
                                    automatic_upgrades: release.automatic_upgrades,
                                },
                            },
                        )?;
                    }
                    Ok(())
                })?;
            }
        } else {
            for (_, index) in &release.indexes {
                let offset = bundle.stream_position()?;
                bundle.seek_relative(i64::try_from(index.size)?)?;
                info.blocks.insert(index.hash.clone(), (offset, index.size));
            }
        }
    }
    if bundle.stream_position()? != size || bundle.read(&mut [0])? != 0 {
        return Err("repository cache size does not match the signed metadata; run update".into());
    }
    // Comparing metadata byte for byte is only an optimisation for the next
    // update; keep it bounded instead of holding large Releases in memory.
    let compared: usize = info
        .releases
        .iter()
        .map(|(release, signature)| release.len() + signature.as_ref().map_or(0, Vec::len))
        .sum();
    if compared > COMPARE_MAX {
        info.releases.clear();
    }
    Ok((bundle.into_inner(), info))
}

pub fn default_cache(reuse_legacy: bool) -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_CACHE_HOME").filter(|path| !path.is_empty()) {
        Some(cache) => PathBuf::from(cache),
        None => PathBuf::from(std::env::var_os("HOME").ok_or("set HOME or pass --cache DIR")?)
            .join(".cache"),
    };
    let current = base.join("fuc");
    if reuse_legacy && !current.join(INDEX_BUNDLE).try_exists()? {
        let previous = base.join("debgraph");
        if previous.join(INDEX_BUNDLE).try_exists()? {
            return Ok(previous);
        }
    }
    Ok(current)
}

pub fn native_arch() -> Result<String> {
    let arch = capture(command("dpkg").arg("--print-architecture"))?;
    let arch = arch.trim();
    if !architecture(arch) {
        return Err("invalid native Debian architecture".into());
    }
    Ok(arch.to_owned())
}

pub fn update(cache: &Path) -> Result<()> {
    capture(command("gpgv").arg("--version"))?;
    trust::prepare_cache(cache)?;
    let lock = update_lock(cache)?;
    lock.lock()?;
    let work = Scratch::new(cache)?;
    let arch = native_arch()?;
    let sources = Sources::load(&arch)?;
    let configuration = sources.trust()?;
    if sources.entries.is_empty() {
        return Err("no binary repositories are configured for the native architecture".into());
    }
    let mut watermark = Watermark::load(cache)?;
    let previous = if cache.join(INDEX_BUNDLE).exists() {
        match read_bundle(cache, &work.path, &arch, &sources, &watermark, None) {
            Ok(bundle) => Some(bundle),
            Err(error) => {
                errln!("Rebuilding the cache from authenticated remote metadata: {error}");
                None
            }
        }
    } else {
        None
    };
    // Adopt the dates of a bundle that predates the watermark file.
    if let Some((_, info)) = &previous {
        for (source, date) in sources.entries.iter().zip(&info.dates) {
            watermark.record(&source.uri, &source.suite, *date);
        }
    }
    let staged = work.path.join("bundle");
    // Fetch every Release before writing anything, so an unchanged repository
    // leaves the existing bundle and indexes untouched. Fetches overlap
    // because each Release costs a round trip; authentication stays serial
    // because gpgv decodes keyrings into shared scratch paths.
    let mut staged_releases = Vec::with_capacity(sources.entries.len());
    let parallel = std::thread::available_parallelism()
        .map_or(1, |cpus| cpus.get())
        .min(FETCH_PARALLEL);
    for (offset, chunk) in sources.entries.chunks(parallel).enumerate() {
        let fetched = std::thread::scope(|scope| {
            let jobs: Vec<_> = chunk
                .iter()
                .enumerate()
                .map(|(index, source)| {
                    let number = offset + index;
                    let release = work.path.join(format!("release-{number}"));
                    let signature = work.path.join(format!("signature-{number}"));
                    let (job_release, job_signature) = (release.clone(), signature.clone());
                    let job = scope.spawn(move || -> std::result::Result<bool, String> {
                        let prefix = source.prefix();
                        let inrelease = fetch_optional(
                            &format!("{prefix}/InRelease"),
                            &job_release,
                            RELEASE_MAX,
                        )
                        .map_err(|error| error.to_string())?;
                        if inrelease {
                            return Ok(false);
                        }
                        fetch(&format!("{prefix}/Release"), &job_release, RELEASE_MAX)
                            .map_err(|error| error.to_string())?;
                        fetch(
                            &format!("{prefix}/Release.gpg"),
                            &job_signature,
                            RELEASE_MAX,
                        )
                        .map_err(|error| error.to_string())?;
                        Ok(true)
                    });
                    (release, signature, job)
                })
                .collect();
            jobs.into_iter()
                .map(|(release, signature, job)| {
                    let detached = job.join().map_err(|_| "repository fetch worker failed")??;
                    Ok((release, signature, detached))
                })
                .collect::<Result<Vec<_>>>()
        })?;
        staged_releases.extend(fetched);
    }
    let mut fetched = Vec::with_capacity(sources.entries.len());
    for ((release_path, signature_path, detached), source) in
        staged_releases.into_iter().zip(&sources.entries)
    {
        let signature = detached.then_some(signature_path.as_path());
        let release =
            authenticated_release(&release_path, signature, &work.path, source, &arch, true)?;
        watermark.check(&source.uri, &source.suite, release.date)?;
        let bytes = fs::read(&release_path)?;
        let signature = signature.map(fs::read).transpose()?;
        fetched.push((release, bytes, signature));
    }
    let unchanged = previous.as_ref().is_some_and(|(_, info)| {
        info.releases.len() == fetched.len()
            && info
                .releases
                .iter()
                .zip(&fetched)
                .all(|(before, (_, bytes, signature))| {
                    before.0.as_slice() == bytes.as_slice()
                        && before.1.as_ref() == signature.as_ref()
                })
            && watermark.bundle().is_some_and(|stored| {
                sha256_file(&cache.join(INDEX_BUNDLE)).is_ok_and(|digest| digest == stored)
            })
    });
    if unchanged {
        if Sources::load(&arch)?.trust()? != configuration {
            return Err(
                "repository configuration or keys changed during update; rerun the command".into(),
            );
        }
        for source in &sources.entries {
            outln!(
                "Verified {} {} (metadata unchanged)",
                source.uri,
                source.suite
            )?;
        }
        watermark.store()?;
        return Ok(());
    }
    // Stage every index block first, reusing or downloading each one in
    // parallel, then assemble the bundle in source order so its bytes stay
    // deterministic.
    let bundle_path = cache.join(INDEX_BUNDLE);
    let bundle_path = bundle_path.as_path();
    let work_dir = work.path.as_path();
    let mut jobs = Vec::new();
    let mut counts = Vec::with_capacity(sources.entries.len());
    for ((release, _, _), source) in fetched.iter().zip(&sources.entries) {
        counts.push(release.indexes.len());
        let prefix = source.prefix();
        for (_, index) in &release.indexes {
            jobs.push(IndexJob {
                number: jobs.len(),
                prefix: prefix.clone(),
                by_hash: release.by_hash,
                index: index.clone(),
            });
        }
    }
    let parallel = std::thread::available_parallelism()
        .map_or(1, |cpus| cpus.get())
        .min(FETCH_PARALLEL);
    let blocks = previous.as_ref().map(|(_, info)| &info.blocks);
    let mut staged_indexes = Vec::with_capacity(jobs.len());
    for chunk in jobs.chunks(parallel) {
        let results = std::thread::scope(|scope| -> Result<Vec<(PathBuf, bool)>> {
            let handles: Vec<_> = chunk
                .iter()
                .map(|job| {
                    scope.spawn(move || -> std::result::Result<bool, String> {
                        stage_index(job, work_dir, blocks, bundle_path)
                            .map_err(|error| error.to_string())
                    })
                })
                .collect();
            handles
                .into_iter()
                .zip(chunk)
                .map(|(handle, job)| {
                    let reused = handle
                        .join()
                        .map_err(|_| "repository index worker failed")??;
                    Ok((work_dir.join(format!("index-{}", job.number)), reused))
                })
                .collect()
        })?;
        staged_indexes.extend(results);
    }
    let mut bundle = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&staged)?;
    if sources.custom {
        bundle.write_all(BUNDLE_MAGIC)?;
        bundle.write_all(sources.layout()?.as_bytes())?;
    }
    let mut cursor = 0;
    for (((release, release_bytes, signature), source), count) in
        fetched.into_iter().zip(&sources.entries).zip(&counts)
    {
        let suite = &source.suite;
        watermark.record(&source.uri, &source.suite, release.date);
        let size = release_bytes.len() as u64 | if signature.is_some() { DETACHED } else { 0 };
        bundle.write_all(&size.to_le_bytes())?;
        bundle.write_all(&release_bytes)?;
        if let Some(signature) = &signature {
            bundle.write_all(&(signature.len() as u64).to_le_bytes())?;
            bundle.write_all(signature)?;
        }
        let mut reused = 0;
        let mut downloaded = 0;
        for _ in 0..*count {
            let (path, was_reused) = &staged_indexes[cursor];
            if *was_reused {
                reused += 1;
            } else {
                downloaded += 1;
            }
            io::copy(&mut File::open(path)?, &mut bundle)?;
            if bundle.stream_position()? > BUNDLE_MAX {
                return Err("repository cache exceeds the combined size limit".into());
            }
            cursor += 1;
        }
        outln!(
            "Verified {} {suite} ({arch} and architecture-independent packages, {reused} reused, {downloaded} downloaded)",
            source.uri
        )?;
    }
    if Sources::load(&arch)?.trust()? != configuration {
        return Err(
            "repository configuration or keys changed during update; rerun the command".into(),
        );
    }
    bundle.sync_all()?;
    let digest = sha256_file(&staged)?;
    fs::rename(staged, cache.join(INDEX_BUNDLE))?;
    File::open(cache)?.sync_all()?;
    watermark.set_bundle(&digest);
    watermark.store()?;
    Ok(())
}

/// A signed index that still has to be copied from the previous bundle or
/// downloaded, before it is appended to the new bundle in source order.
struct IndexJob {
    number: usize,
    prefix: String,
    by_hash: bool,
    index: FileInfo,
}

fn stage_index(
    job: &IndexJob,
    work: &Path,
    blocks: Option<&HashMap<String, (u64, u64)>>,
    bundle: &Path,
) -> Result<bool> {
    let destination = work.join(format!("index-{}", job.number));
    let reused = match (blocks, File::open(bundle)) {
        (Some(blocks), Ok(mut previous)) => {
            reuse_block(&mut previous, blocks, &job.index, &destination).is_ok_and(|reused| reused)
        }
        _ => false,
    };
    if reused {
        return Ok(true);
    }
    if job.by_hash {
        let dir = job.index.path.rsplit_once('/').map_or("", |(dir, _)| dir);
        let base = if dir.is_empty() {
            job.prefix.clone()
        } else {
            format!("{}/{}", job.prefix, dir)
        };
        let by_hash = format!("{base}/by-hash/SHA256/{}", job.index.hash);
        if fetch_optional(&by_hash, &destination, job.index.size)? {
            job.index.verify(&destination)?;
            return Ok(false);
        }
    }
    fetch(
        &format!("{}/{}", job.prefix, job.index.path),
        &destination,
        job.index.size,
    )?;
    job.index.verify(&destination)?;
    Ok(false)
}

fn update_lock(cache: &Path) -> Result<File> {
    let path = cache.join("update.lock");
    match fs::symlink_metadata(&path) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(format!(
                "update lock {} must be a regular file; remove it and retry",
                path.display()
            )
            .into());
        }
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)?)
}

fn reuse_block(
    previous: &mut File,
    blocks: &HashMap<String, (u64, u64)>,
    expected: &FileInfo,
    destination: &Path,
) -> Result<bool> {
    let Some(&(offset, size)) = blocks.get(&expected.hash) else {
        return Ok(false);
    };
    if expected.size != size {
        return Ok(false);
    }
    previous.seek(SeekFrom::Start(offset))?;
    exact_copy(previous, destination, size)?;
    expected.verify(destination)?;
    Ok(true)
}

pub fn visit_indexes(
    cache: &Path,
    work: &Path,
    arch: &str,
    watermark: &Watermark,
    visitor: &mut IndexVisitor<'_>,
) -> Result<ScanValidity> {
    let sources = Sources::load(arch)?;
    let trust = sources.trust()?;
    let (_, info) = read_bundle(cache, work, arch, &sources, watermark, Some(visitor))?;
    if Sources::load(arch)?.trust()? != trust {
        return Err(
            "repository configuration or keys changed during verification; rerun the command"
                .into(),
        );
    }
    Ok(info.validity)
}

pub fn snapshot_bundle(cache: &Path, destination: &Path) -> Result<String> {
    let source = open_bundle(cache)?;
    let size = io::copy(
        &mut source.take(BUNDLE_MAX + 1),
        &mut File::create(destination)?,
    )?;
    if size > BUNDLE_MAX {
        return Err("repository bundle exceeds the size limit; run fuc update".into());
    }
    sha256_file(destination)
}

pub fn download(cache: &Path, target: &str, output_dir: &Path) -> Result<()> {
    crate::install_plan::check_install_request(target)?;
    let (package, requested_version) = target
        .split_once('=')
        .map_or((target, None), |(package, version)| {
            (package, Some(version))
        });
    let (name, arch) = split_package(package)?;
    let work = Scratch::new(output_dir)?;
    let native = native_arch()?;
    let policy = Policy::load()?;
    let watermark = Watermark::load(cache)?;
    let mut selected: Option<Candidate> = None;
    visit_indexes(
        cache,
        &work.path,
        &native,
        &watermark,
        &mut |text, source| {
            policy.prepare(text, Some(&source.origin))?;
            for record in crate::control::records_named(text, name) {
                let candidate_arch = field(&record, "Architecture")?;
                if !arch_matches(&native, arch, candidate_arch) {
                    continue;
                }
                let version = field(&record, "Version")?;
                if requested_version
                    .is_some_and(|wanted| !crate::control::version_cmp(version, wanted).is_eq())
                {
                    continue;
                }
                let priority = policy.priority(&record, Some(&source.origin), &native)?;
                if priority <= 0
                    || selected.as_ref().is_some_and(|current| {
                        !compare(priority, version, current.priority, &current.version).is_gt()
                    })
                {
                    continue;
                }
                selected = Some(Candidate {
                    version: version.to_owned(),
                    arch: candidate_arch.to_owned(),
                    archive: Archive::from_record(
                        &record,
                        source.suite.clone(),
                        source.mirror.clone(),
                    )?,
                    priority,
                });
            }
            Ok(())
        },
    )?;
    let selected = selected.ok_or_else(|| {
        format!("{target} has no eligible version in the supported repository indexes")
    })?;
    let filename = selected.archive.filename();
    let local = selected.archive.stage(&work.path)?;
    outln!(
        "Verified {name}:{} {} [{}]",
        selected.arch,
        selected.version,
        selected.archive.suite
    )?;
    let output = output_dir.join(filename);
    File::open(&local)?.sync_all()?;
    fs::hard_link(local, &output)?;
    outln!("{}", output.display())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reusable_block_must_match_the_freshly_signed_digest() -> Result<()> {
        let scratch = Scratch::new(&std::env::temp_dir())?;
        let original = scratch.path.join("original");
        let candidate = scratch.path.join("candidate");
        let known = scratch.path.join("known");
        fs::write(&original, b"prefixsigned")?;
        fs::write(&known, b"signed")?;
        let hash = sha256_file(&known)?;
        let index = FileInfo::new("main/binary-amd64/Packages.xz", "6", &hash)?;
        let blocks = HashMap::from([(hash, (6, 6))]);
        assert!(reuse_block(
            &mut File::open(&original)?,
            &blocks,
            &index,
            &candidate
        )?);
        assert_eq!(fs::read(&candidate)?, b"signed");
        fs::write(&original, b"prefixtamper")?;
        assert!(reuse_block(&mut File::open(&original)?, &blocks, &index, &candidate).is_err());
        Ok(())
    }

    #[test]
    fn rejects_unsafe_repository_locations() {
        let hash = "a".repeat(64);
        assert!(FileInfo::new("pool/main/a/a_1_all.deb", "123", &hash).is_ok());
        for path in [
            "../pkg.deb",
            "/pkg.deb",
            "pool/%2e%2e/pkg.deb",
            "pool/pkg.deb?ignored",
        ] {
            assert!(FileInfo::new(path, "123", &hash).is_err());
        }
    }
}
