use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::control::{architecture, field, records};
use crate::{Result, sha256_bytes, sha256_file};

pub const KEYRING: &str = "/usr/share/keyrings/debian-archive-keyring.gpg";

#[derive(Clone, Debug)]
pub struct Source {
    pub uri: String,
    pub suite: String,
    pub components: Vec<String>,
    pub keyrings: Vec<PathBuf>,
    pub inline_key: Option<String>,
    pub fingerprints: Vec<String>,
    pub official: bool,
}

impl Source {
    pub fn flat(&self) -> bool {
        self.suite.ends_with('/')
    }

    pub fn prefix(&self) -> String {
        if self.flat() {
            format!("{}/{}", self.uri, self.suite.trim_end_matches('/'))
                .trim_end_matches('/')
                .to_owned()
        } else {
            format!("{}/dists/{}", self.uri, self.suite)
        }
    }

    pub fn host(&self) -> &str {
        self.uri
            .split_once("://")
            .map_or("", |(_, rest)| rest.split('/').next().unwrap_or(""))
            .split(':')
            .next()
            .unwrap_or("")
    }
}

pub struct Sources {
    pub entries: Vec<Source>,
    pub custom: bool,
}

impl Sources {
    pub fn load(native: &str) -> Result<Self> {
        Self::read(Path::new("/etc/fuc"), native)
    }

    fn read(directory: &Path, native: &str) -> Result<Self> {
        let files = files(
            directory,
            "sources.list",
            "sources.list.d",
            &["list", "sources"],
        )?;
        let defaults = || {
            [
                ("https://deb.debian.org/debian", "trixie"),
                ("https://deb.debian.org/debian", "trixie-updates"),
                ("https://deb.debian.org/debian-security", "trixie-security"),
            ]
            .into_iter()
            .map(|(uri, suite)| Source {
                uri: uri.to_owned(),
                suite: suite.to_owned(),
                components: vec!["main".to_owned()],
                keyrings: vec![KEYRING.into()],
                inline_key: None,
                fingerprints: Vec::new(),
                official: true,
            })
        };
        if files.is_empty() {
            return Ok(Self {
                custom: false,
                entries: defaults().collect(),
            });
        }
        let replace_defaults = files
            .iter()
            .any(|(path, _)| path == &directory.join("sources.list"));
        let mut entries = Vec::new();

        for (path, contents) in files {
            let contents = without_comments(&contents);
            let result = if path.extension().is_some_and(|value| value == "sources") {
                deb822(&contents, native, &mut entries)
            } else {
                one_line(&contents, native, &mut entries)
            };
            result.map_err(|error| format!("{}: {error}", path.display()))?;
        }
        if !replace_defaults {
            let mut baseline: Vec<_> = defaults()
                .filter(|source| {
                    !entries
                        .iter()
                        .any(|other| source.uri == other.uri && source.suite == other.suite)
                })
                .collect();
            baseline.append(&mut entries);
            entries = baseline;
        }
        if entries.len() > 64 {
            return Err("at most 64 source URI/suite combinations are supported".into());
        }
        for (index, source) in entries.iter().enumerate() {
            if entries[..index].iter().any(|other| {
                source.uri == other.uri
                    && source.suite == other.suite
                    && (source.keyrings != other.keyrings
                        || source.inline_key != other.inline_key
                        || source.fingerprints != other.fingerprints)
            }) {
                return Err(
                    format!("conflicting Signed-By for {} {}", source.uri, source.suite).into(),
                );
            }
        }
        Ok(Self {
            entries,
            custom: true,
        })
    }

    pub fn layout(&self) -> Result<String> {
        let mut text = String::new();
        for source in &self.entries {
            use std::fmt::Write;
            writeln!(
                &mut text,
                "{}\t{}\t{}",
                source.uri,
                source.suite,
                source.components.join(" ")
            )?;
            for keyring in &source.keyrings {
                writeln!(&mut text, "{}", keyring.display())?;
            }
            if let Some(key) = &source.inline_key {
                writeln!(&mut text, "inline\t{}", sha256_bytes(key.as_bytes())?)?;
            }
            for fingerprint in &source.fingerprints {
                writeln!(&mut text, "fingerprint\t{fingerprint}")?;
            }
        }
        sha256_bytes(text.as_bytes())
    }

    pub fn trust(&self) -> Result<String> {
        let mut text = self.layout()?;
        let mut digests = std::collections::HashMap::new();
        for source in &self.entries {
            for keyring in &source.keyrings {
                let digest = match digests.entry(keyring) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(sha256_file(keyring).map_err(|error| {
                            format!("cannot read keyring {}: {error}", keyring.display())
                        })?)
                    }
                };
                text.push_str(digest);
            }
        }
        sha256_bytes(text.as_bytes())
    }
}

pub fn files(
    root: &Path,
    main: &str,
    parts: &str,
    extensions: &[&str],
) -> Result<Vec<(PathBuf, String)>> {
    let main = root.join(main);
    let mut paths = Vec::new();
    if main.try_exists()? {
        paths.push(main);
    }
    let directory = root.join(parts);
    match fs::read_dir(&directory) {
        Ok(entries) => {
            let mut extra = Vec::new();
            for entry in entries {
                let path = entry?.path();
                if !path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .is_some_and(|value| {
                        value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                    })
                {
                    continue;
                }
                let ext = path
                    .extension()
                    .and_then(|value| value.to_str())
                    .unwrap_or("");
                if extensions.contains(&ext) && path.is_file() {
                    extra.push(path);
                }
            }
            extra.sort();
            paths.extend(extra);
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    paths
        .into_iter()
        .map(|path| {
            let text = fs::read_to_string(&path)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            Ok((path, text))
        })
        .collect()
}

pub fn without_comments(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .map(|line| if line.trim().is_empty() { "" } else { line })
        .collect::<Vec<_>>()
        .join("\n")
}

fn deb822(text: &str, native: &str, output: &mut Vec<Source>) -> Result<()> {
    for record in records(text) {
        match record.get("Enabled").copied().unwrap_or("yes") {
            "no" => continue,
            "yes" => {}
            _ => return Err("Enabled must be yes or no".into()),
        }
        let types = field(&record, "Types")?;
        if types
            .split_whitespace()
            .any(|value| !matches!(value, "deb" | "deb-src"))
        {
            return Err(format!("unsupported source type: {types}").into());
        }
        if !types.split_whitespace().any(|value| value == "deb") {
            continue;
        }
        for key in record.keys() {
            if !matches!(
                *key,
                "Types"
                    | "URIs"
                    | "Suites"
                    | "Components"
                    | "Signed-By"
                    | "Enabled"
                    | "Architectures"
            ) {
                return Err(format!("unsupported source field: {key}").into());
            }
        }
        let arches = record.get("Architectures").copied().unwrap_or("");
        if !supports(arches.split_whitespace(), native)? {
            continue;
        }
        let keys = field(&record, "Signed-By")?;
        for uri in field(&record, "URIs")?.split_whitespace() {
            for suite in field(&record, "Suites")?.split_whitespace() {
                output.push(source(
                    uri,
                    suite,
                    record.get("Components").copied().unwrap_or(""),
                    keys,
                )?);
            }
        }
    }
    Ok(())
}

fn one_line(text: &str, native: &str, output: &mut Vec<Source>) -> Result<()> {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with("deb-src ") {
            continue;
        }
        let (kind, body) = line
            .split_once(char::is_whitespace)
            .ok_or("incomplete source entry")?;
        if kind != "deb" {
            return Err(format!("unsupported source type: {kind}").into());
        }
        let body = body.trim_start();
        let options = body
            .strip_prefix('[')
            .ok_or("source requires [signed-by=/path/to/keyring.gpg]")?;
        let (options, body) = options
            .split_once(']')
            .ok_or("missing ] in source options")?;
        let mut keys = None;
        let mut supported = true;
        for option in options.split_whitespace() {
            let (name, value) = option
                .split_once('=')
                .ok_or("source option requires a value")?;
            match name {
                "signed-by" if keys.is_none() => keys = Some(value.replace(',', " ")),
                "arch" => supported = supports(value.split(','), native)?,
                _ => return Err(format!("unsupported or repeated source option: {name}").into()),
            }
        }
        if !supported {
            continue;
        }
        let mut words = body.split_whitespace();
        let uri = words.next().ok_or("source requires a URI")?;
        let suite = words.next().ok_or("source requires a suite")?;
        let components = words.collect::<Vec<_>>().join(" ");
        output.push(source(
            uri,
            suite,
            &components,
            &keys.ok_or("source requires Signed-By")?,
        )?);
    }
    Ok(())
}

fn supports<'a>(arches: impl Iterator<Item = &'a str>, native: &str) -> Result<bool> {
    let arches: Vec<_> = arches.collect();
    if arches.iter().any(|arch| !architecture(arch)) {
        return Err("invalid source architecture".into());
    }
    Ok(arches.is_empty() || arches.contains(&native) || arches.contains(&"all"))
}

fn relative_path(value: &str) -> bool {
    !value.is_empty()
        && value.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.+~".contains(&byte))
        })
}

fn source(uri: &str, suite: &str, components: &str, keys: &str) -> Result<Source> {
    let normalized;
    let uri = if let Some(path) = uri
        .strip_prefix("file:/")
        .filter(|path| !path.starts_with('/'))
    {
        normalized = format!("file:///{path}");
        normalized.as_str()
    } else {
        uri
    };
    let (scheme, rest) = uri
        .split_once("://")
        .ok_or("source requires an absolute URI")?;
    if !matches!(scheme, "https" | "http" | "file")
        || rest.is_empty()
        || (scheme == "file" && !rest.starts_with('/'))
        || (scheme != "file" && (rest.starts_with('/') || rest.contains('@')))
        || !rest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/:._+-~".contains(&byte))
    {
        return Err(format!("unsupported source URI: {uri}").into());
    }
    let flat = suite.ends_with('/');
    let components: Vec<_> = components.split_whitespace().map(str::to_owned).collect();
    if (suite != "./" && !relative_path(suite.trim_end_matches('/')))
        || flat != components.is_empty()
        || components.iter().any(|item| !relative_path(item))
    {
        return Err(format!("invalid suite or components: {suite}").into());
    }
    let mut keyrings = Vec::new();
    let mut fingerprints = Vec::new();
    let inline_key = if keys.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        let key = keys
            .lines()
            .map(str::trim)
            .map(|line| if line == "." { "" } else { line })
            .collect::<Vec<_>>()
            .join("\n");
        if !key.ends_with("-----END PGP PUBLIC KEY BLOCK-----") {
            return Err("incomplete embedded Signed-By public key".into());
        }
        Some(key)
    } else {
        for key in keys.split_whitespace() {
            let fingerprint = key.strip_suffix('!').unwrap_or(key);
            if matches!(fingerprint.len(), 40 | 64)
                && fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                fingerprints.push(key.to_ascii_uppercase());
            } else if Path::new(key).is_absolute() && !key.chars().any(char::is_control) {
                keyrings.push(PathBuf::from(key));
            } else {
                return Err("Signed-By requires absolute keyring paths or fingerprints".into());
            }
        }
        if keyrings.is_empty() {
            return Err(
                "Signed-By must include a dedicated keyring or an embedded public key".into(),
            );
        }
        None
    };
    Ok(Source {
        uri: uri.trim_end_matches('/').to_owned(),
        suite: suite.to_owned(),
        components,
        keyrings,
        inline_key,
        fingerprints,
        official: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippets_extend_defaults_unless_the_main_file_is_present() -> Result<()> {
        let directory = crate::Scratch::new(&std::env::temp_dir())?;
        let path = directory.path.join("sources.list.d");
        fs::create_dir(&path)?;
        fs::write(
            path.join("example.sources"),
            concat!(
                "Types: deb\n",
                "# Comment within a stanza\n",
                "URIs: https://example.invalid/apt\n",
                "Suites: vendor\n",
                "Components: main\n",
                "Signed-By: /etc/fuc/vendor.gpg 57F1F4B8F63ABD355D133B7302E082A01C23751B!\n",
                "Architectures: amd64\n"
            ),
        )?;
        let sources = Sources::read(&directory.path, "amd64")?;
        assert_eq!(sources.entries.len(), 4);
        assert_eq!(sources.entries[3].fingerprints.len(), 1);
        fs::write(directory.path.join("sources.list"), "")?;
        let sources = Sources::read(&directory.path, "amd64")?;
        assert_eq!(sources.entries.len(), 1);
        assert_eq!(
            sources.entries[0].prefix(),
            "https://example.invalid/apt/dists/vendor"
        );
        Ok(())
    }
}
