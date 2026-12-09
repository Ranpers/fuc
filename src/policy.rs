use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::config::{files, without_comments};
use crate::control::{Record, field, records, version_cmp};
use crate::{Result, sha256_bytes};

pub struct ReleaseOrigin<'a> {
    pub host: &'a str,
    pub suite: &'a str,
    pub codename: &'a str,
    pub origin: &'a str,
    pub label: &'a str,
    pub version: &'a str,
    pub component: &'a str,
    pub not_automatic: bool,
    pub automatic_upgrades: bool,
}

enum Pin {
    Version(String),
    SourceVersion(String),
    Host(String),
    Release(Vec<(String, String)>),
}

struct Rule {
    packages: Vec<String>,
    pin: Pin,
    priority: i32,
}

#[derive(Default)]
pub struct Policy {
    rules: Vec<Rule>,
    target: String,
    digest: Option<String>,
    regexes: BTreeSet<String>,
    matches: RefCell<HashMap<String, HashSet<String>>>,
}

impl Policy {
    pub fn load() -> Result<Self> {
        Self::read(Path::new("/etc/fuc"))
    }

    fn read(root: &Path) -> Result<Self> {
        let mut policy = Self::default();
        let mut manifest = String::new();
        match fs::read_to_string(root.join("default-release")) {
            Ok(text) => {
                policy.target = without_comments(&text).trim().to_owned();
                if policy.target.split_whitespace().count() != 1 {
                    return Err("default-release must contain one release name".into());
                }
                manifest.push_str(&format!("default-release\n{}\n", policy.target));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        for (path, text) in files(root, "preferences", "preferences.d", &["", "pref"])? {
            manifest.push_str(&format!("{}\n{}\n", path.display(), text));
            for record in records(&without_comments(&text)) {
                let rule =
                    Rule::parse(&record).map_err(|error| format!("{}: {error}", path.display()))?;
                for pattern in rule
                    .packages
                    .iter()
                    .flat_map(|package| {
                        let (_, name, arch) = package_pattern(package);
                        [Some(name), arch].into_iter().flatten()
                    })
                    .chain(rule.pin.patterns())
                {
                    if let Some(regex) = regex(pattern) {
                        policy.regexes.insert(regex.to_owned());
                    }
                }
                policy.rules.push(rule);
            }
        }
        if !manifest.is_empty() {
            policy.digest = Some(sha256_bytes(manifest.as_bytes())?);
        }
        Ok(policy)
    }

    pub fn digest(&self) -> Option<&str> {
        self.digest.as_deref()
    }

    pub fn prepare(&self, text: &str, release: Option<&ReleaseOrigin<'_>>) -> Result<()> {
        if self.regexes.is_empty() {
            return Ok(());
        }
        let mut values = BTreeSet::from([""]);
        let host = release.map_or(String::new(), |release| release.host.to_ascii_lowercase());
        if let Some(release) = release {
            values.extend([
                host.as_str(),
                release.suite,
                release.codename,
                release.origin,
                release.label,
                release.version,
                release.component,
            ]);
        }
        for (field, value) in text.lines().filter_map(|line| line.split_once(':')) {
            let value = value.trim();
            match field {
                "Package" | "Architecture" | "Version" => {
                    values.insert(value);
                }
                "Source" => {
                    let (name, version) = source_fields(value, "");
                    values.extend([name, version]);
                }
                _ => {}
            }
        }
        let scratch = crate::Scratch::new(&std::env::temp_dir())?;
        let path = scratch.path.join("values");
        let mut input = values.into_iter().collect::<Vec<_>>().join("\n");
        input.push('\n');
        fs::write(&path, input)?;
        let mut matches = self.matches.borrow_mut();
        matches.clear();
        for expression in &self.regexes {
            let mut command = crate::command("grep");
            command.args(["-E", "--", expression]).arg(&path);
            let output = command
                .output()
                .map_err(|error| crate::launch_error(&command, error))?;
            if !output.status.success() && output.status.code() != Some(1) {
                return Err(format!(
                    "invalid pin expression /{expression}/: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                )
                .into());
            }
            matches.insert(
                expression.clone(),
                String::from_utf8(output.stdout)?
                    .lines()
                    .map(str::to_owned)
                    .collect(),
            );
        }
        Ok(())
    }

    fn matches(&self, pattern: &str, value: &str) -> bool {
        if let Some(regex) = regex(pattern) {
            self.matches
                .borrow()
                .get(regex)
                .is_some_and(|values| values.contains(value))
        } else {
            glob(pattern, value)
        }
    }

    pub fn priority(
        &self,
        record: &Record<'_>,
        release: Option<&ReleaseOrigin<'_>>,
        native: &str,
    ) -> Result<i32> {
        let default = match release {
            None => 100,
            Some(r)
                if !self.target.is_empty()
                    && [r.suite, r.codename, r.version].contains(&self.target.as_str()) =>
            {
                990
            }
            Some(r) if r.not_automatic => {
                if r.automatic_upgrades {
                    100
                } else {
                    1
                }
            }
            Some(_) => 500,
        };
        if self.rules.is_empty() {
            return Ok(default);
        }
        let name = field(record, "Package")?;
        let version = field(record, "Version")?;
        let arch = field(record, "Architecture")?;
        let (source, source_version) =
            source_fields(record.get("Source").copied().unwrap_or(name), version);
        let mut generic = None;
        for rule in &self.rules {
            let matched = rule.packages.iter().any(|pattern| {
                let (source_rule, name_pattern, selector) = package_pattern(pattern);
                let selected_arch = match selector {
                    Some("any") => true,
                    Some("native") | None => arch == native || arch == "all" || pattern == "*",
                    Some(selector) => self.matches(selector, arch),
                };
                let name = if source_rule { source } else { name };
                let version = if source_rule { source_version } else { version };
                selected_arch
                    && self.matches(name_pattern, name)
                    && rule
                        .pin
                        .matches(self, version, source_version, arch, release)
            });
            if !matched {
                continue;
            }
            if rule.packages.as_slice() != ["*"] || rule.pin.specific() {
                return Ok(rule.priority);
            }
            generic =
                Some(generic.map_or(rule.priority, |priority: i32| priority.max(rule.priority)));
        }
        Ok(if default == 990 {
            default
        } else {
            generic.unwrap_or(default)
        })
    }
}

impl Rule {
    fn parse(record: &Record<'_>) -> Result<Self> {
        let packages: Vec<_> = field(record, "Package")?
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        if packages.is_empty() {
            return Err("Package requires package selectors".into());
        }
        let (kind, expression) = field(record, "Pin")?
            .split_once(char::is_whitespace)
            .ok_or("Pin requires a type and expression")?;
        let expression = expression.trim().trim_matches('"');
        let pin = match kind {
            "version" if !expression.is_empty() => Pin::Version(expression.to_owned()),
            "source-version" if !expression.is_empty() => Pin::SourceVersion(expression.to_owned()),
            "origin" if regex(expression).is_some() => Pin::Host(expression.to_owned()),
            "origin" => Pin::Host(expression.to_ascii_lowercase()),
            "release" if !expression.contains('=') && !expression.is_empty() => {
                Pin::Release(vec![("a".to_owned(), expression.to_owned())])
            }
            "release" => {
                let mut fields = Vec::new();
                for value in expression.split(',') {
                    let (key, pattern) = value
                        .trim()
                        .split_once('=')
                        .ok_or("release pins require key=value")?;
                    if !matches!(key, "a" | "n" | "o" | "l" | "v" | "c" | "b") || pattern.is_empty()
                    {
                        return Err(format!("invalid release selector: {value}").into());
                    }
                    fields.retain(|(existing, _)| existing != key);
                    fields.push((key.to_owned(), pattern.trim_matches('"').to_owned()));
                }
                Pin::Release(fields)
            }
            _ => return Err(format!("unsupported pin type: {kind}").into()),
        };
        let priority = field(record, "Pin-Priority")?.parse()?;
        if priority == 0 {
            return Err("Pin-Priority must be nonzero".into());
        }
        Ok(Self {
            packages,
            pin,
            priority,
        })
    }
}

impl Pin {
    fn patterns(&self) -> Vec<&str> {
        match self {
            Self::Version(pattern) | Self::SourceVersion(pattern) | Self::Host(pattern) => {
                vec![pattern]
            }
            Self::Release(fields) => fields.iter().map(|(_, pattern)| pattern.as_str()).collect(),
        }
    }

    fn specific(&self) -> bool {
        match self {
            Self::Version(pattern) | Self::SourceVersion(pattern) => pattern != "*",
            _ => self.patterns().iter().any(|pattern| {
                *pattern != "*" && (regex(pattern).is_some() || pattern.contains(['*', '?', '[']))
            }),
        }
    }

    fn matches(
        &self,
        policy: &Policy,
        version: &str,
        source: &str,
        arch: &str,
        release: Option<&ReleaseOrigin<'_>>,
    ) -> bool {
        match self {
            Self::Version(pattern) => policy.matches(pattern, version),
            Self::SourceVersion(pattern) => policy.matches(pattern, source),
            Self::Host(pattern) => policy.matches(
                pattern,
                &release.map_or("", |r| r.host).to_ascii_lowercase(),
            ),
            Self::Release(fields) => release.is_some_and(|r| {
                fields.iter().all(|(key, pattern)| {
                    policy.matches(
                        pattern,
                        match key.as_str() {
                            "a" => r.suite,
                            "n" => r.codename,
                            "o" => r.origin,
                            "l" => r.label,
                            "v" => r.version,
                            "c" => r.component,
                            "b" => arch,
                            _ => unreachable!("validated release selector"),
                        },
                    )
                })
            }),
        }
    }
}

fn regex(pattern: &str) -> Option<&str> {
    pattern.strip_prefix('/')?.strip_suffix('/')
}

fn package_pattern(pattern: &str) -> (bool, &str, Option<&str>) {
    let source = pattern.starts_with("src:");
    let pattern = pattern.strip_prefix("src:").unwrap_or(pattern);
    if regex(pattern).is_some() {
        (source, pattern, None)
    } else if let Some((pattern, arch)) = pattern.rsplit_once(':') {
        (source, pattern, Some(arch))
    } else {
        (source, pattern, None)
    }
}

fn source_fields<'a>(source: &'a str, version: &'a str) -> (&'a str, &'a str) {
    source
        .split_once(char::is_whitespace)
        .map_or((source, version), |(name, version)| {
            (
                name,
                version.trim().trim_start_matches('(').trim_end_matches(')'),
            )
        })
}

fn glob(pattern: &str, value: &str) -> bool {
    let (pattern, value) = (pattern.as_bytes(), value.as_bytes());
    let (mut p, mut v) = (0, 0);
    let mut star = None;
    while v < value.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, v));
                p += 1;
            }
            Some(&token) => {
                if let Some(next) = glob_character(pattern, p, token, value[v]) {
                    p = next;
                    v += 1;
                    continue;
                }
                if let Some((index, consumed)) = star {
                    v = consumed + 1;
                    p = index + 1;
                    star = Some((index, v));
                } else {
                    return false;
                }
            }
            None => {
                if let Some((index, consumed)) = star {
                    v = consumed + 1;
                    p = index + 1;
                    star = Some((index, v));
                } else {
                    return false;
                }
            }
        }
    }
    pattern[p..].iter().all(|&byte| byte == b'*')
}

fn glob_character(pattern: &[u8], position: usize, token: u8, letter: u8) -> Option<usize> {
    if token == b'[' {
        let rest = &pattern[position + 1..];
        if let Some(end) = rest.iter().position(|&byte| byte == b']') {
            let class = &rest[..end];
            let (negated, mut class) = match class.strip_prefix(b"!") {
                Some(rest) => (true, rest),
                None => (false, class),
            };
            let mut matched = false;
            while !class.is_empty() {
                if let [first, b'-', last, rest @ ..] = class {
                    matched |= (*first..=*last).contains(&letter);
                    class = rest;
                } else {
                    matched |= class[0] == letter;
                    class = &class[1..];
                }
            }
            return (matched != negated).then_some(position + end + 2);
        }
    }
    (token == b'?' || token == letter).then_some(position + 1)
}

pub fn compare(
    priority: i32,
    version: &str,
    other_priority: i32,
    other_version: &str,
) -> std::cmp::Ordering {
    priority
        .cmp(&other_priority)
        .then_with(|| version_cmp(version, other_version))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_specific_generic_and_default_release_pins() -> Result<()> {
        let directory = crate::Scratch::new(&std::env::temp_dir())?;
        fs::write(directory.path.join("default-release"), "stable\n")?;
        fs::write(
            directory.path.join("preferences"),
            concat!(
                "Package: /^demo-[a-z]+$/:any\nPin: origin *.example.invalid\nPin-Priority: 700\n\n",
                "Package: demo-app\nPin: release n=stable\nPin-Priority: -1\n\n",
                "Package: src:tools\nPin: version 1.*\nPin-Priority: 1001\n\n",
                "Package: *\nPin: release preview\nPin-Priority: 20\n\n",
                "Package: *\nPin: release a=preview\nPin-Priority: 30\n"
            ),
        )?;
        let policy = Policy::read(&directory.path)?;
        let text = concat!(
            "Package: demo-app\nVersion: 2\nArchitecture: amd64\n\n",
            "Package: util-live\nSource: tools (1.1)\nVersion: 2\nArchitecture: all\n\n",
            "Package: another-app\nVersion: 2\nArchitecture: amd64\n"
        );
        let mut release = ReleaseOrigin {
            host: "packages.example.invalid",
            suite: "stable",
            codename: "stable",
            origin: "Vendor",
            label: "Stable",
            version: "1",
            component: "main",
            not_automatic: false,
            automatic_upgrades: false,
        };
        policy.prepare(text, Some(&release))?;
        let records: Vec<_> = records(text).collect();
        assert_eq!(policy.priority(&records[0], Some(&release), "amd64")?, 700);
        assert_eq!(policy.priority(&records[1], Some(&release), "amd64")?, 1001);
        assert_eq!(policy.priority(&records[2], Some(&release), "amd64")?, 990);
        release.host = "different.invalid";
        assert_eq!(policy.priority(&records[0], Some(&release), "amd64")?, -1);
        release.suite = "preview";
        release.codename = "preview";
        assert_eq!(policy.priority(&records[2], Some(&release), "amd64")?, 30);
        Ok(())
    }
}
