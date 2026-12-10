use std::cmp::Ordering;
use std::collections::HashMap;

use crate::Result;

pub type Record<'a> = HashMap<&'a str, &'a str>;

pub fn records(text: &str) -> impl Iterator<Item = Record<'_>> {
    text.split("\n\n")
        .filter_map(|paragraph| record_where(paragraph, |_| true))
}

pub fn records_named<'a>(text: &'a str, name: &'a str) -> impl Iterator<Item = Record<'a>> {
    named_paragraphs(text, name).filter_map(|paragraph| record_where(paragraph, |_| true))
}

pub fn named_paragraphs<'a>(text: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    let mut previous_end = 0;
    text.starts_with("Package:")
        .then_some(0)
        .into_iter()
        .chain(
            text.match_indices("\nPackage:")
                .map(|(offset, _)| offset + 1),
        )
        .filter_map(move |offset| {
            // Find the enclosing paragraph only for matching Package fields.
            if offset < previous_end
                || text[offset + "Package:".len()..].split('\n').next()?.trim() != name
            {
                return None;
            }
            let start = text[..offset].rfind("\n\n").map_or(0, |index| index + 2);
            let end = text[offset..]
                .find("\n\n")
                .map_or(text.len(), |index| offset + index);
            previous_end = end;
            Some(&text[start..end])
        })
}

pub fn package_records(text: &str) -> impl Iterator<Item = Record<'_>> {
    package_paragraphs(text).map(|(_, _, record)| record)
}

pub fn package_paragraphs(text: &str) -> impl Iterator<Item = (usize, &str, Record<'_>)> {
    let mut offset = 0;
    text.split("\n\n").filter_map(move |paragraph| {
        let start = offset;
        offset += paragraph.len() + 2;
        record_where(paragraph, |field| {
            matches!(
                field,
                "Package"
                    | "Architecture"
                    | "Version"
                    | "Status"
                    | "Source"
                    | "Depends"
                    | "Pre-Depends"
                    | "Recommends"
                    | "Phased-Update-Percentage"
                    | "Conflicts"
                    | "Breaks"
                    | "Replaces"
                    | "Provides"
                    | "Multi-Arch"
                    | "Filename"
                    | "SHA256"
                    | "Size"
                    | "Essential"
                    | "Protected"
                    | "Priority"
                    | "Description"
            )
        })
        .map(|record| (start, paragraph, record))
    })
}

fn record_where(paragraph: &str, field: impl Fn(&str) -> bool) -> Option<Record<'_>> {
    let mut fields = Record::new();
    let mut current = None;
    let mut offset = 0;
    for line in paragraph.split_inclusive('\n') {
        if !line.starts_with([' ', '\t']) {
            if let Some((name, start)) = current.take() {
                fields.insert(name, paragraph[start..offset].trim());
            }
            if let Some((name, _)) = line.split_once(':').filter(|(name, _)| field(name)) {
                current = Some((name, offset + name.len() + 1));
            }
        }
        offset += line.len();
    }
    if let Some((name, start)) = current {
        fields.insert(name, paragraph[start..].trim());
    }
    (!fields.is_empty()).then_some(fields)
}

pub fn field<'a>(record: &Record<'a>, key: &str) -> Result<&'a str> {
    record
        .get(key)
        .copied()
        .ok_or_else(|| format!("missing {key}").into())
}

pub fn package_name(value: &str) -> bool {
    value.len() >= 2
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+.-".contains(&byte)
        })
}

pub fn architecture(value: &str) -> bool {
    !value.is_empty()
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub fn split_package(value: &str) -> Result<(&str, Option<&str>)> {
    let (name, arch) = value
        .split_once(':')
        .map_or((value, None), |(name, arch)| (name, Some(arch)));
    if !package_name(name) || arch.is_some_and(|value| !architecture(value)) {
        return Err(format!("invalid package name: {value}").into());
    }
    Ok((name, arch))
}

/// True when a package built for `package` satisfies a request for `requested`.
/// An absent qualifier accepts native and architecture-independent packages.
/// dpkg treats `all` as native, so `foo:amd64` selects an `all` package on amd64.
pub fn arch_matches(native: &str, requested: Option<&str>, package: &str) -> bool {
    requested.map_or(package == native || package == "all", |requested| {
        package == requested || (package == "all" && requested == native)
    })
}

pub fn version_cmp(left: &str, right: &str) -> Ordering {
    fn parts(value: &str) -> (&str, &str, &str) {
        let (epoch, rest) = value.split_once(':').unwrap_or(("0", value));
        let (upstream, revision) = rest.rsplit_once('-').unwrap_or((rest, "0"));
        (epoch, upstream, revision)
    }
    fn digits(left: &[u8], right: &[u8]) -> Ordering {
        fn trim_zeroes(value: &[u8]) -> &[u8] {
            &value[value
                .iter()
                .position(|byte| *byte != b'0')
                .unwrap_or(value.len())..]
        }
        let left = trim_zeroes(left);
        let right = trim_zeroes(right);
        left.len().cmp(&right.len()).then_with(|| left.cmp(right))
    }
    fn order(value: Option<u8>) -> i16 {
        match value {
            Some(b'~') => -1,
            None | Some(b'0'..=b'9') => 0,
            Some(byte) if byte.is_ascii_alphabetic() => i16::from(byte),
            Some(byte) => i16::from(byte) + 256,
        }
    }
    fn compare_part(mut left: &[u8], mut right: &[u8]) -> Ordering {
        while !left.is_empty() || !right.is_empty() {
            while left.first().is_some_and(|byte| !byte.is_ascii_digit())
                || right.first().is_some_and(|byte| !byte.is_ascii_digit())
            {
                let compared = order(left.first().copied()).cmp(&order(right.first().copied()));
                if compared != Ordering::Equal {
                    return compared;
                }
                left = left.get(1..).unwrap_or_default();
                right = right.get(1..).unwrap_or_default();
            }
            let left_end = left.iter().take_while(|byte| byte.is_ascii_digit()).count();
            let right_end = right
                .iter()
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            let compared = digits(&left[..left_end], &right[..right_end]);
            if compared != Ordering::Equal {
                return compared;
            }
            left = &left[left_end..];
            right = &right[right_end..];
        }
        Ordering::Equal
    }
    let (le, lu, lr) = parts(left);
    let (re, ru, rr) = parts(right);
    digits(le.as_bytes(), re.as_bytes())
        .then_with(|| compare_part(lu.as_bytes(), ru.as_bytes()))
        .then_with(|| compare_part(lr.as_bytes(), rr.as_bytes()))
}

#[derive(Debug)]
pub struct Atom<'a> {
    pub name: &'a str,
    pub qualifier: Option<&'a str>,
    pub version: Option<(&'a str, &'a str)>,
}

pub fn virtual_provides(text: &str) -> impl Iterator<Item = Result<(&str, Option<&str>)>> {
    text.split(',').map(|item| {
        let atom = Atom::parse(item)?;
        Ok((atom.name, atom.version.map(|(_, version)| version)))
    })
}

impl<'a> Atom<'a> {
    pub fn parse(text: &'a str) -> Result<Self> {
        let (name, constraint) = text
            .trim()
            .split_once('(')
            .map_or((text.trim(), None), |(name, rest)| {
                (name.trim(), Some(rest))
            });
        let (name, qualifier) = split_package(name)?;
        let version = constraint
            .map(|constraint| -> Result<_> {
                let constraint = constraint
                    .trim()
                    .strip_suffix(')')
                    .ok_or("missing ')' in relationship")?;
                let (operator, version) = ["<<", "<=", ">=", ">>", "=", "<", ">"]
                    .into_iter()
                    .find_map(|operator| {
                        constraint
                            .strip_prefix(operator)
                            .map(|version| (operator, version.trim()))
                    })
                    .ok_or("missing version operator")?;
                if version.split_whitespace().count() != 1 {
                    return Err(format!("invalid version constraint: {constraint}").into());
                }
                Ok((operator, version))
            })
            .transpose()?;
        Ok(Self {
            name,
            qualifier,
            version,
        })
    }

    pub fn accepts(&self, version: Option<&str>) -> bool {
        let Some((operator, required)) = self.version else {
            return true;
        };
        version.is_some_and(|version| {
            let compared = version_cmp(version, required);
            match operator {
                "<<" => compared.is_lt(),
                "<" | "<=" => compared.is_le(),
                "=" => compared.is_eq(),
                ">" | ">=" => compared.is_ge(),
                ">>" => compared.is_gt(),
                _ => false,
            }
        })
    }

    pub fn accepts_architecture(
        &self,
        native: &str,
        parent: &str,
        provider: &str,
        multi_arch: &str,
    ) -> bool {
        let parent = if parent == "all" { native } else { parent };
        let provider = if provider == "all" { native } else { provider };
        match self.qualifier {
            Some("any") => multi_arch == "allowed",
            Some("native") => provider == native,
            Some(arch) => provider == arch,
            None => multi_arch == "foreign" || provider == parent,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_records_handle_exact_names_nonleading_fields_and_continuations() {
        let text = "Package: jq-extra\nVersion: 9\n\n\
                    Description: example\n Package: jq\nVersion: 8\n\n\
                    Version: 3\nPackage:\tjq\nPackage: jq\n\n\
                    Package: jq\nVersion: 2";
        let versions: Vec<_> = records_named(text, "jq")
            .map(|record| record["Version"])
            .collect();
        assert_eq!(versions, ["3", "2"]);
        assert_eq!(records_named(text, "jq-extra").count(), 1);
    }

    #[test]
    fn treats_architecture_all_packages_as_native() {
        assert!(arch_matches("amd64", None, "amd64"));
        assert!(arch_matches("amd64", None, "all"));
        assert!(!arch_matches("amd64", None, "i386"));
        assert!(arch_matches("amd64", Some("amd64"), "amd64"));
        assert!(arch_matches("amd64", Some("amd64"), "all"));
        assert!(arch_matches("amd64", Some("all"), "all"));
        assert!(!arch_matches("amd64", Some("i386"), "all"));
        assert!(!arch_matches("amd64", Some("amd64"), "i386"));
        assert!(!arch_matches("amd64", Some("all"), "amd64"));
        assert!(arch_matches("arm64", Some("arm64"), "all"));
        assert!(!arch_matches("arm64", Some("amd64"), "all"));
    }

    #[test]
    fn agrees_with_dpkg_version_order() -> Result<()> {
        let versions = [
            "0:1", "1-0", "1-00", "1~rc1", "1-1", "1+git", "1~~", "1:0", "2:0", "01.002", "1.2",
        ];
        for left in versions {
            for right in versions {
                let relation = match version_cmp(left, right) {
                    Ordering::Less => "lt",
                    Ordering::Equal => "eq",
                    Ordering::Greater => "gt",
                };
                assert!(
                    crate::command("dpkg")
                        .args(["--compare-versions", left, relation, right])
                        .status()?
                        .success(),
                    "{left} {relation} {right}"
                );
            }
        }
        Ok(())
    }
}
