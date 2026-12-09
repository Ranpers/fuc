//! Deterministic per-machine selection for phased updates.
//!
//! The repository format asks clients to seed a random number generator with
//! `source-version-machine-id` and compare the result with the published
//! percentage. APT uses its own C++ engine for this; fuc derives the value
//! from a stable 64-bit hash instead, so the deferred set is stable on one
//! machine and differs from APT's selection.

/// How to treat phased updates for one transaction.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Policy {
    /// Defer updates this machine has not reached yet.
    #[default]
    Auto,
    /// Install every update now, ignoring the published percentage.
    Always,
    /// Hold every version that carries a percentage below 100.
    Never,
}

impl Policy {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "always" => Some(Self::Always),
            "never" => Some(Self::Never),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        }
    }
}

/// Deterministic value in `0..=99` for one source version on one machine.
pub fn bucket(seed: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in seed.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash % 100
}

/// Machine identity used for phasing; absent when phasing must not be applied.
pub fn machine_id() -> Option<String> {
    if let Some(machine) = std::env::var_os("FUC_MACHINE_ID") {
        let machine = machine.to_string_lossy();
        let machine = machine.trim();
        if !machine.is_empty() {
            return Some(machine.to_owned());
        }
    }
    if std::env::var_os("SOURCE_DATE_EPOCH").is_some() {
        return None;
    }
    let machine = std::fs::read_to_string("/etc/machine-id").ok()?;
    let machine = machine.trim();
    (!machine.is_empty()).then(|| machine.to_owned())
}

/// The value this machine landed on for one source version.
pub fn placement(machine: &str, source: &str, version: &str) -> u64 {
    bucket(&format!("{source}-{version}-{machine}"))
}

/// True when this machine has not reached the published phase yet.
///
/// The value covers `0..=99`, so a percentage `p` admits exactly `p` percent
/// of machines, `0` admits nobody, and `100` admits everybody.
pub fn deferred(machine: Option<&str>, source: &str, version: &str, percentage: u32) -> bool {
    machine.is_some_and(|machine| placement(machine, source, version) >= u64::from(percentage))
}
