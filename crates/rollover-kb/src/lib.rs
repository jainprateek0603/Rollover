//! Knowledge-base loading and validation (`data/*.toml`, docs/ARCHITECTURE.md section 9).
//!
//! The three files are embedded at build time and can be replaced with `--kb DIR`.
//! [`Kb::from_texts`] parses and validates them; any inconsistency is an error, so a
//! broken knowledge base stops the run before analysis instead of producing wrong results.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::Path;

use rollover_model::{Category, LibcFamily, TimeMode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ABI_TOML: &str = include_str!("../../../data/abi.toml");
pub const TIME_SYMBOLS_TOML: &str = include_str!("../../../data/time-symbols.toml");
pub const TIMELINE_TOML: &str = include_str!("../../../data/timeline.toml");
pub const SYSCALLS_TOML: &str = include_str!("../../../data/syscalls.toml");

/// File names inside a knowledge-base directory, in hashing order.
pub const FILES: [&str; 4] = [
    "abi.toml",
    "time-symbols.toml",
    "timeline.toml",
    "syscalls.toml",
];

#[derive(Debug)]
pub struct KbError(pub String);

impl fmt::Display for KbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "knowledge base: {}", self.0)
    }
}

impl std::error::Error for KbError {}

fn err<T>(msg: impl Into<String>) -> Result<T, KbError> {
    Err(KbError(msg.into()))
}

/// A dotted numeric version such as `2.34` or `1.0.46`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub Vec<u32>);

impl Version {
    pub fn parse(s: &str) -> Option<Version> {
        let parts: Option<Vec<u32>> = s.split('.').map(|p| p.parse().ok()).collect();
        parts.filter(|p| !p.is_empty() && p.len() <= 8).map(Version)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s: Vec<String> = self.0.iter().map(u32::to_string).collect();
        f.write_str(&s.join("."))
    }
}

// ---------------------------------------------------------------------------------------
// abi.toml
// ---------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(untagged)]
enum Machines {
    One(u16),
    Many(Vec<u16>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAbi {
    id: String,
    class: u8,
    machine: Machines,
    flags_mask: Option<u32>,
    flags_value: Option<u32>,
    time: String,
    glibc: Option<String>,
    musl: Option<String>,
    uclibc_ng: Option<String>,
    bionic: Option<String>,
}

#[derive(Deserialize)]
struct RawAbiFile {
    abi: Vec<RawAbi>,
}

/// One ABI from `data/abi.toml`.
#[derive(Clone, Debug, Serialize)]
pub struct Abi {
    pub id: String,
    pub class: u8,
    pub machines: Vec<u16>,
    pub flags_mask: u32,
    pub flags_value: u32,
    /// `true` for `time = "always64"`.
    pub always64: bool,
    pub glibc: TimeMode,
    pub musl: TimeMode,
    pub uclibc_ng: TimeMode,
    pub bionic: TimeMode,
}

impl Abi {
    /// The time mode of `family` on this ABI.
    pub fn mode(&self, family: LibcFamily) -> TimeMode {
        if self.always64 {
            return TimeMode::Always64;
        }
        match family {
            LibcFamily::Glibc => self.glibc,
            LibcFamily::Musl => self.musl,
            LibcFamily::UclibcNg => self.uclibc_ng,
            LibcFamily::Bionic => self.bionic,
        }
    }

    pub fn matches(&self, class: u8, machine: u16, flags: u32) -> bool {
        self.class == class
            && self.machines.contains(&machine)
            && flags & self.flags_mask == self.flags_value
    }
}

fn mode(abi: &str, key: &str, v: Option<&str>, allowed: &[TimeMode]) -> Result<TimeMode, KbError> {
    let Some(v) = v else {
        return err(format!("abi {abi}: missing {key}"));
    };
    let m = match v {
        "always64" => TimeMode::Always64,
        "dual" => TimeMode::Dual,
        "redirect" => TimeMode::Redirect,
        "switch" => TimeMode::Switch,
        "always32" => TimeMode::Always32,
        "single64" => TimeMode::Single64,
        "none" => TimeMode::None,
        "unknown" => TimeMode::Unknown,
        _ => return err(format!("abi {abi}: unknown {key} mode {v:?}")),
    };
    if !allowed.contains(&m) {
        return err(format!(
            "abi {abi}: {key} = {v:?} is not valid for this C library"
        ));
    }
    Ok(m)
}

fn parse_abis(text: &str) -> Result<Vec<Abi>, KbError> {
    let raw: RawAbiFile = toml::from_str(text).map_err(|e| KbError(format!("abi.toml: {e}")))?;
    let mut out: Vec<Abi> = Vec::new();
    let mut ids = HashSet::new();
    for r in raw.abi {
        if !ids.insert(r.id.clone()) {
            return err(format!("abi {}: duplicate id", r.id));
        }
        if r.class != 32 && r.class != 64 {
            return err(format!("abi {}: class must be 32 or 64", r.id));
        }
        let machines = match r.machine {
            Machines::One(m) => vec![m],
            Machines::Many(v) => v,
        };
        if machines.is_empty() {
            return err(format!("abi {}: no machine", r.id));
        }
        if r.flags_value.is_some() != r.flags_mask.is_some() {
            return err(format!(
                "abi {}: flags_mask and flags_value go together",
                r.id
            ));
        }
        let (mask, value) = (r.flags_mask.unwrap_or(0), r.flags_value.unwrap_or(0));
        if value & !mask != 0 {
            return err(format!(
                "abi {}: flags_value has bits outside flags_mask",
                r.id
            ));
        }
        let always64 = match r.time.as_str() {
            "always64" => true,
            "per-libc" => false,
            t => return err(format!("abi {}: unknown time {t:?}", r.id)),
        };
        use TimeMode::*;
        let (glibc, musl, uclibc_ng, bionic) = if always64 {
            (Always64, Always64, Always64, Always64)
        } else {
            (
                mode(
                    &r.id,
                    "glibc",
                    r.glibc.as_deref(),
                    &[Dual, Single64, None, Unknown],
                )?,
                mode(
                    &r.id,
                    "musl",
                    r.musl.as_deref(),
                    &[Redirect, Always64, None, Unknown],
                )?,
                mode(
                    &r.id,
                    "uclibc_ng",
                    r.uclibc_ng.as_deref(),
                    &[Switch, None, Unknown],
                )?,
                mode(
                    &r.id,
                    "bionic",
                    r.bionic.as_deref(),
                    &[Always32, None, Unknown],
                )?,
            )
        };
        // An earlier entry without a flags mask would shadow this one.
        for prev in &out {
            if prev.class == r.class
                && prev.flags_mask == 0
                && prev.machines.iter().any(|m| machines.contains(m))
            {
                return err(format!(
                    "abi {}: unreachable, shadowed by {}",
                    r.id, prev.id
                ));
            }
        }
        out.push(Abi {
            id: r.id,
            class: r.class,
            machines,
            flags_mask: mask,
            flags_value: value,
            always64,
            glibc,
            musl,
            uclibc_ng,
            bionic,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------
// time-symbols.toml
// ---------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSym {
    time64: String,
    legacy: Vec<String>,
    since: Option<String>,
    category: String,
}

#[derive(Deserialize)]
struct RawSymMeta {
    glibc_ref: String,
    musl_ref: String,
    glibc_count: usize,
    musl_count: usize,
}

#[derive(Deserialize)]
struct RawSymFile {
    meta: RawSymMeta,
    glibc: Vec<RawSym>,
    musl: Vec<RawSym>,
}

/// One legacy-to-time64 mapping.
#[derive(Clone, Debug, Serialize)]
pub struct SymEntry {
    pub time64: String,
    pub legacy: Vec<String>,
    pub since: Option<String>,
    pub category: Category,
}

/// Lookup tables over `data/time-symbols.toml` for one C library.
#[derive(Clone, Debug, Default)]
pub struct SymbolTable {
    pub entries: Vec<SymEntry>,
    legacy: HashMap<Vec<u8>, usize>,
    time64: HashMap<Vec<u8>, usize>,
}

impl SymbolTable {
    fn new(entries: Vec<SymEntry>, family: &str) -> Result<Self, KbError> {
        let mut t = SymbolTable {
            entries,
            ..Default::default()
        };
        for (i, e) in t.entries.iter().enumerate() {
            if t.time64.insert(e.time64.as_bytes().to_vec(), i).is_some() {
                return err(format!("{family}: duplicate time64 name {}", e.time64));
            }
            if e.legacy.is_empty() {
                return err(format!("{family}: {} has no legacy names", e.time64));
            }
            for l in &e.legacy {
                if t.legacy.insert(l.as_bytes().to_vec(), i).is_some() {
                    return err(format!("{family}: duplicate legacy name {l}"));
                }
            }
        }
        if let Some(n) = t.legacy.keys().find(|n| t.time64.contains_key(*n)) {
            return err(format!(
                "{family}: {} is both legacy and time64",
                String::from_utf8_lossy(n)
            ));
        }
        Ok(t)
    }

    /// The entry whose legacy names include `name`.
    pub fn legacy(&self, name: &[u8]) -> Option<&SymEntry> {
        self.legacy.get(name).map(|&i| &self.entries[i])
    }

    /// The entry whose time64 name is `name`.
    pub fn time64(&self, name: &[u8]) -> Option<&SymEntry> {
        self.time64.get(name).map(|&i| &self.entries[i])
    }
}

fn category(s: &str) -> Option<Category> {
    Some(match s {
        "wallclock-read" => Category::WallclockRead,
        "wallclock-set" => Category::WallclockSet,
        "deadline" => Category::Deadline,
        "conversion" => Category::Conversion,
        "file-time" => Category::FileTime,
        "interval" => Category::Interval,
        "usage" => Category::Usage,
        "ipc-metadata" => Category::IpcMetadata,
        "abi-only" => Category::AbiOnly,
        _ => return None,
    })
}

// ---------------------------------------------------------------------------------------
// timeline.toml
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LibcFact {
    pub family: LibcFamily,
    pub time64_since: String,
    pub eoverflow_since: Option<String>,
    pub research: String,
    pub source: String,
    pub verified: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KernelFactKb {
    pub key: String,
    pub version: String,
    pub note: String,
    pub research: String,
    pub source: String,
    pub verified: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub key: String,
    pub distro: String,
    pub max_version: Option<String>,
    pub abis: Vec<String>,
    pub note: String,
    pub research: String,
    pub source: String,
    pub verified: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeFact {
    pub key: String,
    pub runtime: String,
    pub goarch: Vec<String>,
    pub checked: String,
    pub note: String,
    pub research: String,
    pub source: String,
    pub verified: String,
}

/// A component release range with a time bug (RO-NTP-001, RO-GPS-002, RO-FS-004).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentFact {
    pub key: String,
    /// Component name as Rollover reports it (`busybox`, `gpsd`, `e2fsprogs`).
    pub component: String,
    /// First affected release (absent: every release before `fixed_in`).
    pub affected_from: Option<String>,
    /// First release without the problem.
    pub fixed_in: String,
    pub note: String,
    pub research: String,
    pub source: String,
    pub verified: String,
}

/// Component facts the rules need; the knowledge base must contain each.
pub const COMPONENT_KEYS: [&str; 3] = [
    "busybox-ntpd-era",
    "gpsd-week-rollback",
    "e2fsprogs-small-inodes",
];

#[derive(Deserialize)]
struct RawTimelineMeta {
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTimeline {
    meta: RawTimelineMeta,
    libc: Vec<LibcFact>,
    kernel: Vec<KernelFactKb>,
    baseline: Vec<Baseline>,
    runtime: Vec<RuntimeFact>,
    component: Vec<ComponentFact>,
    #[serde(default)]
    constant: Vec<ConstantFact>,
    #[serde(default)]
    time_consumer: Vec<TimeConsumer>,
    #[serde(default)]
    ntp_client: Vec<NtpClient>,
}

/// An NTP client whose era handling was read from its source (RO-NTP-002).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NtpClient {
    pub key: String,
    pub note: String,
    /// Paths inside the root file system that identify it.
    pub paths: Vec<String>,
    pub era_handling: bool,
    pub research: String,
    pub source: String,
    pub verified: String,
}

/// A constant the heuristic stage looks for (docs/RESEARCH.md section 1 and 8).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConstantFact {
    pub key: String,
    /// `ntp` or `gps`.
    pub group: String,
    pub value: u64,
    /// Width in bytes as stored (4 or 8).
    pub width: u8,
    /// `int` (default) or `f64` (the value stored as an IEEE 754 double).
    #[serde(default)]
    pub encoding: Option<String>,
    pub note: String,
    pub research: String,
    pub source: String,
    pub verified: String,
}

/// A program or driver that takes time from a GPS receiver (RO-GPS-001).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TimeConsumer {
    pub key: String,
    pub note: String,
    /// Paths inside the root file system that identify it (`usr/sbin/gpsd`).
    #[serde(default)]
    pub paths: Vec<String>,
    /// Strings that identify it inside an ELF object.
    #[serde(default)]
    pub strings: Vec<String>,
    pub research: String,
    pub source: String,
    pub verified: String,
}

/// One time-related system call of an ABI (data/syscalls.toml).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SyscallDef {
    pub nr: u32,
    pub name: String,
    /// `time32`, `time64`, `native64` or `neutral`.
    pub class: String,
    pub category: String,
}

/// The time-related system calls of one ABI.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SyscallTable {
    pub id: String,
    pub table: String,
    pub syscalls: Vec<SyscallDef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSyscallsMeta {
    schema: String,
    #[allow(dead_code)]
    source: String,
    #[allow(dead_code)]
    kernel: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSyscalls {
    meta: RawSyscallsMeta,
    abi: Vec<SyscallTable>,
}

fn parse_syscalls(text: &str, abis: &[Abi]) -> Result<Vec<SyscallTable>, KbError> {
    let raw: RawSyscalls =
        toml::from_str(text).map_err(|e| KbError(format!("syscalls.toml: {e}")))?;
    if raw.meta.schema != "rollover.syscalls/1" {
        return err("syscalls.toml: unknown schema");
    }
    let mut seen = HashSet::new();
    for t in &raw.abi {
        if !abis.iter().any(|a| a.id == t.id) {
            return err(format!("syscalls.toml: unknown ABI {}", t.id));
        }
        if !seen.insert(t.id.clone()) {
            return err(format!("syscalls.toml: duplicate ABI {}", t.id));
        }
        let mut nrs = HashSet::new();
        for d in &t.syscalls {
            if !["time32", "time64", "native64", "neutral"].contains(&d.class.as_str()) {
                return err(format!("syscalls.toml: {} {}: bad class", t.id, d.name));
            }
            if category(&d.category).is_none() {
                return err(format!("syscalls.toml: {} {}: bad category", t.id, d.name));
            }
            if !nrs.insert(d.nr) {
                return err(format!(
                    "syscalls.toml: {} {}: duplicate number",
                    t.id, d.nr
                ));
            }
        }
    }
    Ok(raw.abi)
}

fn check_date(what: &str, d: &str) -> Result<(), KbError> {
    let b = d.as_bytes();
    let ok = b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit());
    if ok {
        Ok(())
    } else {
        err(format!("{what}: verified = {d:?} is not YYYY-MM-DD"))
    }
}

fn check_version(what: &str, v: &str) -> Result<Version, KbError> {
    Version::parse(v).ok_or_else(|| KbError(format!("{what}: bad version {v:?}")))
}

// ---------------------------------------------------------------------------------------
// The knowledge base
// ---------------------------------------------------------------------------------------

/// The loaded and validated knowledge base.
#[derive(Clone, Debug)]
pub struct Kb {
    pub abis: Vec<Abi>,
    pub glibc: SymbolTable,
    pub musl: SymbolTable,
    pub glibc_ref: String,
    pub musl_ref: String,
    pub libc: Vec<LibcFact>,
    pub kernel: Vec<KernelFactKb>,
    pub baselines: Vec<Baseline>,
    pub runtimes: Vec<RuntimeFact>,
    pub components: Vec<ComponentFact>,
    /// NTP and GPS constants (RO-NTP-002, heuristic stage).
    pub constants: Vec<ConstantFact>,
    /// GPS time consumers (RO-GPS-001).
    pub time_consumers: Vec<TimeConsumer>,
    /// NTP clients with known era handling (RO-NTP-002).
    pub ntp_clients: Vec<NtpClient>,
    /// Time-related system calls per ABI (data/syscalls.toml).
    pub syscalls: Vec<SyscallTable>,
    pub version: String,
    pub sha256: String,
    /// `embedded` or the directory the files came from.
    pub source: String,
}

impl Kb {
    /// The knowledge base compiled into the binary.
    pub fn embedded() -> Result<Kb, KbError> {
        Kb::from_texts(
            ABI_TOML,
            TIME_SYMBOLS_TOML,
            TIMELINE_TOML,
            SYSCALLS_TOML,
            "embedded",
        )
    }

    /// Loads `abi.toml`, `time-symbols.toml` and `timeline.toml` from `dir`.
    pub fn load_dir(dir: &Path) -> Result<Kb, KbError> {
        let read = |f: &str| {
            std::fs::read_to_string(dir.join(f))
                .map_err(|e| KbError(format!("{}: {e}", dir.join(f).display())))
        };
        Kb::from_texts(
            &read(FILES[0])?,
            &read(FILES[1])?,
            &read(FILES[2])?,
            &read(FILES[3])?,
            &dir.display().to_string(),
        )
    }

    /// Parses and validates the four files.
    pub fn from_texts(
        abi: &str,
        symbols: &str,
        timeline: &str,
        syscalls: &str,
        source: &str,
    ) -> Result<Kb, KbError> {
        let abis = parse_abis(abi)?;

        let raw: RawSymFile =
            toml::from_str(symbols).map_err(|e| KbError(format!("time-symbols.toml: {e}")))?;
        let convert = |v: Vec<RawSym>, family: &str| -> Result<Vec<SymEntry>, KbError> {
            v.into_iter()
                .map(|r| {
                    let c = category(&r.category).ok_or_else(|| {
                        KbError(format!(
                            "{family}: {}: unknown category {}",
                            r.time64, r.category
                        ))
                    })?;
                    if let Some(s) = &r.since {
                        check_version(&format!("{family}: {}", r.time64), s)?;
                    }
                    Ok(SymEntry {
                        time64: r.time64,
                        legacy: r.legacy,
                        since: r.since,
                        category: c,
                    })
                })
                .collect()
        };
        let glibc = SymbolTable::new(convert(raw.glibc, "glibc")?, "glibc")?;
        let musl = SymbolTable::new(convert(raw.musl, "musl")?, "musl")?;
        if glibc.entries.len() != raw.meta.glibc_count || musl.entries.len() != raw.meta.musl_count
        {
            return err("time-symbols.toml: entry counts differ from [meta]");
        }
        if glibc.entries.iter().any(|e| e.since.is_none()) {
            return err("time-symbols.toml: every glibc entry needs `since`");
        }

        let tl: RawTimeline =
            toml::from_str(timeline).map_err(|e| KbError(format!("timeline.toml: {e}")))?;
        let mut keys = HashSet::new();
        for l in &tl.libc {
            let what = format!("libc {}", l.family.name());
            if !keys.insert(what.clone()) {
                return err(format!("{what}: duplicate"));
            }
            check_version(&what, &l.time64_since)?;
            if let Some(v) = &l.eoverflow_since {
                check_version(&what, v)?;
            }
            check_date(&what, &l.verified)?;
        }
        for f in [LibcFamily::Glibc, LibcFamily::Musl, LibcFamily::UclibcNg] {
            if !tl.libc.iter().any(|l| l.family == f) {
                return err(format!("timeline.toml: no [[libc]] entry for {}", f.name()));
            }
        }
        for k in &tl.kernel {
            check_version(&format!("kernel {}", k.key), &k.version)?;
            check_date(&format!("kernel {}", k.key), &k.verified)?;
            if !keys.insert(format!("kernel {}", k.key)) {
                return err(format!("kernel {}: duplicate", k.key));
            }
        }
        for key in ["time64-syscalls", "time64-complete"] {
            if !tl.kernel.iter().any(|k| k.key == key) {
                return err(format!("timeline.toml: no [[kernel]] entry {key}"));
            }
        }
        for b in &tl.baseline {
            let what = format!("baseline {}", b.key);
            if !keys.insert(what.clone()) {
                return err(format!("{what}: duplicate"));
            }
            if let Some(v) = &b.max_version {
                check_version(&what, v)?;
            }
            for a in &b.abis {
                if a != "per-libc" && !abis.iter().any(|x| &x.id == a) {
                    return err(format!("{what}: unknown ABI {a}"));
                }
            }
            check_date(&what, &b.verified)?;
        }
        for r in &tl.runtime {
            check_date(&format!("runtime {}", r.key), &r.verified)?;
        }
        for c in &tl.component {
            let what = format!("component {}", c.key);
            if !keys.insert(what.clone()) {
                return err(format!("{what}: duplicate"));
            }
            check_version(&what, &c.fixed_in)?;
            if let Some(v) = &c.affected_from {
                check_version(&what, v)?;
            }
            check_date(&what, &c.verified)?;
        }
        for key in COMPONENT_KEYS {
            if !tl.component.iter().any(|c| c.key == key) {
                return err(format!("timeline.toml: no [[component]] entry {key}"));
            }
        }
        let all = [
            &tl.libc
                .iter()
                .map(|l| (&l.source, &l.research))
                .collect::<Vec<_>>()[..],
            &tl.kernel
                .iter()
                .map(|l| (&l.source, &l.research))
                .collect::<Vec<_>>()[..],
            &tl.baseline
                .iter()
                .map(|l| (&l.source, &l.research))
                .collect::<Vec<_>>()[..],
            &tl.runtime
                .iter()
                .map(|l| (&l.source, &l.research))
                .collect::<Vec<_>>()[..],
            &tl.component
                .iter()
                .map(|l| (&l.source, &l.research))
                .collect::<Vec<_>>()[..],
        ]
        .concat();
        if all
            .iter()
            .any(|(s, r)| s.trim().is_empty() || r.trim().is_empty())
        {
            return err("timeline.toml: every entry needs `source` and `research`");
        }

        for c in &tl.constant {
            let what = format!("constant {}", c.key);
            if !keys.insert(what.clone()) {
                return err(format!("{what}: duplicate"));
            }
            if !["ntp", "gps"].contains(&c.group.as_str()) {
                return err(format!("{what}: group must be ntp or gps"));
            }
            match (c.encoding.as_deref(), c.width) {
                (None | Some("int"), 4) if c.value <= u64::from(u32::MAX) => {}
                (None | Some("int"), 8) | (Some("f64"), 8) => {}
                _ => return err(format!("{what}: bad width or encoding")),
            }
            check_date(&what, &c.verified)?;
            if c.source.trim().is_empty() || c.research.trim().is_empty() {
                return err(format!("{what}: needs `source` and `research`"));
            }
        }
        for c in &tl.time_consumer {
            let what = format!("time-consumer {}", c.key);
            if !keys.insert(what.clone()) {
                return err(format!("{what}: duplicate"));
            }
            if c.paths.is_empty() && c.strings.is_empty() {
                return err(format!("{what}: needs `paths` or `strings`"));
            }
            check_date(&what, &c.verified)?;
            if c.source.trim().is_empty() || c.research.trim().is_empty() {
                return err(format!("{what}: needs `source` and `research`"));
            }
        }
        for c in &tl.ntp_client {
            let what = format!("ntp-client {}", c.key);
            if !keys.insert(what.clone()) {
                return err(format!("{what}: duplicate"));
            }
            if c.paths.is_empty() {
                return err(format!("{what}: needs `paths`"));
            }
            check_date(&what, &c.verified)?;
            if c.source.trim().is_empty() || c.research.trim().is_empty() {
                return err(format!("{what}: needs `source` and `research`"));
            }
        }
        let syscall_tables = parse_syscalls(syscalls, &abis)?;

        let mut h = Sha256::new();
        for (name, text) in FILES.iter().zip([abi, symbols, timeline, syscalls]) {
            h.update(name.as_bytes());
            h.update([0]);
            h.update(text.as_bytes());
            h.update([0]);
        }
        let sha256 = h.finalize().iter().map(|b| format!("{b:02x}")).collect();

        Ok(Kb {
            abis,
            glibc,
            musl,
            glibc_ref: raw.meta.glibc_ref,
            musl_ref: raw.meta.musl_ref,
            libc: tl.libc,
            kernel: tl.kernel,
            baselines: tl.baseline,
            runtimes: tl.runtime,
            components: tl.component,
            constants: tl.constant,
            time_consumers: tl.time_consumer,
            ntp_clients: tl.ntp_client,
            syscalls: syscall_tables,
            version: tl.meta.version,
            sha256,
            source: source.to_owned(),
        })
    }

    /// First ABI entry matching the ELF header fields (data/abi.toml match order).
    pub fn match_abi(&self, class: u8, machine: u16, flags: u32) -> Option<&Abi> {
        self.abis.iter().find(|a| a.matches(class, machine, flags))
    }

    /// Symbol table of a C library with symbol-level time64 information.
    pub fn symbols(&self, family: LibcFamily) -> Option<&SymbolTable> {
        match family {
            LibcFamily::Glibc => Some(&self.glibc),
            LibcFamily::Musl => Some(&self.musl),
            LibcFamily::UclibcNg | LibcFamily::Bionic => None,
        }
    }

    /// Category of a POSIX time function by its plain (legacy) name, from the glibc and
    /// musl tables. Used for C libraries that do not rename symbols (uClibc-ng, Bionic).
    pub fn category_of_plain(&self, name: &[u8]) -> Option<Category> {
        self.glibc
            .legacy(name)
            .or_else(|| self.musl.legacy(name))
            .map(|e| e.category)
    }

    pub fn libc_fact(&self, family: LibcFamily) -> Option<&LibcFact> {
        self.libc.iter().find(|l| l.family == family)
    }

    pub fn component_fact(&self, key: &str) -> Option<&ComponentFact> {
        self.components.iter().find(|c| c.key == key)
    }

    pub fn kernel_fact(&self, key: &str) -> Option<&KernelFactKb> {
        self.kernel.iter().find(|k| k.key == key)
    }

    /// Every time-symbol name (legacy and time64, both C libraries).
    pub fn all_symbol_names(&self) -> Vec<Vec<u8>> {
        let mut v: Vec<Vec<u8>> = self
            .glibc
            .entries
            .iter()
            .chain(&self.musl.entries)
            .flat_map(|e| e.legacy.iter().chain(std::iter::once(&e.time64)))
            .map(|s| s.as_bytes().to_vec())
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// `kb list` keys with a one-line description, sorted.
    pub fn keys(&self) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        for a in &self.abis {
            m.insert(
                format!("abi:{}", a.id),
                format!("ELF{} machine {:?}", a.class, a.machines),
            );
        }
        for (fam, t) in [("glibc", &self.glibc), ("musl", &self.musl)] {
            for e in &t.entries {
                m.insert(
                    format!("{fam}:{}", e.time64),
                    format!("{} ({})", e.legacy.join(", "), e.category.name()),
                );
            }
        }
        for l in &self.libc {
            m.insert(
                format!("libc:{}", l.family.name()),
                format!("time64 since {}", l.time64_since),
            );
        }
        for k in &self.kernel {
            m.insert(format!("kernel:{}", k.key), k.note.clone());
        }
        for b in &self.baselines {
            m.insert(format!("baseline:{}", b.key), b.note.clone());
        }
        for r in &self.runtimes {
            m.insert(
                format!("runtime:{}", r.key),
                format!("{} ({})", r.runtime, r.checked),
            );
        }
        for c in &self.components {
            m.insert(format!("component:{}", c.key), c.note.clone());
        }
        for c in &self.constants {
            m.insert(format!("constant:{}", c.key), c.note.clone());
        }
        for c in &self.time_consumers {
            m.insert(format!("time-consumer:{}", c.key), c.note.clone());
        }
        for c in &self.ntp_clients {
            m.insert(format!("ntp-client:{}", c.key), c.note.clone());
        }
        for t in &self.syscalls {
            m.insert(
                format!("syscalls:{}", t.id),
                format!(
                    "{} time-related system calls ({})",
                    t.syscalls.len(),
                    t.table
                ),
            );
        }
        m
    }

    /// The entry behind a `kb list` key, as a serialisable value.
    pub fn show(&self, key: &str) -> Option<KbEntry<'_>> {
        let (kind, name) = key.split_once(':')?;
        match kind {
            "abi" => self.abis.iter().find(|a| a.id == name).map(KbEntry::Abi),
            "glibc" => self.glibc.time64(name.as_bytes()).map(KbEntry::Symbol),
            "musl" => self.musl.time64(name.as_bytes()).map(KbEntry::Symbol),
            "libc" => self
                .libc
                .iter()
                .find(|l| l.family.name() == name)
                .map(KbEntry::Libc),
            "kernel" => self
                .kernel
                .iter()
                .find(|k| k.key == name)
                .map(KbEntry::Kernel),
            "baseline" => self
                .baselines
                .iter()
                .find(|b| b.key == name)
                .map(KbEntry::Baseline),
            "runtime" => self
                .runtimes
                .iter()
                .find(|r| r.key == name)
                .map(KbEntry::Runtime),
            "component" => self
                .components
                .iter()
                .find(|c| c.key == name)
                .map(KbEntry::Component),
            "constant" => self
                .constants
                .iter()
                .find(|c| c.key == name)
                .map(KbEntry::Constant),
            "time-consumer" => self
                .time_consumers
                .iter()
                .find(|c| c.key == name)
                .map(KbEntry::TimeConsumer),
            "ntp-client" => self
                .ntp_clients
                .iter()
                .find(|c| c.key == name)
                .map(KbEntry::NtpClient),
            "syscalls" => self
                .syscalls
                .iter()
                .find(|t| t.id == name)
                .map(KbEntry::Syscalls),
            _ => None,
        }
    }
}

/// One knowledge-base entry, for `rollover kb show`.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum KbEntry<'a> {
    Abi(&'a Abi),
    Symbol(&'a SymEntry),
    Libc(&'a LibcFact),
    Kernel(&'a KernelFactKb),
    Baseline(&'a Baseline),
    Runtime(&'a RuntimeFact),
    Component(&'a ComponentFact),
    Constant(&'a ConstantFact),
    TimeConsumer(&'a TimeConsumer),
    NtpClient(&'a NtpClient),
    Syscalls(&'a SyscallTable),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_kb_is_valid() {
        let kb = Kb::embedded().unwrap();
        assert_eq!(kb.glibc.entries.len(), 92);
        assert_eq!(kb.musl.entries.len(), 63);
        assert_eq!(kb.sha256.len(), 64);
        assert!(!kb.version.is_empty());
    }

    #[test]
    fn abi_matching_follows_file_order() {
        let kb = Kb::embedded().unwrap();
        assert_eq!(kb.match_abi(32, 8, 0x6000_0027).unwrap().id, "mips-n32");
        assert_eq!(kb.match_abi(32, 8, 0x5000_1007).unwrap().id, "mips-o32");
        assert_eq!(kb.match_abi(32, 62, 0).unwrap().id, "x32");
        assert_eq!(kb.match_abi(64, 62, 0).unwrap().id, "x86_64");
        assert_eq!(kb.match_abi(32, 18, 0).unwrap().id, "sparc32");
        assert!(kb.match_abi(32, 9999, 0).is_none());
        let arm = kb.match_abi(32, 40, 0x0500_0400).unwrap();
        assert_eq!(arm.mode(LibcFamily::Glibc), TimeMode::Dual);
        assert_eq!(arm.mode(LibcFamily::Musl), TimeMode::Redirect);
        assert_eq!(arm.mode(LibcFamily::UclibcNg), TimeMode::Switch);
        assert_eq!(
            kb.match_abi(64, 183, 0).unwrap().mode(LibcFamily::Bionic),
            TimeMode::Always64
        );
    }

    #[test]
    fn symbol_lookup() {
        let kb = Kb::embedded().unwrap();
        let e = kb.glibc.legacy(b"clock_gettime").unwrap();
        assert_eq!(e.time64, "__clock_gettime64");
        assert_eq!(e.category, Category::WallclockRead);
        assert!(kb.glibc.time64(b"__clock_gettime64").is_some());
        assert!(kb.musl.legacy(b"time").is_some());
        assert!(kb.musl.legacy(b"ioctl").is_none());
        assert_eq!(
            kb.category_of_plain(b"gettimeofday"),
            Some(Category::WallclockRead)
        );
        assert!(kb.show("glibc:__clock_gettime64").is_some());
        assert!(kb.show("baseline:debian-i386").is_some());
        assert!(kb.show("nope:x").is_none());
    }

    #[test]
    fn versions_compare_numerically() {
        let v = |s| Version::parse(s).unwrap();
        assert!(v("2.4") < v("2.34"));
        assert!(v("1.0.43") < v("1.0.46"));
        assert!(v("1.2") < v("1.2.0"));
        assert_eq!(Version::parse("2.x"), None);
        assert_eq!(v("21.02").to_string(), "21.2");
    }

    #[test]
    fn invalid_files_are_rejected() {
        let bad_abi = ABI_TOML.replacen("time = \"always64\"", "time = \"sometimes\"", 1);
        assert!(
            Kb::from_texts(
                &bad_abi,
                TIME_SYMBOLS_TOML,
                TIMELINE_TOML,
                SYSCALLS_TOML,
                "t"
            )
            .is_err()
        );
        let bad_count = TIME_SYMBOLS_TOML.replacen("glibc_count = 92", "glibc_count = 91", 1);
        assert!(Kb::from_texts(ABI_TOML, &bad_count, TIMELINE_TOML, SYSCALLS_TOML, "t").is_err());
        let bad_cat = TIME_SYMBOLS_TOML.replacen("category = \"interval\"", "category = \"x\"", 1);
        assert!(Kb::from_texts(ABI_TOML, &bad_cat, TIMELINE_TOML, SYSCALLS_TOML, "t").is_err());
        let bad_date = TIMELINE_TOML.replacen("verified = \"2026-12-09\"", "verified = \"Dec\"", 1);
        assert!(
            Kb::from_texts(ABI_TOML, TIME_SYMBOLS_TOML, &bad_date, SYSCALLS_TOML, "t").is_err()
        );
        let shadow = format!(
            "{ABI_TOML}\n[[abi]]\nid = \"late\"\nclass = 64\nmachine = 62\ntime = \"always64\"\n"
        );
        assert!(
            Kb::from_texts(
                &shadow,
                TIME_SYMBOLS_TOML,
                TIMELINE_TOML,
                SYSCALLS_TOML,
                "t"
            )
            .is_err()
        );
    }
}
