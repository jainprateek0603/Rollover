//! Data types and the report schema. Depends on no other Rollover crate and performs no I/O.
//!
//! The types follow `docs/ARCHITECTURE.md` section 7. Everything that ends up in the JSON
//! report derives `Serialize`; enums use kebab-case names, which are part of the report
//! schema `rollover.report/1`.
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize, Serializer};

/// Version of the Rollover tool, taken from the workspace manifest.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Identifier of the JSON report format.
pub const REPORT_SCHEMA: &str = "rollover.report/1";
/// Schema identifier of `rollover confirm` JSON output (v0.4).
pub const CONFIRM_SCHEMA: &str = "rollover.confirm/1";

// ---------------------------------------------------------------------------------------
// Byte strings
// ---------------------------------------------------------------------------------------

/// Bytes taken from the input (symbol names, paths, library names). Firmware does not
/// promise UTF-8, so the raw bytes are kept; serialisation is lossy UTF-8.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteStr(pub Vec<u8>);

impl ByteStr {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.0)
    }
    pub fn is_utf8(&self) -> bool {
        std::str::from_utf8(&self.0).is_ok()
    }
}

impl fmt::Debug for ByteStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.lossy())
    }
}

impl fmt::Display for ByteStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.lossy())
    }
}

impl From<&str> for ByteStr {
    fn from(s: &str) -> Self {
        Self(s.as_bytes().to_vec())
    }
}

impl From<&[u8]> for ByteStr {
    fn from(s: &[u8]) -> Self {
        Self(s.to_vec())
    }
}

impl Serialize for ByteStr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.lossy())
    }
}

impl JsonSchema for ByteStr {
    fn schema_name() -> Cow<'static, str> {
        "ByteStr".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "description": "Bytes from the input as lossy UTF-8 text."
        })
    }
}

/// A path in the report: lossy text plus the exact bytes in base64 when the path is not
/// valid UTF-8 (docs/THREAT-MODEL.md T7).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct PathText {
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
}

impl PathText {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        match std::str::from_utf8(bytes) {
            Ok(s) => Self {
                text: s.to_owned(),
                base64: None,
            },
            Err(_) => Self {
                text: String::from_utf8_lossy(bytes).into_owned(),
                base64: Some(base64_encode(bytes)),
            },
        }
    }
}

/// Standard base64 (RFC 4648, with padding).
pub fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

// ---------------------------------------------------------------------------------------
// ELF facts (extracted, never judged)
// ---------------------------------------------------------------------------------------

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum ElfClass {
    Elf32,
    Elf64,
}

impl ElfClass {
    pub fn bits(self) -> u8 {
        match self {
            ElfClass::Elf32 => 32,
            ElfClass::Elf64 => 64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Endian {
    Little,
    Big,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ElfKind {
    /// `ET_EXEC`.
    Executable,
    /// `ET_DYN` that is a program (has `PT_INTERP` or `DF_1_PIE`).
    PieExecutable,
    /// `ET_DYN` without the marks of a program.
    SharedLibrary,
    /// `ET_REL` with a `.modinfo` section.
    KernelModule,
    /// Other `ET_REL`.
    Relocatable,
    /// `ET_CORE`.
    Core,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Linkage {
    /// Has `DT_NEEDED` entries or a `PT_INTERP`: uses a dynamic loader.
    Dynamic,
    /// No dynamic loader, no `PT_DYNAMIC`.
    Static,
    /// Position-independent static executable: `PT_DYNAMIC` for self-relocation only.
    StaticPie,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SectionState {
    /// Section headers including `.symtab`.
    Present,
    /// Section headers without `.symtab` (`strip`).
    Stripped,
    /// No usable section headers (`sstrip` or corrupted).
    Missing,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum Runtime {
    /// Go build information (`\xff Go buildinf:`).
    Go {
        version: Option<String>,
        goarch: Option<String>,
    },
    /// Rust standard library markers.
    Rust,
}

/// A string of interest found in a read-only data region.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct StringHit {
    pub text: String,
    /// File offset of the first byte.
    pub offset: u64,
}

/// An undefined dynamic symbol.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Import {
    pub name: ByteStr,
    /// Version name from `DT_VERNEED` (e.g. `GLIBC_2.34`).
    pub version: Option<ByteStr>,
    /// File the version belongs to (`vn_file`, e.g. `libc.so.6`).
    pub version_file: Option<ByteStr>,
    pub weak: bool,
}

/// A defined dynamic symbol with global or weak binding.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Export {
    pub name: ByteStr,
    /// Version name from `DT_VERDEF`.
    pub version: Option<ByteStr>,
    /// Non-default version (`name@VER` rather than `name@@VER`).
    pub hidden: bool,
}

/// Everything Rollover extracts from one ELF file (docs/ARCHITECTURE.md section 7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ElfFacts {
    pub class: ElfClass,
    pub endian: Endian,
    pub machine: u16,
    pub flags: u32,
    pub elf_type: u16,
    pub kind: ElfKind,
    pub interp: Option<ByteStr>,
    pub needed: Vec<ByteStr>,
    pub soname: Option<ByteStr>,
    pub rpath: Vec<ByteStr>,
    pub runpath: Vec<ByteStr>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    /// Version names defined by the object (`DT_VERDEF`), e.g. `GLIBC_2.34`.
    pub verdefs: Vec<ByteStr>,
    pub linkage: Linkage,
    pub sections: SectionState,
    pub runtime: Option<Runtime>,
    pub strings: Vec<StringHit>,
    /// `.comment` entries (compiler identification).
    pub comment: Vec<String>,
    pub modinfo_vermagic: Option<String>,
    /// Interfaces from DWARF debug information, when the file has it (v0.5).
    pub dwarf: Option<DwarfSummary>,
    pub warnings: Vec<String>,
}

/// One external function described by DWARF and the time types its interface carries.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct DwarfFunction {
    pub name: String,
    /// Time types reachable from its parameters or return type (`time_t`,
    /// `struct timespec`, ...); empty when none.
    pub time_types: Vec<String>,
}

/// External functions from `.debug_info` (RO-LIB-002 assist).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DwarfSummary {
    pub functions: Vec<DwarfFunction>,
    /// A limit stopped the reader; functions may be missing.
    pub truncated: bool,
}

// ---------------------------------------------------------------------------------------
// Heuristic facts (v0.5, rollover-heur; docs/ARCHITECTURE.md section 14)
// ---------------------------------------------------------------------------------------

/// What the heuristic stage should look at in one object.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeurRequest {
    /// Find system-call instructions and the numbers loaded before them.
    pub syscalls: bool,
    /// Look for C library markers (static binaries).
    pub fingerprint: bool,
    /// Direct calls to legacy and time64 C library functions (static binaries with a
    /// symbol table).
    pub symbol_calls: bool,
    /// Width of `time_t` from the code of `difftime` (uClibc-ng library state).
    pub difftime: bool,
    /// NTP and GPS constants.
    pub constants: bool,
    /// 32-bit stores of a `time()` result (x86-64, AArch64).
    pub truncation: bool,
}

impl HeurRequest {
    pub fn any(&self) -> bool {
        self.syscalls
            || self.fingerprint
            || self.symbol_calls
            || self.difftime
            || self.constants
            || self.truncation
    }
}

/// A time-related system call found by the syscall-number scan.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct SyscallSite {
    /// Kernel name (`clock_gettime64`).
    pub name: String,
    pub number: u32,
    pub abi: SyscallAbi,
    /// Number of call sites with this number.
    pub count: u64,
}

/// A constant of interest (NTP, GPS) found in an object.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct ConstantHit {
    /// Knowledge-base name (`ntp-unix-offset`).
    pub name: String,
    pub value: u64,
    /// File offset of the first hit.
    pub offset: u64,
    /// How it was found: `data` (stored word) or `code` (built by instructions).
    pub how: String,
    pub count: u64,
}

/// A 32-bit store of a 64-bit time value (truncation heuristic).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct TruncationHit {
    /// Function whose result is truncated (`time`).
    pub callee: String,
    /// Virtual address of the store.
    pub address: u64,
    /// The store instruction as disassembled.
    pub instruction: String,
}

/// Facts from the heuristic stage. Every field is a heuristic: see the limits in
/// docs/RULES.md (RO-HEU) before relying on it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct HeurFacts {
    /// C library recognised from strings of a static binary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub libc: Option<LibcFamily>,
    /// The strings that identified it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub libc_markers: Vec<String>,
    /// System-call instructions found.
    pub syscall_sites: u64,
    /// Of those, sites whose number could not be resolved.
    pub syscall_unresolved: u64,
    /// Time-related system calls with a resolved number.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub syscalls: Vec<SyscallSite>,
    /// The object has a symbol table, so `legacy_calls`/`time64_calls` were looked for.
    pub symbol_table: bool,
    /// Legacy (32-bit `time_t`) C library functions called directly.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub legacy_calls: Vec<String>,
    /// Time64 C library functions called directly.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub time64_calls: Vec<String>,
    /// Legacy functions called only from C++ standard library code in the binary.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub legacy_library_calls: Vec<String>,
    /// Width of `time_t` seen in the code of `difftime` (32 or 64).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub difftime_bits: Option<u8>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub constants: Vec<ConstantHit>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub truncations: Vec<TruncationHit>,
    /// Limits hit and other remarks.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl HeurFacts {
    /// True when any resolved system call has this class.
    pub fn has_syscall(&self, abi: SyscallAbi) -> bool {
        self.syscalls.iter().any(|s| s.abi == abi)
    }
}

// ---------------------------------------------------------------------------------------
// Knowledge-level enums
// ---------------------------------------------------------------------------------------

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum LibcFamily {
    Glibc,
    Musl,
    UclibcNg,
    Bionic,
}

impl LibcFamily {
    pub fn name(self) -> &'static str {
        match self {
            LibcFamily::Glibc => "glibc",
            LibcFamily::Musl => "musl",
            LibcFamily::UclibcNg => "uclibc-ng",
            LibcFamily::Bionic => "bionic",
        }
    }
}

/// How a C library sizes `time_t` on an ABI (data/abi.toml).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum TimeMode {
    /// 64-bit for every C library on this ABI.
    Always64,
    /// glibc: 32-bit by default, 64-bit with `-D_TIME_BITS=64` (>= 2.34).
    Dual,
    /// musl: 32-bit before 1.2.0, 64-bit with redirected names since.
    Redirect,
    /// uClibc-ng: whole-library build switch, no renames.
    Switch,
    /// Bionic on 32-bit ABIs.
    Always32,
    /// 64-bit only.
    Single64,
    /// No port of this C library for the ABI.
    None,
    /// Not verified.
    Unknown,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum TimeAbi {
    Time32,
    Time64,
    Mixed,
    NoneObserved,
    Unknown,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum UnknownReason {
    /// Statically linked, no recognised runtime, and no heuristic evidence (heuristics
    /// off, or the C library of the binary was not recognised).
    StaticNoImports,
    /// Statically linked: the heuristics recognised the C library but found nothing that
    /// decides the width of `time_t` (for example a stripped glibc >= 2.31 binary).
    StaticUndecided,
    /// uClibc-ng >= 1.0.46: the `UCLIBC_USE_TIME64` state of the library is not known.
    UclibcTime64State,
    /// The C library this object uses could not be identified.
    UnknownLibc,
    /// The ABI is not in data/abi.toml or the C library has no verified mode on it.
    UnknownAbi,
    /// The file could not be parsed.
    ParseError,
    /// Not a user-space program or library (kernel module, relocatable object, core file).
    NotUserland,
}

/// Category of a legacy time symbol (data/time-symbols.toml), ordered by severity.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    AbiOnly,
    IpcMetadata,
    Usage,
    Interval,
    FileTime,
    Conversion,
    Deadline,
    WallclockSet,
    WallclockRead,
}

impl Category {
    pub fn name(self) -> &'static str {
        match self {
            Category::AbiOnly => "abi-only",
            Category::IpcMetadata => "ipc-metadata",
            Category::Usage => "usage",
            Category::Interval => "interval",
            Category::FileTime => "file-time",
            Category::Conversion => "conversion",
            Category::Deadline => "deadline",
            Category::WallclockSet => "wallclock-set",
            Category::WallclockRead => "wallclock-read",
        }
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum Risk {
    Info,
    Low,
    Medium,
    High,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum Rollover {
    /// Already failing or able to corrupt data today.
    AlreadyNow,
    /// NTP era 0 ends 2036-02-07.
    Ntp2036,
    /// Signed 32-bit `time_t` overflows 2038-01-19.
    Unix2038,
    /// GPS week-number rollover 2038-11-21.
    Wnro2038,
    /// Unsigned 32-bit seconds overflow 2106-02-07.
    Unix2106,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    AtRisk,
    Review,
    NoIssueFound,
    NotAnalysable,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Status::AtRisk => "at-risk",
            Status::Review => "review",
            Status::NoIssueFound => "no-issue-found",
            Status::NotAnalysable => "not-analysable",
        }
    }
}

impl TimeAbi {
    pub fn name(self) -> &'static str {
        match self {
            TimeAbi::Time32 => "time32",
            TimeAbi::Time64 => "time64",
            TimeAbi::Mixed => "mixed",
            TimeAbi::NoneObserved => "none-observed",
            TimeAbi::Unknown => "unknown",
        }
    }
}

impl Risk {
    pub fn name(self) -> &'static str {
        match self {
            Risk::Info => "info",
            Risk::Low => "low",
            Risk::Medium => "medium",
            Risk::High => "high",
        }
    }
}

// ---------------------------------------------------------------------------------------
// Rules and findings
// ---------------------------------------------------------------------------------------

/// Static description of a rule (docs/RULES.md); used by `rollover explain`.
#[derive(Clone, Debug, Serialize)]
pub struct RuleInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub risk: Risk,
    pub confidence: Option<Confidence>,
    pub rollover: Option<Rollover>,
    /// What triggers the rule.
    pub trigger: &'static str,
    pub failure_mode: Option<&'static str>,
    pub remediation: Option<&'static str>,
    /// Known false positives and negatives.
    pub limits: Option<&'static str>,
    /// Release that ships the rule (`v0.1` for this milestone's rules).
    pub ships_in: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum Evidence {
    /// An imported symbol and its category.
    Import {
        symbol: ByteStr,
        version: Option<ByteStr>,
        category: Option<Category>,
    },
    /// The object's ABI and C library.
    Abi {
        abi: String,
        libc: Option<LibcFamily>,
        libc_version: Option<String>,
    },
    /// A string found in the object.
    StringRef {
        text: String,
        offset: u64,
    },
    Runtime {
        runtime: Runtime,
    },
    /// A knowledge-base entry the conclusion depends on.
    Kb {
        key: String,
        source: String,
    },
    Kernel {
        version: String,
        source: PathText,
    },
    /// The C library instance the conclusion depends on.
    Libc {
        family: LibcFamily,
        version: Option<String>,
        path: Option<PathText>,
        detail: String,
    },
    /// A file in the input.
    File {
        path: PathText,
        detail: String,
    },
    /// A dynamic-linking edge: `from` binds `symbols` from the library `to`.
    Dependency {
        from: PathText,
        to: PathText,
        symbols: Vec<ByteStr>,
    },
    Note {
        text: String,
    },
    /// A file system found in a firmware image.
    FileSystem {
        fs: FsKind,
        /// File holding the file system (`image` for the input itself), relative to the
        /// extraction directory.
        file: PathText,
        offset: u64,
        detail: String,
    },
    /// A component version read from a file of the root file system.
    Component {
        name: String,
        version: String,
        path: PathText,
        detail: String,
    },
    /// A dynamic probe of `rollover confirm` (v0.4): what was expected and observed.
    Dynamic {
        probe: String,
        outcome: ProbeOutcome,
        expected: String,
        observed: String,
        /// Short log: commands, virtual times, clock events.
        log: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Finding {
    pub rule: &'static str,
    pub title: String,
    pub risk: Risk,
    pub confidence: Option<Confidence>,
    pub rollover: Option<Rollover>,
    pub evidence: Vec<Evidence>,
    pub failure_mode: Option<String>,
    pub remediation: Option<String>,
    /// Suppression reason from the configuration; suppressed findings stay listed but do
    /// not count towards the status, the summary or the exit code.
    pub suppressed: Option<String>,
}

// ---------------------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------------------

// ---------------------------------------------------------------------------------------
// Dynamic confirmation (v0.4)
// ---------------------------------------------------------------------------------------

/// Result of one dynamic probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeOutcome {
    /// The program behaved correctly past the rollover.
    Pass,
    /// The program behaved wrongly past the rollover (an RO-DYN finding).
    Fail,
    /// No conclusion: the program, the control run or the shim did not work, or a limit
    /// was hit.
    Inconclusive,
}

/// Which time ABI a guest system call belongs to.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum SyscallAbi {
    /// Legacy call with 32-bit times on a 32-bit guest (`clock_gettime`, `gettimeofday`).
    Time32,
    /// `*_time64` call of a 32-bit guest.
    Time64,
    /// Call of a 64-bit guest (times are 64-bit).
    Native,
}

/// How often a guest made one time-related system call (from QEMU's `-strace`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SyscallCount {
    pub name: String,
    pub abi: SyscallAbi,
    pub count: u64,
}

/// One execution of a guest program within a probe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProbeRun {
    /// `control` (before 2038, checks the method) or `test`.
    pub role: String,
    /// Arguments after the program name.
    pub args: Vec<String>,
    /// Virtual wall-clock time at the start, in seconds since the epoch; `None`: host time.
    pub at: Option<i64>,
    /// Exit status; `None` when killed (limit, signal).
    pub exit: Option<i32>,
    /// The sandbox stopped the run (wall clock or output limits).
    pub limit: Option<String>,
    /// Standard output (at most 4 KiB, control characters replaced).
    pub stdout: String,
    /// Standard error (at most 4 KiB, control characters replaced).
    pub stderr: String,
    /// Clock reads, sets and slews logged by the shim (at most 64).
    pub clock_events: Vec<String>,
    /// Time-related guest system calls.
    pub syscalls: Vec<SyscallCount>,
}

/// Result of one probe of `rollover confirm`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProbeResult {
    /// `epoch`, `clock`, `filetime`, `ntp` or `bin`.
    pub probe: String,
    /// RO-DYN rule the probe confirms or contradicts.
    pub rule: String,
    /// Program run, as a path inside the root file system (`/bin/busybox`).
    pub program: PathText,
    /// `argv[0]` given to the program (the applet name for BusyBox).
    pub argv0: String,
    /// QEMU executable used.
    pub qemu: String,
    pub outcome: ProbeOutcome,
    pub expected: String,
    pub observed: String,
    /// Why the outcome was chosen.
    pub detail: String,
    pub runs: Vec<ProbeRun>,
}

/// Output of `rollover confirm` (`schema: "rollover.confirm/1"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConfirmReport {
    pub schema: String,
    pub tool_version: String,
    /// The root file system as given on the command line.
    pub rootfs: PathText,
    /// QEMU version line (`qemu-arm version 8.2.2 ...`) of the first QEMU used.
    pub qemu_version: Option<String>,
    pub probes: Vec<ProbeResult>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Report {
    pub schema: &'static str,
    pub tool: ToolInfo,
    pub kb: KbInfo,
    pub input: InputInfo,
    /// Firmware image facts: extraction, chunks, root file systems, kernels, file systems.
    /// Present when the input was a firmware image.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageInfo>,
    /// Wall-clock facts about the run; omitted with `--reproducible`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run: Option<RunInfo>,
    pub system: SystemInfo,
    pub summary: Summary,
    /// Findings about the input as a whole (C library, kernel, baseline, limitations).
    pub findings: Vec<Finding>,
    pub objects: Vec<ObjectReport>,
    /// Files that could not be analysed and why.
    pub issues: Vec<FileIssue>,
    /// Suppressions from the configuration and how many findings each one matched.
    pub suppressions: Vec<SuppressionUse>,
    /// Dynamic probe results merged with `--evidence` (v0.4).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dynamic: Vec<ProbeResult>,
    pub statistics: Statistics,
}

/// A suppression from the configuration file (`[[suppress]]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SuppressionUse {
    pub rule: String,
    /// Path glob relative to the root; `None` matches every subject, including the
    /// input as a whole.
    pub path: Option<String>,
    pub reason: String,
    /// Number of findings this suppression marked.
    pub matched: u64,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ToolInfo {
    pub name: &'static str,
    pub version: &'static str,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct KbInfo {
    pub version: String,
    /// SHA-256 over the knowledge-base files in a fixed order.
    pub sha256: String,
    /// `embedded` or the `--kb` directory.
    pub source: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum InputKind {
    Directory,
    File,
    /// A firmware image, unpacked in the sandbox (docs/ARCHITECTURE.md 13).
    Image,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct InputInfo {
    pub path: PathText,
    pub kind: InputKind,
    /// The analysed root file system, relative to the input directory or to the
    /// extraction directory of an image; absent when the input itself is analysed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rootfs: Option<PathText>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct RunInfo {
    /// Seconds since the Unix epoch when the scan started.
    pub started_unix: u64,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct SystemInfo {
    pub libc: Vec<LibcInstance>,
    pub distro: Option<Distro>,
    pub kernel: Vec<KernelFact>,
    /// Component versions found in the root file system (BusyBox, gpsd, e2fsprogs).
    pub components: Vec<Component>,
    /// Time-zone database of the root file system, when it has one.
    pub zoneinfo: Option<Zoneinfo>,
}

/// A component and its version, read from a file of the root file system.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Component {
    /// `busybox`, `gpsd` or `e2fsprogs`.
    pub name: String,
    pub version: String,
    pub path: PathText,
    /// How the version was read.
    pub evidence: String,
    pub confidence: Confidence,
    /// Component-specific facts, e.g. `ntpd` for a BusyBox with the ntpd applet.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
}

/// TZif files of the root file system by format version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Zoneinfo {
    /// Directory searched, relative to the root.
    pub directory: PathText,
    /// TZif files found (up to the cap of [`ZONEINFO_MAX_FILES`]).
    pub files: u64,
    /// Number of files per TZif version (`1`, `2`, `3`, `4`).
    pub by_version: BTreeMap<String, u64>,
    /// Up to five example paths of version 1 files.
    pub version1_examples: Vec<PathText>,
}

/// Most TZif files read per root file system.
pub const ZONEINFO_MAX_FILES: u64 = 5_000;

/// Firmware image facts (docs/ARCHITECTURE.md 13).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ImageInfo {
    pub size: u64,
    pub sha256: String,
    /// Extractor and version, e.g. `unblob 26.11.26`.
    pub extractor: String,
    pub extraction: Extraction,
    /// Chunks the extractor identified, in the input and in extracted files.
    pub chunks: Vec<Chunk>,
    /// Number and total size of the stretches no handler identified.
    pub unknown_chunks: u64,
    pub unknown_bytes: u64,
    /// Problems the extractor reported (failed extractor commands, removed symlinks, ...).
    pub problems: Vec<ExtractionProblem>,
    /// Root file systems found in the extraction directory.
    pub roots: Vec<RootCandidate>,
    /// Extraction directories the extractor created inside the analysed root for files
    /// with further chunks (`<file>_extract`), moved aside before the analysis so the
    /// root is analysed as it is on the device; relative to the root (at most 1,000).
    pub detached: Vec<PathText>,
    pub kernels: Vec<KernelImage>,
    pub filesystems: Vec<FileSystemFact>,
}

/// How the sandboxed extraction ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Extraction {
    /// `complete`; `partial` (the extractor finished but reported problems, such as a
    /// failed extractor command or a removed symbolic link); `failed` (the extractor
    /// exited with an error); or `limit` (a limit was reached and the sandbox was
    /// stopped; the output is partial).
    pub status: String,
    pub detail: String,
    pub limits: ExtractionLimits,
    /// Size and entry count of the extraction directory afterwards.
    pub output_bytes: u64,
    pub output_entries: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ExtractionLimits {
    pub wall_time_s: u64,
    pub output_bytes: u64,
    pub output_entries: u64,
    pub file_size: u64,
}

/// A chunk identified by the extractor.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
pub struct Chunk {
    /// File holding the chunk: `image` for the input, else a path relative to the
    /// extraction directory.
    pub file: PathText,
    pub start: u64,
    pub end: u64,
    /// Handler name, e.g. `squashfs_v4_le`, `uimage`, `lzma`.
    pub handler: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
pub struct ExtractionProblem {
    /// Report type, e.g. `ExtractCommandFailedReport`, `MaliciousSymlinkRemoved`.
    pub kind: String,
    pub file: PathText,
    pub detail: String,
}

/// A directory that looks like a root file system.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RootCandidate {
    /// Relative to the extraction directory.
    pub path: PathText,
    pub analysed: bool,
    /// Why it qualifies (top-level directories and loader or BusyBox found).
    pub reason: String,
    /// Entries below it (as counted during discovery).
    pub entries: u64,
}

/// A Linux kernel found in the image (by its version banner).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct KernelImage {
    /// File holding the banner, relative to the extraction directory (`image` for the
    /// input).
    pub path: PathText,
    pub offset: u64,
    pub version: String,
    /// The banner as found (`Linux version ...`), control characters removed.
    pub banner: String,
    /// Word size of the kernel when it can be told (embedded configuration, else the
    /// compiler triplet in the banner).
    pub class: Option<ElfClass>,
    pub class_from: Option<String>,
    /// Embedded configuration (`CONFIG_IKCONFIG`), when present.
    pub config: Option<KernelConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct KernelConfig {
    /// `CONFIG_64BIT=y`.
    pub sixty_four_bit: bool,
    /// `CONFIG_COMPAT_32BIT_TIME`: `Some(true)` when set, `Some(false)` when the
    /// configuration says `is not set`, `None` when the option does not appear (kernels
    /// before 5.1 have no such option and always serve the 32-bit calls).
    pub compat_32bit_time: Option<bool>,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum FsKind {
    Ext2,
    Ext3,
    Ext4,
    Xfs,
    Squashfs,
    Jffs2,
    Fat,
    Exfat,
}

impl FsKind {
    pub fn name(self) -> &'static str {
        match self {
            FsKind::Ext2 => "ext2",
            FsKind::Ext3 => "ext3",
            FsKind::Ext4 => "ext4",
            FsKind::Xfs => "xfs",
            FsKind::Squashfs => "squashfs",
            FsKind::Jffs2 => "jffs2",
            FsKind::Fat => "fat",
            FsKind::Exfat => "exfat",
        }
    }
}

/// A file system found in the image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct FileSystemFact {
    pub kind: FsKind,
    /// File holding it (`image` for the input), relative to the extraction directory.
    pub file: PathText,
    pub offset: u64,
    /// `superblock` when Rollover parsed it, else the extractor handler that named it.
    pub source: String,
    /// ext2/3/4: inode size in bytes.
    pub inode_size: Option<u16>,
    /// XFS: `bigtime` feature (v5 file systems only; v4 has none).
    pub bigtime: Option<bool>,
    /// Last year its timestamps can represent.
    pub max_year: Option<u16>,
    pub detail: String,
}

/// A C library found in (or inferred for) the input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct LibcInstance {
    pub family: LibcFamily,
    /// ABI of the library file (data/abi.toml id).
    pub abi: Option<String>,
    pub version: Option<String>,
    /// Whether the library has time64 entry points (or, for uClibc-ng, was built with
    /// `UCLIBC_USE_TIME64`); `None` when it cannot be told.
    pub time64_capable: Option<bool>,
    /// The library file, when found in the input.
    pub path: Option<PathText>,
    /// How the version and capability were established.
    pub evidence: Vec<String>,
    /// Number of objects bound to this instance (through the loader search, or by the
    /// fallback described in docs/ARCHITECTURE.md 8.10).
    pub users: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Distro {
    pub id: String,
    pub version_id: Option<String>,
    pub pretty_name: Option<String>,
    pub source: PathText,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct KernelFact {
    pub version: String,
    pub class: ElfClass,
    pub source: PathText,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ObjectReport {
    pub path: PathText,
    /// Other paths with the same content (hard links, copies).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub same_content: Vec<PathText>,
    pub sha256: String,
    pub size: u64,
    pub kind: ElfKind,
    pub class: ElfClass,
    pub machine: u16,
    pub abi: Option<String>,
    pub linkage: Linkage,
    pub sections: SectionState,
    pub interp: Option<ByteStr>,
    pub needed: Vec<ByteStr>,
    pub libc: Option<LibcFamily>,
    /// Dynamic linking as the loader would do it inside the root; `None` for static
    /// objects, non-userland files and single-file input.
    pub link: Option<LinkInfo>,
    pub time_abi: TimeAbi,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown_reason: Option<UnknownReason>,
    pub runtime: Option<Runtime>,
    pub status: Status,
    pub findings: Vec<Finding>,
    /// Facts from the heuristic stage (v0.5) when it found anything.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heuristics: Option<HeurFacts>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// How the library search of one object turned out (docs/ARCHITECTURE.md 8.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct LinkInfo {
    /// `DT_NEEDED` entries in order, with the file each resolves to.
    pub dependencies: Vec<Dependency>,
    /// The C library file the object's imports bind to, when the search found one.
    pub libc: Option<PathText>,
    /// Strong imports that no object in the load scope defines.
    pub unresolved_symbols: u64,
    /// Symbol versions the object requires that the library it names does not define,
    /// as `VERSION (file)`; such an object fails to start.
    pub missing_versions: Vec<String>,
}

/// One `DT_NEEDED` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Dependency {
    pub name: ByteStr,
    /// The library file inside the root; `None` when the search found nothing.
    pub path: Option<PathText>,
    pub found_via: Option<LinkSource>,
    /// Number of the object's imports bound to this library.
    pub symbols: u64,
}

/// Which step of the loader's search found a library.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum LinkSource {
    /// The `DT_NEEDED` name contains a slash and is used as a path.
    Path,
    /// A library already loaded under this name (`DT_SONAME`).
    Loaded,
    Rpath,
    Runpath,
    /// `/etc/ld.so.conf` and its includes (glibc, uClibc-ng).
    LdSoConf,
    /// `/etc/ld-musl-<arch>.path`.
    MuslPathFile,
    /// The C library's built-in directories.
    Default,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum IssueKind {
    /// Larger than `--max-file-size`.
    TooLarge,
    /// Could not be opened or read.
    Unreadable,
    /// ELF magic present but the file could not be parsed.
    ParseError,
    /// The parser panicked; the file was skipped.
    InternalError,
    /// FIFO, device or socket: recorded, never opened.
    SpecialFile,
    /// A walk limit (entries, depth) was reached.
    LimitReached,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
pub struct FileIssue {
    pub path: PathText,
    pub kind: IssueKind,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct Summary {
    pub objects: u64,
    pub by_status: BTreeMap<Status, u64>,
    pub by_time_abi: BTreeMap<TimeAbi, u64>,
    /// Unsuppressed findings per risk.
    pub findings_by_risk: BTreeMap<Risk, u64>,
    /// Highest risk among unsuppressed findings.
    pub highest_risk: Option<Risk>,
    /// Findings marked by a suppression.
    pub suppressed: u64,
}

#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct Statistics {
    pub entries: u64,
    pub directories: u64,
    pub regular_files: u64,
    pub symlinks: u64,
    pub special_files: u64,
    pub elf_files: u64,
    /// ELF files after merging hard links and identical content.
    pub unique_elf: u64,
}

/// JSON Schema (draft 2020-12) of the report as serialised (fields omitted when empty are
/// optional, all others required), pretty-printed with a trailing newline.
/// `schema/report.schema.json` is this output; a test keeps the two in sync.
pub fn report_schema_json() -> String {
    let schema = schemars::generate::SchemaSettings::draft2020_12()
        .for_serialize()
        .into_generator()
        .into_root_schema_for::<Report>();
    let mut s = serde_json::to_string_pretty(&schema).expect("schema serialises");
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_version_is_set() {
        assert!(!TOOL_VERSION.is_empty());
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        let cases: [(&[u8], &str); 7] = [
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (input, want) in cases {
            assert_eq!(base64_encode(input), want);
        }
    }

    #[test]
    fn path_text_keeps_non_utf8_bytes() {
        let p = PathText::from_bytes(b"bin/\xffname");
        assert_eq!(p.text, "bin/\u{fffd}name");
        assert_eq!(p.base64.as_deref(), Some("YmluL/9uYW1l"));
        assert_eq!(PathText::from_bytes(b"bin/ls").base64, None);
    }

    #[test]
    fn categories_order_by_severity() {
        assert!(Category::WallclockRead > Category::Deadline);
        assert!(Category::Deadline > Category::Conversion);
        assert!(Category::Interval > Category::AbiOnly);
        assert!(Risk::High > Risk::Medium && Confidence::High > Confidence::Medium);
    }

    /// `schema/report.schema.json` must match the types. Regenerate with
    /// `ROLLOVER_UPDATE_SCHEMA=1 cargo test -p rollover-model`.
    #[test]
    fn committed_schema_matches_the_types() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schema/report.schema.json"
        );
        let want = report_schema_json();
        if std::env::var_os("ROLLOVER_UPDATE_SCHEMA").is_some() {
            std::fs::write(path, &want).unwrap();
        }
        let have = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            have == want,
            "schema/report.schema.json is out of date; run ROLLOVER_UPDATE_SCHEMA=1 cargo test -p rollover-model"
        );
    }

    #[test]
    fn enums_serialise_in_kebab_case() {
        let j = serde_json::to_string(&(TimeAbi::NoneObserved, Status::NotAnalysable)).unwrap();
        assert_eq!(j, r#"["none-observed","not-analysable"]"#);
    }
}
