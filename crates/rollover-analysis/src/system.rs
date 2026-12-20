//! System model: C library instances, which instance each object uses, distribution and
//! kernel facts (docs/ARCHITECTURE.md 8.2 and 8.7).
//!
//! Every C library file in the input is an instance. Objects bind to the instance their
//! loader search finds (crate::link); objects whose search finds none fall back to the
//! default instance of their (C library, ABI) pair, the one in a standard directory
//! (docs/ARCHITECTURE.md 8.10).

use std::collections::BTreeMap;

use rollover_fs::SafeRoot;
use rollover_kb::{Kb, Version};
use rollover_model::{
    ByteStr, Distro, ElfFacts, ElfKind, HeurFacts, KernelFact, LibcFamily, PathText, SyscallAbi,
    TimeMode,
};

use crate::inventory::Object;

/// A C library found in the input.
#[derive(Clone, Debug)]
pub struct Instance {
    pub family: LibcFamily,
    pub abi: String,
    pub version: Option<Version>,
    /// See [`rollover_model::LibcInstance::time64_capable`].
    pub time64_capable: Option<bool>,
    /// Index into the object list.
    pub object: usize,
    pub evidence: Vec<String>,
    /// The fallback instance for objects of this family and ABI whose search found no
    /// C library (one per pair).
    pub default: bool,
    /// `time64_capable` comes from the heuristic stage (uClibc-ng, v0.5).
    pub heuristic: bool,
    /// uClibc-ng built with `UCLIBC_USE_TIME64` but making only 32-bit time system calls
    /// (kernel headers older than 5.1): RO-LIB-004.
    pub time64_without_syscalls: bool,
}

fn basename(p: &[u8]) -> &[u8] {
    p.rsplit(|&b| b == b'/').next().unwrap_or(p)
}

fn exports(f: &ElfFacts, name: &[u8]) -> bool {
    f.exports.iter().any(|e| e.name.as_bytes() == name)
}

fn glibc_version(f: &ElfFacts) -> Option<Version> {
    f.verdefs
        .iter()
        .filter_map(|v| {
            std::str::from_utf8(v.as_bytes())
                .ok()?
                .strip_prefix("GLIBC_")
        })
        .filter_map(Version::parse)
        .max()
}

/// uClibc-ng version from `libuClibc-<version>.so` or from the banner string
/// `uClibc-ng release ... version <version>.` in the library.
fn uclibc_version(o: &Object) -> (Option<Version>, Option<String>) {
    for p in &o.paths {
        let b = basename(p);
        if let Some(v) = b
            .strip_prefix(b"libuClibc-")
            .and_then(|r| r.strip_suffix(b".so"))
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(Version::parse)
        {
            return (
                Some(v),
                Some(format!("file name {}", String::from_utf8_lossy(b))),
            );
        }
    }
    for s in &o.facts.strings {
        if s.text.starts_with("uClibc-ng release") {
            if let Some(v) = s
                .text
                .split_whitespace()
                .last()
                .map(|w| w.trim_end_matches('.'))
                .and_then(Version::parse)
            {
                return (Some(v), Some(format!("banner {:?}", s.text)));
            }
        }
    }
    (None, None)
}

/// musl version from the bare version string musl keeps in `libc.so` (the one
/// `ldd --version` prints, for example `1.2.4`). musl has no version symbol, so the string
/// is used only when it is the single version-shaped string in the library: two or more
/// candidates leave the version unknown rather than guessed.
fn musl_version(o: &Object) -> Option<(Version, String)> {
    let mut found = o
        .facts
        .strings
        .iter()
        .filter(|s| rollover_elf::strings::is_version_shaped(s.text.as_bytes()));
    let s = found.next()?;
    if found.next().is_some() {
        return None;
    }
    Some((Version::parse(&s.text)?, s.text.clone()))
}

/// Sonames of C libraries. A library that needs one of them is not a C library itself.
const LIBC_SONAMES: [&[u8]; 4] = [b"libc.so", b"libc.so.0", b"libc.so.1", b"libc.so.6"];

/// Which C library a library file is, if it is one.
///
/// A library that depends on a C library is never one, whatever it exports: wrappers such
/// as OpenWrt procd's `libpreload-seccomp.so` define `__libc_start_main` and
/// `__uClibc_main` to hook program start-up and need musl's `libc.so`.
pub fn library_family(f: &ElfFacts) -> Option<LibcFamily> {
    if !matches!(f.kind, ElfKind::SharedLibrary | ElfKind::PieExecutable) {
        return None;
    }
    if f.needed.iter().any(|n| {
        let n = n.as_bytes();
        LIBC_SONAMES.contains(&n) || (n.starts_with(b"libc.musl-") && n.ends_with(b".so.1"))
    }) {
        return None;
    }
    if exports(f, b"__uClibc_main") {
        return Some(LibcFamily::UclibcNg);
    }
    if f.soname
        .as_ref()
        .is_some_and(|s| s.as_bytes() == b"libc.so.6")
        && glibc_version(f).is_some()
    {
        return Some(LibcFamily::Glibc);
    }
    if exports(f, b"__libc_init")
        && f.soname
            .as_ref()
            .is_some_and(|s| s.as_bytes() == b"libc.so")
    {
        return Some(LibcFamily::Bionic);
    }
    let glibc_like = f
        .verdefs
        .iter()
        .any(|v| v.as_bytes().starts_with(b"GLIBC_"));
    if exports(f, b"__libc_start_main")
        && !glibc_like
        && f.soname.as_ref().is_none_or(|s| s.as_bytes() == b"libc.so")
    {
        return Some(LibcFamily::Musl);
    }
    None
}

/// Which C library an object uses, from its loader, needed libraries and imports.
pub fn object_family(f: &ElfFacts, bionic_present: bool) -> Option<LibcFamily> {
    if let Some(i) = &f.interp {
        let b = basename(i.as_bytes());
        if b.starts_with(b"ld-musl-") {
            return Some(LibcFamily::Musl);
        }
        if b.starts_with(b"ld-uClibc") {
            return Some(LibcFamily::UclibcNg);
        }
        if i.as_bytes().starts_with(b"/system/bin/linker") {
            return Some(LibcFamily::Bionic);
        }
        if b.starts_with(b"ld-linux") || b == b"ld.so.1" || b.starts_with(b"ld64.so") {
            return Some(LibcFamily::Glibc);
        }
    }
    let needs = |n: &[u8]| f.needed.iter().any(|x| x.as_bytes() == n);
    if f.imports.iter().any(|i| {
        i.version
            .as_ref()
            .is_some_and(|v| v.as_bytes().starts_with(b"GLIBC_"))
    }) || needs(b"libc.so.6")
    {
        return Some(LibcFamily::Glibc);
    }
    if f.imports
        .iter()
        .any(|i| i.name.as_bytes() == b"__uClibc_main")
        || needs(b"libc.so.0")
        || needs(b"libc.so.1")
    {
        return Some(LibcFamily::UclibcNg);
    }
    if f.imports
        .iter()
        .any(|i| i.name.as_bytes() == b"__libc_init")
    {
        return Some(LibcFamily::Bionic);
    }
    if needs(b"libc.so") {
        return Some(if bionic_present {
            LibcFamily::Bionic
        } else {
            LibcFamily::Musl
        });
    }
    None
}

/// Finds the C library instances among the objects. `abi_of` gives each object's ABI id.
pub fn find_instances(objects: &[Object], abi_of: &[Option<String>], kb: &Kb) -> Vec<Instance> {
    let mut found: BTreeMap<(LibcFamily, String), Vec<usize>> = BTreeMap::new();
    for (i, o) in objects.iter().enumerate() {
        if let (Some(fam), Some(abi)) = (library_family(&o.facts), &abi_of[i]) {
            found.entry((fam, abi.clone())).or_default().push(i);
        }
    }
    let mut out = Vec::new();
    for ((family, abi), mut idxs) in found {
        // Prefer a library in a standard directory; objects are sorted by path.
        idxs.sort_by_key(|&i| {
            let p = &objects[i].paths[0];
            let std_dir = [
                &b"lib/"[..],
                b"usr/lib/",
                b"lib32/",
                b"lib64/",
                b"system/lib/",
            ]
            .iter()
            .any(|d| p.starts_with(d) && !p[d.len()..].contains(&b'/'));
            (!std_dir, i)
        });
        for (rank, &object) in idxs.iter().enumerate() {
            out.push(describe(objects, object, family, &abi, rank == 0, kb));
        }
    }
    out
}

/// `UCLIBC_USE_TIME64` from heuristic facts of the library (research item 2): time64
/// system calls mean on (and kernel headers >= 5.1); `difftime` converting a 64-bit
/// `time_t` means on, a 32-bit one off; a `time` system call means off (uClibc-ng's
/// `time()` uses it only without the switch, libc/sysdeps/linux/common/time.c).
/// Returns (switch on, on but without time64 system calls).
pub fn uclibc_switch(h: &HeurFacts, evidence: &mut Vec<String>) -> Option<(bool, bool)> {
    let t64: Vec<&str> = h
        .syscalls
        .iter()
        .filter(|s| s.abi == SyscallAbi::Time64)
        .map(|s| s.name.as_str())
        .collect();
    let time_call = h
        .syscalls
        .iter()
        .any(|s| s.abi == SyscallAbi::Time32 && s.name == "time");
    let legacy_clock = h
        .syscalls
        .iter()
        .any(|s| s.abi == SyscallAbi::Time32 && s.name == "clock_gettime");
    if !t64.is_empty() {
        evidence.push(format!(
            "heuristic: the library makes time64 system calls ({}): UCLIBC_USE_TIME64=y",
            t64.join(", ")
        ));
        return Some((true, false));
    }
    match (h.difftime_bits, time_call) {
        (Some(64), false) => {
            evidence
                .push("heuristic: difftime converts a 64-bit time_t: UCLIBC_USE_TIME64=y".into());
            let broken = legacy_clock;
            if broken {
                evidence.push(
                    "heuristic: no time64 system call, legacy clock_gettime system call present: built against kernel headers older than 5.1".into(),
                );
            }
            Some((true, broken))
        }
        (Some(32), _) | (None, true) => {
            evidence.push(if h.difftime_bits == Some(32) {
                "heuristic: difftime converts a 32-bit time_t: UCLIBC_USE_TIME64 off".into()
            } else {
                "heuristic: time() uses the time system call: UCLIBC_USE_TIME64 off".into()
            });
            Some((false, false))
        }
        (Some(64), true) => {
            evidence.push(
                "heuristic: difftime and the time system call disagree; state unknown".into(),
            );
            None
        }
        _ => None,
    }
}

/// Version and time64 capability of one C library file.
fn describe(
    objects: &[Object],
    object: usize,
    family: LibcFamily,
    abi: &str,
    default: bool,
    kb: &Kb,
) -> Instance {
    {
        let o = &objects[object];
        let mut evidence = Vec::new();
        let mut heuristic = false;
        let mut time64_without_syscalls = false;
        let since = kb
            .libc_fact(family)
            .and_then(|l| Version::parse(&l.time64_since));
        let (version, time64_capable) = match family {
            LibcFamily::Glibc => {
                let v = glibc_version(&o.facts);
                let cap = exports(&o.facts, b"__clock_gettime64");
                if let Some(v) = &v {
                    evidence.push(format!("highest version definition GLIBC_{v}"));
                }
                evidence.push(format!(
                    "{} __clock_gettime64",
                    if cap { "exports" } else { "does not export" }
                ));
                (v, Some(cap))
            }
            LibcFamily::Musl => {
                let v = musl_version(o).map(|(v, text)| {
                    evidence.push(format!("version string {text:?}"));
                    v
                });
                let cap = exports(&o.facts, b"__clock_gettime64");
                evidence.push(format!(
                    "{} __clock_gettime64 ({} musl 1.2.0)",
                    if cap { "exports" } else { "does not export" },
                    if cap { "at least" } else { "older than" }
                ));
                (v, Some(cap))
            }
            LibcFamily::UclibcNg => {
                let (v, how) = uclibc_version(o);
                if let Some(h) = how {
                    evidence.push(format!("version from {h}"));
                }
                let cap = match (&v, &since) {
                    (Some(v), Some(s)) if v < s => {
                        evidence.push(format!("older than {s}: no UCLIBC_USE_TIME64 switch"));
                        Some(false)
                    }
                    _ => match o
                        .heur
                        .as_ref()
                        .and_then(|h| uclibc_switch(h, &mut evidence))
                    {
                        Some((on, broken)) => {
                            heuristic = true;
                            time64_without_syscalls = broken;
                            Some(on)
                        }
                        None => {
                            evidence
                                .push("UCLIBC_USE_TIME64 state not visible in the library".into());
                            None
                        }
                    },
                };
                (v, cap)
            }
            LibcFamily::Bionic => {
                evidence.push("Bionic keeps 32-bit time_t on 32-bit ABIs".into());
                (
                    None,
                    Some(kb.abis.iter().any(|a| a.id == abi && a.always64)),
                )
            }
        };
        // On ABIs where this C library has only 64-bit time_t there are no separate
        // time64 entry points to look for.
        let native64 = kb
            .abis
            .iter()
            .find(|a| a.id == abi)
            .is_some_and(|a| matches!(a.mode(family), TimeMode::Always64 | TimeMode::Single64));
        let time64_capable = if native64 {
            evidence.push(format!("64-bit time_t only on ABI {abi}"));
            Some(true)
        } else {
            time64_capable
        };
        Instance {
            family,
            abi: abi.to_owned(),
            version,
            time64_capable,
            object,
            evidence,
            default,
            heuristic,
            time64_without_syscalls,
        }
    }
}

/// True if `f` is part of the C library: a C library file, or a library whose soname (or
/// file name) is one of the C library's companion libraries or its loader. Imports bound
/// to these count for the time ABI (docs/ARCHITECTURE.md 8.3).
pub fn is_c_library_part(f: &ElfFacts, path: &[u8]) -> bool {
    if library_family(f).is_some() {
        return true;
    }
    let name = f.soname.as_ref().map_or(basename(path), |s| s.as_bytes());
    const PREFIXES: [&[u8]; 9] = [
        b"libc.so",
        b"libpthread.so",
        b"librt.so",
        b"libdl.so",
        b"libanl.so",
        b"libutil.so",
        b"libm.so",
        b"ld-",
        b"ld64.so",
    ];
    name == b"ld.so.1" || PREFIXES.iter().any(|p| name.starts_with(p))
}

fn read_kv(root: &SafeRoot, path: &[u8]) -> Option<(Vec<u8>, BTreeMap<String, String>)> {
    let rel = root.resolve(path).ok()?;
    let data = root.read_regular(&rel, 64 << 10).ok()?;
    let text = String::from_utf8_lossy(&data);
    let mut m = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches(|c| c == '"' || c == '\'');
            m.insert(k.trim().to_owned(), v.to_owned());
        }
    }
    Some((rel, m))
}

/// Distribution from os-release, OpenWrt's release file or Android's build.prop.
pub fn distro(root: &SafeRoot) -> Option<Distro> {
    for p in [&b"etc/os-release"[..], b"usr/lib/os-release"] {
        if let Some((rel, kv)) = read_kv(root, p) {
            if let Some(id) = kv.get("ID") {
                return Some(Distro {
                    id: id.to_ascii_lowercase(),
                    version_id: kv.get("VERSION_ID").cloned(),
                    pretty_name: kv.get("PRETTY_NAME").cloned(),
                    source: PathText::from_bytes(&rel),
                });
            }
        }
    }
    if let Some((rel, kv)) = read_kv(root, b"etc/openwrt_release") {
        if kv
            .get("DISTRIB_ID")
            .is_some_and(|d| d.eq_ignore_ascii_case("openwrt"))
        {
            return Some(Distro {
                id: "openwrt".into(),
                version_id: kv.get("DISTRIB_RELEASE").cloned(),
                pretty_name: kv.get("DISTRIB_DESCRIPTION").cloned(),
                source: PathText::from_bytes(&rel),
            });
        }
    }
    for p in [&b"system/build.prop"[..], b"build.prop"] {
        if let Some((rel, kv)) = read_kv(root, p) {
            if let Some(v) = kv.get("ro.build.version.release") {
                return Some(Distro {
                    id: "android".into(),
                    version_id: Some(v.clone()),
                    pretty_name: kv.get("ro.build.display.id").cloned(),
                    source: PathText::from_bytes(&rel),
                });
            }
        }
    }
    None
}

/// Kernel versions from kernel-module `vermagic` strings (first word).
pub fn kernels(objects: &[Object]) -> Vec<KernelFact> {
    let mut seen: BTreeMap<(String, u8), KernelFact> = BTreeMap::new();
    for o in objects {
        let (ElfKind::KernelModule, Some(vm)) = (o.facts.kind, &o.facts.modinfo_vermagic) else {
            continue;
        };
        let Some(v) = vm.split_whitespace().next() else {
            continue;
        };
        seen.entry((v.to_owned(), o.facts.class.bits()))
            .or_insert_with(|| KernelFact {
                version: v.to_owned(),
                class: o.facts.class,
                source: PathText::from_bytes(&o.paths[0]),
            });
    }
    seen.into_values().collect()
}

/// Leading numeric part of a kernel release ("5.10.0-21-armmp" -> 5.10.0).
pub fn kernel_version(release: &str) -> Option<Version> {
    let end = release
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(release.len());
    Version::parse(release[..end].trim_end_matches('.'))
}

pub fn lossy(b: &ByteStr) -> String {
    b.lossy().into_owned()
}
