//! System-call deny-list for the execution sandbox (docs/THREAT-MODEL.md T10).
//!
//! Builds a classic BPF program in the format bubblewrap's `--seccomp FD` expects (an
//! array of `struct sock_filter`). The filter:
//!
//! - kills the process for system calls of any other architecture than the host's (on
//!   x86-64 this blocks the i386 compatibility entry `int 0x80` and the x32 ABI);
//! - returns `EPERM` for the calls in [`DENIED`]: tracing, mounting, module and kexec
//!   loading, keyrings, BPF, perf events, `userfaultfd`, namespace changes, handle-based
//!   opens, cross-process memory access, `io_uring`, setting or adjusting the host clock
//!   (`settimeofday`, `clock_settime`, `adjtimex`, `clock_adjtime`; `stime` and the
//!   `*64` variants exist only on 32-bit hosts, which have no filter), and more;
//! - returns `EPERM` for `clone` with any namespace flag and `ENOSYS` for `clone3`
//!   (whose flags live in memory a filter cannot read; C libraries fall back to `clone`);
//! - allows everything else (QEMU user mode forwards most guest calls to the host).
//!
//! Only x86-64 and AArch64 hosts are supported; [`filter`] returns `None` elsewhere and
//! the execution sandbox then refuses to run.

/// Host system calls denied with `EPERM`, by name.
pub const DENIED: &[&str] = &[
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "kcmp",
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "open_tree",
    "move_mount",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "mount_setattr",
    "setns",
    "unshare",
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "kexec_file_load",
    "keyctl",
    "add_key",
    "request_key",
    "bpf",
    "perf_event_open",
    "userfaultfd",
    "open_by_handle_at",
    "name_to_handle_at",
    "fanotify_init",
    "lookup_dcookie",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "swapon",
    "swapoff",
    "reboot",
    "acct",
    "quotactl",
    "syslog",
    "vhangup",
    "settimeofday",
    "clock_settime",
    "adjtimex",
    "clock_adjtime",
    "iopl",
    "ioperm",
];

/// `CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER |
/// CLONE_NEWPID | CLONE_NEWNET`.
pub const CLONE_NAMESPACE_FLAGS: u32 = 0x7E02_0000;

const EPERM: u32 = 1;
const ENOSYS: u32 = 38;

const RET_ALLOW: u32 = 0x7fff_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_KILL_PROCESS: u32 = 0x8000_0000;

const LD_W_ABS: u16 = 0x20;
const JEQ_K: u16 = 0x15;
const JGE_K: u16 = 0x35;
const JSET_K: u16 = 0x45;
const RET_K: u16 = 0x06;

const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARG0_LO: u32 = 16; // little-endian hosts only

struct Host {
    audit_arch: u32,
    /// System calls numbered at or above this value are rejected (x32 on x86-64).
    reject_from: Option<u32>,
    table: &'static [(&'static str, u32)],
}

#[cfg(target_arch = "x86_64")]
const HOST: Option<Host> = Some(Host {
    audit_arch: 0xc000_003e,
    reject_from: Some(0x4000_0000),
    table: &[
        ("ptrace", 101),
        ("process_vm_readv", 310),
        ("process_vm_writev", 311),
        ("kcmp", 312),
        ("mount", 165),
        ("umount2", 166),
        ("pivot_root", 155),
        ("chroot", 161),
        ("open_tree", 428),
        ("move_mount", 429),
        ("fsopen", 430),
        ("fsconfig", 431),
        ("fsmount", 432),
        ("fspick", 433),
        ("mount_setattr", 442),
        ("setns", 308),
        ("unshare", 272),
        ("init_module", 175),
        ("finit_module", 313),
        ("delete_module", 176),
        ("kexec_load", 246),
        ("kexec_file_load", 320),
        ("keyctl", 250),
        ("add_key", 248),
        ("request_key", 249),
        ("bpf", 321),
        ("perf_event_open", 298),
        ("userfaultfd", 323),
        ("open_by_handle_at", 304),
        ("name_to_handle_at", 303),
        ("fanotify_init", 300),
        ("lookup_dcookie", 212),
        ("io_uring_setup", 425),
        ("io_uring_enter", 426),
        ("io_uring_register", 427),
        ("swapon", 167),
        ("swapoff", 168),
        ("reboot", 169),
        ("acct", 163),
        ("quotactl", 179),
        ("syslog", 103),
        ("vhangup", 153),
        ("settimeofday", 164),
        ("clock_settime", 227),
        ("adjtimex", 159),
        ("clock_adjtime", 305),
        ("iopl", 172),
        ("ioperm", 173),
        ("clone", 56),
        ("clone3", 435),
    ],
});

#[cfg(target_arch = "aarch64")]
const HOST: Option<Host> = Some(Host {
    audit_arch: 0xc000_00b7,
    reject_from: None,
    table: &[
        ("ptrace", 117),
        ("process_vm_readv", 270),
        ("process_vm_writev", 271),
        ("kcmp", 272),
        ("mount", 40),
        ("umount2", 39),
        ("pivot_root", 41),
        ("chroot", 51),
        ("open_tree", 428),
        ("move_mount", 429),
        ("fsopen", 430),
        ("fsconfig", 431),
        ("fsmount", 432),
        ("fspick", 433),
        ("mount_setattr", 442),
        ("setns", 268),
        ("unshare", 97),
        ("init_module", 105),
        ("finit_module", 273),
        ("delete_module", 106),
        ("kexec_load", 104),
        ("kexec_file_load", 294),
        ("keyctl", 219),
        ("add_key", 217),
        ("request_key", 218),
        ("bpf", 280),
        ("perf_event_open", 241),
        ("userfaultfd", 282),
        ("open_by_handle_at", 265),
        ("name_to_handle_at", 264),
        ("fanotify_init", 262),
        ("lookup_dcookie", 18),
        ("io_uring_setup", 425),
        ("io_uring_enter", 426),
        ("io_uring_register", 427),
        ("swapon", 224),
        ("swapoff", 225),
        ("reboot", 142),
        ("acct", 89),
        ("quotactl", 60),
        ("syslog", 116),
        ("vhangup", 58),
        ("settimeofday", 170),
        ("clock_settime", 112),
        ("adjtimex", 171),
        ("clock_adjtime", 266),
        ("clone", 220),
        ("clone3", 435),
    ],
});

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const HOST: Option<Host> = None;

#[derive(Clone, Copy)]
struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

const fn stmt(code: u16, k: u32) -> Insn {
    Insn {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn nr(host: &Host, name: &str) -> Option<u32> {
    host.table.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

/// The filter for this host as `struct sock_filter` bytes (native endianness), or
/// `None` when the host architecture is not supported.
pub fn filter() -> Option<Vec<u8>> {
    let host = HOST.as_ref()?;
    // Calls this host does not have (iopl/ioperm on AArch64) are skipped.
    let denied: Vec<u32> = DENIED.iter().filter_map(|n| nr(host, n)).collect();
    let clone = nr(host, "clone")?;
    let clone3 = nr(host, "clone3")?;

    // Layout (labels at the end):
    //   ld arch; jeq ARCH ? next : KILL
    //   ld nr; [jge reject_from ? EPERM : next]
    //   jeq d_i ? EPERM : next          (for each denied call)
    //   jeq clone3 ? ENOSYS : next
    //   jeq clone ? next : ALLOW
    //   ld arg0; jset NS ? EPERM : ALLOW
    //   ALLOW: ret allow; EPERM: ret errno; ENOSYS: ret errno; KILL: ret kill
    let mut p: Vec<Insn> = Vec::new();
    let mut jumps: Vec<(usize, Option<Label>, Option<Label>)> = Vec::new();
    let mut push_jump =
        |p: &mut Vec<Insn>, code: u16, k: u32, t: Option<Label>, f: Option<Label>| {
            jumps.push((p.len(), t, f));
            p.push(Insn {
                code,
                jt: 0,
                jf: 0,
                k,
            });
        };
    p.push(stmt(LD_W_ABS, OFF_ARCH));
    push_jump(&mut p, JEQ_K, host.audit_arch, None, Some(Label::Kill));
    p.push(stmt(LD_W_ABS, OFF_NR));
    if let Some(r) = host.reject_from {
        push_jump(&mut p, JGE_K, r, Some(Label::Eperm), None);
    }
    for d in &denied {
        push_jump(&mut p, JEQ_K, *d, Some(Label::Eperm), None);
    }
    push_jump(&mut p, JEQ_K, clone3, Some(Label::Enosys), None);
    push_jump(&mut p, JEQ_K, clone, None, Some(Label::Allow));
    p.push(stmt(LD_W_ABS, OFF_ARG0_LO));
    push_jump(
        &mut p,
        JSET_K,
        CLONE_NAMESPACE_FLAGS,
        Some(Label::Eperm),
        Some(Label::Allow),
    );
    let allow = p.len();
    p.push(stmt(RET_K, RET_ALLOW));
    let eperm = p.len();
    p.push(stmt(RET_K, RET_ERRNO | EPERM));
    let enosys = p.len();
    p.push(stmt(RET_K, RET_ERRNO | ENOSYS));
    let kill = p.len();
    p.push(stmt(RET_K, RET_KILL_PROCESS));
    let target = |l: Label| match l {
        Label::Allow => allow,
        Label::Eperm => eperm,
        Label::Enosys => enosys,
        Label::Kill => kill,
    };
    for (at, t, f) in jumps {
        let rel = |l: Option<Label>| -> Option<u8> {
            match l {
                None => Some(0),
                Some(l) => u8::try_from(target(l) - at - 1).ok(),
            }
        };
        p[at].jt = rel(t)?;
        p[at].jf = rel(f)?;
    }
    let mut out = Vec::with_capacity(p.len() * 8);
    for i in p {
        out.extend_from_slice(&i.code.to_ne_bytes());
        out.push(i.jt);
        out.push(i.jf);
        out.extend_from_slice(&i.k.to_ne_bytes());
    }
    Some(out)
}

#[derive(Clone, Copy)]
enum Label {
    Allow,
    Eperm,
    Enosys,
    Kill,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn filter_is_well_formed() {
        let f = filter().unwrap();
        assert_eq!(f.len() % 8, 0);
        let n = f.len() / 8;
        assert!(n < 4096);
        // Every jump stays inside the program; the program ends with returns.
        for i in 0..n {
            let code = u16::from_ne_bytes([f[i * 8], f[i * 8 + 1]]);
            let (jt, jf) = (f[i * 8 + 2] as usize, f[i * 8 + 3] as usize);
            if code & 0x07 == 0x05 {
                assert!(i + 1 + jt.max(jf) < n, "jump out of range at {i}");
            }
        }
        let last = u16::from_ne_bytes([f[(n - 1) * 8], f[(n - 1) * 8 + 1]]);
        assert_eq!(last, RET_K);
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn every_denied_call_has_a_number_or_is_absent_on_purpose() {
        let host = HOST.as_ref().unwrap();
        for name in DENIED {
            let known = nr(host, name).is_some();
            let absent = cfg!(target_arch = "aarch64") && ["iopl", "ioperm"].contains(name);
            assert!(known || absent, "{name} has no number on this host");
        }
    }
}
