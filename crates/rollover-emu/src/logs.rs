//! Parsers for the two logs a probe run leaves: QEMU's `-d strace` output and the shim's
//! event log. Both are written inside the sandbox, so a hostile guest can forge them;
//! they are evidence about cooperative programs only (docs/THREAT-MODEL.md T8).

use std::collections::BTreeMap;

use rollover_model::{SyscallAbi, SyscallCount};

/// Legacy guest calls that carry 32-bit times on 32-bit guests.
const TIME32: &[&str] = &[
    "time",
    "stime",
    "gettimeofday",
    "settimeofday",
    "clock_gettime",
    "clock_settime",
    "clock_getres",
    "clock_nanosleep",
    "clock_adjtime",
    "adjtimex",
    "utimensat",
    "utimes",
    "utime",
    "futimesat",
    "timer_settime",
    "timer_gettime",
    "timerfd_settime",
    "timerfd_gettime",
    "pselect6",
    "ppoll",
    "recvmmsg",
    "mq_timedsend",
    "mq_timedreceive",
    "semtimedop",
    "rt_sigtimedwait",
    "sched_rr_get_interval",
    "nanosleep",
    "io_getevents",
];

/// Names of the time64 system calls of 32-bit Linux ABIs (403..423, 415 unused; MIPS
/// o32 adds 4000, n32 6000). QEMU 8.2.2's `-strace` prints some of them as
/// `Unknown syscall N` (for example 412, `utimensat_time64`).
fn time64_by_number(n: u32) -> Option<&'static str> {
    let n = if n >= 4000 { n % 1000 } else { n };
    Some(match n {
        403 => "clock_gettime64",
        404 => "clock_settime64",
        405 => "clock_adjtime64",
        406 => "clock_getres_time64",
        407 => "clock_nanosleep_time64",
        408 => "timer_gettime64",
        409 => "timer_settime64",
        410 => "timerfd_gettime64",
        411 => "timerfd_settime64",
        412 => "utimensat_time64",
        413 => "pselect6_time64",
        414 => "ppoll_time64",
        416 => "io_pgetevents_time64",
        417 => "recvmmsg_time64",
        418 => "mq_timedsend_time64",
        419 => "mq_timedreceive_time64",
        420 => "semtimedop_time64",
        421 => "rt_sigtimedwait_time64",
        422 => "futex_time64",
        423 => "sched_rr_get_interval_time64",
        _ => return None,
    })
}

fn time64_name(name: &str) -> bool {
    name.ends_with("_time64") || name == "clock_gettime64" || name == "clock_settime64"
}

/// Counts time-related system calls in QEMU `-strace` output (`PID name(args) = ret`).
/// On 64-bit guests the names are reported with [`SyscallAbi::Native`].
pub fn strace_counts(log: &str, guest_32bit: bool) -> Vec<SyscallCount> {
    let mut counts: BTreeMap<(String, SyscallAbi), u64> = BTreeMap::new();
    for line in log.lines() {
        let rest = line.trim_start();
        let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        let rest = rest.strip_prefix(' ').unwrap_or(rest);
        if let Some(num) = rest.strip_prefix("Unknown syscall ") {
            let name = num
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|_| guest_32bit)
                .and_then(time64_by_number);
            if let Some(name) = name {
                *counts
                    .entry((name.to_owned(), SyscallAbi::Time64))
                    .or_default() += 1;
            }
            continue;
        }
        let Some(open) = rest.find('(') else { continue };
        let name = &rest[..open];
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            continue;
        }
        let abi = if time64_name(name) {
            SyscallAbi::Time64
        } else if TIME32.contains(&name) {
            if guest_32bit {
                SyscallAbi::Time32
            } else {
                SyscallAbi::Native
            }
        } else {
            continue;
        };
        *counts.entry((name.to_owned(), abi)).or_default() += 1;
    }
    counts
        .into_iter()
        .map(|((name, abi), count)| SyscallCount { name, abi, count })
        .collect()
}

/// One event of the shim's log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShimEvent {
    /// `start`, `read`, `set`, `slew`, `timer` or `error`.
    pub kind: String,
    /// Function name (`clock_gettime`, `settimeofday`, ...).
    pub func: String,
    /// The `sec=` field: the virtual time read or set.
    pub sec: Option<i64>,
    /// The whole line after the `rollover-shim pid=N` prefix.
    pub text: String,
}

/// Parses the shim log (`rollover-shim pid=N <event> key=value ...`).
pub fn shim_events(log: &str) -> Vec<ShimEvent> {
    let mut out = Vec::new();
    for line in log.lines() {
        let Some(rest) = line.strip_prefix("rollover-shim ") else {
            continue;
        };
        let mut words = rest.split_whitespace();
        let Some(first) = words.next() else { continue };
        let kind = if first.starts_with("pid=") {
            words.next().unwrap_or_default()
        } else {
            first
        };
        if kind.is_empty() {
            continue;
        }
        let mut func = String::new();
        let mut sec = None;
        for w in words.clone() {
            if let Some(v) = w.strip_prefix("fn=") {
                func = v.to_owned();
            } else if let Some(v) = w.strip_prefix("sec=") {
                sec = v.parse().ok();
            }
        }
        let text = rest
            .split_once(' ')
            .filter(|_| first.starts_with("pid="))
            .map_or(rest, |(_, t)| t)
            .to_owned();
        out.push(ShimEvent {
            kind: kind.to_owned(),
            func,
            sec,
            text,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strace_lines_are_counted_by_abi() {
        let log = "2 clock_gettime(CLOCK_REALTIME,0x407fe138) = 0 ({tv_sec = 1,tv_nsec = 2})\n\
                   2 clock_gettime64(CLOCK_REALTIME,0x407fe138) = 0\n\
                   2 write(1,0x281d0,28) = 28\n\
                   2 clock_gettime64(CLOCK_MONOTONIC,0x1) = 0\n\
                   garbage line\n\
                   17 utimensat_time64(AT_FDCWD,\"/tmp/f\",0x0,0) = 0\n\
                   2 Unknown syscall 412\n\
                   2 Unknown syscall 4422\n\
                   2 Unknown syscall 999\n";
        let c = strace_counts(log, true);
        assert_eq!(
            c,
            vec![
                SyscallCount {
                    name: "clock_gettime".into(),
                    abi: SyscallAbi::Time32,
                    count: 1
                },
                SyscallCount {
                    name: "clock_gettime64".into(),
                    abi: SyscallAbi::Time64,
                    count: 2
                },
                SyscallCount {
                    name: "futex_time64".into(),
                    abi: SyscallAbi::Time64,
                    count: 1
                },
                SyscallCount {
                    name: "utimensat_time64".into(),
                    abi: SyscallAbi::Time64,
                    count: 2
                },
            ]
        );
        assert_eq!(strace_counts(log, false)[0].abi, SyscallAbi::Native);
    }

    #[test]
    fn shim_events_are_parsed() {
        let log = "rollover-shim pid=2 start offset_ns=5 shared=1\n\
                   rollover-shim pid=2 read fn=clock_gettime clock=0 sec=2147483670\n\
                   rollover-shim pid=9 set fn=settimeofday sec=-2208988200 nsec=0 old_sec=1\n\
                   other\n\
                   rollover-shim pid=3\n";
        let e = shim_events(log);
        assert_eq!(e.len(), 3);
        assert_eq!(e[1].kind, "read");
        assert_eq!(e[1].sec, Some(2147483670));
        assert_eq!(e[2].kind, "set");
        assert_eq!(e[2].func, "settimeofday");
        assert_eq!(e[2].sec, Some(-2208988200));
        assert!(e[2].text.starts_with("set fn=settimeofday"));
    }
}
