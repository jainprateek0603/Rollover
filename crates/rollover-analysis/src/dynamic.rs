//! Merging dynamic evidence from `rollover confirm` into a scan (docs/ARCHITECTURE.md 12,
//! rules RO-DYN-001..005).
//!
//! - A failed probe adds its RO-DYN finding, with the probe as `dynamic` evidence, to the
//!   object it ran (matched by path inside the root), or to the report-level findings
//!   when no scanned object has that path.
//! - A passed probe adds `dynamic` evidence to the object's findings about the same
//!   rollover (2038 for `epoch`, `clock`, `filetime` and `bin`; 2036 for `ntp`). It never
//!   removes or downgrades a finding: a probe covers one code path.
//! - Inconclusive probes are only listed (`Report::dynamic`).

use rollover_model::{
    Evidence, Finding, ObjectReport, PathText, ProbeOutcome, ProbeResult, Rollover,
};

use crate::catalogue::rule_info;
use crate::classify::finding;

/// The rule a probe confirms, by probe name.
pub fn rule_for(probe: &str) -> Option<&'static str> {
    Some(match probe {
        "epoch" => "RO-DYN-001",
        "clock" => "RO-DYN-002",
        "filetime" => "RO-DYN-003",
        "ntp" => "RO-DYN-004",
        "bin" => "RO-DYN-005",
        _ => return None,
    })
}

/// The evidence item for one probe result.
pub fn evidence(p: &ProbeResult) -> Evidence {
    let mut log = Vec::new();
    for r in &p.runs {
        let at = r.at.map_or("host time".to_owned(), |t| format!("at {t}"));
        let exit = r.exit.map_or("killed".to_owned(), |c| format!("exit {c}"));
        log.push(format!(
            "{} {} {} {}: {}",
            r.role,
            p.argv0,
            r.args.join(" "),
            at,
            if let Some(l) = &r.limit {
                l.clone()
            } else {
                format!("{exit}, output {:?}", r.stdout.trim())
            }
        ));
    }
    Evidence::Dynamic {
        probe: p.probe.clone(),
        outcome: p.outcome,
        expected: p.expected.clone(),
        observed: p.observed.clone(),
        log: format!("{}; {}", p.program.text, log.join("; ")),
    }
}

fn same_path(o: &ObjectReport, program: &PathText) -> bool {
    let want = program.text.trim_start_matches('/');
    o.path.text == want || o.same_content.iter().any(|p| p.text == want)
}

/// Builds the RO-DYN finding of a failed probe (`None` for other outcomes).
pub fn failure_finding(p: &ProbeResult) -> Option<Finding> {
    if p.outcome != ProbeOutcome::Fail {
        return None;
    }
    let rule = rule_for(&p.probe)?;
    rule_info(rule)?;
    Some(finding(rule, vec![evidence(p)]))
}

/// Applies probe results to the objects and report-level findings of a scan.
pub fn apply(probes: &[ProbeResult], objects: &mut [ObjectReport], system: &mut Vec<Finding>) {
    for p in probes {
        let target = objects.iter_mut().find(|o| same_path(o, &p.program));
        match p.outcome {
            ProbeOutcome::Fail => {
                let Some(f) = failure_finding(p) else {
                    continue;
                };
                match target {
                    Some(o) => o.findings.push(f),
                    None => {
                        let mut f = f;
                        f.evidence.push(Evidence::Note {
                            text: format!(
                                "the probed program {} is not among the scanned objects",
                                p.program.text
                            ),
                        });
                        system.push(f);
                    }
                }
            }
            ProbeOutcome::Pass => {
                let Some(o) = target else { continue };
                let kind = if p.probe == "ntp" {
                    Rollover::Ntp2036
                } else {
                    Rollover::Unix2038
                };
                for f in o.findings.iter_mut().filter(|f| f.rollover == Some(kind)) {
                    f.evidence.push(evidence(p));
                }
            }
            ProbeOutcome::Inconclusive => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rollover_model::ProbeRun;

    fn probe(name: &str, outcome: ProbeOutcome, program: &str) -> ProbeResult {
        ProbeResult {
            probe: name.into(),
            rule: rule_for(name).unwrap().into(),
            program: PathText::from_bytes(program.as_bytes()),
            argv0: "date".into(),
            qemu: "qemu-arm".into(),
            outcome,
            expected: "2038".into(),
            observed: "error".into(),
            detail: String::new(),
            runs: vec![ProbeRun {
                role: "test".into(),
                args: vec!["-u".into()],
                at: None,
                exit: Some(1),
                limit: None,
                stdout: String::new(),
                stderr: String::new(),
                clock_events: Vec::new(),
                syscalls: Vec::new(),
            }],
        }
    }

    #[test]
    fn rules_by_probe() {
        assert_eq!(rule_for("epoch"), Some("RO-DYN-001"));
        assert_eq!(rule_for("ntp"), Some("RO-DYN-004"));
        assert_eq!(rule_for("bin"), Some("RO-DYN-005"));
        assert_eq!(rule_for("other"), None);
    }

    #[test]
    fn failure_without_object_goes_to_the_report() {
        let mut system = Vec::new();
        apply(
            &[probe("epoch", ProbeOutcome::Fail, "/bin/busybox")],
            &mut [],
            &mut system,
        );
        assert_eq!(system.len(), 1);
        assert_eq!(system[0].rule, "RO-DYN-001");
        assert!(matches!(
            system[0].evidence[0],
            Evidence::Dynamic {
                outcome: ProbeOutcome::Fail,
                ..
            }
        ));
    }

    #[test]
    fn pass_and_inconclusive_add_no_finding() {
        let mut system = Vec::new();
        apply(
            &[
                probe("clock", ProbeOutcome::Pass, "/bin/x"),
                probe("clock", ProbeOutcome::Inconclusive, "/bin/x"),
            ],
            &mut [],
            &mut system,
        );
        assert!(system.is_empty());
    }
}
