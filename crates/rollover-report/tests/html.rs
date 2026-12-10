//! HTML snapshot tests with hostile file names (docs/THREAT-MODEL.md T6, PLAN.md M2).
//!
//! The report below carries markup, quotes, control characters, a non-UTF-8 path and a
//! `</style>` break-out attempt in every place where input text reaches the page. The
//! rendered page must match `tests/snapshots/hostile.html` byte for byte; regenerate it
//! with `ROLLOVER_UPDATE_SNAPSHOTS=1 cargo test -p rollover-report --test html` and review
//! the diff. Independently of the snapshot, the page is checked structurally: only the
//! template's own tags, no script, no event-handler attributes, the CSP in place.

use std::collections::BTreeMap;

use rollover_model::*;

const HOSTILE: &str =
    "<script>alert(1)</script>\"'&amp;\u{1b}[31m</style><img src=x onerror=alert(2)>";

fn hostile_path(prefix: &str) -> PathText {
    let mut b = prefix.as_bytes().to_vec();
    b.extend_from_slice(HOSTILE.as_bytes());
    b.extend_from_slice(b"\xff\xfe");
    PathText::from_bytes(&b)
}

fn finding(rule: &'static str, risk: Risk, evidence: Vec<Evidence>) -> Finding {
    Finding {
        rule,
        title: format!("title {HOSTILE}"),
        risk,
        confidence: Some(Confidence::Medium),
        rollover: Some(Rollover::Unix2038),
        evidence,
        failure_mode: Some(format!("fails {HOSTILE}")),
        remediation: Some("rebuild".into()),
        suppressed: None,
    }
}

fn report() -> Report {
    let bin = hostile_path("bin/");
    let lib = hostile_path("lib/");
    let mut suppressed = finding("RO-ABI-005", Risk::Low, vec![]);
    suppressed.suppressed = Some(format!("reason {HOSTILE}"));
    let object = ObjectReport {
        path: bin.clone(),
        same_content: vec![hostile_path("sbin/")],
        sha256: "00".repeat(32),
        size: 1234,
        kind: ElfKind::PieExecutable,
        class: ElfClass::Elf32,
        machine: 40,
        abi: Some("arm".into()),
        linkage: Linkage::Dynamic,
        sections: SectionState::Present,
        interp: Some(HOSTILE.into()),
        needed: vec![HOSTILE.into()],
        libc: Some(LibcFamily::Glibc),
        link: Some(LinkInfo {
            dependencies: vec![
                Dependency {
                    name: HOSTILE.into(),
                    path: Some(lib.clone()),
                    found_via: Some(LinkSource::Runpath),
                    symbols: 1,
                },
                Dependency {
                    name: "libmissing.so".into(),
                    path: None,
                    found_via: None,
                    symbols: 0,
                },
            ],
            libc: Some(lib.clone()),
            unresolved_symbols: 0,
            missing_versions: vec![],
        }),
        time_abi: TimeAbi::Time32,
        unknown_reason: None,
        runtime: None,
        status: Status::AtRisk,
        findings: vec![
            finding(
                "RO-ABI-001",
                Risk::High,
                vec![
                    Evidence::Import {
                        symbol: HOSTILE.into(),
                        version: Some(HOSTILE.into()),
                        category: Some(Category::WallclockRead),
                    },
                    Evidence::StringRef {
                        text: HOSTILE.into(),
                        offset: 16,
                    },
                    Evidence::Note {
                        text: HOSTILE.into(),
                    },
                ],
            ),
            finding(
                "RO-LIB-002",
                Risk::Medium,
                vec![Evidence::Dependency {
                    from: bin.clone(),
                    to: lib.clone(),
                    symbols: vec![HOSTILE.into()],
                }],
            ),
            suppressed,
        ],
        heuristics: None,
        warnings: vec![HOSTILE.into()],
    };
    let mut by_status = BTreeMap::new();
    by_status.insert(Status::AtRisk, 1);
    let mut by_time_abi = BTreeMap::new();
    by_time_abi.insert(TimeAbi::Time32, 1);
    let mut findings_by_risk = BTreeMap::new();
    findings_by_risk.insert(Risk::High, 1);
    findings_by_risk.insert(Risk::Medium, 1);
    Report {
        schema: REPORT_SCHEMA,
        tool: ToolInfo {
            name: "rollover",
            version: "0.0.0-test",
        },
        kb: KbInfo {
            version: "kb-test".into(),
            sha256: "ab".repeat(32),
            source: "embedded".into(),
        },
        input: InputInfo {
            path: hostile_path("/firmware/"),
            kind: InputKind::Directory,
            rootfs: Some(hostile_path("rootfs/")),
        },
        image: Some(ImageInfo {
            size: 1,
            sha256: "cd".repeat(32),
            extractor: HOSTILE.into(),
            extraction: Extraction {
                status: "partial".into(),
                detail: HOSTILE.into(),
                limits: ExtractionLimits {
                    wall_time_s: 1,
                    output_bytes: 1,
                    output_entries: 1,
                    file_size: 1,
                },
                output_bytes: 1,
                output_entries: 1,
            },
            chunks: vec![Chunk {
                file: hostile_path("chunk/"),
                start: 0,
                end: 1,
                handler: HOSTILE.into(),
            }],
            unknown_chunks: 0,
            unknown_bytes: 0,
            problems: vec![ExtractionProblem {
                kind: HOSTILE.into(),
                file: hostile_path("problem/"),
                detail: HOSTILE.into(),
            }],
            detached: vec![],
            roots: vec![RootCandidate {
                path: hostile_path("root/"),
                analysed: true,
                reason: HOSTILE.into(),
                entries: 1,
            }],
            kernels: vec![KernelImage {
                path: hostile_path("kernel/"),
                offset: 0,
                version: HOSTILE.into(),
                banner: HOSTILE.into(),
                class: None,
                class_from: Some(HOSTILE.into()),
                config: None,
            }],
            filesystems: vec![FileSystemFact {
                kind: FsKind::Ext4,
                file: hostile_path("fs/"),
                offset: 0,
                source: HOSTILE.into(),
                inode_size: Some(128),
                bigtime: None,
                max_year: Some(2038),
                detail: HOSTILE.into(),
            }],
        }),
        run: None,
        system: SystemInfo {
            libc: vec![LibcInstance {
                family: LibcFamily::Glibc,
                abi: Some("arm".into()),
                version: Some(HOSTILE.into()),
                time64_capable: Some(true),
                path: Some(lib.clone()),
                evidence: vec![HOSTILE.into()],
                users: 1,
            }],
            distro: Some(Distro {
                id: HOSTILE.into(),
                version_id: Some(HOSTILE.into()),
                pretty_name: Some(HOSTILE.into()),
                source: hostile_path("etc/"),
            }),
            kernel: vec![KernelFact {
                version: HOSTILE.into(),
                class: ElfClass::Elf32,
                source: hostile_path("lib/modules/"),
            }],
            components: vec![Component {
                name: HOSTILE.into(),
                version: HOSTILE.into(),
                path: hostile_path("bin/"),
                evidence: HOSTILE.into(),
                confidence: Confidence::High,
                features: vec![HOSTILE.into()],
            }],
            zoneinfo: Some(Zoneinfo {
                directory: hostile_path("zone/"),
                files: 1,
                by_version: [(HOSTILE.to_string(), 1)].into_iter().collect(),
                version1_examples: vec![hostile_path("zone/")],
            }),
        },
        summary: Summary {
            objects: 1,
            by_status,
            by_time_abi,
            findings_by_risk,
            highest_risk: Some(Risk::High),
            suppressed: 1,
        },
        findings: vec![finding(
            "RO-BASE-001",
            Risk::Info,
            vec![Evidence::File {
                path: hostile_path("etc/"),
                detail: HOSTILE.into(),
            }],
        )],
        objects: vec![object],
        issues: vec![FileIssue {
            path: hostile_path("bad/"),
            kind: IssueKind::ParseError,
            detail: HOSTILE.into(),
        }],
        suppressions: vec![],
        dynamic: vec![],
        statistics: Statistics::default(),
    }
}

/// Tags the template itself emits.
const TEMPLATE_TAGS: &[&str] = &[
    "!DOCTYPE", "html", "head", "meta", "title", "style", "body", "header", "h1", "h2", "h3", "p",
    "code", "section", "strong", "span", "div", "table", "tr", "th", "td", "ul", "li", "em", "br",
];

#[test]
fn hostile_names_are_escaped() {
    let html = rollover_report::to_html(&report());

    // Structural checks, independent of the snapshot.
    assert!(html.contains(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
    ));
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert!(!html.contains("<img"));
    assert!(!html.contains('\u{1b}'));
    assert_eq!(html.matches("<style>").count(), 1);
    assert_eq!(html.matches("</style>").count(), 1);
    for (i, _) in html.match_indices('<') {
        let rest = &html[i + 1..];
        let name: String = rest
            .trim_start_matches('/')
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '!')
            .collect();
        assert!(
            TEMPLATE_TAGS.contains(&name.as_str()),
            "unexpected tag <{name} at byte {i}"
        );
        // No attribute introduces script: tags never contain "on...=".
        let tag = &rest[..rest.find('>').expect("tag closes")];
        assert!(
            !tag.split_whitespace()
                .any(|a| a.to_ascii_lowercase().starts_with("on")),
            "event handler in <{tag}>"
        );
    }
    // The hostile text appears escaped.
    assert!(html.contains("&#60;script&#62;alert(1)&#60;/script&#62;&#34;&#39;&#38;amp;?[31m"));
    // Non-UTF-8 bytes show as replacement characters.
    assert!(html.contains("\u{fffd}\u{fffd}"));

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/snapshots/hostile.html");
    if std::env::var_os("ROLLOVER_UPDATE_SNAPSHOTS").is_some() {
        std::fs::write(path, &html).unwrap();
    }
    let want = std::fs::read_to_string(path).unwrap_or_default();
    assert!(
        html == want,
        "HTML differs from tests/snapshots/hostile.html; rerun with ROLLOVER_UPDATE_SNAPSHOTS=1 and review"
    );
}

#[test]
fn json_keeps_suppressed_findings_and_non_utf8_bytes() {
    let json = rollover_report::to_json(&report());
    assert!(json.contains("\"suppressed\": \"reason "));
    // Base64 of the raw bytes is present for the non-UTF-8 path (T7).
    assert!(json.contains("\"base64\": "));
}
