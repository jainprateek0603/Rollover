//! Firmware-image context (docs/ARCHITECTURE.md 13): component versions and time-zone
//! data of the analysed root file system, kernel facts from the image, and the rules
//! RO-KRN-003, RO-FS-001..004, RO-TZ-001, RO-NTP-001 and RO-GPS-002.

use rollover_fs::{Node, SafeRoot, TreeIndex};
use rollover_image as img;
use rollover_kb::Kb;
use rollover_model::{
    Component, Confidence, Evidence, Finding, FsKind, ImageInfo, KernelFact, PathText,
    ZONEINFO_MAX_FILES, Zoneinfo,
};

use crate::classify::finding;
use crate::inventory::Object;

fn basename(p: &[u8]) -> &[u8] {
    p.rsplit(|&b| b == b'/').next().unwrap_or(p)
}

/// Components found in ELF objects of the root, with the index of the object.
pub fn components(
    root: &SafeRoot,
    tree: &TreeIndex,
    objects: &[Object],
    max_file_size: u64,
) -> Vec<(usize, Component)> {
    let mut out = Vec::new();
    for (i, o) in objects.iter().enumerate() {
        let names: Vec<&[u8]> = o.paths.iter().map(|p| basename(p)).collect();
        let has = |n: &[u8]| names.contains(&n);
        let wanted = has(b"busybox")
            || has(b"gpsd")
            || ["mke2fs", "mkfs.ext2", "mkfs.ext3", "mkfs.ext4"]
                .iter()
                .any(|n| has(n.as_bytes()));
        if !wanted {
            continue;
        }
        let Ok(data) = root.read_regular(&o.paths[0], max_file_size) else {
            continue;
        };
        let path = PathText::from_bytes(&o.paths[0]);
        if has(b"busybox") {
            if let Some(v) = img::busybox_version(&data) {
                let mut features = Vec::new();
                let mut evidence = v.evidence.clone();
                if img::busybox_has_applet(&data, "ntpd") {
                    features.push("ntpd".to_string());
                    evidence.push_str("; applet table lists ntpd");
                    let links: Vec<String> = tree
                        .under(b"")
                        .filter(|(p, n)| {
                            basename(p) == b"ntpd" && matches!(n, Node::Symlink(_) | Node::File)
                        })
                        .filter(|(p, _)| {
                            tree.resolve(p)
                                .is_ok_and(|r| o.paths.iter().any(|q| q == &r))
                        })
                        .map(|(p, _)| String::from_utf8_lossy(p).into_owned())
                        .collect();
                    if !links.is_empty() {
                        evidence.push_str(&format!("; installed as {}", links.join(", ")));
                    }
                }
                out.push((
                    i,
                    Component {
                        name: "busybox".into(),
                        version: v.version,
                        path: path.clone(),
                        evidence,
                        confidence: Confidence::High,
                        features,
                    },
                ));
            }
        }
        if has(b"gpsd") {
            if let Some(v) = img::gpsd_version(&data) {
                out.push((
                    i,
                    Component {
                        name: "gpsd".into(),
                        version: v.version,
                        path: path.clone(),
                        evidence: v.evidence,
                        confidence: Confidence::Medium,
                        features: Vec::new(),
                    },
                ));
            }
        }
        if ["mke2fs", "mkfs.ext2", "mkfs.ext3", "mkfs.ext4"]
            .iter()
            .any(|n| has(n.as_bytes()))
        {
            if let Some(v) = img::mke2fs_version(&data) {
                out.push((
                    i,
                    Component {
                        name: "e2fsprogs".into(),
                        version: v.version,
                        path,
                        evidence: v.evidence,
                        confidence: Confidence::Medium,
                        features: Vec::new(),
                    },
                ));
            }
        }
    }
    out.sort_by(|a, b| (&a.1.name, &a.1.path.text).cmp(&(&b.1.name, &b.1.path.text)));
    out
}

/// TZif files below `usr/share/zoneinfo`, by version. Reads at most
/// [`ZONEINFO_MAX_FILES`] TZif files and four times as many candidates.
pub fn zoneinfo(root: &SafeRoot, tree: &TreeIndex) -> Option<Zoneinfo> {
    let dir = tree.resolve(b"usr/share/zoneinfo").ok()?;
    if !matches!(rollover_fs::Lookup::node(tree, &dir), Node::Dir) {
        return None;
    }
    let mut z = Zoneinfo {
        directory: PathText::from_bytes(&dir),
        files: 0,
        by_version: Default::default(),
        version1_examples: Vec::new(),
    };
    let mut candidates = 0u64;
    for (p, n) in tree.under(&dir) {
        if !matches!(n, Node::File) {
            continue;
        }
        candidates += 1;
        if z.files >= ZONEINFO_MAX_FILES || candidates > 4 * ZONEINFO_MAX_FILES {
            break;
        }
        let Ok((mut f, _)) = root.open_regular(p, 1 << 20) else {
            continue;
        };
        let mut head = [0u8; 5];
        if std::io::Read::read_exact(&mut f, &mut head).is_err() {
            continue;
        }
        let Some(v) = img::tzif_version(&head) else {
            continue;
        };
        z.files += 1;
        *z.by_version.entry(v.to_string()).or_default() += 1;
        if v == 1 && z.version1_examples.len() < 5 {
            z.version1_examples.push(PathText::from_bytes(p));
        }
    }
    (z.files > 0).then_some(z)
}

/// Kernel facts from the image whose word size is known.
pub fn kernels(image: &ImageInfo) -> Vec<KernelFact> {
    image
        .kernels
        .iter()
        .filter_map(|k| {
            Some(KernelFact {
                version: k.version.clone(),
                class: k.class?,
                source: k.path.clone(),
            })
        })
        .collect()
}

fn component_affected(kb: &Kb, key: &str, c: &Component) -> Option<Evidence> {
    let f = kb.component_fact(key)?;
    let from_ok = f
        .affected_from
        .as_deref()
        .is_none_or(|a| !img::version_lt(&c.version, a));
    (from_ok && img::version_lt(&c.version, &f.fixed_in)).then(|| Evidence::Kb {
        key: format!("component:{}", f.key),
        source: format!("{}: {}", f.note, f.source),
    })
}

fn component_evidence(c: &Component) -> Evidence {
    Evidence::Component {
        name: c.name.clone(),
        version: c.version.clone(),
        path: c.path.clone(),
        detail: c.evidence.clone(),
    }
}

/// RO-NTP-001, RO-GPS-002 and RO-FS-004 for one component (attached to its object).
pub fn component_findings(kb: &Kb, c: &Component) -> Vec<Finding> {
    let (rule, key) = match c.name.as_str() {
        "busybox" if c.features.iter().any(|f| f == "ntpd") => ("RO-NTP-001", "busybox-ntpd-era"),
        "gpsd" => ("RO-GPS-002", "gpsd-week-rollback"),
        "e2fsprogs" => ("RO-FS-004", "e2fsprogs-small-inodes"),
        _ => return Vec::new(),
    };
    let Some(kbev) = component_affected(kb, key, c) else {
        return Vec::new();
    };
    let mut f = finding(rule, vec![component_evidence(c), kbev]);
    // A version read from strings alone is no stronger than its reading.
    f.confidence = f.confidence.map(|r| r.min(c.confidence));
    vec![f]
}

/// Image-level findings: RO-KRN-003, RO-FS-001..003 (image input only) and RO-TZ-001.
pub fn system_findings(
    image: Option<&ImageInfo>,
    zoneinfo: Option<&Zoneinfo>,
    time32_objects: usize,
) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(image) = image {
        for k in &image.kernels {
            let Some(cfg) = &k.config else { continue };
            if cfg.compat_32bit_time == Some(false) && time32_objects > 0 {
                out.push(finding(
                    "RO-KRN-003",
                    vec![
                        Evidence::Kernel {
                            version: k.version.clone(),
                            source: k.path.clone(),
                        },
                        Evidence::Note {
                            text: format!(
                                "the embedded kernel configuration says `# CONFIG_COMPAT_32BIT_TIME is not set`; {time32_objects} objects of the analysed root are time32 or mixed"
                            ),
                        },
                    ],
                ));
            }
        }
        for fs in &image.filesystems {
            let rule = match fs.kind {
                FsKind::Ext2 | FsKind::Ext3 | FsKind::Ext4 if fs.inode_size == Some(128) => {
                    "RO-FS-001"
                }
                FsKind::Xfs if fs.bigtime == Some(false) => "RO-FS-002",
                FsKind::Squashfs | FsKind::Jffs2 | FsKind::Fat | FsKind::Exfat => "RO-FS-003",
                _ => continue,
            };
            out.push(finding(
                rule,
                vec![Evidence::FileSystem {
                    fs: fs.kind,
                    file: fs.file.clone(),
                    offset: fs.offset,
                    detail: format!("{} (from {})", fs.detail, fs.source),
                }],
            ));
        }
    }
    if let Some(z) = zoneinfo {
        let v1 = z.by_version.get("1").copied().unwrap_or(0);
        if z.files > 0 && v1 == z.files {
            let mut ev = vec![Evidence::Note {
                text: format!(
                    "all {} TZif files under {} are version 1",
                    z.files, z.directory.text
                ),
            }];
            ev.extend(z.version1_examples.iter().map(|p| Evidence::File {
                path: p.clone(),
                detail: "TZif version 1".into(),
            }));
            out.push(finding("RO-TZ-001", ev));
        }
    }
    out
}
