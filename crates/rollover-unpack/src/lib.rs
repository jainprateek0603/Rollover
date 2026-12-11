//! Firmware image unpacking (docs/ARCHITECTURE.md 13, docs/THREAT-MODEL.md T9).
//!
//! [`unpack`] runs [unblob](https://github.com/onekey-sec/unblob) inside the
//! [`rollover_sandbox`] sandbox with size, entry-count and time limits, reads unblob's
//! JSON report (chunks with handler names and offsets, extraction problems), finds root
//! file systems in the extraction directory and collects image-level facts: kernel
//! banners and embedded configurations outside the root file systems, and file-system
//! superblocks at the chunk offsets in the original files.
//!
//! Nothing here follows a symbolic link in the extracted tree, and every file is read
//! with a size cap.
#![forbid(unsafe_code)]

mod discover;
mod report;

pub use discover::{RootFound, discover_roots};
pub use report::{ParsedReport, parse_report};

use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rollover_image as img;
use rollover_model::{
    Extraction, ExtractionLimits, FileSystemFact, ImageInfo, KernelImage, PathText, RootCandidate,
};
use rollover_sandbox::{Bind, Job, Limits, Sandbox, SandboxError};
use sha2::{Digest, Sha256};

/// Name of the extraction directory inside the work directory.
pub const EXTRACT_DIR: &str = "extract";
/// Name the input image has inside the sandbox (unblob derives `image_extract` from it).
pub const IMAGE_NAME: &str = "image";
/// Largest unblob report read.
pub const MAX_REPORT: u64 = 256 << 20;
/// Largest file searched for a kernel banner.
pub const MAX_KERNEL_FILE: u64 = 128 << 20;
/// Most bytes searched for kernel banners in one run.
pub const MAX_KERNEL_SCAN: u64 = 2 << 30;

/// How to run unblob.
#[derive(Clone, Debug)]
pub struct UnpackConfig {
    /// unblob executable (a bare name is searched in `PATH`).
    pub unblob: OsString,
    /// Extra host directories bound read-only (for extractors outside `/usr`).
    pub extra_read_only: Vec<PathBuf>,
    pub limits: Limits,
    /// unblob `--depth`: how deep nested containers are extracted.
    pub depth: u32,
    /// unblob `--process-num`.
    pub processes: u32,
}

impl Default for UnpackConfig {
    fn default() -> Self {
        Self {
            unblob: "unblob".into(),
            extra_read_only: Vec::new(),
            limits: Limits::default(),
            depth: 10,
            processes: 1,
        }
    }
}

/// The result of [`unpack`].
#[derive(Clone, Debug)]
pub struct Unpacked {
    /// The extraction directory (`<work>/extract`).
    pub extract_dir: PathBuf,
    /// Image facts; every root has `analysed: false` until the caller picks one.
    pub image: ImageInfo,
}

#[derive(Debug)]
pub enum UnpackError {
    /// The sandbox cannot be used; unpacking is refused.
    Sandbox(SandboxError),
    /// unblob is missing or does not run.
    Tool(String),
    Input(String),
    Io(io::Error),
}

impl fmt::Display for UnpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnpackError::Sandbox(e) => write!(f, "{e}; refusing to unpack without it"),
            UnpackError::Tool(s) => write!(f, "unblob: {s}"),
            UnpackError::Input(s) => write!(f, "{s}"),
            UnpackError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for UnpackError {}

impl From<io::Error> for UnpackError {
    fn from(e: io::Error) -> Self {
        UnpackError::Io(e)
    }
}

impl From<SandboxError> for UnpackError {
    fn from(e: SandboxError) -> Self {
        UnpackError::Sandbox(e)
    }
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Host paths unblob needs besides the system directories: its installation (a Python
/// virtual environment is bound as a whole) and its interpreter when outside `/usr`.
fn tool_binds(exe: &Path) -> (Vec<PathBuf>, Option<PathBuf>) {
    let mut binds = Vec::new();
    let real = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let mut bin_dir = None;
    let outside_usr = |p: &Path| !p.starts_with("/usr");
    if outside_usr(&real) {
        let venv = real
            .ancestors()
            .skip(1)
            .take(3)
            .find(|d| d.join("pyvenv.cfg").is_file());
        binds.push(match venv {
            Some(v) => v.to_path_buf(),
            None => real.parent().unwrap_or(&real).to_path_buf(),
        });
    }
    if let Some(d) = exe.parent() {
        bin_dir = Some(d.to_path_buf());
        if outside_usr(d) && !binds.iter().any(|b| d.starts_with(b)) {
            binds.push(d.to_path_buf());
        }
    }
    // The interpreter named on the shebang line.
    if let Ok(mut f) = std::fs::File::open(&real) {
        let mut head = [0u8; 256];
        let n = f.read(&mut head).unwrap_or(0);
        if head[..n].starts_with(b"#!") {
            let line = head[2..n].split(|&b| b == b'\n').next().unwrap_or(&[]);
            let interp = line
                .split(|b| b.is_ascii_whitespace())
                .find(|w| !w.is_empty())
                .unwrap_or(&[]);
            let p = Path::new(std::ffi::OsStr::from_bytes(interp));
            if p.is_absolute() {
                let r = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
                for q in [p.to_path_buf(), r] {
                    if outside_usr(&q) && !binds.iter().any(|b| q.starts_with(b)) {
                        // <prefix>/bin/python3 -> bind <prefix>
                        let prefix = q.ancestors().nth(2).unwrap_or(&q).to_path_buf();
                        if prefix != Path::new("/") {
                            binds.push(prefix);
                        }
                    }
                }
            }
        }
    }
    (binds, bin_dir)
}

/// Maps a path as unblob saw it inside the sandbox to the report form: `image` for the
/// input, else relative to the extraction directory.
pub fn report_path(inside: &str) -> PathText {
    let input = format!("/in/{IMAGE_NAME}");
    let ext = format!("/out/{EXTRACT_DIR}/");
    if inside == input {
        PathText::from_bytes(IMAGE_NAME.as_bytes())
    } else if let Some(rest) = inside.strip_prefix(&ext) {
        PathText::from_bytes(rest.as_bytes())
    } else {
        PathText::from_bytes(inside.as_bytes())
    }
}

fn host_path(image: &Path, extract: &Path, rel: &PathText) -> Option<PathBuf> {
    if rel.base64.is_some() {
        return None; // not reproducible from lossy text
    }
    if rel.text == IMAGE_NAME {
        return Some(image.to_path_buf());
    }
    let p = Path::new(&rel.text);
    if p.is_absolute()
        || p.components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return None;
    }
    // A directory on the way may be a symbolic link that unblob did not rewrite (a crafted
    // archive): never read through one. Nothing writes the extraction directory any more.
    let mut cur = extract.to_path_buf();
    let mut comps = p.components().peekable();
    while let Some(c) = comps.next() {
        cur.push(c);
        if comps.peek().is_some() && !std::fs::symlink_metadata(&cur).is_ok_and(|m| m.is_dir()) {
            return None;
        }
    }
    Some(cur)
}

/// Reads a log written by the sandbox (at most 1 MiB): only a regular file, never through
/// a symbolic link an escaped extractor could have put in its place.
fn read_log(path: &Path) -> String {
    if !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        return String::new();
    }
    let mut buf = Vec::new();
    if let Ok(f) = std::fs::File::open(path) {
        let _ = f.take(1 << 20).read_to_end(&mut buf);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Reads `len` bytes at `offset` of a regular file (no symlink is followed).
fn read_at(path: &Path, offset: u64, len: usize) -> Option<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || offset >= meta.len() {
        return None;
    }
    let mut f = std::fs::File::open(path).ok()?;
    f.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = Vec::with_capacity(len);
    f.take(len as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn tail(text: &str, lines: usize, max: usize) -> String {
    let v: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let t = v[v.len().saturating_sub(lines)..].join(" | ");
    let t: String = t
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if t.chars().count() > max {
        t.chars().take(max).collect::<String>() + "..."
    } else {
        t
    }
}

/// Unpacks `image` into `<work>/extract` with unblob in the sandbox. `work` must be an
/// existing, empty directory. Errors mean nothing usable was produced (sandbox missing,
/// unblob missing, unreadable input); a failed or limited extraction is reported in
/// [`ImageInfo::extraction`] instead.
pub fn unpack(
    image: &Path,
    work: &Path,
    sandbox: &Sandbox,
    cfg: &UnpackConfig,
) -> Result<Unpacked, UnpackError> {
    let meta = std::fs::metadata(image)?;
    if !meta.is_file() {
        return Err(UnpackError::Input(format!(
            "{} is not a regular file",
            image.display()
        )));
    }
    if std::fs::read_dir(work)?.next().is_some() {
        return Err(UnpackError::Input(format!(
            "work directory {} is not empty",
            work.display()
        )));
    }
    let exe = rollover_sandbox::find_executable(&cfg.unblob).ok_or_else(|| {
        UnpackError::Tool(format!(
            "{} not found; install unblob (https://unblob.org) or name it with [unpack] unblob",
            cfg.unblob.to_string_lossy()
        ))
    })?;
    let (mut binds, bin_dir) = tool_binds(&exe);
    binds.extend(cfg.extra_read_only.iter().cloned());
    let mut read_only: Vec<Bind> = binds
        .iter()
        .map(|b| Bind {
            host: b.clone(),
            inside: b.clone(),
        })
        .collect();
    read_only.push(Bind {
        host: std::fs::canonicalize(image)?,
        inside: Path::new("/in").join(IMAGE_NAME),
    });
    let job = |args: Vec<OsString>, log: &str| Job {
        program: exe.clone().into_os_string(),
        args,
        read_only: read_only.clone(),
        output: Bind {
            host: work.to_path_buf(),
            inside: "/out".into(),
        },
        path_prepend: bin_dir.iter().cloned().collect(),
        env: Vec::new(),
        log: work.join(log),
        stderr: None,
        // The deny-list of the execution sandbox (x86-64 and AArch64 hosts): extractors
        // need none of the calls it blocks.
        seccomp: rollover_sandbox::seccomp::filter().is_some(),
        drop_root: false,
        chdir: None,
    };

    // Version (also checks that unblob starts inside the sandbox).
    let quick = Limits {
        wall_time: std::time::Duration::from_secs(120),
        ..cfg.limits.clone()
    };
    let v = sandbox.run(&job(vec!["--version".into()], "unblob-version.log"), &quick)?;
    let vlog = read_log(&work.join("unblob-version.log"));
    if !v.success() {
        return Err(UnpackError::Tool(format!(
            "does not start in the sandbox: {}",
            tail(&vlog, 3, 300)
        )));
    }
    let version = vlog
        .split_whitespace()
        .find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .unwrap_or("unknown")
        .to_string();
    let _ = std::fs::remove_file(work.join("unblob-version.log"));

    let args: Vec<OsString> = vec![
        "--extract-dir".into(),
        format!("/out/{EXTRACT_DIR}").into(),
        "--depth".into(),
        cfg.depth.to_string().into(),
        "--process-num".into(),
        cfg.processes.max(1).to_string().into(),
        "--report".into(),
        "/out/unblob-report.json".into(),
        "--log".into(),
        "/out/unblob.log".into(),
        format!("/in/{IMAGE_NAME}").into(),
    ];
    let run = sandbox.run(&job(args, "unblob-output.log"), &cfg.limits)?;
    let extract_dir = work.join(EXTRACT_DIR);
    let (status, detail) = match (&run.limit, run.status) {
        (Some(l), _) => ("limit", l.to_string()),
        (None, Some(s)) if s.success() => ("complete", "unblob exited with status 0".to_string()),
        (None, s) => {
            let out = read_log(&work.join("unblob-output.log"));
            (
                "failed",
                format!(
                    "unblob exited with {}: {}",
                    s.map_or("no status".into(), |s| s.to_string()),
                    tail(&out, 3, 300)
                ),
            )
        }
    };

    let parsed = report::read_report(&work.join("unblob-report.json"));
    let mut problems = parsed.problems;
    let (status, detail) = if status == "complete" && !problems.is_empty() {
        (
            "partial",
            format!(
                "unblob exited with status 0 and reported {} problems",
                problems.len()
            ),
        )
    } else {
        (status, detail)
    };
    if let Some(e) = parsed.error {
        problems.push(rollover_model::ExtractionProblem {
            kind: "rollover".into(),
            file: PathText::from_bytes(b"unblob-report.json"),
            detail: e,
        });
    }

    if extract_dir.is_dir() {
        make_readable(&extract_dir);
    }
    let roots = if extract_dir.is_dir() {
        discover_roots(&extract_dir)
    } else {
        Vec::new()
    };
    let root_paths: Vec<PathBuf> = roots.iter().map(|r| extract_dir.join(&r.path)).collect();
    let kernels = find_kernels(image, &extract_dir, &root_paths);
    let filesystems = find_filesystems(image, &extract_dir, &parsed.chunks, &parsed.unknown);

    let image_info = ImageInfo {
        size: meta.len(),
        sha256: sha256_file(image)?,
        extractor: format!("unblob {version}"),
        extraction: Extraction {
            status: status.into(),
            detail,
            limits: ExtractionLimits {
                wall_time_s: cfg.limits.wall_time.as_secs(),
                output_bytes: cfg.limits.output_bytes,
                output_entries: cfg.limits.output_entries,
                file_size: cfg.limits.file_size,
            },
            output_bytes: run.output_bytes,
            output_entries: run.output_entries,
        },
        unknown_chunks: parsed.unknown.len() as u64,
        unknown_bytes: parsed.unknown.iter().map(|c| c.end - c.start).sum(),
        chunks: parsed.chunks,
        problems,
        roots: roots
            .iter()
            .map(|r| RootCandidate {
                path: PathText::from_bytes(r.path.as_os_str().as_bytes()),
                analysed: false,
                reason: r.reason.clone(),
                entries: r.entries,
            })
            .collect(),
        detached: Vec::new(),
        kernels,
        filesystems,
    };
    Ok(Unpacked {
        extract_dir,
        image: image_info,
    })
}

/// Gives the owner read and search permission on every directory and read permission on
/// every regular file below `dir` (extractors keep the modes stored in the image, which
/// can lock the analysis out). Symbolic links are not followed.
pub fn make_readable(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(m) = std::fs::symlink_metadata(&d) {
            let mode = m.permissions().mode();
            if mode & 0o700 != 0o700 {
                let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode | 0o700));
            }
        }
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                if let Ok(m) = e.metadata() {
                    let mode = m.permissions().mode();
                    if mode & 0o400 == 0 {
                        let _ = std::fs::set_permissions(
                            e.path(),
                            std::fs::Permissions::from_mode(mode | 0o400),
                        );
                    }
                }
            }
        }
    }
}

/// Removes a work directory tree, first making its directories writable by the owner.
pub fn remove_tree(dir: &Path) {
    make_readable(dir);
    let _ = std::fs::remove_dir_all(dir);
}

/// Moves the directories unblob created inside a root file system for files with further
/// chunks (`<name>_extract` next to the regular file `<name>`, for example an ELF file with
/// appended data) to `aside`, keeping their relative paths, so the analysis sees the root
/// as it is on the device. Returns the relative paths moved, sorted.
pub fn detach_nested(root: &Path, aside: &Path) -> io::Result<Vec<PathBuf>> {
    let mut moved = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            if !e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let name = e.file_name();
            let bytes = name.as_bytes();
            let artefact = bytes
                .strip_suffix(b"_extract")
                .filter(|stem| !stem.is_empty())
                .is_some_and(|stem| {
                    std::fs::symlink_metadata(d.join(std::ffi::OsStr::from_bytes(stem)))
                        .is_ok_and(|m| m.is_file())
                });
            if !artefact {
                stack.push(e.path());
                continue;
            }
            let rel = e
                .path()
                .strip_prefix(root)
                .unwrap_or(&e.path())
                .to_path_buf();
            let dest = aside.join(&rel);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::rename(e.path(), &dest)?;
            moved.push(rel);
        }
    }
    moved.sort();
    Ok(moved)
}

/// Regular files below `dir` (no symlinks followed), skipping the given subtrees.
fn files_outside(dir: &Path, skip: &[PathBuf], limit: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                if !skip.iter().any(|s| s == &p) {
                    stack.push(p);
                }
            } else if ft.is_file() {
                out.push(p);
                if out.len() >= limit {
                    return out;
                }
            }
        }
    }
    out.sort();
    out
}

fn rel_text(base: &Path, p: &Path) -> PathText {
    PathText::from_bytes(p.strip_prefix(base).unwrap_or(p).as_os_str().as_bytes())
}

/// Kernel banners in the input image and in extracted files outside the root file
/// systems; one entry per distinct banner (the first file in path order wins).
pub fn find_kernels(image: &Path, extract: &Path, roots: &[PathBuf]) -> Vec<KernelImage> {
    let mut candidates: Vec<(PathText, PathBuf)> = vec![(
        PathText::from_bytes(IMAGE_NAME.as_bytes()),
        image.to_path_buf(),
    )];
    if extract.is_dir() {
        for p in files_outside(extract, roots, 100_000) {
            candidates.push((rel_text(extract, &p), p));
        }
    }
    let mut budget = MAX_KERNEL_SCAN;
    let mut out: Vec<KernelImage> = Vec::new();
    for (rel, p) in candidates {
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_KERNEL_FILE || meta.len() > budget {
            continue;
        }
        budget -= meta.len();
        let Ok(data) = std::fs::read(&p) else {
            continue;
        };
        let Some(b) = img::kernel_banner(&data) else {
            continue;
        };
        if out.iter().any(|k| k.banner == b.text) {
            continue;
        }
        let config = img::ikconfig(&data).map(|t| img::kernel_config(&t));
        let (class, class_from) = img::kernel_class(config.as_ref(), b.compiler.as_deref());
        out.push(KernelImage {
            path: rel,
            offset: b.offset,
            version: b.version,
            banner: b.text,
            class,
            class_from,
            config,
        });
    }
    out
}

/// File systems at chunk starts: parsed superblocks where Rollover knows the format
/// (ext2/3/4, XFS, SquashFS), else the kind the handler name implies; unknown stretches
/// and the start of the image are probed for superblocks too (unblob has no XFS
/// handler).
pub fn find_filesystems(
    image: &Path,
    extract: &Path,
    chunks: &[rollover_model::Chunk],
    unknown: &[rollover_model::Chunk],
) -> Vec<FileSystemFact> {
    let mut out: Vec<FileSystemFact> = Vec::new();
    let mut probe = |file: &PathText, offset: u64, handler: Option<&str>| {
        if out.iter().any(|f| &f.file == file && f.offset == offset) {
            return;
        }
        let parsed = host_path(image, extract, file)
            .and_then(|p| read_at(&p, offset, img::SUPERBLOCK_BYTES))
            .and_then(|h| img::superblock(&h));
        if let Some(sb) = parsed {
            out.push(FileSystemFact {
                kind: sb.kind,
                file: file.clone(),
                offset,
                source: "superblock".into(),
                inode_size: sb.inode_size,
                bigtime: sb.bigtime,
                max_year: sb.max_year,
                detail: sb.detail,
            });
        } else if let Some((kind, year)) = handler.and_then(img::handler_filesystem) {
            out.push(FileSystemFact {
                kind,
                file: file.clone(),
                offset,
                source: format!("unblob handler {}", handler.unwrap_or_default()),
                inode_size: None,
                bigtime: None,
                max_year: Some(year),
                detail: format!("{}: limited to {year}", kind.name()),
            });
        }
    };
    probe(&PathText::from_bytes(IMAGE_NAME.as_bytes()), 0, None);
    for c in chunks {
        probe(&c.file, c.start, Some(&c.handler));
    }
    for c in unknown {
        probe(&c.file, c.start, None);
    }
    out.sort_by(|a, b| (&a.file.text, a.offset).cmp(&(&b.file.text, b.offset)));
    out
}

#[cfg(test)]
mod tests;
