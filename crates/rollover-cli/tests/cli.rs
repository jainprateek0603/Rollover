//! End-to-end tests of the `rollover` binary on synthetic root file systems: JSON against
//! the committed schema, byte-identical `--reproducible` output, HTML with hostile file
//! names, configuration files and exit codes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use rollover_elf::synth::{SynthElf, SynthImport};
use serde_json::Value;

struct Tree(PathBuf);

impl Tree {
    fn new(tag: &str) -> Tree {
        let d = std::env::temp_dir().join(format!("rollover-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Tree(d)
    }
    fn put(&self, rel: &[u8], data: &[u8]) -> &Self {
        use std::os::unix::ffi::OsStrExt;
        let p = self.0.join(std::ffi::OsStr::from_bytes(rel));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
        self
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn g(name: &str, ver: &str) -> SynthImport {
    (
        name.as_bytes().to_vec(),
        Some((ver.as_bytes().to_vec(), b"libc.so.6".to_vec())),
    )
}

/// A glibc root file system with a time32/time64 library pair, many programs (so the
/// parallel stages have work to interleave) and hostile file names.
fn sample(tag: &str) -> Tree {
    let t = Tree::new(tag);
    let libc = SynthElf {
        interp: None,
        needed: vec![],
        flags_1: 0,
        soname: Some(b"libc.so.6".to_vec()),
        exports: vec![
            (b"time".to_vec(), Some(b"GLIBC_2.4".to_vec())),
            (b"__time64".to_vec(), Some(b"GLIBC_2.34".to_vec())),
            (b"__libc_start_main".to_vec(), Some(b"GLIBC_2.39".to_vec())),
        ],
        ..SynthElf::default()
    };
    let lib = SynthElf {
        interp: None,
        flags_1: 0,
        soname: Some(b"libmix.so".to_vec()),
        imports: vec![g("time", "GLIBC_2.4")],
        exports: vec![(b"mix_now".to_vec(), None)],
        ..SynthElf::default()
    };
    t.put(b"lib/libc.so.6", &libc.build())
        .put(b"usr/lib/libmix.so", &lib.build())
        .put(b"etc/os-release", b"ID=debian\nVERSION_ID=\"12\"\n");
    for i in 0..60 {
        let p = SynthElf {
            needed: vec![b"libmix.so".to_vec(), b"libc.so.6".to_vec()],
            imports: vec![
                if i % 2 == 0 {
                    g("__time64", "GLIBC_2.34")
                } else {
                    g("time", "GLIBC_2.4")
                },
                (b"mix_now".to_vec(), None),
            ],
            trailer: vec![i as u8],
            ..SynthElf::default()
        };
        t.put(format!("usr/bin/p{i:02}").as_bytes(), &p.build());
    }
    let hostile = SynthElf {
        imports: vec![g("time", "GLIBC_2.4")],
        trailer: b"hostile".to_vec(),
        ..SynthElf::default()
    };
    t.put(
        b"bin/<script>alert(1)</script>\"'&\x1b[31m\xff",
        &hostile.build(),
    );
    t
}

fn rollover(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rollover"))
        .args(args)
        .output()
        .expect("rollover runs")
}

fn scan_json(root: &Path, extra: &[&str]) -> (Vec<u8>, i32) {
    let mut args = vec!["scan", root.to_str().unwrap(), "--format", "json"];
    args.extend_from_slice(extra);
    let out = rollover(&args);
    assert!(
        out.status.code().is_some_and(|c| c <= 1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    (out.stdout, out.status.code().unwrap())
}

// --- A small JSON Schema validator for the subset schemars emits ----------------------

fn resolve<'a>(root: &'a Value, schema: &'a Value) -> &'a Value {
    match schema.get("$ref").and_then(Value::as_str) {
        Some(r) => {
            let name = r.strip_prefix("#/$defs/").expect("local $ref");
            resolve(root, &root["$defs"][name])
        }
        None => schema,
    }
}

fn type_ok(t: &str, v: &Value) -> bool {
    match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "integer" => v.is_u64() || v.is_i64(),
        "number" => v.is_number(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        other => panic!("unsupported type {other}"),
    }
}

fn validate(root: &Value, schema: &Value, v: &Value, at: &str) -> Result<(), String> {
    let s = resolve(root, schema);
    if let Some(t) = s.get("type") {
        let ok = match t {
            Value::String(t) => type_ok(t, v),
            Value::Array(ts) => ts.iter().any(|t| type_ok(t.as_str().unwrap(), v)),
            _ => panic!("bad type"),
        };
        if !ok {
            return Err(format!("{at}: {v} is not of type {t}"));
        }
    }
    if let Some(c) = s.get("const") {
        if c != v {
            return Err(format!("{at}: {v} != const {c}"));
        }
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array) {
        if !e.contains(v) {
            return Err(format!("{at}: {v} not in enum"));
        }
    }
    if let Some(min) = s.get("minimum").and_then(Value::as_f64) {
        if v.as_f64().is_some_and(|x| x < min) {
            return Err(format!("{at}: below minimum"));
        }
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(alts) = s.get(key).and_then(Value::as_array) {
            let n = alts
                .iter()
                .filter(|a| validate(root, a, v, at).is_ok())
                .count();
            if n == 0 || (key == "oneOf" && n != 1) {
                return Err(format!("{at}: {n} alternatives of {key} match {v}"));
            }
        }
    }
    if let (Some(props), Some(obj)) = (
        s.get("properties").and_then(Value::as_object),
        v.as_object(),
    ) {
        for r in s
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let r = r.as_str().unwrap();
            if !obj.contains_key(r) {
                return Err(format!("{at}: missing required {r}"));
            }
        }
        for (k, val) in obj {
            match props.get(k) {
                Some(ps) => validate(root, ps, val, &format!("{at}.{k}"))?,
                None => return Err(format!("{at}: property {k} not in the schema")),
            }
        }
    }
    if let (Some(add), Some(obj)) = (s.get("additionalProperties"), v.as_object()) {
        if s.get("properties").is_none() && add.is_object() {
            for (k, val) in obj {
                validate(root, add, val, &format!("{at}.{k}"))?;
            }
        }
    }
    if let (Some(items), Some(arr)) = (s.get("items"), v.as_array()) {
        for (i, val) in arr.iter().enumerate() {
            validate(root, items, val, &format!("{at}[{i}]"))?;
        }
    }
    Ok(())
}

fn committed_schema() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schema/report.schema.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

// --- Tests --------------------------------------------------------------------------

#[test]
fn json_report_matches_the_committed_schema() {
    let t = sample("schema");
    let (out, code) = scan_json(&t.0, &["--reproducible"]);
    assert_eq!(code, 1, "time32 wall-clock programs give exit status 1");
    let report: Value = serde_json::from_slice(&out).unwrap();
    let schema = committed_schema();
    validate(&schema, &schema, &report, "$").unwrap();
    // The validator rejects what it should.
    let mut broken = report.clone();
    broken["summary"]["objects"] = Value::String("many".into());
    assert!(validate(&schema, &schema, &broken, "$").is_err());
    let mut broken = report;
    broken["objects"][0]["time_abi"] = Value::String("time48".into());
    assert!(validate(&schema, &schema, &broken, "$").is_err());
    // `rollover schema` prints the committed schema.
    let printed: Value = serde_json::from_slice(&rollover(&["schema"]).stdout).unwrap();
    assert_eq!(printed, schema);
}

#[test]
fn isolated_heuristics_give_the_same_report() {
    let t = sample("isolate");
    // A static binary (whole heuristic stage) and a truncated ELF file.
    let stat = SynthElf {
        interp: None,
        needed: vec![],
        trailer: b"GLIBC_TUNABLES\0".to_vec(),
        ..SynthElf::default()
    }
    .build();
    t.put(b"sbin/static", &stat)
        .put(b"sbin/truncated", &stat[..stat.len().min(80)]);
    // In-process heuristics against the default (worker processes).
    let (a, _) = scan_json(&t.0, &["--reproducible", "--no-isolate"]);
    let out = rollover(&[
        "scan",
        t.0.to_str().unwrap(),
        "--format",
        "json",
        "--reproducible",
    ]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.code().is_some_and(|c| c <= 1), "{err}");
    assert_eq!(
        String::from_utf8_lossy(&a),
        String::from_utf8_lossy(&out.stdout),
        "heuristic workers change the report"
    );
    // --isolate requires the sandbox: the same report, or exit status 3 without it.
    let strict = rollover(&[
        "scan",
        t.0.to_str().unwrap(),
        "--format",
        "json",
        "--reproducible",
        "--isolate",
    ]);
    if std::env::var_os("ROLLOVER_REQUIRE_SANDBOX").is_some() {
        assert!(!err.contains("without the sandbox"), "{err}");
        assert_eq!(strict.status.code(), out.status.code());
        assert_eq!(strict.stdout, out.stdout);
    } else {
        assert!(strict.status.code() == out.status.code() || strict.status.code() == Some(3));
    }
    // Conflicting options.
    for bad in [
        ["--isolate", "--no-heuristics"],
        ["--isolate", "--no-isolate"],
        ["--no-isolate", "--no-heuristics"],
    ] {
        let o = rollover(&["scan", t.0.to_str().unwrap(), bad[0], bad[1]]);
        assert_eq!(o.status.code(), Some(2), "{bad:?}");
    }
}

#[test]
fn reproducible_json_is_byte_identical() {
    let t = sample("repro");
    let (a, _) = scan_json(&t.0, &["--reproducible"]);
    let (b, _) = scan_json(&t.0, &["--reproducible", "--jobs", "1"]);
    let (c, _) = scan_json(&t.0, &["--reproducible", "--jobs", "8"]);
    assert!(
        a == b && b == c,
        "--reproducible output differs between runs"
    );
    assert!(!String::from_utf8_lossy(&a).contains("\"run\""));
    // Without the flag the run section (start time, duration) is present.
    let (d, _) = scan_json(&t.0, &[]);
    assert!(String::from_utf8_lossy(&d).contains("\"run\""));
}

#[test]
fn mixed_abi_edges_and_html_with_hostile_names() {
    let t = sample("html");
    let out_dir = t.0.with_extension("out");
    let _ = std::fs::remove_dir_all(&out_dir);
    let o = rollover(&[
        "scan",
        t.0.to_str().unwrap(),
        "--format",
        "json",
        "--format",
        "html",
        "--reproducible",
        "-o",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    let report: Value =
        serde_json::from_slice(&std::fs::read(out_dir.join("report.json")).unwrap()).unwrap();
    let objects = report["objects"].as_array().unwrap();
    let mixed = objects
        .iter()
        .filter(|o| {
            o["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule"] == "RO-LIB-002")
        })
        .count();
    // The library is time32; the 30 time64 programs that bind mix_now from it are flagged.
    assert_eq!(mixed, 30);
    let html = std::fs::read_to_string(out_dir.join("report.html")).unwrap();
    std::fs::remove_dir_all(&out_dir).unwrap();
    assert!(!html.contains("<script>"));
    assert!(
        html.contains("bin/&#60;script&#62;alert(1)&#60;/script&#62;&#34;&#39;&#38;?[31m\u{fffd}")
    );
    assert!(html.contains("default-src 'none'"));
}

#[test]
fn configuration_file_suppresses_and_sets_options() {
    let t = sample("config");
    let cfg = t.0.with_extension("toml");
    std::fs::write(
        &cfg,
        "[report]\nfail_on = \"never\"\nreproducible = true\nformats = [\"json\"]\n\n\
         [[suppress]]\nrule = \"RO-ABI-001\"\nreason = \"accepted for this test\"\n",
    )
    .unwrap();
    let o = rollover(&[
        "scan",
        t.0.to_str().unwrap(),
        "--config",
        cfg.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(0), "fail_on = never");
    let report: Value = serde_json::from_slice(&o.stdout).expect("formats = [json]");
    assert!(report.get("run").is_none(), "reproducible = true");
    assert!(report["summary"]["suppressed"].as_u64().unwrap() > 0);
    assert_eq!(report["suppressions"][0]["rule"], "RO-ABI-001");
    // The command line wins over the file.
    let o = rollover(&[
        "scan",
        t.0.to_str().unwrap(),
        "--config",
        cfg.to_str().unwrap(),
        "--fail-on",
        "medium",
    ]);
    assert_eq!(
        o.status.code(),
        Some(1),
        "RO-LIB-002 is medium and unsuppressed"
    );

    std::fs::write(&cfg, "[[suppress]]\nrule = \"RO-ABI-001\"\n").unwrap();
    let o = rollover(&[
        "scan",
        t.0.to_str().unwrap(),
        "--config",
        cfg.to_str().unwrap(),
    ]);
    assert_eq!(
        o.status.code(),
        Some(2),
        "a suppression without a reason is rejected"
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("reason"));
    std::fs::remove_file(&cfg).unwrap();
}

#[test]
fn rules_explain_and_usage_errors() {
    let o = rollover(&["rules"]);
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("RO-LIB-002\tmedium\tMixed-ABI library edge")
    );
    let o = rollover(&["explain", "RO-LIB-003"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o.stdout).ends_with(
        "\nMore: https://github.com/jainprateek0603/Rollover/blob/main/docs/rule-reference.md#ro-lib-003\n"
    ));
    assert_eq!(rollover(&["explain", "RO-NOPE"]).status.code(), Some(2));
    let o = rollover(&["scan", "/nonexistent-rollover-input"]);
    assert_eq!(o.status.code(), Some(3));
}

#[test]
fn rootfs_selects_a_directory_inside_the_input() {
    let outer = Tree::new("rootfs-outer");
    let inner = sample("rootfs-inner");
    // Copy the sample tree under outer/fw/root.
    let dest = outer.0.join("fw/root");
    std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
    assert!(
        Command::new("cp")
            .arg("-a")
            .arg(&inner.0)
            .arg(&dest)
            .status()
            .unwrap()
            .success()
    );
    let (out, _) = scan_json(&outer.0, &["--rootfs", "fw/root", "--fail-on", "never"]);
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["input"]["rootfs"]["text"], "fw/root");
    assert_eq!(v["summary"]["objects"].as_u64(), Some(63));
    validate(&committed_schema(), &committed_schema(), &v, "$").unwrap();
    for bad in ["../x", "/etc", "fw/missing"] {
        let o = rollover(&["scan", outer.0.to_str().unwrap(), "--rootfs", bad]);
        assert_eq!(o.status.code(), Some(2), "{bad}");
    }
    // A symbolic link is not followed.
    std::os::unix::fs::symlink("/usr", outer.0.join("fw/link")).unwrap();
    let o = rollover(&["scan", outer.0.to_str().unwrap(), "--rootfs", "fw/link"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("symbolic links are not followed"));
}

#[test]
fn sarif_output_has_rules_and_located_results() {
    let t = sample("sarif");
    let o = rollover(&[
        "scan",
        t.0.to_str().unwrap(),
        "--format",
        "sarif",
        "--fail-on",
        "never",
    ]);
    assert_eq!(o.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["version"], "2.1.0");
    let run = &v["runs"][0];
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["id"] == "RO-LIB-002"));
    let results = run["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for r in results {
        let idx = r["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[idx]["id"], r["ruleId"]);
        assert!(["error", "warning", "note"].contains(&r["level"].as_str().unwrap()));
        let uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert!(
            !uri.starts_with('/') && !uri.contains(' ') && !uri.contains('<'),
            "{uri}"
        );
        assert!(!r["message"]["text"].as_str().unwrap().contains('\u{1b}'));
    }
    assert!(results.iter().any(|r| {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .starts_with("bin/%3Cscript%3E")
    }));
}

#[test]
fn diff_of_two_reports() {
    let a = sample("diff-a");
    let b = sample("diff-b");
    // In b, the time32 library becomes time64.
    let lib = SynthElf {
        interp: None,
        flags_1: 0,
        soname: Some(b"libmix.so".to_vec()),
        imports: vec![g("__time64", "GLIBC_2.34")],
        exports: vec![(b"mix_now".to_vec(), None)],
        ..SynthElf::default()
    };
    b.put(b"usr/lib/libmix.so", &lib.build());
    let dir = Tree::new("diff-out");
    let (ja, _) = scan_json(&a.0, &["--reproducible"]);
    let (jb, _) = scan_json(&b.0, &["--reproducible"]);
    std::fs::write(dir.0.join("a.json"), &ja).unwrap();
    std::fs::write(dir.0.join("b.json"), &jb).unwrap();
    let pa = dir.0.join("a.json");
    let pb = dir.0.join("b.json");
    let o = rollover(&[
        "diff",
        pa.to_str().unwrap(),
        pb.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let d: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(d["schema"], "rollover.diff/1");
    assert_eq!(d["time_abi_changed"], 1);
    assert_eq!(d["time_abi_changes"][0]["path"], "usr/lib/libmix.so");
    assert_eq!(d["time_abi_changes"][0]["old"], "time32");
    assert_eq!(d["time_abi_changes"][0]["new"], "time64");
    assert_eq!(
        d["time_abi"]["time64"]["new"].as_u64().unwrap(),
        d["time_abi"]["time64"]["old"].as_u64().unwrap() + 1
    );
    let text = rollover(&["diff", pa.to_str().unwrap(), pb.to_str().unwrap()]);
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(
        text.contains("usr/lib/libmix.so: time32 -> time64"),
        "{text}"
    );
    // Not a report.
    std::fs::write(dir.0.join("x.json"), "{}").unwrap();
    let o = rollover(&[
        "diff",
        pa.to_str().unwrap(),
        dir.0.join("x.json").to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn images_are_refused_without_a_sandbox() {
    let t = Tree::new("nosandbox");
    t.put(b"fw.bin", b"not an ELF file, so a firmware image")
        .put(b"cfg.toml", b"[unpack]\nbwrap = \"/nonexistent/bwrap\"\n");
    let fw = t.0.join("fw.bin");
    let cfg = t.0.join("cfg.toml");
    let o = rollover(&[
        "scan",
        fw.to_str().unwrap(),
        "--config",
        cfg.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(3));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("sandbox unavailable") && err.contains("refusing"),
        "{err}"
    );
    let out = t.0.join("out");
    let o = rollover(&[
        "unpack",
        fw.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "--config",
        cfg.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(3));
    // The configuration is validated.
    t.put(b"bad.toml", b"[unpack]\nwall_time = 0\n");
    let bad = t.0.join("bad.toml");
    let o = rollover(&[
        "scan",
        fw.to_str().unwrap(),
        "--config",
        bad.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(2));
}

/// Whole pipeline on a SquashFS image of the sample tree (needs bubblewrap, unblob and
/// mksquashfs; skipped without them unless ROLLOVER_REQUIRE_UNBLOB is set).
#[test]
fn image_scan_end_to_end() {
    let have = |t: &str| {
        Command::new("sh")
            .args(["-c", &format!("command -v {t}")])
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !(have("bwrap") && have("unblob") && have("mksquashfs")) {
        assert!(
            std::env::var_os("ROLLOVER_REQUIRE_UNBLOB").is_none(),
            "tools missing"
        );
        eprintln!("skipped: bwrap, unblob or mksquashfs missing");
        return;
    }
    let t = sample("image");
    // A root needs a loader or BusyBox to be discovered.
    t.put(b"lib/ld-linux-armhf.so.3", b"loader")
        .put(b"etc/hostname", b"x");
    let dir = Tree::new("image-out");
    let img = dir.0.join("fw.sqsh");
    assert!(
        Command::new("mksquashfs")
            .arg(&t.0)
            .arg(&img)
            .args(["-quiet", "-noappend", "-no-progress"])
            .status()
            .unwrap()
            .success()
    );
    let work = dir.0.join("work");
    let o = rollover(&[
        "scan",
        img.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "never",
        "--work-dir",
        work.to_str().unwrap(),
    ]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    validate(&committed_schema(), &committed_schema(), &v, "$").unwrap();
    assert_eq!(v["input"]["kind"], "image");
    let im = &v["image"];
    assert_eq!(im["roots"].as_array().unwrap().len(), 1);
    assert_eq!(im["roots"][0]["analysed"], true);
    assert_eq!(v["input"]["rootfs"]["text"], im["roots"][0]["path"]["text"]);
    assert_eq!(v["summary"]["objects"].as_u64(), Some(63));
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "RO-FS-003")
    );
    assert!(
        work.join("extract").is_dir(),
        "--work-dir keeps the extraction"
    );
}

#[test]
fn confirm_refuses_without_a_sandbox_and_checks_usage() {
    let t = Tree::new("confirmnosandbox");
    t.put(b"root/bin/x", b"x")
        .put(b"cfg.toml", b"[unpack]\nbwrap = \"/nonexistent/bwrap\"\n");
    let root = t.0.join("root");
    let cfg = t.0.join("cfg.toml");
    let o = rollover(&[
        "confirm",
        root.to_str().unwrap(),
        "--probe",
        "epoch",
        "--config",
        cfg.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(3));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("sandbox unavailable") && err.contains("refusing to execute"),
        "{err}"
    );
    // Usage errors.
    let o = rollover(&["confirm", root.to_str().unwrap(), "--probe", "nope"]);
    assert_eq!(o.status.code(), Some(2));
    let o = rollover(&[
        "confirm",
        root.to_str().unwrap(),
        "--probe",
        "clock",
        "--at",
        "tomorrow",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let o = rollover(&[
        "scan",
        root.to_str().unwrap(),
        "--evidence",
        "/nonexistent.json",
    ]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn evidence_from_confirm_becomes_a_dynamic_finding() {
    let root = sample("evidence");
    let ev = root.0.join("evidence.json");
    std::fs::write(
        &ev,
        r#"{"schema":"rollover.confirm/1","tool_version":"0.4.0","rootfs":{"text":"r"},
            "qemu_version":null,"probes":[{"probe":"epoch","rule":"RO-DYN-001",
            "program":{"text":"/bin/busybox"},"argv0":"date","qemu":"qemu-arm",
            "outcome":"fail","expected":"2038","observed":"exit 1: date: invalid date",
            "detail":"d","runs":[]}]}"#,
    )
    .unwrap();
    let (json, _) = scan_json(&root.0, &["--evidence", ev.to_str().unwrap()]);
    let v: Value = serde_json::from_slice(&json).unwrap();
    let rules: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"RO-DYN-001"), "{rules:?}");
    assert_eq!(v["dynamic"].as_array().unwrap().len(), 1);
    // The report with dynamic evidence still matches the committed schema.
    let schema = committed_schema();
    validate(&schema, &schema, &v, "$").unwrap();
}

#[test]
fn the_manual_page_names_every_option() {
    let page = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/rollover.1"
    ))
    .unwrap()
    .replace("\\-", "-");
    let version = format!("\"rollover {}\"", env!("CARGO_PKG_VERSION"));
    assert!(
        page.contains(&version),
        "the .TH line of docs/rollover.1 names {version}"
    );
    for cmd in [
        "scan",
        "unpack",
        "diff",
        "confirm",
        "rules",
        "explain",
        "schema",
        "completions",
        "kb",
    ] {
        let help = String::from_utf8(rollover(&[cmd, "--help"]).stdout).unwrap();
        assert!(page.contains(&format!("rollover {cmd}")), "{cmd}");
        for word in help.split(|c: char| c.is_whitespace() || c == ',' || c == '[' || c == ']') {
            let opt = word.split('=').next().unwrap();
            if opt.starts_with("--") && opt.len() > 2 && opt != "--help" {
                assert!(page.contains(opt), "docs/rollover.1 lacks {cmd} {opt}");
            }
        }
    }
}

#[test]
fn shell_completions() {
    for shell in ["bash", "zsh", "fish"] {
        let out = rollover(&["completions", shell]);
        assert_eq!(out.status.code(), Some(0), "{shell}");
        let script = String::from_utf8(out.stdout).unwrap();
        assert!(script.contains("rollover"), "{shell}");
        if shell == "bash" {
            assert!(script.contains("scan"), "bash script lacks scan");
            assert!(script.contains("--fail-on"), "bash script lacks --fail-on");
        }
    }
    let out = rollover(&["completions", "tcsh"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

/// Every rule's `More:` link points at a `## <ID>` heading of docs/rule-reference.md (GitHub
/// derives the anchor from the heading by lower-casing it).
#[test]
fn explain_links_to_existing_rule_reference_anchors() {
    let reference = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/rule-reference.md"
    ))
    .unwrap();
    let out = rollover(&["rules", "--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let rules: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rules = rules.as_array().unwrap();
    assert!(!rules.is_empty());
    for r in rules {
        let id = r["id"].as_str().unwrap();
        let heading = format!("\n## {id}\n");
        assert!(
            reference.contains(&heading),
            "rule reference lacks {heading:?}"
        );
        let o = rollover(&["explain", id]);
        let text = String::from_utf8(o.stdout).unwrap();
        let link = text
            .lines()
            .last()
            .and_then(|l| l.strip_prefix("More: "))
            .unwrap_or_else(|| panic!("{id}: no More: line"));
        let anchor = link
            .strip_prefix(
                "https://github.com/jainprateek0603/Rollover/blob/main/docs/rule-reference.md#",
            )
            .unwrap_or_else(|| panic!("{id}: {link}"));
        assert_eq!(anchor, id.to_lowercase(), "{id}");
    }
    // The reference itself does not link to itself.
    assert!(!reference.contains("blob/main/docs/rule-reference.md"));
}
