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
    assert_eq!(rollover(&["explain", "RO-NOPE"]).status.code(), Some(2));
    let o = rollover(&["scan", "/nonexistent-rollover-input"]);
    assert_eq!(o.status.code(), Some(3));
}
