//! Compiles the host-side clock shim (`shim/rollover-timeshim.c`, a link to the
//! repository's `shim/` so that the packaged crate contains it) with the host C compiler
//! (`$CC`, default `cc`) and embeds it. Without a C compiler the shim is empty
//! and `rollover confirm` refuses to run (`ShimMissing`).
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let src = manifest.join("shim/rollover-timeshim.c");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("rollover-timeshim.so");
    println!("cargo:rerun-if-changed={}", src.display());
    println!("cargo:rerun-if-env-changed=CC");
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let ok = Command::new(&cc)
        .args(["-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-o"])
        .arg(&out)
        .arg(&src)
        .arg("-ldl")
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        println!(
            "cargo:warning=could not build the clock shim with {cc}; `rollover confirm` will refuse to run"
        );
        std::fs::write(&out, b"").unwrap();
    }
}
