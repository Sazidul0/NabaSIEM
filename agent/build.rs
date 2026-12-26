//! Compiles the part that runs inside the Linux kernel.
#![allow(clippy::disallowed_methods)]
use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=bpf/watch.bpf.c");
    println!("cargo:rerun-if-env-changed=CLANG");
    let var = |k: &str| std::env::var(k).unwrap_or_default();
    if var("CARGO_CFG_TARGET_OS") != "linux" {
        return;
    }
    let arch = match var("CARGO_CFG_TARGET_ARCH").as_str() {
        "x86_64" => "x86",
        "aarch64" => "arm64",
        other => panic!("the agent watches Linux on x86_64 and aarch64, not on {other}"),
    };
    let clang = if var("CLANG").is_empty() { "clang".into() } else { var("CLANG") };
    let out = Path::new(&var("OUT_DIR")).join("watch.o");
    let ran = Command::new(&clang)
        .args(["-O2", "-g", "-Wall", "-Werror", "-Wno-unused-function", "-target", "bpfel", "-mcpu=v2", "-c", "bpf/watch.bpf.c"])
        .arg(format!("-D__TARGET_ARCH_{arch}")).arg(format!("-ffile-prefix-map={}=.", var("CARGO_MANIFEST_DIR"))).arg("-o").arg(&out).status();
    match ran {
        Ok(s) if s.success() => {}
        Ok(s) => panic!("{clang} could not compile bpf/watch.bpf.c ({s})"),
        Err(e) => panic!("cannot start {clang} ({e}). Install it, for example with: apt install clang"),
    }
}
