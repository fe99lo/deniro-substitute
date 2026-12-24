//! Compile the C++ Slice Engine into the Rust crate.
//!
//! Single source of truth: the engine lives at the workspace root
//! `<workspace>/cpp/` so the standalone C++ CI job and the Rust FFI test
//! the exact same code.

use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let cpp_dir = manifest.join("../../cpp");
    let slicec_cpp = cpp_dir.join("slicec.cpp");
    let slicec_h = cpp_dir.join("slicec.h");

    println!("cargo:rerun-if-changed={}", slicec_cpp.display());
    println!("cargo:rerun-if-changed={}", slicec_h.display());
    assert!(
        slicec_cpp.exists(),
        "missing {} — run from the workspace root",
        slicec_cpp.display()
    );

    let mut build = cc::Build::new();
    build
        .cpp(true)
        .include(&cpp_dir)
        .file(&slicec_cpp)
        .flag_if_supported("-std=c++17")
        .flag_if_supported("-O2")
        .warnings(false);
    build.compile("slicec");
}
