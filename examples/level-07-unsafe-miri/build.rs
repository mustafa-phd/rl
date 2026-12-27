#![forbid(unsafe_code)]

fn main() {
    println!("cargo::rerun-if-changed=csrc/ffi_demo.c");
    println!("cargo::rerun-if-changed=csrc/ffi_demo.h");

    cc::Build::new()
        .file("csrc/ffi_demo.c")
        .include("csrc")
        .warnings(true)
        .warnings_into_errors(true)
        .compile("ffi_demo");
}
