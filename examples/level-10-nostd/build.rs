#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::emit_snippet_modules_from_manifest;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let manifest_path = manifest_dir.join("snippets.toml");
    emit_snippet_modules_from_manifest(&manifest_dir, &manifest_path, &out_dir);
}
