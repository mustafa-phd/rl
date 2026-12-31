#![forbid(unsafe_code)]

mod build_specs;

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::emit_snippet_modules;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-06-web-and-application-security");

    for spec_file in [
        "build_specs/mod.rs",
        "build_specs/auth_and_access.rs",
        "build_specs/csrf_xss_and_media.rs",
        "build_specs/external_and_totp.rs",
        "build_specs/protocol_ssrf_and_cache.rs",
        "build_specs/webhooks_graphql_and_infra.rs",
    ] {
        println!("cargo::rerun-if-changed={spec_file}");
    }

    let specs = build_specs::all_specs();
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
