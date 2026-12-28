#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-05-web-and-databases");

    let specs = [
        SnippetSpec::new(
            "l51b_validate_raw_prefix",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["pub fn validate_raw_prefix("],
        ),
        SnippetSpec::new(
            "l5_adv_frame_audit_pair",
            "advanced-hardening.md",
            &["fn frame_audit_pair("],
        ),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
