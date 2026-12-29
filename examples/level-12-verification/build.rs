#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

const STRIP_FORBID_UNSAFE: &[(&str, &str)] = &[("#![forbid(unsafe_code)]\n", "")];

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-12-formal-verification-and-capstone");

    let specs = [
        SnippetSpec::new(
            "l121_canonicalize_slug",
            "01-property-based-testing-proptest.md",
            &["fn canonicalize_slug("],
        ),
        SnippetSpec::new(
            "l121_ring_buffer",
            "01-property-based-testing-proptest.md",
            &["struct RingBuffer<const N: usize>"],
        ),
        SnippetSpec::new(
            "l121_delta_codec",
            "01-property-based-testing-proptest.md",
            &["fn delta_encode("],
        ),
        SnippetSpec::new(
            "l121_checked_decoded_len",
            "01-property-based-testing-proptest.md",
            &["fn checked_decoded_len("],
        ),
        SnippetSpec::new(
            "l121_verify_trace",
            "01-property-based-testing-proptest.md",
            &["pub fn verify_trace<"],
        ),
        SnippetSpec::new(
            "l122_snap_to_step",
            "02-bounded-model-checking-kani.md",
            &["fn snap_to_step("],
        ),
        SnippetSpec::new(
            "l122_is_power_of_two_buggy",
            "02-bounded-model-checking-kani.md",
            &["fn is_power_of_two_buggy("],
        ),
        SnippetSpec::new(
            "l123_linear_max",
            "03-deductive-verification-verus-creusot-prusti.md",
            &["fn linear_max("],
        ),
        SnippetSpec::new(
            "l123_overflow_safe_mid",
            "03-deductive-verification-verus-creusot-prusti.md",
            &["lo.checked_add(hi)"],
        ),
        SnippetSpec::new(
            "l124_api_token",
            "04-proof-oriented-invariant-design.md",
            &["pub struct ApiToken"],
        ),
        SnippetSpec::new(
            "l124_server_gate",
            "04-proof-oriented-invariant-design.md",
            &["pub struct ServerGate"],
        ),
        SnippetSpec::new(
            "l124_quota_state",
            "04-proof-oriented-invariant-design.md",
            &["impl QuotaState", "fn request(&mut self, cost: u32)"],
        ),
        SnippetSpec::new(
            "l124_closed_interval",
            "04-proof-oriented-invariant-design.md",
            &["pub struct ClosedInterval"],
        ),
        SnippetSpec::new(
            "l125_parse_header",
            "05-capstone-principal-systems-architecture.md",
            &["fn parse_header("],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l125_bounded_stack",
            "05-capstone-principal-systems-architecture.md",
            &["struct BoundedStack<T, const N: usize>"],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l125_unified_state",
            "05-capstone-principal-systems-architecture.md",
            &["fn try_enqueue("],
        ),
        SnippetSpec::new(
            "l125_shutdown_phase",
            "05-capstone-principal-systems-architecture.md",
            &["fn next_step("],
        ),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
