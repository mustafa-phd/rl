#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-11-reverse-engineering-and-hardening");

    let specs = [
        SnippetSpec::new(
            "l111_verifier_vtable",
            "01-reverse-engineering-and-assembly.md",
            &["trait Verifier", "struct Gate"],
        ),
        SnippetSpec::new(
            "l111_niche_sizes",
            "01-reverse-engineering-and-assembly.md",
            &["Option<NonZeroU64>"],
        ),
        SnippetSpec::new(
            "l112_ct_lookup",
            "02-memory-mitigations-and-side-channels.md",
            &["fn ct_lookup("],
        ),
        SnippetSpec::new(
            "l112_spectre_read_window",
            "02-memory-mitigations-and-side-channels.md",
            &["fn spectre_read_window("],
        ),
        SnippetSpec::new(
            "l112_ct_swap",
            "02-memory-mitigations-and-side-channels.md",
            &["fn ct_swap("],
        ),
        SnippetSpec::new(
            "l113_verify_pinned_key",
            "03-secure-transport-and-hardware-keys.md",
            &["fn verify_pinned_key("],
        ),
        SnippetSpec::new(
            "l114_check_quota",
            "04-advanced-linux-internals-io-uring-and-isolation.md",
            &["fn check_quota("],
        ),
        SnippetSpec::new(
            "l114_io_uring_sim",
            "04-advanced-linux-internals-io-uring-and-isolation.md",
            &["struct IoUringSim"],
        ),
        SnippetSpec::new(
            "l114_container_quota",
            "04-advanced-linux-internals-io-uring-and-isolation.md",
            &["struct ContainerQuota"],
        ),
        SnippetSpec::new(
            "l114_is_valid_syscall_name",
            "04-advanced-linux-internals-io-uring-and-isolation.md",
            &["fn is_valid_syscall_name("],
        ),
        SnippetSpec::new(
            "l114_collect_bounded_syscalls",
            "04-advanced-linux-internals-io-uring-and-isolation.md",
            &["fn collect_bounded_syscalls("],
        ),
        SnippetSpec::new(
            "l115_otel_span",
            "05-supply-chain-sbom-slsa-and-observability.md",
            &["fn child_span("],
        ),
        SnippetSpec::new(
            "l115_parse_span_link",
            "05-supply-chain-sbom-slsa-and-observability.md",
            &["pub fn parse_span_link("],
        ),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
