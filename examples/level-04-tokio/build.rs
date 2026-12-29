#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-04-concurrency-and-tokio");

    let specs = [
        SnippetSpec::new(
            "l41_assert_send",
            "01-threads-channels-and-sync.md",
            &["fn assert_send<"],
        ),
        SnippetSpec::new(
            "l42_try_reserve",
            "02-atomics-and-memory-ordering.md",
            &["fn try_reserve("],
        ),
        SnippetSpec::new(
            "l43_try_debit",
            "03-lock-free-patterns.md",
            &["fn try_debit("],
        ),
        SnippetSpec::new(
            "l44_yield_once",
            "04-async-internals-pin-and-executors.md",
            &["struct YieldOnce"],
        ),
        SnippetSpec::new(
            "l45_ring_subscriber",
            "05-tokio-runtime-patterns-and-pitfalls.md",
            &["pub struct RingSubscriber"],
        ),
        SnippetSpec::new(
            "l45b_compaction_policy",
            "05b-durable-queues-and-graceful-workers.md",
            &["pub struct CompactionPolicy"],
        ),
        SnippetSpec::new(
            "l46_run_schedule",
            "06-distributed-consensus-and-dst.md",
            &["fn run_schedule("],
        ),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
