#![forbid(unsafe_code)]

#[path = "build_specs/external_and_extra.rs"]
mod external_and_extra;

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-04-concurrency-and-tokio");
    println!("cargo::rerun-if-changed=build_specs/external_and_extra.rs");

    let mut specs = core_specs();
    specs.extend(extended_specs());
    specs.extend(external_and_extra::specs());
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}

fn core_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l41_assert_send",
            "01-threads-channels-and-sync.md",
            &["fn assert_send<"],
        )
        .with_replacements(&[("fn assert_send<", "pub(crate) fn assert_send<")])
        .with_module_and_run_from("assert_send::<RefCell<i32>>();"),
        SnippetSpec::new(
            "l41_assert_send_raw",
            "01-threads-channels-and-sync.md",
            &["fn assert_send<"],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l42_try_reserve",
            "02-atomics-and-memory-ordering.md",
            &["fn try_reserve("],
        )
        .with_replacements(&[("fn try_reserve(", "pub(crate) fn try_reserve(")])
        .with_module_and_run_from("let budget ="),
        SnippetSpec::new(
            "l43_try_debit",
            "03-lock-free-patterns.md",
            &["fn try_debit("],
        )
        .with_replacements(&[("fn try_debit(", "pub(crate) fn try_debit(")])
        .with_module_and_run_from("let balance ="),
        SnippetSpec::new(
            "l44_yield_once",
            "04-async-internals-pin-and-executors.md",
            &["struct YieldOnce"],
        )
        .with_replacements(&[
            ("struct YieldOnce {", "pub(crate) struct YieldOnce {"),
            ("yielded: bool,", "pub(crate) yielded: bool,"),
        ])
        .with_module_and_run_from("let mut future ="),
        SnippetSpec::new(
            "l45_ring_subscriber",
            "05-tokio-runtime-patterns-and-pitfalls.md",
            &["pub struct RingSubscriber"],
        ),
        SnippetSpec::new(
            "l45_ext_read_frame",
            "05-tokio-runtime-patterns-and-pitfalls.md",
            &["async fn read_frame<"],
        )
        .with_replacements(&[("async fn read_frame<", "pub(crate) async fn read_frame<")]),
        SnippetSpec::new(
            "l45_ext_dispatch_bounded",
            "05-tokio-runtime-patterns-and-pitfalls.md",
            &["async fn dispatch_bounded("],
        )
        .with_replacements(&[(
            "async fn dispatch_bounded(",
            "pub(crate) async fn dispatch_bounded(",
        )]),
        SnippetSpec::new(
            "l45b_compaction_policy",
            "05b-durable-queues-and-graceful-workers.md",
            &["pub struct CompactionPolicy"],
        )
        .with_replacements(&[("mod policy {", "pub(crate) mod policy {")])
        .with_module_and_run_from("assert_eq!(policy::CompactionPolicy::new"),
        SnippetSpec::new(
            "l45b_ext_checksum_primitives",
            "05b-durable-queues-and-graceful-workers.md",
            &["fn checksum_primitives_demo()"],
        )
        .with_replacements(&[(
            "fn checksum_primitives_demo()",
            "pub(crate) fn checksum_primitives_demo()",
        )]),
        SnippetSpec::new(
            "l41_logs_len",
            "01-threads-channels-and-sync.md",
            &["assert_eq!(logs.len(), 6);"],
        )
        .with_run_fn_return("logs.len()", "usize"),
        SnippetSpec::new(
            "l41_logs_split_at",
            "01-threads-channels-and-sync.md",
            &["let (left, right) = logs.split_at(logs.len() / 2);"],
        )
        .with_run_fn_return("total_errors", "usize"),
        SnippetSpec::new(
            "l41_arc_mutex_counter",
            "01-threads-channels-and-sync.md",
            &["let counter = Arc::new(Mutex::new(0u32));"],
        )
        .with_run_fn_return("*counter.lock().unwrap()", "u32"),
        SnippetSpec::new(
            "l42_atomic_hits",
            "02-atomics-and-memory-ordering.md",
            &["let hits = AtomicU64::new(0);"],
        )
        .with_run_fn_return("hits.load(Ordering::Relaxed)", "u64"),
        SnippetSpec::new(
            "l42_atomic_bool_u64",
            "02-atomics-and-memory-ordering.md",
            &["use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};"],
        )
        .with_run_fn_return("DATA.load(Ordering::Relaxed)", "u64"),
        SnippetSpec::new(
            "l42_oncelock_mpsc",
            "02-atomics-and-memory-ordering.md",
            &["use std::sync::{OnceLock, mpsc};"],
        )
        .with_run_fn_return(
            "(config.get().cloned(), rx.recv().is_err())",
            "(Option<String>, bool)",
        ),
        SnippetSpec::new(
            "l42_atomic_c5",
            "02-atomics-and-memory-ordering.md",
            &["let counter = AtomicUsize::new(5);"],
        )
        .with_run_fn_return("(prev, counter.load(Ordering::Relaxed))", "(usize, usize)"),
    ]
}

fn extended_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l43_atomic_max",
            "03-lock-free-patterns.md",
            &["fn atomic_max(target: &AtomicU64, candidate: u64) {"],
        )
        .with_run_fn_return("peak.load(Ordering::Relaxed)", "u64"),
        SnippetSpec::new(
            "l43_cas_versioned_aba",
            "03-lock-free-patterns.md",
            &["fn cas_versioned("],
        )
        .with_run_fn_return("(v2, head.load(Ordering::Acquire))", "(u64, u64)"),
        SnippetSpec::new(
            "l43_ttas_spinlock",
            "03-lock-free-patterns.md",
            &["fn add_with_ttas("],
        )
        .with_run_fn_return("total.load(Acquire)", "u64"),
        SnippetSpec::new(
            "l44_ready_future_poll",
            "04-async-internals-pin-and-executors.md",
            &["let mut fut = std::pin::pin!(ready(42u16));"],
        )
        .with_run_fn_return("42u16", "u16"),
        SnippetSpec::new(
            "l44_pinned_frame_bytes",
            "04-async-internals-pin-and-executors.md",
            &["struct PinnedFrame", "PhantomPinned"],
        )
        .with_run_fn_return("frame.as_ref().bytes().to_vec()", "Vec<u8>"),
        SnippetSpec::new(
            "l44_sync_channel_bounded",
            "04-async-internals-pin-and-executors.md",
            &["let (tx, rx) = mpsc::sync_channel::<&str>(2);"],
        )
        .with_run_fn_return(
            "(tx.try_send(\"req-4\").is_ok(), rx.try_recv())",
            "(bool, Result<&'static str, std::sync::mpsc::TryRecvError>)",
        ),
        SnippetSpec::new(
            "l45b_backoff_upper_bound",
            "05b-durable-queues-and-graceful-workers.md",
            &["fn backoff_upper_bound_ms("],
        )
        .with_replacements(&[(
            "fn backoff_upper_bound_ms(",
            "pub(crate) fn backoff_upper_bound_ms(",
        )])
        .with_module_and_run_from("assert_eq!(backoff_upper_bound_ms("),
        SnippetSpec::new(
            "l46_quorum_majority",
            "06-distributed-consensus-and-dst.md",
            &["const fn majority_size(", "fn record_leader("],
        )
        .with_run_fn_return("(majority_size(1), majority_size(5))", "(usize, usize)"),
        SnippetSpec::new(
            "l46_log_up_to_date",
            "06-distributed-consensus-and-dst.md",
            &["fn is_log_up_to_date("],
        )
        .with_replacements(&[("fn is_log_up_to_date(", "pub(crate) fn is_log_up_to_date(")])
        .with_module_and_run_from("let cases ="),
        SnippetSpec::new(
            "l46_run_schedule",
            "06-distributed-consensus-and-dst.md",
            &["fn run_schedule("],
        )
        .with_replacements(&[("fn run_schedule(", "pub(crate) fn run_schedule(")])
        .with_module_and_run_from("assert_eq!(run_schedule(42)"),
    ]
}
