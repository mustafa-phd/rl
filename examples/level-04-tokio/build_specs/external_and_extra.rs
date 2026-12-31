use rl_snippet_harness::SnippetSpec;

pub fn specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l41_scoped_threads",
            "01-threads-channels-and-sync.md",
            &["let nums = [10, 20, 30, 40];", "thread::scope(|scope|"],
        )
        .with_run_fn_return("nums.iter().sum::<i32>()", "i32"),
        SnippetSpec::new(
            "l41_sync_channel_mpsc",
            "01-threads-channels-and-sync.md",
            &["mpsc::sync_channel::<&str>(2)", "for job in rx"],
        )
        .with_run_fn_return("true", "bool"),
        SnippetSpec::new(
            "l41_mutex_poison_recovery",
            "01-threads-channels-and-sync.md",
            &["shared.is_poisoned()", "poison.into_inner()"],
        )
        .with_run_fn_return("(shared.is_poisoned(), recovered.len())", "(bool, usize)"),
        SnippetSpec::new(
            "l42_atomic_counter_threads",
            "02-atomics-and-memory-ordering.md",
            &["counter.load(Ordering::Relaxed), 4_000"],
        )
        .with_run_fn_return("counter.load(Ordering::Relaxed)", "usize"),
        SnippetSpec::new(
            "l43_flag_guard_drop",
            "03-lock-free-patterns.md",
            &["struct FlagGuard<'a>(&'a AtomicBool);"],
        )
        .with_run_fn_return("raw.load(Ordering::Acquire)", "bool"),
        SnippetSpec::new(
            "l43_lock_ttas",
            "03-lock-free-patterns.md",
            &["fn lock_ttas(flag: &AtomicBool)"],
        )
        .with_replacements(&[("fn lock_ttas(", "pub(crate) fn lock_ttas(")])
        .with_module_and_run_from("let flag = AtomicBool::new(false);"),
        SnippetSpec::new(
            "l43_seq_point_seqlock",
            "03-lock-free-patterns.md",
            &["struct SeqPoint {", "pt.seq.store(seq_before.wrapping_add(2), Release);"],
        )
        .with_run_fn_return(
            "(pt.seq.load(std::sync::atomic::Ordering::Acquire), pt.x.load(Relaxed), pt.y.load(Relaxed))",
            "(u64, u64, u64)",
        ),
        SnippetSpec::new(
            "l43_atomic_try_update",
            "03-lock-free-patterns.md",
            &["let balance = AtomicU64::new(10);", "balance.try_update("],
        )
        .with_run_fn_return("(res.is_ok(), balance.load(Ordering::Relaxed))", "(bool, u64)"),
        SnippetSpec::new(
            "l44_handshake_fsm",
            "04-async-internals-pin-and-executors.md",
            &["enum Handshake {", "fn step(state: &mut Handshake)"],
        )
        .with_replacements(&[
            ("enum Handshake {", "pub(crate) enum Handshake {"),
            ("fn step(", "pub(crate) fn step("),
        ])
        .with_module_and_run_from("let mut handshake = Handshake::WaitingAck"),
        SnippetSpec::new(
            "l44_thread_unparker_wake",
            "04-async-internals-pin-and-executors.md",
            &["struct ThreadUnparker {", "impl Wake for ThreadUnparker"],
        )
        .with_run_fn_return("unparker.ready.load(Ordering::Acquire)", "bool"),
        SnippetSpec::new(
            "l44_block_on_mini",
            "04-async-internals-pin-and-executors.md",
            &["fn block_on_mini<F: Future>("],
        )
        .with_replacements(&[("fn block_on_mini<F: Future>(", "pub(crate) fn block_on_mini<F: Future>(")])
        .with_module_and_run_from("let ready = AtomicBool::new(false);"),
        SnippetSpec::new(
            "l44_backoff_ticks_future",
            "04-async-internals-pin-and-executors.md",
            &["pub struct BackoffTicksFuture {"],
        ),
        SnippetSpec::new(
            "l45_mpsc_drain_channel",
            "05-tokio-runtime-patterns-and-pitfalls.md",
            &["let (tx, rx) = mpsc::sync_channel(4);", "let mut drained = Vec::new();"],
        )
        .with_run_fn_return("drained", "Vec<&'static str>"),
        SnippetSpec::new(
            "l45_ext_graceful_worker",
            "05-tokio-runtime-patterns-and-pitfalls.md",
            &["async fn graceful_worker(", "cancel.cancelled()"],
        )
        .with_replacements(&[(
            "async fn graceful_worker(",
            "pub(crate) async fn graceful_worker(",
        )]),
        SnippetSpec::new(
            "l45_ext_run_bounded_blocking",
            "05-tokio-runtime-patterns-and-pitfalls.md",
            &["async fn run_bounded_blocking<F, R>("],
        )
        .with_replacements(&[(
            "async fn run_bounded_blocking<F, R>(",
            "pub(crate) async fn run_bounded_blocking<F, R>(",
        )]),
        SnippetSpec::new(
            "l45b_ext_worker_pool",
            "05b-durable-queues-and-graceful-workers.md",
            &["async fn worker_pool(", "accept_cancel.cancelled()"],
        )
        .with_replacements(&[("async fn worker_pool(", "pub(crate) async fn worker_pool(")]),
        SnippetSpec::new(
            "l45b_replay_stream",
            "05b-durable-queues-and-graceful-workers.md",
            &["pub fn replay_stream<R: std::io::Read>("],
        ),
        SnippetSpec::new(
            "l46_honest_overlap",
            "06-distributed-consensus-and-dst.md",
            &["fn honest_overlap("],
        )
        .with_replacements(&[("fn honest_overlap(", "pub(crate) fn honest_overlap(")])
        .with_module_and_run_from("assert_eq!(honest_overlap(6, 3, 3, 1), None);"),
    ]
}
