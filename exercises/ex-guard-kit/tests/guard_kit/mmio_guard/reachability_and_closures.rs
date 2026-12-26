//! اختبارات قابلية الوصول (`contains_reachable_call`) وقائمة الإغلاقات المسموح باستدعائها.

use ex_guard_kit::{DrillContract, ParsedSource};

const DEAD_REACHABLE_CASES: &[(&str, &str)] = &[
    (
        "if false branch",
        "fn f(sc: u32) { if false { eval_seccomp_filter(sc); } }",
    ),
    (
        "if !true branch",
        "fn f(sc: u32) { if !true { eval_seccomp_filter(sc); } }",
    ),
    (
        "if true else branch",
        "fn f(sc: u32) { if true {} else { eval_seccomp_filter(sc); } }",
    ),
    (
        "while false loop",
        "fn f(sc: u32) { while false { eval_seccomp_filter(sc); } }",
    ),
    (
        "for 0..0 loop",
        "fn f(sc: u32) { for _ in 0..0 { eval_seccomp_filter(sc); } }",
    ),
    (
        "after unconditional return",
        "fn f(sc: u32) { return; eval_seccomp_filter(sc); }",
    ),
    (
        "uninvoked closure decoy",
        "fn f(sc: u32) { let _g = || eval_seccomp_filter(sc); }",
    ),
    (
        "if 0 == 1 dead branch",
        "fn f(sc: u32) { if 0 == 1 { eval_seccomp_filter(sc); } }",
    ),
    (
        "for _ in [] empty array",
        "fn f(sc: u32) { for _ in [] { eval_seccomp_filter(sc); } }",
    ),
    (
        "for _ in [0; 0] empty repeat",
        "fn f(sc: u32) { for _ in [0; 0] { eval_seccomp_filter(sc); } }",
    ),
    (
        "for _ in core::iter::empty()",
        "fn f(sc: u32) { for _ in core::iter::empty::<u8>() { eval_seccomp_filter(sc); } }",
    ),
    (
        "after block containing return",
        "fn f(sc: u32) { { return; } eval_seccomp_filter(sc); }",
    ),
    (
        "after if true { return; }",
        "fn f(sc: u32) { if true { return; } eval_seccomp_filter(sc); }",
    ),
    (
        "empty for_each closure",
        "fn f(sc: u32) { (0..0).for_each(|_| { eval_seccomp_filter(sc); }); }",
    ),
];

const INVOKED_CLOSURE_CASES: &[(&str, &str)] = &[
    (
        "immediately invoked closure",
        "fn f(sc: u32) { (|| eval_seccomp_filter(sc))(); }",
    ),
    (
        "Option::and_then closure",
        "fn f(sc: Option<u32>) { let _ = sc.and_then(|v| Some(eval_seccomp_filter(v))); }",
    ),
    (
        "non-empty for_each closure",
        "fn f(sc: u32) { (0..1).for_each(|_| { eval_seccomp_filter(sc); }); }",
    ),
];

const CLOSURE_REJECTED_CASES: &[(&str, &str)] = &[
    (
        "ManuallyDrop::new wrapper",
        r#"
        use std::mem::ManuallyDrop;
        pub fn inspect_payload(s: &str) -> usize {
            let _ = ManuallyDrop::new(|| count_bytes(s));
            0
        }
        "#,
    ),
    (
        "Box::new wrapper",
        r#"
        pub fn inspect_payload(s: &str) -> usize {
            let _ = Box::new(|| count_bytes(s));
            0
        }
        "#,
    ),
    (
        "Arc::new wrapper",
        r#"
        use std::sync::Arc;
        pub fn inspect_payload(s: &str) -> usize {
            let _ = Arc::new(|| count_bytes(s));
            0
        }
        "#,
    ),
    (
        "Cell::new wrapper",
        r#"
        use std::cell::Cell;
        pub fn inspect_payload(s: &str) -> usize {
            let _ = Cell::new(|| count_bytes(s));
            0
        }
        "#,
    ),
    (
        "RefCell::new wrapper",
        r#"
        use std::cell::RefCell;
        pub fn inspect_payload(s: &str) -> usize {
            let _ = RefCell::new(|| count_bytes(s));
            0
        }
        "#,
    ),
    (
        "unknown external helper",
        r#"
        pub fn inspect_payload(s: &str) -> usize {
            let _ = external_sink(|| count_bytes(s));
            0
        }
        "#,
    ),
    (
        "local no-op fn ignore<F>(_: F) {}",
        r#"
        pub fn inspect_payload(s: &str) -> usize {
            fn ignore<F>(_: F) {}
            ignore(|| count_bytes(s));
            0
        }
        "#,
    ),
    (
        "same-file no-op fn ignore<F>(_: F) {}",
        r#"
        fn ignore<F>(_: F) {}
        pub fn inspect_payload(s: &str) -> usize {
            ignore(|| count_bytes(s));
            0
        }
        "#,
    ),
    (
        "same-file helper that only drops closure",
        r#"
        fn drop_only<F>(f: F) { drop(f); }
        pub fn inspect_payload(s: &str) -> usize {
            drop_only(|| count_bytes(s));
            0
        }
        "#,
    ),
    (
        "same-file helper invoking closure inside dead if false branch",
        r#"
        fn dead_run<F: FnOnce() -> usize>(f: F) -> usize {
            if false { f() } else { 0 }
        }
        pub fn inspect_payload(s: &str) -> usize {
            dead_run(|| count_bytes(s))
        }
        "#,
    ),
    (
        "mutually recursive helpers that never invoke closure",
        r#"
        fn ping<F: FnOnce() -> usize>(f: F) -> usize { pong(f) }
        fn pong<F: FnOnce() -> usize>(f: F) -> usize { ping(f) }
        pub fn inspect_payload(s: &str) -> usize {
            ping(|| count_bytes(s))
        }
        "#,
    ),
    (
        "ManuallyDrop::new is not fooled by unrelated same-file fn new",
        r#"
        use std::mem::ManuallyDrop;
        fn new<F: FnOnce() -> usize>(f: F) -> usize { f() }
        pub fn inspect_payload(s: &str) -> usize {
            let _ = ManuallyDrop::new(|| count_bytes(s));
            0
        }
        "#,
    ),
];

const CLOSURE_ACCEPTED_CASES: &[(&str, &str)] = &[
    (
        "std::thread::spawn",
        r#"
        pub fn inspect_payload(s: String) -> usize {
            std::thread::spawn(move || count_bytes(&s)).join().unwrap()
        }
        "#,
    ),
    (
        "std::thread::scope with s.spawn",
        r#"
        pub fn inspect_payload(s: &str) -> usize {
            std::thread::scope(|sc| {
                sc.spawn(|| count_bytes(s)).join().unwrap()
            })
        }
        "#,
    ),
    (
        "std::panic::catch_unwind",
        r#"
        pub fn inspect_payload(s: &str) -> usize {
            std::panic::catch_unwind(|| count_bytes(s)).unwrap_or(0)
        }
        "#,
    ),
    (
        "local invoking helper fn run<F: FnOnce()>(f: F) { f(); }",
        r#"
        pub fn inspect_payload(s: &str) -> usize {
            fn run<F: FnOnce()>(f: F) { f(); }
            let mut n = 0;
            run(|| { n = count_bytes(s); });
            n
        }
        "#,
    ),
    (
        "same-file invoking helper fn run<F: FnOnce()>(f: F) { f(); }",
        r#"
        fn run<F: FnOnce()>(f: F) { f(); }
        pub fn inspect_payload(s: &str) -> usize {
            let mut n = 0;
            run(|| { n = count_bytes(s); });
            n
        }
        "#,
    ),
    (
        "transitive same-file helpers outer -> inner -> f()",
        r#"
        fn inner<F: FnOnce() -> usize>(g: F) -> usize { g() }
        fn outer<F: FnOnce() -> usize>(f: F) -> usize { inner(f) }
        pub fn inspect_payload(s: &str) -> usize {
            outer(|| count_bytes(s))
        }
        "#,
    ),
];

fn test_reachable_call_rejects_dead_branches() {
    let live = ParsedSource::parse_or_panic(
        r#"
        fn inspect_packet(sc: u32, pkt: &[u8]) {
            let _ = eval_seccomp_filter(sc);
            let _ = xdp_filter_packet(pkt);
        }
        fn authorize_artifact_path(sc: u32, p: &str) {
            let _ = eval_seccomp_filter(sc);
            let _ = validate_landlock_rel_path(p);
        }
        "#,
    );
    let inspect = live.fn_body("inspect_packet").unwrap();
    assert!(inspect.contains_reachable_call("eval_seccomp_filter"));
    assert!(inspect.contains_reachable_call("xdp_filter_packet"));
    let auth = live.fn_body("authorize_artifact_path").unwrap();
    assert!(auth.contains_reachable_call("eval_seccomp_filter"));
    assert!(auth.contains_reachable_call("validate_landlock_rel_path"));

    for &(desc, src) in DEAD_REACHABLE_CASES {
        let parsed = ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("f").unwrap();
        assert!(
            !body.contains_reachable_call("eval_seccomp_filter"),
            "contains_reachable_call must reject dead call ({desc})"
        );
    }

    // إيجابي: الاستدعاءات داخل إغلاقات مُستدعاة فعليًا تبقى مقبولة
    for &(desc, src) in INVOKED_CLOSURE_CASES {
        let parsed = ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("f").unwrap();
        assert!(
            body.contains_reachable_call("eval_seccomp_filter"),
            "contains_reachable_call must accept genuinely invoked closure ({desc})"
        );
    }

    // عقد RequireFnCalls يرفض الاستدعاءات داخل فروع ميتة مثل `if false`
    let contract = DrillContract::new("dead_branch_contract.rs")
        .require_fn_calls("launch_isolated_worker", &["new", "apply_sandbox"]);
    assert!(
        contract
            .verify(
                r#"
                pub fn launch_isolated_worker(id: u16) -> u16 {
                    if false {
                        let _ = WorkerContext::new(id).apply_sandbox();
                    }
                    id
                }
                "#,
            )
            .is_err(),
        "ContractRule::RequireFnCalls must reject calls hidden inside `if false` dead branches"
    );
    assert!(
        contract
            .verify(
                r#"
                pub fn launch_isolated_worker(id: u16) -> u16 {
                    let _ = WorkerContext::new(id).apply_sandbox();
                    id
                }
                "#,
            )
            .is_ok(),
        "ContractRule::RequireFnCalls must accept reachable calls"
    );
}

fn test_closure_allowlist_and_helper_invocation_verification() {
    let contract = DrillContract::new("closure_allowlist_contract.rs")
        .require_fn_calls("inspect_payload", &["count_bytes"]);

    for &(desc, src) in CLOSURE_REJECTED_CASES {
        assert!(
            contract.verify(src).is_err(),
            "RequireFnCalls must reject uninvoked closure ({desc})"
        );
    }

    for &(desc, src) in CLOSURE_ACCEPTED_CASES {
        assert!(
            contract.verify(src).is_ok(),
            "RequireFnCalls must accept genuinely invoked closure ({desc}): {:?}",
            contract.verify(src)
        );
    }

    // التحقّق من نمط `run_bench` المشروع في `ex-08-perf-swar` Drill 04
    let bench_contract = DrillContract::new("04_fnmut_bench_capture_move.rs")
        .require_fn_calls("measure_capture_sum", &["run_bench", "black_box"]);
    let valid_bench = r#"
        use std::hint::black_box;
        pub fn run_bench<F: FnMut() -> u64>(iters: u32, mut f: F) -> u64 {
            let mut acc = 0u64;
            for _ in 0..iters {
                acc = acc.wrapping_add(f());
            }
            acc
        }
        pub fn measure_capture_sum(data: Vec<u64>, iters: u32) -> (u64, usize) {
            let total = run_bench(iters, || {
                black_box(&data).iter().copied().fold(0u64, u64::wrapping_add)
            });
            (total, data.len())
        }
    "#;
    assert!(
        bench_contract.verify(valid_bench).is_ok(),
        "RequireFnCalls must accept legitimate run_bench helper invoking FnMut closure"
    );
}

pub(super) fn run() {
    test_reachable_call_rejects_dead_branches();
    test_closure_allowlist_and_helper_invocation_verification();
}
