#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 11 المستخرجة حيًّا عبر `rl-snippet-harness`.

const VERIFIER_VTABLE_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l111_verifier_vtable.rs"));
const NICHE_SIZES_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l111_niche_sizes.rs"));
const CT_LOOKUP_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l112_ct_lookup.rs"));
const SPECTRE_READ_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l112_spectre_read_window.rs"));
const CT_SWAP_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l112_ct_swap.rs"));
const VERIFY_PINNED_KEY_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l113_verify_pinned_key.rs"));
const CHECK_QUOTA_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l114_check_quota.rs"));
const IO_URING_SIM_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l114_io_uring_sim.rs"));
const CONTAINER_QUOTA_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l114_container_quota.rs"));
const VALID_SYSCALL_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l114_is_valid_syscall_name.rs"));
const BOUNDED_SYSCALLS_SNIPPET: &str = include_str!(concat!(
    env!("OUT_DIR"),
    "/l114_collect_bounded_syscalls.rs"
));
const OTEL_SPAN_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l115_otel_span.rs"));
const PARSE_SPAN_LINK_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l115_parse_span_link.rs"));

#[test]
fn l111_extracted_abi_and_vtable_snippets_preserve_layout_and_dispatch() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l111_verifier_vtable",
        VERIFIER_VTABLE_SNIPPET,
        r#"
        let gate = Gate { key: 0xDEAD_BEEF };
        let dyn_gate: &dyn Verifier = &gate;
        assert!(dyn_gate.check(0xDEAD_BEEF));
        assert!(!dyn_gate.check(0x1234));
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l111_niche_sizes",
        NICHE_SIZES_SNIPPET,
        r#"
        assert_eq!(core::mem::size_of::<Option<&u64>>(), core::mem::size_of::<&u64>());
        assert_eq!(core::mem::size_of::<Option<core::num::NonZeroU64>>(), 8);
        "#,
    );
}

#[test]
fn l112_extracted_ct_lookup_selects_every_sbox_entry_without_secret_indexing() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l112_ct_lookup",
        CT_LOOKUP_SNIPPET,
        r#"
        for (idx, &expected) in sbox.iter().enumerate() {
            assert_eq!(ct_lookup(&sbox, idx), expected);
        }
        assert_eq!(ct_lookup(&sbox, 99), 0);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l112_spectre_read_window",
        SPECTRE_READ_SNIPPET,
        r#"
        let data = [10u8, 20, 30, 40];
        assert_eq!(spectre_read_window(&data, 1, 2), Some(40));
        assert_eq!(spectre_read_window(&data, 3, 1), None);
        assert_eq!(spectre_read_window(&data, usize::MAX, 1), None);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l112_ct_swap",
        CT_SWAP_SNIPPET,
        r#"
        let mut x = 11u64;
        let mut y = 22u64;
        ct_swap(false, &mut x, &mut y);
        assert_eq!((x, y), (11, 22));
        ct_swap(true, &mut x, &mut y);
        assert_eq!((x, y), (22, 11));
        "#,
    );
}

#[test]
fn l113_extracted_pinned_key_verifier_accepts_exact_match_and_rejects_mismatch() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l113_verify_pinned_key",
        VERIFY_PINNED_KEY_SNIPPET,
        r#"
        assert!(verify_pinned_key(&[0x12, 0x34, 0x56, 0x78], &[0x12, 0x34, 0x56, 0x78]));
        assert!(!verify_pinned_key(&[0x12, 0x34, 0x56, 0x78], &[0x12, 0x34, 0x56, 0x79]));
        "#,
    );
}

#[test]
fn l114_extracted_io_uring_and_isolation_snippets_enforce_atomic_bounds() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l114_check_quota",
        CHECK_QUOTA_SNIPPET,
        r#"
        assert_eq!(check_quota(10, 5, 20), Ok(15));
        assert_eq!(check_quota(10, 11, 20), Err(QuotaError::MemoryLimitExceeded));
        assert_eq!(check_quota(u64::MAX, 1, u64::MAX), Err(QuotaError::MemoryLimitExceeded));
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l114_io_uring_sim",
        IO_URING_SIM_SNIPPET,
        r#"
        let mut sim = IoUringSim::new();
        assert_eq!(sim.submit_batch(), 0);
        assert_eq!(sim.pop_cqe(), None);
        sim.push_sqe(10, 128);
        sim.push_sqe(11, 256);
        assert_eq!(sim.submit_batch(), 2);
        assert_eq!(sim.pop_cqe(), Some(CqEntry { user_data: 10, result: 128 }));
        assert_eq!(sim.pop_cqe(), Some(CqEntry { user_data: 11, result: 256 }));
        assert_eq!(sim.pop_cqe(), None);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l114_container_quota",
        CONTAINER_QUOTA_SNIPPET,
        r#"
        let mut q = ContainerQuota {
            mem_max: 2048,
            pids_max: 3,
            mem_used: 1024,
            pids_used: 1,
        };
        assert_eq!(q.reserve(512, 2), Ok(()));
        assert_eq!((q.mem_used, q.pids_used), (1536, 3));
        assert_eq!(q.reserve(1024, 0), Err(QuotaError::MemoryLimitExceeded));
        assert_eq!((q.mem_used, q.pids_used), (1536, 3));
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l114_is_valid_syscall_name",
        VALID_SYSCALL_SNIPPET,
        r#"
        assert!(is_valid_syscall_name("read"));
        assert!(is_valid_syscall_name("io_uring_enter"));
        assert!(!is_valid_syscall_name(""));
        assert!(!is_valid_syscall_name("READ"));
        assert!(!is_valid_syscall_name("open;rm"));
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l114_collect_bounded_syscalls",
        BOUNDED_SYSCALLS_SNIPPET,
        r#"
        assert_eq!(
            collect_bounded_syscalls(&["read", "write"]).unwrap(),
            vec!["read".to_string(), "write".to_string()]
        );
        assert!(matches!(
            collect_bounded_syscalls(&["bad-name"]),
            Err(SyscallListError::InvalidSyscallName)
        ));
        "#,
    );
}

#[test]
fn l115_extracted_observability_snippets_propagate_trace_context() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l115_otel_span",
        OTEL_SPAN_SNIPPET,
        r#"
        let nested = child_span("db_query", &child);
        assert_eq!(nested.trace_id, root.trace_id);
        assert_eq!(nested.parent_id, Some(child.span_id));
        assert_ne!(nested.span_id, child.span_id);
        "#,
    );

    rl_snippet_harness::compile_and_run_lib_consumer(
        "l115_parse_span_link",
        "l115_parse_span_link_lib",
        PARSE_SPAN_LINK_SNIPPET,
        r#"
        let valid = "v1:00f067aa0ba902b7:1a2b3c4d:1";
        assert_eq!(
            l115_parse_span_link_lib::parse_span_link(valid),
            Some(("00f067aa0ba902b7", "1a2b3c4d", true))
        );
        assert_eq!(
            l115_parse_span_link_lib::parse_span_link("v1:0000000000000000:1a2b3c4d:1"),
            None
        );
        assert_eq!(l115_parse_span_link_lib::parse_span_link("invalid"), None);
        "#,
    );
}
