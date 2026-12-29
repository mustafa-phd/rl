#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 12 المستخرجة حيًّا عبر `rl-snippet-harness`.

const CANONICALIZE_SLUG_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l121_canonicalize_slug.rs"));
const RING_BUFFER_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l121_ring_buffer.rs"));
const DELTA_CODEC_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l121_delta_codec.rs"));
const CHECKED_DECODED_LEN_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l121_checked_decoded_len.rs"));
const VERIFY_TRACE_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l121_verify_trace.rs"));
const SNAP_TO_STEP_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l122_snap_to_step.rs"));
const POW2_BUGGY_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l122_is_power_of_two_buggy.rs"));
const LINEAR_MAX_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l123_linear_max.rs"));
const OVERFLOW_SAFE_MID_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l123_overflow_safe_mid.rs"));
const API_TOKEN_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l124_api_token.rs"));
const SERVER_GATE_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l124_server_gate.rs"));
const QUOTA_STATE_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l124_quota_state.rs"));
const CLOSED_INTERVAL_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l124_closed_interval.rs"));
const PARSE_HEADER_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l125_parse_header.rs"));
const BOUNDED_STACK_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l125_bounded_stack.rs"));
const UNIFIED_STATE_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l125_unified_state.rs"));
const SHUTDOWN_PHASE_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l125_shutdown_phase.rs"));

#[test]
fn l121_extracted_proptest_and_model_snippets_preserve_invariants() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l121_canonicalize_slug",
        CANONICALIZE_SLUG_SNIPPET,
        r#"
        assert_eq!(canonicalize_slug("  Rust__2024!! "), "rust-2024");
        assert_eq!(canonicalize_slug(""), "");
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l121_ring_buffer",
        RING_BUFFER_SNIPPET,
        r#"
        let mut rb: RingBuffer<2> = RingBuffer::new();
        assert_eq!(rb.pop(), None);
        assert!(rb.push(10));
        assert!(rb.push(20));
        assert!(!rb.push(30));
        assert_eq!(rb.len(), 2);
        assert_eq!(rb.pop(), Some(10));
        assert!(rb.push(30));
        assert_eq!(rb.pop(), Some(20));
        assert_eq!(rb.pop(), Some(30));
        assert_eq!(rb.pop(), None);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l121_delta_codec",
        DELTA_CODEC_SNIPPET,
        r#"
        let input = [5u16, 5, 100, 1000, u16::MAX];
        assert_eq!(delta_decode(&delta_encode(&input)), input);
        assert_eq!(delta_decode(&delta_encode(&[])), Vec::<u16>::new());
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l121_checked_decoded_len",
        CHECKED_DECODED_LEN_SNIPPET,
        r#"
        assert_eq!(checked_decoded_len(&[(b'a', 4), (b'b', 6)], 10), Ok(10));
        assert_eq!(
            checked_decoded_len(&[(b'a', 4), (b'b', 7)], 10),
            Err(RleDecodeError::OutputTooLarge)
        );
        "#,
    );

    rl_snippet_harness::compile_and_run_lib_consumer(
        "l121_verify_trace",
        "l121_verify_trace_lib",
        VERIFY_TRACE_SNIPPET,
        r#"
        l121_verify_trace_lib::verify_trace::<3>(&[
            Some(1), Some(2), Some(3), Some(4), None, Some(5), None, None, None,
        ]);
        "#,
    );
}

#[test]
fn l122_extracted_kani_snippets_demonstrate_bounds_and_counterexample() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l122_snap_to_step",
        SNAP_TO_STEP_SNIPPET,
        r#"
        assert_eq!(snap_to_step(0, 8), 0);
        assert_eq!(snap_to_step(7, 8), 0);
        assert_eq!(snap_to_step(8, 8), 8);
        assert_eq!(snap_to_step(u32::MAX, 8), u32::MAX - 7);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l122_is_power_of_two_buggy",
        POW2_BUGGY_SNIPPET,
        r#"
        assert!(is_power_of_two_buggy(0));
        assert!(!0u32.is_power_of_two());
        assert!(is_power_of_two_buggy(16));
        assert!(!is_power_of_two_buggy(12));
        "#,
    );
}

#[test]
fn l123_extracted_deductive_verification_snippets_hold_postconditions() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l123_linear_max",
        LINEAR_MAX_SNIPPET,
        r#"
        assert_eq!(linear_max(&[]), None);
        assert_eq!(linear_max(&[42]), Some(42));
        assert_eq!(linear_max(&[3, 99, 12, 99, 1]), Some(99));
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l123_overflow_safe_mid",
        OVERFLOW_SAFE_MID_SNIPPET,
        r#"
        let lo = u64::MAX - 2;
        let hi = u64::MAX;
        assert_eq!(lo + (hi - lo) / 2, u64::MAX - 1);
        "#,
    );
}

#[test]
fn l124_extracted_invariant_design_snippets_enforce_privacy_and_pure_transitions() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l124_api_token",
        API_TOKEN_SNIPPET,
        r#"
        let ok = auth::ApiToken::parse("tok_12345678").expect("valid token");
        assert_eq!(ok.key_id(), "1234");
        assert!(auth::ApiToken::parse("bad_12345678").is_err());
        assert!(auth::ApiToken::parse("tok_short").is_err());
        "#,
    );

    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l124_api_token_forged",
        API_TOKEN_SNIPPET,
        r#"
        let _forged = auth::ApiToken(String::from("bad"));
        "#,
        Some("E0603"),
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l124_server_gate",
        SERVER_GATE_SNIPPET,
        r#"
        let gate = gate::ServerGate::new([7u8; 32]);
        assert!(gate.verify(gate::Handshaking, &[0u8; 32]).is_err());
        assert!(gate.verify(gate::Handshaking, &[7u8; 32]).is_ok());
        "#,
    );

    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l124_server_gate_forged_auth",
        SERVER_GATE_SNIPPET,
        r#"
        let _forged = gate::Authenticated(());
        "#,
        Some("E0603"),
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l124_quota_state",
        QUOTA_STATE_SNIPPET,
        r#"
        let mut q = QuotaState::new(100);
        assert_eq!(q.request(40), Effect::Allow(60));
        assert_eq!(q.request(60), Effect::Allow(0));
        assert_eq!(q.request(1), Effect::Reject);
        assert_eq!(q.request(u32::MAX), Effect::Reject);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l124_closed_interval",
        CLOSED_INTERVAL_SNIPPET,
        r#"
        let iv = interval::ClosedInterval::new(10, 25).expect("valid interval");
        assert_eq!(iv.span(), 15);
        assert!(interval::ClosedInterval::new(26, 25).is_none());
        "#,
    );
}

#[test]
fn l125_extracted_capstone_snippets_verify_parser_stack_lock_and_shutdown() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l125_parse_header",
        PARSE_HEADER_SNIPPET,
        r#"
        assert!(matches!(parse_header(b"RL\x00"), Err(ProtoErr::Truncated)));
        assert!(matches!(parse_header(b"XX\x00\x01\x00\x00"), Err(ProtoErr::Invalid)));
        assert!(matches!(parse_header(b"RL\x00\x01\x00\x41"), Err(ProtoErr::Invalid)));
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l125_bounded_stack",
        BOUNDED_STACK_SNIPPET,
        r#"
        let mut s: BoundedStack<String, 2> = BoundedStack::new();
        assert!(s.is_empty());
        assert_eq!(s.pop(), None);
        assert_eq!(s.push(String::from("x")), Ok(()));
        assert_eq!(s.push(String::from("y")), Ok(()));
        assert_eq!(s.push(String::from("z")), Err(String::from("z")));
        assert_eq!(s.len(), 2);
        assert_eq!(s.pop().as_deref(), Some("y"));
        assert_eq!(s.pop().as_deref(), Some("x"));
        assert!(s.is_empty());
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l125_unified_state",
        UNIFIED_STATE_SNIPPET,
        r#"
        let pool = SlabPool {
            free_slots: std::sync::Mutex::new(vec![0]),
            slab: vec![std::sync::Mutex::new(0)].into_boxed_slice(),
            queue: std::sync::Mutex::new(Vec::new()),
            capacity: 1,
        };
        assert_eq!(try_enqueue(&pool, 9), Ok(()));
        assert_eq!(try_enqueue(&pool, 10), Err(EnqueueError::QueueFull));
        assert_eq!(*pool.slab[0].lock().unwrap(), 9);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l125_shutdown_phase",
        SHUTDOWN_PHASE_SNIPPET,
        r#"
        assert_eq!(next_step(Phase::Running, 3, false), Phase::Running);
        assert_eq!(next_step(Phase::Running, 3, true), Phase::Draining);
        assert_eq!(next_step(Phase::Draining, 1, true), Phase::Draining);
        assert_eq!(next_step(Phase::Draining, 0, true), Phase::Stopped);
        "#,
    );
}
