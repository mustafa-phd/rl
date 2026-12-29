#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 12 المستخرجة حيًّا عبر `rl-snippet-harness`.

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

const API_TOKEN_RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l124_api_token_raw.rs"));
const SERVER_GATE_RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l124_server_gate_raw.rs"));

#[test]
fn l121_extracted_proptest_and_model_snippets_preserve_invariants() {
    l121_canonicalize_slug::run();
    assert_eq!(
        l121_canonicalize_slug::canonicalize_slug("  Rust__2024!! "),
        "rust-2024"
    );
    assert_eq!(l121_canonicalize_slug::canonicalize_slug(""), "");

    l121_ring_buffer::run();
    let mut rb: l121_ring_buffer::RingBuffer<2> = l121_ring_buffer::RingBuffer::new();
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

    l121_delta_codec::run();
    let input = [5u16, 5, 100, 1000, u16::MAX];
    assert_eq!(
        l121_delta_codec::delta_decode(&l121_delta_codec::delta_encode(&input)),
        input
    );
    assert_eq!(
        l121_delta_codec::delta_decode(&l121_delta_codec::delta_encode(&[])),
        Vec::<u16>::new()
    );

    l121_checked_decoded_len::run();
    assert_eq!(
        l121_checked_decoded_len::checked_decoded_len(&[(b'a', 4), (b'b', 6)], 10),
        Ok(10)
    );
    assert_eq!(
        l121_checked_decoded_len::checked_decoded_len(&[(b'a', 4), (b'b', 7)], 10),
        Err(l121_checked_decoded_len::RleDecodeError::OutputTooLarge)
    );

    l121_verify_trace::verify_trace::<3>(&[
        Some(1),
        Some(2),
        Some(3),
        Some(4),
        None,
        Some(5),
        None,
        None,
        None,
    ]);
    let _strat = l121_ext_proptest_boundary_u32::boundary_u32();
}

#[test]
fn l122_extracted_kani_snippets_demonstrate_bounds_and_counterexample() {
    l122_snap_to_step::run();
    assert_eq!(l122_snap_to_step::snap_to_step(0, 8), 0);
    assert_eq!(l122_snap_to_step::snap_to_step(7, 8), 0);
    assert_eq!(l122_snap_to_step::snap_to_step(8, 8), 8);
    assert_eq!(l122_snap_to_step::snap_to_step(u32::MAX, 8), u32::MAX - 7);

    l122_is_power_of_two_buggy::run();
    assert!(l122_is_power_of_two_buggy::is_power_of_two_buggy(0));
    assert!(!0u32.is_power_of_two());
    assert!(l122_is_power_of_two_buggy::is_power_of_two_buggy(16));
    assert!(!l122_is_power_of_two_buggy::is_power_of_two_buggy(12));
}

#[test]
fn l123_extracted_deductive_verification_snippets_hold_postconditions() {
    l123_linear_max::run();
    assert_eq!(l123_linear_max::linear_max(&[]), None);
    assert_eq!(l123_linear_max::linear_max(&[42]), Some(42));
    assert_eq!(l123_linear_max::linear_max(&[3, 99, 12, 99, 1]), Some(99));

    l123_overflow_safe_mid::run();
    let lo = u64::MAX - 2;
    let hi = u64::MAX;
    assert_eq!(lo + (hi - lo) / 2, u64::MAX - 1);
}

#[test]
fn l124_extracted_invariant_design_snippets_enforce_privacy_and_pure_transitions() {
    l124_api_token::run();
    let ok = l124_api_token::auth::ApiToken::parse("tok_12345678").expect("valid token");
    assert_eq!(ok.key_id(), "1234");
    assert!(l124_api_token::auth::ApiToken::parse("bad_12345678").is_err());
    assert!(l124_api_token::auth::ApiToken::parse("tok_short").is_err());

    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l124_api_token_forged",
        API_TOKEN_RAW,
        r#"
        let _forged = auth::ApiToken(String::from("bad"));
        "#,
        Some("E0603"),
    );

    l124_server_gate::run();
    let gate = l124_server_gate::gate::ServerGate::new([7u8; 32]);
    assert!(
        gate.verify(l124_server_gate::gate::Handshaking, &[0u8; 32])
            .is_err()
    );
    assert!(
        gate.verify(l124_server_gate::gate::Handshaking, &[7u8; 32])
            .is_ok()
    );

    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l124_server_gate_forged_auth",
        SERVER_GATE_RAW,
        r#"
        let _forged = gate::Authenticated(());
        "#,
        Some("E0603"),
    );

    l124_quota_state::run();
    let mut q = l124_quota_state::QuotaState::new(100);
    assert_eq!(q.request(40), l124_quota_state::Effect::Allow(60));
    assert_eq!(q.request(60), l124_quota_state::Effect::Allow(0));
    assert_eq!(q.request(1), l124_quota_state::Effect::Reject);
    assert_eq!(q.request(u32::MAX), l124_quota_state::Effect::Reject);

    l124_closed_interval::run();
    let iv = l124_closed_interval::interval::ClosedInterval::new(10, 25).expect("valid interval");
    assert_eq!(iv.span(), 15);
    assert!(l124_closed_interval::interval::ClosedInterval::new(26, 25).is_none());

    let verifier = l124_ext_keyed_tx_verifier::KeyedTxVerifier::new([0x42u8; 32]);
    let t1 = verifier.compute_tag(1, 500);
    let t2 = verifier.compute_tag(1, 500);
    let t3 = verifier.compute_tag(1, 501);
    assert_eq!(t1.as_slice(), t2.as_slice());
    assert_ne!(t1.as_slice(), t3.as_slice());
}

#[test]
fn l125_extracted_capstone_snippets_verify_parser_stack_lock_and_shutdown() {
    use l125_bounded_stack::BoundedStack;
    use l125_parse_header::{ProtoErr, parse_header};
    use l125_shutdown_phase::{Phase, next_step};
    use l125_unified_state::{EnqueueError, SlabPool, try_enqueue};

    l125_parse_header::run();
    assert!(matches!(parse_header(b"RL\x00"), Err(ProtoErr::Truncated)));
    assert!(matches!(
        parse_header(b"XX\x00\x01\x00\x00"),
        Err(ProtoErr::Invalid)
    ));
    assert!(matches!(
        parse_header(b"RL\x00\x01\x00\x41"),
        Err(ProtoErr::Invalid)
    ));

    l125_bounded_stack::run();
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

    l125_unified_state::run();
    let pool = SlabPool {
        free_slots: std::sync::Mutex::new(vec![0]),
        slab: vec![std::sync::Mutex::new(0)].into_boxed_slice(),
        queue: std::sync::Mutex::new(Vec::new()),
        capacity: 1,
    };
    assert_eq!(try_enqueue(&pool, 9), Ok(()));
    assert_eq!(try_enqueue(&pool, 10), Err(EnqueueError::QueueFull));
    assert_eq!(*pool.slab[0].lock().unwrap(), 9);

    l125_shutdown_phase::run();
    assert_eq!(next_step(Phase::Running, 3, false), Phase::Running);
    assert_eq!(next_step(Phase::Running, 3, true), Phase::Draining);
    assert_eq!(next_step(Phase::Draining, 1, true), Phase::Draining);
    assert_eq!(next_step(Phase::Draining, 0, true), Phase::Stopped);
}
