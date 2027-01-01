#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 12 المستخرجة حيًّا عبر `rl-snippet-harness`.

use level_12_verification::{math_rle, queue::RingQueue};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/external_and_extra.rs"]
mod external_and_extra;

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

    use l121_verify_trace::Op;
    assert_eq!(
        l121_verify_trace::verify_trace::<3>(&[
            Op::Push(1),
            Op::Push(2),
            Op::Push(3),
            Op::Push(4),
            Op::Pop,
            Op::Push(5),
            Op::Pop,
            Op::Pop,
            Op::Pop,
        ]),
        ()
    );
    let strat = l121_ext_proptest_boundary_u32::boundary_u32();
    assert!(!format!("{:?}", strat).is_empty());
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

    assert_eq!(
        l122_saturate_add_capped::saturate_add_capped(10, 25, 100),
        35
    );
    assert_eq!(
        l122_saturate_add_capped::saturate_add_capped(10, u32::MAX, 100),
        100
    );
}

#[test]
fn l123_extracted_deductive_verification_snippets_hold_postconditions() {
    l123_linear_max::run();
    assert_eq!(l123_linear_max::linear_max(&[]), None);
    assert_eq!(l123_linear_max::linear_max(&[42]), Some(42));
    assert_eq!(l123_linear_max::linear_max(&[3, 99, 12, 99, 1]), Some(99));

    l123_overflow_safe_mid::run();
    assert_eq!(
        l123_overflow_safe_mid::binary_search(&[2, 5, 9, 14], 14),
        Some(3)
    );
    assert_eq!(
        l123_overflow_safe_mid::binary_search(&[2, 5, 9, 14], 7),
        None
    );
    assert_eq!(l123_midpoint_overflow_guard::run(), usize::MAX - 2);
    assert_eq!(l123_halving_termination::run(), 4);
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
    let mut q = l124_quota_state::core_quota::QuotaState::new(100);
    assert_eq!(q.bounds(), (0, 100));
    assert_eq!(
        q.request(40),
        l124_quota_state::core_quota::Effect::Allow(60)
    );
    assert_eq!(
        q.request(60),
        l124_quota_state::core_quota::Effect::Allow(0)
    );
    assert_eq!(q.request(1), l124_quota_state::core_quota::Effect::Reject);
    assert_eq!(
        q.request(u32::MAX),
        l124_quota_state::core_quota::Effect::Reject
    );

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
    use l125_unified_state::{EnqueueError, PoolState, UnifiedSlotPool, try_enqueue};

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
    let pool = UnifiedSlotPool {
        state: std::sync::Mutex::new(PoolState {
            free_slots: vec![0],
            reserved_len: 0,
            queue_capacity: 1,
        }),
        slab: vec![std::sync::Mutex::new(0)].into_boxed_slice(),
        queue: std::sync::Mutex::new(Vec::new()),
    };
    assert_eq!(try_enqueue(&pool, 9), Ok(()));
    assert_eq!(try_enqueue(&pool, 10), Err(EnqueueError::BackpressureFull));
    assert_eq!(*pool.slab[0].lock().unwrap(), 9);

    l125_shutdown_phase::run();
    assert_eq!(next_step(Phase::Running, 3, false), Phase::Running);
    assert_eq!(next_step(Phase::Running, 3, true), Phase::Draining);
    assert_eq!(next_step(Phase::Draining, 1, true), Phase::Draining);
    assert_eq!(next_step(Phase::Draining, 0, true), Phase::Stopped);
}

#[test]
fn l125_slab_pool_enforces_capacity_concurrently_and_rolls_back_on_error_or_panic() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Arc, Barrier, Mutex};
    use std::thread;

    use l125_unified_state::{EnqueueError, PoolState, UnifiedSlotPool, try_enqueue};

    // 1. Concurrent Barrier race with capacity = 1 and two free slots.
    for _ in 0..32 {
        let pool = Arc::new(UnifiedSlotPool {
            state: Mutex::new(PoolState {
                free_slots: vec![0, 1],
                reserved_len: 0,
                queue_capacity: 1,
            }),
            slab: vec![Mutex::new(0), Mutex::new(0)].into_boxed_slice(),
            queue: Mutex::new(Vec::new()),
        });
        let barrier = Arc::new(Barrier::new(2));

        let p1 = Arc::clone(&pool);
        let b1 = Arc::clone(&barrier);
        let t1 = thread::spawn(move || {
            b1.wait();
            try_enqueue(&p1, 11)
        });

        let p2 = Arc::clone(&pool);
        let b2 = Arc::clone(&barrier);
        let t2 = thread::spawn(move || {
            b2.wait();
            try_enqueue(&p2, 22)
        });

        let r1 = t1.join().expect("thread 1 panicked");
        let r2 = t2.join().expect("thread 2 panicked");
        let ok_count = usize::from(r1 == Ok(())) + usize::from(r2 == Ok(()));
        let full_count = usize::from(r1 == Err(EnqueueError::BackpressureFull))
            + usize::from(r2 == Err(EnqueueError::BackpressureFull));
        assert_eq!(ok_count, 1);
        assert_eq!(full_count, 1);
        assert_eq!(pool.queue.lock().unwrap().len(), 1);
        assert_eq!(pool.state.lock().unwrap().reserved_len, 1);
    }

    // 2. Deterministic interleaving: hold slab[1] lock so thread 1 stalls mid-write
    // while queue.len() == 0; thread 2 must still observe BackpressureFull.
    let pool = Arc::new(UnifiedSlotPool {
        state: Mutex::new(PoolState {
            free_slots: vec![0, 1],
            reserved_len: 0,
            queue_capacity: 1,
        }),
        slab: vec![Mutex::new(0), Mutex::new(0)].into_boxed_slice(),
        queue: Mutex::new(Vec::new()),
    });
    let held_slab = pool.slab[1].lock().unwrap();
    let start_barrier = Arc::new(Barrier::new(2));

    let p1 = Arc::clone(&pool);
    let b1 = Arc::clone(&start_barrier);
    let t1 = thread::spawn(move || {
        b1.wait();
        try_enqueue(&p1, 42)
    });
    start_barrier.wait();

    // Wait until thread 1 has atomically reserved capacity and popped slot 1 (blocking on slab[1]).
    while pool.state.lock().unwrap().free_slots.len() == 2 {
        thread::yield_now();
    }
    assert_eq!(pool.queue.lock().unwrap().len(), 0);
    assert_eq!(try_enqueue(&pool, 99), Err(EnqueueError::BackpressureFull));
    drop(held_slab);
    assert_eq!(t1.join().expect("thread 1 panicked"), Ok(()));
    assert_eq!(pool.queue.lock().unwrap().as_slice(), &[1]);
    assert_eq!(*pool.slab[1].lock().unwrap(), 42);

    // 3. Empty free_slots fails atomically without transiently incrementing reserved_len.
    let empty_free = UnifiedSlotPool {
        state: Mutex::new(PoolState {
            free_slots: Vec::new(),
            reserved_len: 0,
            queue_capacity: 1,
        }),
        slab: vec![Mutex::new(0)].into_boxed_slice(),
        queue: Mutex::new(Vec::new()),
    };
    assert_eq!(
        try_enqueue(&empty_free, 7),
        Err(EnqueueError::BackpressureFull)
    );
    assert_eq!(empty_free.state.lock().unwrap().reserved_len, 0);
    empty_free.state.lock().unwrap().free_slots.push(0);
    assert_eq!(try_enqueue(&empty_free, 7), Ok(()));
    assert_eq!(empty_free.queue.lock().unwrap().as_slice(), &[0]);

    // 4. Panic during slab write rolls back both reserved_len and slot atomically.
    let oob_pool = UnifiedSlotPool {
        state: Mutex::new(PoolState {
            free_slots: vec![99],
            reserved_len: 0,
            queue_capacity: 1,
        }),
        slab: vec![Mutex::new(0)].into_boxed_slice(),
        queue: Mutex::new(Vec::new()),
    };
    let panicked = catch_unwind(AssertUnwindSafe(|| try_enqueue(&oob_pool, 5))).is_err();
    assert!(panicked);
    assert_eq!(oob_pool.state.lock().unwrap().reserved_len, 0);
    assert_eq!(oob_pool.state.lock().unwrap().free_slots.as_slice(), &[99]);
    assert!(oob_pool.queue.lock().unwrap().is_empty());
}

#[test]
fn l12_companion_crate_parity_and_expanded_verification_snippets() {
    l121_check_sort_properties::run();
    assert!(l121_check_sort_properties::check_sort_properties(
        &[3, 1, 2],
        &[1, 2, 3]
    ));
    assert!(!l121_check_sort_properties::check_sort_properties(
        &[3, 1, 2],
        &[3, 1, 2]
    ));

    l124_bank_slot::run();
    let bank = l124_bank_slot::Bank([1, 2, 3, 4]);
    assert_eq!(bank.capacity(), 4);
    assert_eq!(l124_bank_slot::parse_slot(2, 4), Some(2));
    assert_eq!(l124_bank_slot::parse_slot(4, 4), None);
    let pending = l125_order_state::capstone_gate::Order::new(7, 250);
    assert_eq!((pending.seq(), pending.amt()), (7, 250));

    // Behavioral parity with companion crate `level_12_verification`.
    let mut crate_ring: RingQueue<u8, 2> = RingQueue::new();
    let mut snippet_ring: l121_ring_buffer::RingBuffer<2> = l121_ring_buffer::RingBuffer::new();
    assert_eq!(crate_ring.try_push(10).is_ok(), snippet_ring.push(10));
    assert_eq!(crate_ring.try_push(20).is_ok(), snippet_ring.push(20));
    assert_eq!(crate_ring.try_push(30).is_ok(), snippet_ring.push(30));
    assert_eq!(crate_ring.try_pop(), snippet_ring.pop());
    assert!(crate_ring.check_invariants());

    assert_eq!(
        math_rle::safe_midpoint(u32::MAX - 2, u32::MAX),
        u32::MAX - 1
    );
    let encoded = math_rle::rle_encode(b"aaaabbbbbb");
    assert_eq!(math_rle::rle_decode(&encoded, 10).unwrap(), b"aaaabbbbbb");
}
