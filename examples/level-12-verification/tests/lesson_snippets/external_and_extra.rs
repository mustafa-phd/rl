use super::*;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use std::sync::Arc;

#[test]
fn l121_l122_l124_external_and_extra_snippets_verify_invariants() {
    let mut runner = TestRunner::deterministic();
    let (vec, idx) = l121_ext_vec_and_valid_index::vec_and_valid_index()
        .new_tree(&mut runner)
        .expect("vec_and_valid_index tree")
        .current();
    assert!(idx < vec.len());
    let (lo, hi) = l121_ext_vec_and_valid_index::distinct_sorted_pair()
        .new_tree(&mut runner)
        .expect("distinct_sorted_pair tree")
        .current();
    assert!(lo < hi);

    let op = l121_ext_op_enum_strategy::op_strategy()
        .new_tree(&mut runner)
        .expect("op tree")
        .current();
    assert!(matches!(
        op,
        l121_ext_op_enum_strategy::Op::Push(_) | l121_ext_op_enum_strategy::Op::Pop
    ));

    let opt_op = l121_ext_ring_proptest_macro::op_strategy()
        .new_tree(&mut runner)
        .expect("opt op tree")
        .current();
    l121_ext_ring_proptest_macro::verify_trace::<4>(&[opt_op]);
    assert!(opt_op.is_none() || opt_op.is_some());

    let port = l121_ext_valid_port_strategy::valid_port()
        .new_tree(&mut runner)
        .expect("port tree")
        .current();
    assert!(port == 80 || port == 443 || port >= 1024);

    assert_eq!(
        l122_ceil_div_u32::ceil_div_u32(u32::MAX, 2),
        Some(2_147_483_648)
    );
    assert_eq!(l122_ceil_div_u32::ceil_div_u32(10, 0), None);
    assert_eq!(l122_ceil_div_u32::ceil_div_u32(0, 7), Some(0));

    let valid_reg = l124_hw_register_id::hw::from_wire::<4>(2).expect("valid reg");
    assert_eq!(l124_hw_register_id::hw::idx(valid_reg), 2);
    assert!(l124_hw_register_id::hw::from_wire::<4>(4).is_none());

    let quota = l124_nonzero_quota::quota::NonZeroQuota::new(100).expect("non-zero");
    assert!(quota.consume(100).is_none());
    assert!(
        l124_nonzero_quota::quota::NonZeroQuota::new(100)
            .expect("non-zero")
            .consume(40)
            .is_some()
    );

    assert_eq!(l124_ext_handshake_verifier_demo::demo(), Ok(()));
}

#[tokio::test]
async fn l125_external_capstone_gate_and_tokio_notify_invariants() {
    let mut queue = Vec::new();
    assert_eq!(
        l125_admit_frame::admit_frame(b"RL\x00\x07\x00\x00EXTRA", &mut queue, 1),
        Err(l125_admit_frame::AdmitError::InvalidFrame)
    );
    assert_eq!(
        l125_admit_frame::admit_frame(b"RL\x00\x07\x00\x00", &mut queue, 1),
        Ok(7)
    );
    assert_eq!(
        l125_admit_frame::admit_frame(b"RL\x00\x08\x00\x00", &mut queue, 1),
        Err(l125_admit_frame::AdmitError::QueueFull)
    );

    let key = [7u8; 32];
    let gate = l125_ext_capstone_gate_hmac::capstone_gate::ServerGate::new(key);
    let sig = l125_ext_capstone_gate_hmac::sign_order(&key, 1, 60);
    let auth = gate
        .verify(
            l125_ext_capstone_gate_hmac::capstone_gate::Order::new(1, 60),
            &sig,
        )
        .expect("valid order signature");
    let mut core = l125_ext_capstone_gate_hmac::capstone_gate::SettlementCore::new(100, 1);
    assert_eq!(core.settle(auth), Ok(60));

    let invoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let invoked_clone = Arc::clone(&invoked);
    let spawned_ok = {
        l125_ext_spawn_contract::spawn_contract((), move |_lease: u32| {
            let flag = Arc::clone(&invoked_clone);
            async move {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        !invoked.load(std::sync::atomic::Ordering::SeqCst)
    };
    assert!(spawned_ok);
    assert!(!invoked.load(std::sync::atomic::Ordering::SeqCst));

    let notify = Arc::new(tokio::sync::Notify::new());
    let notify_tx = Arc::clone(&notify);
    let waiter = tokio::spawn(async move {
        l125_ext_wait_for_space::wait_for_space(&notify_tx).await;
        42u32
    });
    tokio::task::yield_now().await;
    notify.notify_one();
    assert_eq!(waiter.await.expect("waiter task"), 42);
}
