#![cfg(test)]

use level_12_verification::queue::*;
use proptest::prelude::*;
use std::collections::VecDeque;

#[test]
fn zero_and_one_capacity_boundaries() {
    let mut zero = RingQueue::<u8, 0>::default();
    assert!(zero.check_invariants());
    assert!(zero.is_empty());
    assert!(zero.is_full());
    assert_eq!(zero.peek(), None);
    assert_eq!(zero.try_push(42), Err(42));
    assert_eq!(zero.try_pop(), None);
    assert!(zero.check_invariants());

    let mut one = RingQueue::<String, 1>::new();
    assert_eq!(one.try_push(String::from("a")), Ok(()));
    assert_eq!(one.peek().map(String::as_str), Some("a"));
    assert_eq!(one.try_push(String::from("b")), Err(String::from("b")));
    assert_eq!(one.try_pop().as_deref(), Some("a"));
    assert_eq!(one.try_pop(), None);
    assert!(one.check_invariants());
}

#[test]
fn wrap_around_fifo_and_drain() {
    let mut q = RingQueue::<u32, 4>::new();
    for i in 0..4 {
        assert_eq!(q.try_push(i), Ok(()));
        assert!(q.check_invariants());
    }
    assert_eq!(q.try_push(99), Err(99));

    for step in 0..128u32 {
        assert_eq!(q.peek(), Some(&step));
        assert_eq!(q.try_pop(), Some(step));
        assert_eq!(q.try_push(step + 4), Ok(()));
        assert!(q.check_invariants());
    }

    assert_eq!(q.drain_all(), vec![128, 129, 130, 131]);
    assert!(q.is_empty());
    assert!(q.check_invariants());
}

#[test]
fn try_push_with_skips_builder_when_full_or_zero_capacity() {
    let mut zero = RingQueue::<String, 0>::new();
    let mut calls = 0usize;
    let err = zero.try_push_with(|| {
        calls += 1;
        String::from("never")
    });
    assert!(err.is_err());
    assert_eq!(calls, 0);
    assert!(zero.check_invariants());

    let mut q = RingQueue::<u32, 3>::new();
    for expected in 0..3u32 {
        let res = q.try_push_with(|| {
            calls += 1;
            expected
        });
        assert!(res.is_ok());
        assert!(q.check_invariants());
    }
    assert_eq!(calls, 3);

    // عند الامتلاء لا يُستدعى المُغلق نهائيًا ويُعاد داخل Err
    let rejected = q.try_push_with(|| {
        calls += 1;
        999
    });
    assert!(rejected.is_err());
    assert_eq!(calls, 3);
    assert!(q.check_invariants());

    // بعد إخراج عنصر والالتفاف ينجح الإدراج الكسول بترتيب FIFO
    assert_eq!(q.try_pop(), Some(0));
    let wrapped = q.try_push_with(|| {
        calls += 1;
        3
    });
    assert!(wrapped.is_ok());
    assert_eq!(calls, 4);
    assert_eq!(q.drain_all(), vec![1, 2, 3]);
    assert!(q.check_invariants());
}

#[derive(Debug, Clone)]
enum QueueOp {
    Push(u16),
    PushLazy(u16),
    Pop,
    Peek,
}

fn queue_op_strategy() -> impl Strategy<Value = QueueOp> {
    prop_oneof![
        any::<u16>().prop_map(QueueOp::Push),
        any::<u16>().prop_map(QueueOp::PushLazy),
        Just(QueueOp::Pop),
        Just(QueueOp::Peek),
    ]
}

proptest! {
    #[test]
    fn prop_ring_queue_matches_vecdeque_oracle(ops in prop::collection::vec(queue_op_strategy(), 0..150)) {
        const CAP: usize = 6;
        let mut q = RingQueue::<u16, CAP>::new();
        let mut oracle = VecDeque::with_capacity(CAP);

        for op in ops {
            match op {
                QueueOp::Push(v) => {
                    let res = q.try_push(v);
                    if oracle.len() < CAP {
                        oracle.push_back(v);
                        prop_assert_eq!(res, Ok(()));
                    } else {
                        prop_assert_eq!(res, Err(v));
                    }
                }
                QueueOp::PushLazy(v) => {
                    let mut invoked = false;
                    let res = q.try_push_with(|| {
                        invoked = true;
                        v
                    });
                    if oracle.len() < CAP {
                        oracle.push_back(v);
                        prop_assert!(res.is_ok());
                        prop_assert!(invoked);
                    } else {
                        prop_assert!(res.is_err());
                        prop_assert!(!invoked);
                    }
                }
                QueueOp::Pop => {
                    prop_assert_eq!(q.try_pop(), oracle.pop_front());
                }
                QueueOp::Peek => {
                    prop_assert_eq!(q.peek(), oracle.front());
                }
            }
            prop_assert!(q.check_invariants());
            prop_assert_eq!(q.len(), oracle.len());
            prop_assert!(q.len() <= CAP);
            prop_assert_eq!(q.is_empty(), oracle.is_empty());
            prop_assert_eq!(q.is_full(), oracle.len() == CAP);
        }
    }
}
