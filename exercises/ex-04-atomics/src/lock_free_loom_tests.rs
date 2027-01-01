use super::*;
use crate::sync::{Arc, thread};

pub(super) fn concurrent_producers_and_consumer_body() {
    let q = Arc::new(LockFreeRingQueue::try_new(2).expect("valid loom capacity"));
    let q_p1 = Arc::clone(&q);
    let q_p2 = Arc::clone(&q);

    let p1 = thread::spawn(move || q_p1.try_push(11).is_ok());
    let p2 = thread::spawn(move || q_p2.try_push(22).is_ok());

    let mut popped = Vec::new();
    if let Some(v) = q.try_pop() {
        popped.push(v);
    }

    let p1_ok = p1.join().unwrap();
    let p2_ok = p2.join().unwrap();
    assert!(
        p1_ok,
        "انتهاك ثابت MPMC في LockFreeRingQueue (سعة=2): فشل المنتج p1 في إدراج 11 رغم توفر السعة (p1_ok={p1_ok}, p2_ok={p2_ok}, popped={popped:?})"
    );
    assert!(
        p2_ok,
        "انتهاك ثابت MPMC في LockFreeRingQueue (سعة=2): فشل المنتج p2 في إدراج 22 رغم توفر السعة (p1_ok={p1_ok}, p2_ok={p2_ok}, popped={popped:?})"
    );

    while let Some(v) = q.try_pop() {
        popped.push(v);
    }

    popped.sort_unstable();
    assert_eq!(
        popped,
        vec![11, 22],
        "انتهاك ثابت عدم الفقد والتكرار في LockFreeRingQueue: المُلاحظ={popped:?}، المتوقّع=[11, 22]"
    );
}

#[test]
fn loom_lock_free_ring_queue_enforces_capacity_and_single_delivery() {
    loom::model(|| {
        let q = Arc::new(LockFreeRingQueue::try_new(2).expect("valid loom capacity"));
        let q_p = Arc::clone(&q);
        let q_c = Arc::clone(&q);

        let producer = thread::spawn(move || {
            let mut pushed = Vec::new();
            for val in [77, 88, 99] {
                if q_p.try_push(val).is_ok() {
                    pushed.push(val);
                }
            }
            pushed
        });

        let consumer = thread::spawn(move || q_c.try_pop());

        let pushed = producer.join().unwrap();
        assert!(
            pushed.len() >= 2,
            "انتهاك ثابت السعة في LockFreeRingQueue (سعة=2): أول عنصرين يجب أن ينجح إدراجهما دائمًا (pushed={pushed:?})"
        );

        let mut received = Vec::new();
        if let Some(v) = consumer.join().unwrap() {
            received.push(v);
        }
        while let Some(v) = q.try_pop() {
            received.push(v);
        }

        assert_eq!(
            received, pushed,
            "انتهاك ثابت FIFO والتسليم الوحيد في LockFreeRingQueue: المستلَم={received:?}، المُدرَج={pushed:?}"
        );
    });
}
