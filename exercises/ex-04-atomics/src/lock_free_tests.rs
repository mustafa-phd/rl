use super::*;
use std::sync::atomic::AtomicBool;
use std::thread;

#[test]
fn lock_free_ring_queue_try_new_validates_bounds_without_panicking() {
    let ast = ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("lock_free.rs"));
    ast.assert_non_exhaustive("src/lock_free.rs", &["RingQueueError"])
        .expect("حارس #[non_exhaustive] على RingQueueError");

    assert_eq!(
        LockFreeRingQueue::try_new(0).err(),
        Some(RingQueueError::CapacityTooSmall {
            requested: 0,
            min: MIN_RING_CAPACITY,
        })
    );
    assert_eq!(
        LockFreeRingQueue::try_new(1).err(),
        Some(RingQueueError::CapacityTooSmall {
            requested: 1,
            min: MIN_RING_CAPACITY,
        })
    );
    assert_eq!(
        LockFreeRingQueue::try_new(MAX_RING_CAPACITY + 1).err(),
        Some(RingQueueError::CapacityTooLarge {
            requested: MAX_RING_CAPACITY + 1,
            max: MAX_RING_CAPACITY,
        })
    );
    let q = LockFreeRingQueue::try_new(MIN_RING_CAPACITY).expect("min capacity must succeed");
    assert_eq!(q.capacity(), MIN_RING_CAPACITY);
}

#[test]
fn lock_free_ring_queue_fifo_bounds_and_wraparound() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("lock_free.rs"))
        .expect("lock_free.rs must parse cleanly");
    assert!(
        !ast.contains_ident("Mutex") && !ast.contains_ident("RwLock"),
        "يُمنع استخدام Mutex أو RwLock داخل src/lock_free.rs؛ يجب تنفيذ الطابور خاليًا من الأقفال بالذرّيات فقط"
    );

    let q = LockFreeRingQueue::try_new(3).expect("valid capacity");
    assert_eq!(q.capacity(), 3);
    assert_eq!(q.try_pop(), None);

    assert_eq!(q.try_push(10), Ok(()));
    assert_eq!(q.try_push(20), Ok(()));
    assert_eq!(q.try_push(30), Ok(()));
    assert_eq!(q.try_push(40), Err(40));

    assert_eq!(q.try_pop(), Some(10));
    assert_eq!(q.try_push(40), Ok(()));
    assert_eq!(q.try_pop(), Some(20));
    assert_eq!(q.try_pop(), Some(30));
    assert_eq!(q.try_pop(), Some(40));
    assert_eq!(q.try_pop(), None);

    // التفاف متعدد الدورات (Wraparound)
    for round in 0..20usize {
        assert_eq!(q.try_push(100 + round), Ok(()));
        assert_eq!(q.try_pop(), Some(100 + round));
    }
}

#[test]
fn lock_free_ring_queue_mpmc_preserves_all_items_under_contention() {
    const PRODUCERS: usize = 4;
    const CONSUMERS: usize = 4;
    const ITEMS_PER_PRODUCER: usize = 200;
    const TOTAL: usize = PRODUCERS * ITEMS_PER_PRODUCER;

    let queue = LockFreeRingQueue::try_new(16).expect("valid capacity");
    let produced_done = AtomicBool::new(false);

    let mut consumed = Vec::with_capacity(TOTAL);
    thread::scope(|s| {
        let queue_ref = &queue;
        let done_ref = &produced_done;
        let mut prod_handles = Vec::with_capacity(PRODUCERS);
        for p in 0..PRODUCERS {
            prod_handles.push(s.spawn(move || {
                for i in 0..ITEMS_PER_PRODUCER {
                    let val = p * ITEMS_PER_PRODUCER + i + 1;
                    while queue_ref.try_push(val).is_err() {
                        thread::yield_now();
                    }
                }
            }));
        }

        let mut cons_handles = Vec::with_capacity(CONSUMERS);
        for _ in 0..CONSUMERS {
            cons_handles.push(s.spawn(move || {
                let mut local = Vec::new();
                loop {
                    if let Some(v) = queue_ref.try_pop() {
                        local.push(v);
                    } else if done_ref.load(Ordering::Acquire) {
                        while let Some(v) = queue_ref.try_pop() {
                            local.push(v);
                        }
                        break;
                    } else {
                        thread::yield_now();
                    }
                }
                local
            }));
        }

        for h in prod_handles {
            h.join().unwrap();
        }
        produced_done.store(true, Ordering::Release);

        for h in cons_handles {
            consumed.extend(h.join().unwrap());
        }
    });

    consumed.sort_unstable();
    let expected: Vec<usize> = (1..=TOTAL).collect();
    assert_eq!(
        consumed, expected,
        "يجب استلام جميع العناصر الفريدة دون فقدان أو تكرار تحت تزاحم MPMC"
    );
}
