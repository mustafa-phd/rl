use super::*;
use std::sync::Barrier;
use std::sync::atomic::AtomicBool;
use std::thread;

#[test]
fn bounded_counter_never_exceeds_max_under_contention() {
    let counter = BoundedCounter::new(50);
    let successes = AtomicUsize::new(0);
    let sum = AtomicUsize::new(0);
    let done = AtomicBool::new(false);

    thread::scope(|s| {
        let observer = s.spawn(|| {
            loop {
                let current = counter.current();
                assert!(
                    current <= 50,
                    "القيمة الحالية {current} يجب ألا تتجاوز السقف 50 أثناء التزاحم"
                );
                if done.load(Ordering::Acquire) {
                    break;
                }
                thread::yield_now();
            }
        });

        let mut workers = Vec::with_capacity(8);
        for _ in 0..8 {
            workers.push(s.spawn(|| {
                for _ in 0..30 {
                    if let Some(v) = counter.try_increment() {
                        assert!(
                            v >= 1 && v <= counter.max(),
                            "القيمة المُعادة {v} يجب أن تكون ضمن النطاق 1..={}",
                            counter.max()
                        );
                        successes.fetch_add(1, Ordering::Relaxed);
                        sum.fetch_add(v, Ordering::Relaxed);
                    }
                }
            }));
        }

        let worker_results: Vec<_> = workers.into_iter().map(|h| h.join()).collect();
        done.store(true, Ordering::Release);
        observer.join().unwrap();
        for result in worker_results {
            result.unwrap();
        }
    });

    assert_eq!(counter.current(), 50);
    assert_eq!(successes.load(Ordering::Relaxed), 50);
    assert_eq!(
        sum.load(Ordering::Relaxed),
        1275,
        "مجموع القيم الفريدة من 1 إلى 50 يجب أن يساوي 1275"
    );
    assert_eq!(counter.try_increment(), None);

    let zero_counter = BoundedCounter::new(0);
    assert_eq!(zero_counter.current(), 0);
    assert_eq!(zero_counter.try_increment(), None);
    assert_eq!(zero_counter.current(), 0);
}

#[test]
fn once_signal_publishes_value_across_threads() {
    let signal = OnceSignal::new();
    assert_eq!(signal.try_read(), None);

    thread::scope(|s| {
        let producer = s.spawn(|| {
            assert!(signal.publish(2024));
            assert!(!signal.publish(9999));
        });

        let consumer = s.spawn(|| {
            loop {
                if let Some(v) = signal.try_read() {
                    return v;
                }
                thread::yield_now();
            }
        });

        producer.join().unwrap();
        assert_eq!(consumer.join().unwrap(), 2024);
    });
}

#[test]
fn once_signal_publishes_zero_payload_across_threads() {
    let signal = OnceSignal::new();
    assert_eq!(signal.try_read(), None);

    thread::scope(|s| {
        let producer = s.spawn(|| {
            assert!(signal.publish(0));
            assert!(!signal.publish(1));
        });

        let consumer = s.spawn(|| {
            loop {
                if let Some(v) = signal.try_read() {
                    return v;
                }
                thread::yield_now();
            }
        });

        producer.join().unwrap();
        assert_eq!(consumer.join().unwrap(), 0);
    });

    assert_eq!(signal.try_read(), Some(0));
}

#[test]
fn once_signal_allows_exactly_one_winner_under_multi_producer_contention() {
    const PRODUCERS: usize = 8;
    const READERS: usize = 4;

    for round in 0..32 {
        let signal = OnceSignal::new();
        let barrier = Barrier::new(PRODUCERS + READERS);

        thread::scope(|s| {
            let signal_ref = &signal;
            let barrier_ref = &barrier;
            let mut producer_handles = Vec::with_capacity(PRODUCERS);
            for id in 0..PRODUCERS {
                let value = 1_000 + round * 100 + id;
                producer_handles.push(s.spawn(move || {
                    barrier_ref.wait();
                    if signal_ref.publish(value) {
                        Some(value)
                    } else {
                        None
                    }
                }));
            }

            let mut reader_handles = Vec::with_capacity(READERS);
            for _ in 0..READERS {
                reader_handles.push(s.spawn(move || {
                    barrier_ref.wait();
                    loop {
                        if let Some(v) = signal_ref.try_read() {
                            return v;
                        }
                        thread::yield_now();
                    }
                }));
            }

            let winners: Vec<usize> = producer_handles
                .into_iter()
                .filter_map(|h| h.join().unwrap())
                .collect();
            assert_eq!(winners.len(), 1, "يجب أن ينجح منتج واحد فقط في النشر");

            let expected = winners[0];
            for h in reader_handles {
                assert_eq!(
                    h.join().unwrap(),
                    expected,
                    "يجب أن يرى القارئ قيمة المنتج الفائز بالضبط"
                );
            }
            assert_eq!(signal.try_read(), Some(expected));
        });
    }
}

#[test]
fn drop_barrier_elects_exactly_one_last_owner() {
    let barrier = DropBarrier::new(16);
    let work_done = AtomicUsize::new(0);
    let last_owner_count = AtomicUsize::new(0);

    thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| {
                work_done.fetch_add(1, Ordering::Relaxed);
                if barrier.release_one() {
                    assert_eq!(
                        barrier.remaining(),
                        0,
                        "يجب أن يصل العداد إلى 0 عند انتخاب المالك الأخير"
                    );
                    assert_eq!(
                        work_done.load(Ordering::Relaxed),
                        16,
                        "يجب أن يرى المالك الأخير جميع أعمال الخيوط الـ 16 بعد Release و fence(Acquire)"
                    );
                    last_owner_count.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });

    assert_eq!(barrier.remaining(), 0);
    assert_eq!(last_owner_count.load(Ordering::Relaxed), 1);
}

#[test]
fn drop_barrier_sequential_boundary_counts() {
    let single = DropBarrier::new(1);
    assert_eq!(single.remaining(), 1);
    assert!(single.release_one());
    assert_eq!(single.remaining(), 0);

    let pair = DropBarrier::new(2);
    assert_eq!(pair.remaining(), 2);
    assert!(!pair.release_one());
    assert_eq!(pair.remaining(), 1);
    assert!(pair.release_one());
    assert_eq!(pair.remaining(), 0);
}
