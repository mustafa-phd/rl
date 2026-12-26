use super::*;
use crate::sync::{Arc, UnsafeCell, thread};

#[test]
fn loom_bounded_counter_never_exceeds_max() {
    loom::model(|| {
        let counter = Arc::new(BoundedCounter::new(2));
        let c1 = Arc::clone(&counter);
        let c2 = Arc::clone(&counter);

        let t1 = thread::spawn(move || {
            let mut wins = Vec::new();
            while let Some(v) = c1.try_increment() {
                wins.push(v);
            }
            wins
        });

        let t2 = thread::spawn(move || {
            let mut wins = Vec::new();
            while let Some(v) = c2.try_increment() {
                wins.push(v);
            }
            wins
        });

        let mut all = t1.join().unwrap();
        all.extend(t2.join().unwrap());
        all.sort_unstable();
        assert_eq!(
            all,
            vec![1, 2],
            "انتهاك ثابت BoundedCounter (max=2): القيم الممنوحة يجب أن تكون [1, 2] بالضبط دون تكرار أو تجاوز، المُلاحظ={all:?}"
        );
        assert_eq!(
            counter.current(),
            2,
            "انتهاك ثابت BoundedCounter: العداد النهائي يجب أن يساوي الحد الأقصى 2، المُلاحظ={}",
            counter.current()
        );
    });
}

#[test]
fn loom_once_signal_publishes_non_atomic_payload_with_release_acquire() {
    loom::model(|| {
        let signal = Arc::new(OnceSignal::new());
        let prod = Arc::clone(&signal);

        let producer = thread::spawn(move || {
            let first = prod.publish(0xCAFE_BABE);
            assert!(
                first,
                "انتهاك ثابت OnceSignal: أول عملية publish يجب أن تنجح (المُلاحظ={first})"
            );
            let second = prod.publish(0xDEAD_BEEF);
            assert!(
                !second,
                "انتهاك ثابت OnceSignal: ثاني عملية publish يجب أن تُرفَض (المُلاحظ={second})"
            );
        });

        if let Some(v) = signal.try_read() {
            assert_eq!(
                v, 0xCAFE_BABE,
                "انتهاك تزامن Release/Acquire في OnceSignal: القارئ رأى قيمة غير مكتملة/مخالفة (المُلاحظ={v:#X}، المتوقّع=0xCAFE_BABE)"
            );
        }

        producer.join().unwrap();
        let final_read = signal.try_read();
        assert_eq!(
            final_read,
            Some(0xCAFE_BABE),
            "انتهاك ثابت OnceSignal بعد اكتمال المنتج: المتوقّع=Some(0xCAFE_BABE)، المُلاحظ={final_read:?}"
        );
    });
}

#[test]
fn loom_once_signal_allows_single_winner_under_two_producers() {
    loom::model(|| {
        let signal = Arc::new(OnceSignal::new());
        let p1 = Arc::clone(&signal);
        let p2 = Arc::clone(&signal);

        let t1 = thread::spawn(move || p1.publish(11));
        let t2 = thread::spawn(move || p2.publish(22));

        let mid_read = signal.try_read();
        let w1 = t1.join().unwrap();
        let w2 = t2.join().unwrap();

        assert!(
            w1 ^ w2,
            "انتهاك ثابت الفائز الوحيد في OnceSignal: يجب أن ينجح منتج واحد فقط (w1={w1}, w2={w2})"
        );
        let expected = if w1 { 11 } else { 22 };
        if let Some(observed) = mid_read {
            assert_eq!(
                observed, expected,
                "انتهاك تزامن Release/Acquire في القراءة المتزامنة لـ OnceSignal: المُلاحظ={observed}، المتوقّع={expected} (w1={w1}, w2={w2})"
            );
        }
        let final_read = signal.try_read();
        assert_eq!(
            final_read,
            Some(expected),
            "انتهاك ثبات القيمة المنشورة في OnceSignal: المُلاحظ={final_read:?}، المتوقّع=Some({expected}) (w1={w1}, w2={w2})"
        );
    });
}

#[test]
fn loom_drop_barrier_synchronizes_non_atomic_writes_before_last_owner() {
    loom::model(|| {
        let barrier = Arc::new(DropBarrier::new(2));
        let cell_a = Arc::new(UnsafeCell::new(0usize));
        let cell_b = Arc::new(UnsafeCell::new(0usize));

        let b1 = Arc::clone(&barrier);
        let a1 = Arc::clone(&cell_a);
        let b_cell_1 = Arc::clone(&cell_b);

        let t1 = thread::spawn(move || {
            a1.with_mut(|ptr| {
                // SAFETY: الخيط t1 وحده يكتب في cell_a قبل استدعاء release_one.
                unsafe {
                    *ptr = 101;
                }
            });
            if b1.release_one() {
                let a_val = a1.with_mut(|ptr| {
                    // SAFETY: t1 هو المالك الأخير بعد Release -> fence(Acquire).
                    unsafe { *ptr }
                });
                let b_val = b_cell_1.with_mut(|ptr| {
                    // SAFETY: t1 هو المالك الأخير بعد Release -> fence(Acquire).
                    unsafe { *ptr }
                });
                assert_eq!(
                    (a_val, b_val),
                    (101, 202),
                    "انتهاك تزامن DropBarrier (Release -> fence(Acquire)) لدى t1 كمالك أخير: المُلاحظ=({a_val}, {b_val})، المتوقّع=(101, 202)"
                );
                true
            } else {
                false
            }
        });

        cell_b.with_mut(|ptr| {
            // SAFETY: الخيط الرئيسي وحده يكتب في cell_b قبل استدعاء release_one.
            unsafe {
                *ptr = 202;
            }
        });
        let main_last = if barrier.release_one() {
            let a_val = cell_a.with_mut(|ptr| {
                // SAFETY: الخيط الرئيسي هو المالك الأخير بعد Release -> fence(Acquire).
                unsafe { *ptr }
            });
            let b_val = cell_b.with_mut(|ptr| {
                // SAFETY: الخيط الرئيسي هو المالك الأخير بعد Release -> fence(Acquire).
                unsafe { *ptr }
            });
            assert_eq!(
                (a_val, b_val),
                (101, 202),
                "انتهاك تزامن DropBarrier (Release -> fence(Acquire)) لدى الخيط الرئيسي كمالك أخير: المُلاحظ=({a_val}, {b_val})، المتوقّع=(101, 202)"
            );
            true
        } else {
            false
        };

        let t1_last = t1.join().unwrap();
        assert!(
            t1_last ^ main_last,
            "انتهاك ثابت المالك الأخير الوحيد في DropBarrier: يجب انتخاب خيط واحد بالضبط (t1_last={t1_last}, main_last={main_last})"
        );
        assert_eq!(
            barrier.remaining(),
            0,
            "انتهاك ثابت عداد DropBarrier بعد تحرير المالكين: المُلاحظ={}",
            barrier.remaining()
        );
    });
}
