//! # درس 4.3 (متقدم): طابور حلقي محدود خالٍ من الأقفال (`Lock-Free MPMC Ring Queue`) وفحص `loom`
//!
//! يطبّق هذا المختبر طابورًا حلقيًا محدود السعة متعدد المنتجين والمستهلكين (`Vyukov Bounded MPMC`)
//! بصفر `unsafe` (`#[forbid(unsafe_code)]`) وبصفر أقفال (`Mutex`/`RwLock`) عبر:
//! - رقم تسلسل ذرّي لكل خانة (`sequence: AtomicUsize`) يؤسس علاقة `Happens-Before` بين
//!   المنتج (`Release`) والمستهلك (`Acquire`).
//! - حجز الموضع ذرّيًا عبر حلقة `compare_exchange_weak` على `enqueue_pos` و `dequeue_pos`.
//! - التحقق الشامل من جميع التداخلات الممكنة للخيوط عبر `loom::model`.
//!
//! شغّل الاختبارات:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics lock_free::
//! RUSTFLAGS="--cfg loom" cargo test --profile loom --manifest-path exercises/Cargo.toml -p ex-04-atomics lock_free::
//! ```

#[allow(unused_imports)]
use crate::sync::{AtomicUsize, Ordering};

struct Slot {
    sequence: AtomicUsize,
    value: AtomicUsize,
}

/// طابور حلقي محدود خالٍ من الأقفال (`Vyukov Bounded MPMC Queue`) بصفر `unsafe`.
///
/// تعمل كل خانة `i` برقم تسلسل `sequence` يبدأ بالقيمة `i`:
/// - الخانة جاهزة للكتابة عند الموضع `pos` إذا كان `slot.sequence == pos`.
/// - الخانة جاهزة للقراءة عند الموضع `pos` إذا كان `slot.sequence == pos + 1`.
/// - بعد القراءة يُعاد تدوير الخانة بتعيين `slot.sequence = pos + capacity`.
pub struct LockFreeRingQueue {
    slots: Box<[Slot]>,
    capacity: usize,
    enqueue_pos: AtomicUsize,
    dequeue_pos: AtomicUsize,
}

impl LockFreeRingQueue {
    /// أنشئ طابورًا حلقيًا خاليًا من الأقفال بسعة `capacity` (يجب أن تكون `capacity >= 2` حتى يتميّز
    /// تسلسل الجاهزية للقراءة `pos + 1` عن تسلسل إعادة التدوير `pos + capacity`).
    pub fn new(capacity: usize) -> Self {
        assert!(capacity >= 2, "capacity must be at least 2");
        let slots: Vec<Slot> = (0..capacity)
            .map(|i| Slot {
                sequence: AtomicUsize::new(i),
                value: AtomicUsize::new(0),
            })
            .collect();
        Self {
            slots: slots.into_boxed_slice(),
            capacity,
            enqueue_pos: AtomicUsize::new(0),
            dequeue_pos: AtomicUsize::new(0),
        }
    }

    /// السعة الثابتة للطابور.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// حاول إدراج `value` في الطابور دون أقفال:
    ///
    /// - احجز موضع كتابة `pos` عبر `compare_exchange_weak` على `self.enqueue_pos` عندما يكون
    ///   `slot.sequence.load(Ordering::Acquire) == pos`.
    /// - إذا كان `seq < pos` (أي `diff < 0` بتعبير الأعداد الموقّعة) فالقناة ممتلئة: أعد `Err(value)`.
    /// - بعد حجز الموضع: اكتب `value` في `slot.value` ثم أعلن الجاهزية عبر
    ///   `slot.sequence.store(pos + 1, Ordering::Release)` وأعد `Ok(())`.
    pub fn try_push(&self, _value: usize) -> Result<(), usize> {
        let _ = (
            &self.slots,
            &self.enqueue_pos,
            self.slots[0].sequence.load(Ordering::Relaxed),
            self.slots[0].value.load(Ordering::Relaxed),
        );
        todo!("نفّذ الإدراج الخالي من الأقفال عبر compare_exchange_weak وترتيب Acquire/Release")
    }

    /// حاول سحب العنصر الأقدم من الطابور دون أقفال:
    ///
    /// - احجز موضع قراءة `pos` عبر `compare_exchange_weak` على `self.dequeue_pos` عندما يكون
    ///   `slot.sequence.load(Ordering::Acquire) == pos + 1`.
    /// - إذا كان `seq < pos + 1` فالقناة فارغة: أعد `None`.
    /// - بعد حجز الموضع: اقرأ `value` من `slot.value` ثم أعد تدوير الخانة عبر
    ///   `slot.sequence.store(pos + self.capacity, Ordering::Release)` وأعد `Some(value)`.
    pub fn try_pop(&self) -> Option<usize> {
        let _ = &self.dequeue_pos;
        todo!("نفّذ السحب الخالي من الأقفال عبر compare_exchange_weak وإعادة تدوير الخانة")
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    #[test]
    fn lock_free_ring_queue_fifo_bounds_and_wraparound() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("lock_free.rs"))
            .expect("lock_free.rs must parse cleanly");
        assert!(
            !ast.contains_ident("Mutex") && !ast.contains_ident("RwLock"),
            "يُمنع استخدام Mutex أو RwLock داخل src/lock_free.rs؛ يجب تنفيذ الطابور خاليًا من الأقفال بالذرّيات فقط"
        );

        let q = LockFreeRingQueue::new(3);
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

        let queue = LockFreeRingQueue::new(16);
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
}

#[cfg(all(loom, test))]
mod loom_tests {
    use super::*;
    use crate::sync::{Arc, thread};

    #[test]
    fn loom_lock_free_ring_queue_concurrent_producers_and_consumer() {
        loom::model(|| {
            let q = Arc::new(LockFreeRingQueue::new(2));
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
        });
    }

    #[test]
    fn loom_lock_free_ring_queue_enforces_capacity_and_single_delivery() {
        loom::model(|| {
            let q = Arc::new(LockFreeRingQueue::new(2));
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
}
