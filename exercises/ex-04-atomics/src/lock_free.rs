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
#[path = "lock_free_tests.rs"]
mod tests;

#[cfg(all(loom, test))]
#[path = "lock_free_loom_tests.rs"]
mod loom_tests;

#[cfg(all(loom, test))]
#[test]
fn loom_lock_free_ring_queue_concurrent_producers_and_consumer() {
    loom::model(loom_tests::concurrent_producers_and_consumer_body);
}
