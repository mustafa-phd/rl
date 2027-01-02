//! حوض خانات آمن تمامًا يخصّص مسبقًا مقابض [`Box<FrameSlot>`] مملوكة (`SlotPool`)
//! ومقبض استئجار تلقائي ملموس (`FrameLease`) دون كائنات سمات (`dyn`) ودون أي `unsafe`
//! وبنسخ حمولة وحيد.
//!
//! يخصّص [`SlotPool::new`] عدد `slot_count` من الخانات المملوكة `Box<FrameSlot>` مرةً واحدةً
//! عند بدء التشغيل بحمولة مضمّنة `[u8; MAX_PAYLOAD_LEN]` داخل كل خانة بدل التغليف المزدوج
//! (`2 * N` تخصيصات) وبدل تغليف كل خانة بـ `Mutex`، بينما يحمل
//! [`RingQueue`](crate::queue::RingQueue) مقابض `Box<FrameSlot>` مباشرةً (8 بايتات، ملكية
//! حصرية يفرضها مدقّق الاستعارة وقت الترجمة) وتنسخ المهام المنتِجة حمولاتها مرةً واحدةً خارج قفل
//! قائمة الخانات الحرة وقفل الطابور الحلقي، ثم يمتلك [`FrameLease`] الخانة مباشرةً للقراءة فقط
//! بصفر نسخ إضافية وبصفر تخصيصات كومة في المسار الساخن.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::Notify;

use crate::protocol::{Frame, FrameKind, FrameRef, MAX_PAYLOAD_LEN};

/// خانة تخزين إطار قابلة لإعادة الاستخدام بحمولة مضمّنة ثابتة الحجم (`MAX_PAYLOAD_LEN` بايت)
/// دون أي تخصيص ثانوي (`Box<[u8]>`).
pub(crate) struct FrameSlot {
    kind: FrameKind,
    seq: u32,
    len: usize,
    payload: [u8; MAX_PAYLOAD_LEN],
}

impl FrameSlot {
    /// إنشاء خانة فارغة مهيأة بصفر بايتات نشطة.
    pub(crate) fn empty() -> Self {
        Self {
            kind: FrameKind::Heartbeat,
            seq: 0,
            len: 0,
            payload: [0u8; MAX_PAYLOAD_LEN],
        }
    }

    /// كتابة بيانات الإطار داخل الخانة بنسخ `frame_ref.payload().len()` بايتًا فقط دون تصفير كامل المخزن.
    pub(crate) fn write_from(&mut self, frame_ref: FrameRef<'_>) {
        let src = frame_ref.payload();
        let copy_len = src.len().min(self.payload.len());
        self.kind = frame_ref.kind();
        self.seq = frame_ref.seq();
        self.len = copy_len;
        if let (Some(dst), Some(src_slice)) =
            (self.payload.get_mut(..copy_len), src.get(..copy_len))
        {
            dst.copy_from_slice(src_slice);
        }
    }

    fn payload(&self) -> &[u8] {
        self.payload.get(..self.len).unwrap_or(&[])
    }
}

/// الحالة المتزامنة الموحّدة لحوض الخانات وسعة الطابور داخل قفل واحد لمنع أي نافذة
/// حجز عابرة بين `reserved_len` وقائمة الخانات الحرة `free_slots`، مع سقف `max_slots`
/// يضمن عدم نمو قائمة الخانات الحرة فوق سعتها المخصَّصة عند إعادة أي خانة زائدة.
pub(crate) struct PoolState {
    // كل خانة مخصَّصة مسبقًا داخل `Box<FrameSlot>` ليُنقَل مؤشرها (8 بايتات) عبر `RingQueue` و`FrameLease`
    // بصفر تخصيص وبلا نسخ 1 KiB عند السحب والإعادة.
    #[allow(clippy::vec_box)]
    free_slots: Vec<Box<FrameSlot>>,
    max_slots: usize,
    reserved_len: usize,
    queue_capacity: usize,
}

/// حوض الخانات الملموس (غير مقيّد بـ `const N`) الذي يملك الخانات المملوكة المخصَّصة مسبقًا
/// وحالة السعة الموحّدة وإشعار توفر السعة، ليحمل [`FrameLease`] مقبضًا ملموسًا `Arc<SlotPool>`
/// مع `Option<Box<FrameSlot>>` بحجم `16` بايتًا دون أي `dyn` ودون أي `unsafe`.
pub(crate) struct SlotPool {
    state: Mutex<PoolState>,
    space_available: Notify,
}

impl SlotPool {
    /// إنشاء حوض خانات يخصّص مسبقًا `slot_count` خانة `Box<FrameSlot>` وسقف حجز `queue_capacity`.
    pub(crate) fn new(slot_count: usize, queue_capacity: usize) -> Arc<Self> {
        let mut free_slots = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            free_slots.push(Box::new(FrameSlot::empty()));
        }
        Arc::new(Self {
            state: Mutex::new(PoolState {
                free_slots,
                max_slots: slot_count,
                reserved_len: 0,
                queue_capacity,
            }),
            space_available: Notify::new(),
        })
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, PoolState>, ()> {
        self.state.lock().map_err(|_| ())
    }

    /// حجز سعة طابور وسحب خانة `Box<FrameSlot>` حرة في عملية ذرّية واحدة تحت قفل `PoolState`.
    /// لا يُعدَّل `reserved_len` ولا تُسحب أي خانة إلا عند تحقق `reserved_len < queue_capacity`
    /// وتوفّر خانة حرة في آنٍ واحد.
    pub(crate) fn try_acquire_reserved(&self) -> Result<Option<Box<FrameSlot>>, ()> {
        let mut state = self.lock_state()?;
        if state.reserved_len >= state.queue_capacity {
            return Ok(None);
        }
        let Some(slot) = state.free_slots.pop() else {
            return Ok(None);
        };
        state.reserved_len += 1;
        Ok(Some(slot))
    }

    /// تحرير حجز سعة طابور واحد عند إخراج العامل لخانة من `RingQueue`،
    /// مع إيقاظ منتِج واحد فقط عندما تتوفر سعة طابور وخانة حرة معًا.
    pub(crate) fn release_capacity(&self) {
        let should_notify = match self.lock_state() {
            Ok(mut state) => {
                state.reserved_len = state.reserved_len.saturating_sub(1);
                state.reserved_len < state.queue_capacity && !state.free_slots.is_empty()
            }
            Err(()) => false,
        };
        if should_notify {
            self.space_available.notify_one();
        }
    }

    /// إعادة خانة `Box<FrameSlot>` إلى قائمة الخانات الحرة عند إسقاط [`FrameLease`]،
    /// مع إسقاط أي خانة زائدة خارج القفل إذا بلغت القائمة سقف `max_slots`، وإيقاظ منتِج واحد
    /// فقط عندما تُعاد الخانة وتكون سعة الطابور غير ممتلئة (`reserved_len < queue_capacity`).
    pub(crate) fn release(&self, slot: Box<FrameSlot>) {
        let (should_notify, excess) = match self.lock_state() {
            Ok(mut state) => {
                if state.free_slots.len() < state.max_slots {
                    state.free_slots.push(slot);
                    (state.reserved_len < state.queue_capacity, None)
                } else {
                    (false, Some(slot))
                }
            }
            Err(()) => (false, Some(slot)),
        };
        drop(excess);
        if should_notify {
            self.space_available.notify_one();
        }
    }

    /// التراجع الذرّي لحارس الإدراج عند الذعر أو الإغلاق أو فشل النشر:
    /// يُنقص `reserved_len` ويعيد `Box<FrameSlot>` إلى قائمة الخانات الحرة (أو يسقطها خارج القفل
    /// عند بلوغ سقف `max_slots`) ويوقظ منتِجًا واحدًا عند توفر سعة وخانة حرة معًا.
    pub(crate) fn release_reserved_slot(&self, slot: Box<FrameSlot>) {
        let (should_notify, excess) = match self.lock_state() {
            Ok(mut state) => {
                state.reserved_len = state.reserved_len.saturating_sub(1);
                let excess = if state.free_slots.len() < state.max_slots {
                    state.free_slots.push(slot);
                    None
                } else {
                    Some(slot)
                };
                (
                    state.reserved_len < state.queue_capacity && !state.free_slots.is_empty(),
                    excess,
                )
            }
            Err(()) => (false, Some(slot)),
        };
        drop(excess);
        if should_notify {
            self.space_available.notify_one();
        }
    }

    /// بناء مقبض استئجار ملموس (`FrameLease`) للعامل بصفر نسخ وبصفر أقفال وبصفر تخصيصات كومة.
    pub(crate) fn materialize_lease(self: &Arc<Self>, slot: Box<FrameSlot>) -> FrameLease {
        FrameLease {
            slot: Some(slot),
            pool: Arc::clone(self),
        }
    }

    pub(crate) fn space_available(&self) -> &Notify {
        &self.space_available
    }

    #[cfg(test)]
    pub(crate) fn notify_space_available(&self) {
        self.space_available.notify_one();
    }

    pub(crate) fn notify_space_waiters(&self) {
        self.space_available.notify_waiters();
    }

    #[cfg(test)]
    pub(crate) fn free_slots_len(&self) -> usize {
        self.lock_state()
            .expect("unpoisoned slot pool")
            .free_slots
            .len()
    }

    #[cfg(test)]
    pub(crate) fn reserved_len(&self) -> usize {
        self.lock_state()
            .expect("unpoisoned slot pool")
            .reserved_len
    }

    #[cfg(test)]
    pub(crate) fn try_lock_free_slots(
        &self,
    ) -> std::sync::TryLockResult<MutexGuard<'_, PoolState>> {
        self.state.try_lock()
    }

    #[cfg(test)]
    pub(crate) fn slab_len(&self) -> usize {
        self.lock_state().expect("unpoisoned slot pool").max_slots
    }
}

/// مقبض استئجار تلقائي (RAII) ملموس لخانة إطار مخصَّصة مسبقًا (`<= 24` بايتًا) دون `dyn` ودون نسخة ثانية.
///
/// يمتلك `Box<FrameSlot>` مباشرةً بصفر نسخ وبصفر تخصيصات كومة حتى عند تزامن جميع المقابض
/// (`N + 1`) معًا، ويعيد الخانة تلقائيًا إلى [`SlotPool`] عند إسقاطه (`Drop`) فور انتهاء
/// `handler(frame).await` أو حتى عند حدوث `panic!`.
pub struct FrameLease {
    slot: Option<Box<FrameSlot>>,
    pool: Arc<SlotPool>,
}

const _: () = assert!(std::mem::size_of::<FrameLease>() <= 24);
const _: () = assert!(std::mem::size_of::<FrameLease>() <= 32);

impl FrameLease {
    fn slot_ref(&self) -> Option<&FrameSlot> {
        self.slot.as_deref()
    }

    /// نوع الإطار.
    pub fn kind(&self) -> FrameKind {
        self.slot_ref()
            .map_or(FrameKind::Heartbeat, |slot| slot.kind)
    }

    /// رقم تسلسل الإطار.
    pub fn seq(&self) -> u32 {
        self.slot_ref().map_or(0, |slot| slot.seq)
    }

    /// استعارة شريحة الحمولة للقراءة فقط مباشرةً من الخانة المملوكة (مضمونة الطول `<= MAX_PAYLOAD_LEN`).
    pub fn payload(&self) -> &[u8] {
        self.slot_ref().map_or(&[], FrameSlot::payload)
    }

    /// استعارة عرض صفري النسخ (`Zero-Copy`) لهذا الإطار المستأجر.
    pub fn as_ref(&self) -> FrameRef<'_> {
        FrameRef::from_validated_parts(self.kind(), self.seq(), self.payload())
    }

    /// تحويل الإطار المستأجر إلى `Frame` مملوك مستقل عند الحاجة للاحتفاظ به بعد انتهاء المعالج.
    pub fn to_owned_frame(&self) -> Frame {
        self.as_ref().to_owned_frame()
    }
}

impl fmt::Debug for FrameLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameLease")
            .field("kind", &self.kind())
            .field("seq", &self.seq())
            .field("payload_len", &self.payload().len())
            .finish()
    }
}

impl Drop for FrameLease {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            self.pool.release(slot);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::RingQueue;
    use std::thread;

    /// Pure-std concurrency test runnable under Miri or standard `cargo test`:
    /// verifies concurrent producer writes, worker multi-lease overlap, and `Drop` reuse
    /// across threads with exclusive `Box<FrameSlot>` ownership.
    #[test]
    fn owned_box_pool_concurrent_multi_lease_overlap_is_sound() {
        const CAP: usize = 3;
        const ROUNDS: u32 = 12;

        let pool = SlotPool::new(CAP + 1, CAP);
        let queue = Mutex::new(RingQueue::<Box<FrameSlot>, CAP>::new());

        thread::scope(|s| {
            let prod_pool = Arc::clone(&pool);
            let queue_ref = &queue;
            let producer = s.spawn(move || {
                for seq in 0..ROUNDS {
                    let mut slot = loop {
                        if let Some(slot) = prod_pool.try_acquire_reserved().unwrap() {
                            break slot;
                        }
                        thread::yield_now();
                    };

                    let fill_byte = (seq as u8).wrapping_mul(17).wrapping_add(3);
                    let payload = [fill_byte; 64];
                    let frame_ref =
                        FrameRef::new(FrameKind::Telemetry, seq, &payload).expect("valid FrameRef");
                    slot.write_from(frame_ref);

                    let mut pending = Some(slot);
                    loop {
                        let mut q = queue_ref.lock().expect("unpoisoned test queue");
                        let candidate = pending.take().expect("pending slot");
                        match q.try_push(candidate) {
                            Ok(()) => break,
                            Err(returned) => {
                                pending = Some(returned);
                            }
                        }
                        drop(q);
                        thread::yield_now();
                    }
                }
            });

            let worker_pool = Arc::clone(&pool);
            let worker = s.spawn(move || {
                let mut seen = 0u32;
                let mut active: std::collections::VecDeque<FrameLease> =
                    std::collections::VecDeque::with_capacity(CAP);
                while seen < ROUNDS {
                    let popped = {
                        let mut q = queue_ref.lock().expect("unpoisoned test queue");
                        q.try_pop()
                    };
                    if let Some(slot) = popped {
                        worker_pool.release_capacity();
                        let lease = worker_pool.materialize_lease(slot);
                        assert_eq!(lease.kind(), FrameKind::Telemetry);
                        assert_eq!(lease.seq(), seen);
                        let expected_byte = (seen as u8).wrapping_mul(17).wrapping_add(3);
                        assert_eq!(lease.payload(), &[expected_byte; 64]);
                        active.push_back(lease);
                        seen += 1;

                        // Keep two leases alive simultaneously before releasing the oldest,
                        // proving overlapping reads on distinct owned slots + concurrent reuse.
                        if active.len() >= 2 {
                            for live in &active {
                                let b = (live.seq() as u8).wrapping_mul(17).wrapping_add(3);
                                assert_eq!(live.payload(), &[b; 64]);
                            }
                            let _released = active.pop_front();
                        }
                    } else {
                        thread::yield_now();
                    }
                }
                drop(active);
            });

            producer.join().expect("producer thread panicked");
            worker.join().expect("worker thread panicked");
        });

        assert_eq!(pool.slab_len(), CAP + 1);
        assert_eq!(pool.free_slots_len(), CAP + 1);
        assert_eq!(pool.reserved_len(), 0);
    }

    #[test]
    fn slot_pool_atomic_acquire_and_rollback_preserves_invariants() {
        let pool = SlotPool::new(2, 1);
        assert_eq!(pool.free_slots_len(), 2);
        assert_eq!(pool.reserved_len(), 0);

        // Acquire 1st slot: reserved_len == queue_capacity (1), 1 free slot remains.
        let s1 = pool
            .try_acquire_reserved()
            .unwrap()
            .expect("first acquire succeeds");
        assert_eq!(pool.reserved_len(), 1);
        assert_eq!(pool.free_slots_len(), 1);

        // Queue capacity full -> must not pop the remaining free slot.
        assert!(pool.try_acquire_reserved().unwrap().is_none());
        assert_eq!(pool.reserved_len(), 1);
        assert_eq!(pool.free_slots_len(), 1);

        // Worker dequeues s1 (releases capacity) while retaining lease -> reserved_len == 0, 1 free slot.
        pool.release_capacity();
        let lease1 = pool.materialize_lease(s1);
        assert_eq!(pool.reserved_len(), 0);
        assert_eq!(pool.free_slots_len(), 1);

        // Acquire 2nd slot, worker dequeues and retains lease -> 0 free slots, reserved_len == 0.
        let s2 = pool
            .try_acquire_reserved()
            .unwrap()
            .expect("second acquire succeeds");
        pool.release_capacity();
        let lease2 = pool.materialize_lease(s2);
        assert_eq!(pool.reserved_len(), 0);
        assert_eq!(pool.free_slots_len(), 0);

        // No free slots -> try_acquire_reserved fails without transiently incrementing reserved_len.
        assert!(pool.try_acquire_reserved().unwrap().is_none());
        assert_eq!(pool.reserved_len(), 0);
        assert_eq!(pool.free_slots_len(), 0);

        // Drop leases and verify atomic rollback helper.
        drop(lease1);
        drop(lease2);
        assert_eq!(pool.free_slots_len(), 2);
        assert_eq!(pool.reserved_len(), 0);

        let s3 = pool
            .try_acquire_reserved()
            .unwrap()
            .expect("acquire before rollback");
        assert_eq!(pool.reserved_len(), 1);
        assert_eq!(pool.free_slots_len(), 1);
        pool.release_reserved_slot(s3);
        assert_eq!(pool.reserved_len(), 0);
        assert_eq!(pool.free_slots_len(), 2);
    }

    #[test]
    fn cross_pool_slot_transfer_cannot_alias_or_exceed_max_slots() {
        let pool_a = SlotPool::new(2, 2);
        let pool_b = SlotPool::new(2, 2);

        // 1) Releasing a foreign slot into a full pool drops the excess instead of growing past max_slots.
        let mut from_a = pool_a
            .try_acquire_reserved()
            .unwrap()
            .expect("acquire from pool_a");
        let frame_a = FrameRef::new(FrameKind::Command, 11, b"from-pool-a").expect("valid frame");
        from_a.write_from(frame_a);
        pool_a.release_capacity();
        pool_b.release(from_a);
        assert_eq!(pool_b.free_slots_len(), 2);
        assert_eq!(pool_a.free_slots_len(), 1);

        // 2) Rolling back a foreign slot into a full pool also respects max_slots.
        let from_a_2 = pool_a
            .try_acquire_reserved()
            .unwrap()
            .expect("second acquire from pool_a");
        pool_b.release_reserved_slot(from_a_2);
        assert_eq!(pool_b.free_slots_len(), 2);
        assert_eq!(pool_b.reserved_len(), 0);
        assert_eq!(pool_a.free_slots_len(), 0);

        // 3) Concurrent leases across two independent pools remain strictly disjoint (no aliasing).
        let pool_c = SlotPool::new(2, 2);
        let pool_d = SlotPool::new(2, 2);
        thread::scope(|s| {
            let c = Arc::clone(&pool_c);
            let d = Arc::clone(&pool_d);
            let t1 = s.spawn(move || {
                let mut slot = c.try_acquire_reserved().unwrap().expect("acquire c");
                let frame =
                    FrameRef::new(FrameKind::Telemetry, 101, &[0xAAu8; 32]).expect("frame c");
                slot.write_from(frame);
                c.release_capacity();
                let lease = c.materialize_lease(slot);
                assert_eq!(lease.seq(), 101);
                assert_eq!(lease.payload(), &[0xAAu8; 32]);
                lease
            });
            let t2 = s.spawn(move || {
                let mut slot = d.try_acquire_reserved().unwrap().expect("acquire d");
                let frame =
                    FrameRef::new(FrameKind::Telemetry, 202, &[0x55u8; 32]).expect("frame d");
                slot.write_from(frame);
                d.release_capacity();
                let lease = d.materialize_lease(slot);
                assert_eq!(lease.seq(), 202);
                assert_eq!(lease.payload(), &[0x55u8; 32]);
                lease
            });
            let lease_c = t1.join().expect("thread c");
            let lease_d = t2.join().expect("thread d");
            assert_eq!(lease_c.payload(), &[0xAAu8; 32]);
            assert_eq!(lease_d.payload(), &[0x55u8; 32]);
            assert_ne!(lease_c.payload().as_ptr(), lease_d.payload().as_ptr());
            drop(lease_c);
            drop(lease_d);
        });

        assert_eq!(pool_c.free_slots_len(), 2);
        assert_eq!(pool_d.free_slots_len(), 2);
        assert_eq!(pool_c.reserved_len(), 0);
        assert_eq!(pool_d.reserved_len(), 0);
    }

    #[test]
    fn poisoned_slot_pool_fails_closed_without_panicking_on_release() {
        let pool = SlotPool::new(2, 1);
        let slot = pool.try_acquire_reserved().unwrap().expect("initial slot");
        let poisoned = Arc::clone(&pool);
        let _ = thread::spawn(move || {
            let _guard = poisoned.state.lock().unwrap();
            panic!("inject slot pool poison");
        })
        .join();

        assert!(pool.try_acquire_reserved().is_err());
        pool.release_capacity();
        pool.release_reserved_slot(slot);
    }
}
