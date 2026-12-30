//! حوض خانات بشريحة كومة متصلة واحدة (`SlabStorage` / `SlotPool`) ومقبض فهرس خطّي حصري (`SlotIndex`)
//! ومقبض استئجار تلقائي ملموس (`FrameLease`) دون كائنات سمات (`dyn`) وبنسخ حمولة وحيد.
//!
//! يخصص [`SlabStorage`] شريحة متصلة واحدة `Box<[UnsafeCell<FrameSlot>]>` عند بدء التشغيل
//! بحمولة مضمّنة `[u8; MAX_PAYLOAD_LEN]` داخل كل خانة بدل التغليف المزدوج (`2 * N` تخصيصات)
//! وبدل تغليف كل خانة بـ `Mutex`، بينما يحمل [`RingQueue`](crate::queue::RingQueue) فهارس
//! [`SlotIndex`] خطّية (4 بايتات، ليست `Copy` ولا `Clone`) وتنسخ المهام المنتِجة حمولاتها مرةً
//! واحدةً خارج قفل قائمة الخانات الحرة وقفل الطابور الحلقي، ثم يستعير [`FrameLease`] الخانة
//! مباشرةً للقراءة فقط دون نسخة ثانية ودون `worker_scratch` أو تخصيص كومة احتياطي.

use std::cell::UnsafeCell;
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
        self.payload[..copy_len].copy_from_slice(&src[..copy_len]);
    }

    fn payload(&self) -> &[u8] {
        &self.payload[..self.len]
    }
}

/// فهرس خانة مضغوط (4 بايتات) يُنقل بالملكية الخطّية الحصرية (ليس `Copy` ولا `Clone`)
/// لعنونة خانة محددة داخل [`SlabStorage`] ونقلها عبر `RingQueue` وقائمة الخانات الحرة.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SlotIndex(u32);

impl SlotIndex {
    fn new(index: usize) -> Self {
        Self(index as u32)
    }

    fn as_usize(&self) -> usize {
        self.0 as usize
    }
}

/// مخزن شريحة متصلة واحدة (`Box<[UnsafeCell<FrameSlot>]>`) يخصص جميع الخانات `N + 1`
/// في تخصيص كومة متصل واحد عند بدء التشغيل بدل `2 * (N + 1)` تخصيصات متفرقة،
/// ويعتمد على الملكية الخطّية الحصرية لـ [`SlotIndex`] لإلغاء أقفال الخانات الفردية
/// والنسخة الثانية للحمولة.
pub(crate) struct SlabStorage {
    slots: Box<[UnsafeCell<FrameSlot>]>,
}

// SAFETY: `FrameSlot` is `Send + Sync` (pure POD fields: `FrameKind`, `u32`, `usize`, `[u8; 1024]`).
// `SlabStorage` never yields `&mut FrameSlot` or `&FrameSlot` without borrowing a unique linear
// `SlotIndex` token (`!Copy`, `!Clone`) minted once per slot index in `SlotPool::new`. Every
// cross-thread handoff of a `SlotIndex` passes through `state: Mutex<PoolState>` or
// `queue: Mutex<RingQueue<SlotIndex, N>>`, establishing release-acquire happens-before ordering
// between producer writes (`with_slot_mut`), worker reads (`slot_ref`), and subsequent reuse.
#[allow(unsafe_code)]
unsafe impl Sync for SlabStorage {}

impl SlabStorage {
    /// تخصيص شريحة متصلة واحدة تتسع لـ `slot_count` خانة.
    pub(crate) fn new(slot_count: usize) -> Self {
        assert!(
            slot_count <= u32::MAX as usize,
            "SlabStorage slot_count exceeds u32::MAX"
        );
        let mut slots = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            slots.push(UnsafeCell::new(FrameSlot::empty()));
        }
        Self {
            slots: slots.into_boxed_slice(),
        }
    }

    /// تنفيذ كتابة حصرية على الخانة المعنونة بـ `slot` دون حيازة أي قفل عام للقائمة أو الطابور.
    #[allow(unsafe_code)]
    fn with_slot_mut<F>(&self, slot: &mut SlotIndex, fill: F)
    where
        F: FnOnce(&mut FrameSlot),
    {
        if let Some(cell) = self.slots.get(slot.as_usize()) {
            // SAFETY: `SlotIndex` is linear (`!Copy`, `!Clone`) and minted once per index `< slots.len()`;
            // holding `&mut SlotIndex` acquired via `free_slots` Mutex guarantees exclusive, synchronized access.
            let slot_mut = unsafe { &mut *cell.get() };
            fill(slot_mut);
        }
    }

    /// استعارة الخانة المعنونة بـ `slot` للقراءة فقط مباشرةً من الشريحة المتصلة بصفر نسخ.
    #[allow(unsafe_code)]
    fn slot_ref(&self, slot: &SlotIndex) -> Option<&FrameSlot> {
        let cell = self.slots.get(slot.as_usize())?;
        // SAFETY: `FrameLease` owns the unique linear `SlotIndex` transferred through `RingQueue` Mutex
        // (release-acquire), so no writer can touch this in-bounds slot concurrently while `&FrameSlot` lives.
        Some(unsafe { &*cell.get() })
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.slots.len()
    }
}

/// الحالة المتزامنة الموحّدة لحوض الخانات وسعة الطابور داخل قفل واحد لمنع أي نافذة
/// حجز عابرة بين `reserved_len` وقائمة الفهارس الحرة `free_slots`.
pub(crate) struct PoolState {
    free_slots: Vec<SlotIndex>,
    reserved_len: usize,
    queue_capacity: usize,
}

/// حوض الخانات الملموس (غير مقيّد بـ `const N`) الذي يملك الشريحة المتصلة وحالة الفهارس
/// وسعة الطابور الموحّدة وإشعار توفر السعة، ليحمل [`FrameLease`] مقبضًا ملموسًا `Arc<SlotPool>`
/// دون أي `Arc<dyn SlotReleaser>` ودون `worker_scratch` أو نسخ ثانٍ للحمولة.
pub(crate) struct SlotPool {
    slab: SlabStorage,
    state: Mutex<PoolState>,
    space_available: Notify,
}

impl SlotPool {
    /// إنشاء حوض خانات بشريحة متصلة واحدة لـ `slot_count` خانة وسقف حجز `queue_capacity`.
    pub(crate) fn new(slot_count: usize, queue_capacity: usize) -> Arc<Self> {
        let slab = SlabStorage::new(slot_count);
        let mut free_slots = Vec::with_capacity(slot_count);
        for idx in 0..slot_count {
            free_slots.push(SlotIndex::new(idx));
        }
        Arc::new(Self {
            slab,
            state: Mutex::new(PoolState {
                free_slots,
                reserved_len: 0,
                queue_capacity,
            }),
            space_available: Notify::new(),
        })
    }

    fn lock_state(&self) -> MutexGuard<'_, PoolState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// حجز سعة طابور وسحب فهرس خانة حر في عملية ذرّية واحدة تحت قفل `PoolState`.
    /// لا يُعدَّل `reserved_len` ولا يُسحب أي فهرس إلا عند تحقق `reserved_len < queue_capacity`
    /// وتوفّر خانة حرة في آنٍ واحد.
    pub(crate) fn try_acquire_reserved(&self) -> Option<SlotIndex> {
        let mut state = self.lock_state();
        if state.reserved_len >= state.queue_capacity {
            return None;
        }
        let slot = state.free_slots.pop()?;
        state.reserved_len += 1;
        Some(slot)
    }

    /// نسخ الحمولة داخل الشريحة المتصلة مرةً واحدةً خارج قفل حوض الخانات وقفل الطابور الحلقي.
    pub(crate) fn write_slot<F>(&self, slot: &mut SlotIndex, fill: F)
    where
        F: FnOnce(&mut FrameSlot),
    {
        self.slab.with_slot_mut(slot, fill);
    }

    /// قراءة الخانة المملوكة لمقبض استئجار مباشر من الشريحة المتصلة بصفر نسخ وبلا قفل.
    fn read_slot(&self, slot: &SlotIndex) -> Option<&FrameSlot> {
        self.slab.slot_ref(slot)
    }

    /// تحرير حجز سعة طابور واحد عند إخراج العامل لفهرس من `RingQueue`،
    /// مع إيقاظ منتِج واحد فقط عندما تتوفر سعة طابور وخانة حرة معًا.
    pub(crate) fn release_capacity(&self) {
        let should_notify = {
            let mut state = self.lock_state();
            state.reserved_len = state.reserved_len.saturating_sub(1);
            state.reserved_len < state.queue_capacity && !state.free_slots.is_empty()
        };
        if should_notify {
            self.space_available.notify_one();
        }
    }

    /// إعادة فهرس الخانة إلى قائمة الفهارس الحرة عند إسقاط [`FrameLease`]،
    /// مع إيقاظ منتِج واحد فقط عندما تكون سعة الطابور غير ممتلئة (`reserved_len < queue_capacity`).
    pub(crate) fn release(&self, slot: SlotIndex) {
        let should_notify = {
            let mut state = self.lock_state();
            state.free_slots.push(slot);
            state.reserved_len < state.queue_capacity
        };
        if should_notify {
            self.space_available.notify_one();
        }
    }

    /// التراجع الذرّي لحارس الإدراج عند الذعر أو الإغلاق أو فشل النشر:
    /// يُنقص `reserved_len` ويعيد `SlotIndex` إلى قائمة الفهارس الحرة ويوقظ منتِجًا واحدًا.
    pub(crate) fn release_reserved_slot(&self, slot: SlotIndex) {
        let should_notify = {
            let mut state = self.lock_state();
            state.reserved_len = state.reserved_len.saturating_sub(1);
            state.free_slots.push(slot);
            state.reserved_len < state.queue_capacity
        };
        if should_notify {
            self.space_available.notify_one();
        }
    }

    /// بناء مقبض استئجار ملموس (`FrameLease`) للعامل بصفر نسخ وبصفر أقفال وبصفر تخصيصات كومة.
    pub(crate) fn materialize_lease(self: &Arc<Self>, slot: SlotIndex) -> FrameLease {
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
        self.lock_state().free_slots.len()
    }

    #[cfg(test)]
    pub(crate) fn reserved_len(&self) -> usize {
        self.lock_state().reserved_len
    }

    #[cfg(test)]
    pub(crate) fn try_lock_free_slots(
        &self,
    ) -> std::sync::TryLockResult<MutexGuard<'_, PoolState>> {
        self.state.try_lock()
    }

    #[cfg(test)]
    pub(crate) fn slab_len(&self) -> usize {
        self.slab.len()
    }
}

/// مقبض استئجار تلقائي (RAII) ملموس لخانة إطار مخصَّصة مسبقًا (`<= 24` بايتًا) دون `dyn` ودون نسخة ثانية.
///
/// يستعير الحمولة مباشرةً من الشريحة المتصلة [`SlabStorage`] بصفر نسخ وبصفر تخصيصات كومة
/// حتى عند تزامن جميع المقابض (`N + 1`) معًا، ويعيد `SlotIndex` تلقائيًا إلى [`SlotPool`]
/// عند إسقاطه (`Drop`) فور انتهاء `handler(frame).await` أو حتى عند حدوث `panic!`.
pub struct FrameLease {
    slot: Option<SlotIndex>,
    pool: Arc<SlotPool>,
}

const _: () = assert!(std::mem::size_of::<SlotIndex>() == 4);
const _: () = assert!(std::mem::size_of::<FrameLease>() <= 24);
const _: () = assert!(std::mem::size_of::<FrameLease>() <= 32);

impl FrameLease {
    fn slot_ref(&self) -> Option<&FrameSlot> {
        let slot = self.slot.as_ref()?;
        self.pool.read_slot(slot)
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

    /// استعارة شريحة الحمولة للقراءة فقط مباشرةً من الشريحة المتصلة (مضمونة الطول `<= MAX_PAYLOAD_LEN`).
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

    /// Pure-std concurrency test runnable under `cargo +nightly miri test --lib slot_pool`:
    /// verifies concurrent producer writes, worker multi-lease overlap, and `Drop` reuse
    /// across threads with zero UB or data races.
    #[test]
    fn slab_storage_concurrent_multi_lease_overlap_is_sound() {
        const CAP: usize = 3;
        const ROUNDS: u32 = 12;

        let pool = SlotPool::new(CAP + 1, CAP);
        let queue = Mutex::new(RingQueue::<SlotIndex, CAP>::new());

        thread::scope(|s| {
            let prod_pool = Arc::clone(&pool);
            let queue_ref = &queue;
            let producer = s.spawn(move || {
                for seq in 0..ROUNDS {
                    let mut slot = loop {
                        if let Some(slot) = prod_pool.try_acquire_reserved() {
                            break slot;
                        }
                        thread::yield_now();
                    };

                    let fill_byte = (seq as u8).wrapping_mul(17).wrapping_add(3);
                    let payload = [fill_byte; 64];
                    let frame_ref =
                        FrameRef::new(FrameKind::Telemetry, seq, &payload).expect("valid FrameRef");
                    prod_pool.write_slot(&mut slot, |dst| dst.write_from(frame_ref));

                    let mut pending = Some(slot);
                    loop {
                        let mut q = queue_ref
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
                let mut active: Vec<FrameLease> = Vec::with_capacity(CAP);
                while seen < ROUNDS {
                    let popped = {
                        let mut q = queue_ref
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        q.try_pop()
                    };
                    if let Some(slot) = popped {
                        worker_pool.release_capacity();
                        let lease = worker_pool.materialize_lease(slot);
                        assert_eq!(lease.kind(), FrameKind::Telemetry);
                        assert_eq!(lease.seq(), seen);
                        let expected_byte = (seen as u8).wrapping_mul(17).wrapping_add(3);
                        assert_eq!(lease.payload(), &[expected_byte; 64]);
                        active.push(lease);
                        seen += 1;

                        // Keep two leases alive simultaneously before releasing the oldest,
                        // proving overlapping reads on distinct slots + concurrent producer reuse.
                        if active.len() >= 2 {
                            for live in &active {
                                let b = (live.seq() as u8).wrapping_mul(17).wrapping_add(3);
                                assert_eq!(live.payload(), &[b; 64]);
                            }
                            let _released = active.remove(0);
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
        let s1 = pool.try_acquire_reserved().expect("first acquire succeeds");
        assert_eq!(pool.reserved_len(), 1);
        assert_eq!(pool.free_slots_len(), 1);

        // Queue capacity full -> must not pop the remaining free slot.
        assert!(pool.try_acquire_reserved().is_none());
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
            .expect("second acquire succeeds");
        pool.release_capacity();
        let lease2 = pool.materialize_lease(s2);
        assert_eq!(pool.reserved_len(), 0);
        assert_eq!(pool.free_slots_len(), 0);

        // No free slots -> try_acquire_reserved fails without transiently incrementing reserved_len.
        assert!(pool.try_acquire_reserved().is_none());
        assert_eq!(pool.reserved_len(), 0);
        assert_eq!(pool.free_slots_len(), 0);

        // Drop leases and verify atomic rollback helper.
        drop(lease1);
        drop(lease2);
        assert_eq!(pool.free_slots_len(), 2);
        assert_eq!(pool.reserved_len(), 0);

        let s3 = pool
            .try_acquire_reserved()
            .expect("acquire before rollback");
        assert_eq!(pool.reserved_len(), 1);
        assert_eq!(pool.free_slots_len(), 1);
        pool.release_reserved_slot(s3);
        assert_eq!(pool.reserved_len(), 0);
        assert_eq!(pool.free_slots_len(), 2);
    }
}
