//! حوض خانات بشريحة كومة متصلة واحدة (`SlabStorage` / `SlotPool`) ومقبض فهرس مضغوط (`SlotIndex`)
//! ومقبض استئجار تلقائي ملموس (`FrameLease`) دون كائنات سمات (`dyn`) ودون `unsafe`.
//!
//! يخصص [`SlabStorage`] شريحة متصلة واحدة `Box<[Mutex<FrameSlot>]>` عند بدء التشغيل
//! بحمولة مضمّنة `[u8; MAX_PAYLOAD_LEN]` داخل كل خانة بدل التغليف المزدوج (`2 * N` تخصيصات)،
//! بينما يحمل [`RingQueue`](crate::queue::RingQueue) فهارس [`SlotIndex`] بحجم 4 بايتات فقط
//! وتنسخ المهام المنتِجة حمولاتها خارج قفل قائمة الخانات الحرة وقفل الطابور الحلقي.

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

    /// نسخ الحقول النشطة (`len` بايتًا فقط) إلى خانة وجهة معاد استخدامها.
    fn copy_into(&self, dst: &mut Self) {
        let copy_len = self.len.min(dst.payload.len());
        dst.kind = self.kind;
        dst.seq = self.seq;
        dst.len = copy_len;
        dst.payload[..copy_len].copy_from_slice(&self.payload[..copy_len]);
    }

    fn payload(&self) -> &[u8] {
        &self.payload[..self.len]
    }
}

/// فهرس خانة مضغوط (4 بايتات) يُنقل بالملكية الحصرية (ليس `Copy` ولا `Clone`)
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

/// مخزن شريحة متصلة واحدة (`Box<[Mutex<FrameSlot>]>`) يخصص جميع الخانات `N + 1`
/// في تخصيص كومة متصل واحد عند بدء التشغيل بدل `2 * (N + 1)` تخصيصات متفرقة.
pub(crate) struct SlabStorage {
    slots: Box<[Mutex<FrameSlot>]>,
}

impl SlabStorage {
    /// تخصيص شريحة متصلة واحدة تتسع لـ `slot_count` خانة.
    pub(crate) fn new(slot_count: usize) -> Self {
        let mut slots = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            slots.push(Mutex::new(FrameSlot::empty()));
        }
        Self {
            slots: slots.into_boxed_slice(),
        }
    }

    /// تنفيذ كتابة حصرية على الخانة المعنونة بـ `slot` دون حيازة أي قفل عام للقائمة أو الطابور.
    fn with_slot_mut<F>(&self, slot: &mut SlotIndex, fill: F)
    where
        F: FnOnce(&mut FrameSlot),
    {
        if let Some(cell) = self.slots.get(slot.as_usize()) {
            let mut guard = cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            fill(&mut guard);
        }
    }

    /// قراءة الخانة المعنونة بـ `slot` ونسخ حمولتها النشطة إلى مخزن العامل المعاد استخدامه.
    fn copy_slot_into(&self, slot: &SlotIndex, dst: &mut FrameSlot) {
        if let Some(cell) = self.slots.get(slot.as_usize()) {
            let guard = cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.copy_into(dst);
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.slots.len()
    }
}

/// حوض الخانات الملموس (غير مقيّد بـ `const N`) الذي يملك الشريحة المتصلة وقائمة الفهارس الحرة
/// ومخزن العامل المعاد استخدامه وإشعار توفر السعة، ليحمل [`FrameLease`] مقبضًا ملموسًا `Arc<SlotPool>`
/// دون أي `Arc<dyn SlotReleaser>` أو إرسال ديناميكي.
pub(crate) struct SlotPool {
    slab: SlabStorage,
    free_slots: Mutex<Vec<SlotIndex>>,
    worker_scratch: Mutex<Option<Box<FrameSlot>>>,
    space_available: Notify,
}

impl SlotPool {
    /// إنشاء حوض خانات بشريحة متصلة واحدة لـ `slot_count` خانة.
    pub(crate) fn new(slot_count: usize) -> Arc<Self> {
        let slab = SlabStorage::new(slot_count);
        let mut free_slots = Vec::with_capacity(slot_count);
        for idx in 0..slot_count {
            free_slots.push(SlotIndex::new(idx));
        }
        Arc::new(Self {
            slab,
            free_slots: Mutex::new(free_slots),
            worker_scratch: Mutex::new(Some(Box::new(FrameSlot::empty()))),
            space_available: Notify::new(),
        })
    }

    fn lock_free_slots(&self) -> MutexGuard<'_, Vec<SlotIndex>> {
        self.free_slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_worker_scratch(&self) -> MutexGuard<'_, Option<Box<FrameSlot>>> {
        self.worker_scratch
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// سحب فهرس خانة حر تحت قفل قصير لقائمة الفهارس الحرة فقط.
    pub(crate) fn try_acquire(&self) -> Option<SlotIndex> {
        self.lock_free_slots().pop()
    }

    /// نسخ الحمولة داخل الشريحة المتصلة خارج قفل قائمة الفهارس وقفل الطابور الحلقي.
    pub(crate) fn write_slot<F>(&self, slot: &mut SlotIndex, fill: F)
    where
        F: FnOnce(&mut FrameSlot),
    {
        self.slab.with_slot_mut(slot, fill);
    }

    /// إعادة فهرس الخانة إلى قائمة الفهارس الحرة وإيقاظ منتِج واحد ينتظر توفر سعة.
    pub(crate) fn release(&self, slot: SlotIndex) {
        {
            let mut free = self.lock_free_slots();
            free.push(slot);
        }
        self.space_available.notify_one();
    }

    /// بناء مقبض استئجار ملموس (`FrameLease`) للعامل مع إعادة استخدام مخزن القراءة صفري التخصيص.
    pub(crate) fn materialize_lease(self: &Arc<Self>, slot: SlotIndex) -> FrameLease {
        let mut backing = self
            .lock_worker_scratch()
            .take()
            .unwrap_or_else(|| Box::new(FrameSlot::empty()));
        self.slab.copy_slot_into(&slot, &mut backing);
        FrameLease {
            slot: Some(slot),
            backing: Some(backing),
            pool: Arc::clone(self),
        }
    }

    fn return_worker_scratch(&self, backing: Box<FrameSlot>) {
        let mut scratch = self.lock_worker_scratch();
        if scratch.is_none() {
            *scratch = Some(backing);
        }
    }

    pub(crate) fn space_available(&self) -> &Notify {
        &self.space_available
    }

    pub(crate) fn notify_space_available(&self) {
        self.space_available.notify_one();
    }

    pub(crate) fn notify_space_waiters(&self) {
        self.space_available.notify_waiters();
    }

    #[cfg(test)]
    pub(crate) fn free_slots_len(&self) -> usize {
        self.lock_free_slots().len()
    }

    #[cfg(test)]
    pub(crate) fn try_lock_free_slots(
        &self,
    ) -> std::sync::TryLockResult<MutexGuard<'_, Vec<SlotIndex>>> {
        self.free_slots.try_lock()
    }

    #[cfg(test)]
    pub(crate) fn slab_len(&self) -> usize {
        self.slab.len()
    }
}

/// مقبض استئجار تلقائي (RAII) ملموس لخانة إطار مخصَّصة مسبقًا (`<= 32` بايتًا) دون `dyn`.
///
/// يتيح للمعالج قراءة الإطار دون تخصيصات كومة في الحالة المستقرة (`AllocDelta::ZERO`)،
/// ويعيد `SlotIndex` تلقائيًا إلى [`SlotPool`] عند إسقاطه (`Drop`) فور انتهاء `handler(frame).await`
/// أو حتى عند حدوث `panic!`.
pub struct FrameLease {
    slot: Option<SlotIndex>,
    backing: Option<Box<FrameSlot>>,
    pool: Arc<SlotPool>,
}

const _: () = assert!(std::mem::size_of::<SlotIndex>() == 4);
const _: () = assert!(std::mem::size_of::<FrameLease>() <= 32);

impl FrameLease {
    /// نوع الإطار.
    pub fn kind(&self) -> FrameKind {
        self.backing
            .as_ref()
            .map_or(FrameKind::Heartbeat, |slot| slot.kind)
    }

    /// رقم تسلسل الإطار.
    pub fn seq(&self) -> u32 {
        self.backing.as_ref().map_or(0, |slot| slot.seq)
    }

    /// استعارة شريحة الحمولة للقراءة فقط (مضمونة الطول `<= MAX_PAYLOAD_LEN`).
    pub fn payload(&self) -> &[u8] {
        self.backing.as_ref().map_or(&[], |slot| slot.payload())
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
        if let Some(backing) = self.backing.take() {
            self.pool.return_worker_scratch(backing);
        }
        if let Some(slot) = self.slot.take() {
            self.pool.release(slot);
        }
    }
}
