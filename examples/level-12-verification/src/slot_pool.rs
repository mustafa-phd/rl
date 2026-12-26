//! حوض خانات إطارات مخصَّص مسبقًا على الكومة (`FramePool`) ومقبض استئجار تلقائي (`FrameLease`).
//!
//! يتيح هذا التصميم فصل تخزين الحمولة (`MAX_PAYLOAD_LEN` بايت) عن الطابور الحلقي `RingQueue`
//! بحيث لا يُنقل داخل قفل الطابور سوى مقبض مضغوط بحجم 8 بايتات، وتُكتب بايتات الحمولة الفعلية
//! فقط خارج القفل دون تصفير 1024 بايتًا على الإطارات القصيرة أو الفارغة.

use std::fmt;
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

use crate::protocol::{Frame, FrameKind, FrameRef, MAX_PAYLOAD_LEN};

/// خانة تخزين إطار قابلة لإعادة الاستخدام مخصَّصة مسبقًا على الكومة (`MAX_PAYLOAD_LEN` بايت).
pub(crate) struct FrameSlot {
    kind: FrameKind,
    seq: u32,
    len: usize,
    payload: Box<[u8]>,
}

impl FrameSlot {
    /// إنشاء خانة فارغة مخصَّصة مباشرةً على الكومة دون حجز مصفوفة 1 KiB على المكدّس.
    fn new_boxed() -> Box<Self> {
        Box::new(Self {
            kind: FrameKind::Heartbeat,
            seq: 0,
            len: 0,
            payload: vec![0u8; MAX_PAYLOAD_LEN].into_boxed_slice(),
        })
    }

    /// كتابة بيانات الإطار داخل الخانة بنسخ `frame_ref.payload().len()` بايتًا فقط خارج قفل الطابور.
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

/// مقبض خانة مضغوط (8 بايتات) يغلّف `Box<FrameSlot>` لنقله داخل `RingQueue` وقائمة الخانات الحرة.
pub(crate) struct SlotHandle(Box<FrameSlot>);

impl SlotHandle {
    fn new_boxed() -> Self {
        Self(FrameSlot::new_boxed())
    }

    fn as_ref(&self) -> &FrameSlot {
        &self.0
    }

    fn as_mut(&mut self) -> &mut FrameSlot {
        &mut self.0
    }
}

/// حوض خانات إطارات مخصَّص مسبقًا مرة واحدة على الكومة عند تشغيل الخدمة (`CapstoneService::spawn`).
pub(crate) struct FramePool {
    free_slots: Mutex<Vec<SlotHandle>>,
    space_available: Arc<Notify>,
}

impl FramePool {
    /// تخصيص `slot_count` خانة قابلة لإعادة الاستخدام مرة واحدة على الكومة.
    pub(crate) fn new(slot_count: usize, space_available: Arc<Notify>) -> Self {
        let mut free_slots = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            free_slots.push(SlotHandle::new_boxed());
        }
        Self {
            free_slots: Mutex::new(free_slots),
            space_available,
        }
    }

    pub(crate) fn try_acquire(&self) -> Option<SlotHandle> {
        self.free_slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop()
    }

    fn release(&self, slot: SlotHandle) {
        {
            let mut free = self
                .free_slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            free.push(slot);
        }
        self.space_available.notify_one();
    }
}

/// مقبض استئجار تلقائي (RAII) لخانة إطار مخصَّصة مسبقًا على الكومة (`<= 32` بايتًا).
///
/// يتيح للمعالج قراءة الإطار دون نسخ، ويعيد الخانة تلقائيًا إلى حوض الخانات الحرة عند إسقاطه (`Drop`)
/// فور انتهاء `handler(frame).await` أو حتى عند حدوث `panic!`.
pub struct FrameLease {
    slot: Option<SlotHandle>,
    pool: Arc<FramePool>,
}

impl FrameLease {
    pub(crate) fn from_parts(slot: SlotHandle, pool: Arc<FramePool>) -> Self {
        Self {
            slot: Some(slot),
            pool,
        }
    }

    pub(crate) fn empty(pool: Arc<FramePool>) -> Self {
        Self { slot: None, pool }
    }

    pub(crate) fn slot_mut(&mut self) -> Option<&mut FrameSlot> {
        self.slot.as_mut().map(SlotHandle::as_mut)
    }

    pub(crate) fn into_slot(mut self) -> Option<SlotHandle> {
        self.slot.take()
    }

    /// نوع الإطار.
    pub fn kind(&self) -> FrameKind {
        self.slot
            .as_ref()
            .map_or(FrameKind::Heartbeat, |s| s.as_ref().kind)
    }

    /// رقم تسلسل الإطار.
    pub fn seq(&self) -> u32 {
        self.slot.as_ref().map_or(0, |s| s.as_ref().seq)
    }

    /// استعارة شريحة الحمولة للقراءة فقط (مضمونة الطول `<= MAX_PAYLOAD_LEN`).
    pub fn payload(&self) -> &[u8] {
        self.slot.as_ref().map_or(&[], |s| s.as_ref().payload())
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
