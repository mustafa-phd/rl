//! خانات الإطارات المخصَّصة مسبقًا على الكومة (`FrameSlot` / `SlotHandle`) ومقبض الاستئجار التلقائي (`FrameLease`).
//!
//! يتيح هذا التصميم فصل تخزين الحمولة (`MAX_PAYLOAD_LEN` بايت) عن الطابور الحلقي `RingQueue`
//! بحيث لا يُنقل داخل الطابور سوى مقبض مضغوط بحجم 8 بايتات، بينما تُدار قائمة الخانات الحرة
//! والطابور الحلقي معًا تحت قفل حالة موحّد داخل `service::SharedState` دون قفل ثانٍ منفصل.

use std::fmt;
use std::sync::Arc;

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

/// مقبض خانة مضغوط (8 بايتات) يغلّف `Box<FrameSlot>` لنقله داخل `RingQueue` وقائمة الخانات الحرة.
pub(crate) struct SlotHandle(Box<FrameSlot>);

impl SlotHandle {
    pub(crate) fn new_boxed() -> Self {
        Self(FrameSlot::new_boxed())
    }

    pub(crate) fn as_ref(&self) -> &FrameSlot {
        &self.0
    }

    pub(crate) fn as_mut(&mut self) -> &mut FrameSlot {
        &mut self.0
    }
}

/// تخصيص `slot_count` خانة قابلة لإعادة الاستخدام مرة واحدة على الكومة عند تشغيل الخدمة.
pub(crate) fn allocate_slot_pool(slot_count: usize) -> Vec<SlotHandle> {
    let mut free_slots = Vec::with_capacity(slot_count);
    for _ in 0..slot_count {
        free_slots.push(SlotHandle::new_boxed());
    }
    free_slots
}

/// سمة داخلية لإعادة الخانة إلى القفل الموحّد في `SharedState<N>` عند إسقاط `FrameLease`
/// دون تقييد `FrameLease` بالمعامل الثابت `const N: usize`.
pub(crate) trait SlotReleaser: Send + Sync {
    fn release(&self, slot: SlotHandle);
}

/// مقبض استئجار تلقائي (RAII) لخانة إطار مخصَّصة مسبقًا على الكومة (`<= 32` بايتًا).
///
/// يتيح للمعالج قراءة الإطار دون نسخ، ويعيد الخانة تلقائيًا إلى قائمة الخانات الحرة داخل القفل
/// الموحّد عند إسقاطه (`Drop`) فور انتهاء `handler(frame).await` أو حتى عند حدوث `panic!`.
pub struct FrameLease {
    slot: Option<SlotHandle>,
    releaser: Arc<dyn SlotReleaser>,
}

impl FrameLease {
    pub(crate) fn from_parts(slot: SlotHandle, releaser: Arc<dyn SlotReleaser>) -> Self {
        Self {
            slot: Some(slot),
            releaser,
        }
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
            self.releaser.release(slot);
        }
    }
}
