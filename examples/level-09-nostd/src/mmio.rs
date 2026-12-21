//! الدرس 9.2: غلاف آمن لسجلات العتاد (`MMIO`) عبر `read_volatile`/`write_volatile` وحاجز DMA.

use core::hint::spin_loop;
use core::ptr;
use core::sync::atomic::{fence, Ordering};

/// غلاف سجل عتاد MMIO يمنع المحسّن (LLVM) من حذف أو دمج أو تخزين القراءات/الكتابات مؤقتًا.
#[repr(transparent)]
pub struct VolatileReg<T>(T);

impl<T: Copy> VolatileReg<T> {
    /// يهيّئ سجلًا بقيمة ابتدائية (مفيد للمحاكاة والاختبارات وكتل العتاد).
    pub const fn new(init: T) -> Self {
        Self(init)
    }

    /// يقرأ قيمة السجل عبر `ptr::read_volatile` حتى لا يفترض المترجم ثباتها.
    pub fn read(&self) -> T {
        let addr: *const T = &self.0;
        // SAFETY: `addr` محاذى وصالح للقراءة لـ `T: Copy` طوال مدة استعارة `&self`.
        unsafe { ptr::read_volatile(addr) }
    }

    /// يكتب قيمة إلى السجل عبر `ptr::write_volatile` حتى لا تُحذف الكتابات المتكررة كـ Dead Store.
    pub fn write(&mut self, val: T) {
        let addr: *mut T = &mut self.0;
        // SAFETY: `&mut self` يضمن وصولًا حصريًا ومحاذى وصالحًا للكتابة.
        unsafe { ptr::write_volatile(addr, val) };
    }

    /// ينفّذ دورة قراءة-تعديل-كتابة (Read-Modify-Write) باستخدام عمليتَي `volatile`.
    pub fn modify<F>(&mut self, f: F)
    where
        F: FnOnce(T) -> T,
    {
        let next = f(self.read());
        self.write(next);
    }
}

/// ينتظر جاهزية بتّات الحالة في سجل عتاد ضمن سقف محاولات محدود لمنع التعليق الأبدي.
pub fn wait_ready(status_reg: &VolatileReg<u32>, mask: u32, max_polls: usize) -> bool {
    for _ in 0..max_polls {
        if (status_reg.read() & mask) != 0 {
            return true;
        }
        spin_loop();
    }
    false
}

/// حاجز ذاكرة قوي قبل الكتابة لسجل إطلاق DMA (Doorbell) لضمان رؤية العتاد للبيانات.
pub fn dma_fence() {
    fence(Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    const TX_READY: u32 = 1 << 0;
    const ENABLE_IRQ: u32 = 1 << 1;

    #[test]
    fn transparent_layout_matches_inner_register() {
        assert_eq!(size_of::<VolatileReg<u32>>(), size_of::<u32>());
        assert_eq!(align_of::<VolatileReg<u32>>(), align_of::<u32>());
    }

    #[test]
    fn read_write_and_modify_preserve_bitflags() {
        let mut ctrl = VolatileReg::new(TX_READY);
        assert_ne!(ctrl.read() & TX_READY, 0);

        ctrl.modify(|bits| bits | ENABLE_IRQ);
        assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ);

        ctrl.write(0);
        assert_eq!(ctrl.read(), 0);
    }

    #[test]
    fn repeated_volatile_writes_keep_last_value() {
        let mut uart_tx = VolatileReg::new(0u8);
        uart_tx.write(b'A');
        uart_tx.write(b'A');
        assert_eq!(uart_tx.read(), b'A');
    }

    #[test]
    fn wait_ready_respects_mask_and_poll_budget() {
        let ready = VolatileReg::new(0b0100);
        let busy = VolatileReg::new(0b0000);

        assert!(wait_ready(&ready, 0b0100, 10));
        assert!(!wait_ready(&busy, 0b0100, 10));
        assert!(!wait_ready(&ready, 0b0100, 0));

        dma_fence();
    }
}
