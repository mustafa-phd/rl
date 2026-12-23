//! التمرين 2 (درس 10.2): غلاف سجل العتاد المحاكى `VolatileReg<T>` (`MMIO`).
//!
//! هذه هي الوحدة الوحيدة في الحزمة التي يُسمح فيها بـ `unsafe` المعزول
//! لعمليتَي `ptr::read_volatile` و `ptr::write_volatile`.

use core::cell::UnsafeCell;
use core::ptr;

/// غلاف سجل MMIO محاكى في الذاكرة (RAM) يعتمد على `UnsafeCell<T>` لمنع المحسّن (LLVM)
/// من افتراض ثبات القيمة خلف `&self` أو حذف/دمج عمليات القراءة والكتابة.
///
/// ملاحظة معمارية: `UnsafeCell<T>` يجعل النوع `!Sync` تلقائيًا وهو سليم تحت Miri
/// لاختبارات المحاكاة؛ أما على عتاد Bare-Metal حقيقي فيُستخدم عنوان خام `*mut T`.
#[repr(transparent)]
pub struct VolatileReg<T>(UnsafeCell<T>);

impl<T: Copy> VolatileReg<T> {
    /// يهيّئ سجلًا بقيمة ابتدائية.
    pub const fn new(init: T) -> Self {
        Self(UnsafeCell::new(init))
    }

    /// يقرأ قيمة السجل عبر `ptr::read_volatile` لمنع التخزين المؤقت في سجل المعالج.
    pub fn read(&self) -> T {
        let addr: *const T = self.0.get();
        // SAFETY: `self.0.get()` يعيد مؤشرًا محاذى وصالحًا للقراءة لـ `T: Copy` داخل
        // `UnsafeCell<T>`، ما يجيز القراءة عبر `&self` حتى عند تغيّر القيمة داخليًا دون UB.
        unsafe { ptr::read_volatile(addr) }
    }

    /// يكتب قيمة إلى السجل عبر `ptr::write_volatile` لمنع حذف الكتابات المكررة كـ Dead Store.
    pub fn write(&mut self, val: T) {
        let addr: *mut T = self.0.get();
        // SAFETY: `&mut self` يضمن وصولًا حصريًا، و`self.0.get()` يعيد مؤشر `*mut T` محاذى وصالحًا للكتابة.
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

impl VolatileReg<u32> {
    /// فعّل البتّات المحددة في `mask` (`val | mask`) دون المساس بالبتّات الأخرى.
    ///
    /// تلميح: استخدم `self.modify(|val| val | mask)` لضمان قراءة وكتابة `volatile`.
    #[allow(unused_variables)]
    pub fn set_bits(&mut self, mask: u32) {
        todo!("فعّل بتّات mask عبر self.modify باستخدام read_volatile/write_volatile")
    }

    /// صفّر البتّات المحددة في `mask` (`val & !mask`) مع الإبقاء على البتّات الأخرى سليمة.
    ///
    /// تلميح: استخدم `self.modify(|val| val & !mask)`.
    #[allow(unused_variables)]
    pub fn clear_bits(&mut self, mask: u32) {
        todo!("صفّر بتّات mask عبر self.modify دون تغيير بقية البتّات")
    }

    /// انتظر جاهزية أي بت من `mask` ضمن سقف محاولات محدود `max_polls`.
    ///
    /// القواعد المطلوبة:
    /// - كرّر حتى `max_polls` مرة (إذا كان `max_polls == 0` فأعد `false` فورًا).
    /// - في كل دورة اقرأ السجل عبر `self.read()`؛ إذا كان `(val & mask) != 0` فأعد `true`.
    /// - وإلا استدعِ `core::hint::spin_loop()` لتخفيف ضغط خط الأنابيب أثناء الانتظار النشط.
    /// - عند استنفاد المحاولات أعد `false` لمنع التعليق الأبدي.
    #[allow(unused_variables)]
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        todo!("اقرأ السجل بـ self.read() حتى max_polls واستخدم core::hint::spin_loop()")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    const TX_READY: u32 = 1 << 0;
    const ENABLE_IRQ: u32 = 1 << 1;
    const DMA_EN: u32 = 1 << 2;

    #[test]
    fn volatile_reg_set_and_clear_bits_preserve_other_flags() {
        assert_eq!(size_of::<VolatileReg<u32>>(), size_of::<u32>());
        assert_eq!(align_of::<VolatileReg<u32>>(), align_of::<u32>());

        let mut ctrl = VolatileReg::new(TX_READY);
        ctrl.set_bits(ENABLE_IRQ | DMA_EN);
        assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);

        ctrl.clear_bits(ENABLE_IRQ);
        assert_eq!(ctrl.read(), TX_READY | DMA_EN);
    }

    #[test]
    fn volatile_reg_wait_ready_respects_mask_and_poll_budget() {
        let status = VolatileReg::new(0u32);
        let shared: &VolatileReg<u32> = &status;

        assert!(!shared.wait_ready(TX_READY, 4));
        assert!(!shared.wait_ready(TX_READY, 0));

        // SAFETY: `status.0` هو `UnsafeCell<u32>`، لذا فالكتابة عبر `get()` أثناء وجود
        // `&VolatileReg<u32>` سليمة تحت Miri ضمن اختبار أحادي الخيط دون وصول متزامن.
        unsafe {
            ptr::write_volatile(shared.0.get(), TX_READY);
        }

        assert!(shared.wait_ready(TX_READY, 4));
        assert!(shared.wait_ready(TX_READY | DMA_EN, 4));
        assert!(!shared.wait_ready(DMA_EN, 4));
        assert!(!shared.wait_ready(TX_READY, 0));
    }
}
