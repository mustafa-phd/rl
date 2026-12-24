//! الدرس 10.2: غلاف آمن لسجلات العتاد (`MMIO`) عبر `read_volatile`/`write_volatile`
//! مع أوضاع وصول مختومة (`ReadOnly` / `WriteOnly` / `ReadWrite`) وحاجز DMA.

use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{Ordering, fence};

mod sealed {
    /// سمة داخلية خاصة تمنع أي حزمة خارجية من حقن وضع وصول مصطنع في `VolatileReg<T, M>`.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر أوضاع الوصول لسجلات MMIO في الأوضاع الشرعية فقط.
///
/// ```compile_fail,E0277
/// use level_10_nostd::{AccessMode, VolatileReg};
///
/// struct ForgedMode;
/// // ❌ خطأ ترجمة E0277: `AccessMode` مختومة عبر `mod sealed` الخاص ولا يمكن تنفيذها خارج الحزمة
/// impl AccessMode for ForgedMode {}
/// let _ = core::mem::size_of::<VolatileReg<u32, ForgedMode>>();
/// ```
pub trait AccessMode: sealed::Sealed {}

/// سمة علامية مختومة للسجلات التي تسمح بالقراءة (`ReadOnly` و `ReadWrite`).
pub trait Readable: AccessMode {}

/// سمة علامية مختومة للسجلات التي تسمح بالكتابة (`WriteOnly` و `ReadWrite`).
pub trait Writable: AccessMode {}

/// وضع وصول للقراءة فقط (صفر بايت، غير قابل للإنشاء خارج الحزمة).
///
/// ```compile_fail,E0423
/// use level_10_nostd::ReadOnly;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = ReadOnly(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadOnly(());

/// وضع وصول للكتابة فقط (صفر بايت، غير قابل للإنشاء خارج الحزمة).
///
/// ```compile_fail,E0423
/// use level_10_nostd::WriteOnly;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = WriteOnly(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteOnly(());

/// وضع وصول للقراءة والكتابة معًا (صفر بايت، غير قابل للإنشاء خارج الحزمة).
///
/// ```compile_fail,E0423
/// use level_10_nostd::ReadWrite;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = ReadWrite(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadWrite(());

impl sealed::Sealed for ReadOnly {}
impl sealed::Sealed for WriteOnly {}
impl sealed::Sealed for ReadWrite {}

impl AccessMode for ReadOnly {}
impl AccessMode for WriteOnly {}
impl AccessMode for ReadWrite {}

impl Readable for ReadOnly {}
impl Readable for ReadWrite {}

impl Writable for WriteOnly {}
impl Writable for ReadWrite {}

/// غلاف سجل MMIO محاكى في الذاكرة (RAM) يعتمد على `UnsafeCell<T>` لمنع المحسّن (LLVM)
/// من افتراض ثبات القيمة خلف `&self` أو حذف/دمج القراءات والكتابات، مع فرض صلاحيات الوصول
/// (`ReadOnly` / `WriteOnly` / `ReadWrite`) وقت الترجمة بصفر بايت إضافي.
///
/// يثبت اختبار `compile_fail` أن `VolatileReg<u32>` هو `!Sync` ولا يمكن مشاركته عبر الخيوط بلا مزامنة:
///
/// ```compile_fail,E0277
/// use level_10_nostd::VolatileReg;
///
/// fn assert_sync<T: Sync>() {}
/// // ❌ خطأ ترجمة E0277: `VolatileReg<u32>` يحتوي `UnsafeCell<u32>` لذا هو `!Sync`
/// assert_sync::<VolatileReg<u32>>();
/// ```
///
/// كما يثبت أن الكتابة تتطلب مرجعًا حصريًا `&mut self` ولا تُقبل عبر مرجع مشترك `&self`:
///
/// ```compile_fail,E0596
/// use level_10_nostd::VolatileReg;
///
/// let reg = VolatileReg::new(0u32);
/// let shared: &VolatileReg<u32> = &reg;
/// // ❌ خطأ ترجمة E0596: `write` تتطلب `&mut self` لمنع الكتابة المتزامنة غير المنسّقة
/// shared.write(1);
/// ```
///
/// ويمنع نظام الأنواع الكتابة إلى سجل [`ReadOnly`]:
///
/// ```compile_fail,E0599
/// use level_10_nostd::{ReadOnly, VolatileReg};
///
/// let mut status: VolatileReg<u32, ReadOnly> = VolatileReg::new_read_only(0);
/// // ❌ خطأ ترجمة E0599: `write` غير متاحة على سجل `ReadOnly`
/// status.write(1);
/// ```
///
/// كما يمنع قراءة سجل [`WriteOnly`]:
///
/// ```compile_fail,E0599
/// use level_10_nostd::{VolatileReg, WriteOnly};
///
/// let tx: VolatileReg<u32, WriteOnly> = VolatileReg::new_write_only(0);
/// // ❌ خطأ ترجمة E0599: `read` غير متاحة على سجل `WriteOnly`
/// let _ = tx.read();
/// ```
#[repr(transparent)]
pub struct VolatileReg<T, M: AccessMode = ReadWrite> {
    inner: UnsafeCell<T>,
    _mode: PhantomData<fn() -> M>,
}

impl<T: Copy> VolatileReg<T, ReadWrite> {
    /// يهيّئ سجلًا للقراءة والكتابة بقيمة ابتدائية (مفيد للمحاكاة والاختبارات وكتل العتاد).
    pub const fn new(init: T) -> Self {
        Self::with_mode(init)
    }
}

impl<T: Copy> VolatileReg<T, ReadOnly> {
    /// يهيّئ سجلًا للقراءة فقط (`ReadOnly`) بقيمة ابتدائية.
    pub const fn new_read_only(init: T) -> Self {
        Self::with_mode(init)
    }
}

impl<T: Copy> VolatileReg<T, WriteOnly> {
    /// يهيّئ سجلًا للكتابة فقط (`WriteOnly`) بقيمة ابتدائية.
    pub const fn new_write_only(init: T) -> Self {
        Self::with_mode(init)
    }
}

impl<T: Copy, M: AccessMode> VolatileReg<T, M> {
    /// يهيّئ سجلًا بأي وضع وصول مختوم `M` بقيمة ابتدائية.
    pub const fn with_mode(init: T) -> Self {
        Self {
            inner: UnsafeCell::new(init),
            _mode: PhantomData,
        }
    }
}

impl<T: Copy, M: Readable> VolatileReg<T, M> {
    /// يقرأ قيمة السجل عبر `ptr::read_volatile` حتى لا يفترض المترجم ثباتها.
    pub fn read(&self) -> T {
        let addr: *const T = self.inner.get();
        // SAFETY: `self.inner.get()` يعيد مؤشرًا محاذى وصالحًا للقراءة لـ `T: Copy` داخل
        // `UnsafeCell<T>`، ما يسمح بقراءة التغييرات الداخلية/الخارجية عبر `&self` دون خرق قواعد الترادف.
        unsafe { ptr::read_volatile(addr) }
    }
}

impl<T: Copy, M: Writable> VolatileReg<T, M> {
    /// يكتب قيمة إلى السجل عبر `ptr::write_volatile` حتى لا تُحذف الكتابات المتكررة كـ Dead Store.
    pub fn write(&mut self, val: T) {
        let addr: *mut T = self.inner.get();
        // SAFETY: `&mut self` يضمن وصولًا حصريًا، و`self.inner.get()` يعيد مؤشر `*mut T` محاذى وصالحًا للكتابة.
        unsafe { ptr::write_volatile(addr, val) };
    }
}

impl<T: Copy, M: Readable + Writable> VolatileReg<T, M> {
    /// ينفّذ دورة قراءة-تعديل-كتابة (Read-Modify-Write) باستخدام عمليتَي `volatile`.
    pub fn modify<F>(&mut self, f: F)
    where
        F: FnOnce(T) -> T,
    {
        let next = f(self.read());
        self.write(next);
    }
}

impl<M: Readable + Writable> VolatileReg<u32, M> {
    /// يفعّل البتّات المحددة في `mask` (`val | mask`) عبر دورة قراءة-تعديل-كتابة `volatile`.
    pub fn set_bits(&mut self, mask: u32) {
        self.modify(|val| val | mask);
    }

    /// يصفّر البتّات المحددة في `mask` (`val & !mask`) عبر دورة قراءة-تعديل-كتابة `volatile`
    /// دون المساس ببقية البتّات.
    pub fn clear_bits(&mut self, mask: u32) {
        self.modify(|val| val & !mask);
    }
}

impl<M: Readable> VolatileReg<u32, M> {
    /// ينتظر جاهزية أي بت من `mask` ضمن سقف محاولات محدود `max_polls` لمنع التعليق الأبدي.
    ///
    /// يعيد `false` فورًا دون قراءة السجل إذا كان `max_polls == 0`.
    #[must_use]
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        for _ in 0..max_polls {
            if (self.read() & mask) != 0 {
                return true;
            }
            spin_loop();
        }
        false
    }
}

/// غلاف توافقي يفوّض إلى [`VolatileReg::wait_ready`] لانتظار جاهزية بتّات الحالة
/// على أي سجل قابل للقراءة (`ReadOnly` أو `ReadWrite`) ضمن سقف محاولات محدود.
#[must_use]
pub fn wait_ready<M: Readable>(
    status_reg: &VolatileReg<u32, M>,
    mask: u32,
    max_polls: usize,
) -> bool {
    status_reg.wait_ready(mask, max_polls)
}

/// حاجز محمول في نطاق المعالج (`fence(Ordering::SeqCst)` مثل `dmb ish` على AArch64)
/// يُستخدم كبديل تمثيلي (placeholder) لمحاكاة الذاكرة (RAM) واختبارات الوحدة فقط.
///
/// على عتاد DMA حقيقي (مثل ARM64 أو Cortex-M7)، هذا الحاجز **غير كافٍ** بمفرده؛
/// إذ تتطلب برامج التشغيل الفعلية **`dsb sy` أو `dsb osh`** لإتمام عمليات صيانة كاش البيانات
/// اليدوية (`D-Cache Clean`/`Invalidate`) قبل كتابة سجل الإطلاق أو قراءة البيانات،
/// بينما يُستخدم **`dmb oshst`** (مثل `dma_wmb()` في Linux) لترتيب الكتابات إلى مخازن DMA
/// المتماسكة أو غير القابلة للتخزين المؤقت (`Non-Cacheable`).
///
/// **تنبيه سمات الذاكرة (`MMU`/`MPU`):** لا يكفي `read_volatile`/`write_volatile` ولا حتى `dsb`
/// إذا كانت صفحة MMIO مُسقَطة بالخطأ كـ `Normal Cacheable` في جداول الصفحات؛ يجب تهيئتها كـ
/// **`Device-nGnRnE`** على ARM64 أو **`UC` (Uncacheable)** على x86 لمنع الكاش من دمج أو تأجيل الوصول.
pub fn dma_fence() {
    fence(Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    const TX_READY: u32 = 1 << 0;
    const ENABLE_IRQ: u32 = 1 << 1;
    const DMA_EN: u32 = 1 << 2;

    #[test]
    fn transparent_layout_matches_inner_register() {
        assert_eq!(size_of::<VolatileReg<u32>>(), size_of::<u32>());
        assert_eq!(align_of::<VolatileReg<u32>>(), align_of::<u32>());
        assert_eq!(size_of::<VolatileReg<u32, ReadOnly>>(), size_of::<u32>());
        assert_eq!(align_of::<VolatileReg<u32, ReadOnly>>(), align_of::<u32>());
        assert_eq!(size_of::<VolatileReg<u32, WriteOnly>>(), size_of::<u32>());
        assert_eq!(align_of::<VolatileReg<u32, WriteOnly>>(), align_of::<u32>());
        assert_eq!(size_of::<ReadOnly>(), 0);
        assert_eq!(size_of::<WriteOnly>(), 0);
        assert_eq!(size_of::<ReadWrite>(), 0);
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
    fn read_only_and_write_only_registers_enforce_access_modes() {
        let status = VolatileReg::new_read_only(TX_READY);
        assert_eq!(status.read(), TX_READY);
        assert!(status.wait_ready(TX_READY, 4));
        assert!(wait_ready(&status, TX_READY, 4));

        let mut tx = VolatileReg::new_write_only(0u8);
        tx.write(b'Z');
        // SAFETY: اختبار داخلي أحادي الخيط يتحقق من وصول الكتابة المتطايرة داخل UnsafeCell.
        let written = unsafe { ptr::read_volatile(tx.inner.get()) };
        assert_eq!(written, b'Z');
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
        assert!(wait_ready(&ready, 0b0100 | 0b1000, 10));
        assert!(!wait_ready(&busy, 0b0100, 10));
        assert!(!wait_ready(&ready, 0b0100, 0));

        dma_fence();
    }

    #[test]
    fn const_construction_initializes_register_value() {
        const fn make_ctrl() -> VolatileReg<u32> {
            VolatileReg::new(TX_READY | ENABLE_IRQ)
        }

        let ctrl = const { make_ctrl() };
        assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ);
    }

    #[test]
    fn transparent_layout_matches_multiple_register_widths() {
        assert_eq!(size_of::<VolatileReg<u8, ReadOnly>>(), size_of::<u8>());
        assert_eq!(align_of::<VolatileReg<u8, ReadOnly>>(), align_of::<u8>());
        assert_eq!(size_of::<VolatileReg<u8, WriteOnly>>(), size_of::<u8>());
        assert_eq!(align_of::<VolatileReg<u8, WriteOnly>>(), align_of::<u8>());
        assert_eq!(size_of::<VolatileReg<u8>>(), size_of::<u8>());
        assert_eq!(align_of::<VolatileReg<u8>>(), align_of::<u8>());
        assert_eq!(size_of::<VolatileReg<u32>>(), size_of::<u32>());
        assert_eq!(align_of::<VolatileReg<u32>>(), align_of::<u32>());
        assert_eq!(size_of::<VolatileReg<u64, ReadOnly>>(), size_of::<u64>());
        assert_eq!(align_of::<VolatileReg<u64, ReadOnly>>(), align_of::<u64>());
        assert_eq!(size_of::<VolatileReg<u64, WriteOnly>>(), size_of::<u64>());
        assert_eq!(align_of::<VolatileReg<u64, WriteOnly>>(), align_of::<u64>());
        assert_eq!(size_of::<VolatileReg<u64>>(), size_of::<u64>());
        assert_eq!(align_of::<VolatileReg<u64>>(), align_of::<u64>());
    }

    #[test]
    fn shared_reference_observes_interior_write_through_unsafe_cell() {
        let status = VolatileReg::new_read_only(0u32);
        let shared: &VolatileReg<u32, ReadOnly> = &status;

        assert_eq!(shared.read(), 0);
        assert!(!wait_ready(shared, TX_READY, 4));

        // SAFETY: `status.inner` هو `UnsafeCell<u32>`، لذا فالكتابة عبر `get()` أثناء وجود `&VolatileReg<u32, ReadOnly>`
        // سليمة ضمن اختبار أحادي الخيط دون أي وصول متزامن.
        unsafe {
            ptr::write_volatile(shared.inner.get(), TX_READY);
        }

        assert_eq!(shared.read(), TX_READY);
        assert!(wait_ready(shared, TX_READY, 4));
    }

    #[test]
    fn inherent_set_and_clear_bits_preserve_other_flags_and_handle_zero_mask() {
        let mut ctrl = VolatileReg::new(TX_READY);
        ctrl.set_bits(ENABLE_IRQ | DMA_EN);
        assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);

        // التكرار (Idempotency): تفعيل بتّات مفعّلة مسبقًا لا يقلبها (يكشف أخطاء XOR/الجمع)
        ctrl.set_bits(TX_READY);
        assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);
        ctrl.set_bits(TX_READY | ENABLE_IRQ);
        assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);

        ctrl.clear_bits(ENABLE_IRQ);
        assert_eq!(ctrl.read(), TX_READY | DMA_EN);

        // التكرار (Idempotency): تصفير بتّات مصفّرة مسبقًا لا يقلبها أو يغيّر البتّات المجاورة
        ctrl.clear_bits(ENABLE_IRQ);
        assert_eq!(ctrl.read(), TX_READY | DMA_EN);
        ctrl.clear_bits(1 << 7);
        assert_eq!(ctrl.read(), TX_READY | DMA_EN);

        ctrl.set_bits(0);
        assert_eq!(ctrl.read(), TX_READY | DMA_EN);

        ctrl.clear_bits(0);
        assert_eq!(ctrl.read(), TX_READY | DMA_EN);
    }

    #[test]
    fn inherent_wait_ready_respects_mask_poll_budget_and_interior_writes() {
        let status = VolatileReg::new(0u32);
        let shared: &VolatileReg<u32> = &status;

        assert!(!shared.wait_ready(TX_READY, 4));
        assert!(!shared.wait_ready(TX_READY, 0));

        // SAFETY: `status.inner` هو `UnsafeCell<u32>`، لذا فالكتابة عبر `get()` أثناء وجود `&VolatileReg<u32>`
        // سليمة ضمن اختبار أحادي الخيط دون أي وصول متزامن.
        unsafe {
            ptr::write_volatile(shared.inner.get(), TX_READY);
        }

        assert!(shared.wait_ready(TX_READY, 4));
        assert!(shared.wait_ready(TX_READY | DMA_EN, 4));
        assert!(!shared.wait_ready(DMA_EN, 4));
        assert!(!shared.wait_ready(TX_READY, 0));
    }
}
