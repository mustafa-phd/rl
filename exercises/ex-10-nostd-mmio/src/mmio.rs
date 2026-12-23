//! التمرين 2 (درس 10.2): غلاف سجل العتاد المحاكى `VolatileReg<T>` (`MMIO`).
//!
//! هذه هي الوحدة الوحيدة في الحزمة التي يُسمح فيها بـ `unsafe` المعزول
//! لعمليتَي القراءة والكتابة المتطايرتَين (`volatile`).

mod cell {
    use core::cell::UnsafeCell;

    /// غلاف شفاف فوق `UnsafeCell<T>` يتيح في اختبارات الوحدة فقط حقن تغيّر مؤجّل
    /// للسجل عبر دورات الاستطلاع، بينما يُترجَم في `#![no_std]` إلى `UnsafeCell<T>` بلا أي كلفة.
    #[repr(transparent)]
    pub(super) struct RegCell<T>(UnsafeCell<T>);

    impl<T> RegCell<T> {
        pub(super) const fn new(init: T) -> Self {
            Self(UnsafeCell::new(init))
        }

        /// يعيد مؤشّرًا خامًا `*mut T` إلى القيمة داخل `UnsafeCell<T>`.
        #[allow(dead_code)]
        pub(super) fn get(&self) -> *mut T {
            #[cfg(test)]
            super::test_hooks::on_reg_access(self.0.get().cast::<()>());
            self.0.get()
        }

        #[cfg(test)]
        pub(super) fn raw_get(&self) -> *mut T {
            self.0.get()
        }
    }
}

/// غلاف سجل MMIO محاكى في الذاكرة (RAM) يعتمد على `UnsafeCell<T>` لمنع المحسّن (LLVM)
/// من افتراض ثبات القيمة خلف `&self` أو حذف/دمج عمليات القراءة والكتابة.
///
/// ملاحظة معمارية: `UnsafeCell<T>` يجعل النوع `!Sync` تلقائيًا وهو سليم تحت Miri
/// لاختبارات المحاكاة؛ أما على عتاد Bare-Metal حقيقي فيُستخدم عنوان خام `*mut T`.
///
/// يثبت اختبار `compile_fail` أن `VolatileReg<u32>` هو `!Sync` ولا يمكن مشاركته عبر الخيوط بلا مزامنة:
///
/// ```compile_fail,E0277
/// use ex_10_nostd_mmio::VolatileReg;
///
/// fn assert_sync<T: Sync>() {}
/// // ❌ خطأ ترجمة E0277: `VolatileReg<u32>` يحتوي `UnsafeCell<u32>` لذا هو `!Sync`
/// assert_sync::<VolatileReg<u32>>();
/// ```
///
/// كما يثبت أن الكتابة تتطلب مرجعًا حصريًا `&mut self` ولا تُقبل عبر مرجع مشترك `&self`:
///
/// ```compile_fail,E0596
/// use ex_10_nostd_mmio::VolatileReg;
///
/// let reg = VolatileReg::new(0u32);
/// let shared: &VolatileReg<u32> = &reg;
/// // ❌ خطأ ترجمة E0596: `write` تتطلب `&mut self` لمنع الكتابة المتزامنة غير المنسّقة
/// shared.write(1);
/// ```
#[repr(transparent)]
pub struct VolatileReg<T>(cell::RegCell<T>);

impl<T: Copy> VolatileReg<T> {
    /// يهيّئ سجلًا بقيمة ابتدائية.
    pub const fn new(init: T) -> Self {
        Self(cell::RegCell::new(init))
    }

    /// اقرأ قيمة السجل بقراءة متطايرة (`volatile`) عبر مؤشّر `self.0.get()`
    /// لمنع المحسّن من التخزين المؤقت أو دمج القراءات المتتالية.
    ///
    /// عقد الأمان: `UnsafeCell<T>` يوفّر مؤشّرًا صالحًا ومُحاذًى لـ `T: Copy`
    /// يجيز القراءة عبر `&self` دون سباق بيانات في الاستخدام أحادي الخيط أو المزامَن.
    pub fn read(&self) -> T {
        todo!("نفّذ القراءة المتطايرة من مؤشّر السجل داخل كتلة unsafe موثّقة بعقد SAFETY")
    }

    /// اكتب `val` إلى السجل بكتابة متطايرة (`volatile`) عبر مؤشّر `self.0.get()`
    /// لمنع حذف الكتابات المتكرّرة كـ Dead Store.
    ///
    /// عقد الأمان: `&mut self` يضمن وصولًا حصريًا، و`UnsafeCell<T>` يوفّر مؤشّرًا
    /// صالحًا ومُحاذًى للكتابة.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn write(&mut self, val: T) {
        todo!("نفّذ الكتابة المتطايرة إلى مؤشّر السجل داخل كتلة unsafe موثّقة بعقد SAFETY")
    }

    /// نفّذ دورة قراءة-تعديل-كتابة (Read-Modify-Write) متطايرة:
    /// اقرأ القيمة الحالية للسجل، مرّرها إلى `f`، ثم اكتب القيمة الناتجة متطايرًا.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn modify<F>(&mut self, f: F)
    where
        F: FnOnce(T) -> T,
    {
        todo!("نفّذ دورة قراءة-تعديل-كتابة متطايرة باستخدام read ثم f ثم write")
    }
}

impl VolatileReg<u32> {
    /// فعّل البتّات المحددة في `mask` عبر دورة قراءة-تعديل-كتابة `volatile` دون المساس بالبتّات الأخرى.
    ///
    /// يجب أن تكون العملية متكرّرة الأثر (**Idempotent**): تفعيل بتّ مفعّل مسبقًا لا يقلبه.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn set_bits(&mut self, mask: u32) {
        todo!("نفّذ تفعيل البتّات المحددة بدورة RMW متطايرة دون المساس ببقية البتّات")
    }

    /// صفّر البتّات المحددة في `mask` عبر دورة قراءة-تعديل-كتابة `volatile` مع الإبقاء على البتّات الأخرى سليمة.
    ///
    /// يجب أن تكون العملية متكرّرة الأثر (**Idempotent**): تصفير بتّ مصفّر مسبقًا لا يقلبه.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn clear_bits(&mut self, mask: u32) {
        todo!("نفّذ تصفير البتّات المحددة بدورة RMW متطايرة دون المساس ببقية البتّات")
    }

    /// انتظر جاهزية أي بت من `mask` ضمن سقف محاولات محدود `max_polls`.
    ///
    /// الثوابت المطلوبة:
    /// - إذا كان `max_polls == 0` فأعد `false` فورًا دون قراءة السجل.
    /// - في كل دورة استطلاع حتى `max_polls` اقرأ السجل عبر `self.read()` (لا ترفع المؤشّر
    ///   الخام خارج الحلقة) حتى يرصُد خطّاف الاختبار في `RegCell::get()` كل دورة استطلاع،
    ///   وأعد `true` فور تفعيل أي بت من `mask`.
    /// - استخدم إشارة تخفيف الانتظار النشط للمعالج بين الدورات، وأعد `false` عند استنفاد الميزانية لمنع التعليق الأبدي.
    #[must_use]
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        todo!("نفّذ الانتظار المحدود بـ max_polls مع قراءة متطايرة وتخفيف الانتظار النشط")
    }
}

#[cfg(test)]
mod test_hooks {
    use core::cell::Cell;
    use core::ptr;

    #[derive(Clone, Copy)]
    struct PollFlipHook {
        target: *mut (),
        flip_on_poll: usize,
        flip_value: u32,
        polls: usize,
    }

    std::thread_local! {
        static HOOK: Cell<Option<PollFlipHook>> = const { Cell::new(None) };
    }

    /// حارس RAII يثبّت خطّاف قلب بتّات العتاد المؤجّل على خيط الاختبار الحالي ويُزيله تلقائيًا عند الخروج أو الذعر.
    pub(super) struct PollFlipGuard;

    impl PollFlipGuard {
        pub(super) fn install(target: *mut u32, flip_on_poll: usize, flip_value: u32) -> Self {
            HOOK.with(|slot| {
                slot.set(Some(PollFlipHook {
                    target: target.cast::<()>(),
                    flip_on_poll,
                    flip_value,
                    polls: 0,
                }));
            });
            Self
        }

        pub(super) fn polls(&self) -> usize {
            HOOK.with(|slot| slot.get().map_or(0, |h| h.polls))
        }
    }

    impl Drop for PollFlipGuard {
        fn drop(&mut self) {
            HOOK.with(|slot| slot.set(None));
        }
    }

    pub(super) fn on_reg_access(ptr: *mut ()) {
        HOOK.with(|slot| {
            let Some(mut hook) = slot.get() else {
                return;
            };
            if !ptr::eq(ptr, hook.target) {
                return;
            }
            hook.polls += 1;
            let should_flip = hook.flip_on_poll > 0 && hook.polls == hook.flip_on_poll;
            slot.set(Some(hook));
            if should_flip {
                // SAFETY: `ptr` مشتق مباشرةً من `UnsafeCell<u32>::get()` للسجل نفسه ضمن
                // اختبار أحادي الخيط دون وصول متزامن، لذا فالكتابة المتطايرة هنا سليمة
                // تحت Stacked Borrows وTree Borrows وStrict Provenance.
                unsafe {
                    ptr::write_volatile(ptr.cast::<u32>(), hook.flip_value);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::test_hooks::PollFlipGuard;
    use super::*;
    use core::mem::{align_of, size_of};
    use core::ptr;

    const TX_READY: u32 = 1 << 0;
    const ENABLE_IRQ: u32 = 1 << 1;
    const DMA_EN: u32 = 1 << 2;

    #[test]
    fn volatile_reg_set_and_clear_bits_preserve_other_flags() {
        assert_eq!(size_of::<VolatileReg<u32>>(), size_of::<u32>());
        assert_eq!(align_of::<VolatileReg<u32>>(), align_of::<u32>());

        let mut ctrl = VolatileReg::new(0u32);
        ctrl.write(TX_READY);
        assert_eq!(ctrl.read(), TX_READY);

        ctrl.modify(|bits| bits | ENABLE_IRQ);
        assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ);

        ctrl.set_bits(DMA_EN);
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

        // حارس منع الاختصارات على شيفرة الإنتاج في `src/mmio.rs` (بعد حجب التعليقات والنصوص وتجريد `#[cfg(test)]`)
        let mmio_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("mmio.rs");
        let raw_src =
            std::fs::read_to_string(&mmio_path).expect("قراءة src/mmio.rs للتحقق من ثوابت MMIO");
        let prod_masked = rl_test_utils::source_guards::production_source(&raw_src);

        if let Err(msg) = crate::verify_unique_fn_calls(
            &prod_masked,
            "src/mmio.rs",
            "read",
            &[(
                "read_volatile",
                "انتهاك MMIO: يجب أن تستدعي `VolatileReg::read` الدالة `read_volatile(...)` بدل فك المرجعية الخام.",
            )],
        ) {
            panic!("{msg}");
        }

        if let Err(msg) = crate::verify_unique_fn_calls(
            &prod_masked,
            "src/mmio.rs",
            "write",
            &[(
                "write_volatile",
                "انتهاك MMIO: يجب أن تستدعي `VolatileReg::write` الدالة `write_volatile(...)` بدل الكتابة غير المتطايرة.",
            )],
        ) {
            panic!("{msg}");
        }

        if let Err(msg) =
            rl_test_utils::source_guards::check_safety_comments_for_unsafe_blocks(&raw_src)
        {
            panic!("src/mmio.rs: {msg}");
        }
    }

    #[test]
    fn volatile_reg_wait_ready_respects_mask_and_poll_budget() {
        let status = VolatileReg::new(0u32);
        let shared: &VolatileReg<u32> = &status;

        // عند max_polls == 0 يجب العودة فورًا بـ false دون تنفيذ أي قراءة للسجل
        {
            let guard = PollFlipGuard::install(shared.0.raw_get(), 1, TX_READY);
            assert!(!shared.wait_ready(TX_READY, 0));
            assert_eq!(guard.polls(), 0);
        }

        // انتقال عتادي مؤجّل: ينقلب بتّ الجاهزية في الدورة الثالثة فقط (يسقط الحل الأحادي القراءة!)
        {
            let guard = PollFlipGuard::install(shared.0.raw_get(), 3, TX_READY);
            assert!(shared.wait_ready(TX_READY, 5));
            assert_eq!(guard.polls(), 3);
        }

        // إعادة تصفير السجل واختبار استنفاد الميزانية قبل انقلاب البتّ (الدورة 5 > الميزانية 3)
        // SAFETY: `status.0` هو `RegCell<u32>` حول `UnsafeCell<u32>` في اختبار أحادي الخيط.
        unsafe {
            ptr::write_volatile(shared.0.raw_get(), 0u32);
        }
        {
            let guard = PollFlipGuard::install(shared.0.raw_get(), 5, TX_READY);
            assert!(!shared.wait_ready(TX_READY, 3));
            assert_eq!(guard.polls(), 3);
        }

        // SAFETY: كتابة متطايرة عبر `UnsafeCell<u32>` في اختبار أحادي الخيط للتحقق من القناع الفوري.
        unsafe {
            ptr::write_volatile(shared.0.raw_get(), TX_READY);
        }

        assert!(shared.wait_ready(TX_READY, 4));
        assert!(shared.wait_ready(TX_READY | DMA_EN, 4));
        assert!(!shared.wait_ready(DMA_EN, 4));
        assert!(!shared.wait_ready(TX_READY, 0));

        // حارس منع الاختصارات: التحقق من استدعاء `spin_loop()` داخل `VolatileReg::wait_ready`
        let mmio_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("mmio.rs");
        let raw_src =
            std::fs::read_to_string(&mmio_path).expect("قراءة src/mmio.rs للتحقق من spin_loop");
        let prod_masked = rl_test_utils::source_guards::production_source(&raw_src);

        if let Err(msg) = crate::verify_unique_fn_calls(
            &prod_masked,
            "src/mmio.rs",
            "wait_ready",
            &[(
                "spin_loop",
                "انتهاك الانتظار النشط: يجب استدعاء `core::hint::spin_loop()` داخل `VolatileReg::wait_ready`.",
            )],
        ) {
            panic!("{msg}");
        }
    }
}
