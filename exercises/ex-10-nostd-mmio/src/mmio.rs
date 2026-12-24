//! التمرين 2 (درس 10.2): غلاف سجل العتاد المحاكى `VolatileReg<T, M>` (`MMIO`)
//! مع أوضاع وصول مختومة (`ReadOnly` / `WriteOnly` / `ReadWrite`).
//!
//! هذه هي الوحدة الوحيدة في الحزمة التي يُسمح فيها بـ `unsafe` المعزول
//! لعمليتَي القراءة والكتابة المتطايرتَين (`volatile`).

use core::marker::PhantomData;

mod sealed {
    /// سمة داخلية خاصة تمنع أي حزمة خارجية من حقن وضع وصول مصطنع في `VolatileReg<T, M>`.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر أوضاع الوصول لسجلات MMIO في الأوضاع الشرعية فقط.
///
/// ```compile_fail,E0277
/// use ex_10_nostd_mmio::{AccessMode, VolatileReg};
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
/// use ex_10_nostd_mmio::ReadOnly;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = ReadOnly(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadOnly(());

/// وضع وصول للكتابة فقط (صفر بايت، غير قابل للإنشاء خارج الحزمة).
///
/// ```compile_fail,E0423
/// use ex_10_nostd_mmio::WriteOnly;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = WriteOnly(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteOnly(());

/// وضع وصول للقراءة والكتابة معًا (صفر بايت، غير قابل للإنشاء خارج الحزمة).
///
/// ```compile_fail,E0423
/// use ex_10_nostd_mmio::ReadWrite;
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
/// من افتراض ثبات القيمة خلف `&self` أو حذف/دمج عمليات القراءة والكتابة، مع فرض صلاحيات الوصول
/// (`ReadOnly` / `WriteOnly` / `ReadWrite`) وقت الترجمة بصفر بايت إضافي.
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
///
/// ويمنع نظام الأنواع الكتابة إلى سجل [`ReadOnly`]:
///
/// ```compile_fail,E0599
/// use ex_10_nostd_mmio::{ReadOnly, VolatileReg};
///
/// let mut status: VolatileReg<u32, ReadOnly> = VolatileReg::new_read_only(0);
/// // ❌ خطأ ترجمة E0599: `write` غير متاحة على سجل `ReadOnly`
/// status.write(1);
/// ```
///
/// كما يمنع قراءة سجل [`WriteOnly`]:
///
/// ```compile_fail,E0599
/// use ex_10_nostd_mmio::{VolatileReg, WriteOnly};
///
/// let tx: VolatileReg<u32, WriteOnly> = VolatileReg::new_write_only(0);
/// // ❌ خطأ ترجمة E0599: `read` غير متاحة على سجل `WriteOnly`
/// let _ = tx.read();
/// ```
#[repr(transparent)]
pub struct VolatileReg<T, M: AccessMode = ReadWrite> {
    inner: cell::RegCell<T>,
    _mode: PhantomData<fn() -> M>,
}

impl<T: Copy> VolatileReg<T, ReadWrite> {
    /// يهيّئ سجلًا للقراءة والكتابة بقيمة ابتدائية.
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
            inner: cell::RegCell::new(init),
            _mode: PhantomData,
        }
    }
}

impl<T: Copy, M: Readable> VolatileReg<T, M> {
    /// اقرأ قيمة السجل بقراءة متطايرة (`volatile`) عبر مؤشّر `self.inner.get()`
    /// لمنع المحسّن من التخزين المؤقت أو دمج القراءات المتتالية.
    ///
    /// عقد الأمان: `UnsafeCell<T>` يوفّر مؤشّرًا صالحًا ومُحاذًى لـ `T: Copy`
    /// يجيز القراءة عبر `&self` دون سباق بيانات في الاستخدام أحادي الخيط أو المزامَن.
    pub fn read(&self) -> T {
        todo!("نفّذ القراءة المتطايرة من مؤشّر السجل داخل كتلة unsafe موثّقة بعقد SAFETY")
    }
}

impl<T: Copy, M: Writable> VolatileReg<T, M> {
    /// اكتب `val` إلى السجل بكتابة متطايرة (`volatile`) عبر مؤشّر `self.inner.get()`
    /// لمنع حذف الكتابات المتكرّرة كـ Dead Store.
    ///
    /// عقد الأمان: `&mut self` يضمن وصولًا حصريًا، و`UnsafeCell<T>` يوفّر مؤشّرًا
    /// صالحًا ومُحاذًى للكتابة.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn write(&mut self, val: T) {
        todo!("نفّذ الكتابة المتطايرة إلى مؤشّر السجل داخل كتلة unsafe موثّقة بعقد SAFETY")
    }
}

impl<T: Copy, M: Readable + Writable> VolatileReg<T, M> {
    /// نفّذ دورة قراءة-تعديل-كتابة (Read-Modify-Write) متطايرة دون استخدام `unsafe` مباشر:
    /// اقرأ القيمة الحالية عبر `self.read()`، مرّرها إلى `f`، ثم اكتب القيمة الناتجة عبر `self.write(...)`.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn modify<F>(&mut self, f: F)
    where
        F: FnOnce(T) -> T,
    {
        todo!("نفّذ دورة قراءة-تعديل-كتابة متطايرة باستخدام read ثم f ثم write")
    }
}

impl<M: Readable + Writable> VolatileReg<u32, M> {
    /// فعّل البتّات المحددة في `mask` عبر دورة قراءة-تعديل-كتابة `volatile` دون المساس بالبتّات الأخرى
    /// ودون استخدام `unsafe` مباشر (فوّض إلى `modify` أو `read`/`write`).
    ///
    /// يجب أن تكون العملية متكرّرة الأثر (**Idempotent**): تفعيل بتّ مفعّل مسبقًا لا يقلبه.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn set_bits(&mut self, mask: u32) {
        todo!("نفّذ تفعيل البتّات المحددة بدورة RMW متطايرة دون المساس ببقية البتّات")
    }

    /// صفّر البتّات المحددة في `mask` عبر دورة قراءة-تعديل-كتابة `volatile` مع الإبقاء على البتّات الأخرى سليمة
    /// ودون استخدام `unsafe` مباشر (فوّض إلى `modify` أو `read`/`write`).
    ///
    /// يجب أن تكون العملية متكرّرة الأثر (**Idempotent**): تصفير بتّ مصفّر مسبقًا لا يقلبه.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn clear_bits(&mut self, mask: u32) {
        todo!("نفّذ تصفير البتّات المحددة بدورة RMW متطايرة دون المساس ببقية البتّات")
    }
}

impl<M: Readable> VolatileReg<u32, M> {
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
        assert_eq!(size_of::<VolatileReg<u32, ReadOnly>>(), size_of::<u32>());
        assert_eq!(align_of::<VolatileReg<u32, ReadOnly>>(), align_of::<u32>());
        assert_eq!(size_of::<VolatileReg<u32, WriteOnly>>(), size_of::<u32>());
        assert_eq!(align_of::<VolatileReg<u32, WriteOnly>>(), align_of::<u32>());
        assert_eq!(size_of::<ReadOnly>(), 0);
        assert_eq!(size_of::<WriteOnly>(), 0);
        assert_eq!(size_of::<ReadWrite>(), 0);

        let status = VolatileReg::new_read_only(TX_READY);
        assert_eq!(status.read(), TX_READY);

        let mut tx = VolatileReg::new_write_only(0u32);
        {
            let guard = PollFlipGuard::install(tx.inner.raw_get(), 0, 0);
            tx.write(0xA5);
            assert_eq!(
                guard.polls(),
                1,
                "يجب أن تنفّذ `VolatileReg::write` وصولًا متطايرًا واحدًا إلى السجل"
            );
        }
        // SAFETY: اختبار داخلي أحادي الخيط يتحقق من وصول الكتابة المتطايرة داخل UnsafeCell.
        assert_eq!(unsafe { ptr::read_volatile(tx.inner.raw_get()) }, 0xA5);

        let mut ctrl = VolatileReg::new(0u32);
        {
            let guard = PollFlipGuard::install(ctrl.inner.raw_get(), 0, 0);
            ctrl.write(TX_READY);
            assert_eq!(
                guard.polls(),
                1,
                "يجب أن تنفّذ `write` عملية وصول واحدة فقط إلى السجل"
            );
        }
        assert_eq!(ctrl.read(), TX_READY);

        {
            let guard = PollFlipGuard::install(ctrl.inner.raw_get(), 0, 0);
            ctrl.modify(|bits| bits | ENABLE_IRQ);
            assert_eq!(
                guard.polls(),
                2,
                "يجب أن تنفّذ `modify` عمليتَي وصول متطايرتَين (قراءة ثم كتابة)"
            );
        }
        assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ);

        {
            let guard = PollFlipGuard::install(ctrl.inner.raw_get(), 0, 0);
            ctrl.set_bits(DMA_EN);
            assert_eq!(
                guard.polls(),
                2,
                "يجب أن تنفّذ `set_bits` عمليتَي وصول متطايرتَين (قراءة ثم كتابة)"
            );
        }
        assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);

        // التكرار (Idempotency): تفعيل بتّات مفعّلة مسبقًا لا يقلبها (يكشف أخطاء XOR/الجمع)
        ctrl.set_bits(TX_READY);
        assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);
        ctrl.set_bits(TX_READY | ENABLE_IRQ);
        assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);

        {
            let guard = PollFlipGuard::install(ctrl.inner.raw_get(), 0, 0);
            ctrl.clear_bits(ENABLE_IRQ);
            assert_eq!(
                guard.polls(),
                2,
                "يجب أن تنفّذ `clear_bits` عمليتَي وصول متطايرتَين (قراءة ثم كتابة)"
            );
        }
        assert_eq!(ctrl.read(), TX_READY | DMA_EN);

        // التكرار (Idempotency): تصفير بتّات مصفّرة مسبقًا لا يقلبها أو يغيّر البتّات المجاورة
        ctrl.clear_bits(ENABLE_IRQ);
        assert_eq!(ctrl.read(), TX_READY | DMA_EN);
        ctrl.clear_bits(1 << 7);
        assert_eq!(ctrl.read(), TX_READY | DMA_EN);

        // حارس منع الاختصارات على شيفرة الإنتاج في `src/mmio.rs` (بعد حجب التعليقات والنصوص وتجريد `#[cfg(test)]`)
        let parsed = parsed_mmio_source();

        if let Err(msg) = verify_volatile_read_write_guard("src/mmio.rs", &parsed) {
            panic!("{msg}");
        }

        let modify_body = parsed
            .unique_fn_body("src/mmio.rs", "modify")
            .expect("وجود تعريف وحيد لـ VolatileReg::modify");
        assert!(
            !modify_body.has_unsafe_block(),
            "انتهاك MMIO RMW: يُمنع استخدام كتلة `unsafe` مباشرة داخل `VolatileReg::modify`؛ فوّض إلى `read` و`write`."
        );
        assert!(
            modify_body.contains_call("read") && modify_body.contains_call("write"),
            "انتهاك MMIO RMW: يجب أن تستدعي `VolatileReg::modify` كلًا من `read` و`write`."
        );

        for rmw_fn in ["set_bits", "clear_bits"] {
            let body = parsed
                .unique_fn_body("src/mmio.rs", rmw_fn)
                .expect("وجود تعريف وحيد لدالة RMW");
            assert!(
                !body.has_unsafe_block(),
                "انتهاك MMIO RMW: يُمنع استخدام كتلة `unsafe` مباشرة داخل `VolatileReg::{rmw_fn}`؛ فوّض إلى `modify` أو `read`/`write`."
            );
            assert!(
                body.contains_call("modify")
                    || (body.contains_call("read") && body.contains_call("write")),
                "انتهاك MMIO RMW: يجب أن تفوّض `VolatileReg::{rmw_fn}` إلى `modify` أو إلى `read` و`write`."
            );
        }

        if let Err(msg) =
            ex_guard_kit::check_safety_comments_for_parsed(include_str!("mmio.rs"), &parsed)
        {
            panic!("src/mmio.rs: {msg}");
        }
    }

    fn parsed_mmio_source() -> ex_guard_kit::ParsedSource {
        ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("mmio.rs"))
    }

    fn verify_volatile_read_write_guard(
        file_label: &str,
        parsed: &ex_guard_kit::ParsedSource,
    ) -> Result<(), String> {
        if !parsed.fn_bodies("read_volatile").is_empty()
            || !parsed.fn_bodies("write_volatile").is_empty()
        {
            return Err(
                "انتهاك التظليل: يُمنع تعريف دالة محلية باسم `read_volatile` أو `write_volatile` في `src/mmio.rs`؛ استدعِ `core::ptr::read_volatile` و`core::ptr::write_volatile` (أو أساليب المؤشر) مباشرةً."
                    .to_string(),
            );
        }

        let read_body = parsed.unique_fn_body(file_label, "read")?;
        if read_body.has_local_binding("read_volatile")
            || read_body.has_local_binding("write_volatile")
        {
            return Err(
                "انتهاك التظليل: يُمنع ربط متغير أو إغلاق محلي باسم `read_volatile` أو `write_volatile` داخل `VolatileReg::read`."
                    .to_string(),
            );
        }
        if !read_body.contains_call_in_unsafe_block("read_volatile") {
            return Err(
                "انتهاك MMIO: يجب أن تستدعي `VolatileReg::read` الدالة `read_volatile(...)` داخل كتلة `unsafe { ... }` صريحة بدل فك المرجعية الخام."
                    .to_string(),
            );
        }
        if read_body.has_branch() || read_body.has_loop() {
            return Err(
                "انتهاك مسار التنفيذ: يُمنع إخفاء `read_volatile` خلف تفرّع شرطي أو حلقة داخل `VolatileReg::read`."
                    .to_string(),
            );
        }
        if !read_body.has_unsafe_call_with_all_tainted_args(&["read_volatile"], &[&["self"]]) {
            return Err(
                "انتهاك تدفّق MMIO: يجب أن يتدفّق مؤشّر السجل المشتق من `self` إلى استدعاء `read_volatile` داخل كتلة `unsafe { ... }` في `VolatileReg::read`."
                    .to_string(),
            );
        }

        let write_body = parsed.unique_fn_body(file_label, "write")?;
        if write_body.has_local_binding("write_volatile")
            || write_body.has_local_binding("read_volatile")
        {
            return Err(
                "انتهاك التظليل: يُمنع ربط متغير أو إغلاق محلي باسم `write_volatile` أو `read_volatile` داخل `VolatileReg::write`."
                    .to_string(),
            );
        }
        if !write_body.contains_call_in_unsafe_block("write_volatile") {
            return Err(
                "انتهاك MMIO: يجب أن تستدعي `VolatileReg::write` الدالة `write_volatile(...)` داخل كتلة `unsafe { ... }` صريحة بدل الكتابة غير المتطايرة."
                    .to_string(),
            );
        }
        if write_body.has_branch() || write_body.has_loop() {
            return Err(
                "انتهاك مسار التنفيذ: يُمنع إخفاء `write_volatile` خلف تفرّع شرطي أو حلقة داخل `VolatileReg::write`."
                    .to_string(),
            );
        }
        let write_params = write_body.param_names();
        let Some(val_param) = write_params.first().map(String::as_str) else {
            return Err(
                "انتهاك تدفّق MMIO: يجب أن تستقبل `VolatileReg::write` قيمة مُسمّاة لتمريرها إلى `write_volatile` داخل كتلة `unsafe { ... }`."
                    .to_string(),
            );
        };
        if !write_body
            .has_unsafe_call_with_all_tainted_args(&["write_volatile"], &[&["self"], &[val_param]])
        {
            return Err(
                "انتهاك تدفّق MMIO: يجب أن يتدفّق مؤشّر السجل المشتق من `self` والقيمة `val` معًا إلى استدعاء `write_volatile` واحد داخل كتلة `unsafe { ... }` في `VolatileReg::write`."
                    .to_string(),
            );
        }

        Ok(())
    }

    fn verify_volatile_wait_ready_guard(
        file_label: &str,
        parsed: &ex_guard_kit::ParsedSource,
    ) -> Result<(), String> {
        if !parsed.fn_bodies("spin_loop").is_empty() {
            return Err(
                "انتهاك التظليل: يُمنع تعريف دالة محلية باسم `spin_loop` في `src/mmio.rs`؛ استدعِ `core::hint::spin_loop()` مباشرةً."
                    .to_string(),
            );
        }
        let body = parsed.unique_fn_body(file_label, "wait_ready")?;
        if body.has_local_binding("spin_loop") {
            return Err(
                "انتهاك التظليل: يُمنع ربط متغير أو إغلاق محلي باسم `spin_loop` داخل `VolatileReg::wait_ready`."
                    .to_string(),
            );
        }
        if body.has_unsafe_block() || body.is_unsafe_fn() {
            return Err(
                "انتهاك عزل `unsafe`: يُمنع استخدام `unsafe` مباشرةً داخل `VolatileReg::wait_ready`؛ فوّض القراءة المتطايرة إلى `self.read()`."
                    .to_string(),
            );
        }
        if !body.contains_call("read") {
            return Err(
                "انتهاك MMIO: يجب أن تستدعي `VolatileReg::wait_ready` الدالة `self.read()` في دورة الاستطلاع."
                    .to_string(),
            );
        }
        if !body.contains_call("spin_loop") {
            return Err(
                "انتهاك الانتظار النشط: يجب استدعاء `core::hint::spin_loop()` داخل `VolatileReg::wait_ready`."
                    .to_string(),
            );
        }
        Ok(())
    }

    #[test]
    fn volatile_reg_wait_ready_respects_mask_and_poll_budget() {
        let status = VolatileReg::new_read_only(0u32);
        let shared: &VolatileReg<u32, ReadOnly> = &status;

        // عند max_polls == 0 يجب العودة فورًا بـ false دون تنفيذ أي قراءة للسجل
        {
            let guard = PollFlipGuard::install(shared.inner.raw_get(), 1, TX_READY);
            assert!(!shared.wait_ready(TX_READY, 0));
            assert_eq!(guard.polls(), 0);
        }

        // انتقال عتادي مؤجّل: ينقلب بتّ الجاهزية في الدورة الثالثة فقط (يسقط الحل الأحادي القراءة!)
        {
            let guard = PollFlipGuard::install(shared.inner.raw_get(), 3, TX_READY);
            assert!(shared.wait_ready(TX_READY, 5));
            assert_eq!(guard.polls(), 3);
        }

        // إعادة تصفير السجل واختبار استنفاد الميزانية قبل انقلاب البتّ (الدورة 5 > الميزانية 3)
        // SAFETY: `status.inner` هو `RegCell<u32>` حول `UnsafeCell<u32>` في اختبار أحادي الخيط.
        unsafe {
            ptr::write_volatile(shared.inner.raw_get(), 0u32);
        }
        {
            let guard = PollFlipGuard::install(shared.inner.raw_get(), 5, TX_READY);
            assert!(!shared.wait_ready(TX_READY, 3));
            assert_eq!(guard.polls(), 3);
        }

        // SAFETY: كتابة متطايرة عبر `UnsafeCell<u32>` في اختبار أحادي الخيط للتحقق من القناع الفوري.
        unsafe {
            ptr::write_volatile(shared.inner.raw_get(), TX_READY);
        }

        assert!(shared.wait_ready(TX_READY, 4));
        assert!(shared.wait_ready(TX_READY | DMA_EN, 4));
        assert!(!shared.wait_ready(DMA_EN, 4));
        assert!(!shared.wait_ready(TX_READY, 0));

        // حارس منع الاختصارات: التحقق من استدعاء `self.read()` و`spin_loop()` دون تظليل أو `unsafe` مباشر
        let parsed = parsed_mmio_source();

        if let Err(msg) = verify_volatile_wait_ready_guard("src/mmio.rs", &parsed) {
            panic!("{msg}");
        }
    }

    #[test]
    fn mmio_source_guards_reject_bypasses() {
        let valid_free_fn = ex_guard_kit::ParsedSource::parse_or_panic(
            r#"
            impl<T: Copy> VolatileReg<T> {
                pub fn read(&self) -> T {
                    let addr = self.inner.get();
                    // SAFETY: valid aligned pointer from UnsafeCell
                    unsafe { core::ptr::read_volatile(addr) }
                }
                pub fn write(&mut self, val: T) {
                    let addr = self.inner.get();
                    // SAFETY: exclusive valid aligned pointer from UnsafeCell
                    unsafe { core::ptr::write_volatile(addr, val) }
                }
                pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                    for _ in 0..max_polls {
                        if (self.read() & mask) != 0 {
                            return true;
                        }
                        core::hint::spin_loop();
                    }
                    false
                }
            }
            "#,
        );
        assert!(
            verify_volatile_read_write_guard("src/mmio.rs", &valid_free_fn).is_ok(),
            "يجب قبول التنفيذ المرجعي عبر core::ptr::read_volatile/write_volatile"
        );
        assert!(
            verify_volatile_wait_ready_guard("src/mmio.rs", &valid_free_fn).is_ok(),
            "يجب قبول التنفيذ المرجعي لـ VolatileReg::wait_ready مع الحلقة وفحص القناع"
        );

        let valid_ptr_methods = ex_guard_kit::ParsedSource::parse_or_panic(
            r#"
            impl<T: Copy> VolatileReg<T> {
                pub fn read(&self) -> T {
                    // SAFETY: valid aligned pointer from UnsafeCell
                    unsafe { self.inner.get().read_volatile() }
                }
                pub fn write(&mut self, value: T) {
                    // SAFETY: exclusive valid aligned pointer from UnsafeCell
                    unsafe { self.inner.get().write_volatile(value) }
                }
            }
            "#,
        );
        assert!(
            verify_volatile_read_write_guard("src/mmio.rs", &valid_ptr_methods).is_ok(),
            "يجب قبول التنفيذ المرجعي عبر أساليب المؤشر .read_volatile()/.write_volatile() مع إعادة تسمية المعامل"
        );

        ex_guard_kit::assert_guard_rejects_bypasses(
            "src/mmio.rs",
            |file_label, src| {
                let parsed = ex_guard_kit::ParsedSource::parse(src)?;
                verify_volatile_read_write_guard(file_label, &parsed)
            },
            &[
                (
                    "dead-branch read_volatile wrapper",
                    r#"
                    impl<T: Copy> VolatileReg<T> {
                        pub fn read(&self) -> T {
                            if false {
                                unsafe { return core::ptr::read_volatile(self.inner.get()); }
                            }
                            unsafe { *self.inner.get() }
                        }
                        pub fn write(&mut self, val: T) {
                            unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                        }
                    }
                    "#,
                ),
                (
                    "loop wrapper in write",
                    r#"
                    impl<T: Copy> VolatileReg<T> {
                        pub fn read(&self) -> T {
                            unsafe { core::ptr::read_volatile(self.inner.get()) }
                        }
                        pub fn write(&mut self, val: T) {
                            for _ in 0..0 {
                                unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                            }
                            unsafe { *self.inner.get() = val; }
                        }
                    }
                    "#,
                ),
                (
                    "local closure shadowing read_volatile",
                    r#"
                    impl<T: Copy> VolatileReg<T> {
                        pub fn read(&self) -> T {
                            let read_volatile = |p: *const T| unsafe { *p };
                            unsafe { read_volatile(self.inner.get()) }
                        }
                        pub fn write(&mut self, val: T) {
                            unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                        }
                    }
                    "#,
                ),
                (
                    "file-level fn write_volatile shadowing",
                    r#"
                    unsafe fn write_volatile<T>(p: *mut T, v: T) { unsafe { *p = v; } }
                    impl<T: Copy> VolatileReg<T> {
                        pub fn read(&self) -> T {
                            unsafe { core::ptr::read_volatile(self.inner.get()) }
                        }
                        pub fn write(&mut self, val: T) {
                            unsafe { write_volatile(self.inner.get(), val) }
                        }
                    }
                    "#,
                ),
                (
                    "dummy read_volatile without self dataflow",
                    r#"
                    impl<T: Copy> VolatileReg<T> {
                        pub fn read(&self) -> T {
                            let dummy = 0u32;
                            let _ = unsafe { core::ptr::read_volatile(&raw const dummy) };
                            unsafe { *self.inner.get() }
                        }
                        pub fn write(&mut self, val: T) {
                            unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                        }
                    }
                    "#,
                ),
                (
                    "split write_volatile calls separating self and val",
                    r#"
                    impl VolatileReg<u32> {
                        pub fn read(&self) -> u32 {
                            unsafe { core::ptr::read_volatile(self.inner.get()) }
                        }
                        pub fn write(&mut self, val: u32) {
                            let mut dummy = 0u32;
                            unsafe {
                                core::ptr::write_volatile(self.inner.get(), 0u32);
                                core::ptr::write_volatile(&raw mut dummy, val);
                            }
                        }
                    }
                    "#,
                ),
                (
                    "read_volatile outside unsafe block",
                    r#"
                    impl<T: Copy> VolatileReg<T> {
                        pub fn read(&self) -> T {
                            core::ptr::read_volatile(self.inner.get())
                        }
                        pub fn write(&mut self, val: T) {
                            unsafe { core::ptr::write_volatile(self.inner.get(), val) }
                        }
                    }
                    "#,
                ),
            ],
        );

        ex_guard_kit::assert_guard_rejects_bypasses(
            "src/mmio.rs",
            |file_label, src| {
                let parsed = ex_guard_kit::ParsedSource::parse(src)?;
                verify_volatile_wait_ready_guard(file_label, &parsed)
            },
            &[
                (
                    "file-level fn spin_loop shadowing",
                    r#"
                    fn spin_loop() {}
                    impl VolatileReg<u32> {
                        pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                            for _ in 0..max_polls {
                                if (self.read() & mask) != 0 { return true; }
                                spin_loop();
                            }
                            false
                        }
                    }
                    "#,
                ),
                (
                    "local closure shadowing spin_loop",
                    r#"
                    impl VolatileReg<u32> {
                        pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                            let spin_loop = || {};
                            for _ in 0..max_polls {
                                if (self.read() & mask) != 0 { return true; }
                                spin_loop();
                            }
                            false
                        }
                    }
                    "#,
                ),
                (
                    "direct unsafe block inside wait_ready",
                    r#"
                    impl VolatileReg<u32> {
                        pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                            for _ in 0..max_polls {
                                let v = unsafe { core::ptr::read_volatile(self.inner.get()) };
                                if (v & mask) != 0 { return true; }
                                let _ = self.read();
                                core::hint::spin_loop();
                            }
                            false
                        }
                    }
                    "#,
                ),
                (
                    "missing self.read() call in wait_ready",
                    r#"
                    impl VolatileReg<u32> {
                        pub fn wait_ready(&self, _mask: u32, max_polls: usize) -> bool {
                            for _ in 0..max_polls {
                                core::hint::spin_loop();
                            }
                            false
                        }
                    }
                    "#,
                ),
                (
                    "missing spin_loop() call in wait_ready",
                    r#"
                    impl VolatileReg<u32> {
                        pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
                            for _ in 0..max_polls {
                                if (self.read() & mask) != 0 { return true; }
                            }
                            false
                        }
                    }
                    "#,
                ),
            ],
        );
    }
}
