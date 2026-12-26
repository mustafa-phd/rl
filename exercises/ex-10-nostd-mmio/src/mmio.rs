//! التمرين 2 (درس 10.2): غلاف سجل العتاد المحاكى `VolatileReg<T, M>` (`MMIO`)
//! مع أوضاع وصول مختومة (`ReadOnly` / `WriteOnly` / `ReadWrite`).
//!
//! هذه هي الوحدة الوحيدة في الحزمة التي يُسمح فيها بـ `unsafe` المعزول
//! لعمليتَي القراءة والكتابة المتطايرتَين (`volatile`).

use core::marker::PhantomData;

mod sealed {
    /// سمة داخلية خاصة تمنع أي حزمة خارجية من حقن وضع وصول مصطنع في `VolatileReg<T, M>`.
    pub trait Sealed {}
    /// سمة داخلية خاصة تحصر عرض كلمات MMIO في الأنواع الصحيحة غير الموقّعة الصالحة لكل نمط بتّات.
    pub trait SealedWord {}
    impl SealedWord for u8 {}
    impl SealedWord for u16 {}
    impl SealedWord for u32 {}
    impl SealedWord for u64 {}
}

/// سمة مختومة (`Sealed Trait`) تحصر أنواع كلمات السجلات في [`VolatileReg`]
/// ضمن الأعداد الصحيحة غير الموقّعة (`u8`/`u16`/`u32`/`u64`) التي يكون كل نمط بتّات فيها صالحًا بلا فجوات قيم (`Niches`).
///
/// ```compile_fail,E0277
/// use ex_10_nostd_mmio::{MmioWord, VolatileReg};
///
/// #[derive(Clone, Copy)]
/// struct ForgedWord(u32);
/// // ❌ خطأ ترجمة E0277: `MmioWord` مختومة عبر `mod sealed` الخاص ولا يمكن تنفيذها خارج الحزمة
/// impl MmioWord for ForgedWord {}
/// let _ = core::mem::size_of::<VolatileReg<ForgedWord>>();
/// ```
pub trait MmioWord: Copy + sealed::SealedWord {}
impl MmioWord for u8 {}
impl MmioWord for u16 {}
impl MmioWord for u32 {}
impl MmioWord for u64 {}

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
///
/// ويمنع استخدام أنواع ذات فجوات قيم (`Niches`) مثل `bool` ككلمة سجل MMIO:
///
/// ```compile_fail,E0277
/// use ex_10_nostd_mmio::VolatileReg;
///
/// // ❌ خطأ ترجمة E0277: `bool` لا ينفّذ `MmioWord` المختومة لأن قراءة بتّات عتادية غير صالحة تُحدث UB
/// let _bad: VolatileReg<bool> = VolatileReg::new(false);
/// ```
#[repr(transparent)]
pub struct VolatileReg<T: MmioWord, M: AccessMode = ReadWrite> {
    inner: cell::RegCell<T>,
    _mode: PhantomData<fn() -> M>,
}

impl<T: MmioWord> VolatileReg<T, ReadWrite> {
    /// يهيّئ سجلًا للقراءة والكتابة بقيمة ابتدائية.
    pub const fn new(init: T) -> Self {
        Self::with_mode(init)
    }
}

impl<T: MmioWord> VolatileReg<T, ReadOnly> {
    /// يهيّئ سجلًا للقراءة فقط (`ReadOnly`) بقيمة ابتدائية.
    pub const fn new_read_only(init: T) -> Self {
        Self::with_mode(init)
    }
}

impl<T: MmioWord> VolatileReg<T, WriteOnly> {
    /// يهيّئ سجلًا للكتابة فقط (`WriteOnly`) بقيمة ابتدائية.
    pub const fn new_write_only(init: T) -> Self {
        Self::with_mode(init)
    }
}

impl<T: MmioWord, M: AccessMode> VolatileReg<T, M> {
    /// يهيّئ سجلًا بأي وضع وصول مختوم `M` بقيمة ابتدائية.
    pub const fn with_mode(init: T) -> Self {
        Self {
            inner: cell::RegCell::new(init),
            _mode: PhantomData,
        }
    }
}

impl<T: MmioWord, M: Readable> VolatileReg<T, M> {
    /// اقرأ قيمة السجل بقراءة متطايرة (`volatile`) عبر مؤشّر `self.inner.get()`
    /// لمنع المحسّن من التخزين المؤقت أو دمج القراءات المتتالية.
    ///
    /// عقد الأمان: `UnsafeCell<T>` يوفّر مؤشّرًا صالحًا ومُحاذًى لـ `T: MmioWord`
    /// يجيز القراءة عبر `&self` دون سباق بيانات في الاستخدام أحادي الخيط أو المزامَن.
    pub fn read(&self) -> T {
        todo!("نفّذ القراءة المتطايرة من مؤشّر السجل داخل كتلة unsafe موثّقة بعقد SAFETY")
    }
}

impl<T: MmioWord, M: Writable> VolatileReg<T, M> {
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

impl<T: MmioWord, M: Readable + Writable> VolatileReg<T, M> {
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
#[path = "mmio_tests.rs"]
mod tests;
