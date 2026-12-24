use std::fmt;
use std::marker::PhantomData;
use std::mem;
use std::ops::Deref;
use std::ptr::NonNull;

/// مؤشر خام موسوم (`Tagged Pointer`) يعتمد واجهات **Strict Provenance** المستقرة في Rust 1.84
/// (`addr` و `with_addr` و `map_addr`) لتخزين بتّات وصفية داخل البتّات الدنيا لمؤشر [`NonNull<T>`]
/// محاذٍ دون أي تحويل ذهابًا وإيابًا عبر `as usize as *const T`.
///
/// يقتصر هذا النوع على مسارات المؤشرات الخام (`NonNull<T>`) مع قراءة مقيدة النطاق عبر
/// [`Self::with_ref`] لمنع تسريب مدة صلاحية غير مقيدة (`Unbounded Lifetime`).
/// أمّا لوسم مراجع Rust المستعارة `&'a T` بأمان دون `unsafe` عند القراءة، فاستخدم [`TaggedRef`].
///
/// يتطلب أن تكون محاذاة `T` مساوية لـ `2` على الأقل (`align_of::<T>() >= 2`)؛ ويُفرض هذا الشرط
/// في وقت الترجمة عبر `const { assert!(...) }`.
///
/// ```
/// use std::ptr::NonNull;
/// use level_07_unsafe_miri::TaggedPtr;
///
/// #[repr(align(8))]
/// struct AlignedNode(u64);
///
/// let node = AlignedNode(0xCAFE);
/// let tagged = TaggedPtr::new(NonNull::from(&node), 0b101);
/// assert_eq!(tagged.tag(), 0b101);
/// // SAFETY: `node` حيّ طوال تنفيذ الإغلاق ولا توجد كتابة متزامنة عليه.
/// assert_eq!(unsafe { tagged.with_ref(|n| n.0) }, 0xCAFE);
///
/// let retagged = tagged.with_tag(0b010);
/// assert_eq!(retagged.tag(), 0b010);
/// // SAFETY: `node` لا يزال حيًّا والمؤشر يحتفظ بنفس الـ Provenance الأصلي.
/// assert_eq!(unsafe { retagged.with_ref(|n| n.0) }, 0xCAFE);
/// ```
///
/// محاولة استخدام نوع بمحاذاة `1` بايت (مثل `u8`) تُرفض في وقت الترجمة:
///
/// verify: uncoded-compile-fail
/// ```compile_fail
/// use std::ptr::NonNull;
/// use level_07_unsafe_miri::TaggedPtr;
///
/// let byte: u8 = 1;
/// let _ = TaggedPtr::new(NonNull::from(&byte), 0);
/// ```
pub struct TaggedPtr<T> {
    ptr: NonNull<T>,
}

impl<T> fmt::Debug for TaggedPtr<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaggedPtr").field("ptr", &self.ptr).finish()
    }
}

/// أخطاء بناء أو إعادة وسم [`TaggedPtr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaggedPtrError {
    /// قيمة الوسم تتجاوز بتّات المحاذاة المتاحة (`TaggedPtr::<T>::tag_mask()`).
    TagOverflow,
    /// عنوان المؤشر غير محاذٍ لمحاذاة النوع `T`.
    UnalignedPointer,
}

impl fmt::Display for TaggedPtrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TagOverflow => {
                write!(f, "قيمة الوسم تتجاوز بتّات المحاذاة المتاحة للنوع")
            }
            Self::UnalignedPointer => {
                write!(f, "عنوان المؤشر غير محاذٍ لمحاذاة النوع المطلوبة")
            }
        }
    }
}

impl std::error::Error for TaggedPtrError {}

impl<T> Copy for TaggedPtr<T> {}

impl<T> Clone for TaggedPtr<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> PartialEq for TaggedPtr<T> {
    fn eq(&self, other: &Self) -> bool {
        self.ptr == other.ptr
    }
}

impl<T> Eq for TaggedPtr<T> {}

impl<T> TaggedPtr<T> {
    /// القناع البتّي المتاح لبتّات الوسم في البتّات الدنيا لمؤشر محاذٍ للنوع `T`.
    ///
    /// يفشل في وقت الترجمة إذا كانت `align_of::<T>() < 2`.
    pub const fn tag_mask() -> usize {
        const {
            assert!(
                mem::align_of::<T>() >= 2,
                "TaggedPtr requires align_of::<T>() >= 2"
            );
        }
        mem::align_of::<T>() - 1
    }

    /// بناء مؤشر موسوم من [`NonNull<T>`] محاذٍ ووسم يقع ضمن [`Self::tag_mask`] دون ذعر.
    ///
    /// يعيد [`TaggedPtrError::TagOverflow`] إذا تجاوز `tag` القناع المتاح،
    /// أو [`TaggedPtrError::UnalignedPointer`] إذا لم يكن عنوان `target` محاذيًا لمحاذاة `T`.
    /// يفشل في وقت الترجمة إذا كانت `align_of::<T>() < 2`.
    pub fn try_new(target: NonNull<T>, tag: usize) -> Result<Self, TaggedPtrError> {
        const {
            assert!(
                mem::align_of::<T>() >= 2,
                "TaggedPtr requires align_of::<T>() >= 2"
            );
        }
        let mask = Self::tag_mask();
        if tag > mask {
            return Err(TaggedPtrError::TagOverflow);
        }
        let raw = target.as_ptr();
        if raw.addr() & mask != 0 {
            return Err(TaggedPtrError::UnalignedPointer);
        }
        let tagged = raw.map_addr(|addr| addr | tag);
        // SAFETY: `target` غير صفري ومحاذٍ (`addr != 0` وبتّاته الدنيا أصفار)،
        // لذا فإن `addr | tag` يحتفظ ببتّات عليا غير صفرية ولا يمكن أن يكون `null`.
        let ptr = unsafe { NonNull::new_unchecked(tagged) };
        Ok(Self { ptr })
    }

    /// بناء مؤشر موسوم من [`NonNull<T>`] محاذٍ ووسم يقع ضمن [`Self::tag_mask`].
    ///
    /// # Panics
    /// يطلق ذعرًا إذا تجاوز `tag` القناع المتاح، أو إذا لم يكن عنوان `target` محاذيًا لمحاذاة `T`.
    /// (أما محاذاة `T < 2` فتُرفض في وقت الترجمة).
    pub fn new(target: NonNull<T>, tag: usize) -> Self {
        Self::try_new(target, tag).unwrap_or_else(|err| match err {
            TaggedPtrError::TagOverflow => panic!(
                "tag ({tag:#x}) exceeds available alignment bits ({:#x})",
                Self::tag_mask()
            ),
            TaggedPtrError::UnalignedPointer => panic!(
                "target pointer must be aligned to {} bytes",
                mem::align_of::<T>()
            ),
        })
    }

    /// استخراج بتّات الوسم دون كشف Provenance (عبر `ptr::addr`).
    pub fn tag(self) -> usize {
        self.ptr.as_ptr().addr() & Self::tag_mask()
    }

    /// تحديث بتّات الوسم دون ذعر مع الحفاظ الكامل على Provenance الأصلي عبر `with_addr`.
    ///
    /// يعيد [`TaggedPtrError::TagOverflow`] إذا تجاوز `new_tag` القناع [`Self::tag_mask`].
    pub fn try_with_tag(self, new_tag: usize) -> Result<Self, TaggedPtrError> {
        let mask = Self::tag_mask();
        if new_tag > mask {
            return Err(TaggedPtrError::TagOverflow);
        }
        let raw = self.ptr.as_ptr();
        let base_addr = raw.addr() & !mask;
        let updated = raw.with_addr(base_addr | new_tag);
        // SAFETY: العنوان الأساسي `base_addr` غير صفري (مشتق من `NonNull<T>` محاذٍ)،
        // وبالتالي `base_addr | new_tag` غير صفري دائمًا.
        let ptr = unsafe { NonNull::new_unchecked(updated) };
        Ok(Self { ptr })
    }

    /// تحديث بتّات الوسم مع الحفاظ الكامل على Provenance الأصلي عبر `with_addr`.
    ///
    /// # Panics
    /// يطلق ذعرًا إذا تجاوز `new_tag` القناع [`Self::tag_mask`].
    pub fn with_tag(self, new_tag: usize) -> Self {
        self.try_with_tag(new_tag).unwrap_or_else(|_| {
            panic!(
                "tag ({new_tag:#x}) exceeds available alignment bits ({:#x})",
                Self::tag_mask()
            )
        })
    }

    /// إزالة بتّات الوسم وإرجاع المؤشر الخام الأصلي مع الحفاظ على Provenance عبر `map_addr`.
    pub fn untagged_ptr(self) -> *const T {
        let mask = Self::tag_mask();
        self.ptr.as_ptr().map_addr(|addr| addr & !mask)
    }

    /// قراءة القيمة المستهدفة داخل إغلاق مقيّد النطاق (`for<'a>`) بعد تصفير بتّات الوسم.
    ///
    /// يمنع توقيع الرتبة العليا `for<'a> FnOnce(&'a T) -> R` تهريب المرجع خارج الإغلاق أو
    /// تزوير مدة صلاحية غير مقيدة مثل `'static`.
    ///
    /// # Safety
    /// يجب أن يظل الكائن المشار إليه حيًّا ومهيأً وصالحًا للقراءة المشتركة طوال تنفيذ الإغلاق `f`،
    /// دون وجود أي مرجع `&mut T` نشط يتداخل معه.
    ///
    /// لا يمكن تهريب المرجع `&T` خارج إغلاق `with_ref`:
    ///
    /// ```compile_fail,E0521
    /// use std::ptr::NonNull;
    /// use level_07_unsafe_miri::TaggedPtr;
    ///
    /// let value: u64 = 7;
    /// let tagged = TaggedPtr::new(NonNull::from(&value), 0b010);
    /// let mut leaked: Option<&u64> = None;
    /// // SAFETY: `value` حيّ طوال الاستدعاء.
    /// unsafe {
    ///     tagged.with_ref(|r| {
    ///         leaked = Some(r);
    ///     });
    /// }
    /// let _ = leaked;
    /// ```
    pub unsafe fn with_ref<R>(self, f: impl for<'a> FnOnce(&'a T) -> R) -> R {
        // SAFETY: يعيد `untagged_ptr` العنوان المحاذى الأصلي مع كامل الـ Provenance؛
        // ويضمن المستدعي استيفاء شروط العمر وعدم الترادف الموثّقة في `# Safety` طوال تنفيذ `f`.
        let reference = unsafe { &*self.untagged_ptr() };
        f(reference)
    }
}

/// مرجع مشترك موسوم ومقيّد بمدة الصلاحية (`TaggedRef<'a, T>`) يغلف [`TaggedPtr<T>`] مع
/// `PhantomData<&'a T>` لتخزين بتّات وصفية في البتّات الدنيا دون محو عمر المرجع `&'a T`.
///
/// يوفّر هذا النوع قراءة آمنة تمامًا بدون `unsafe` عبر [`Self::as_ref`] و [`Deref`]، مع الحفاظ
/// على حجم مؤشر واحد (`size_of::<usize>()`) وتحسين المؤشر الصفري (`Option<TaggedRef<'_, T>>`).
///
/// ```
/// use level_07_unsafe_miri::TaggedRef;
///
/// #[repr(align(8))]
/// struct AlignedNode(u64);
///
/// let node = AlignedNode(0xCAFE);
/// let tagged = TaggedRef::from_ref(&node, 0b101);
/// assert_eq!(tagged.tag(), 0b101);
/// assert_eq!(tagged.as_ref().0, 0xCAFE);
/// assert_eq!(tagged.0, 0xCAFE);
///
/// let retagged = tagged.with_tag(0b010);
/// assert_eq!(retagged.tag(), 0b010);
/// assert_eq!(retagged.0, 0xCAFE);
/// ```
///
/// يمنع المترجم في وقت الترجمة بقاء `TaggedRef<'a, T>` حيًّا بعد انتهاء عمر القيمة المستعارة:
///
/// ```compile_fail,E0597
/// use level_07_unsafe_miri::TaggedRef;
///
/// let dangling = {
///     let local: u64 = 42;
///     TaggedRef::from_ref(&local, 0b101)
/// };
/// let _ = *dangling;
/// ```
///
/// محاولة وسم مرجع لنوع بمحاذاة `1` بايت (مثل `u8`) تُرفض في وقت الترجمة:
///
/// verify: uncoded-compile-fail
/// ```compile_fail
/// use level_07_unsafe_miri::TaggedRef;
///
/// let byte: u8 = 1;
/// let _ = TaggedRef::from_ref(&byte, 0);
/// ```
///
/// لا يحقق `TaggedRef<'_, T>` السمة `Send` عندما يكون `T: !Sync` (مثل `Cell<u64>`):
///
/// ```compile_fail,E0277
/// use core::cell::Cell;
/// use level_07_unsafe_miri::TaggedRef;
///
/// fn assert_send<T: Send>() {}
/// assert_send::<TaggedRef<'_, Cell<u64>>>();
/// ```
///
/// ولا يحقق `TaggedRef<'_, T>` السمة `Sync` عندما يكون `T: !Sync` (مثل `Cell<u64>`):
///
/// ```compile_fail,E0277
/// use core::cell::Cell;
/// use level_07_unsafe_miri::TaggedRef;
///
/// fn assert_sync<T: Sync>() {}
/// assert_sync::<TaggedRef<'_, Cell<u64>>>();
/// ```
pub struct TaggedRef<'a, T> {
    inner: TaggedPtr<T>,
    _marker: PhantomData<&'a T>,
}

impl<T> fmt::Debug for TaggedRef<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaggedRef")
            .field("inner", &self.inner)
            .finish()
    }
}

impl<T> Copy for TaggedRef<'_, T> {}

impl<T> Clone for TaggedRef<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> PartialEq for TaggedRef<'_, T> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<T> Eq for TaggedRef<'_, T> {}

impl<'a, T> TaggedRef<'a, T> {
    /// القناع البتّي المتاح لبتّات الوسم في البتّات الدنيا لمؤشر محاذٍ للنوع `T`.
    ///
    /// يفشل في وقت الترجمة إذا كانت `align_of::<T>() < 2`.
    pub const fn tag_mask() -> usize {
        TaggedPtr::<T>::tag_mask()
    }

    /// بناء مرجع موسوم من `&'a T` ووسم يقع ضمن [`Self::tag_mask`] دون ذعر.
    ///
    /// يعيد [`TaggedPtrError::TagOverflow`] إذا تجاوز `tag` القناع المتاح.
    pub fn try_from_ref(target: &'a T, tag: usize) -> Result<Self, TaggedPtrError> {
        Ok(Self {
            inner: TaggedPtr::try_new(NonNull::from(target), tag)?,
            _marker: PhantomData,
        })
    }

    /// بناء مرجع موسوم من `&'a T` ووسم يقع ضمن [`Self::tag_mask`].
    ///
    /// # Panics
    /// يطلق ذعرًا إذا تجاوز `tag` القناع [`Self::tag_mask`].
    pub fn from_ref(target: &'a T, tag: usize) -> Self {
        Self {
            inner: TaggedPtr::new(NonNull::from(target), tag),
            _marker: PhantomData,
        }
    }

    /// استخراج بتّات الوسم دون كشف Provenance (عبر `ptr::addr`).
    pub fn tag(self) -> usize {
        self.inner.tag()
    }

    /// تحديث بتّات الوسم دون ذعر مع الحفاظ على مدة الصلاحية `'a` و Provenance الأصلي.
    ///
    /// يعيد [`TaggedPtrError::TagOverflow`] إذا تجاوز `new_tag` القناع [`Self::tag_mask`].
    pub fn try_with_tag(self, new_tag: usize) -> Result<Self, TaggedPtrError> {
        Ok(Self {
            inner: self.inner.try_with_tag(new_tag)?,
            _marker: PhantomData,
        })
    }

    /// تحديث بتّات الوسم مع الحفاظ على مدة الصلاحية `'a` و Provenance الأصلي.
    ///
    /// # Panics
    /// يطلق ذعرًا إذا تجاوز `new_tag` القناع [`Self::tag_mask`].
    pub fn with_tag(self, new_tag: usize) -> Self {
        Self {
            inner: self.inner.with_tag(new_tag),
            _marker: PhantomData,
        }
    }

    /// استعادة المرجع المشترك `&'a T` بأمان دون الحاجة لكتلة `unsafe` عند المستدعي.
    #[expect(
        clippy::should_implement_trait,
        reason = "takes `self` by value to return `&'a T` with the original `'a` lifetime rather than tying it to `&self`"
    )]
    pub fn as_ref(self) -> &'a T {
        // SAFETY: `self.inner` بُني حصريًا من مرجع مشترك صالح `&'a T` ومقيّد بمدة الصلاحية `'a`
        // عبر `PhantomData<&'a T>`، لذا يظل الكائن حيًّا ومهيأً وخاليًا من الترادف الكتابي طوال `'a`،
        // ويعيد `untagged_ptr` العنوان الأصلي المحاذى مع كامل الـ Provenance.
        unsafe { &*self.inner.untagged_ptr() }
    }
}

impl<T> Deref for TaggedRef<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        self.as_ref()
    }
}

// SAFETY: `TaggedRef<'a, T>` يحمل دلالات المرجع المشترك `&'a T` نفسها تمامًا:
// بُني حصريًا من `&'a T` ومقيّد بمدة الصلاحية `'a` عبر `PhantomData<&'a T>`، ولا يمنح سوى
// قراءة مشتركة `&T` عبر `as_ref`/`Deref` دون أي تعديل داخلي. وبما أن `T: Sync`، فإن نقل
// `TaggedRef<'a, T>` إلى خيط آخر يسمح بقراءة مشتركة آمنة للقيمة `T` دون سباق بيانات (مثل `&'a T`).
unsafe impl<T: Sync> Send for TaggedRef<'_, T> {}

// SAFETY: مشاركة `&TaggedRef<'a, T>` عبر عدة خيوط لا تمنح إلا `&T` ونسخ بتّات الوسم الثابتة
// عبر `Copy` دون أي تعديل داخلي غير متزامن. وبما أن `T: Sync`، فإن مشاركة `&TaggedRef<'a, T>`
// عبر عدة خيوط آمنة تمامًا وخالية من سباق البيانات.
unsafe impl<T: Sync> Sync for TaggedRef<'_, T> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn tagged_ptr_round_trips_tags_under_strict_provenance() {
        #[repr(align(8))]
        struct Node {
            value: u64,
        }

        let node = Node { value: 0xDEAD_BEEF };
        assert_eq!(TaggedPtr::<Node>::tag_mask(), 0b111);

        let tagged = TaggedPtr::new(NonNull::from(&node), 0b101);
        assert_eq!(tagged.tag(), 0b101);
        assert_eq!(tagged.untagged_ptr(), ptr::from_ref(&node));
        // SAFETY: `node` حيّ طوال تنفيذ الإغلاق ولا توجد مراجع `&mut` متداخلة.
        assert_eq!(unsafe { tagged.with_ref(|n| n.value) }, 0xDEAD_BEEF);

        let updated = tagged.with_tag(0b011);
        assert_eq!(updated.tag(), 0b011);
        assert_eq!(updated.untagged_ptr(), ptr::from_ref(&node));
        // SAFETY: `node` لا يزال حيًّا والمؤشر يحتفظ بالـ Provenance الأصلي.
        assert_eq!(unsafe { updated.with_ref(|n| n.value) }, 0xDEAD_BEEF);

        let cleared = updated.with_tag(0);
        assert_eq!(cleared.tag(), 0);
        // SAFETY: `node` لا يزال حيًّا.
        assert_eq!(unsafe { cleared.with_ref(|n| n.value) }, 0xDEAD_BEEF);
    }

    #[test]
    #[should_panic(expected = "exceeds available alignment bits")]
    fn tagged_ptr_rejects_tag_overflow() {
        let value: u64 = 7;
        let _ = TaggedPtr::new(NonNull::from(&value), TaggedPtr::<u64>::tag_mask() + 1);
    }

    #[test]
    fn tagged_ptr_fallible_apis_handle_valid_tags_overflow_and_unaligned_pointers() {
        let value: u64 = 0x1234_5678_9ABC_DEF0;
        let max_tag = TaggedPtr::<u64>::tag_mask();

        // `try_new` مع وسوم صالحة (0 والحد الأقصى للقناع).
        let p0 = TaggedPtr::try_new(NonNull::from(&value), 0).expect("tag 0 is valid");
        assert_eq!(p0.tag(), 0);
        // SAFETY: `value` حيّ ولا توجد مراجع `&mut` متداخلة.
        assert_eq!(unsafe { p0.with_ref(|v| *v) }, value);

        let p_max = TaggedPtr::try_new(NonNull::from(&value), max_tag).expect("max tag is valid");
        assert_eq!(p_max.tag(), max_tag);
        // SAFETY: `value` حيّ والمؤشر يحتفظ بالـ Provenance الأصلي.
        assert_eq!(unsafe { p_max.with_ref(|v| *v) }, value);

        // `try_with_tag` مع وسم صالح ووسم متجاوز.
        let p_updated = p_max.try_with_tag(0b010).expect("valid replacement tag");
        assert_eq!(p_updated.tag(), 0b010);
        // SAFETY: `value` لا يزال حيًّا.
        assert_eq!(unsafe { p_updated.with_ref(|v| *v) }, value);

        assert_eq!(
            p_updated.try_with_tag(max_tag + 1),
            Err(TaggedPtrError::TagOverflow)
        );
        assert_eq!(
            TaggedPtr::try_new(NonNull::from(&value), max_tag + 1),
            Err(TaggedPtrError::TagOverflow)
        );

        // `try_new` يرفض المؤشر غير المحاذى بخطأ `UnalignedPointer` دون UB.
        let buf = [0u64; 2];
        let unaligned_raw = NonNull::from(&buf)
            .cast::<u8>()
            .as_ptr()
            .wrapping_add(1)
            .cast::<u64>();
        let unaligned = NonNull::new(unaligned_raw).expect("offset pointer within buf is non-null");
        assert_eq!(
            TaggedPtr::try_new(unaligned, 0),
            Err(TaggedPtrError::UnalignedPointer)
        );

        // التحقق من `Display` و `std::error::Error` لـ `TaggedPtrError`.
        let overflow_err: &dyn std::error::Error = &TaggedPtrError::TagOverflow;
        let unaligned_err: &dyn std::error::Error = &TaggedPtrError::UnalignedPointer;
        assert!(!overflow_err.to_string().is_empty());
        assert!(!unaligned_err.to_string().is_empty());
    }

    #[test]
    fn tagged_ref_safe_access_layout_and_npo_under_strict_provenance() {
        #[repr(align(8))]
        struct Node {
            value: u64,
        }

        assert_eq!(
            mem::size_of::<TaggedRef<'_, Node>>(),
            mem::size_of::<usize>()
        );
        assert_eq!(
            mem::size_of::<Option<TaggedRef<'_, Node>>>(),
            mem::size_of::<usize>()
        );
        assert_eq!(TaggedRef::<Node>::tag_mask(), 0b111);

        let node = Node { value: 0xFACE_B00C };
        let tagged = TaggedRef::from_ref(&node, 0b101);
        assert_eq!(tagged.tag(), 0b101);
        assert_eq!(tagged.as_ref().value, 0xFACE_B00C);
        assert_eq!(tagged.value, 0xFACE_B00C);

        let copied = tagged;
        assert_eq!(copied, tagged);

        let retagged = tagged.with_tag(0b011);
        assert_eq!(retagged.tag(), 0b011);
        assert_eq!(retagged.value, 0xFACE_B00C);

        let fallible = TaggedRef::try_from_ref(&node, 0b111).expect("max tag is valid");
        assert_eq!(fallible.tag(), 0b111);
        assert_eq!(fallible.as_ref().value, 0xFACE_B00C);

        let updated = fallible.try_with_tag(0).expect("tag 0 is valid");
        assert_eq!(updated.tag(), 0);
        assert_eq!(updated.value, 0xFACE_B00C);

        assert_eq!(
            TaggedRef::try_from_ref(&node, TaggedRef::<Node>::tag_mask() + 1),
            Err(TaggedPtrError::TagOverflow)
        );
        assert_eq!(
            updated.try_with_tag(TaggedRef::<Node>::tag_mask() + 1),
            Err(TaggedPtrError::TagOverflow)
        );
    }

    #[test]
    fn tagged_ref_send_and_sync_across_scoped_threads() {
        #[repr(align(8))]
        struct Node {
            value: u64,
        }

        rl_test_utils::assert_send_sync::<TaggedRef<'_, u64>>();
        rl_test_utils::assert_send_sync::<TaggedRef<'_, Node>>();

        let node = Node { value: 0xBEEF_CAFE };
        let tagged = TaggedRef::from_ref(&node, 0b101);

        let (moved_val, shared_val) = std::thread::scope(|s| {
            // التحقق من `Send`: نقل نسخة `TaggedRef<'_, Node>` إلى خيط عامل وقراءتها مع وسمها.
            let t_send = s.spawn(move || (tagged.tag(), tagged.value));
            // التحقق من `Sync`: مشاركة `&TaggedRef<'_, Node>` عبر خيطين متزامنين.
            let shared_ref = &tagged;
            let t_sync = s.spawn(move || (shared_ref.tag(), shared_ref.as_ref().value));

            let (tag1, val1) = t_send.join().expect("t_send must not panic");
            let (tag2, val2) = t_sync.join().expect("t_sync must not panic");
            assert_eq!(tag1, 0b101);
            assert_eq!(tag2, 0b101);
            (val1, val2)
        });

        assert_eq!(moved_val, 0xBEEF_CAFE);
        assert_eq!(shared_val, 0xBEEF_CAFE);
    }
}
