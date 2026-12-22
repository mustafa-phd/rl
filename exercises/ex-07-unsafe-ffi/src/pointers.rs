//! تمارين درسي 7.1 و 7.2: المؤشرات الخام، الترادف (`Stacked/Tree Borrows`)،
//! `UnsafeCell<T>`، والوصول غير المحاذى لهياكل `#[repr(packed)]`، ووسم المؤشّرات
//! بـ **Strict Provenance** (`TaggedPtr`)، والأنواع ذاتية الإشارة المثبَّتة (`PinnedSelfRef`).

use std::cell::{Cell, UnsafeCell};
use std::marker::PhantomPinned;
use std::pin::Pin;
use std::ptr::NonNull;

/// قسّم الشريحة `slice` عند الفهرس `mid` إلى شريحتين متباعدتين وقابلتين للتعديل
/// باستخدام مؤشرات خام و `std::slice::from_raw_parts_mut`.
///
/// القواعد المطلوبة:
/// - تحقّق أولًا بـ `assert!(mid <= slice.len(), "mid خارج حدود الشريحة");` حتى تكون الدالة
///   سليمة (`Sound`) لأي مدخلات آمنة.
/// - اشتق مؤشرًا خامًا واحدًا `let ptr = slice.as_mut_ptr();` يحافظ على **Provenance** لكامل الشريحة.
/// - أنشئ داخل `unsafe` شريحتين غير متداخلتين: `[0..mid)` عبر `from_raw_parts_mut(ptr, mid)`
///   و `[mid..len)` عبر `from_raw_parts_mut(ptr.add(mid), len - mid)` مع تعليق `// SAFETY:`.
///
/// ملاحظة نحوية: يربط المترجم تلقائيًا مدة صلاحية الشريحتين المُعادتين بمدة صلاحية `slice`
/// (قواعد حذف مدد الصلاحية Lifetime Elision)، لذا لا يمكن استخدام `slice` الأصلية ما دام أيّ
/// من الجزأين حيًا.
#[allow(unused_variables)]
pub fn split_at_mut_raw<T>(slice: &mut [T], mid: usize) -> (&mut [T], &mut [T]) {
    todo!("تحقق من mid <= slice.len() ثم قسّم الشريحة بـ slice::from_raw_parts_mut")
}

/// عدّاد داخلي قابل للتعديل عبر مرجع مشترك `&Self` باستخدام `UnsafeCell<u64>`.
///
/// لأن `UnsafeCell<u64>` يُلغي سمة `Sync` تلقائيًا، يضمن المترجم عدم مشاركة `&SharedCounter`
/// بين خيطين دون مزامنة؛ وبما أننا لا نُخرج أي مرجع `&u64` أو `&mut u64` طويل العمر من دوال
/// الهيكل، يصبح التعديل عبر `self.val.get()` سليمًا (`Sound`) تحت Miri.
pub struct SharedCounter {
    val: UnsafeCell<u64>,
}

impl SharedCounter {
    /// أنشئ عدّادًا جديدًا بقيمة ابتدائية `initial`.
    pub const fn new(initial: u64) -> Self {
        Self {
            val: UnsafeCell::new(initial),
        }
    }

    /// زد القيمة الداخلية بمقدار 1 عبر مرجع مشترك `&self` وأعد القيمة الجديدة.
    ///
    /// تلميح: احصل على `*mut u64` عبر `self.val.get()` ثم اقرأ وزد القيمة داخل `unsafe`
    /// مع تعليق `// SAFETY:` يوضّح سبب عدم وجود ترادف (`!Sync` وعدم تسريب مراجع).
    pub fn inc(&self) -> u64 {
        let _ = self.val.get();
        todo!("استخدم self.val.get() داخل unsafe لزيادة العدّاد وإعادة القيمة الجديدة")
    }

    /// اقرأ القيمة الحالية للعدّاد عبر مرجع مشترك `&self`.
    pub fn get(&self) -> u64 {
        let _ = self.val.get();
        todo!("اقرأ *self.val.get() داخل unsafe مع تعليق SAFETY")
    }
}

/// ترويسة بروتوكول مضغوطة بلا حشو (`padding`) حيث يكون الحقل `len` غير محاذى على 4 بايت.
///
/// تحذير: إنشاء مرجع `&header.len` أو `&mut header.len` داخل `#[repr(C, packed)]` يُحدث
/// **UB فوريًا** بسبب خرق شرط المحاذاة؛ يجب دائمًا اشتقاق مؤشر خام مباشرةً عبر `&raw const`
/// أو `&raw mut` ثم استخدام `read_unaligned` / `write_unaligned`.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct PackedHeader {
    pub tag: u8,
    pub len: u32,
}

/// اكتب قيمة جديدة في الحقل غير المحاذى `header.len` دون إنشاء مرجع وسيط `&mut u32`.
///
/// شرح الصيغة `&raw mut header.len`:
/// يُنشئ المعامل `&raw mut` (في Rust 2024) مؤشرًا خامًا `*mut u32` مباشرةً نحو عنوان الحقل
/// دون المرور بمرجع `&mut u32`، مما يتفادى UB عدم المحاذاة، ثم تُنفّذ الكتابة بأمان عبر
/// `std::ptr::write_unaligned` (أو `ptr.write_unaligned(new_len)`).
#[allow(unused_variables)]
pub fn write_packed_len(header: &mut PackedHeader, new_len: u32) {
    todo!("اشتق *mut u32 عبر &raw mut header.len ثم اكتب new_len بـ write_unaligned")
}

/// اقرأ الحقل غير المحاذى `header.len` عبر `&raw const header.len` و `read_unaligned`.
#[allow(unused_variables)]
pub fn read_packed_len(header: &PackedHeader) -> u32 {
    todo!("اشتق *const u32 عبر &raw const header.len ثم اقرأ القيمة بـ read_unaligned")
}

/// مؤشر موسوم (`Tagged Pointer`) يعتمد واجهات **Strict Provenance** المستقرة في Rust 1.84+
/// (`addr` و `with_addr` و `map_addr`) لتخزين بتّات وصفية في البتّات الدنيا لمؤشر محاذٍ
/// دون أي تحويل ذهابًا وإيابًا عبر `as usize as *const T`.
///
/// القواعد المطلوبة:
/// - يتطلب أن تكون محاذاة `T` مساوية لـ `2` على الأقل (`align_of::<T>() >= 2`).
/// - حافظ على Provenance الأصلي باستخدام `ptr.addr()` و `ptr.map_addr(...)` و `ptr.with_addr(...)`
///   حتى ينجح الاختبار تحت `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance"`.
/// - ملاحظة قابلية النقل (**CHERI**): تعمل `addr()` هنا لقراءة الوسم تحت `Stacked Borrows`،
///   أمّا على معماريات القدرات العتادية مثل **CHERI** (128-بت) فإن **`map_addr`** (و`with_addr`)
///   هي السبيل المحمول الوحيد للحفاظ على وسم القدرة العتادي (`hardware capability tag`).
#[derive(Debug)]
pub struct TaggedPtr<T> {
    #[allow(dead_code)]
    ptr: NonNull<T>,
}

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
    /// القناع البتّي المتاح لبتّات الوسم في البتّات الدنيا (`align_of::<T>() - 1`).
    pub const fn tag_mask() -> usize {
        panic!("TODO: أعد std::mem::align_of::<T>() - 1")
    }

    /// بناء مؤشر موسوم من [`NonNull<T>`] محاذٍ ووسم يقع ضمن [`Self::tag_mask`].
    ///
    /// القواعد المطلوبة:
    /// - تحقّق من `align_of::<T>() >= 2` ومن محاذاة العنوان (`target.as_ptr().addr() & mask == 0`)
    ///   عبر `assert!`، وتحقّق من الوسم بـ `assert!(tag <= Self::tag_mask(), "tag خارج حدود القناع");`.
    /// - احسب المؤشر الموسوم بـ `target.as_ptr().map_addr(|addr| addr | tag)` ثم غلّفه بـ `NonNull`.
    #[allow(unused_variables)]
    pub fn new(target: NonNull<T>, tag: usize) -> Self {
        todo!("تحقق من المحاذاة والوسم ثم استخدم map_addr للحفاظ على Provenance")
    }

    /// بناء مؤشر موسوم مباشرةً من مرجع مشترك `&T` محاذٍ.
    #[allow(unused_variables)]
    pub fn from_ref(target: &T, tag: usize) -> Self {
        todo!("استدعِ Self::new(NonNull::from(target), tag)")
    }

    /// استخراج بتّات الوسم عبر `self.ptr.as_ptr().addr() & Self::tag_mask()`.
    pub fn tag(self) -> usize {
        todo!("استخرج بتّات الوسم باستخدام addr() دون كشف Provenance")
    }

    /// تحديث بتّات الوسم مع الحفاظ الكامل على Provenance عبر `with_addr` أو `map_addr`.
    ///
    /// يجب أن يطلق ذعرًا (`panic!`) إذا كان `new_tag > Self::tag_mask()`.
    #[allow(unused_variables)]
    pub fn with_tag(self, new_tag: usize) -> Self {
        todo!("تحقق من new_tag <= Self::tag_mask() ثم حدّث العنوان بـ with_addr/map_addr")
    }

    /// إزالة بتّات الوسم وإرجاع المؤشر الخام الأصلي عبر `map_addr(|addr| addr & !mask)`.
    pub fn untagged_ptr(self) -> *const T {
        todo!("امسح بتّات الوسم بـ map_addr مع الحفاظ على Provenance")
    }

    /// فك الإشارة إلى القيمة المستهدفة بعد تصفير بتّات الوسم.
    ///
    /// # Safety
    /// يجب أن يظل الكائن المشار إليه حيًّا ومهيأً وصالحًا للقراءة المشتركة طوال `'a`
    /// دون وجود أي مرجع `&mut T` نشط يتداخل معه.
    pub unsafe fn as_ref<'a>(self) -> &'a T {
        todo!("أعد المرجع بعد فك الإشارة إلى self.untagged_ptr() داخل unsafe مع تعليق SAFETY")
    }
}

/// هيكل ذاتي الإشارة مثبَّت مكانيًا عبر [`PhantomPinned`] و [`UnsafeCell`] و [`Cell`].
///
/// # سلامة الترادف (`Cell` مع `Pin<&Self>` وتحذير `&mut Self` بعد `init()`)
/// - يمنع `PhantomPinned` (`!Unpin`) نقل الهيكل عبر `Pin::get_mut` أو `mem::swap` بعد التثبيت.
/// - بتغليف `ptr` داخل [`Cell<Option<NonNull<u8>>>`] وجعل [`Self::init`] تأخذ `Pin<&Self>`،
///   نتجنّب إنشاء `&mut Self` وإعادة وسم كامل الهيكل بـ `noalias`/`Unique` تحت **Stacked/Tree Borrows**،
///   مما يسمح باستدعاء `init()` أكثر من مرة والقراءة عبر [`Self::as_bytes`]`(Pin<&Self>)` بأمان
///   لأن `buf` مغلّف داخل [`UnsafeCell`].
/// - **تنبيه للمستدعين:** إذا ربطت الكائن عبر `let mut p = std::pin::pin!(...)`، فتجنّب استدعاء
///   `p.as_mut()` بعد `init()` لأن `UnsafePinned<T>` (RFC 3467) لم يستقر بعد لإلغاء `noalias`
///   عن `Pin<&mut Self>`.
/// - ملاحظة `Drop`: إذا أُضيف تطبيق لـ `Drop` على هذا الهيكل لاحقًا، فيجب أن يتعامل بأمان مع
///   الحالة `ptr.get().is_none()` تحسّبًا لإسقاط الكائن دون استدعاء [`Self::init`] أبدًا.
pub struct PinnedSelfRef {
    #[allow(dead_code)]
    buf: UnsafeCell<[u8; 32]>,
    #[allow(dead_code)]
    len: usize,
    #[allow(dead_code)]
    ptr: Cell<Option<NonNull<u8>>>,
    #[allow(dead_code)]
    _pin: PhantomPinned,
}

impl PinnedSelfRef {
    /// إنشاء هيكل ذاتي الإشارة قبل التثبيت مع نسخ أول `input.len().min(32)` بايت
    /// وضبط المؤشّر الذاتي `ptr` على `Cell::new(None)` حتى يُستدعى [`Self::init`].
    #[allow(unused_variables)]
    pub fn new(input: &[u8]) -> Self {
        todo!(
            "انسخ input[..len] إلى مصفوفة [0u8; 32] داخل UnsafeCell مع ptr: Cell::new(None) و PhantomPinned"
        )
    }

    /// تهيئة المؤشّر الذاتي `ptr` بعد تثبيت الهيكل بـ `std::pin::pin!`.
    ///
    /// تلميح: عبر `Pin<&Self>` لا تحتاج إلى `get_unchecked_mut()` ولا إلى أي كتلة `unsafe`؛
    /// اضبط المؤشّر مباشرةً عبر `self.ptr.set(NonNull::new(self.buf.get().cast::<u8>()))`.
    #[allow(unused_variables)]
    pub fn init(self: Pin<&Self>) {
        todo!("استخدم self.ptr.set(NonNull::new(self.buf.get().cast::<u8>())) دون unsafe")
    }

    /// قراءة البايتات عبر المؤشّر الذاتي المثبَّت (`None` قبل استدعاء [`Self::init`]).
    #[allow(unused_variables)]
    pub fn as_bytes(self: Pin<&Self>) -> Option<&[u8]> {
        todo!(
            "اقرأ المؤشّر عبر self.ptr.get()? ثم أعد slice::from_raw_parts(ptr.as_ptr(), self.len) داخل unsafe"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_at_mut_raw_splits_and_allows_disjoint_mutation() {
        let mut data = [1, 2, 3, 4, 5];
        let (left, right) = split_at_mut_raw(&mut data, 2);
        left[0] = 10;
        right[2] = 50;
        assert_eq!(left, &[10, 2]);
        assert_eq!(right, &[3, 4, 50]);
        assert_eq!(data, [10, 2, 3, 4, 50]);

        let (empty_l, all_r) = split_at_mut_raw(&mut data, 0);
        assert!(empty_l.is_empty());
        assert_eq!(all_r.len(), 5);

        let (all_l, empty_r) = split_at_mut_raw(&mut data, 5);
        assert_eq!(all_l.len(), 5);
        assert!(empty_r.is_empty());
    }

    #[test]
    #[should_panic(expected = "mid خارج حدود الشريحة")]
    fn split_at_mut_raw_panics_when_mid_out_of_bounds() {
        let mut data = [1, 2, 3];
        let _ = split_at_mut_raw(&mut data, 4);
    }

    #[test]
    fn shared_counter_increments_through_shared_ref() {
        let counter = SharedCounter::new(10);
        assert_eq!(counter.get(), 10);
        assert_eq!(counter.inc(), 11);
        assert_eq!(counter.inc(), 12);
        assert_eq!(counter.get(), 12);
    }

    #[test]
    fn write_and_read_packed_len_without_ub() {
        let mut hdr = PackedHeader { tag: 7, len: 100 };
        assert_eq!(read_packed_len(&hdr), 100);
        write_packed_len(&mut hdr, 0xDEAD_BEEF);
        let tag = hdr.tag;
        assert_eq!(tag, 7);
        assert_eq!(read_packed_len(&hdr), 0xDEAD_BEEF);
    }

    #[repr(align(8))]
    struct AlignedNode(u64);

    #[test]
    fn tagged_ptr_roundtrips_tag_and_preserves_strict_provenance() {
        assert_eq!(TaggedPtr::<AlignedNode>::tag_mask(), 0b111);

        let node = AlignedNode(0xCAFE_BABE);
        let tagged = TaggedPtr::from_ref(&node, 0b101);
        assert_eq!(tagged.tag(), 0b101);
        // SAFETY: `node` حيّ طوال مدة القراءة ولا يوجد `&mut` متداخل.
        assert_eq!(unsafe { tagged.as_ref() }.0, 0xCAFE_BABE);

        let retagged = tagged.with_tag(0b010);
        assert_eq!(retagged.tag(), 0b010);
        assert_eq!(retagged.untagged_ptr(), std::ptr::from_ref(&node));
        // SAFETY: `node` حيّ والمؤشّر يحتفظ بـ Provenance الأصلي.
        assert_eq!(unsafe { retagged.as_ref() }.0, 0xCAFE_BABE);
    }

    #[test]
    #[should_panic(expected = "tag خارج حدود القناع")]
    fn tagged_ptr_rejects_tag_exceeding_alignment_bits() {
        let node = AlignedNode(1);
        let _ = TaggedPtr::from_ref(&node, 0b1000);
    }

    #[test]
    fn pinned_self_ref_initializes_and_reads_safely_under_pin() {
        let pinned = std::pin::pin!(PinnedSelfRef::new(b"miri-pinned-drill"));
        assert_eq!(pinned.as_ref().as_bytes(), None);
        pinned.as_ref().init();
        assert_eq!(pinned.as_ref().as_bytes(), Some(&b"miri-pinned-drill"[..]));

        let long_input = [b'X'; 40];
        let truncated = std::pin::pin!(PinnedSelfRef::new(&long_input));
        truncated.as_ref().init();
        assert_eq!(truncated.as_ref().as_bytes(), Some(&[b'X'; 32][..]));
    }

    #[test]
    fn pinned_self_ref_reinit_via_shared_pin_is_sound() {
        let pinned = std::pin::pin!(PinnedSelfRef::new(b"miri-reinit-drill"));
        assert_eq!(pinned.as_ref().as_bytes(), None);
        pinned.as_ref().init();
        assert_eq!(pinned.as_ref().as_bytes(), Some(&b"miri-reinit-drill"[..]));
        pinned.as_ref().init();
        assert_eq!(pinned.as_ref().as_bytes(), Some(&b"miri-reinit-drill"[..]));
    }
}
