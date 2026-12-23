//! تمارين درسي 7.1 و 7.2: المؤشرات الخام، الترادف (`Stacked/Tree Borrows`)،
//! `UnsafeCell<T>`، والوصول غير المحاذى لهياكل `#[repr(C, packed)]`، ووسم المؤشّرات
//! بـ **Strict Provenance** (`TaggedPtr`)، والأنواع ذاتية الإشارة المثبَّتة (`PinnedSelfRef`).

use std::cell::{Cell, UnsafeCell};
use std::marker::PhantomPinned;
use std::pin::Pin;
use std::ptr::NonNull;
use std::rc::Rc;

/// قسّم نطاقًا متجاورًا مُمثَّلًا بالمؤشر `ptr` والطول `len` عند الفهرس `mid` إلى شريحتين
/// متباعدتين وقابلتين للتعديل مع الحفاظ على متانة الواجهة (`Soundness`) وأصل المؤشر (`Provenance`).
///
/// العقد المطلوب:
/// - إذا كان `mid > len`، أطلق ذعرًا برسالة تحتوي `"mid خارج حدود الشريحة"`.
/// - أعد شريحتين غير متداخلتين `[0..mid)` و `[mid..len)` مشتقتين مباشرةً من `ptr` دون إبطال Provenance.
/// - يجب أن تعمل الدالة بأمان مع الأنواع العادية وغير القابلة للنسخ والأنواع صفرية الحجم (`ZST`)
///   وتجتاز `Miri` تحت `Stacked Borrows` و `Tree Borrows`.
///
/// # Safety
/// - يجب أن يكون `ptr` محاذيًا للنوع `T` وصالحًا للقراءة والكتابة الحصرية على `len` عنصرًا متجاورًا
///   ومهيأً من النوع `T` (مع `len * size_of::<T>() <= isize::MAX as usize`).
/// - يجب ألا يوجد أي مرجع آخر متداخل إلى هذا النطاق طوال عمر الشريحتين المُرجَعتين `'a`.
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
pub unsafe fn split_at_mut_raw<'a, T>(
    ptr: NonNull<T>,
    len: usize,
    mid: usize,
) -> (&'a mut [T], &'a mut [T]) {
    todo!("نفّذ تقسيم النطاق بالمؤشرات الخام مع فحص الحدود وثبات Provenance")
}

/// عدّاد داخلي قابل للتعديل عبر مرجع مشترك `&Self` باستخدام `UnsafeCell<u64>`.
///
/// بما أن `UnsafeCell<u64>` يُسقط سمة `Sync` تلقائيًا، يظل الوصول محصورًا بخيط واحد؛
/// التزم بعدم تسريب أي مرجع طويل العمر إلى الداخل.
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

    /// زد القيمة الداخلية بمقدار `1` عبر مرجع مشترك `&self` وأعد القيمة الجديدة.
    pub fn inc(&self) -> u64 {
        let _ = &self.val;
        todo!("نفّذ الزيادة الداخلية عبر UnsafeCell بسلامة تحت Miri")
    }

    /// اقرأ القيمة الحالية للعدّاد عبر مرجع مشترك `&self`.
    pub fn get(&self) -> u64 {
        let _ = &self.val;
        todo!("اقرأ القيمة الداخلية عبر UnsafeCell")
    }
}

/// قيمة عددية مغلَّفة غير قابلة للنسخ (`!Copy`) تُستخدم داخل [`PackedHeader`] لمنع النسخ
/// الضمني عند القراءة (في [`read_packed_len`]) ومنع أخذ مراجع `&` أو `&mut` غير محاذاة
/// (`E0793`). ملاحظة: إسناد الحقل مباشرةً (`header.len = PackedU32::new(new_len)`) يظل صالحًا
/// في Rust الآمنة لأن `rustc` يُولِّد تعليمة كتابة غير محاذاة تلقائيًا.
#[repr(transparent)]
pub struct PackedU32(u32);

impl PackedU32 {
    /// أنشئ قيمة `PackedU32` جديدة.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// استخرج القيمة العددية الكامنة باستهلاك الغلاف.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// ترويسة بروتوكول مضغوطة بلا حشو (`padding`) حيث يكون الحقل `len` غير محاذٍ على 4 بايت.
/// يمنع كون `len` من النوع `!Copy` النسخَ الضمني عند القراءة ([`read_packed_len`]) كما يحظر
/// أخذ مرجع `&` أو `&mut` مباشر إليه (`E0793`)، بينما يظل الإسناد المباشر
/// (`header.len = PackedU32::new(new_len)`) صالحًا في Rust الآمنة لأن `rustc` يُصدر عملية
/// كتابة غير محاذاة تلقائيًا. مع ذلك، تشترط [`write_packed_len`] استخدام `&raw mut`
/// (أو `addr_of_mut!`) مع `ptr::write_unaligned` للتدرّب على الكتابة عبر المؤشرات الخام
/// وفي حدود FFI والمخازن غير المهيَّأة حيث لا يتوفر الإسناد الآمن للحقول.
#[repr(C, packed)]
pub struct PackedHeader {
    pub tag: u8,
    pub len: PackedU32,
}

/// اكتب قيمة جديدة في الحقل غير المحاذى `header.len` عبر `&raw mut` (أو `addr_of_mut!`)
/// و`std::ptr::write_unaligned` دون إنشاء أي مرجع وسيط غير محاذٍ.
///
/// رغم أن الإسناد المباشر `header.len = PackedU32::new(new_len)` صالح في Rust الآمنة لأن
/// `rustc` يُصدر كتابة غير محاذاة تلقائيًا، يفرض هذا التمرين الكتابة الصريحة عبر المؤشرات
/// الخام للتدرّب على سيناريوهات المؤشرات الخام وواجهات FFI والمخازن غير المهيَّأة حيث لا يكون
/// الإسناد الآمن للحقول متاحًا.
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
pub fn write_packed_len(header: &mut PackedHeader, new_len: u32) {
    todo!("اكتب الحقل المضغوط دون خرق شرط المحاذاة")
}

/// اقرأ الحقل غير المحاذى `header.len` دون إنشاء أي مرجع وسيط غير محاذٍ.
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
pub fn read_packed_len(header: &PackedHeader) -> u32 {
    todo!("اقرأ الحقل المضغوط دون خرق شرط المحاذاة")
}

/// مؤشر موسوم (`Tagged Pointer`) يعتمد واجهات **Strict Provenance** لتخزين بتّات وصفية
/// في البتّات الدنيا لمؤشر محاذٍ دون كشف Provenance أو تحويل `usize -> *const T`.
///
/// الثوابت المطلوبة (بالترتيب داخل [`Self::new`]):
/// - تتطلب محاذاة `align_of::<T>() >= 2`؛ وإلا تطلق [`Self::new`] ذعرًا برسالة تحتوي `"محاذاة غير كافية"`.
/// - يقع الوسم ضمن `0..=Self::tag_mask()`؛ وإلا يُطلق ذعر برسالة تحتوي `"tag خارج حدود القناع"`.
/// - يجب أن يكون عنوان `target` محاذيًا لمحاذاة `T`؛ وإلا تطلق [`Self::new`] ذعرًا برسالة تحتوي `"المؤشر غير محاذٍ"`.
/// - يجب اجتياز الاختبار تحت `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance"`.
#[derive(Debug)]
pub struct TaggedPtr<T> {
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
    /// القناع البتّي المتاح لبتّات الوسم في البتّات الدنيا استنادًا إلى محاذاة `T`.
    pub const fn tag_mask() -> usize {
        panic!("غير مُنفَّذ بعد")
    }

    /// بناء مؤشر موسوم من [`NonNull<T>`] محاذٍ ووسم صالح ضمن [`Self::tag_mask`].
    #[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
    pub fn new(target: NonNull<T>, tag: usize) -> Self {
        todo!("تحقق من المحاذاة وحدود الوسم ثم ابنِ المؤشر الموسوم مع حفظ Provenance")
    }

    /// بناء مؤشر موسوم مباشرةً من مرجع مشترك `&T` محاذٍ.
    #[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
    pub fn from_ref(target: &T, tag: usize) -> Self {
        todo!("ابنِ المؤشر الموسوم من المرجع المشترك")
    }

    /// استخراج بتّات الوسم دون كشف Provenance.
    pub fn tag(self) -> usize {
        todo!("استخرج بتّات الوسم")
    }

    /// تحديث بتّات الوسم مع الحفاظ الكامل على Provenance؛ يطلق ذعرًا إذا تجاوز `new_tag` القناع.
    #[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
    pub fn with_tag(self, new_tag: usize) -> Self {
        todo!("حدّث بتّات الوسم مع حفظ Provenance")
    }

    /// إزالة بتّات الوسم وإرجاع المؤشر الخام الأصلي مع الحفاظ على Provenance.
    pub fn untagged_ptr(self) -> *const T {
        todo!("أعد المؤشر الخام بعد مسح بتّات الوسم")
    }

    /// فك الإشارة إلى القيمة المستهدفة بعد مسح بتّات الوسم.
    ///
    /// # Safety
    /// يجب أن يظل الكائن المشار إليه حيًّا ومهيأً وصالحًا للقراءة المشتركة طوال `'a`
    /// دون وجود أي مرجع `&mut T` نشط يتداخل معه.
    pub unsafe fn as_ref<'a>(self) -> &'a T {
        todo!("أعد المرجع المشترك بعد مسح بتّات الوسم داخل unsafe")
    }
}

/// هيكل ذاتي الإشارة مثبَّت داخل [`Pin<Rc<Self>>`] عبر [`PhantomPinned`] و [`UnsafeCell`] و [`Cell`].
///
/// العقد المطلوب:
/// - تُخزَّن أول `input.len().min(32)` بايت داخل `buf`، ويُهيَّأ المؤشّر الذاتي `ptr` داخل [`Self::new`]
///   دون إنشاء `&mut Self` ودون أي كتلة `unsafe` في [`Self::new`].
/// - يبقى نقل أو تبديل أو استنساخ `Pin<Rc<Self>>` سليمًا بالكامل تحت **Stacked/Tree Borrows**.
pub struct PinnedSelfRef {
    #[cfg_attr(not(test), expect(dead_code, reason = "غير مستخدم حتى إكمال التمرين"))]
    buf: UnsafeCell<[u8; 32]>,
    #[expect(dead_code, reason = "غير مستخدم حتى إكمال التمرين")]
    len: usize,
    #[cfg_attr(not(test), expect(dead_code, reason = "غير مستخدم حتى إكمال التمرين"))]
    ptr: Cell<Option<NonNull<u8>>>,
    _pin: PhantomPinned,
}

impl PinnedSelfRef {
    /// إنشاء هيكل ذاتي الإشارة مثبَّت ومهيَّأ بالكامل داخل [`Pin<Rc<Self>>`].
    #[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
    pub fn new(input: &[u8]) -> Pin<Rc<Self>> {
        todo!("خصّص الهيكل مثبَّتًا داخل Pin<Rc<Self>> وهيّئ المؤشّر الذاتي بلا unsafe")
    }

    /// قراءة البايتات عبر المؤشّر الذاتي المثبَّت.
    pub fn as_bytes(self: Pin<&Self>) -> &[u8] {
        todo!("أعد شريحة البايتات المهيّأة عبر المؤشّر الذاتي")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_at_mut_raw_splits_and_allows_disjoint_mutation() {
        let mut data = [1, 2, 3, 4, 5];
        let ptr = NonNull::new(data.as_mut_ptr()).expect("مؤشر المصفوفة غير صفري");
        // SAFETY: `ptr` يشير إلى 5 عناصر مهيأة ومتجاورة مملوكة حصريًا لـ `data`.
        let (left, right) = unsafe { split_at_mut_raw(ptr, 5, 2) };
        left[0] = 10;
        right[2] = 50;
        assert_eq!(left, &[10, 2]);
        assert_eq!(right, &[3, 4, 50]);
        assert_eq!(data, [10, 2, 3, 4, 50]);

        let ptr = NonNull::new(data.as_mut_ptr()).expect("مؤشر المصفوفة غير صفري");
        // SAFETY: `ptr` يشير إلى 5 عناصر مهيأة ومتجاورة، ولا يوجد مرجع آخر نشط.
        let (empty_l, all_r) = unsafe { split_at_mut_raw(ptr, 5, 0) };
        assert!(empty_l.is_empty());
        assert_eq!(all_r.len(), 5);

        let ptr = NonNull::new(data.as_mut_ptr()).expect("مؤشر المصفوفة غير صفري");
        // SAFETY: `ptr` يشير إلى 5 عناصر مهيأة ومتجاورة، ولا يوجد مرجع آخر نشط.
        let (all_l, empty_r) = unsafe { split_at_mut_raw(ptr, 5, 5) };
        assert_eq!(all_l.len(), 5);
        assert!(empty_r.is_empty());

        let mut owned = [String::from("a"), String::from("b"), String::from("c")];
        let owned_ptr = NonNull::new(owned.as_mut_ptr()).expect("مؤشر المصفوفة غير صفري");
        // SAFETY: `owned_ptr` يشير إلى 3 عناصر `String` مهيأة ومتجاورة مملوكة حصريًا لـ `owned`.
        let (l_owned, r_owned) = unsafe { split_at_mut_raw(owned_ptr, 3, 1) };
        l_owned[0].push('!');
        r_owned[1].push('?');
        assert_eq!(owned, ["a!", "b", "c?"]);

        let mut zst = [(), (), (), ()];
        let zst_ptr = NonNull::new(zst.as_mut_ptr()).expect("مؤشر ZST غير صفري");
        // SAFETY: `zst_ptr` محاذٍ ويشير إلى 4 عناصر `()` مملوكة حصريًا لـ `zst`.
        let (zl, zr) = unsafe { split_at_mut_raw(zst_ptr, 4, 2) };
        assert_eq!((zl.len(), zr.len()), (2, 2));
    }

    #[test]
    #[should_panic(expected = "mid خارج حدود الشريحة")]
    fn split_at_mut_raw_panics_when_mid_out_of_bounds() {
        let mut data = [1, 2, 3];
        let ptr = NonNull::new(data.as_mut_ptr()).expect("مؤشر المصفوفة غير صفري");
        // SAFETY: `ptr` يشير إلى 3 عناصر مهيأة، والدالة تفحص `mid > len` قبل بناء أي شريحة.
        let _ = unsafe { split_at_mut_raw(ptr, 3, 4) };
    }

    #[test]
    fn shared_counter_increments_through_shared_ref() {
        let counter = SharedCounter::new(10);
        let r1 = &counter;
        let r2 = &counter;
        assert_eq!(r1.get(), 10);
        assert_eq!(r1.inc(), 11);
        assert_eq!(r2.inc(), 12);
        assert_eq!(r1.get(), 12);
        assert_eq!(r2.get(), 12);
    }

    #[test]
    fn write_and_read_packed_len_without_ub() {
        assert_eq!(std::mem::size_of::<PackedHeader>(), 5);
        assert_eq!(std::mem::align_of::<PackedHeader>(), 1);

        let mut hdr = PackedHeader {
            tag: 7,
            len: PackedU32::new(100),
        };
        assert_eq!(read_packed_len(&hdr), 100);
        write_packed_len(&mut hdr, 0xDEAD_BEEF);
        let tag = hdr.tag;
        assert_eq!(tag, 7);
        assert_eq!(read_packed_len(&hdr), 0xDEAD_BEEF);

        write_packed_len(&mut hdr, 0);
        assert_eq!(read_packed_len(&hdr), 0);
        write_packed_len(&mut hdr, u32::MAX);
        assert_eq!(read_packed_len(&hdr), u32::MAX);

        // فحص ثوابت المصدر: اشتراط استخدام `&raw mut` (أو `addr_of_mut!`) و`write_unaligned` داخل `write_packed_len`
        let prod_src = strip_comments_and_tests(include_str!("pointers.rs"));
        let write_body = extract_fn_body(&prod_src, "write_packed_len")
            .expect("يجب أن تبقى الدالة write_packed_len معرّفة في pointers.rs");
        let normalized_body = write_body.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            normalized_body.contains("&raw mut")
                || normalized_body.contains("& raw mut")
                || write_body.contains("addr_of_mut!"),
            "يجب أن تستخدم write_packed_len المؤشر الخام `&raw mut` (أو `addr_of_mut!`) بدل الإسناد المباشر للحقل المضغوط"
        );
        assert!(
            write_body.contains("write_unaligned"),
            "يجب أن تستخدم write_packed_len الدالة `write_unaligned` للكتابة غير المحاذاة عبر المؤشر الخام"
        );
    }

    #[repr(align(8))]
    struct AlignedNode(u64);

    #[test]
    fn tagged_ptr_roundtrips_tag_and_preserves_strict_provenance() {
        assert_eq!(TaggedPtr::<AlignedNode>::tag_mask(), 0b111);

        let node = AlignedNode(0xCAFE_BABE);
        let zero_tagged = TaggedPtr::from_ref(&node, 0);
        assert_eq!(zero_tagged.tag(), 0);
        assert_eq!(zero_tagged.untagged_ptr(), std::ptr::from_ref(&node));

        let tagged = TaggedPtr::from_ref(&node, 0b101);
        assert_eq!(tagged.tag(), 0b101);
        // SAFETY: `node` حيّ طوال مدة القراءة ولا يوجد `&mut` متداخل.
        assert_eq!(unsafe { tagged.as_ref() }.0, 0xCAFE_BABE);

        let retagged = tagged.with_tag(0b111);
        assert_eq!(retagged.tag(), 0b111);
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
    #[should_panic(expected = "tag خارج حدود القناع")]
    fn tagged_ptr_with_tag_rejects_overflow() {
        let node = AlignedNode(7);
        let tagged = TaggedPtr::from_ref(&node, 0b001);
        let _ = tagged.with_tag(0b1000);
    }

    #[test]
    #[should_panic(expected = "محاذاة غير كافية")]
    fn tagged_ptr_rejects_align_one_with_nonzero_tag() {
        let byte: u8 = 0xAB;
        let _ = TaggedPtr::from_ref(&byte, 1);
    }

    #[test]
    #[should_panic(expected = "محاذاة غير كافية")]
    fn tagged_ptr_rejects_align_one_with_zero_tag() {
        let byte: u8 = 0xAB;
        let _ = TaggedPtr::from_ref(&byte, 0);
    }

    #[test]
    #[should_panic(expected = "المؤشر غير محاذٍ")]
    fn tagged_ptr_rejects_unaligned_nonnull() {
        let buf = [0u64; 2];
        let base = NonNull::from(&buf[0]).cast::<u8>();
        // SAFETY: الإزاحة بمقدار بايت واحد تقع ضمن حدود `[0u64; 2]` (16 بايت) وتُبقي المؤشر
        // غير صفري ومحافظًا على Provenance دون أي فك إشارة.
        let unaligned =
            unsafe { NonNull::new_unchecked(base.as_ptr().add(1)).cast::<AlignedNode>() };
        let _ = TaggedPtr::new(unaligned, 0);
    }

    fn assert_self_ref_ptr_points_to_buf(pinned: &Pin<Rc<PinnedSelfRef>>) {
        let expected = NonNull::new(pinned.buf.get().cast::<u8>());
        assert_eq!(
            pinned.ptr.get(),
            expected,
            "يجب تهيئة المؤشّر الذاتي `ptr` ليشير مباشرةً إلى بداية المخزن الداخلي `buf`"
        );
    }

    #[test]
    fn pinned_self_ref_initializes_and_reads_safely_under_pin_rc() {
        let empty = PinnedSelfRef::new(b"");
        assert_self_ref_ptr_points_to_buf(&empty);
        assert_eq!(empty.as_ref().as_bytes(), b"");

        let pinned = PinnedSelfRef::new(b"miri-pinned-drill");
        assert_self_ref_ptr_points_to_buf(&pinned);
        assert_eq!(pinned.as_ref().as_bytes(), b"miri-pinned-drill");

        let exact = [b'Z'; 32];
        let exact_pinned = PinnedSelfRef::new(&exact);
        assert_self_ref_ptr_points_to_buf(&exact_pinned);
        assert_eq!(exact_pinned.as_ref().as_bytes(), &exact);

        let long_input = [b'X'; 40];
        let truncated = PinnedSelfRef::new(&long_input);
        assert_self_ref_ptr_points_to_buf(&truncated);
        assert_eq!(truncated.as_ref().as_bytes(), &[b'X'; 32]);
    }

    #[test]
    fn pinned_self_ref_move_swap_and_clone_are_miri_sound() {
        let mut a = PinnedSelfRef::new(b"miri-alpha");
        let mut b = PinnedSelfRef::new(b"miri-beta");
        std::mem::swap(&mut a, &mut b);
        assert_self_ref_ptr_points_to_buf(&a);
        assert_self_ref_ptr_points_to_buf(&b);
        assert_eq!(a.as_ref().as_bytes(), b"miri-beta");
        assert_eq!(b.as_ref().as_bytes(), b"miri-alpha");

        let cloned = a.clone();
        drop(a);
        assert_self_ref_ptr_points_to_buf(&cloned);
        assert_eq!(cloned.as_ref().as_bytes(), b"miri-beta");
    }

    fn strip_comments_and_tests(src: &str) -> String {
        let head = src.split("#[cfg(test)]").next().unwrap_or(src);
        let bytes = head.as_bytes();
        let mut out = String::with_capacity(head.len());
        let mut i = 0;
        let mut block_depth = 0usize;
        let mut in_string = false;

        while i < bytes.len() {
            if block_depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_string {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth = 1;
                i += 2;
                continue;
            }
            if bytes[i] == b'\'' {
                if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                    out.push(' ');
                    i += 4;
                    continue;
                }
                if i + 2 < bytes.len() && bytes[i + 1] != b'\'' && bytes[i + 2] == b'\'' {
                    out.push(' ');
                    i += 3;
                    continue;
                }
            }
            if bytes[i] == b'"' {
                in_string = true;
                out.push('"');
                i += 1;
                continue;
            }
            let ch = head[i..].chars().next().expect("valid utf-8 char");
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn extract_fn_body<'a>(src: &'a str, fn_name: &str) -> Option<&'a str> {
        let needle = format!("fn {fn_name}");
        let start = src.find(&needle)?;
        let rest = &src[start + needle.len()..];
        let open_rel = rest.find('{')?;
        let body_start = start + needle.len() + open_rel;
        let mut depth = 0usize;
        for (offset, ch) in src[body_start..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&src[body_start..=body_start + offset]);
                    }
                }
                _ => {}
            }
        }
        None
    }
}
