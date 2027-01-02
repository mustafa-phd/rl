use std::cell::{Cell, UnsafeCell};
use std::marker::PhantomPinned;
use std::pin::Pin;
use std::ptr::NonNull;
use std::rc::Rc;
use std::slice;

/// هيكل ذاتي الإشارة مثبَّت داخل [`Pin<Rc<Self>>`] عبر [`PhantomPinned`] و [`UnsafeCell`] و [`Cell`]
/// لتوضيح علاقة التثبيت (`Pin`) بقواعد الترادف (`Stacked/Tree Borrows`) تحت Miri.
///
/// يحمل `ptr` مؤشّرًا خامًا داخل [`Cell<NonNull<u8>>`] إلى داخل المصفوفة المضمَّنة `buf`
/// نفسها؛ ويمنع `PhantomPinned` (`!Unpin`) فك التثبيت عبر `Pin::into_inner`، بينما يُبقي
/// `UnsafeCell` صلاحية القراءة عبر `ptr` سليمة عند استدعاء [`Self::as_bytes`]`(Pin<&Self>)`
/// دون أي تفرّع `Option` أو `.expect()` في مسار القراءة.
///
/// # سلامة الترادف (لماذا `Pin<Rc<Self>>` بدلًا من `Self` أو `Pin<Box<Self>>`؟)
/// نُعيد **`Pin<Rc<Self>>`** مهيَّأً بالكامل من [`Self::new`] لأنه يمنع الوصول الحصري القابل للتعديل
/// (`&mut Self` و `Box<Self>`) على مستوى نظام الأنواع نفسه، فيُبقي المؤشّر الذاتي `ptr` سليمًا تحت
/// نموذجي الترادف في **Miri** دون الاعتماد على استثناءات `!Unpin` المؤقتة:
///
/// - **Stacked Borrows:** يطبّق إعادة وسم **`Unique`** على `Box<T>` وعلى `&mut T` عندما يكون
///   `T: Unpin`، بينما يُعطّل Miri إعادة الوسم الحصرية لـ `&mut T` (ومن ضمنه `Pin<&mut Self>`)
///   عندما يكون `T: !Unpin` كحلّ مؤقت بانتظار استقرار **`UnsafePinned<T>`** (RFC 3467). مع ذلك،
///   يظل `Box<Self>` يطبّق `DerefMut` ويحمل إعادة وسم **`Unique`** عند نقله أو تمريره بالقيمة،
///   مما قد يُبطِل المؤشّر الذاتي `ptr` في `Pin<Box<Self>>`.
/// - **Tree Borrows:** لا يستخدم وسم `Unique` أصلًا، بل يتتبّع الصلاحيات عبر حالات الشجرة
///   **`Reserved`** و **`Active`** و **`Frozen`** و **`Disabled`**، ويُعطّل بدوره إعادة الوسم
///   الحصرية على مراجع `&mut T` عندما يكون `T: !Unpin` مع بقاء التعارض الكتابي محظورًا.
/// - **لماذا `Pin<Rc<Self>>` هو الحلّ الصريح؟** لأن `Rc<T>` لا يطبّق `DerefMut` و `Self: !Unpin`،
///   فيستحيل في Rust الآمن إنشاء `&mut Self` أو `Pin<&mut Self>` أو نقل الكائن عبر `Box<Self>`
///   بإعادة وسم `Unique`. وبذلك يظل النقل والتبديل والاستنساخ (`clone`) لـ `Pin<Rc<Self>>` آمنًا
///   لأنه ينقل مقبضًا مشتركًا فحسب، وتُهيَّأ `ptr` عبر `Pin<&Self>` و [`Cell::set`] بصفر كتل `unsafe`.
pub struct PinnedSelfRef {
    buf: UnsafeCell<[u8; 32]>,
    len: usize,
    ptr: Cell<NonNull<u8>>,
    _pin: PhantomPinned,
}

impl PinnedSelfRef {
    /// إنشاء هيكل ذاتي الإشارة مثبَّت ومهيَّأ بالكامل داخل [`Pin<Rc<Self>>`].
    ///
    /// تُخصَّص الذاكرة عبر [`Rc::pin`] بمؤشر مبدئي [`NonNull::dangling`] ثم يُضبط المؤشّر الذاتي
    /// `ptr` عبر `Pin<&Self>` و [`Cell::set`] باستخدام `NonNull::from(&shared.buf).cast::<u8>()`
    /// دون أي كتلة `unsafe` ودون إنشاء `&mut Self` أبدًا.
    pub fn new(input: &[u8]) -> Pin<Rc<Self>> {
        let mut buf = [0u8; 32];
        let len = input.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..len), input.get(..len)) {
            dst.copy_from_slice(src);
        }
        let pinned = Rc::pin(Self {
            buf: UnsafeCell::new(buf),
            len,
            ptr: Cell::new(NonNull::dangling()),
            _pin: PhantomPinned,
        });
        let shared: Pin<&Self> = pinned.as_ref();
        shared.ptr.set(NonNull::from(&shared.buf).cast::<u8>());
        pinned
    }

    /// قراءة البايتات عبر المؤشّر الذاتي المثبَّت مباشرةً دون تفرّع `Option`.
    pub fn as_bytes(self: Pin<&Self>) -> &[u8] {
        // SAFETY: `self` مثبّت داخل `Pin<Rc<Self>>` ولم يُنقل منذ `new()`، ويستحيل على أي
        // مستدعٍ آمن إنشاء `&mut Self` أو `Pin<&mut Self>` لأن `Rc` لا يطبّق `DerefMut`
        // و `Self: !Unpin`. والمؤشّر `self.ptr` مهيَّأ دائمًا في `new()` عبر
        // `NonNull::from(&shared.buf).cast::<u8>()` دون إعادة وسم `Unique`،
        // ويغطي `self.len <= 32` بايت مهيأة وصالحة للقراءة المشتركة طوال عمر `self`.
        unsafe { slice::from_raw_parts(self.ptr.get().as_ptr(), self.len) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem;

    #[test]
    fn pinned_self_ref_reads_bytes_safely_under_pin_rc() {
        let pinned = PinnedSelfRef::new(b"miri-pinned");
        assert_eq!(pinned.as_ref().as_bytes(), b"miri-pinned");

        let empty = PinnedSelfRef::new(b"");
        assert_eq!(empty.as_ref().as_bytes(), b"");

        let long_input = [b'Z'; 48];
        let truncated = PinnedSelfRef::new(&long_input);
        assert_eq!(truncated.as_ref().as_bytes(), &[b'Z'; 32]);
    }

    #[test]
    fn pinned_self_ref_move_swap_and_clone_are_miri_sound() {
        fn roundtrip(p: Pin<Rc<PinnedSelfRef>>) -> Pin<Rc<PinnedSelfRef>> {
            assert_eq!(p.as_ref().as_bytes(), b"alpha-buffer");
            p
        }

        let mut a = PinnedSelfRef::new(b"alpha-buffer");
        let mut b = PinnedSelfRef::new(b"beta-buffer");

        // نقل المقبض عبر حدود دالة دون إعادة وسم `Unique` على التخصيص الداخلي.
        a = roundtrip(a);
        assert_eq!(a.as_ref().as_bytes(), b"alpha-buffer");

        // تبديل مقبضَي `Pin<Rc<PinnedSelfRef>>` بأمان دون تحريك التخصيص المثبّت في الكومة.
        mem::swap(&mut a, &mut b);
        assert_eq!(a.as_ref().as_bytes(), b"beta-buffer");
        assert_eq!(b.as_ref().as_bytes(), b"alpha-buffer");

        // استنساخ `Pin<Rc<PinnedSelfRef>>` وإسقاط النسخة الأصلية ثم القراءة عبر النسخة المستنسخة.
        let cloned = a.clone();
        assert_eq!(a.as_ref().as_bytes(), b"beta-buffer");
        assert_eq!(cloned.as_ref().as_bytes(), b"beta-buffer");
        drop(a);
        assert_eq!(cloned.as_ref().as_bytes(), b"beta-buffer");
    }
}
