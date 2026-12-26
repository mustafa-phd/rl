use std::alloc::{Layout, alloc, dealloc, handle_alloc_error};
use std::marker::PhantomData;
use std::mem::{self, ManuallyDrop};
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};

/// صندوق مخصّص يدويًا على الكومة (Heap) يوضّح `Layout` و `ptr::write` و `ptr::drop_in_place` و `dealloc`.
///
/// يتعامل بأمان مع الأنواع ذات الحجم الصفري (ZST) دون تمرير `Layout` بحجم 0 إلى `alloc`
/// (لأن تمرير حجم صفري إلى `alloc` يُعدّ سلوكًا غير معرّف).
///
/// ```
/// use level_07_unsafe_miri::RawBox;
///
/// let mut boxed = RawBox::new(String::from("miri-safe"));
/// boxed.push_str("!");
/// assert_eq!(boxed.as_str(), "miri-safe!");
/// assert_eq!(boxed.into_inner(), "miri-safe!");
/// ```
pub struct RawBox<T> {
    ptr: NonNull<T>,
    _marker: PhantomData<T>,
}

impl<T> RawBox<T> {
    /// تخصيص مساحة على الكومة وكتابة `value` عبر `ptr::write` دون تشغيل `Drop` على ذاكرة غير مهيأة.
    pub fn new(value: T) -> Self {
        if mem::size_of::<T>() == 0 {
            let ptr: NonNull<T> = NonNull::dangling();
            // SAFETY: النوع ذو حجم صفري (ZST) والمؤشر `dangling` محاذٍ وصالح للكتابة الصفرية.
            unsafe { ptr.as_ptr().write(value) };
            return Self {
                ptr,
                _marker: PhantomData,
            };
        }

        let layout = Layout::new::<T>();
        // SAFETY: تحققنا أعلاه أن `size_of::<T>() > 0`، و `Layout::new::<T>()` محاذٍ وصالح دائمًا.
        let raw = unsafe { alloc(layout) }.cast::<T>();
        let Some(ptr) = NonNull::new(raw) else {
            handle_alloc_error(layout);
        };

        // SAFETY: `ptr` غير فارغ ومخصّص حديثًا بمحاذاة `T`، ونستخدم `write` لتفادي إسقاط بايتات غير مهيأة.
        unsafe { ptr.as_ptr().write(value) };
        Self {
            ptr,
            _marker: PhantomData,
        }
    }

    /// استخراج القيمة الداخلية وتحرير ذاكرة الكومة دون إسقاط القيمة نفسها.
    pub fn into_inner(self) -> T {
        let this = ManuallyDrop::new(self);
        // SAFETY: `this.ptr` يشير إلى قيمة `T` مهيأة وصالحة، ولن يعمل `Drop` بفضل `ManuallyDrop`.
        let value = unsafe { this.ptr.as_ptr().read() };
        if mem::size_of::<T>() > 0 {
            let layout = Layout::new::<T>();
            // SAFETY: الذاكرة خُصّصت بنفس `Layout::new::<T>()` في `RawBox::new`.
            unsafe { dealloc(this.ptr.as_ptr().cast::<u8>(), layout) };
        }
        value
    }
}

impl<T> Deref for RawBox<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: `self.ptr` يشير إلى قيمة `T` مهيأة طوال عمر `RawBox`.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> DerefMut for RawBox<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: لدينا مرجع حصري `&mut self`، و `self.ptr` يشير إلى قيمة `T` مهيأة.
        unsafe { self.ptr.as_mut() }
    }
}

impl<T> Drop for RawBox<T> {
    fn drop(&mut self) {
        struct DeallocGuard<T> {
            ptr: NonNull<T>,
        }

        impl<T> Drop for DeallocGuard<T> {
            fn drop(&mut self) {
                if mem::size_of::<T>() > 0 {
                    // SAFETY: الذاكرة خُصّصت بنفس `Layout::new::<T>()` في `RawBox::new`،
                    // وقد نُفّذ `ptr::drop_in_place` على القيمة قبل تشغيل هذا الحارس.
                    unsafe {
                        dealloc(self.ptr.as_ptr().cast::<u8>(), Layout::new::<T>());
                    }
                }
            }
        }

        let _guard = DeallocGuard { ptr: self.ptr };
        // SAFETY: `self.ptr` يشير إلى قيمة `T` مهيأة؛ الحارس `_guard` يضمن تحرير الكومة
        // حتى إذا أطلق `T::drop` ذعرًا (`panic!`) أثناء التفكيك (unwinding).
        unsafe {
            ptr::drop_in_place(self.ptr.as_ptr());
        }
    }
}

// SAFETY: `RawBox<T>` يملك القيمة `T` ملكية حصرية فريدة عبر `NonNull<T>` (لا ترادف ولا نسخ
// للمؤشر)، وتحرير الذاكرة في `Drop` يتم عبر المخصّص العام الآمن للخيوط (`dealloc`).
// وبما أن `T: Send`، فإن نقل `RawBox<T>` إلى خيط آخر وإسقاطه هناك آمن تمامًا وخالٍ من سباق البيانات.
unsafe impl<T: Send> Send for RawBox<T> {}

// SAFETY: المرجع المشترك `&RawBox<T>` لا يمنح إلا `&T` عبر `Deref` دون أي تعديل داخلي
// غير متزامن. وبما أن `T: Sync`، فإن مشاركة `&RawBox<T>` عبر عدة خيوط آمنة تمامًا.
unsafe impl<T: Sync> Sync for RawBox<T> {}

#[cfg(test)]
#[path = "raw_box_tests.rs"]
mod tests;
