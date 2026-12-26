//! تمارين درس 7.4: تهيئة الذاكرة غير المهيأة (`MaybeUninit<T>`) مع تنظيف `Drop` عند الانهيار،
//! وغلاف الملكية الآمن `OwnedBox<T>` حول `NonNull<T>` و `PhantomData<T>`.

use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ptr::NonNull;

/// هيّئ المخزن غير المهيأ `buf` في موضعه عنصرًا بعنصر باستدعاء `init(i)` بالترتيب `0..buf.len()`،
/// ثم أعد شريحة مهيأة `&mut [u32]` مرتبطة بعمر `buf`.
///
/// العقد المطلوب:
/// - يُستدعى `init(i)` بالترتيب `0..buf.len()` مرة واحدة لكل فهرس.
/// - يُكتب كل عنصر في خانته داخل `buf` ثم تُحوَّل الشريحة إلى `&mut [u32]` في موضعها دون نسخ أو تخصيص.
/// - يجب دعم الشريحة الفارغة (`buf.is_empty()`).
#[expect(unused_variables, unused_mut, reason = "غير مستخدم حتى إكمال التمرين")]
pub fn init_array(buf: &mut [MaybeUninit<u32>], mut init: impl FnMut(usize) -> u32) -> &mut [u32] {
    todo!("هيّئ الشريحة غير المهيأة في موضعها بالترتيب 0..buf.len() ثم أعد &mut [u32]")
}

/// هيّئ المخزن غير المهيأ `buf` في موضعه للنوع العام `T` (حتى للأنواع ذات `Drop` وغير `Copy` و `ZST`)
/// بأمان كامل ضد الانهيار (`Panic Safety`)، ثم أعد شريحة مهيأة `&mut [T]` مرتبطة بعمر `buf`.
///
/// العقد المطلوب:
/// - يُستدعى `init(i)` بالترتيب `0..buf.len()` مرة واحدة لكل فهرس.
/// - إذا أطلق `init(k)` ذعرًا (`panic!`)، يجب إسقاط العناصر المهيأة `0..k` فقط دون تسريب
///   ودون إسقاط أي خانة غير مهيأة `k..buf.len()`.
/// - عند اكتمال جميع الخانات، لا يجوز إسقاط أي عنصر قبل إرجاع `&mut [T]`.
#[expect(unused_variables, unused_mut, reason = "غير مستخدم حتى إكمال التمرين")]
pub fn try_init_array_panic_safe<T>(
    buf: &mut [MaybeUninit<T>],
    mut init: impl FnMut(usize) -> T,
) -> &mut [T] {
    todo!("هيّئ الشريحة العامة في موضعها بأمان ضد panic مع تنظيف البادئة المهيأة فقط")
}

/// غلاف ملكية آمن حول مؤشر `NonNull<T>` مخصَّص على الكومة، مع `PhantomData<T>` لإبلاغ `dropck`.
///
/// يغفل `OwnedBox<T>` تطبيق `Send`/`Sync` عمدًا فيبقى `!Send + !Sync` افتراضيًا.
pub struct OwnedBox<T> {
    #[expect(dead_code, reason = "غير مستخدم حتى إكمال التمرين")]
    ptr: NonNull<T>,
    _marker: PhantomData<T>,
}

impl<T> OwnedBox<T> {
    /// خصّص `value` على الكومة وتبنَّ ملكيتها داخل `OwnedBox<T>`.
    #[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
    pub fn new(value: T) -> Self {
        let _ = PhantomData::<T>;
        todo!("خصّص القيمة على الكومة وغلّف مؤشرها بـ NonNull")
    }

    /// أعد مرجعًا مشتركًا `&T` إلى القيمة المملوكة.
    pub fn get(&self) -> &T {
        todo!("أعد مرجعًا مشتركًا إلى القيمة المملوكة")
    }

    /// أعد مرجعًا حصريًا قابلًا للتعديل `&mut T` إلى القيمة المملوكة.
    pub fn get_mut(&mut self) -> &mut T {
        todo!("أعد مرجعًا حصريًا إلى القيمة المملوكة")
    }
}

impl<T> Drop for OwnedBox<T> {
    fn drop(&mut self) {
        // مكسور عمدًا في المختبر: لا يحرّر الكومة ولا يُسقط القيمة الداخلية T بعد.
    }
}

#[cfg(test)]
#[path = "memory_tests.rs"]
mod tests;
