//! تدريب 04 — عدم التغاير (`Invariant`) عبر `PhantomData<*mut T>` ومنع تقليص العمر (خطأ غير مرقّم: `lifetime may not live long enough`).
//!
//! المهمة: لأن `ReadOnlySlot<T>` لا يتيح أي كتابة بل قراءة فقط، فإن استخدام `PhantomData<*mut T>`
//! جعله غير متغاير (`Invariant`) ومنع تقليص عمر `&'static str` إلى عمر محلي `&'a str`.
//! أصلح علامة `PhantomData` لتعكس التغاير المشترك للقراءة فقط مع الحفاظ على `assert_eq!`.

use std::marker::PhantomData;
use std::ptr::NonNull;

struct ReadOnlySlot<T> {
    ptr: NonNull<T>,
    _marker: PhantomData<*mut T>,
}

impl<T> ReadOnlySlot<T> {
    fn from_ref(value: &T) -> Self {
        Self {
            ptr: NonNull::from(value),
            _marker: PhantomData,
        }
    }

    /// # Safety
    /// يجب أن تبقى القيمة المشار إليها حيّة وغير معدَّلة طوال القراءة.
    unsafe fn get(&self) -> &T {
        // SAFETY: يضمن المستدعي صلاحية المؤشر وعدم تداخل `&mut`.
        unsafe { self.ptr.as_ref() }
    }
}

fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> {
    slot
}

fn main() {
    let static_label: &'static str = "strict-provenance";
    let slot_static = ReadOnlySlot::from_ref(&static_label);
    let narrowed: ReadOnlySlot<&str> = shrink_slot(slot_static);
    // SAFETY: `static_label` حيّ طوال `main` ولا توجد أي كتابة متداخلة.
    let observed = unsafe { *narrowed.get() };
    assert_eq!(observed, "strict-provenance");
}
