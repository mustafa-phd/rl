//! تدريب 04 — عدم التغاير (`Invariant`) عبر `PhantomData<*mut T>` ومنع تقليص العمر (خطأ غير مرقّم: `lifetime may not live long enough`).
//!
//! المهمة: لأن `ReadOnlySlot<T>` لا يتيح أي كتابة بل قراءة فقط، فإن استخدام `PhantomData<*mut T>`
//! جعله غير متغاير (`Invariant`) ومنع تقليص عمر `&'static str` إلى عمر محلي `&'a str`.
//! أصلح علامة `PhantomData` لتعكس التغاير المشترك للقراءة فقط.
#![crate_type = "lib"]

use std::marker::PhantomData;
use std::ptr::NonNull;

pub struct ReadOnlySlot<T> {
    ptr: NonNull<T>,
    _marker: PhantomData<*mut T>,
}

impl<T> ReadOnlySlot<T> {
    pub fn from_ref(value: &T) -> Self {
        Self {
            ptr: NonNull::from(value),
            _marker: PhantomData,
        }
    }

    /// # Safety
    /// يجب أن تبقى القيمة المشار إليها حيّة وغير معدَّلة طوال القراءة.
    pub unsafe fn get(&self) -> &T {
        // SAFETY: يضمن المستدعي صلاحية المؤشر وعدم تداخل `&mut`.
        unsafe { self.ptr.as_ref() }
    }
}

pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> {
    slot
}
