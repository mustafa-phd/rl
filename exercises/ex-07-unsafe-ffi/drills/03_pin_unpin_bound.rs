//! تدريب 03 — قيد `Unpin` على `Pin<&mut T>` (`E0277`: `PhantomPinned: Unpin` غير متحقق).
//!
//! المهمة: يملك `PinnedRecord` الحقل `PhantomPinned` لحماية ثبات عنوانه في الذاكرة؛
//! أصلح القراءة في `read_id` بحيث لا تطلب `Pin::get_mut()` ولا تفك التثبيت ولا تُزِل `PhantomPinned`.
#![crate_type = "lib"]

use std::marker::PhantomPinned;
use std::pin::Pin;

pub struct PinnedRecord {
    id: u64,
    _pin: PhantomPinned,
}

impl PinnedRecord {
    pub const fn new(id: u64) -> Self {
        Self {
            id,
            _pin: PhantomPinned,
        }
    }

    pub fn id(self: Pin<&Self>) -> u64 {
        self.get_ref().id
    }
}

pub fn read_id(rec: Pin<&mut PinnedRecord>) -> u64 {
    let inner: &mut PinnedRecord = rec.get_mut();
    inner.id
}
