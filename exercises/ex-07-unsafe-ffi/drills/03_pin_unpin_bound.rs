//! تدريب 03 — قيد `Unpin` على `Pin<&mut T>` (`E0277`: `PhantomPinned: Unpin` غير متحقق).
//!
//! المهمة: يملك `PinnedRecord` الحقل `PhantomPinned` لحماية ثبات عنوانه في الذاكرة؛
//! أصلح القراءة بحيث لا تطلب `Pin::get_mut()` ولا تفك التثبيت ولا تُزِل `PhantomPinned`.

use std::marker::PhantomPinned;
use std::pin::{Pin, pin};

struct PinnedRecord {
    id: u64,
    _pin: PhantomPinned,
}

impl PinnedRecord {
    fn id(self: Pin<&Self>) -> u64 {
        self.get_ref().id
    }
}

fn read_id(rec: Pin<&mut PinnedRecord>) -> u64 {
    let inner: &mut PinnedRecord = rec.get_mut();
    inner.id
}

fn main() {
    let mut rec = pin!(PinnedRecord {
        id: 707,
        _pin: PhantomPinned,
    });
    assert_eq!(read_id(rec.as_mut()), 707);
    assert_eq!(rec.as_ref().id(), 707);
}
