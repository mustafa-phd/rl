use super::*;
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::slice;

struct DropTracker {
    drops: Rc<Cell<usize>>,
    id: usize,
}

impl Drop for DropTracker {
    fn drop(&mut self) {
        self.drops.set(self.drops.get() + 1);
    }
}

#[test]
fn maybe_uninit_array_initializes_owned_values_without_leaks() {
    let drops = Rc::new(Cell::new(0));
    {
        let arr = init_array_with::<DropTracker, 4>(|i| DropTracker {
            drops: Rc::clone(&drops),
            id: i,
        });
        assert_eq!(arr[0].id, 0);
        assert_eq!(arr[3].id, 3);
        assert_eq!(drops.get(), 0);
    }
    assert_eq!(drops.get(), 4);
}

#[test]
fn maybe_uninit_array_drops_partial_items_on_panic() {
    let drops = Rc::new(Cell::new(0));
    let drops_clone = Rc::clone(&drops);

    let result = catch_unwind(AssertUnwindSafe(move || {
        let _arr = init_array_with::<DropTracker, 5>(|i| {
            assert!(i < 3, "simulated panic during initialization");
            DropTracker {
                drops: Rc::clone(&drops_clone),
                id: i,
            }
        });
    }));

    assert!(result.is_err());
    // العناصر 0 و 1 و 2 فقط يجب أن تكون قد سقطت — لا تسريب ولا إسقاط لذاكرة غير مهيأة.
    assert_eq!(drops.get(), 3);
}

#[test]
fn maybe_uninit_partial_prefix_and_drop_are_miri_sound() {
    let mut slot: MaybeUninit<String> = MaybeUninit::uninit();
    slot.write(String::from("uninit"));
    // SAFETY: `slot` مُهيّأ بـ `String` صالح عبر `write` أعلاه.
    unsafe {
        slot.assume_init_mut().push_str("-verified");
        assert_eq!(slot.assume_init_ref(), "uninit-verified");
        slot.assume_init_drop();
    }

    let mut buf: [MaybeUninit<u8>; 12] = [const { MaybeUninit::uninit() }; 12];
    let src = b"prefix";
    for (dst, &byte) in buf[..src.len()].iter_mut().zip(src) {
        dst.write(byte);
    }
    // SAFETY: البادئة `0..src.len()` مهيّأة بالكامل، ولا نلمس الذيل غير المهيّأ.
    let init_slice = unsafe { slice::from_raw_parts(buf.as_ptr().cast::<u8>(), src.len()) };
    assert_eq!(init_slice, b"prefix");
}
