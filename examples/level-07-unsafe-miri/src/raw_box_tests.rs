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
fn raw_box_runs_drop_in_place_exactly_once() {
    let drops = Rc::new(Cell::new(0));
    {
        let mut boxed = RawBox::new(DropTracker {
            drops: Rc::clone(&drops),
            id: 7,
        });
        assert_eq!(boxed.id, 7);
        boxed.id = 99;
        assert_eq!(boxed.id, 99);
        assert_eq!(drops.get(), 0);
    }
    assert_eq!(drops.get(), 1);
}

#[test]
fn raw_box_into_inner_transfers_ownership_cleanly() {
    let drops = Rc::new(Cell::new(0));
    let boxed = RawBox::new(DropTracker {
        drops: Rc::clone(&drops),
        id: 11,
    });
    let inner = boxed.into_inner();
    assert_eq!(inner.id, 11);
    assert_eq!(drops.get(), 0);
    drop(inner);
    assert_eq!(drops.get(), 1);
}

#[test]
fn raw_box_handles_zero_sized_type_without_ub() {
    let boxed = RawBox::new(());
    let () = *boxed;
    assert_eq!(boxed.into_inner(), ());
}

#[test]
fn raw_box_deallocates_when_inner_drop_panics() {
    struct PanicOnDrop {
        drops: Rc<Cell<usize>>,
        _payload: [u64; 4],
    }

    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
            panic!("simulated panic in RawBox inner Drop");
        }
    }

    let drops = Rc::new(Cell::new(0));
    let drops_clone = Rc::clone(&drops);

    let result = catch_unwind(AssertUnwindSafe(move || {
        let boxed = RawBox::new(PanicOnDrop {
            drops: drops_clone,
            _payload: [1, 2, 3, 4],
        });
        drop(boxed);
    }));

    assert!(result.is_err());
    assert_eq!(drops.get(), 1);
}

#[test]
fn raw_box_drops_zst_with_drop_impl_without_dealloc() {
    thread_local! {
        static ZST_DROPS: Cell<usize> = const { Cell::new(0) };
    }

    struct ZstDrop;

    impl Drop for ZstDrop {
        fn drop(&mut self) {
            ZST_DROPS.with(|count| count.set(count.get() + 1));
        }
    }

    assert_eq!(mem::size_of::<ZstDrop>(), 0);
    ZST_DROPS.with(|count| count.set(0));

    {
        let _boxed = RawBox::new(ZstDrop);
        assert_eq!(ZST_DROPS.with(Cell::get), 0);
    }

    assert_eq!(ZST_DROPS.with(Cell::get), 1);
}

#[test]
fn raw_box_send_and_sync_across_threads() {
    use rl_test_utils::assert_send;
    fn assert_sync<T: Sync>() {}

    assert_send::<RawBox<String>>();
    assert_sync::<RawBox<String>>();
    assert_send::<RawBox<u32>>();
    assert_sync::<RawBox<u32>>();
    assert_send::<RawBox<()>>();
    assert_sync::<RawBox<()>>();

    // نقل ملكية RawBox<String> إلى خيط آخر وتعديله ثم استعادته وإسقاطه تحت Miri.
    let boxed = RawBox::new(String::from("cross-thread"));
    let handle = std::thread::spawn(move || {
        let mut moved = boxed;
        moved.push_str("-ok");
        moved
    });
    let returned = handle.join().expect("worker thread must not panic");
    assert_eq!(returned.as_str(), "cross-thread-ok");

    // مشاركة &RawBox<Vec<u32>> عبر خيوط متعددة عبر std::thread::scope للتحقق من Sync.
    let shared = RawBox::new(vec![10u32, 20, 30, 40]);
    let sum = std::thread::scope(|s| {
        let t1 = s.spawn(|| shared[0] + shared[1]);
        let t2 = s.spawn(|| shared[2] + shared[3]);
        t1.join().expect("t1 must not panic") + t2.join().expect("t2 must not panic")
    });
    assert_eq!(sum, 100);
}

#[test]
fn nonnull_npo_covariance_and_dangling_are_miri_sound() {
    fn shrink_nonnull<'a>(p: NonNull<&'static str>) -> NonNull<&'a str> {
        p
    }

    assert_eq!(
        mem::size_of::<Option<NonNull<u64>>>(),
        mem::size_of::<*mut u64>()
    );
    assert!(NonNull::new(ptr::null_mut::<u64>()).is_none());

    let mut val = 10u64;
    let mut nn = NonNull::from(&mut val);
    // SAFETY: `nn` مشتق من `&mut val` الحيّ والمحاذى ولا توجد مراجع أخرى متداخلة.
    unsafe {
        *nn.as_mut() += 32;
    }
    assert_eq!(val, 42);

    let static_label: &'static str = "level-07";
    let nn_static = NonNull::from(&static_label);
    let narrowed: NonNull<&str> = shrink_nonnull(nn_static);
    // SAFETY: `static_label` حيّ ولا توجد كتابة متزامنة أثناء القراءة.
    assert_eq!(unsafe { *narrowed.as_ref() }, "level-07");

    let empty_ptr: NonNull<u32> = NonNull::dangling();
    // SAFETY: الطول 0، و `dangling()` غير صفري ومحاذٍ لـ `align_of::<u32>()`.
    let empty = unsafe { slice::from_raw_parts(empty_ptr.as_ptr(), 0) };
    assert!(empty.is_empty());

    let zst_ptr: NonNull<()> = NonNull::dangling();
    // SAFETY: `()` نوع صفري الحجم (`ZST`) والمؤشر محاذٍ وغير صفري.
    let () = unsafe { zst_ptr.as_ptr().read() };
}
