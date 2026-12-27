use super::*;
use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};

const MEMORY_SRC: &str = include_str!("memory.rs");

fn parsed_memory_source() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse_cached_or_panic(MEMORY_SRC)
}

fn assert_memory_structural_and_safety_guards() {
    let ast = parsed_memory_source();
    ex_guard_kit::check_safety_comments_for_parsed(MEMORY_SRC, &ast)
        .expect("حارس توثيق `// SAFETY:` لجميع كتل unsafe في src/memory.rs");
    assert!(
        ex_guard_kit::audit_unbounded_unsafe_lifetimes(&ast).is_empty(),
        "لا يجوز تعريض أي دالة pub unsafe fn بمدة صلاحية غير مقيدة في src/memory.rs"
    );
    assert!(
        ast.struct_all_fields_private("OwnedBox", &["ptr", "_marker"]),
        "حارس التغليف في src/memory.rs: يجب أن تبقى حقول OwnedBox (`ptr`, `_marker`) خاصة"
    );
}

struct DropTracker<'a> {
    drops: &'a Cell<usize>,
    log: Option<&'a RefCell<Vec<usize>>>,
    id: usize,
}

impl<'a> DropTracker<'a> {
    fn new(drops: &'a Cell<usize>, id: usize) -> Self {
        Self {
            drops,
            log: None,
            id,
        }
    }

    fn logged(drops: &'a Cell<usize>, log: &'a RefCell<Vec<usize>>, id: usize) -> Self {
        Self {
            drops,
            log: Some(log),
            id,
        }
    }
}

impl Drop for DropTracker<'_> {
    fn drop(&mut self) {
        self.drops.set(self.drops.get() + 1);
        if let Some(log) = self.log {
            log.borrow_mut().push(self.id);
        }
    }
}

struct ZstDrop<'a>(&'a Cell<usize>);
impl Drop for ZstDrop<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

#[test]
fn init_array_populates_all_elements() {
    assert_memory_structural_and_safety_guards();
    let mut seen = Vec::new();
    let mut buf = [const { MaybeUninit::<u32>::uninit() }; 5];
    let squares = init_array(&mut buf, |i| {
        seen.push(i);
        (i * i) as u32
    });
    assert_eq!(seen, vec![0, 1, 2, 3, 4]);
    assert_eq!(squares, &[0, 1, 4, 9, 16]);

    let mut empty_buf: [MaybeUninit<u32>; 0] = [];
    let empty = init_array(&mut empty_buf, |_| 99);
    assert_eq!(empty, &[]);
}

#[test]
fn try_init_array_panic_safe_initializes_non_copy_elements() {
    let drops = Cell::new(0usize);
    let mut buf = [const { MaybeUninit::<DropTracker<'_>>::uninit() }; 4];
    {
        let items = try_init_array_panic_safe(&mut buf, |i| DropTracker::new(&drops, i * 10));
        assert_eq!(
            items.iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![0, 10, 20, 30]
        );
        assert_eq!(drops.get(), 0);
        // SAFETY: جميع خانات `items` مهيأة بالكامل ولن يُعاد الوصول إليها بعد الإسقاط.
        unsafe {
            std::ptr::drop_in_place(items);
        }
    }
    assert_eq!(
        drops.get(),
        4,
        "يجب إسقاط جميع العناصر الأربعة مرة واحدة عند التنظيف"
    );

    let mut empty_buf: [MaybeUninit<DropTracker<'_>>; 0] = [];
    let empty = try_init_array_panic_safe(&mut empty_buf, |_| unreachable!());
    assert!(empty.is_empty());

    let zst_drops = Cell::new(0usize);
    let mut zst_buf = [const { MaybeUninit::<ZstDrop<'_>>::uninit() }; 3];
    {
        let zst_items = try_init_array_panic_safe(&mut zst_buf, |_| ZstDrop(&zst_drops));
        assert_eq!(zst_items.len(), 3);
        assert_eq!(zst_drops.get(), 0);
        // SAFETY: جميع عناصر ZST مهيأة بالكامل ولن تُستخدم بعد الإسقاط.
        unsafe {
            std::ptr::drop_in_place(zst_items);
        }
    }
    assert_eq!(zst_drops.get(), 3, "يجب إسقاط عناصر ZST الثلاثة مرة واحدة");
}

#[test]
fn try_init_array_panic_safe_drops_only_initialized_prefix_on_panic() {
    let zero_drops = Cell::new(0usize);
    let mut zero_buf = [const { MaybeUninit::<DropTracker<'_>>::uninit() }; 3];
    let fail_at_zero = catch_unwind(AssertUnwindSafe(|| {
        let _items = try_init_array_panic_safe(&mut zero_buf, |i| {
            assert!(i != 0, "انهيار متعمد عند العنصر 0");
            DropTracker::new(&zero_drops, i)
        });
    }));
    assert!(fail_at_zero.is_err());
    assert_eq!(zero_drops.get(), 0, "لا يجوز إسقاط أي خانة عند فشل العنصر 0");

    let drops = Cell::new(0usize);
    let dropped_ids = RefCell::new(Vec::new());
    let mut buf = [const { MaybeUninit::<DropTracker<'_>>::uninit() }; 5];
    let result = catch_unwind(AssertUnwindSafe(|| {
        let _items = try_init_array_panic_safe(&mut buf, |i| {
            assert!(i != 2, "انهيار متعمد عند العنصر 2");
            DropTracker::logged(&drops, &dropped_ids, i)
        });
    }));
    assert!(result.is_err(), "يجب أن ينهار البناء عند الفهرس 2");
    assert_eq!(
        drops.get(),
        2,
        "يجب تنظيف العنصرين المهيأين (0 و 1) فقط دون تسريب ودون إسقاط الخانات غير المهيأة"
    );
    let mut ids = dropped_ids.into_inner();
    ids.sort_unstable();
    assert_eq!(ids, vec![0, 1]);
}

#[test]
fn owned_box_reads_mutates_and_runs_drop_once() {
    assert_memory_structural_and_safety_guards();
    let drops = Cell::new(0usize);
    {
        let mut boxed = OwnedBox::new((String::from("init"), DropTracker::new(&drops, 1)));
        assert_eq!(boxed.get().0, "init");
        boxed.get_mut().0.push_str("-mut");
        assert_eq!(boxed.get().0, "init-mut");
        assert_eq!(drops.get(), 0);
    }
    assert_eq!(drops.get(), 1, "يجب تشغيل Drop مرة واحدة بالضبط دون تسريب");

    let zst_drops = Cell::new(0usize);
    {
        let zst_box = OwnedBox::new(ZstDrop(&zst_drops));
        assert_eq!(zst_box.get().0.get(), 0);
    }
    assert_eq!(zst_drops.get(), 1, "يجب إسقاط ZST ذي Drop مرة واحدة بالضبط");
}
