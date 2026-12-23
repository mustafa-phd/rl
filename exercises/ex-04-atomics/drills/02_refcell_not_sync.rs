//! تدريب 02 — مشاركة `RefCell<T>` بين الخيوط (`E0277`: `RefCell` يطبّق `Send` لكنه `!Sync`).
//!
//! المهمة: `Arc<T>` يتطلب `T: Send + Sync` ليصبح `Send` عبر الخيوط، بينما عدّاد الاستعارة
//! داخل `RefCell` غير ذرّي. أصلح أداة التزامن الداخلية بحيث يزداد العدّاد بأمان عبر خيطين.

use std::cell::RefCell;
use std::sync::Arc;
use std::thread;

fn main() {
    let counter = Arc::new(RefCell::new(0u32));
    let mut handles = Vec::new();

    for _ in 0..2 {
        let c = Arc::clone(&counter);
        handles.push(thread::spawn(move || {
            for _ in 0..100 {
                *c.borrow_mut() += 1;
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(*counter.borrow(), 200);
}
