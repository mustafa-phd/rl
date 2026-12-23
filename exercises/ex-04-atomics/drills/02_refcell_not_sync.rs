//! تدريب 02 — مشاركة `RefCell<T>` بين الخيوط (`E0277`: `RefCell` يطبّق `Send` لكنه `!Sync`).
//!
//! المهمة: `Arc<T>` يتطلب `T: Send + Sync` ليصبح `Send` عبر الخيوط، بينما عدّاد الاستعارة
//! داخل `RefCell` غير ذرّي. أصلح أداة التزامن الداخلية بحيث يزداد العدّاد بأمان عبر خيطين
//! لعدد متغيّر من التكرارات (`iterations_per_thread`) مع استدعاء `on_step` في كل تكرار.
#![crate_type = "lib"]

use std::cell::RefCell;
use std::sync::Arc;
use std::thread;

pub fn concurrent_increment(
    iterations_per_thread: u32,
    on_step: impl Fn() + Send + Sync + 'static,
) -> u32 {
    let counter = Arc::new(RefCell::new(0u32));
    let on_step = Arc::new(on_step);
    let mut handles = Vec::new();

    for _ in 0..2 {
        let c = Arc::clone(&counter);
        let hook = Arc::clone(&on_step);
        handles.push(thread::spawn(move || {
            for _ in 0..iterations_per_thread {
                hook();
                *c.borrow_mut() += 1;
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let total = *counter.borrow();
    total
}
