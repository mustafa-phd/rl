//! تدريب 01 — إرسال `Rc<T>` عبر حدود الخيوط (`E0277`: `Rc` لا يطبّق `Send`).
//!
//! المهمة: أصلح نوع المشاركة الذكي بحيث يمكن مشاركة ملكية `label` بين الخيط الرئيسي
//! والخيط العامل عبر `std::thread::spawn` بالتزامن ودون استنساخ النص نفسه.
#![crate_type = "lib"]

use std::rc::Rc;
use std::thread;

pub fn share_label_across_thread(
    label: String,
    on_worker: impl FnOnce(&str) -> String + Send + 'static,
    on_main: impl FnOnce(&str) -> String,
) -> (String, String) {
    let label = Rc::new(label);
    let worker_label = Rc::clone(&label);

    let handle = thread::spawn(move || on_worker(worker_label.as_str()));
    let main_out = on_main(label.as_str());
    let worker_out = handle.join().unwrap();

    (worker_out, main_out)
}
