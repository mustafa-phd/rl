//! تدريب 01 — إرسال `Rc<T>` عبر حدود الخيوط (`E0277`: `Rc` لا يطبّق `Send`).
//!
//! المهمة: أصلح نوع المشاركة الذكي بحيث يمكن نقل الملكية المشتركة إلى خيط عامل
//! عبر `std::thread::spawn` بأمان ودون نسخ النص، مع الإبقاء على `assert_eq!`.

use std::rc::Rc;
use std::thread;

fn main() {
    let label = Rc::new(String::from("worker-payload"));
    let worker_label = Rc::clone(&label);

    let handle = thread::spawn(move || format!("{}:ok", worker_label));

    assert_eq!(handle.join().unwrap(), "worker-payload:ok");
    assert_eq!(label.as_str(), "worker-payload");
}
