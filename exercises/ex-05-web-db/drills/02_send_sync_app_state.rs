//! تدريب 2 (درس 5.1 / 5.1ب — `Send + Sync + 'static` لحالة الخادم المشتركة):
//!
//! الخطأ المقصود (`E0277`):
//! في خوادم `Axum` و `tonic` فوق `Tokio` متعدد الخيوط، يجب أن تكون حالة التطبيق المشتركة
//! آمنة للنقل والمشاركة بين الخيوط (`Send + Sync + 'static`). استخدام `Rc<RefCell<...>>`
//! يُفشل الترجمة فورًا.
//!
//! المطلوب إصلاحه:
//! - لا تعدّل توقيع `mount_shared_state<S: Send + Sync + 'static>`.
//! - استبدل `Rc<RefCell<usize>>` ببنية آمنة للخيوط (`Arc<Mutex<usize>>` أو `Arc<AtomicUsize>`)
//!   وأتمّ اختبار الزيادة المتزامنة عبر خيطين.
//!
//! للتحقق يدويًا:
//! `rustc --edition 2024 -D warnings exercises/ex-05-web-db/drills/02_send_sync_app_state.rs -o /tmp/drill02 && /tmp/drill02`

use std::cell::RefCell;
use std::rc::Rc;

struct AppState {
    in_flight: Rc<RefCell<usize>>,
}

fn mount_shared_state<S: Send + Sync + 'static>(state: S) -> S {
    state
}

fn main() {
    // TODO: استبدل Rc<RefCell<usize>> بـ Arc<Mutex<usize>> (أو Arc<AtomicUsize>) ليجتاز قيد Send + Sync + 'static.
    let state = mount_shared_state(AppState {
        in_flight: Rc::new(RefCell::new(0)),
    });

    *state.in_flight.borrow_mut() += 1;
    *state.in_flight.borrow_mut() += 1;
    assert_eq!(*state.in_flight.borrow(), 2);
}
