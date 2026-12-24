//! تدريب 2 (درس 5.1 / 5.1ب — `Send + Sync + 'static` لحالة الخادم المشتركة):
//!
//! الخطأ المقصود (`E0277`):
//! في خوادم `Axum` و `tonic` فوق `Tokio` متعدد الخيوط، يجب أن تكون حالة التطبيق المشتركة
//! آمنة للنقل والمشاركة بين الخيوط (`Send + Sync + 'static`). استخدام `Rc<RefCell<...>>`
//! يُفشل الترجمة فورًا.
//!
//! المطلوب إصلاحه:
//! - لا تعدّل توقيع `mount_shared_state<S: Send + Sync + 'static>`.
//! - استبدل تمثيل العدّاد داخل `AppState` بتمثيل يقبل التعديل الداخلي الآمن بين الخيوط
//!   (`AtomicUsize` أو `Mutex<usize>` أو `RwLock<usize>`) ويحقق `Send + Sync + 'static`
//!   بحيث تجتاز الحالة فحص `mount_shared_state` وتعمل زيادات `increment(&self)` بدقة عبر عدّة خيوط.
//!
//! للتحقق عبر حارس التدريبات:
//! `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db --test drill_harness`
#![crate_type = "lib"]

use std::cell::RefCell;
use std::rc::Rc;

pub struct AppState {
    in_flight: Rc<RefCell<usize>>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            in_flight: Rc::new(RefCell::new(0)),
        }
    }

    pub fn increment(&self) {
        *self.in_flight.borrow_mut() += 1;
    }

    pub fn current(&self) -> usize {
        *self.in_flight.borrow()
    }
}

pub fn mount_shared_state<S: Send + Sync + 'static>(state: S) -> S {
    state
}

pub fn build_mounted_state() -> AppState {
    mount_shared_state(AppState::new())
}
