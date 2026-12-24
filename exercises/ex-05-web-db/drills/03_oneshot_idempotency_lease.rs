//! تدريب 3 (درس 5.1 — تذكرة التكافؤ أحادية الاستهلاك `Move-Only IdempotencyLease`):
//!
//! الخطأ المقصود (`E0382`):
//! تذكرة الملكية `IdempotencyLease` لا تطبّق `Copy` ولا `Clone` عمدًا كي يستحيل
//! استدعاء `complete` ثم `abort` (أو إكمال الحجز مرتين) بنفس التذكرة.
//!
//! المطلوب إصلاحه:
//! - لا تُضف `Copy` أو `Clone` إلى `IdempotencyLease`.
//! - أصلح `process_payment` بحيث تستهلك التذكرة في مسار واحد فقط (`complete` عند النجاح
//!   أو `abort` عند الفشل العابر)، ولا تعيد استخدامها بعد النقل.
//!
//! للتحقق عبر حارس التدريبات:
//! `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db --test drill_harness`
#![crate_type = "lib"]

#[derive(Debug, PartialEq, Eq)]
pub struct IdempotencyLease {
    key: String,
    generation: u64,
}

#[derive(Default)]
pub struct MiniIdemStore {
    pub completed: Vec<(String, u64)>,
    pub aborted: Vec<(String, u64)>,
}

impl MiniIdemStore {
    pub fn begin(&self, key: &str, generation: u64) -> IdempotencyLease {
        IdempotencyLease {
            key: key.to_string(),
            generation,
        }
    }

    pub fn complete(&mut self, lease: IdempotencyLease) {
        self.completed.push((lease.key, lease.generation));
    }

    pub fn abort(&mut self, lease: IdempotencyLease) {
        self.aborted.push((lease.key, lease.generation));
    }
}

pub fn process_payment(store: &mut MiniIdemStore, key: &str, generation: u64, succeeded: bool) {
    let lease = store.begin(key, generation);
    if succeeded {
        store.complete(lease);
    }
    store.abort(lease);
}
