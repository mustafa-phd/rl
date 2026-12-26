//! تدريب 3 (درس 5.1 — تذكرة التكافؤ أحادية الاستهلاك `Move-Only IdempotencyLease`، رمز خطأ المترجم `E0382`):
//!
//! **العقد وثوابت الملكية:**
//! - يجب أن تبقى `IdempotencyLease` غير قابلة للنسخ أو الاستنساخ (`!Copy` و`!Clone`)
//!   وأن تستهلك كل من `complete` و`abort` التذكرة بالملكية.
//! - تسجّل `process_payment` كل محاولة دفع في `completed` عند `succeeded == true`
//!   أو في `aborted` عند `succeeded == false` حصريًا دون استهلاك مزدوج.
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
