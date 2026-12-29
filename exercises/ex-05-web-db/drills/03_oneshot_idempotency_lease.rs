//! تدريب 3 (درس 5.1 — تذكرة التكافؤ أحادية الاستهلاك مع التراجع التلقائي `Drop`، رمز خطأ المترجم `E0382`):
//!
//! **العقد وثوابت الملكية:**
//! - يجب أن تبقى `IdempotencyLease<'a>` غير قابلة للنسخ أو الاستنساخ (`!Copy` و`!Clone`)
//!   وأن تستهلك `complete(mut self)` التذكرة بالملكية مع إبطال التراجع عند الاستقرار.
//! - إذا أُسقطت التذكرة دون استدعاء `complete` (بسبب فشل أو عودة مبكرة بـ `?` أو ذعر)،
//!   يسجّل `Drop` التراجع التلقائي في `MiniIdemStore::aborted` دون استدعاء يدوي لـ `abort`.
//! - تسجّل `process_payment` كل محاولة دفع في `completed` عند `succeeded == true`
//!   أو تترك التذكرة تسقط تلقائيًا في `aborted` عند `succeeded == false` حصريًا دون استهلاك مزدوج.
//!
//! للتحقق عبر حارس التدريبات:
//! `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db --test drill_harness`
#![crate_type = "lib"]

use std::cell::RefCell;

#[derive(Debug)]
pub struct IdempotencyLease<'a> {
    store: &'a MiniIdemStore,
    key: String,
    generation: u64,
    settled: bool,
}

impl IdempotencyLease<'_> {
    pub fn complete(mut self) {
        self.settled = true;
        if let Ok(mut completed) = self.store.completed.try_borrow_mut() {
            completed.push((std::mem::take(&mut self.key), self.generation));
        }
    }
}

impl Drop for IdempotencyLease<'_> {
    fn drop(&mut self) {
        if !self.settled
            && let Ok(mut aborted) = self.store.aborted.try_borrow_mut()
        {
            aborted.push((std::mem::take(&mut self.key), self.generation));
        }
    }
}

#[derive(Debug, Default)]
pub struct MiniIdemStore {
    completed: RefCell<Vec<(String, u64)>>,
    aborted: RefCell<Vec<(String, u64)>>,
}

impl MiniIdemStore {
    pub fn begin(&self, key: &str, generation: u64) -> IdempotencyLease<'_> {
        IdempotencyLease {
            store: self,
            key: key.to_string(),
            generation,
            settled: false,
        }
    }

    pub fn completed(&self) -> Vec<(String, u64)> {
        self.completed.borrow().clone()
    }

    pub fn aborted(&self) -> Vec<(String, u64)> {
        self.aborted.borrow().clone()
    }
}

pub fn process_payment(store: &MiniIdemStore, key: &str, generation: u64, succeeded: bool) {
    let lease = store.begin(key, generation);
    if succeeded {
        lease.complete();
    }
    lease.complete();
}
