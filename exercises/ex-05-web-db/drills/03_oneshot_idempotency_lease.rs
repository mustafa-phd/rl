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
//! للتحقق يدويًا:
//! `rustc --edition 2024 -D warnings exercises/ex-05-web-db/drills/03_oneshot_idempotency_lease.rs -o /tmp/drill03 && /tmp/drill03`

#[derive(Debug, PartialEq, Eq)]
struct IdempotencyLease {
    key: String,
    generation: u64,
}

#[derive(Default)]
struct MiniIdemStore {
    completed: Vec<(String, u64)>,
    aborted: Vec<(String, u64)>,
}

impl MiniIdemStore {
    fn begin(&self, key: &str, generation: u64) -> IdempotencyLease {
        IdempotencyLease {
            key: key.to_string(),
            generation,
        }
    }

    fn complete(&mut self, lease: IdempotencyLease) {
        self.completed.push((lease.key, lease.generation));
    }

    fn abort(&mut self, lease: IdempotencyLease) {
        self.aborted.push((lease.key, lease.generation));
    }
}

fn process_payment(store: &mut MiniIdemStore, key: &str, generation: u64, succeeded: bool) {
    let lease = store.begin(key, generation);
    if succeeded {
        store.complete(lease);
    }
    // TODO: أصلح خطأ E0382 هنا — التذكرة أحادية الاستهلاك ويجب أن تنتقل إلى مسار واحد فقط دون إعادة استخدامها بعد النقل.
    store.abort(lease);
}

fn main() {
    let mut store = MiniIdemStore::default();
    process_payment(&mut store, "idem-1", 1, true);
    process_payment(&mut store, "idem-2", 2, false);

    assert_eq!(store.completed, vec![("idem-1".to_string(), 1)]);
    assert_eq!(store.aborted, vec![("idem-2".to_string(), 2)]);
}
