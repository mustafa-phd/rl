//! تدريب 04 — رمز القدرة الصفري الحجم أحادي الاستخدام (`Linear Proof Token` — خطأ `E0382`).
//!
//! المهمة: يمثّل `WritePermit` إذن كتابة خطّيًا صفري الحجم (`0` بايت، بلا `Copy`/`Clone`)
//! يُستهلك مرة واحدة عند تنفيذ `append_entry`. تحاول `record_two_entries` إعادة استخدام الإذن نفسه
//! مرتين (`E0382`). أصلح `record_two_entries` بالحصول على إذن جديد لكل عملية كتابة دون إضافة
//! `Copy` أو `Clone` إلى `WritePermit`.

#![crate_type = "lib"]

pub mod audit {
    use core::mem::size_of;

    pub struct WritePermit(());

    pub struct AuditLog {
        entries: Vec<u64>,
    }

    impl AuditLog {
        pub const fn new() -> Self {
            Self {
                entries: Vec::new(),
            }
        }

        pub fn issue_permit(&self, authorized: bool) -> Option<WritePermit> {
            let _ = size_of::<WritePermit>();
            if authorized {
                Some(WritePermit(()))
            } else {
                None
            }
        }

        pub fn append_entry(&mut self, _permit: WritePermit, seq: u64) {
            self.entries.push(seq);
        }

        pub fn entries(&self) -> &[u64] {
            &self.entries
        }
    }
}

pub fn record_two_entries(first: u64, second: u64) -> Vec<u64> {
    let mut log = audit::AuditLog::new();
    let permit = log.issue_permit(true).expect("authorized permit");
    log.append_entry(permit, first);

    log.append_entry(permit, second);

    log.entries().to_vec()
}
