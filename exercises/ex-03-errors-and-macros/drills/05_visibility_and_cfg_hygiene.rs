//! تدريب 05 — نظافة الرؤية وحدود الواجهة العامة (`private_interfaces` تحت `-D warnings`).
//!
//! المهمة: أصلح تسريب النوع الخاص من دالة عامة داخل الوحدة `vault` بحيث:
//! 1. يظل التمثيل الداخلي للمفتاح محميًا ولا يُكشف كحقل عام.
//! 2. تنجح الترجمة تحت `#![deny(private_interfaces)]` و `-D warnings` دون أي تحذيرات.

#![deny(private_interfaces)]

mod vault {
    struct RawKey(u64);

    // خطأ مقصود: دالة عامة تُرجع نوعًا خاصًا غير مرئي للمستدعي!
    pub fn issue_key(seed: u64) -> RawKey {
        RawKey(seed ^ 0xA5A5)
    }

    pub fn fingerprint(key: &RawKey) -> u64 {
        key.0
    }
}

fn main() {
    let key = vault::issue_key(0x00FF);
    assert_eq!(vault::fingerprint(&key), 0xA55A);
}
