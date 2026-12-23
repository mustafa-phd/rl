//! تدريب 04 — مقبض مفتاح عتادي غير قابل للاستنساخ (`HSM Handle` — `E0382`).
//!
//! المهمة: مقبض المفتاح العتادي `HsmKeyHandle` لا يشتق `Copy` ولا `Clone` عن قصد لمنع تكرار
//! ملكية مسار التوقيع؛ لكن استهلاكه بالقيمة يمنع توقيع رسالتين متتاليتين (`E0382`).
//! أصلح توقيع `sign_digest` ومواقع الاستدعاء لاستعارة المقبض (`&HsmKeyHandle`) دون إضافة
//! `Copy` أو `Clone` إلى `HsmKeyHandle`.

struct HsmKeyHandle {
    slot_id: u32,
}

fn sign_digest(handle: HsmKeyHandle, digest: u64) -> u64 {
    digest.rotate_left(handle.slot_id) ^ 0xA5A5_5A5A_u64
}

fn main() {
    let handle = HsmKeyHandle { slot_id: 3 };
    let sig1 = sign_digest(handle, 0x0102_0304);
    // خطأ مقصود (E0382): استخدام قيمة نُقلت ملكيتها مسبقًا!
    let sig2 = sign_digest(handle, 0x0506_0708);
    assert_ne!(sig1, sig2);
    assert_eq!(sig1, 0x0102_0304_u64.rotate_left(3) ^ 0xA5A5_5A5A_u64);
}
