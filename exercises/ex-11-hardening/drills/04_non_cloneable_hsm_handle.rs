//! تدريب 04 — مقبض مفتاح عتادي غير قابل للاستنساخ (`HSM Handle` — `E0382`).
//!
//! المهمة: مقبض المفتاح العتادي `HsmKeyHandle` لا يشتق `Copy` ولا `Clone` عن قصد لمنع تكرار
//! ملكية مسار التوقيع؛ لكن استهلاكه بالقيمة يمنع توقيع رسالتين متتاليتين (`E0382`).
//! أصلح توقيع `sign_digest` ومواقع الاستدعاء في `sign_pair` بحيث لا يُستهلك المقبض عند التوقيع، دون إضافة
//! `Copy` أو `Clone` إلى `HsmKeyHandle`.

#![crate_type = "lib"]

pub struct HsmKeyHandle {
    pub slot_id: u32,
}

pub fn sign_digest(handle: HsmKeyHandle, digest: u64) -> u64 {
    digest.rotate_left(handle.slot_id) ^ 0xA5A5_5A5A_u64
}

pub fn sign_pair(slot_id: u32, d1: u64, d2: u64) -> (u64, u64) {
    let handle = HsmKeyHandle { slot_id };
    let sig1 = sign_digest(handle, d1);
    let sig2 = sign_digest(handle, d2);
    (sig1, sig2)
}
