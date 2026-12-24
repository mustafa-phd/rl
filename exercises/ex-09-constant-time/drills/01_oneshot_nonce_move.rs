//! تدريب 01 — منع إعادة استخدام الـ `Nonce` عبر دلالات النقل (`Move Semantics` — `E0382`).
//!
//! المهمة: النوع `OneShotNonce` لا يطبّق `Copy` ولا `Clone` عمدًا، لأن إعادة استخدام
//! نفس الـ `Nonce` تحت نفس المفتاح تكسر `AES-256-GCM` و `ChaCha20-Poly1305` بالكامل.
//! أصلح `seal_two_records` لاستخراج `OneShotNonce` جديد من `counter` للرسالة الثانية دون إضافة
//! `Copy` أو `Clone` إلى `OneShotNonce`.

#![crate_type = "lib"]

pub struct OneShotNonce([u8; 12]);

pub struct NonceCounter {
    static_iv: [u8; 12],
    next_seq: Option<u64>,
}

impl NonceCounter {
    pub fn new(static_iv: [u8; 12]) -> Self {
        Self {
            static_iv,
            next_seq: Some(0),
        }
    }

    pub fn next_nonce(&mut self) -> Option<OneShotNonce> {
        let seq = self.next_seq?;
        self.next_seq = seq.checked_add(1);
        let mut bytes = self.static_iv;
        for (dst, src) in bytes[4..].iter_mut().zip(seq.to_be_bytes()) {
            *dst ^= src;
        }
        Some(OneShotNonce(bytes))
    }
}

pub fn seal_record(nonce: OneShotNonce, plaintext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + plaintext.len());
    out.extend_from_slice(&nonce.0);
    for (i, &b) in plaintext.iter().enumerate() {
        out.push(b ^ nonce.0[i % 12]);
    }
    out
}

pub fn seal_two_records(static_iv: [u8; 12], first: &[u8], second: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut counter = NonceCounter::new(static_iv);
    let n1 = counter.next_nonce().expect("first nonce available");

    let c1 = seal_record(n1, first);
    let c2 = seal_record(n1, second);
    (c1, c2)
}
