//! تدريب 01 — منع إعادة استخدام الـ `Nonce` عبر دلالات النقل (`Move Semantics` — `E0382`).
//!
//! المهمة: النوع `OneShotNonce` لا يطبّق `Copy` ولا `Clone` عمدًا، لأن إعادة استخدام
//! نفس الـ `Nonce` تحت نفس المفتاح تكسر `AES-256-GCM` و `ChaCha20-Poly1305` بالكامل.
//! أصلح `main` لاستخراج `OneShotNonce` جديد من `counter` للرسالة الثانية دون إضافة
//! `Copy` أو `Clone` إلى `OneShotNonce`.

struct OneShotNonce([u8; 12]);

struct NonceCounter {
    static_iv: [u8; 12],
    next_seq: Option<u64>,
}

impl NonceCounter {
    fn new(static_iv: [u8; 12]) -> Self {
        Self {
            static_iv,
            next_seq: Some(0),
        }
    }

    fn next_nonce(&mut self) -> Option<OneShotNonce> {
        let seq = self.next_seq?;
        self.next_seq = seq.checked_add(1);
        let mut bytes = self.static_iv;
        for (dst, src) in bytes[4..].iter_mut().zip(seq.to_be_bytes()) {
            *dst ^= src;
        }
        Some(OneShotNonce(bytes))
    }
}

fn seal_record(nonce: OneShotNonce, plaintext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + plaintext.len());
    out.extend_from_slice(&nonce.0);
    for (i, &b) in plaintext.iter().enumerate() {
        out.push(b ^ nonce.0[i % 12]);
    }
    out
}

fn main() {
    let mut counter = NonceCounter::new([0x24; 12]);
    let n1 = counter.next_nonce().expect("first nonce available");

    let c1 = seal_record(n1, b"record-1");
    // خطأ مقصود (E0382): تم استهلاك `n1` بنقل الملكية؛ لا يجوز إعادة استخدامه لرسالة ثانية!
    let c2 = seal_record(n1, b"record-2");

    assert_ne!(&c1[..12], &c2[..12], "يجب أن يختلف Nonce لكل رسالة");
}
