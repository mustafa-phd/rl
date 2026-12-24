//! تدريب 02 — فرض التحقق التشفيري عبر آلة الحالة المختومة (`Sealed Typestate` — `E0308`).
//!
//! المهمة: الدالة `decrypt_with_verified` لا تقبل إلا `KeyEnvelope<Verified>` حتى يستحيل
//! فك التشفير بمادة مفتاح لم تُثبت مصادقتها بعد.
//! أصلح `main` لتمرير الغلاف عبر `verify_binding` أولًا (مع معالجة `Result`) دون إضعاف
//! توقيع `decrypt_with_verified` أو إزالة `#[must_use]`.

mod key_gate {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub struct Unverified(());
    pub struct Verified(());

    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Verified {}

    pub struct KeyEnvelope<S: sealed::Sealed> {
        key_bytes: [u8; 32],
        binding_tag: u8,
        _state: PhantomData<fn() -> S>,
    }

    impl KeyEnvelope<Unverified> {
        pub fn new(key_bytes: [u8; 32], binding_tag: u8) -> Self {
            Self {
                key_bytes,
                binding_tag,
                _state: PhantomData,
            }
        }

        #[must_use]
        pub fn verify_binding(
            self,
            expected_tag: u8,
        ) -> Result<KeyEnvelope<Verified>, &'static str> {
            if self.binding_tag != expected_tag {
                return Err("key binding mismatch");
            }
            Ok(KeyEnvelope {
                key_bytes: self.key_bytes,
                binding_tag: self.binding_tag,
                _state: PhantomData,
            })
        }
    }

    impl KeyEnvelope<Verified> {
        pub fn verified_key_material(&self) -> &[u8; 32] {
            &self.key_bytes
        }
    }
}

use key_gate::{KeyEnvelope, Verified};

fn decrypt_with_verified(env: &KeyEnvelope<Verified>, ciphertext: &[u8]) -> Vec<u8> {
    let key = env.verified_key_material();
    ciphertext
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % 32])
        .collect()
}

fn main() {
    let envelope = KeyEnvelope::new([0x5A; 32], 0xA5);
    let ct: Vec<u8> = b"secret".iter().map(|&b| b ^ 0x5A).collect();

    // خطأ مقصود (E0308): محاولة فك التشفير قبل انتقال الغلاف إلى حالة `Verified`!
    let pt = decrypt_with_verified(&envelope, &ct);
    assert_eq!(pt, b"secret");
}
