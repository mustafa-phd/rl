//! تدريب 02 — فرض التحقق التشفيري عبر آلة الحالة المختومة (`Sealed Typestate` — `E0308`).
//!
//! المهمة: الدالة `decrypt_with_verified` لا تقبل إلا `KeyEnvelope<Verified>` حتى يستحيل
//! فك التشفير بمادة مفتاح لم تُثبت مصادقتها بعد.
//! أصلح `verify_and_decrypt` لتمرير الغلاف عبر مسار التحقق التشفيري المعتمد أولًا (مع معالجة `Result`)
//! دون إضعاف توقيع `decrypt_with_verified` أو إزالة `#[must_use]`.

#![crate_type = "lib"]

pub fn scrub_key_bytes(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        // SAFETY: `slot` مرجع متغيّر صالح ومُحاذٍ لبايت واحد داخل شريحة `buf` طوال التكرار.
        unsafe {
            core::ptr::write_volatile(slot, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub mod key_gate {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait KeyState: sealed::Sealed {}

    pub struct Unverified(());
    pub struct Verified(());

    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Verified {}
    impl KeyState for Unverified {}
    impl KeyState for Verified {}

    pub struct KeyEnvelope<S: KeyState> {
        key_bytes: [u8; 32],
        binding_tag: u8,
        _state: PhantomData<fn() -> S>,
    }

    impl<S: KeyState> Drop for KeyEnvelope<S> {
        fn drop(&mut self) {
            super::scrub_key_bytes(&mut self.key_bytes);
        }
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
            if std::hint::black_box(self.binding_tag ^ expected_tag) != 0 {
                return Err("key binding mismatch");
            }
            let key_bytes = self.key_bytes;
            let binding_tag = self.binding_tag;
            Ok(KeyEnvelope {
                key_bytes,
                binding_tag,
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

pub use key_gate::{KeyEnvelope, KeyState, Unverified, Verified};

pub fn decrypt_with_verified(env: &KeyEnvelope<Verified>, ciphertext: &[u8]) -> Vec<u8> {
    let key = env.verified_key_material();
    ciphertext
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % 32])
        .collect()
}

pub fn verify_and_decrypt(
    key_bytes: [u8; 32],
    binding_tag: u8,
    expected_tag: u8,
    ciphertext: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let _ = expected_tag;
    let envelope = KeyEnvelope::new(key_bytes, binding_tag);
    Ok(decrypt_with_verified(&envelope, ciphertext))
}
