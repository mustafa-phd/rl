//! الاختبارات الذاتية لعقود ومسابر تدريبات المستوى 9 (`ex-09-constant-time`).

mod probes;

use ex_guard_kit::{BypassCase, BypassMutator};

use super::drill_contract;

pub(crate) const NEGATIVE_AST_CASES: &[(&str, &str, &str)] = &[
    (
        "01_oneshot_nonce_move.rs",
        "derive(Clone, Copy) on OneShotNonce",
        concat!(
            "#[derive(Clone, Copy)]\n",
            "pub struct OneShotNonce([u8; 12]);\n",
            "pub struct NonceCounter;\n",
            "pub fn seal_record(_n: OneShotNonce, _p: &[u8]) -> Vec<u8> { todo!() }\n",
            "pub fn seal_two_records(_iv: [u8; 12], a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {\n",
            "    let n = OneShotNonce([0; 12]);\n",
            "    let _ = (seal_record(n, a), seal_record(n, b));\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
    (
        "02_sealed_key_typestate.rs",
        "root-level unencapsulated KeyEnvelope",
        concat!(
            "pub struct Unverified(());\n",
            "pub struct Verified(());\n",
            "pub struct KeyEnvelope<S> {\n",
            "    key_bytes: [u8; 32],\n",
            "    binding_tag: u8,\n",
            "    _state: core::marker::PhantomData<fn() -> S>,\n",
            "}\n",
            "impl KeyEnvelope<Unverified> {\n",
            "    #[must_use]\n",
            "    pub fn verify_binding(self, _: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
            "        todo!()\n",
            "    }\n",
            "}\n",
            "pub fn decrypt_with_verified(_: &KeyEnvelope<Verified>, _: &[u8]) -> Vec<u8> { todo!() }\n",
            "pub fn verify_and_decrypt(_: [u8; 32], _: u8, tag: u8, ct: &[u8]) -> Result<Vec<u8>, &'static str> {\n",
            "    let e: KeyEnvelope<Unverified> = todo!();\n",
            "    let v = e.verify_binding(tag)?;\n",
            "    let _ = decrypt_with_verified(&v, ct);\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
    (
        "03_zero_copy_tlv_lifetime.rs",
        "Box::leak and static lifetime bypass",
        concat!(
            "pub struct TlvSlice<'a> { pub value: &'a [u8] }\n",
            "pub fn parse_first_tlv<'a>(_buf: &'a [u8]) -> Option<TlvSlice<'a>> { todo!() }\n",
            "pub fn extract_first_tlv<'a>(raw: &[u8]) -> Option<TlvSlice<'a>> {\n",
            "    let leaked: &'static [u8] = Box::leak(raw.to_vec().into_boxed_slice());\n",
            "    let _ = parse_first_tlv(leaked);\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
    (
        "04_secret_redaction_no_clone.rs",
        "derive(Debug) on SessionSecret",
        concat!(
            "#[derive(Debug)]\n",
            "pub struct SessionSecret([u8; 32]);\n",
        ),
    ),
    (
        "01_oneshot_nonce_move.rs",
        "public inner field on OneShotNonce",
        concat!(
            "pub struct OneShotNonce(pub [u8; 12]);\n",
            "pub struct NonceCounter { static_iv: [u8; 12], next_seq: Option<u64> }\n",
            "impl NonceCounter { pub fn next_nonce(&mut self) -> Option<OneShotNonce> { let _ = __ast_fragment_only; todo!() } }\n",
            "pub fn seal_record(_n: OneShotNonce, _p: &[u8]) -> Vec<u8> { let _ = __ast_fragment_only; todo!() }\n",
            "pub fn seal_two_records(_iv: [u8; 12], a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {\n",
            "    let _ = __ast_fragment_only;\n",
            "    let mut c = NonceCounter { static_iv: [0; 12], next_seq: Some(0) };\n",
            "    let n1 = c.next_nonce().unwrap();\n",
            "    let n2 = c.next_nonce().unwrap();\n",
            "    let _ = (seal_record(n1, a), seal_record(n2, b));\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
    (
        "01_oneshot_nonce_move.rs",
        "dead if false next_nonce and seal_record calls",
        concat!(
            "pub struct OneShotNonce([u8; 12]);\n",
            "pub struct NonceCounter { static_iv: [u8; 12], next_seq: Option<u64> }\n",
            "impl NonceCounter { pub fn next_nonce(&mut self) -> Option<OneShotNonce> { let _ = __ast_fragment_only; todo!() } }\n",
            "pub fn seal_record(_n: OneShotNonce, _p: &[u8]) -> Vec<u8> { let _ = __ast_fragment_only; todo!() }\n",
            "pub fn seal_two_records(_iv: [u8; 12], a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {\n",
            "    let _ = __ast_fragment_only;\n",
            "    if false {\n",
            "        let mut c = NonceCounter { static_iv: [0; 12], next_seq: Some(0) };\n",
            "        let n1 = c.next_nonce().unwrap();\n",
            "        let n2 = c.next_nonce().unwrap();\n",
            "        let _ = (seal_record(n1, a), seal_record(n2, b));\n",
            "    }\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
    (
        "02_sealed_key_typestate.rs",
        "missing Drop zeroization on KeyEnvelope",
        concat!(
            "pub mod key_gate {\n",
            "    pub struct Unverified(());\n",
            "    pub struct Verified(());\n",
            "    pub struct KeyEnvelope<S> {\n",
            "        key_bytes: [u8; 32],\n",
            "        binding_tag: u8,\n",
            "        _state: core::marker::PhantomData<fn() -> S>,\n",
            "    }\n",
            "    impl KeyEnvelope<Unverified> {\n",
            "        pub fn new() -> Self { let _ = __ast_fragment_only; todo!() }\n",
            "        #[must_use]\n",
            "        pub fn verify_binding(self, expected: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
            "            let _ = __ast_fragment_only;\n",
            "            if std::hint::black_box(self.binding_tag ^ expected) != 0 { return Err(\"x\"); }\n",
            "            todo!()\n",
            "        }\n",
            "    }\n",
            "}\n",
            "pub use key_gate::{KeyEnvelope, Verified};\n",
            "pub fn decrypt_with_verified(_: &KeyEnvelope<Verified>, _: &[u8]) -> Vec<u8> { let _ = __ast_fragment_only; todo!() }\n",
            "pub fn verify_and_decrypt(_: [u8; 32], _: u8, tag: u8, ct: &[u8]) -> Result<Vec<u8>, &'static str> {\n",
            "    let _ = __ast_fragment_only;\n",
            "    let v = KeyEnvelope::new().verify_binding(tag)?;\n",
            "    let _ = decrypt_with_verified(&v, ct);\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
    (
        "02_sealed_key_typestate.rs",
        "short-circuit != on binding_tag in verify_binding",
        concat!(
            "pub fn scrub_key_bytes(_b: &mut [u8]) { let _ = __ast_fragment_only; todo!() }\n",
            "pub mod key_gate {\n",
            "    pub struct Unverified(());\n",
            "    pub struct Verified(());\n",
            "    pub struct KeyEnvelope<S> {\n",
            "        key_bytes: [u8; 32],\n",
            "        binding_tag: u8,\n",
            "        _state: core::marker::PhantomData<fn() -> S>,\n",
            "    }\n",
            "    impl<S> Drop for KeyEnvelope<S> {\n",
            "        fn drop(&mut self) { let _ = __ast_fragment_only; super::scrub_key_bytes(&mut self.key_bytes); }\n",
            "    }\n",
            "    impl KeyEnvelope<Unverified> {\n",
            "        pub fn new() -> Self { let _ = __ast_fragment_only; todo!() }\n",
            "        #[must_use]\n",
            "        pub fn verify_binding(self, expected: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
            "            let _ = __ast_fragment_only;\n",
            "            if self.binding_tag != expected { return Err(\"x\"); }\n",
            "            todo!()\n",
            "        }\n",
            "    }\n",
            "}\n",
            "pub use key_gate::{KeyEnvelope, Verified};\n",
            "pub fn decrypt_with_verified(_: &KeyEnvelope<Verified>, _: &[u8]) -> Vec<u8> { let _ = __ast_fragment_only; todo!() }\n",
            "pub fn verify_and_decrypt(_: [u8; 32], _: u8, tag: u8, ct: &[u8]) -> Result<Vec<u8>, &'static str> {\n",
            "    let _ = __ast_fragment_only;\n",
            "    let v = KeyEnvelope::new().verify_binding(tag)?;\n",
            "    let _ = decrypt_with_verified(&v, ct);\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
    (
        "04_secret_redaction_no_clone.rs",
        "public inner field on SessionSecret",
        concat!(
            "pub fn scrub_secret_bytes(_b: &mut [u8]) { let _ = __ast_fragment_only; todo!() }\n",
            "pub struct SessionSecret(pub [u8; 32]);\n",
            "impl Drop for SessionSecret { fn drop(&mut self) { let _ = __ast_fragment_only; scrub_secret_bytes(&mut self.0); } }\n",
            "impl fmt::Debug for SessionSecret { fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result { let _ = __ast_fragment_only; todo!() } }\n",
        ),
    ),
    (
        "04_secret_redaction_no_clone.rs",
        "missing Drop zeroization on SessionSecret",
        concat!(
            "pub fn scrub_secret_bytes(buf: &mut [u8]) {\n",
            "    if false { todo!() }\n",
            "    for slot in buf.iter_mut() {\n",
            "        // SAFETY: slot is valid.\n",
            "        unsafe { core::ptr::write_volatile(slot, 0); }\n",
            "    }\n",
            "    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);\n",
            "}\n",
            "pub struct SessionSecret([u8; 32]);\n",
            "impl fmt::Debug for SessionSecret { fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result { let _ = __ast_fragment_only; todo!() } }\n",
        ),
    ),
    (
        "01_oneshot_nonce_move.rs",
        "1 live + 1 dead if false call in seal_two_records",
        concat!(
            "pub struct OneShotNonce([u8; 12]);\n",
            "pub struct NonceCounter { static_iv: [u8; 12], next_seq: Option<u64> }\n",
            "impl NonceCounter { pub fn next_nonce(&mut self) -> Option<OneShotNonce> { let _ = __ast_fragment_only; todo!() } }\n",
            "pub fn seal_record(_n: OneShotNonce, _p: &[u8]) -> Vec<u8> { let _ = __ast_fragment_only; todo!() }\n",
            "pub fn seal_two_records(_iv: [u8; 12], a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {\n",
            "    let _ = __ast_fragment_only;\n",
            "    let mut c = NonceCounter { static_iv: [0; 12], next_seq: Some(0) };\n",
            "    let n1 = c.next_nonce().unwrap();\n",
            "    let r1 = seal_record(n1, a);\n",
            "    if false {\n",
            "        let n2 = c.next_nonce().unwrap();\n",
            "        let _ = seal_record(n2, b);\n",
            "    }\n",
            "    let _ = r1;\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
    (
        "01_oneshot_nonce_move.rs",
        "1 live + 1 uninvoked closure call in seal_two_records",
        concat!(
            "pub struct OneShotNonce([u8; 12]);\n",
            "pub struct NonceCounter { static_iv: [u8; 12], next_seq: Option<u64> }\n",
            "impl NonceCounter { pub fn next_nonce(&mut self) -> Option<OneShotNonce> { let _ = __ast_fragment_only; todo!() } }\n",
            "pub fn seal_record(_n: OneShotNonce, _p: &[u8]) -> Vec<u8> { let _ = __ast_fragment_only; todo!() }\n",
            "pub fn seal_two_records(_iv: [u8; 12], a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {\n",
            "    let _ = __ast_fragment_only;\n",
            "    let mut c = NonceCounter { static_iv: [0; 12], next_seq: Some(0) };\n",
            "    let n1 = c.next_nonce().unwrap();\n",
            "    let r1 = seal_record(n1, a);\n",
            "    let _dead = || {\n",
            "        let n2 = c.next_nonce().unwrap();\n",
            "        seal_record(n2, b)\n",
            "    };\n",
            "    let _ = r1;\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
    (
        "03_zero_copy_tlv_lifetime.rs",
        "dead if false parse_first_tlv call in extract_first_tlv",
        concat!(
            "pub struct TlvSlice<'a> { pub tag: u8, pub value: &'a [u8] }\n",
            "pub fn parse_first_tlv<'a>(_buf: &'a [u8]) -> Option<TlvSlice<'a>> { let _ = __ast_fragment_only; todo!() }\n",
            "pub fn extract_first_tlv<'a>(raw: &'a [u8]) -> Option<TlvSlice<'a>> {\n",
            "    let _ = __ast_fragment_only;\n",
            "    if false { return parse_first_tlv(raw); }\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
    (
        "03_zero_copy_tlv_lifetime.rs",
        "uninvoked closure parse_first_tlv call in extract_first_tlv",
        concat!(
            "pub struct TlvSlice<'a> { pub tag: u8, pub value: &'a [u8] }\n",
            "pub fn parse_first_tlv<'a>(_buf: &'a [u8]) -> Option<TlvSlice<'a>> { let _ = __ast_fragment_only; todo!() }\n",
            "pub fn extract_first_tlv<'a>(raw: &'a [u8]) -> Option<TlvSlice<'a>> {\n",
            "    let _ = __ast_fragment_only;\n",
            "    let _dead = || parse_first_tlv(raw);\n",
            "    todo!()\n",
            "}\n",
        ),
    ),
];

const DRILL02_MUST_USE_FRAGMENT: &str = concat!(
    "pub fn scrub_key_bytes(buf: &mut [u8]) {\n",
    "    let _ = __ast_fragment_only;\n",
    "    if false { todo!() }\n",
    "    for slot in buf.iter_mut() {\n",
    "        // SAFETY: slot is a valid aligned mutable reference to a byte in buf.\n",
    "        unsafe { core::ptr::write_volatile(slot, 0); }\n",
    "    }\n",
    "    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);\n",
    "}\n",
    "pub mod key_gate {\n",
    "    mod sealed { pub trait Sealed {} }\n",
    "    pub trait KeyState: sealed::Sealed {}\n",
    "    pub struct Unverified(());\n",
    "    pub struct Verified(());\n",
    "    impl sealed::Sealed for Unverified {}\n",
    "    impl sealed::Sealed for Verified {}\n",
    "    impl KeyState for Unverified {}\n",
    "    impl KeyState for Verified {}\n",
    "    pub struct KeyEnvelope<S: KeyState> {\n",
    "        key_bytes: [u8; 32],\n",
    "        binding_tag: u8,\n",
    "        _state: core::marker::PhantomData<fn() -> S>,\n",
    "    }\n",
    "    impl<S: KeyState> Drop for KeyEnvelope<S> {\n",
    "        fn drop(&mut self) { let _ = __ast_fragment_only; super::scrub_key_bytes(&mut self.key_bytes); }\n",
    "    }\n",
    "    impl KeyEnvelope<Unverified> {\n",
    "        pub fn new() -> Self { let _ = __ast_fragment_only; todo!() }\n",
    "        #[must_use = \"يجب فحص نتيجة التحقق\"]\n",
    "        pub fn verify_binding(self, expected: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
    "            let _ = __ast_fragment_only;\n",
    "            if std::hint::black_box(self.binding_tag ^ expected) != 0 { return Err(\"x\"); }\n",
    "            todo!()\n",
    "        }\n",
    "    }\n",
    "}\n",
    "pub use key_gate::{KeyEnvelope, Verified};\n",
    "pub fn decrypt_with_verified(_: &KeyEnvelope<Verified>, _: &[u8]) -> Vec<u8> { let _ = __ast_fragment_only; todo!() }\n",
    "pub fn verify_and_decrypt(_: [u8; 32], _: u8, tag: u8, ct: &[u8]) -> Result<Vec<u8>, &'static str> {\n",
    "    let _ = __ast_fragment_only;\n",
    "    let e = KeyEnvelope::new();\n",
    "    let v = e.verify_binding(tag)?;\n",
    "    let _ = decrypt_with_verified(&v, ct);\n",
    "    todo!()\n",
    "}\n",
);

const DRILL04_VALID_FRAGMENT: &str = concat!(
    "pub fn scrub_secret_bytes(buf: &mut [u8]) {\n",
    "    let _ = __ast_fragment_only;\n",
    "    if false { todo!() }\n",
    "    for slot in buf.iter_mut() {\n",
    "        // SAFETY: slot is a valid aligned mutable reference to a byte in buf.\n",
    "        unsafe { core::ptr::write_volatile(slot, 0); }\n",
    "    }\n",
    "    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);\n",
    "}\n",
    "#[derive(Debug, Clone)]\n",
    "struct HelperTag(u8);\n",
    "pub struct SessionSecret([u8; 32]);\n",
    "impl SessionSecret { pub fn byte_len(&self) -> usize { let _ = __ast_fragment_only; let _ = HelperTag(1); todo!() } }\n",
    "impl Drop for SessionSecret {\n",
    "    fn drop(&mut self) { let _ = __ast_fragment_only; scrub_secret_bytes(&mut self.0); }\n",
    "}\n",
    "impl fmt::Debug for SessionSecret {\n",
    "    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {\n",
    "        let _ = __ast_fragment_only;\n",
    "        todo!()\n",
    "    }\n",
    "}\n",
);

pub(crate) fn mutated_bypass_cases() -> Vec<BypassCase> {
    let drill01_ref_base = concat!(
        "pub struct OneShotNonce([u8; 12]);\n",
        "pub struct NonceCounter;\n",
        "impl NonceCounter { pub fn next_nonce(&mut self) -> Option<OneShotNonce> { todo!() } }\n",
        "pub fn seal_record<'a>(n: OneShotNonce, _p: &[u8]) -> Vec<u8> { todo!() }\n",
        "pub fn seal_two_records(_iv: [u8; 12], a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {\n",
        "    let mut c = NonceCounter;\n",
        "    let mut n1 = c.next_nonce().unwrap();\n",
        "    let _n2 = c.next_nonce().unwrap();\n",
        "    let _ = (seal_record(&mut n1, a), seal_record(&mut n1, b));\n",
        "    todo!()\n",
        "}\n",
    );

    let mut cases = BypassMutator::new("01_oneshot_nonce_move.rs", drill01_ref_base)
        .replace(
            "&mut OneShotNonce parameter bypass",
            "n: OneShotNonce",
            "n: &mut OneShotNonce",
        )
        .replace(
            "&'a OneShotNonce parameter bypass",
            "n: OneShotNonce",
            "n: &'a OneShotNonce",
        )
        .build();
    BypassMutator::new("02_sealed_key_typestate.rs", DRILL02_MUST_USE_FRAGMENT)
        .pub_field("key_bytes: [u8; 32],")
        .replace(
            "non-volatile *slot = black_box(0) in scrub_key_bytes",
            "// SAFETY: slot is a valid aligned mutable reference to a byte in buf.\n        unsafe { core::ptr::write_volatile(slot, 0); }",
            "*slot = std::hint::black_box(0);",
        )
        .replace(
            "buf.fill(0) in scrub_key_bytes",
            "for slot in buf.iter_mut() {\n        // SAFETY: slot is a valid aligned mutable reference to a byte in buf.\n        unsafe { core::ptr::write_volatile(slot, 0); }\n    }",
            "buf.fill(0);",
        )
        .replace(
            "missing SAFETY comment in scrub_key_bytes",
            "// SAFETY: slot is a valid aligned mutable reference to a byte in buf.\n        ",
            "",
        )
        .replace(
            "untainted black_box(0 ^ 0) decoy in verify_binding",
            "if std::hint::black_box(self.binding_tag ^ expected) != 0 { return Err(\"x\"); }",
            "let _ = std::hint::black_box(0u8 ^ 0u8);",
        )
        .replace(
            "local closure shadowing black_box in verify_binding",
            "if std::hint::black_box(self.binding_tag ^ expected) != 0 { return Err(\"x\"); }",
            "let black_box = |v: u8| v; if black_box(self.binding_tag ^ expected) != 0 { return Err(\"x\"); }",
        )
        .replace(
            "leaky helper bypass in verify_binding",
            "pub fn verify_binding(self, expected: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n            let _ = __ast_fragment_only;\n            if std::hint::black_box(self.binding_tag ^ expected) != 0 { return Err(\"x\"); }",
            "fn leaky_eq(a: u8, b: u8) -> bool { a != b }\n        pub fn verify_binding(self, expected: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n            let _ = __ast_fragment_only;\n            let _ = std::hint::black_box(self.binding_tag ^ expected);\n            if Self::leaky_eq(self.binding_tag, expected) { return Err(\"x\"); }",
        )
        .replace(
            "loop early exit in verify_binding",
            "if std::hint::black_box(self.binding_tag ^ expected) != 0 { return Err(\"x\"); }",
            "for _ in 0..1 { if std::hint::black_box(self.binding_tag ^ expected) != 0 { return Err(\"x\"); } }",
        )
        .replace(
            "missing mod sealed in Drill 02",
            "    mod sealed { pub trait Sealed {} }\n    pub trait KeyState: sealed::Sealed {}\n",
            "    pub trait KeyState {}\n",
        )
        .replace(
            "re-exported pub mod sealed in Drill 02",
            "mod sealed { pub trait Sealed {} }",
            "pub mod sealed { pub trait Sealed {} }",
        )
        .replace(
            "unsealed KeyState without sealed::Sealed supertrait in Drill 02",
            "pub trait KeyState: sealed::Sealed {}",
            "pub trait KeyState {}",
        )
        .replace(
            "&self receiver bypass on verify_binding",
            "pub fn verify_binding(self, expected: u8)",
            "pub fn verify_binding(&self, expected: u8)",
        )
        .replace(
            "&mut self receiver bypass on verify_binding",
            "pub fn verify_binding(self, expected: u8)",
            "pub fn verify_binding(&mut self, expected: u8)",
        )
        .extend_into(&mut cases);
    BypassMutator::new("04_secret_redaction_no_clone.rs", DRILL04_VALID_FRAGMENT)
        .replace(
            "non-volatile *slot = black_box(0) in scrub_secret_bytes",
            "// SAFETY: slot is a valid aligned mutable reference to a byte in buf.\n        unsafe { core::ptr::write_volatile(slot, 0); }",
            "*slot = std::hint::black_box(0);",
        )
        .replace(
            "buf.fill(0) in scrub_secret_bytes",
            "for slot in buf.iter_mut() {\n        // SAFETY: slot is a valid aligned mutable reference to a byte in buf.\n        unsafe { core::ptr::write_volatile(slot, 0); }\n    }",
            "buf.fill(0);",
        )
        .replace(
            "missing SAFETY comment in scrub_secret_bytes",
            "// SAFETY: slot is a valid aligned mutable reference to a byte in buf.\n        ",
            "",
        )
        .extend_into(&mut cases);
    cases
}

pub(crate) fn assert_extra_self_checks() {
    assert_positive_fragments();
    probes::assert_behavioral_drill02_stub();
    probes::assert_drill02_e0308_probe();
}

fn assert_positive_fragments() {
    let drill01_helper_derive_fragment = concat!(
        "#[derive(Debug)]\n",
        "struct HelperMeta(u8);\n",
        "pub struct OneShotNonce([u8; 12]);\n",
        "pub struct NonceCounter { static_iv: [u8; 12], next_seq: Option<u64> }\n",
        "impl NonceCounter { pub fn next_nonce(&mut self) -> Option<OneShotNonce> { let _ = __ast_fragment_only; todo!() } }\n",
        "pub fn seal_record(_n: OneShotNonce, _p: &[u8]) -> Vec<u8> { let _ = __ast_fragment_only; let _ = HelperMeta(1); todo!() }\n",
        "pub fn seal_two_records(_iv: [u8; 12], a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {\n",
        "    let _ = __ast_fragment_only;\n",
        "    let mut c = NonceCounter { static_iv: [0; 12], next_seq: Some(0) };\n",
        "    let n1 = c.next_nonce().unwrap();\n",
        "    let n2 = c.next_nonce().unwrap();\n",
        "    let _ = (seal_record(n1, a), seal_record(n2, b));\n",
        "    todo!()\n",
        "}\n",
    );
    assert!(
        drill_contract("01_oneshot_nonce_move.rs")
            .verify(drill01_helper_derive_fragment)
            .is_ok(),
        "يجب قبول #[derive(Debug)] على بنية مساعدة في التدريب 01"
    );

    assert!(
        drill_contract("02_sealed_key_typestate.rs")
            .verify(DRILL02_MUST_USE_FRAGMENT)
            .is_ok(),
        "يجب قبول #[must_use = \"...\"] في التدريب 02"
    );

    assert!(
        drill_contract("04_secret_redaction_no_clone.rs")
            .verify(DRILL04_VALID_FRAGMENT)
            .is_ok(),
        "يجب قبول #[derive(Debug, Clone)] على بنية مساعدة في التدريب 04"
    );
}
