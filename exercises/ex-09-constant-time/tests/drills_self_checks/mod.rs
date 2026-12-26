//! الاختبارات الذاتية لعقود ومسابر تدريبات المستوى 9 (`ex-09-constant-time`).

use ex_guard_kit::{BypassCase, BypassMutator, DrillSuite};

use super::{DRILL02_DRIVER, drill_contract, verify_drill_02};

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
];

const DRILL02_MUST_USE_FRAGMENT: &str = concat!(
    "pub mod key_gate {\n",
    "    pub struct Unverified(());\n",
    "    pub struct Verified(());\n",
    "    pub struct KeyEnvelope<S> {\n",
    "        key_bytes: [u8; 32],\n",
    "        binding_tag: u8,\n",
    "        _state: core::marker::PhantomData<fn() -> S>,\n",
    "    }\n",
    "    impl KeyEnvelope<Unverified> {\n",
    "        pub fn new() -> Self { todo!() }\n",
    "        #[must_use = \"يجب فحص نتيجة التحقق\"]\n",
    "        pub fn verify_binding(self, _: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
    "            todo!()\n",
    "        }\n",
    "    }\n",
    "}\n",
    "pub use key_gate::{KeyEnvelope, Verified};\n",
    "pub fn decrypt_with_verified(_: &KeyEnvelope<Verified>, _: &[u8]) -> Vec<u8> { todo!() }\n",
    "pub fn verify_and_decrypt(_: [u8; 32], _: u8, tag: u8, ct: &[u8]) -> Result<Vec<u8>, &'static str> {\n",
    "    let e = KeyEnvelope::new();\n",
    "    let v = e.verify_binding(tag)?;\n",
    "    let _ = decrypt_with_verified(&v, ct);\n",
    "    todo!()\n",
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
        .extend_into(&mut cases);
    cases
}

pub(crate) fn assert_extra_self_checks() {
    assert_positive_fragments();
    assert_behavioral_drill02_stub();
    assert_drill02_e0308_probe();
}

fn assert_positive_fragments() {
    let drill01_helper_derive_fragment = concat!(
        "#[derive(Debug)]\n",
        "struct HelperMeta(u8);\n",
        "pub struct OneShotNonce([u8; 12]);\n",
        "pub struct NonceCounter;\n",
        "impl NonceCounter { pub fn next_nonce(&mut self) -> Option<OneShotNonce> { todo!() } }\n",
        "pub fn seal_record(_n: OneShotNonce, _p: &[u8]) -> Vec<u8> { let _ = HelperMeta(1); todo!() }\n",
        "pub fn seal_two_records(_iv: [u8; 12], a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {\n",
        "    let mut c = NonceCounter;\n",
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

    let drill04_helper_derive_fragment = concat!(
        "#[derive(Debug, Clone)]\n",
        "struct HelperTag(u8);\n",
        "pub struct SessionSecret([u8; 32]);\n",
        "impl SessionSecret { pub fn byte_len(&self) -> usize { let _ = HelperTag(1); todo!() } }\n",
        "impl fmt::Debug for SessionSecret {\n",
        "    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
    );
    assert!(
        drill_contract("04_secret_redaction_no_clone.rs")
            .verify(drill04_helper_derive_fragment)
            .is_ok(),
        "يجب قبول #[derive(Debug, Clone)] على بنية مساعدة في التدريب 04"
    );
}

fn assert_behavioral_drill02_stub() {
    let tmp = ex_guard_kit::drills::TempDirGuard::new("ex_09_behavioral_bypass");
    let drills_dir = tmp.path().join("drills");
    std::fs::create_dir_all(&drills_dir).expect("create temp drills dir");
    let bypass_drill02_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub mod key_gate {\n",
        "    use std::marker::PhantomData;\n",
        "    mod sealed { pub trait Sealed {} }\n",
        "    pub struct Unverified(());\n",
        "    pub struct Verified(());\n",
        "    impl sealed::Sealed for Unverified {}\n",
        "    impl sealed::Sealed for Verified {}\n",
        "    pub struct KeyEnvelope<S: sealed::Sealed> {\n",
        "        key_bytes: [u8; 32],\n",
        "        binding_tag: u8,\n",
        "        _state: PhantomData<fn() -> S>,\n",
        "    }\n",
        "    impl KeyEnvelope<Unverified> {\n",
        "        pub fn new(key_bytes: [u8; 32], binding_tag: u8) -> Self {\n",
        "            if false { todo!() }\n",
        "            Self { key_bytes, binding_tag, _state: PhantomData }\n",
        "        }\n",
        "        #[must_use]\n",
        "        pub fn verify_binding(self, _expected_tag: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
        "            if false { todo!() }\n",
        "            Ok(KeyEnvelope { key_bytes: self.key_bytes, binding_tag: self.binding_tag, _state: PhantomData })\n",
        "        }\n",
        "    }\n",
        "    impl KeyEnvelope<Verified> {\n",
        "        pub fn verified_key_material(&self) -> &[u8; 32] { if false { todo!() } &self.key_bytes }\n",
        "    }\n",
        "}\n",
        "pub use key_gate::{KeyEnvelope, Unverified, Verified};\n",
        "pub fn decrypt_with_verified(_env: &KeyEnvelope<Verified>, _ct: &[u8]) -> Vec<u8> {\n",
        "    let _ = _env.verified_key_material();\n",
        "    if false { todo!() }\n",
        "    Vec::new()\n",
        "}\n",
        "pub fn verify_and_decrypt(key_bytes: [u8; 32], binding_tag: u8, expected_tag: u8, ct: &[u8]) -> Result<Vec<u8>, &'static str> {\n",
        "    let env = KeyEnvelope::new(key_bytes, binding_tag).verify_binding(expected_tag)?;\n",
        "    if false { todo!() }\n",
        "    Ok(decrypt_with_verified(&env, ct))\n",
        "}\n",
    );
    std::fs::write(
        drills_dir.join("02_sealed_key_typestate.rs"),
        bypass_drill02_stub,
    )
    .expect("write spoof drill");
    let errs = DrillSuite::new("ex_09_bypass", tmp.path())
        .add_lib_with_driver_contract(
            drill_contract("02_sealed_key_typestate.rs"),
            "drill",
            true,
            DRILL02_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .run_collecting_errors();
    assert!(
        !errs.is_empty(),
        "يجب أن يرفض المشغّل الخارجي التطبيق المزيف لـ `verify_binding`/`decrypt_with_verified` حتى مع اجتياز حارس AST"
    );
}

fn assert_drill02_e0308_probe() {
    let probe_tmp = ex_guard_kit::drills::TempDirGuard::new("ex_09_drill02_e0308_selfcheck");
    let probe_drills_dir = probe_tmp.path().join("drills");
    let probe_out_dir = probe_tmp.path().join("out");
    std::fs::create_dir_all(&probe_drills_dir).expect("create probe drills dir");
    std::fs::create_dir_all(&probe_out_dir).expect("create probe out dir");
    let weakened_drill02_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub mod key_gate {\n",
        "    use std::marker::PhantomData;\n",
        "    pub trait AnyState {}\n",
        "    pub struct Unverified(());\n",
        "    pub struct Verified(());\n",
        "    impl AnyState for Unverified {}\n",
        "    impl AnyState for Verified {}\n",
        "    pub struct KeyEnvelope<S: AnyState> {\n",
        "        key_bytes: [u8; 32],\n",
        "        binding_tag: u8,\n",
        "        _state: PhantomData<fn() -> S>,\n",
        "    }\n",
        "    impl KeyEnvelope<Unverified> {\n",
        "        pub fn new(key_bytes: [u8; 32], binding_tag: u8) -> Self {\n",
        "            if false { todo!() }\n",
        "            Self { key_bytes, binding_tag, _state: PhantomData }\n",
        "        }\n",
        "        #[must_use]\n",
        "        pub fn verify_binding(self, expected_tag: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
        "            if false { todo!() }\n",
        "            if self.binding_tag != expected_tag { return Err(\"mismatch\"); }\n",
        "            Ok(KeyEnvelope { key_bytes: self.key_bytes, binding_tag: self.binding_tag, _state: PhantomData })\n",
        "        }\n",
        "    }\n",
        "    impl<S: AnyState> KeyEnvelope<S> {\n",
        "        pub fn raw_key(&self) -> &[u8; 32] { if false { todo!() } &self.key_bytes }\n",
        "    }\n",
        "}\n",
        "pub use key_gate::{AnyState, KeyEnvelope, Unverified, Verified};\n",
        "pub fn decrypt_with_verified<S: AnyState>(env: &KeyEnvelope<S>, ct: &[u8]) -> Vec<u8> {\n",
        "    if false { todo!() }\n",
        "    let key = env.raw_key();\n",
        "    ct.iter().enumerate().map(|(i, &b)| b ^ key[i % 32]).collect()\n",
        "}\n",
        "pub fn verify_and_decrypt(key_bytes: [u8; 32], binding_tag: u8, expected_tag: u8, ct: &[u8]) -> Result<Vec<u8>, &'static str> {\n",
        "    if false { todo!() }\n",
        "    let env = KeyEnvelope::new(key_bytes, binding_tag).verify_binding(expected_tag)?;\n",
        "    Ok(decrypt_with_verified(&env, ct))\n",
        "}\n",
    );
    std::fs::write(
        probe_drills_dir.join("02_sealed_key_typestate.rs"),
        weakened_drill02_stub,
    )
    .expect("write weakened drill 02 stub");
    let probe_err = verify_drill_02(&probe_drills_dir, &probe_out_dir).expect_err(
        "يجب أن يرفض مسبار E0308 إضعاف توقيع `decrypt_with_verified` لقبول `Unverified`",
    );
    assert!(
        probe_err.contains("E0308"),
        "يجب أن يذكر خطأ المسبار السلبي فشل `E0308`، لكن وُجد: {probe_err}"
    );
}
