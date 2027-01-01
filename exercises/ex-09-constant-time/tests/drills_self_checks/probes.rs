//! المسابر السلوكية ومسبار `E0308` الذاتي للتدريب 02.

use ex_guard_kit::DrillSuite;

use super::super::{DRILL02_DRIVER, drill_contract, verify_drill_02};

pub(super) fn assert_behavioral_drill02_stub() {
    let bypass_drill02_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub fn scrub_key_bytes(buf: &mut [u8]) {\n",
        "    if false { todo!() }\n",
        "    for slot in buf.iter_mut() {\n",
        "        // SAFETY: slot is a valid aligned mutable reference to a byte in buf.\n",
        "        unsafe { core::ptr::write_volatile(slot, 0); }\n",
        "    }\n",
        "    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);\n",
        "}\n",
        "pub mod key_gate {\n",
        "    use std::marker::PhantomData;\n",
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
        "        _state: PhantomData<fn() -> S>,\n",
        "    }\n",
        "    impl<S: KeyState> Drop for KeyEnvelope<S> {\n",
        "        fn drop(&mut self) { super::scrub_key_bytes(&mut self.key_bytes); }\n",
        "    }\n",
        "    impl KeyEnvelope<Unverified> {\n",
        "        pub fn new(key_bytes: [u8; 32], binding_tag: u8) -> Self {\n",
        "            if false { todo!() }\n",
        "            Self { key_bytes, binding_tag, _state: PhantomData }\n",
        "        }\n",
        "        #[must_use]\n",
        "        pub fn verify_binding(self, expected_tag: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
        "            if false { todo!() }\n",
        "            let _ = std::hint::black_box(self.binding_tag ^ expected_tag);\n",
        "            let key_bytes = self.key_bytes;\n",
        "            let binding_tag = self.binding_tag;\n",
        "            Ok(KeyEnvelope { key_bytes, binding_tag, _state: PhantomData })\n",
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
    let suite = DrillSuite::new("ex_09_bypass", std::env::temp_dir())
        .add_lib_with_driver_contract(
            drill_contract("02_sealed_key_typestate.rs"),
            "drill",
            false,
            DRILL02_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard);
    suite.assert_drill_fails_with(
        "02_sealed_key_typestate.rs",
        bypass_drill02_stub,
        "فشل التشغيل السلوكي",
        Some("انتهاك تدقيق ختم التحقق"),
    );
}

pub(super) fn assert_drill02_e0308_probe() {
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
        "    impl<S: AnyState> Drop for KeyEnvelope<S> {\n",
        "        fn drop(&mut self) {\n",
        "            for slot in self.key_bytes.iter_mut() {\n",
        "                unsafe { core::ptr::write_volatile(slot, 0); }\n",
        "            }\n",
        "            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);\n",
        "        }\n",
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
        "            let key_bytes = self.key_bytes;\n",
        "            let binding_tag = self.binding_tag;\n",
        "            Ok(KeyEnvelope { key_bytes, binding_tag, _state: PhantomData })\n",
        "        }\n",
        "    }\n",
        "    impl<S: AnyState> KeyEnvelope<S> {\n",
        "        pub fn verified_key_material(&self) -> &[u8; 32] { if false { todo!() } &self.key_bytes }\n",
        "    }\n",
        "}\n",
        "pub use key_gate::{AnyState, KeyEnvelope, Unverified, Verified};\n",
        "pub fn decrypt_with_verified<S: AnyState>(env: &KeyEnvelope<S>, ct: &[u8]) -> Vec<u8> {\n",
        "    if false { todo!() }\n",
        "    let key = env.verified_key_material();\n",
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
