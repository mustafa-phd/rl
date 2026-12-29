#![forbid(unsafe_code)]

//! الدرس 9.4: حزمة أهداف الاختبار العشوائي المستقلة للمستوى 9 (`level-09-fuzz`)
//!
//! تضم هذه الحزمة جميع أهداف الاختبار العشوائي الخام (`&[u8]`) والواعية بالبنية
//! (`#[derive(Arbitrary)]`) والأوراكل التفاضلية (`Differential Oracles`) واختبارات تراجع
//! الـ Corpus الحتمية التي تعمل تحت `cargo test` على Rust المستقر (`rustc 1.100.1+`)،
//! مفصولةً عن حزمة التشفير الإنتاجية [`level_09_crypto_pqc`] لإبقائها خاليةً من `arbitrary`.
//!
//! - [`framing`]: أهداف الاختبار العشوائي للتأطير الثنائي ورسائل البروتوكول المهيكَلة.
//! - [`aead`]: أهداف الاختبار العشوائي للتشفير المصادَق (`AES-256-GCM`) ومولّد الـ `Nonce` والتشفير المغلَّف.
//! - [`pqc`]: أهداف الاختبار العشوائي للتشفير ما بعد الكمّي (`ML-KEM-768`، `HKDF-SHA256`، و`ML-DSA-65`).
//! - [`binary_vm`]: أهداف الاختبار العشوائي التفاضلي والمهيكَل لمحلّل `ELF64` وآلة الشيفرة الوسيطة.
//! - [`tokens`]: أهداف الاختبار العشوائي لأمن الرموز (`JWS HS256`، `PASETO v4.local`، `PKCE S256`، و`PAE`).
//! - [`tokens_paseto_into`]: أهداف الاختبار العشوائي لواجهات `PASETO v4.local` الصفرية التخصيص (`*_into`)
//!   ومسار التراجع إلى الكومة و[`secret_primitives::MinLenSecret::try_new`].
//!
//! **ملاحظات تشغيلية لـ `cargo-fuzz`:**
//! - تُبنى أهداف `cargo-fuzz` افتراضيًا مع `overflow-checks = true` حتى في ملفات البناء المُحسَّنة،
//!   مما يحوّل أي فيضان عددي غير مقصود إلى `panic!` يُسجَّل فورًا كعطل.
//! - `cargo-fuzz` (المبني على `libFuzzer` و `ASan`) **لا يكتشف سباقات البيانات (`Data Races`)**؛
//!   لاكتشاف سباقات التزامن استخدم `TSan` (`-Z sanitizer=thread`) أو الفحص الشامل بـ `loom`.

use arbitrary::Unstructured;

pub mod aead;
pub mod binary_vm;
pub mod framing;
pub mod pqc;
pub mod tokens;
pub mod tokens_paseto_into;
pub mod tokens_paseto_public;

pub use aead::{
    AeadMutation, EnvelopeMutation, FuzzKms, fuzz_aead_allocating_session_parity, fuzz_aead_open,
    fuzz_aead_roundtrip_mutation, fuzz_directional_and_in_place_aead, fuzz_envelope_encryption,
    fuzz_inbound_nonce_try_from_slice, fuzz_nonce_sequence,
    fuzz_raw_untrusted_envelope_with_outcome,
};
pub use binary_vm::{
    Elf64PhdrMutation, VmInsn, encode_vm_program, fuzz_differential_binary,
    fuzz_elf64_phdrs_structured, fuzz_parse_binary, fuzz_parse_elf64_program_headers_parity,
    fuzz_run_vm, fuzz_run_vm_with_params, fuzz_slice_checked_region, fuzz_vm_structured,
};
pub use framing::{
    BoundedFrameSpec, Opcode, ProtocolError, ProtocolMsg, fuzz_bounded_frame_spec,
    fuzz_frame_decoder, fuzz_parse_raw, fuzz_protocol_msg, fuzz_read_bounded_frame,
    handle_protocol_msg,
};
pub use pqc::{
    fuzz_hkdf_sha256, fuzz_hmac_framing, fuzz_ml_dsa_65, fuzz_ml_kem_768_decapsulate, fuzz_pqc_kdf,
};
pub use tokens::{fuzz_jwt_claims_hooks, fuzz_tokens};
pub use tokens_paseto_into::fuzz_paseto_v4_local_into_and_min_len_secret;
pub use tokens_paseto_public::fuzz_paseto_v4_public;

pub(crate) fn take_bounded_bytes<'a>(
    u: &mut Unstructured<'a>,
    max_len: usize,
) -> arbitrary::Result<&'a [u8]> {
    let bound = u.len().min(max_len);
    let len = u.int_in_range(0..=bound)?;
    u.bytes(len)
}

pub(crate) fn take_bounded_string(
    u: &mut Unstructured<'_>,
    max_len: usize,
) -> arbitrary::Result<String> {
    let raw = take_bounded_bytes(u, max_len)?;
    Ok(String::from_utf8_lossy(raw).into_owned())
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
