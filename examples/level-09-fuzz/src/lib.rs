#![forbid(unsafe_code)]

//! الدرس 9.4: حزمة أهداف الاختبار العشوائي المستقلة للمستوى 9 (`level-09-fuzz`)
//!
//! تضم هذه الحزمة جميع أهداف الاختبار العشوائي الخام (`&[u8]`) والواعية بالبنية
//! (`#[derive(Arbitrary)]`) والأوراكل التفاضلية (`Differential Oracles`) واختبارات تراجع
//! مجموعة المدخلات (`Corpus`) الحتمية التي تعمل تحت `cargo test` على Rust المستقر (`rustc 1.100.1+`)،
//! مفصولةً عن حزمة التشفير الإنتاجية [`level_09_crypto_pqc`] لإبقائها خاليةً من `arbitrary`.
//!
//! - [`framing`]: أهداف الاختبار العشوائي للتأطير الثنائي ورسائل البروتوكول المهيكَلة.
//! - [`aead`]: أهداف الاختبار العشوائي للتشفير المصادَق (`AES-256-GCM`) ومولّد قيم `Nonce` والتشفير المغلَّف.
//! - [`pqc`]: أهداف الاختبار العشوائي للتشفير ما بعد الكمّي (`ML-KEM-768`، `HKDF-SHA256`، و`ML-DSA-65`).
//! - [`binary_vm`]: أهداف الاختبار العشوائي التفاضلي والمهيكَل لمحلّل `ELF64` وآلة الشيفرة الوسيطة.
//! - [`tokens`]: أهداف الاختبار العشوائي لأمن الرموز (`JWS HS256`، `PASETO v4.local`/`v4.public`، `PKCE S256`، و`PAE`).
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
pub use tokens::{
    TokenFuzzBranchCoverage, fuzz_jwt_claims_hooks, fuzz_paseto_v4_public, fuzz_tokens,
    fuzz_tokens_with_coverage,
};
pub use tokens_paseto_into::fuzz_paseto_v4_local_into_and_min_len_secret;

pub(crate) fn take_bounded_bytes<'a>(
    unstructured: &mut Unstructured<'a>,
    max_len: usize,
) -> arbitrary::Result<&'a [u8]> {
    let bound = unstructured.len().min(max_len);
    let len = unstructured.int_in_range(0..=bound)?;
    unstructured.bytes(len)
}

#[track_caller]
pub(crate) fn assert_ok<T, E: std::fmt::Debug>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(val) => val,
        Err(err) => {
            let is_ok = false;
            assert!(is_ok, "{msg}: {err:?}");
            std::process::abort()
        }
    }
}

#[track_caller]
pub(crate) fn assert_err<T: std::fmt::Debug, E>(res: Result<T, E>, msg: &str) -> E {
    match res {
        Err(err) => err,
        Ok(val) => {
            let is_err = false;
            assert!(is_err, "{msg}: {val:?}");
            std::process::abort()
        }
    }
}

#[track_caller]
pub(crate) fn assert_some<T>(opt: Option<T>, msg: &str) -> T {
    match opt {
        Some(val) => val,
        None => {
            let is_some = false;
            assert!(is_some, "{msg}");
            std::process::abort()
        }
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
