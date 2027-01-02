//! هدف الاختبار العشوائي الخالي من الهلع لـ `PASETO v4.public` (`Ed25519` فوق `PAE([h, m, f, i])`)
//! مع إعادة استخدام مخازن مسودة محلية للخيط لتحقيق استقرار التخصيص.

use super::scratch::utf8_lossy_into;
use crate::{assert_ok, take_bounded_bytes};
use arbitrary::Unstructured;
use std::cell::RefCell;

const MAX_FUZZ_PUBLIC_MSG_LEN: usize = 512;
const MAX_FUZZ_PUBLIC_FOOTER_LEN: usize = 256;
const MAX_FUZZ_PUBLIC_IMPLICIT_LEN: usize = 128;
const SCRATCH_TOKEN_CAP: usize = 2048;

struct PasetoPublicFuzzScratch {
    raw_text: String,
    token_buf: Vec<u8>,
    tampered_buf: Vec<u8>,
    msg_out: Vec<u8>,
    footer_out: Vec<u8>,
    alt_implicit: Vec<u8>,
}

impl PasetoPublicFuzzScratch {
    fn new() -> Self {
        Self {
            raw_text: String::with_capacity(SCRATCH_TOKEN_CAP),
            token_buf: vec![0u8; SCRATCH_TOKEN_CAP],
            tampered_buf: vec![0u8; SCRATCH_TOKEN_CAP],
            msg_out: vec![0u8; MAX_FUZZ_PUBLIC_MSG_LEN + 64],
            footer_out: vec![0u8; MAX_FUZZ_PUBLIC_FOOTER_LEN + 64],
            alt_implicit: Vec::with_capacity(MAX_FUZZ_PUBLIC_IMPLICIT_LEN + 1),
        }
    }
}

thread_local! {
    static PUBLIC_SCRATCH: RefCell<PasetoPublicFuzzScratch> =
        RefCell::new(PasetoPublicFuzzScratch::new());
}

/// هدف اختبار عشوائي خالٍ من الهلع لـ `PASETO v4.public` (`Ed25519` فوق `PAE([h, m, f, i])`)
/// يغطي المسار الخام غير الموثوق ودورة التوقيع والتحقق والعبث وفصل سياق الادعاء الضمني.
pub fn fuzz_paseto_v4_public(data: &[u8]) {
    PUBLIC_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        fuzz_paseto_v4_public_with_scratch(data, &mut scratch);
    });
}

fn fuzz_paseto_v4_public_with_scratch(data: &[u8], scratch: &mut PasetoPublicFuzzScratch) {
    use ed25519_dalek::SigningKey;
    use level_09_crypto_pqc::tokens::{
        CanonicalEd25519Key, PASETO_V4_PUBLIC_HEADER, PrimitiveError, sign_paseto_v4_public_into,
        verify_paseto_v4_public_into,
    };

    utf8_lossy_into(
        data.get(..data.len().min(SCRATCH_TOKEN_CAP))
            .unwrap_or(data),
        &mut scratch.raw_text,
    );
    let fixed_vk = assert_ok(
        CanonicalEd25519Key::try_from_verifying_key(
            SigningKey::from_bytes(&[0x55u8; 32]).verifying_key(),
        ),
        "fixed Ed25519 verifying key is canonical",
    );

    scratch.msg_out.fill(0xA5);
    scratch.footer_out.fill(0x5A);
    if verify_paseto_v4_public_into(
        &fixed_vk,
        &scratch.raw_text,
        b"",
        &mut scratch.msg_out,
        &mut scratch.footer_out,
    )
    .is_err()
    {
        assert!(scratch.msg_out.iter().all(|&byte| byte == 0xA5));
        assert!(scratch.footer_out.iter().all(|&byte| byte == 0x5A));
    }

    let mut unstructured = Unstructured::new(data);
    let Ok(seed) = unstructured.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(message) = take_bounded_bytes(&mut unstructured, MAX_FUZZ_PUBLIC_MSG_LEN) else {
        return;
    };
    let Ok(footer) = take_bounded_bytes(&mut unstructured, MAX_FUZZ_PUBLIC_FOOTER_LEN) else {
        return;
    };
    let Ok(implicit) = take_bounded_bytes(&mut unstructured, MAX_FUZZ_PUBLIC_IMPLICIT_LEN) else {
        return;
    };
    let flip_idx = unstructured.arbitrary::<u16>().unwrap_or(0) as usize;

    let signing_key = SigningKey::from_bytes(&seed);
    let Ok(verifying_key) =
        CanonicalEd25519Key::try_from_verifying_key(signing_key.verifying_key())
    else {
        return;
    };

    let signed_len = match sign_paseto_v4_public_into(
        &signing_key,
        message,
        footer,
        implicit,
        &mut scratch.token_buf,
    ) {
        Ok(tok) => {
            assert!(tok.expose_secret().starts_with(PASETO_V4_PUBLIC_HEADER));
            tok.expose_secret().len()
        }
        Err(_) => return,
    };
    let token_str = assert_ok(
        std::str::from_utf8(scratch.token_buf.get(..signed_len).unwrap_or(&[])),
        "signed PASETO v4.public token must be valid UTF-8",
    );

    let (v_msg, v_footer) = assert_ok(
        verify_paseto_v4_public_into(
            &verifying_key,
            token_str,
            implicit,
            &mut scratch.msg_out,
            &mut scratch.footer_out,
        ),
        "valid signed PASETO v4.public token must verify",
    );
    assert_eq!(v_msg, message);
    assert_eq!(v_footer, footer);

    let mut wrong_seed = seed;
    wrong_seed[0] ^= 0x01;
    if let Ok(wrong_vk) = CanonicalEd25519Key::try_from_verifying_key(
        SigningKey::from_bytes(&wrong_seed).verifying_key(),
    ) {
        scratch.msg_out.fill(0xC3);
        scratch.footer_out.fill(0x3C);
        assert_eq!(
            verify_paseto_v4_public_into(
                &wrong_vk,
                token_str,
                implicit,
                &mut scratch.msg_out,
                &mut scratch.footer_out,
            ),
            Err(PrimitiveError::PasetoVerificationFailed)
        );
        assert!(scratch.msg_out.iter().all(|&byte| byte == 0xC3));
        assert!(scratch.footer_out.iter().all(|&byte| byte == 0x3C));
    }

    scratch.alt_implicit.clear();
    scratch.alt_implicit.extend_from_slice(implicit);
    scratch.alt_implicit.push(0x01);
    assert_eq!(
        verify_paseto_v4_public_into(
            &verifying_key,
            token_str,
            &scratch.alt_implicit,
            &mut scratch.msg_out,
            &mut scratch.footer_out,
        ),
        Err(PrimitiveError::PasetoVerificationFailed)
    );

    assert_tampered_paseto_public_rejected(&verifying_key, signed_len, flip_idx, implicit, scratch);

    let mut tiny = [0u8; 4];
    assert!(matches!(
        sign_paseto_v4_public_into(&signing_key, message, footer, implicit, &mut tiny),
        Err(PrimitiveError::OutputBufferTooSmall { .. })
    ));
}

fn assert_tampered_paseto_public_rejected(
    verifying_key: &level_09_crypto_pqc::tokens::CanonicalEd25519Key,
    signed_len: usize,
    flip_idx: usize,
    implicit: &[u8],
    scratch: &mut PasetoPublicFuzzScratch,
) {
    use level_09_crypto_pqc::tokens::verify_paseto_v4_public_into;

    if let (Some(dst), Some(src)) = (
        scratch.tampered_buf.get_mut(..signed_len),
        scratch.token_buf.get(..signed_len),
    ) {
        dst.copy_from_slice(src);
    }
    let pos = flip_idx % signed_len;
    if let Some(slot) = scratch.tampered_buf.get_mut(pos) {
        *slot = if *slot == b'A' { b'B' } else { b'A' };
    }
    if let Ok(tampered_str) =
        std::str::from_utf8(scratch.tampered_buf.get(..signed_len).unwrap_or(&[]))
    {
        assert!(
            verify_paseto_v4_public_into(
                verifying_key,
                tampered_str,
                implicit,
                &mut scratch.msg_out,
                &mut scratch.footer_out,
            )
            .is_err()
        );
    }
}
