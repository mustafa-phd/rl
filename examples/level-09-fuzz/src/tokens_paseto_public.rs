//! هدف الاختبار العشوائي الخالي من الهلع لـ `PASETO v4.public` (`Ed25519` فوق `PAE([h, m, f, i])`)
//! مع التحقق الصفري من التخصيصات في الحالة المستقرة وعدم الكتابة في مخازن المخرجات عند الفشل.

use crate::take_bounded_bytes;
use arbitrary::Unstructured;
use ed25519_dalek::SigningKey;
use level_09_crypto_pqc::tokens::{
    CanonicalEd25519Key, PASETO_V4_PUBLIC_HEADER, PrimitiveError, sign_paseto_v4_public_into,
    verify_paseto_v4_public_into,
};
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

fn utf8_lossy_into(data: &[u8], out: &mut String) {
    out.clear();
    let bounded = &data[..data.len().min(SCRATCH_TOKEN_CAP)];
    for chunk in bounded.utf8_chunks() {
        out.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            out.push('\u{FFFD}');
        }
    }
}

/// هدف اختبار عشوائي خالٍ من الهلع لـ `PASETO v4.public` يغطي:
/// 1) تمرير مدخلات خام غير موثوقة إلى `verify_paseto_v4_public_into` مع التحقق من عدم الكتابة عند الفشل.
/// 2) دورة توقيع وتحقق مهيكَلة عبر `Unstructured` مع اختبار العبث والمفتاح الخاطئ والادعاء الضمني المخالف.
pub fn fuzz_paseto_v4_public(data: &[u8]) {
    PUBLIC_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        fuzz_paseto_v4_public_with_scratch(data, &mut scratch);
    });
}

fn fuzz_paseto_v4_public_with_scratch(data: &[u8], scratch: &mut PasetoPublicFuzzScratch) {
    // 1) المسار الخام غير الموثوق: لا هلع ولا كتابة في مخازن المخرجات عند فشل التحقق
    utf8_lossy_into(data, &mut scratch.raw_text);
    let fixed_vk = CanonicalEd25519Key::try_from_verifying_key(
        SigningKey::from_bytes(&[0x55u8; 32]).verifying_key(),
    )
    .expect("fixed Ed25519 verifying key is canonical");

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
        assert!(scratch.msg_out.iter().all(|&b| b == 0xA5));
        assert!(scratch.footer_out.iter().all(|&b| b == 0x5A));
    }

    // 2) المسار المهيكَل: توقيع وتحقق وعبث وفصل سياق الادعاء الضمني
    let mut u = Unstructured::new(data);
    let Ok(seed) = u.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(message) = take_bounded_bytes(&mut u, MAX_FUZZ_PUBLIC_MSG_LEN) else {
        return;
    };
    let Ok(footer) = take_bounded_bytes(&mut u, MAX_FUZZ_PUBLIC_FOOTER_LEN) else {
        return;
    };
    let Ok(implicit) = take_bounded_bytes(&mut u, MAX_FUZZ_PUBLIC_IMPLICIT_LEN) else {
        return;
    };
    let flip_idx = u.arbitrary::<u16>().unwrap_or(0) as usize;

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
    let token_str = std::str::from_utf8(&scratch.token_buf[..signed_len])
        .expect("signed PASETO v4.public token must be valid UTF-8");

    // دورة تحقق ناجحة مطابقة تمامًا للرسالة والتذييل
    let (v_msg, v_footer) = verify_paseto_v4_public_into(
        &verifying_key,
        token_str,
        implicit,
        &mut scratch.msg_out,
        &mut scratch.footer_out,
    )
    .expect("valid signed PASETO v4.public token must verify");
    assert_eq!(v_msg, message);
    assert_eq!(v_footer, footer);

    // رفض المفتاح العام المختلف دون المساس بمخازن المخرجات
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
        assert!(scratch.msg_out.iter().all(|&b| b == 0xC3));
        assert!(scratch.footer_out.iter().all(|&b| b == 0x3C));
    }

    // رفض الادعاء الضمني المختلف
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

    // رفض العبث بأي بايت داخل الرمز المرمَّز
    scratch.tampered_buf[..signed_len].copy_from_slice(&scratch.token_buf[..signed_len]);
    let pos = flip_idx % signed_len;
    scratch.tampered_buf[pos] = if scratch.tampered_buf[pos] == b'A' {
        b'B'
    } else {
        b'A'
    };
    if let Ok(tampered_str) = std::str::from_utf8(&scratch.tampered_buf[..signed_len]) {
        assert!(
            verify_paseto_v4_public_into(
                &verifying_key,
                tampered_str,
                implicit,
                &mut scratch.msg_out,
                &mut scratch.footer_out,
            )
            .is_err()
        );
    }

    // رفض مخزن مخرجات أصغر من المطلوب
    let mut tiny = [0u8; 4];
    assert!(matches!(
        sign_paseto_v4_public_into(&signing_key, message, footer, implicit, &mut tiny),
        Err(PrimitiveError::OutputBufferTooSmall { .. })
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_paseto_v4_public_handles_empty_raw_and_structured_inputs() {
        fuzz_paseto_v4_public(&[]);
        fuzz_paseto_v4_public(b"v4.public.not-valid");
        let mut structured = vec![0x2Au8; 32];
        structured.extend_from_slice(&[
            5, b'h', b'e', b'l', b'l', b'o', 3, b'f', b't', b'r', 0, 7, 0,
        ]);
        fuzz_paseto_v4_public(&structured);
    }
}
