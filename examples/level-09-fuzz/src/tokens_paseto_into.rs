//! أهداف الاختبار العشوائي لواجهات `PASETO v4.local` الصفرية التخصيص (`*_into`)
//! ومسار التراجع إلى الكومة (`PasetoScratchBuf::Heap`) و [`secret_primitives::MinLenSecret::try_new`].

use std::fmt::{self, Write as _};

use crate::{assert_err, assert_ok, assert_some, take_bounded_bytes};
use arbitrary::Unstructured;
use level_09_crypto_pqc::tokens;
use secret_primitives::{MinLenSecret, MinLenSecretError, SecretStr};
use subtle::ConstantTimeEq;
use token_primitives::{
    PasetoLocalKey, PasetoLocalOutboundNonce, PrimitiveError, open_paseto_v4_local,
    open_paseto_v4_local_into, seal_paseto_v4_local, seal_paseto_v4_local_into,
};

struct StackFmtBuf {
    buf: [u8; 32],
    len: usize,
}

impl StackFmtBuf {
    const fn new() -> Self {
        Self {
            buf: [0u8; 32],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        let bytes = assert_some(self.buf.get(..self.len), "stack fmt length in bounds");
        assert_ok(
            std::str::from_utf8(bytes),
            "stack fmt buffer holds valid UTF-8",
        )
    }
}

impl fmt::Write for StackFmtBuf {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let bytes = text.as_bytes();
        let end = self.len.checked_add(bytes.len()).ok_or(fmt::Error)?;
        let dst = self.buf.get_mut(self.len..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

fn slice(buf: &[u8], range: std::ops::Range<usize>) -> &[u8] {
    assert_some(buf.get(range), "slice range in bounds")
}

fn slice_mut(buf: &mut [u8], range: std::ops::Range<usize>) -> &mut [u8] {
    assert_some(buf.get_mut(range), "mutable slice range in bounds")
}

fn assert_secret_str_redacted(secret: SecretStr<'_>) {
    let mut dbg_buf = StackFmtBuf::new();
    assert_ok(
        write!(dbg_buf, "{secret:?}"),
        "Debug output of SecretStr fits in stack buffer",
    );
    assert_eq!(dbg_buf.as_str(), "[REDACTED]");

    let mut disp_buf = StackFmtBuf::new();
    assert_ok(
        write!(disp_buf, "{secret}"),
        "Display output of SecretStr fits in stack buffer",
    );
    assert_eq!(disp_buf.as_str(), "[REDACTED]");
}

/// الحد الأقصى لطول النص الصريح الذي يبقي جسم `PASETO v4.local` المفكوك داخل المكدس (`2048 - 64`).
pub const PASETO_STACK_MAX_PLAINTEXT_LEN: usize = 2048 - 64;
/// الحد الأقصى لطول التذييل المفكوك داخل المكدس (`512` بايت).
pub const PASETO_STACK_MAX_FOOTER_LEN: usize = 512;

const PT_SENTINEL: u8 = 0xA5;
const FOOTER_SENTINEL: u8 = 0x5A;
const TOKEN_SENTINEL: u8 = 0xC3;

fn assert_all_bytes_eq(buf: &[u8], expected: u8) {
    assert!(buf.iter().all(|&byte| byte == expected));
}

fn expected_paseto_token_len(plaintext_len: usize, footer_len: usize) -> usize {
    let body_len = tokens::PASETO_V4_LOCAL_NONCE_LEN + plaintext_len + 32;
    let body_b64_len = assert_some(
        token_primitives::base64url_encoded_len(body_len),
        "bounded PASETO body length fits in usize",
    );
    let mut total = tokens::PASETO_V4_LOCAL_HEADER.len() + body_b64_len;
    if footer_len > 0 {
        let footer_b64_len = assert_some(
            token_primitives::base64url_encoded_len(footer_len),
            "bounded PASETO footer length fits in usize",
        );
        total += 1 + footer_b64_len;
    }
    total
}

/// يتحقق من أن فشل المصادقة في `open_paseto_v4_local_into` لا يكتب أي بايت
/// في `plaintext_out` أو `footer_out` (مبدأ `Encrypt-then-MAC` الصارم).
pub(crate) fn assert_open_into_writes_zero_bytes_on_mac_failure(
    key: &PasetoLocalKey,
    tampered_token: &str,
    implicit_assertion: &[u8],
    plaintext_out: &mut [u8],
    footer_out: &mut [u8],
) {
    plaintext_out.fill(PT_SENTINEL);
    footer_out.fill(FOOTER_SENTINEL);
    let err = assert_err(
        open_paseto_v4_local_into(
            key,
            tampered_token,
            implicit_assertion,
            plaintext_out,
            footer_out,
        ),
        "tampered token must fail open_paseto_v4_local_into",
    );
    assert_eq!(err, PrimitiveError::PasetoDecryptionFailed);
    assert!(
        plaintext_out.iter().all(|&byte| byte == PT_SENTINEL),
        "open_paseto_v4_local_into must not touch plaintext_out on MAC failure"
    );
    assert!(
        footer_out.iter().all(|&byte| byte == FOOTER_SENTINEL),
        "open_paseto_v4_local_into must not touch footer_out on MAC failure"
    );
}

fn check_seal_into_buffer_sizing<'a>(
    key: &PasetoLocalKey,
    nonce: [u8; tokens::PASETO_V4_LOCAL_NONCE_LEN],
    plaintext: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
    token_buf: &'a mut [u8],
) -> SecretStr<'a> {
    let required_tok_len = expected_paseto_token_len(plaintext.len(), footer.len());
    assert!(token_buf.len() >= required_tok_len + 16);

    // 1) مخزن مخرجات أصغر من المطلوب (0 و required - 1) يُرفض بـ OutputBufferTooSmall
    for undersized in [0usize, required_tok_len - 1] {
        let err = assert_err(
            seal_paseto_v4_local_into(
                key,
                PasetoLocalOutboundNonce::from_bytes(nonce),
                plaintext,
                footer,
                implicit_assertion,
                slice_mut(token_buf, 0..undersized),
            ),
            "undersized output buffer must fail seal_paseto_v4_local_into",
        );
        assert_eq!(
            err,
            PrimitiveError::OutputBufferTooSmall {
                required: required_tok_len,
                actual: undersized,
            }
        );
    }

    // 2) مخزن بالحجم الدقيق (exact) يختم بنجاح
    let exact_len = {
        let exact_secret = assert_ok(
            seal_paseto_v4_local_into(
                key,
                PasetoLocalOutboundNonce::from_bytes(nonce),
                plaintext,
                footer,
                implicit_assertion,
                slice_mut(token_buf, 0..required_tok_len),
            ),
            "exact output buffer must succeed for seal_paseto_v4_local_into",
        );
        assert_eq!(exact_secret.len(), required_tok_len);
        assert!(!exact_secret.is_empty());
        assert_secret_str_redacted(exact_secret);
        exact_secret.len()
    };

    // 3) مخزن أكبر من المطلوب (oversized) يترك البايتات اللاحقة سليمة تمامًا
    let oversized_len = required_tok_len + 16;
    slice_mut(token_buf, 0..oversized_len).fill(TOKEN_SENTINEL);
    let oversized_tok_len = assert_ok(
        seal_paseto_v4_local_into(
            key,
            PasetoLocalOutboundNonce::from_bytes(nonce),
            plaintext,
            footer,
            implicit_assertion,
            slice_mut(token_buf, 0..oversized_len),
        ),
        "oversized output buffer must succeed for seal_paseto_v4_local_into",
    )
    .len();
    assert_eq!(oversized_tok_len, exact_len);
    assert_all_bytes_eq(
        slice(token_buf, required_tok_len..oversized_len),
        TOKEN_SENTINEL,
    );

    // 4) إعادة الختم في الشريحة الدقيقة لإرجاع SecretStr<'a> دون إعادة تحليل يدوية عبر from_utf8
    let sealed_secret = assert_ok(
        seal_paseto_v4_local_into(
            key,
            PasetoLocalOutboundNonce::from_bytes(nonce),
            plaintext,
            footer,
            implicit_assertion,
            slice_mut(token_buf, 0..required_tok_len),
        ),
        "final exact seal_paseto_v4_local_into must succeed",
    );
    assert_eq!(sealed_secret.len(), required_tok_len);
    assert_secret_str_redacted(sealed_secret);
    sealed_secret
}

#[allow(clippy::too_many_arguments)]
fn check_paseto_into_buffer_sizing_and_roundtrip(
    key: &PasetoLocalKey,
    nonce: [u8; tokens::PASETO_V4_LOCAL_NONCE_LEN],
    plaintext: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
    token_buf: &mut [u8],
    pt_buf: &mut [u8],
    footer_buf: &mut [u8],
) {
    assert!(pt_buf.len() >= plaintext.len() + 16);
    assert!(footer_buf.len() >= footer.len() + 16);
    let required_tok_len = {
        let token_secret = check_seal_into_buffer_sizing(
            key,
            nonce,
            plaintext,
            footer,
            implicit_assertion,
            token_buf,
        );
        let token_str = token_secret.expose_secret();

        // 4) open_paseto_v4_local_into مع مخازن ناقصة (plaintext أو footer) يُرفض دون كتابة
        if !plaintext.is_empty() {
            slice_mut(pt_buf, 0..plaintext.len()).fill(PT_SENTINEL);
            slice_mut(footer_buf, 0..footer.len()).fill(FOOTER_SENTINEL);
            let err = assert_err(
                open_paseto_v4_local_into(
                    key,
                    token_str,
                    implicit_assertion,
                    slice_mut(pt_buf, 0..plaintext.len() - 1),
                    slice_mut(footer_buf, 0..footer.len()),
                ),
                "undersized plaintext buffer must fail",
            );
            assert_eq!(
                err,
                PrimitiveError::OutputBufferTooSmall {
                    required: plaintext.len(),
                    actual: plaintext.len() - 1,
                }
            );
            assert_all_bytes_eq(slice(pt_buf, 0..plaintext.len()), PT_SENTINEL);
            assert_all_bytes_eq(slice(footer_buf, 0..footer.len()), FOOTER_SENTINEL);
        }
        if !footer.is_empty() {
            slice_mut(pt_buf, 0..plaintext.len()).fill(PT_SENTINEL);
            slice_mut(footer_buf, 0..footer.len()).fill(FOOTER_SENTINEL);
            let err = assert_err(
                open_paseto_v4_local_into(
                    key,
                    token_str,
                    implicit_assertion,
                    slice_mut(pt_buf, 0..plaintext.len()),
                    slice_mut(footer_buf, 0..footer.len() - 1),
                ),
                "undersized footer buffer must fail",
            );
            assert_eq!(
                err,
                PrimitiveError::OutputBufferTooSmall {
                    required: footer.len(),
                    actual: footer.len() - 1,
                }
            );
            assert_all_bytes_eq(slice(pt_buf, 0..plaintext.len()), PT_SENTINEL);
            assert_all_bytes_eq(slice(footer_buf, 0..footer.len()), FOOTER_SENTINEL);
        }

        // 5) مخازن دقيقة (exact) ومخازن أكبر من المطلوب (oversized) في open_paseto_v4_local_into
        let (opened_pt, opened_footer) = assert_ok(
            open_paseto_v4_local_into(
                key,
                token_str,
                implicit_assertion,
                slice_mut(pt_buf, 0..plaintext.len()),
                slice_mut(footer_buf, 0..footer.len()),
            ),
            "exact output buffers must open sealed PASETO v4.local token",
        );
        assert_eq!(opened_pt, plaintext);
        assert_eq!(opened_footer, footer);

        slice_mut(pt_buf, 0..plaintext.len() + 16).fill(PT_SENTINEL);
        slice_mut(footer_buf, 0..footer.len() + 16).fill(FOOTER_SENTINEL);
        let (ov_pt_len, ov_footer_len) = {
            let (ov_pt, ov_footer) = assert_ok(
                open_paseto_v4_local_into(
                    key,
                    token_str,
                    implicit_assertion,
                    slice_mut(pt_buf, 0..plaintext.len() + 16),
                    slice_mut(footer_buf, 0..footer.len() + 16),
                ),
                "oversized output buffers must open sealed PASETO v4.local token",
            );
            assert_eq!(ov_pt, plaintext);
            assert_eq!(ov_footer, footer);
            (ov_pt.len(), ov_footer.len())
        };
        assert_all_bytes_eq(slice(pt_buf, ov_pt_len..plaintext.len() + 16), PT_SENTINEL);
        assert_all_bytes_eq(
            slice(footer_buf, ov_footer_len..footer.len() + 16),
            FOOTER_SENTINEL,
        );

        // 6) فشل MAC عبر عبث بالادعاء الضمني أو بايت من الرمز لا يكتب أي بايت في المخرجات
        let mut bad_assertion = [0u8; 129];
        let bad_len = implicit_assertion.len().min(128);
        slice_mut(&mut bad_assertion, 0..bad_len)
            .copy_from_slice(slice(implicit_assertion, 0..bad_len));
        if let Some(slot) = bad_assertion.get_mut(bad_len) {
            *slot = 0xFF;
        }
        assert_open_into_writes_zero_bytes_on_mac_failure(
            key,
            token_str,
            slice(&bad_assertion, 0..bad_len + 1),
            slice_mut(pt_buf, 0..plaintext.len() + 16),
            slice_mut(footer_buf, 0..footer.len() + 16),
        );
        token_secret.len()
    };

    let flip_pos = tokens::PASETO_V4_LOCAL_HEADER.len() + 4;
    let orig = *assert_some(token_buf.get(flip_pos), "flip_pos in token_buf");
    if let Some(slot) = token_buf.get_mut(flip_pos) {
        *slot = if orig == b'A' { b'B' } else { b'A' };
    }
    if let Ok(tampered_str) = std::str::from_utf8(slice(token_buf, 0..required_tok_len)) {
        assert_open_into_writes_zero_bytes_on_mac_failure(
            key,
            tampered_str,
            implicit_assertion,
            slice_mut(pt_buf, 0..plaintext.len() + 16),
            slice_mut(footer_buf, 0..footer.len() + 16),
        );
    }
    if let Some(slot) = token_buf.get_mut(flip_pos) {
        *slot = orig;
    }
}

/// يمرّن مسار المكدس صفري التخصيص لـ `seal_paseto_v4_local_into` و `open_paseto_v4_local_into`.
pub(crate) fn fuzz_paseto_into_stack_path(data: &[u8], paseto_key: &PasetoLocalKey) {
    let mut unstructured = Unstructured::new(data);
    let Ok(nonce) = unstructured.arbitrary::<[u8; tokens::PASETO_V4_LOCAL_NONCE_LEN]>() else {
        return;
    };
    let Ok(plaintext) = take_bounded_bytes(&mut unstructured, 256) else {
        return;
    };
    let Ok(footer) = take_bounded_bytes(&mut unstructured, 128) else {
        return;
    };
    let Ok(implicit_assertion) = take_bounded_bytes(&mut unstructured, 128) else {
        return;
    };
    let mut token_buf = [0u8; 768];
    let mut pt_buf = [0u8; 288];
    let mut footer_buf = [0u8; 160];
    check_paseto_into_buffer_sizing_and_roundtrip(
        paseto_key,
        nonce,
        plaintext,
        footer,
        implicit_assertion,
        &mut token_buf,
        &mut pt_buf,
        &mut footer_buf,
    );
}

fn check_min_len_secret_case<const MIN: usize>(input: &[u8]) {
    let res = MinLenSecret::<MIN>::try_new(input);
    if input.len() < MIN {
        assert_eq!(
            res.err(),
            Some(MinLenSecretError {
                min: MIN,
                actual: input.len(),
            })
        );
    } else {
        let secret = assert_ok(
            res,
            "input with len >= MIN must be accepted by MinLenSecret::try_new",
        );
        assert_eq!(secret.len(), input.len());
        assert_eq!(secret.is_empty(), input.is_empty());
        assert_eq!(secret.as_bytes(), input);
        assert_eq!(secret.as_slice(), input);
        assert_eq!(secret.as_ref(), input);
        assert_eq!(
            format!("{secret:?}"),
            format!("MinLenSecret<{MIN}>([REDACTED])")
        );
    }
}

fn fuzz_min_len_secret_boundaries(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    let raw = take_bounded_bytes(&mut unstructured, 96).unwrap_or(data);
    check_min_len_secret_case::<0>(raw);
    check_min_len_secret_case::<1>(raw);
    check_min_len_secret_case::<16>(raw);
    check_min_len_secret_case::<32>(raw);

    // حدود حتمية: MIN - 1، MIN، و MIN + 1 لكل من MIN = 16 و MIN = 32
    let fill = data.first().copied().unwrap_or(0x42);
    let buf33 = [fill; 33];
    for len in [0usize, 1, 15, 16, 17, 31, 32, 33] {
        check_min_len_secret_case::<16>(slice(&buf33, 0..len));
        check_min_len_secret_case::<32>(slice(&buf33, 0..len));
    }
}

fn fuzz_paseto_heap_spillover(data: &[u8], paseto_key: &PasetoLocalKey) {
    let mut unstructured = Unstructured::new(data);
    let nonce = unstructured
        .arbitrary::<[u8; tokens::PASETO_V4_LOCAL_NONCE_LEN]>()
        .unwrap_or([0x24u8; tokens::PASETO_V4_LOCAL_NONCE_LEN]);
    let extra_pt = usize::from(unstructured.arbitrary::<u8>().unwrap_or(0)) % 256;
    let extra_footer = usize::from(unstructured.arbitrary::<u8>().unwrap_or(0)) % 128;
    let fill = unstructured.arbitrary::<u8>().unwrap_or(0x5E);
    let assertion = take_bounded_bytes(&mut unstructured, 64).unwrap_or(b"spillover");

    // جسم مفكوك > 2048 بايت (plaintext >= 1985 => body >= 2049) وتذييل مفكوك > 512 بايت (footer >= 513)
    let pt_len = PASETO_STACK_MAX_PLAINTEXT_LEN + 1 + extra_pt;
    let footer_len = PASETO_STACK_MAX_FOOTER_LEN + 1 + extra_footer;
    let mut plaintext = vec![fill; pt_len];
    let mut footer = vec![fill ^ 0x3C; footer_len];
    for (dst, &src) in plaintext.iter_mut().zip(data.iter()) {
        *dst ^= src;
    }
    for (dst, &src) in footer.iter_mut().zip(data.iter().rev()) {
        *dst ^= src;
    }

    let req_tok = expected_paseto_token_len(pt_len, footer_len);
    let mut token_buf = vec![0u8; req_tok + 16];
    let mut pt_buf = vec![0u8; pt_len + 16];
    let mut footer_buf = vec![0u8; footer_len + 16];
    check_paseto_into_buffer_sizing_and_roundtrip(
        paseto_key,
        nonce,
        &plaintext,
        &footer,
        assertion,
        &mut token_buf,
        &mut pt_buf,
        &mut footer_buf,
    );

    // تطابق كامل مع الواجهات المخصِّصة على مسار التراجع إلى الكومة (PasetoScratchBuf::Heap)
    let sealed_alloc = assert_ok(
        seal_paseto_v4_local(
            paseto_key,
            PasetoLocalOutboundNonce::from_bytes(nonce),
            &plaintext,
            &footer,
            assertion,
        ),
        "allocating seal_paseto_v4_local must succeed on heap spillover sizes",
    );
    assert_eq!(
        sealed_alloc.as_str().as_bytes(),
        slice(&token_buf, 0..req_tok)
    );
    let (opened_pt, opened_footer) = assert_ok(
        open_paseto_v4_local(paseto_key, sealed_alloc.as_str(), assertion),
        "allocating open_paseto_v4_local must succeed on heap spillover sizes",
    );
    assert_eq!(opened_pt.as_slice(), plaintext.as_slice());
    assert_eq!(opened_footer.as_slice(), footer.as_slice());
}

fn fuzz_secret_str_invariants(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    let raw = take_bounded_bytes(&mut unstructured, 128).unwrap_or(data);
    // تحويل البايتات العشوائية إلى نص ASCII صالح دون تخصيص خارج السلسلة المحدودة
    let mut ascii_buf = [0u8; 128];
    let len = raw.len().min(ascii_buf.len());
    for (dst, &byte) in ascii_buf.iter_mut().zip(raw.iter()) {
        *dst = b'!' + (byte % 94);
    }
    let text = assert_ok(
        std::str::from_utf8(slice(&ascii_buf, 0..len)),
        "printable ASCII is valid UTF-8",
    );
    let secret = SecretStr::new(text);
    assert_eq!(secret.expose_secret(), text);
    assert_eq!(secret.len(), text.len());
    assert_eq!(secret.is_empty(), text.is_empty());
    assert_secret_str_redacted(secret);
    assert!(bool::from(secret.ct_eq(&SecretStr::new(text))));

    if len > 0 {
        let mut mutated_buf = ascii_buf;
        let flip_idx = usize::from(raw.first().copied().unwrap_or(0)) % len;
        if let Some(slot) = mutated_buf.get_mut(flip_idx) {
            *slot = if *slot == b'!' { b'"' } else { b'!' };
        }
        let mutated_text = assert_ok(
            std::str::from_utf8(slice(&mutated_buf, 0..len)),
            "mutated ASCII is valid UTF-8",
        );
        assert!(!bool::from(secret.ct_eq(&SecretStr::new(mutated_text))));
    } else {
        assert!(!bool::from(
            secret.ct_eq(&SecretStr::new("non-empty-secret"))
        ));
    }
}

/// هدف الاختبار العشوائي الموحّد لواجهات `PASETO v4.local` (`*_into`)، ومسار التراجع إلى الكومة
/// (`PasetoScratchBuf::Heap`)، وبناء [`MinLenSecret::try_new`]، وثوابت [`SecretStr`].
pub fn fuzz_paseto_v4_local_into_and_min_len_secret(data: &[u8]) {
    let paseto_key = PasetoLocalKey::new([0x77u8; 32]);
    fuzz_paseto_into_stack_path(data, &paseto_key);
    fuzz_paseto_heap_spillover(data, &paseto_key);
    fuzz_min_len_secret_boundaries(data);
    fuzz_secret_str_invariants(data);
}
