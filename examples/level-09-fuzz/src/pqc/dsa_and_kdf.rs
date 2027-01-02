//! أهداف الاختبار العشوائي لتوقيعات `ML-DSA-65` واشتقاق `HKDF-SHA256` وتأطير `HMAC`.

use crate::{assert_ok, assert_some, take_bounded_bytes};
use arbitrary::Unstructured;
use hmac::{Hmac, KeyInit, Mac};
use level_09_crypto_pqc::{hkdf, pqc};
use secret_primitives::hmac_framing;
use sha2::Sha256;
use std::sync::OnceLock;

/// دالة هدف Fuzzing للتوقيع الرقمي ما بعد الكمّي `ML-DSA-65` ([`pqc::MlDsa65Signer`]
/// و [`pqc::verify_ml_dsa_65`]) مع تخزين زوج المفاتيح مؤقتًا في [`OnceLock`] لتسريع التكرارات.
///
/// تتحقق من جولة التوقيع والتحقق في الوضعين المُحصَّن والحتمي، ومن حد السياق القياسي (255 بايت
/// وفق FIPS 204)، ومن رفض العبث بالرسالة أو السياق.
pub fn fuzz_ml_dsa_65(data: &[u8]) {
    static SIGNER: OnceLock<pqc::MlDsa65Signer> = OnceLock::new();
    let signer = SIGNER.get_or_init(pqc::MlDsa65Signer::generate);
    let vk = signer.verifying_key();

    let mut unstructured = Unstructured::new(data);
    let Ok(deterministic) = unstructured.arbitrary::<bool>() else {
        return;
    };
    let Ok(message) = take_bounded_bytes(&mut unstructured, 256) else {
        return;
    };
    let Ok(context) = take_bounded_bytes(&mut unstructured, 300) else {
        return;
    };

    let overlong_context = if context.len() > 255 {
        assert_eq!(
            signer.sign_with_context(message, context).err(),
            Some(pqc::PqcError::InvalidContextLength)
        );
        assert_eq!(
            signer
                .sign_deterministic_with_context(message, context)
                .err(),
            Some(pqc::PqcError::InvalidContextLength)
        );
        Some(context)
    } else {
        None
    };

    let valid_context = context.get(..context.len().min(255)).unwrap_or(context);
    let sig = if deterministic {
        let sig1 = assert_ok(
            signer.sign_deterministic_with_context(message, valid_context),
            "valid ML-DSA-65 deterministic signing must succeed",
        );
        let sig2 = assert_ok(
            signer.sign_deterministic_with_context(message, valid_context),
            "repeated ML-DSA-65 deterministic signing must succeed",
        );
        assert_eq!(sig1.encode(), sig2.encode());
        sig1
    } else {
        assert_ok(
            signer.sign_with_context(message, valid_context),
            "valid ML-DSA-65 hedged signing must succeed",
        )
    };

    if let Some(long_ctx) = overlong_context {
        assert!(
            !pqc::verify_ml_dsa_65(vk, message, long_ctx, &sig),
            "verify_ml_dsa_65 must reject contexts longer than 255 bytes"
        );
    }

    assert!(pqc::verify_ml_dsa_65(vk, message, valid_context, &sig));

    let mut tampered_msg_buf = [0u8; 257];
    let tampered_msg_len = if message.is_empty() {
        tampered_msg_buf[0] = 0x01;
        1
    } else {
        if let Some(dst) = tampered_msg_buf.get_mut(..message.len()) {
            dst.copy_from_slice(message);
        }
        tampered_msg_buf[0] ^= 0x01;
        message.len()
    };
    assert!(!pqc::verify_ml_dsa_65(
        vk,
        tampered_msg_buf.get(..tampered_msg_len).unwrap_or(&[]),
        valid_context,
        &sig
    ));

    let mut tampered_ctx_buf = [0u8; 255];
    let tampered_ctx_len = if valid_context.len() < 255 {
        if let Some(dst) = tampered_ctx_buf.get_mut(..valid_context.len()) {
            dst.copy_from_slice(valid_context);
        }
        if let Some(slot) = tampered_ctx_buf.get_mut(valid_context.len()) {
            *slot = 0x01;
        }
        valid_context.len() + 1
    } else {
        tampered_ctx_buf.copy_from_slice(valid_context);
        tampered_ctx_buf[0] ^= 0x01;
        255
    };
    assert!(!pqc::verify_ml_dsa_65(
        vk,
        message,
        tampered_ctx_buf.get(..tampered_ctx_len).unwrap_or(&[]),
        &sig
    ));

    // جولة فك ترميز التوقيع الصالح والعبث بترميز التوقيع والبايتات الخام عبر Signature::<MlDsa65>::decode.
    let encoded = sig.encode();
    let decoded_valid = assert_some(
        pqc::Signature::<pqc::MlDsa65>::decode(&encoded),
        "valid encoded ML-DSA-65 signature must decode cleanly",
    );
    assert!(pqc::verify_ml_dsa_65(
        vk,
        message,
        valid_context,
        &decoded_valid
    ));

    let mut mutated_encoded = encoded;
    let sig_len = mutated_encoded.len();
    let flip_idx = unstructured.int_in_range(0..=sig_len - 1).unwrap_or(0);
    let raw_mask = unstructured.arbitrary::<u8>().unwrap_or(1);
    let flip_mask = if raw_mask == 0 { 1 } else { raw_mask };
    if let Some(byte) = mutated_encoded.get_mut(flip_idx) {
        *byte ^= flip_mask;
    }
    if let Some(corrupted_sig) = pqc::Signature::<pqc::MlDsa65>::decode(&mutated_encoded) {
        assert!(
            !pqc::verify_ml_dsa_65(vk, message, valid_context, &corrupted_sig),
            "corrupted decoded ML-DSA-65 signature must fail verification"
        );
    }

    fuzz_ml_dsa_65_raw_sig(signer, message, valid_context, &encoded, unstructured);
}

fn fuzz_ml_dsa_65_raw_sig(
    signer: &pqc::MlDsa65Signer,
    message: &[u8],
    valid_context: &[u8],
    encoded: &pqc::EncodedSignature<pqc::MlDsa65>,
    mut unstructured: Unstructured<'_>,
) {
    let vk = signer.verifying_key();
    // تمرير بايتات خام غير موثوقة مباشرة إلى Signature::<MlDsa65>::decode بلا panic.
    let mut raw_sig_bytes = vec![0u8; encoded.len()];
    let fill_seed = unstructured.arbitrary::<u8>().unwrap_or(0xA5);
    let remaining = unstructured.take_rest();
    if remaining.is_empty() {
        raw_sig_bytes.fill(fill_seed);
    } else {
        for (i, dst) in raw_sig_bytes.iter_mut().enumerate() {
            *dst = remaining.get(i % remaining.len()).copied().unwrap_or(0)
                ^ fill_seed.wrapping_add(i as u8);
        }
    }
    if let Ok(raw_enc) = pqc::EncodedSignature::<pqc::MlDsa65>::try_from(raw_sig_bytes.as_slice())
        && let Some(decoded_raw) = pqc::Signature::<pqc::MlDsa65>::decode(&raw_enc)
        && raw_enc != *encoded
    {
        assert!(
            !pqc::verify_ml_dsa_65(vk, message, valid_context, &decoded_raw),
            "fuzzed raw bytes decoded as ML-DSA-65 signature must not verify"
        );
    }
}

/// دالة هدف Fuzzing تفاضلية لوحدة `level_09_crypto_pqc::hkdf` (RFC 5869 `HKDF-SHA256`)
/// تتحقق من تطابق `Prk::extract` و`expand_into` و`expand_truncated_into` مع أوراكل مرجعي
/// مستقل مبني مباشرة فوق `Hmac<Sha256>`.
pub fn fuzz_hkdf_sha256(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    let Ok(salt) = take_bounded_bytes(&mut unstructured, 160) else {
        return;
    };
    let ikm_count = unstructured.int_in_range(0..=4usize).unwrap_or(0);
    let mut ikm_chunks: [&[u8]; 4] = [&[]; 4];
    let mut ikm_actual = 0usize;
    for slot in ikm_chunks.iter_mut().take(ikm_count) {
        let Ok(chunk) = take_bounded_bytes(&mut unstructured, 64) else {
            break;
        };
        *slot = chunk;
        ikm_actual += 1;
    }
    let ikm_slice = ikm_chunks.get(..ikm_actual).unwrap_or(&[]);

    let info_count = unstructured.int_in_range(0..=4usize).unwrap_or(0);
    let mut info_chunks: [&[u8]; 4] = [&[]; 4];
    let mut info_actual = 0usize;
    for slot in info_chunks.iter_mut().take(info_count) {
        let Ok(chunk) = take_bounded_bytes(&mut unstructured, 64) else {
            break;
        };
        *slot = chunk;
        info_actual += 1;
    }
    let info_slice = info_chunks.get(..info_actual).unwrap_or(&[]);

    let prk = assert_ok(
        hkdf::Prk::extract(salt, ikm_slice),
        "HKDF-SHA256 extract must succeed for arbitrary salt and IKM chunks",
    );
    let mut okm = [0u8; 32];
    assert_ok(
        prk.expand_into(info_slice, &mut okm),
        "HKDF-SHA256 single-block expand must succeed",
    );
    let mut okm_12 = [0u8; 12];
    assert_ok(
        prk.expand_truncated_into(info_slice, &mut okm_12),
        "HKDF-SHA256 12-byte truncated expand must succeed",
    );
    let mut okm_16 = [0u8; 16];
    assert_ok(
        prk.expand_truncated_into(info_slice, &mut okm_16),
        "HKDF-SHA256 16-byte truncated expand must succeed",
    );

    // أوراكل مرجعي RFC 5869 مستقل: PRK = HMAC(salt, concat(IKM)), T(1) = HMAC(PRK, concat(info) || 0x01)
    let mut ref_extract = assert_ok(
        Hmac::<Sha256>::new_from_slice(salt),
        "HMAC-SHA256 accepts any salt length",
    );
    for chunk in ikm_slice {
        ref_extract.update(chunk);
    }
    let ref_prk: [u8; 32] = ref_extract.finalize().into_bytes().into();

    let mut ref_expand = assert_ok(
        Hmac::<Sha256>::new_from_slice(&ref_prk),
        "HMAC-SHA256 accepts 32-byte PRK",
    );
    for chunk in info_slice {
        ref_expand.update(chunk);
    }
    ref_expand.update(&[0x01u8]);
    let ref_okm: [u8; 32] = ref_expand.finalize().into_bytes().into();

    assert_eq!(okm, ref_okm);
    assert_eq!(okm_12, ref_okm[..12]);
    assert_eq!(okm_16, ref_okm[..16]);
}

/// دالة هدف Fuzzing تفاضلية لوحدة `secret_primitives::hmac_framing` (RFC 2104 `HMAC-SHA256`
/// والتأطير المسبوق بالطول) تتحقق من تطابقها التام مع أوراكل `Hmac<Sha256>` عبر أطوال مفاتيح
/// اعتباطية (`0..=160` بايت، بما فيها المفاتيح الأكبر من كتلة `64` بايت) ومنع غموض اللصق.
pub fn fuzz_hmac_framing(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    let Ok(key) = take_bounded_bytes(&mut unstructured, 160) else {
        return;
    };
    let Ok(fixed_prefix) = take_bounded_bytes(&mut unstructured, 64) else {
        return;
    };
    let part_count = unstructured.int_in_range(0..=4usize).unwrap_or(0);
    let mut parts: [&[u8]; 4] = [&[]; 4];
    let mut actual_parts = 0usize;
    for slot in parts.iter_mut().take(part_count) {
        let Ok(part) = take_bounded_bytes(&mut unstructured, 64) else {
            break;
        };
        *slot = part;
        actual_parts += 1;
    }
    let parts_slice = parts.get(..actual_parts).unwrap_or(&[]);

    // 1) تطابق init_hmac_sha256 + finalize_hmac_digest مع RFC 2104 المرجعي
    let mut mac = hmac_framing::init_hmac_sha256(key);
    mac.update(fixed_prefix);
    let actual_raw = hmac_framing::finalize_hmac_digest(mac);

    let mut ref_raw_mac = assert_ok(
        Hmac::<Sha256>::new_from_slice(key),
        "HMAC-SHA256 accepts any key length",
    );
    ref_raw_mac.update(fixed_prefix);
    let expected_raw: [u8; 32] = ref_raw_mac.finalize().into_bytes().into();
    assert_eq!(actual_raw.as_bytes(), &expected_raw);

    // 2) تطابق compute_hs256_mac_length_prefixed مع الصيغة السلكية المسبوقة بـ u64 Big-Endian
    let actual_lp = hmac_framing::compute_hs256_mac_length_prefixed(key, parts_slice);
    let mut ref_lp_mac = assert_ok(
        Hmac::<Sha256>::new_from_slice(key),
        "HMAC-SHA256 accepts any key length",
    );
    for part in parts_slice {
        ref_lp_mac.update(&(part.len() as u64).to_be_bytes());
        ref_lp_mac.update(part);
    }
    let expected_lp: [u8; 32] = ref_lp_mac.finalize().into_bytes().into();
    assert_eq!(actual_lp.as_bytes(), &expected_lp);

    // 3) تطابق compute_hs256_mac_framed مع البادئة الثابتة + الشرائح المسبوقة بالطول
    let actual_framed = hmac_framing::compute_hs256_mac_framed(key, fixed_prefix, parts_slice);
    let mut ref_framed_mac = assert_ok(
        Hmac::<Sha256>::new_from_slice(key),
        "HMAC-SHA256 accepts any key length",
    );
    ref_framed_mac.update(fixed_prefix);
    for part in parts_slice {
        ref_framed_mac.update(&(part.len() as u64).to_be_bytes());
        ref_framed_mac.update(part);
    }
    let expected_framed: [u8; 32] = ref_framed_mac.finalize().into_bytes().into();
    assert_eq!(actual_framed.as_bytes(), &expected_framed);

    // 4) تمرين hmac_framing::DomainHmacVerifier (تطابق compute_tag مع الأوراكل، وقبول/رفض verify_tag)
    const STATIC_DOMAINS: [&[u8]; 4] = [b"tx-v1", b"session-auth-v1", b"webhook-v2", b""];
    let verifier_key: [u8; 32] = unstructured.arbitrary::<[u8; 32]>().unwrap_or_else(|_| {
        let mut fallback = [0u8; 32];
        let copy_len = key.len().min(32);
        if let (Some(dst), Some(src)) = (fallback.get_mut(..copy_len), key.get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        fallback
    });
    let domain_idx =
        usize::from(unstructured.arbitrary::<u8>().unwrap_or(0)) % STATIC_DOMAINS.len();
    let domain = STATIC_DOMAINS.get(domain_idx).copied().unwrap_or(b"");
    let other_domain = STATIC_DOMAINS
        .get((domain_idx + 1) % STATIC_DOMAINS.len())
        .copied()
        .unwrap_or(b"");

    let verifier =
        hmac_framing::DomainHmacVerifier::new(domain, "FuzzDomainVerifier", verifier_key);
    let other_verifier =
        hmac_framing::DomainHmacVerifier::new(other_domain, "FuzzOtherDomain", verifier_key);
    let mut dbg_buf = [0u8; 64];
    let mut dbg_cursor = std::io::Cursor::new(&mut dbg_buf[..]);
    assert_ok(
        std::io::Write::write_fmt(&mut dbg_cursor, format_args!("{verifier:?}")),
        "redacted verifier debug label fits in 64 bytes",
    );
    let dbg_len = assert_ok(
        usize::try_from(dbg_cursor.position()),
        "cursor position fits in usize",
    );
    assert_eq!(
        dbg_buf.get(..dbg_len).unwrap_or(&[]),
        b"FuzzDomainVerifier([REDACTED])"
    );

    let actual_dom_tag = verifier.compute_tag(parts_slice);
    let mut ref_dom_mac = assert_ok(
        Hmac::<Sha256>::new_from_slice(&verifier_key),
        "HMAC-SHA256 accepts 32-byte verifier key",
    );
    ref_dom_mac.update(&(domain.len() as u64).to_be_bytes());
    ref_dom_mac.update(domain);
    for part in parts_slice {
        ref_dom_mac.update(&(part.len() as u64).to_be_bytes());
        ref_dom_mac.update(part);
    }
    let expected_dom_tag: [u8; 32] = ref_dom_mac.finalize().into_bytes().into();
    assert_eq!(actual_dom_tag.as_slice(), &expected_dom_tag);

    assert!(verifier.verify_tag(parts_slice, actual_dom_tag.as_slice()));

    // رفض وسم مُعبَث به
    let flip_pos = usize::from(unstructured.arbitrary::<u8>().unwrap_or(0)) % 32;
    let flip_mask = unstructured.arbitrary::<u8>().unwrap_or(0) | 1;
    let mut tampered_tag = expected_dom_tag;
    if let Some(byte) = tampered_tag.get_mut(flip_pos) {
        *byte ^= flip_mask;
    }
    assert!(!verifier.verify_tag(parts_slice, &tampered_tag));

    // رفض أطوال غير صالحة (فارغ، 31 بايت، و33 بايت)
    assert!(!verifier.verify_tag(parts_slice, &[]));
    assert!(!verifier.verify_tag(parts_slice, &expected_dom_tag[..31]));
    let mut oversized_tag = [0u8; 33];
    oversized_tag[..32].copy_from_slice(&expected_dom_tag);
    assert!(!verifier.verify_tag(parts_slice, &oversized_tag));

    // رفض النطاق المخالف (فصل النطاقات)
    assert!(!other_verifier.verify_tag(parts_slice, actual_dom_tag.as_slice()));
}
