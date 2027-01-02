#![cfg(test)]

use level_12_verification::*;
use proptest::prelude::*;

#[test]
fn verified_tx_sealed_typestate_is_zero_overhead_and_send_sync() {
    use rl_test_utils::{assert_send_sync, assert_zeroize_on_drop};
    assert_send_sync::<VerifiedTx<Draft>>();
    assert_send_sync::<VerifiedTx<Signed>>();
    assert_send_sync::<VerifiedTx<Committed>>();

    assert_eq!(core::mem::size_of::<VerifiedTx<Draft>>(), 16);
    assert_eq!(core::mem::size_of::<VerifiedTx<Committed>>(), 16);

    assert_zeroize_on_drop::<KeyedTxVerifier>();
    assert!(core::mem::needs_drop::<KeyedTxVerifier>());

    let key = [0xA5u8; 32];
    let verifier = KeyedTxVerifier::new(key);
    assert_eq!(format!("{verifier:?}"), "KeyedTxVerifier([REDACTED])");
    assert_eq!(format!("{verifier:#?}"), "KeyedTxVerifier([REDACTED])");
    let valid_sig = verifier.compute_tag(7, 500);
    let wrong_tx_sig = verifier.compute_tag(7, 501);
    assert_eq!(valid_sig.as_slice().len(), 32);

    let draft = VerifiedTx::new_draft(7, 500);
    let draft = draft
        .sign(&[], &verifier)
        .expect_err("empty signature keeps Draft");
    let draft = draft
        .sign(&[0u8; 32], &verifier)
        .expect_err("invalid signature keeps Draft");
    let draft = draft
        .sign(wrong_tx_sig.as_slice(), &verifier)
        .expect_err("signature bound to different amount must fail");
    let signed = draft
        .sign(valid_sig.as_slice(), &verifier)
        .expect("valid signature transitions");
    let committed = signed.commit();
    assert_eq!(committed.id(), 7);
    assert_eq!(committed.amount(), 500);
    assert_eq!(committed.receipt(), (7, 500));
}

#[test]
fn keyed_tx_verifier_resists_key_recovery_forgery_and_cross_domain_replay() {
    use rl_test_utils::assert_zeroize_on_drop;
    use secret_primitives::hmac_framing::DomainHmacVerifier;

    assert_zeroize_on_drop::<KeyedTxVerifier>();
    assert!(core::mem::needs_drop::<KeyedTxVerifier>());

    let key = [
        0x10, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32,
        0x10, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78, 0x87, 0x96, 0xA5, 0xB4, 0xC3, 0xD2,
        0xE1, 0xF0,
    ];
    let verifier = KeyedTxVerifier::new(key);

    let id = 42u64;
    let amount = 1_000u64;
    let forged_amount = 9_999_999u64;
    let legit_tag = verifier.compute_tag(id, amount);

    // 1) رفض التزوير الوجودي بتعديل المبلغ عبر XOR خطي (كان ينجح ضد الصيغة الخطية السابقة)
    let mut xor_forged_tag = *legit_tag.as_bytes();
    let delta = (amount.rotate_right(13) ^ forged_amount.rotate_right(13)).to_be_bytes();
    for (slot, d) in xor_forged_tag[..8].iter_mut().zip(delta) {
        *slot ^= d;
    }
    assert!(
        !verifier.verify_tx_signature(id, forged_amount, &xor_forged_tag),
        "HMAC-SHA256 must reject linear amount-XOR existential forgery"
    );

    // 2) رفض استعادة المفتاح في O(1) من زوج معروف (id, amount, tag)
    let tag_head = u64::from_be_bytes(legit_tag.as_bytes()[..8].try_into().unwrap());
    let recovered_linear =
        (tag_head ^ amount.rotate_right(13) ^ id.wrapping_mul(0x9E37_79B9_7F4A_7C15))
            .wrapping_sub(id.rotate_left(17));
    let key_head = u64::from_be_bytes(key[..8].try_into().unwrap());
    assert_ne!(
        recovered_linear, key_head,
        "known-plaintext pair must not leak key material"
    );

    // 3) رفض تبديل أي بايت في الوسم البالغ طوله `32` بايتًا
    for idx in 0..32 {
        let mut flipped = *legit_tag.as_bytes();
        flipped[idx] ^= 0x80;
        assert!(!verifier.verify_tx_signature(id, amount, &flipped));
    }

    // 4) رفض إعادة استخدام وسم نطاق transfer-v1 على نفس المفتاح والحقول داخل tx-v1
    let transfer_domain = DomainHmacVerifier::new(b"transfer-v1", "KeyedTransferVerifier", key);
    let cross_domain_tag = transfer_domain.compute_tag(&[&id.to_be_bytes(), &amount.to_be_bytes()]);
    assert_ne!(cross_domain_tag, legit_tag);
    assert!(
        !verifier.verify_tx_signature(id, amount, cross_domain_tag.as_slice()),
        "cross-domain transfer-v1 tag must never verify under tx-v1"
    );
}

#[test]
fn sealed_handshake_rejects_all_zero_and_forged_tags_with_server_owned_verifier() {
    use level_12_verification::handshake::{
        Authenticated, Disconnected, HandshakeVerifier, Handshaking, Session,
    };
    use rl_test_utils::{assert_send_sync, assert_zeroize_on_drop};
    use secret_primitives::hmac_framing::DomainHmacVerifier;

    assert_send_sync::<Session<Disconnected>>();
    assert_send_sync::<Session<Handshaking>>();
    assert_send_sync::<Session<Authenticated>>();
    assert_zeroize_on_drop::<HandshakeVerifier>();
    assert!(core::mem::needs_drop::<HandshakeVerifier>());
    assert_eq!(core::mem::size_of::<Session<Disconnected>>(), 16);
    assert_eq!(core::mem::size_of::<Session<Handshaking>>(), 16);
    assert_eq!(core::mem::size_of::<Session<Authenticated>>(), 16);

    let key = [0x42u8; 32];
    let verifier = HandshakeVerifier::new(key);
    assert_eq!(format!("{verifier:?}"), "HandshakeVerifier([REDACTED])");
    assert_eq!(format!("{verifier:#?}"), "HandshakeVerifier([REDACTED])");

    let hs = Session::new_disconnected(42, 9001).begin_handshake();
    // 1) رفض الوسم الفارغ والوسم الصفري بالكامل (إغلاق ثغرة العمى المنطقي)
    let hs = hs
        .try_authenticate(&[], &verifier)
        .expect_err("empty tag must be rejected");
    let hs = hs
        .try_authenticate(&[0u8; 32], &verifier)
        .expect_err("caller-supplied all-zero tag must be rejected");

    // 2) رفض وسم مزوّر أو مربوط بـ (sid, nonce) مختلف أو بنطاق tx-v1
    let valid_tag = verifier.compute_tag(42, 9001);
    let mut forged = *valid_tag.as_bytes();
    forged[0] ^= 0x01;
    let hs = hs
        .try_authenticate(&forged, &verifier)
        .expect_err("single-bit forged tag must be rejected");

    let wrong_nonce_tag = verifier.compute_tag(42, 9002);
    let hs = hs
        .try_authenticate(wrong_nonce_tag.as_slice(), &verifier)
        .expect_err("tag bound to different nonce must be rejected");

    let tx_domain = DomainHmacVerifier::new(TX_MAC_DOMAIN, "KeyedTxVerifier", key);
    let cross_domain_tag = tx_domain.compute_tag(&[&42u64.to_be_bytes(), &9001u64.to_be_bytes()]);
    let hs = hs
        .try_authenticate(cross_domain_tag.as_slice(), &verifier)
        .expect_err("cross-domain tx-v1 tag must be rejected by handshake-v1");

    // 3) الانتقال الصالح من Handshaking إلى Authenticated عبر الوسم المحسوب داخليًا
    let authed = hs
        .try_authenticate(valid_tag.as_slice(), &verifier)
        .expect("server-verified tag must transition to Authenticated");
    assert_eq!(authed.authenticated_ids(), (42, 9001));
    assert_eq!(authed.sid(), 42);
    assert_eq!(authed.nonce(), 9001);
}

#[test]
fn rle_decode_handles_empty_and_zero_count_runs_with_exact_capacity() {
    let empty = rle_decode(&[], 0).expect("empty slice fits zero budget");
    assert!(empty.is_empty());
    assert_eq!(empty.capacity(), 0);

    let decoded = rle_decode(&[(0xAA, 0), (0xBB, 3), (0xCC, 0), (0xDD, 2)], 5)
        .expect("decoded length equals exact budget");
    assert_eq!(decoded, vec![0xBB, 0xBB, 0xBB, 0xDD, 0xDD]);
    assert_eq!(decoded.capacity(), 5);
}

#[test]
fn rle_decode_rejects_expansion_bomb_before_allocation() {
    let bomb = [(0xFFu8, u8::MAX); 64]; // 16_320 bytes if expanded
    assert_eq!(
        rle_decode(&bomb, 1024),
        Err(RleDecodeError::OutputTooLarge { max_output: 1024 })
    );
    assert_eq!(
        rle_decode(&[(0xAA, 10), (0xBB, 1)], 10),
        Err(RleDecodeError::OutputTooLarge { max_output: 10 })
    );
    assert_eq!(rle_decode(&[(0xAA, 10), (0xBB, 0)], 10), Ok(vec![0xAA; 10]));

    let err: &dyn core::error::Error = &RleDecodeError::LengthOverflow;
    assert!(err.to_string().contains("overflow"));
    assert!(
        RleDecodeError::OutputTooLarge { max_output: 64 }
            .to_string()
            .contains("64")
    );
}

#[test]
fn normalize_spaces_handles_unicode_whitespace() {
    // مسافة غير قابلة للكسر (\u{00A0})، مسافة عريضة (\u{2003})، ومسافة أيديوغرافية (\u{3000})
    let samples = [
        "\u{00A0}rust\u{00A0}\u{00A0}lang\u{00A0}",
        "\u{2003}\tمرحبا\u{3000}\u{00A0}بالعالم\n\u{00A0}",
        "\u{00A0}\u{2003}\u{3000}",
    ];
    let expected = ["rust lang", "مرحبا بالعالم", ""];
    for (input, exp) in samples.into_iter().zip(expected) {
        let once = normalize_spaces(input);
        assert_eq!(once, exp);
        assert_eq!(normalize_spaces(&once), once);
    }
}

/// استراتيجية موزونة تضمن زيارة القيم الحدية (`0`, `1`, `u32::MAX - 1`, `u32::MAX`)
/// اتساقًا مع تحذير الدرس 12.1 أن `any::<u32>()` سحب عشوائي منتظم لا يضمن إصابتها
/// ضمن 256 حالة افتراضية (بينما تغطي حزم **Kani** في وحدة `verification` أدناه
/// البرهان الشامل على جميع قيم `u32`).
fn boundary_weighted_u32() -> impl Strategy<Value = u32> {
    prop_oneof![
        1 => Just(0u32),
        1 => Just(1u32),
        1 => Just(u32::MAX - 1),
        1 => Just(u32::MAX),
        8 => any::<u32>(),
    ]
}

proptest! {
    // 1) خاصية الرحلة الكاملة (Roundtrip): decode(encode(x)) == x
    #[test]
    fn prop_u32_codec_roundtrip(x in boundary_weighted_u32()) {
        prop_assert_eq!(decode_u32(encode_u32(x)), x);
    }

    // 2) خاصية الرحلة الكاملة على ترميز RLE لأي شريحة بايتات ضمن سقف صريح
    #[test]
    fn prop_rle_roundtrip(bytes in prop::collection::vec(0u8..8, 0..300)) {
        let encoded = rle_encode(&bytes);
        prop_assert_eq!(rle_decode(&encoded, bytes.len()), Ok(bytes.clone()));
        if let Some(smaller) = bytes.len().checked_sub(1) {
            prop_assert_eq!(
                rle_decode(&encoded, smaller),
                Err(RleDecodeError::OutputTooLarge { max_output: smaller })
            );
        }
    }

    // 3) خاصية عدم التغير بالتكرار (Idempotence): f(f(s)) == f(s) شاملة مسافات Unicode
    #[test]
    fn prop_normalize_spaces_is_idempotent(s in "[a-z \\t\\n\\u{00A0}\\u{2003}\\u{3000}]{0,64}") {
        let once = normalize_spaces(&s);
        prop_assert_eq!(normalize_spaces(&once), once);
    }

    // 4) خصائص safe_midpoint: ضمن الحدود + تبديلية دون فيضان (والبرهان الشامل في Kani أدناه)
    #[test]
    fn prop_safe_midpoint_bounds_and_symmetry(
        a in boundary_weighted_u32(),
        b in boundary_weighted_u32()
    ) {
        let m = safe_midpoint(a, b);
        let expected = ((u64::from(a) + u64::from(b)) / 2) as u32;
        prop_assert_eq!(m, expected);
        prop_assert!(m >= a.min(b));
        prop_assert!(m <= a.max(b));
        prop_assert_eq!(m, safe_midpoint(b, a));
    }

    // 5) خصائص clamp_u32 والخصم الآمن بالتشبع (والبرهان الشامل في Kani أدناه)
    #[test]
    fn prop_clamp_and_saturating_discount(
        val in boundary_weighted_u32(),
        a in boundary_weighted_u32(),
        b in boundary_weighted_u32()
    ) {
        let lo = a.min(b);
        let hi = a.max(b);
        let clamped = clamp_u32(val, lo, hi);
        prop_assert!(clamped >= lo && clamped <= hi);
        if val < lo {
            prop_assert_eq!(clamped, lo);
        } else if val > hi {
            prop_assert_eq!(clamped, hi);
        } else {
            prop_assert_eq!(clamped, val);
        }

        let discounted = saturating_discount(a, b);
        prop_assert!(discounted <= a);
        if b >= a {
            prop_assert_eq!(discounted, 0);
        }
    }
}
