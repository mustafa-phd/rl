//! حزم البرهان الصوري المحدود (`#[cfg(kani)]`) لوحدتَي [`crate::math_rle`] و[`crate::tx`].

use secret_primitives::{CtDigest32, hmac_framing::DomainHmacVerifier};

use crate::{
    KeyedTxVerifier, VerifiedTx, clamp_u32, decode_u32, encode_u32, safe_midpoint,
    saturating_discount,
};

/// برهان صوري على كل أزواج `(u32, u32)`: لا فيضان، وتطابق دقيق مع مرجع `u64` وتبديلية.
#[kani::proof]
fn prove_safe_midpoint_all_u32() {
    let lhs: u32 = kani::any();
    let rhs: u32 = kani::any();
    let mid = safe_midpoint(lhs, rhs);
    let expected = ((u64::from(lhs) + u64::from(rhs)) / 2) as u32;
    assert_eq!(mid, expected);
    assert!(mid >= lhs.min(rhs));
    assert!(mid <= lhs.max(rhs));
    assert_eq!(mid, safe_midpoint(rhs, lhs));
}

/// برهان صوري على `clamp_u32` مع تقييد الشرط المسبق عبر `kani::assume`.
#[kani::proof]
fn prove_clamp_u32() {
    let val: u32 = kani::any();
    let lo: u32 = kani::any();
    let hi: u32 = kani::any();
    kani::assume(lo <= hi);

    let clamped = clamp_u32(val, lo, hi);
    assert!(clamped >= lo && clamped <= hi);
    if val < lo {
        assert_eq!(clamped, lo);
    } else if val > hi {
        assert_eq!(clamped, hi);
    } else {
        assert_eq!(clamped, val);
    }
}

/// برهان صوري على خاصية الرحلة الكاملة لكل قيم `u32`.
#[kani::proof]
fn prove_u32_codec_roundtrip() {
    let value: u32 = kani::any();
    assert_eq!(decode_u32(encode_u32(value)), value);
}

/// برهان صوري مع حلقة محدودة (`#[kani::unwind(9)]`) على جمع شريحة 8 بايتات.
#[kani::proof]
#[kani::unwind(9)]
fn prove_bounded_sum() {
    let arr: [u8; 8] = kani::any();
    let count: usize = kani::any();
    kani::assume(count <= arr.len());

    let mut sum: u16 = 0;
    for &byte in arr.iter().take(count) {
        sum += u16::from(byte);
    }
    assert!(sum <= (count as u16) * 255);
}

/// برهان عقد دالة `clamp_u32` عبر `#[kani::proof_for_contract]`.
#[kani::proof_for_contract(clamp_u32)]
fn verify_clamp_u32_contract() {
    let val: u32 = kani::any();
    let lo: u32 = kani::any();
    let hi: u32 = kani::any();
    let _ = clamp_u32(val, lo, hi);
}

/// برهان مستدعٍ يستخدم العقد المثبَت لـ `clamp_u32` عبر `#[kani::stub_verified]`.
#[kani::proof]
#[kani::stub_verified(clamp_u32)]
fn prove_caller_with_clamp_u32_contract() {
    let raw: u32 = kani::any();
    let bounded = clamp_u32(raw, 10, 100);
    assert!(bounded >= 10 && bounded <= 100);
    if raw < 10 {
        assert_eq!(bounded, 10);
    } else if raw > 100 {
        assert_eq!(bounded, 100);
    } else {
        assert_eq!(bounded, raw);
    }
}

/// برهان صوري على `saturating_discount` مع فحوص القابلية للوصول (`kani::cover!`).
#[kani::proof]
fn prove_saturating_discount_with_reachability() {
    let price: u32 = kani::any();
    let discount: u32 = kani::any();
    let out = saturating_discount(price, discount);

    assert!(out <= price);
    if discount >= price {
        assert_eq!(out, 0);
        kani::cover!(discount > price, "discount exceeding price saturates to 0");
    } else {
        assert_eq!(out, price - discount);
        kani::cover!(out > 0, "partial discount leaves positive remainder");
    }
}

/// بديل تجريدي لحساب وسم `HMAC-SHA256` داخل براهين Kani فقط لتفادي انفجار معادلات SHA-256
/// أثناء التحقق من ثوابت آلة الحالة `VerifiedTx<State>`.
fn kani_stub_compute_tag(_this: &DomainHmacVerifier, fields: &[&[u8]]) -> CtDigest32 {
    let mut out = [0u8; 32];
    if let Some(first) = fields.first()
        && first.len() >= 8
    {
        out[..8].copy_from_slice(&first[..8]);
    }
    if let Some(second) = fields.get(1)
        && second.len() >= 8
    {
        out[8..16].copy_from_slice(&second[..8]);
    }
    CtDigest32::new(out)
}

/// برهان صوري لثوابت آلة الحالة المختومة `VerifiedTx<State>` لكل القيم الرمزية.
#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(DomainHmacVerifier::compute_tag, kani_stub_compute_tag)]
fn prove_verified_tx_typestate_invariants() {
    let id: u64 = kani::any();
    let amount: u64 = kani::any();
    let key: [u8; 32] = kani::any();
    let signature: [u8; 32] = kani::any();

    let verifier = KeyedTxVerifier::new(key);
    let expected = verifier.compute_tag(id, amount);
    let draft = VerifiedTx::new_draft(id, amount);
    match draft.sign(&signature, &verifier) {
        Ok(signed) => {
            assert_eq!(signature, *expected.as_bytes());
            let committed = signed.commit();
            assert_eq!(committed.receipt(), (id, amount));
        }
        Err(returned_draft) => {
            assert_ne!(signature, *expected.as_bytes());
            assert_eq!(returned_draft.id(), id);
            assert_eq!(returned_draft.amount(), amount);
        }
    }
}
