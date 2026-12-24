//! معامِلات وحسابات حقل ومنحنى `NIST P-256` (`secp256r1` — FIPS 186-4) بتمثيل 4 أطراف `u64`
//! (Little-Endian) خالية من التفرّعات (`Branchless Constant-Time`):
//! - ضرب 64-bit موسَّع عبر `u128` (16 عملية ضرب).
//! - اختزال Solinas السريع للعدد الأولي `p = 2^256 - 2^224 + 2^192 + 2^96 - 1` (FIPS 186-4 §D.2.3).
//! - اختزال واختيار معياري ثابت الزمن عبر `subtle::ConditionallySelectable`.
//! - سلسلة جمع ثابتة (`Fixed Addition Chain`) للأس `(p + 1) / 4` بـ 253 تربيعًا و7 عمليات ضرب فقط.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// العدد الأولي لحقل `NIST P-256`: `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`.
const P: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
];

/// معامل المنحنى `b` في المعادلة `y^2 ≡ x^3 - 3x + b (mod p)`.
const B: [u64; 4] = [
    0x3BCE_3C3E_27D2_604B,
    0x651D_06B0_CC53_B0F6,
    0xB3EB_BD55_7698_86BC,
    0x5AC6_35D8_AA3A_93E7,
];

#[inline(always)]
const fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let ret = (a as u128) + (b as u128) + (carry as u128);
    (ret as u64, (ret >> 64) as u64)
}

#[inline(always)]
const fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let ret = (a as u128).wrapping_sub((b as u128) + (borrow as u128));
    (ret as u64, (ret >> 127) as u64)
}

#[inline(always)]
const fn mac(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
    let ret = (a as u128) + (b as u128) * (c as u128) + (carry as u128);
    (ret as u64, (ret >> 64) as u64)
}

#[inline(always)]
fn ct_select(a: &[u64; 4], b: &[u64; 4], choice: Choice) -> [u64; 4] {
    [
        u64::conditional_select(&a[0], &b[0], choice),
        u64::conditional_select(&a[1], &b[1], choice),
        u64::conditional_select(&a[2], &b[2], choice),
        u64::conditional_select(&a[3], &b[3], choice),
    ]
}

#[inline(always)]
fn sub_raw_borrow(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let (d0, borrow) = sbb(a[0], b[0], 0);
    let (d1, borrow) = sbb(a[1], b[1], borrow);
    let (d2, borrow) = sbb(a[2], b[2], borrow);
    let (d3, borrow) = sbb(a[3], b[3], borrow);
    ([d0, d1, d2, d3], borrow)
}

/// يطرح `P` بزمن ثابت إذا كان `(carry, a) >= P`؛ يفترض `(carry, a) < 2*P`.
#[inline(always)]
fn sub_p_if_ge(a: &[u64; 4], carry: u64) -> [u64; 4] {
    let (diff, borrow) = sub_raw_borrow(a, &P);
    let (_, underflow) = sbb(carry, borrow, 0);
    ct_select(&diff, a, Choice::from(underflow as u8))
}

/// يحوّل 32 بايت Big-Endian إلى 4 أطراف `u64` مع [`Choice`] يساوي `1` إذا وفقط إذا كان `x < p`.
fn from_be_bytes(bytes: &[u8; 32]) -> ([u64; 4], Choice) {
    let limbs = [
        u64::from_be_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
        u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
    ];
    let (_, borrow) = sub_raw_borrow(&limbs, &P);
    (limbs, Choice::from(borrow as u8))
}

#[inline(always)]
fn add_mod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (s0, carry) = adc(a[0], b[0], 0);
    let (s1, carry) = adc(a[1], b[1], carry);
    let (s2, carry) = adc(a[2], b[2], carry);
    let (s3, carry) = adc(a[3], b[3], carry);
    sub_p_if_ge(&[s0, s1, s2, s3], carry)
}

#[inline(always)]
fn sub_mod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (diff, borrow) = sub_raw_borrow(a, b);
    let (p0, carry) = adc(diff[0], P[0], 0);
    let (p1, carry) = adc(diff[1], P[1], carry);
    let (p2, carry) = adc(diff[2], P[2], carry);
    let (p3, _) = adc(diff[3], P[3], carry);
    ct_select(&diff, &[p0, p1, p2, p3], Choice::from(borrow as u8))
}

/// ضرب 256×256-bit موسَّع بـ 16 عملية ضرب `u64 -> u128` بلا أي تفرّع.
fn mul_wide(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
    let (r0, carry) = mac(0, a[0], b[0], 0);
    let (r1, carry) = mac(0, a[0], b[1], carry);
    let (r2, carry) = mac(0, a[0], b[2], carry);
    let (r3, r4) = mac(0, a[0], b[3], carry);

    let (r1, carry) = mac(r1, a[1], b[0], 0);
    let (r2, carry) = mac(r2, a[1], b[1], carry);
    let (r3, carry) = mac(r3, a[1], b[2], carry);
    let (r4, r5) = mac(r4, a[1], b[3], carry);

    let (r2, carry) = mac(r2, a[2], b[0], 0);
    let (r3, carry) = mac(r3, a[2], b[1], carry);
    let (r4, carry) = mac(r4, a[2], b[2], carry);
    let (r5, r6) = mac(r5, a[2], b[3], carry);

    let (r3, carry) = mac(r3, a[3], b[0], 0);
    let (r4, carry) = mac(r4, a[3], b[1], carry);
    let (r5, carry) = mac(r5, a[3], b[2], carry);
    let (r6, r7) = mac(r6, a[3], b[3], carry);

    [r0, r1, r2, r3, r4, r5, r6, r7]
}

#[inline(always)]
const fn pack(lo: u32, hi: u32) -> u64 {
    (lo as u64) | ((hi as u64) << 32)
}

/// اختزال Solinas السريع وفق FIPS 186-4 §D.2.3 لناتج ضرب 512-bit معياريًا modulo `p`.
fn solinas_reduce(t: &[u64; 8]) -> [u64; 4] {
    let c0 = t[0] as u32;
    let c1 = (t[0] >> 32) as u32;
    let c2 = t[1] as u32;
    let c3 = (t[1] >> 32) as u32;
    let c4 = t[2] as u32;
    let c5 = (t[2] >> 32) as u32;
    let c6 = t[3] as u32;
    let c7 = (t[3] >> 32) as u32;
    let c8 = t[4] as u32;
    let c9 = (t[4] >> 32) as u32;
    let c10 = t[5] as u32;
    let c11 = (t[5] >> 32) as u32;
    let c12 = t[6] as u32;
    let c13 = (t[6] >> 32) as u32;
    let c14 = t[7] as u32;
    let c15 = (t[7] >> 32) as u32;

    // كل حد أصغر من 2^256 < 2*p، لذا يكفي sub_p_if_ge(&term, 0) واحد لاختزاله إلى [0, p).
    let s1 = sub_p_if_ge(&[pack(c0, c1), pack(c2, c3), pack(c4, c5), pack(c6, c7)], 0);
    let s2 = sub_p_if_ge(&[0, pack(0, c11), pack(c12, c13), pack(c14, c15)], 0);
    let s3 = sub_p_if_ge(&[0, pack(0, c12), pack(c13, c14), pack(c15, 0)], 0);
    let s4 = sub_p_if_ge(&[pack(c8, c9), pack(c10, 0), 0, pack(c14, c15)], 0);
    let s5 = sub_p_if_ge(
        &[pack(c9, c10), pack(c11, c13), pack(c14, c15), pack(c13, c8)],
        0,
    );
    let d1 = sub_p_if_ge(&[pack(c11, c12), pack(c13, 0), 0, pack(c8, c10)], 0);
    let d2 = sub_p_if_ge(&[pack(c12, c13), pack(c14, c15), 0, pack(c9, c11)], 0);
    let d3 = sub_p_if_ge(
        &[pack(c13, c14), pack(c15, c8), pack(c9, c10), pack(0, c12)],
        0,
    );
    let d4 = sub_p_if_ge(
        &[pack(c14, c15), pack(0, c9), pack(c10, c11), pack(0, c13)],
        0,
    );

    let mut acc = s1;
    acc = add_mod(&acc, &s2);
    acc = add_mod(&acc, &s2);
    acc = add_mod(&acc, &s3);
    acc = add_mod(&acc, &s3);
    acc = add_mod(&acc, &s4);
    acc = add_mod(&acc, &s5);
    acc = sub_mod(&acc, &d1);
    acc = sub_mod(&acc, &d2);
    acc = sub_mod(&acc, &d3);
    acc = sub_mod(&acc, &d4);
    acc
}

pub(super) fn mul_mod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    solinas_reduce(&mul_wide(a, b))
}

#[inline(always)]
fn sq_mod(a: &[u64; 4]) -> [u64; 4] {
    mul_mod(a, a)
}

#[inline(always)]
fn sq_n(mut a: [u64; 4], n: usize) -> [u64; 4] {
    for _ in 0..n {
        a = sq_mod(&a);
    }
    a
}

/// سلسلة جمع ثابتة (`Fixed Addition Chain`) تحسب `x^((p + 1) / 4) mod p` بـ 253 تربيعًا و7 ضربات فقط:
/// `(p + 1) / 4 = ((2^32 - 1) * 2^222) + 2^190 + 2^94`.
pub(super) fn pow_sqrt_exp(x: &[u64; 4]) -> [u64; 4] {
    let t2 = mul_mod(&sq_mod(x), x); // x^(2^2 - 1)
    let t4 = mul_mod(&sq_n(t2, 2), &t2); // x^(2^4 - 1)
    let t8 = mul_mod(&sq_n(t4, 4), &t4); // x^(2^8 - 1)
    let t16 = mul_mod(&sq_n(t8, 8), &t8); // x^(2^16 - 1)
    let t32 = mul_mod(&sq_n(t16, 16), &t16); // x^(2^32 - 1)

    let r = mul_mod(&sq_n(t32, 32), x); // x^((2^32 - 1) * 2^32 + 1)
    let r = mul_mod(&sq_n(r, 96), x); // x^((2^32 - 1) * 2^128 + 2^96 + 1)
    sq_n(r, 94) // x^((2^32 - 1) * 2^222 + 2^190 + 2^94)
}

fn curve_rhs(x: &[u64; 4]) -> [u64; 4] {
    let x2 = sq_mod(x);
    let x3 = mul_mod(&x2, x);
    let two_x = add_mod(x, x);
    let three_x = add_mod(&two_x, x);
    let x3_minus_3x = sub_mod(&x3, &three_x);
    add_mod(&x3_minus_3x, &B)
}

pub(super) fn is_valid_uncompressed(x_bytes: &[u8; 32], y_bytes: &[u8; 32]) -> bool {
    let (x, x_ok) = from_be_bytes(x_bytes);
    let (y, y_ok) = from_be_bytes(y_bytes);
    let lhs = sq_mod(&y);
    let rhs = curve_rhs(&x);
    bool::from(x_ok & y_ok & lhs.ct_eq(&rhs))
}

pub(super) fn is_valid_compressed(x_bytes: &[u8; 32]) -> bool {
    let (x, x_ok) = from_be_bytes(x_bytes);
    let rhs = curve_rhs(&x);
    let y = pow_sqrt_exp(&rhs);
    let y2 = sq_mod(&y);
    bool::from(x_ok & y2.ct_eq(&rhs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solinas_reduction_and_addition_chain_match_field_identities() {
        // التحقق من Solinas reduction وسلسلة الجمع الثابتة عند (p - 1)^2 ≡ 1 (mod p)
        let p_minus_1: [u64; 4] = [
            0xFFFF_FFFF_FFFF_FFFE,
            0x0000_0000_FFFF_FFFF,
            0x0000_0000_0000_0000,
            0xFFFF_FFFF_0000_0001,
        ];
        assert_eq!(mul_mod(&p_minus_1, &p_minus_1), [1, 0, 0, 0]);
        assert_eq!(pow_sqrt_exp(&[1, 0, 0, 0]), [1, 0, 0, 0]);
    }
}
