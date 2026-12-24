use super::*;
use crate::aead::constant_time_eq;

#[test]
fn prk_implements_zeroize_on_drop_and_matches_rfc5869_test_case_1() {
    use rl_test_utils::assert_zeroize_on_drop;

    assert_zeroize_on_drop::<Prk>();

    // RFC 5869 Appendix A.1 (Test Case 1): first 32 bytes of OKM (T(1)).
    let ikm = [0x0bu8; 22];
    let salt = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    let expected_okm: [u8; 32] = [
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f,
        0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4,
        0xc5, 0xbf,
    ];

    let prk = Prk::extract(&salt, &[&ikm[..10], &ikm[10..]]).unwrap();
    let mut okm = Zeroizing::new([0u8; 32]);
    prk.expand_into(&[&info[..4], &info[4..]], &mut okm)
        .unwrap();
    assert!(constant_time_eq(okm.as_slice(), &expected_okm));

    let mut trunc = Zeroizing::new([0u8; 12]);
    prk.expand_truncated_into(&[&info[..]], &mut trunc).unwrap();
    assert!(constant_time_eq(trunc.as_slice(), &expected_okm[..12]));
}
