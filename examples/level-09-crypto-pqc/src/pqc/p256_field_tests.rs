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
