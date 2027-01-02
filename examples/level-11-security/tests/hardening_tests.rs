#![cfg(test)]

use level_11_security::hardening::{
    SecretBuffer, SecretMaterial, array_index_mask_nospec, ct_lookup, spectre_safe_get,
    verify_pinned_fingerprint,
};
use rl_test_utils::assert_zeroize_on_drop;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

#[test]
fn array_index_mask_nospec_handles_all_boundary_and_sign_bit_cases() {
    let sign_bit = (isize::MAX as usize) + 1;

    // 1) size == 0: القناع يساوي 0 دائمًا لكل فهرس ممكن
    for idx in [0, 1, isize::MAX as usize, sign_bit, usize::MAX] {
        assert_eq!(
            array_index_mask_nospec(idx, 0),
            0,
            "size=0 must always produce zero mask for idx={idx:#x}"
        );
    }

    // 2) أحجام مختلفة: 1، غير قوة للعدد 2 (5)، وقوة للعدد 2 (8)
    for size in [1usize, 5, 8] {
        // داخل الحدود: 0 و size - 1 -> القناع كله واحدات
        assert_eq!(array_index_mask_nospec(0, size), usize::MAX);
        assert_eq!(array_index_mask_nospec(size - 1, size), usize::MAX);

        // على الحدّ وخارجه: size، size + 1، isize::MAX، (isize::MAX + 1)، و usize::MAX -> 0
        assert_eq!(array_index_mask_nospec(size, size), 0);
        assert_eq!(array_index_mask_nospec(size + 1, size), 0);
        assert_eq!(array_index_mask_nospec(isize::MAX as usize, size), 0);
        assert_eq!(array_index_mask_nospec(sign_bit, size), 0);
        assert_eq!(array_index_mask_nospec(usize::MAX, size), 0);
    }
}

#[test]
fn ct_lookup_and_spectre_safe_get_enforce_constant_access_and_bounds() {
    let sbox = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
    assert_eq!(ct_lookup(&sbox, 0), 0x63);
    assert_eq!(ct_lookup(&sbox, 3), 0x7B);
    assert_eq!(ct_lookup(&sbox, 7), 0xC5);
    assert_eq!(ct_lookup(&sbox, 99), 0);

    let sign_bit = (isize::MAX as usize) + 1;

    // شريحة فارغة (size == 0)
    let empty: &[u8] = &[];
    assert_eq!(spectre_safe_get(empty, 0), None);
    assert_eq!(spectre_safe_get(empty, sign_bit), None);
    assert_eq!(spectre_safe_get(empty, usize::MAX), None);

    // مصفوفة بطول قوة للعدد 2 (8)
    assert_eq!(spectre_safe_get(&sbox, 0), Some(0x63));
    assert_eq!(spectre_safe_get(&sbox, 7), Some(0xC5));
    assert_eq!(spectre_safe_get(&sbox, 8), None);
    assert_eq!(spectre_safe_get(&sbox, sign_bit), None);
    assert_eq!(spectre_safe_get(&sbox, usize::MAX), None);

    // شريحة بطول ليس قوة للعدد 2 (5) — تثبت تفوّق array_index_mask_nospec على قناع `len - 1`
    let odd_buf = [0x10, 0x20, 0x30, 0x40, 0x50];
    assert_eq!(spectre_safe_get(&odd_buf, 0), Some(0x10));
    assert_eq!(spectre_safe_get(&odd_buf, 4), Some(0x50));
    assert_eq!(spectre_safe_get(&odd_buf, 5), None);
    assert_eq!(spectre_safe_get(&odd_buf, sign_bit), None);
    assert_eq!(spectre_safe_get(&odd_buf, usize::MAX), None);
}

#[test]
fn pinned_fingerprint_verification_is_exact() {
    let expected = [0xABu8; 32];
    let mut tampered = expected;
    tampered[31] ^= 0x01;

    assert!(verify_pinned_fingerprint(&expected, &expected));
    assert!(!verify_pinned_fingerprint(&expected, &tampered));
}

#[test]
fn secret_material_redacts_debug_and_zeroizes() {
    assert_zeroize_on_drop::<SecretBuffer>();
    assert_zeroize_on_drop::<SecretMaterial>();

    let mut secret = SecretMaterial::from_bytes(b"top-secret-session-key".to_vec());
    let same = SecretMaterial::from_bytes(b"top-secret-session-key".to_vec());
    let diff = SecretMaterial::from_bytes(b"other-session-key-0000".to_vec());

    assert!(bool::from(secret.ct_eq(&same)));
    assert!(!bool::from(secret.ct_eq(&diff)));
    assert!(!secret.is_empty());
    assert_eq!(secret.len(), 22);

    let rendered = format!("{secret:?}");
    assert_eq!(rendered, "SecretBuffer([REDACTED])");
    assert!(!rendered.contains("top-secret"));

    secret.zeroize();
    // `Vec::zeroize` wipes the buffer and spare capacity, then calls `Vec::clear()`,
    // leaving `as_bytes()` empty (so `iter().all(...)` would be vacuously true).
    assert!(secret.is_empty());
    assert_eq!(secret.len(), 0);

    let mut fixed = [0xAAu8, 0xBB, 0xCC, 0xDD];
    Zeroize::zeroize(&mut fixed);
    assert_eq!(fixed.len(), 4);
    assert_eq!(fixed, [0u8; 4]);
}
