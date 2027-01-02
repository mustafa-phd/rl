#![cfg(test)]

use level_11_security::abi::{
    ManglingScheme, VtableHeader, classify_rust_symbol, parse_vtable_header, recover_re_vault_key,
    rotl32,
};

#[test]
fn rotl32_rotates_bits_and_wraps_shift_amount() {
    assert_eq!(rotl32(0x8000_0001, 1), 0x0000_0003);
    assert_eq!(rotl32(0x8000_0001, 33), 0x0000_0003);
    assert_eq!(rotl32(0x1234_5678, 8), 0x3456_7812);
    assert_eq!(rotl32(0xDEAD_BEEF, 0), 0xDEAD_BEEF);
    assert_eq!(rotl32(0xDEAD_BEEF, 32), 0xDEAD_BEEF);
}

#[test]
fn classify_rust_symbol_distinguishes_legacy_v0_and_unknown() {
    assert_eq!(
        classify_rust_symbol("_ZN4core3fmt5write17h1234567890abcdefE"),
        ManglingScheme::Legacy
    );
    assert_eq!(classify_rust_symbol("_ZN"), ManglingScheme::Legacy);
    assert_eq!(
        classify_rust_symbol("_RNvCs1234_7mycrate8fast_xor"),
        ManglingScheme::V0
    );
    assert_eq!(
        classify_rust_symbol("_RINvCs1234_7mycrate7genericmE"),
        ManglingScheme::V0
    );
    assert_eq!(
        classify_rust_symbol("_RNCNvCs1234_7mycrate4main0"),
        ManglingScheme::V0
    );
    assert_eq!(
        classify_rust_symbol("_RICs1234_7mycrate3fooE"),
        ManglingScheme::V0
    );
    assert_eq!(
        classify_rust_symbol("_RCs1234_7mycrate"),
        ManglingScheme::V0
    );
    assert_eq!(classify_rust_symbol("_RC7mycrate"), ManglingScheme::V0);
    assert_eq!(
        classify_rust_symbol("_RMCs1234_7mycrate3Foo"),
        ManglingScheme::V0
    );
    assert_eq!(
        classify_rust_symbol("_RYOhCs1234_7mycrate5Trait"),
        ManglingScheme::V0
    );

    // رموز C تبدأ بـ `_R` أو بادئات ناقصة لا يجوز تصنيفها خطأً كـ `V0`
    assert_eq!(classify_rust_symbol("_READ"), ManglingScheme::Unknown);
    assert_eq!(classify_rust_symbol("_RESET"), ManglingScheme::Unknown);
    assert_eq!(
        classify_rust_symbol("_RUNTIME_INIT"),
        ManglingScheme::Unknown
    );
    assert_eq!(classify_rust_symbol("_RINIT"), ManglingScheme::Unknown);
    assert_eq!(classify_rust_symbol("_RC_INIT"), ManglingScheme::Unknown);
    assert_eq!(classify_rust_symbol("_R"), ManglingScheme::Unknown);
    assert_eq!(classify_rust_symbol("_RN"), ManglingScheme::Unknown);
    assert_eq!(classify_rust_symbol("fast_xor"), ManglingScheme::Unknown);
    assert_eq!(classify_rust_symbol("_Z3fooi"), ManglingScheme::Unknown);
    assert_eq!(classify_rust_symbol("_"), ManglingScheme::Unknown);
    assert_eq!(classify_rust_symbol(""), ManglingScheme::Unknown);
}

#[test]
fn parse_vtable_header_decodes_le_fields_and_validates_alignment() {
    let mut raw = [0u8; 24];
    raw[0..8].copy_from_slice(&0x0000_5555_5555_1234u64.to_le_bytes());
    raw[8..16].copy_from_slice(&8u64.to_le_bytes());
    raw[16..24].copy_from_slice(&8u64.to_le_bytes());
    assert_eq!(
        parse_vtable_header(&raw),
        Some(VtableHeader {
            drop_ptr: 0x0000_5555_5555_1234,
            size: 8,
            align: 8,
        })
    );

    // نوع صفري الحجم (ZST): size = 0 ومحاذاة صالحة = 1
    let mut zst = [0u8; 24];
    zst[16..24].copy_from_slice(&1u64.to_le_bytes());
    assert_eq!(
        parse_vtable_header(&zst),
        Some(VtableHeader {
            drop_ptr: 0,
            size: 0,
            align: 1,
        })
    );

    // شرائح أقصر أو أطول من 24 بايت تُرفض بلا panic!
    assert_eq!(parse_vtable_header(&[]), None);
    assert_eq!(parse_vtable_header(&raw[..23]), None);
    let mut too_long = [0u8; 25];
    too_long[..24].copy_from_slice(&raw);
    assert_eq!(parse_vtable_header(&too_long), None);

    // محاذاة صفرية أو ليست قوة للعدد 2 تُرفض
    let mut zero_align = raw;
    zero_align[16..24].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(parse_vtable_header(&zero_align), None);

    let mut bad_align = raw;
    bad_align[16..24].copy_from_slice(&6u64.to_le_bytes());
    assert_eq!(parse_vtable_header(&bad_align), None);
}

#[test]
fn stripped_binary_re_vault_target_unlocks_with_recovered_key() {
    use std::path::Path;
    use std::process::Command;

    let encoded = [0x5D, 0x60, 0x87, 0xAB, 0x73, 0x4D, 0x26, 0xAF];
    let recovered = recover_re_vault_key(&encoded);
    let key_str = std::str::from_utf8(&recovered).expect("recovered key must be ASCII");
    assert_eq!(key_str, "R5-Vault");

    // نبني الثنائي في مجلد مؤقت مع تجريد الرموز (-C strip=symbols) للتحقق الفعلي
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src_path = manifest_dir.join("examples/re_vault_target.rs");
    let temp_dir = tempfile::tempdir().expect("tempdir for stripped binary");
    let bin_path = temp_dir.path().join("re_vault_target_stripped");

    let rustc_status = Command::new("rustc")
        .args(["--edition", "2024", "-O", "-C", "strip=symbols", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("run rustc to build stripped binary");
    assert!(
        rustc_status.success(),
        "rustc build of stripped target failed"
    );

    // التحقق من عدم وجود المفتاح الخام كنص صريح داخل بايتات الثنائي المجرَّد
    let bin_bytes = std::fs::read(&bin_path).expect("read stripped binary");
    assert!(
        !bin_bytes.windows(recovered.len()).any(|w| w == recovered),
        "plaintext unlock key must not appear verbatim in stripped binary"
    );

    // المفتاح الخاطئ يفشل بـ LOCKED ورمز خروج 1
    let bad_out = Command::new(&bin_path)
        .arg("WRONGKEY")
        .output()
        .expect("run stripped binary with wrong key");
    assert!(!bad_out.status.success());
    assert_eq!(String::from_utf8_lossy(&bad_out.stdout).trim(), "LOCKED");

    // المفتاح المستخرج عبر الهندسة العكسية ينجح بـ UNLOCKED ورمز خروج 0
    let ok_out = Command::new(&bin_path)
        .arg(key_str)
        .output()
        .expect("run stripped binary with recovered key");
    assert!(ok_out.status.success());
    assert_eq!(String::from_utf8_lossy(&ok_out.stdout).trim(), "UNLOCKED");
}
