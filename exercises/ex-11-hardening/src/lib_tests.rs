use super::*;

#[test]
fn rotl32_rotates_bits_and_wraps_shift_amount() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("lib.rs"))
        .expect("lib.rs must parse cleanly");
    ast.assert_non_exhaustive(
        "src/lib.rs",
        &["CgroupError", "PolicyViolation", "ProvenanceError"],
    )
    .expect("حارس #[non_exhaustive] على تعدادات أخطاء src/lib.rs");
    ast.assert_newtype_private("src/lib.rs", "TraceparentHeader")
        .expect("حارس تغليف Newtype على TraceparentHeader في src/lib.rs");

    assert_eq!(rotl32(0x8000_0001, 1), 0x0000_0003);
    assert_eq!(rotl32(0x8000_0001, 33), 0x0000_0003);
    assert_eq!(rotl32(0x0000_0001, 31), 0x8000_0000);
    assert_eq!(rotl32(0x8000_0000, 1), 0x0000_0001);
    assert_eq!(rotl32(0x1234_5678, 8), 0x3456_7812);
    assert_eq!(rotl32(0x1234_5678, 100), 0x2345_6781);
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

    // نوع صفري الحجم (ZST): size = 0 ومحاذاة صالحة = 1 (قوة للعدد 2)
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

    // شرائح أقصر أو أطول من 24 بايت تُرفض دون panic!
    assert_eq!(parse_vtable_header(&[]), None);
    assert_eq!(parse_vtable_header(&raw[..23]), None);
    let mut too_long = [0u8; 25];
    too_long[..24].copy_from_slice(&raw);
    assert_eq!(parse_vtable_header(&too_long), None);

    // محاذاة صفرية أو ليست قوة للعدد 2 تُرفض، بينما قوى العدد 2 الكبيرة تُقبل
    let mut big_align = raw;
    big_align[16..24].copy_from_slice(&(1u64 << 63).to_le_bytes());
    assert_eq!(
        parse_vtable_header(&big_align).map(|h| h.align),
        Some(1u64 << 63)
    );

    let mut zero_align = raw;
    zero_align[16..24].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(parse_vtable_header(&zero_align), None);

    for bad in [3u64, 6, 12, u64::MAX] {
        let mut bad_align = raw;
        bad_align[16..24].copy_from_slice(&bad.to_le_bytes());
        assert_eq!(parse_vtable_header(&bad_align), None);
    }
}

#[test]
fn verify_pinned_fingerprint_compares_bytes_and_lengths() {
    assert!(verify_pinned_fingerprint(b"", b""));
    assert!(!verify_pinned_fingerprint(b"", b"\0"));
    assert!(verify_pinned_fingerprint(
        b"pinned-ed25519-fp",
        b"pinned-ed25519-fp"
    ));
    assert!(!verify_pinned_fingerprint(
        b"pinned-ed25519-fp",
        b"Xinned-ed25519-fp"
    ));
    assert!(!verify_pinned_fingerprint(
        b"pinned-ed25519-fp",
        b"pinned-Xd25519-fp"
    ));
    assert!(!verify_pinned_fingerprint(
        b"pinned-ed25519-fp",
        b"pinned-ed25519-fX"
    ));
    assert!(!verify_pinned_fingerprint(b"short", b"longer"));
    assert!(!verify_pinned_fingerprint(b"abc", b"abcd"));
}

#[test]
fn array_index_mask_nospec_handles_empty_bounds_and_high_bit_indices() {
    let sign_bit = (isize::MAX as usize) + 1;

    for idx in [
        0,
        1,
        isize::MAX as usize,
        sign_bit,
        usize::MAX - 1,
        usize::MAX,
    ] {
        assert_eq!(array_index_mask_nospec(idx, 0), 0);
    }

    for size in [1usize, 2, 3, 5, 8, 17] {
        assert_eq!(array_index_mask_nospec(0, size), usize::MAX);
        assert_eq!(array_index_mask_nospec(size - 1, size), usize::MAX);
        assert_eq!(array_index_mask_nospec(size, size), 0);
        assert_eq!(array_index_mask_nospec(size + 1, size), 0);
        assert_eq!(array_index_mask_nospec(isize::MAX as usize, size), 0);
        assert_eq!(array_index_mask_nospec(sign_bit, size), 0);
        assert_eq!(array_index_mask_nospec(usize::MAX - 1, size), 0);
        assert_eq!(array_index_mask_nospec(usize::MAX, size), 0);
    }
}

#[test]
fn spectre_safe_get_masks_in_bounds_and_rejects_out_of_bounds() {
    use std::cell::Cell;

    let sign_bit = (isize::MAX as usize) + 1;

    let empty: &[u8] = &[];
    assert_eq!(spectre_safe_get(empty, 0), None);
    assert_eq!(spectre_safe_get(empty, usize::MAX), None);

    let sbox = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
    assert_eq!(spectre_safe_get(&sbox, 0), Some(0x63));
    assert_eq!(spectre_safe_get(&sbox, 3), Some(0x7B));
    assert_eq!(spectre_safe_get(&sbox, 7), Some(0xC5));
    assert_eq!(spectre_safe_get(&sbox, 8), None);
    assert_eq!(spectre_safe_get(&sbox, sign_bit), None);
    assert_eq!(spectre_safe_get(&sbox, usize::MAX), None);

    // مسبار قناع (`Probe Mask`): يُثبت أن القناع يُستدعى فعليًا بالوسيطين `(idx, buf.len())`
    // ويُطبَّق على الفهرس عبر `AND` البتّية، بحيث يفشل أي اختصار ساذج مثل `buf.get(idx).copied()`.
    let calls = Cell::new(0usize);
    let seen = Cell::new((usize::MAX, usize::MAX));
    let masked_zero = spectre_safe_get_with_mask(&sbox, 3, |idx, len| {
        calls.set(calls.get() + 1);
        seen.set((idx, len));
        0
    });
    assert_eq!(calls.get(), 1);
    assert_eq!(seen.get(), (3, sbox.len()));
    assert_eq!(masked_zero, Some(sbox[0]));

    let masked_one = spectre_safe_get_with_mask(&sbox, 3, |idx, len| {
        calls.set(calls.get() + 1);
        assert_eq!((idx, len), (3, sbox.len()));
        1
    });
    assert_eq!(calls.get(), 2);
    assert_eq!(masked_one, Some(sbox[1]));

    let masked_all = spectre_safe_get_with_mask(&sbox, 3, |idx, len| {
        calls.set(calls.get() + 1);
        assert_eq!((idx, len), (3, sbox.len()));
        usize::MAX
    });
    assert_eq!(calls.get(), 3);
    assert_eq!(masked_all, Some(sbox[3]));

    assert_eq!(
        spectre_safe_get_with_mask(empty, 0, |_, _| usize::MAX),
        None
    );
    assert_eq!(
        spectre_safe_get_with_mask(&sbox, sbox.len(), |_, _| usize::MAX),
        None
    );

    let odd = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    assert_eq!(spectre_safe_get(&odd, 0), Some(0xAA));
    assert_eq!(spectre_safe_get(&odd, 4), Some(0xEE));
    assert_eq!(spectre_safe_get(&odd, 5), None);
    assert_eq!(spectre_safe_get(&odd, sign_bit), None);
    assert_eq!(spectre_safe_get(&odd, usize::MAX), None);
}

#[test]
fn secret_buf_redacts_debug_and_zeroizes_on_drop() {
    let mut backing = [0xDE, 0xAD, 0xBE, 0xEF];
    {
        let secret = SecretBuf::new(&mut backing);
        assert_eq!(secret.as_bytes(), &[0xDE, 0xAD, 0xBE, 0xEF]);
        let dbg = format!("{secret:?}");
        let pretty = format!("{secret:#?}");
        assert_eq!(dbg, "SecretBuf([REDACTED])");
        assert_eq!(pretty, "SecretBuf([REDACTED])");
        assert!(!dbg.contains("222")); // 0xDE == 222 لا يجب أن يتسرّب
    }
    assert_eq!(backing, [0u8; 4]);

    let mut empty: [u8; 0] = [];
    {
        let secret = SecretBuf::new(&mut empty);
        assert_eq!(secret.as_bytes(), &[]);
        assert_eq!(format!("{secret:?}"), "SecretBuf([REDACTED])");
    }
}

#[test]
fn stripped_vault_key_matches_target_digest() {
    // التحقق يتم عبر بصمة HMAC-SHA256 فقط حتى لا يظهر المفتاح الخام كنص صريح داخل الاختبار.
    const EXPECTED_KEY_MAC: [u8; 32] = [
        0xB5, 0x1C, 0xB8, 0xE2, 0x6B, 0xF6, 0x40, 0x67, 0x84, 0x48, 0x69, 0x2F, 0xDF, 0x97, 0x0D,
        0x94, 0xA1, 0x51, 0xBE, 0x4B, 0xE1, 0x2E, 0xC9, 0xC1, 0x78, 0x5A, 0x42, 0x32, 0x72, 0x6B,
        0xDC, 0x12,
    ];
    let recovered = recover_stripped_vault_key();
    let mac = secret_primitives::hmac_framing::compute_hs256_mac_framed(
        b"ex-11-re-vault-verify",
        b"v1",
        &[&recovered],
    );
    assert_eq!(
        mac.as_bytes(),
        &EXPECTED_KEY_MAC,
        "المفتاح المستخرج لا يطابق هدف الثنائي المجرَّد re_vault_target"
    );
}
