use level_08_performance::utf8::*;

fn assert_matches_std_utf8(input: &[u8]) {
    let std_res = std::str::from_utf8(input);
    let expected = std_res.is_ok();
    assert_eq!(
        validate_utf8_portable(input),
        expected,
        "portable mismatch on {input:02X?}"
    );
    assert_eq!(
        validate_utf8_simd(input),
        expected,
        "simd mismatch on {input:02X?}"
    );
    match (validate_utf8_simd_checked(input), std_res) {
        (Ok(proven), Ok(s)) => {
            assert_eq!(proven.as_bytes(), input);
            assert_eq!(proven.as_str(), s);
            assert_eq!(proven.len(), input.len());
            assert_eq!(proven.is_empty(), input.is_empty());
            assert_eq!(ValidatedUtf8::from(s), proven);
        }
        (Err(err), Err(_)) => assert_eq!(err, Utf8Error),
        (got, exp) => {
            panic!("validate_utf8_simd_checked mismatch on {input:02X?}: {got:?} vs {exp:?}")
        }
    }
    #[cfg(target_arch = "aarch64")]
    if let Some(token) = crate::simd_ops::NeonToken::summon() {
        let neon = crate::simd_ops::call_with_token!(token, validate_utf8_neon, (input));
        assert_eq!(neon, expected, "neon mismatch on {input:02X?}");
    }
}

#[test]
fn valid_ascii_arabic_and_multibyte_utf8() {
    let cases: &[&[u8]] = &[
        b"",
        b"hello world",
        "مرحبا بكم في هندسة الأنظمة والأمن بلغة Rust 2026!".as_bytes(),
        "🚀🔒⚡ 日本語 العربية Ελληνικά".as_bytes(),
        // حدود نقاط الترميز الصالحة: U+007F, U+0080, U+07FF, U+0800, U+D7FF, U+E000, U+FFFF, U+10000, U+10FFFF
        "\u{007F}\u{0080}\u{07FF}\u{0800}\u{D7FF}\u{E000}\u{FFFF}\u{10000}\u{10FFFF}".as_bytes(),
    ];
    for &c in cases {
        assert!(std::str::from_utf8(c).is_ok());
        assert_matches_std_utf8(c);
    }

    // حمولة متعددة الكتل (ASCII نقي ثم عربي + إيموجي ثم ASCII نقي)
    let mut mixed = vec![b'a'; 64];
    mixed.extend_from_slice("مرحبا 🚀 أمن الأنظمة".as_bytes());
    mixed.extend_from_slice(&[b'z'; 70]);
    assert_matches_std_utf8(&mixed);
}

#[test]
fn rejects_overlongs_surrogates_out_of_range_and_broken_continuations() {
    let invalid_cases: &[&[u8]] = &[
        // 1) Overlong 2-byte (C0/C1)
        &[0xC0, 0x80],
        &[0xC1, 0xBF],
        // 2) Overlong 3-byte (E0 80..9F)
        &[0xE0, 0x80, 0x80],
        &[0xE0, 0x9F, 0xBF],
        // 3) Overlong 4-byte (F0 80..8F)
        &[0xF0, 0x80, 0x80, 0x80],
        &[0xF0, 0x8F, 0xBF, 0xBF],
        // 4) UTF-16 Surrogates (U+D800..=U+DFFF -> ED A0..BF)
        &[0xED, 0xA0, 0x80],
        &[0xED, 0xBF, 0xBF],
        // 5) Code points > U+10FFFF (F4 90..BF و F5..FF)
        &[0xF4, 0x90, 0x80, 0x80],
        &[0xF5, 0x80, 0x80, 0x80],
        &[0xFF],
        // 6) بايتات استمرار يتيمة أو زائدة
        &[0x80],
        &[0xBF],
        &[b'a', 0x80],
        &[0xC2, 0x80, 0x80],
        &[0xE2, 0x82, 0xAC, 0x80],
        &[0xF0, 0x9F, 0x9A, 0x80, 0x80],
        // 7) تسلسلات مبتورة في النهاية أو قبل ASCII
        &[0xC2],
        &[0xE2, 0x82],
        &[0xF0, 0x9F, 0x9A],
        &[0xC2, b'a'],
        &[0xE2, 0x82, b'a'],
        &[0xF0, 0x9F, 0x9A, b'a'],
    ];
    for &c in invalid_cases {
        assert!(
            std::str::from_utf8(c).is_err(),
            "expected invalid: {c:02X?}"
        );
        assert_matches_std_utf8(c);
    }
}

#[test]
fn exhaustive_all_1_and_2_byte_sequences_match_std() {
    for b0 in 0u8..=255 {
        assert_matches_std_utf8(&[b0]);
        for b1 in 0u8..=255 {
            assert_matches_std_utf8(&[b0, b1]);
        }
    }
}

#[test]
fn cross_block_32_and_64_byte_boundaries_valid_and_invalid() {
    // اختبار عبور رموز صالحة وغير صالحة عبر حدود 32 و 64 بايت عند كل إزاحة
    let sequences: &[&[u8]] = &[
        "م".as_bytes(),            // 2 بايت صالح
        "€".as_bytes(),            // 3 بايت صالح
        "🚀".as_bytes(),           // 4 بايت صالح
        &[0xE0, 0x9F, 0xBF],       // Overlong 3-byte
        &[0xED, 0xA0, 0x80],       // Surrogate
        &[0xF0, 0x8F, 0xBF, 0xBF], // Overlong 4-byte
        &[0xF4, 0x90, 0x80, 0x80], // > U+10FFFF
        &[0xF0, 0x9F, 0x9A],       // Truncated 4-byte قبل ASCII
        &[0xE2, 0x82],             // Truncated 3-byte قبل ASCII
    ];

    for prefix_len in [
        12usize, 13, 14, 15, 16, 17, 28, 29, 30, 31, 32, 33, 60, 61, 62, 63, 64, 65,
    ] {
        for &seq in sequences {
            // متبوع بكتلة ASCII نقية (تفحص المسار السريع ASCII مع prev_incomplete!)
            let mut with_ascii_tail = vec![b'x'; prefix_len];
            with_ascii_tail.extend_from_slice(seq);
            with_ascii_tail.extend_from_slice(&[b'y'; 40]);
            assert_matches_std_utf8(&with_ascii_tail);

            // في نهاية المدخل مباشرة (تفحص الذيل واكتمال التسلسل)
            let mut at_end = vec![b'x'; prefix_len];
            at_end.extend_from_slice(seq);
            assert_matches_std_utf8(&at_end);
        }
    }
}
