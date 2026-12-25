use super::*;

/// التحقق من تطابق جميع الماسحات (الساذج، SWAR، المحمول 64B، و SIMD/AVX2) بايتًا لبايت.
fn assert_all_scanners_match(input: &[u8]) {
    let naive = scan_naive(input);
    let swar = scan_swar(input);
    let portable = scan_simd_portable(input);
    let simd = scan_simd(input);

    let label = String::from_utf8_lossy(input);
    assert_eq!(swar, naive, "scan_swar mismatch on {label}");
    assert_eq!(portable, naive, "scan_simd_portable mismatch on {label}");
    assert_eq!(simd, naive, "scan_simd mismatch on {label}");

    #[cfg(target_arch = "x86_64")]
    if let Some(avx2_token) = crate::simd_ops::Avx2Token::summon() {
        let avx2 = crate::simd_ops::call_with_token!(avx2_token, scan_simd_avx2, (input));
        assert_eq!(avx2, naive, "scan_simd_avx2 mismatch on {label}");
        if let Some(pclmul_token) = crate::simd_ops::Avx2PclmulToken::summon() {
            let avx2_pclmul =
                crate::simd_ops::call_with_token!(pclmul_token, scan_simd_avx2_pclmul, (input));
            assert_eq!(
                avx2_pclmul, naive,
                "scan_simd_avx2_pclmul mismatch on {label}"
            );
        }
    }

    #[cfg(target_arch = "aarch64")]
    if let Some(neon_token) = crate::simd_ops::NeonToken::summon() {
        let neon = crate::simd_ops::call_with_token!(neon_token, scan_simd_neon, (input));
        assert_eq!(neon, naive, "scan_simd_neon mismatch on {label}");
        if let Some(pmull_token) = crate::simd_ops::NeonPmullToken::summon() {
            let neon_pmull =
                crate::simd_ops::call_with_token!(pmull_token, scan_simd_neon_pmull, (input));
            assert_eq!(
                neon_pmull, naive,
                "scan_simd_neon_pmull mismatch on {label}"
            );
        }
    }
}

#[test]
fn eq_mask_u64_matches_all_256_bit_patterns() {
    for expected in 0u8..=255 {
        let mut bytes = [b'x'; 8];
        for (i, slot) in bytes.iter_mut().enumerate() {
            if (expected & (1 << i)) != 0 {
                *slot = b',';
            }
        }
        let word = u64::from_le_bytes(bytes);
        assert_eq!(eq_mask_u64(word, b','), expected);
    }
}

#[test]
fn branchless_escape_mask_u8_matches_scalar_reference_exhaustively() {
    for prev_init in [0u8, 1u8] {
        for bs_mask in 0u8..=255 {
            let mut ref_escaped = 0u8;
            let mut ref_prev = prev_init != 0;
            for i in 0..8 {
                if ref_prev {
                    ref_escaped |= 1 << i;
                    ref_prev = false;
                } else if (bs_mask & (1 << i)) != 0 {
                    ref_prev = true;
                }
            }

            let mut branchless_prev = prev_init;
            let got = crate::simd_ops::compute_escaped_mask(bs_mask, &mut branchless_prev);
            assert_eq!(
                got, ref_escaped,
                "u8 escaped mismatch for bs={bs_mask:#010b}, prev={prev_init}"
            );
            assert_eq!(
                branchless_prev,
                u8::from(ref_prev),
                "u8 carry mismatch for bs={bs_mask:#010b}, prev={prev_init}"
            );
        }
    }
}

#[test]
fn handles_empty_and_unaligned_tail_lengths() {
    assert!(scan_swar(b"").unwrap().is_empty());
    assert!(scan_simd(b"").unwrap().is_empty());
    assert_all_scanners_match(b"");

    let samples: &[&[u8]] = &[
        b"{",
        b"{}",
        b"[1,2]",
        b"{\"k\":1}",
        b"{\"a\":\"b\"}",
        b"{\"a\":\"{,}\",\"c\":[1,2,3]}",
        "{\"ar\":\"مرحبا {1,2}\",\"n\":42}".as_bytes(),
    ];
    for &s in samples {
        assert_all_scanners_match(s);
    }

    // اختبار جميع الأطوال من 1 إلى 130 بايت (عبور حدود 8 و 32 و 64 و 128 بايت)
    let base = sample_json_payload(4);
    for len in 1..=130.min(base.len()) {
        assert_all_scanners_match(&base[..len]);
    }
}

#[test]
fn ignores_structural_bytes_inside_strings_and_zero_copy_slices() {
    let input = br#"{"k":"{a:[1,2]:3}","x":[1,2]}"#;
    assert_all_scanners_match(input);
    let tape = scan_simd(input).unwrap();

    let strings: Vec<&[u8]> = tape
        .iter()
        .filter(|t| t.kind == TokenKind::String)
        .map(|t| t.slice)
        .collect();
    assert_eq!(strings, vec![&b"k"[..], &b"{a:[1,2]:3}"[..], &b"x"[..]]);

    // التحقق أن الشرائح صفرية النسخ وتشير مباشرة إلى داخل ذاكرة `input`
    let base_ptr = input.as_ptr() as usize;
    let end_ptr = base_ptr + input.len();
    for tok in &tape {
        let p = tok.slice.as_ptr() as usize;
        assert!(p >= base_ptr && p + tok.slice.len() <= end_ptr);
    }
}

#[test]
fn handles_escaped_quotes_and_backslashes_across_chunk_boundaries() {
    // وضع `\"` و `\\"` و `\\\"` عبر حدود 8 بايت و 64 بايت بدقة
    let cases: &[&[u8]] = &[
        br#"{"a":"x\"y{,}z","b":1}"#,
        br#"{"a":"123456\"78","b":"end\\"}"#,
        br#"{"p":"0123456\\","q":"{}"}"#,
        br#"{"t":"a\\\"{,}b","u":"c\\\\\"d","v":"e\\\\"{}"}"#,
        br#"{"unterminated":"{,}"#,
    ];
    for &c in cases {
        assert_all_scanners_match(c);
    }

    // اختبار عبور حدود 64 بايت بعدد شرطات مائلة من 1 إلى 6 (مواضع 60..66)
    for prefix_len in 55..=66 {
        for bs_count in 1..=6 {
            let mut buf = Vec::with_capacity(128);
            buf.extend_from_slice(b"{\"s\":\"");
            buf.resize(prefix_len, b'a');
            buf.extend(std::iter::repeat_n(b'\\', bs_count));
            buf.extend_from_slice(br#""{,}:[]","after":[1,2]}"#);
            assert_all_scanners_match(&buf);
        }
    }
}

#[test]
fn backslashes_outside_strings_preserve_structural_parity() {
    // مدخلات مشوّهة تحتوي شرطات مائلة `\` خارج النصوص قبل رموز هيكلية
    let malformed_cases: &[&[u8]] = &[
        br"a\{b}",
        br"\{,}:[]",
        br"\\{a:1}\,[2]",
        br#"a\{b}"c\"d"\{e}"#,
        br"\\\:a\,b\[c\]",
    ];
    for &case in malformed_cases {
        assert_all_scanners_match(case);
    }

    // التحقق الصريح من إخراج `a\{b}`: يجب إصدار `{` عند الموضع 2 و `}` عند الموضع 4
    let input = br"a\{b}";
    let expected = vec![
        Token {
            kind: TokenKind::LBrace,
            pos: 2,
            slice: &input[2..3],
        },
        Token {
            kind: TokenKind::RBrace,
            pos: 4,
            slice: &input[4..5],
        },
    ];
    assert_eq!(scan_naive(input).unwrap(), expected);
    assert_eq!(scan_swar(input).unwrap(), expected);
    assert_eq!(scan_simd_portable(input).unwrap(), expected);
    assert_eq!(scan_simd(input).unwrap(), expected);

    // شرطات مائلة خارج النصوص على حدود كتل 8 بايت و 64 بايت متبوعة برموز هيكلية
    for boundary in [7usize, 8, 62, 63, 64] {
        for bs_count in 1..=3 {
            let mut buf = vec![b'x'; boundary];
            buf.extend(std::iter::repeat_n(b'\\', bs_count));
            buf.extend_from_slice(br#"{a:1,"s":"x\"y",b:[2,3]}"#);
            assert_all_scanners_match(&buf);
        }
    }
}

#[test]
fn swar_and_simd_match_naive_on_large_payload() {
    let payload = sample_json_payload(256);
    assert_all_scanners_match(&payload);
    assert!(!scan_simd(&payload).unwrap().is_empty());
}

#[test]
fn eq_mask_u64_exhaustive_all_65536_byte_pairs_for_scanner_targets() {
    const TARGETS: [u8; 10] = [b'\\', b'"', b'{', b'}', b'[', b']', b':', b',', 0x00, 0xFF];

    for target in TARGETS {
        for b0 in 0u8..=255 {
            for b1 in 0u8..=255 {
                let bytes = [b0, b1, b0, b1, b1, b0, b1, b0];
                let mut expected = 0u8;
                for (lane, &b) in bytes.iter().enumerate() {
                    if b == target {
                        expected |= 1 << lane;
                    }
                }
                let word = u64::from_le_bytes(bytes);
                let got = eq_mask_u64(word, target);
                assert_eq!(
                    got, expected,
                    "eq_mask_u64 mismatch for target={target:#04x}, pair=({b0:#04x}, {b1:#04x})"
                );
            }
        }
    }
}

#[test]
fn all_scanners_match_naive_on_all_65536_byte_pairs() {
    for b0 in 0u8..=255 {
        for b1 in 0u8..=255 {
            let pair = [b0, b1];
            assert_all_scanners_match(&pair);

            // نُلحق `{` لكشف أي إفساد لحالة `in_string` (باستثناء `\"` غير المقتبَس خارج النصوص)
            if !(b0 == b'\\' && b1 == b'"') {
                let with_brace = [b0, b1, b'{'];
                assert_all_scanners_match(&with_brace);
            }
        }
    }
}

#[test]
fn handles_negative_numbers_after_commas_without_false_positive_comma() {
    // `'-'` (0x2D) == `','` (0x2C) ^ 1: صيغة Mycroft تُضيء بتًا كاذبًا على `'-'` بعد `','`
    let input = br"[1,-2]";
    assert_all_scanners_match(input);

    let expected = vec![
        Token {
            kind: TokenKind::LBracket,
            pos: 0,
            slice: &input[0..1],
        },
        Token {
            kind: TokenKind::Comma,
            pos: 2,
            slice: &input[2..3],
        },
        Token {
            kind: TokenKind::RBracket,
            pos: 5,
            slice: &input[5..6],
        },
    ];
    assert_eq!(scan_naive(input).unwrap(), expected);
    assert_eq!(scan_swar(input).unwrap(), expected);
    assert_eq!(scan_simd_portable(input).unwrap(), expected);
    assert_eq!(scan_simd(input).unwrap(), expected);

    let more_negatives = br#"[-1,-2,-3,{"n":-42,"arr":[0,-9,-10]}]"#;
    assert_all_scanners_match(more_negatives);
}

#[test]
fn handles_hash_after_quote_without_leaking_inner_structural_tokens() {
    // `'#'` (0x23) == `'"'` (0x22) ^ 1: صيغة Mycroft تُضيء اقتباسًا كاذبًا على `'#'` فتُسرّب `{`
    let input = br##"{"a":"#{"}"##;
    assert_all_scanners_match(input);

    let expected = vec![
        Token {
            kind: TokenKind::LBrace,
            pos: 0,
            slice: &input[0..1],
        },
        Token {
            kind: TokenKind::String,
            pos: 1,
            slice: b"a",
        },
        Token {
            kind: TokenKind::Colon,
            pos: 4,
            slice: &input[4..5],
        },
        Token {
            kind: TokenKind::String,
            pos: 5,
            slice: b"#{",
        },
        Token {
            kind: TokenKind::RBrace,
            pos: 9,
            slice: &input[9..10],
        },
    ];
    assert_eq!(scan_naive(input).unwrap(), expected);
    assert_eq!(scan_swar(input).unwrap(), expected);
    assert_eq!(scan_simd_portable(input).unwrap(), expected);
    assert_eq!(scan_simd(input).unwrap(), expected);

    let more_cases: &[&[u8]] = &[
        br###"{"a":"#{,}","b":"##[]:"}"###,
        br###"["#{","##{,}","\"#{"]"###,
    ];
    for &case in more_cases {
        assert_all_scanners_match(case);
    }
}

#[test]
fn stage2_defense_in_depth_ignores_non_structural_bytes() {
    // التحقق أن المرحلة 2 ترفض أي بت هيكلي كاذب يشير إلى بايت غير هيكلي (مثل `'-'`)
    let input = br"[1,-2]";
    let mut sink = tape_sink(input);
    let mut state = BlockState64::new(&mut sink);
    let bogus_struct_mask = (1u64 << 0) | (1u64 << 2) | (1u64 << 3) | (1u64 << 5);
    state.process_masks(0, 0, bogus_struct_mask, (1u64 << input.len()) - 1, 0, input);
    state.finish().unwrap();
    assert_eq!(sink.into_tape(), scan_naive(input).unwrap());
}

#[test]
fn span_tape_into_apis_match_scalar_oracle_and_preserve_capacity() {
    #[cfg(target_pointer_width = "64")]
    assert_eq!(std::mem::size_of::<TokenSpan>(), 24);

    let payload = sample_json_payload(16);
    let expected = scan_naive(&payload).unwrap();

    let mut spans = TokenSpanTape::with_capacity(expected.len() + 16);
    let initial_cap = spans.capacity();

    for scan_fn in [
        scan_naive_into,
        scan_swar_into,
        scan_simd_portable_into,
        scan_simd_into,
    ] {
        scan_fn(&payload, &mut spans).unwrap();
        let reconstructed: Tape<'_> = spans
            .iter()
            .map(|s| s.to_token(&payload).expect("valid span"))
            .collect();
        assert_eq!(reconstructed, expected);
        assert_eq!(spans.capacity(), initial_cap);
    }

    // مسح مدخل فارغ يجب أن يفرّغ الشريط دون فقدان السعة المحجوزة
    scan_simd_into(b"", &mut spans).unwrap();
    assert!(spans.is_empty());
    assert_eq!(spans.capacity(), initial_cap);
}

#[test]
fn token_span_checked_slice_returns_none_on_mismatched_or_overflowing_inputs() {
    let input = br#"{"key":"value"}"#;
    let mut spans = TokenSpanTape::new();
    scan_simd_into(input, &mut spans).unwrap();
    let value_span = spans[3];
    assert_eq!(value_span.slice(input), Some(&b"value"[..]));
    // مدخل مبتور أو غير مطابق يرجع None دون panic
    assert_eq!(value_span.slice(b"short"), None);
    assert_eq!(value_span.to_token(b"short"), None);

    // إزاحات فائضة أو خارج الحدود ترجع None دون panic
    let overflow_string = TokenSpan::new(TokenKind::String, usize::MAX, 1);
    assert_eq!(overflow_string.slice(input), None);
    assert_eq!(overflow_string.to_token(input), None);

    let overflow_len = TokenSpan::new(TokenKind::String, 1, usize::MAX);
    assert_eq!(overflow_len.slice(input), None);
    assert_eq!(overflow_len.to_token(input), None);

    let oob_struct = TokenSpan::new(TokenKind::LBrace, input.len(), 1);
    assert_eq!(oob_struct.slice(input), None);
    assert_eq!(oob_struct.to_token(input), None);
}

#[test]
fn rejects_unclosed_trailing_json_strings_across_all_scanners() {
    let mut spans = TokenSpanTape::with_capacity(8);
    let cases: &[(&[u8], usize)] = &[
        (b"\"abc", 0),
        (br#"{"unterminated":"{,}"#, 16),
        (br#"{"ok":"done","broken":"trailing\"quote"#, 22),
    ];
    for &(input, open_pos) in cases {
        let err = JsonScanError::UnclosedString { open_pos };
        assert_eq!(scan_naive(input), Err(err));
        assert_eq!(scan_swar(input), Err(err));
        assert_eq!(scan_simd_portable(input), Err(err));
        assert_eq!(scan_simd(input), Err(err));
        assert_eq!(scan_simd_into(input, &mut spans), Err(err));
        assert!(spans.is_empty(), "tape must be cleared on EOF error");
        assert_all_scanners_match(input);
    }
}

#[test]
fn prefix_xor_u64_simd_matches_scalar_reference() {
    let patterns: [u64; 10] = [
        0,
        1,
        u64::MAX,
        1u64 << 63,
        (1u64 << 2) | (1u64 << 6) | (1u64 << 60),
        0x5555_5555_5555_5555,
        0xAAAA_AAAA_AAAA_AAAA,
        0x0123_4567_89AB_CDEF,
        0xF0F0_0F0F_FF00_00FF,
        0x8000_0000_0000_0001,
    ];
    for mask in patterns {
        assert_eq!(
            prefix_xor_u64_simd(mask),
            prefix_xor_u64(mask),
            "prefix_xor_u64_simd mismatch for {mask:#018x}"
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn scan_simd_avx2_pclmul_matches_avx2_and_naive() {
    let Some(pclmul_token) = crate::simd_ops::Avx2PclmulToken::summon() else {
        return;
    };
    let avx2_token = pclmul_token.avx2();

    let multi_block = sample_json_payload(8);
    let tail_cases: &[&[u8]] = &[
        b"",
        b"{}",
        br#"{"a":"x\"y{,}z","b":[1,2]}"#,
        br#"{"t":"a\\\"{,}b","u":"c\\\\\"d","v":"e\\\\"{}"}"#,
        &multi_block[..13],
        &multi_block[..63],
        &multi_block[..64],
        &multi_block[..65],
        &multi_block[..127],
        &multi_block[..128],
        &multi_block[..129],
        &multi_block,
    ];

    for &input in tail_cases {
        let naive = scan_naive(input);
        let avx2 = crate::simd_ops::call_with_token!(avx2_token, scan_simd_avx2, (input));
        let avx2_pclmul =
            crate::simd_ops::call_with_token!(pclmul_token, scan_simd_avx2_pclmul, (input));
        assert_eq!(avx2_pclmul, avx2, "avx2_pclmul vs avx2 mismatch");
        assert_eq!(avx2_pclmul, naive, "avx2_pclmul vs naive mismatch");
    }

    // عبور حدود 64 بايت مع سلاسل شرطات مائلة فردية وزوجية قبل علامات الاقتباس
    for prefix_len in 58..=66 {
        for bs_count in 1..=6 {
            let mut buf = Vec::with_capacity(128);
            buf.extend_from_slice(b"{\"s\":\"");
            buf.resize(prefix_len, b'a');
            buf.extend(std::iter::repeat_n(b'\\', bs_count));
            buf.extend_from_slice(br#""{,}:[]","after":[1,2]}"#);

            let naive = scan_naive(&buf);
            let avx2 = crate::simd_ops::call_with_token!(avx2_token, scan_simd_avx2, (&buf));
            let avx2_pclmul =
                crate::simd_ops::call_with_token!(pclmul_token, scan_simd_avx2_pclmul, (&buf));
            assert_eq!(
                avx2_pclmul, avx2,
                "avx2_pclmul vs avx2 mismatch (prefix={prefix_len}, bs={bs_count})"
            );
            assert_eq!(
                avx2_pclmul, naive,
                "avx2_pclmul vs naive mismatch (prefix={prefix_len}, bs={bs_count})"
            );
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[test]
fn scan_simd_neon_pmull_matches_neon_and_naive() {
    let Some(pmull_token) = crate::simd_ops::NeonPmullToken::summon() else {
        return;
    };
    let neon_token = pmull_token.neon();

    let multi_block = sample_json_payload(8);
    let tail_cases: &[&[u8]] = &[
        b"",
        b"{}",
        br#"{"a":"x\"y{,}z","b":[1,2]}"#,
        br#"{"t":"a\\\"{,}b","u":"c\\\\\"d","v":"e\\\\"{}"}"#,
        &multi_block[..13],
        &multi_block[..63],
        &multi_block[..64],
        &multi_block[..65],
        &multi_block[..127],
        &multi_block[..128],
        &multi_block[..129],
        &multi_block,
    ];

    for &input in tail_cases {
        let naive = scan_naive(input);
        let neon = crate::simd_ops::call_with_token!(neon_token, scan_simd_neon, (input));
        let neon_pmull =
            crate::simd_ops::call_with_token!(pmull_token, scan_simd_neon_pmull, (input));
        assert_eq!(neon_pmull, neon, "neon_pmull vs neon mismatch");
        assert_eq!(neon_pmull, naive, "neon_pmull vs naive mismatch");
    }

    // عبور حدود 64 بايت مع سلاسل شرطات مائلة فردية وزوجية قبل علامات الاقتباس
    for prefix_len in 58..=66 {
        for bs_count in 1..=6 {
            let mut buf = Vec::with_capacity(128);
            buf.extend_from_slice(b"{\"s\":\"");
            buf.resize(prefix_len, b'a');
            buf.extend(std::iter::repeat_n(b'\\', bs_count));
            buf.extend_from_slice(br#""{,}:[]","after":[1,2]}"#);

            let naive = scan_naive(&buf);
            let neon = crate::simd_ops::call_with_token!(neon_token, scan_simd_neon, (&buf));
            let neon_pmull =
                crate::simd_ops::call_with_token!(pmull_token, scan_simd_neon_pmull, (&buf));
            assert_eq!(
                neon_pmull, neon,
                "neon_pmull vs neon mismatch (prefix={prefix_len}, bs={bs_count})"
            );
            assert_eq!(
                neon_pmull, naive,
                "neon_pmull vs naive mismatch (prefix={prefix_len}, bs={bs_count})"
            );
        }
    }
}
