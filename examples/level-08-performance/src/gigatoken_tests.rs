use super::*;

fn assert_all_tokenizers_match(input: &[u8]) {
    let naive = tokenize_naive(input);
    let portable = tokenize_simd_portable(input);
    let simd = tokenize_simd(input);

    let label = String::from_utf8_lossy(input);
    assert_eq!(
        portable, naive,
        "tokenize_simd_portable mismatch on {label}"
    );
    assert_eq!(simd, naive, "tokenize_simd mismatch on {label}");

    #[cfg(target_arch = "x86_64")]
    if let Some(token) = crate::simd_ops::Avx2Token::summon() {
        let avx2 = crate::simd_ops::call_with_token!(token, tokenize_simd_avx2, (input));
        assert_eq!(avx2, naive, "tokenize_simd_avx2 mismatch on {label}");
    }

    // التحقق من خاصية صفر النسخ: كل شريحة تشير مباشرة إلى داخل ذاكرة `input`
    let base_ptr = input.as_ptr() as usize;
    let end_ptr = base_ptr + input.len();
    for tok in &simd {
        let p = tok.slice.as_ptr() as usize;
        assert!(p >= base_ptr && p + tok.slice.len() <= end_ptr);
    }
}

#[test]
fn utf8_continuation_mask_covers_all_256_byte_values() {
    for base in (0usize..256).step_by(64) {
        let mut block = [0u8; 64];
        let mut expected = 0u64;
        for (i, slot) in block.iter_mut().enumerate() {
            let b = (base + i) as u8;
            *slot = b;
            if (0x80..=0xBF).contains(&b) {
                expected |= 1u64 << i;
            }
        }
        assert_eq!(utf8_continuation_mask_64(&block), expected);
        assert_eq!(classify_block_64_portable(&block).cont, expected);
    }
}

#[test]
fn handles_empty_and_unaligned_tail_lengths() {
    assert!(tokenize_naive(b"").is_empty());
    assert!(tokenize_simd(b"").is_empty());
    assert_all_tokenizers_match(b"");

    let samples: &[&[u8]] = &[
        b"a",
        b"1",
        b" ",
        b"!",
        b"hello_world 2026!",
        "مرحبا بالعالم 2026! 🦀".as_bytes(),
        "أداء+أمان==100%\t\nسطر_ثانٍ".as_bytes(),
    ];
    for &s in samples {
        assert_all_tokenizers_match(s);
    }

    // اختبار جميع الأطوال من 1 إلى 130 بايت (عبور حدود 32 و 64 و 128 بايت)
    let base = sample_gigatoken_payload(4);
    for len in 1..=130.min(base.len()) {
        assert_all_tokenizers_match(&base[..len]);
    }
}

#[test]
fn multibyte_utf8_never_splits_across_64_byte_boundaries() {
    // اختبار محارف 2-بايت (عربي)، 3-بايت (شجرة/عملة)، و 4-بايت (إيموجي 🦀) تعبر الحد 64 عند كل إزاحة
    let multibyte_samples = ["م", "€", "🦀", "مرحبا🦀2026"];
    for sym in multibyte_samples {
        for prefix_len in 58..=66 {
            let mut buf = vec![b'a'; prefix_len];
            buf.extend_from_slice(sym.as_bytes());
            buf.extend_from_slice(b" 42!");
            assert_all_tokenizers_match(&buf);

            // التأكد أن كل شريحة ناتجة هي UTF-8 صالحة لم تنقسم وسط نقطة ترميز
            let tokens = tokenize_simd(&buf);
            for tok in &tokens {
                assert!(
                    std::str::from_utf8(tok.slice).is_ok(),
                    "UTF-8 codepoint split at prefix_len={prefix_len}, sym={sym}"
                );
            }
        }
    }
}

#[test]
fn all_256_bytes_match_between_avx2_portable_and_naive() {
    let all_bytes: Vec<u8> = (0u8..=255).collect();
    assert_all_tokenizers_match(&all_bytes);

    // بايت استمرار في البداية وبعد رقم لاختبار التطابق حتى على مدخلات غير صالحة UTF-8
    assert_all_tokenizers_match(&[0x80, 0x81, b'1', 0x80, b'a', b'!']);
}

#[test]
fn large_payload_parity_and_non_empty_tokens() {
    let payload = sample_gigatoken_payload(256);
    assert_all_tokenizers_match(&payload);
    let tokens = tokenize_simd(&payload);
    assert!(tokens.iter().any(|t| t.class == TokenClass::Word));
    assert!(tokens.iter().any(|t| t.class == TokenClass::Digit));
    assert!(tokens.iter().any(|t| t.class == TokenClass::Whitespace));
    assert!(tokens.iter().any(|t| t.class == TokenClass::Punctuation));
}

#[test]
fn pretoken_span_tape_into_apis_match_scalar_oracle_and_preserve_capacity() {
    #[cfg(target_pointer_width = "64")]
    assert_eq!(std::mem::size_of::<PreTokenSpan>(), 24);

    let payload = sample_gigatoken_payload(16);
    let expected = tokenize_naive(&payload);

    let mut spans = PreTokenSpanTape::with_capacity(expected.len() + 16);
    let initial_cap = spans.capacity();

    for tok_fn in [
        tokenize_naive_into,
        tokenize_simd_portable_into,
        tokenize_simd_into,
    ] {
        tok_fn(&payload, &mut spans);
        let reconstructed: TokenTape<'_> = spans
            .iter()
            .map(|s| s.to_token(&payload).expect("valid span"))
            .collect();
        assert_eq!(reconstructed, expected);
        assert_eq!(spans.capacity(), initial_cap);
    }

    // مسح مدخل فارغ يجب أن يفرّغ الشريط دون فقدان السعة المحجوزة
    tokenize_simd_into(b"", &mut spans);
    assert!(spans.is_empty());
    assert_eq!(spans.capacity(), initial_cap);
}

#[test]
fn pretoken_span_checked_slice_returns_none_on_mismatched_or_overflowing_inputs() {
    let input = b"rust_simd 2026!";
    let mut spans = PreTokenSpanTape::new();
    tokenize_simd_into(input, &mut spans);
    let digits = spans[2];
    assert_eq!(digits.slice(input), Some(&b"2026"[..]));
    // مدخل مبتور يرجع None دون panic
    assert_eq!(digits.slice(b"short"), None);
    assert_eq!(digits.to_token(b"short"), None);

    // إزاحات فائضة أو خارج الحدود ترجع None دون panic
    let overflow_span = PreTokenSpan::new(TokenClass::Word, usize::MAX - 2, 10);
    assert_eq!(overflow_span.slice(input), None);
    assert_eq!(overflow_span.to_token(input), None);
}
