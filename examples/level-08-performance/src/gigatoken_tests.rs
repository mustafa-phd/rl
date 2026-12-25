use super::*;
use crate::utf8::{Utf8Error, validate_utf8_simd_checked};

fn assert_all_tokenizers_match(input: ValidatedUtf8<'_>) {
    let naive = tokenize_naive(input);
    let portable = tokenize_simd_portable(input);
    let simd = tokenize_simd(input);

    let raw = input.as_bytes();
    let label = input.as_str();
    assert_eq!(
        portable, naive,
        "tokenize_simd_portable mismatch on {label}"
    );
    assert_eq!(simd, naive, "tokenize_simd mismatch on {label}");

    #[cfg(target_arch = "x86_64")]
    if let Some(token) = crate::simd_ops::Avx2Token::summon() {
        let avx2 = crate::simd_ops::call_with_token!(token, tokenize_simd_avx2, (raw));
        assert_eq!(avx2, naive, "tokenize_simd_avx2 mismatch on {label}");
    }

    // التحقق من خاصية صفر النسخ: كل شريحة تشير مباشرة إلى داخل ذاكرة `input`
    let base_ptr = raw.as_ptr() as usize;
    let end_ptr = base_ptr + raw.len();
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
    let empty = ValidatedUtf8::from("");
    assert!(tokenize_naive(empty).is_empty());
    assert!(tokenize_simd(empty).is_empty());
    assert_all_tokenizers_match(empty);

    let samples: &[&str] = &[
        "a",
        "1",
        " ",
        "!",
        "hello_world 2026!",
        "مرحبا بالعالم 2026! 🦀",
        "أداء+أمان==100%\t\nسطر_ثانٍ",
    ];
    for &s in samples {
        assert_all_tokenizers_match(ValidatedUtf8::from(s));
    }

    // اختبار جميع حدود محارف UTF-8 من 1 إلى 130 بايت (عبور حدود 32 و 64 و 128 بايت)
    let base = sample_gigatoken_payload(4);
    let base_str = std::str::from_utf8(&base).expect("sample payload is valid UTF-8");
    for len in 1..=130.min(base.len()) {
        if base_str.is_char_boundary(len) {
            let proven = validate_utf8_simd_checked(&base[..len]).expect("valid UTF-8 prefix");
            assert_all_tokenizers_match(proven);
        }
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
            let proven = validate_utf8_simd_checked(&buf).expect("valid UTF-8");
            assert_all_tokenizers_match(proven);

            // التأكد أن كل شريحة ناتجة هي UTF-8 صالحة لم تنقسم وسط نقطة ترميز
            let tokens = tokenize_simd(proven);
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
fn invalid_utf8_is_rejected_before_gigatoken_and_internal_sinks_match_all_256_bytes() {
    // بايتات UTF-8 غير الصالحة (بما فيها بايت استمرار يتيم 0x80 بعد رقم) تُرفض قبل الدخول إلى gigatoken
    let invalid_samples: &[&[u8]] = &[
        b"123\x80",
        &[0x80, 0x81, b'1', 0x80, b'a', b'!'],
        &[0xC0, 0x80],
        &[0xED, 0xA0, 0x80],
    ];
    for &bad in invalid_samples {
        assert_eq!(validate_utf8_simd_checked(bad), Err(Utf8Error));
    }

    // تطابق المحركات الداخلية على جميع البايتات 0..=255
    let all_bytes: Vec<u8> = (0u8..=255).collect();
    let mut naive_sink = token_tape_sink(&all_bytes);
    tokenize_naive_sink(&all_bytes, &mut naive_sink);
    let naive = naive_sink.into_tape();

    let mut portable_sink = token_tape_sink(&all_bytes);
    tokenize_simd_portable_sink(&all_bytes, &mut portable_sink);
    assert_eq!(portable_sink.into_tape(), naive);

    let mut simd_sink = token_tape_sink(&all_bytes);
    tokenize_simd_sink(&all_bytes, &mut simd_sink);
    assert_eq!(simd_sink.into_tape(), naive);
}

#[test]
fn large_payload_parity_and_non_empty_tokens() {
    let payload = sample_gigatoken_payload(256);
    let proven = validate_utf8_simd_checked(&payload).expect("valid UTF-8 payload");
    assert_all_tokenizers_match(proven);
    let tokens = tokenize_simd(proven);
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
    let proven = validate_utf8_simd_checked(&payload).expect("valid UTF-8 payload");
    let expected = tokenize_naive(proven);

    let mut spans = PreTokenSpanTape::with_capacity(expected.len() + 16);
    let initial_cap = spans.capacity();

    for tok_fn in [
        tokenize_naive_into,
        tokenize_simd_portable_into,
        tokenize_simd_into,
    ] {
        tok_fn(proven, &mut spans);
        let reconstructed: TokenTape<'_> = spans
            .iter()
            .map(|s| s.to_token(&payload).expect("valid span"))
            .collect();
        assert_eq!(reconstructed, expected);
        assert_eq!(spans.capacity(), initial_cap);
    }

    // مسح مدخل فارغ يجب أن يفرّغ الشريط دون فقدان السعة المحجوزة
    tokenize_simd_into(ValidatedUtf8::from(""), &mut spans);
    assert!(spans.is_empty());
    assert_eq!(spans.capacity(), initial_cap);
}

#[test]
fn pretoken_span_checked_slice_returns_none_on_mismatched_or_overflowing_inputs() {
    let input = b"rust_simd 2026!";
    let proven = validate_utf8_simd_checked(input).expect("valid ASCII");
    let mut spans = PreTokenSpanTape::new();
    tokenize_simd_into(proven, &mut spans);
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
