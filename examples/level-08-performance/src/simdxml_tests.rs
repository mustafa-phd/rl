use super::*;

fn assert_all_xml_scanners_match(input: &[u8]) {
    let naive = scan_xml_naive(input);
    let portable = scan_xml_simd_portable(input);
    let simd = scan_xml_simd(input);

    let label = String::from_utf8_lossy(input);
    assert_eq!(
        portable, naive,
        "scan_xml_simd_portable mismatch on {label}"
    );
    assert_eq!(simd, naive, "scan_xml_simd mismatch on {label}");

    #[cfg(target_arch = "x86_64")]
    if let Some(token) = crate::simd_ops::Avx2Token::summon() {
        let avx2 = crate::simd_ops::call_with_token!(token, scan_xml_simd_avx2, (input));
        assert_eq!(avx2, naive, "scan_xml_simd_avx2 mismatch on {label}");
        if let Some(pclmul_token) = crate::simd_ops::Avx2PclmulToken::summon() {
            let avx2_pclmul =
                crate::simd_ops::call_with_token!(pclmul_token, scan_xml_simd_avx2_pclmul, (input));
            assert_eq!(
                avx2_pclmul, naive,
                "scan_xml_simd_avx2_pclmul mismatch on {label}"
            );
        }
    }
    #[cfg(target_arch = "aarch64")]
    if let Some(token) = crate::simd_ops::NeonToken::summon() {
        let neon = crate::simd_ops::call_with_token!(token, scan_xml_simd_neon, (input));
        assert_eq!(neon, naive, "scan_xml_simd_neon mismatch on {label}");
        if let Some(pmull_token) = crate::simd_ops::NeonPmullToken::summon() {
            let neon_pmull =
                crate::simd_ops::call_with_token!(pmull_token, scan_xml_simd_neon_pmull, (input));
            assert_eq!(
                neon_pmull, naive,
                "scan_xml_simd_neon_pmull mismatch on {label}"
            );
        }
    }

    // التحقق أن جميع شرائح الشريط المسطّح صفرية النسخ وتشير مباشرة إلى داخل `input`
    if let Ok(tape) = &simd {
        let base_ptr = input.as_ptr() as usize;
        let end_ptr = base_ptr + input.len();
        for tok in tape {
            let p = tok.slice.as_ptr() as usize;
            assert!(p >= base_ptr && p + tok.slice.len() <= end_ptr);
        }
    }
}

#[test]
fn handles_empty_and_unaligned_tail_lengths() {
    assert!(scan_xml_naive(b"").unwrap().is_empty());
    assert!(scan_xml_simd(b"").unwrap().is_empty());
    assert_all_xml_scanners_match(b"");

    let samples: &[&[u8]] = &[
        b"plain text without tags",
        b"<a/>",
        b"<a>text</a>",
        b"<p>don't \"quote\" me</p>",
        b"<!---->",
        b"<!-->",
        b"<![CDATA[]]>",
        b"</>",
        b"<unterminated attr=\"1\"",
        b"<!-- unterminated comment",
        b"<![CDATA[ unterminated cdata",
    ];
    for &s in samples {
        assert_all_xml_scanners_match(s);
    }

    // اختبار جميع الأطوال من 1 إلى 130 بايت (عبور حدود 32 و 64 و 128 بايت)
    let base = sample_xml_payload(2);
    for len in 1..=130.min(base.len()) {
        assert_all_xml_scanners_match(&base[..len]);
    }
}

#[test]
fn masks_out_tags_inside_cdata_comments_and_quoted_attributes() {
    let input = br#"<doc a="1>2" b='it"s>ok'><!-- <ignored> <![CDATA[no]]> -->hi<![CDATA[<fake attr="1">]]c]]>done</doc>"#;
    assert_all_xml_scanners_match(input);

    let tape = scan_xml_simd(input).unwrap();
    let kinds_and_slices: Vec<(XmlTokenKind, &[u8])> =
        tape.iter().map(|t| (t.kind, t.slice)).collect();
    assert_eq!(
        kinds_and_slices,
        vec![
            (XmlTokenKind::StartTag, &br#"doc a="1>2" b='it"s>ok'"#[..]),
            (XmlTokenKind::Comment, &b" <ignored> <![CDATA[no]]> "[..]),
            (XmlTokenKind::Text, &b"hi"[..]),
            (XmlTokenKind::CData, &br#"<fake attr="1">]]c"#[..]),
            (XmlTokenKind::Text, &b"done"[..]),
            (XmlTokenKind::EndTag, &b"doc"[..]),
        ]
    );
}

#[test]
fn cdata_and_comment_delimiters_crossing_64_byte_boundaries() {
    // عبور `<![CDATA[` و `]]>` و `<!--` و `-->` للحد 64 عند كل إزاحة من 55 إلى 66
    for prefix_len in 55..=66 {
        let mut cdata_buf = vec![b'x'; prefix_len];
        cdata_buf.extend_from_slice(b"<![CDATA[<tag>a]b]]c]]>after");
        assert_all_xml_scanners_match(&cdata_buf);

        let mut cdata_close_buf = b"<![CDATA[".to_vec();
        cdata_close_buf.resize(prefix_len, b'y');
        cdata_close_buf.extend_from_slice(b"]]><ok/>");
        assert_all_xml_scanners_match(&cdata_close_buf);

        let mut comment_buf = vec![b'z'; prefix_len];
        comment_buf.extend_from_slice(b"<!-- <ignored> a-b--c --><end/>");
        assert_all_xml_scanners_match(&comment_buf);

        let mut comment_close_buf = b"<!--".to_vec();
        comment_close_buf.resize(prefix_len, b'w');
        comment_close_buf.extend_from_slice(b"--><after/>");
        assert_all_xml_scanners_match(&comment_close_buf);
    }
}

#[test]
fn quoted_attributes_crossing_64_byte_boundaries() {
    for prefix_len in 56..=66 {
        let mut buf = b"<tag k=\"".to_vec();
        buf.resize(prefix_len, b'a');
        buf.extend_from_slice(b">still_in_quote\" second='x>y'>body</tag>");
        assert_all_xml_scanners_match(&buf);
    }
}

fn byte_mask_64(block: &[u8; 64], target: u8) -> u64 {
    let mut mask = 0u64;
    for (i, &b) in block.iter().enumerate() {
        if b == target {
            mask |= 1u64 << i;
        }
    }
    mask
}

#[test]
fn delimiter_carry_detects_split_delimiters_across_blocks() {
    // وضع `]]` في آخر بايتين من الكتلة 0 (62..=63) و `>` في البايت 0 من الكتلة 1
    let mut b0 = [b'a'; 64];
    b0[62] = b']';
    b0[63] = b']';
    let mut b1 = [b'a'; 64];
    b1[0] = b'>';

    let m0 = classify_xml_64_portable(&b0);
    let m1 = classify_xml_64_portable(&b1);

    let mut carry = DelimiterCarry::default();
    let d0 = carry.advance(
        m0.lt,
        m0.gt,
        byte_mask_64(&b0, b'!'),
        byte_mask_64(&b0, b'['),
        m0.rbracket,
        m0.dash,
    );
    let d1 = carry.advance(
        m1.lt,
        m1.gt,
        byte_mask_64(&b1, b'!'),
        byte_mask_64(&b1, b'['),
        m1.rbracket,
        m1.dash,
    );
    assert_eq!(d0.cdata_end, 0);
    assert_eq!(d1.cdata_end, 1u64 << 0);
}

fn advance_two_blocks(buf: &[u8; 128]) -> (DelimiterMasks64, DelimiterMasks64) {
    let b0: &[u8; 64] = buf[..64].try_into().unwrap();
    let b1: &[u8; 64] = buf[64..].try_into().unwrap();
    let m0 = classify_xml_64_portable(b0);
    let m1 = classify_xml_64_portable(b1);

    let mut carry = DelimiterCarry::default();
    let d0 = carry.advance(
        m0.lt,
        m0.gt,
        byte_mask_64(b0, b'!'),
        byte_mask_64(b0, b'['),
        m0.rbracket,
        m0.dash,
    );
    let d1 = carry.advance(
        m1.lt,
        m1.gt,
        byte_mask_64(b1, b'!'),
        byte_mask_64(b1, b'['),
        m1.rbracket,
        m1.dash,
    );
    (d0, d1)
}

#[test]
fn closing_delimiter_carry_detects_split_closing_delimiters_and_masks_tail() {
    // `]]>` مقسوم عبر الحدود 62..=64 و 63..=65
    for (start, expected_bit) in [(62usize, 0u32), (63, 1)] {
        let mut buf = [b'a'; 128];
        buf[start..start + 3].copy_from_slice(b"]]>");
        let b0: &[u8; 64] = buf[..64].try_into().unwrap();
        let b1: &[u8; 64] = buf[64..].try_into().unwrap();
        let m0 = classify_xml_64_portable(b0);
        let m1 = classify_xml_64_portable(b1);

        let mut carry = ClosingDelimiterCarry::default();
        let d0 = carry.advance(m0.gt, m0.rbracket, m0.dash);
        let d1 = carry.advance(m1.gt, m1.rbracket, m1.dash);
        assert_eq!(d0.cdata_end, 0);
        assert_eq!(d1.cdata_end, 1u64 << expected_bit);
        assert_eq!(d0.comment_end, 0);
        assert_eq!(d1.comment_end, 0);
    }

    // `-->` مقسوم عبر الحدود 62..=64 و 63..=65
    for (start, expected_bit) in [(62usize, 0u32), (63, 1)] {
        let mut buf = [b'a'; 128];
        buf[start..start + 3].copy_from_slice(b"-->");
        let b0: &[u8; 64] = buf[..64].try_into().unwrap();
        let b1: &[u8; 64] = buf[64..].try_into().unwrap();
        let m0 = classify_xml_64_portable(b0);
        let m1 = classify_xml_64_portable(b1);

        let mut carry = ClosingDelimiterCarry::default();
        let d0 = carry.advance(m0.gt, m0.rbracket, m0.dash);
        let d1 = carry.advance(m1.gt, m1.rbracket, m1.dash);
        assert_eq!(d0.comment_end, 0);
        assert_eq!(d1.comment_end, 1u64 << expected_bit);
        assert_eq!(d0.cdata_end, 0);
        assert_eq!(d1.cdata_end, 0);
    }

    // حالة سلبية: فجوة تمنع المطابقة عبر الحد
    let mut gap = [b'a'; 128];
    gap[61..65].copy_from_slice(b"]x]>");
    let m0 = classify_xml_64_portable(gap[..64].try_into().unwrap());
    let m1 = classify_xml_64_portable(gap[64..].try_into().unwrap());
    let mut carry = ClosingDelimiterCarry::default();
    let d0 = carry.advance(m0.gt, m0.rbracket, m0.dash);
    let d1 = carry.advance(m1.gt, m1.rbracket, m1.dash);
    assert_eq!(d0.cdata_end, 0);
    assert_eq!(d1.cdata_end, 0);

    // الحفاظ على قناع الذيل `valid_mask`: البايتات خارج `valid_mask` لا تُنتج إغلاقًا كاذبًا
    let mut tail_buf = [b'a'; 128];
    tail_buf[63..66].copy_from_slice(b"]]>");
    let m0 = classify_xml_64_portable(tail_buf[..64].try_into().unwrap());
    let m1 = classify_xml_64_portable(tail_buf[64..].try_into().unwrap());
    let valid_mask = (1u64 << 1) - 1; // البايت 0 فقط صالح (البايت 1 `>` خارج الذيل)
    let mut carry = ClosingDelimiterCarry::default();
    let _ = carry.advance(m0.gt, m0.rbracket, m0.dash);
    let d1 = carry.advance(
        m1.gt & valid_mask,
        m1.rbracket & valid_mask,
        m1.dash & valid_mask,
    );
    assert_eq!(d1.cdata_end, 0);
}

#[test]
fn delimiter_carry_detects_split_cdata_prefix_across_blocks() {
    // `<` عند 62، `!` عند 63، `[` عند 64 -> البت 0 في الكتلة 1
    let mut buf = [b'a'; 128];
    buf[62..65].copy_from_slice(b"<![");
    let (d0, d1) = advance_two_blocks(&buf);
    assert_eq!(d0.cdata_prefix_end, 0);
    assert_eq!(d1.cdata_prefix_end, 1u64 << 0);

    // `<` عند 63، `!` عند 64، `[` عند 65 -> البت 1 في الكتلة 1
    let mut buf = [b'a'; 128];
    buf[63..66].copy_from_slice(b"<![");
    let (d0, d1) = advance_two_blocks(&buf);
    assert_eq!(d0.cdata_prefix_end, 0);
    assert_eq!(d1.cdata_prefix_end, 1u64 << 1);

    // حالة سلبية: فجوة بين `<` و `!` (`<` عند 61، `x` عند 62، `!` عند 63، `[` عند 64)
    let mut buf = [b'a'; 128];
    buf[61..65].copy_from_slice(b"<x![");
    let (d0, d1) = advance_two_blocks(&buf);
    assert_eq!(d0.cdata_prefix_end, 0);
    assert_eq!(d1.cdata_prefix_end, 0);
}

#[test]
fn delimiter_carry_detects_split_comment_delimiters_across_blocks() {
    // `<!--` مقسوم عبر الحدود 61..=64 و 62..=65 و 63..=66
    for (start, expected_bit) in [(61usize, 0u32), (62, 1), (63, 2)] {
        let mut buf = [b'a'; 128];
        buf[start..start + 4].copy_from_slice(b"<!--");
        let (d0, d1) = advance_two_blocks(&buf);
        assert_eq!(d0.comment_start_end, 0);
        assert_eq!(d1.comment_start_end, 1u64 << expected_bit);
    }

    // `-->` مقسوم عبر الحدود 62..=64 و 63..=65
    for (start, expected_bit) in [(62usize, 0u32), (63, 1)] {
        let mut buf = [b'a'; 128];
        buf[start..start + 3].copy_from_slice(b"-->");
        let (d0, d1) = advance_two_blocks(&buf);
        assert_eq!(d0.comment_end, 0);
        assert_eq!(d1.comment_end, 1u64 << expected_bit);
    }
}

#[test]
fn large_xml_payload_parity() {
    let payload = sample_xml_payload(256);
    assert_all_xml_scanners_match(&payload);
    let tape = scan_xml_simd(&payload).unwrap();
    assert!(tape.iter().any(|t| t.kind == XmlTokenKind::StartTag));
    assert!(tape.iter().any(|t| t.kind == XmlTokenKind::EndTag));
    assert!(tape.iter().any(|t| t.kind == XmlTokenKind::Text));
    assert!(tape.iter().any(|t| t.kind == XmlTokenKind::CData));
    assert!(tape.iter().any(|t| t.kind == XmlTokenKind::Comment));
}

#[test]
fn pure_text_multiblock_fast_path_and_closing_carry_reset_parity() {
    // 1) نص نقي يمتد عبر عدة كتل 64 بايت داخل عنصر و CDATA وتعليق (structural == 0 في الكتل الوسطى)
    let pure_192 = vec![b'a'; 192];
    let mut doc = Vec::new();
    doc.extend_from_slice(b"<root><p>");
    doc.extend_from_slice(&pure_192);
    doc.extend_from_slice(b"</p><![CDATA[");
    doc.extend_from_slice(&pure_192);
    doc.extend_from_slice(b"]]><!--");
    doc.extend_from_slice(&pure_192);
    doc.extend_from_slice(b"--></root>");
    assert_all_xml_scanners_match(&doc);

    // 2) ملف نصي نقي بالكامل دون أي محرف هيكلي عبر عدة كتل + ذيل غير محاذٍ
    let only_text = vec![b'z'; 205];
    assert_all_xml_scanners_match(&only_text);

    // 3) التحقق من تصفير `ClosingDelimiterCarry` بعد كتلة نص نقي (structural == 0):
    // الكتلة 0 تنتهي بـ `]]` عند 62..=63 داخل CDATA، تليها كتلة 1 نص نقي (64 بايت `a`)،
    // ثم تبدأ الكتلة 2 بـ `>` عند الموضع 128 — يجب ألا تُغلق CDATA كذبًا!
    let mut cdata_carry = Vec::with_capacity(200);
    cdata_carry.extend_from_slice(b"<![CDATA[");
    cdata_carry.resize(62, b'x');
    cdata_carry.extend_from_slice(b"]]");
    assert_eq!(cdata_carry.len(), 64);
    cdata_carry.extend_from_slice(&[b'a'; 64]); // كتلة 1: structural == 0
    cdata_carry.extend_from_slice(b">still_inside_cdata]]><after/>");
    assert_all_xml_scanners_match(&cdata_carry);
    let cdata_tape = scan_xml_simd(&cdata_carry).unwrap();
    assert_eq!(cdata_tape.len(), 2);
    assert_eq!(cdata_tape[0].kind, XmlTokenKind::CData);
    assert!(cdata_tape[0].slice.ends_with(b">still_inside_cdata"));
    assert_eq!(cdata_tape[1].kind, XmlTokenKind::StartTag);

    // 4) نفس الاختبار للتعليق: الكتلة 0 تنتهي بـ `--` عند 62..=63، تليها كتلة 1 نص نقي،
    // ثم تبدأ الكتلة 2 بـ `>` عند الموضع 128 — يجب ألا يُغلق التعليق كذبًا!
    let mut comment_carry = Vec::with_capacity(200);
    comment_carry.extend_from_slice(b"<!--");
    comment_carry.resize(62, b'y');
    comment_carry.extend_from_slice(b"--");
    assert_eq!(comment_carry.len(), 64);
    comment_carry.extend_from_slice(&[b'b'; 64]); // كتلة 1: structural == 0
    comment_carry.extend_from_slice(b">still_inside_comment--><ok/>");
    assert_all_xml_scanners_match(&comment_carry);
    let comment_tape = scan_xml_simd(&comment_carry).unwrap();
    assert_eq!(comment_tape.len(), 2);
    assert_eq!(comment_tape[0].kind, XmlTokenKind::Comment);
    assert!(comment_tape[0].slice.ends_with(b">still_inside_comment"));
    assert_eq!(comment_tape[1].kind, XmlTokenKind::StartTag);
}

#[test]
fn xml_span_tape_into_apis_match_scalar_oracle_and_preserve_capacity() {
    #[cfg(target_pointer_width = "64")]
    assert_eq!(std::mem::size_of::<XmlTokenSpan>(), 24);

    let payload = sample_xml_payload(16);
    let expected = scan_xml_naive(&payload).unwrap();

    let mut spans = XmlSpanTape::with_capacity(expected.len() + 16);
    let initial_cap = spans.capacity();

    for scan_fn in [
        scan_xml_naive_into,
        scan_xml_simd_portable_into,
        scan_xml_simd_into,
    ] {
        scan_fn(&payload, &mut spans).unwrap();
        let reconstructed: XmlTape<'_> = spans
            .iter()
            .map(|s| s.to_token(&payload).expect("valid span"))
            .collect();
        assert_eq!(reconstructed, expected);
        assert_eq!(spans.capacity(), initial_cap);
    }

    scan_xml_simd_into(b"", &mut spans).unwrap();
    assert!(spans.is_empty());
    assert_eq!(spans.capacity(), initial_cap);
}

#[test]
fn xml_span_checked_slice_returns_none_on_mismatched_or_overflowing_inputs() {
    let input = b"<item><![CDATA[raw]]></item>";
    let mut spans = XmlSpanTape::new();
    scan_xml_simd_into(input, &mut spans).unwrap();
    let cdata = spans[1];
    assert_eq!(cdata.slice(input), Some(&b"raw"[..]));
    // مدخل مبتور يرجع None دون panic
    assert_eq!(cdata.slice(b"<item>"), None);
    assert_eq!(cdata.to_token(b"<item>"), None);

    // فيضان pos + header_offset (9 لـ CData) وفيضان start + len يرجعان None دون panic
    let overflow_header = XmlTokenSpan::new(XmlTokenKind::CData, usize::MAX - 3, 1);
    assert_eq!(overflow_header.slice(input), None);
    assert_eq!(overflow_header.to_token(input), None);

    let overflow_len = XmlTokenSpan::new(XmlTokenKind::Comment, 0, usize::MAX);
    assert_eq!(overflow_len.slice(input), None);
    assert_eq!(overflow_len.to_token(input), None);
}

#[test]
fn rejects_forbidden_doctype_entity_and_unclosed_constructs_across_all_paths() {
    let dtd_cases: &[(&[u8], usize)] = &[
        (br#"<!DOCTYPE foo [ <!ENTITY a "x"> ]><r/>"#, 0),
        (b"<ok/><!doctype html>", 5),
        (b"prefix<!EnTiTy x \"y\">", 6),
        (b"<!ENTITY lol \"lol\">", 0),
    ];
    let mut spans = XmlSpanTape::with_capacity(8);
    for &(input, pos) in dtd_cases {
        let err = XmlScanError::ForbiddenDoctypeOrEntity { pos };
        assert_eq!(scan_xml_naive(input), Err(err));
        assert_eq!(scan_xml_simd_portable(input), Err(err));
        assert_eq!(scan_xml_simd(input), Err(err));
        assert_eq!(scan_xml_simd_into(input, &mut spans), Err(err));
        assert!(spans.is_empty(), "tape must be cleared on error");
        assert_all_xml_scanners_match(input);
    }

    let eof_cases: &[(&[u8], XmlScanError)] = &[
        (
            b"<ok/><unclosed attr=\"1\"",
            XmlScanError::UnclosedTag { open_pos: 5 },
        ),
        (
            b"<ok/><!-- trailing",
            XmlScanError::UnclosedComment { open_pos: 5 },
        ),
        (b"<!-->", XmlScanError::UnclosedComment { open_pos: 0 }),
        (
            b"<ok/><![CDATA[raw",
            XmlScanError::UnclosedCData { open_pos: 5 },
        ),
    ];
    for &(input, err) in eof_cases {
        assert_eq!(scan_xml_naive(input), Err(err));
        assert_eq!(scan_xml_simd_portable(input), Err(err));
        assert_eq!(scan_xml_simd(input), Err(err));
        assert_eq!(scan_xml_simd_into(input, &mut spans), Err(err));
        assert!(spans.is_empty(), "tape must be cleared on EOF error");
        assert_all_xml_scanners_match(input);
    }
}
