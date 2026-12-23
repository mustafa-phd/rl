//! # وحدة ماسحات `SWAR` ومُحقِّق رموز `HTTP` بجدولَي بحث (`swar_parsers` — درس 8.5)
//!
//! تغطي هذه الوحدة ست لبنات محمولة بلا `unsafe`:
//! 1. [`delim_pair_mask_u64`]: اختبار التطابق البايتي لهدفَين معًا بلا استلاف بين المسارات (`borrow-free SWAR`).
//! 2. [`prefix_or_u8`]: نشر أدنى بت مضاء نحو اليسار عبر كل البتات الأعلى بلا تفرّع أو حلقات.
//! 3. [`count_structural_commas`]: عدّ الفواصل الهيكلية خارج الاقتباس عبر كتل 8 بايت وتقنيع الذيل.
//! 4. [`comment_span_mask_u64`]: قناع نطاق التعليقات السطرية (`#...\n`) عبر حدود 64 بايت بلا تفرّع مع ترحيل الحالة.
//! 5. [`http_tchar_2lut_step`]: خطوة تصنيف بايت `tchar` (`RFC 9110`) بجدولَي Nibble (`LO_LUT[16]` و `HI_LUT[16]`).
//! 6. [`validate_http_token_2lut`]: مُحقِّق رموز `HTTP` (`token = 1*tchar`) بمسار `SWAR` ذي 64-بت وجدولَي Nibble.

/// أعد قناع 8-بت يضيء البت `i` (`1`) إذا وفقط إذا ساوى البايت `i` في `word` (بترتيب Little-Endian) القيمة `d1` أو `d2`.
///
/// العقد المطلوب:
/// - نفّذ المقارنة للهدفَين `d1` و `d2` على جميع المسارات الثمانية بالتوازي (`SWAR`) دون استلاف أو حمل يتسرّب بين البايتات المتجاورة.
/// - يعمل بشكل مطابق لمقارنة هدف مفرد عندما يكون `d1 == d2`.
/// - يجب ألّا يُنتج أي إيجابيات كاذبة عند قيم الحد (`0x00`, `0x7F`, `0x80`, `0xFF`) أو عند تجاور الأهداف مع `d ^ 1`.
/// - يُمنع استخدام الحلقات (`for`/`while`/`loop`) أو تفكيك الكلمة عبر `to_{le,be,ne}_bytes`.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn delim_pair_mask_u64(word: u64, d1: u8, d2: u8) -> u8 {
    todo!("نفّذ قناع التطابق البايتي لهدفَين بـ SWAR بلا استلاف عبر المسارات")
}

/// انشر أدنى بت مضاء (`1`) في `mask` نحو اليسار عبر جميع البتات الأعلى (`prefix_or_u8`) بلا تفرّع أو حلقات.
///
/// العقد المطلوب:
/// - يكون البت `i` في المخرج مساويًا لـ `OR` جميع البتات `0..=i` في `mask` (أي `0` عند `mask == 0`، و `1` من أدنى بت مضاء حتى البت 7).
/// - نفّذها بعمليات بتّية مضاعَفة (`|= << 1, 2, 4`) دون أي تفرّع (`if`/`match`) أو حلقة (`for`/`while`/`loop`).
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn prefix_or_u8(mask: u8) -> u8 {
    todo!("نفّذ prefix_or_u8 بلا تفرّع ولا حلقات على u8")
}

/// عدّ الفواصل الهيكلية `,` الواقعة **خارج** علامات الاقتباس البسيطة `"..."` (دون تهريب `\`).
///
/// العقد المطلوب:
/// - عالج `input` بكتل 8 بايت مع تقنيع الذيل الأقصر من 8 بايت حتى لا تتسرّب أصفار الحشو.
/// - اعتمد على [`delim_pair_mask_u64`] مع حساب shift-XOR مضمّن (`<< 1` و `^=`) وترحيل حالة «داخل الاقتباس» بين الكتل المتتالية.
/// - تعامل مع المدخل الفارغ والاقتباس غير المغلق دون `panic!`.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn count_structural_commas(input: &[u8]) -> usize {
    todo!("عدّ الفواصل الهيكلية خارج النصوص باستخدام delim_pair_mask_u64 و shift-XOR وترحيل الحالة")
}

/// احسب قناع نطاق التعليقات السطرية (`#...\n`) بلا تفرّع على كتلة 64 بايت مع ترحيل الحالة عبر الحدود.
///
/// العقد المطلوب:
/// - `hash_mask`: قناع بتّي لمواضع `#` (بداية التعليق) داخل كتلة 64 بايت.
/// - `newline_mask`: قناع بتّي لمواضع `\n` (نهاية التعليق) داخل كتلة 64 بايت (يُفترض `hash_mask & newline_mask == 0`).
/// - `prev_in_comment`: يحمل `0` أو `1` من الكتلة السابقة (`1` يعني أن البايت `0` من الكتلة الحالية يبدأ داخل تعليق مفتوح).
/// - يكون البت `i` مضاءً (`1`) إذا وفقط إذا كان البايت `i` داخل نطاق تعليق (شاملًا `#` الافتتاحية، ومستثنيًا `\n` الختامية).
/// - تكرار `#` داخل تعليق مفتوح لا يُغلقه، وتكرار `\n` خارج التعليق لا يفتح تعليقًا جديدًا.
/// - حدّث `*prev_in_comment` إلى `1` إذا انتهت الكتلة عند البت 63 داخل تعليق، وإلا إلى `0`.
/// - يُمنع استخدام الحلقات (`for`/`while`/`loop`)؛ استخدم نشر الحالة المتوازي (مثل مسح Kogge-Stone ذي 6 خطوات).
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn comment_span_mask_u64(hash_mask: u64, newline_mask: u64, prev_in_comment: &mut u64) -> u64 {
    todo!("نفّذ قناع نطاق التعليقات عبر كتل 64 بايت بلا تفرّع مع ترحيل prev_in_comment")
}

/// تحقّق من صلاحية بايت واحد كمحرف `tchar` وفق معيار **RFC 9110 §5.6.2** باستخدام جدولَي Nibble (`2-LUT`).
///
/// العقد المطلوب:
/// - المحارف الصالحة (`77` بايتًا فقط ضمن `0x21..=0x7E`):
///   `!` `#` `$` `%` `&` `'` `*` `+` `-` `.` `^` `_` `` ` `` `|` `~` و `0..=9` و `A..=Z` و `a..=z`.
/// - قسّم `byte` إلى النيبل المنخفض (`byte & 0x0F`) والنيبل المرتفع (`byte >> 4`) وفهرس جدولَين من 16 بايت
///   (`LO_LUT[16]` و `HI_LUT[16]`) ليعيد `(LO_LUT[lo] & HI_LUT[hi]) != 0` بلا تفرّع ولا حلقات ولا دوال `is_ascii*`.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn http_tchar_2lut_step(byte: u8) -> bool {
    todo!("نفّذ تصنيف بايت HTTP tchar بجدولَي Nibble (LO_LUT و HI_LUT)")
}

/// تحقّق من صلاحية رمز `HTTP` (`token = 1*tchar` وفق **RFC 9110 §5.6.2**) بمسار `SWAR` ذي 64-بت وجدولَي Nibble.
///
/// العقد المطلوب:
/// - ارفض المدخل الفارغ (`b""` يعيد `false` لأن القاعدة `1*tchar` تشترط محرفًا واحدًا على الأقل).
/// - عالج الكتل بطول 8 بايت بتحميل كلمة `u64` (مسار `SWAR` سريع يرفض أي بايت غير `ASCII` عبر `0x8080_8080_8080_8080`
///   مع التحقق من صلاحية المحارف عبر [`http_tchar_2lut_step`]) ثم افحص الذيل المتبقي عبر [`http_tchar_2lut_step`].
/// - يُمنع استدعاء دوال المكتبة القياسية `is_ascii*` في التحقق.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn validate_http_token_2lut(input: &[u8]) -> bool {
    todo!("نفّذ مُحقِّق رموز HTTP بمسار SWAR ذي 64-بت و http_tchar_2lut_step")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delim_pair_mask_u64_matches_all_256_patterns_and_borrow_traps() {
        for expected in 0u8..=255 {
            let mut bytes = [b'x'; 8];
            for (i, slot) in bytes.iter_mut().enumerate() {
                if (expected & (1 << i)) != 0 {
                    *slot = if i % 2 == 0 { b',' } else { b';' };
                }
            }
            let word = u64::from_le_bytes(bytes);
            assert_eq!(delim_pair_mask_u64(word, b',', b';'), expected);
        }

        // وضع الهدف المفرد عند d1 == d2
        let single_word = u64::from_le_bytes(*b"a,b,c;d,");
        assert_eq!(delim_pair_mask_u64(single_word, b',', b','), 0b1000_1010);

        // قيم الحد: 0x00 و 0x7F و 0x80 و 0xFF
        let edge_word = u64::from_le_bytes([0x00, 0x01, 0x7F, 0x80, 0xFF, 0x00, 0x7F, 0xFF]);
        assert_eq!(delim_pair_mask_u64(edge_word, 0x00, 0xFF), 0b1011_0001);
        assert_eq!(delim_pair_mask_u64(edge_word, 0x7F, 0x80), 0b0100_1100);

        // اختبارات تراجع شاملة لفخ الاستلاف بين المسارات المتجاورة (Mycroft borrow trap)
        for (d1, d2) in [
            (0x00u8, 0xFFu8),
            (0x22, 0x2C),
            (0x7F, 0x80),
            (0xFE, 0x01),
            (0x23, 0x0A),
        ] {
            for neighbor in [d1 ^ 1, d2 ^ 1, d1.wrapping_add(1), d2.wrapping_sub(1), 0x55] {
                if neighbor == d1 || neighbor == d2 {
                    continue;
                }
                let bytes = [d1, neighbor, neighbor, d2, neighbor, d1, neighbor, neighbor];
                let word = u64::from_le_bytes(bytes);
                assert_eq!(
                    delim_pair_mask_u64(word, d1, d2),
                    0b0010_1001,
                    "borrow leak for d1={d1:#04x}, d2={d2:#04x}, neighbor={neighbor:#04x}"
                );
            }
        }

        // فحص ثوابت المصدر: منع الالتفاف بحلقة بايت ببايت أو تحويل word إلى مصفوفة بايتات داخل delim_pair_mask_u64
        let prod_src = strip_comments_and_tests(include_str!("swar_parsers.rs"));
        let body = extract_fn_body(&prod_src, "delim_pair_mask_u64")
            .expect("يجب أن تبقى الدالة delim_pair_mask_u64 معرّفة في swar_parsers.rs");
        for forbidden in ["for", "while", "loop"] {
            assert!(
                !contains_keyword(body, forbidden),
                "يُمنع استخدام حلقة `{forbidden}` داخل delim_pair_mask_u64؛ نفّذ مقارنة SWAR متوازية على u64"
            );
        }
        for byte_conv in ["to_le_bytes", "to_be_bytes", "to_ne_bytes"] {
            assert!(
                !body.contains(byte_conv),
                "يُمنع تفكيك word عبر `{byte_conv}` داخل delim_pair_mask_u64"
            );
        }
    }

    #[test]
    fn prefix_or_u8_matches_scalar_reference_for_all_u8() {
        for mask in 0u8..=255 {
            let mut expected = 0u8;
            let mut seen = 0u8;
            for bit in 0..8 {
                seen |= (mask >> bit) & 1;
                expected |= seen << bit;
            }
            assert_eq!(
                prefix_or_u8(mask),
                expected,
                "mismatch for mask={mask:#010b}"
            );
        }

        let prod_src = strip_comments_and_tests(include_str!("swar_parsers.rs"));
        let body = extract_fn_body(&prod_src, "prefix_or_u8")
            .expect("يجب أن تبقى الدالة prefix_or_u8 معرّفة في swar_parsers.rs");
        for forbidden in ["for", "while", "loop", "if", "match"] {
            assert!(
                !contains_keyword(body, forbidden),
                "يُمنع استخدام `{forbidden}` داخل prefix_or_u8؛ نفّذها بعمليات بتّية بلا تفرّع ولا حلقات"
            );
        }
    }

    #[test]
    fn count_structural_commas_handles_quotes_chunks_and_unaligned_tails() {
        assert_eq!(count_structural_commas(b""), 0);
        assert_eq!(count_structural_commas(b","), 1);
        assert_eq!(count_structural_commas(b"a,b,c"), 2);
        assert_eq!(count_structural_commas(b"\"a,b\",c"), 1);
        assert_eq!(count_structural_commas(b"a,\"b,c\","), 2);

        let cross_chunk = b"123456\"a,b,c,d\"7,8,9";
        assert_eq!(count_structural_commas(cross_chunk), 2);

        let multi = br#"k1,"v1,v2",k2,"long,value,across,eight,bytes",k3,k4"#;
        assert_eq!(count_structural_commas(multi), 5);

        let unterminated = b"a,b,\"c,d,e,f,g";
        assert_eq!(count_structural_commas(unterminated), 2);

        assert_eq!(count_structural_commas(br##"{"a":"#{,}"},-1,-2"##), 2);

        let prod_src = strip_comments_and_tests(include_str!("swar_parsers.rs"));
        let body = extract_fn_body(&prod_src, "count_structural_commas")
            .expect("يجب أن تبقى الدالة count_structural_commas معرّفة في swar_parsers.rs");
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(
            body.contains("delim_pair_mask_u64")
                && compact.contains("<<1")
                && compact.contains("^="),
            "يجب أن تعتمد count_structural_commas على delim_pair_mask_u64 وتنفيذ shift-XOR مضمّن (<< 1 و ^=) بدل حلقة بايت ساذجة"
        );
    }

    #[test]
    fn comment_span_mask_u64_handles_spans_redundant_markers_and_64_byte_carry() {
        // تعليق واحد [2, 5): يشمل '#' عند 2 ويستثني '\n' عند 5
        let mut prev = 0u64;
        let span = comment_span_mask_u64(1u64 << 2, 1u64 << 5, &mut prev);
        assert_eq!(span, (1u64 << 2) | (1u64 << 3) | (1u64 << 4));
        assert_eq!(prev, 0);

        // تكرار '#' داخل تعليق لا يغلقه، وتكرار '\n' خارج التعليق لا يفتح تعليقًا جديدًا
        let mut prev_multi = 0u64;
        let hashes = (1u64 << 3) | (1u64 << 5) | (1u64 << 12);
        let newlines = (1u64 << 0) | (1u64 << 1) | (1u64 << 7) | (1u64 << 9) | (1u64 << 15);
        let span_multi = comment_span_mask_u64(hashes, newlines, &mut prev_multi);
        let expected_multi = ((1u64 << 7) - (1u64 << 3)) | ((1u64 << 15) - (1u64 << 12));
        assert_eq!(span_multi, expected_multi);
        assert_eq!(prev_multi, 0);

        // ترحيل الحالة عبر حد 64 بايت: يبدأ التعليق عند البت 61 ويمتد إلى الكتلة التالية حتى '\n' عند البت 3
        let mut carry = 0u64;
        let block0 = comment_span_mask_u64(1u64 << 61, 1u64 << 10, &mut carry);
        assert_eq!(block0, (1u64 << 61) | (1u64 << 62) | (1u64 << 63));
        assert_eq!(carry, 1);

        let block1 = comment_span_mask_u64(1u64 << 63, 1u64 << 3, &mut carry);
        assert_eq!(
            block1,
            (1u64 << 0) | (1u64 << 1) | (1u64 << 2) | (1u64 << 63)
        );
        assert_eq!(carry, 1);

        // '\n' فوري عند البت 0 يغلق التعليق المرحَّل فورًا
        let block2 = comment_span_mask_u64(0, 1u64 << 0, &mut carry);
        assert_eq!(block2, 0);
        assert_eq!(carry, 0);

        // كتلة كاملة داخل تعليق دون أي '\n'
        let mut full_carry = 1u64;
        assert_eq!(comment_span_mask_u64(0, 0, &mut full_carry), u64::MAX);
        assert_eq!(full_carry, 1);

        let prod_src = strip_comments_and_tests(include_str!("swar_parsers.rs"));
        let body = extract_fn_body(&prod_src, "comment_span_mask_u64")
            .expect("يجب أن تبقى الدالة comment_span_mask_u64 معرّفة في swar_parsers.rs");
        for forbidden in ["for", "while", "loop"] {
            assert!(
                !contains_keyword(body, forbidden),
                "يُمنع استخدام حلقة `{forbidden}` داخل comment_span_mask_u64؛ نفّذها بلا تفرّع"
            );
        }
    }

    fn reference_is_rfc9110_tchar(b: u8) -> bool {
        matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
                | b'0'..=b'9'
                | b'A'..=b'Z'
                | b'a'..=b'z'
        )
    }

    #[test]
    fn validate_http_token_2lut_accepts_valid_rfc9110_tokens_and_exhaustive_step() {
        // فحص شامل لجميع القيم البايتية 0..=255 مقابل جدول RFC 9110 §5.6.2 (77 محرفًا صالحًا)
        let mut valid_count = 0usize;
        for b in 0u8..=255 {
            let expected = reference_is_rfc9110_tchar(b);
            if expected {
                valid_count += 1;
            }
            assert_eq!(
                http_tchar_2lut_step(b),
                expected,
                "خطأ في تصنيف tchar للبايت {b:#04x}"
            );
        }
        assert_eq!(valid_count, 77);

        let all_tchars =
            b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        let valid_cases: &[&[u8]] = &[
            b"a",
            b"GET",
            b"X-Request-Id",
            b"Content-Type",
            b"sec-ch-ua-platform",
            all_tchars,
            &[b'k'; 96],
        ];
        for &case in valid_cases {
            assert!(
                validate_http_token_2lut(case),
                "expected valid HTTP token: {case:02X?}"
            );
        }

        // فحص ثوابت المصدر: منع دوال is_ascii* القياسية واشتراط جدولَي Nibble ومسار SWAR ذي 64-بت
        let prod_src = strip_comments_and_tests(include_str!("swar_parsers.rs"));
        for forbidden_helper in [
            "is_ascii_alphanumeric",
            "is_ascii_alphabetic",
            "is_ascii_digit",
            "is_ascii_graphic",
            "is_ascii_punctuation",
            "is_ascii_whitespace",
            "is_ascii_control",
            ".is_ascii()",
        ] {
            assert!(
                !prod_src.contains(forbidden_helper),
                "يُمنع استخدام `{forbidden_helper}` داخل swar_parsers.rs؛ يجب تنفيذ تصنيف 2-LUT فعليًا"
            );
        }

        let step_body = extract_fn_body(&prod_src, "http_tchar_2lut_step")
            .expect("يجب أن تبقى الدالة http_tchar_2lut_step معرّفة في swar_parsers.rs");
        for forbidden in ["for", "while", "loop"] {
            assert!(
                !contains_keyword(step_body, forbidden),
                "يُمنع استخدام حلقة `{forbidden}` داخل http_tchar_2lut_step"
            );
        }
        let step_compact: String = step_body.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(
            step_compact.contains(">>4") && step_body.contains('['),
            "يجب أن تفهرس http_tchar_2lut_step جدولَي Nibble باستخدام الإزاحة `>> 4` وفهرسة المصفوفة `[...]`"
        );

        let validate_body = extract_fn_body(&prod_src, "validate_http_token_2lut")
            .expect("يجب أن تبقى الدالة validate_http_token_2lut معرّفة في swar_parsers.rs");
        let has_word_load = validate_body.contains("from_le_bytes")
            || validate_body.contains("from_ne_bytes")
            || validate_body.contains("from_be_bytes");
        assert!(
            validate_body.contains("http_tchar_2lut_step") && has_word_load,
            "يجب أن تعتمد validate_http_token_2lut على مسار SWAR ذي 64-بت (from_le_bytes/from_ne_bytes) و http_tchar_2lut_step"
        );
    }

    #[test]
    fn validate_http_token_2lut_rejects_delimiters_and_whitespace() {
        let delimiters = b"()<>@,;:\\\"/[]?={} \t\r\n";
        for &d in delimiters {
            assert!(
                !validate_http_token_2lut(&[d]),
                "delimiter {d:#04x} must be rejected"
            );
            let mut embedded = b"x-header-".to_vec();
            embedded.push(d);
            embedded.extend_from_slice(b"tail");
            assert!(
                !validate_http_token_2lut(&embedded),
                "embedded delimiter {d:#04x} must be rejected"
            );
        }
    }

    #[test]
    fn validate_http_token_2lut_rejects_empty_controls_and_non_ascii() {
        assert!(!validate_http_token_2lut(b""));

        let invalid: &[&[u8]] = &[
            &[0x00],
            &[0x1F],
            &[0x7F],
            &[0x80],
            &[0xFF],
            b"valid\x00tail",
            b"valid\x7Ftail",
            "رأس-عربي".as_bytes(),
            "token🚀".as_bytes(),
        ];
        for &case in invalid {
            assert!(
                !validate_http_token_2lut(case),
                "expected invalid HTTP token: {case:02X?}"
            );
        }
    }

    #[test]
    fn validate_http_token_2lut_rejects_invalid_bytes_across_chunk_boundaries() {
        for bad_pos in [0usize, 1, 7, 8, 9, 15, 16, 31, 32, 63, 64, 65] {
            for bad_byte in [b' ', b':', b'/', 0x7F, 0x80, 0xFF] {
                let mut buf = vec![b'a'; bad_pos + 12];
                buf[bad_pos] = bad_byte;
                assert!(
                    !validate_http_token_2lut(&buf),
                    "failed to reject {bad_byte:#04x} at offset {bad_pos}"
                );
            }
        }
    }

    fn strip_comments_and_tests(src: &str) -> String {
        let head = src.split("#[cfg(test)]").next().unwrap_or(src);
        let bytes = head.as_bytes();
        let mut out = String::with_capacity(head.len());
        let mut i = 0;
        let mut block_depth = 0usize;
        let mut in_string = false;

        while i < bytes.len() {
            if block_depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_string {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth = 1;
                i += 2;
                continue;
            }
            if bytes[i] == b'\'' {
                if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                    out.push(' ');
                    i += 4;
                    continue;
                }
                if i + 2 < bytes.len() && bytes[i + 1] != b'\'' && bytes[i + 2] == b'\'' {
                    out.push(' ');
                    i += 3;
                    continue;
                }
            }
            if bytes[i] == b'"' {
                in_string = true;
                out.push('"');
                i += 1;
                continue;
            }
            let ch = head[i..].chars().next().expect("valid utf-8 char");
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn extract_fn_body<'a>(src: &'a str, fn_name: &str) -> Option<&'a str> {
        let needle = format!("fn {fn_name}");
        let start = src.find(&needle)?;
        let rest = &src[start + needle.len()..];
        let open_rel = rest.find('{')?;
        let body_start = start + needle.len() + open_rel;
        let mut depth = 0usize;
        for (offset, ch) in src[body_start..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&src[body_start..=body_start + offset]);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn contains_keyword(src: &str, kw: &str) -> bool {
        let bytes = src.as_bytes();
        let kw_bytes = kw.as_bytes();
        let mut pos = 0;
        while let Some(idx) = src[pos..].find(kw) {
            let abs = pos + idx;
            let before_ok =
                abs == 0 || !(bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_');
            let after_idx = abs + kw_bytes.len();
            let after_ok = after_idx >= bytes.len()
                || !(bytes[after_idx].is_ascii_alphanumeric() || bytes[after_idx] == b'_');
            if before_ok && after_ok {
                return true;
            }
            pos = abs + 1;
        }
        false
    }
}
