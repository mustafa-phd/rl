//! # وحدة ماسحات `SWAR` ومُحقِّق `UTF-8` بـ 3 جداول بحث (`swar_parsers` — درس 8.5)
//!
//! تغطي هذه الوحدة ست لبنات محمولة بلا `unsafe`:
//! 1. [`eq_mask_u64`]: اختبار التطابق البايتي بلا استلاف بين المسارات (`borrow-free SWAR`).
//! 2. [`prefix_xor`]: حساب قناع «داخل الاقتباس» بلا تفرّع.
//! 3. [`count_structural_commas`]: عدّ الفواصل الهيكلية خارج الاقتباس عبر كتل 8 بايت وتقنيع الذيل.
//! 4. [`compute_escaped_mask_u64`]: قناع البايتات المُهرَّبة عبر حدود 64 بايت بلا تفرّع.
//! 5. [`utf8_3lut_step`]: خطوة التصنيف البتّي لخوارزمية Keiser-Lemire 3-LUT (قناع خطأ 8-بت دقيق).
//! 6. [`validate_utf8_3lut`]: مُحقِّق `UTF-8` المحمول بخوارزمية Keiser-Lemire 3-LUT مع مسار ASCII السريع.

/// أعد قناع 8-بت يضيء البت `i` (`1`) إذا وفقط إذا ساوى البايت `i` في `word` (بترتيب Little-Endian) القيمة `target`.
///
/// العقد المطلوب:
/// - نفّذ المقارنة على جميع المسارات الثمانية بالتوازي (`SWAR`) دون استلاف أو حمل يتسرّب بين البايتات المتجاورة.
/// - يجب ألّا يُنتج أي إيجابيات كاذبة عند قيم الحد (`0x00`, `0x7F`, `0x80`, `0xFF`) أو عند تجاور `target` مع `target ^ 1`.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn eq_mask_u64(word: u64, target: u8) -> u8 {
    todo!("نفّذ قناع التطابق البايتي بـ SWAR بلا استلاف عبر المسارات")
}

/// احسب XOR التراكمي (`prefix_xor`) لقناع 8-بت بلا تفرّع.
///
/// العقد المطلوب:
/// - يكون البت `i` في المخرج مساويًا لـ `XOR` جميع البتات `0..=i` في `mask`.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn prefix_xor(mask: u8) -> u8 {
    todo!("نفّذ prefix_xor بلا تفرّع على u8")
}

/// عدّ الفواصل الهيكلية `,` الواقعة **خارج** علامات الاقتباس البسيطة `"..."` (دون تهريب `\`).
///
/// العقد المطلوب:
/// - عالج `input` بكتل 8 بايت مع تقنيع الذيل الأقصر من 8 بايت حتى لا تتسرّب أصفار الحشو.
/// - رحّل حالة «داخل الاقتباس» بين الكتل المتتالية، وتعامل مع المدخل الفارغ والاقتباس غير المغلق دون `panic!`.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn count_structural_commas(input: &[u8]) -> usize {
    todo!("عدّ الفواصل الهيكلية خارج النصوص باستخدام بدائيات SWAR وترحيل الحالة")
}

/// احسب قناع البايتات المُهرَّبة بعد `\` بلا تفرّع على كتلة 64 بايت مع ترحيل الحالة عبر الحدود.
///
/// العقد المطلوب:
/// - `bs_mask`: قناع بتّي لمواضع الشرطة المائلة `\` داخل كتلة 64 بايت.
/// - `prev_escaped`: يحمل `0` أو `1` من الكتلة السابقة (`1` يعني أن البت `0` من الكتلة الحالية مُهرَّب بالفعل).
/// - يكون البايت `i` مُهرَّبًا إذا وفقط إذا سبقته سلسلة متصلة فردية الطول من الشرطات المائلة غير المُهرَّبة.
/// - حدّث `*prev_escaped` إلى `1` إذا انتهت الكتلة عند البت 63 بسلسلة فردية الطول، وإلا إلى `0`.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn compute_escaped_mask_u64(bs_mask: u64, prev_escaped: &mut u64) -> u64 {
    todo!("نفّذ قناع التهريب عبر كتل 64 بايت بلا تفرّع مع ترحيل prev_escaped")
}

/// احسب قناع الخطأ البتّي (8-بت) لبايت واحد `curr` ضمن خوارزمية **Keiser-Lemire 3-LUT**
/// بالاعتماد على البايتات الثلاثة السابقة (`prev1` الأحدث، ثم `prev2`، ثم `prev3`).
///
/// العقد المطلوب (بتّات قناع الخطأ الثمانية):
/// - `0x00`: الانتقال صالح عند هذا الموضع.
/// - البت `0` (`TOO_SHORT`): بايت بادئ لم يتبعه بايت استمرار (`10xxxxxx`).
/// - البت `1` (`TOO_LONG`): بايت `ASCII` متبوع ببايت استمرار.
/// - البت `2` (`OVERLONG_3`): ترميز 3 بايتات مفرط الطول (`0xE0` متبوعًا بـ `0x80..=0x9F`).
/// - البت `3` (`TOO_LARGE`): نقطة فوق `U+10FFFF` (`0xF4` متبوعًا بـ `0x90..=0xBF` أو `0xF5..=0xFF` مع `0x90..=0xBF`).
/// - البت `4` (`SURROGATE`): بديل `UTF-16` غير قانوني (`0xED` متبوعًا بـ `0xA0..=0xBF`).
/// - البت `5` (`OVERLONG_2`): ترميز بايتين مفرط الطول (`0xC0..=0xC1` متبوعًا بـ `0x80..=0xBF`).
/// - البت `6` (`OVERLONG_4_OR_TOO_LARGE_1000`): ترميز 4 بايتات مفرط الطول (`0xF0` مع `0x80..=0x8F`) أو `0xF5..=0xFF` مع `0x80..=0x8F`.
/// - البت `7` (`TWO_CONTS`): بايتا استمرار متتاليان دون بادئ 3 أو 4 بايتات، أو غياب بايت الاستمرار الثالث/الرابع المتوقع.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn utf8_3lut_step(prev1: u8, prev2: u8, prev3: u8, curr: u8) -> u8 {
    todo!("نفّذ خطوة Keiser-Lemire 3-LUT بإرجاع قناع الخطأ البتّي ذي البتات الثمانية")
}

/// تحقّق من صلاحية `UTF-8` بخوارزمية **Keiser-Lemire 3-LUT** المحمولة (دون `unsafe` ودون استدعاء `std::str::from_utf8`).
///
/// العقد المطلوب:
/// - اعتمد على [`utf8_3lut_step`] في فحص التسلسلات غير الـ `ASCII` مع مسار سريع لكتل `ASCII` النقية
///   وكشف أي تسلسل متعدد البايتات مبتور سبق الكتلة.
/// - ارفض جميع الترميزات المفرطة الطول (`Overlong`)، وبدائل `UTF-16` (`U+D800..=U+DFFF`)،
///   والنقاط فوق `U+10FFFF`، وبايتات الاستمرار اليتيمة، والتسلسلات المبتورة عند حدود الكتل أو نهاية المدخل.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn validate_utf8_3lut(input: &[u8]) -> bool {
    todo!("نفّذ مُحقِّق UTF-8 بخوارزمية Keiser-Lemire 3-LUT ومسار ASCII السريع")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eq_mask_u64_matches_all_256_patterns_and_edge_targets() {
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

        // قيم الحد: 0x00 و 0x7F و 0x80 و 0xFF
        let edge_word = u64::from_le_bytes([0x00, 0x01, 0x7F, 0x80, 0xFF, 0x00, 0x7F, 0xFF]);
        assert_eq!(eq_mask_u64(edge_word, 0x00), 0b0010_0001);
        assert_eq!(eq_mask_u64(edge_word, 0x7F), 0b0100_0100);
        assert_eq!(eq_mask_u64(edge_word, 0x80), 0b0000_1000);
        assert_eq!(eq_mask_u64(edge_word, 0xFF), 0b1001_0000);

        // اختبارات تراجع شاملة لفخ الاستلاف بين المسارات المتجاورة (Mycroft borrow trap)
        for target in [0x00u8, 0x22, 0x2C, 0x7F, 0x80, 0xFE, 0xFF] {
            for neighbor in [
                target ^ 1,
                target.wrapping_add(1),
                target.wrapping_sub(1),
                0x00,
                0xFF,
            ] {
                if neighbor == target {
                    continue;
                }
                let bytes = [
                    target, neighbor, neighbor, target, neighbor, target, neighbor, neighbor,
                ];
                let word = u64::from_le_bytes(bytes);
                assert_eq!(
                    eq_mask_u64(word, target),
                    0b0010_1001,
                    "borrow leak for target={target:#04x}, neighbor={neighbor:#04x}"
                );
            }
        }

        // فحص ثوابت المصدر: منع الالتفاف بحلقة بايت ببايت أو تحويل word إلى مصفوفة بايتات داخل eq_mask_u64
        let prod_src = strip_comments_and_tests(include_str!("swar_parsers.rs"));
        let body = extract_fn_body(&prod_src, "eq_mask_u64")
            .expect("يجب أن تبقى الدالة eq_mask_u64 معرّفة في swar_parsers.rs");
        for forbidden in ["for", "while", "loop"] {
            assert!(
                !contains_keyword(body, forbidden),
                "يُمنع استخدام حلقة `{forbidden}` داخل eq_mask_u64؛ نفّذ مقارنة SWAR متوازية على u64"
            );
        }
        for byte_conv in ["to_le_bytes", "to_be_bytes", "to_ne_bytes"] {
            assert!(
                !body.contains(byte_conv),
                "يُمنع تفكيك word عبر `{byte_conv}` داخل eq_mask_u64"
            );
        }
    }

    #[test]
    fn prefix_xor_matches_scalar_reference_for_all_u8() {
        for mask in 0u8..=255 {
            let mut expected = 0u8;
            let mut parity = 0u8;
            for bit in 0..8 {
                parity ^= (mask >> bit) & 1;
                expected |= parity << bit;
            }
            assert_eq!(prefix_xor(mask), expected, "mismatch for mask={mask:#010b}");
        }

        let prod_src = strip_comments_and_tests(include_str!("swar_parsers.rs"));
        let body = extract_fn_body(&prod_src, "prefix_xor")
            .expect("يجب أن تبقى الدالة prefix_xor معرّفة في swar_parsers.rs");
        for forbidden in ["for", "while", "loop"] {
            assert!(
                !contains_keyword(body, forbidden),
                "يُمنع استخدام حلقة `{forbidden}` داخل prefix_xor؛ نفّذها بلا تفرّع"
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
        assert!(
            body.contains("eq_mask_u64") && body.contains("prefix_xor"),
            "يجب أن تعتمد count_structural_commas على بدائيات SWAR (eq_mask_u64 و prefix_xor) بدل حلقة بايت ساذجة"
        );
    }

    #[test]
    fn compute_escaped_mask_u64_handles_escaped_quotes_runs_and_64_byte_carry() {
        let mut prev = 0u64;
        let esc_single = compute_escaped_mask_u64(1u64 << 0, &mut prev);
        assert_eq!(esc_single, 1u64 << 1);
        assert_eq!((1u64 << 1) & !esc_single, 0);
        assert_eq!(prev, 0);

        let mut prev_runs = 0u64;
        let bs_runs = (0b11u64 << 4) | (0b111u64 << 10);
        let esc_runs = compute_escaped_mask_u64(bs_runs, &mut prev_runs);
        assert_eq!(esc_runs, (1u64 << 5) | (1u64 << 11) | (1u64 << 13));
        assert_eq!((1u64 << 6) & !esc_runs, 1u64 << 6);
        assert_eq!((1u64 << 13) & !esc_runs, 0);
        assert_eq!(prev_runs, 0);

        let mut carry = 0u64;
        let esc_block0 = compute_escaped_mask_u64(0b111u64 << 61, &mut carry);
        assert_eq!(esc_block0, 1u64 << 62);
        assert_eq!(carry, 1);

        let esc_block1 = compute_escaped_mask_u64(1u64 << 0, &mut carry);
        assert_eq!(esc_block1, 1u64 << 0);
        assert_eq!((1u64 << 1) & !esc_block1, 1u64 << 1);
        assert_eq!(carry, 0);

        let mut even_carry = 0u64;
        let esc_even_end = compute_escaped_mask_u64(0b11u64 << 62, &mut even_carry);
        assert_eq!(esc_even_end, 1u64 << 63);
        assert_eq!(even_carry, 0);

        let mut all_bs_carry = 0u64;
        let esc_all_even = compute_escaped_mask_u64(u64::MAX, &mut all_bs_carry);
        assert_eq!(esc_all_even, 0xAAAA_AAAA_AAAA_AAAA);
        assert_eq!(all_bs_carry, 0);

        let mut all_bs_with_prev = 1u64;
        let esc_all_odd = compute_escaped_mask_u64(u64::MAX, &mut all_bs_with_prev);
        assert_eq!(esc_all_odd, 0x5555_5555_5555_5555);
        assert_eq!(all_bs_with_prev, 1);

        let prod_src = strip_comments_and_tests(include_str!("swar_parsers.rs"));
        let body = extract_fn_body(&prod_src, "compute_escaped_mask_u64")
            .expect("يجب أن تبقى الدالة compute_escaped_mask_u64 معرّفة في swar_parsers.rs");
        for forbidden in ["for", "while", "loop"] {
            assert!(
                !contains_keyword(body, forbidden),
                "يُمنع استخدام حلقة `{forbidden}` داخل compute_escaped_mask_u64؛ نفّذها بلا تفرّع"
            );
        }
    }

    #[test]
    fn validate_utf8_3lut_accepts_ascii_fast_path_and_valid_multibyte() {
        let valid_cases: &[&[u8]] = &[
            b"",
            b"hello world",
            &[b'A'; 96],
            "مرحبا بكم في هندسة الأداء بلغة Rust!".as_bytes(),
            "🚀🔒⚡ 日本語 العربية Ελληνικά".as_bytes(),
            "\u{007F}\u{0080}\u{07FF}\u{0800}\u{D7FF}\u{E000}\u{FFFF}\u{10000}\u{10FFFF}"
                .as_bytes(),
        ];
        for &case in valid_cases {
            assert!(validate_utf8_3lut(case), "expected valid: {case:02X?}");
        }

        // التحقق من إرجاع قناع خطأ صفري في خطوة Keiser-Lemire 3-LUT للانتقالات الصالحة
        assert_eq!(utf8_3lut_step(b'a', 0, 0, b'b'), 0x00);
        assert_eq!(utf8_3lut_step(0xC2, 0, 0, 0x80), 0x00);
        assert_eq!(utf8_3lut_step(0x82, 0xE2, 0, 0xAC), 0x00);
        assert_eq!(utf8_3lut_step(0x9A, 0x9F, 0xF0, 0x80), 0x00);

        // فحص ثوابت المصدر: منع التفاف std::str::from_utf8 واشتراط استخدام utf8_3lut_step
        let prod_src = strip_comments_and_tests(include_str!("swar_parsers.rs"));
        assert!(
            !prod_src.contains("from_utf8"),
            "يُمنع استدعاء from_utf8 داخل swar_parsers.rs؛ يجب تنفيذ خوارزمية Keiser-Lemire 3-LUT فعليًا"
        );
        let validate_body = extract_fn_body(&prod_src, "validate_utf8_3lut")
            .expect("يجب أن تبقى الدالة validate_utf8_3lut معرّفة في swar_parsers.rs");
        assert!(
            validate_body.contains("utf8_3lut_step"),
            "يجب أن تعتمد validate_utf8_3lut على utf8_3lut_step"
        );
    }

    #[test]
    fn validate_utf8_3lut_rejects_overlong_encodings() {
        let overlongs: &[&[u8]] = &[
            &[0xC0, 0x80],
            &[0xC1, 0xBF],
            &[0xE0, 0x80, 0x80],
            &[0xE0, 0x9F, 0xBF],
            &[0xF0, 0x80, 0x80, 0x80],
            &[0xF0, 0x8F, 0xBF, 0xBF],
        ];
        for &case in overlongs {
            assert!(!validate_utf8_3lut(case), "expected overlong: {case:02X?}");
        }

        // التحقق من بتّات الخطأ الدقيقة لـ Overlong في Keiser-Lemire 3-LUT:
        // OVERLONG_2 (1 << 5 = 0x20), OVERLONG_3 (1 << 2 = 0x04), OVERLONG_4_OR_TOO_LARGE_1000 (1 << 6 = 0x40)
        assert_eq!(utf8_3lut_step(0xC0, 0, 0, 0x80), 1 << 5);
        assert_eq!(utf8_3lut_step(0xC1, 0, 0, 0xBF), 1 << 5);
        assert_eq!(utf8_3lut_step(0xE0, 0, 0, 0x80), 1 << 2);
        assert_eq!(utf8_3lut_step(0xE0, 0, 0, 0x9F), 1 << 2);
        assert_eq!(utf8_3lut_step(0xF0, 0, 0, 0x80), 1 << 6);
        assert_eq!(utf8_3lut_step(0xF0, 0, 0, 0x8F), 1 << 6);
    }

    #[test]
    fn validate_utf8_3lut_rejects_surrogates_and_out_of_range() {
        let invalid: &[&[u8]] = &[
            &[0xED, 0xA0, 0x80],
            &[0xED, 0xAD, 0xBF],
            &[0xED, 0xB0, 0x80],
            &[0xED, 0xBF, 0xBF],
            &[0xF4, 0x90, 0x80, 0x80],
            &[0xF5, 0x80, 0x80, 0x80],
            &[0xFF],
            &[0x80],
            &[0xBF],
            &[b'a', 0x80],
            &[0xC2, 0x80, 0x80],
        ];
        for &case in invalid {
            assert!(!validate_utf8_3lut(case), "expected invalid: {case:02X?}");
        }

        // التحقق من بتّات الخطأ الدقيقة للبدائل والنطاق الزائد والاستمرار اليتيم في Keiser-Lemire 3-LUT:
        // SURROGATE (1 << 4 = 0x10), TOO_LARGE (1 << 3 = 0x08), OVERLONG_4_OR_TOO_LARGE_1000 (1 << 6 = 0x40),
        // TOO_LONG (1 << 1 = 0x02), TWO_CONTS (1 << 7 = 0x80)
        assert_eq!(utf8_3lut_step(0xED, 0, 0, 0xA0), 1 << 4);
        assert_eq!(utf8_3lut_step(0xED, 0, 0, 0xBF), 1 << 4);
        assert_eq!(utf8_3lut_step(0xF4, 0, 0, 0x90), 1 << 3);
        assert_eq!(utf8_3lut_step(0xF5, 0, 0, 0x80), 1 << 6);
        assert_eq!(utf8_3lut_step(b'a', 0, 0, 0x80), 1 << 1);
        assert_eq!(utf8_3lut_step(0x80, 0xC2, 0, 0x80), 1 << 7);
    }

    #[test]
    fn validate_utf8_3lut_rejects_truncated_and_cross_block_sequences() {
        let truncated: &[&[u8]] = &[
            &[0xC2],
            &[0xE2, 0x82],
            &[0xF0, 0x9F, 0x9A],
            &[0xC2, b'a'],
            &[0xE2, 0x82, b'a'],
            &[0xF0, 0x9F, 0x9A, b'a'],
        ];
        for &case in truncated {
            assert!(!validate_utf8_3lut(case), "expected truncated: {case:02X?}");
        }

        for prefix_len in [29usize, 30, 31, 32, 62, 63] {
            let mut valid_cross = vec![b'x'; prefix_len];
            valid_cross.extend_from_slice("🚀".as_bytes());
            valid_cross.extend_from_slice(&[b'y'; 40]);
            assert!(validate_utf8_3lut(&valid_cross));

            let mut broken_cross = vec![b'x'; prefix_len];
            broken_cross.extend_from_slice(&[0xF0, 0x9F, 0x9A]);
            broken_cross.extend_from_slice(&[b'y'; 40]);
            assert!(!validate_utf8_3lut(&broken_cross));
        }

        // التحقق من بتّات الخطأ الدقيقة للتسلسلات المبتورة:
        // TOO_SHORT (1 << 0 = 0x01) و غياب بايت الاستمرار الثالث/الرابع (TWO_CONTS = 1 << 7 = 0x80)
        assert_eq!(utf8_3lut_step(0xC2, 0, 0, b'a'), 1 << 0);
        assert_eq!(utf8_3lut_step(0x82, 0xE2, 0, b'a'), 1 << 7);
        assert_eq!(utf8_3lut_step(0x9A, 0x9F, 0xF0, b'a'), 1 << 7);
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
