//! # وحدة ماسحات `SWAR` ومُحقِّق `UTF-8` بـ 3 جداول بحث (`swar_parsers` — درس 8.5)
//!
//! تغطي هذه الوحدة خمس لبنات محمولة بلا `unsafe`:
//! 1. [`eq_mask_u64`]: اختبار التطابق البايتي بلا استلاف (`borrow-free SWAR`) مع `movemask`.
//! 2. [`prefix_xor`]: حساب قناع «داخل الاقتباس» بلا تفرّع.
//! 3. [`count_structural_commas`]: عدّ الفواصل الهيكلية خارج الاقتباس عبر كتل 8 بايت وتقنيع الذيل.
//! 4. [`compute_escaped_mask_u64`]: خوارزمية `simdjson` لسلاسل `\` الزوجية/الفردية عبر حدود 64 بايت.
//! 5. [`validate_utf8_3lut`]: مُحقِّق `UTF-8` المحمول بخوارزمية Keiser-Lemire 3-LUT مع مسار ASCII السريع.

/// قناع 8-بت يضيء البت `i` (`1`) إذا ساوى البايت `i` في `word` (بترتيب Little-Endian) القيمة `target`.
///
/// تلميح (`SWAR` محمول بلا استلاف بين البايتات، يعمل على `x86_64` و `ARM64`):
/// - `LO = 0x0101_0101_0101_0101u64`, `MASK_7F = 0x7F7F_7F7F_7F7F_7F7Fu64`
/// - `MOVEMASK = 0x0002_0408_1020_4081u64`
/// - احسب `x = word ^ (LO * u64::from(target))` ثم
///   `z = !(((x & MASK_7F) + MASK_7F) | x | MASK_7F)`
///   ثم `(z.wrapping_mul(MOVEMASK) >> 56) as u8`.
#[allow(unused_variables)]
pub fn eq_mask_u64(word: u64, target: u8) -> u8 {
    todo!("نفّذ اختبار التطابق البايتي بلا استلاف (SWAR) مع movemask")
}

/// حساب قناع «داخل الاقتباس» بلا تفرّع عبر XOR التراكمي (`prefix_xor`).
///
/// كل بت `1` في `mask` يقلب حالة جميع البتات الأعلى منه داخل الكتلة:
/// `m ^= m << 1; m ^= m << 2; m ^= m << 4;`
#[allow(unused_variables)]
pub fn prefix_xor(mask: u8) -> u8 {
    todo!("نفّذ prefix_xor بثلاث إزاحات XOR (1 و 2 و 4)")
}

/// عدّ الفواصل الهيكلية `,` الواقعة **خارج** علامات الاقتباس البسيطة `"..."` (دون تهريب `\`).
///
/// المطلوب:
/// 1. قسّم `input` إلى كتل 8 بايت (`chunks(8)` أو `as_chunks::<8>()`).
/// 2. للذيل الأقصر من 8 بايت: انسخه إلى `[0u8; 8]` واستخدم القناع `valid = (1u8 << len) - 1`.
/// 3. احسب قناع الاقتباس `quotes = eq_mask_u64(word, b'"') & valid`
///    ثم `in_str_mask = prefix_xor(quotes) ^ in_str`.
/// 4. رحّل حالة الاقتباس للكتلة التالية بلا تفرّع: `in_str = ((in_str_mask as i8) >> 7) as u8`.
/// 5. اجمع `(eq_mask_u64(word, b',') & valid & !in_str_mask).count_ones() as usize`.
#[allow(unused_variables)]
pub fn count_structural_commas(input: &[u8]) -> usize {
    todo!("ادمج eq_mask_u64 و prefix_xor وترحيل in_str وتقنيع الذيل valid")
}

/// احسب قناع البايتات المُهرَّبة بعد `\` بلا تفرّع على كتلة 64 بايت مع ترحيل الحالة عبر الحدود
/// (`simdjson` odd/even run algorithm — مطابق لدرس 8.5 و `scanner.rs`).
///
/// المطلوب:
/// - `bs_mask`: قناع بتّي لمواضع الشرطة المائلة `\` داخل كتلة 64 بايت.
/// - `prev_escaped`: يحمل `0` أو `1` من الكتلة السابقة (`1` يعني أن الكتلة السابقة انتهت بسلسلة `\`
///   فردية الطول، وبالتالي فالبت `0` من الكتلة الحالية مُهرَّب).
/// - حيّد البت 0 المرحَّل: `let bs = bs_mask & !prev;`، ثم اعزل بدايات السلاسل `starts = bs & !(bs << 1)`.
/// - افصل البدايات الزوجية (`EVEN_BITS = 0x5555_5555_5555_5555`) والفردية (`ODD_BITS = 0xAAAA_AAAA_AAAA_AAAA`)،
///   واستخدم `wrapping_add` / `overflowing_add` لإشعال سلاسل الحمل وتحديث `*prev_escaped = u64::from(odd_overflow)`.
/// - أعد `(((even_carries ^ bs) & ODD_BITS) | ((odd_carries ^ bs) & EVEN_BITS)) | prev`.
#[allow(unused_variables)]
pub fn compute_escaped_mask_u64(bs_mask: u64, prev_escaped: &mut u64) -> u64 {
    todo!(
        "نفّذ خوارزمية simdjson لسلاسل الشرطات المائلة الزوجية/الفردية عبر overflowing_add وترحيل prev_escaped"
    )
}

/// تحقّق من صلاحية `UTF-8` بخوارزمية **Keiser-Lemire 3-LUT** المحمولة (دون `unsafe` ودون استدعاء `str::from_utf8`).
///
/// المطلوب (مطابق لـ `examples/level-08-performance/src/utf8.rs`):
/// - عالج المدخل بكتل 32 بايت مع مسار سريع لكتل `ASCII` النقية (`block.iter().all(|&b| b < 0x80)`):
///   إذا كانت الكتلة `ASCII` نقية ولكن يوجد تسلسل غير مكتمل من الكتلة السابقة (`prev1 >= 0xC0 || prev2 >= 0xE0 || prev3 >= 0xF0`)،
///   فأضف خطأ `TOO_SHORT`.
/// - للكتل غير النقية، طبّق الجداول الثلاثة (`BYTE_1_HIGH[prev1 >> 4]`, `BYTE_1_LOW[prev1 & 0x0F]`,
///   `BYTE_2_HIGH[curr >> 4]`) مع `XOR` للبت `TWO_CONTS` (`1 << 7`) عندما يكون `prev2 >= 0xE0 || prev3 >= 0xF0`.
/// - ارفض الترميزات المفرطة الطول (`Overlong`: `C0..C1`، `E0 80..9F`، `F0 80..8F`)، بدائل `UTF-16`
///   (`ED A0..BF`)، القيم فوق `U+10FFFF` (`F4 90..BF`، `F5..FF`)، بايتات الاستمرار اليتيمة، والتسلسلات المبتورة.
#[allow(unused_variables)]
pub fn validate_utf8_3lut(input: &[u8]) -> bool {
    todo!("نفّذ خوارزمية Keiser-Lemire 3-LUT المحمولة مع مسار ASCII السريع وفحص التسلسلات المبتورة")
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

        // التحقق من قيمتي الحد 0x00 و 0xFF
        let zero_word = u64::from_le_bytes([0, 1, 0, 255, 0, 0, 2, 0]);
        assert_eq!(eq_mask_u64(zero_word, 0x00), 0b1011_0101);
        assert_eq!(eq_mask_u64(zero_word, 0xFF), 0b0000_1000);

        // اختبار تراجع فخّ استلاف Mycroft: `','` (0x2C) متبوعة بـ `'-'` (0x2D == ',' ^ 1)
        // صيغة Mycroft تُضيء البت 3 كذبًا (0b0000_1100)، بينما الصيغة الخالية من الاستلاف تضيء البت 2 فقط
        let mycroft_trap = u64::from_le_bytes(*b"[1,-2]  ");
        assert_eq!(eq_mask_u64(mycroft_trap, b','), 0b0000_0100);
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
    }

    #[test]
    fn count_structural_commas_handles_quotes_chunks_and_unaligned_tails() {
        // مدخل فارغ وذيول أقصر من 8 بايت
        assert_eq!(count_structural_commas(b""), 0);
        assert_eq!(count_structural_commas(b","), 1);
        assert_eq!(count_structural_commas(b"a,b,c"), 2);
        assert_eq!(count_structural_commas(b"\"a,b\",c"), 1);

        // كتلة 8 بايت بالضبط
        assert_eq!(count_structural_commas(b"a,\"b,c\","), 2);

        // اقتباس يعبر حدّ كتلة 8 بايت (ترحيل حالة in_str عبر الكتل)
        let cross_chunk = b"123456\"a,b,c,d\"7,8,9";
        assert_eq!(count_structural_commas(cross_chunk), 2);

        // كتل متعددة مع عدة أزواج اقتباس وذيل غير محاذٍ
        let multi = br#"k1,"v1,v2",k2,"long,value,across,eight,bytes",k3,k4"#;
        assert_eq!(count_structural_commas(multi), 5);

        // اقتباس غير مغلق يمتد إلى الذيل (< 8 بايت)
        let unterminated = b"a,b,\"c,d,e,f,g";
        assert_eq!(count_structural_commas(unterminated), 2);

        // اختبار تراجع فخّ استلاف Mycroft: `"#` (`0x22`, `0x23`) في الكتلة 0 و `,-` (`0x2C`, `0x2D`) في الكتلة 1
        assert_eq!(count_structural_commas(br##"{"a":"#{,}"},-1,-2"##), 2);
    }

    #[test]
    fn compute_escaped_mask_u64_handles_escaped_quotes_runs_and_64_byte_carry() {
        // 1) اقتباس مُهرَّب `\"`: الشرطة عند البت 0 تُهرِّب الاقتباس عند البت 1
        let mut prev = 0u64;
        let bs_single = 1u64 << 0;
        let quote_after_single = 1u64 << 1;
        let esc_single = compute_escaped_mask_u64(bs_single, &mut prev);
        assert_eq!(esc_single, 1u64 << 1);
        assert_eq!(quote_after_single & !esc_single, 0);
        assert_eq!(prev, 0);

        // 2) شرطتان متتاليتان `\\"`: الأولى تُهرِّب الثانية (بت 5)، ولا تُهرِّب الاقتباس (بت 6)
        //    وثلاث شرطات `\\\"` عند 10..=12 تُهرِّب بت 11 وبت 13 (الاقتباس)
        let mut prev_runs = 0u64;
        let bs_runs = (0b11u64 << 4) | (0b111u64 << 10);
        let esc_runs = compute_escaped_mask_u64(bs_runs, &mut prev_runs);
        assert_eq!(esc_runs, (1u64 << 5) | (1u64 << 11) | (1u64 << 13));
        assert_eq!((1u64 << 6) & !esc_runs, 1u64 << 6); // الاقتباس بعد `\\` غير مُهرَّب
        assert_eq!((1u64 << 13) & !esc_runs, 0); // الاقتباس بعد `\\\` مُهرَّب
        assert_eq!(prev_runs, 0);

        // 3) عبور حد 64 بايت بسلسلة فردية: 3 شرطات `\\\` عند البتات 61..=63 ترحّل prev=1 للكتلة التالية
        let mut carry = 0u64;
        let esc_block0 = compute_escaped_mask_u64(0b111u64 << 61, &mut carry);
        assert_eq!(esc_block0, 1u64 << 62);
        assert_eq!(carry, 1);

        // الكتلة التالية تبدأ بـ `\"` (بت 0 = `\` وبت 1 = `"`): البت 0 مُهرَّب بواسطة carry=1 فلا يهرّب البت 1!
        let esc_block1 = compute_escaped_mask_u64(1u64 << 0, &mut carry);
        assert_eq!(esc_block1, 1u64 << 0);
        assert_eq!((1u64 << 1) & !esc_block1, 1u64 << 1);
        assert_eq!(carry, 0);

        // 4) عبور حد 64 بايت بسلسلة زوجية (`\\` عند 62..=63): لا يرحّل carry للكتلة التالية
        let mut even_carry = 0u64;
        let esc_even_end = compute_escaped_mask_u64(0b11u64 << 62, &mut even_carry);
        assert_eq!(esc_even_end, 1u64 << 63);
        assert_eq!(even_carry, 0);

        // 5) كتلة كاملة من 64 شرطة مائلة (`u64::MAX`): طول 64 زوجي مع prev=0، وفردي فعليًا (63) مع prev=1
        let mut all_bs_carry = 0u64;
        let esc_all_even = compute_escaped_mask_u64(u64::MAX, &mut all_bs_carry);
        assert_eq!(esc_all_even, 0xAAAA_AAAA_AAAA_AAAA);
        assert_eq!(all_bs_carry, 0);

        let mut all_bs_with_prev = 1u64;
        let esc_all_odd = compute_escaped_mask_u64(u64::MAX, &mut all_bs_with_prev);
        assert_eq!(esc_all_odd, 0x5555_5555_5555_5555);
        assert_eq!(all_bs_with_prev, 1);
    }

    #[test]
    fn validate_utf8_3lut_accepts_ascii_fast_path_and_valid_multibyte() {
        let valid_cases: &[&[u8]] = &[
            b"",
            b"hello world",
            &[b'A'; 96], // عدة كتل 32 بايت ASCII نقية
            "مرحبا بكم في هندسة الأداء بلغة Rust!".as_bytes(),
            "🚀🔒⚡ 日本語 العربية Ελληνικά".as_bytes(),
            // حدود نقاط الترميز الصالحة
            "\u{007F}\u{0080}\u{07FF}\u{0800}\u{D7FF}\u{E000}\u{FFFF}\u{10000}\u{10FFFF}"
                .as_bytes(),
        ];
        for &case in valid_cases {
            assert!(validate_utf8_3lut(case), "expected valid: {case:02X?}");
        }
    }

    #[test]
    fn validate_utf8_3lut_rejects_overlong_encodings() {
        let overlongs: &[&[u8]] = &[
            &[0xC0, 0x80],             // Overlong 2-byte (NUL)
            &[0xC1, 0xBF],             // Overlong 2-byte
            &[0xE0, 0x80, 0x80],       // Overlong 3-byte
            &[0xE0, 0x9F, 0xBF],       // Overlong 3-byte
            &[0xF0, 0x80, 0x80, 0x80], // Overlong 4-byte
            &[0xF0, 0x8F, 0xBF, 0xBF], // Overlong 4-byte
        ];
        for &case in overlongs {
            assert!(!validate_utf8_3lut(case), "expected overlong: {case:02X?}");
        }
    }

    #[test]
    fn validate_utf8_3lut_rejects_surrogates_and_out_of_range() {
        let invalid: &[&[u8]] = &[
            &[0xED, 0xA0, 0x80],       // U+D800 surrogate
            &[0xED, 0xBF, 0xBF],       // U+DFFF surrogate
            &[0xF4, 0x90, 0x80, 0x80], // U+110000 (> U+10FFFF)
            &[0xF5, 0x80, 0x80, 0x80], // F5..FF
            &[0xFF],                   // بايت غير قانوني
            &[0x80],                   // بايت استمرار يتيم
            &[0xBF],                   // بايت استمرار يتيم
            &[b'a', 0x80],             // ASCII متبوع ببايت استمرار
            &[0xC2, 0x80, 0x80],       // بايت استمرار زائد
        ];
        for &case in invalid {
            assert!(!validate_utf8_3lut(case), "expected invalid: {case:02X?}");
        }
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

        // عبور حدود 32 و 64 بايت متبوعًا بكتلة ASCII نقية (يختبر ترحيل الحالة إلى المسار السريع)
        for prefix_len in [29usize, 30, 31, 32, 62, 63] {
            let mut valid_cross = vec![b'x'; prefix_len];
            valid_cross.extend_from_slice("🚀".as_bytes());
            valid_cross.extend_from_slice(&[b'y'; 40]);
            assert!(validate_utf8_3lut(&valid_cross));

            let mut broken_cross = vec![b'x'; prefix_len];
            broken_cross.extend_from_slice(&[0xF0, 0x9F, 0x9A]); // مبتور قبل ASCII
            broken_cross.extend_from_slice(&[b'y'; 40]);
            assert!(!validate_utf8_3lut(&broken_cross));
        }
    }
}
