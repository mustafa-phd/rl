use super::*;

/// تنفيذ مرجعي بت-ببت للتحقّق التفاضلي من جدول البحث المحسوب وقت الترجمة.
fn crc32_ieee_bitwise_ref(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32_IEEE_POLY & mask);
        }
    }
    !crc
}

#[test]
fn standard_ieee_test_vectors() {
    // متجه الاختبار القياسي وفق IEEE 802.3 / ISO 3309 / RFC 1952 (GZIP) / PNG
    assert_eq!(crc32_ieee(b""), 0x0000_0000);
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32_ieee(b"IEND"), 0xAE42_6082);
    assert_eq!(crc32_ieee(&[0x00]), 0xD202_EF8D);
    assert_eq!(crc32_ieee(&[0xFF]), 0xFF00_0000);
    assert_eq!(
        crc32_ieee(b"The quick brown fox jumps over the lazy dog"),
        0x414F_A339
    );
}

#[test]
fn const_eval_works_at_compile_time() {
    const EMPTY_CRC: u32 = crc32_ieee(b"");
    const CHECK_VALUE: u32 = crc32_ieee(b"123456789");
    const PNG_IEND_CRC: u32 = crc32_ieee(b"IEND");

    assert_eq!(EMPTY_CRC, 0x0000_0000);
    assert_eq!(CHECK_VALUE, 0xCBF4_3926);
    assert_eq!(PNG_IEND_CRC, 0xAE42_6082);
}

#[test]
fn streaming_updates_match_one_shot_across_all_splits() {
    let input = b"123456789";
    let expected = crc32_ieee(input);
    assert_eq!(expected, 0xCBF4_3926);

    for split in 0..=input.len() {
        let mut hasher = Crc32Ieee::default();
        hasher.update(&input[..split]);
        hasher.update(&[]);
        hasher.update(&input[split..]);
        assert_eq!(hasher.finalize(), expected, "mismatch at split={split}");
    }

    // تحديث بايت ببايت مع أخذ لقطة متوسطة بفضل Copy
    let mut by_byte = Crc32Ieee::new();
    for &b in input {
        by_byte.update(&[b]);
    }
    assert_eq!(by_byte.finalize(), expected);
    assert_eq!(by_byte.finalize(), expected);
}

#[test]
fn table_implementation_matches_bitwise_reference() {
    for byte in 0u8..=u8::MAX {
        let slice = [byte];
        assert_eq!(
            crc32_ieee(&slice),
            crc32_ieee_bitwise_ref(&slice),
            "single-byte mismatch for {byte:#04x}"
        );
    }

    let mut payload = [0u8; 257];
    for (idx, slot) in payload.iter_mut().enumerate() {
        *slot = ((idx * 37 + 13) & 0xFF) as u8;
    }
    assert_eq!(crc32_ieee(&payload), crc32_ieee_bitwise_ref(&payload));
}
