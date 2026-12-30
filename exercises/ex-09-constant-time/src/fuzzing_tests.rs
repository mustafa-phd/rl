use super::*;

#[test]
fn fuzz_parse_tlv_decodes_empty_and_multi_record_streams() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("fuzzing.rs"))
        .expect("fuzzing.rs must parse cleanly");
    ast.assert_non_exhaustive("src/fuzzing.rs", &["TlvError", "DenylistError"])
        .expect("حارس #[non_exhaustive] على TlvError و DenylistError");

    assert_eq!(fuzz_parse_tlv(b""), Ok(Vec::new()));

    // سجلان: (0x0A, [0xCA, 0xFE]) ثم (0x0B, [])
    let stream = [0x0A, 0x00, 0x02, 0xCA, 0xFE, 0x0B, 0x00, 0x00];
    assert_eq!(
        fuzz_parse_tlv(&stream),
        Ok(vec![
            TlvRecord {
                tag: 0x0A,
                value: &[0xCA, 0xFE],
            },
            TlvRecord {
                tag: 0x0B,
                value: &[],
            },
        ])
    );

    // سجل بطول >= 256 بايت (300 = 0x012C بترتيب Big-Endian) متبوعًا بسجل لاحق لمنع اقتطاع الطول لبايت واحد
    let big_payload = [0xABu8; 300];
    let mut big_stream = Vec::with_capacity(3 + big_payload.len() + 4);
    big_stream.push(0x0C);
    big_stream.extend_from_slice(&(big_payload.len() as u16).to_be_bytes());
    big_stream.extend_from_slice(&big_payload);
    big_stream.extend_from_slice(&[0x0D, 0x00, 0x01, 0x42]);
    assert_eq!(
        fuzz_parse_tlv(&big_stream),
        Ok(vec![
            TlvRecord {
                tag: 0x0C,
                value: &big_payload,
            },
            TlvRecord {
                tag: 0x0D,
                value: &[0x42],
            },
        ])
    );
}

#[test]
fn fuzz_parse_tlv_regression_corpus_rejects_truncated_and_overflowing_inputs() {
    // عينات تراجع مماثلة لملفات fuzz/artifacts/crash-*
    let crash_samples: &[&[u8]] = &[
        &[0x01],                         // ترويسة من بايت واحد
        &[0x01, 0x00],                   // ترويسة من بايتين
        &[0x01, 0xFF, 0xFF, 0xAA],       // طول u16::MAX (65535) مع بايت واحد فقط
        &[0x01, 0x00, 0x01, 0xAA, 0x02], // سجل أول سليم يتبعه سجل ثانٍ مقطوع
    ];
    for sample in crash_samples {
        assert_eq!(fuzz_parse_tlv(sample), Err(TlvError::Truncated));
    }
}

#[test]
fn fuzz_parse_tlv_enforces_max_records_bound() {
    let mut ok_64 = Vec::with_capacity(MAX_TLV_RECORDS * 3);
    for i in 0..MAX_TLV_RECORDS {
        ok_64.extend_from_slice(&[i as u8, 0x00, 0x00]);
    }
    assert_eq!(fuzz_parse_tlv(&ok_64).unwrap().len(), MAX_TLV_RECORDS);

    let base_len = ok_64.len();

    // السجل 65 يُرفض بسقف TooManyRecords لمنع استنزاف الذاكرة
    ok_64.extend_from_slice(&[0xFF, 0x00, 0x00]);
    assert_eq!(fuzz_parse_tlv(&ok_64), Err(TlvError::TooManyRecords));
    ok_64.truncate(base_len);

    // حتى مع ترويسة ناقصة (1 أو 2 بايت) بعد 64 سجلًا سليمًا، يسبق TooManyRecords خطأ Truncated
    ok_64.push(0xFF);
    assert_eq!(fuzz_parse_tlv(&ok_64), Err(TlvError::TooManyRecords));
    ok_64.truncate(base_len);

    ok_64.extend_from_slice(&[0xFF, 0x00]);
    assert_eq!(fuzz_parse_tlv(&ok_64), Err(TlvError::TooManyRecords));
}

#[test]
fn unstructured_cursor_decodes_bounded_zero_copy_fields_without_panic() {
    let raw = [0x01, 0x02, 0x03, 0x05, b'a', b'b', b'c', b'd', b'e', 0xFF];
    let mut cur = UnstructuredCursor::new(&raw);
    assert_eq!(cur.remaining_len(), raw.len());
    assert_eq!(cur.take_u8(), Some(0x01));
    assert_eq!(cur.take_u16_be(), Some(0x0203));
    // requested len = 5, capped by max_len = 3 => returns 3 zero-copy bytes
    let slice = cur.take_bounded_bytes(3).expect("bounded slice");
    assert_eq!(slice, b"abc");
    assert_eq!(slice.as_ptr(), raw[4..7].as_ptr());

    let mut short = UnstructuredCursor::new(&[0x01]);
    assert_eq!(short.take_u16_be(), None);
    let mut empty = UnstructuredCursor::new(&[]);
    assert_eq!(empty.take_u8(), None);
    assert_eq!(empty.take_bounded_bytes(16), None);
}

#[test]
fn parse_crate_denylist_parses_zero_copy_and_enforces_cap_and_charset() {
    let doc = "# banned crates\n\n  bincode \nlegacy-ffi\n# comment\nmy-crate_2\n";
    let list = parse_crate_denylist(doc).expect("valid denylist");
    assert_eq!(list, vec!["bincode", "legacy-ffi", "my-crate_2"]);

    for bad in [
        "-leading-dash",
        "_leading_under",
        "UPPERCASE",
        "bad/path",
        "has space",
    ] {
        assert_eq!(
            parse_crate_denylist(bad),
            Err(DenylistError::InvalidEntry),
            "must reject invalid crate name {bad:?}"
        );
    }

    let too_many = (0..=MAX_DENYLIST_ENTRIES)
        .map(|i| format!("crate-{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        parse_crate_denylist(&too_many),
        Err(DenylistError::TooManyEntries)
    );
}
