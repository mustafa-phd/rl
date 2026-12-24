use super::*;

#[test]
fn checked_slice_and_endian_readers_handle_bounds_and_overflow() {
    let data = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    assert_eq!(checked_slice(&data, 2, 4), Ok(&data[2..6]));
    assert_eq!(
        checked_slice(&data, usize::MAX, 1),
        Err(BinaryParseError::OffsetOverflow)
    );
    assert_eq!(
        checked_slice(&data, 6, 4),
        Err(BinaryParseError::OutOfBounds)
    );

    assert_eq!(read_u16_le(&data, 0), Ok(0x0201));
    assert_eq!(read_u32_le(&data, 0), Ok(0x0403_0201));
    assert_eq!(read_u16_endian(&data, 0, true), Ok(0x0201));
    assert_eq!(read_u16_endian(&data, 0, false), Ok(0x0102));
    assert_eq!(read_u32_endian(&data, 0, true), Ok(0x0403_0201));
    assert_eq!(read_u32_endian(&data, 0, false), Ok(0x0102_0304));
    assert_eq!(read_u64_endian(&data, 0, true), Ok(0x0807_0605_0403_0201));
    assert_eq!(read_u64_endian(&data, 0, false), Ok(0x0102_0304_0506_0708));

    assert_eq!(read_u16_le(&data, 7), Err(BinaryParseError::Truncated));
    assert_eq!(
        read_u32_endian(&data, usize::MAX, true),
        Err(BinaryParseError::Truncated)
    );
    assert_eq!(
        read_u64_endian(&data, 1, false),
        Err(BinaryParseError::Truncated)
    );
}

#[test]
fn page_interval_4k_and_disjoint_validator_enforce_bounds_overflow_and_wx_isolation() {
    // نطاق فارغ (size == 0) لا يُنتج صفحة لكنه ما زال يتحقق من عدم فيضان الجمع
    assert_eq!(page_interval_4k(0x40_0200, 0, 0), Ok(None));

    // نطاقان متلامسان على حدود 4 KiB ([0x1000, 0x2000) و [0x2000, 0x3000)) ينجحان حتى بلا ترتيب
    let p0 = page_interval_4k(0x1000, 0x1000, 0).unwrap().unwrap();
    let p1 = page_interval_4k(0x2000, 0x1000, 1).unwrap().unwrap();
    assert_eq!(
        p0,
        PageInterval {
            page_start: 0x1000,
            page_end: 0x2000,
            index: 0,
        }
    );
    let mut touching = [p1, p0];
    assert_eq!(validate_disjoint_page_intervals(&mut touching), Ok(()));

    // نطاقان منفصلان بالبايت (0x1100..0x1140 و 0x1200..0x1240) على نفس صفحة 4 KiB يُرفضان
    let same_a = page_interval_4k(0x1100, 0x40, 3).unwrap().unwrap();
    let same_b = page_interval_4k(0x1200, 0x40, 1).unwrap().unwrap();
    let mut same_page = [same_a, same_b];
    assert_eq!(
        validate_disjoint_page_intervals(&mut same_page),
        Err(PageIntervalError::Overlap {
            first_index: 1,
            second_index: 3,
        })
    );

    // فيضان vaddr + size وفيضان التقريب لأعلى مضاعف 4 KiB
    assert_eq!(
        page_interval_4k(u64::MAX - 10, 20, 2),
        Err(PageIntervalError::VirtualAddressOverflow { index: 2 })
    );
    assert_eq!(
        page_interval_4k(u64::MAX - 0xFFF, 1, 4),
        Err(PageIntervalError::VirtualAddressOverflow { index: 4 })
    );
}

#[test]
fn page_interval_4k_u32_enforces_32bit_addition_and_page_rounding_bounds() {
    // نطاق فارغ (size == 0) لا يُنتج صفحة
    assert_eq!(page_interval_4k_u32(0xFFFF_F800, 0, 0), Ok(None));

    // آخر صفحة 4 KiB صالحة ضمن فضاء 32 بت ([0xFFFF_E000, 0xFFFF_F000)) تنجح
    assert_eq!(
        page_interval_4k_u32(0xFFFF_E000, 0x1000, 1),
        Ok(Some(PageInterval {
            page_start: 0xFFFF_E000,
            page_end: 0xFFFF_F000,
            index: 1,
        }))
    );

    // فيضان التقريب لأعلى مضاعف 4 KiB ضمن u32: 0xFFFF_F800 + 0x100 = 0xFFFF_F900 -> 0x1_0000_0000
    assert_eq!(
        page_interval_4k_u32(0xFFFF_F800, 0x100, 2),
        Err(PageIntervalError::VirtualAddressOverflow { index: 2 })
    );

    // أي نهاية في 0xFFFF_F001..=0xFFFF_FFFF تفيض عند التقريب لأعلى مضاعف 4 KiB في u32
    assert_eq!(
        page_interval_4k_u32(0xFFFF_F000, 1, 3),
        Err(PageIntervalError::VirtualAddressOverflow { index: 3 })
    );

    // فيضان الجمع نفسه في u32
    assert_eq!(
        page_interval_4k_u32(u32::MAX - 0x0F, 0x20, 4),
        Err(PageIntervalError::VirtualAddressOverflow { index: 4 })
    );
}

#[test]
fn invalid_section_string_index_display_mentions_shn_xindex_when_shnum_is_zero() {
    let err_zero = BinaryParseError::InvalidSectionStringIndex {
        shstrndx: 1,
        shnum: 0,
    };
    let msg_zero = err_zero.to_string();
    assert!(msg_zero.contains("0 / SHN_UNDEF"));
    assert!(msg_zero.contains("< shdr[0].sh_size"));
    assert!(msg_zero.contains("0xFFFF / SHN_XINDEX"));
    assert!(msg_zero.contains("e_shnum == 0"));

    let err_nonzero = BinaryParseError::InvalidSectionStringIndex {
        shstrndx: 5,
        shnum: 3,
    };
    assert_eq!(
        err_nonzero.to_string(),
        "invalid ELF64 e_shstrndx 5 (must be < e_shnum 3)"
    );
}

#[test]
fn invalid_program_header_size_display_reports_expected_56() {
    let msg = BinaryParseError::InvalidProgramHeaderSize(64).to_string();
    assert!(msg.contains("(expected 56)"), "unexpected message: {msg}");
    assert_eq!(
        msg,
        "invalid ELF64 program header entry size 64 (expected 56)"
    );
}

#[test]
fn clear_on_drop_vec_clears_uncommitted_entries_while_preserving_capacity() {
    let mut buf: Vec<u32> = Vec::with_capacity(8);
    buf.extend_from_slice(&[10, 20]);
    let initial_cap = buf.capacity();

    // عند المغادرة دون commit يُفرَّغ المخزن وتبقى السعة كما هي
    {
        let mut guard = ClearOnDropVec::new(&mut buf);
        guard.reserve(4);
        guard.push(1);
        guard.push(2);
    }
    assert!(buf.is_empty());
    assert_eq!(buf.capacity(), initial_cap);

    // عند استدعاء commit تُحفَظ المدخلات دون مسح
    {
        let mut guard = ClearOnDropVec::new(&mut buf);
        guard.push(42);
        guard.push(99);
        guard.commit();
    }
    assert_eq!(buf, vec![42, 99]);
    assert_eq!(buf.capacity(), initial_cap);
}

#[test]
fn pe_alignment_and_size_of_headers_display_describe_microsoft_pe_rules() {
    let align_msg = BinaryParseError::InvalidPeAlignment {
        section_alignment: 0x1000,
        file_alignment: 0x100,
    }
    .to_string();
    assert!(align_msg.contains("512..=65536"), "unexpected: {align_msg}");
    assert!(
        align_msg.contains("SectionAlignment < 0x1000"),
        "unexpected: {align_msg}"
    );

    let soh_msg = BinaryParseError::InvalidSizeOfHeaders {
        size_of_headers: 0x2000,
        min_headers: 0x100,
        file_len: 0x3000,
    }
    .to_string();
    assert!(
        soh_msg.contains("SizeOfImage"),
        "unexpected message: {soh_msg}"
    );
}
