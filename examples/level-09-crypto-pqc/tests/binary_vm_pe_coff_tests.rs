use level_09_crypto_pqc::binary_vm::*;

fn write_valid_optional_header(pe: &mut [u8], opt_start: usize, opt: &PeOptionalHeader) {
    let (magic, rva_off) = match opt.format {
        PeFormat::Pe32 => (PE32_OPTIONAL_MAGIC, 92),
        PeFormat::Pe32Plus => (PE32_PLUS_OPTIONAL_MAGIC, 108),
    };
    pe[opt_start..opt_start + 2].copy_from_slice(&magic.to_le_bytes());
    pe[opt_start + 32..opt_start + 36].copy_from_slice(&opt.section_alignment.to_le_bytes());
    pe[opt_start + 36..opt_start + 40].copy_from_slice(&opt.file_alignment.to_le_bytes());
    pe[opt_start + 56..opt_start + 60].copy_from_slice(&opt.size_of_image.to_le_bytes());
    pe[opt_start + 60..opt_start + 64].copy_from_slice(&opt.size_of_headers.to_le_bytes());
    pe[opt_start + rva_off..opt_start + rva_off + 4]
        .copy_from_slice(&opt.number_of_rva_and_sizes.to_le_bytes());
}

fn build_pe_with_two_sections(
    s0: (&[u8; 8], u32, u32, u32, u32, u32),
    s1: (&[u8; 8], u32, u32, u32, u32, u32),
) -> (Vec<u8>, usize) {
    let opt_start = 80 + 4 + PE_COFF_HEADER_LEN;
    let headers_end = opt_start + 112;
    let section_table_end = headers_end + 2 * PE_SECTION_HEADER_LEN;
    let mut pe = vec![0u8; section_table_end + 512];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60..64].copy_from_slice(&80u32.to_le_bytes());
    pe[80..84].copy_from_slice(b"PE\0\0");
    pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[86..88].copy_from_slice(&2u16.to_le_bytes());
    pe[100..102].copy_from_slice(&112u16.to_le_bytes());
    write_valid_optional_header(
        &mut pe,
        opt_start,
        &PeOptionalHeader {
            format: PeFormat::Pe32Plus,
            section_alignment: 0x1000,
            file_alignment: 0x200,
            size_of_image: 0x1_0000,
            size_of_headers: section_table_end as u32,
            number_of_rva_and_sizes: 0,
        },
    );

    for (idx, (name, vsize, vaddr, raw_size, raw_ptr, chars)) in [s0, s1].into_iter().enumerate() {
        let base = headers_end + idx * PE_SECTION_HEADER_LEN;
        pe[base..base + 8].copy_from_slice(name);
        pe[base + 8..base + 12].copy_from_slice(&vsize.to_le_bytes());
        pe[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
        pe[base + 16..base + 20].copy_from_slice(&raw_size.to_le_bytes());
        pe[base + 20..base + 24].copy_from_slice(&raw_ptr.to_le_bytes());
        pe[base + 36..base + 40].copy_from_slice(&chars.to_le_bytes());
    }
    (pe, section_table_end)
}

#[test]
fn pe_section_headers_reject_rva_overflow_header_overlap_and_4k_page_wx_collision() {
    let headers_end = 80 + 4 + PE_COFF_HEADER_LEN + 112;
    let section_table_end = (headers_end + 2 * PE_SECTION_HEADER_LEN) as u32;

    // 1) فيضان virtual_address + virtual_size في u32 يُرفض
    let (rva_overflow, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            0x20,
            u32::MAX - 0x0F,
            32,
            section_table_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            64,
            0x2000,
            32,
            section_table_end + 32,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    let coff = parse_pe_coff_header(&rva_overflow).unwrap();
    assert_eq!(
        parse_pe_section_headers(&rva_overflow, &coff),
        Err(PeSectionError::VirtualAddressOverflow { index: 0 })
    );

    // 2) تداخل البيانات الخام للمقطع مع ترويسات PE أو جدول المقاطع يُرفض
    let (header_overlap, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            64,
            0x1000,
            32,
            section_table_end - 1,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            64,
            0x2000,
            32,
            section_table_end + 32,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    let coff = parse_pe_coff_header(&header_overlap).unwrap();
    assert_eq!(
        parse_pe_section_headers(&header_overlap, &coff),
        Err(PeSectionError::SectionOverlapsHeaders { index: 0 })
    );

    // 3) تداخل صفحي (W^X على نفس صفحة 4 KiB مع محاذاة 0x100): .text (R+X) عند 0x1100 و .data (R+W) عند 0x1200
    let (mut page_wx_collision, _) = build_pe_with_two_sections(
        (
            b".data\0\0\0",
            64,
            0x1200,
            32,
            section_table_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
        (
            b".text\0\0\0",
            64,
            0x1100,
            32,
            section_table_end + 32,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
    );
    // ضبط SectionAlignment = 0x100 و FileAlignment = 0x100 لعزل اختبار تصادم صفحة 4 KiB
    page_wx_collision[104 + 32..104 + 36].copy_from_slice(&0x100u32.to_le_bytes());
    page_wx_collision[104 + 36..104 + 40].copy_from_slice(&0x100u32.to_le_bytes());
    let coff = parse_pe_coff_header(&page_wx_collision).unwrap();
    assert_eq!(
        parse_pe_section_headers(&page_wx_collision, &coff),
        Err(PeSectionError::OverlappingSections {
            first_index: 0,
            second_index: 1,
        })
    );

    // 4) مقطعان متلامسان على حدود 4 KiB ومقطع .bss (size_of_raw_data == 0, pointer_to_raw_data == 0) ينجحان
    let (valid_touching_and_bss, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            0x1000,
            0x1000,
            32,
            section_table_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".bss\0\0\0\0",
            0x1000,
            0x2000,
            0,
            0,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    let coff = parse_pe_coff_header(&valid_touching_and_bss).unwrap();
    assert_eq!(
        parse_pe_section_headers(&valid_touching_and_bss, &coff)
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn pe_section_headers_reserve_mapped_header_rva_pages_and_multi_page_size_of_headers() {
    let headers_end = 80 + 4 + PE_COFF_HEADER_LEN + 112;
    let section_table_end = (headers_end + 2 * PE_SECTION_HEADER_LEN) as u32;

    // 1) تداخل مقطع مع صفحة RVA الصفرية (0x0000..0x1000) يُرفض بـ VirtualHeaderOverlap
    for (vsize, vaddr) in [(64u32, 0x0000u32), (0, 0x0000), (64, 0x0F00)] {
        let (page0_overlap, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                vsize,
                vaddr,
                32,
                section_table_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                section_table_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        let coff = parse_pe_coff_header(&page0_overlap).unwrap();
        assert_eq!(
            parse_pe_section_headers(&page0_overlap, &coff),
            Err(PeSectionError::VirtualHeaderOverlap { index: 0 })
        );
    }

    // 2) ترويسة متعددة الصفحات: SizeOfHeaders = 0x1500 داخل ملف حجمه 0x1600 تحجز [0, 0x2000)،
    //    فترفض مقطعًا افتراضيًا عند 0x1000، وترفض بيانات خامًا قبل 0x1500، وتقبل مقطعًا عند 0x2000 ببيانات خام عند 0x1500
    let (mut multi_page_overlap, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            64,
            0x1000,
            32,
            0x1500,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            64,
            0x3000,
            32,
            0x1520,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    multi_page_overlap.resize(0x1600, 0);
    // OptionalHeader يبدأ عند 80 + 4 + 20 = 104، و SizeOfHeaders عند +60 => 164..168
    multi_page_overlap[164..168].copy_from_slice(&0x1500u32.to_le_bytes());
    let coff = parse_pe_coff_header(&multi_page_overlap).unwrap();
    assert_eq!(
        parse_pe_section_headers(&multi_page_overlap, &coff),
        Err(PeSectionError::VirtualHeaderOverlap { index: 0 })
    );

    // SizeOfHeaders > raw.len() (مثل 0x1500 على مخزن 808 بايت) يُرفض فورًا
    let mut oob_soh = multi_page_overlap.clone();
    oob_soh.truncate(808);
    let coff_oob = parse_pe_coff_header(&oob_soh).unwrap();
    assert_eq!(
        parse_pe_section_headers(&oob_soh, &coff_oob),
        Err(PeSectionError::Parse(
            BinaryParseError::InvalidSizeOfHeaders {
                size_of_headers: 0x1500,
                min_headers: headers_end,
                file_len: 808,
            }
        ))
    );

    // بيانات خام بمؤشر >= section_table_end لكن < SizeOfHeaders تُرفض بـ SectionOverlapsHeaders
    let (mut raw_inside_soh, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            64,
            0x2000,
            32,
            section_table_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            64,
            0x3000,
            32,
            0x1520,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    raw_inside_soh.resize(0x1600, 0);
    raw_inside_soh[164..168].copy_from_slice(&0x1500u32.to_le_bytes());
    let coff_raw_overlap = parse_pe_coff_header(&raw_inside_soh).unwrap();
    assert_eq!(
        parse_pe_section_headers(&raw_inside_soh, &coff_raw_overlap),
        Err(PeSectionError::SectionOverlapsHeaders { index: 0 })
    );

    let (mut multi_page_ok, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            64,
            0x2000,
            32,
            0x1500,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            64,
            0x3000,
            32,
            0x1520,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    multi_page_ok.resize(0x1600, 0);
    multi_page_ok[164..168].copy_from_slice(&0x1500u32.to_le_bytes());
    let coff = parse_pe_coff_header(&multi_page_ok).unwrap();
    assert_eq!(
        parse_pe_section_headers(&multi_page_ok, &coff)
            .unwrap()
            .len(),
        2
    );

    // 3) فيضان تقريب SizeOfHeaders لأعلى مضاعف 4 KiB في u32 يُرفض بـ OffsetOverflow
    let mut overflow_soh = multi_page_ok;
    overflow_soh[164..168].copy_from_slice(&0xFFFF_F001u32.to_le_bytes());
    let coff = parse_pe_coff_header(&overflow_soh).unwrap();
    assert_eq!(
        parse_pe_section_headers(&overflow_soh, &coff),
        Err(PeSectionError::Parse(BinaryParseError::OffsetOverflow))
    );

    // 4) ملف COFF بلا OptionalHeader (size_of_optional_header == 0) يعود إلى section_table_end
    let coff_only_headers_end = 80 + 4 + PE_COFF_HEADER_LEN;
    let coff_only_sec_end = coff_only_headers_end + PE_SECTION_HEADER_LEN;
    let mut coff_only = vec![0u8; coff_only_sec_end + 128];
    coff_only[0..2].copy_from_slice(b"MZ");
    coff_only[60..64].copy_from_slice(&80u32.to_le_bytes());
    coff_only[80..84].copy_from_slice(b"PE\0\0");
    coff_only[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
    coff_only[86..88].copy_from_slice(&1u16.to_le_bytes());
    coff_only[100..102].copy_from_slice(&0u16.to_le_bytes()); // size_of_optional_header = 0
    coff_only[coff_only_headers_end..coff_only_headers_end + 8].copy_from_slice(b".text\0\0\0");
    coff_only[coff_only_headers_end + 8..coff_only_headers_end + 12]
        .copy_from_slice(&64u32.to_le_bytes());
    coff_only[coff_only_headers_end + 12..coff_only_headers_end + 16]
        .copy_from_slice(&0x0000u32.to_le_bytes());
    coff_only[coff_only_headers_end + 16..coff_only_headers_end + 20]
        .copy_from_slice(&32u32.to_le_bytes());
    coff_only[coff_only_headers_end + 20..coff_only_headers_end + 24]
        .copy_from_slice(&(coff_only_sec_end as u32).to_le_bytes());
    coff_only[coff_only_headers_end + 36..coff_only_headers_end + 40]
        .copy_from_slice(&(IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE).to_le_bytes());
    let coff = parse_pe_coff_header(&coff_only).unwrap();
    assert_eq!(
        parse_pe_section_headers(&coff_only, &coff),
        Err(PeSectionError::VirtualHeaderOverlap { index: 0 })
    );
    coff_only[coff_only_headers_end + 12..coff_only_headers_end + 16]
        .copy_from_slice(&0x1000u32.to_le_bytes());
    assert_eq!(
        parse_pe_section_headers(&coff_only, &coff).unwrap().len(),
        1
    );
}

#[test]
fn pe_optional_header_fails_closed_for_corrupt_magic_truncated_lengths_and_zero_sections() {
    let build_pe = |num_sections: u16,
                    opt_size: u16,
                    opt_magic: Option<u16>,
                    soh: Option<u32>,
                    section_vaddr: u32| {
        let opt_start = 80 + 4 + PE_COFF_HEADER_LEN;
        let headers_end = opt_start + usize::from(opt_size);
        let section_table_end = headers_end + usize::from(num_sections) * PE_SECTION_HEADER_LEN;
        let raw_data_start = soh
            .map_or(section_table_end, |v| (v as usize).max(section_table_end))
            .min(0x4000);
        let mut pe = vec![0u8; raw_data_start + 128];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&80u32.to_le_bytes());
        pe[80..84].copy_from_slice(b"PE\0\0");
        pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[86..88].copy_from_slice(&num_sections.to_le_bytes());
        pe[100..102].copy_from_slice(&opt_size.to_le_bytes());
        if let Some(magic) = opt_magic
            && usize::from(opt_size) >= 2
        {
            pe[opt_start..opt_start + 2].copy_from_slice(&magic.to_le_bytes());
        }
        if usize::from(opt_size) >= 64 {
            pe[opt_start + 32..opt_start + 36].copy_from_slice(&0x1000u32.to_le_bytes());
            pe[opt_start + 36..opt_start + 40].copy_from_slice(&0x200u32.to_le_bytes());
            pe[opt_start + 56..opt_start + 60].copy_from_slice(&0x4000u32.to_le_bytes());
            let size_of_headers = soh.unwrap_or(section_table_end as u32);
            pe[opt_start + 60..opt_start + 64].copy_from_slice(&size_of_headers.to_le_bytes());
        }
        if num_sections > 0 {
            let base = headers_end;
            pe[base..base + 8].copy_from_slice(b".text\0\0\0");
            pe[base + 8..base + 12].copy_from_slice(&64u32.to_le_bytes());
            pe[base + 12..base + 16].copy_from_slice(&section_vaddr.to_le_bytes());
            pe[base + 16..base + 20].copy_from_slice(&32u32.to_le_bytes());
            pe[base + 20..base + 24].copy_from_slice(&(raw_data_start as u32).to_le_bytes());
            pe[base + 36..base + 40]
                .copy_from_slice(&(IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE).to_le_bytes());
        }
        pe
    };

    // 1) سحر تالف مع size_of_optional_header > 0 يُرفض سواء مع مقاطع أو 0 مقاطع
    for num_sections in [0u16, 1u16] {
        for bad_magic in [0x0000u16, 0x0107u16, 0x9999u16] {
            let pe = build_pe(num_sections, 112, Some(bad_magic), Some(0x2000), 0x1000);
            let coff = parse_pe_coff_header(&pe).unwrap();
            assert_eq!(
                coff.optional_header(&pe),
                Err(BinaryParseError::InvalidOptionalHeaderMagic(bad_magic))
            );
            assert_eq!(
                parse_pe_section_headers(&pe, &coff),
                Err(PeSectionError::Parse(
                    BinaryParseError::InvalidOptionalHeaderMagic(bad_magic)
                ))
            );
        }
    }

    // 2) ترويسة اختيارية مبتورة (1، 2، 95 لـ PE32، و111 لـ PE32+) تُرفض مع مقاطع و0 مقاطع
    for num_sections in [0u16, 1u16] {
        for (opt_size, magic) in [
            (1u16, None),
            (2, Some(PE32_OPTIONAL_MAGIC)),
            (2, Some(PE32_PLUS_OPTIONAL_MAGIC)),
            (95, Some(PE32_OPTIONAL_MAGIC)),
            (111, Some(PE32_PLUS_OPTIONAL_MAGIC)),
        ] {
            let pe = build_pe(num_sections, opt_size, magic, None, 0x2000);
            let coff = parse_pe_coff_header(&pe).unwrap();
            assert_eq!(coff.optional_header(&pe), Err(BinaryParseError::Truncated));
            assert_eq!(
                parse_pe_section_headers(&pe, &coff),
                Err(PeSectionError::Parse(BinaryParseError::Truncated))
            );
        }
    }

    // 3) PE32 (96 بايت) و PE32+ (112 بايت) و COFF-only (0 بايت) صالحة وتستخرج كل الحقول بدقة
    let pe32 = build_pe(1, 96, Some(PE32_OPTIONAL_MAGIC), Some(0x1500), 0x2000);
    let coff32 = parse_pe_coff_header(&pe32).unwrap();
    assert_eq!(
        coff32.optional_header(&pe32),
        Ok(Some(PeOptionalHeader {
            format: PeFormat::Pe32,
            section_alignment: 0x1000,
            file_alignment: 0x200,
            size_of_image: 0x4000,
            size_of_headers: 0x1500,
            number_of_rva_and_sizes: 0,
        }))
    );
    assert_eq!(parse_pe_section_headers(&pe32, &coff32).unwrap().len(), 1);

    let pe32_zero_sec = build_pe(0, 96, Some(PE32_OPTIONAL_MAGIC), Some(0x400), 0x2000);
    let coff32_zero = parse_pe_coff_header(&pe32_zero_sec).unwrap();
    assert!(
        parse_pe_section_headers(&pe32_zero_sec, &coff32_zero)
            .unwrap()
            .is_empty()
    );

    let coff_only_zero = build_pe(0, 0, None, None, 0x1000);
    let coff_only_hdr = parse_pe_coff_header(&coff_only_zero).unwrap();
    assert_eq!(coff_only_hdr.optional_header(&coff_only_zero), Ok(None));
    assert!(
        parse_pe_section_headers(&coff_only_zero, &coff_only_hdr)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn pe_optional_header_and_sections_enforce_alignments_image_size_rva_dirs_and_zero_sec_overflow() {
    let opt_start = 80 + 4 + PE_COFF_HEADER_LEN;
    let headers_end = opt_start + 112;
    let sec_end = (headers_end + 2 * PE_SECTION_HEADER_LEN) as u32;

    // 1) SectionAlignment / FileAlignment غير صالحة (صفر، غير قوة 2، أو FileAlignment > SectionAlignment)
    for (sec_align, file_align) in [
        (0u32, 0x200u32),
        (0x3000, 0x200),
        (0x1000, 0),
        (0x1000, 300),
        (0x200, 0x400),
    ] {
        let (mut pe, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x1000,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                sec_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        pe[opt_start + 32..opt_start + 36].copy_from_slice(&sec_align.to_le_bytes());
        pe[opt_start + 36..opt_start + 40].copy_from_slice(&file_align.to_le_bytes());
        let coff = parse_pe_coff_header(&pe).unwrap();
        assert_eq!(
            coff.optional_header(&pe),
            Err(BinaryParseError::InvalidPeAlignment {
                section_alignment: sec_align,
                file_alignment: file_align,
            })
        );
    }

    // 2) SizeOfImage صفري أو غير محاذي لـ SectionAlignment يُرفض
    for bad_img_size in [0u32, 0x1500u32] {
        let (mut pe, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x1000,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                sec_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        pe[opt_start + 56..opt_start + 60].copy_from_slice(&bad_img_size.to_le_bytes());
        let coff = parse_pe_coff_header(&pe).unwrap();
        assert_eq!(
            coff.optional_header(&pe),
            Err(BinaryParseError::InvalidSizeOfImage {
                size_of_image: bad_img_size,
                section_alignment: 0x1000,
            })
        );
    }

    // 3) NumberOfRvaAndSizes: فيضان * 8 أو بتر جدول دلائل البيانات يُرفض، بينما القيمة الصالحة تُقبل
    let (mut pe_rva_trunc, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            64,
            0x1000,
            32,
            sec_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            64,
            0x2000,
            32,
            sec_end + 32,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    pe_rva_trunc[opt_start + 108..opt_start + 112].copy_from_slice(&1u32.to_le_bytes());
    let coff_trunc = parse_pe_coff_header(&pe_rva_trunc).unwrap();
    assert_eq!(
        coff_trunc.optional_header(&pe_rva_trunc),
        Err(BinaryParseError::Truncated)
    );
    pe_rva_trunc[opt_start + 108..opt_start + 112].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    assert_eq!(
        coff_trunc.optional_header(&pe_rva_trunc),
        Err(BinaryParseError::OffsetOverflow)
    );

    // 4) SizeOfHeaders = 0xFFFF_F001 مع 0 مقاطع يُرفض بـ OffsetOverflow ولا يتجاوزه العائد المبكر
    let mut zero_sec_overflow = vec![0u8; opt_start + 112 + 64];
    zero_sec_overflow[0..2].copy_from_slice(b"MZ");
    zero_sec_overflow[60..64].copy_from_slice(&80u32.to_le_bytes());
    zero_sec_overflow[80..84].copy_from_slice(b"PE\0\0");
    zero_sec_overflow[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
    zero_sec_overflow[86..88].copy_from_slice(&0u16.to_le_bytes());
    zero_sec_overflow[100..102].copy_from_slice(&112u16.to_le_bytes());
    write_valid_optional_header(
        &mut zero_sec_overflow,
        opt_start,
        &PeOptionalHeader {
            format: PeFormat::Pe32Plus,
            section_alignment: 0x1000,
            file_alignment: 0x200,
            size_of_image: 0x4000,
            size_of_headers: 0xFFFF_F001,
            number_of_rva_and_sizes: 0,
        },
    );
    let coff_zero_ov = parse_pe_coff_header(&zero_sec_overflow).unwrap();
    assert_eq!(
        parse_pe_section_headers(&zero_sec_overflow, &coff_zero_ov),
        Err(PeSectionError::Parse(BinaryParseError::OffsetOverflow))
    );

    // 5) SizeOfHeaders أصغر من section_table_end يُرفض في parse_pe_section_headers
    let (mut small_soh, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            64,
            0x1000,
            32,
            sec_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            64,
            0x2000,
            32,
            sec_end + 32,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    small_soh[opt_start + 60..opt_start + 64].copy_from_slice(&(headers_end as u32).to_le_bytes());
    let coff_small = parse_pe_coff_header(&small_soh).unwrap();
    assert_eq!(
        parse_pe_section_headers(&small_soh, &coff_small),
        Err(PeSectionError::Parse(
            BinaryParseError::InvalidSizeOfHeaders {
                size_of_headers: headers_end as u32,
                min_headers: sec_end as usize,
                file_len: small_soh.len(),
            }
        ))
    );

    // 6) VirtualAddress غير محاذٍ لـ SectionAlignment يُرفض بـ UnalignedVirtualAddress
    let (unaligned_va, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            64,
            0x1200,
            32,
            sec_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            64,
            0x2000,
            32,
            sec_end + 32,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    let coff_unaligned = parse_pe_coff_header(&unaligned_va).unwrap();
    assert_eq!(
        parse_pe_section_headers(&unaligned_va, &coff_unaligned),
        Err(PeSectionError::UnalignedVirtualAddress {
            index: 0,
            virtual_address: 0x1200,
            section_alignment: 0x1000,
        })
    );

    // 7) مقطع يتجاوز SizeOfImage يُرفض بـ VirtualRangeExceedsSizeOfImage
    let (mut exceeds_image, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            64,
            0x1000,
            32,
            sec_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            0x1001,
            0x2000,
            32,
            sec_end + 32,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    exceeds_image[opt_start + 56..opt_start + 60].copy_from_slice(&0x3000u32.to_le_bytes());
    let coff_exceeds = parse_pe_coff_header(&exceeds_image).unwrap();
    assert_eq!(
        parse_pe_section_headers(&exceeds_image, &coff_exceeds),
        Err(PeSectionError::VirtualRangeExceedsSizeOfImage {
            index: 1,
            virtual_end: 0x3001,
            size_of_image: 0x3000,
        })
    );
}

#[test]
fn pe_optional_header_enforces_microsoft_file_alignment_and_size_of_image_header_bounds() {
    let opt_start = 80 + 4 + PE_COFF_HEADER_LEN;
    let headers_end = opt_start + 112;
    let sec_end = (headers_end + 2 * PE_SECTION_HEADER_LEN) as u32;

    // 1) FileAlignment خارج 512..=65536 عند SectionAlignment >= 0x1000، أو لا يساوي SectionAlignment عند < 0x1000
    for (sec_align, file_align) in [
        (0x1000u32, 0x100u32), // < 512 مع SectionAlignment >= 0x1000
        (0x2_0000, 0x2_0000),  // > 65536 مع SectionAlignment >= 0x1000
        (0x2_0000, 0x100),     // < 512 مع SectionAlignment >= 0x1000
        (0x200, 0x100),        // FileAlignment != SectionAlignment عندما SectionAlignment < 0x1000
        (0x800, 0x200),        // FileAlignment != SectionAlignment عندما SectionAlignment < 0x1000
    ] {
        let (mut pe, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x1000,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                sec_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        pe[opt_start + 32..opt_start + 36].copy_from_slice(&sec_align.to_le_bytes());
        pe[opt_start + 36..opt_start + 40].copy_from_slice(&file_align.to_le_bytes());
        pe[opt_start + 56..opt_start + 60]
            .copy_from_slice(&(sec_align.max(0x1_0000) * 2).to_le_bytes());
        let coff = parse_pe_coff_header(&pe).unwrap();
        assert_eq!(
            coff.optional_header(&pe),
            Err(BinaryParseError::InvalidPeAlignment {
                section_alignment: sec_align,
                file_alignment: file_align,
            }),
            "expected InvalidPeAlignment for ({sec_align:#x}, {file_align:#x})"
        );
    }

    // الحدود الصالحة: FileAlignment == 512، FileAlignment == 65536، و sub-page متساويان (0x100, 0x100)
    for (sec_align, file_align, img_size) in [
        (0x1000u32, 0x200u32, 0x1_0000u32),
        (0x2_0000, 0x1_0000, 0x4_0000),
        (0x100, 0x100, 0x1_0000),
    ] {
        let (mut pe, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x1000,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                sec_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        pe[opt_start + 32..opt_start + 36].copy_from_slice(&sec_align.to_le_bytes());
        pe[opt_start + 36..opt_start + 40].copy_from_slice(&file_align.to_le_bytes());
        pe[opt_start + 56..opt_start + 60].copy_from_slice(&img_size.to_le_bytes());
        let coff = parse_pe_coff_header(&pe).unwrap();
        assert!(
            coff.optional_header(&pe).is_ok(),
            "expected valid alignments ({sec_align:#x}, {file_align:#x})"
        );
    }

    // 2) SizeOfHeaders > SizeOfImage و header_pages_end > SizeOfImage يُرفضان
    let (mut soh_exceeds_img, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            64,
            0x2000,
            32,
            0x1500,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            64,
            0x3000,
            32,
            0x1520,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    soh_exceeds_img.resize(0x2000, 0);
    // SizeOfImage = 0x1000 < SizeOfHeaders = 0x1500
    soh_exceeds_img[opt_start + 56..opt_start + 60].copy_from_slice(&0x1000u32.to_le_bytes());
    soh_exceeds_img[opt_start + 60..opt_start + 64].copy_from_slice(&0x1500u32.to_le_bytes());
    let coff = parse_pe_coff_header(&soh_exceeds_img).unwrap();
    assert_eq!(
        coff.optional_header(&soh_exceeds_img),
        Err(BinaryParseError::InvalidSizeOfHeaders {
            size_of_headers: 0x1500,
            min_headers: headers_end,
            file_len: soh_exceeds_img.len(),
        })
    );

    // sub-page SectionAlignment = 0x200 مع SizeOfImage = 0x800 و SizeOfHeaders = 0x400:
    // SizeOfHeaders <= SizeOfImage لكن header_pages_end (0x1000) > SizeOfImage (0x800)
    let (mut header_pages_exceeds_img, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            64,
            0x1000,
            32,
            sec_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            64,
            0x2000,
            32,
            sec_end + 32,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    header_pages_exceeds_img[opt_start + 32..opt_start + 36]
        .copy_from_slice(&0x200u32.to_le_bytes());
    header_pages_exceeds_img[opt_start + 36..opt_start + 40]
        .copy_from_slice(&0x200u32.to_le_bytes());
    header_pages_exceeds_img[opt_start + 56..opt_start + 60]
        .copy_from_slice(&0x800u32.to_le_bytes());
    header_pages_exceeds_img[opt_start + 60..opt_start + 64]
        .copy_from_slice(&0x400u32.to_le_bytes());
    let coff_hpe = parse_pe_coff_header(&header_pages_exceeds_img).unwrap();
    assert_eq!(
        coff_hpe.optional_header(&header_pages_exceeds_img),
        Err(BinaryParseError::InvalidSizeOfHeaders {
            size_of_headers: 0x400,
            min_headers: headers_end,
            file_len: header_pages_exceeds_img.len(),
        })
    );
}

#[test]
fn pe_section_headers_validate_zero_extent_rvas_unconditionally_and_clear_out_on_err() {
    let opt_start = 80 + 4 + PE_COFF_HEADER_LEN;
    let headers_end = opt_start + 112;
    let sec_end = (headers_end + 2 * PE_SECTION_HEADER_LEN) as u32;

    // 1) مقطع صفري الامتداد (virtual_size == 0 && size_of_raw_data == 0) متداخل مع صفحة الترويسات
    let (zero_ext_header_overlap, _) = build_pe_with_two_sections(
        (b".empty\0\0", 0, 0x0000, 0, 0, IMAGE_SCN_MEM_READ),
        (
            b".data\0\0\0",
            64,
            0x2000,
            32,
            sec_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    let coff = parse_pe_coff_header(&zero_ext_header_overlap).unwrap();
    assert_eq!(
        parse_pe_section_headers(&zero_ext_header_overlap, &coff),
        Err(PeSectionError::VirtualHeaderOverlap { index: 0 })
    );

    // 2) مقطع صفري الامتداد غير محاذٍ لـ SectionAlignment
    let (zero_ext_unaligned, _) = build_pe_with_two_sections(
        (b".empty\0\0", 0, 0x1200, 0, 0, IMAGE_SCN_MEM_READ),
        (
            b".data\0\0\0",
            64,
            0x2000,
            32,
            sec_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    let coff = parse_pe_coff_header(&zero_ext_unaligned).unwrap();
    assert_eq!(
        parse_pe_section_headers(&zero_ext_unaligned, &coff),
        Err(PeSectionError::UnalignedVirtualAddress {
            index: 0,
            virtual_address: 0x1200,
            section_alignment: 0x1000,
        })
    );

    // 3) مقطع صفري الامتداد يتجاوز SizeOfImage (0x1_0000)
    let (zero_ext_oob, _) = build_pe_with_two_sections(
        (b".empty\0\0", 0, 0x2_0000, 0, 0, IMAGE_SCN_MEM_READ),
        (
            b".data\0\0\0",
            64,
            0x2000,
            32,
            sec_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    let coff = parse_pe_coff_header(&zero_ext_oob).unwrap();
    assert_eq!(
        parse_pe_section_headers(&zero_ext_oob, &coff),
        Err(PeSectionError::VirtualRangeExceedsSizeOfImage {
            index: 0,
            virtual_end: 0x2_0000,
            size_of_image: 0x1_0000,
        })
    );

    // 4) مقطعان صفريا الامتداد محاذيان وداخل SizeOfImage ينجحان دون تصادم صفحي
    let (zero_ext_valid, _) = build_pe_with_two_sections(
        (b".empty0\0", 0, 0x1000, 0, 0, IMAGE_SCN_MEM_READ),
        (b".empty1\0", 0, 0x1000, 0, 0, IMAGE_SCN_MEM_READ),
    );
    let coff = parse_pe_coff_header(&zero_ext_valid).unwrap();
    let mut out = Vec::with_capacity(8);
    let mut scratch = HeaderParseScratch::with_capacity(8);
    assert_eq!(
        parse_pe_section_headers_into(&zero_ext_valid, &coff, &mut out, &mut scratch),
        Ok(())
    );
    assert_eq!(out.len(), 2);
    let cap_before = out.capacity();

    // 5) خطأ في منتصف الحلقة (W^X على المقطع الثاني) وخطأ بعد الحلقة (OverlappingSections)
    //    يُفرّغان out تلقائيًا مع الحفاظ على السعة المحجوزة
    let (mid_loop_rwx, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            64,
            0x1000,
            32,
            sec_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".rwx\0\0\0\0",
            64,
            0x2000,
            32,
            sec_end + 32,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE,
        ),
    );
    let coff_rwx = parse_pe_coff_header(&mid_loop_rwx).unwrap();
    assert_eq!(
        parse_pe_section_headers_into(&mid_loop_rwx, &coff_rwx, &mut out, &mut scratch),
        Err(PeSectionError::WritableExecutableSection { index: 1 })
    );
    assert!(out.is_empty(), "out must be cleared on mid-loop Err");
    assert_eq!(out.capacity(), cap_before);

    let (post_loop_overlap, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            64,
            0x1000,
            32,
            sec_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            64,
            0x1000,
            32,
            sec_end + 32,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    let coff_ov = parse_pe_coff_header(&post_loop_overlap).unwrap();
    assert_eq!(
        parse_pe_section_headers_into(&post_loop_overlap, &coff_ov, &mut out, &mut scratch),
        Err(PeSectionError::OverlappingSections {
            first_index: 0,
            second_index: 1,
        })
    );
    assert!(out.is_empty(), "out must be cleared on post-loop Err");
    assert_eq!(out.capacity(), cap_before);
}
