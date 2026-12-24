use super::*;

#[test]
fn fuzz_differential_binary_covers_pe_rva_overflow_header_overlap_and_4k_page_wx_collision() {
    let headers_end = 80 + 4 + binary_vm::PE_COFF_HEADER_LEN + 112;
    let section_table_end = headers_end + 2 * binary_vm::PE_SECTION_HEADER_LEN;
    let build_two_section_pe = |s0: (u32, u32, u32, u32, u32), s1: (u32, u32, u32, u32, u32)| {
        let mut pe = vec![0u8; section_table_end + 512];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&80u32.to_le_bytes());
        pe[80..84].copy_from_slice(b"PE\0\0");
        pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[86..88].copy_from_slice(&2u16.to_le_bytes());
        pe[100..102].copy_from_slice(&112u16.to_le_bytes());
        pe[104..106].copy_from_slice(&binary_vm::PE32_PLUS_OPTIONAL_MAGIC.to_le_bytes());
        pe[104 + 32..104 + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[104 + 36..104 + 40].copy_from_slice(&0x200u32.to_le_bytes());
        pe[104 + 56..104 + 60].copy_from_slice(&0x1_0000u32.to_le_bytes());
        pe[104 + 60..104 + 64].copy_from_slice(&(section_table_end as u32).to_le_bytes());
        for (idx, (vsize, vaddr, raw_size, raw_ptr, chars)) in [s0, s1].into_iter().enumerate() {
            let base = headers_end + idx * binary_vm::PE_SECTION_HEADER_LEN;
            pe[base..base + 5].copy_from_slice(if idx == 0 { b".text" } else { b".data" });
            pe[base + 8..base + 12].copy_from_slice(&vsize.to_le_bytes());
            pe[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
            pe[base + 16..base + 20].copy_from_slice(&raw_size.to_le_bytes());
            pe[base + 20..base + 24].copy_from_slice(&raw_ptr.to_le_bytes());
            pe[base + 36..base + 40].copy_from_slice(&chars.to_le_bytes());
        }
        pe
    };

    let rx = binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_EXECUTE;
    let rw = binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_WRITE;
    let sec_end_u32 = section_table_end as u32;

    // 1) فيضان RVA (u32::MAX - 15 + 32) يرفضه المحلّل والأوراكل معًا
    let rva_overflow = build_two_section_pe(
        (32, u32::MAX - 15, 32, sec_end_u32, rx),
        (64, 0x2000, 32, sec_end_u32 + 32, rw),
    );
    let coff = binary_vm::parse_pe_coff_header(&rva_overflow).unwrap();
    assert_eq!(
        binary_vm::parse_pe_section_headers(&rva_overflow, &coff),
        Err(binary_vm::PeSectionError::VirtualAddressOverflow { index: 0 })
    );
    fuzz_parse_binary(&rva_overflow);

    // 2) تداخل البيانات الخام مع جدول المقاطع (pointer_to_raw_data < section_table_end)
    let header_overlap = build_two_section_pe(
        (64, 0x1000, 32, sec_end_u32 - 4, rx),
        (64, 0x2000, 32, sec_end_u32 + 32, rw),
    );
    let coff = binary_vm::parse_pe_coff_header(&header_overlap).unwrap();
    assert_eq!(
        binary_vm::parse_pe_section_headers(&header_overlap, &coff),
        Err(binary_vm::PeSectionError::SectionOverlapsHeaders { index: 0 })
    );
    fuzz_parse_binary(&header_overlap);

    // 3) تداخل صفحي 4 KiB يكسر W^X (.text R+X عند 0x1100 و .data R+W عند 0x1200 بمحاذاة 0x100)
    let mut page_overlap = build_two_section_pe(
        (64, 0x1100, 32, sec_end_u32, rx),
        (64, 0x1200, 32, sec_end_u32 + 32, rw),
    );
    page_overlap[104 + 32..104 + 36].copy_from_slice(&0x100u32.to_le_bytes());
    page_overlap[104 + 36..104 + 40].copy_from_slice(&0x100u32.to_le_bytes());
    let coff = binary_vm::parse_pe_coff_header(&page_overlap).unwrap();
    assert_eq!(
        binary_vm::parse_pe_section_headers(&page_overlap, &coff),
        Err(binary_vm::PeSectionError::OverlappingSections {
            first_index: 0,
            second_index: 1,
        })
    );
    fuzz_parse_binary(&page_overlap);

    // 4) مقطعان متلامسان على حدود 4 KiB مع مقطع .bss صفري البيانات الخام يُقبلان في المحلّل والأوراكل
    let valid_touching = build_two_section_pe(
        (0x1000, 0x1000, 32, sec_end_u32, rx),
        (0x1000, 0x2000, 0, 0, rw),
    );
    let coff = binary_vm::parse_pe_coff_header(&valid_touching).unwrap();
    assert_eq!(
        binary_vm::parse_pe_section_headers(&valid_touching, &coff)
            .unwrap()
            .len(),
        2
    );
    fuzz_parse_binary(&valid_touching);

    // 5) تصادم صفحي W^X لمقطعين عند نفس RVA مع virtual_size == 0 و size_of_raw_data == 32
    let zero_vsize_wx = build_two_section_pe(
        (0, 0x1000, 32, sec_end_u32, rx),
        (0, 0x1000, 32, sec_end_u32 + 32, rw),
    );
    let coff = binary_vm::parse_pe_coff_header(&zero_vsize_wx).unwrap();
    assert_eq!(
        binary_vm::parse_pe_section_headers(&zero_vsize_wx, &coff),
        Err(binary_vm::PeSectionError::OverlappingSections {
            first_index: 0,
            second_index: 1,
        })
    );
    fuzz_parse_binary(&zero_vsize_wx);

    // 6) فيضان تقريب 4 KiB في u32 (0xFFFF_F800 + 0x100) عبر virtual_size وعبر size_of_raw_data
    let high_rva_vsize = build_two_section_pe(
        (0x100, 0xFFFF_F800, 32, sec_end_u32, rx),
        (64, 0x2000, 32, sec_end_u32 + 32, rw),
    );
    let coff = binary_vm::parse_pe_coff_header(&high_rva_vsize).unwrap();
    assert_eq!(
        binary_vm::parse_pe_section_headers(&high_rva_vsize, &coff),
        Err(binary_vm::PeSectionError::VirtualAddressOverflow { index: 0 })
    );
    fuzz_parse_binary(&high_rva_vsize);

    let high_rva_raw = build_two_section_pe(
        (0, 0xFFFF_F800, 0x100, sec_end_u32, rx),
        (64, 0x2000, 32, sec_end_u32 + 0x100, rw),
    );
    let coff = binary_vm::parse_pe_coff_header(&high_rva_raw).unwrap();
    assert_eq!(
        binary_vm::parse_pe_section_headers(&high_rva_raw, &coff),
        Err(binary_vm::PeSectionError::VirtualAddressOverflow { index: 0 })
    );
    fuzz_parse_binary(&high_rva_raw);

    // 7) تداخل RVA مع صفحة الترويسات الصفرية ومع SizeOfHeaders متعدد الصفحات
    let page0_rva_overlap = build_two_section_pe(
        (64, 0x0000, 32, sec_end_u32, rx),
        (64, 0x2000, 32, sec_end_u32 + 32, rw),
    );
    let coff = binary_vm::parse_pe_coff_header(&page0_rva_overlap).unwrap();
    assert_eq!(
        binary_vm::parse_pe_section_headers(&page0_rva_overlap, &coff),
        Err(binary_vm::PeSectionError::VirtualHeaderOverlap { index: 0 })
    );
    fuzz_parse_binary(&page0_rva_overlap);

    let mut multi_page_soh_overlap =
        build_two_section_pe((64, 0x1000, 32, 0x1400, rx), (64, 0x3000, 32, 0x1420, rw));
    multi_page_soh_overlap.resize(0x1600, 0);
    multi_page_soh_overlap[164..168].copy_from_slice(&0x1400u32.to_le_bytes());
    let coff = binary_vm::parse_pe_coff_header(&multi_page_soh_overlap).unwrap();
    assert_eq!(
        binary_vm::parse_pe_section_headers(&multi_page_soh_overlap, &coff),
        Err(binary_vm::PeSectionError::VirtualHeaderOverlap { index: 0 })
    );
    fuzz_parse_binary(&multi_page_soh_overlap);

    // 7ب) فحوصات المحاذاة و SizeOfImage و NumberOfRvaAndSizes و SizeOfHeaders مع الأوراكل المستقل
    let mut bad_align_pe = build_two_section_pe(
        (64, 0x1000, 32, sec_end_u32, rx),
        (64, 0x2000, 32, sec_end_u32 + 32, rw),
    );
    bad_align_pe[104 + 32..104 + 36].copy_from_slice(&0x3000u32.to_le_bytes());
    fuzz_parse_binary(&bad_align_pe);

    let mut exceeds_img_pe = build_two_section_pe(
        (64, 0x1000, 32, sec_end_u32, rx),
        (0x1001, 0x2000, 32, sec_end_u32 + 32, rw),
    );
    exceeds_img_pe[104 + 56..104 + 60].copy_from_slice(&0x3000u32.to_le_bytes());
    fuzz_parse_binary(&exceeds_img_pe);

    let mut rva_overflow_pe = build_two_section_pe(
        (64, 0x1000, 32, sec_end_u32, rx),
        (64, 0x2000, 32, sec_end_u32 + 32, rw),
    );
    rva_overflow_pe[104 + 108..104 + 112].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    fuzz_parse_binary(&rva_overflow_pe);

    // 8) تمرين الطفرات المهيكَلة لمقاطع PE عبر جميع المتغيرات الستة (بما فيها OptionalHeaderEdge)
    for variant in 0u8..6u8 {
        let mut seed = vec![variant];
        seed.extend_from_slice(&[0x00, 0x08, 0x00, 0x01, 0x20, 0x01, 0x10, 0x00, 0xFF, 0xFF]);
        seed.extend_from_slice(&[0x00; 24]);
        fuzz_pe_sections_structured(&seed);
    }
}

#[test]
fn fuzz_pe_oracles_and_structured_mutations_cover_hardened_invariants() {
    let headers_end = 80 + 4 + binary_vm::PE_COFF_HEADER_LEN + 112;
    let section_table_end = headers_end + 2 * binary_vm::PE_SECTION_HEADER_LEN;
    let sec_end_u32 = section_table_end as u32;
    let rx = binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_EXECUTE;
    let rw = binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_WRITE;

    let build_pe = |sec_align: u32,
                    file_align: u32,
                    img_size: u32,
                    soh: u32,
                    s0: (u32, u32, u32, u32, u32),
                    s1: (u32, u32, u32, u32, u32)| {
        let buf_len = (soh as usize).max(section_table_end) + 512;
        let mut pe = vec![0u8; buf_len];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&80u32.to_le_bytes());
        pe[80..84].copy_from_slice(b"PE\0\0");
        pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[86..88].copy_from_slice(&2u16.to_le_bytes());
        pe[100..102].copy_from_slice(&112u16.to_le_bytes());
        pe[104..106].copy_from_slice(&binary_vm::PE32_PLUS_OPTIONAL_MAGIC.to_le_bytes());
        pe[104 + 32..104 + 36].copy_from_slice(&sec_align.to_le_bytes());
        pe[104 + 36..104 + 40].copy_from_slice(&file_align.to_le_bytes());
        pe[104 + 56..104 + 60].copy_from_slice(&img_size.to_le_bytes());
        pe[104 + 60..104 + 64].copy_from_slice(&soh.to_le_bytes());
        for (idx, (vsize, vaddr, raw_size, raw_ptr, chars)) in [s0, s1].into_iter().enumerate() {
            let base = headers_end + idx * binary_vm::PE_SECTION_HEADER_LEN;
            pe[base..base + 5].copy_from_slice(if idx == 0 { b".text" } else { b".data" });
            pe[base + 8..base + 12].copy_from_slice(&vsize.to_le_bytes());
            pe[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
            pe[base + 16..base + 20].copy_from_slice(&raw_size.to_le_bytes());
            pe[base + 20..base + 24].copy_from_slice(&raw_ptr.to_le_bytes());
            pe[base + 36..base + 40].copy_from_slice(&chars.to_le_bytes());
        }
        pe
    };

    // 1) FileAlignment خارج 512..=65536 أو غير مساوٍ لـ SectionAlignment عند < 0x1000
    for (sa, fa, img) in [
        (0x1000u32, 0x100u32, 0x1_0000u32),
        (0x2_0000, 0x2_0000, 0x4_0000),
        (0x200, 0x100, 0x1_0000),
    ] {
        let pe = build_pe(
            sa,
            fa,
            img,
            sec_end_u32,
            (64, 0x1000, 32, sec_end_u32, rx),
            (64, 0x2000, 32, sec_end_u32 + 32, rw),
        );
        let coff = binary_vm::parse_pe_coff_header(&pe).unwrap();
        assert!(matches!(
            coff.optional_header(&pe),
            Err(binary_vm::BinaryParseError::InvalidPeAlignment { .. })
        ));
        fuzz_parse_binary(&pe);
    }

    // 2) SizeOfHeaders > SizeOfImage و header_pages_end > SizeOfImage
    let soh_gt_img = build_pe(
        0x1000,
        0x200,
        0x1000,
        0x1500,
        (64, 0x2000, 32, 0x1500, rx),
        (64, 0x3000, 32, 0x1520, rw),
    );
    fuzz_parse_binary(&soh_gt_img);

    let hpe_gt_img = build_pe(
        0x200,
        0x200,
        0x800,
        0x400,
        (64, 0x1000, 32, 0x400, rx),
        (64, 0x2000, 32, 0x420, rw),
    );
    fuzz_parse_binary(&hpe_gt_img);

    // 3) مقاطع صفرية الامتداد (virtual_size == 0 && size_of_raw_data == 0):
    //    تداخل الترويسات، عدم المحاذاة، تجاوز SizeOfImage، وحالة صالحة
    for (vaddr, expected_ok) in [
        (0x0000u32, false),
        (0x1200, false),
        (0x2_0000, false),
        (0x1000, true),
    ] {
        let pe = build_pe(
            0x1000,
            0x200,
            0x1_0000,
            sec_end_u32,
            (0, vaddr, 0, 0, binary_vm::IMAGE_SCN_MEM_READ),
            (64, 0x2000, 32, sec_end_u32, rw),
        );
        let coff = binary_vm::parse_pe_coff_header(&pe).unwrap();
        assert_eq!(
            binary_vm::parse_pe_section_headers(&pe, &coff).is_ok(),
            expected_ok
        );
        fuzz_parse_binary(&pe);
    }

    // 4) التحقق المباشر من أن الفروع المُصلَحة تصل فعليًا إلى الأخطاء العميقة المستهدفة
    // 4أ) HeaderPageRvaCollision مع pages == 1 يصل إلى VirtualHeaderOverlap بدل InvalidSizeOfHeaders
    let header_page1_pe = build_pe_from_mutation(PeSectionMutation::HeaderPageRvaCollision {
        header_pages: 0,
        section_page_offset: 0x0123,
        zero_virtual_size: false,
        overflow_size_of_headers: false,
    });
    let coff = binary_vm::parse_pe_coff_header(&header_page1_pe).unwrap();
    assert_eq!(
        binary_vm::parse_pe_section_headers(&header_page1_pe, &coff),
        Err(binary_vm::PeSectionError::VirtualHeaderOverlap { index: 0 })
    );
    fuzz_parse_binary(&header_page1_pe);

    // 4ب) ZeroVirtualSizeWxCollision يصل إلى OverlappingSections عبر كل أوضاع المحاذاة (بما فيها sub-page)
    for mode in 0u8..4u8 {
        let wx_pe = build_pe_from_mutation(PeSectionMutation::ZeroVirtualSizeWxCollision {
            page_index: 2,
            offset_a: 0x0135,
            offset_b: 0x0477,
            raw_size: 32,
            subpage_align_mode: mode,
        });
        let coff = binary_vm::parse_pe_coff_header(&wx_pe).unwrap();
        assert_eq!(
            binary_vm::parse_pe_section_headers(&wx_pe, &coff),
            Err(binary_vm::PeSectionError::OverlappingSections {
                first_index: 0,
                second_index: 1,
            }),
            "subpage_align_mode={mode} must reach OverlappingSections"
        );
        fuzz_parse_binary(&wx_pe);
    }

    // 4ج) OptionalHeaderEdge يمارس InvalidPeAlignment و InvalidSizeOfHeaders و zero-extent RVA
    let opt_bad_fa = build_pe_from_mutation(PeSectionMutation::OptionalHeaderEdge {
        size_mode: 6,  // 112 (PE32+)
        magic_mode: 1, // PE32+
        zero_sections: false,
        sec_align_mode: 5,  // 0x2_0000
        file_align_mode: 6, // 0x2_0000 (> 65536)
        image_size_mode: 5, // 0x4_0000
        soh_mode: 0,
        section_rva_mode: 3,
        zero_extent_section: false,
    });
    let coff = binary_vm::parse_pe_coff_header(&opt_bad_fa).unwrap();
    assert!(matches!(
        coff.optional_header(&opt_bad_fa),
        Err(binary_vm::BinaryParseError::InvalidPeAlignment { .. })
    ));
    fuzz_parse_binary(&opt_bad_fa);

    let opt_zero_ext_oob = build_pe_from_mutation(PeSectionMutation::OptionalHeaderEdge {
        size_mode: 6,  // 112 (PE32+)
        magic_mode: 1, // PE32+
        zero_sections: false,
        sec_align_mode: 3,  // 0x1000
        file_align_mode: 3, // 0x200
        image_size_mode: 4, // 0x4000
        soh_mode: 0,
        section_rva_mode: 5, // 0x5000 > SizeOfImage
        zero_extent_section: true,
    });
    let coff = binary_vm::parse_pe_coff_header(&opt_zero_ext_oob).unwrap();
    assert_eq!(
        binary_vm::parse_pe_section_headers(&opt_zero_ext_oob, &coff),
        Err(binary_vm::PeSectionError::VirtualRangeExceedsSizeOfImage {
            index: 0,
            virtual_end: 0x5000,
            size_of_image: 0x4000,
        })
    );
    fuzz_parse_binary(&opt_zero_ext_oob);

    // 5) تمرين fuzz_pe_sections_structured عبر بذور متعددة
    for b0 in 0u8..6u8 {
        for b1 in [0u8, 1, 2, 3, 4, 5, 6, 7] {
            let seed = [
                b0, b1, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
                0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
            ];
            fuzz_pe_sections_structured(&seed);
        }
    }
}
