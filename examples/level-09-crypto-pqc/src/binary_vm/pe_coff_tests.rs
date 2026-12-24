use super::*;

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
fn pe_section_headers_reject_zero_virtual_size_wx_collision_and_u32_page_rounding_overflow() {
    let headers_end = 80 + 4 + PE_COFF_HEADER_LEN + 112;
    let section_table_end = (headers_end + 2 * PE_SECTION_HEADER_LEN) as u32;

    // 1) مقطعان عند نفس RVA مع virtual_size == 0 و size_of_raw_data == 32 (R|X مقابل R|W)
    //    يجب رفضهما بـ OverlappingSections لمنع تجاوز W^X الصفحي
    let (zero_vsize_wx_collision, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            0,
            0x1000,
            32,
            section_table_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            0,
            0x1000,
            32,
            section_table_end + 32,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    let coff = parse_pe_coff_header(&zero_vsize_wx_collision).unwrap();
    assert_eq!(
        parse_pe_section_headers(&zero_vsize_wx_collision, &coff),
        Err(PeSectionError::OverlappingSections {
            first_index: 0,
            second_index: 1,
        })
    );

    // 2) مقطع عند 0xFFFF_F800 بحجم فعلي 0x100 (عبر virtual_size) يفيض عند التقريب لـ 4 KiB في u32
    let (high_rva_vsize, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            0x100,
            0xFFFF_F800,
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
    let coff = parse_pe_coff_header(&high_rva_vsize).unwrap();
    assert_eq!(
        parse_pe_section_headers(&high_rva_vsize, &coff),
        Err(PeSectionError::VirtualAddressOverflow { index: 0 })
    );

    // 3) مقطع عند 0xFFFF_F800 مع virtual_size == 0 و size_of_raw_data == 0x100 يفيض أيضًا
    let (high_rva_raw_size, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            0,
            0xFFFF_F800,
            0x100,
            section_table_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            64,
            0x2000,
            32,
            section_table_end + 0x100,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    let coff = parse_pe_coff_header(&high_rva_raw_size).unwrap();
    assert_eq!(
        parse_pe_section_headers(&high_rva_raw_size, &coff),
        Err(PeSectionError::VirtualAddressOverflow { index: 0 })
    );

    // 4) مقطعان منفصلان صفحيًا مع virtual_size == 0 و size_of_raw_data > 0 بعد صفحات الترويسات ينجحان
    let (valid_zero_vsize, _) = build_pe_with_two_sections(
        (
            b".text\0\0\0",
            0,
            0x1000,
            32,
            section_table_end,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (
            b".data\0\0\0",
            0,
            0x2000,
            32,
            section_table_end + 32,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    );
    let coff = parse_pe_coff_header(&valid_zero_vsize).unwrap();
    let sections = parse_pe_section_headers(&valid_zero_vsize, &coff).unwrap();
    assert_eq!(sections.len(), 2);
    assert_eq!(
        sections[0].mapped_extent(),
        PeMappedExtent {
            virtual_address: 0x1000,
            mapped_size: 32,
        }
    );
    assert_eq!(
        sections[1].mapped_extent(),
        PeMappedExtent {
            virtual_address: 0x2000,
            mapped_size: 32,
        }
    );
}
