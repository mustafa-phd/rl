use level_09_crypto_pqc::binary_vm::{
    BinaryParseError, ELF64_HEADER_LEN, PF_R, PF_W, PF_X, PT_LOAD, PhdrError, SHN_XINDEX,
    parse_elf64_header, parse_elf64_program_headers,
};

use super::sample_elf64_le;

fn make_two_load_elf(s0: (u64, u64, u64, u64, u64), s1: (u64, u64, u64, u64, u64)) -> Vec<u8> {
    let mut elf = vec![0u8; 4096];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&2u16.to_le_bytes());

    for (idx, (p_offset, p_vaddr, p_filesz, p_memsz, p_align)) in [s0, s1].into_iter().enumerate() {
        let base = 64 + idx * 56;
        elf[base..base + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[base + 4..base + 8].copy_from_slice(&PF_R.to_le_bytes());
        elf[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
        elf[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        elf[base + 32..base + 40].copy_from_slice(&p_filesz.to_le_bytes());
        elf[base + 40..base + 48].copy_from_slice(&p_memsz.to_le_bytes());
        elf[base + 48..base + 56].copy_from_slice(&p_align.to_le_bytes());
    }
    elf
}

fn assert_shstrndx_rules() {
    // 1) e_shstrndx >= e_shnum عند وجود مقاطع (e_shnum == 2) يُرفض
    let mut bad_shstrndx = sample_elf64_le();
    bad_shstrndx[62..64].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(
        parse_elf64_header(&bad_shstrndx),
        Err(BinaryParseError::InvalidSectionStringIndex {
            shstrndx: 2,
            shnum: 2,
        })
    );

    // 1ب) عند e_shnum == 0 يُقبل e_shstrndx == 0 (SHN_UNDEF) و 0xFFFF (SHN_XINDEX) وتُرفض أي قيمة أخرى
    let mut zero_sections_ok = sample_elf64_le();
    zero_sections_ok[40..48].copy_from_slice(&0u64.to_le_bytes()); // e_shoff = 0
    zero_sections_ok[58..60].copy_from_slice(&0u16.to_le_bytes()); // e_shentsize = 0
    zero_sections_ok[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum = 0
    zero_sections_ok[62..64].copy_from_slice(&0u16.to_le_bytes()); // e_shstrndx = 0
    let parsed_zero = parse_elf64_header(&zero_sections_ok).unwrap();
    assert_eq!(parsed_zero.e_shnum, 0);
    assert_eq!(parsed_zero.e_shstrndx, 0);

    let mut zero_sections_xindex_no_shoff = zero_sections_ok.clone();
    zero_sections_xindex_no_shoff[62..64].copy_from_slice(&SHN_XINDEX.to_le_bytes());
    assert_eq!(
        parse_elf64_header(&zero_sections_xindex_no_shoff),
        Err(BinaryParseError::OverlappingHeaderRegion)
    );

    let mut zero_sections_xindex = vec![0u8; 64 + 128];
    zero_sections_xindex[..64].copy_from_slice(&zero_sections_ok[..64]);
    zero_sections_xindex[32..40].copy_from_slice(&0u64.to_le_bytes()); // e_phoff = 0
    zero_sections_xindex[56..58].copy_from_slice(&0u16.to_le_bytes()); // e_phnum = 0
    zero_sections_xindex[40..48].copy_from_slice(&64u64.to_le_bytes()); // e_shoff = 64
    zero_sections_xindex[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize = 64
    zero_sections_xindex[62..64].copy_from_slice(&SHN_XINDEX.to_le_bytes());
    zero_sections_xindex[64 + 32..64 + 40].copy_from_slice(&2u64.to_le_bytes()); // shdr[0].sh_size = 2
    zero_sections_xindex[64 + 40..64 + 44].copy_from_slice(&1u32.to_le_bytes()); // shdr[0].sh_link = 1
    let parsed_xindex = parse_elf64_header(&zero_sections_xindex).unwrap();
    assert_eq!(parsed_xindex.e_shnum, 0);
    assert_eq!(parsed_xindex.e_shstrndx, SHN_XINDEX);
    assert_eq!(
        parsed_xindex
            .section_table(&zero_sections_xindex)
            .unwrap()
            .len(),
        128
    );

    for invalid_shstrndx in [1u16, 0xFFFEu16] {
        let mut zero_sections_bad = zero_sections_ok.clone();
        zero_sections_bad[62..64].copy_from_slice(&invalid_shstrndx.to_le_bytes());
        let err = parse_elf64_header(&zero_sections_bad).unwrap_err();
        assert_eq!(
            err,
            BinaryParseError::InvalidSectionStringIndex {
                shstrndx: invalid_shstrndx,
                shnum: 0,
            }
        );
        let msg = err.to_string();
        assert!(msg.contains("SHN_UNDEF") && msg.contains("e_shnum == 0"));
    }
}

fn assert_load_alignment_and_overlap() {
    // 2) شريحتان PT_LOAD متوافقتا المحاذاة وغير متداخلتين تنجحان
    let valid_two = make_two_load_elf(
        (0x200, 0x40_0200, 64, 64, 0x1000),
        (0x400, 0x40_1400, 64, 128, 0x1000),
    );
    let hdr = parse_elf64_header(&valid_two).unwrap();
    assert_eq!(
        parse_elf64_program_headers(&valid_two, &hdr).unwrap().len(),
        2
    );

    // 3) مخالفة محاذاة PT_LOAD (p_offset % p_align != p_vaddr % p_align)
    let bad_align = make_two_load_elf(
        (0x200, 0x40_0201, 64, 64, 0x1000),
        (0x400, 0x40_1400, 64, 128, 0x1000),
    );
    let hdr = parse_elf64_header(&bad_align).unwrap();
    assert_eq!(
        parse_elf64_program_headers(&bad_align, &hdr),
        Err(PhdrError::InvalidLoadAlignment {
            index: 0,
            p_offset: 0x200,
            p_vaddr: 0x40_0201,
            p_align: 0x1000,
        })
    );

    // 4) فيضان p_vaddr + p_memsz
    let vaddr_overflow = make_two_load_elf(
        (0x200, u64::MAX - 15, 0, 32, 0),
        (0x400, 0x40_1400, 64, 128, 0x1000),
    );
    let hdr = parse_elf64_header(&vaddr_overflow).unwrap();
    assert_eq!(
        parse_elf64_program_headers(&vaddr_overflow, &hdr),
        Err(PhdrError::VirtualAddressOverflow { index: 0 })
    );

    // 5) تداخل شريحتين PT_LOAD في الذاكرة الافتراضية
    let overlapping = make_two_load_elf(
        (0x200, 0x40_0200, 64, 0x300, 0x1000),
        (0x400, 0x40_0400, 64, 0x200, 0x1000),
    );
    let hdr = parse_elf64_header(&overlapping).unwrap();
    assert_eq!(
        parse_elf64_program_headers(&overlapping, &hdr),
        Err(PhdrError::OverlappingLoadSegments {
            first_index: 0,
            second_index: 1,
        })
    );

    // 6) رفض p_align غير قوة للعدد 2 (مثل 3) حتى مع تطابق الباقي، مع الإبقاء على 0 و 1 غير مقيّدَين
    let non_pow2_align = make_two_load_elf(
        (0x300, 0x40_0300, 64, 64, 3),
        (0x400, 0x40_1400, 64, 64, 0x1000),
    );
    let hdr = parse_elf64_header(&non_pow2_align).unwrap();
    assert_eq!(
        parse_elf64_program_headers(&non_pow2_align, &hdr),
        Err(PhdrError::InvalidLoadAlignment {
            index: 0,
            p_offset: 0x300,
            p_vaddr: 0x40_0300,
            p_align: 3,
        })
    );

    // 6ب) قيم p_align = 0 أو 1 تعفي من المحاذاة الإضافية فقط لكنها تُبقي تطابق صفحة 4 KiB إلزاميًا
    let unconstrained_align =
        make_two_load_elf((0x200, 0x40_0200, 64, 64, 0), (0x400, 0x40_1400, 64, 64, 1));
    let hdr = parse_elf64_header(&unconstrained_align).unwrap();
    assert_eq!(
        parse_elf64_program_headers(&unconstrained_align, &hdr)
            .unwrap()
            .len(),
        2
    );

    for (bad_offset, bad_vaddr, bad_align) in [
        (0x200, 0x40_0201, 0u64),
        (0x100, 0x40_0200, 1u64),
        (0x100, 0x40_0200, 0x100u64),
    ] {
        let bad_page_congruence = make_two_load_elf(
            (bad_offset, bad_vaddr, 64, 64, bad_align),
            (0x400, 0x40_1400, 64, 64, 0x1000),
        );
        let hdr = parse_elf64_header(&bad_page_congruence).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&bad_page_congruence, &hdr),
            Err(PhdrError::InvalidLoadAlignment {
                index: 0,
                p_offset: bad_offset,
                p_vaddr: bad_vaddr,
                p_align: bad_align,
            })
        );
    }
}

fn assert_page_isolation_and_header_overlap() {
    // 7) شريحتان PT_LOAD متداخلتان بترتيب غير مرتّب تُكتشفان وتُطبّع فهارسهما (min, max)
    let unsorted_overlapping = make_two_load_elf(
        (0x400, 0x40_0400, 64, 0x200, 0x1000),
        (0x200, 0x40_0200, 64, 0x300, 0x1000),
    );
    let hdr = parse_elf64_header(&unsorted_overlapping).unwrap();
    assert_eq!(
        parse_elf64_program_headers(&unsorted_overlapping, &hdr),
        Err(PhdrError::OverlappingLoadSegments {
            first_index: 0,
            second_index: 1,
        })
    );

    // 8) نطاقان نصف مفتوحَين متلامسان على حدود صفحات كاملة ([0x40_1000, 0x40_2000) و [0x40_2000, 0x40_3000)) ينجحان
    for (s0, s1) in [
        (
            (0x0, 0x40_1000, 64, 0x1000, 0x1000),
            (0x0, 0x40_2000, 64, 0x1000, 0x1000),
        ),
        (
            (0x0, 0x40_2000, 64, 0x1000, 0x1000),
            (0x0, 0x40_1000, 64, 0x1000, 0x1000),
        ),
    ] {
        let touching = make_two_load_elf(s0, s1);
        let hdr = parse_elf64_header(&touching).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&touching, &hdr).unwrap().len(),
            2
        );
    }

    // 9) شريحتان PT_LOAD متجاورتان بالبايت (PF_R|PF_X و PF_R|PF_W) على نفس صفحة 4 KiB تُرفضان لمنع كسر W^X الصفحي
    let mut same_page_wx = make_two_load_elf(
        (0x100, 0x40_0100, 64, 64, 0x1000),
        (0x200, 0x40_0200, 64, 64, 0x1000),
    );
    same_page_wx[64 + 4..64 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    same_page_wx[64 + 56 + 4..64 + 56 + 8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
    let hdr = parse_elf64_header(&same_page_wx).unwrap();
    assert_eq!(
        parse_elf64_program_headers(&same_page_wx, &hdr),
        Err(PhdrError::OverlappingLoadSegments {
            first_index: 0,
            second_index: 1,
        })
    );

    // 10) فيضان التقريب للأعلى لحد صفحة 4 KiB عند قرب u64::MAX، و p_align = 1 << 63 الصالح
    let page_round_overflow = make_two_load_elf(
        (0x0, u64::MAX - 0xFFF, 0, 1, 0x1000),
        (0x400, 0x40_1400, 64, 64, 0x1000),
    );
    let hdr = parse_elf64_header(&page_round_overflow).unwrap();
    assert_eq!(
        parse_elf64_program_headers(&page_round_overflow, &hdr),
        Err(PhdrError::VirtualAddressOverflow { index: 0 })
    );

    let large_align_valid = make_two_load_elf(
        (0x0, 1u64 << 63, 0, 1, 1u64 << 63),
        (0x400, 0x40_1400, 64, 64, 0x1000),
    );
    let hdr = parse_elf64_header(&large_align_valid).unwrap();
    assert_eq!(
        parse_elf64_program_headers(&large_align_valid, &hdr)
            .unwrap()
            .len(),
        2
    );

    // شريحتان PT_LOAD بمحاذاة 2 MiB (0x20_0000) ومنفصلتان على مستوى صفحات 4 KiB (R+X ثم R+W) تنجحان
    let mut two_mib_disjoint = vec![0u8; 0x3000];
    two_mib_disjoint[0..4].copy_from_slice(b"\x7fELF");
    two_mib_disjoint[4] = 2;
    two_mib_disjoint[5] = 1;
    two_mib_disjoint[6] = 1;
    two_mib_disjoint[16..18].copy_from_slice(&3u16.to_le_bytes());
    two_mib_disjoint[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
    two_mib_disjoint[20..24].copy_from_slice(&1u32.to_le_bytes());
    two_mib_disjoint[32..40].copy_from_slice(&64u64.to_le_bytes());
    two_mib_disjoint[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes());
    two_mib_disjoint[54..56].copy_from_slice(&56u16.to_le_bytes());
    two_mib_disjoint[56..58].copy_from_slice(&2u16.to_le_bytes());
    for (idx, (flags, p_offset, p_vaddr)) in [
        (PF_R | PF_X, 0x1000u64, 0x40_1000u64),
        (PF_R | PF_W, 0x2000u64, 0x40_2000u64),
    ]
    .into_iter()
    .enumerate()
    {
        let base = 64 + idx * 56;
        two_mib_disjoint[base..base + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        two_mib_disjoint[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
        two_mib_disjoint[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
        two_mib_disjoint[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        two_mib_disjoint[base + 32..base + 40].copy_from_slice(&64u64.to_le_bytes());
        two_mib_disjoint[base + 40..base + 48].copy_from_slice(&0x1000u64.to_le_bytes());
        two_mib_disjoint[base + 48..base + 56].copy_from_slice(&0x20_0000u64.to_le_bytes());
    }
    let hdr = parse_elf64_header(&two_mib_disjoint).unwrap();
    assert_eq!(
        parse_elf64_program_headers(&two_mib_disjoint, &hdr)
            .unwrap()
            .len(),
        2
    );

    // شريحة PT_LOAD فارغة (p_memsz == 0) لا تُدرج نطاقًا صفحيًا ولا تتعارض مع شريحة أخرى على نفس الصفحة
    let zero_memsz = make_two_load_elf(
        (0x200, 0x40_0200, 0, 0, 0x1000),
        (0x200, 0x40_0200, 64, 64, 0x1000),
    );
    let hdr = parse_elf64_header(&zero_memsz).unwrap();
    assert_eq!(
        parse_elf64_program_headers(&zero_memsz, &hdr)
            .unwrap()
            .len(),
        2
    );

    // 11) رفض تداخل جدول Program Headers أو Section Headers مع ترويسة ELF64 الثابتة (< 64 بايت)
    for bad_off in [0u64, 8, 63] {
        let mut overlap_phoff = sample_elf64_le();
        overlap_phoff[32..40].copy_from_slice(&bad_off.to_le_bytes());
        assert_eq!(
            parse_elf64_header(&overlap_phoff),
            Err(BinaryParseError::OverlappingHeaderRegion)
        );

        let mut overlap_shoff = sample_elf64_le();
        overlap_shoff[40..48].copy_from_slice(&bad_off.to_le_bytes());
        let hdr = parse_elf64_header(&overlap_shoff).unwrap();
        assert_eq!(
            hdr.section_table(&overlap_shoff),
            Err(BinaryParseError::OverlappingHeaderRegion)
        );
    }
    assert!(
        BinaryParseError::OverlappingHeaderRegion
            .to_string()
            .contains("ELF64")
    );
}

#[test]
fn elf64_enforces_shstrndx_load_alignment_vaddr_overflow_and_overlap() {
    assert_shstrndx_rules();
    assert_load_alignment_and_overlap();
    assert_page_isolation_and_header_overlap();
}
