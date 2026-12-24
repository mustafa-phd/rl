use level_09_crypto_pqc::binary_vm;
use level_09_fuzz::binary_vm::*;

fn mutate_bytes(base: &[u8], f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut buf = base.to_vec();
    f(&mut buf);
    buf
}

#[test]
fn fuzz_parse_binary_exercises_multi_phdr_elf64_regression_corpus() {
    let mut elf = vec![0u8; 4096];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&(binary_vm::ELF64_HEADER_LEN as u16).to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&3u16.to_le_bytes());

    let write_phdr = |buf: &mut [u8],
                      idx: usize,
                      p_type: u32,
                      p_flags: u32,
                      p_offset: u64,
                      p_vaddr: u64,
                      p_filesz: u64,
                      p_memsz: u64,
                      p_align: u64| {
        let base = 64 + idx * 56;
        buf[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&p_flags.to_le_bytes());
        buf[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
        buf[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        buf[base + 32..base + 40].copy_from_slice(&p_filesz.to_le_bytes());
        buf[base + 40..base + 48].copy_from_slice(&p_memsz.to_le_bytes());
        buf[base + 48..base + 56].copy_from_slice(&p_align.to_le_bytes());
    };

    // عينة صالحة متعددة الشرائح: PT_LOAD (R+X)، PT_LOAD (R+W)، PT_GNU_STACK (R+W)
    write_phdr(
        &mut elf,
        0,
        binary_vm::PT_LOAD,
        binary_vm::PF_R | binary_vm::PF_X,
        0x200,
        0x40_0200,
        64,
        64,
        0x1000,
    );
    write_phdr(
        &mut elf,
        1,
        binary_vm::PT_LOAD,
        binary_vm::PF_R | binary_vm::PF_W,
        0x400,
        0x40_1400,
        64,
        128,
        0x1000,
    );
    write_phdr(
        &mut elf,
        2,
        binary_vm::PT_GNU_STACK,
        binary_vm::PF_R | binary_vm::PF_W,
        0,
        0,
        0,
        0,
        0,
    );
    let hdr = binary_vm::parse_elf64_header(&elf).unwrap();
    assert_eq!(
        binary_vm::parse_elf64_program_headers(&elf, &hdr)
            .unwrap()
            .len(),
        3
    );
    fuzz_parse_binary(&elf);

    // عينة PT_GNU_STACK قابلة للتنفيذ فقط (PF_X) تُرفض بلا panic
    fuzz_parse_binary(&mutate_bytes(&elf, |buf| {
        write_phdr(
            buf,
            2,
            binary_vm::PT_GNU_STACK,
            binary_vm::PF_X,
            0,
            0,
            0,
            0,
            0,
        );
    }));

    // عينة شرائح PT_LOAD متداخلة بالبايت تُرفض بلا panic
    fuzz_parse_binary(&mutate_bytes(&elf, |buf| {
        write_phdr(
            buf,
            1,
            binary_vm::PT_LOAD,
            binary_vm::PF_R | binary_vm::PF_W,
            0x200,
            0x40_0220,
            64,
            64,
            0x1000,
        );
    }));

    // عينة صالحة لشريحتين PT_LOAD بمحاذاة 2 MiB ومنفصلتين على مستوى صفحات 4 KiB
    let mut two_mib_elf = vec![0u8; 0x3000];
    two_mib_elf[..64].copy_from_slice(&elf[..64]);
    two_mib_elf[56..58].copy_from_slice(&2u16.to_le_bytes());
    write_phdr(
        &mut two_mib_elf,
        0,
        binary_vm::PT_LOAD,
        binary_vm::PF_R | binary_vm::PF_X,
        0x1000,
        0x40_1000,
        64,
        0x1000,
        0x20_0000,
    );
    write_phdr(
        &mut two_mib_elf,
        1,
        binary_vm::PT_LOAD,
        binary_vm::PF_R | binary_vm::PF_W,
        0x2000,
        0x40_2000,
        64,
        0x1000,
        0x20_0000,
    );
    let hdr_2m = binary_vm::parse_elf64_header(&two_mib_elf).unwrap();
    assert_eq!(
        binary_vm::parse_elf64_program_headers(&two_mib_elf, &hdr_2m)
            .unwrap()
            .len(),
        2
    );
    fuzz_parse_binary(&two_mib_elf);

    // عينة شريحتين PT_LOAD منفصلتين بالبايت لكن على نفس صفحة 4 KiB (R+X و R+W) تُرفض بلا panic
    let mut same_page_wx = elf;
    write_phdr(
        &mut same_page_wx,
        1,
        binary_vm::PT_LOAD,
        binary_vm::PF_R | binary_vm::PF_W,
        0x300,
        0x40_0300,
        64,
        64,
        0x1000,
    );
    let hdr = binary_vm::parse_elf64_header(&same_page_wx).unwrap();
    assert_eq!(
        binary_vm::parse_elf64_program_headers(&same_page_wx, &hdr),
        Err(binary_vm::PhdrError::OverlappingLoadSegments {
            first_index: 0,
            second_index: 1,
        })
    );
    fuzz_parse_binary(&same_page_wx);
}

#[allow(clippy::too_many_arguments)]
#[test]
fn fuzz_differential_binary_covers_elf64_phdr_and_pe_section_table_oracles() {
    let make_elf = |phnum: u16, total_len: usize| -> Vec<u8> {
        let mut elf = vec![0u8; total_len];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&(binary_vm::ELF64_HEADER_LEN as u16).to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&phnum.to_le_bytes());
        elf
    };
    let write_phdr = |buf: &mut [u8],
                      idx: usize,
                      p_type: u32,
                      p_flags: u32,
                      p_offset: u64,
                      p_vaddr: u64,
                      p_filesz: u64,
                      p_memsz: u64,
                      p_align: u64| {
        let base = 64 + idx * 56;
        buf[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&p_flags.to_le_bytes());
        buf[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
        buf[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        buf[base + 32..base + 40].copy_from_slice(&p_filesz.to_le_bytes());
        buf[base + 40..base + 48].copy_from_slice(&p_memsz.to_le_bytes());
        buf[base + 48..base + 56].copy_from_slice(&p_align.to_le_bytes());
    };

    // 1) ELF64 صالحة تتضمن PT_LOAD بحجم p_memsz == 0 (تُتجاهل في فحص تداخل الصفحات)
    let mut valid_with_zero_memsz = make_elf(2, 0x2000);
    write_phdr(
        &mut valid_with_zero_memsz,
        0,
        binary_vm::PT_LOAD,
        binary_vm::PF_R | binary_vm::PF_X,
        0x1000,
        0x40_1000,
        64,
        64,
        0x1000,
    );
    write_phdr(
        &mut valid_with_zero_memsz,
        1,
        binary_vm::PT_LOAD,
        binary_vm::PF_R | binary_vm::PF_W,
        0x1000,
        0x40_1000,
        0,
        0,
        0x1000,
    );
    let hdr = binary_vm::parse_elf64_header(&valid_with_zero_memsz).unwrap();
    assert!(binary_vm::parse_elf64_program_headers(&valid_with_zero_memsz, &hdr).is_ok());
    fuzz_differential_binary(&valid_with_zero_memsz);

    // 2) ELF64 غير محاذية على صفحة 4 KiB (حتى عند p_align == 0)
    let mut misaligned_page = make_elf(1, 0x2000);
    write_phdr(
        &mut misaligned_page,
        0,
        binary_vm::PT_LOAD,
        binary_vm::PF_R | binary_vm::PF_X,
        0x1004,
        0x40_1000,
        64,
        64,
        0,
    );
    let hdr = binary_vm::parse_elf64_header(&misaligned_page).unwrap();
    assert!(matches!(
        binary_vm::parse_elf64_program_headers(&misaligned_page, &hdr),
        Err(binary_vm::PhdrError::InvalidLoadAlignment { .. })
    ));
    fuzz_differential_binary(&misaligned_page);

    // 3) ELF64 بـ p_align ليست قوة للعدد 2
    let mut non_pow2_align = make_elf(1, 0x2000);
    write_phdr(
        &mut non_pow2_align,
        0,
        binary_vm::PT_LOAD,
        binary_vm::PF_R | binary_vm::PF_X,
        0x1000,
        0x40_1000,
        64,
        64,
        0x3000,
    );
    let hdr = binary_vm::parse_elf64_header(&non_pow2_align).unwrap();
    assert!(matches!(
        binary_vm::parse_elf64_program_headers(&non_pow2_align, &hdr),
        Err(binary_vm::PhdrError::InvalidLoadAlignment { .. })
    ));
    fuzz_differential_binary(&non_pow2_align);

    // 4) ELF64 بانتهاك W^X (PF_W | PF_X) على PT_LOAD
    let mut rwx_load = make_elf(1, 0x2000);
    write_phdr(
        &mut rwx_load,
        0,
        binary_vm::PT_LOAD,
        binary_vm::PF_R | binary_vm::PF_W | binary_vm::PF_X,
        0x1000,
        0x40_1000,
        64,
        64,
        0x1000,
    );
    let hdr = binary_vm::parse_elf64_header(&rwx_load).unwrap();
    assert!(matches!(
        binary_vm::parse_elf64_program_headers(&rwx_load, &hdr),
        Err(binary_vm::PhdrError::WritableExecutableSegment { .. })
    ));
    fuzz_differential_binary(&rwx_load);

    // 5) PE/COFF بجدول مقاطع صالح (0 مقاطع ومقطعين مع OptionalHeader) وجدول مبتور
    let make_pe = |num_sections: u16, opt_len: u16, total_len: usize| -> Vec<u8> {
        let mut pe = vec![0u8; total_len];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&80u32.to_le_bytes());
        pe[80..84].copy_from_slice(b"PE\0\0");
        pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[86..88].copy_from_slice(&num_sections.to_le_bytes());
        pe[100..102].copy_from_slice(&opt_len.to_le_bytes());
        pe
    };

    // headers_end = 80 + 4 + 20 + 112 = 216; 2 sections = 80 bytes -> 296 bytes
    let valid_pe_sections = make_pe(2, 112, 296);
    let coff = binary_vm::parse_pe_coff_header(&valid_pe_sections).unwrap();
    assert_eq!(coff.section_table(&valid_pe_sections).unwrap().len(), 80);
    fuzz_differential_binary(&valid_pe_sections);

    // جدول مقاطع مبتور ببايت واحد
    let truncated_pe_sections = &valid_pe_sections[..295];
    assert_eq!(
        coff.section_table(truncated_pe_sections),
        Err(binary_vm::BinaryParseError::OutOfBounds)
    );
    fuzz_differential_binary(truncated_pe_sections);

    // 0 مقاطع مع OptionalHeader مكتمل ومع OptionalHeader مبتور
    let zero_sec_ok = make_pe(0, 112, 216);
    let coff_zero = binary_vm::parse_pe_coff_header(&zero_sec_ok).unwrap();
    assert_eq!(coff_zero.section_table(&zero_sec_ok), Ok(&[][..]));
    fuzz_differential_binary(&zero_sec_ok);
    fuzz_differential_binary(&zero_sec_ok[..200]);

    // 6) ELF64 section_table: جدول مقاطع صالح، متداخل مع الترويسة (<64)، صغير المدخل (<64)، ومبتور
    let mut elf_with_sections = make_elf(0, 256);
    elf_with_sections[40..48].copy_from_slice(&128u64.to_le_bytes()); // e_shoff = 128
    elf_with_sections[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize = 64
    elf_with_sections[60..62].copy_from_slice(&2u16.to_le_bytes()); // e_shnum = 2
    elf_with_sections[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx = 1 < 2
    let hdr_sec = binary_vm::parse_elf64_header(&elf_with_sections).unwrap();
    assert_eq!(
        hdr_sec.section_table(&elf_with_sections).unwrap().len(),
        128
    );
    fuzz_parse_binary(&elf_with_sections);

    fuzz_parse_binary(&mutate_bytes(&elf_with_sections, |buf| {
        buf[40..48].copy_from_slice(&32u64.to_le_bytes());
    }));
    fuzz_parse_binary(&mutate_bytes(&elf_with_sections, |buf| {
        buf[58..60].copy_from_slice(&32u16.to_le_bytes());
    }));

    fuzz_parse_binary(&elf_with_sections[..255]);

    // 7) PE optional_header_format: PE32 (0x010B)، PE32+ (0x020B)، مبتور، و magic خاطئ
    let mut pe32 = make_pe(0, 96, 200);
    pe32[104..106].copy_from_slice(&binary_vm::PE32_OPTIONAL_MAGIC.to_le_bytes());
    pe32[104 + 32..104 + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe32[104 + 36..104 + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe32[104 + 56..104 + 60].copy_from_slice(&0x4000u32.to_le_bytes());
    pe32[104 + 60..104 + 64].copy_from_slice(&200u32.to_le_bytes());
    assert_eq!(
        binary_vm::parse_pe_coff_header(&pe32)
            .unwrap()
            .optional_header_format(&pe32),
        Ok(binary_vm::PeFormat::Pe32)
    );
    fuzz_parse_binary(&pe32);

    let mut pe32_plus = make_pe(0, 112, 216);
    pe32_plus[104..106].copy_from_slice(&binary_vm::PE32_PLUS_OPTIONAL_MAGIC.to_le_bytes());
    pe32_plus[104 + 32..104 + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe32_plus[104 + 36..104 + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe32_plus[104 + 56..104 + 60].copy_from_slice(&0x4000u32.to_le_bytes());
    pe32_plus[104 + 60..104 + 64].copy_from_slice(&216u32.to_le_bytes());
    assert_eq!(
        binary_vm::parse_pe_coff_header(&pe32_plus)
            .unwrap()
            .optional_header_format(&pe32_plus),
        Ok(binary_vm::PeFormat::Pe32Plus)
    );
    fuzz_parse_binary(&pe32_plus);

    let mut pe32_short = make_pe(0, 95, 200);
    pe32_short[104..106].copy_from_slice(&binary_vm::PE32_OPTIONAL_MAGIC.to_le_bytes());
    fuzz_parse_binary(&pe32_short);

    let mut pe_bad_magic = make_pe(0, 112, 216);
    pe_bad_magic[104..106].copy_from_slice(&0x030Bu16.to_le_bytes());
    fuzz_parse_binary(&pe_bad_magic);
}

#[test]
fn fuzz_differential_and_parse_binary_enforce_zero_shnum_shstrndx() {
    let mut zero_shnum_elf = vec![0u8; binary_vm::ELF64_HEADER_LEN];
    zero_shnum_elf[0..4].copy_from_slice(b"\x7fELF");
    zero_shnum_elf[4] = 2; // ELFCLASS64
    zero_shnum_elf[5] = 1; // Little-Endian
    zero_shnum_elf[6] = 1; // EI_VERSION = 1
    zero_shnum_elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    zero_shnum_elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // x86_64
    zero_shnum_elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version = 1
    zero_shnum_elf[52..54].copy_from_slice(&(binary_vm::ELF64_HEADER_LEN as u16).to_le_bytes());
    // e_shnum = 0, e_shstrndx = 0 (SHN_UNDEF) مقبول؛ أما SHN_XINDEX دون shdr[0] صالح فيُرفض
    assert!(binary_vm::parse_elf64_header(&zero_shnum_elf).is_ok());
    fuzz_differential_binary(&zero_shnum_elf);
    fuzz_parse_binary(&zero_shnum_elf);

    let xindex_no_shoff = mutate_bytes(&zero_shnum_elf, |buf| {
        buf[62..64].copy_from_slice(&binary_vm::SHN_XINDEX.to_le_bytes());
    });
    assert_eq!(
        binary_vm::parse_elf64_header(&xindex_no_shoff),
        Err(binary_vm::BinaryParseError::OverlappingHeaderRegion)
    );
    fuzz_differential_binary(&xindex_no_shoff);
    fuzz_parse_binary(&xindex_no_shoff);

    let mut xindex_valid = vec![0u8; 64 + 128];
    xindex_valid[..64].copy_from_slice(&zero_shnum_elf);
    xindex_valid[40..48].copy_from_slice(&64u64.to_le_bytes());
    xindex_valid[58..60].copy_from_slice(&64u16.to_le_bytes());
    xindex_valid[62..64].copy_from_slice(&binary_vm::SHN_XINDEX.to_le_bytes());
    xindex_valid[64 + 32..64 + 40].copy_from_slice(&2u64.to_le_bytes());
    xindex_valid[64 + 40..64 + 44].copy_from_slice(&1u32.to_le_bytes());
    let xhdr = binary_vm::parse_elf64_header(&xindex_valid).unwrap();
    assert_eq!(xhdr.e_shstrndx, binary_vm::SHN_XINDEX);
    assert_eq!(xhdr.section_table(&xindex_valid).unwrap().len(), 128);
    fuzz_differential_binary(&xindex_valid);
    fuzz_parse_binary(&xindex_valid);

    for invalid_shstrndx in [1u16, 0xFFFEu16] {
        let bad_elf = mutate_bytes(&zero_shnum_elf, |buf| {
            buf[62..64].copy_from_slice(&invalid_shstrndx.to_le_bytes());
        });
        assert_eq!(
            binary_vm::parse_elf64_header(&bad_elf),
            Err(binary_vm::BinaryParseError::InvalidSectionStringIndex {
                shstrndx: invalid_shstrndx,
                shnum: 0,
            })
        );
        fuzz_differential_binary(&bad_elf);
        fuzz_parse_binary(&bad_elf);
    }

    // e_phentsize == 64 عندما e_phnum > 0 يُرفض في المحلّل والمرجع المستقل
    let mut oversized_phent = vec![0u8; 64 + 64];
    oversized_phent[..64].copy_from_slice(&zero_shnum_elf);
    oversized_phent[32..40].copy_from_slice(&64u64.to_le_bytes());
    oversized_phent[54..56].copy_from_slice(&64u16.to_le_bytes());
    oversized_phent[56..58].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(
        binary_vm::parse_elf64_header(&oversized_phent),
        Err(binary_vm::BinaryParseError::InvalidProgramHeaderSize(64))
    );
    fuzz_differential_binary(&oversized_phent);
    fuzz_parse_binary(&oversized_phent);
}

#[test]
fn fuzz_differential_covers_elf64_direct_shstrndx_and_pn_xnum_for_le_and_be() {
    for is_le in [true, false] {
        let put_u16 = |buf: &mut [u8], off: usize, v: u16| {
            let b = if is_le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf[off..off + 2].copy_from_slice(&b);
        };
        let put_u32 = |buf: &mut [u8], off: usize, v: u32| {
            let b = if is_le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf[off..off + 4].copy_from_slice(&b);
        };
        let put_u64 = |buf: &mut [u8], off: usize, v: u64| {
            let b = if is_le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf[off..off + 8].copy_from_slice(&b);
        };

        // 1) e_shnum == 0 + فهرس e_shstrndx مباشر صالح (1 < shdr[0].sh_size == 2) + PN_XNUM (sh_info == 1)
        let mut elf = vec![0u8; 0x3000];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = if is_le { 1 } else { 2 };
        elf[6] = 1;
        put_u16(&mut elf, 16, 3);
        put_u16(&mut elf, 18, if is_le { 0x3E } else { 0x16 });
        put_u32(&mut elf, 20, 1);
        put_u64(&mut elf, 32, 64); // e_phoff
        put_u64(&mut elf, 40, 0x2000); // e_shoff
        put_u16(&mut elf, 52, binary_vm::ELF64_HEADER_LEN as u16);
        put_u16(&mut elf, 54, binary_vm::ELF64_PHDR_MIN_SIZE);
        put_u16(&mut elf, 56, binary_vm::PN_XNUM);
        put_u16(&mut elf, 58, binary_vm::ELF64_SHDR_MIN_SIZE);
        put_u16(&mut elf, 60, 0); // e_shnum = 0
        put_u16(&mut elf, 62, 1); // direct e_shstrndx = 1
        // shdr[0]: sh_size = 2, sh_info = 1
        put_u64(&mut elf, 0x2000 + 32, 2);
        put_u32(&mut elf, 0x2000 + 44, 1);
        // phdr[0]: PT_LOAD (R|X)
        put_u32(&mut elf, 64, binary_vm::PT_LOAD);
        put_u32(&mut elf, 64 + 4, binary_vm::PF_R | binary_vm::PF_X);
        put_u64(&mut elf, 64 + 8, 0x1000);
        put_u64(&mut elf, 64 + 16, 0x40_1000);
        put_u64(&mut elf, 64 + 32, 64);
        put_u64(&mut elf, 64 + 40, 64);
        put_u64(&mut elf, 64 + 48, 0x1000);

        let hdr = binary_vm::parse_elf64_header(&elf).unwrap();
        assert_eq!(
            binary_vm::parse_elf64_program_headers(&elf, &hdr)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(hdr.section_table(&elf).unwrap().len(), 128);
        fuzz_parse_binary(&elf);

        // 2) فهرس مباشر خارج الحدود (>= sh_size) يُرفض تفاضليًا
        let bad_direct = mutate_bytes(&elf, |buf| put_u16(buf, 62, 2));
        assert_eq!(
            binary_vm::parse_elf64_header(&bad_direct),
            Err(binary_vm::BinaryParseError::InvalidSectionStringIndex {
                shstrndx: 2,
                shnum: 0,
            })
        );
        fuzz_parse_binary(&bad_direct);

        // 3) shdr[0].sh_info == 0 مع PN_XNUM يعيد جدولًا فارغًا
        let mut pn_zero = elf.clone();
        put_u32(&mut pn_zero, 0x2000 + 44, 0);
        let hdr_zero = binary_vm::parse_elf64_header(&pn_zero).unwrap();
        assert!(
            binary_vm::parse_elf64_program_headers(&pn_zero, &hdr_zero)
                .unwrap()
                .is_empty()
        );
        fuzz_parse_binary(&pn_zero);

        // 4) e_shnum >= SHN_LORESERVE و e_shstrndx مباشر >= SHN_LORESERVE يُرفضان تفاضليًا
        let bad_shnum = mutate_bytes(&elf, |buf| put_u16(buf, 60, binary_vm::SHN_LORESERVE));
        assert_eq!(
            binary_vm::parse_elf64_header(&bad_shnum),
            Err(binary_vm::BinaryParseError::InvalidSectionCount(
                binary_vm::SHN_LORESERVE
            ))
        );
        fuzz_parse_binary(&bad_shnum);

        let bad_direct_reserved = mutate_bytes(&elf, |buf| {
            put_u64(buf, 0x2000 + 32, 0x1_0000);
            put_u16(buf, 62, 0xFFF1);
        });
        assert_eq!(
            binary_vm::parse_elf64_header(&bad_direct_reserved),
            Err(binary_vm::BinaryParseError::InvalidSectionStringIndex {
                shstrndx: 0xFFF1,
                shnum: 0,
            })
        );
        fuzz_parse_binary(&bad_direct_reserved);
    }
}
