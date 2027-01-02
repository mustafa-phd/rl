#![cfg(test)]

use level_09_crypto_pqc::binary_vm;
use level_09_fuzz::binary_vm::*;
use rl_test_utils::elf64::{
    Elf64PhdrSpec, build_le_elf64, build_pn_xnum_elf, build_xindex_elf, mutate_bytes,
    put_u16_endian, put_u32_endian, put_u64_endian, write_le_phdr,
};

fn build_multi_phdr_elf() -> Vec<u8> {
    let mut elf = build_le_elf64(3, 4096);
    // عينة صالحة متعددة الشرائح: PT_LOAD (R+X)، PT_LOAD (R+W)، PT_GNU_STACK (R+W)
    write_le_phdr(
        &mut elf,
        0,
        Elf64PhdrSpec {
            p_type: binary_vm::PT_LOAD,
            p_flags: binary_vm::PF_R | binary_vm::PF_X,
            p_offset: 0x200,
            p_vaddr: 0x40_0200,
            p_filesz: 64,
            p_memsz: 64,
            p_align: 0x1000,
        },
    );
    write_le_phdr(
        &mut elf,
        1,
        Elf64PhdrSpec {
            p_type: binary_vm::PT_LOAD,
            p_flags: binary_vm::PF_R | binary_vm::PF_W,
            p_offset: 0x400,
            p_vaddr: 0x40_1400,
            p_filesz: 64,
            p_memsz: 128,
            p_align: 0x1000,
        },
    );
    write_le_phdr(
        &mut elf,
        2,
        Elf64PhdrSpec {
            p_type: binary_vm::PT_GNU_STACK,
            p_flags: binary_vm::PF_R | binary_vm::PF_W,
            p_offset: 0,
            p_vaddr: 0,
            p_filesz: 0,
            p_memsz: 0,
            p_align: 0,
        },
    );
    elf
}

#[test]
fn fuzz_parse_binary_exercises_multi_phdr_elf64_regression_corpus() {
    let elf = build_multi_phdr_elf();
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
        write_le_phdr(
            buf,
            2,
            Elf64PhdrSpec {
                p_type: binary_vm::PT_GNU_STACK,
                p_flags: binary_vm::PF_X,
                p_offset: 0,
                p_vaddr: 0,
                p_filesz: 0,
                p_memsz: 0,
                p_align: 0,
            },
        );
    }));

    // عينة شرائح PT_LOAD متداخلة بالبايت تُرفض بلا panic
    fuzz_parse_binary(&mutate_bytes(&elf, |buf| {
        write_le_phdr(
            buf,
            1,
            Elf64PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: binary_vm::PF_R | binary_vm::PF_W,
                p_offset: 0x200,
                p_vaddr: 0x40_0220,
                p_filesz: 64,
                p_memsz: 64,
                p_align: 0x1000,
            },
        );
    }));

    // عينة صالحة لشريحتين PT_LOAD بمحاذاة 2 MiB ومنفصلتين على مستوى صفحات 4 KiB
    let mut two_mib_elf = build_le_elf64(2, 0x3000);
    write_le_phdr(
        &mut two_mib_elf,
        0,
        Elf64PhdrSpec {
            p_type: binary_vm::PT_LOAD,
            p_flags: binary_vm::PF_R | binary_vm::PF_X,
            p_offset: 0x1000,
            p_vaddr: 0x40_1000,
            p_filesz: 64,
            p_memsz: 0x1000,
            p_align: 0x20_0000,
        },
    );
    write_le_phdr(
        &mut two_mib_elf,
        1,
        Elf64PhdrSpec {
            p_type: binary_vm::PT_LOAD,
            p_flags: binary_vm::PF_R | binary_vm::PF_W,
            p_offset: 0x2000,
            p_vaddr: 0x40_2000,
            p_filesz: 64,
            p_memsz: 0x1000,
            p_align: 0x20_0000,
        },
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
    write_le_phdr(
        &mut same_page_wx,
        1,
        Elf64PhdrSpec {
            p_type: binary_vm::PT_LOAD,
            p_flags: binary_vm::PF_R | binary_vm::PF_W,
            p_offset: 0x300,
            p_vaddr: 0x40_0300,
            p_filesz: 64,
            p_memsz: 64,
            p_align: 0x1000,
        },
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

#[test]
fn fuzz_differential_binary_covers_elf64_phdr_and_section_table_oracles() {
    // 1) ELF64 صالحة تتضمن PT_LOAD بحجم p_memsz == 0 (تُتجاهل في فحص تداخل الصفحات)
    let mut valid_with_zero_memsz = build_le_elf64(2, 0x2000);
    write_le_phdr(
        &mut valid_with_zero_memsz,
        0,
        Elf64PhdrSpec {
            p_type: binary_vm::PT_LOAD,
            p_flags: binary_vm::PF_R | binary_vm::PF_X,
            p_offset: 0x1000,
            p_vaddr: 0x40_1000,
            p_filesz: 64,
            p_memsz: 64,
            p_align: 0x1000,
        },
    );
    write_le_phdr(
        &mut valid_with_zero_memsz,
        1,
        Elf64PhdrSpec {
            p_type: binary_vm::PT_LOAD,
            p_flags: binary_vm::PF_R | binary_vm::PF_W,
            p_offset: 0x1000,
            p_vaddr: 0x40_1000,
            p_filesz: 0,
            p_memsz: 0,
            p_align: 0x1000,
        },
    );
    let hdr = binary_vm::parse_elf64_header(&valid_with_zero_memsz).unwrap();
    assert!(binary_vm::parse_elf64_program_headers(&valid_with_zero_memsz, &hdr).is_ok());
    fuzz_differential_binary(&valid_with_zero_memsz);

    // 2) ELF64 غير محاذية على صفحة 4 KiB (حتى عند p_align == 0)
    let mut misaligned_page = build_le_elf64(1, 0x2000);
    write_le_phdr(
        &mut misaligned_page,
        0,
        Elf64PhdrSpec {
            p_type: binary_vm::PT_LOAD,
            p_flags: binary_vm::PF_R | binary_vm::PF_X,
            p_offset: 0x1004,
            p_vaddr: 0x40_1000,
            p_filesz: 64,
            p_memsz: 64,
            p_align: 0,
        },
    );
    let hdr = binary_vm::parse_elf64_header(&misaligned_page).unwrap();
    assert!(matches!(
        binary_vm::parse_elf64_program_headers(&misaligned_page, &hdr),
        Err(binary_vm::PhdrError::InvalidLoadAlignment { .. })
    ));
    fuzz_differential_binary(&misaligned_page);

    // 3) ELF64 بـ p_align ليست قوة للعدد 2
    let mut non_pow2_align = build_le_elf64(1, 0x2000);
    write_le_phdr(
        &mut non_pow2_align,
        0,
        Elf64PhdrSpec {
            p_type: binary_vm::PT_LOAD,
            p_flags: binary_vm::PF_R | binary_vm::PF_X,
            p_offset: 0x1000,
            p_vaddr: 0x40_1000,
            p_filesz: 64,
            p_memsz: 64,
            p_align: 0x3000,
        },
    );
    let hdr = binary_vm::parse_elf64_header(&non_pow2_align).unwrap();
    assert!(matches!(
        binary_vm::parse_elf64_program_headers(&non_pow2_align, &hdr),
        Err(binary_vm::PhdrError::InvalidLoadAlignment { .. })
    ));
    fuzz_differential_binary(&non_pow2_align);

    // 4) ELF64 بانتهاك W^X (PF_W | PF_X) على PT_LOAD
    let mut rwx_load = build_le_elf64(1, 0x2000);
    write_le_phdr(
        &mut rwx_load,
        0,
        Elf64PhdrSpec {
            p_type: binary_vm::PT_LOAD,
            p_flags: binary_vm::PF_R | binary_vm::PF_W | binary_vm::PF_X,
            p_offset: 0x1000,
            p_vaddr: 0x40_1000,
            p_filesz: 64,
            p_memsz: 64,
            p_align: 0x1000,
        },
    );
    let hdr = binary_vm::parse_elf64_header(&rwx_load).unwrap();
    assert!(matches!(
        binary_vm::parse_elf64_program_headers(&rwx_load, &hdr),
        Err(binary_vm::PhdrError::WritableExecutableSegment { .. })
    ));
    fuzz_differential_binary(&rwx_load);

    // 5) ELF64 section_table: جدول مقاطع صالح، متداخل مع الترويسة (<64)، صغير المدخل (<64)، ومبتور
    let mut elf_with_sections = build_le_elf64(0, 256);
    put_u64_endian(&mut elf_with_sections, 40, 128, true); // e_shoff = 128
    put_u16_endian(&mut elf_with_sections, 58, 64, true); // e_shentsize = 64
    put_u16_endian(&mut elf_with_sections, 60, 2, true); // e_shnum = 2
    put_u16_endian(&mut elf_with_sections, 62, 1, true); // e_shstrndx = 1 < 2
    let hdr_sec = binary_vm::parse_elf64_header(&elf_with_sections).unwrap();
    assert_eq!(
        hdr_sec.section_table(&elf_with_sections).unwrap().len(),
        128
    );
    fuzz_parse_binary(&elf_with_sections);

    fuzz_parse_binary(&mutate_bytes(&elf_with_sections, |buf| {
        put_u64_endian(buf, 40, 32, true);
    }));
    fuzz_parse_binary(&mutate_bytes(&elf_with_sections, |buf| {
        put_u16_endian(buf, 58, 32, true);
    }));

    fuzz_parse_binary(&elf_with_sections[..255]);
}

#[test]
fn fuzz_differential_and_parse_binary_enforce_zero_shnum_shstrndx() {
    let mut zero_shnum_elf = build_le_elf64(0, binary_vm::ELF64_HEADER_LEN);
    put_u64_endian(&mut zero_shnum_elf, 32, 0, true);
    put_u16_endian(&mut zero_shnum_elf, 54, 0, true);
    // e_shnum = 0, e_shstrndx = 0 (SHN_UNDEF) مقبول؛ أما SHN_XINDEX دون shdr[0] صالح فيُرفض
    assert!(binary_vm::parse_elf64_header(&zero_shnum_elf).is_ok());
    fuzz_differential_binary(&zero_shnum_elf);
    fuzz_parse_binary(&zero_shnum_elf);

    let xindex_no_shoff = mutate_bytes(&zero_shnum_elf, |buf| {
        put_u16_endian(buf, 62, binary_vm::SHN_XINDEX, true);
    });
    assert_eq!(
        binary_vm::parse_elf64_header(&xindex_no_shoff),
        Err(binary_vm::BinaryParseError::OverlappingHeaderRegion)
    );
    fuzz_differential_binary(&xindex_no_shoff);
    fuzz_parse_binary(&xindex_no_shoff);

    let xindex_valid = build_xindex_elf(true, 64, 64, 2, 1, 64 + 128);
    let xhdr = binary_vm::parse_elf64_header(&xindex_valid).unwrap();
    assert_eq!(xhdr.e_shstrndx, binary_vm::SHN_XINDEX);
    assert_eq!(xhdr.section_table(&xindex_valid).unwrap().len(), 128);
    fuzz_differential_binary(&xindex_valid);
    fuzz_parse_binary(&xindex_valid);

    for invalid_shstrndx in [1u16, 0xFFFEu16] {
        let bad_elf = mutate_bytes(&zero_shnum_elf, |buf| {
            put_u16_endian(buf, 62, invalid_shstrndx, true);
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
    let mut oversized_phent = build_le_elf64(1, 64 + 64);
    put_u16_endian(&mut oversized_phent, 54, 64, true);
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
        // 1) e_shnum == 0 + فهرس e_shstrndx مباشر صالح (1 < shdr[0].sh_size == 2) + PN_XNUM (sh_info == 1)
        let elf = build_pn_xnum_elf(
            is_le,
            &[Elf64PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: binary_vm::PF_R | binary_vm::PF_X,
                p_offset: 0x1000,
                p_vaddr: 0x40_1000,
                p_filesz: 64,
                p_memsz: 64,
                p_align: 0x1000,
            }],
        );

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
        let bad_direct = mutate_bytes(&elf, |buf| put_u16_endian(buf, 62, 2, is_le));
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
        put_u32_endian(&mut pn_zero, 0x2000 + 44, 0, is_le);
        let hdr_zero = binary_vm::parse_elf64_header(&pn_zero).unwrap();
        assert!(
            binary_vm::parse_elf64_program_headers(&pn_zero, &hdr_zero)
                .unwrap()
                .is_empty()
        );
        fuzz_parse_binary(&pn_zero);

        // 4) e_shnum >= SHN_LORESERVE و e_shstrndx مباشر >= SHN_LORESERVE يُرفضان تفاضليًا
        let bad_shnum = mutate_bytes(&elf, |buf| {
            put_u16_endian(buf, 60, binary_vm::SHN_LORESERVE, is_le);
        });
        assert_eq!(
            binary_vm::parse_elf64_header(&bad_shnum),
            Err(binary_vm::BinaryParseError::InvalidSectionCount(
                binary_vm::SHN_LORESERVE
            ))
        );
        fuzz_parse_binary(&bad_shnum);

        let bad_direct_reserved = mutate_bytes(&elf, |buf| {
            put_u64_endian(buf, 0x2000 + 32, 0x1_0000, is_le);
            put_u16_endian(buf, 62, 0xFFF1, is_le);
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

#[test]
fn fuzz_parse_elf64_program_headers_matches_into_on_valid_and_invalid_images() {
    let valid_elf = build_multi_phdr_elf();
    fuzz_parse_elf64_program_headers_parity(&valid_elf);

    let rwx_stack_elf = mutate_bytes(&valid_elf, |buf| {
        write_le_phdr(
            buf,
            2,
            Elf64PhdrSpec {
                p_type: binary_vm::PT_GNU_STACK,
                p_flags: binary_vm::PF_X,
                p_offset: 0,
                p_vaddr: 0,
                p_filesz: 0,
                p_memsz: 0,
                p_align: 0,
            },
        );
    });
    fuzz_parse_elf64_program_headers_parity(&rwx_stack_elf);
}

#[test]
fn fuzz_slice_checked_region_covers_u128_overflow_oob_and_valid_boundaries() {
    let build_seed = |offset: u64, count: u64, entry_size: u64, rest: &[u8]| {
        let mut seed = Vec::with_capacity(24 + rest.len());
        seed.extend_from_slice(&offset.to_le_bytes());
        seed.extend_from_slice(&count.to_le_bytes());
        seed.extend_from_slice(&entry_size.to_le_bytes());
        seed.extend_from_slice(rest);
        seed
    };

    // المدخلات القصيرة (< 24 بايت) لا تسبب panic
    fuzz_slice_checked_region(&[]);
    fuzz_slice_checked_region(&[0u8; 23]);

    // 1) فيضان ضرب count * entry_size > u64::MAX
    fuzz_slice_checked_region(&build_seed(0, u64::MAX, 2, b"abcd"));
    fuzz_slice_checked_region(&build_seed(0, 1u64 << 33, 1u64 << 32, b"abcd"));

    // 2) فيضان جمع offset + byte_len > usize::MAX
    fuzz_slice_checked_region(&build_seed(u64::MAX, 1, 1, b"abcd"));
    fuzz_slice_checked_region(&build_seed(u64::MAX - 3, 2, 2, b"abcd"));

    // 3) OutOfBounds عند تجاوز نهاية الشريحة ببايت واحد
    fuzz_slice_checked_region(&build_seed(2, 1, 3, b"abcd"));
    fuzz_slice_checked_region(&build_seed(5, 0, 10, b"abcd"));

    // 4) شرائح صالحة عند الحواف (كاملة، جزئية، صفرية الطول عند النهاية)
    fuzz_slice_checked_region(&build_seed(0, 2, 2, b"abcd"));
    fuzz_slice_checked_region(&build_seed(1, 1, 2, b"abcd"));
    fuzz_slice_checked_region(&build_seed(4, 0, 8, b"abcd"));
}
