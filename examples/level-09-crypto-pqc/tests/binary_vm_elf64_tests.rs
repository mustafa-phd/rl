#![cfg(test)]

use level_09_crypto_pqc::binary_vm::*;
use rl_test_utils::elf64::{
    Elf64PhdrSpec, build_le_elf64_with_phdrs, build_pn_xnum_elf, build_xindex_elf, mutate_bytes,
    put_u16_endian, put_u32_endian, put_u64_endian, write_le_phdr,
};

#[test]
fn elf64_shn_xindex_validates_shdr0_bounds_and_extended_fields_for_le_and_be() {
    for is_le in [true, false] {
        // 1) SHN_XINDEX صالح (shdr[0].sh_size == 2, shdr[0].sh_link == 1)
        let valid = build_xindex_elf(is_le, 64, 64, 2, 1, 64 + 128);
        let hdr = parse_elf64_header(&valid).unwrap();
        let expected_endianness = if is_le {
            level_09_crypto_pqc::binary_vm::Endianness::Little
        } else {
            level_09_crypto_pqc::binary_vm::Endianness::Big
        };
        assert_eq!(hdr.endianness, expected_endianness);
        assert_eq!(hdr.e_shnum, 0);
        assert_eq!(hdr.e_shstrndx, SHN_XINDEX);
        assert_eq!(hdr.section_table(&valid).unwrap().len(), 128);

        // 2) e_shoff == 0 أو e_shoff < 64 يُرفض بـ OverlappingHeaderRegion
        let zero_shoff = build_xindex_elf(is_le, 0, 64, 2, 1, 128);
        assert_eq!(
            parse_elf64_header(&zero_shoff),
            Err(BinaryParseError::OverlappingHeaderRegion)
        );
        let overlap_shoff = build_xindex_elf(is_le, 32, 64, 2, 1, 128);
        assert_eq!(
            parse_elf64_header(&overlap_shoff),
            Err(BinaryParseError::OverlappingHeaderRegion)
        );

        // 3) e_shentsize < 64 يُرفض بـ InvalidSectionHeaderSize
        let small_shent = build_xindex_elf(is_le, 64, 32, 2, 1, 128);
        assert_eq!(
            parse_elf64_header(&small_shent),
            Err(BinaryParseError::InvalidSectionHeaderSize(32))
        );

        // 4) shdr[0] خارج حدود الملف يُرفض بـ OutOfBounds
        let oob_shdr0 = build_xindex_elf(is_le, 64, 64, 2, 1, 127);
        assert_eq!(
            parse_elf64_header(&oob_shdr0),
            Err(BinaryParseError::OutOfBounds)
        );

        // 5) shdr[0].sh_size == 0 أو sh_link == 0 أو sh_link >= sh_size تُرفض
        for (sh_size, sh_link) in [(0u64, 0u32), (0, 1), (2, 0), (2, 2), (2, 5)] {
            let bad_fields = build_xindex_elf(is_le, 64, 64, sh_size, sh_link, 64 + 128);
            assert_eq!(
                parse_elf64_header(&bad_fields),
                Err(BinaryParseError::InvalidSectionStringIndex {
                    shstrndx: SHN_XINDEX,
                    shnum: 0,
                })
            );
        }

        // 6) shdr[0] داخل الحدود لكن بقية جدول المقاطع الموسَّع مبتورة:
        //    parse_elf64_header ينجح (لأن shdr[0] صالح) بينما section_table يرفض بـ OutOfBounds
        let truncated_ext_table = build_xindex_elf(is_le, 64, 64, 3, 2, 64 + 128);
        let hdr_trunc = parse_elf64_header(&truncated_ext_table).unwrap();
        assert_eq!(
            hdr_trunc.section_table(&truncated_ext_table),
            Err(BinaryParseError::OutOfBounds)
        );
    }
}

#[test]
fn elf64_extended_shnum_direct_shstrndx_and_pn_xnum_work_for_le_and_be() {
    for is_le in [true, false] {
        // 1) e_shnum == 0 مع فهرس e_shstrndx مباشر (1 < shdr[0].sh_size == 2) يُقبل ويقتطع جدول المقاطع
        let mut direct_shstrndx = build_xindex_elf(is_le, 64, 64, 2, 0, 64 + 128);
        put_u16_endian(&mut direct_shstrndx, 62, 1, is_le);
        let hdr = parse_elf64_header(&direct_shstrndx).unwrap();
        assert_eq!(
            hdr.resolve_table_counts(&direct_shstrndx),
            Ok(ResolvedElf64TableCounts {
                phnum: 0,
                shnum: 2,
                shstrndx: 1,
            })
        );
        assert_eq!(hdr.section_table(&direct_shstrndx).unwrap().len(), 128);

        // فهرس مباشر >= shdr[0].sh_size يُرفض بـ InvalidSectionStringIndex
        let bad_direct = mutate_bytes(&direct_shstrndx, |buf| put_u16_endian(buf, 62, 2, is_le));
        assert_eq!(
            parse_elf64_header(&bad_direct),
            Err(BinaryParseError::InvalidSectionStringIndex {
                shstrndx: 2,
                shnum: 0,
            })
        );

        // 2) PN_XNUM (e_phnum == 0xFFFF) يقرأ عدد ترويسات البرنامج من shdr[0].sh_info
        //    ويفحص W^X والمحاذاة وعزل الصفحات دون تخصيص 65,535 مدخلًا
        let pn_xnum_elf = build_pn_xnum_elf(
            is_le,
            &[
                Elf64PhdrSpec {
                    p_type: PT_LOAD,
                    p_flags: PF_R | PF_X,
                    p_offset: 0x1000,
                    p_vaddr: 0x40_1000,
                    p_filesz: 64,
                    p_memsz: 64,
                    p_align: 0x1000,
                },
                Elf64PhdrSpec {
                    p_type: PT_LOAD,
                    p_flags: PF_R | PF_W,
                    p_offset: 0x1800,
                    p_vaddr: 0x40_2800,
                    p_filesz: 64,
                    p_memsz: 64,
                    p_align: 0x1000,
                },
            ],
        );
        let hdr_pn = parse_elf64_header(&pn_xnum_elf).unwrap();
        assert_eq!(hdr_pn.e_phnum, PN_XNUM);
        assert_eq!(
            hdr_pn.resolve_table_counts(&pn_xnum_elf),
            Ok(ResolvedElf64TableCounts {
                phnum: 2,
                shnum: 2,
                shstrndx: 1,
            })
        );
        assert_eq!(hdr_pn.program_table(&pn_xnum_elf).unwrap().len(), 112);
        assert_eq!(
            parse_elf64_program_headers(&pn_xnum_elf, &hdr_pn)
                .unwrap()
                .len(),
            2
        );

        // انتهاك W^X داخل جدول PN_XNUM يُرفض
        let pn_rwx = mutate_bytes(&pn_xnum_elf, |buf| {
            put_u32_endian(buf, 64 + 4, PF_R | PF_W | PF_X, is_le);
        });
        assert_eq!(
            parse_elf64_program_headers(&pn_rwx, &hdr_pn),
            Err(PhdrError::WritableExecutableSegment {
                index: 0,
                p_type: PT_LOAD,
            })
        );

        // shdr[0].sh_info == 0 يعيد جدول ترويسات برنامج فارغًا حتى لو كان e_phoff == 0
        let pn_zero_info = mutate_bytes(&pn_xnum_elf, |buf| {
            put_u64_endian(buf, 32, 0, is_le);
            put_u16_endian(buf, 54, 0, is_le);
            put_u32_endian(buf, 0x2000 + 44, 0, is_le);
        });
        let hdr_zero_info = parse_elf64_header(&pn_zero_info).unwrap();
        assert_eq!(hdr_zero_info.program_table(&pn_zero_info), Ok(&[][..]));
        assert!(
            parse_elf64_program_headers(&pn_zero_info, &hdr_zero_info)
                .unwrap()
                .is_empty()
        );

        // PN_XNUM دون shdr[0] صالح (e_shoff == 0 أو < 64 أو مبتور) يُرفض
        let pn_no_shdr0 = mutate_bytes(&pn_xnum_elf, |buf| {
            put_u64_endian(buf, 40, 0, is_le);
            put_u16_endian(buf, 62, 0, is_le);
        });
        assert_eq!(
            parse_elf64_header(&pn_no_shdr0),
            Err(BinaryParseError::OverlappingHeaderRegion)
        );
        let mut pn_trunc_shdr0 = pn_xnum_elf;
        pn_trunc_shdr0.truncate(0x2000 + 48);
        assert_eq!(
            parse_elf64_header(&pn_trunc_shdr0),
            Err(BinaryParseError::OutOfBounds)
        );
    }
}

#[test]
fn elf64_rejects_reserved_shnum_and_direct_shstrndx_at_or_above_shn_loreserve() {
    for is_le in [true, false] {
        // 1) e_shnum >= SHN_LORESERVE (0xFF00, 0xFFF1, 0xFFFF) يُرفض بـ InvalidSectionCount
        for reserved_shnum in [SHN_LORESERVE, 0xFFF1u16, 0xFFFFu16] {
            let mut elf = build_xindex_elf(is_le, 64, 64, 2, 1, 64 + 128);
            put_u16_endian(&mut elf, 60, reserved_shnum, is_le);
            put_u16_endian(&mut elf, 62, 0, is_le);
            assert_eq!(
                parse_elf64_header(&elf),
                Err(BinaryParseError::InvalidSectionCount(reserved_shnum))
            );
        }

        // 2) e_shnum == 0 مع ext_shnum = 0x1_0000 وفهرس e_shstrndx مباشر محجوز (0xFF00, 0xFFF1, 0xFFFE)
        //    يُرفض بـ InvalidSectionStringIndex رغم كونه < ext_shnum
        let large_ext = build_xindex_elf(is_le, 64, 64, 0x1_0000, 0xFF01, 64 + 64);
        // SHN_XINDEX (0xFFFF) مع sh_link = 0xFF01 < 0x1_0000 ما زال صالحًا
        let hdr_xindex = parse_elf64_header(&large_ext).unwrap();
        assert_eq!(
            hdr_xindex.resolve_table_counts(&large_ext),
            Ok(ResolvedElf64TableCounts {
                phnum: 0,
                shnum: 0x1_0000,
                shstrndx: 0xFF01,
            })
        );
        for reserved_direct in [SHN_LORESERVE, 0xFFF1u16, 0xFFFEu16] {
            let bad_direct = mutate_bytes(&large_ext, |buf| {
                put_u16_endian(buf, 62, reserved_direct, is_le);
            });
            assert_eq!(
                parse_elf64_header(&bad_direct),
                Err(BinaryParseError::InvalidSectionStringIndex {
                    shstrndx: reserved_direct,
                    shnum: 0,
                })
            );
        }
    }
}

#[test]
fn parse_elf64_program_headers_into_clears_out_on_mid_and_post_loop_err_preserving_capacity() {
    // 1) نجاح أولي لتسخين السعة
    let elf = build_le_elf64_with_phdrs(
        0x3000,
        &[
            Elf64PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0x1000,
                p_vaddr: 0x40_1000,
                p_filesz: 64,
                p_memsz: 64,
                p_align: 0x1000,
            },
            Elf64PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: 0x2000,
                p_vaddr: 0x40_2000,
                p_filesz: 64,
                p_memsz: 64,
                p_align: 0x1000,
            },
        ],
    );
    let hdr = parse_elf64_header(&elf).unwrap();
    let mut out = Vec::with_capacity(8);
    let mut scratch = HeaderParseScratch::with_capacity(8);
    assert_eq!(
        parse_elf64_program_headers_into(&elf, &hdr, &mut out, &mut scratch),
        Ok(())
    );
    assert_eq!(out.len(), 2);
    let cap_before = out.capacity();

    // 2) خطأ في منتصف الحلقة (W^X على الشريحة الثانية) يفرّغ out ويحافظ على السعة
    let rwx_second = mutate_bytes(&elf, |buf| {
        write_le_phdr(
            buf,
            1,
            Elf64PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W | PF_X,
                p_offset: 0x2000,
                p_vaddr: 0x40_2000,
                p_filesz: 64,
                p_memsz: 64,
                p_align: 0x1000,
            },
        );
    });
    assert_eq!(
        parse_elf64_program_headers_into(&rwx_second, &hdr, &mut out, &mut scratch),
        Err(PhdrError::WritableExecutableSegment {
            index: 1,
            p_type: PT_LOAD,
        })
    );
    assert!(out.is_empty(), "out must be cleared on mid-loop Err");
    assert_eq!(out.capacity(), cap_before);

    // 3) خطأ بعد الحلقة (تداخل صفحي لـ PT_LOAD) يفرّغ out ويحافظ على السعة
    let overlap_pages = mutate_bytes(&elf, |buf| {
        write_le_phdr(
            buf,
            1,
            Elf64PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: 0x1200,
                p_vaddr: 0x40_1200,
                p_filesz: 64,
                p_memsz: 64,
                p_align: 0x1000,
            },
        );
    });
    assert_eq!(
        parse_elf64_program_headers_into(&overlap_pages, &hdr, &mut out, &mut scratch),
        Err(PhdrError::OverlappingLoadSegments {
            first_index: 0,
            second_index: 1,
        })
    );
    assert!(out.is_empty(), "out must be cleared on post-loop Err");
    assert_eq!(out.capacity(), cap_before);
}
