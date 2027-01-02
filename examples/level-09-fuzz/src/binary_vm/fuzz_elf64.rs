//! أهداف الاختبار العشوائي التفاضلي والمهيكَل لمحلّل `ELF64` (والتحليل التفاضلي المشترك
//! `fuzz_differential_binary` و`fuzz_parse_binary` عبر مخازن `HeaderParseScratch` المعاد استخدامها).

use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::binary_vm;

use super::oracles_elf64::{
    elf64_header_oracle, elf64_program_headers_oracle, elf64_section_table_oracle,
    elf64_table_counts_oracle,
};

use super::elf64_builder::{Elf64ImageBuilder, PhdrSpec};
struct BinaryFuzzBuffers {
    elf_phdrs: Vec<binary_vm::Elf64ProgramHeader>,
    elf_oracle_out: Vec<binary_vm::Elf64ProgramHeader>,
    load_pages: Vec<(u64, u64)>,
    scratch: binary_vm::HeaderParseScratch,
}

impl BinaryFuzzBuffers {
    const fn new() -> Self {
        Self {
            elf_phdrs: Vec::new(),
            elf_oracle_out: Vec::new(),
            load_pages: Vec::new(),
            scratch: binary_vm::HeaderParseScratch::new(),
        }
    }
}

thread_local! {
    static BINARY_FUZZ_BUFFERS: std::cell::RefCell<BinaryFuzzBuffers> =
        const { std::cell::RefCell::new(BinaryFuzzBuffers::new()) };
}

fn fuzz_differential_binary_with(data: &[u8], bufs: &mut BinaryFuzzBuffers) {
    let BinaryFuzzBuffers {
        elf_phdrs,
        elf_oracle_out,
        load_pages,
        scratch,
    } = bufs;

    let elf_hdr = binary_vm::parse_elf64_header(data).ok();
    assert_eq!(
        elf_hdr,
        elf64_header_oracle(data),
        "ELF64 differential mismatch"
    );
    if let Some(hdr) = elf_hdr {
        assert_eq!(
            hdr.resolve_table_counts(data).ok(),
            elf64_table_counts_oracle(data, &hdr).map(|(phnum, shnum, shstrndx)| {
                binary_vm::ResolvedElf64TableCounts {
                    phnum,
                    shnum,
                    shstrndx,
                }
            }),
            "ELF64 resolved table counts differential mismatch"
        );
        let phdr_res = binary_vm::parse_elf64_program_headers_into(data, &hdr, elf_phdrs, scratch);
        if phdr_res.is_err() {
            assert!(
                elf_phdrs.is_empty(),
                "parse_elf64_program_headers_into must leave out empty on Err"
            );
        }
        let parsed_phdrs = phdr_res.ok().map(|()| elf_phdrs.as_slice());
        let oracle_phdrs = elf64_program_headers_oracle(data, &hdr, elf_oracle_out, load_pages);
        assert_eq!(
            parsed_phdrs, oracle_phdrs,
            "ELF64 program headers differential mismatch"
        );
        assert_eq!(
            hdr.section_table(data).ok(),
            elf64_section_table_oracle(data, &hdr),
            "ELF64 section table differential mismatch"
        );
    }
}

/// هدف اختبار تفاضلي (`Differential Fuzzing`) يقارن محلّل `ELF64`
/// (بما في ذلك جداول `Program Headers` و `Section Table` والترقيم الموسَّع)
/// بالمحلّل المرجعي المستقل لاكتشاف أي خطأ منطقي صامت بلا `panic!`.
pub fn fuzz_differential_binary(data: &[u8]) {
    BINARY_FUZZ_BUFFERS.with(|cell| {
        let mut bufs = cell.borrow_mut();
        fuzz_differential_binary_with(data, &mut bufs);
    });
}

/// دالة هدف Fuzzing على بايتات خام `&[u8]` لمحلّل الصيغة الثنائية (`ELF64`).
pub fn fuzz_parse_binary(data: &[u8]) {
    BINARY_FUZZ_BUFFERS.with(|cell| {
        let mut bufs = cell.borrow_mut();
        if let Ok(hdr) = binary_vm::parse_elf64_header(data) {
            assert!(data.len() >= binary_vm::ELF64_HEADER_LEN);
            assert_eq!(data.get(0..4), Some(b"\x7fELF".as_slice()));
            assert_eq!(data.get(6), Some(&1));
            let counts = crate::assert_ok(
                hdr.resolve_table_counts(data),
                "validated ELF64 header must resolve table counts",
            );
            if counts.phnum > 0 {
                assert!(hdr.e_phoff >= binary_vm::ELF64_HEADER_LEN as u64);
                assert_eq!(hdr.e_phentsize, 56);
            }
            assert!(counts.shstrndx == 0 || u64::from(counts.shstrndx) < counts.shnum);
            assert!(hdr.program_table(data).is_ok());
            let BinaryFuzzBuffers {
                elf_phdrs,
                load_pages,
                scratch,
                ..
            } = &mut *bufs;
            if binary_vm::parse_elf64_program_headers_into(data, &hdr, elf_phdrs, scratch).is_ok() {
                assert_eq!(elf_phdrs.len() as u64, counts.phnum);
                assert!(elf_phdrs.iter().all(|phdr| !phdr.is_rwx()));
                load_pages.clear();
                load_pages.extend(
                    elf_phdrs
                        .iter()
                        .filter(|phdr| phdr.p_type == binary_vm::PT_LOAD && phdr.p_memsz > 0)
                        .map(|phdr| {
                            let page_start = phdr.p_vaddr & !(binary_vm::ELF64_PAGE_SIZE - 1);
                            let vaddr_end = crate::assert_some(
                                phdr.p_vaddr.checked_add(phdr.p_memsz),
                                "validated PT_LOAD vaddr_end",
                            );
                            let page_end = crate::assert_some(
                                vaddr_end.checked_next_multiple_of(binary_vm::ELF64_PAGE_SIZE),
                                "validated PT_LOAD page_end",
                            );
                            (page_start, page_end)
                        }),
                );
                load_pages.sort_unstable();
                for pair in load_pages.windows(2) {
                    if let [first, second] = pair {
                        assert!(
                            second.0 >= first.1,
                            "validated PT_LOAD page ranges must not overlap"
                        );
                    }
                }
            } else {
                assert!(
                    elf_phdrs.is_empty(),
                    "parse_elf64_program_headers_into must leave out empty on Err"
                );
            }
            if let Ok(sec_table) = hdr.section_table(data) {
                if hdr.e_shnum > 0 {
                    assert_eq!(
                        sec_table.len(),
                        usize::from(hdr.e_shnum) * usize::from(hdr.e_shentsize)
                    );
                    assert!(hdr.e_shoff >= binary_vm::ELF64_HEADER_LEN as u64);
                    assert!(hdr.e_shentsize >= binary_vm::ELF64_SHDR_MIN_SIZE);
                } else if !sec_table.is_empty() {
                    assert!(hdr.e_shoff >= binary_vm::ELF64_HEADER_LEN as u64);
                    assert!(hdr.e_shentsize >= binary_vm::ELF64_SHDR_MIN_SIZE);
                    assert_eq!(sec_table.len() % usize::from(hdr.e_shentsize), 0);
                }
            }
        }
        fuzz_differential_binary_with(data, &mut bufs);
    });
}

/// طفرات مهيكَلة لصور `ELF64` وجداول `Elf64_Phdr` بترتيبَي البايتات (`Little-Endian` و`Big-Endian`)
/// تستهدف تصادم صفحات `PT_LOAD` (4 KiB)، وإخلال تطابق `p_align`، و`PT_GNU_STACK` القابل للتنفيذ،
/// وحالات حافة ترقيم المقاطع الموسَّع `SHN_XINDEX`.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Elf64PhdrMutation {
    /// شريحتان `PT_LOAD` صالحتان ومنفصلتان على صفحات 4 KiB مع `PT_GNU_STACK` غير قابل للتنفيذ.
    ValidDisjointLoadSegments {
        is_little_endian: bool,
        first_page: u16,
        second_page_delta: u8,
        p_align_pow2: u8,
    },
    /// تصادم شريحتَي `PT_LOAD` (`PF_R|PF_X` و`PF_R|PF_W`) على نفس صفحة 4 KiB.
    LoadPageCollision {
        is_little_endian: bool,
        page_index: u16,
        offset_a: u16,
        offset_b: u16,
    },
    /// إخلال بتطابق محاذاة `PT_LOAD` (`p_align` غير قوة للعدد 2 أو عدم تطابق `p_offset` مع `p_vaddr`).
    AlignCongruenceFailure {
        is_little_endian: bool,
        non_power_of_two: bool,
        misalign_delta: u16,
    },
    /// شريحة `PT_GNU_STACK` تحمل علم التنفيذ `PF_X` (منفردًا أو مع `PF_W`).
    ExecutableGnuStack {
        is_little_endian: bool,
        include_write: bool,
    },
    /// حالات حافة `SHN_XINDEX` (`e_shnum == 0`, `e_shstrndx == 0xFFFF`) مع `shdr[0]` صالح أو مشوَّه.
    ShnXindexEdge {
        is_little_endian: bool,
        valid_shoff: bool,
        valid_shentsize: bool,
        truncate_shdr0: bool,
        sh_size: u8,
        sh_link: u8,
    },
    /// حالات `e_shnum == 0` مع فهرس `e_shstrndx` مباشر (صالح `< sh_size` أو خارج الحدود أو مع `e_shoff == 0`).
    ExtendedShnumDirectShstrndx {
        is_little_endian: bool,
        zero_shoff: bool,
        sh_size: u8,
        direct_shstrndx: u8,
    },
    /// حالات `PN_XNUM` (`e_phnum == 0xFFFF`) عبر `shdr[0].sh_info` (0 أو 1 أو 2 مع `PT_LOAD` صالح/متصادم أو `shdr[0]` مشوَّه).
    PnXnumExtendedPhdrs {
        is_little_endian: bool,
        valid_shoff: bool,
        truncate_shdr0: bool,
        sh_info_count: u8,
        collide_pages: bool,
    },
    /// شريحتا برنامج عشوائيتان لاختبار التطابق التفاضلي العام عبر `LE`/`BE`.
    ArbitraryPair {
        is_little_endian: bool,
        p0_type: u32,
        p0_flags: u32,
        p0_offset: u16,
        p0_vaddr: u64,
        p0_filesz: u16,
        p0_memsz: u16,
        p0_align: u64,
        p1_type: u32,
        p1_flags: u32,
        p1_offset: u16,
        p1_vaddr: u64,
        p1_filesz: u16,
        p1_memsz: u16,
        p1_align: u64,
    },
}

fn mutation_is_little_endian(mutation: &Elf64PhdrMutation) -> bool {
    match *mutation {
        Elf64PhdrMutation::ValidDisjointLoadSegments {
            is_little_endian, ..
        }
        | Elf64PhdrMutation::LoadPageCollision {
            is_little_endian, ..
        }
        | Elf64PhdrMutation::AlignCongruenceFailure {
            is_little_endian, ..
        }
        | Elf64PhdrMutation::ExecutableGnuStack {
            is_little_endian, ..
        }
        | Elf64PhdrMutation::ShnXindexEdge {
            is_little_endian, ..
        }
        | Elf64PhdrMutation::ExtendedShnumDirectShstrndx {
            is_little_endian, ..
        }
        | Elf64PhdrMutation::PnXnumExtendedPhdrs {
            is_little_endian, ..
        }
        | Elf64PhdrMutation::ArbitraryPair {
            is_little_endian, ..
        } => is_little_endian,
    }
}

/// هدف اختبار عشوائي واعي بالبنية لصور `ELF64` وجداول `Elf64_Phdr` يولّد صورًا
/// بترتيبَي `Little-Endian` و`Big-Endian` عبر [`Elf64PhdrMutation`] ويمررها إلى
/// [`fuzz_parse_binary`] للتحقق من تطابق المحلّل والأوراكل التفاضلي دون أي `panic!`.
pub fn fuzz_elf64_phdrs_structured(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    let Ok(mutation) = Elf64PhdrMutation::arbitrary(&mut unstructured) else {
        return;
    };

    let mut builder = Elf64ImageBuilder::new_base(mutation_is_little_endian(&mutation));
    match mutation {
        Elf64PhdrMutation::ValidDisjointLoadSegments {
            first_page,
            second_page_delta,
            p_align_pow2,
            ..
        } => {
            builder.apply_valid_disjoint_load_segments(first_page, second_page_delta, p_align_pow2)
        }
        Elf64PhdrMutation::LoadPageCollision {
            page_index,
            offset_a,
            offset_b,
            ..
        } => builder.apply_load_page_collision(page_index, offset_a, offset_b),
        Elf64PhdrMutation::AlignCongruenceFailure {
            non_power_of_two,
            misalign_delta,
            ..
        } => builder.apply_align_congruence_failure(non_power_of_two, misalign_delta),
        Elf64PhdrMutation::ExecutableGnuStack { include_write, .. } => {
            builder.apply_executable_gnu_stack(include_write);
        }
        Elf64PhdrMutation::ShnXindexEdge {
            valid_shoff,
            valid_shentsize,
            truncate_shdr0,
            sh_size,
            sh_link,
            ..
        } => builder.apply_shn_xindex_edge(
            valid_shoff,
            valid_shentsize,
            truncate_shdr0,
            sh_size,
            sh_link,
        ),
        Elf64PhdrMutation::ExtendedShnumDirectShstrndx {
            zero_shoff,
            sh_size,
            direct_shstrndx,
            ..
        } => builder.apply_extended_shnum_direct_shstrndx(zero_shoff, sh_size, direct_shstrndx),
        Elf64PhdrMutation::PnXnumExtendedPhdrs {
            valid_shoff,
            truncate_shdr0,
            sh_info_count,
            collide_pages,
            ..
        } => builder.apply_pn_xnum_extended_phdrs(
            valid_shoff,
            truncate_shdr0,
            sh_info_count,
            collide_pages,
        ),
        Elf64PhdrMutation::ArbitraryPair {
            p0_type,
            p0_flags,
            p0_offset,
            p0_vaddr,
            p0_filesz,
            p0_memsz,
            p0_align,
            p1_type,
            p1_flags,
            p1_offset,
            p1_vaddr,
            p1_filesz,
            p1_memsz,
            p1_align,
            ..
        } => {
            builder.put_u16(56, 2);
            builder.write_phdr(
                0,
                PhdrSpec {
                    p_type: p0_type,
                    p_flags: p0_flags,
                    p_offset: u64::from(p0_offset),
                    p_vaddr: p0_vaddr,
                    p_filesz: u64::from(p0_filesz),
                    p_memsz: u64::from(p0_memsz),
                    p_align: p0_align,
                },
            );
            builder.write_phdr(
                1,
                PhdrSpec {
                    p_type: p1_type,
                    p_flags: p1_flags,
                    p_offset: u64::from(p1_offset),
                    p_vaddr: p1_vaddr,
                    p_filesz: u64::from(p1_filesz),
                    p_memsz: u64::from(p1_memsz),
                    p_align: p1_align,
                },
            );
        }
    }

    fuzz_parse_binary(&builder.elf);
    fuzz_parse_elf64_program_headers_parity(&builder.elf);
}

/// يتحقّق من التطابق التام بين الغلاف المخصِّص [`binary_vm::parse_elf64_program_headers`]
/// والدالة صفرية التخصيص المعاد استخدام مخزنها [`binary_vm::parse_elf64_program_headers_into`]
/// على أي شريحة `ELF64` خام (في حالتي النجاح والرفض معًا).
pub fn fuzz_parse_elf64_program_headers_parity(data: &[u8]) {
    let Ok(hdr) = binary_vm::parse_elf64_header(data) else {
        return;
    };
    let mut into_out = Vec::new();
    let mut scratch = binary_vm::HeaderParseScratch::new();
    let into_res =
        binary_vm::parse_elf64_program_headers_into(data, &hdr, &mut into_out, &mut scratch);
    let alloc_res = binary_vm::parse_elf64_program_headers(data, &hdr);
    match (into_res, alloc_res) {
        (Ok(()), Ok(alloc_out)) => assert_eq!(into_out, alloc_out),
        (Err(e_into), Err(e_alloc)) => {
            assert!(into_out.is_empty());
            assert_eq!(e_into, e_alloc);
        }
        (into_res, alloc_res) => {
            assert_eq!(
                into_res.is_ok(),
                alloc_res.is_ok(),
                "parse_elf64_program_headers vs parse_elf64_program_headers_into mismatch: {into_res:?} vs {alloc_res:?}"
            );
        }
    }
}

/// هدف اختبار عشوائي صفري التخصيص لـ [`binary_vm::slice_checked_region`] يتحقق عبر أوراكل
/// حسابي بعرض `u128` من رفض فيضان الضرب/الجمع (`OffsetOverflow`) وتجاوز الحدود (`OutOfBounds`)
/// ومطابقة الشريحة المقتطعة عند الصلاحية.
pub fn fuzz_slice_checked_region(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    let Ok(offset) = unstructured.arbitrary::<u64>() else {
        return;
    };
    let Ok(count) = unstructured.arbitrary::<u64>() else {
        return;
    };
    let Ok(entry_size) = unstructured.arbitrary::<u64>() else {
        return;
    };
    let rest = unstructured.bytes(unstructured.len()).unwrap_or(&[]);
    let actual = binary_vm::slice_checked_region(rest, offset, count, entry_size);

    let byte_len = u128::from(count) * u128::from(entry_size);
    let end = u128::from(offset) + byte_len;
    let max_u64 = u128::from(u64::MAX);
    let max_usize = usize::MAX as u128;
    let expected = if byte_len > max_u64
        || u128::from(offset) > max_usize
        || byte_len > max_usize
        || end > max_usize
    {
        Err(binary_vm::BinaryParseError::OffsetOverflow)
    } else if end > rest.len() as u128 {
        Err(binary_vm::BinaryParseError::OutOfBounds)
    } else {
        rest.get(offset as usize..end as usize)
            .ok_or(binary_vm::BinaryParseError::OutOfBounds)
    };
    assert_eq!(actual, expected);
}
