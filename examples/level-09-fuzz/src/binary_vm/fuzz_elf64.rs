//! أهداف الاختبار العشوائي التفاضلي والمهيكَل لمحلّل `ELF64` (والتحليل التفاضلي المشترك
//! `fuzz_differential_binary` و`fuzz_parse_binary` عبر مخازن `HeaderParseScratch` المعاد استخدامها).

use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::binary_vm;

use super::oracles_elf64::{
    elf64_header_oracle, elf64_program_headers_oracle, elf64_section_table_oracle,
    elf64_table_counts_oracle,
};
use super::oracles_pe::{
    pe_coff_oracle, pe_optional_header_format_oracle, pe_optional_header_oracle,
    pe_section_headers_oracle, pe_section_table_oracle,
};

struct BinaryFuzzBuffers {
    elf_phdrs: Vec<binary_vm::Elf64ProgramHeader>,
    elf_oracle_out: Vec<binary_vm::Elf64ProgramHeader>,
    load_pages: Vec<(u64, u64)>,
    pe_sections: Vec<binary_vm::PeSectionHeader>,
    pe_oracle_out: Vec<binary_vm::PeSectionHeader>,
    pe_section_pages: Vec<(u32, u32)>,
    scratch: binary_vm::HeaderParseScratch,
}

impl BinaryFuzzBuffers {
    const fn new() -> Self {
        Self {
            elf_phdrs: Vec::new(),
            elf_oracle_out: Vec::new(),
            load_pages: Vec::new(),
            pe_sections: Vec::new(),
            pe_oracle_out: Vec::new(),
            pe_section_pages: Vec::new(),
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
        pe_sections,
        pe_oracle_out,
        pe_section_pages,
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

    let pe_coff = binary_vm::parse_pe_coff_header(data).ok();
    assert_eq!(
        pe_coff,
        pe_coff_oracle(data),
        "PE/COFF differential mismatch"
    );
    if let Some(coff) = pe_coff {
        assert_eq!(
            coff.optional_header(data).ok(),
            pe_optional_header_oracle(data, &coff),
            "PE/COFF optional header differential mismatch"
        );
        assert_eq!(
            coff.optional_header_format(data).ok(),
            pe_optional_header_format_oracle(data, &coff),
            "PE/COFF optional header format differential mismatch"
        );
        assert_eq!(
            coff.section_table(data).ok(),
            pe_section_table_oracle(data, &coff),
            "PE/COFF section table differential mismatch"
        );
        let sec_res = binary_vm::parse_pe_section_headers_into(data, &coff, pe_sections, scratch);
        if sec_res.is_err() {
            assert!(
                pe_sections.is_empty(),
                "parse_pe_section_headers_into must leave out empty on Err"
            );
        }
        let parsed_sections = sec_res.ok().map(|()| pe_sections.as_slice());
        let oracle_sections =
            pe_section_headers_oracle(data, &coff, pe_oracle_out, pe_section_pages);
        assert_eq!(
            parsed_sections, oracle_sections,
            "PE/COFF section headers differential mismatch"
        );
    }
}

/// هدف اختبار تفاضلي (`Differential Fuzzing`) يقارن محلّلات `ELF64` و `PE/COFF`
/// (بما في ذلك جداول `Program Headers` و `Section Table` ومداخل مقاطع `PE` وصيغة `OptionalHeader`)
/// بالمحلّلات المرجعية المستقلة لاكتشاف أي خطأ منطقي صامت بلا `panic!`.
pub fn fuzz_differential_binary(data: &[u8]) {
    BINARY_FUZZ_BUFFERS.with(|cell| {
        let mut bufs = cell.borrow_mut();
        fuzz_differential_binary_with(data, &mut bufs);
    });
}

/// دالة هدف Fuzzing على بايتات خام `&[u8]` لمحلّلات الصيغ الثنائية (`ELF64` و `PE/COFF`).
pub fn fuzz_parse_binary(data: &[u8]) {
    BINARY_FUZZ_BUFFERS.with(|cell| {
        let mut bufs = cell.borrow_mut();
        if let Ok(hdr) = binary_vm::parse_elf64_header(data) {
            assert!(data.len() >= binary_vm::ELF64_HEADER_LEN);
            assert_eq!(data.get(0..4), Some(b"\x7fELF".as_slice()));
            assert_eq!(data.get(6), Some(&1));
            let counts = hdr
                .resolve_table_counts(data)
                .expect("validated ELF64 header must resolve table counts");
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
                            let vaddr_end = phdr
                                .p_vaddr
                                .checked_add(phdr.p_memsz)
                                .expect("validated PT_LOAD vaddr_end");
                            let page_end = vaddr_end
                                .checked_next_multiple_of(binary_vm::ELF64_PAGE_SIZE)
                                .expect("validated PT_LOAD page_end");
                            (page_start, page_end)
                        }),
                );
                load_pages.sort_unstable();
                for pair in load_pages.windows(2) {
                    assert!(
                        pair[1].0 >= pair[0].1,
                        "validated PT_LOAD page ranges must not overlap"
                    );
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
        if let Ok(pe_off) = binary_vm::parse_pe_signature(data) {
            assert!(pe_off >= binary_vm::PE_DOS_HEADER_MIN_LEN);
            let pe_end = pe_off.checked_add(4).expect("validated PE offset");
            assert_eq!(data.get(pe_off..pe_end), Some(b"PE\0\0".as_slice()));
        }
        if let Ok(coff) = binary_vm::parse_pe_coff_header(data) {
            assert_eq!(binary_vm::parse_pe_signature(data), Ok(coff.pe_offset));
            let min_end = coff
                .pe_offset
                .checked_add(4 + binary_vm::PE_COFF_HEADER_LEN)
                .expect("validated COFF end");
            assert!(min_end <= data.len());
            if let Ok(fmt) = coff.optional_header_format(data) {
                let opt_len = usize::from(coff.size_of_optional_header);
                match fmt {
                    binary_vm::PeFormat::Pe32 => {
                        assert!(opt_len >= binary_vm::PE32_OPTIONAL_HEADER_MIN_LEN);
                    }
                    binary_vm::PeFormat::Pe32Plus => {
                        assert!(opt_len >= binary_vm::PE32_PLUS_OPTIONAL_HEADER_MIN_LEN);
                    }
                }
            }
            if let Ok(sec_table) = coff.section_table(data) {
                assert_eq!(
                    sec_table.len(),
                    usize::from(coff.number_of_sections) * binary_vm::PE_SECTION_HEADER_LEN
                );
            }
            let BinaryFuzzBuffers {
                pe_sections,
                pe_section_pages,
                scratch,
                ..
            } = &mut *bufs;
            if binary_vm::parse_pe_section_headers_into(data, &coff, pe_sections, scratch).is_ok() {
                assert_eq!(pe_sections.len(), usize::from(coff.number_of_sections));
                assert!(pe_sections.iter().all(|s| !s.is_rwx()));
                let section_table_end = coff
                    .pe_offset
                    .checked_add(4 + binary_vm::PE_COFF_HEADER_LEN)
                    .and_then(|v| v.checked_add(usize::from(coff.size_of_optional_header)))
                    .and_then(|v| {
                        v.checked_add(
                            usize::from(coff.number_of_sections) * binary_vm::PE_SECTION_HEADER_LEN,
                        )
                    })
                    .expect("validated PE section_table_end");
                const PE_PAGE_SIZE_U32: u32 = 0x1000;
                let opt_start = coff
                    .pe_offset
                    .checked_add(4 + binary_vm::PE_COFF_HEADER_LEN)
                    .expect("validated PE opt_start");
                let opt_header = if coff.size_of_optional_header == 0 {
                    assert_eq!(coff.optional_header(data), Ok(None));
                    None
                } else {
                    let opt = coff
                        .optional_header(data)
                        .expect("validated PE optional header when size_of_optional_header > 0")
                        .expect("Some(PeOptionalHeader) when size_of_optional_header > 0");
                    let soh_bytes: [u8; 4] = data[opt_start + 60..opt_start + 64]
                        .try_into()
                        .expect("validated SizeOfHeaders slice");
                    let raw_soh = u32::from_le_bytes(soh_bytes);
                    assert_eq!(opt.size_of_headers, raw_soh);
                    assert!(opt.section_alignment.is_power_of_two());
                    assert!(opt.file_alignment.is_power_of_two());
                    if opt.section_alignment < PE_PAGE_SIZE_U32 {
                        assert_eq!(opt.file_alignment, opt.section_alignment);
                    } else {
                        assert!((512..=65_536).contains(&opt.file_alignment));
                        assert!(opt.file_alignment <= opt.section_alignment);
                    }
                    assert!(opt.size_of_image > 0);
                    assert!(opt.size_of_image.is_multiple_of(opt.section_alignment));
                    assert!(opt.size_of_headers as usize >= section_table_end);
                    assert!(opt.size_of_headers as usize <= data.len());
                    assert!(opt.size_of_headers <= opt.size_of_image);
                    Some(opt)
                };
                let header_bytes = u32::try_from(section_table_end)
                    .expect("validated section_table_end u32")
                    .max(opt_header.map_or(0, |opt| opt.size_of_headers));
                let header_pages_end = header_bytes
                    .checked_next_multiple_of(PE_PAGE_SIZE_U32)
                    .expect("validated PE header_pages_end");
                if let Some(opt) = opt_header {
                    assert!(header_pages_end <= opt.size_of_image);
                }
                pe_section_pages.clear();
                for s in pe_sections.iter() {
                    let mapped_size = if s.virtual_size == 0 {
                        s.size_of_raw_data
                    } else {
                        s.virtual_size
                    };
                    let vaddr_end = s
                        .virtual_address
                        .checked_add(mapped_size)
                        .expect("validated PE section mapped RVA range");
                    if s.size_of_raw_data > 0 {
                        assert!(s.pointer_to_raw_data >= header_bytes);
                    }
                    let page_start = s.virtual_address & !(PE_PAGE_SIZE_U32 - 1);
                    assert!(
                        page_start >= header_pages_end,
                        "validated PE section must not overlap reserved header RVA pages"
                    );
                    if let Some(opt) = opt_header {
                        assert!(s.virtual_address.is_multiple_of(opt.section_alignment));
                        assert!(vaddr_end <= opt.size_of_image);
                    }
                    if mapped_size > 0 {
                        let page_end = vaddr_end
                            .checked_next_multiple_of(PE_PAGE_SIZE_U32)
                            .expect("validated PE section 32-bit page_end");
                        pe_section_pages.push((page_start, page_end));
                    }
                }
                pe_section_pages.sort_unstable();
                for pair in pe_section_pages.windows(2) {
                    assert!(
                        pair[1].0 >= pair[0].1,
                        "validated PE section 4 KiB page ranges must not overlap"
                    );
                }
            } else {
                assert!(
                    pe_sections.is_empty(),
                    "parse_pe_section_headers_into must leave out empty on Err"
                );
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

/// هدف اختبار عشوائي واعي بالبنية لصور `ELF64` وجداول `Elf64_Phdr` يولّد صورًا
/// بترتيبَي `Little-Endian` و`Big-Endian` عبر [`Elf64PhdrMutation`] ويمررها إلى
/// [`fuzz_parse_binary`] للتحقق من تطابق المحلّل والأوراكل التفاضلي دون أي `panic!`.
pub fn fuzz_elf64_phdrs_structured(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(mutation) = Elf64PhdrMutation::arbitrary(&mut u) else {
        return;
    };

    let is_le = match mutation {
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
    };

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
    let write_phdr = |buf: &mut [u8],
                      idx: usize,
                      p_type: u32,
                      p_flags: u32,
                      p_offset: u64,
                      p_vaddr: u64,
                      p_filesz: u64,
                      p_memsz: u64,
                      p_align: u64| {
        let base = binary_vm::ELF64_HEADER_LEN + idx * usize::from(binary_vm::ELF64_PHDR_MIN_SIZE);
        put_u32(buf, base, p_type);
        put_u32(buf, base + 4, p_flags);
        put_u64(buf, base + 8, p_offset);
        put_u64(buf, base + 16, p_vaddr);
        put_u64(buf, base + 32, p_filesz);
        put_u64(buf, base + 40, p_memsz);
        put_u64(buf, base + 48, p_align);
    };

    let mut elf = vec![0u8; 0x3000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = if is_le { 1 } else { 2 };
    elf[6] = 1; // EI_VERSION
    put_u16(&mut elf, 16, 3); // ET_DYN
    put_u16(&mut elf, 18, if is_le { 0x3E } else { 0x16 });
    put_u32(&mut elf, 20, 1); // e_version = 1
    put_u64(&mut elf, 32, binary_vm::ELF64_HEADER_LEN as u64); // e_phoff = 64
    put_u16(&mut elf, 52, binary_vm::ELF64_HEADER_LEN as u16); // e_ehsize = 64
    put_u16(&mut elf, 54, binary_vm::ELF64_PHDR_MIN_SIZE); // e_phentsize = 56

    let rx = binary_vm::PF_R | binary_vm::PF_X;
    let rw = binary_vm::PF_R | binary_vm::PF_W;

    match mutation {
        Elf64PhdrMutation::ValidDisjointLoadSegments {
            first_page,
            second_page_delta,
            p_align_pow2,
            ..
        } => {
            put_u16(&mut elf, 56, 3);
            let align = match p_align_pow2 % 5 {
                0 => 0,
                1 => 1,
                2 => 0x1000,
                3 => 0x1_0000,
                _ => 0x20_0000,
            };
            let base_p0 = u64::from(first_page).max(1) * 0x1000;
            let delta = u64::from(second_page_delta).max(1) * 0x1000;
            // اختيار إزاحات ملف متطابقة مع vaddr modulo align (وعلى 4 KiB)
            let off0 = 0x1000u64;
            let vaddr0 = if align > 1 {
                (base_p0 & !(align - 1)).saturating_add(off0 % align)
            } else {
                base_p0
            };
            let off1 = 0x2000u64;
            let vaddr1 = if align > 1 {
                let next_base = vaddr0
                    .saturating_add(delta)
                    .checked_next_multiple_of(align)
                    .unwrap_or(0x40_0000);
                next_base.saturating_add(off1 % align)
            } else {
                vaddr0.saturating_add(delta)
            };
            write_phdr(
                &mut elf,
                0,
                binary_vm::PT_LOAD,
                rx,
                off0,
                vaddr0,
                64,
                64,
                align,
            );
            write_phdr(
                &mut elf,
                1,
                binary_vm::PT_LOAD,
                rw,
                off1,
                vaddr1,
                64,
                128,
                align,
            );
            write_phdr(&mut elf, 2, binary_vm::PT_GNU_STACK, rw, 0, 0, 0, 0, 0);
        }
        Elf64PhdrMutation::LoadPageCollision {
            page_index,
            offset_a,
            offset_b,
            ..
        } => {
            put_u16(&mut elf, 56, 2);
            let page = u64::from(page_index).max(1) * 0x1000;
            let off_a = u64::from(offset_a & 0x07FF) + 0x200;
            let off_b = u64::from(offset_b & 0x07FF) + 0x200;
            write_phdr(
                &mut elf,
                0,
                binary_vm::PT_LOAD,
                rx,
                0x1000 + off_a,
                page + off_a,
                64,
                64,
                0x1000,
            );
            write_phdr(
                &mut elf,
                1,
                binary_vm::PT_LOAD,
                rw,
                0x2000 + off_b,
                page + off_b,
                64,
                64,
                0x1000,
            );
        }
        Elf64PhdrMutation::AlignCongruenceFailure {
            non_power_of_two,
            misalign_delta,
            ..
        } => {
            put_u16(&mut elf, 56, 1);
            if non_power_of_two {
                write_phdr(
                    &mut elf,
                    0,
                    binary_vm::PT_LOAD,
                    rx,
                    0x1000,
                    0x40_1000,
                    64,
                    64,
                    0x3000,
                );
            } else {
                let delta = u64::from(misalign_delta & 0x0FFF).max(1);
                write_phdr(
                    &mut elf,
                    0,
                    binary_vm::PT_LOAD,
                    rx,
                    0x1000 + delta,
                    0x40_1000,
                    64,
                    64,
                    0x1000,
                );
            }
        }
        Elf64PhdrMutation::ExecutableGnuStack { include_write, .. } => {
            put_u16(&mut elf, 56, 2);
            let stack_flags = if include_write {
                binary_vm::PF_R | binary_vm::PF_W | binary_vm::PF_X
            } else {
                binary_vm::PF_X
            };
            write_phdr(
                &mut elf,
                0,
                binary_vm::PT_LOAD,
                rx,
                0x1000,
                0x40_1000,
                64,
                64,
                0x1000,
            );
            write_phdr(
                &mut elf,
                1,
                binary_vm::PT_GNU_STACK,
                stack_flags,
                0,
                0,
                0,
                0,
                0,
            );
        }
        Elf64PhdrMutation::ShnXindexEdge {
            valid_shoff,
            valid_shentsize,
            truncate_shdr0,
            sh_size,
            sh_link,
            ..
        } => {
            put_u16(&mut elf, 56, 1);
            write_phdr(
                &mut elf,
                0,
                binary_vm::PT_LOAD,
                rx,
                0x1000,
                0x40_1000,
                64,
                64,
                0x1000,
            );
            let shoff: u64 = if valid_shoff { 0x2000 } else { 32 };
            let shentsize: u16 = if valid_shentsize { 64 } else { 32 };
            put_u64(&mut elf, 40, shoff);
            put_u16(&mut elf, 58, shentsize);
            put_u16(&mut elf, 60, 0); // e_shnum = 0
            put_u16(&mut elf, 62, binary_vm::SHN_XINDEX);
            if valid_shoff {
                let sh0 = shoff as usize;
                put_u64(&mut elf, sh0 + 32, u64::from(sh_size % 8));
                put_u32(&mut elf, sh0 + 40, u32::from(sh_link % 8));
                if truncate_shdr0 {
                    elf.truncate(sh0 + 48);
                }
            }
        }
        Elf64PhdrMutation::ExtendedShnumDirectShstrndx {
            zero_shoff,
            sh_size,
            direct_shstrndx,
            ..
        } => {
            put_u16(&mut elf, 56, 1);
            write_phdr(
                &mut elf,
                0,
                binary_vm::PT_LOAD,
                rx,
                0x1000,
                0x40_1000,
                64,
                64,
                0x1000,
            );
            let shoff: u64 = if zero_shoff { 0 } else { 0x2000 };
            put_u64(&mut elf, 40, shoff);
            put_u16(&mut elf, 58, binary_vm::ELF64_SHDR_MIN_SIZE);
            put_u16(&mut elf, 60, 0); // e_shnum = 0
            put_u16(&mut elf, 62, u16::from(direct_shstrndx % 8));
            if !zero_shoff {
                let sh0 = shoff as usize;
                put_u64(&mut elf, sh0 + 32, u64::from(sh_size % 8));
            }
        }
        Elf64PhdrMutation::PnXnumExtendedPhdrs {
            valid_shoff,
            truncate_shdr0,
            sh_info_count,
            collide_pages,
            ..
        } => {
            let real_phnum = u32::from(sh_info_count % 3);
            put_u16(&mut elf, 56, binary_vm::PN_XNUM);
            let shoff: u64 = if valid_shoff { 0x2000 } else { 0 };
            put_u64(&mut elf, 40, shoff);
            put_u16(&mut elf, 58, binary_vm::ELF64_SHDR_MIN_SIZE);
            put_u16(&mut elf, 60, 0); // e_shnum = 0
            put_u16(&mut elf, 62, 0);
            if valid_shoff {
                let sh0 = shoff as usize;
                put_u64(&mut elf, sh0 + 32, 2); // sh_size = 2
                put_u32(&mut elf, sh0 + 44, real_phnum); // sh_info = real_phnum
                if truncate_shdr0 {
                    elf.truncate(sh0 + 48);
                }
            }
            if real_phnum >= 1 {
                write_phdr(
                    &mut elf,
                    0,
                    binary_vm::PT_LOAD,
                    rx,
                    0x1000,
                    0x40_1000,
                    64,
                    64,
                    0x1000,
                );
            }
            if real_phnum >= 2 {
                let second_vaddr = if collide_pages { 0x40_1200 } else { 0x40_2200 };
                write_phdr(
                    &mut elf,
                    1,
                    binary_vm::PT_LOAD,
                    rw,
                    0x1200,
                    second_vaddr,
                    64,
                    64,
                    0x1000,
                );
            }
        }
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
            put_u16(&mut elf, 56, 2);
            write_phdr(
                &mut elf,
                0,
                p0_type,
                p0_flags,
                u64::from(p0_offset),
                p0_vaddr,
                u64::from(p0_filesz),
                u64::from(p0_memsz),
                p0_align,
            );
            write_phdr(
                &mut elf,
                1,
                p1_type,
                p1_flags,
                u64::from(p1_offset),
                p1_vaddr,
                u64::from(p1_filesz),
                u64::from(p1_memsz),
                p1_align,
            );
        }
    }

    fuzz_parse_binary(&elf);
}
