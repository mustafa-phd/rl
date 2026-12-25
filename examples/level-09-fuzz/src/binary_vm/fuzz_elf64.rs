//! أهداف الاختبار العشوائي التفاضلي والمهيكَل لمحلّل `ELF64` (والتحليل التفاضلي المشترك
//! `fuzz_differential_binary` و`fuzz_parse_binary` عبر مخازن `HeaderParseScratch` المعاد استخدامها).

use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::binary_vm;

use super::oracles_elf64::{
    elf64_header_oracle, elf64_program_headers_oracle, elf64_section_table_oracle,
    elf64_table_counts_oracle,
};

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

struct PhdrSpec {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

struct Elf64ImageBuilder {
    elf: Vec<u8>,
    is_le: bool,
}

impl Elf64ImageBuilder {
    fn new_base(is_le: bool) -> Self {
        let mut builder = Self {
            elf: vec![0u8; 0x3000],
            is_le,
        };
        builder.elf[0..4].copy_from_slice(b"\x7fELF");
        builder.elf[4] = 2; // ELFCLASS64
        builder.elf[5] = if is_le { 1 } else { 2 };
        builder.elf[6] = 1; // EI_VERSION
        builder.put_u16(16, 3); // ET_DYN
        builder.put_u16(18, if is_le { 0x3E } else { 0x16 });
        builder.put_u32(20, 1); // e_version = 1
        builder.put_u64(32, binary_vm::ELF64_HEADER_LEN as u64); // e_phoff = 64
        builder.put_u16(52, binary_vm::ELF64_HEADER_LEN as u16); // e_ehsize = 64
        builder.put_u16(54, binary_vm::ELF64_PHDR_MIN_SIZE); // e_phentsize = 56
        builder
    }

    fn put_u16(&mut self, off: usize, v: u16) {
        let b = if self.is_le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        };
        self.elf[off..off + 2].copy_from_slice(&b);
    }

    fn put_u32(&mut self, off: usize, v: u32) {
        let b = if self.is_le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        };
        self.elf[off..off + 4].copy_from_slice(&b);
    }

    fn put_u64(&mut self, off: usize, v: u64) {
        let b = if self.is_le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        };
        self.elf[off..off + 8].copy_from_slice(&b);
    }

    fn write_phdr(&mut self, idx: usize, spec: PhdrSpec) {
        let base = binary_vm::ELF64_HEADER_LEN + idx * usize::from(binary_vm::ELF64_PHDR_MIN_SIZE);
        self.put_u32(base, spec.p_type);
        self.put_u32(base + 4, spec.p_flags);
        self.put_u64(base + 8, spec.p_offset);
        self.put_u64(base + 16, spec.p_vaddr);
        self.put_u64(base + 32, spec.p_filesz);
        self.put_u64(base + 40, spec.p_memsz);
        self.put_u64(base + 48, spec.p_align);
    }

    fn write_default_rx_load(&mut self, idx: usize) {
        self.write_phdr(
            idx,
            PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: binary_vm::PF_R | binary_vm::PF_X,
                p_offset: 0x1000,
                p_vaddr: 0x40_1000,
                p_filesz: 64,
                p_memsz: 64,
                p_align: 0x1000,
            },
        );
    }

    fn apply_valid_disjoint_load_segments(
        &mut self,
        first_page: u16,
        second_page_delta: u8,
        p_align_pow2: u8,
    ) {
        let rx = binary_vm::PF_R | binary_vm::PF_X;
        let rw = binary_vm::PF_R | binary_vm::PF_W;
        self.put_u16(56, 3);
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
        self.write_phdr(
            0,
            PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: rx,
                p_offset: off0,
                p_vaddr: vaddr0,
                p_filesz: 64,
                p_memsz: 64,
                p_align: align,
            },
        );
        self.write_phdr(
            1,
            PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: rw,
                p_offset: off1,
                p_vaddr: vaddr1,
                p_filesz: 64,
                p_memsz: 128,
                p_align: align,
            },
        );
        self.write_phdr(
            2,
            PhdrSpec {
                p_type: binary_vm::PT_GNU_STACK,
                p_flags: rw,
                p_offset: 0,
                p_vaddr: 0,
                p_filesz: 0,
                p_memsz: 0,
                p_align: 0,
            },
        );
    }

    fn apply_load_page_collision(&mut self, page_index: u16, offset_a: u16, offset_b: u16) {
        let rx = binary_vm::PF_R | binary_vm::PF_X;
        let rw = binary_vm::PF_R | binary_vm::PF_W;
        self.put_u16(56, 2);
        let page = u64::from(page_index).max(1) * 0x1000;
        let off_a = u64::from(offset_a & 0x07FF) + 0x200;
        let off_b = u64::from(offset_b & 0x07FF) + 0x200;
        self.write_phdr(
            0,
            PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: rx,
                p_offset: 0x1000 + off_a,
                p_vaddr: page + off_a,
                p_filesz: 64,
                p_memsz: 64,
                p_align: 0x1000,
            },
        );
        self.write_phdr(
            1,
            PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: rw,
                p_offset: 0x2000 + off_b,
                p_vaddr: page + off_b,
                p_filesz: 64,
                p_memsz: 64,
                p_align: 0x1000,
            },
        );
    }

    fn apply_align_congruence_failure(&mut self, non_power_of_two: bool, misalign_delta: u16) {
        let rx = binary_vm::PF_R | binary_vm::PF_X;
        self.put_u16(56, 1);
        let (p_offset, p_align) = if non_power_of_two {
            (0x1000, 0x3000)
        } else {
            let delta = u64::from(misalign_delta & 0x0FFF).max(1);
            (0x1000 + delta, 0x1000)
        };
        self.write_phdr(
            0,
            PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: rx,
                p_offset,
                p_vaddr: 0x40_1000,
                p_filesz: 64,
                p_memsz: 64,
                p_align,
            },
        );
    }

    fn apply_executable_gnu_stack(&mut self, include_write: bool) {
        self.put_u16(56, 2);
        let stack_flags = if include_write {
            binary_vm::PF_R | binary_vm::PF_W | binary_vm::PF_X
        } else {
            binary_vm::PF_X
        };
        self.write_default_rx_load(0);
        self.write_phdr(
            1,
            PhdrSpec {
                p_type: binary_vm::PT_GNU_STACK,
                p_flags: stack_flags,
                p_offset: 0,
                p_vaddr: 0,
                p_filesz: 0,
                p_memsz: 0,
                p_align: 0,
            },
        );
    }

    fn apply_shn_xindex_edge(
        &mut self,
        valid_shoff: bool,
        valid_shentsize: bool,
        truncate_shdr0: bool,
        sh_size: u8,
        sh_link: u8,
    ) {
        self.put_u16(56, 1);
        self.write_default_rx_load(0);
        let shoff: u64 = if valid_shoff { 0x2000 } else { 32 };
        let shentsize: u16 = if valid_shentsize { 64 } else { 32 };
        self.put_u64(40, shoff);
        self.put_u16(58, shentsize);
        self.put_u16(60, 0); // e_shnum = 0
        self.put_u16(62, binary_vm::SHN_XINDEX);
        if valid_shoff {
            let sh0 = shoff as usize;
            self.put_u64(sh0 + 32, u64::from(sh_size % 8));
            self.put_u32(sh0 + 40, u32::from(sh_link % 8));
            if truncate_shdr0 {
                self.elf.truncate(sh0 + 48);
            }
        }
    }

    fn apply_extended_shnum_direct_shstrndx(
        &mut self,
        zero_shoff: bool,
        sh_size: u8,
        direct_shstrndx: u8,
    ) {
        self.put_u16(56, 1);
        self.write_default_rx_load(0);
        let shoff: u64 = if zero_shoff { 0 } else { 0x2000 };
        self.put_u64(40, shoff);
        self.put_u16(58, binary_vm::ELF64_SHDR_MIN_SIZE);
        self.put_u16(60, 0); // e_shnum = 0
        self.put_u16(62, u16::from(direct_shstrndx % 8));
        if !zero_shoff {
            let sh0 = shoff as usize;
            self.put_u64(sh0 + 32, u64::from(sh_size % 8));
        }
    }

    fn apply_pn_xnum_extended_phdrs(
        &mut self,
        valid_shoff: bool,
        truncate_shdr0: bool,
        sh_info_count: u8,
        collide_pages: bool,
    ) {
        let rw = binary_vm::PF_R | binary_vm::PF_W;
        let real_phnum = u32::from(sh_info_count % 3);
        self.put_u16(56, binary_vm::PN_XNUM);
        let shoff: u64 = if valid_shoff { 0x2000 } else { 0 };
        self.put_u64(40, shoff);
        self.put_u16(58, binary_vm::ELF64_SHDR_MIN_SIZE);
        self.put_u16(60, 0); // e_shnum = 0
        self.put_u16(62, 0);
        if valid_shoff {
            let sh0 = shoff as usize;
            self.put_u64(sh0 + 32, 2); // sh_size = 2
            self.put_u32(sh0 + 44, real_phnum); // sh_info = real_phnum
            if truncate_shdr0 {
                self.elf.truncate(sh0 + 48);
            }
        }
        if real_phnum >= 1 {
            self.write_default_rx_load(0);
        }
        if real_phnum >= 2 {
            let second_vaddr = if collide_pages { 0x40_1200 } else { 0x40_2200 };
            self.write_phdr(
                1,
                PhdrSpec {
                    p_type: binary_vm::PT_LOAD,
                    p_flags: rw,
                    p_offset: 0x1200,
                    p_vaddr: second_vaddr,
                    p_filesz: 64,
                    p_memsz: 64,
                    p_align: 0x1000,
                },
            );
        }
    }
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
    let mut u = Unstructured::new(data);
    let Ok(mutation) = Elf64PhdrMutation::arbitrary(&mut u) else {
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
}
