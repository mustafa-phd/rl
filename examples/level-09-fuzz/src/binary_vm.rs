//! أهداف الاختبار العشوائي والتفاضلي لمحلّلات الصيغ الثنائية (`ELF64`/`PE`) وآلة البايت كود (`binary_vm`).

use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::binary_vm;

/// محلّل مرجعي مستقل قائم على معيار ELF64 gABI لأعداد وفهارس جداول `ELF64`
/// (بما في ذلك قيد `SHN_LORESERVE = 0xFF00` والترقيم الموسَّع عبر `shdr[0]`).
fn elf64_table_counts_oracle(raw: &[u8], hdr: &binary_vm::Elf64Header) -> Option<(u64, u64, u32)> {
    const ELF64_EHDR_SIZE: u64 = 64;
    const ELF64_SHDR_MIN: u16 = 64;
    const SHN_LORESERVE_VAL: u16 = 0xFF00;
    const PN_XNUM_VAL: u16 = 0xFFFF;
    const SHN_XINDEX_VAL: u16 = 0xFFFF;

    // معيار ELF64 gABI: لا يجوز أن يأخذ e_shnum قيمة في النطاق المحجوز [0xFF00..=0xFFFF]
    if hdr.e_shnum >= SHN_LORESERVE_VAL {
        return None;
    }
    // فهرس e_shstrndx المباشر في النطاق المحجوز مرفوض دائمًا (باستثناء SHN_XINDEX عند e_shnum == 0)
    let uses_xindex = hdr.e_shnum == 0 && hdr.e_shstrndx == SHN_XINDEX_VAL;
    if hdr.e_shstrndx >= SHN_LORESERVE_VAL && !uses_xindex {
        return None;
    }

    let read_u32 = |slice: &[u8], off: usize| -> Option<u32> {
        let b: [u8; 4] = slice.get(off..off + 4)?.try_into().ok()?;
        Some(if hdr.is_little_endian {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let read_u64 = |slice: &[u8], off: usize| -> Option<u64> {
        let b: [u8; 8] = slice.get(off..off + 8)?.try_into().ok()?;
        Some(if hdr.is_little_endian {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    };

    let requires_shdr0 =
        hdr.e_phnum == PN_XNUM_VAL || (hdr.e_shnum == 0 && (hdr.e_shoff != 0 || uses_xindex));
    let shdr0 = if requires_shdr0 {
        if hdr.e_shoff < ELF64_EHDR_SIZE || hdr.e_shentsize < ELF64_SHDR_MIN {
            return None;
        }
        let start = usize::try_from(hdr.e_shoff).ok()?;
        let end = start.checked_add(usize::from(hdr.e_shentsize))?;
        Some(raw.get(start..end)?)
    } else {
        None
    };

    let phnum = match (hdr.e_phnum, shdr0) {
        (PN_XNUM_VAL, Some(sh0)) => u64::from(read_u32(sh0, 44)?),
        (PN_XNUM_VAL, None) => return None,
        (direct, _) => u64::from(direct),
    };

    let (shnum, shstrndx) = match (hdr.e_shnum, shdr0) {
        (0, Some(sh0)) => {
            let ext_shnum = read_u64(sh0, 32)?;
            let resolved_strndx = if uses_xindex {
                let link = read_u32(sh0, 40)?;
                if link == 0 || u64::from(link) >= ext_shnum {
                    return None;
                }
                link
            } else if hdr.e_shstrndx == 0 {
                0
            } else {
                if u64::from(hdr.e_shstrndx) >= ext_shnum {
                    return None;
                }
                u32::from(hdr.e_shstrndx)
            };
            (ext_shnum, resolved_strndx)
        }
        (0, None) => {
            if hdr.e_shstrndx != 0 {
                return None;
            }
            (0, 0)
        }
        (direct_shnum, _) => {
            if hdr.e_shstrndx != 0 && hdr.e_shstrndx >= direct_shnum {
                return None;
            }
            (u64::from(direct_shnum), u32::from(hdr.e_shstrndx))
        }
    };

    Some((phnum, shnum, shstrndx))
}

/// محلّل مرجعي مبسّط لترويسة `ELF64` للاختبار التفاضلي (`Differential Oracle`).
fn elf64_header_oracle(raw: &[u8]) -> Option<binary_vm::Elf64Header> {
    if raw.len() < binary_vm::ELF64_HEADER_LEN {
        return None;
    }
    if &raw[0..4] != b"\x7fELF" || raw[4] != 2 || raw[6] != 1 {
        return None;
    }
    let is_le = match raw[5] {
        1 => true,
        2 => false,
        _ => return None,
    };
    let u16_at = |off: usize| {
        let b = [raw[off], raw[off + 1]];
        if is_le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    };
    let u32_at = |off: usize| {
        let b = [raw[off], raw[off + 1], raw[off + 2], raw[off + 3]];
        if is_le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let u64_at = |off: usize| {
        let b = [
            raw[off],
            raw[off + 1],
            raw[off + 2],
            raw[off + 3],
            raw[off + 4],
            raw[off + 5],
            raw[off + 6],
            raw[off + 7],
        ];
        if is_le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        }
    };

    if u32_at(20) != 1 || u16_at(52) != binary_vm::ELF64_HEADER_LEN as u16 {
        return None;
    }

    let hdr = binary_vm::Elf64Header {
        is_little_endian: is_le,
        e_type: u16_at(16),
        machine: u16_at(18),
        entry_point: u64_at(24),
        e_phoff: u64_at(32),
        e_phentsize: u16_at(54),
        e_phnum: u16_at(56),
        e_shoff: u64_at(40),
        e_shentsize: u16_at(58),
        e_shnum: u16_at(60),
        e_shstrndx: u16_at(62),
    };

    let (phnum, _, _) = elf64_table_counts_oracle(raw, &hdr)?;

    if phnum > 0 {
        if hdr.e_phoff < binary_vm::ELF64_HEADER_LEN as u64 || hdr.e_phentsize != 56 {
            return None;
        }
        let ph_bytes = phnum.checked_mul(u64::from(hdr.e_phentsize))?;
        let ph_end = hdr.e_phoff.checked_add(ph_bytes)?;
        let start = usize::try_from(hdr.e_phoff).ok()?;
        let end = usize::try_from(ph_end).ok()?;
        raw.get(start..end)?;
    }

    Some(hdr)
}

/// محلّل مرجعي مبسّط لترويسة `PE/COFF` للاختبار التفاضلي (`Differential Oracle`).
fn pe_coff_oracle(raw: &[u8]) -> Option<binary_vm::PeCoffHeader> {
    if raw.len() < binary_vm::PE_DOS_HEADER_MIN_LEN || &raw[0..2] != b"MZ" {
        return None;
    }
    let pe_off = usize::try_from(u32::from_le_bytes([raw[60], raw[61], raw[62], raw[63]])).ok()?;
    if pe_off < binary_vm::PE_DOS_HEADER_MIN_LEN {
        return None;
    }
    let pe_end = pe_off.checked_add(4)?;
    if raw.get(pe_off..pe_end)? != b"PE\0\0" {
        return None;
    }
    let coff_end = pe_end.checked_add(binary_vm::PE_COFF_HEADER_LEN)?;
    let coff = raw.get(pe_end..coff_end)?;
    let number_of_sections = u16::from_le_bytes([coff[2], coff[3]]);
    if number_of_sections > binary_vm::PE_MAX_SECTIONS {
        return None;
    }
    Some(binary_vm::PeCoffHeader {
        pe_offset: pe_off,
        machine: u16::from_le_bytes([coff[0], coff[1]]),
        number_of_sections,
        size_of_optional_header: u16::from_le_bytes([coff[16], coff[17]]),
    })
}

/// محلّل مرجعي مبسّط لجدول ترويسات البرنامج `ELF64` (`Elf64_Phdr`) للاختبار التفاضلي
/// (`Differential Oracle`) يتحقق من `p_filesz <= p_memsz`، ومحاذاة `PT_LOAD`، وعزل صفحات 4 KiB
/// (مع تجاهل `p_memsz == 0`)، وسياسة `W^X`، وحدود الملف.
fn elf64_program_headers_oracle(
    raw: &[u8],
    hdr: &binary_vm::Elf64Header,
) -> Option<Vec<binary_vm::Elf64ProgramHeader>> {
    let (phnum, _, _) = elf64_table_counts_oracle(raw, hdr)?;
    if phnum == 0 {
        return Some(Vec::new());
    }
    if hdr.e_phoff < binary_vm::ELF64_HEADER_LEN as u64 || hdr.e_phentsize != 56 {
        return None;
    }
    let table_bytes = phnum.checked_mul(u64::from(hdr.e_phentsize))?;
    let table_start = usize::try_from(hdr.e_phoff).ok()?;
    let table_len = usize::try_from(table_bytes).ok()?;
    let table_end = table_start.checked_add(table_len)?;
    let table = raw.get(table_start..table_end)?;

    let is_le = hdr.is_little_endian;
    let read_u32 = |entry: &[u8], off: usize| -> Option<u32> {
        let bytes: [u8; 4] = entry.get(off..off + 4)?.try_into().ok()?;
        Some(if is_le {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    };
    let read_u64 = |entry: &[u8], off: usize| -> Option<u64> {
        let bytes: [u8; 8] = entry.get(off..off + 8)?.try_into().ok()?;
        Some(if is_le {
            u64::from_le_bytes(bytes)
        } else {
            u64::from_be_bytes(bytes)
        })
    };

    let entry_size = usize::from(hdr.e_phentsize);
    let mut out = Vec::with_capacity(table.len() / entry_size);
    let mut load_pages: Vec<(u64, u64)> = Vec::new();

    for entry in table.chunks_exact(entry_size) {
        let phdr = binary_vm::Elf64ProgramHeader {
            p_type: read_u32(entry, 0)?,
            p_flags: read_u32(entry, 4)?,
            p_offset: read_u64(entry, 8)?,
            p_vaddr: read_u64(entry, 16)?,
            p_paddr: read_u64(entry, 24)?,
            p_filesz: read_u64(entry, 32)?,
            p_memsz: read_u64(entry, 40)?,
            p_align: read_u64(entry, 48)?,
        };

        if phdr.p_filesz > phdr.p_memsz {
            return None;
        }
        let vaddr_end = phdr.p_vaddr.checked_add(phdr.p_memsz)?;

        if phdr.p_type == binary_vm::PT_LOAD {
            let page_congruent = (phdr.p_offset % binary_vm::ELF64_PAGE_SIZE)
                == (phdr.p_vaddr % binary_vm::ELF64_PAGE_SIZE);
            let align_valid = phdr.p_align <= 1
                || (phdr.p_align.is_power_of_two()
                    && (phdr.p_offset % phdr.p_align) == (phdr.p_vaddr % phdr.p_align));
            if !page_congruent || !align_valid {
                return None;
            }
            if phdr.p_memsz > 0 {
                let page_start = phdr.p_vaddr & !(binary_vm::ELF64_PAGE_SIZE - 1);
                let page_end = vaddr_end.checked_next_multiple_of(binary_vm::ELF64_PAGE_SIZE)?;
                load_pages.push((page_start, page_end));
            }
        }

        let rwx = (phdr.p_flags & (binary_vm::PF_W | binary_vm::PF_X))
            == (binary_vm::PF_W | binary_vm::PF_X)
            || (phdr.p_type == binary_vm::PT_GNU_STACK && (phdr.p_flags & binary_vm::PF_X) != 0);
        if rwx {
            return None;
        }

        if phdr.p_filesz > 0 {
            let seg_start = usize::try_from(phdr.p_offset).ok()?;
            let seg_len = usize::try_from(phdr.p_filesz).ok()?;
            let seg_end = seg_start.checked_add(seg_len)?;
            raw.get(seg_start..seg_end)?;
        }

        out.push(phdr);
    }

    load_pages.sort_unstable();
    for pair in load_pages.windows(2) {
        if pair[1].0 < pair[0].1 {
            return None;
        }
    }

    Some(out)
}

/// محلّل مرجعي مبسّط لجدول ترويسات المقاطع `ELF64` (`Section Header Table`) للاختبار التفاضلي (`Differential Oracle`).
fn elf64_section_table_oracle<'a>(raw: &'a [u8], hdr: &binary_vm::Elf64Header) -> Option<&'a [u8]> {
    let (_, shnum, _) = elf64_table_counts_oracle(raw, hdr)?;
    if shnum == 0 {
        return Some(&[]);
    }
    if hdr.e_shoff < binary_vm::ELF64_HEADER_LEN as u64
        || hdr.e_shentsize < binary_vm::ELF64_SHDR_MIN_SIZE
    {
        return None;
    }
    let table_bytes = shnum.checked_mul(u64::from(hdr.e_shentsize))?;
    let start = usize::try_from(hdr.e_shoff).ok()?;
    let len = usize::try_from(table_bytes).ok()?;
    let end = start.checked_add(len)?;
    raw.get(start..end)
}

/// محلّل مرجعي مستقل قائم على معيار Microsoft PE/COFF للترويسة الاختيارية (`OptionalHeader`):
/// يتحقق مباشرة من ثوابت `Magic` و`SectionAlignment` و`FileAlignment` و`SizeOfImage`
/// و`SizeOfHeaders` وحدود `NumberOfRvaAndSizes * 8`.
fn pe_optional_header_oracle(
    raw: &[u8],
    coff: &binary_vm::PeCoffHeader,
) -> Option<Option<binary_vm::PeOptionalHeader>> {
    const DOS_MIN: usize = 64;
    const COFF_LEN: usize = 20;
    const PE32_MAGIC: u16 = 0x010B;
    const PE32_PLUS_MAGIC: u16 = 0x020B;
    const PE32_FIXED_LEN: usize = 96;
    const PE32_PLUS_FIXED_LEN: usize = 112;
    const PAGE_4K: u32 = 0x1000;

    if coff.pe_offset < DOS_MIN {
        return None;
    }
    let opt_start = coff.pe_offset.checked_add(4)?.checked_add(COFF_LEN)?;
    let opt_len = usize::from(coff.size_of_optional_header);
    if opt_len == 0 {
        raw.get(opt_start..opt_start)?;
        return Some(None);
    }
    let opt_end = opt_start.checked_add(opt_len)?;
    let opt = raw.get(opt_start..opt_end)?;

    let read_u16 = |off: usize| -> Option<u16> {
        let b: [u8; 2] = opt.get(off..off + 2)?.try_into().ok()?;
        Some(u16::from_le_bytes(b))
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let b: [u8; 4] = opt.get(off..off + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(b))
    };

    let (format, fixed_len, rva_count_off) = match read_u16(0)? {
        PE32_MAGIC if opt_len >= PE32_FIXED_LEN => (binary_vm::PeFormat::Pe32, PE32_FIXED_LEN, 92),
        PE32_PLUS_MAGIC if opt_len >= PE32_PLUS_FIXED_LEN => {
            (binary_vm::PeFormat::Pe32Plus, PE32_PLUS_FIXED_LEN, 108)
        }
        _ => return None,
    };

    let section_alignment = read_u32(32)?;
    let file_alignment = read_u32(36)?;
    let size_of_image = read_u32(56)?;
    let size_of_headers = read_u32(60)?;
    let number_of_rva_and_sizes = read_u32(rva_count_off)?;

    // ثوابت معيار PE32/PE32+: المحاذاتان قوتان غير صفريتين للعدد 2 مع FileAlignment <= SectionAlignment
    if !section_alignment.is_power_of_two()
        || !file_alignment.is_power_of_two()
        || file_alignment > section_alignment
    {
        return None;
    }
    // SizeOfImage غير صفري ومضاعف لـ SectionAlignment
    if size_of_image == 0 || !size_of_image.is_multiple_of(section_alignment) {
        return None;
    }
    // تقريب SizeOfHeaders لأقرب صفحة 4 KiB لا يفيض u32، ويقع ضمن [opt_end..=raw.len()]
    let _ = size_of_headers.checked_next_multiple_of(PAGE_4K)?;
    let soh_usize = usize::try_from(size_of_headers).ok()?;
    if soh_usize < opt_end || soh_usize > raw.len() {
        return None;
    }
    // جدول دلائل البيانات (8 بايت لكل مدخل) يتسع داخل SizeOfOptionalHeader بلا فيضان
    let dir_bytes = usize::try_from(number_of_rva_and_sizes.checked_mul(8)?).ok()?;
    if fixed_len.checked_add(dir_bytes)? > opt_len {
        return None;
    }

    Some(Some(binary_vm::PeOptionalHeader {
        format,
        section_alignment,
        file_alignment,
        size_of_image,
        size_of_headers,
        number_of_rva_and_sizes,
    }))
}

/// محلّل مرجعي مبسّط لصيغة الترويسة الاختيارية `PE` (`PE32` / `PE32+`) للاختبار التفاضلي (`Differential Oracle`).
fn pe_optional_header_format_oracle(
    raw: &[u8],
    coff: &binary_vm::PeCoffHeader,
) -> Option<binary_vm::PeFormat> {
    pe_optional_header_oracle(raw, coff)?.map(|opt| opt.format)
}

/// محلّل مرجعي مبسّط لجدول مقاطع `PE/COFF` (`Section Table`) للاختبار التفاضلي (`Differential Oracle`).
fn pe_section_table_oracle<'a>(raw: &'a [u8], coff: &binary_vm::PeCoffHeader) -> Option<&'a [u8]> {
    if coff.pe_offset < binary_vm::PE_DOS_HEADER_MIN_LEN
        || coff.number_of_sections > binary_vm::PE_MAX_SECTIONS
    {
        return None;
    }
    let headers_end = coff
        .pe_offset
        .checked_add(4)?
        .checked_add(binary_vm::PE_COFF_HEADER_LEN)?
        .checked_add(usize::from(coff.size_of_optional_header))?;
    raw.get(..headers_end)?;
    if coff.number_of_sections == 0 {
        return Some(&[]);
    }
    let table_len =
        usize::from(coff.number_of_sections).checked_mul(binary_vm::PE_SECTION_HEADER_LEN)?;
    let table_end = headers_end.checked_add(table_len)?;
    raw.get(headers_end..table_end)
}

/// محلّل مرجعي مستقل قائم على معيار PE/COFF لمداخل `IMAGE_SECTION_HEADER` (40 بايت):
/// يفحص `SizeOfHeaders` وتقريب صفحات الترويسات قبل التعامل مع حالة `0` مقاطع،
/// ويرفض تداخل البيانات الخام مع `header_bytes`، ويتحقق من محاذاة `VirtualAddress`
/// لـ `SectionAlignment` ومن حدود `SizeOfImage` وعزل صفحات 4 KiB ورفض `W^X`.
fn pe_section_headers_oracle(
    raw: &[u8],
    coff: &binary_vm::PeCoffHeader,
) -> Option<Vec<binary_vm::PeSectionHeader>> {
    const PE_SCN_WX: u32 = 0x8000_0000 | 0x2000_0000;
    const PAGE_SIZE_U32: u32 = 0x1000;
    let table = pe_section_table_oracle(raw, coff)?;
    let opt_header = pe_optional_header_oracle(raw, coff)?;

    let opt_start = coff
        .pe_offset
        .checked_add(4)?
        .checked_add(binary_vm::PE_COFF_HEADER_LEN)?;
    let section_table_end = opt_start
        .checked_add(usize::from(coff.size_of_optional_header))?
        .checked_add(table.len())?;

    let size_of_headers = if let Some(opt) = opt_header {
        let soh_usize = usize::try_from(opt.size_of_headers).ok()?;
        if soh_usize < section_table_end || soh_usize > raw.len() {
            return None;
        }
        opt.size_of_headers
    } else {
        0
    };
    let section_table_end_u32 = u32::try_from(section_table_end).ok()?;
    let header_bytes = section_table_end_u32.max(size_of_headers);
    let header_pages_end = header_bytes.checked_next_multiple_of(PAGE_SIZE_U32)?;

    if coff.number_of_sections == 0 {
        return Some(Vec::new());
    }

    let (entries, _) = table.as_chunks::<40>();
    let mut out = Vec::with_capacity(usize::from(coff.number_of_sections));
    let mut section_pages: Vec<(u32, u32)> = Vec::new();
    for entry in entries {
        let name: [u8; 8] = entry[0..8].try_into().ok()?;
        let virtual_size = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
        let virtual_address = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]);
        let size_of_raw_data = u32::from_le_bytes([entry[16], entry[17], entry[18], entry[19]]);
        let pointer_to_raw_data = u32::from_le_bytes([entry[20], entry[21], entry[22], entry[23]]);
        let characteristics = u32::from_le_bytes([entry[36], entry[37], entry[38], entry[39]]);

        let mapped_size = if virtual_size == 0 {
            size_of_raw_data
        } else {
            virtual_size
        };
        let vaddr_end = virtual_address.checked_add(mapped_size)?;
        if mapped_size > 0 {
            let page_start = virtual_address & !(PAGE_SIZE_U32 - 1);
            let page_end = vaddr_end.checked_next_multiple_of(PAGE_SIZE_U32)?;
            if page_start < header_pages_end {
                return None;
            }
            if let Some(opt) = opt_header
                && (!virtual_address.is_multiple_of(opt.section_alignment)
                    || vaddr_end > opt.size_of_image)
            {
                return None;
            }
            section_pages.push((page_start, page_end));
        }

        if (characteristics & PE_SCN_WX) == PE_SCN_WX {
            return None;
        }
        if size_of_raw_data > 0 {
            if pointer_to_raw_data < header_bytes {
                return None;
            }
            let start = usize::try_from(pointer_to_raw_data).ok()?;
            let len = usize::try_from(size_of_raw_data).ok()?;
            let end = start.checked_add(len)?;
            raw.get(start..end)?;
        }
        out.push(binary_vm::PeSectionHeader {
            name,
            virtual_size,
            virtual_address,
            size_of_raw_data,
            pointer_to_raw_data,
            characteristics,
        });
    }

    section_pages.sort_unstable();
    for pair in section_pages.windows(2) {
        if pair[1].0 < pair[0].1 {
            return None;
        }
    }

    Some(out)
}

struct BinaryFuzzBuffers {
    elf_phdrs: Vec<binary_vm::Elf64ProgramHeader>,
    pe_sections: Vec<binary_vm::PeSectionHeader>,
    scratch: binary_vm::HeaderParseScratch,
}

impl BinaryFuzzBuffers {
    const fn new() -> Self {
        Self {
            elf_phdrs: Vec::new(),
            pe_sections: Vec::new(),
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
        pe_sections,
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
        let parsed_phdrs =
            binary_vm::parse_elf64_program_headers_into(data, &hdr, elf_phdrs, scratch)
                .ok()
                .map(|()| elf_phdrs.as_slice());
        let oracle_phdrs = elf64_program_headers_oracle(data, &hdr);
        assert_eq!(
            parsed_phdrs,
            oracle_phdrs.as_deref(),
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
        let parsed_sections =
            binary_vm::parse_pe_section_headers_into(data, &coff, pe_sections, scratch)
                .ok()
                .map(|()| pe_sections.as_slice());
        let oracle_sections = pe_section_headers_oracle(data, &coff);
        assert_eq!(
            parsed_sections,
            oracle_sections.as_deref(),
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
                elf_phdrs, scratch, ..
            } = &mut *bufs;
            if binary_vm::parse_elf64_program_headers_into(data, &hdr, elf_phdrs, scratch).is_ok() {
                assert_eq!(elf_phdrs.len() as u64, counts.phnum);
                assert!(elf_phdrs.iter().all(|phdr| !phdr.is_rwx()));
                let mut load_pages: Vec<(u64, u64)> = elf_phdrs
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
                    })
                    .collect();
                load_pages.sort_unstable();
                for pair in load_pages.windows(2) {
                    assert!(
                        pair[1].0 >= pair[0].1,
                        "validated PT_LOAD page ranges must not overlap"
                    );
                }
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
                    assert!(opt.file_alignment <= opt.section_alignment);
                    assert!(opt.size_of_image > 0);
                    assert!(opt.size_of_image.is_multiple_of(opt.section_alignment));
                    assert!(opt.size_of_headers as usize >= section_table_end);
                    assert!(opt.size_of_headers as usize <= data.len());
                    Some(opt)
                };
                let header_bytes = u32::try_from(section_table_end)
                    .expect("validated section_table_end u32")
                    .max(opt_header.map_or(0, |opt| opt.size_of_headers));
                let header_pages_end = header_bytes
                    .checked_next_multiple_of(PE_PAGE_SIZE_U32)
                    .expect("validated PE header_pages_end");
                let mut pe_pages: Vec<(u32, u32)> = Vec::new();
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
                    if mapped_size > 0 {
                        let page_start = s.virtual_address & !(PE_PAGE_SIZE_U32 - 1);
                        let page_end = vaddr_end
                            .checked_next_multiple_of(PE_PAGE_SIZE_U32)
                            .expect("validated PE section 32-bit page_end");
                        assert!(
                            page_start >= header_pages_end,
                            "validated PE section must not overlap reserved header RVA pages"
                        );
                        if let Some(opt) = opt_header {
                            assert!(s.virtual_address.is_multiple_of(opt.section_alignment));
                            assert!(vaddr_end <= opt.size_of_image);
                        }
                        pe_pages.push((page_start, page_end));
                    }
                }
                pe_pages.sort_unstable();
                for pair in pe_pages.windows(2) {
                    assert!(
                        pair[1].0 >= pair[0].1,
                        "validated PE section 4 KiB page ranges must not overlap"
                    );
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

/// طفرات مهيكَلة لجدول مقاطع `PE/COFF` تستهدف حالات الحافة الحساسة في فحص
/// النطاق الافتراضي الفعلي (`virtual_size == 0`) وحجز صفحات الترويسات وتقريب صفحات 4 KiB ضمن `u32`.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeSectionMutation {
    /// مقطعان منفصلان صفحيًا مع `virtual_size == 0` و `size_of_raw_data > 0` بدءًا من الصفحة 1 على الأقل.
    ValidDisjointZeroVirtualSize {
        first_page: u16,
        second_page_delta: u8,
        raw_size: u8,
    },
    /// تصادم صفحي `W^X` على نفس صفحة 4 KiB لمقطعين بحجم `virtual_size == 0` وبيانات خام موجبة.
    ZeroVirtualSizeWxCollision {
        page_index: u16,
        offset_a: u16,
        offset_b: u16,
        raw_size: u8,
    },
    /// تصادم النطاق الافتراضي للمقطع مع صفحات ترويسات `PE` (صفحة 0 أو `SizeOfHeaders` متعدد الصفحات أو فيضان `SizeOfHeaders`).
    HeaderPageRvaCollision {
        header_pages: u8,
        section_page_offset: u16,
        zero_virtual_size: bool,
        overflow_size_of_headers: bool,
    },
    /// فيضان تقريب 4 KiB في `u32` قرب أعلى فضاء 32 بت (`0xFFFF_F000..=0xFFFF_FFFF`).
    HighRvaPageRoundingOverflow {
        offset_in_last_page: u16,
        mapped_size: u16,
        zero_virtual_size: bool,
    },
    /// حالات حافة `OptionalHeader`: غياب الترويسة (`0`)، سحر تالف، أطوال مبتورة (`1/2/95/111`)، `SizeOfHeaders` متعدد الصفحات، و`0` مقاطع.
    OptionalHeaderEdge {
        size_mode: u8,
        magic_mode: u8,
        zero_sections: bool,
        multi_page_headers: bool,
        section_at_page_1: bool,
    },
    /// مقطعان بعناوين وأحجام وخصائص عشوائية لاختبار التطابق التفاضلي العام.
    ArbitraryPair {
        s0_vsize: u32,
        s0_vaddr: u32,
        s0_raw_size: u8,
        s0_chars: u32,
        s1_vsize: u32,
        s1_vaddr: u32,
        s1_raw_size: u8,
        s1_chars: u32,
    },
}

/// هدف اختبار عشوائي واعي بالبنية لمداخل مقاطع `PE/COFF` يولّد صور `PE32+`
/// عبر [`PeSectionMutation`] ويمررها إلى [`fuzz_parse_binary`] للتحقق من
/// تطابق المحلّل والأوراكل التفاضلي دون أي `panic!`.
pub fn fuzz_pe_sections_structured(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(mutation) = PeSectionMutation::arbitrary(&mut u) else {
        return;
    };

    let headers_end = 80 + 4 + binary_vm::PE_COFF_HEADER_LEN + 112;
    let section_table_end = headers_end + 2 * binary_vm::PE_SECTION_HEADER_LEN;
    let sec_end_u32 = section_table_end as u32;
    let rx = binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_EXECUTE;
    let rw = binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_WRITE;

    if let PeSectionMutation::OptionalHeaderEdge {
        size_mode,
        magic_mode,
        zero_sections,
        multi_page_headers,
        section_at_page_1,
    } = mutation
    {
        let opt_size: u16 = match size_mode % 7 {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 95,
            4 => 96,
            5 => 111,
            _ => 112,
        };
        let opt_magic: u16 = match magic_mode % 4 {
            0 => binary_vm::PE32_OPTIONAL_MAGIC,
            1 => binary_vm::PE32_PLUS_OPTIONAL_MAGIC,
            2 => 0x0000,
            _ => 0x0107,
        };
        let num_sections: u16 = if zero_sections { 0 } else { 1 };
        let opt_start = 80 + 4 + binary_vm::PE_COFF_HEADER_LEN;
        let dyn_headers_end = opt_start + usize::from(opt_size);
        let dyn_sec_table_end =
            dyn_headers_end + usize::from(num_sections) * binary_vm::PE_SECTION_HEADER_LEN;
        let soh: u32 = if multi_page_headers {
            0x1500
        } else {
            dyn_sec_table_end as u32
        };
        let raw_data_start = (soh as usize).max(dyn_sec_table_end);
        let mut pe = vec![0u8; raw_data_start + 128];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&80u32.to_le_bytes());
        pe[80..84].copy_from_slice(b"PE\0\0");
        pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[86..88].copy_from_slice(&num_sections.to_le_bytes());
        pe[100..102].copy_from_slice(&opt_size.to_le_bytes());
        if usize::from(opt_size) >= 2 {
            pe[opt_start..opt_start + 2].copy_from_slice(&opt_magic.to_le_bytes());
        }
        if usize::from(opt_size) >= 64 {
            pe[opt_start + 32..opt_start + 36].copy_from_slice(&0x1000u32.to_le_bytes());
            pe[opt_start + 36..opt_start + 40].copy_from_slice(&0x200u32.to_le_bytes());
            pe[opt_start + 56..opt_start + 60].copy_from_slice(&0x4000u32.to_le_bytes());
            pe[opt_start + 60..opt_start + 64].copy_from_slice(&soh.to_le_bytes());
        }
        if num_sections > 0 {
            let base = dyn_headers_end;
            let vaddr: u32 = if section_at_page_1 { 0x1000 } else { 0x2000 };
            pe[base..base + 5].copy_from_slice(b".text");
            pe[base + 8..base + 12].copy_from_slice(&64u32.to_le_bytes());
            pe[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
            pe[base + 16..base + 20].copy_from_slice(&32u32.to_le_bytes());
            pe[base + 20..base + 24].copy_from_slice(&(raw_data_start as u32).to_le_bytes());
            pe[base + 36..base + 40].copy_from_slice(&rx.to_le_bytes());
        }
        fuzz_parse_binary(&pe);
        return;
    }

    type PeSectionSpec = (u32, u32, u32, u32, u32);
    let mut size_of_headers: u32 = sec_end_u32;
    let (s0, s1): (PeSectionSpec, PeSectionSpec) = match mutation {
        PeSectionMutation::ValidDisjointZeroVirtualSize {
            first_page,
            second_page_delta,
            raw_size,
        } => {
            let len = u32::from(raw_size).max(1);
            let p0 = u32::from(first_page).max(1).saturating_mul(0x1000);
            let delta_pages = u32::from(second_page_delta).max(1);
            let p1 = p0.saturating_add(delta_pages.saturating_mul(0x1000));
            (
                (0, p0, len, sec_end_u32, rx),
                (0, p1, len, sec_end_u32 + len, rw),
            )
        }
        PeSectionMutation::ZeroVirtualSizeWxCollision {
            page_index,
            offset_a,
            offset_b,
            raw_size,
        } => {
            let len = u32::from(raw_size).max(1);
            let base_page = u32::from(page_index).max(1) * 0x1000;
            let va0 = base_page | u32::from(offset_a & 0x0FFF);
            let va1 = base_page | u32::from(offset_b & 0x0FFF);
            (
                (0, va0, len, sec_end_u32, rx),
                (0, va1, len, sec_end_u32 + len, rw),
            )
        }
        PeSectionMutation::HeaderPageRvaCollision {
            header_pages,
            section_page_offset,
            zero_virtual_size,
            overflow_size_of_headers,
        } => {
            let (vsize, raw_size) = if zero_virtual_size { (0, 32) } else { (64, 32) };
            if overflow_size_of_headers {
                size_of_headers = 0xFFFF_F001;
                (
                    (vsize, 0x1000, raw_size, sec_end_u32, rx),
                    (64, 0x2000, 32, sec_end_u32 + raw_size, rw),
                )
            } else {
                let pages = u32::from(header_pages % 4) + 1;
                size_of_headers = if pages == 1 {
                    0
                } else {
                    (pages - 1) * 0x1000 + 0x200
                };
                let colliding_vaddr =
                    (pages - 1) * 0x1000 + u32::from(section_page_offset & 0x0FFF);
                let safe_vaddr = pages * 0x1000;
                (
                    (vsize, colliding_vaddr, raw_size, sec_end_u32, rx),
                    (64, safe_vaddr, 32, sec_end_u32 + raw_size, rw),
                )
            }
        }
        PeSectionMutation::HighRvaPageRoundingOverflow {
            offset_in_last_page,
            mapped_size,
            zero_virtual_size,
        } => {
            let vaddr = 0xFFFF_F000u32 | u32::from(offset_in_last_page & 0x0FFF);
            let eff_size = (u32::from(mapped_size) % 256) + 1;
            let (vsize, raw_size) = if zero_virtual_size {
                (0, eff_size)
            } else {
                (eff_size, 32)
            };
            (
                (vsize, vaddr, raw_size, sec_end_u32, rx),
                (64, 0x2000, 32, sec_end_u32 + raw_size, rw),
            )
        }
        PeSectionMutation::OptionalHeaderEdge { .. } => unreachable!(),
        PeSectionMutation::ArbitraryPair {
            s0_vsize,
            s0_vaddr,
            s0_raw_size,
            s0_chars,
            s1_vsize,
            s1_vaddr,
            s1_raw_size,
            s1_chars,
        } => {
            let r0 = u32::from(s0_raw_size);
            let r1 = u32::from(s1_raw_size);
            (
                (s0_vsize, s0_vaddr, r0, sec_end_u32, s0_chars),
                (s1_vsize, s1_vaddr, r1, sec_end_u32 + r0, s1_chars),
            )
        }
    };

    let min_buf_len = if size_of_headers <= 0x1_0000 {
        (size_of_headers as usize).max(section_table_end) + 600
    } else {
        section_table_end + 600
    };
    let mut pe = vec![0u8; min_buf_len];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60..64].copy_from_slice(&80u32.to_le_bytes());
    pe[80..84].copy_from_slice(b"PE\0\0");
    pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[86..88].copy_from_slice(&2u16.to_le_bytes());
    pe[100..102].copy_from_slice(&112u16.to_le_bytes());
    pe[104..106].copy_from_slice(&binary_vm::PE32_PLUS_OPTIONAL_MAGIC.to_le_bytes());
    pe[104 + 32..104 + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[104 + 36..104 + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe[104 + 56..104 + 60].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    // SizeOfHeaders يقع عند الإزاحة +60 داخل OptionalHeader (104 + 60 = 164)
    pe[164..168].copy_from_slice(&size_of_headers.to_le_bytes());
    for (idx, (vsize, vaddr, raw_size, raw_ptr, chars)) in [s0, s1].into_iter().enumerate() {
        let base = headers_end + idx * binary_vm::PE_SECTION_HEADER_LEN;
        pe[base..base + 5].copy_from_slice(if idx == 0 { b".text" } else { b".data" });
        pe[base + 8..base + 12].copy_from_slice(&vsize.to_le_bytes());
        pe[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
        pe[base + 16..base + 20].copy_from_slice(&raw_size.to_le_bytes());
        pe[base + 20..base + 24].copy_from_slice(&raw_ptr.to_le_bytes());
        pe[base + 36..base + 40].copy_from_slice(&chars.to_le_bytes());
    }

    fuzz_parse_binary(&pe);
}

/// تعليمة بايت كود مهيكَلة لتوليد برامج آلة البايت كود عبر `#[derive(Arbitrary)]`
/// وتجاوز الرفض المبكّر للبايتات العشوائية عند التحقق السكوني.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmInsn {
    Halt,
    PushU8(u8),
    PushI64(i64),
    Add,
    Sub,
    Mul,
    Div,
    Jmp(u8),
    Jz(u8),
    Jnz(u8),
    Store(u8),
    Load(u8),
    HostEmit,
}

impl VmInsn {
    const fn encoded_len(self) -> usize {
        match self {
            Self::Halt | Self::Add | Self::Sub | Self::Mul | Self::Div | Self::HostEmit => 1,
            Self::PushU8(_)
            | Self::Jmp(_)
            | Self::Jz(_)
            | Self::Jnz(_)
            | Self::Store(_)
            | Self::Load(_) => 2,
            Self::PushI64(_) => 9,
        }
    }
}

/// يرمّز تسلسل تعليمات [`VmInsn`] إلى بايت كود خام مع خيار تحويل أهداف القفز إلى إزاحات تعليمات
/// صالحة وخيار حصر معاملات الذاكرة ضمن `MAX_MEM` للوصول إلى مسارات التنفيذ العميقة.
pub fn encode_vm_program(insns: &[VmInsn], resolve_jumps: bool, clamp_slots: bool) -> Vec<u8> {
    let mut offsets = Vec::with_capacity(insns.len());
    let mut cur = 0usize;
    for &insn in insns {
        offsets.push(cur);
        cur += insn.encoded_len();
    }
    let valid_jump_offsets: Vec<u8> = offsets
        .iter()
        .copied()
        .filter_map(|off| u8::try_from(off).ok())
        .collect();

    let resolve_target = |raw: u8| -> u8 {
        if resolve_jumps && !valid_jump_offsets.is_empty() {
            valid_jump_offsets[usize::from(raw) % valid_jump_offsets.len()]
        } else {
            raw
        }
    };
    let resolve_slot = |raw: u8| -> u8 {
        if clamp_slots {
            raw % (binary_vm::MAX_MEM as u8)
        } else {
            raw
        }
    };

    let mut code = Vec::with_capacity(cur);
    for &insn in insns {
        match insn {
            VmInsn::Halt => code.push(binary_vm::OP_HALT),
            VmInsn::PushU8(v) => code.extend_from_slice(&[binary_vm::OP_PUSH_U8, v]),
            VmInsn::PushI64(v) => {
                code.push(binary_vm::OP_PUSH_I64);
                code.extend_from_slice(&v.to_le_bytes());
            }
            VmInsn::Add => code.push(binary_vm::OP_ADD),
            VmInsn::Sub => code.push(binary_vm::OP_SUB),
            VmInsn::Mul => code.push(binary_vm::OP_MUL),
            VmInsn::Div => code.push(binary_vm::OP_DIV),
            VmInsn::Jmp(t) => code.extend_from_slice(&[binary_vm::OP_JMP, resolve_target(t)]),
            VmInsn::Jz(t) => code.extend_from_slice(&[binary_vm::OP_JZ, resolve_target(t)]),
            VmInsn::Jnz(t) => code.extend_from_slice(&[binary_vm::OP_JNZ, resolve_target(t)]),
            VmInsn::Store(s) => code.extend_from_slice(&[binary_vm::OP_STORE, resolve_slot(s)]),
            VmInsn::Load(s) => code.extend_from_slice(&[binary_vm::OP_LOAD, resolve_slot(s)]),
            VmInsn::HostEmit => code.push(binary_vm::OP_HOST_EMIT),
        }
    }
    code
}

/// هدف اختبار عشوائي واعي بالبنية لآلة البايت كود يولّد تسلسلات [`VmInsn`]
/// ويختبرها عبر [`binary_vm::VerifiedProgram::verify`] ثم `execute` دون `panic!`،
/// مع وضعَي حدود صريحين لطول [`binary_vm::MAX_CODE_LEN`] (`4096`) و`MAX_CODE_LEN + 1` (`4097`).
pub fn fuzz_vm_structured(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(mode) = u.arbitrary::<u8>() else {
        return;
    };
    let Ok(resolve_jumps) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(clamp_slots) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(count) = u.int_in_range(0..=48usize) else {
        return;
    };
    let mut insns = Vec::with_capacity(count);
    for _ in 0..count {
        let Ok(insn) = VmInsn::arbitrary(&mut u) else {
            break;
        };
        insns.push(insn);
    }

    let boundary_mode = mode % 8;
    if boundary_mode == 6 || boundary_mode == 7 {
        let target_len = if boundary_mode == 6 {
            binary_vm::MAX_CODE_LEN
        } else {
            binary_vm::MAX_CODE_LEN + 1
        };
        let mut code = encode_vm_program(&insns, true, true);
        if code.len() > target_len {
            code.clear();
        }
        code.resize(target_len, binary_vm::OP_HALT);
        if target_len == binary_vm::MAX_CODE_LEN {
            assert!(
                binary_vm::VerifiedProgram::verify(&code).is_ok(),
                "valid structured VM program of exact MAX_CODE_LEN (4096) bytes must verify"
            );
        } else {
            assert_eq!(
                binary_vm::VerifiedProgram::verify(&code),
                Err(binary_vm::VmError::CodeTooLarge),
                "VM program of MAX_CODE_LEN + 1 (4097) bytes must be rejected with CodeTooLarge"
            );
        }
        fuzz_run_vm(&code);
        return;
    }

    let code = encode_vm_program(&insns, resolve_jumps, clamp_slots);
    let has_oob_slot = !clamp_slots
        && insns.iter().any(|insn| match *insn {
            VmInsn::Store(s) | VmInsn::Load(s) => usize::from(s) >= binary_vm::MAX_MEM,
            _ => false,
        });

    if resolve_jumps && !has_oob_slot && code.len() <= binary_vm::MAX_CODE_LEN {
        assert!(
            binary_vm::VerifiedProgram::verify(&code).is_ok(),
            "resolved structured VM program with in-bounds slots must verify"
        );
    } else if has_oob_slot && code.len() <= binary_vm::MAX_CODE_LEN {
        assert!(matches!(
            binary_vm::VerifiedProgram::verify(&code),
            Err(binary_vm::VmError::MemoryOutOfBounds | binary_vm::VmError::InvalidJumpTarget)
        ));
    }

    fuzz_run_vm(&code);
}

/// دالة هدف Fuzzing على بايتات خام `&[u8]` لآلة البايت كود بميزانية وقود محدودة
/// تحت كل من غياب الصلاحيات (`0`) ومنح `CAP_EMIT` بعد تحقق سكوني واحد عبر [`binary_vm::VerifiedProgram`].
pub fn fuzz_run_vm(data: &[u8]) {
    const FUZZ_VM_FUEL: u32 = 256;
    let Ok(program) = binary_vm::VerifiedProgram::verify(data) else {
        return;
    };
    let unprivileged = program.execute(FUZZ_VM_FUEL, 0);
    let privileged = program.execute(FUZZ_VM_FUEL, binary_vm::CAP_EMIT);

    // خاصية ثابتة: التشغيل الممنوح الصلاحية لا يمكن أن يتجاوز سقف مخرجات المضيف MAX_EMIT.
    if let Ok((_, ref emitted)) = privileged {
        assert!(emitted.len() <= binary_vm::MAX_EMIT);
    }

    // خاصية ثابتة: التشغيل بلا صلاحيات لا يمكن أن يصدر أي قيم مضيف،
    // وإذا نجح بلا صلاحيات وجب أن يتطابق تمامًا مع التشغيل الممنوح الصلاحية،
    // وإذا فشل بخطأ غير CapabilityDenied وجب أن يعيد التشغيل الممنوح الصلاحية الخطأ نفسه.
    match unprivileged {
        Ok((val, emitted)) => {
            assert!(emitted.is_empty());
            assert_eq!(privileged, Ok((val, binary_vm::VmOutput::new())));
        }
        Err(err) if err != binary_vm::VmError::CapabilityDenied => {
            assert_eq!(privileged, Err(err));
        }
        Err(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn fuzz_differential_binary_covers_pe_rva_overflow_header_overlap_and_4k_page_wx_collision() {
        let headers_end = 80 + 4 + binary_vm::PE_COFF_HEADER_LEN + 112;
        let section_table_end = headers_end + 2 * binary_vm::PE_SECTION_HEADER_LEN;
        let build_two_section_pe =
            |s0: (u32, u32, u32, u32, u32), s1: (u32, u32, u32, u32, u32)| {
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
                for (idx, (vsize, vaddr, raw_size, raw_ptr, chars)) in
                    [s0, s1].into_iter().enumerate()
                {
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

    #[test]
    fn fuzz_vm_structured_exercises_max_code_len_4096_and_4097_boundaries() {
        // mode % 8 == 6 يولّد برنامجًا صالحًا بطول MAX_CODE_LEN (4096 بايت)
        let exact_4096_seed = [6u8, 1, 1, 4, 1, 7, 1, 3, 2, 0];
        fuzz_vm_structured(&exact_4096_seed);

        // mode % 8 == 7 يولّد برنامجًا بطول MAX_CODE_LEN + 1 (4097 بايت) يُرفض بـ CodeTooLarge
        let over_4097_seed = [7u8, 1, 1, 4, 1, 7, 1, 3, 2, 0];
        fuzz_vm_structured(&over_4097_seed);

        // وضع عادي (mode % 8 == 0)
        let normal_seed = [0u8, 1, 1, 4, 1, 7, 1, 3, 2, 0];
        fuzz_vm_structured(&normal_seed);
    }
}
