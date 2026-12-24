//! أهداف الاختبار العشوائي والتفاضلي لمحلّلات الصيغ الثنائية (`ELF64`/`PE`) وآلة البايت كود (`binary_vm`).

use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::binary_vm;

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

    let valid_shstrndx = hdr.e_shstrndx == 0
        || (hdr.e_shnum == 0 && hdr.e_shstrndx == 0xFFFF)
        || hdr.e_shstrndx < hdr.e_shnum;
    if !valid_shstrndx {
        return None;
    }

    if hdr.e_phnum > 0 {
        if hdr.e_phoff < binary_vm::ELF64_HEADER_LEN as u64 || hdr.e_phentsize != 56 {
            return None;
        }
        let ph_bytes = u64::from(hdr.e_phnum).checked_mul(u64::from(hdr.e_phentsize))?;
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
    if hdr.e_phnum == 0 {
        return Some(Vec::new());
    }
    if hdr.e_phoff < binary_vm::ELF64_HEADER_LEN as u64 || hdr.e_phentsize != 56 {
        return None;
    }
    let table_bytes = u64::from(hdr.e_phnum).checked_mul(u64::from(hdr.e_phentsize))?;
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
    let mut out = Vec::with_capacity(usize::from(hdr.e_phnum));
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
    if hdr.e_shnum == 0 {
        return Some(&[]);
    }
    if hdr.e_shoff < binary_vm::ELF64_HEADER_LEN as u64
        || hdr.e_shentsize < binary_vm::ELF64_SHDR_MIN_SIZE
    {
        return None;
    }
    let table_bytes = u64::from(hdr.e_shnum).checked_mul(u64::from(hdr.e_shentsize))?;
    let start = usize::try_from(hdr.e_shoff).ok()?;
    let len = usize::try_from(table_bytes).ok()?;
    let end = start.checked_add(len)?;
    raw.get(start..end)
}

/// محلّل مرجعي مبسّط لصيغة الترويسة الاختيارية `PE` (`PE32` / `PE32+`) للاختبار التفاضلي (`Differential Oracle`).
fn pe_optional_header_format_oracle(
    raw: &[u8],
    coff: &binary_vm::PeCoffHeader,
) -> Option<binary_vm::PeFormat> {
    if coff.pe_offset < binary_vm::PE_DOS_HEADER_MIN_LEN {
        return None;
    }
    let opt_start = coff
        .pe_offset
        .checked_add(4)?
        .checked_add(binary_vm::PE_COFF_HEADER_LEN)?;
    let opt_len = usize::from(coff.size_of_optional_header);
    if opt_len < 2 {
        return None;
    }
    let opt_end = opt_start.checked_add(opt_len)?;
    let opt = raw.get(opt_start..opt_end)?;
    let magic = u16::from_le_bytes([opt[0], opt[1]]);
    match magic {
        binary_vm::PE32_OPTIONAL_MAGIC if opt_len >= binary_vm::PE32_OPTIONAL_HEADER_MIN_LEN => {
            Some(binary_vm::PeFormat::Pe32)
        }
        binary_vm::PE32_PLUS_OPTIONAL_MAGIC
            if opt_len >= binary_vm::PE32_PLUS_OPTIONAL_HEADER_MIN_LEN =>
        {
            Some(binary_vm::PeFormat::Pe32Plus)
        }
        _ => None,
    }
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

/// محلّل مرجعي مستقل لمداخل `IMAGE_SECTION_HEADER` (40 بايت) في `PE/COFF` للاختبار التفاضلي:
/// يتحقق من عدم فيضان النطاق الافتراضي الفعلي (`mapped_size = if virtual_size == 0 { size_of_raw_data } else { virtual_size }`)
/// ولا تقريبه لأعلى مضاعف لصفحة 4 KiB ضمن `u32`، وعدم تداخل البيانات الخام مع ترويسات `PE`
/// أو جدول المقاطع، وحدود البيانات الخام في الملف، وعزل صفحات 4 KiB الافتراضية، ويرفض `W^X` (`0xA000_0000`).
fn pe_section_headers_oracle(
    raw: &[u8],
    coff: &binary_vm::PeCoffHeader,
) -> Option<Vec<binary_vm::PeSectionHeader>> {
    const PE_SCN_WX: u32 = 0x8000_0000 | 0x2000_0000;
    const PAGE_SIZE_U32: u32 = 0x1000;
    let table = pe_section_table_oracle(raw, coff)?;
    if coff.number_of_sections == 0 {
        return Some(Vec::new());
    }
    let section_table_end = coff
        .pe_offset
        .checked_add(4)?
        .checked_add(binary_vm::PE_COFF_HEADER_LEN)?
        .checked_add(usize::from(coff.size_of_optional_header))?
        .checked_add(table.len())?;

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
            section_pages.push((page_start, page_end));
        }

        if (characteristics & PE_SCN_WX) == PE_SCN_WX {
            return None;
        }
        if size_of_raw_data > 0 {
            if u64::from(pointer_to_raw_data) < section_table_end as u64 {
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

/// هدف اختبار تفاضلي (`Differential Fuzzing`) يقارن محلّلات `ELF64` و `PE/COFF`
/// (بما في ذلك جداول `Program Headers` و `Section Table` ومداخل مقاطع `PE` وصيغة `OptionalHeader`)
/// بالمحلّلات المرجعية المستقلة لاكتشاف أي خطأ منطقي صامت بلا `panic!`.
pub fn fuzz_differential_binary(data: &[u8]) {
    let elf_hdr = binary_vm::parse_elf64_header(data).ok();
    assert_eq!(
        elf_hdr,
        elf64_header_oracle(data),
        "ELF64 differential mismatch"
    );
    if let Some(hdr) = elf_hdr {
        assert_eq!(
            binary_vm::parse_elf64_program_headers(data, &hdr).ok(),
            elf64_program_headers_oracle(data, &hdr),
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
            coff.optional_header_format(data).ok(),
            pe_optional_header_format_oracle(data, &coff),
            "PE/COFF optional header format differential mismatch"
        );
        assert_eq!(
            coff.section_table(data).ok(),
            pe_section_table_oracle(data, &coff),
            "PE/COFF section table differential mismatch"
        );
        assert_eq!(
            binary_vm::parse_pe_section_headers(data, &coff).ok(),
            pe_section_headers_oracle(data, &coff),
            "PE/COFF section headers differential mismatch"
        );
    }
}

/// دالة هدف Fuzzing على بايتات خام `&[u8]` لمحلّلات الصيغ الثنائية (`ELF64` و `PE/COFF`).
pub fn fuzz_parse_binary(data: &[u8]) {
    if let Ok(hdr) = binary_vm::parse_elf64_header(data) {
        assert!(data.len() >= binary_vm::ELF64_HEADER_LEN);
        assert_eq!(data.get(0..4), Some(b"\x7fELF".as_slice()));
        assert_eq!(data.get(6), Some(&1));
        if hdr.e_phnum > 0 {
            assert!(hdr.e_phoff >= binary_vm::ELF64_HEADER_LEN as u64);
            assert_eq!(hdr.e_phentsize, 56);
        }
        assert!(
            hdr.e_shstrndx == 0
                || (hdr.e_shnum == 0 && hdr.e_shstrndx == binary_vm::SHN_XINDEX)
                || hdr.e_shstrndx < hdr.e_shnum
        );
        assert!(hdr.program_table(data).is_ok());
        if let Ok(phdrs) = binary_vm::parse_elf64_program_headers(data, &hdr) {
            assert_eq!(phdrs.len(), usize::from(hdr.e_phnum));
            assert!(phdrs.iter().all(|phdr| !phdr.is_rwx()));
            let mut load_pages: Vec<(u64, u64)> = phdrs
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
            assert_eq!(
                sec_table.len(),
                usize::from(hdr.e_shnum) * usize::from(hdr.e_shentsize)
            );
            if hdr.e_shnum > 0 {
                assert!(hdr.e_shoff >= binary_vm::ELF64_HEADER_LEN as u64);
                assert!(hdr.e_shentsize >= binary_vm::ELF64_SHDR_MIN_SIZE);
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
        if let Ok(sections) = binary_vm::parse_pe_section_headers(data, &coff) {
            assert_eq!(sections.len(), usize::from(coff.number_of_sections));
            assert!(sections.iter().all(|s| !s.is_rwx()));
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
            let mut pe_pages: Vec<(u32, u32)> = Vec::new();
            for s in &sections {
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
                    assert!(u64::from(s.pointer_to_raw_data) >= section_table_end as u64);
                }
                if mapped_size > 0 {
                    let page_start = s.virtual_address & !(PE_PAGE_SIZE_U32 - 1);
                    let page_end = vaddr_end
                        .checked_next_multiple_of(PE_PAGE_SIZE_U32)
                        .expect("validated PE section 32-bit page_end");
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
    fuzz_differential_binary(data);
}

/// طفرات مهيكَلة لجدول مقاطع `PE/COFF` تستهدف حالات الحافة الحساسة في فحص
/// النطاق الافتراضي الفعلي (`virtual_size == 0`) وتقريب صفحات 4 KiB ضمن `u32`.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeSectionMutation {
    /// مقطعان منفصلان صفحيًا مع `virtual_size == 0` و `size_of_raw_data > 0`.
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
    /// فيضان تقريب 4 KiB في `u32` قرب أعلى فضاء 32 بت (`0xFFFF_F000..=0xFFFF_FFFF`).
    HighRvaPageRoundingOverflow {
        offset_in_last_page: u16,
        mapped_size: u16,
        zero_virtual_size: bool,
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

    type PeSectionSpec = (u32, u32, u32, u32, u32);
    let (s0, s1): (PeSectionSpec, PeSectionSpec) = match mutation {
        PeSectionMutation::ValidDisjointZeroVirtualSize {
            first_page,
            second_page_delta,
            raw_size,
        } => {
            let len = u32::from(raw_size).max(1);
            let p0 = u32::from(first_page).saturating_mul(0x1000);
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
            let base_page = u32::from(page_index) * 0x1000;
            let va0 = base_page | u32::from(offset_a & 0x0FFF);
            let va1 = base_page | u32::from(offset_b & 0x0FFF);
            (
                (0, va0, len, sec_end_u32, rx),
                (0, va1, len, sec_end_u32 + len, rw),
            )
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

    let mut pe = vec![0u8; section_table_end + 600];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60..64].copy_from_slice(&80u32.to_le_bytes());
    pe[80..84].copy_from_slice(b"PE\0\0");
    pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[86..88].copy_from_slice(&2u16.to_le_bytes());
    pe[100..102].copy_from_slice(&112u16.to_le_bytes());
    pe[104..106].copy_from_slice(&binary_vm::PE32_PLUS_OPTIONAL_MAGIC.to_le_bytes());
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
/// ويختبرها عبر [`binary_vm::VerifiedProgram::verify`] ثم `execute` دون `panic!`.
pub fn fuzz_vm_structured(data: &[u8]) {
    let mut u = Unstructured::new(data);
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
        let mut exec_stack = elf.clone();
        write_phdr(
            &mut exec_stack,
            2,
            binary_vm::PT_GNU_STACK,
            binary_vm::PF_X,
            0,
            0,
            0,
            0,
            0,
        );
        fuzz_parse_binary(&exec_stack);

        // عينة شرائح PT_LOAD متداخلة بالبايت تُرفض بلا panic
        let mut overlapping = elf.clone();
        write_phdr(
            &mut overlapping,
            1,
            binary_vm::PT_LOAD,
            binary_vm::PF_R | binary_vm::PF_W,
            0x200,
            0x40_0220,
            64,
            64,
            0x1000,
        );
        fuzz_parse_binary(&overlapping);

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

        let mut elf_overlap_shoff = elf_with_sections.clone();
        elf_overlap_shoff[40..48].copy_from_slice(&32u64.to_le_bytes());
        fuzz_parse_binary(&elf_overlap_shoff);

        let mut elf_small_shentsize = elf_with_sections.clone();
        elf_small_shentsize[58..60].copy_from_slice(&32u16.to_le_bytes());
        fuzz_parse_binary(&elf_small_shentsize);

        fuzz_parse_binary(&elf_with_sections[..255]);

        // 7) PE optional_header_format: PE32 (0x010B)، PE32+ (0x020B)، مبتور، و magic خاطئ
        let mut pe32 = make_pe(0, 96, 200);
        pe32[104..106].copy_from_slice(&binary_vm::PE32_OPTIONAL_MAGIC.to_le_bytes());
        assert_eq!(
            binary_vm::parse_pe_coff_header(&pe32)
                .unwrap()
                .optional_header_format(&pe32),
            Ok(binary_vm::PeFormat::Pe32)
        );
        fuzz_parse_binary(&pe32);

        let mut pe32_plus = make_pe(0, 112, 216);
        pe32_plus[104..106].copy_from_slice(&binary_vm::PE32_PLUS_OPTIONAL_MAGIC.to_le_bytes());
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
        // e_shnum = 0, e_shstrndx = 0 (SHN_UNDEF) و e_shstrndx = 0xFFFF (SHN_XINDEX) مقبولان
        assert!(binary_vm::parse_elf64_header(&zero_shnum_elf).is_ok());
        fuzz_differential_binary(&zero_shnum_elf);
        fuzz_parse_binary(&zero_shnum_elf);

        let mut xindex_elf = zero_shnum_elf.clone();
        xindex_elf[62..64].copy_from_slice(&binary_vm::SHN_XINDEX.to_le_bytes());
        assert_eq!(
            binary_vm::parse_elf64_header(&xindex_elf)
                .unwrap()
                .e_shstrndx,
            binary_vm::SHN_XINDEX
        );
        fuzz_differential_binary(&xindex_elf);
        fuzz_parse_binary(&xindex_elf);

        for invalid_shstrndx in [1u16, 0xFFFEu16] {
            let mut bad_elf = zero_shnum_elf.clone();
            bad_elf[62..64].copy_from_slice(&invalid_shstrndx.to_le_bytes());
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

        // 3) تداخل صفحي 4 KiB يكسر W^X (.text R+X عند 0x1100 و .data R+W عند 0x1200)
        let page_overlap = build_two_section_pe(
            (64, 0x1100, 32, sec_end_u32, rx),
            (64, 0x1200, 32, sec_end_u32 + 32, rw),
        );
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

        // 7) تمرين الطفرات المهيكَلة لمقاطع PE عبر جميع المتغيرات الأربع
        for variant in 0u8..4u8 {
            let mut seed = vec![variant];
            seed.extend_from_slice(&[0x00, 0x08, 0x00, 0x01, 0x20, 0x01, 0x10, 0x00, 0xFF, 0xFF]);
            seed.extend_from_slice(&[0x00; 24]);
            fuzz_pe_sections_structured(&seed);
        }
    }
}
