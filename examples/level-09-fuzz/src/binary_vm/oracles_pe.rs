//! أوراكل تفاضلية مستقلة لمحلّل `PE/COFF` (ترويسة COFF، الترويسة الاختيارية `PE32`/`PE32+`،
//! وجدول ومداخل المقاطع `Section Headers`).

use level_09_crypto_pqc::binary_vm;

/// محلّل مرجعي مبسّط لترويسة `PE/COFF` للاختبار التفاضلي (`Differential Oracle`).
pub(super) fn pe_coff_oracle(raw: &[u8]) -> Option<binary_vm::PeCoffHeader> {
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

/// محلّل مرجعي مستقل قائم على معيار Microsoft PE/COFF للترويسة الاختيارية (`OptionalHeader`):
/// يتحقق مباشرة من ثوابت `Magic` و`SectionAlignment` و`FileAlignment` و`SizeOfImage`
/// و`SizeOfHeaders` وحدود `NumberOfRvaAndSizes * 8`.
pub(super) fn pe_optional_header_oracle(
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

    // ثوابت معيار Microsoft PE/COFF:
    // - SectionAlignment و FileAlignment قوتان غير صفريتين للعدد 2.
    // - عند SectionAlignment < 0x1000 يجب أن يساوي FileAlignment == SectionAlignment.
    // - عند SectionAlignment >= 0x1000 يجب أن يقع FileAlignment ضمن 512..=65536 مع FileAlignment <= SectionAlignment.
    let file_align_valid = if section_alignment < PAGE_4K {
        file_alignment == section_alignment
    } else {
        (512..=65_536).contains(&file_alignment) && file_alignment <= section_alignment
    };
    if !section_alignment.is_power_of_two()
        || !file_alignment.is_power_of_two()
        || !file_align_valid
    {
        return None;
    }
    // SizeOfImage غير صفري ومضاعف لـ SectionAlignment
    if size_of_image == 0 || !size_of_image.is_multiple_of(section_alignment) {
        return None;
    }
    // تقريب SizeOfHeaders لأقرب صفحة 4 KiB لا يفيض u32، ويقع ضمن [opt_end..=raw.len()] وضمن SizeOfImage
    let header_pages_end = size_of_headers.checked_next_multiple_of(PAGE_4K)?;
    let soh_usize = usize::try_from(size_of_headers).ok()?;
    if soh_usize < opt_end
        || soh_usize > raw.len()
        || size_of_headers > size_of_image
        || header_pages_end > size_of_image
    {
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
pub(super) fn pe_optional_header_format_oracle(
    raw: &[u8],
    coff: &binary_vm::PeCoffHeader,
) -> Option<binary_vm::PeFormat> {
    pe_optional_header_oracle(raw, coff)?.map(|opt| opt.format)
}

/// محلّل مرجعي مبسّط لجدول مقاطع `PE/COFF` (`Section Table`) للاختبار التفاضلي (`Differential Oracle`).
pub(super) fn pe_section_table_oracle<'a>(
    raw: &'a [u8],
    coff: &binary_vm::PeCoffHeader,
) -> Option<&'a [u8]> {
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
pub(super) fn pe_section_headers_oracle<'a>(
    raw: &[u8],
    coff: &binary_vm::PeCoffHeader,
    out: &'a mut Vec<binary_vm::PeSectionHeader>,
    section_pages: &mut Vec<(u32, u32)>,
) -> Option<&'a [binary_vm::PeSectionHeader]> {
    const PE_SCN_WX: u32 = 0x8000_0000 | 0x2000_0000;
    const PAGE_SIZE_U32: u32 = 0x1000;
    out.clear();
    section_pages.clear();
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
        if soh_usize < section_table_end
            || soh_usize > raw.len()
            || opt.size_of_headers > opt.size_of_image
        {
            return None;
        }
        opt.size_of_headers
    } else {
        0
    };
    let section_table_end_u32 = u32::try_from(section_table_end).ok()?;
    let header_bytes = section_table_end_u32.max(size_of_headers);
    let header_pages_end = header_bytes.checked_next_multiple_of(PAGE_SIZE_U32)?;
    if let Some(opt) = opt_header
        && header_pages_end > opt.size_of_image
    {
        return None;
    }

    if coff.number_of_sections == 0 {
        return Some(out.as_slice());
    }

    let (entries, _) = table.as_chunks::<40>();
    out.reserve(usize::from(coff.number_of_sections));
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
        let page_start = virtual_address & !(PAGE_SIZE_U32 - 1);
        let page_end = if mapped_size > 0 {
            Some(vaddr_end.checked_next_multiple_of(PAGE_SIZE_U32)?)
        } else {
            None
        };
        if page_start < header_pages_end {
            return None;
        }
        if let Some(opt) = opt_header
            && (!virtual_address.is_multiple_of(opt.section_alignment)
                || vaddr_end > opt.size_of_image)
        {
            return None;
        }
        if let Some(page_end) = page_end {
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

    Some(out.as_slice())
}
