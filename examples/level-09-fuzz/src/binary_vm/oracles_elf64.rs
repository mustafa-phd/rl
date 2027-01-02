//! أوراكل تفاضلية مستقلة لمحلّل `ELF64` (الترويسة، أعداد الجداول الموسَّعة `PN_XNUM`/`SHN_XINDEX`،
//! وجداول `Program Headers` و`Section Table`).

use level_09_crypto_pqc::binary_vm;

/// محلّل مرجعي مستقل قائم على معيار ELF64 gABI لأعداد وفهارس جداول `ELF64`
/// (بما في ذلك قيد `SHN_LORESERVE = 0xFF00` والترقيم الموسَّع عبر `shdr[0]`).
pub(super) fn elf64_table_counts_oracle(
    raw: &[u8],
    hdr: &binary_vm::Elf64Header,
) -> Option<(u64, u64, u32)> {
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
        Some(match hdr.endianness {
            binary_vm::Endianness::Little => u32::from_le_bytes(b),
            binary_vm::Endianness::Big => u32::from_be_bytes(b),
        })
    };
    let read_u64 = |slice: &[u8], off: usize| -> Option<u64> {
        let b: [u8; 8] = slice.get(off..off + 8)?.try_into().ok()?;
        Some(match hdr.endianness {
            binary_vm::Endianness::Little => u64::from_le_bytes(b),
            binary_vm::Endianness::Big => u64::from_be_bytes(b),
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
pub(super) fn elf64_header_oracle(raw: &[u8]) -> Option<binary_vm::Elf64Header> {
    if raw.len() < binary_vm::ELF64_HEADER_LEN {
        return None;
    }
    if raw.get(0..4) != Some(b"\x7fELF".as_slice())
        || raw.get(4) != Some(&2)
        || raw.get(6) != Some(&1)
    {
        return None;
    }
    let is_le = match raw.get(5) {
        Some(&1) => true,
        Some(&2) => false,
        _ => return None,
    };
    let u16_at = |off: usize| -> Option<u16> {
        let bytes: [u8; 2] = raw.get(off..off + 2)?.try_into().ok()?;
        Some(if is_le {
            u16::from_le_bytes(bytes)
        } else {
            u16::from_be_bytes(bytes)
        })
    };
    let u32_at = |off: usize| -> Option<u32> {
        let bytes: [u8; 4] = raw.get(off..off + 4)?.try_into().ok()?;
        Some(if is_le {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    };
    let u64_at = |off: usize| -> Option<u64> {
        let bytes: [u8; 8] = raw.get(off..off + 8)?.try_into().ok()?;
        Some(if is_le {
            u64::from_le_bytes(bytes)
        } else {
            u64::from_be_bytes(bytes)
        })
    };

    if u32_at(20)? != 1 || u16_at(52)? != binary_vm::ELF64_HEADER_LEN as u16 {
        return None;
    }

    let hdr = binary_vm::Elf64Header {
        endianness: if is_le {
            binary_vm::Endianness::Little
        } else {
            binary_vm::Endianness::Big
        },
        e_type: u16_at(16)?,
        machine: u16_at(18)?,
        entry_point: u64_at(24)?,
        e_phoff: u64_at(32)?,
        e_phentsize: u16_at(54)?,
        e_phnum: u16_at(56)?,
        e_shoff: u64_at(40)?,
        e_shentsize: u16_at(58)?,
        e_shnum: u16_at(60)?,
        e_shstrndx: u16_at(62)?,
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

/// محلّل مرجعي مبسّط لجدول ترويسات البرنامج `ELF64` (`Elf64_Phdr`) للاختبار التفاضلي
/// (`Differential Oracle`) يتحقق من `p_filesz <= p_memsz`، ومحاذاة `PT_LOAD`، وعزل صفحات 4 KiB
/// (مع تجاهل `p_memsz == 0`)، وسياسة `W^X`، وحدود الملف.
pub(super) fn elf64_program_headers_oracle<'a>(
    raw: &[u8],
    hdr: &binary_vm::Elf64Header,
    out: &'a mut Vec<binary_vm::Elf64ProgramHeader>,
    load_pages: &mut Vec<(u64, u64)>,
) -> Option<&'a [binary_vm::Elf64ProgramHeader]> {
    out.clear();
    load_pages.clear();
    let (phnum, _, _) = elf64_table_counts_oracle(raw, hdr)?;
    if phnum == 0 {
        return Some(out.as_slice());
    }
    if hdr.e_phoff < binary_vm::ELF64_HEADER_LEN as u64 || hdr.e_phentsize != 56 {
        return None;
    }
    let table_bytes = phnum.checked_mul(u64::from(hdr.e_phentsize))?;
    let table_start = usize::try_from(hdr.e_phoff).ok()?;
    let table_len = usize::try_from(table_bytes).ok()?;
    let table_end = table_start.checked_add(table_len)?;
    let table = raw.get(table_start..table_end)?;

    let endianness = hdr.endianness;
    let read_u32 = |entry: &[u8], off: usize| -> Option<u32> {
        let bytes: [u8; 4] = entry.get(off..off + 4)?.try_into().ok()?;
        Some(match endianness {
            binary_vm::Endianness::Little => u32::from_le_bytes(bytes),
            binary_vm::Endianness::Big => u32::from_be_bytes(bytes),
        })
    };
    let read_u64 = |entry: &[u8], off: usize| -> Option<u64> {
        let bytes: [u8; 8] = entry.get(off..off + 8)?.try_into().ok()?;
        Some(match endianness {
            binary_vm::Endianness::Little => u64::from_le_bytes(bytes),
            binary_vm::Endianness::Big => u64::from_be_bytes(bytes),
        })
    };

    let entry_size = usize::from(hdr.e_phentsize);
    out.reserve(table.len() / entry_size);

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
        if let [first, second] = pair
            && second.0 < first.1
        {
            return None;
        }
    }

    Some(out.as_slice())
}

/// محلّل مرجعي مبسّط لجدول ترويسات المقاطع `ELF64` (`Section Header Table`) للاختبار التفاضلي (`Differential Oracle`).
pub(super) fn elf64_section_table_oracle<'a>(
    raw: &'a [u8],
    hdr: &binary_vm::Elf64Header,
) -> Option<&'a [u8]> {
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
