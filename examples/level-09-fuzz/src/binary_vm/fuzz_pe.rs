//! هدف الاختبار العشوائي المهيكَل لمداخل مقاطع `PE/COFF` ([`PeSectionMutation`]
//! و[`fuzz_pe_sections_structured`]).

use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::binary_vm;

use super::fuzz_elf64::fuzz_parse_binary;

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
    /// تصادم صفحي `W^X` على نفس صفحة 4 KiB لمقطعين بحجم `virtual_size == 0` وبيانات خام موجبة،
    /// مع توليد عناوين RVA محاذية لـ `SectionAlignment` (بما فيها محاذاة دون صفحة 4 KiB).
    ZeroVirtualSizeWxCollision {
        page_index: u16,
        offset_a: u16,
        offset_b: u16,
        raw_size: u8,
        subpage_align_mode: u8,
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
    /// حالات حافة `OptionalHeader`: غياب الترويسة (`0`)، سحر تالف، أطوال مبتورة (`1/2/95/111`)،
    /// وحدود `SectionAlignment`/`FileAlignment`/`SizeOfImage`/`SizeOfHeaders` ومقاطع صفرية الامتداد.
    OptionalHeaderEdge {
        size_mode: u8,
        magic_mode: u8,
        zero_sections: bool,
        sec_align_mode: u8,
        file_align_mode: u8,
        image_size_mode: u8,
        soh_mode: u8,
        section_rva_mode: u8,
        zero_extent_section: bool,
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

fn build_pe_from_mutation(mutation: PeSectionMutation) -> Vec<u8> {
    let headers_end = 80 + 4 + binary_vm::PE_COFF_HEADER_LEN + 112;
    let section_table_end = headers_end + 2 * binary_vm::PE_SECTION_HEADER_LEN;
    let sec_end_u32 = section_table_end as u32;
    let rx = binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_EXECUTE;
    let rw = binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_WRITE;

    if let PeSectionMutation::OptionalHeaderEdge {
        size_mode,
        magic_mode,
        zero_sections,
        sec_align_mode,
        file_align_mode,
        image_size_mode,
        soh_mode,
        section_rva_mode,
        zero_extent_section,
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
        let sec_align: u32 = match sec_align_mode % 7 {
            0 => 0,
            1 => 0x80,
            2 => 0x200,
            3 => 0x1000,
            4 => 0x2000,
            5 => 0x2_0000,
            _ => 0x3000,
        };
        let file_align: u32 = match file_align_mode % 8 {
            0 => 0,
            1 => 0x80,
            2 => 0x100,
            3 => 0x200,
            4 => 0x1000,
            5 => 0x1_0000,
            6 => 0x2_0000,
            _ => 300,
        };
        let image_size: u32 = match image_size_mode % 6 {
            0 => 0,
            1 => 0x0800,
            2 => 0x1000,
            3 => 0x1500,
            4 => 0x4000,
            _ => 0x4_0000,
        };
        let soh: u32 = match soh_mode % 6 {
            0 => dyn_sec_table_end as u32,
            1 => 0x1500,
            2 => dyn_sec_table_end.saturating_sub(1) as u32,
            3 => 0x4000,
            4 => 0x5000,
            _ => 0xFFFF_F001,
        };
        let raw_data_start = if soh <= 0x8000 {
            (soh as usize).max(dyn_sec_table_end)
        } else {
            dyn_sec_table_end
        };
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
            pe[opt_start + 32..opt_start + 36].copy_from_slice(&sec_align.to_le_bytes());
            pe[opt_start + 36..opt_start + 40].copy_from_slice(&file_align.to_le_bytes());
            pe[opt_start + 56..opt_start + 60].copy_from_slice(&image_size.to_le_bytes());
            pe[opt_start + 60..opt_start + 64].copy_from_slice(&soh.to_le_bytes());
        }
        if num_sections > 0 {
            let base = dyn_headers_end;
            let vaddr: u32 = match section_rva_mode % 6 {
                0 => 0x0000,
                1 => 0x1000,
                2 => 0x1200,
                3 => 0x2000,
                4 => 0x4000,
                _ => 0x5000,
            };
            let (vsize, raw_size, raw_ptr) = if zero_extent_section {
                (0u32, 0u32, 0u32)
            } else {
                (64u32, 32u32, raw_data_start as u32)
            };
            pe[base..base + 5].copy_from_slice(b".text");
            pe[base + 8..base + 12].copy_from_slice(&vsize.to_le_bytes());
            pe[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
            pe[base + 16..base + 20].copy_from_slice(&raw_size.to_le_bytes());
            pe[base + 20..base + 24].copy_from_slice(&raw_ptr.to_le_bytes());
            pe[base + 36..base + 40].copy_from_slice(&rx.to_le_bytes());
        }
        return pe;
    }

    type PeSectionSpec = (u32, u32, u32, u32, u32);
    let mut size_of_headers: u32 = sec_end_u32;
    let mut section_alignment: u32 = 0x1000;
    let mut file_alignment: u32 = 0x200;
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
            subpage_align_mode,
        } => {
            section_alignment = match subpage_align_mode % 4 {
                0 => 0x1000,
                1 => 0x200,
                2 => 0x100,
                _ => 0x80,
            };
            file_alignment = if section_alignment < 0x1000 {
                section_alignment
            } else {
                0x200
            };
            let len = u32::from(raw_size).max(1);
            let base_page = u32::from(page_index).max(1) * 0x1000;
            let align_mask = !(section_alignment - 1);
            let va0 = base_page | (u32::from(offset_a & 0x0FFF) & align_mask);
            let va1 = base_page | (u32::from(offset_b & 0x0FFF) & align_mask);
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
                    sec_end_u32
                } else {
                    (pages - 1) * 0x1000 + 0x200
                };
                let raw_base = size_of_headers.max(sec_end_u32);
                let colliding_vaddr =
                    (pages - 1) * 0x1000 + u32::from(section_page_offset & 0x0FFF);
                let safe_vaddr = pages * 0x1000;
                (
                    (vsize, colliding_vaddr, raw_size, raw_base, rx),
                    (64, safe_vaddr, 32, raw_base + raw_size, rw),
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
    pe[104 + 32..104 + 36].copy_from_slice(&section_alignment.to_le_bytes());
    pe[104 + 36..104 + 40].copy_from_slice(&file_alignment.to_le_bytes());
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

    pe
}

/// هدف اختبار عشوائي واعي بالبنية لمداخل مقاطع `PE/COFF` يولّد صور `PE32+`
/// عبر [`PeSectionMutation`] ويمررها إلى [`fuzz_parse_binary`] للتحقق من
/// تطابق المحلّل والأوراكل التفاضلي دون أي `panic!`.
pub fn fuzz_pe_sections_structured(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(mutation) = PeSectionMutation::arbitrary(&mut u) else {
        return;
    };
    let pe = build_pe_from_mutation(mutation);
    fuzz_parse_binary(&pe);
}

#[cfg(test)]
#[path = "fuzz_pe_tests.rs"]
mod tests;
