//! محلّل صيغة `PE/COFF` الصفري النسخ (توقيع `MZ`/`PE\0\0`، ترويسة `COFF`، تمييز `PE32`/`PE32+`،
//! واقتطاع جدول المقاطع بحدود محمّل Windows).

pub use super::bounds::BinaryParseError;
use super::bounds::{
    ClearOnDropVec, HeaderParseScratch, PAGE_SIZE_4K_U32, PageIntervalError, checked_slice,
    page_interval_4k_u32, read_u16_le, read_u32_le, slice_checked_region,
    validate_disjoint_page_intervals,
};

/// الحد الأدنى لترويسة DOS في ملفات `PE` لقراءة `MZ` وإزاحة `e_lfanew` عند `60..64`.
pub const PE_DOS_HEADER_MIN_LEN: usize = 64;

/// الطول الثابت لترويسة `COFF` التالية مباشرةً بعد توقيع `PE\0\0`.
pub const PE_COFF_HEADER_LEN: usize = 20;

/// السقف العملي لعدد المقاطع في محمّل Windows (`NumberOfSections <= 96`).
pub const PE_MAX_SECTIONS: u16 = 96;

/// الطول الثابت لمدخل جدول المقاطع (`IMAGE_SECTION_HEADER`) في ملفات `PE/COFF`.
pub const PE_SECTION_HEADER_LEN: usize = 40;

/// القيمة السحرية لترويسة `OptionalHeader` لملفات `PE32` (32-bit).
pub const PE32_OPTIONAL_MAGIC: u16 = 0x010B;

/// القيمة السحرية لترويسة `OptionalHeader` لملفات `PE32+` (64-bit).
pub const PE32_PLUS_OPTIONAL_MAGIC: u16 = 0x020B;

/// الحد الأدنى لطول الترويسة الاختيارية الثابتة (Standard + Windows-Specific) في `PE32`.
pub const PE32_OPTIONAL_HEADER_MIN_LEN: usize = 96;

/// الحد الأدنى لطول الترويسة الاختيارية الثابتة (Standard + Windows-Specific) في `PE32+`.
pub const PE32_PLUS_OPTIONAL_HEADER_MIN_LEN: usize = 112;

/// صيغة الترويسة الاختيارية لملف `PE`: `PE32` (32-bit) مقابل `PE32+` (64-bit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeFormat {
    /// `PE32` (`OptionalHeader.Magic == 0x010B`).
    Pe32,
    /// `PE32+` (`OptionalHeader.Magic == 0x020B`).
    Pe32Plus,
}

/// الحقول المُتحقَّق منها من الترويسة الاختيارية (`OptionalHeader`) في ملفات `PE32` و `PE32+`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeOptionalHeader {
    pub format: PeFormat,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub number_of_rva_and_sizes: u32,
}

/// حقول ترويسة `COFF` (20 بايت) التالية مباشرةً بعد توقيع `PE\0\0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeCoffHeader {
    pub pe_offset: usize,
    pub machine: u16,
    pub number_of_sections: u16,
    pub size_of_optional_header: u16,
}

impl PeCoffHeader {
    /// يحلّل الترويسة الاختيارية (`OptionalHeader`) بنهج Fail-Closed:
    /// - يعيد `Ok(None)` **فقط** عندما يكون `size_of_optional_header == 0` (ملف COFF بلا `OptionalHeader`).
    /// - عندما يكون `size_of_optional_header > 0` يتحقق من القيمة السحرية (`PE32` `0x010B` أو `PE32+` `0x020B`)
    ///   ومن الحد الأدنى للطول (`96` لـ `PE32` أو `112` لـ `PE32+`) ويستخرج ويتحقق من `SectionAlignment` (`+32`)
    ///   و`FileAlignment` (`+36`) و`SizeOfImage` (`+56`) و`SizeOfHeaders` (`+60`) و`NumberOfRvaAndSizes`
    ///   (`+92` لـ `PE32` أو `+108` لـ `PE32+`).
    pub fn optional_header(
        &self,
        raw: &[u8],
    ) -> Result<Option<PeOptionalHeader>, BinaryParseError> {
        if self.pe_offset < PE_DOS_HEADER_MIN_LEN {
            return Err(BinaryParseError::OverlappingHeaderRegion);
        }
        let opt_start = self
            .pe_offset
            .checked_add(4)
            .and_then(|v| v.checked_add(PE_COFF_HEADER_LEN))
            .ok_or(BinaryParseError::OffsetOverflow)?;
        let opt_len = usize::from(self.size_of_optional_header);
        if opt_len == 0 {
            let _ = checked_slice(raw, opt_start, 0)?;
            return Ok(None);
        }
        if opt_len < 2 {
            return Err(BinaryParseError::Truncated);
        }
        let opt = checked_slice(raw, opt_start, opt_len)?;
        let magic = read_u16_le(opt, 0)?;
        let (format, min_len, rva_count_offset) = match magic {
            PE32_OPTIONAL_MAGIC => {
                if opt_len < PE32_OPTIONAL_HEADER_MIN_LEN {
                    return Err(BinaryParseError::Truncated);
                }
                (PeFormat::Pe32, PE32_OPTIONAL_HEADER_MIN_LEN, 92usize)
            }
            PE32_PLUS_OPTIONAL_MAGIC => {
                if opt_len < PE32_PLUS_OPTIONAL_HEADER_MIN_LEN {
                    return Err(BinaryParseError::Truncated);
                }
                (
                    PeFormat::Pe32Plus,
                    PE32_PLUS_OPTIONAL_HEADER_MIN_LEN,
                    108usize,
                )
            }
            other => return Err(BinaryParseError::InvalidOptionalHeaderMagic(other)),
        };

        let section_alignment = read_u32_le(opt, 32)?;
        let file_alignment = read_u32_le(opt, 36)?;
        let file_align_valid = if section_alignment < PAGE_SIZE_4K_U32 {
            file_alignment == section_alignment
        } else {
            (512..=65_536).contains(&file_alignment) && file_alignment <= section_alignment
        };
        if !section_alignment.is_power_of_two()
            || !file_alignment.is_power_of_two()
            || !file_align_valid
        {
            return Err(BinaryParseError::InvalidPeAlignment {
                section_alignment,
                file_alignment,
            });
        }

        let size_of_image = read_u32_le(opt, 56)?;
        if size_of_image == 0 || !size_of_image.is_multiple_of(section_alignment) {
            return Err(BinaryParseError::InvalidSizeOfImage {
                size_of_image,
                section_alignment,
            });
        }

        let size_of_headers = read_u32_le(opt, 60)?;
        let header_pages_end = size_of_headers
            .checked_next_multiple_of(PAGE_SIZE_4K_U32)
            .ok_or(BinaryParseError::OffsetOverflow)?;
        let opt_end = opt_start
            .checked_add(opt_len)
            .ok_or(BinaryParseError::OffsetOverflow)?;
        let soh_usize =
            usize::try_from(size_of_headers).map_err(|_| BinaryParseError::OffsetOverflow)?;
        if soh_usize < opt_end
            || soh_usize > raw.len()
            || size_of_headers > size_of_image
            || header_pages_end > size_of_image
        {
            return Err(BinaryParseError::InvalidSizeOfHeaders {
                size_of_headers,
                min_headers: opt_end,
                file_len: raw.len(),
            });
        }

        let number_of_rva_and_sizes = read_u32_le(opt, rva_count_offset)?;
        let data_dir_bytes = number_of_rva_and_sizes
            .checked_mul(8)
            .and_then(|bytes| usize::try_from(bytes).ok())
            .and_then(|bytes| min_len.checked_add(bytes))
            .ok_or(BinaryParseError::OffsetOverflow)?;
        if data_dir_bytes > opt_len {
            return Err(BinaryParseError::Truncated);
        }

        Ok(Some(PeOptionalHeader {
            format,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            number_of_rva_and_sizes,
        }))
    }

    /// يميّز بين `PE32` (`0x010B`) و `PE32+` (`0x020B`) من حقل `Magic` في بداية `OptionalHeader`
    /// بعد التحقق من عدم تداخل الترويسات ومن حدود الملف.
    pub fn optional_header_format(&self, raw: &[u8]) -> Result<PeFormat, BinaryParseError> {
        match self.optional_header(raw)? {
            Some(opt) => Ok(opt.format),
            None => Err(BinaryParseError::Truncated),
        }
    }

    /// يقتطع شريحة جدول المقاطع (`Section Table`، 40 بايت لكل مدخل) صفري النسخ بعد التحقق من:
    /// 1) عدم تداخل `e_lfanew` مع ترويسة DOS (`pe_offset >= 64`)،
    /// 2) سقف محمّل Windows العملي (`number_of_sections <= PE_MAX_SECTIONS` = 96)،
    /// 3) أن `OptionalHeader` وجدول المقاطع يقعان بالكامل داخل `raw` بلا فيضان أو تداخل مع الترويسات.
    pub fn section_table<'a>(&self, raw: &'a [u8]) -> Result<&'a [u8], BinaryParseError> {
        if self.pe_offset < PE_DOS_HEADER_MIN_LEN {
            return Err(BinaryParseError::OverlappingHeaderRegion);
        }
        if self.number_of_sections > PE_MAX_SECTIONS {
            return Err(BinaryParseError::TooManySections(self.number_of_sections));
        }
        let headers_end = self
            .pe_offset
            .checked_add(4)
            .and_then(|v| v.checked_add(PE_COFF_HEADER_LEN))
            .and_then(|v| v.checked_add(usize::from(self.size_of_optional_header)))
            .ok_or(BinaryParseError::OffsetOverflow)?;
        if raw.get(..headers_end).is_none() {
            return Err(BinaryParseError::OutOfBounds);
        }
        if self.number_of_sections == 0 {
            return Ok(&[]);
        }
        slice_checked_region(
            raw,
            headers_end as u64,
            u64::from(self.number_of_sections),
            PE_SECTION_HEADER_LEN as u64,
        )
    }
}

/// يتحقق من توقيع ملف `PE` (`MZ` ثم إزاحة `e_lfanew` عند `60..64` تشير إلى `PE\0\0`)
/// ويعيد إزاحة توقيع `PE` بأمان دون أي فهرسة مباشرة.
pub fn parse_pe_signature(raw: &[u8]) -> Result<usize, BinaryParseError> {
    let dos_magic = raw.get(0..2).ok_or(BinaryParseError::Truncated)?;
    if dos_magic != b"MZ" {
        return Err(BinaryParseError::InvalidMagic);
    }
    let pe_off =
        usize::try_from(read_u32_le(raw, 60)?).map_err(|_| BinaryParseError::OffsetOverflow)?;
    if pe_off < PE_DOS_HEADER_MIN_LEN {
        return Err(BinaryParseError::OverlappingHeaderRegion);
    }
    let sig = checked_slice(raw, pe_off, 4)?;
    if sig != b"PE\0\0" {
        return Err(BinaryParseError::InvalidMagic);
    }
    Ok(pe_off)
}

/// يتحقق من توقيع `PE\0\0` ثم يحلّل ويفحص حدود ترويسة `COFF` (20 بايت)
/// لاستخراج `Machine` و `NumberOfSections` و `SizeOfOptionalHeader` دون أي `panic!`.
pub fn parse_pe_coff_header(raw: &[u8]) -> Result<PeCoffHeader, BinaryParseError> {
    let pe_offset = parse_pe_signature(raw)?;
    let coff_start = pe_offset
        .checked_add(4)
        .ok_or(BinaryParseError::OffsetOverflow)?;
    let coff = checked_slice(raw, coff_start, PE_COFF_HEADER_LEN)?;

    let machine = read_u16_le(coff, 0)?;
    let number_of_sections = read_u16_le(coff, 2)?;
    if number_of_sections > PE_MAX_SECTIONS {
        return Err(BinaryParseError::TooManySections(number_of_sections));
    }
    let size_of_optional_header = read_u16_le(coff, 16)?;

    Ok(PeCoffHeader {
        pe_offset,
        machine,
        number_of_sections,
        size_of_optional_header,
    })
}

/// علم التنفيذ في حقل `Characteristics` لمدخل `IMAGE_SECTION_HEADER` (`IMAGE_SCN_MEM_EXECUTE`).
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

/// علم القراءة في حقل `Characteristics` لمدخل `IMAGE_SECTION_HEADER` (`IMAGE_SCN_MEM_READ`).
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;

/// علم الكتابة في حقل `Characteristics` لمدخل `IMAGE_SECTION_HEADER` (`IMAGE_SCN_MEM_WRITE`).
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// مدخل واحد محلَّل من جدول مقاطع `PE/COFF` (`IMAGE_SECTION_HEADER` — 40 بايت).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeSectionHeader {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

/// النطاق الافتراضي الفعلي لمقطع `PE/COFF` في فضاء عناوين RVA ذي 32 بت.
///
/// عندما يكون `virtual_size == 0` مع `size_of_raw_data > 0` يعتمد المحمّل حجم البيانات الخام
/// كحجم تعيين فعلي بدل تجاهل المقطع في فحص صفحات 4 KiB؛ وإلا يُستخدم `virtual_size`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeMappedExtent {
    pub virtual_address: u32,
    pub mapped_size: u32,
}

impl PeSectionHeader {
    /// يعيد `true` إذا انتهك المقطع سياسة `W^X` (`IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE`).
    pub const fn is_rwx(&self) -> bool {
        (self.characteristics & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE))
            == (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
    }

    /// يحسب النطاق الافتراضي الفعلي للمقطع في فضاء RVA ذي 32 بت:
    /// يستخدم `size_of_raw_data` عندما يكون `virtual_size == 0`، وإلا `virtual_size`.
    pub const fn mapped_extent(&self) -> PeMappedExtent {
        let mapped_size = if self.virtual_size == 0 {
            self.size_of_raw_data
        } else {
            self.virtual_size
        };
        PeMappedExtent {
            virtual_address: self.virtual_address,
            mapped_size,
        }
    }
}

/// أخطاء فحص مداخل جدول مقاطع `PE/COFF` (`IMAGE_SECTION_HEADER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PeSectionError {
    #[error("{0}")]
    Parse(#[from] BinaryParseError),
    #[error("PE/COFF section[{index}] violates W^X (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)")]
    WritableExecutableSection { index: usize },
    #[error("PE/COFF section[{index}] mapped RVA range or 4 KiB page rounding overflows u32")]
    VirtualAddressOverflow { index: usize },
    #[error("PE/COFF section[{index}] raw data overlaps PE headers or section table")]
    SectionOverlapsHeaders { index: usize },
    #[error("PE/COFF section[{index}] mapped RVA range overlaps PE header pages")]
    VirtualHeaderOverlap { index: usize },
    #[error("PE/COFF section[{index}] raw file range out of bounds")]
    SectionOutOfBounds { index: usize },
    #[error(
        "PE/COFF section[{index}] VirtualAddress 0x{virtual_address:x} is not aligned to SectionAlignment 0x{section_alignment:x}"
    )]
    UnalignedVirtualAddress {
        index: usize,
        virtual_address: u32,
        section_alignment: u32,
    },
    #[error(
        "PE/COFF section[{index}] mapped RVA end 0x{virtual_end:x} exceeds SizeOfImage 0x{size_of_image:x}"
    )]
    VirtualRangeExceedsSizeOfImage {
        index: usize,
        virtual_end: u32,
        size_of_image: u32,
    },
    #[error(
        "PE/COFF section[{first_index}] and section[{second_index}] overlap on a 4 KiB virtual page"
    )]
    OverlappingSections {
        first_index: usize,
        second_index: usize,
    },
}

impl From<PageIntervalError> for PeSectionError {
    fn from(err: PageIntervalError) -> Self {
        match err {
            PageIntervalError::VirtualAddressOverflow { index } => {
                Self::VirtualAddressOverflow { index }
            }
            PageIntervalError::Overlap {
                first_index,
                second_index,
            } => Self::OverlappingSections {
                first_index,
                second_index,
            },
        }
    }
}

/// يحلّل جميع مداخل `IMAGE_SECTION_HEADER` (40 بايت لكل مدخل) صفري النسخ دون `unsafe`
/// في مخزنَين قابلَين لإعادة الاستخدام (`out` و `scratch`)، مع تفريغهما عند الدخول وإعادة استثمار سعتهما
/// بصفر تخصيص في الحالة المستقرة، ويتحقق من:
/// 1) صلاحية جدول المقاطع ضمن حدود الملف وسقف `PE_MAX_SECTIONS`،
/// 2) عدم فيضان النطاق الافتراضي الفعلي (`mapped_size = if virtual_size == 0 { size_of_raw_data } else { virtual_size }`)
///    ولا تقريبه لأعلى مضاعف لصفحة 4 KiB ضمن `u32`،
/// 3) رفض أي مقطع ينتهك سياسة `W^X` (`IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE`)،
/// 4) عدم تداخل البيانات الخام للمقطع مع ترويسات `PE` أو جدول المقاطع (`pointer_to_raw_data >= section_table_end`)
///    وأن نطاق `pointer_to_raw_data..pointer_to_raw_data + size_of_raw_data` يقع بالكامل داخل `raw`
///    بلا فيضان عندما يكون `size_of_raw_data > 0`،
/// 5) حجز صفحات ترويسات `PE` الافتراضية `[0, align_up_4k(max(section_table_end, SizeOfHeaders)))`
///    ورفض أي مقطع ذي `mapped_size > 0` يتداخل نطاق صفحاته الافتراضية مع صفحات الترويسات،
/// 6) عدم تداخل المقاطع ذات الحجم الافتراضي الفعلي `mapped_size > 0` على نفس صفحة 4 KiB الافتراضية
///    (لمنع كسر `W^X` الصفحي حتى عندما يكون `virtual_size == 0` و `size_of_raw_data > 0`).
pub fn parse_pe_section_headers_into(
    raw: &[u8],
    coff: &PeCoffHeader,
    out: &mut Vec<PeSectionHeader>,
    scratch: &mut HeaderParseScratch,
) -> Result<(), PeSectionError> {
    let mut out_guard = ClearOnDropVec::new(out);
    let page_intervals = scratch.page_intervals_mut();
    page_intervals.clear();

    let table = coff.section_table(raw)?;
    let optional_header = coff.optional_header(raw)?;

    let opt_start = coff
        .pe_offset
        .checked_add(4)
        .and_then(|v| v.checked_add(PE_COFF_HEADER_LEN))
        .ok_or(BinaryParseError::OffsetOverflow)?;
    let section_table_end = opt_start
        .checked_add(usize::from(coff.size_of_optional_header))
        .and_then(|v| v.checked_add(table.len()))
        .ok_or(BinaryParseError::OffsetOverflow)?;

    let size_of_headers = if let Some(opt) = optional_header {
        let soh_usize =
            usize::try_from(opt.size_of_headers).map_err(|_| BinaryParseError::OffsetOverflow)?;
        if soh_usize < section_table_end
            || soh_usize > raw.len()
            || opt.size_of_headers > opt.size_of_image
        {
            return Err(BinaryParseError::InvalidSizeOfHeaders {
                size_of_headers: opt.size_of_headers,
                min_headers: section_table_end,
                file_len: raw.len(),
            }
            .into());
        }
        opt.size_of_headers
    } else {
        0
    };
    let section_table_end_u32 =
        u32::try_from(section_table_end).map_err(|_| BinaryParseError::OffsetOverflow)?;
    let header_bytes = section_table_end_u32.max(size_of_headers);
    let header_pages_end = header_bytes
        .checked_next_multiple_of(PAGE_SIZE_4K_U32)
        .ok_or(BinaryParseError::OffsetOverflow)?;
    if let Some(opt) = optional_header
        && header_pages_end > opt.size_of_image
    {
        return Err(BinaryParseError::InvalidSizeOfHeaders {
            size_of_headers: opt.size_of_headers,
            min_headers: section_table_end,
            file_len: raw.len(),
        }
        .into());
    }

    if coff.number_of_sections == 0 {
        out_guard.commit();
        return Ok(());
    }

    let (entries, _) = table.as_chunks::<PE_SECTION_HEADER_LEN>();
    out_guard.reserve(usize::from(coff.number_of_sections));
    for (index, entry) in entries.iter().enumerate() {
        let name: [u8; 8] = entry[0..8]
            .try_into()
            .map_err(|_| BinaryParseError::Truncated)?;
        let section = PeSectionHeader {
            name,
            virtual_size: read_u32_le(entry, 8)?,
            virtual_address: read_u32_le(entry, 12)?,
            size_of_raw_data: read_u32_le(entry, 16)?,
            pointer_to_raw_data: read_u32_le(entry, 20)?,
            characteristics: read_u32_le(entry, 36)?,
        };

        let extent = section.mapped_extent();
        let interval = page_interval_4k_u32(extent.virtual_address, extent.mapped_size, index)?;
        let page_start = extent.virtual_address & !(PAGE_SIZE_4K_U32 - 1);
        if page_start < header_pages_end {
            return Err(PeSectionError::VirtualHeaderOverlap { index });
        }
        if let Some(opt) = optional_header {
            if !extent.virtual_address.is_multiple_of(opt.section_alignment) {
                return Err(PeSectionError::UnalignedVirtualAddress {
                    index,
                    virtual_address: extent.virtual_address,
                    section_alignment: opt.section_alignment,
                });
            }
            let virtual_end = extent
                .virtual_address
                .checked_add(extent.mapped_size)
                .ok_or(PeSectionError::VirtualAddressOverflow { index })?;
            if virtual_end > opt.size_of_image {
                return Err(PeSectionError::VirtualRangeExceedsSizeOfImage {
                    index,
                    virtual_end,
                    size_of_image: opt.size_of_image,
                });
            }
        }
        if let Some(interval) = interval {
            page_intervals.push(interval);
        }

        if section.is_rwx() {
            return Err(PeSectionError::WritableExecutableSection { index });
        }
        if section.size_of_raw_data > 0 {
            if section.pointer_to_raw_data < header_bytes {
                return Err(PeSectionError::SectionOverlapsHeaders { index });
            }
            slice_checked_region(
                raw,
                u64::from(section.pointer_to_raw_data),
                1,
                u64::from(section.size_of_raw_data),
            )
            .map_err(|_| PeSectionError::SectionOutOfBounds { index })?;
        }

        out_guard.push(section);
    }

    validate_disjoint_page_intervals(page_intervals)?;
    out_guard.commit();

    Ok(())
}

/// غلاف مريح يفوّض إلى [`parse_pe_section_headers_into`] ويعيد متجهًا جديدًا من [`PeSectionHeader`].
pub fn parse_pe_section_headers(
    raw: &[u8],
    coff: &PeCoffHeader,
) -> Result<Vec<PeSectionHeader>, PeSectionError> {
    let mut out = Vec::new();
    let mut scratch = HeaderParseScratch::new();
    parse_pe_section_headers_into(raw, coff, &mut out, &mut scratch)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_valid_optional_header(pe: &mut [u8], opt_start: usize, opt: &PeOptionalHeader) {
        let (magic, rva_off) = match opt.format {
            PeFormat::Pe32 => (PE32_OPTIONAL_MAGIC, 92),
            PeFormat::Pe32Plus => (PE32_PLUS_OPTIONAL_MAGIC, 108),
        };
        pe[opt_start..opt_start + 2].copy_from_slice(&magic.to_le_bytes());
        pe[opt_start + 32..opt_start + 36].copy_from_slice(&opt.section_alignment.to_le_bytes());
        pe[opt_start + 36..opt_start + 40].copy_from_slice(&opt.file_alignment.to_le_bytes());
        pe[opt_start + 56..opt_start + 60].copy_from_slice(&opt.size_of_image.to_le_bytes());
        pe[opt_start + 60..opt_start + 64].copy_from_slice(&opt.size_of_headers.to_le_bytes());
        pe[opt_start + rva_off..opt_start + rva_off + 4]
            .copy_from_slice(&opt.number_of_rva_and_sizes.to_le_bytes());
    }

    fn build_pe_with_two_sections(
        s0: (&[u8; 8], u32, u32, u32, u32, u32),
        s1: (&[u8; 8], u32, u32, u32, u32, u32),
    ) -> (Vec<u8>, usize) {
        let opt_start = 80 + 4 + PE_COFF_HEADER_LEN;
        let headers_end = opt_start + 112;
        let section_table_end = headers_end + 2 * PE_SECTION_HEADER_LEN;
        let mut pe = vec![0u8; section_table_end + 512];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&80u32.to_le_bytes());
        pe[80..84].copy_from_slice(b"PE\0\0");
        pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[86..88].copy_from_slice(&2u16.to_le_bytes());
        pe[100..102].copy_from_slice(&112u16.to_le_bytes());
        write_valid_optional_header(
            &mut pe,
            opt_start,
            &PeOptionalHeader {
                format: PeFormat::Pe32Plus,
                section_alignment: 0x1000,
                file_alignment: 0x200,
                size_of_image: 0x1_0000,
                size_of_headers: section_table_end as u32,
                number_of_rva_and_sizes: 0,
            },
        );

        for (idx, (name, vsize, vaddr, raw_size, raw_ptr, chars)) in
            [s0, s1].into_iter().enumerate()
        {
            let base = headers_end + idx * PE_SECTION_HEADER_LEN;
            pe[base..base + 8].copy_from_slice(name);
            pe[base + 8..base + 12].copy_from_slice(&vsize.to_le_bytes());
            pe[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
            pe[base + 16..base + 20].copy_from_slice(&raw_size.to_le_bytes());
            pe[base + 20..base + 24].copy_from_slice(&raw_ptr.to_le_bytes());
            pe[base + 36..base + 40].copy_from_slice(&chars.to_le_bytes());
        }
        (pe, section_table_end)
    }

    #[test]
    fn pe_section_headers_reject_rva_overflow_header_overlap_and_4k_page_wx_collision() {
        let headers_end = 80 + 4 + PE_COFF_HEADER_LEN + 112;
        let section_table_end = (headers_end + 2 * PE_SECTION_HEADER_LEN) as u32;

        // 1) فيضان virtual_address + virtual_size في u32 يُرفض
        let (rva_overflow, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                0x20,
                u32::MAX - 0x0F,
                32,
                section_table_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                section_table_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        let coff = parse_pe_coff_header(&rva_overflow).unwrap();
        assert_eq!(
            parse_pe_section_headers(&rva_overflow, &coff),
            Err(PeSectionError::VirtualAddressOverflow { index: 0 })
        );

        // 2) تداخل البيانات الخام للمقطع مع ترويسات PE أو جدول المقاطع يُرفض
        let (header_overlap, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x1000,
                32,
                section_table_end - 1,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                section_table_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        let coff = parse_pe_coff_header(&header_overlap).unwrap();
        assert_eq!(
            parse_pe_section_headers(&header_overlap, &coff),
            Err(PeSectionError::SectionOverlapsHeaders { index: 0 })
        );

        // 3) تداخل صفحي (W^X على نفس صفحة 4 KiB مع محاذاة 0x100): .text (R+X) عند 0x1100 و .data (R+W) عند 0x1200
        let (mut page_wx_collision, _) = build_pe_with_two_sections(
            (
                b".data\0\0\0",
                64,
                0x1200,
                32,
                section_table_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
            (
                b".text\0\0\0",
                64,
                0x1100,
                32,
                section_table_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
        );
        // ضبط SectionAlignment = 0x100 و FileAlignment = 0x100 لعزل اختبار تصادم صفحة 4 KiB
        page_wx_collision[104 + 32..104 + 36].copy_from_slice(&0x100u32.to_le_bytes());
        page_wx_collision[104 + 36..104 + 40].copy_from_slice(&0x100u32.to_le_bytes());
        let coff = parse_pe_coff_header(&page_wx_collision).unwrap();
        assert_eq!(
            parse_pe_section_headers(&page_wx_collision, &coff),
            Err(PeSectionError::OverlappingSections {
                first_index: 0,
                second_index: 1,
            })
        );

        // 4) مقطعان متلامسان على حدود 4 KiB ومقطع .bss (size_of_raw_data == 0, pointer_to_raw_data == 0) ينجحان
        let (valid_touching_and_bss, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                0x1000,
                0x1000,
                32,
                section_table_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".bss\0\0\0\0",
                0x1000,
                0x2000,
                0,
                0,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        let coff = parse_pe_coff_header(&valid_touching_and_bss).unwrap();
        assert_eq!(
            parse_pe_section_headers(&valid_touching_and_bss, &coff)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn pe_section_headers_reject_zero_virtual_size_wx_collision_and_u32_page_rounding_overflow() {
        let headers_end = 80 + 4 + PE_COFF_HEADER_LEN + 112;
        let section_table_end = (headers_end + 2 * PE_SECTION_HEADER_LEN) as u32;

        // 1) مقطعان عند نفس RVA مع virtual_size == 0 و size_of_raw_data == 32 (R|X مقابل R|W)
        //    يجب رفضهما بـ OverlappingSections لمنع تجاوز W^X الصفحي
        let (zero_vsize_wx_collision, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                0,
                0x1000,
                32,
                section_table_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                0,
                0x1000,
                32,
                section_table_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        let coff = parse_pe_coff_header(&zero_vsize_wx_collision).unwrap();
        assert_eq!(
            parse_pe_section_headers(&zero_vsize_wx_collision, &coff),
            Err(PeSectionError::OverlappingSections {
                first_index: 0,
                second_index: 1,
            })
        );

        // 2) مقطع عند 0xFFFF_F800 بحجم فعلي 0x100 (عبر virtual_size) يفيض عند التقريب لـ 4 KiB في u32
        let (high_rva_vsize, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                0x100,
                0xFFFF_F800,
                32,
                section_table_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                section_table_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        let coff = parse_pe_coff_header(&high_rva_vsize).unwrap();
        assert_eq!(
            parse_pe_section_headers(&high_rva_vsize, &coff),
            Err(PeSectionError::VirtualAddressOverflow { index: 0 })
        );

        // 3) مقطع عند 0xFFFF_F800 مع virtual_size == 0 و size_of_raw_data == 0x100 يفيض أيضًا
        let (high_rva_raw_size, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                0,
                0xFFFF_F800,
                0x100,
                section_table_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                section_table_end + 0x100,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        let coff = parse_pe_coff_header(&high_rva_raw_size).unwrap();
        assert_eq!(
            parse_pe_section_headers(&high_rva_raw_size, &coff),
            Err(PeSectionError::VirtualAddressOverflow { index: 0 })
        );

        // 4) مقطعان منفصلان صفحيًا مع virtual_size == 0 و size_of_raw_data > 0 بعد صفحات الترويسات ينجحان
        let (valid_zero_vsize, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                0,
                0x1000,
                32,
                section_table_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                0,
                0x2000,
                32,
                section_table_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        let coff = parse_pe_coff_header(&valid_zero_vsize).unwrap();
        let sections = parse_pe_section_headers(&valid_zero_vsize, &coff).unwrap();
        assert_eq!(sections.len(), 2);
        assert_eq!(
            sections[0].mapped_extent(),
            PeMappedExtent {
                virtual_address: 0x1000,
                mapped_size: 32,
            }
        );
        assert_eq!(
            sections[1].mapped_extent(),
            PeMappedExtent {
                virtual_address: 0x2000,
                mapped_size: 32,
            }
        );
    }

    #[test]
    fn pe_section_headers_reserve_mapped_header_rva_pages_and_multi_page_size_of_headers() {
        let headers_end = 80 + 4 + PE_COFF_HEADER_LEN + 112;
        let section_table_end = (headers_end + 2 * PE_SECTION_HEADER_LEN) as u32;

        // 1) تداخل مقطع مع صفحة RVA الصفرية (0x0000..0x1000) يُرفض بـ VirtualHeaderOverlap
        for (vsize, vaddr) in [(64u32, 0x0000u32), (0, 0x0000), (64, 0x0F00)] {
            let (page0_overlap, _) = build_pe_with_two_sections(
                (
                    b".text\0\0\0",
                    vsize,
                    vaddr,
                    32,
                    section_table_end,
                    IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
                ),
                (
                    b".data\0\0\0",
                    64,
                    0x2000,
                    32,
                    section_table_end + 32,
                    IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
                ),
            );
            let coff = parse_pe_coff_header(&page0_overlap).unwrap();
            assert_eq!(
                parse_pe_section_headers(&page0_overlap, &coff),
                Err(PeSectionError::VirtualHeaderOverlap { index: 0 })
            );
        }

        // 2) ترويسة متعددة الصفحات: SizeOfHeaders = 0x1500 داخل ملف حجمه 0x1600 تحجز [0, 0x2000)،
        //    فترفض مقطعًا افتراضيًا عند 0x1000، وترفض بيانات خامًا قبل 0x1500، وتقبل مقطعًا عند 0x2000 ببيانات خام عند 0x1500
        let (mut multi_page_overlap, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x1000,
                32,
                0x1500,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x3000,
                32,
                0x1520,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        multi_page_overlap.resize(0x1600, 0);
        // OptionalHeader يبدأ عند 80 + 4 + 20 = 104، و SizeOfHeaders عند +60 => 164..168
        multi_page_overlap[164..168].copy_from_slice(&0x1500u32.to_le_bytes());
        let coff = parse_pe_coff_header(&multi_page_overlap).unwrap();
        assert_eq!(
            parse_pe_section_headers(&multi_page_overlap, &coff),
            Err(PeSectionError::VirtualHeaderOverlap { index: 0 })
        );

        // SizeOfHeaders > raw.len() (مثل 0x1500 على مخزن 808 بايت) يُرفض فورًا
        let mut oob_soh = multi_page_overlap.clone();
        oob_soh.truncate(808);
        let coff_oob = parse_pe_coff_header(&oob_soh).unwrap();
        assert_eq!(
            parse_pe_section_headers(&oob_soh, &coff_oob),
            Err(PeSectionError::Parse(
                BinaryParseError::InvalidSizeOfHeaders {
                    size_of_headers: 0x1500,
                    min_headers: headers_end,
                    file_len: 808,
                }
            ))
        );

        // بيانات خام بمؤشر >= section_table_end لكن < SizeOfHeaders تُرفض بـ SectionOverlapsHeaders
        let (mut raw_inside_soh, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x2000,
                32,
                section_table_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x3000,
                32,
                0x1520,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        raw_inside_soh.resize(0x1600, 0);
        raw_inside_soh[164..168].copy_from_slice(&0x1500u32.to_le_bytes());
        let coff_raw_overlap = parse_pe_coff_header(&raw_inside_soh).unwrap();
        assert_eq!(
            parse_pe_section_headers(&raw_inside_soh, &coff_raw_overlap),
            Err(PeSectionError::SectionOverlapsHeaders { index: 0 })
        );

        let (mut multi_page_ok, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x2000,
                32,
                0x1500,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x3000,
                32,
                0x1520,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        multi_page_ok.resize(0x1600, 0);
        multi_page_ok[164..168].copy_from_slice(&0x1500u32.to_le_bytes());
        let coff = parse_pe_coff_header(&multi_page_ok).unwrap();
        assert_eq!(
            parse_pe_section_headers(&multi_page_ok, &coff)
                .unwrap()
                .len(),
            2
        );

        // 3) فيضان تقريب SizeOfHeaders لأعلى مضاعف 4 KiB في u32 يُرفض بـ OffsetOverflow
        let mut overflow_soh = multi_page_ok;
        overflow_soh[164..168].copy_from_slice(&0xFFFF_F001u32.to_le_bytes());
        let coff = parse_pe_coff_header(&overflow_soh).unwrap();
        assert_eq!(
            parse_pe_section_headers(&overflow_soh, &coff),
            Err(PeSectionError::Parse(BinaryParseError::OffsetOverflow))
        );

        // 4) ملف COFF بلا OptionalHeader (size_of_optional_header == 0) يعود إلى section_table_end
        let coff_only_headers_end = 80 + 4 + PE_COFF_HEADER_LEN;
        let coff_only_sec_end = coff_only_headers_end + PE_SECTION_HEADER_LEN;
        let mut coff_only = vec![0u8; coff_only_sec_end + 128];
        coff_only[0..2].copy_from_slice(b"MZ");
        coff_only[60..64].copy_from_slice(&80u32.to_le_bytes());
        coff_only[80..84].copy_from_slice(b"PE\0\0");
        coff_only[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
        coff_only[86..88].copy_from_slice(&1u16.to_le_bytes());
        coff_only[100..102].copy_from_slice(&0u16.to_le_bytes()); // size_of_optional_header = 0
        coff_only[coff_only_headers_end..coff_only_headers_end + 8].copy_from_slice(b".text\0\0\0");
        coff_only[coff_only_headers_end + 8..coff_only_headers_end + 12]
            .copy_from_slice(&64u32.to_le_bytes());
        coff_only[coff_only_headers_end + 12..coff_only_headers_end + 16]
            .copy_from_slice(&0x0000u32.to_le_bytes());
        coff_only[coff_only_headers_end + 16..coff_only_headers_end + 20]
            .copy_from_slice(&32u32.to_le_bytes());
        coff_only[coff_only_headers_end + 20..coff_only_headers_end + 24]
            .copy_from_slice(&(coff_only_sec_end as u32).to_le_bytes());
        coff_only[coff_only_headers_end + 36..coff_only_headers_end + 40]
            .copy_from_slice(&(IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE).to_le_bytes());
        let coff = parse_pe_coff_header(&coff_only).unwrap();
        assert_eq!(
            parse_pe_section_headers(&coff_only, &coff),
            Err(PeSectionError::VirtualHeaderOverlap { index: 0 })
        );
        coff_only[coff_only_headers_end + 12..coff_only_headers_end + 16]
            .copy_from_slice(&0x1000u32.to_le_bytes());
        assert_eq!(
            parse_pe_section_headers(&coff_only, &coff).unwrap().len(),
            1
        );
    }

    #[test]
    fn pe_optional_header_fails_closed_for_corrupt_magic_truncated_lengths_and_zero_sections() {
        let build_pe = |num_sections: u16,
                        opt_size: u16,
                        opt_magic: Option<u16>,
                        soh: Option<u32>,
                        section_vaddr: u32| {
            let opt_start = 80 + 4 + PE_COFF_HEADER_LEN;
            let headers_end = opt_start + usize::from(opt_size);
            let section_table_end = headers_end + usize::from(num_sections) * PE_SECTION_HEADER_LEN;
            let raw_data_start = soh
                .map_or(section_table_end, |v| (v as usize).max(section_table_end))
                .min(0x4000);
            let mut pe = vec![0u8; raw_data_start + 128];
            pe[0..2].copy_from_slice(b"MZ");
            pe[60..64].copy_from_slice(&80u32.to_le_bytes());
            pe[80..84].copy_from_slice(b"PE\0\0");
            pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
            pe[86..88].copy_from_slice(&num_sections.to_le_bytes());
            pe[100..102].copy_from_slice(&opt_size.to_le_bytes());
            if let Some(magic) = opt_magic
                && usize::from(opt_size) >= 2
            {
                pe[opt_start..opt_start + 2].copy_from_slice(&magic.to_le_bytes());
            }
            if usize::from(opt_size) >= 64 {
                pe[opt_start + 32..opt_start + 36].copy_from_slice(&0x1000u32.to_le_bytes());
                pe[opt_start + 36..opt_start + 40].copy_from_slice(&0x200u32.to_le_bytes());
                pe[opt_start + 56..opt_start + 60].copy_from_slice(&0x4000u32.to_le_bytes());
                let size_of_headers = soh.unwrap_or(section_table_end as u32);
                pe[opt_start + 60..opt_start + 64].copy_from_slice(&size_of_headers.to_le_bytes());
            }
            if num_sections > 0 {
                let base = headers_end;
                pe[base..base + 8].copy_from_slice(b".text\0\0\0");
                pe[base + 8..base + 12].copy_from_slice(&64u32.to_le_bytes());
                pe[base + 12..base + 16].copy_from_slice(&section_vaddr.to_le_bytes());
                pe[base + 16..base + 20].copy_from_slice(&32u32.to_le_bytes());
                pe[base + 20..base + 24].copy_from_slice(&(raw_data_start as u32).to_le_bytes());
                pe[base + 36..base + 40]
                    .copy_from_slice(&(IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE).to_le_bytes());
            }
            pe
        };

        // 1) سحر تالف مع size_of_optional_header > 0 يُرفض سواء مع مقاطع أو 0 مقاطع
        for num_sections in [0u16, 1u16] {
            for bad_magic in [0x0000u16, 0x0107u16, 0x9999u16] {
                let pe = build_pe(num_sections, 112, Some(bad_magic), Some(0x2000), 0x1000);
                let coff = parse_pe_coff_header(&pe).unwrap();
                assert_eq!(
                    coff.optional_header(&pe),
                    Err(BinaryParseError::InvalidOptionalHeaderMagic(bad_magic))
                );
                assert_eq!(
                    parse_pe_section_headers(&pe, &coff),
                    Err(PeSectionError::Parse(
                        BinaryParseError::InvalidOptionalHeaderMagic(bad_magic)
                    ))
                );
            }
        }

        // 2) ترويسة اختيارية مبتورة (1، 2، 95 لـ PE32، و111 لـ PE32+) تُرفض مع مقاطع و0 مقاطع
        for num_sections in [0u16, 1u16] {
            for (opt_size, magic) in [
                (1u16, None),
                (2, Some(PE32_OPTIONAL_MAGIC)),
                (2, Some(PE32_PLUS_OPTIONAL_MAGIC)),
                (95, Some(PE32_OPTIONAL_MAGIC)),
                (111, Some(PE32_PLUS_OPTIONAL_MAGIC)),
            ] {
                let pe = build_pe(num_sections, opt_size, magic, None, 0x2000);
                let coff = parse_pe_coff_header(&pe).unwrap();
                assert_eq!(coff.optional_header(&pe), Err(BinaryParseError::Truncated));
                assert_eq!(
                    parse_pe_section_headers(&pe, &coff),
                    Err(PeSectionError::Parse(BinaryParseError::Truncated))
                );
            }
        }

        // 3) PE32 (96 بايت) و PE32+ (112 بايت) و COFF-only (0 بايت) صالحة وتستخرج كل الحقول بدقة
        let pe32 = build_pe(1, 96, Some(PE32_OPTIONAL_MAGIC), Some(0x1500), 0x2000);
        let coff32 = parse_pe_coff_header(&pe32).unwrap();
        assert_eq!(
            coff32.optional_header(&pe32),
            Ok(Some(PeOptionalHeader {
                format: PeFormat::Pe32,
                section_alignment: 0x1000,
                file_alignment: 0x200,
                size_of_image: 0x4000,
                size_of_headers: 0x1500,
                number_of_rva_and_sizes: 0,
            }))
        );
        assert_eq!(parse_pe_section_headers(&pe32, &coff32).unwrap().len(), 1);

        let pe32_zero_sec = build_pe(0, 96, Some(PE32_OPTIONAL_MAGIC), Some(0x400), 0x2000);
        let coff32_zero = parse_pe_coff_header(&pe32_zero_sec).unwrap();
        assert!(
            parse_pe_section_headers(&pe32_zero_sec, &coff32_zero)
                .unwrap()
                .is_empty()
        );

        let coff_only_zero = build_pe(0, 0, None, None, 0x1000);
        let coff_only_hdr = parse_pe_coff_header(&coff_only_zero).unwrap();
        assert_eq!(coff_only_hdr.optional_header(&coff_only_zero), Ok(None));
        assert!(
            parse_pe_section_headers(&coff_only_zero, &coff_only_hdr)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn pe_optional_header_and_sections_enforce_alignments_image_size_rva_dirs_and_zero_sec_overflow()
     {
        let opt_start = 80 + 4 + PE_COFF_HEADER_LEN;
        let headers_end = opt_start + 112;
        let sec_end = (headers_end + 2 * PE_SECTION_HEADER_LEN) as u32;

        // 1) SectionAlignment / FileAlignment غير صالحة (صفر، غير قوة 2، أو FileAlignment > SectionAlignment)
        for (sec_align, file_align) in [
            (0u32, 0x200u32),
            (0x3000, 0x200),
            (0x1000, 0),
            (0x1000, 300),
            (0x200, 0x400),
        ] {
            let (mut pe, _) = build_pe_with_two_sections(
                (
                    b".text\0\0\0",
                    64,
                    0x1000,
                    32,
                    sec_end,
                    IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
                ),
                (
                    b".data\0\0\0",
                    64,
                    0x2000,
                    32,
                    sec_end + 32,
                    IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
                ),
            );
            pe[opt_start + 32..opt_start + 36].copy_from_slice(&sec_align.to_le_bytes());
            pe[opt_start + 36..opt_start + 40].copy_from_slice(&file_align.to_le_bytes());
            let coff = parse_pe_coff_header(&pe).unwrap();
            assert_eq!(
                coff.optional_header(&pe),
                Err(BinaryParseError::InvalidPeAlignment {
                    section_alignment: sec_align,
                    file_alignment: file_align,
                })
            );
        }

        // 2) SizeOfImage صفري أو غير محاذي لـ SectionAlignment يُرفض
        for bad_img_size in [0u32, 0x1500u32] {
            let (mut pe, _) = build_pe_with_two_sections(
                (
                    b".text\0\0\0",
                    64,
                    0x1000,
                    32,
                    sec_end,
                    IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
                ),
                (
                    b".data\0\0\0",
                    64,
                    0x2000,
                    32,
                    sec_end + 32,
                    IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
                ),
            );
            pe[opt_start + 56..opt_start + 60].copy_from_slice(&bad_img_size.to_le_bytes());
            let coff = parse_pe_coff_header(&pe).unwrap();
            assert_eq!(
                coff.optional_header(&pe),
                Err(BinaryParseError::InvalidSizeOfImage {
                    size_of_image: bad_img_size,
                    section_alignment: 0x1000,
                })
            );
        }

        // 3) NumberOfRvaAndSizes: فيضان * 8 أو بتر جدول دلائل البيانات يُرفض، بينما القيمة الصالحة تُقبل
        let (mut pe_rva_trunc, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x1000,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                sec_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        pe_rva_trunc[opt_start + 108..opt_start + 112].copy_from_slice(&1u32.to_le_bytes());
        let coff_trunc = parse_pe_coff_header(&pe_rva_trunc).unwrap();
        assert_eq!(
            coff_trunc.optional_header(&pe_rva_trunc),
            Err(BinaryParseError::Truncated)
        );
        pe_rva_trunc[opt_start + 108..opt_start + 112]
            .copy_from_slice(&0x2000_0000u32.to_le_bytes());
        assert_eq!(
            coff_trunc.optional_header(&pe_rva_trunc),
            Err(BinaryParseError::OffsetOverflow)
        );

        // 4) SizeOfHeaders = 0xFFFF_F001 مع 0 مقاطع يُرفض بـ OffsetOverflow ولا يتجاوزه العائد المبكر
        let mut zero_sec_overflow = vec![0u8; opt_start + 112 + 64];
        zero_sec_overflow[0..2].copy_from_slice(b"MZ");
        zero_sec_overflow[60..64].copy_from_slice(&80u32.to_le_bytes());
        zero_sec_overflow[80..84].copy_from_slice(b"PE\0\0");
        zero_sec_overflow[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
        zero_sec_overflow[86..88].copy_from_slice(&0u16.to_le_bytes());
        zero_sec_overflow[100..102].copy_from_slice(&112u16.to_le_bytes());
        write_valid_optional_header(
            &mut zero_sec_overflow,
            opt_start,
            &PeOptionalHeader {
                format: PeFormat::Pe32Plus,
                section_alignment: 0x1000,
                file_alignment: 0x200,
                size_of_image: 0x4000,
                size_of_headers: 0xFFFF_F001,
                number_of_rva_and_sizes: 0,
            },
        );
        let coff_zero_ov = parse_pe_coff_header(&zero_sec_overflow).unwrap();
        assert_eq!(
            parse_pe_section_headers(&zero_sec_overflow, &coff_zero_ov),
            Err(PeSectionError::Parse(BinaryParseError::OffsetOverflow))
        );

        // 5) SizeOfHeaders أصغر من section_table_end يُرفض في parse_pe_section_headers
        let (mut small_soh, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x1000,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                sec_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        small_soh[opt_start + 60..opt_start + 64]
            .copy_from_slice(&(headers_end as u32).to_le_bytes());
        let coff_small = parse_pe_coff_header(&small_soh).unwrap();
        assert_eq!(
            parse_pe_section_headers(&small_soh, &coff_small),
            Err(PeSectionError::Parse(
                BinaryParseError::InvalidSizeOfHeaders {
                    size_of_headers: headers_end as u32,
                    min_headers: sec_end as usize,
                    file_len: small_soh.len(),
                }
            ))
        );

        // 6) VirtualAddress غير محاذٍ لـ SectionAlignment يُرفض بـ UnalignedVirtualAddress
        let (unaligned_va, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x1200,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                sec_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        let coff_unaligned = parse_pe_coff_header(&unaligned_va).unwrap();
        assert_eq!(
            parse_pe_section_headers(&unaligned_va, &coff_unaligned),
            Err(PeSectionError::UnalignedVirtualAddress {
                index: 0,
                virtual_address: 0x1200,
                section_alignment: 0x1000,
            })
        );

        // 7) مقطع يتجاوز SizeOfImage يُرفض بـ VirtualRangeExceedsSizeOfImage
        let (mut exceeds_image, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x1000,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                0x1001,
                0x2000,
                32,
                sec_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        exceeds_image[opt_start + 56..opt_start + 60].copy_from_slice(&0x3000u32.to_le_bytes());
        let coff_exceeds = parse_pe_coff_header(&exceeds_image).unwrap();
        assert_eq!(
            parse_pe_section_headers(&exceeds_image, &coff_exceeds),
            Err(PeSectionError::VirtualRangeExceedsSizeOfImage {
                index: 1,
                virtual_end: 0x3001,
                size_of_image: 0x3000,
            })
        );
    }

    #[test]
    fn pe_optional_header_enforces_microsoft_file_alignment_and_size_of_image_header_bounds() {
        let opt_start = 80 + 4 + PE_COFF_HEADER_LEN;
        let headers_end = opt_start + 112;
        let sec_end = (headers_end + 2 * PE_SECTION_HEADER_LEN) as u32;

        // 1) FileAlignment خارج 512..=65536 عند SectionAlignment >= 0x1000، أو لا يساوي SectionAlignment عند < 0x1000
        for (sec_align, file_align) in [
            (0x1000u32, 0x100u32), // < 512 مع SectionAlignment >= 0x1000
            (0x2_0000, 0x2_0000),  // > 65536 مع SectionAlignment >= 0x1000
            (0x2_0000, 0x100),     // < 512 مع SectionAlignment >= 0x1000
            (0x200, 0x100), // FileAlignment != SectionAlignment عندما SectionAlignment < 0x1000
            (0x800, 0x200), // FileAlignment != SectionAlignment عندما SectionAlignment < 0x1000
        ] {
            let (mut pe, _) = build_pe_with_two_sections(
                (
                    b".text\0\0\0",
                    64,
                    0x1000,
                    32,
                    sec_end,
                    IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
                ),
                (
                    b".data\0\0\0",
                    64,
                    0x2000,
                    32,
                    sec_end + 32,
                    IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
                ),
            );
            pe[opt_start + 32..opt_start + 36].copy_from_slice(&sec_align.to_le_bytes());
            pe[opt_start + 36..opt_start + 40].copy_from_slice(&file_align.to_le_bytes());
            pe[opt_start + 56..opt_start + 60]
                .copy_from_slice(&(sec_align.max(0x1_0000) * 2).to_le_bytes());
            let coff = parse_pe_coff_header(&pe).unwrap();
            assert_eq!(
                coff.optional_header(&pe),
                Err(BinaryParseError::InvalidPeAlignment {
                    section_alignment: sec_align,
                    file_alignment: file_align,
                }),
                "expected InvalidPeAlignment for ({sec_align:#x}, {file_align:#x})"
            );
        }

        // الحدود الصالحة: FileAlignment == 512، FileAlignment == 65536، و sub-page متساويان (0x100, 0x100)
        for (sec_align, file_align, img_size) in [
            (0x1000u32, 0x200u32, 0x1_0000u32),
            (0x2_0000, 0x1_0000, 0x4_0000),
            (0x100, 0x100, 0x1_0000),
        ] {
            let (mut pe, _) = build_pe_with_two_sections(
                (
                    b".text\0\0\0",
                    64,
                    0x1000,
                    32,
                    sec_end,
                    IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
                ),
                (
                    b".data\0\0\0",
                    64,
                    0x2000,
                    32,
                    sec_end + 32,
                    IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
                ),
            );
            pe[opt_start + 32..opt_start + 36].copy_from_slice(&sec_align.to_le_bytes());
            pe[opt_start + 36..opt_start + 40].copy_from_slice(&file_align.to_le_bytes());
            pe[opt_start + 56..opt_start + 60].copy_from_slice(&img_size.to_le_bytes());
            let coff = parse_pe_coff_header(&pe).unwrap();
            assert!(
                coff.optional_header(&pe).is_ok(),
                "expected valid alignments ({sec_align:#x}, {file_align:#x})"
            );
        }

        // 2) SizeOfHeaders > SizeOfImage و header_pages_end > SizeOfImage يُرفضان
        let (mut soh_exceeds_img, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x2000,
                32,
                0x1500,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x3000,
                32,
                0x1520,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        soh_exceeds_img.resize(0x2000, 0);
        // SizeOfImage = 0x1000 < SizeOfHeaders = 0x1500
        soh_exceeds_img[opt_start + 56..opt_start + 60].copy_from_slice(&0x1000u32.to_le_bytes());
        soh_exceeds_img[opt_start + 60..opt_start + 64].copy_from_slice(&0x1500u32.to_le_bytes());
        let coff = parse_pe_coff_header(&soh_exceeds_img).unwrap();
        assert_eq!(
            coff.optional_header(&soh_exceeds_img),
            Err(BinaryParseError::InvalidSizeOfHeaders {
                size_of_headers: 0x1500,
                min_headers: headers_end,
                file_len: soh_exceeds_img.len(),
            })
        );

        // sub-page SectionAlignment = 0x200 مع SizeOfImage = 0x800 و SizeOfHeaders = 0x400:
        // SizeOfHeaders <= SizeOfImage لكن header_pages_end (0x1000) > SizeOfImage (0x800)
        let (mut header_pages_exceeds_img, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x1000,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                sec_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        header_pages_exceeds_img[opt_start + 32..opt_start + 36]
            .copy_from_slice(&0x200u32.to_le_bytes());
        header_pages_exceeds_img[opt_start + 36..opt_start + 40]
            .copy_from_slice(&0x200u32.to_le_bytes());
        header_pages_exceeds_img[opt_start + 56..opt_start + 60]
            .copy_from_slice(&0x800u32.to_le_bytes());
        header_pages_exceeds_img[opt_start + 60..opt_start + 64]
            .copy_from_slice(&0x400u32.to_le_bytes());
        let coff_hpe = parse_pe_coff_header(&header_pages_exceeds_img).unwrap();
        assert_eq!(
            coff_hpe.optional_header(&header_pages_exceeds_img),
            Err(BinaryParseError::InvalidSizeOfHeaders {
                size_of_headers: 0x400,
                min_headers: headers_end,
                file_len: header_pages_exceeds_img.len(),
            })
        );
    }

    #[test]
    fn pe_section_headers_validate_zero_extent_rvas_unconditionally_and_clear_out_on_err() {
        let opt_start = 80 + 4 + PE_COFF_HEADER_LEN;
        let headers_end = opt_start + 112;
        let sec_end = (headers_end + 2 * PE_SECTION_HEADER_LEN) as u32;

        // 1) مقطع صفري الامتداد (virtual_size == 0 && size_of_raw_data == 0) متداخل مع صفحة الترويسات
        let (zero_ext_header_overlap, _) = build_pe_with_two_sections(
            (b".empty\0\0", 0, 0x0000, 0, 0, IMAGE_SCN_MEM_READ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        let coff = parse_pe_coff_header(&zero_ext_header_overlap).unwrap();
        assert_eq!(
            parse_pe_section_headers(&zero_ext_header_overlap, &coff),
            Err(PeSectionError::VirtualHeaderOverlap { index: 0 })
        );

        // 2) مقطع صفري الامتداد غير محاذٍ لـ SectionAlignment
        let (zero_ext_unaligned, _) = build_pe_with_two_sections(
            (b".empty\0\0", 0, 0x1200, 0, 0, IMAGE_SCN_MEM_READ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        let coff = parse_pe_coff_header(&zero_ext_unaligned).unwrap();
        assert_eq!(
            parse_pe_section_headers(&zero_ext_unaligned, &coff),
            Err(PeSectionError::UnalignedVirtualAddress {
                index: 0,
                virtual_address: 0x1200,
                section_alignment: 0x1000,
            })
        );

        // 3) مقطع صفري الامتداد يتجاوز SizeOfImage (0x1_0000)
        let (zero_ext_oob, _) = build_pe_with_two_sections(
            (b".empty\0\0", 0, 0x2_0000, 0, 0, IMAGE_SCN_MEM_READ),
            (
                b".data\0\0\0",
                64,
                0x2000,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        let coff = parse_pe_coff_header(&zero_ext_oob).unwrap();
        assert_eq!(
            parse_pe_section_headers(&zero_ext_oob, &coff),
            Err(PeSectionError::VirtualRangeExceedsSizeOfImage {
                index: 0,
                virtual_end: 0x2_0000,
                size_of_image: 0x1_0000,
            })
        );

        // 4) مقطعان صفريا الامتداد محاذيان وداخل SizeOfImage ينجحان دون تصادم صفحي
        let (zero_ext_valid, _) = build_pe_with_two_sections(
            (b".empty0\0", 0, 0x1000, 0, 0, IMAGE_SCN_MEM_READ),
            (b".empty1\0", 0, 0x1000, 0, 0, IMAGE_SCN_MEM_READ),
        );
        let coff = parse_pe_coff_header(&zero_ext_valid).unwrap();
        let mut out = Vec::with_capacity(8);
        let mut scratch = HeaderParseScratch::with_capacity(8);
        assert_eq!(
            parse_pe_section_headers_into(&zero_ext_valid, &coff, &mut out, &mut scratch),
            Ok(())
        );
        assert_eq!(out.len(), 2);
        let cap_before = out.capacity();

        // 5) خطأ في منتصف الحلقة (W^X على المقطع الثاني) وخطأ بعد الحلقة (OverlappingSections)
        //    يُفرّغان out تلقائيًا مع الحفاظ على السعة المحجوزة
        let (mid_loop_rwx, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x1000,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".rwx\0\0\0\0",
                64,
                0x2000,
                32,
                sec_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE,
            ),
        );
        let coff_rwx = parse_pe_coff_header(&mid_loop_rwx).unwrap();
        assert_eq!(
            parse_pe_section_headers_into(&mid_loop_rwx, &coff_rwx, &mut out, &mut scratch),
            Err(PeSectionError::WritableExecutableSection { index: 1 })
        );
        assert!(out.is_empty(), "out must be cleared on mid-loop Err");
        assert_eq!(out.capacity(), cap_before);

        let (post_loop_overlap, _) = build_pe_with_two_sections(
            (
                b".text\0\0\0",
                64,
                0x1000,
                32,
                sec_end,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            ),
            (
                b".data\0\0\0",
                64,
                0x1000,
                32,
                sec_end + 32,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            ),
        );
        let coff_ov = parse_pe_coff_header(&post_loop_overlap).unwrap();
        assert_eq!(
            parse_pe_section_headers_into(&post_loop_overlap, &coff_ov, &mut out, &mut scratch),
            Err(PeSectionError::OverlappingSections {
                first_index: 0,
                second_index: 1,
            })
        );
        assert!(out.is_empty(), "out must be cleared on post-loop Err");
        assert_eq!(out.capacity(), cap_before);
    }
}
