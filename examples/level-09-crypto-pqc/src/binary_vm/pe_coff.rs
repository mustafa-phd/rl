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
///    ورفض أي مقطع يبدأ ضمن صفحات الترويسات (`page_start < header_pages_end`) دون استثناء
///    (حتى عندما يكون `mapped_size == 0`)،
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
#[path = "pe_coff_tests.rs"]
mod tests;
