//! محلّل صيغة `PE/COFF` الصفري النسخ (توقيع `MZ`/`PE\0\0`، ترويسة `COFF`، تمييز `PE32`/`PE32+`،
//! واقتطاع جدول المقاطع بحدود محمّل Windows).

pub use super::bounds::BinaryParseError;
use super::bounds::{checked_slice, read_u16_le, read_u32_le, slice_checked_region};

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

/// حقول ترويسة `COFF` (20 بايت) التالية مباشرةً بعد توقيع `PE\0\0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeCoffHeader {
    pub pe_offset: usize,
    pub machine: u16,
    pub number_of_sections: u16,
    pub size_of_optional_header: u16,
}

impl PeCoffHeader {
    /// يميّز بين `PE32` (`0x010B`) و `PE32+` (`0x020B`) من حقل `Magic` في بداية `OptionalHeader`
    /// بعد التحقق من عدم تداخل الترويسات ومن حدود الملف.
    pub fn optional_header_format(&self, raw: &[u8]) -> Result<PeFormat, BinaryParseError> {
        if self.pe_offset < PE_DOS_HEADER_MIN_LEN {
            return Err(BinaryParseError::OverlappingHeaderRegion);
        }
        let opt_start = self
            .pe_offset
            .checked_add(4)
            .and_then(|v| v.checked_add(PE_COFF_HEADER_LEN))
            .ok_or(BinaryParseError::OffsetOverflow)?;
        let opt_len = usize::from(self.size_of_optional_header);
        if opt_len < 2 {
            return Err(BinaryParseError::Truncated);
        }
        let opt = checked_slice(raw, opt_start, opt_len)?;
        let magic = read_u16_le(opt, 0)?;
        match magic {
            PE32_OPTIONAL_MAGIC => {
                if opt_len < PE32_OPTIONAL_HEADER_MIN_LEN {
                    return Err(BinaryParseError::Truncated);
                }
                Ok(PeFormat::Pe32)
            }
            PE32_PLUS_OPTIONAL_MAGIC => {
                if opt_len < PE32_PLUS_OPTIONAL_HEADER_MIN_LEN {
                    return Err(BinaryParseError::Truncated);
                }
                Ok(PeFormat::Pe32Plus)
            }
            other => Err(BinaryParseError::InvalidOptionalHeaderMagic(other)),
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

impl PeSectionHeader {
    /// يعيد `true` إذا انتهك المقطع سياسة `W^X` (`IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE`).
    pub const fn is_rwx(&self) -> bool {
        (self.characteristics & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE))
            == (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
    }
}

/// أخطاء فحص مداخل جدول مقاطع `PE/COFF` (`IMAGE_SECTION_HEADER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PeSectionError {
    #[error("{0}")]
    Parse(#[from] BinaryParseError),
    #[error("PE/COFF section[{index}] violates W^X (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)")]
    WritableExecutableSection { index: usize },
    #[error("PE/COFF section[{index}] raw file range out of bounds")]
    SectionOutOfBounds { index: usize },
}

/// يحلّل جميع مداخل `IMAGE_SECTION_HEADER` (40 بايت لكل مدخل) صفري النسخ دون `unsafe`،
/// ويتحقق من:
/// 1) صلاحية جدول المقاطع ضمن حدود الملف وسقف `PE_MAX_SECTIONS`،
/// 2) رفض أي مقطع ينتهك سياسة `W^X` (`IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE`)،
/// 3) أن نطاق البيانات الخام `pointer_to_raw_data..pointer_to_raw_data + size_of_raw_data`
///    يقع بالكامل داخل `raw` بلا فيضان عندما يكون `size_of_raw_data > 0`.
pub fn parse_pe_section_headers(
    raw: &[u8],
    coff: &PeCoffHeader,
) -> Result<Vec<PeSectionHeader>, PeSectionError> {
    let table = coff.section_table(raw)?;
    if coff.number_of_sections == 0 {
        return Ok(Vec::new());
    }

    let (entries, _) = table.as_chunks::<PE_SECTION_HEADER_LEN>();
    let mut out = Vec::with_capacity(usize::from(coff.number_of_sections));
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

        if section.is_rwx() {
            return Err(PeSectionError::WritableExecutableSection { index });
        }
        if section.size_of_raw_data > 0 {
            slice_checked_region(
                raw,
                u64::from(section.pointer_to_raw_data),
                1,
                u64::from(section.size_of_raw_data),
            )
            .map_err(|_| PeSectionError::SectionOutOfBounds { index })?;
        }

        out.push(section);
    }

    Ok(out)
}
