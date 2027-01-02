//! بدائيات فحص الحدود والقراءة الثنائية المحصَّنة (صفرية النسخ وبلا `unsafe` أو `panic!`)
//! لمحلّل `ELF64` وفحص نطاقات الصفحات.

use super::elf64::{ELF64_HEADER_LEN, ELF64_PHDR_MIN_SIZE, ELF64_SHDR_MIN_SIZE};

struct ShstrndxReason(u16);

impl core::fmt::Display for ShstrndxReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0 == 0 {
            f.write_str(
                "must be 0 / SHN_UNDEF, < shdr[0].sh_size, or 0xFFFF / SHN_XINDEX when e_shnum == 0",
            )
        } else {
            write!(f, "must be < e_shnum {}", self.0)
        }
    }
}

/// أخطاء تحليل الصيغ الثنائية (`ELF64`) دون أي `panic!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BinaryParseError {
    #[error("truncated binary header")]
    Truncated,
    #[error("invalid binary magic signature")]
    InvalidMagic,
    #[error("unsupported ELF class: {0}")]
    UnsupportedClass(u8),
    #[error("invalid ELF endianness: {0}")]
    InvalidEndianness(u8),
    #[error("unsupported ELF ident version: {0}")]
    UnsupportedVersion(u8),
    #[error("unsupported ELF header version: {0}")]
    UnsupportedHeaderVersion(u32),
    #[error("invalid ELF64 header size {0} (expected {ELF64_HEADER_LEN})")]
    InvalidHeaderSize(u16),
    #[error("invalid ELF64 program header entry size {0} (expected {ELF64_PHDR_MIN_SIZE})")]
    InvalidProgramHeaderSize(u16),
    #[error("invalid ELF64 section header entry size {0} (minimum {ELF64_SHDR_MIN_SIZE})")]
    InvalidSectionHeaderSize(u16),
    #[error("invalid ELF64 e_shnum {0} (must be < 0xFF00 / SHN_LORESERVE)")]
    InvalidSectionCount(u16),
    #[error("invalid ELF64 e_shstrndx {shstrndx} ({})", ShstrndxReason(*.shnum))]
    InvalidSectionStringIndex { shstrndx: u16, shnum: u16 },
    #[error("ELF64 table overlaps fixed header region")]
    OverlappingHeaderRegion,
    #[error("binary offset or size arithmetic overflow")]
    OffsetOverflow,
    #[error("binary offset or region out of bounds")]
    OutOfBounds,
}

/// حجم الصفحة الافتراضية الأساسي (4 KiB) لعزل شرائح `ELF64`
/// وفرض سياسة `W^X` على مستوى الصفحة.
pub const PAGE_SIZE_4K: u64 = 0x1000;

/// نطاق صفحات افتراضية نصف مفتوح `[page_start, page_end)` بمضاعفات 4 KiB مرتبط بفهرس المدخل.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PageInterval {
    pub(crate) page_start: u64,
    pub(crate) page_end: u64,
    pub(crate) index: usize,
}

/// مخزن عمل مؤقت مُعتَّم قابل لإعادة الاستخدام لنطاقات صفحات 4 KiB أثناء تحليل ترويسات
/// `ELF64` عبر [`super::parse_elf64_program_headers_into`]، مع إبقاء تمثيل `PageInterval` داخليًا.
#[derive(Debug, Default)]
pub struct HeaderParseScratch {
    page_intervals: Vec<PageInterval>,
}

impl HeaderParseScratch {
    /// ينشئ مخزن عمل فارغًا دون تخصيص فوري على الكومة.
    pub const fn new() -> Self {
        Self {
            page_intervals: Vec::new(),
        }
    }

    /// ينشئ مخزن عمل بسعة مبدئية لـ `capacity` نطاق صفحة لتفادي إعادة التخصيص في المسار الساخن.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            page_intervals: Vec::with_capacity(capacity),
        }
    }

    pub(crate) fn page_intervals_mut(&mut self) -> &mut Vec<PageInterval> {
        &mut self.page_intervals
    }
}

/// حارس RAII صفري التكلفة لمخزن إخراج `Vec<T>` قابل لإعادة الاستخدام:
/// يفرّغ المخزن عند الإنشاء، وإذا غادرت الدالة عبر أي مسار خطأ (أو عودة مبكرة)
/// دون استدعاء [`Self::commit`] يفرّغ المخزن تلقائيًا داخل `Drop` مع الحفاظ على السعة المحجوزة (`capacity`).
pub(crate) struct ClearOnDropVec<'a, T> {
    vec: &'a mut Vec<T>,
    committed: bool,
}

impl<'a, T> ClearOnDropVec<'a, T> {
    pub(crate) fn new(vec: &'a mut Vec<T>) -> Self {
        vec.clear();
        Self {
            vec,
            committed: false,
        }
    }

    pub(crate) fn reserve(&mut self, additional: usize) {
        self.vec.reserve(additional);
    }

    pub(crate) fn push(&mut self, value: T) {
        self.vec.push(value);
    }

    pub(crate) fn commit(mut self) {
        self.committed = true;
    }
}

impl<T> Drop for ClearOnDropVec<'_, T> {
    fn drop(&mut self) {
        if !self.committed {
            self.vec.clear();
        }
    }
}

/// أخطاء التحقق الموحّد من نطاقات صفحات 4 KiB (فيضان العنوان الافتراضي أو تداخل صفحي).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PageIntervalError {
    VirtualAddressOverflow {
        index: usize,
    },
    Overlap {
        first_index: usize,
        second_index: usize,
    },
}

/// يحسب نطاق صفحات 4 KiB النصف مفتوح `[page_start, page_end)` لمدخل افتراضي `[vaddr, vaddr + size)`.
///
/// يتحقق دائمًا من عدم فيضان `vaddr + size`؛ وإذا كان `size == 0` يعيد `Ok(None)` دون إدراج صفحة.
/// وإلا يقرّب البداية للأسفل والنهاية للأعلى إلى مضاعفات [`PAGE_SIZE_4K`] مع رفض أي فيضان عددي.
pub(crate) fn page_interval_4k(
    vaddr: u64,
    size: u64,
    index: usize,
) -> Result<Option<PageInterval>, PageIntervalError> {
    let vaddr_end = vaddr
        .checked_add(size)
        .ok_or(PageIntervalError::VirtualAddressOverflow { index })?;
    if size == 0 {
        return Ok(None);
    }
    let page_start = vaddr & !(PAGE_SIZE_4K - 1);
    let page_end = vaddr_end
        .checked_next_multiple_of(PAGE_SIZE_4K)
        .ok_or(PageIntervalError::VirtualAddressOverflow { index })?;
    Ok(Some(PageInterval {
        page_start,
        page_end,
        index,
    }))
}

/// يفرز نطاقات صفحات 4 KiB ويتحقق من عدم تداخل أي نطاقين في الفضاء الافتراضي
/// (بما يمنع كسر سياسة `W^X` على مستوى الصفحة بين شريحتين مختلفتين)،
/// مع تطبيع الفهرسين المُعادَين إلى `(min, max)` عند اكتشاف التداخل.
pub(crate) fn validate_disjoint_page_intervals(
    intervals: &mut [PageInterval],
) -> Result<(), PageIntervalError> {
    intervals.sort_unstable();
    for pair in intervals.windows(2) {
        if let [first, second] = pair
            && second.page_start < first.page_end
        {
            return Err(PageIntervalError::Overlap {
                first_index: first.index.min(second.index),
                second_index: first.index.max(second.index),
            });
        }
    }
    Ok(())
}

/// يقتطع منطقة ثنائية صفري النسخ بحساب `count * entry_size` و `offset + len`
/// عبر `checked_mul` و `usize::try_from` و `checked_add` و `slice::get`.
pub fn slice_checked_region(
    raw: &[u8],
    offset: u64,
    count: u64,
    entry_size: u64,
) -> Result<&[u8], BinaryParseError> {
    let byte_len_u64 = count
        .checked_mul(entry_size)
        .ok_or(BinaryParseError::OffsetOverflow)?;
    let start = usize::try_from(offset).map_err(|_| BinaryParseError::OffsetOverflow)?;
    let byte_len = usize::try_from(byte_len_u64).map_err(|_| BinaryParseError::OffsetOverflow)?;
    checked_slice(raw, start, byte_len)
}

/// يقتطع شريحة `[start..start + len]` مع التحقق من عدم فيضان الجمع ومن حدود الشريحة.
pub(crate) fn checked_slice(
    raw: &[u8],
    start: usize,
    len: usize,
) -> Result<&[u8], BinaryParseError> {
    let end = start
        .checked_add(len)
        .ok_or(BinaryParseError::OffsetOverflow)?;
    raw.get(start..end).ok_or(BinaryParseError::OutOfBounds)
}

/// يقرأ مصفوفة ثابتة الحجم `[u8; N]` بدءًا من `offset` دون أي فهرسة مباشرة.
fn read_bytes<const N: usize>(slice: &[u8], offset: usize) -> Result<[u8; N], BinaryParseError> {
    let end = offset.checked_add(N).ok_or(BinaryParseError::Truncated)?;
    slice
        .get(offset..end)
        .ok_or(BinaryParseError::Truncated)?
        .try_into()
        .map_err(|_| BinaryParseError::Truncated)
}

/// ترتيب البايتات في ترويسات وجداول الصيغ الثنائية (`ELF64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endianness {
    /// البايت الأقل أهمية أولًا (`ELFDATA2LSB`).
    Little,
    /// البايت الأكثر أهمية أولًا (`ELFDATA2MSB`).
    Big,
}

/// يقرأ `u16` بترتيب بايتات محدد ([`Endianness::Little`] أو [`Endianness::Big`]).
pub(crate) fn read_u16_endian(
    slice: &[u8],
    offset: usize,
    endianness: Endianness,
) -> Result<u16, BinaryParseError> {
    let bytes = read_bytes(slice, offset)?;
    Ok(match endianness {
        Endianness::Little => u16::from_le_bytes(bytes),
        Endianness::Big => u16::from_be_bytes(bytes),
    })
}

/// يقرأ `u32` بترتيب بايتات محدد ([`Endianness::Little`] أو [`Endianness::Big`]).
pub(crate) fn read_u32_endian(
    slice: &[u8],
    offset: usize,
    endianness: Endianness,
) -> Result<u32, BinaryParseError> {
    let bytes = read_bytes(slice, offset)?;
    Ok(match endianness {
        Endianness::Little => u32::from_le_bytes(bytes),
        Endianness::Big => u32::from_be_bytes(bytes),
    })
}

/// يقرأ `u64` بترتيب بايتات محدد ([`Endianness::Little`] أو [`Endianness::Big`]).
pub(crate) fn read_u64_endian(
    slice: &[u8],
    offset: usize,
    endianness: Endianness,
) -> Result<u64, BinaryParseError> {
    let bytes = read_bytes(slice, offset)?;
    Ok(match endianness {
        Endianness::Little => u64::from_le_bytes(bytes),
        Endianness::Big => u64::from_be_bytes(bytes),
    })
}

#[cfg(test)]
#[path = "bounds_tests.rs"]
mod tests;
