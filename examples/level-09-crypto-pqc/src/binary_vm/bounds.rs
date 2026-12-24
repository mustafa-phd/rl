//! بدائيات فحص الحدود والقراءة الثنائية المحصَّنة (صفرية النسخ وبلا `unsafe` أو `panic!`)
//! المشتركة بين محلّلَي `ELF64` و `PE/COFF`.

use super::elf64::{ELF64_HEADER_LEN, ELF64_PHDR_MIN_SIZE, ELF64_SHDR_MIN_SIZE};
use super::pe_coff::PE_MAX_SECTIONS;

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

/// أخطاء تحليل الصيغ الثنائية (`ELF64` و `PE`) دون أي `panic!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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
    #[error(
        "PE/COFF NumberOfSections {0} exceeds practical Windows Loader cap ({PE_MAX_SECTIONS})"
    )]
    TooManySections(u16),
    #[error("unsupported PE OptionalHeader magic 0x{0:04x} (expected PE32 0x010b or PE32+ 0x020b)")]
    InvalidOptionalHeaderMagic(u16),
    #[error(
        "invalid PE alignments: SectionAlignment={section_alignment}, FileAlignment={file_alignment} (both must be powers of two; FileAlignment must be in 512..=65536 and <= SectionAlignment when SectionAlignment >= 0x1000, or equal to SectionAlignment when SectionAlignment < 0x1000)"
    )]
    InvalidPeAlignment {
        section_alignment: u32,
        file_alignment: u32,
    },
    #[error(
        "invalid PE SizeOfImage {size_of_image} (must be non-zero and a multiple of SectionAlignment {section_alignment})"
    )]
    InvalidSizeOfImage {
        size_of_image: u32,
        section_alignment: u32,
    },
    #[error(
        "invalid PE SizeOfHeaders {size_of_headers} (must satisfy {min_headers} <= SizeOfHeaders <= {file_len} and align_up_4k(SizeOfHeaders) <= SizeOfImage)"
    )]
    InvalidSizeOfHeaders {
        size_of_headers: u32,
        min_headers: usize,
        file_len: usize,
    },
    #[error("ELF64 or PE/COFF table overlaps fixed header region")]
    OverlappingHeaderRegion,
    #[error("binary offset or size arithmetic overflow")]
    OffsetOverflow,
    #[error("binary offset or region out of bounds")]
    OutOfBounds,
}

/// حجم الصفحة الافتراضية الأساسي (4 KiB) لعزل شرائح `ELF64` ومقاطع `PE/COFF`
/// وفرض سياسة `W^X` على مستوى الصفحة.
pub const PAGE_SIZE_4K: u64 = 0x1000;

/// حجم الصفحة الافتراضية الأساسي (4 KiB) بتمثيل `u32` لفضاء عناوين RVA ذي 32 بت في `PE/COFF`.
pub const PAGE_SIZE_4K_U32: u32 = 0x1000;

/// نطاق صفحات افتراضية نصف مفتوح `[page_start, page_end)` بمضاعفات 4 KiB مرتبط بفهرس المدخل.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PageInterval {
    pub(crate) page_start: u64,
    pub(crate) page_end: u64,
    pub(crate) index: usize,
}

/// مخزن عمل مؤقت مُعتَّم قابل لإعادة الاستخدام لنطاقات صفحات 4 KiB أثناء تحليل ترويسات
/// `ELF64` و `PE/COFF` عبر [`super::parse_elf64_program_headers_into`]
/// و [`super::parse_pe_section_headers_into`]، مع إبقاء تمثيل `PageInterval` داخليًا.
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

/// يحسب نطاق صفحات 4 KiB النصف مفتوح `[page_start, page_end)` لمدخل في فضاء عناوين 32 بت
/// (مثل عناوين RVA في `PE/COFF`) مع إجراء `checked_add` و `checked_next_multiple_of`
/// بدقة `u32` قبل التوسيع إلى [`PageInterval`]، مما يمنع فيضان التقريب عند `0xFFFF_F001..=0xFFFF_FFFF`.
pub(crate) fn page_interval_4k_u32(
    vaddr: u32,
    size: u32,
    index: usize,
) -> Result<Option<PageInterval>, PageIntervalError> {
    let vaddr_end = vaddr
        .checked_add(size)
        .ok_or(PageIntervalError::VirtualAddressOverflow { index })?;
    if size == 0 {
        return Ok(None);
    }
    let page_start = vaddr & !(PAGE_SIZE_4K_U32 - 1);
    let page_end = vaddr_end
        .checked_next_multiple_of(PAGE_SIZE_4K_U32)
        .ok_or(PageIntervalError::VirtualAddressOverflow { index })?;
    Ok(Some(PageInterval {
        page_start: u64::from(page_start),
        page_end: u64::from(page_end),
        index,
    }))
}

/// يفرز نطاقات صفحات 4 KiB ويتحقق من عدم تداخل أي نطاقين في الفضاء الافتراضي
/// (بما يمنع كسر سياسة `W^X` على مستوى الصفحة بين شريحتين أو مقطعين مختلفين)،
/// مع تطبيع الفهرسين المُعادَين إلى `(min, max)` عند اكتشاف التداخل.
pub(crate) fn validate_disjoint_page_intervals(
    intervals: &mut [PageInterval],
) -> Result<(), PageIntervalError> {
    intervals.sort_unstable();
    for pair in intervals.windows(2) {
        if pair[1].page_start < pair[0].page_end {
            return Err(PageIntervalError::Overlap {
                first_index: pair[0].index.min(pair[1].index),
                second_index: pair[0].index.max(pair[1].index),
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

/// يقرأ `u16` بترتيب Little-Endian من `slice` عند `offset`.
pub(crate) fn read_u16_le(slice: &[u8], offset: usize) -> Result<u16, BinaryParseError> {
    Ok(u16::from_le_bytes(read_bytes(slice, offset)?))
}

/// يقرأ `u32` بترتيب Little-Endian من `slice` عند `offset`.
pub(crate) fn read_u32_le(slice: &[u8], offset: usize) -> Result<u32, BinaryParseError> {
    Ok(u32::from_le_bytes(read_bytes(slice, offset)?))
}

/// يقرأ `u16` بترتيب بايتات محدد (`Little-Endian` أو `Big-Endian`).
pub(crate) fn read_u16_endian(
    slice: &[u8],
    offset: usize,
    is_little_endian: bool,
) -> Result<u16, BinaryParseError> {
    let bytes = read_bytes(slice, offset)?;
    Ok(if is_little_endian {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    })
}

/// يقرأ `u32` بترتيب بايتات محدد (`Little-Endian` أو `Big-Endian`).
pub(crate) fn read_u32_endian(
    slice: &[u8],
    offset: usize,
    is_little_endian: bool,
) -> Result<u32, BinaryParseError> {
    let bytes = read_bytes(slice, offset)?;
    Ok(if is_little_endian {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

/// يقرأ `u64` بترتيب بايتات محدد (`Little-Endian` أو `Big-Endian`).
pub(crate) fn read_u64_endian(
    slice: &[u8],
    offset: usize,
    is_little_endian: bool,
) -> Result<u64, BinaryParseError> {
    let bytes = read_bytes(slice, offset)?;
    Ok(if is_little_endian {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_slice_and_endian_readers_handle_bounds_and_overflow() {
        let data = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(checked_slice(&data, 2, 4), Ok(&data[2..6]));
        assert_eq!(
            checked_slice(&data, usize::MAX, 1),
            Err(BinaryParseError::OffsetOverflow)
        );
        assert_eq!(
            checked_slice(&data, 6, 4),
            Err(BinaryParseError::OutOfBounds)
        );

        assert_eq!(read_u16_le(&data, 0), Ok(0x0201));
        assert_eq!(read_u32_le(&data, 0), Ok(0x0403_0201));
        assert_eq!(read_u16_endian(&data, 0, true), Ok(0x0201));
        assert_eq!(read_u16_endian(&data, 0, false), Ok(0x0102));
        assert_eq!(read_u32_endian(&data, 0, true), Ok(0x0403_0201));
        assert_eq!(read_u32_endian(&data, 0, false), Ok(0x0102_0304));
        assert_eq!(read_u64_endian(&data, 0, true), Ok(0x0807_0605_0403_0201));
        assert_eq!(read_u64_endian(&data, 0, false), Ok(0x0102_0304_0506_0708));

        assert_eq!(read_u16_le(&data, 7), Err(BinaryParseError::Truncated));
        assert_eq!(
            read_u32_endian(&data, usize::MAX, true),
            Err(BinaryParseError::Truncated)
        );
        assert_eq!(
            read_u64_endian(&data, 1, false),
            Err(BinaryParseError::Truncated)
        );
    }

    #[test]
    fn page_interval_4k_and_disjoint_validator_enforce_bounds_overflow_and_wx_isolation() {
        // نطاق فارغ (size == 0) لا يُنتج صفحة لكنه ما زال يتحقق من عدم فيضان الجمع
        assert_eq!(page_interval_4k(0x40_0200, 0, 0), Ok(None));

        // نطاقان متلامسان على حدود 4 KiB ([0x1000, 0x2000) و [0x2000, 0x3000)) ينجحان حتى بلا ترتيب
        let p0 = page_interval_4k(0x1000, 0x1000, 0).unwrap().unwrap();
        let p1 = page_interval_4k(0x2000, 0x1000, 1).unwrap().unwrap();
        assert_eq!(
            p0,
            PageInterval {
                page_start: 0x1000,
                page_end: 0x2000,
                index: 0,
            }
        );
        let mut touching = [p1, p0];
        assert_eq!(validate_disjoint_page_intervals(&mut touching), Ok(()));

        // نطاقان منفصلان بالبايت (0x1100..0x1140 و 0x1200..0x1240) على نفس صفحة 4 KiB يُرفضان
        let same_a = page_interval_4k(0x1100, 0x40, 3).unwrap().unwrap();
        let same_b = page_interval_4k(0x1200, 0x40, 1).unwrap().unwrap();
        let mut same_page = [same_a, same_b];
        assert_eq!(
            validate_disjoint_page_intervals(&mut same_page),
            Err(PageIntervalError::Overlap {
                first_index: 1,
                second_index: 3,
            })
        );

        // فيضان vaddr + size وفيضان التقريب لأعلى مضاعف 4 KiB
        assert_eq!(
            page_interval_4k(u64::MAX - 10, 20, 2),
            Err(PageIntervalError::VirtualAddressOverflow { index: 2 })
        );
        assert_eq!(
            page_interval_4k(u64::MAX - 0xFFF, 1, 4),
            Err(PageIntervalError::VirtualAddressOverflow { index: 4 })
        );
    }

    #[test]
    fn page_interval_4k_u32_enforces_32bit_addition_and_page_rounding_bounds() {
        // نطاق فارغ (size == 0) لا يُنتج صفحة
        assert_eq!(page_interval_4k_u32(0xFFFF_F800, 0, 0), Ok(None));

        // آخر صفحة 4 KiB صالحة ضمن فضاء 32 بت ([0xFFFF_E000, 0xFFFF_F000)) تنجح
        assert_eq!(
            page_interval_4k_u32(0xFFFF_E000, 0x1000, 1),
            Ok(Some(PageInterval {
                page_start: 0xFFFF_E000,
                page_end: 0xFFFF_F000,
                index: 1,
            }))
        );

        // فيضان التقريب لأعلى مضاعف 4 KiB ضمن u32: 0xFFFF_F800 + 0x100 = 0xFFFF_F900 -> 0x1_0000_0000
        assert_eq!(
            page_interval_4k_u32(0xFFFF_F800, 0x100, 2),
            Err(PageIntervalError::VirtualAddressOverflow { index: 2 })
        );

        // أي نهاية في 0xFFFF_F001..=0xFFFF_FFFF تفيض عند التقريب لأعلى مضاعف 4 KiB في u32
        assert_eq!(
            page_interval_4k_u32(0xFFFF_F000, 1, 3),
            Err(PageIntervalError::VirtualAddressOverflow { index: 3 })
        );

        // فيضان الجمع نفسه في u32
        assert_eq!(
            page_interval_4k_u32(u32::MAX - 0x0F, 0x20, 4),
            Err(PageIntervalError::VirtualAddressOverflow { index: 4 })
        );
    }

    #[test]
    fn invalid_section_string_index_display_mentions_shn_xindex_when_shnum_is_zero() {
        let err_zero = BinaryParseError::InvalidSectionStringIndex {
            shstrndx: 1,
            shnum: 0,
        };
        let msg_zero = err_zero.to_string();
        assert!(msg_zero.contains("0 / SHN_UNDEF"));
        assert!(msg_zero.contains("< shdr[0].sh_size"));
        assert!(msg_zero.contains("0xFFFF / SHN_XINDEX"));
        assert!(msg_zero.contains("e_shnum == 0"));

        let err_nonzero = BinaryParseError::InvalidSectionStringIndex {
            shstrndx: 5,
            shnum: 3,
        };
        assert_eq!(
            err_nonzero.to_string(),
            "invalid ELF64 e_shstrndx 5 (must be < e_shnum 3)"
        );
    }

    #[test]
    fn invalid_program_header_size_display_reports_expected_56() {
        let msg = BinaryParseError::InvalidProgramHeaderSize(64).to_string();
        assert!(msg.contains("(expected 56)"), "unexpected message: {msg}");
        assert_eq!(
            msg,
            "invalid ELF64 program header entry size 64 (expected 56)"
        );
    }

    #[test]
    fn clear_on_drop_vec_clears_uncommitted_entries_while_preserving_capacity() {
        let mut buf: Vec<u32> = Vec::with_capacity(8);
        buf.extend_from_slice(&[10, 20]);
        let initial_cap = buf.capacity();

        // عند المغادرة دون commit يُفرَّغ المخزن وتبقى السعة كما هي
        {
            let mut guard = ClearOnDropVec::new(&mut buf);
            guard.reserve(4);
            guard.push(1);
            guard.push(2);
        }
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), initial_cap);

        // عند استدعاء commit تُحفَظ المدخلات دون مسح
        {
            let mut guard = ClearOnDropVec::new(&mut buf);
            guard.push(42);
            guard.push(99);
            guard.commit();
        }
        assert_eq!(buf, vec![42, 99]);
        assert_eq!(buf.capacity(), initial_cap);
    }

    #[test]
    fn pe_alignment_and_size_of_headers_display_describe_microsoft_pe_rules() {
        let align_msg = BinaryParseError::InvalidPeAlignment {
            section_alignment: 0x1000,
            file_alignment: 0x100,
        }
        .to_string();
        assert!(align_msg.contains("512..=65536"), "unexpected: {align_msg}");
        assert!(
            align_msg.contains("SectionAlignment < 0x1000"),
            "unexpected: {align_msg}"
        );

        let soh_msg = BinaryParseError::InvalidSizeOfHeaders {
            size_of_headers: 0x2000,
            min_headers: 0x100,
            file_len: 0x3000,
        }
        .to_string();
        assert!(
            soh_msg.contains("SizeOfImage"),
            "unexpected message: {soh_msg}"
        );
    }
}
