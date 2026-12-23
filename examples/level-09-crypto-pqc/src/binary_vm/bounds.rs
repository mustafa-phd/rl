//! بدائيات فحص الحدود والقراءة الثنائية المحصَّنة (صفرية النسخ وبلا `unsafe` أو `panic!`)
//! المشتركة بين محلّلَي `ELF64` و `PE/COFF`.

use super::elf64::{ELF64_HEADER_LEN, ELF64_PHDR_MIN_SIZE, ELF64_SHDR_MIN_SIZE};
use super::pe_coff::PE_MAX_SECTIONS;

fn format_shstrndx_reason(shnum: u16) -> String {
    if shnum == 0 {
        "must be 0 / SHN_UNDEF when e_shnum == 0".to_string()
    } else {
        format!("must be < e_shnum {shnum}")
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
    #[error("invalid ELF64 program header entry size {0} (minimum {ELF64_PHDR_MIN_SIZE})")]
    InvalidProgramHeaderSize(u16),
    #[error("invalid ELF64 section header entry size {0} (minimum {ELF64_SHDR_MIN_SIZE})")]
    InvalidSectionHeaderSize(u16),
    #[error("invalid ELF64 e_shstrndx {shstrndx} ({})", format_shstrndx_reason(*.shnum))]
    InvalidSectionStringIndex { shstrndx: u16, shnum: u16 },
    #[error(
        "PE/COFF NumberOfSections {0} exceeds practical Windows Loader cap ({PE_MAX_SECTIONS})"
    )]
    TooManySections(u16),
    #[error("unsupported PE OptionalHeader magic 0x{0:04x} (expected PE32 0x010b or PE32+ 0x020b)")]
    InvalidOptionalHeaderMagic(u16),
    #[error("ELF64 or PE/COFF table overlaps fixed header region")]
    OverlappingHeaderRegion,
    #[error("binary offset or size arithmetic overflow")]
    OffsetOverflow,
    #[error("binary offset or region out of bounds")]
    OutOfBounds,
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
}
