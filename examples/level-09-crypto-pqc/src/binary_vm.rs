//! الدرس 9.5: محلّلات الصيغ الثنائية المحصَّنة (`ELF64` و `PE`) وآلة بايت كود
//! محدودة الموارد (سقف الوقود `fuel`، سقف المكدس `MAX_STACK`، وحسابات `checked_*`)
//! تحت `#![forbid(unsafe_code)]` وبصفر تبعيات خارجية (`std` فقط).

use std::fmt;

/// الطول الثابت لترويسة `ELF64` بالبايت.
pub const ELF64_HEADER_LEN: usize = 64;

/// الحد الأدنى لحجم مدخل جدول ترويسات البرنامج (`Elf64_Phdr`) في `ELF64`.
pub const ELF64_PHDR_MIN_SIZE: u16 = 56;

/// الحد الأدنى لحجم مدخل جدول ترويسات المقاطع (`Elf64_Shdr`) في `ELF64`.
pub const ELF64_SHDR_MIN_SIZE: u16 = 64;

/// حجم الصفحة الافتراضية الأساسي (4 KiB) لعزل شرائح `PT_LOAD` وسياسة `W^X` على مستوى الصفحة.
pub const ELF64_PAGE_SIZE: u64 = 0x1000;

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

/// السقف الأقصى لعمق مكدس آلة البايت كود لمنع استنزاف الذاكرة أو فيضان المكدس.
pub const MAX_STACK: usize = 64;

/// السقف الأقصى لخلايا الذاكرة الخطية داخل آلة البايت كود (`[i64; MAX_MEM]`).
pub const MAX_MEM: usize = 16;

/// السقف الأقصى لعدد القيم التي يمكن إصدارها عبر `OP_HOST_EMIT` لمنع تضخم المخرجات.
pub const MAX_EMIT: usize = 16;

/// السقف الأقصى لطول برنامج البايت كود بالبايت لمنع استنزاف الذاكرة أو المعالج قبل فحص الوقود.
pub const MAX_CODE_LEN: usize = 4096;

/// صلاحية استدعاء المضيف `HostEmit` (لا توجد سلطة محيطة افتراضيًا).
pub const CAP_EMIT: u32 = 1 << 0;

/// تعليمة إيقاف التنفيذ وإرجاع أعلى قيمة في المكدس.
pub const OP_HALT: u8 = 0;

/// تعليمة دفع قيمة فورية `u8` (تُوسَّع إلى `i64`) إلى المكدس.
pub const OP_PUSH_U8: u8 = 1;

/// تعليمة جمع أعلى قيمتين في المكدس بحساب محمي من الفيضان (`checked_add`).
pub const OP_ADD: u8 = 2;

/// تعليمة دفع قيمة فورية `i64` (8 بايت بترتيب Little-Endian) إلى المكدس.
pub const OP_PUSH_I64: u8 = 3;

/// تعليمة طرح أعلى قيمتين في المكدس بحساب محمي من الفيضان (`checked_sub`).
pub const OP_SUB: u8 = 4;

/// تعليمة ضرب أعلى قيمتين في المكدس بحساب محمي من الفيضان (`checked_mul`).
pub const OP_MUL: u8 = 5;

/// تعليمة قفز غير مشروط إلى فهرس بايت `u8` داخل برنامج البايت كود.
pub const OP_JMP: u8 = 6;

/// تعليمة تخزين أعلى قيمة في المكدس داخل خلية الذاكرة الخطية `u8` (تخضع لسقف `MAX_MEM`).
pub const OP_STORE: u8 = 7;

/// تعليمة تحميل قيمة من خلية الذاكرة الخطية `u8` ودفعها إلى المكدس.
pub const OP_LOAD: u8 = 8;

/// تعليمة استدعاء مضيف لإصدار قيمة من المكدس (تتطلب صلاحية `CAP_EMIT` وتخضع لسقف `MAX_EMIT`).
pub const OP_HOST_EMIT: u8 = 9;

/// تعليمة قفز مشروط إلى فهرس بايت `u8` إذا كانت القيمة المسحوبة من المكدس تساوي صفرًا (`== 0`).
pub const OP_JZ: u8 = 10;

/// تعليمة قفز مشروط إلى فهرس بايت `u8` إذا كانت القيمة المسحوبة من المكدس لا تساوي صفرًا (`!= 0`).
pub const OP_JNZ: u8 = 11;

/// تعليمة قسمة صحيحة موقّعة (`a / b`) محمية من القسمة على صفر وفخ `i64::MIN / -1`.
pub const OP_DIV: u8 = 12;

/// نوع شريحة قابلة للتحميل في `Elf64_Phdr` (`PT_LOAD`).
pub const PT_LOAD: u32 = 1;

/// نوع شريحة صلاحيات المكدس في `Elf64_Phdr` (`PT_GNU_STACK`).
pub const PT_GNU_STACK: u32 = 0x6474_E551;

/// نوع شريحة إعادة التموضع للقراءة فقط في `Elf64_Phdr` (`PT_GNU_RELRO`).
pub const PT_GNU_RELRO: u32 = 0x6474_E552;

/// علم التنفيذ في `Elf64_Phdr::p_flags` (`PF_X`).
pub const PF_X: u32 = 1;

/// علم الكتابة في `Elf64_Phdr::p_flags` (`PF_W`).
pub const PF_W: u32 = 2;

/// علم القراءة في `Elf64_Phdr::p_flags` (`PF_R`).
pub const PF_R: u32 = 4;

/// أخطاء تحليل الصيغ الثنائية (`ELF64` و `PE`) دون أي `panic!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryParseError {
    Truncated,
    InvalidMagic,
    UnsupportedClass(u8),
    InvalidEndianness(u8),
    UnsupportedVersion(u8),
    UnsupportedHeaderVersion(u32),
    InvalidHeaderSize(u16),
    InvalidProgramHeaderSize(u16),
    InvalidSectionHeaderSize(u16),
    InvalidSectionStringIndex { shstrndx: u16, shnum: u16 },
    TooManySections(u16),
    InvalidOptionalHeaderMagic(u16),
    OverlappingHeaderRegion,
    OffsetOverflow,
    OutOfBounds,
}

impl fmt::Display for BinaryParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated binary header"),
            Self::InvalidMagic => f.write_str("invalid binary magic signature"),
            Self::UnsupportedClass(class) => write!(f, "unsupported ELF class: {class}"),
            Self::InvalidEndianness(endian) => write!(f, "invalid ELF endianness: {endian}"),
            Self::UnsupportedVersion(ver) => write!(f, "unsupported ELF ident version: {ver}"),
            Self::UnsupportedHeaderVersion(ver) => {
                write!(f, "unsupported ELF header version: {ver}")
            }
            Self::InvalidHeaderSize(sz) => {
                write!(
                    f,
                    "invalid ELF64 header size {sz} (expected {ELF64_HEADER_LEN})"
                )
            }
            Self::InvalidProgramHeaderSize(sz) => {
                write!(
                    f,
                    "invalid ELF64 program header entry size {sz} (minimum {ELF64_PHDR_MIN_SIZE})"
                )
            }
            Self::InvalidSectionHeaderSize(sz) => {
                write!(
                    f,
                    "invalid ELF64 section header entry size {sz} (minimum {ELF64_SHDR_MIN_SIZE})"
                )
            }
            Self::InvalidSectionStringIndex { shstrndx, shnum } => {
                if *shnum == 0 {
                    write!(
                        f,
                        "invalid ELF64 e_shstrndx {shstrndx} (must be 0 / SHN_UNDEF when e_shnum == 0)"
                    )
                } else {
                    write!(
                        f,
                        "invalid ELF64 e_shstrndx {shstrndx} (must be < e_shnum {shnum})"
                    )
                }
            }
            Self::TooManySections(count) => {
                write!(
                    f,
                    "PE/COFF NumberOfSections {count} exceeds practical Windows Loader cap ({PE_MAX_SECTIONS})"
                )
            }
            Self::InvalidOptionalHeaderMagic(magic) => {
                write!(
                    f,
                    "unsupported PE OptionalHeader magic 0x{magic:04x} (expected PE32 0x010b or PE32+ 0x020b)"
                )
            }
            Self::OverlappingHeaderRegion => {
                f.write_str("ELF64 or PE/COFF table overlaps fixed header region")
            }
            Self::OffsetOverflow => f.write_str("binary offset or size arithmetic overflow"),
            Self::OutOfBounds => f.write_str("binary offset or region out of bounds"),
        }
    }
}

impl std::error::Error for BinaryParseError {}

/// حقول أساسية مستخرجة صفري النسخ من ترويسة `ELF64` شاملةً `Program Headers` (رؤية المحمّل).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Header {
    pub is_little_endian: bool,
    pub e_type: u16,
    pub machine: u16,
    pub entry_point: u64,
    pub e_phoff: u64,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shoff: u64,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

impl Elf64Header {
    /// يقتطع شريحة جدول ترويسات البرنامج (`Program Header Table`) صفري النسخ
    /// مع التحقق من عدم تداخله مع ترويسة `ELF64` (`e_phoff >= 64`) ومن `e_phentsize >= 56`
    /// عند `e_phnum > 0` ومن حدود الملف.
    pub fn program_table<'a>(&self, raw: &'a [u8]) -> Result<&'a [u8], BinaryParseError> {
        if self.e_phnum == 0 {
            return Ok(&[]);
        }
        if self.e_phoff < ELF64_HEADER_LEN as u64 {
            return Err(BinaryParseError::OverlappingHeaderRegion);
        }
        if self.e_phentsize < ELF64_PHDR_MIN_SIZE {
            return Err(BinaryParseError::InvalidProgramHeaderSize(self.e_phentsize));
        }
        slice_checked_region(
            raw,
            self.e_phoff,
            u64::from(self.e_phnum),
            u64::from(self.e_phentsize),
        )
    }

    /// يقتطع شريحة جدول المقاطع (`Section Header Table`) صفري النسخ بعد التحقق
    /// من عدم تداخله مع ترويسة `ELF64` (`e_shoff >= 64`) ومن `e_shentsize >= 64`
    /// عند `e_shnum > 0` ومن عدم حدوث فيضان في `e_shnum * e_shentsize`.
    pub fn section_table<'a>(&self, raw: &'a [u8]) -> Result<&'a [u8], BinaryParseError> {
        if self.e_shnum == 0 {
            return Ok(&[]);
        }
        if self.e_shoff < ELF64_HEADER_LEN as u64 {
            return Err(BinaryParseError::OverlappingHeaderRegion);
        }
        if self.e_shentsize < ELF64_SHDR_MIN_SIZE {
            return Err(BinaryParseError::InvalidSectionHeaderSize(self.e_shentsize));
        }
        slice_checked_region(
            raw,
            self.e_shoff,
            u64::from(self.e_shnum),
            u64::from(self.e_shentsize),
        )
    }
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
    let end = start
        .checked_add(byte_len)
        .ok_or(BinaryParseError::OffsetOverflow)?;
    raw.get(start..end).ok_or(BinaryParseError::OutOfBounds)
}

/// يحلّل ترويسة `ELF64` (64 بايت) صفري النسخ ويتحقق من `EI_VERSION == 1`
/// و `e_version == 1` و `e_ehsize == 64` ومن حدود جدول `Program Headers` دون `unsafe` أو `panic!`.
pub fn parse_elf64_header(raw: &[u8]) -> Result<Elf64Header, BinaryParseError> {
    let hdr = raw
        .get(..ELF64_HEADER_LEN)
        .ok_or(BinaryParseError::Truncated)?;
    if hdr.get(0..4) != Some(b"\x7fELF".as_slice()) {
        return Err(BinaryParseError::InvalidMagic);
    }
    if hdr[4] != 2 {
        return Err(BinaryParseError::UnsupportedClass(hdr[4]));
    }
    let is_little_endian = match hdr[5] {
        1 => true,
        2 => false,
        other => return Err(BinaryParseError::InvalidEndianness(other)),
    };
    if hdr[6] != 1 {
        return Err(BinaryParseError::UnsupportedVersion(hdr[6]));
    }

    let read_u16 = |range: std::ops::Range<usize>| -> Result<u16, BinaryParseError> {
        let bytes: [u8; 2] = hdr
            .get(range)
            .ok_or(BinaryParseError::Truncated)?
            .try_into()
            .map_err(|_| BinaryParseError::Truncated)?;
        Ok(if is_little_endian {
            u16::from_le_bytes(bytes)
        } else {
            u16::from_be_bytes(bytes)
        })
    };

    let read_u32 = |range: std::ops::Range<usize>| -> Result<u32, BinaryParseError> {
        let bytes: [u8; 4] = hdr
            .get(range)
            .ok_or(BinaryParseError::Truncated)?
            .try_into()
            .map_err(|_| BinaryParseError::Truncated)?;
        Ok(if is_little_endian {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    };

    let read_u64 = |range: std::ops::Range<usize>| -> Result<u64, BinaryParseError> {
        let bytes: [u8; 8] = hdr
            .get(range)
            .ok_or(BinaryParseError::Truncated)?
            .try_into()
            .map_err(|_| BinaryParseError::Truncated)?;
        Ok(if is_little_endian {
            u64::from_le_bytes(bytes)
        } else {
            u64::from_be_bytes(bytes)
        })
    };

    let e_version = read_u32(20..24)?;
    if e_version != 1 {
        return Err(BinaryParseError::UnsupportedHeaderVersion(e_version));
    }
    let e_ehsize = read_u16(52..54)?;
    if e_ehsize != ELF64_HEADER_LEN as u16 {
        return Err(BinaryParseError::InvalidHeaderSize(e_ehsize));
    }

    let parsed = Elf64Header {
        is_little_endian,
        e_type: read_u16(16..18)?,
        machine: read_u16(18..20)?,
        entry_point: read_u64(24..32)?,
        e_phoff: read_u64(32..40)?,
        e_phentsize: read_u16(54..56)?,
        e_phnum: read_u16(56..58)?,
        e_shoff: read_u64(40..48)?,
        e_shentsize: read_u16(58..60)?,
        e_shnum: read_u16(60..62)?,
        e_shstrndx: read_u16(62..64)?,
    };

    if parsed.e_shstrndx != 0 && parsed.e_shstrndx >= parsed.e_shnum {
        return Err(BinaryParseError::InvalidSectionStringIndex {
            shstrndx: parsed.e_shstrndx,
            shnum: parsed.e_shnum,
        });
    }

    // التحقق الإجباري من حدود جدول Program Headers (رؤية المحمّل الفعلية في النواة)
    let _ = parsed.program_table(raw)?;
    Ok(parsed)
}

/// مدخل واحد محلَّل من جدول ترويسات البرنامج (`Elf64_Phdr` — 56 بايت).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64ProgramHeader {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

impl Elf64ProgramHeader {
    /// يعيد `true` إذا انتهكت الشريحة قاعدة `W^X` (قابلة للكتابة والتنفيذ معًا `PF_W | PF_X`،
    /// أو شريحة `PT_GNU_STACK` تحمل علم التنفيذ `PF_X` لأن المكدس قابل للكتابة دائمًا).
    pub fn is_rwx(&self) -> bool {
        (self.p_flags & (PF_W | PF_X)) == (PF_W | PF_X)
            || (self.p_type == PT_GNU_STACK && (self.p_flags & PF_X) != 0)
    }
}

/// أخطاء فحص مداخل `Elf64_Phdr` (ثوابت الأحجام وحدود الملف وسياسة `W^X`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhdrError {
    Parse(BinaryParseError),
    FileSizeExceedsMemSize {
        index: usize,
        filesz: u64,
        memsz: u64,
    },
    WritableExecutableSegment {
        index: usize,
        p_type: u32,
    },
    SegmentOutOfBounds {
        index: usize,
    },
    VirtualAddressOverflow {
        index: usize,
    },
    InvalidLoadAlignment {
        index: usize,
        p_offset: u64,
        p_vaddr: u64,
        p_align: u64,
    },
    OverlappingLoadSegments {
        first_index: usize,
        second_index: usize,
    },
}

impl fmt::Display for PhdrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "{e}"),
            Self::FileSizeExceedsMemSize {
                index,
                filesz,
                memsz,
            } => write!(
                f,
                "ELF64 phdr[{index}] violates p_filesz ({filesz}) <= p_memsz ({memsz})"
            ),
            Self::WritableExecutableSegment { index, p_type } => write!(
                f,
                "ELF64 phdr[{index}] (type=0x{p_type:x}) violates W^X (PF_W | PF_X)"
            ),
            Self::SegmentOutOfBounds { index } => {
                write!(f, "ELF64 phdr[{index}] file range out of bounds")
            }
            Self::VirtualAddressOverflow { index } => {
                write!(f, "ELF64 phdr[{index}] p_vaddr + p_memsz overflows u64")
            }
            Self::InvalidLoadAlignment {
                index,
                p_offset,
                p_vaddr,
                p_align,
            } => write!(
                f,
                "ELF64 PT_LOAD phdr[{index}] has invalid alignment p_align={p_align} (must be 0, 1, or a power of two with p_offset ({p_offset}) % p_align == p_vaddr ({p_vaddr}) % p_align)"
            ),
            Self::OverlappingLoadSegments {
                first_index,
                second_index,
            } => write!(
                f,
                "ELF64 PT_LOAD phdr[{first_index}] and phdr[{second_index}] overlap in virtual memory"
            ),
        }
    }
}

impl std::error::Error for PhdrError {}

/// يحلّل جميع مداخل `Elf64_Phdr` (56 بايت لكل مدخل) ويتحقق من الثوابت الأمنية التالية:
/// 1) `p_filesz <= p_memsz`،
/// 2) عدم فيضان `p_vaddr.checked_add(p_memsz)`،
/// 3) محاذاة `PT_LOAD` (أن تكون `p_align` قوة للعدد 2 مع `p_offset % p_align == p_vaddr % p_align` عند `p_align > 1`)،
/// 4) عدم تداخل شرائح `PT_LOAD` في الفضاء الافتراضي،
/// 5) أن نطاق الملف `p_offset..p_offset + p_filesz` يقع بالكامل داخل `raw` بلا فيضان،
/// 6) رفض أي شريحة تنتهك سياسة `W^X` (`PF_W | PF_X` معًا، سواء في `PT_LOAD` أو `PT_GNU_STACK`).
pub fn parse_elf64_program_headers(
    raw: &[u8],
    hdr: &Elf64Header,
) -> Result<Vec<Elf64ProgramHeader>, PhdrError> {
    let table = hdr.program_table(raw).map_err(PhdrError::Parse)?;
    if hdr.e_phnum == 0 {
        return Ok(Vec::new());
    }
    let entry_size = usize::from(hdr.e_phentsize);
    let is_le = hdr.is_little_endian;

    let read_u32 = |slice: &[u8], off: usize| -> Result<u32, PhdrError> {
        let bytes: [u8; 4] = slice
            .get(off..off + 4)
            .ok_or(PhdrError::Parse(BinaryParseError::Truncated))?
            .try_into()
            .map_err(|_| PhdrError::Parse(BinaryParseError::Truncated))?;
        Ok(if is_le {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    };

    let read_u64 = |slice: &[u8], off: usize| -> Result<u64, PhdrError> {
        let bytes: [u8; 8] = slice
            .get(off..off + 8)
            .ok_or(PhdrError::Parse(BinaryParseError::Truncated))?
            .try_into()
            .map_err(|_| PhdrError::Parse(BinaryParseError::Truncated))?;
        Ok(if is_le {
            u64::from_le_bytes(bytes)
        } else {
            u64::from_be_bytes(bytes)
        })
    };

    let mut out = Vec::with_capacity(usize::from(hdr.e_phnum));
    let mut load_ranges: Vec<(u64, u64, usize)> = Vec::new();
    for (index, entry) in table.chunks_exact(entry_size).enumerate() {
        let phdr = Elf64ProgramHeader {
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
            return Err(PhdrError::FileSizeExceedsMemSize {
                index,
                filesz: phdr.p_filesz,
                memsz: phdr.p_memsz,
            });
        }
        let vaddr_end = phdr
            .p_vaddr
            .checked_add(phdr.p_memsz)
            .ok_or(PhdrError::VirtualAddressOverflow { index })?;

        if phdr.p_type == PT_LOAD {
            let page_congruent =
                (phdr.p_offset % ELF64_PAGE_SIZE) == (phdr.p_vaddr % ELF64_PAGE_SIZE);
            let align_valid = phdr.p_align <= 1
                || (phdr.p_align.is_power_of_two()
                    && (phdr.p_offset % phdr.p_align) == (phdr.p_vaddr % phdr.p_align));
            if !page_congruent || !align_valid {
                return Err(PhdrError::InvalidLoadAlignment {
                    index,
                    p_offset: phdr.p_offset,
                    p_vaddr: phdr.p_vaddr,
                    p_align: phdr.p_align,
                });
            }
            if phdr.p_memsz > 0 {
                let page_start = phdr.p_vaddr & !(ELF64_PAGE_SIZE - 1);
                let page_end = vaddr_end
                    .checked_next_multiple_of(ELF64_PAGE_SIZE)
                    .ok_or(PhdrError::VirtualAddressOverflow { index })?;
                load_ranges.push((page_start, page_end, index));
            }
        }

        if phdr.is_rwx() {
            return Err(PhdrError::WritableExecutableSegment {
                index,
                p_type: phdr.p_type,
            });
        }
        if phdr.p_filesz > 0 {
            let start = usize::try_from(phdr.p_offset)
                .map_err(|_| PhdrError::SegmentOutOfBounds { index })?;
            let len = usize::try_from(phdr.p_filesz)
                .map_err(|_| PhdrError::SegmentOutOfBounds { index })?;
            let end = start
                .checked_add(len)
                .ok_or(PhdrError::SegmentOutOfBounds { index })?;
            if raw.get(start..end).is_none() {
                return Err(PhdrError::SegmentOutOfBounds { index });
            }
        }
        out.push(phdr);
    }

    load_ranges.sort_unstable();
    for pair in load_ranges.windows(2) {
        let (_prev_start, prev_end, prev_idx) = pair[0];
        let (next_start, _next_end, next_idx) = pair[1];
        if next_start < prev_end {
            return Err(PhdrError::OverlappingLoadSegments {
                first_index: prev_idx.min(next_idx),
                second_index: prev_idx.max(next_idx),
            });
        }
    }

    Ok(out)
}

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
        let opt_end = opt_start
            .checked_add(opt_len)
            .ok_or(BinaryParseError::OffsetOverflow)?;
        let opt = raw
            .get(opt_start..opt_end)
            .ok_or(BinaryParseError::OutOfBounds)?;
        let magic = u16::from_le_bytes([opt[0], opt[1]]);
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
    let off_bytes: [u8; 4] = raw
        .get(60..PE_DOS_HEADER_MIN_LEN)
        .ok_or(BinaryParseError::Truncated)?
        .try_into()
        .map_err(|_| BinaryParseError::Truncated)?;
    let pe_off = usize::try_from(u32::from_le_bytes(off_bytes))
        .map_err(|_| BinaryParseError::OffsetOverflow)?;
    if pe_off < PE_DOS_HEADER_MIN_LEN {
        return Err(BinaryParseError::OverlappingHeaderRegion);
    }
    let pe_end = pe_off
        .checked_add(4)
        .ok_or(BinaryParseError::OffsetOverflow)?;
    let sig = raw
        .get(pe_off..pe_end)
        .ok_or(BinaryParseError::OutOfBounds)?;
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
    let coff_end = coff_start
        .checked_add(PE_COFF_HEADER_LEN)
        .ok_or(BinaryParseError::OffsetOverflow)?;
    let coff = raw
        .get(coff_start..coff_end)
        .ok_or(BinaryParseError::OutOfBounds)?;

    let machine = u16::from_le_bytes(
        coff.get(0..2)
            .ok_or(BinaryParseError::Truncated)?
            .try_into()
            .map_err(|_| BinaryParseError::Truncated)?,
    );
    let number_of_sections = u16::from_le_bytes(
        coff.get(2..4)
            .ok_or(BinaryParseError::Truncated)?
            .try_into()
            .map_err(|_| BinaryParseError::Truncated)?,
    );
    if number_of_sections > PE_MAX_SECTIONS {
        return Err(BinaryParseError::TooManySections(number_of_sections));
    }
    let size_of_optional_header = u16::from_le_bytes(
        coff.get(16..18)
            .ok_or(BinaryParseError::Truncated)?
            .try_into()
            .map_err(|_| BinaryParseError::Truncated)?,
    );

    Ok(PeCoffHeader {
        pe_offset,
        machine,
        number_of_sections,
        size_of_optional_header,
    })
}

/// أخطاء تنفيذ آلة البايت كود المحصَّنة دون أي `panic!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmError {
    CodeTooLarge,
    OutOfFuel,
    StackOverflow,
    StackUnderflow,
    MemoryOutOfBounds,
    IntOverflow,
    DivisionByZero,
    CapabilityDenied,
    OutputLimitExceeded,
    BadOpcode,
    InvalidJumpTarget,
    MissingHalt,
}

impl fmt::Display for VmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CodeTooLarge => {
                write!(
                    f,
                    "bytecode VM program exceeded MAX_CODE_LEN ({MAX_CODE_LEN})"
                )
            }
            Self::OutOfFuel => f.write_str("bytecode VM exhausted fuel budget"),
            Self::StackOverflow => write!(f, "bytecode VM stack exceeded MAX_STACK ({MAX_STACK})"),
            Self::StackUnderflow => f.write_str("bytecode VM stack underflow"),
            Self::MemoryOutOfBounds => {
                write!(f, "bytecode VM memory access exceeded MAX_MEM ({MAX_MEM})")
            }
            Self::IntOverflow => f.write_str("bytecode VM integer arithmetic overflow"),
            Self::DivisionByZero => f.write_str("bytecode VM division by zero"),
            Self::CapabilityDenied => {
                f.write_str("bytecode VM hostcall denied (missing capability)")
            }
            Self::OutputLimitExceeded => {
                write!(f, "bytecode VM host output exceeded MAX_EMIT ({MAX_EMIT})")
            }
            Self::BadOpcode => f.write_str("bytecode VM encountered invalid opcode or operand"),
            Self::InvalidJumpTarget => f.write_str(
                "bytecode VM jump target is out of bounds or not an instruction boundary",
            ),
            Self::MissingHalt => f.write_str("bytecode VM reached end of code without Halt"),
        }
    }
}

impl std::error::Error for VmError {}

/// يتحقق سكونيًا قبل التنفيذ (وبصفر تخصيصات على الكومة `Heap`) من أن طول البرنامج لا يتجاوز
/// [`MAX_CODE_LEN`]، وأن جميع التعليمات مكتملة، وأن جميع أهداف القفز (`OP_JMP`، `OP_JZ`، `OP_JNZ`)
/// تقع داخل حدود البايت كود وتستهدف بداية تعليمة صالحة لا منتصف معامل فوري.
pub fn verify_jump_targets(code: &[u8]) -> Result<(), VmError> {
    if code.len() > MAX_CODE_LEN {
        return Err(VmError::CodeTooLarge);
    }

    let mut valid_offsets = [false; 256];
    let mut jump_targets = [false; 256];
    let mut ip = 0usize;

    while let Some(&op) = code.get(ip) {
        if let Some(slot) = valid_offsets.get_mut(ip) {
            *slot = true;
        }
        let width = match op {
            OP_HALT | OP_ADD | OP_SUB | OP_MUL | OP_DIV | OP_HOST_EMIT => 1,
            OP_PUSH_U8 | OP_STORE | OP_LOAD => 2,
            OP_JMP | OP_JZ | OP_JNZ => {
                let target_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                let target = usize::from(*code.get(target_idx).ok_or(VmError::BadOpcode)?);
                jump_targets[target] = true;
                2
            }
            OP_PUSH_I64 => 9,
            _ => return Err(VmError::BadOpcode),
        };
        let next = ip.checked_add(width).ok_or(VmError::BadOpcode)?;
        if next > code.len() {
            return Err(VmError::BadOpcode);
        }
        ip = next;
    }

    for (target, &referenced) in jump_targets.iter().enumerate() {
        if referenced && !valid_offsets[target] {
            return Err(VmError::InvalidJumpTarget);
        }
    }
    Ok(())
}

/// يشغّل برنامج بايت كود داخل آلة محصَّنة تتحقق سكونيًا من صحة التعليمات وأهداف القفز
/// عبر [`verify_jump_targets`] قبل التنفيذ، وتفرض سقف الوقود (`fuel`)،
/// وسقف المكدس (`MAX_STACK`)، والذاكرة الخطية المحدودة (`MAX_MEM`)،
/// وسقف مخرجات المضيف (`MAX_EMIT`)، واستدعاءات المضيف المقيَّدة بالصلاحيات (`caps`)،
/// والحسابات المحمية (`checked_*`).
///
/// **ملاحظة معمارية (مدى القفز):** معامل القفز في `OP_JMP`/`OP_JZ`/`OP_JNZ` من النوع `u8`،
/// مما يقيّد أهداف القفز بأول `256` بايت فقط (`<= 255`)؛ للبرامج الأكبر يلزم استخدام معامل
/// أوسع مثل `u16` (عنوان مطلق) أو `i32` (إزاحة نسبية).
///
/// يعيد `(top_of_stack, emitted_values)` عند الوصول إلى `OP_HALT`.
pub fn run_vm(code: &[u8], mut fuel: u32, caps: u32) -> Result<(i64, Vec<i64>), VmError> {
    verify_jump_targets(code)?;

    let mut stack: Vec<i64> = Vec::new();
    let mut mem = [0i64; MAX_MEM];
    let mut emitted: Vec<i64> = Vec::new();
    let mut ip: usize = 0;

    while let Some(&op) = code.get(ip) {
        fuel = fuel.checked_sub(1).ok_or(VmError::OutOfFuel)?;
        match op {
            OP_HALT => return Ok((stack.pop().ok_or(VmError::StackUnderflow)?, emitted)),
            OP_PUSH_U8 => {
                let imm_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                let imm = i64::from(*code.get(imm_idx).ok_or(VmError::BadOpcode)?);
                if stack.len() >= MAX_STACK {
                    return Err(VmError::StackOverflow);
                }
                stack.push(imm);
                ip = ip.checked_add(2).ok_or(VmError::BadOpcode)?;
            }
            OP_ADD => {
                let b = stack.pop().ok_or(VmError::StackUnderflow)?;
                let a = stack.pop().ok_or(VmError::StackUnderflow)?;
                stack.push(a.checked_add(b).ok_or(VmError::IntOverflow)?);
                ip = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
            }
            OP_PUSH_I64 => {
                let start = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                let end = ip.checked_add(9).ok_or(VmError::BadOpcode)?;
                let bytes: [u8; 8] = code
                    .get(start..end)
                    .ok_or(VmError::BadOpcode)?
                    .try_into()
                    .map_err(|_| VmError::BadOpcode)?;
                if stack.len() >= MAX_STACK {
                    return Err(VmError::StackOverflow);
                }
                stack.push(i64::from_le_bytes(bytes));
                ip = end;
            }
            OP_SUB => {
                let b = stack.pop().ok_or(VmError::StackUnderflow)?;
                let a = stack.pop().ok_or(VmError::StackUnderflow)?;
                stack.push(a.checked_sub(b).ok_or(VmError::IntOverflow)?);
                ip = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
            }
            OP_MUL => {
                let b = stack.pop().ok_or(VmError::StackUnderflow)?;
                let a = stack.pop().ok_or(VmError::StackUnderflow)?;
                stack.push(a.checked_mul(b).ok_or(VmError::IntOverflow)?);
                ip = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
            }
            OP_DIV => {
                let b = stack.pop().ok_or(VmError::StackUnderflow)?;
                let a = stack.pop().ok_or(VmError::StackUnderflow)?;
                if b == 0 {
                    return Err(VmError::DivisionByZero);
                }
                // checked_div يلتقط فخ i64::MIN / -1 دون SIGFPE أو panic!
                stack.push(a.checked_div(b).ok_or(VmError::IntOverflow)?);
                ip = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
            }
            OP_JMP => {
                let target_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                let target = usize::from(*code.get(target_idx).ok_or(VmError::BadOpcode)?);
                if target >= code.len() {
                    return Err(VmError::InvalidJumpTarget);
                }
                ip = target;
            }
            OP_JZ | OP_JNZ => {
                let target_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                let target = usize::from(*code.get(target_idx).ok_or(VmError::BadOpcode)?);
                if target >= code.len() {
                    return Err(VmError::InvalidJumpTarget);
                }
                let cond = stack.pop().ok_or(VmError::StackUnderflow)?;
                let take_jump = if op == OP_JZ { cond == 0 } else { cond != 0 };
                ip = if take_jump {
                    target
                } else {
                    ip.checked_add(2).ok_or(VmError::BadOpcode)?
                };
            }
            OP_STORE => {
                let slot_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                let slot = usize::from(*code.get(slot_idx).ok_or(VmError::BadOpcode)?);
                let val = stack.pop().ok_or(VmError::StackUnderflow)?;
                *mem.get_mut(slot).ok_or(VmError::MemoryOutOfBounds)? = val;
                ip = ip.checked_add(2).ok_or(VmError::BadOpcode)?;
            }
            OP_LOAD => {
                let slot_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                let slot = usize::from(*code.get(slot_idx).ok_or(VmError::BadOpcode)?);
                if stack.len() >= MAX_STACK {
                    return Err(VmError::StackOverflow);
                }
                let val = *mem.get(slot).ok_or(VmError::MemoryOutOfBounds)?;
                stack.push(val);
                ip = ip.checked_add(2).ok_or(VmError::BadOpcode)?;
            }
            OP_HOST_EMIT => {
                if (caps & CAP_EMIT) == 0 {
                    return Err(VmError::CapabilityDenied);
                }
                let val = stack.pop().ok_or(VmError::StackUnderflow)?;
                if emitted.len() >= MAX_EMIT {
                    return Err(VmError::OutputLimitExceeded);
                }
                emitted.push(val);
                ip = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
            }
            _ => return Err(VmError::BadOpcode),
        }
    }

    Err(VmError::MissingHalt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_elf64_le() -> Vec<u8> {
        // 64 (header) + 56 (1 Program Header) + 128 (2 Section Headers) = 248 bytes
        let mut elf = vec![0u8; 248];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // Little-Endian
        elf[6] = 1; // EI_VERSION = 1
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (PIE)
        elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // x86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version = EV_CURRENT (1)
        elf[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[40..48].copy_from_slice(&120u64.to_le_bytes()); // e_shoff
        elf[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes()); // e_ehsize = 64
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf[60..62].copy_from_slice(&2u16.to_le_bytes()); // e_shnum
        elf
    }

    #[test]
    fn elf64_parses_valid_le_and_be_headers_program_and_section_tables() {
        let elf_le = sample_elf64_le();
        let parsed = parse_elf64_header(&elf_le).unwrap();
        assert_eq!(
            parsed,
            Elf64Header {
                is_little_endian: true,
                e_type: 3,
                machine: 0x3E,
                entry_point: 0x40_1000,
                e_phoff: 64,
                e_phentsize: 56,
                e_phnum: 1,
                e_shoff: 120,
                e_shentsize: 64,
                e_shnum: 2,
                e_shstrndx: 0,
            }
        );
        assert_eq!(parsed.program_table(&elf_le).unwrap().len(), 56);
        assert_eq!(parsed.section_table(&elf_le).unwrap().len(), 128);

        // ترويسة Big-Endian صالحة (مثل s390x / PowerPC64 BE) بلا جداول
        let mut elf_be = [0u8; ELF64_HEADER_LEN];
        elf_be[0..4].copy_from_slice(b"\x7fELF");
        elf_be[4] = 2;
        elf_be[5] = 2; // Big-Endian
        elf_be[6] = 1; // EI_VERSION = 1
        elf_be[16..18].copy_from_slice(&2u16.to_be_bytes()); // ET_EXEC
        elf_be[18..20].copy_from_slice(&0x16u16.to_be_bytes());
        elf_be[20..24].copy_from_slice(&1u32.to_be_bytes()); // e_version = EV_CURRENT (1)
        elf_be[24..32].copy_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        elf_be[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_be_bytes()); // e_ehsize = 64
        let parsed_be = parse_elf64_header(&elf_be).unwrap();
        assert!(!parsed_be.is_little_endian);
        assert_eq!(parsed_be.e_type, 2);
        assert_eq!(parsed_be.machine, 0x16);
        assert_eq!(parsed_be.entry_point, 0x0102_0304_0506_0708);
        assert_eq!(parsed_be.program_table(&elf_be).unwrap(), b"");
        assert_eq!(parsed_be.section_table(&elf_be).unwrap(), b"");
    }

    #[test]
    fn elf64_rejects_bad_version_phdr_shdr_sizes_and_overflow_regions() {
        assert_eq!(parse_elf64_header(&[]), Err(BinaryParseError::Truncated));
        assert_eq!(
            parse_elf64_header(&[0u8; ELF64_HEADER_LEN - 1]),
            Err(BinaryParseError::Truncated)
        );

        let mut bad_magic = sample_elf64_le();
        bad_magic[0] = b'X';
        assert_eq!(
            parse_elf64_header(&bad_magic),
            Err(BinaryParseError::InvalidMagic)
        );

        let mut bad_class = sample_elf64_le();
        bad_class[4] = 1; // 32-bit مرفوض
        assert_eq!(
            parse_elf64_header(&bad_class),
            Err(BinaryParseError::UnsupportedClass(1))
        );

        let mut bad_endian = sample_elf64_le();
        bad_endian[5] = 9;
        assert_eq!(
            parse_elf64_header(&bad_endian),
            Err(BinaryParseError::InvalidEndianness(9))
        );

        let mut bad_version = sample_elf64_le();
        bad_version[6] = 2; // EI_VERSION != 1 مرفوض
        assert_eq!(
            parse_elf64_header(&bad_version),
            Err(BinaryParseError::UnsupportedVersion(2))
        );

        let mut bad_e_version = sample_elf64_le();
        bad_e_version[20..24].copy_from_slice(&0u32.to_le_bytes()); // e_version != 1 مرفوض
        assert_eq!(
            parse_elf64_header(&bad_e_version),
            Err(BinaryParseError::UnsupportedHeaderVersion(0))
        );
        bad_e_version[20..24].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            parse_elf64_header(&bad_e_version),
            Err(BinaryParseError::UnsupportedHeaderVersion(2))
        );

        let mut bad_ehsize = sample_elf64_le();
        bad_ehsize[52..54].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize != 64 مرفوض
        assert_eq!(
            parse_elf64_header(&bad_ehsize),
            Err(BinaryParseError::InvalidHeaderSize(52))
        );

        // Program Header بحجم مدخل أقل من 56 بايت مرفوض
        let mut small_phent = sample_elf64_le();
        small_phent[54..56].copy_from_slice(&32u16.to_le_bytes());
        assert_eq!(
            parse_elf64_header(&small_phent),
            Err(BinaryParseError::InvalidProgramHeaderSize(32))
        );

        // Program Header خارج حدود الملف مرفوض
        let mut oob_phdr = sample_elf64_le();
        oob_phdr[56..58].copy_from_slice(&10u16.to_le_bytes());
        assert_eq!(
            parse_elf64_header(&oob_phdr),
            Err(BinaryParseError::OutOfBounds)
        );

        // Section Header مع e_shnum > 0 و e_shentsize < 64 مرفوض
        let mut small_shent = sample_elf64_le();
        small_shent[58..60].copy_from_slice(&0u16.to_le_bytes());
        let hdr = parse_elf64_header(&small_shent).unwrap();
        assert_eq!(
            hdr.section_table(&small_shent),
            Err(BinaryParseError::InvalidSectionHeaderSize(0))
        );

        // فحص فيضان checked_mul و checked_add وحدود الشريحة
        assert_eq!(
            slice_checked_region(&[0u8; 64], 0, u64::MAX, 2),
            Err(BinaryParseError::OffsetOverflow)
        );
        assert_eq!(
            slice_checked_region(&[0u8; 64], u64::MAX, 1, 4),
            Err(BinaryParseError::OffsetOverflow)
        );
        assert_eq!(
            slice_checked_region(&[0u8; 64], 60, 2, 8),
            Err(BinaryParseError::OutOfBounds)
        );
    }

    #[test]
    fn pe_signature_and_coff_header_validate_bounds_and_reject_malformed_inputs() {
        let mut pe = vec![0u8; 128];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&80u32.to_le_bytes());
        pe[80..84].copy_from_slice(b"PE\0\0");
        pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes()); // IMAGE_FILE_MACHINE_AMD64
        pe[86..88].copy_from_slice(&5u16.to_le_bytes()); // NumberOfSections = 5
        pe[100..102].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader = 240

        assert_eq!(parse_pe_signature(&pe), Ok(80));
        assert_eq!(
            parse_pe_coff_header(&pe),
            Ok(PeCoffHeader {
                pe_offset: 80,
                machine: 0x8664,
                number_of_sections: 5,
                size_of_optional_header: 240,
            })
        );

        // ملف مقطوع قبل e_lfanew أو قبل التوقيع أو وسط ترويسة COFF (20 بايت)
        assert_eq!(parse_pe_signature(&[]), Err(BinaryParseError::Truncated));
        assert_eq!(
            parse_pe_signature(&pe[..63]),
            Err(BinaryParseError::Truncated)
        );
        assert_eq!(
            parse_pe_signature(&pe[..82]),
            Err(BinaryParseError::OutOfBounds)
        );
        assert_eq!(
            parse_pe_coff_header(&pe[..103]),
            Err(BinaryParseError::OutOfBounds)
        );

        // إزاحة e_lfanew قصوى خارج الملف (u32::MAX)
        let mut huge_off = vec![0u8; 64];
        huge_off[0..2].copy_from_slice(b"MZ");
        huge_off[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            parse_pe_coff_header(&huge_off),
            Err(BinaryParseError::OutOfBounds | BinaryParseError::OffsetOverflow)
        ));

        // توقيع DOS أو PE غير صالح
        let mut bad_dos = pe.clone();
        bad_dos[0..2].copy_from_slice(b"ZM");
        assert_eq!(
            parse_pe_coff_header(&bad_dos),
            Err(BinaryParseError::InvalidMagic)
        );

        let mut bad_pe = pe;
        bad_pe[80..84].copy_from_slice(b"NE\0\0");
        assert_eq!(
            parse_pe_coff_header(&bad_pe),
            Err(BinaryParseError::InvalidMagic)
        );
    }

    #[test]
    fn vm_executes_arithmetic_memory_and_capabilities_and_enforces_bounds() {
        // Push 10, Push 32, Add, Halt => (42, [])
        assert_eq!(
            run_vm(&[OP_PUSH_U8, 10, OP_PUSH_U8, 32, OP_ADD, OP_HALT], 100, 0),
            Ok((42, vec![]))
        );

        // (10 - 3) * 6 = 42
        assert_eq!(
            run_vm(
                &[
                    OP_PUSH_U8, 10, OP_PUSH_U8, 3, OP_SUB, OP_PUSH_U8, 6, OP_MUL, OP_HALT
                ],
                100,
                0
            ),
            Ok((42, vec![]))
        );

        // الذاكرة الخطية (Store/Load) واستدعاء المضيف المقيَّد بالصلاحية (CAP_EMIT)
        let mem_and_emit = [
            OP_PUSH_U8,
            10,
            OP_PUSH_U8,
            32,
            OP_ADD,
            OP_STORE,
            0,
            OP_LOAD,
            0,
            OP_HOST_EMIT,
            OP_LOAD,
            0,
            OP_HALT,
        ];
        assert_eq!(
            run_vm(&mem_and_emit, 100, 0),
            Err(VmError::CapabilityDenied)
        );
        assert_eq!(run_vm(&mem_and_emit, 100, CAP_EMIT), Ok((42, vec![42])));

        // تجاوز حدود الذاكرة الخطية MAX_MEM
        assert_eq!(
            run_vm(&[OP_PUSH_U8, 7, OP_STORE, MAX_MEM as u8, OP_HALT], 10, 0),
            Err(VmError::MemoryOutOfBounds)
        );
        assert_eq!(
            run_vm(&[OP_LOAD, MAX_MEM as u8, OP_HALT], 10, 0),
            Err(VmError::MemoryOutOfBounds)
        );

        // نفاد الوقود في حلقة لا نهائية (OP_JMP 0) وعلى برنامج صحيح بوقود غير كافٍ
        assert_eq!(run_vm(&[OP_JMP, 0], 50, 0), Err(VmError::OutOfFuel));
        assert_eq!(
            run_vm(&[OP_PUSH_U8, 10, OP_PUSH_U8, 32, OP_ADD, OP_HALT], 2, 0),
            Err(VmError::OutOfFuel)
        );

        // فيضان المكدس (MAX_STACK + 1 عمليات دفع)
        let mut deep_push = Vec::with_capacity((MAX_STACK + 1) * 2 + 1);
        for _ in 0..=MAX_STACK {
            deep_push.push(OP_PUSH_U8);
            deep_push.push(1);
        }
        deep_push.push(OP_HALT);
        assert_eq!(run_vm(&deep_push, 500, 0), Err(VmError::StackOverflow));

        // نقص المكدس (Stack Underflow)
        assert_eq!(run_vm(&[OP_HALT], 10, 0), Err(VmError::StackUnderflow));
        assert_eq!(
            run_vm(&[OP_ADD, OP_HALT], 10, 0),
            Err(VmError::StackUnderflow)
        );
        assert_eq!(
            run_vm(&[OP_PUSH_U8, 1, OP_ADD, OP_HALT], 10, 0),
            Err(VmError::StackUnderflow)
        );

        // فيضان الأعداد الصحيحة i64 (i64::MAX + 1)
        let mut overflow_prog = Vec::new();
        overflow_prog.push(OP_PUSH_I64);
        overflow_prog.extend_from_slice(&i64::MAX.to_le_bytes());
        overflow_prog.extend_from_slice(&[OP_PUSH_U8, 1, OP_ADD, OP_HALT]);
        assert_eq!(run_vm(&overflow_prog, 10, 0), Err(VmError::IntOverflow));

        // تعليمة غير صالحة أو معامل مقطوع أو نهاية بلا Halt
        assert_eq!(run_vm(&[0xFF], 10, 0), Err(VmError::BadOpcode));
        assert_eq!(run_vm(&[OP_PUSH_U8], 10, 0), Err(VmError::BadOpcode));
        assert_eq!(run_vm(&[OP_PUSH_I64, 1, 2], 10, 0), Err(VmError::BadOpcode));
        assert_eq!(run_vm(&[OP_JMP], 10, 0), Err(VmError::BadOpcode));
        assert_eq!(
            run_vm(&[OP_JMP, 99], 10, 0),
            Err(VmError::InvalidJumpTarget)
        );
        assert_eq!(run_vm(&[OP_STORE], 10, 0), Err(VmError::BadOpcode));
        assert_eq!(run_vm(&[OP_LOAD], 10, 0), Err(VmError::BadOpcode));
        assert_eq!(run_vm(&[OP_PUSH_U8, 7], 10, 0), Err(VmError::MissingHalt));
        assert_eq!(run_vm(&[], 10, 0), Err(VmError::MissingHalt));
    }

    #[test]
    fn vm_enforces_max_emit_limit_and_error_precedence() {
        // إصدار MAX_EMIT قيمة بالضبط ينجح ويعيد جميع القيم الصادرة
        let mut at_limit = Vec::new();
        let mut expected = Vec::with_capacity(MAX_EMIT);
        for i in 0..MAX_EMIT {
            at_limit.extend_from_slice(&[OP_PUSH_U8, i as u8, OP_HOST_EMIT]);
            expected.push(i as i64);
        }
        at_limit.extend_from_slice(&[OP_PUSH_U8, 99, OP_HALT]);
        assert_eq!(run_vm(&at_limit, 100, CAP_EMIT), Ok((99, expected)));

        // إصدار MAX_EMIT + 1 قيمة يُرفض فورًا بخطأ OutputLimitExceeded
        let mut over_limit = Vec::new();
        for _ in 0..=MAX_EMIT {
            over_limit.extend_from_slice(&[OP_PUSH_U8, 7, OP_HOST_EMIT]);
        }
        over_limit.extend_from_slice(&[OP_PUSH_U8, 0, OP_HALT]);
        assert_eq!(
            run_vm(&over_limit, 100, CAP_EMIT),
            Err(VmError::OutputLimitExceeded)
        );

        // الحفاظ على أولوية فحص الصلاحية ونقص المكدس قبل فحص MAX_EMIT
        assert_eq!(
            run_vm(&[OP_HOST_EMIT, OP_HALT], 10, 0),
            Err(VmError::CapabilityDenied)
        );
        assert_eq!(
            run_vm(&[OP_HOST_EMIT, OP_HALT], 10, CAP_EMIT),
            Err(VmError::StackUnderflow)
        );

        let mut underflow_after_limit = Vec::new();
        for _ in 0..MAX_EMIT {
            underflow_after_limit.extend_from_slice(&[OP_PUSH_U8, 1, OP_HOST_EMIT]);
        }
        underflow_after_limit.extend_from_slice(&[OP_HOST_EMIT, OP_HALT]);
        assert_eq!(
            run_vm(&underflow_after_limit, 100, CAP_EMIT),
            Err(VmError::StackUnderflow)
        );
    }

    #[test]
    fn vm_executes_unconditional_and_conditional_jumps_with_bounded_fuel() {
        // 1) قفز غير مشروط (OP_JMP): يتجاوز تعليمة دفع خادعة ويصل مباشرة إلى النتيجة 42
        let jmp_skip = [
            OP_JMP, 4, // ip 0..2 -> اقفز إلى 4
            OP_PUSH_U8, 99, // ip 2..4 -> يُتجاوز بالكامل
            OP_PUSH_U8, 42,      // ip 4..6
            OP_HALT, // ip 6
        ];
        assert_eq!(run_vm(&jmp_skip, 10, 0), Ok((42, vec![])));

        // 2) تفرّع مشروط (OP_JZ): يقفز عند الصفر ويكمل عند غير الصفر
        let jz_taken = [
            OP_PUSH_U8, 0, // ip 0..2
            OP_JZ, 6, // ip 2..4 -> cond == 0 => يقفز إلى 6
            OP_PUSH_U8, 1, // ip 4..6 (يُتجاوز)
            OP_PUSH_U8, 77,      // ip 6..8
            OP_HALT, // ip 8
        ];
        assert_eq!(run_vm(&jz_taken, 10, 0), Ok((77, vec![])));

        let jz_not_taken = [
            OP_PUSH_U8, 5, // ip 0..2
            OP_JZ, 7, // ip 2..4 -> cond != 0 => لا يقفز
            OP_PUSH_U8, 11,      // ip 4..6
            OP_HALT, // ip 6
            OP_PUSH_U8, 99,      // ip 7..9
            OP_HALT, // ip 9
        ];
        assert_eq!(run_vm(&jz_not_taken, 10, 0), Ok((11, vec![])));

        // 3) حلقة عدّ تنازلي حقيقية بـ OP_JNZ: حساب مجموع 5 + 4 + 3 + 2 + 1 = 15
        // mem[0] = n (العدّاد)، mem[1] = sum (المراكم)
        let countdown_sum = [
            OP_PUSH_U8, 5, // ip 0..2
            OP_STORE, 0, // ip 2..4   mem[0] = 5
            OP_PUSH_U8, 0, // ip 4..6
            OP_STORE, 1, // ip 6..8   mem[1] = 0
            // loop (ip = 8):
            OP_LOAD, 1, // ip 8..10  stack: [sum]
            OP_LOAD, 0,      // ip 10..12 stack: [sum, n]
            OP_ADD, // ip 12     stack: [sum + n]
            OP_STORE, 1, // ip 13..15 mem[1] = sum + n
            OP_LOAD, 0, // ip 15..17 stack: [n]
            OP_PUSH_U8, 1,      // ip 17..19 stack: [n, 1]
            OP_SUB, // ip 19     stack: [n - 1]
            OP_STORE, 0, // ip 20..22 mem[0] = n - 1
            OP_LOAD, 0, // ip 22..24 stack: [n - 1]
            OP_JNZ, 8, // ip 24..26 إذا (n - 1 != 0) اقفز إلى loop (8)
            OP_LOAD, 1,       // ip 26..28 stack: [sum]
            OP_HALT, // ip 28
        ];
        assert_eq!(run_vm(&countdown_sum, 200, 0), Ok((15, vec![])));
        // نفس الحلقة بوقود غير كافٍ تتوقف حتميًا بخطأ OutOfFuel
        assert_eq!(run_vm(&countdown_sum, 20, 0), Err(VmError::OutOfFuel));

        // 4) أهداف قفز غير صالحة أو معاملات مقطوعة أو نقص مكدس لـ JZ/JNZ
        assert_eq!(run_vm(&[OP_JZ], 10, 0), Err(VmError::BadOpcode));
        assert_eq!(run_vm(&[OP_JNZ], 10, 0), Err(VmError::BadOpcode));
        assert_eq!(
            run_vm(&[OP_PUSH_U8, 0, OP_JZ, 99], 10, 0),
            Err(VmError::InvalidJumpTarget)
        );
        assert_eq!(
            run_vm(&[OP_PUSH_U8, 1, OP_JNZ, 99], 10, 0),
            Err(VmError::InvalidJumpTarget)
        );
        assert_eq!(run_vm(&[OP_JZ, 0], 10, 0), Err(VmError::StackUnderflow));
        assert_eq!(run_vm(&[OP_JNZ, 0], 10, 0), Err(VmError::StackUnderflow));

        // 5) حلقة لا نهائية مشروطة (Push 1, JNZ 0) يُوقفها سدّ الوقود فورًا
        assert_eq!(
            run_vm(&[OP_PUSH_U8, 1, OP_JNZ, 0], 30, 0),
            Err(VmError::OutOfFuel)
        );
    }

    #[test]
    fn elf64_program_headers_enforce_sizes_bounds_and_wx_policy() {
        let mut elf = vec![0u8; 64 + 56 * 3 + 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version = EV_CURRENT (1)
        elf[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes()); // e_ehsize = 64
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum = 3

        let write_phdr = |buf: &mut [u8],
                          idx: usize,
                          p_type: u32,
                          p_flags: u32,
                          p_offset: u64,
                          p_filesz: u64,
                          p_memsz: u64| {
            let base = 64 + idx * 56;
            buf[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
            buf[base + 4..base + 8].copy_from_slice(&p_flags.to_le_bytes());
            buf[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
            buf[base + 32..base + 40].copy_from_slice(&p_filesz.to_le_bytes());
            buf[base + 40..base + 48].copy_from_slice(&p_memsz.to_le_bytes());
        };

        // 0: PT_LOAD (R+X), 1: PT_GNU_STACK (R+W غير تنفيذي), 2: PT_GNU_RELRO (R فقط)
        write_phdr(&mut elf, 0, PT_LOAD, PF_R | PF_X, 64 + 56 * 3, 32, 64);
        elf[64 + 16..64 + 24].copy_from_slice(&(0x40_0000u64 + 64 + 56 * 3).to_le_bytes());
        write_phdr(&mut elf, 1, PT_GNU_STACK, PF_R | PF_W, 0, 0, 0);
        write_phdr(&mut elf, 2, PT_GNU_RELRO, PF_R, 64 + 56 * 3, 16, 16);

        let hdr = parse_elf64_header(&elf).unwrap();
        let phdrs = parse_elf64_program_headers(&elf, &hdr).unwrap();
        assert_eq!(phdrs.len(), 3);
        assert!(!phdrs[0].is_rwx());
        assert_eq!(phdrs[1].p_type, PT_GNU_STACK);
        assert_eq!(phdrs[2].p_type, PT_GNU_RELRO);

        // انتهاك W^X (PF_W | PF_X) يُرفض فورًا
        let mut rwx_elf = elf.clone();
        write_phdr(
            &mut rwx_elf,
            0,
            PT_LOAD,
            PF_R | PF_W | PF_X,
            64 + 56 * 3,
            32,
            64,
        );
        assert_eq!(
            parse_elf64_program_headers(&rwx_elf, &hdr),
            Err(PhdrError::WritableExecutableSegment {
                index: 0,
                p_type: PT_LOAD,
            })
        );

        // انتهاك p_filesz > p_memsz يُرفض فورًا
        let mut bad_sz = elf.clone();
        write_phdr(&mut bad_sz, 0, PT_LOAD, PF_R | PF_X, 64 + 56 * 3, 64, 32);
        assert_eq!(
            parse_elf64_program_headers(&bad_sz, &hdr),
            Err(PhdrError::FileSizeExceedsMemSize {
                index: 0,
                filesz: 64,
                memsz: 32,
            })
        );

        // شريحة تمتد خارج حدود الملف تُرفض فورًا
        let mut oob_seg = elf;
        write_phdr(&mut oob_seg, 0, PT_LOAD, PF_R | PF_X, 64 + 56 * 3, 256, 256);
        assert_eq!(
            parse_elf64_program_headers(&oob_seg, &hdr),
            Err(PhdrError::SegmentOutOfBounds { index: 0 })
        );
    }

    #[test]
    fn elf64_rejects_execute_only_gnu_stack_while_allowing_non_executable_stack() {
        let mut elf = vec![0u8; 64 + 56 * 2 + 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());

        let write_phdr = |buf: &mut [u8],
                          idx: usize,
                          p_type: u32,
                          p_flags: u32,
                          p_offset: u64,
                          p_filesz: u64,
                          p_memsz: u64| {
            let base = 64 + idx * 56;
            buf[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
            buf[base + 4..base + 8].copy_from_slice(&p_flags.to_le_bytes());
            buf[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
            buf[base + 32..base + 40].copy_from_slice(&p_filesz.to_le_bytes());
            buf[base + 40..base + 48].copy_from_slice(&p_memsz.to_le_bytes());
        };

        // 0: PT_LOAD (R+X), 1: PT_GNU_STACK (R+W غير تنفيذي)
        write_phdr(&mut elf, 0, PT_LOAD, PF_R | PF_X, 64 + 56 * 2, 32, 32);
        elf[64 + 16..64 + 24].copy_from_slice(&(0x40_0000u64 + 64 + 56 * 2).to_le_bytes());
        write_phdr(&mut elf, 1, PT_GNU_STACK, PF_R | PF_W, 0, 0, 0);

        let hdr = parse_elf64_header(&elf).unwrap();
        let phdrs = parse_elf64_program_headers(&elf, &hdr).unwrap();
        assert_eq!(phdrs.len(), 2);
        assert!(!phdrs[1].is_rwx());

        // PT_GNU_STACK مع PF_X وحده (أو PF_R | PF_X) يجب أن يُرفض بـ WritableExecutableSegment
        for exec_flags in [PF_X, PF_R | PF_X] {
            let mut exec_stack = elf.clone();
            write_phdr(&mut exec_stack, 1, PT_GNU_STACK, exec_flags, 0, 0, 0);
            assert_eq!(
                parse_elf64_program_headers(&exec_stack, &hdr),
                Err(PhdrError::WritableExecutableSegment {
                    index: 1,
                    p_type: PT_GNU_STACK,
                })
            );
        }
    }

    #[test]
    fn vm_traps_division_by_zero_and_i64_min_div_neg_one_and_verifies_jumps() {
        // قسمة صحيحة طبيعية: 84 / 2 = 42
        assert_eq!(
            run_vm(&[OP_PUSH_U8, 84, OP_PUSH_U8, 2, OP_DIV, OP_HALT], 20, 0),
            Ok((42, vec![]))
        );

        // القسمة على صفر تعيد DivisionByZero دون panic!
        assert_eq!(
            run_vm(&[OP_PUSH_U8, 10, OP_PUSH_U8, 0, OP_DIV, OP_HALT], 20, 0),
            Err(VmError::DivisionByZero)
        );

        // فخ i64::MIN / -1 يعيد IntOverflow بأمان دون SIGFPE أو panic!
        let mut min_div_neg1 = Vec::new();
        min_div_neg1.push(OP_PUSH_I64);
        min_div_neg1.extend_from_slice(&i64::MIN.to_le_bytes());
        min_div_neg1.push(OP_PUSH_I64);
        min_div_neg1.extend_from_slice(&(-1i64).to_le_bytes());
        min_div_neg1.extend_from_slice(&[OP_DIV, OP_HALT]);
        assert_eq!(run_vm(&min_div_neg1, 20, 0), Err(VmError::IntOverflow));

        // التحقق السكوني من أهداف القفز: قفز لبداية تعليمة ينجح، وقفز لمنتصف معامل فوري يُرفض
        let valid_jmp = [OP_JMP, 4, OP_PUSH_U8, 99, OP_PUSH_U8, 42, OP_HALT];
        assert_eq!(verify_jump_targets(&valid_jmp), Ok(()));

        // الفهرس 3 هو معامل فوري لـ OP_PUSH_U8 عند الفهرس 2 وليس بداية تعليمة
        let mid_instruction_jmp = [OP_JMP, 3, OP_PUSH_U8, OP_HALT];
        assert_eq!(
            verify_jump_targets(&mid_instruction_jmp),
            Err(VmError::InvalidJumpTarget)
        );
        assert_eq!(
            run_vm(&mid_instruction_jmp, 20, 0),
            Err(VmError::InvalidJumpTarget)
        );
        assert!(
            VmError::InvalidJumpTarget
                .to_string()
                .contains("jump target")
        );

        // القفزات المشروطة (OP_JZ و OP_JNZ) إلى منتصف معامل فوري تُرفض أيضًا عند دخول run_vm
        let mid_instruction_jz = [OP_PUSH_U8, 0, OP_JZ, 5, OP_PUSH_U8, OP_HALT];
        assert_eq!(
            run_vm(&mid_instruction_jz, 20, 0),
            Err(VmError::InvalidJumpTarget)
        );

        let mid_instruction_jnz = [OP_PUSH_U8, 1, OP_JNZ, 5, OP_PUSH_U8, OP_HALT];
        assert_eq!(
            run_vm(&mid_instruction_jnz, 20, 0),
            Err(VmError::InvalidJumpTarget)
        );
    }

    #[test]
    fn vm_bounds_bytecode_len_and_verifies_instructions_at_or_above_256() {
        // 1) قبول برنامج بطول يساوي MAX_CODE_LEN تمامًا
        let mut exact_max = vec![OP_HALT; MAX_CODE_LEN];
        exact_max[0] = OP_PUSH_U8;
        exact_max[1] = 42;
        exact_max[2] = OP_HALT;
        assert_eq!(verify_jump_targets(&exact_max), Ok(()));
        assert_eq!(run_vm(&exact_max, 10, 0), Ok((42, vec![])));

        // 2) رفض برنامج بطول MAX_CODE_LEN + 1 بـ CodeTooLarge حتى عندما يكون fuel == 0
        let oversized = vec![OP_HALT; MAX_CODE_LEN + 1];
        assert_eq!(verify_jump_targets(&oversized), Err(VmError::CodeTooLarge));
        assert_eq!(run_vm(&oversized, 100, 0), Err(VmError::CodeTooLarge));
        assert_eq!(run_vm(&oversized, 0, 0), Err(VmError::CodeTooLarge));
        assert!(
            VmError::CodeTooLarge
                .to_string()
                .contains(&MAX_CODE_LEN.to_string())
        );

        // 3) تعليمات عند ip >= 256: تنفيذ متسلسل وقفز صالح من ip >= 256 إلى بداية تعليمة < 256
        let mut long_prog = Vec::with_capacity(300);
        // 130 تعليمة (260 بايت): ادفع 1 واخزنه في الخلية 0 لتبقى المكدس فارغة ونتجاوز الإزاحة 256
        for _ in 0..65 {
            long_prog.extend_from_slice(&[OP_PUSH_U8, 1, OP_STORE, 0]);
        }
        assert!(long_prog.len() >= 256);
        long_prog.extend_from_slice(&[OP_PUSH_U8, 99, OP_HALT]);
        assert_eq!(verify_jump_targets(&long_prog), Ok(()));
        assert_eq!(run_vm(&long_prog, 500, 0), Ok((99, vec![])));

        // قفز صالح من ip >= 256 إلى بداية تعليمة صالحة عند ip == 0
        let mut jmp_from_high_ip = vec![OP_HALT; 260];
        jmp_from_high_ip[0] = OP_PUSH_U8;
        jmp_from_high_ip[1] = 7;
        jmp_from_high_ip[2] = OP_HALT;
        jmp_from_high_ip[258] = OP_JMP;
        jmp_from_high_ip[259] = 0;
        assert_eq!(verify_jump_targets(&jmp_from_high_ip), Ok(()));

        // قفز غير صالح من ip >= 256 إلى منتصف معامل فوري (ip == 1) يُرفض
        let mut bad_jmp_from_high_ip = jmp_from_high_ip.clone();
        bad_jmp_from_high_ip[259] = 1;
        assert_eq!(
            verify_jump_targets(&bad_jmp_from_high_ip),
            Err(VmError::InvalidJumpTarget)
        );

        // تعليمة مبتورة أو Opcode غير صالح عند ip >= 256 تُرفض
        let mut truncated_high = vec![OP_HALT; 261];
        truncated_high[260] = OP_PUSH_U8;
        assert_eq!(
            verify_jump_targets(&truncated_high),
            Err(VmError::BadOpcode)
        );

        let mut bad_op_high = vec![OP_HALT; 261];
        bad_op_high[260] = 0xFF;
        assert_eq!(verify_jump_targets(&bad_op_high), Err(VmError::BadOpcode));
    }

    #[test]
    fn elf64_enforces_shstrndx_load_alignment_vaddr_overflow_and_overlap() {
        // 1) e_shstrndx >= e_shnum عند وجود مقاطع (e_shnum == 2) يُرفض
        let mut bad_shstrndx = sample_elf64_le();
        bad_shstrndx[62..64].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            parse_elf64_header(&bad_shstrndx),
            Err(BinaryParseError::InvalidSectionStringIndex {
                shstrndx: 2,
                shnum: 2,
            })
        );

        // 1ب) عند e_shnum == 0 يُقبل e_shstrndx == 0 (SHN_UNDEF) وتُرفض أي قيمة غير صفرية (1 و 0xFFFF / SHN_XINDEX)
        let mut zero_sections_ok = sample_elf64_le();
        zero_sections_ok[40..48].copy_from_slice(&0u64.to_le_bytes()); // e_shoff = 0
        zero_sections_ok[58..60].copy_from_slice(&0u16.to_le_bytes()); // e_shentsize = 0
        zero_sections_ok[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum = 0
        zero_sections_ok[62..64].copy_from_slice(&0u16.to_le_bytes()); // e_shstrndx = 0
        let parsed_zero = parse_elf64_header(&zero_sections_ok).unwrap();
        assert_eq!(parsed_zero.e_shnum, 0);
        assert_eq!(parsed_zero.e_shstrndx, 0);

        for invalid_shstrndx in [1u16, 0xFFFFu16] {
            let mut zero_sections_bad = zero_sections_ok.clone();
            zero_sections_bad[62..64].copy_from_slice(&invalid_shstrndx.to_le_bytes());
            let err = parse_elf64_header(&zero_sections_bad).unwrap_err();
            assert_eq!(
                err,
                BinaryParseError::InvalidSectionStringIndex {
                    shstrndx: invalid_shstrndx,
                    shnum: 0,
                }
            );
            let msg = err.to_string();
            assert!(msg.contains("SHN_UNDEF") && msg.contains("e_shnum == 0"));
        }

        // بناء ملف ELF64 بشريحتين PT_LOAD للتحقق من المحاذاة والفيضان والتداخل
        let make_two_load_elf = |s0: (u64, u64, u64, u64, u64), s1: (u64, u64, u64, u64, u64)| {
            let mut elf = vec![0u8; 4096];
            elf[0..4].copy_from_slice(b"\x7fELF");
            elf[4] = 2;
            elf[5] = 1;
            elf[6] = 1;
            elf[16..18].copy_from_slice(&3u16.to_le_bytes());
            elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
            elf[20..24].copy_from_slice(&1u32.to_le_bytes());
            elf[32..40].copy_from_slice(&64u64.to_le_bytes());
            elf[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes());
            elf[54..56].copy_from_slice(&56u16.to_le_bytes());
            elf[56..58].copy_from_slice(&2u16.to_le_bytes());

            for (idx, (p_offset, p_vaddr, p_filesz, p_memsz, p_align)) in
                [s0, s1].into_iter().enumerate()
            {
                let base = 64 + idx * 56;
                elf[base..base + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
                elf[base + 4..base + 8].copy_from_slice(&PF_R.to_le_bytes());
                elf[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
                elf[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
                elf[base + 32..base + 40].copy_from_slice(&p_filesz.to_le_bytes());
                elf[base + 40..base + 48].copy_from_slice(&p_memsz.to_le_bytes());
                elf[base + 48..base + 56].copy_from_slice(&p_align.to_le_bytes());
            }
            elf
        };

        // 2) شريحتان PT_LOAD متوافقتا المحاذاة وغير متداخلتين تنجحان
        let valid_two = make_two_load_elf(
            (0x200, 0x40_0200, 64, 64, 0x1000),
            (0x400, 0x40_1400, 64, 128, 0x1000),
        );
        let hdr = parse_elf64_header(&valid_two).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&valid_two, &hdr).unwrap().len(),
            2
        );

        // 3) مخالفة محاذاة PT_LOAD (p_offset % p_align != p_vaddr % p_align)
        let bad_align = make_two_load_elf(
            (0x200, 0x40_0201, 64, 64, 0x1000),
            (0x400, 0x40_1400, 64, 128, 0x1000),
        );
        let hdr = parse_elf64_header(&bad_align).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&bad_align, &hdr),
            Err(PhdrError::InvalidLoadAlignment {
                index: 0,
                p_offset: 0x200,
                p_vaddr: 0x40_0201,
                p_align: 0x1000,
            })
        );

        // 4) فيضان p_vaddr + p_memsz
        let vaddr_overflow = make_two_load_elf(
            (0x200, u64::MAX - 15, 0, 32, 0),
            (0x400, 0x40_1400, 64, 128, 0x1000),
        );
        let hdr = parse_elf64_header(&vaddr_overflow).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&vaddr_overflow, &hdr),
            Err(PhdrError::VirtualAddressOverflow { index: 0 })
        );

        // 5) تداخل شريحتين PT_LOAD في الذاكرة الافتراضية
        let overlapping = make_two_load_elf(
            (0x200, 0x40_0200, 64, 0x300, 0x1000),
            (0x400, 0x40_0400, 64, 0x200, 0x1000),
        );
        let hdr = parse_elf64_header(&overlapping).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&overlapping, &hdr),
            Err(PhdrError::OverlappingLoadSegments {
                first_index: 0,
                second_index: 1,
            })
        );

        // 6) رفض p_align غير قوة للعدد 2 (مثل 3) حتى مع تطابق الباقي، مع الإبقاء على 0 و 1 غير مقيّدَين
        let non_pow2_align = make_two_load_elf(
            (0x300, 0x40_0300, 64, 64, 3),
            (0x400, 0x40_1400, 64, 64, 0x1000),
        );
        let hdr = parse_elf64_header(&non_pow2_align).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&non_pow2_align, &hdr),
            Err(PhdrError::InvalidLoadAlignment {
                index: 0,
                p_offset: 0x300,
                p_vaddr: 0x40_0300,
                p_align: 3,
            })
        );

        // 6) قيم p_align = 0 أو 1 تعفي من المحاذاة الإضافية فقط لكنها تُبقي تطابق صفحة 4 KiB إلزاميًا
        let unconstrained_align =
            make_two_load_elf((0x200, 0x40_0200, 64, 64, 0), (0x400, 0x40_1400, 64, 64, 1));
        let hdr = parse_elf64_header(&unconstrained_align).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&unconstrained_align, &hdr)
                .unwrap()
                .len(),
            2
        );

        for (bad_offset, bad_vaddr, bad_align) in [
            (0x200, 0x40_0201, 0u64),
            (0x100, 0x40_0200, 1u64),
            (0x100, 0x40_0200, 0x100u64),
        ] {
            let bad_page_congruence = make_two_load_elf(
                (bad_offset, bad_vaddr, 64, 64, bad_align),
                (0x400, 0x40_1400, 64, 64, 0x1000),
            );
            let hdr = parse_elf64_header(&bad_page_congruence).unwrap();
            assert_eq!(
                parse_elf64_program_headers(&bad_page_congruence, &hdr),
                Err(PhdrError::InvalidLoadAlignment {
                    index: 0,
                    p_offset: bad_offset,
                    p_vaddr: bad_vaddr,
                    p_align: bad_align,
                })
            );
        }

        // 7) شريحتان PT_LOAD متداخلتان بترتيب غير مرتّب تُكتشفان وتُطبّع فهارسهما (min, max)
        let unsorted_overlapping = make_two_load_elf(
            (0x400, 0x40_0400, 64, 0x200, 0x1000),
            (0x200, 0x40_0200, 64, 0x300, 0x1000),
        );
        let hdr = parse_elf64_header(&unsorted_overlapping).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&unsorted_overlapping, &hdr),
            Err(PhdrError::OverlappingLoadSegments {
                first_index: 0,
                second_index: 1,
            })
        );

        // 8) نطاقان نصف مفتوحَين متلامسان على حدود صفحات كاملة ([0x40_1000, 0x40_2000) و [0x40_2000, 0x40_3000)) ينجحان
        let touching_sorted = make_two_load_elf(
            (0x0, 0x40_1000, 64, 0x1000, 0x1000),
            (0x0, 0x40_2000, 64, 0x1000, 0x1000),
        );
        let hdr = parse_elf64_header(&touching_sorted).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&touching_sorted, &hdr)
                .unwrap()
                .len(),
            2
        );

        let touching_unsorted = make_two_load_elf(
            (0x0, 0x40_2000, 64, 0x1000, 0x1000),
            (0x0, 0x40_1000, 64, 0x1000, 0x1000),
        );
        let hdr = parse_elf64_header(&touching_unsorted).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&touching_unsorted, &hdr)
                .unwrap()
                .len(),
            2
        );

        // 9) شريحتان PT_LOAD متجاورتان بالبايت (PF_R|PF_X و PF_R|PF_W) على نفس صفحة 4 KiB تُرفضان لمنع كسر W^X الصفحي
        let mut same_page_wx = make_two_load_elf(
            (0x100, 0x40_0100, 64, 64, 0x1000),
            (0x200, 0x40_0200, 64, 64, 0x1000),
        );
        same_page_wx[64 + 4..64 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        same_page_wx[64 + 56 + 4..64 + 56 + 8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
        let hdr = parse_elf64_header(&same_page_wx).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&same_page_wx, &hdr),
            Err(PhdrError::OverlappingLoadSegments {
                first_index: 0,
                second_index: 1,
            })
        );

        // 10) فيضان التقريب للأعلى لحد صفحة 4 KiB عند قرب u64::MAX،
        // بينما p_align = 1 << 63 الصالح وشرائح 2 MiB المنفصلة على مستوى 4 KiB تنجح بلا فيضان أو تداخل وهمي
        let page_round_overflow = make_two_load_elf(
            (0x0, u64::MAX - 0xFFF, 0, 1, 0x1000),
            (0x400, 0x40_1400, 64, 64, 0x1000),
        );
        let hdr = parse_elf64_header(&page_round_overflow).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&page_round_overflow, &hdr),
            Err(PhdrError::VirtualAddressOverflow { index: 0 })
        );

        let large_align_valid = make_two_load_elf(
            (0x0, 1u64 << 63, 0, 1, 1u64 << 63),
            (0x400, 0x40_1400, 64, 64, 0x1000),
        );
        let hdr = parse_elf64_header(&large_align_valid).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&large_align_valid, &hdr)
                .unwrap()
                .len(),
            2
        );

        // شريحتان PT_LOAD بمحاذاة 2 MiB (0x20_0000) ومنفصلتان على مستوى صفحات 4 KiB (R+X ثم R+W) تنجحان
        let mut two_mib_disjoint = vec![0u8; 0x3000];
        two_mib_disjoint[0..4].copy_from_slice(b"\x7fELF");
        two_mib_disjoint[4] = 2;
        two_mib_disjoint[5] = 1;
        two_mib_disjoint[6] = 1;
        two_mib_disjoint[16..18].copy_from_slice(&3u16.to_le_bytes());
        two_mib_disjoint[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
        two_mib_disjoint[20..24].copy_from_slice(&1u32.to_le_bytes());
        two_mib_disjoint[32..40].copy_from_slice(&64u64.to_le_bytes());
        two_mib_disjoint[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes());
        two_mib_disjoint[54..56].copy_from_slice(&56u16.to_le_bytes());
        two_mib_disjoint[56..58].copy_from_slice(&2u16.to_le_bytes());
        for (idx, (flags, p_offset, p_vaddr)) in [
            (PF_R | PF_X, 0x1000u64, 0x40_1000u64),
            (PF_R | PF_W, 0x2000u64, 0x40_2000u64),
        ]
        .into_iter()
        .enumerate()
        {
            let base = 64 + idx * 56;
            two_mib_disjoint[base..base + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            two_mib_disjoint[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
            two_mib_disjoint[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
            two_mib_disjoint[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
            two_mib_disjoint[base + 32..base + 40].copy_from_slice(&64u64.to_le_bytes());
            two_mib_disjoint[base + 40..base + 48].copy_from_slice(&0x1000u64.to_le_bytes());
            two_mib_disjoint[base + 48..base + 56].copy_from_slice(&0x20_0000u64.to_le_bytes());
        }
        let hdr = parse_elf64_header(&two_mib_disjoint).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&two_mib_disjoint, &hdr)
                .unwrap()
                .len(),
            2
        );

        // شريحة PT_LOAD فارغة (p_memsz == 0) لا تُدرج نطاقًا صفحيًا ولا تتعارض مع شريحة أخرى على نفس الصفحة
        let zero_memsz = make_two_load_elf(
            (0x200, 0x40_0200, 0, 0, 0x1000),
            (0x200, 0x40_0200, 64, 64, 0x1000),
        );
        let hdr = parse_elf64_header(&zero_memsz).unwrap();
        assert_eq!(
            parse_elf64_program_headers(&zero_memsz, &hdr)
                .unwrap()
                .len(),
            2
        );

        // 11) رفض تداخل جدول Program Headers أو Section Headers مع ترويسة ELF64 الثابتة (< 64 بايت)
        for bad_off in [0u64, 8, 63] {
            let mut overlap_phoff = sample_elf64_le();
            overlap_phoff[32..40].copy_from_slice(&bad_off.to_le_bytes());
            assert_eq!(
                parse_elf64_header(&overlap_phoff),
                Err(BinaryParseError::OverlappingHeaderRegion)
            );

            let mut overlap_shoff = sample_elf64_le();
            overlap_shoff[40..48].copy_from_slice(&bad_off.to_le_bytes());
            let hdr = parse_elf64_header(&overlap_shoff).unwrap();
            assert_eq!(
                hdr.section_table(&overlap_shoff),
                Err(BinaryParseError::OverlappingHeaderRegion)
            );
        }
        assert!(
            BinaryParseError::OverlappingHeaderRegion
                .to_string()
                .contains("ELF64")
        );
    }

    #[test]
    fn pe_coff_enforces_section_cap_header_overlap_section_bounds_and_pe32_vs_pe32_plus() {
        let build_pe = |pe_offset: usize,
                        num_sections: u16,
                        opt_size: u16,
                        opt_magic: u16,
                        total_len: usize| {
            let mut pe = vec![0u8; total_len];
            pe[0..2].copy_from_slice(b"MZ");
            pe[60..64].copy_from_slice(&(pe_offset as u32).to_le_bytes());
            pe[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
            pe[pe_offset + 4..pe_offset + 6].copy_from_slice(&0x8664u16.to_le_bytes());
            pe[pe_offset + 6..pe_offset + 8].copy_from_slice(&num_sections.to_le_bytes());
            pe[pe_offset + 20..pe_offset + 22].copy_from_slice(&opt_size.to_le_bytes());
            let opt_start = pe_offset + 4 + PE_COFF_HEADER_LEN;
            if opt_size >= 2 && opt_start + 2 <= pe.len() {
                pe[opt_start..opt_start + 2].copy_from_slice(&opt_magic.to_le_bytes());
            }
            pe
        };

        // 1) PE32 (0x010B) و PE32+ (0x020B) صالحان مع جدول مقاطع ضمن الحدود
        let pe32 = build_pe(64, 2, 224, PE32_OPTIONAL_MAGIC, 64 + 4 + 20 + 224 + 2 * 40);
        let hdr32 = parse_pe_coff_header(&pe32).unwrap();
        assert_eq!(hdr32.optional_header_format(&pe32), Ok(PeFormat::Pe32));
        assert_eq!(hdr32.section_table(&pe32).unwrap().len(), 80);

        let pe32_plus = build_pe(
            80,
            3,
            240,
            PE32_PLUS_OPTIONAL_MAGIC,
            80 + 4 + 20 + 240 + 3 * 40,
        );
        let hdr64 = parse_pe_coff_header(&pe32_plus).unwrap();
        assert_eq!(
            hdr64.optional_header_format(&pe32_plus),
            Ok(PeFormat::Pe32Plus)
        );
        assert_eq!(hdr64.section_table(&pe32_plus).unwrap().len(), 120);

        // 2) سحر OptionalHeader غير معروف يُرفض
        let bad_magic = build_pe(64, 1, 224, 0x0107, 64 + 4 + 20 + 224 + 40);
        let hdr_bad = parse_pe_coff_header(&bad_magic).unwrap();
        assert_eq!(
            hdr_bad.optional_header_format(&bad_magic),
            Err(BinaryParseError::InvalidOptionalHeaderMagic(0x0107))
        );

        // 3) تجاوز سقف محمّل Windows العملي (NumberOfSections > 96) يُرفض
        let too_many = build_pe(64, PE_MAX_SECTIONS + 1, 0, 0, 128);
        assert_eq!(
            parse_pe_coff_header(&too_many),
            Err(BinaryParseError::TooManySections(PE_MAX_SECTIONS + 1))
        );

        // 4) تداخل e_lfanew مع ترويسة DOS (< 64) يُرفض فورًا عند الدخول (parse_pe_signature و parse_pe_coff_header)
        // مع الإبقاء على حارس الحماية داخل optional_header_format و section_table للمستدعين المباشرين
        for bad_lfanew in [16usize, 63usize] {
            let mut overlapping_dos = vec![0u8; 256];
            overlapping_dos[0..2].copy_from_slice(b"MZ");
            overlapping_dos[bad_lfanew..bad_lfanew + 4].copy_from_slice(b"PE\0\0");
            overlapping_dos[60..64].copy_from_slice(&(bad_lfanew as u32).to_le_bytes());
            assert_eq!(
                parse_pe_signature(&overlapping_dos),
                Err(BinaryParseError::OverlappingHeaderRegion)
            );
            assert_eq!(
                parse_pe_coff_header(&overlapping_dos),
                Err(BinaryParseError::OverlappingHeaderRegion)
            );
        }

        let direct_overlap_hdr = PeCoffHeader {
            pe_offset: 16,
            machine: 0x8664,
            number_of_sections: 1,
            size_of_optional_header: PE32_PLUS_OPTIONAL_HEADER_MIN_LEN as u16,
        };
        let dummy_pe = vec![0u8; 256];
        assert_eq!(
            direct_overlap_hdr.section_table(&dummy_pe),
            Err(BinaryParseError::OverlappingHeaderRegion)
        );
        assert_eq!(
            direct_overlap_hdr.optional_header_format(&dummy_pe),
            Err(BinaryParseError::OverlappingHeaderRegion)
        );

        // 5) الحد الأدنى لطول الترويسة الاختيارية: 96 بايت لـ PE32 و 112 بايت لـ PE32+
        let pe32_short = build_pe(64, 0, 95, PE32_OPTIONAL_MAGIC, 64 + 4 + 20 + 95);
        let hdr32_short = parse_pe_coff_header(&pe32_short).unwrap();
        assert_eq!(
            hdr32_short.optional_header_format(&pe32_short),
            Err(BinaryParseError::Truncated)
        );

        let pe32_min = build_pe(64, 0, 96, PE32_OPTIONAL_MAGIC, 64 + 4 + 20 + 96);
        let hdr32_min = parse_pe_coff_header(&pe32_min).unwrap();
        assert_eq!(
            hdr32_min.optional_header_format(&pe32_min),
            Ok(PeFormat::Pe32)
        );

        let pe32_plus_short = build_pe(64, 0, 111, PE32_PLUS_OPTIONAL_MAGIC, 64 + 4 + 20 + 111);
        let hdr64_short = parse_pe_coff_header(&pe32_plus_short).unwrap();
        assert_eq!(
            hdr64_short.optional_header_format(&pe32_plus_short),
            Err(BinaryParseError::Truncated)
        );

        let pe32_plus_min = build_pe(64, 0, 112, PE32_PLUS_OPTIONAL_MAGIC, 64 + 4 + 20 + 112);
        let hdr64_min = parse_pe_coff_header(&pe32_plus_min).unwrap();
        assert_eq!(
            hdr64_min.optional_header_format(&pe32_plus_min),
            Ok(PeFormat::Pe32Plus)
        );

        // 6) جدول مقاطع يمتد خارج حدود الملف يُرفض بـ OutOfBounds
        let truncated_sections =
            build_pe(64, 3, 240, PE32_PLUS_OPTIONAL_MAGIC, 64 + 4 + 20 + 240 + 40);
        let hdr_trunc = parse_pe_coff_header(&truncated_sections).unwrap();
        assert_eq!(
            hdr_trunc.section_table(&truncated_sections),
            Err(BinaryParseError::OutOfBounds)
        );
    }
}
