//! محلّل صيغة `ELF64` الصفري النسخ (ترويسة `Elf64_Ehdr`، جدول ترويسات البرنامج `Elf64_Phdr`،
//! وجدول المقاطع `Elf64_Shdr`) مع فحص ثوابت المحاذاة، وعدم التداخل، وسياسة `W^X`.

pub use super::bounds::{BinaryParseError, Endianness};
use super::bounds::{
    ClearOnDropVec, HeaderParseScratch, PAGE_SIZE_4K, PageIntervalError, page_interval_4k,
    read_u16_endian, read_u32_endian, read_u64_endian, slice_checked_region,
    validate_disjoint_page_intervals,
};

/// الطول الثابت لترويسة `ELF64` بالبايت.
pub const ELF64_HEADER_LEN: usize = 64;

/// الحجم الثابت لمدخل جدول ترويسات البرنامج (`Elf64_Phdr`) في `ELF64` (56 بايت بالضبط).
pub const ELF64_PHDR_MIN_SIZE: u16 = 56;

/// الحد الأدنى لحجم مدخل جدول ترويسات المقاطع (`Elf64_Shdr`) في `ELF64`.
pub const ELF64_SHDR_MIN_SIZE: u16 = 64;

/// بداية نطاق فهارس المقاطع المحجوزة في معيار ELF gABI (`SHN_LORESERVE = 0xFF00`).
pub const SHN_LORESERVE: u16 = 0xFF00;

/// قيمة `SHN_XINDEX` القياسية (`0xFFFF`) التي تشير إلى ترقيم المقاطع الموسَّع عند `e_shnum == 0`.
pub const SHN_XINDEX: u16 = 0xFFFF;

/// قيمة `PN_XNUM` القياسية (`0xFFFF`) التي تشير إلى قراءة عدد ترويسات البرنامج الفعلي من `shdr[0].sh_info`.
pub const PN_XNUM: u16 = 0xFFFF;

/// حجم الصفحة الافتراضية الأساسي (4 KiB) لعزل شرائح `PT_LOAD` وسياسة `W^X` على مستوى الصفحة.
pub const ELF64_PAGE_SIZE: u64 = PAGE_SIZE_4K;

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

/// حقول أساسية مستخرجة صفري النسخ من ترويسة `ELF64` شاملةً `Program Headers` (رؤية المحمّل).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Header {
    pub endianness: Endianness,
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

/// الأعداد والفهارس المحسومة لجداول `ELF64` بعد حلّ الترقيم الموسَّع عبر `shdr[0]`
/// (`PN_XNUM` من `shdr[0].sh_info`، و`e_shnum == 0` من `shdr[0].sh_size`، و`SHN_XINDEX` من `shdr[0].sh_link`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedElf64TableCounts {
    pub phnum: u64,
    pub shnum: u64,
    pub shstrndx: u32,
}

impl Elf64Header {
    /// يحلّ أعداد وفهارس جداول `ELF64` وفق معيار ELF gABI بقراءة `shdr[0]` مرةً واحدةً على الأكثر:
    /// - عند `e_phnum == PN_XNUM` (`0xFFFF`): يقرأ عدد ترويسات البرنامج الفعلي من `shdr[0].sh_info` (`44..48`).
    /// - عند `e_shnum == 0` مع `e_shoff != 0` أو `e_shstrndx == SHN_XINDEX`: يقرأ `shdr[0].sh_size` (`32..40`)،
    ///   ويتحقق من `e_shstrndx` سواء كان فهرسًا مباشرًا `< ext_shnum` أو `SHN_XINDEX` عبر `shdr[0].sh_link` (`40..44`).
    /// - عند `e_shnum == 0` مع `e_shoff == 0`: يقبل فقط `e_shstrndx == 0` (ملف مجرَّد) ويرفض أي قيمة أخرى.
    pub fn resolve_table_counts(
        &self,
        raw: &[u8],
    ) -> Result<ResolvedElf64TableCounts, BinaryParseError> {
        if self.e_shnum >= SHN_LORESERVE {
            return Err(BinaryParseError::InvalidSectionCount(self.e_shnum));
        }

        let need_shdr0 = self.e_phnum == PN_XNUM
            || (self.e_shnum == 0 && (self.e_shoff != 0 || self.e_shstrndx == SHN_XINDEX));
        let shdr0 = if need_shdr0 {
            if self.e_shoff < ELF64_HEADER_LEN as u64 {
                return Err(BinaryParseError::OverlappingHeaderRegion);
            }
            if self.e_shentsize < ELF64_SHDR_MIN_SIZE {
                return Err(BinaryParseError::InvalidSectionHeaderSize(self.e_shentsize));
            }
            Some(slice_checked_region(
                raw,
                self.e_shoff,
                1,
                u64::from(self.e_shentsize),
            )?)
        } else {
            None
        };

        let phnum = if self.e_phnum == PN_XNUM {
            let sh0 = shdr0.ok_or(BinaryParseError::OverlappingHeaderRegion)?;
            u64::from(read_u32_endian(sh0, 44, self.endianness)?)
        } else {
            u64::from(self.e_phnum)
        };

        let (shnum, shstrndx) = if self.e_shnum == 0 {
            if let Some(sh0) = shdr0 {
                let ext_shnum = read_u64_endian(sh0, 32, self.endianness)?;
                let resolved_shstrndx = if self.e_shstrndx == SHN_XINDEX {
                    let ext_shstrndx = read_u32_endian(sh0, 40, self.endianness)?;
                    if ext_shstrndx == 0 || u64::from(ext_shstrndx) >= ext_shnum {
                        return Err(BinaryParseError::InvalidSectionStringIndex {
                            shstrndx: self.e_shstrndx,
                            shnum: self.e_shnum,
                        });
                    }
                    ext_shstrndx
                } else if self.e_shstrndx != 0 {
                    if self.e_shstrndx >= SHN_LORESERVE || u64::from(self.e_shstrndx) >= ext_shnum {
                        return Err(BinaryParseError::InvalidSectionStringIndex {
                            shstrndx: self.e_shstrndx,
                            shnum: self.e_shnum,
                        });
                    }
                    u32::from(self.e_shstrndx)
                } else {
                    0
                };
                (ext_shnum, resolved_shstrndx)
            } else {
                if self.e_shstrndx != 0 {
                    return Err(BinaryParseError::InvalidSectionStringIndex {
                        shstrndx: self.e_shstrndx,
                        shnum: self.e_shnum,
                    });
                }
                (0, 0)
            }
        } else {
            if self.e_shstrndx != 0
                && (self.e_shstrndx >= SHN_LORESERVE || self.e_shstrndx >= self.e_shnum)
            {
                return Err(BinaryParseError::InvalidSectionStringIndex {
                    shstrndx: self.e_shstrndx,
                    shnum: self.e_shnum,
                });
            }
            (u64::from(self.e_shnum), u32::from(self.e_shstrndx))
        };

        Ok(ResolvedElf64TableCounts {
            phnum,
            shnum,
            shstrndx,
        })
    }

    fn program_table_for_count<'a>(
        &self,
        raw: &'a [u8],
        phnum: u64,
    ) -> Result<&'a [u8], BinaryParseError> {
        if phnum == 0 {
            return Ok(&[]);
        }
        if self.e_phoff < ELF64_HEADER_LEN as u64 {
            return Err(BinaryParseError::OverlappingHeaderRegion);
        }
        if self.e_phentsize != ELF64_PHDR_MIN_SIZE {
            return Err(BinaryParseError::InvalidProgramHeaderSize(self.e_phentsize));
        }
        slice_checked_region(raw, self.e_phoff, phnum, u64::from(self.e_phentsize))
    }

    /// يقتطع شريحة جدول ترويسات البرنامج (`Program Header Table`) صفري النسخ
    /// مع دعم `PN_XNUM` (`0xFFFF` عبر `shdr[0].sh_info`) والتحقق من عدم تداخله مع ترويسة `ELF64`
    /// (`e_phoff >= 64`) ومن `e_phentsize == 56` بالضبط عند وجود ترويسات برنامج ومن حدود الملف.
    pub fn program_table<'a>(&self, raw: &'a [u8]) -> Result<&'a [u8], BinaryParseError> {
        let counts = self.resolve_table_counts(raw)?;
        self.program_table_for_count(raw, counts.phnum)
    }

    /// يقتطع شريحة جدول المقاطع (`Section Header Table`) صفري النسخ بعد التحقق
    /// من عدم تداخله مع ترويسة `ELF64` (`e_shoff >= 64`) ومن `e_shentsize >= 64`
    /// ومن عدم حدوث فيضان في `shnum * e_shentsize`، مع دعم ترقيم المقاطع الموسَّع
    /// عبر `shdr[0].sh_size` و`shdr[0].sh_link` عند `e_shnum == 0`.
    pub fn section_table<'a>(&self, raw: &'a [u8]) -> Result<&'a [u8], BinaryParseError> {
        let counts = self.resolve_table_counts(raw)?;
        if counts.shnum == 0 {
            return Ok(&[]);
        }
        if self.e_shoff < ELF64_HEADER_LEN as u64 {
            return Err(BinaryParseError::OverlappingHeaderRegion);
        }
        if self.e_shentsize < ELF64_SHDR_MIN_SIZE {
            return Err(BinaryParseError::InvalidSectionHeaderSize(self.e_shentsize));
        }
        slice_checked_region(raw, self.e_shoff, counts.shnum, u64::from(self.e_shentsize))
    }
}

/// يحلّل ترويسة `ELF64` (64 بايت) صفري النسخ ويتحقق من `EI_VERSION == 1`
/// و `e_version == 1` و `e_ehsize == 64` ومن حدود جدول `Program Headers` دون `unsafe` أو `panic!`.
pub fn parse_elf64_header(raw: &[u8]) -> Result<Elf64Header, BinaryParseError> {
    let hdr = raw
        .get(..ELF64_HEADER_LEN)
        .ok_or(BinaryParseError::Truncated)?;
    let [b0, b1, b2, b3, class, data, ident_ver, ..] = *hdr else {
        return Err(BinaryParseError::Truncated);
    };
    if [b0, b1, b2, b3] != *b"\x7fELF" {
        return Err(BinaryParseError::InvalidMagic);
    }
    if class != 2 {
        return Err(BinaryParseError::UnsupportedClass(class));
    }
    let endianness = match data {
        1 => Endianness::Little,
        2 => Endianness::Big,
        other => return Err(BinaryParseError::InvalidEndianness(other)),
    };
    if ident_ver != 1 {
        return Err(BinaryParseError::UnsupportedVersion(ident_ver));
    }

    let e_version = read_u32_endian(hdr, 20, endianness)?;
    if e_version != 1 {
        return Err(BinaryParseError::UnsupportedHeaderVersion(e_version));
    }
    let e_ehsize = read_u16_endian(hdr, 52, endianness)?;
    if e_ehsize != ELF64_HEADER_LEN as u16 {
        return Err(BinaryParseError::InvalidHeaderSize(e_ehsize));
    }

    let parsed = Elf64Header {
        endianness,
        e_type: read_u16_endian(hdr, 16, endianness)?,
        machine: read_u16_endian(hdr, 18, endianness)?,
        entry_point: read_u64_endian(hdr, 24, endianness)?,
        e_phoff: read_u64_endian(hdr, 32, endianness)?,
        e_phentsize: read_u16_endian(hdr, 54, endianness)?,
        e_phnum: read_u16_endian(hdr, 56, endianness)?,
        e_shoff: read_u64_endian(hdr, 40, endianness)?,
        e_shentsize: read_u16_endian(hdr, 58, endianness)?,
        e_shnum: read_u16_endian(hdr, 60, endianness)?,
        e_shstrndx: read_u16_endian(hdr, 62, endianness)?,
    };

    // حلّ موحّد للترقيم الموسَّع (PN_XNUM و e_shnum == 0 و SHN_XINDEX) بقراءة واحدة لـ shdr[0]
    let counts = parsed.resolve_table_counts(raw)?;

    // التحقق الإجباري من حدود جدول Program Headers (رؤية المحمّل الفعلية في النواة)
    let _ = parsed.program_table_for_count(raw, counts.phnum)?;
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PhdrError {
    #[error("{0}")]
    Parse(#[from] BinaryParseError),
    #[error("ELF64 phdr[{index}] violates p_filesz ({filesz}) <= p_memsz ({memsz})")]
    FileSizeExceedsMemSize {
        index: usize,
        filesz: u64,
        memsz: u64,
    },
    #[error("ELF64 phdr[{index}] (type=0x{p_type:x}) violates W^X (PF_W | PF_X)")]
    WritableExecutableSegment { index: usize, p_type: u32 },
    #[error("ELF64 phdr[{index}] file range out of bounds")]
    SegmentOutOfBounds { index: usize },
    #[error("ELF64 phdr[{index}] p_vaddr + p_memsz overflows u64")]
    VirtualAddressOverflow { index: usize },
    #[error(
        "ELF64 PT_LOAD phdr[{index}] has invalid alignment p_align={p_align} (must be 0, 1, or a power of two with p_offset ({p_offset}) % p_align == p_vaddr ({p_vaddr}) % p_align)"
    )]
    InvalidLoadAlignment {
        index: usize,
        p_offset: u64,
        p_vaddr: u64,
        p_align: u64,
    },
    #[error("ELF64 PT_LOAD phdr[{first_index}] and phdr[{second_index}] overlap in virtual memory")]
    OverlappingLoadSegments {
        first_index: usize,
        second_index: usize,
    },
}

impl From<PageIntervalError> for PhdrError {
    fn from(err: PageIntervalError) -> Self {
        match err {
            PageIntervalError::VirtualAddressOverflow { index } => {
                Self::VirtualAddressOverflow { index }
            }
            PageIntervalError::Overlap {
                first_index,
                second_index,
            } => Self::OverlappingLoadSegments {
                first_index,
                second_index,
            },
        }
    }
}

/// يحلّل جميع مداخل `Elf64_Phdr` (56 بايت لكل مدخل) في مخزنَين قابلَين لإعادة الاستخدام
/// (`out` و `scratch`)، مع تفريغهما عند الدخول وإعادة استثمار سعتهما بصفر تخصيص في الحالة المستقرة،
/// ويتحقق من الثوابت الأمنية التالية:
/// 1) `p_filesz <= p_memsz`،
/// 2) عدم فيضان `p_vaddr.checked_add(p_memsz)`،
/// 3) محاذاة `PT_LOAD` (أن تكون `p_align` قوة للعدد 2 مع `p_offset % p_align == p_vaddr % p_align` عند `p_align > 1`)،
/// 4) عدم تداخل شرائح `PT_LOAD` في الفضاء الافتراضي،
/// 5) أن نطاق الملف `p_offset..p_offset + p_filesz` يقع بالكامل داخل `raw` بلا فيضان،
/// 6) رفض أي شريحة تنتهك سياسة `W^X` (`PF_W | PF_X` معًا، سواء في `PT_LOAD` أو `PT_GNU_STACK`).
pub fn parse_elf64_program_headers_into(
    raw: &[u8],
    hdr: &Elf64Header,
    out: &mut Vec<Elf64ProgramHeader>,
    scratch: &mut HeaderParseScratch,
) -> Result<(), PhdrError> {
    let mut out_guard = ClearOnDropVec::new(out);
    let load_ranges = scratch.page_intervals_mut();
    load_ranges.clear();

    let table = hdr.program_table(raw)?;
    if table.is_empty() {
        out_guard.commit();
        return Ok(());
    }
    let entry_size = usize::from(hdr.e_phentsize);
    let endianness = hdr.endianness;

    out_guard.reserve(table.len() / entry_size);
    for (index, entry) in table.chunks_exact(entry_size).enumerate() {
        let phdr = Elf64ProgramHeader {
            p_type: read_u32_endian(entry, 0, endianness)?,
            p_flags: read_u32_endian(entry, 4, endianness)?,
            p_offset: read_u64_endian(entry, 8, endianness)?,
            p_vaddr: read_u64_endian(entry, 16, endianness)?,
            p_paddr: read_u64_endian(entry, 24, endianness)?,
            p_filesz: read_u64_endian(entry, 32, endianness)?,
            p_memsz: read_u64_endian(entry, 40, endianness)?,
            p_align: read_u64_endian(entry, 48, endianness)?,
        };

        if phdr.p_filesz > phdr.p_memsz {
            return Err(PhdrError::FileSizeExceedsMemSize {
                index,
                filesz: phdr.p_filesz,
                memsz: phdr.p_memsz,
            });
        }
        let _vaddr_end = phdr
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
            if let Some(interval) = page_interval_4k(phdr.p_vaddr, phdr.p_memsz, index)? {
                load_ranges.push(interval);
            }
        }

        if phdr.is_rwx() {
            return Err(PhdrError::WritableExecutableSegment {
                index,
                p_type: phdr.p_type,
            });
        }
        if phdr.p_filesz > 0 {
            slice_checked_region(raw, phdr.p_offset, 1, phdr.p_filesz)
                .map_err(|_| PhdrError::SegmentOutOfBounds { index })?;
        }
        out_guard.push(phdr);
    }

    validate_disjoint_page_intervals(load_ranges)?;
    out_guard.commit();

    Ok(())
}

/// غلاف مريح يفوّض إلى [`parse_elf64_program_headers_into`] ويعيد متجهًا جديدًا من [`Elf64ProgramHeader`].
pub fn parse_elf64_program_headers(
    raw: &[u8],
    hdr: &Elf64Header,
) -> Result<Vec<Elf64ProgramHeader>, PhdrError> {
    let mut out = Vec::new();
    let mut scratch = HeaderParseScratch::new();
    parse_elf64_program_headers_into(raw, hdr, &mut out, &mut scratch)?;
    Ok(out)
}
