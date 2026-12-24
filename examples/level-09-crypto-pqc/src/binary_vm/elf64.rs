//! محلّل صيغة `ELF64` الصفري النسخ (ترويسة `Elf64_Ehdr`، جدول ترويسات البرنامج `Elf64_Phdr`،
//! وجدول المقاطع `Elf64_Shdr`) مع فحص ثوابت المحاذاة، وعدم التداخل، وسياسة `W^X`.

pub use super::bounds::BinaryParseError;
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
            u64::from(read_u32_endian(sh0, 44, self.is_little_endian)?)
        } else {
            u64::from(self.e_phnum)
        };

        let (shnum, shstrndx) = if self.e_shnum == 0 {
            if let Some(sh0) = shdr0 {
                let ext_shnum = read_u64_endian(sh0, 32, self.is_little_endian)?;
                let resolved_shstrndx = if self.e_shstrndx == SHN_XINDEX {
                    let ext_shstrndx = read_u32_endian(sh0, 40, self.is_little_endian)?;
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

    let e_version = read_u32_endian(hdr, 20, is_little_endian)?;
    if e_version != 1 {
        return Err(BinaryParseError::UnsupportedHeaderVersion(e_version));
    }
    let e_ehsize = read_u16_endian(hdr, 52, is_little_endian)?;
    if e_ehsize != ELF64_HEADER_LEN as u16 {
        return Err(BinaryParseError::InvalidHeaderSize(e_ehsize));
    }

    let parsed = Elf64Header {
        is_little_endian,
        e_type: read_u16_endian(hdr, 16, is_little_endian)?,
        machine: read_u16_endian(hdr, 18, is_little_endian)?,
        entry_point: read_u64_endian(hdr, 24, is_little_endian)?,
        e_phoff: read_u64_endian(hdr, 32, is_little_endian)?,
        e_phentsize: read_u16_endian(hdr, 54, is_little_endian)?,
        e_phnum: read_u16_endian(hdr, 56, is_little_endian)?,
        e_shoff: read_u64_endian(hdr, 40, is_little_endian)?,
        e_shentsize: read_u16_endian(hdr, 58, is_little_endian)?,
        e_shnum: read_u16_endian(hdr, 60, is_little_endian)?,
        e_shstrndx: read_u16_endian(hdr, 62, is_little_endian)?,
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
    let is_le = hdr.is_little_endian;

    out_guard.reserve(table.len() / entry_size);
    for (index, entry) in table.chunks_exact(entry_size).enumerate() {
        let phdr = Elf64ProgramHeader {
            p_type: read_u32_endian(entry, 0, is_le)?,
            p_flags: read_u32_endian(entry, 4, is_le)?,
            p_offset: read_u64_endian(entry, 8, is_le)?,
            p_vaddr: read_u64_endian(entry, 16, is_le)?,
            p_paddr: read_u64_endian(entry, 24, is_le)?,
            p_filesz: read_u64_endian(entry, 32, is_le)?,
            p_memsz: read_u64_endian(entry, 40, is_le)?,
            p_align: read_u64_endian(entry, 48, is_le)?,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn mutate_bytes(base: &[u8], f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut buf = base.to_vec();
        f(&mut buf);
        buf
    }

    fn build_xindex_elf(
        is_le: bool,
        e_shoff: u64,
        e_shentsize: u16,
        sh0_size: u64,
        sh0_link: u32,
        total_len: usize,
    ) -> Vec<u8> {
        let mut elf = vec![0u8; total_len];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = if is_le { 1 } else { 2 };
        elf[6] = 1; // EI_VERSION
        let put_u16 = |buf: &mut [u8], off: usize, v: u16| {
            let b = if is_le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf[off..off + 2].copy_from_slice(&b);
        };
        let put_u32 = |buf: &mut [u8], off: usize, v: u32| {
            let b = if is_le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf[off..off + 4].copy_from_slice(&b);
        };
        let put_u64 = |buf: &mut [u8], off: usize, v: u64| {
            let b = if is_le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf[off..off + 8].copy_from_slice(&b);
        };

        put_u16(&mut elf, 16, 3); // ET_DYN
        put_u16(&mut elf, 18, 0x3E); // x86_64
        put_u32(&mut elf, 20, 1); // e_version = EV_CURRENT
        put_u64(&mut elf, 40, e_shoff);
        put_u16(&mut elf, 52, ELF64_HEADER_LEN as u16);
        put_u16(&mut elf, 58, e_shentsize);
        put_u16(&mut elf, 60, 0); // e_shnum = 0 (extended)
        put_u16(&mut elf, 62, SHN_XINDEX);

        if let Ok(shoff_usize) = usize::try_from(e_shoff)
            && shoff_usize >= ELF64_HEADER_LEN
            && shoff_usize.saturating_add(44) <= elf.len()
        {
            put_u64(&mut elf, shoff_usize + 32, sh0_size);
            put_u32(&mut elf, shoff_usize + 40, sh0_link);
        }
        elf
    }

    #[test]
    fn elf64_shn_xindex_validates_shdr0_bounds_and_extended_fields_for_le_and_be() {
        for is_le in [true, false] {
            // 1) SHN_XINDEX صالح (shdr[0].sh_size == 2, shdr[0].sh_link == 1)
            let valid = build_xindex_elf(is_le, 64, 64, 2, 1, 64 + 128);
            let hdr = parse_elf64_header(&valid).unwrap();
            assert_eq!(hdr.is_little_endian, is_le);
            assert_eq!(hdr.e_shnum, 0);
            assert_eq!(hdr.e_shstrndx, SHN_XINDEX);
            assert_eq!(hdr.section_table(&valid).unwrap().len(), 128);

            // 2) e_shoff == 0 أو e_shoff < 64 يُرفض بـ OverlappingHeaderRegion
            let zero_shoff = build_xindex_elf(is_le, 0, 64, 2, 1, 128);
            assert_eq!(
                parse_elf64_header(&zero_shoff),
                Err(BinaryParseError::OverlappingHeaderRegion)
            );
            let overlap_shoff = build_xindex_elf(is_le, 32, 64, 2, 1, 128);
            assert_eq!(
                parse_elf64_header(&overlap_shoff),
                Err(BinaryParseError::OverlappingHeaderRegion)
            );

            // 3) e_shentsize < 64 يُرفض بـ InvalidSectionHeaderSize
            let small_shent = build_xindex_elf(is_le, 64, 32, 2, 1, 128);
            assert_eq!(
                parse_elf64_header(&small_shent),
                Err(BinaryParseError::InvalidSectionHeaderSize(32))
            );

            // 4) shdr[0] خارج حدود الملف يُرفض بـ OutOfBounds
            let oob_shdr0 = build_xindex_elf(is_le, 64, 64, 2, 1, 127);
            assert_eq!(
                parse_elf64_header(&oob_shdr0),
                Err(BinaryParseError::OutOfBounds)
            );

            // 5) shdr[0].sh_size == 0 أو sh_link == 0 أو sh_link >= sh_size تُرفض
            for (sh_size, sh_link) in [(0u64, 0u32), (0, 1), (2, 0), (2, 2), (2, 5)] {
                let bad_fields = build_xindex_elf(is_le, 64, 64, sh_size, sh_link, 64 + 128);
                assert_eq!(
                    parse_elf64_header(&bad_fields),
                    Err(BinaryParseError::InvalidSectionStringIndex {
                        shstrndx: SHN_XINDEX,
                        shnum: 0,
                    })
                );
            }

            // 6) shdr[0] داخل الحدود لكن بقية جدول المقاطع الموسَّع مبتورة:
            //    parse_elf64_header ينجح (لأن shdr[0] صالح) بينما section_table يرفض بـ OutOfBounds
            let truncated_ext_table = build_xindex_elf(is_le, 64, 64, 3, 2, 64 + 128);
            let hdr_trunc = parse_elf64_header(&truncated_ext_table).unwrap();
            assert_eq!(
                hdr_trunc.section_table(&truncated_ext_table),
                Err(BinaryParseError::OutOfBounds)
            );
        }
    }

    #[test]
    fn elf64_extended_shnum_direct_shstrndx_and_pn_xnum_work_for_le_and_be() {
        for is_le in [true, false] {
            let put_u16 = |buf: &mut [u8], off: usize, v: u16| {
                let b = if is_le {
                    v.to_le_bytes()
                } else {
                    v.to_be_bytes()
                };
                buf[off..off + 2].copy_from_slice(&b);
            };
            let put_u32 = |buf: &mut [u8], off: usize, v: u32| {
                let b = if is_le {
                    v.to_le_bytes()
                } else {
                    v.to_be_bytes()
                };
                buf[off..off + 4].copy_from_slice(&b);
            };
            let put_u64 = |buf: &mut [u8], off: usize, v: u64| {
                let b = if is_le {
                    v.to_le_bytes()
                } else {
                    v.to_be_bytes()
                };
                buf[off..off + 8].copy_from_slice(&b);
            };
            let write_phdr = |buf: &mut [u8],
                              base: usize,
                              p_type: u32,
                              p_flags: u32,
                              p_offset: u64,
                              p_vaddr: u64,
                              p_filesz: u64,
                              p_memsz: u64,
                              p_align: u64| {
                put_u32(buf, base, p_type);
                put_u32(buf, base + 4, p_flags);
                put_u64(buf, base + 8, p_offset);
                put_u64(buf, base + 16, p_vaddr);
                put_u64(buf, base + 32, p_filesz);
                put_u64(buf, base + 40, p_memsz);
                put_u64(buf, base + 48, p_align);
            };

            // 1) e_shnum == 0 مع فهرس e_shstrndx مباشر (1 < shdr[0].sh_size == 2) يُقبل ويقتطع جدول المقاطع
            let mut direct_shstrndx = build_xindex_elf(is_le, 64, 64, 2, 0, 64 + 128);
            put_u16(&mut direct_shstrndx, 62, 1);
            let hdr = parse_elf64_header(&direct_shstrndx).unwrap();
            assert_eq!(
                hdr.resolve_table_counts(&direct_shstrndx),
                Ok(ResolvedElf64TableCounts {
                    phnum: 0,
                    shnum: 2,
                    shstrndx: 1,
                })
            );
            assert_eq!(hdr.section_table(&direct_shstrndx).unwrap().len(), 128);

            // فهرس مباشر >= shdr[0].sh_size يُرفض بـ InvalidSectionStringIndex
            let bad_direct = mutate_bytes(&direct_shstrndx, |buf| put_u16(buf, 62, 2));
            assert_eq!(
                parse_elf64_header(&bad_direct),
                Err(BinaryParseError::InvalidSectionStringIndex {
                    shstrndx: 2,
                    shnum: 0,
                })
            );

            // 2) PN_XNUM (e_phnum == 0xFFFF) يقرأ عدد ترويسات البرنامج من shdr[0].sh_info
            //    ويفحص W^X والمحاذاة وعزل الصفحات دون تخصيص 65,535 مدخلًا
            let mut pn_xnum_elf = vec![0u8; 0x3000];
            pn_xnum_elf[0..4].copy_from_slice(b"\x7fELF");
            pn_xnum_elf[4] = 2;
            pn_xnum_elf[5] = if is_le { 1 } else { 2 };
            pn_xnum_elf[6] = 1;
            put_u16(&mut pn_xnum_elf, 16, 3);
            put_u16(&mut pn_xnum_elf, 18, if is_le { 0x3E } else { 0x16 });
            put_u32(&mut pn_xnum_elf, 20, 1);
            put_u64(&mut pn_xnum_elf, 32, 64); // e_phoff = 64
            put_u64(&mut pn_xnum_elf, 40, 0x2000); // e_shoff = 0x2000
            put_u16(&mut pn_xnum_elf, 52, ELF64_HEADER_LEN as u16);
            put_u16(&mut pn_xnum_elf, 54, ELF64_PHDR_MIN_SIZE);
            put_u16(&mut pn_xnum_elf, 56, PN_XNUM);
            put_u16(&mut pn_xnum_elf, 58, ELF64_SHDR_MIN_SIZE);
            put_u16(&mut pn_xnum_elf, 60, 0); // e_shnum = 0
            put_u16(&mut pn_xnum_elf, 62, 1); // direct e_shstrndx = 1
            // shdr[0] عند 0x2000: sh_size = 2, sh_link = 0, sh_info = 2 (عدد Program Headers)
            put_u64(&mut pn_xnum_elf, 0x2000 + 32, 2);
            put_u32(&mut pn_xnum_elf, 0x2000 + 44, 2);
            write_phdr(
                &mut pn_xnum_elf,
                64,
                PT_LOAD,
                PF_R | PF_X,
                0x1000,
                0x40_1000,
                64,
                64,
                0x1000,
            );
            write_phdr(
                &mut pn_xnum_elf,
                64 + 56,
                PT_LOAD,
                PF_R | PF_W,
                0x1800,
                0x40_2800,
                64,
                64,
                0x1000,
            );

            let hdr_pn = parse_elf64_header(&pn_xnum_elf).unwrap();
            assert_eq!(hdr_pn.e_phnum, PN_XNUM);
            assert_eq!(
                hdr_pn.resolve_table_counts(&pn_xnum_elf),
                Ok(ResolvedElf64TableCounts {
                    phnum: 2,
                    shnum: 2,
                    shstrndx: 1,
                })
            );
            assert_eq!(hdr_pn.program_table(&pn_xnum_elf).unwrap().len(), 112);
            assert_eq!(
                parse_elf64_program_headers(&pn_xnum_elf, &hdr_pn)
                    .unwrap()
                    .len(),
                2
            );

            // انتهاك W^X داخل جدول PN_XNUM يُرفض
            let pn_rwx = mutate_bytes(&pn_xnum_elf, |buf| {
                put_u32(buf, 64 + 4, PF_R | PF_W | PF_X);
            });
            assert_eq!(
                parse_elf64_program_headers(&pn_rwx, &hdr_pn),
                Err(PhdrError::WritableExecutableSegment {
                    index: 0,
                    p_type: PT_LOAD,
                })
            );

            // shdr[0].sh_info == 0 يعيد جدول ترويسات برنامج فارغًا حتى لو كان e_phoff == 0
            let pn_zero_info = mutate_bytes(&pn_xnum_elf, |buf| {
                put_u64(buf, 32, 0);
                put_u16(buf, 54, 0);
                put_u32(buf, 0x2000 + 44, 0);
            });
            let hdr_zero_info = parse_elf64_header(&pn_zero_info).unwrap();
            assert_eq!(hdr_zero_info.program_table(&pn_zero_info), Ok(&[][..]));
            assert!(
                parse_elf64_program_headers(&pn_zero_info, &hdr_zero_info)
                    .unwrap()
                    .is_empty()
            );

            // PN_XNUM دون shdr[0] صالح (e_shoff == 0 أو < 64 أو مبتور) يُرفض
            let pn_no_shdr0 = mutate_bytes(&pn_xnum_elf, |buf| {
                put_u64(buf, 40, 0);
                put_u16(buf, 62, 0);
            });
            assert_eq!(
                parse_elf64_header(&pn_no_shdr0),
                Err(BinaryParseError::OverlappingHeaderRegion)
            );
            let mut pn_trunc_shdr0 = pn_xnum_elf;
            pn_trunc_shdr0.truncate(0x2000 + 48);
            assert_eq!(
                parse_elf64_header(&pn_trunc_shdr0),
                Err(BinaryParseError::OutOfBounds)
            );
        }
    }

    #[test]
    fn elf64_rejects_reserved_shnum_and_direct_shstrndx_at_or_above_shn_loreserve() {
        for is_le in [true, false] {
            let put_u16 = |buf: &mut [u8], off: usize, v: u16| {
                let b = if is_le {
                    v.to_le_bytes()
                } else {
                    v.to_be_bytes()
                };
                buf[off..off + 2].copy_from_slice(&b);
            };

            // 1) e_shnum >= SHN_LORESERVE (0xFF00, 0xFFF1, 0xFFFF) يُرفض بـ InvalidSectionCount
            for reserved_shnum in [SHN_LORESERVE, 0xFFF1u16, 0xFFFFu16] {
                let mut elf = build_xindex_elf(is_le, 64, 64, 2, 1, 64 + 128);
                put_u16(&mut elf, 60, reserved_shnum);
                put_u16(&mut elf, 62, 0);
                assert_eq!(
                    parse_elf64_header(&elf),
                    Err(BinaryParseError::InvalidSectionCount(reserved_shnum))
                );
            }

            // 2) e_shnum == 0 مع ext_shnum = 0x1_0000 وفهرس e_shstrndx مباشر محجوز (0xFF00, 0xFFF1, 0xFFFE)
            //    يُرفض بـ InvalidSectionStringIndex رغم كونه < ext_shnum
            let large_ext = build_xindex_elf(is_le, 64, 64, 0x1_0000, 0xFF01, 64 + 64);
            // SHN_XINDEX (0xFFFF) مع sh_link = 0xFF01 < 0x1_0000 ما زال صالحًا
            let hdr_xindex = parse_elf64_header(&large_ext).unwrap();
            assert_eq!(
                hdr_xindex.resolve_table_counts(&large_ext),
                Ok(ResolvedElf64TableCounts {
                    phnum: 0,
                    shnum: 0x1_0000,
                    shstrndx: 0xFF01,
                })
            );
            for reserved_direct in [SHN_LORESERVE, 0xFFF1u16, 0xFFFEu16] {
                let bad_direct = mutate_bytes(&large_ext, |buf| put_u16(buf, 62, reserved_direct));
                assert_eq!(
                    parse_elf64_header(&bad_direct),
                    Err(BinaryParseError::InvalidSectionStringIndex {
                        shstrndx: reserved_direct,
                        shnum: 0,
                    })
                );
            }
        }
    }

    #[test]
    fn parse_elf64_program_headers_into_clears_out_on_mid_and_post_loop_err_preserving_capacity() {
        let mut elf = vec![0u8; 0x3000];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes());
        elf[54..56].copy_from_slice(&ELF64_PHDR_MIN_SIZE.to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());

        let write_phdr = |buf: &mut [u8],
                          idx: usize,
                          p_type: u32,
                          p_flags: u32,
                          p_offset: u64,
                          p_vaddr: u64,
                          p_filesz: u64,
                          p_memsz: u64,
                          p_align: u64| {
            let base = 64 + idx * 56;
            buf[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
            buf[base + 4..base + 8].copy_from_slice(&p_flags.to_le_bytes());
            buf[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
            buf[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
            buf[base + 32..base + 40].copy_from_slice(&p_filesz.to_le_bytes());
            buf[base + 40..base + 48].copy_from_slice(&p_memsz.to_le_bytes());
            buf[base + 48..base + 56].copy_from_slice(&p_align.to_le_bytes());
        };

        // 1) نجاح أولي لتسخين السعة
        write_phdr(
            &mut elf,
            0,
            PT_LOAD,
            PF_R | PF_X,
            0x1000,
            0x40_1000,
            64,
            64,
            0x1000,
        );
        write_phdr(
            &mut elf,
            1,
            PT_LOAD,
            PF_R | PF_W,
            0x2000,
            0x40_2000,
            64,
            64,
            0x1000,
        );
        let hdr = parse_elf64_header(&elf).unwrap();
        let mut out = Vec::with_capacity(8);
        let mut scratch = HeaderParseScratch::with_capacity(8);
        assert_eq!(
            parse_elf64_program_headers_into(&elf, &hdr, &mut out, &mut scratch),
            Ok(())
        );
        assert_eq!(out.len(), 2);
        let cap_before = out.capacity();

        // 2) خطأ في منتصف الحلقة (W^X على الشريحة الثانية) يفرّغ out ويحافظ على السعة
        let rwx_second = mutate_bytes(&elf, |buf| {
            write_phdr(
                buf,
                1,
                PT_LOAD,
                PF_R | PF_W | PF_X,
                0x2000,
                0x40_2000,
                64,
                64,
                0x1000,
            );
        });
        assert_eq!(
            parse_elf64_program_headers_into(&rwx_second, &hdr, &mut out, &mut scratch),
            Err(PhdrError::WritableExecutableSegment {
                index: 1,
                p_type: PT_LOAD,
            })
        );
        assert!(out.is_empty(), "out must be cleared on mid-loop Err");
        assert_eq!(out.capacity(), cap_before);

        // 3) خطأ بعد الحلقة (تداخل صفحي لـ PT_LOAD) يفرّغ out ويحافظ على السعة
        let overlap_pages = mutate_bytes(&elf, |buf| {
            write_phdr(
                buf,
                1,
                PT_LOAD,
                PF_R | PF_W,
                0x1200,
                0x40_1200,
                64,
                64,
                0x1000,
            );
        });
        assert_eq!(
            parse_elf64_program_headers_into(&overlap_pages, &hdr, &mut out, &mut scratch),
            Err(PhdrError::OverlappingLoadSegments {
                first_index: 0,
                second_index: 1,
            })
        );
        assert!(out.is_empty(), "out must be cleared on post-loop Err");
        assert_eq!(out.capacity(), cap_before);
    }
}
