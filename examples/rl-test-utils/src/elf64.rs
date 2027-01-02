//! بناة عينات اختبار `ELF64` المشتركة لحزم المستوى 9 (`level-09-crypto-pqc` و`level-09-fuzz`).
//!
//! تعمل هذه الوحدة تحت `#![no_std]` بالاعتماد على `alloc` فقط (بصفر اعتماديات خارجية)
//! لتوحيد بناء ترويسات `ELF64` وترويسات البرامج (`Program Headers`) وتبديل الترتيب البايتي
//! (`Little-Endian` / `Big-Endian`) في الاختبارات التكاملية واختبارات التعمية التفاضلية.

use alloc::vec;
use alloc::vec::Vec;

/// طول ترويسة `ELF64` القياسية بالبايتات.
pub const ELF64_HEADER_LEN: usize = 64;
/// الحد الأدنى لحجم مدخل ترويسة برنامج `ELF64` (`Elf64_Phdr`).
pub const ELF64_PHDR_MIN_SIZE: u16 = 56;
/// الحد الأدنى لحجم مدخل ترويسة مقطع `ELF64` (`Elf64_Shdr`).
pub const ELF64_SHDR_MIN_SIZE: u16 = 64;
/// القيمة الموسَّعة `PN_XNUM` لعدد ترويسات البرنامج في `ELF64`.
pub const PN_XNUM: u16 = 0xFFFF;
/// القيمة الموسَّعة `SHN_XINDEX` لفهرس جدول أسماء المقاطع في `ELF64`.
pub const SHN_XINDEX: u16 = 0xFFFF;

/// يستنسخ شريحة بايتات ويطبّق طفرة اختبارية موضعية على النسخة الجديدة.
pub fn mutate_bytes(base: &[u8], mutate: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut buf = base.to_vec();
    mutate(&mut buf);
    buf
}

/// يكتب قيمة `u16` عند الإزاحة `off` بالترتيب البايتي المحدَّد (`is_le`).
pub fn put_u16_endian(buf: &mut [u8], off: usize, v: u16, is_le: bool) {
    let b = if is_le {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    };
    if let Some(dst) = off.checked_add(2).and_then(|end| buf.get_mut(off..end)) {
        dst.copy_from_slice(&b);
    }
}

/// يكتب قيمة `u32` عند الإزاحة `off` بالترتيب البايتي المحدَّد (`is_le`).
pub fn put_u32_endian(buf: &mut [u8], off: usize, v: u32, is_le: bool) {
    let b = if is_le {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    };
    if let Some(dst) = off.checked_add(4).and_then(|end| buf.get_mut(off..end)) {
        dst.copy_from_slice(&b);
    }
}

/// يكتب قيمة `u64` عند الإزاحة `off` بالترتيب البايتي المحدَّد (`is_le`).
pub fn put_u64_endian(buf: &mut [u8], off: usize, v: u64, is_le: bool) {
    let b = if is_le {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    };
    if let Some(dst) = off.checked_add(8).and_then(|end| buf.get_mut(off..end)) {
        dst.copy_from_slice(&b);
    }
}

/// مواصفات مدخل ترويسة برنامج `ELF64` (`Elf64_Phdr`) لاختبارات المحلّل.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64PhdrSpec {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

/// يكتب مدخل `Elf64_Phdr` عند الإزاحة البايتية `base` بالترتيب البايتي المحدَّد (`is_le`).
pub fn write_phdr_endian(buf: &mut [u8], base: usize, is_le: bool, spec: Elf64PhdrSpec) {
    put_u32_endian(buf, base, spec.p_type, is_le);
    put_u32_endian(buf, base + 4, spec.p_flags, is_le);
    put_u64_endian(buf, base + 8, spec.p_offset, is_le);
    put_u64_endian(buf, base + 16, spec.p_vaddr, is_le);
    put_u64_endian(buf, base + 32, spec.p_filesz, is_le);
    put_u64_endian(buf, base + 40, spec.p_memsz, is_le);
    put_u64_endian(buf, base + 48, spec.p_align, is_le);
}

/// يكتب مدخل `Elf64_Phdr` بترتيب Little-Endian في الفهرس `idx` مباشرةً بعد ترويسة `ELF64`.
pub fn write_le_phdr(buf: &mut [u8], idx: usize, spec: Elf64PhdrSpec) {
    let base = ELF64_HEADER_LEN + idx * usize::from(ELF64_PHDR_MIN_SIZE);
    write_phdr_endian(buf, base, true, spec);
}

/// يبني صورة `ELF64` بترتيب Little-Endian (`ET_DYN` / `x86_64`) مع `e_phoff = 64` و`e_phnum = phnum`.
pub fn build_le_elf64(phnum: u16, total_len: usize) -> Vec<u8> {
    let mut elf = vec![0u8; total_len];
    if let Some(hdr) = elf.get_mut(..7) {
        // Magic + ELFCLASS64 (2) + Little-Endian (1) + EI_VERSION (1)
        hdr.copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    }
    put_u16_endian(&mut elf, 16, 3, true); // ET_DYN
    put_u16_endian(&mut elf, 18, 0x3E, true); // x86_64
    put_u32_endian(&mut elf, 20, 1, true); // e_version = EV_CURRENT
    put_u64_endian(&mut elf, 32, ELF64_HEADER_LEN as u64, true); // e_phoff
    put_u16_endian(&mut elf, 52, ELF64_HEADER_LEN as u16, true); // e_ehsize
    put_u16_endian(&mut elf, 54, ELF64_PHDR_MIN_SIZE, true); // e_phentsize
    put_u16_endian(&mut elf, 56, phnum, true); // e_phnum
    elf
}

/// يبني صورة `ELF64` بترتيب Little-Endian ويكتب جميع ترويسات البرامج `phdrs` متتاليةً بعد الترويسة.
pub fn build_le_elf64_with_phdrs(total_len: usize, phdrs: &[Elf64PhdrSpec]) -> Vec<u8> {
    let mut elf = build_le_elf64(phdrs.len() as u16, total_len);
    for (idx, spec) in phdrs.iter().copied().enumerate() {
        write_le_phdr(&mut elf, idx, spec);
    }
    elf
}

/// يبني صورة `ELF64` ذات جدول مقاطع موسَّع (`e_shnum = 0`, `e_shstrndx = SHN_XINDEX`)
/// مع ملء `shdr[0].sh_size` و`shdr[0].sh_link` عند صلاحية `e_shoff`.
pub fn build_xindex_elf(
    is_le: bool,
    e_shoff: u64,
    e_shentsize: u16,
    sh0_size: u64,
    sh0_link: u32,
    total_len: usize,
) -> Vec<u8> {
    let mut elf = vec![0u8; total_len];
    if let Some(hdr) = elf.get_mut(..7) {
        // Magic + ELFCLASS64 (2) + endianness + EI_VERSION (1)
        hdr.copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, if is_le { 1 } else { 2 }, 1]);
    }
    put_u16_endian(&mut elf, 16, 3, is_le); // ET_DYN
    put_u16_endian(&mut elf, 18, 0x3E, is_le); // x86_64
    put_u32_endian(&mut elf, 20, 1, is_le); // e_version = EV_CURRENT
    put_u64_endian(&mut elf, 40, e_shoff, is_le);
    put_u16_endian(&mut elf, 52, ELF64_HEADER_LEN as u16, is_le);
    put_u16_endian(&mut elf, 58, e_shentsize, is_le);
    put_u16_endian(&mut elf, 60, 0, is_le); // e_shnum = 0 (extended)
    put_u16_endian(&mut elf, 62, SHN_XINDEX, is_le);

    if let Ok(shoff_usize) = usize::try_from(e_shoff)
        && shoff_usize >= ELF64_HEADER_LEN
        && shoff_usize.saturating_add(44) <= elf.len()
    {
        put_u64_endian(&mut elf, shoff_usize + 32, sh0_size, is_le);
        put_u32_endian(&mut elf, shoff_usize + 40, sh0_link, is_le);
    }
    elf
}

/// يبني صورة `ELF64` بحجم `0x3000` تستخدم `PN_XNUM` (`e_phnum = 0xFFFF`, `e_shoff = 0x2000`,
/// `e_shnum = 0`, `e_shstrndx = 1`, `shdr[0].sh_size = 2`, `shdr[0].sh_info = phdrs.len()`)
/// وتكتب ترويسات البرنامج المُمرَّرة بدءًا من الإزاحة `64`.
pub fn build_pn_xnum_elf(is_le: bool, phdrs: &[Elf64PhdrSpec]) -> Vec<u8> {
    let mut elf = vec![0u8; 0x3000];
    if let Some(hdr) = elf.get_mut(..7) {
        hdr.copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, if is_le { 1 } else { 2 }, 1]);
    }
    put_u16_endian(&mut elf, 16, 3, is_le);
    put_u16_endian(&mut elf, 18, if is_le { 0x3E } else { 0x16 }, is_le);
    put_u32_endian(&mut elf, 20, 1, is_le);
    put_u64_endian(&mut elf, 32, ELF64_HEADER_LEN as u64, is_le);
    put_u64_endian(&mut elf, 40, 0x2000, is_le);
    put_u16_endian(&mut elf, 52, ELF64_HEADER_LEN as u16, is_le);
    put_u16_endian(&mut elf, 54, ELF64_PHDR_MIN_SIZE, is_le);
    put_u16_endian(&mut elf, 56, PN_XNUM, is_le);
    put_u16_endian(&mut elf, 58, ELF64_SHDR_MIN_SIZE, is_le);
    put_u16_endian(&mut elf, 60, 0, is_le);
    put_u16_endian(&mut elf, 62, 1, is_le);
    // shdr[0] عند 0x2000: sh_size = 2, sh_link = 0, sh_info = phdrs.len()
    put_u64_endian(&mut elf, 0x2000 + 32, 2, is_le);
    put_u32_endian(&mut elf, 0x2000 + 44, phdrs.len() as u32, is_le);
    for (idx, &spec) in phdrs.iter().enumerate() {
        let base = ELF64_HEADER_LEN + idx * usize::from(ELF64_PHDR_MIN_SIZE);
        write_phdr_endian(&mut elf, base, is_le, spec);
    }
    elf
}
