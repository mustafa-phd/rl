use super::sample_elf64_le;
use level_09_crypto_pqc::binary_vm::{
    BinaryParseError, ELF64_HEADER_LEN, Elf64Header, PF_R, PF_W, PF_X, PT_GNU_RELRO, PT_GNU_STACK,
    PT_LOAD, PhdrError, VmOutput, parse_elf64_header, parse_elf64_program_headers,
    slice_checked_region,
};

#[test]
fn submodule_paths_match_facade_reexports() {
    use level_09_crypto_pqc::binary_vm::{bounds, elf64, vm};

    let elf = sample_elf64_le();
    let hdr = elf64::parse_elf64_header(&elf).unwrap();
    assert_eq!(hdr.program_table(&elf).unwrap().len(), 56);
    assert_eq!(
        bounds::slice_checked_region(&elf, 0, 1, 4),
        Ok(b"\x7fELF".as_slice())
    );
    assert_eq!(
        vm::run_vm(&[vm::OP_PUSH_U8, 7, vm::OP_HALT], 10, 0),
        Ok((7, VmOutput::new()))
    );
}

#[test]
fn elf64_parses_valid_le_and_be_headers_program_and_section_tables() {
    let elf_le = sample_elf64_le();
    let parsed = parse_elf64_header(&elf_le).unwrap();
    assert_eq!(
        parsed,
        Elf64Header {
            endianness: level_09_crypto_pqc::binary_vm::Endianness::Little,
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
    assert_eq!(
        parsed_be.endianness,
        level_09_crypto_pqc::binary_vm::Endianness::Big
    );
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

    // Program Header بحجم مدخل أقل أو أكبر من 56 بايت مرفوض (المطابقة الصارمة e_phentsize == 56)
    let mut small_phent = sample_elf64_le();
    small_phent[54..56].copy_from_slice(&32u16.to_le_bytes());
    assert_eq!(
        parse_elf64_header(&small_phent),
        Err(BinaryParseError::InvalidProgramHeaderSize(32))
    );

    let mut oversized_phent = sample_elf64_le();
    oversized_phent[54..56].copy_from_slice(&64u16.to_le_bytes());
    assert_eq!(
        parse_elf64_header(&oversized_phent),
        Err(BinaryParseError::InvalidProgramHeaderSize(64))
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
