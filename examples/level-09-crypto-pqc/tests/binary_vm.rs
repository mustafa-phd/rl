#![forbid(unsafe_code)]

use level_09_crypto_pqc::binary_vm::{
    BinaryParseError, CAP_EMIT, ELF64_HEADER_LEN, Elf64Header, IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, MAX_CODE_LEN, MAX_EMIT, MAX_MEM, MAX_STACK, OP_ADD,
    OP_DIV, OP_HALT, OP_HOST_EMIT, OP_JMP, OP_JNZ, OP_JZ, OP_LOAD, OP_MUL, OP_PUSH_I64, OP_PUSH_U8,
    OP_STORE, OP_SUB, PE_COFF_HEADER_LEN, PE_MAX_SECTIONS, PE32_OPTIONAL_MAGIC,
    PE32_PLUS_OPTIONAL_HEADER_MIN_LEN, PE32_PLUS_OPTIONAL_MAGIC, PF_R, PF_W, PF_X, PT_GNU_RELRO,
    PT_GNU_STACK, PT_LOAD, PeCoffHeader, PeFormat, PeSectionError, PhdrError, SHN_XINDEX,
    VerifiedProgram, VmError, VmOutput, parse_elf64_header, parse_elf64_program_headers,
    parse_pe_coff_header, parse_pe_section_headers, parse_pe_signature, run_vm,
    slice_checked_region, verify_jump_targets,
};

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
fn submodule_paths_match_facade_reexports() {
    use level_09_crypto_pqc::binary_vm::{bounds, elf64, pe_coff, vm};

    let elf = sample_elf64_le();
    let hdr = elf64::parse_elf64_header(&elf).unwrap();
    assert_eq!(hdr.program_table(&elf).unwrap().len(), 56);
    assert_eq!(
        bounds::slice_checked_region(&elf, 0, 1, 4),
        Ok(b"\x7fELF".as_slice())
    );
    assert_eq!(
        pe_coff::parse_pe_signature(&[]),
        Err(pe_coff::BinaryParseError::Truncated)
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
        Ok((42, VmOutput::new()))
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
        Ok((42, VmOutput::new()))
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
    let (top, emitted) = run_vm(&mem_and_emit, 100, CAP_EMIT).unwrap();
    assert_eq!((top, emitted.as_slice()), (42, &[42][..]));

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
    let (top, emitted) = run_vm(&at_limit, 100, CAP_EMIT).unwrap();
    assert_eq!((top, emitted.as_slice()), (99, expected.as_slice()));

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
    assert_eq!(run_vm(&jmp_skip, 10, 0), Ok((42, VmOutput::new())));

    // 2) تفرّع مشروط (OP_JZ): يقفز عند الصفر ويكمل عند غير الصفر
    let jz_taken = [
        OP_PUSH_U8, 0, // ip 0..2
        OP_JZ, 6, // ip 2..4 -> cond == 0 => يقفز إلى 6
        OP_PUSH_U8, 1, // ip 4..6 (يُتجاوز)
        OP_PUSH_U8, 77,      // ip 6..8
        OP_HALT, // ip 8
    ];
    assert_eq!(run_vm(&jz_taken, 10, 0), Ok((77, VmOutput::new())));

    let jz_not_taken = [
        OP_PUSH_U8, 5, // ip 0..2
        OP_JZ, 7, // ip 2..4 -> cond != 0 => لا يقفز
        OP_PUSH_U8, 11,      // ip 4..6
        OP_HALT, // ip 6
        OP_PUSH_U8, 99,      // ip 7..9
        OP_HALT, // ip 9
    ];
    assert_eq!(run_vm(&jz_not_taken, 10, 0), Ok((11, VmOutput::new())));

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
    assert_eq!(run_vm(&countdown_sum, 200, 0), Ok((15, VmOutput::new())));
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
        Ok((42, VmOutput::new()))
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
    assert_eq!(run_vm(&exact_max, 10, 0), Ok((42, VmOutput::new())));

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
    assert_eq!(run_vm(&long_prog, 500, 0), Ok((99, VmOutput::new())));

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

    // 1ب) عند e_shnum == 0 يُقبل e_shstrndx == 0 (SHN_UNDEF) و 0xFFFF (SHN_XINDEX) وتُرفض أي قيمة أخرى
    let mut zero_sections_ok = sample_elf64_le();
    zero_sections_ok[40..48].copy_from_slice(&0u64.to_le_bytes()); // e_shoff = 0
    zero_sections_ok[58..60].copy_from_slice(&0u16.to_le_bytes()); // e_shentsize = 0
    zero_sections_ok[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum = 0
    zero_sections_ok[62..64].copy_from_slice(&0u16.to_le_bytes()); // e_shstrndx = 0
    let parsed_zero = parse_elf64_header(&zero_sections_ok).unwrap();
    assert_eq!(parsed_zero.e_shnum, 0);
    assert_eq!(parsed_zero.e_shstrndx, 0);

    let mut zero_sections_xindex_no_shoff = zero_sections_ok.clone();
    zero_sections_xindex_no_shoff[62..64].copy_from_slice(&SHN_XINDEX.to_le_bytes());
    assert_eq!(
        parse_elf64_header(&zero_sections_xindex_no_shoff),
        Err(BinaryParseError::OverlappingHeaderRegion)
    );

    let mut zero_sections_xindex = vec![0u8; 64 + 128];
    zero_sections_xindex[..64].copy_from_slice(&zero_sections_ok[..64]);
    zero_sections_xindex[32..40].copy_from_slice(&0u64.to_le_bytes()); // e_phoff = 0
    zero_sections_xindex[56..58].copy_from_slice(&0u16.to_le_bytes()); // e_phnum = 0
    zero_sections_xindex[40..48].copy_from_slice(&64u64.to_le_bytes()); // e_shoff = 64
    zero_sections_xindex[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize = 64
    zero_sections_xindex[62..64].copy_from_slice(&SHN_XINDEX.to_le_bytes());
    zero_sections_xindex[64 + 32..64 + 40].copy_from_slice(&2u64.to_le_bytes()); // shdr[0].sh_size = 2
    zero_sections_xindex[64 + 40..64 + 44].copy_from_slice(&1u32.to_le_bytes()); // shdr[0].sh_link = 1
    let parsed_xindex = parse_elf64_header(&zero_sections_xindex).unwrap();
    assert_eq!(parsed_xindex.e_shnum, 0);
    assert_eq!(parsed_xindex.e_shstrndx, SHN_XINDEX);
    assert_eq!(
        parsed_xindex
            .section_table(&zero_sections_xindex)
            .unwrap()
            .len(),
        128
    );

    for invalid_shstrndx in [1u16, 0xFFFEu16] {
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
    let build_pe =
        |pe_offset: usize, num_sections: u16, opt_size: u16, opt_magic: u16, total_len: usize| {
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
            if usize::from(opt_size) >= 64 && opt_start + 64 <= pe.len() {
                pe[opt_start + 32..opt_start + 36].copy_from_slice(&0x1000u32.to_le_bytes());
                pe[opt_start + 36..opt_start + 40].copy_from_slice(&0x200u32.to_le_bytes());
                pe[opt_start + 56..opt_start + 60].copy_from_slice(&0x1_0000u32.to_le_bytes());
                let soh = (opt_start + usize::from(opt_size)).min(pe.len()) as u32;
                pe[opt_start + 60..opt_start + 64].copy_from_slice(&soh.to_le_bytes());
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
    let truncated_sections = build_pe(64, 3, 240, PE32_PLUS_OPTIONAL_MAGIC, 64 + 4 + 20 + 240 + 40);
    let hdr_trunc = parse_pe_coff_header(&truncated_sections).unwrap();
    assert_eq!(
        hdr_trunc.section_table(&truncated_sections),
        Err(BinaryParseError::OutOfBounds)
    );
}

#[test]
fn verified_program_typestate_bitset_words_and_inline_vm_output() {
    // 1) تحقق مرة واحدة ونفّذ مرتين بقناعي صلاحيات مختلفين دون إعادة تحقق
    let prog = [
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
    let verified = VerifiedProgram::verify(&prog).expect("valid program must verify");
    assert_eq!(verified.as_bytes(), &prog);
    assert_eq!(verified.execute(100, 0), Err(VmError::CapabilityDenied));

    let (top, out) = verified
        .execute(100, CAP_EMIT)
        .expect("privileged execution must succeed");
    assert_eq!(top, 42);
    assert_eq!(out.len(), 1);
    assert!(!out.is_empty());
    assert_eq!(out.as_slice(), &[42]);
    let deref_slice: &[i64] = &out;
    assert_eq!(deref_slice, &[42]);
    assert_eq!(VmOutput::new().len(), 0);
    assert!(VmOutput::new().is_empty());

    // 2) تغطية كلمات خريطة البتّات الأربع [u64; 4] (0..64، 64..128، 128..192، 192..256 بما فيها 255)
    for target in [2u8, 63, 64, 127, 128, 191, 192, 255] {
        // نبني برنامجًا بطول 256 بايت: OP_JMP <target> ثم OP_HALT حتى 255
        let mut valid_code = vec![OP_HALT; 256];
        valid_code[0] = OP_JMP;
        valid_code[1] = target;
        // نضع OP_PUSH_U8 + 77 في البداية إذا لم يكن الهدف 2، أو نكتفي بالتحقق السكوني
        assert!(
            VerifiedProgram::verify(&valid_code).is_ok(),
            "offset {target} is a valid instruction boundary"
        );

        // جعل الهدف يقع في منتصف تعليمة OP_PUSH_U8 (بايت المعامل عند target، والـ opcode عند target-1)
        if target >= 3 {
            let mut mid_code = vec![OP_HALT; 256];
            mid_code[0] = OP_JMP;
            mid_code[1] = target;
            mid_code[usize::from(target) - 1] = OP_PUSH_U8;
            mid_code[usize::from(target)] = OP_HALT;
            assert_eq!(
                VerifiedProgram::verify(&mid_code),
                Err(VmError::InvalidJumpTarget),
                "offset {target} inside OP_PUSH_U8 operand must be rejected"
            );
        }
    }

    // 3) حدود MAX_STACK و MAX_EMIT عبر VerifiedProgram::execute
    let mut exact_stack = Vec::with_capacity(MAX_STACK * 3);
    for _ in 0..MAX_STACK {
        exact_stack.extend_from_slice(&[OP_PUSH_U8, 1]);
    }
    exact_stack.extend(std::iter::repeat_n(OP_ADD, MAX_STACK - 1));
    exact_stack.push(OP_HALT);
    let verified_stack = VerifiedProgram::verify(&exact_stack).unwrap();
    let (sum, empty_out) = verified_stack.execute(500, 0).unwrap();
    assert_eq!(sum, MAX_STACK as i64);
    assert!(empty_out.is_empty());

    let mut exact_emit = Vec::with_capacity(MAX_EMIT * 3 + 3);
    for i in 0..MAX_EMIT {
        exact_emit.extend_from_slice(&[OP_PUSH_U8, i as u8, OP_HOST_EMIT]);
    }
    exact_emit.extend_from_slice(&[OP_PUSH_U8, 7, OP_HALT]);
    let verified_emit = VerifiedProgram::verify(&exact_emit).unwrap();
    let (val, full_out) = verified_emit.execute(200, CAP_EMIT).unwrap();
    assert_eq!(val, 7);
    assert_eq!(full_out.len(), MAX_EMIT);
    assert_eq!(full_out[0], 0);
    assert_eq!(full_out[MAX_EMIT - 1], (MAX_EMIT - 1) as i64);

    // 4) التحقق السكوني من حدود خلايا الذاكرة في OP_STORE و OP_LOAD قبل بدء التنفيذ (حتى للشفرة غير القابلة للوصول)
    let unreachable_bad_store = [OP_PUSH_U8, 1, OP_HALT, OP_STORE, MAX_MEM as u8];
    assert_eq!(
        VerifiedProgram::verify(&unreachable_bad_store),
        Err(VmError::MemoryOutOfBounds)
    );
    let unreachable_bad_load = [OP_PUSH_U8, 1, OP_HALT, OP_LOAD, (MAX_MEM as u8) + 5];
    assert_eq!(
        VerifiedProgram::verify(&unreachable_bad_load),
        Err(VmError::MemoryOutOfBounds)
    );
}

#[test]
fn pe_section_headers_parse_40_byte_entries_validate_raw_bounds_and_reject_wx() {
    let headers_end = 80 + 4 + PE_COFF_HEADER_LEN + 112;
    let data_offset = headers_end + 2 * 40;
    let mut pe = vec![0u8; data_offset + 128];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60..64].copy_from_slice(&80u32.to_le_bytes());
    pe[80..84].copy_from_slice(b"PE\0\0");
    pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[86..88].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
    pe[100..102].copy_from_slice(&112u16.to_le_bytes());
    pe[104..106].copy_from_slice(&PE32_PLUS_OPTIONAL_MAGIC.to_le_bytes());
    pe[104 + 32..104 + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[104 + 36..104 + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe[104 + 56..104 + 60].copy_from_slice(&0x1_0000u32.to_le_bytes());
    pe[104 + 60..104 + 64].copy_from_slice(&(data_offset as u32).to_le_bytes());

    let write_section = |buf: &mut [u8],
                         idx: usize,
                         name: &[u8; 8],
                         vsize: u32,
                         vaddr: u32,
                         raw_size: u32,
                         raw_ptr: u32,
                         chars: u32| {
        let base = headers_end + idx * 40;
        buf[base..base + 8].copy_from_slice(name);
        buf[base + 8..base + 12].copy_from_slice(&vsize.to_le_bytes());
        buf[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
        buf[base + 16..base + 20].copy_from_slice(&raw_size.to_le_bytes());
        buf[base + 20..base + 24].copy_from_slice(&raw_ptr.to_le_bytes());
        buf[base + 36..base + 40].copy_from_slice(&chars.to_le_bytes());
    };

    // 0: .text (R+X), 1: .data (R+W)
    write_section(
        &mut pe,
        0,
        b".text\0\0\0",
        64,
        0x1000,
        64,
        data_offset as u32,
        IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
    );
    write_section(
        &mut pe,
        1,
        b".data\0\0\0",
        64,
        0x2000,
        64,
        (data_offset + 64) as u32,
        IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
    );

    let coff = parse_pe_coff_header(&pe).unwrap();
    let sections = parse_pe_section_headers(&pe, &coff).unwrap();
    assert_eq!(sections.len(), 2);
    assert_eq!(&sections[0].name, b".text\0\0\0");
    assert!(!sections[0].is_rwx());
    assert_eq!(&sections[1].name, b".data\0\0\0");
    assert!(!sections[1].is_rwx());

    // رفض مقطع W^X (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
    let mut rwx_pe = pe.clone();
    write_section(
        &mut rwx_pe,
        0,
        b".rwx\0\0\0\0",
        64,
        0x1000,
        64,
        data_offset as u32,
        IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE,
    );
    assert_eq!(
        parse_pe_section_headers(&rwx_pe, &coff),
        Err(PeSectionError::WritableExecutableSection { index: 0 })
    );

    // رفض مقطع تمتد بياناته الخام خارج حدود الملف
    let mut oob_pe = pe;
    write_section(
        &mut oob_pe,
        1,
        b".data\0\0\0",
        64,
        0x2000,
        256,
        (data_offset + 64) as u32,
        IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
    );
    assert_eq!(
        parse_pe_section_headers(&oob_pe, &coff),
        Err(PeSectionError::SectionOutOfBounds { index: 1 })
    );
}
