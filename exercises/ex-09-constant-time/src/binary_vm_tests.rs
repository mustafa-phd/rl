use super::*;

fn sample_elf64(is_le: bool, phoff: u64, phentsize: u16, phnum: u16, total_len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // 64-bit
    buf[5] = if is_le { 1 } else { 2 };
    buf[6] = 1; // EI_VERSION

    let w16 = |b: &mut [u8], v: u16| {
        b.copy_from_slice(&if is_le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        });
    };
    let w32 = |b: &mut [u8], v: u32| {
        b.copy_from_slice(&if is_le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        });
    };
    let w64 = |b: &mut [u8], v: u64| {
        b.copy_from_slice(&if is_le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        });
    };

    w16(&mut buf[16..18], 3); // ET_DYN
    w16(&mut buf[18..20], 0x3E); // x86_64
    w32(&mut buf[20..24], 1); // e_version = EV_CURRENT (1)
    w64(&mut buf[24..32], 0x401000);
    w64(&mut buf[32..40], phoff);
    w16(&mut buf[52..54], 64); // e_ehsize = 64 (ELF64 header size)
    w16(&mut buf[54..56], phentsize);
    w16(&mut buf[56..58], phnum);
    buf
}

#[test]
fn parse_elf64_accepts_valid_little_and_big_endian_headers() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("binary_vm.rs"))
        .expect("binary_vm.rs must parse cleanly");
    ast.assert_non_exhaustive("src/binary_vm.rs", &["ElfError", "VmError"])
        .expect("حارس #[non_exhaustive] على ElfError و VmError");

    let le_elf = sample_elf64(true, 64, 56, 2, 64 + 56 * 2);
    let summary = parse_elf64_magic_and_class(&le_elf).expect("valid LE ELF64");
    assert_eq!(
        summary,
        Elf64Summary {
            endianness: Endianness::Little,
            e_type: 3,
            machine: 0x3E,
            entry_point: 0x401000,
            phoff: 64,
            phentsize: 56,
            phnum: 2,
        }
    );

    let be_elf = sample_elf64(false, 64, 56, 2, 64 + 56 * 2);
    let be_summary = parse_elf64_magic_and_class(&be_elf).expect("valid BE ELF64");
    assert_eq!(
        be_summary,
        Elf64Summary {
            endianness: Endianness::Big,
            e_type: 3,
            machine: 0x3E,
            entry_point: 0x401000,
            phoff: 64,
            phentsize: 56,
            phnum: 2,
        }
    );

    // ملف ELF64 صالح بلا جدول Program Headers (phnum == 0 && phentsize == 0)
    let no_phdr_elf = sample_elf64(true, 0, 0, 0, 64);
    let no_phdr_summary =
        parse_elf64_magic_and_class(&no_phdr_elf).expect("valid ELF64 with phnum == 0");
    assert_eq!(
        no_phdr_summary,
        Elf64Summary {
            endianness: Endianness::Little,
            e_type: 3,
            machine: 0x3E,
            entry_point: 0x401000,
            phoff: 0,
            phentsize: 0,
            phnum: 0,
        }
    );

    // قبول phoff > 64 و phentsize > 56 الصالحَين (لمنع تمرير فحوصات المساواة الصارمة == 64 أو == 56)
    let shifted_phoff_elf = sample_elf64(true, 128, 56, 2, 128 + 56 * 2);
    assert_eq!(
        parse_elf64_magic_and_class(&shifted_phoff_elf),
        Ok(Elf64Summary {
            endianness: Endianness::Little,
            e_type: 3,
            machine: 0x3E,
            entry_point: 0x401000,
            phoff: 128,
            phentsize: 56,
            phnum: 2,
        })
    );

    let extended_phentsize_elf = sample_elf64(false, 64, 64, 2, 64 + 64 * 2);
    assert_eq!(
        parse_elf64_magic_and_class(&extended_phentsize_elf),
        Ok(Elf64Summary {
            endianness: Endianness::Big,
            e_type: 3,
            machine: 0x3E,
            entry_point: 0x401000,
            phoff: 64,
            phentsize: 64,
            phnum: 2,
        })
    );

    // قبول جدول Program Headers يتجاوز حجمه u16::MAX (64 * 1025 = 65_600 > 65_535) عند توفر البايتات كاملة
    let wide_phdr_elf = sample_elf64(true, 64, 64, 1025, 64 + 64 * 1025);
    assert_eq!(
        parse_elf64_magic_and_class(&wide_phdr_elf),
        Ok(Elf64Summary {
            endianness: Endianness::Little,
            e_type: 3,
            machine: 0x3E,
            entry_point: 0x401000,
            phoff: 64,
            phentsize: 64,
            phnum: 1025,
        })
    );
}

#[test]
fn parse_elf64_rejects_malformed_headers_and_phdr_overflows() {
    assert_eq!(
        parse_elf64_magic_and_class(&[0u8; 63]),
        Err(ElfError::Truncated)
    );

    let mut bad_magic = sample_elf64(true, 0, 0, 0, 64);
    bad_magic[0] = 0x00;
    assert_eq!(
        parse_elf64_magic_and_class(&bad_magic),
        Err(ElfError::BadMagic)
    );

    let mut elf32 = sample_elf64(true, 0, 0, 0, 64);
    elf32[4] = 1;
    assert_eq!(
        parse_elf64_magic_and_class(&elf32),
        Err(ElfError::UnsupportedClass(1))
    );

    let mut bad_endian = sample_elf64(true, 0, 0, 0, 64);
    bad_endian[5] = 9;
    assert_eq!(
        parse_elf64_magic_and_class(&bad_endian),
        Err(ElfError::UnsupportedEndianness(9))
    );

    let mut bad_ver = sample_elf64(true, 0, 0, 0, 64);
    bad_ver[6] = 2;
    assert_eq!(
        parse_elf64_magic_and_class(&bad_ver),
        Err(ElfError::UnsupportedVersion(2))
    );

    let mut bad_e_version = sample_elf64(true, 0, 0, 0, 64);
    bad_e_version[20..24].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        parse_elf64_magic_and_class(&bad_e_version),
        Err(ElfError::UnsupportedHeaderVersion(0))
    );
    bad_e_version[20..24].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(
        parse_elf64_magic_and_class(&bad_e_version),
        Err(ElfError::UnsupportedHeaderVersion(2))
    );

    let mut bad_ehsize = sample_elf64(true, 0, 0, 0, 64);
    bad_ehsize[52..54].copy_from_slice(&52u16.to_le_bytes());
    assert_eq!(
        parse_elf64_magic_and_class(&bad_ehsize),
        Err(ElfError::InvalidHeaderSize(52))
    );

    // فيضان u64 في phoff + phentsize * phnum
    let overflow_phdr = sample_elf64(true, u64::MAX - 10, 56, 2, 128);
    assert_eq!(
        parse_elf64_magic_and_class(&overflow_phdr),
        Err(ElfError::InvalidProgramHeaderTable)
    );

    // phentsize أصغر من 56 بايت
    let small_phentsize = sample_elf64(true, 64, 32, 1, 128);
    assert_eq!(
        parse_elf64_magic_and_class(&small_phentsize),
        Err(ElfError::InvalidProgramHeaderTable)
    );

    // جدول Program Headers يمتد خارج حجم الملف
    let oob_phdr = sample_elf64(true, 64, 56, 2, 100);
    assert_eq!(
        parse_elf64_magic_and_class(&oob_phdr),
        Err(ElfError::InvalidProgramHeaderTable)
    );

    // جدول Program Headers يتداخل مع ترويسة ELF64 الثابتة (phoff < 64 مع phnum > 0)
    for bad_phoff in [0u64, 8, 63] {
        let overlapping_phdr = sample_elf64(true, bad_phoff, 56, 1, 128);
        assert_eq!(
            parse_elf64_magic_and_class(&overlapping_phdr),
            Err(ElfError::InvalidProgramHeaderTable)
        );
    }

    // مخزن مقطوع سيمرّ خطأً إذا التفّ ضرب phentsize * phnum داخل u16 (64u16.wrapping_mul(1025) == 64)
    let u16_wrap_truncated = sample_elf64(true, 64, 64, 1025, 64 + 64);
    assert_eq!(
        parse_elf64_magic_and_class(&u16_wrap_truncated),
        Err(ElfError::InvalidProgramHeaderTable)
    );
    let wide_off_by_one = sample_elf64(true, 64, 64, 1025, 64 + 64 * 1025 - 1);
    assert_eq!(
        parse_elf64_magic_and_class(&wide_off_by_one),
        Err(ElfError::InvalidProgramHeaderTable)
    );
}

#[test]
fn vm_exec_bounded_evaluates_valid_stack_programs() {
    let mut vm = Vm::new();
    let prog = [Op::Push(10), Op::Push(32), Op::Add, Op::Halt];
    assert_eq!(vm.exec_bounded(&prog, 10), Ok(42));

    // (5 + 5) - 3 = 7
    let prog2 = [
        Op::Push(5),
        Op::Dup,
        Op::Add,
        Op::Push(3),
        Op::Sub,
        Op::Halt,
    ];
    assert_eq!(vm.exec_bounded(&prog2, 6), Ok(7));

    // بلوغ السقف الدقيق للمكدس (MAX_VM_STACK = 16) عبر Op::Push يجب أن ينجح
    let mut exact_push_prog: Vec<Op> = (1..=MAX_VM_STACK as i64).map(Op::Push).collect();
    exact_push_prog.push(Op::Halt);
    assert_eq!(
        vm.exec_bounded(&exact_push_prog, (MAX_VM_STACK + 1) as u64),
        Ok(MAX_VM_STACK as i64)
    );

    // بلوغ السقف الدقيق للمكدس (MAX_VM_STACK = 16) عبر Op::Dup يجب أن ينجح
    let mut exact_dup_prog: Vec<Op> = (1..MAX_VM_STACK as i64).map(Op::Push).collect();
    exact_dup_prog.push(Op::Dup);
    exact_dup_prog.push(Op::Halt);
    assert_eq!(
        vm.exec_bounded(&exact_dup_prog, (MAX_VM_STACK + 1) as u64),
        Ok((MAX_VM_STACK - 1) as i64)
    );
}

#[test]
fn vm_exec_bounded_traps_gas_stack_overflow_underflow_and_arithmetic() {
    let mut vm = Vm::new();

    // نفاد الوقود
    let prog = [Op::Push(1), Op::Push(2), Op::Add, Op::Halt];
    assert_eq!(vm.exec_bounded(&prog, 3), Err(VmError::OutOfGas));
    assert_eq!(vm.exec_bounded(&[Op::Halt], 0), Err(VmError::OutOfGas));

    // تجاوز سقف المكدس (17 عملية Push بينما الحد 16، وكذلك Op::Dup عند الامتلاء)
    let mut overflow_prog = vec![Op::Push(1); MAX_VM_STACK + 1];
    overflow_prog.push(Op::Halt);
    assert_eq!(
        vm.exec_bounded(&overflow_prog, 64),
        Err(VmError::StackOverflow)
    );
    let mut dup_overflow_prog = vec![Op::Push(1); MAX_VM_STACK];
    dup_overflow_prog.push(Op::Dup);
    dup_overflow_prog.push(Op::Halt);
    assert_eq!(
        vm.exec_bounded(&dup_overflow_prog, 64),
        Err(VmError::StackOverflow)
    );

    // نقصان المكدس (بما في ذلك Op::Dup على مكدس فارغ)
    assert_eq!(
        vm.exec_bounded(&[Op::Dup, Op::Halt], 10),
        Err(VmError::StackUnderflow)
    );
    assert_eq!(
        vm.exec_bounded(&[Op::Add, Op::Halt], 10),
        Err(VmError::StackUnderflow)
    );
    assert_eq!(
        vm.exec_bounded(&[Op::Push(1), Op::Sub, Op::Halt], 10),
        Err(VmError::StackUnderflow)
    );
    assert_eq!(
        vm.exec_bounded(&[Op::Halt], 10),
        Err(VmError::StackUnderflow)
    );

    // فيضان حسابي في Add و Sub بالاتجاهين الموجب والسالب
    assert_eq!(
        vm.exec_bounded(&[Op::Push(i64::MAX), Op::Push(1), Op::Add, Op::Halt], 10),
        Err(VmError::ArithmeticOverflow)
    );
    assert_eq!(
        vm.exec_bounded(&[Op::Push(i64::MIN), Op::Push(-1), Op::Add, Op::Halt], 10),
        Err(VmError::ArithmeticOverflow)
    );
    assert_eq!(
        vm.exec_bounded(&[Op::Push(i64::MIN), Op::Push(1), Op::Sub, Op::Halt], 10),
        Err(VmError::ArithmeticOverflow)
    );
    assert_eq!(
        vm.exec_bounded(&[Op::Push(i64::MAX), Op::Push(-1), Op::Sub, Op::Halt], 10),
        Err(VmError::ArithmeticOverflow)
    );

    // غياب Halt (بما في ذلك استهلاك آخر وحدة وقود بالضبط على Op::Push(7) أو برنامج فارغ برصيد صفر)
    assert_eq!(
        vm.exec_bounded(&[Op::Push(7)], 10),
        Err(VmError::MissingHalt)
    );
    assert_eq!(
        vm.exec_bounded(&[Op::Push(7)], 1),
        Err(VmError::MissingHalt)
    );
    assert_eq!(vm.exec_bounded(&[], 0), Err(VmError::MissingHalt));
}

#[test]
fn validate_elf64_program_headers_enforces_wx_nx_and_segment_bounds() {
    let mut raw = sample_elf64(true, 64, 56, 2, 64 + 56 * 2 + 64);
    let write_phdr =
        |buf: &mut [u8], p_type: u32, p_flags: u32, off: u64, filesz: u64, memsz: u64| {
            buf[0..4].copy_from_slice(&p_type.to_le_bytes());
            buf[4..8].copy_from_slice(&p_flags.to_le_bytes());
            buf[8..16].copy_from_slice(&off.to_le_bytes());
            buf[16..24].copy_from_slice(&0x400000u64.to_le_bytes());
            buf[32..40].copy_from_slice(&filesz.to_le_bytes());
            buf[40..48].copy_from_slice(&memsz.to_le_bytes());
        };
    // Valid PT_LOAD (R|X) + valid PT_GNU_STACK (R|W, no X)
    write_phdr(&mut raw[64..120], PT_LOAD, PF_R | PF_X, 64 + 112, 32, 64);
    write_phdr(&mut raw[120..176], PT_GNU_STACK, PF_R | PF_W, 0, 0, 0);

    let summary = parse_elf64_magic_and_class(&raw).expect("valid ELF64");
    let phdrs = validate_elf64_program_headers(&raw, &summary).expect("valid W^X and NX");
    assert_eq!(phdrs.len(), 2);

    // W^X violation on PT_LOAD
    let mut wx = raw.clone();
    write_phdr(
        &mut wx[64..120],
        PT_LOAD,
        PF_R | PF_W | PF_X,
        64 + 112,
        32,
        64,
    );
    assert_eq!(
        validate_elf64_program_headers(&wx, &summary),
        Err(ElfError::WritableExecutableSegment)
    );

    // Executable stack violation on PT_GNU_STACK
    let mut exec_stack = raw.clone();
    write_phdr(
        &mut exec_stack[120..176],
        PT_GNU_STACK,
        PF_R | PF_W | PF_X,
        0,
        0,
        0,
    );
    assert_eq!(
        validate_elf64_program_headers(&exec_stack, &summary),
        Err(ElfError::ExecutableStack)
    );

    // p_filesz > p_memsz
    let mut bad_sz = raw.clone();
    write_phdr(&mut bad_sz[64..120], PT_LOAD, PF_R, 64 + 112, 64, 32);
    assert_eq!(
        validate_elf64_program_headers(&bad_sz, &summary),
        Err(ElfError::SegmentFileszExceedsMemsz)
    );

    // p_offset + p_filesz out of bounds
    let mut oob = raw.clone();
    write_phdr(&mut oob[64..120], PT_LOAD, PF_R, 64 + 112, 1024, 1024);
    assert_eq!(
        validate_elf64_program_headers(&oob, &summary),
        Err(ElfError::SegmentOutOfBounds)
    );

    // فيضان u64 في p_offset + p_filesz (مع p_filesz <= p_memsz حتى يُفحص الفيضان مباشرة)
    let mut overflow_seg = raw.clone();
    write_phdr(
        &mut overflow_seg[64..120],
        PT_LOAD,
        PF_R,
        u64::MAX - 15,
        32,
        32,
    );
    assert_eq!(
        validate_elf64_program_headers(&overflow_seg, &summary),
        Err(ElfError::SegmentOutOfBounds)
    );
}

#[test]
fn validate_elf64_program_headers_handles_big_endian_headers() {
    let mut be_raw = sample_elf64(false, 64, 56, 2, 64 + 56 * 2 + 64);
    let write_phdr_be =
        |buf: &mut [u8], p_type: u32, p_flags: u32, off: u64, filesz: u64, memsz: u64| {
            buf[0..4].copy_from_slice(&p_type.to_be_bytes());
            buf[4..8].copy_from_slice(&p_flags.to_be_bytes());
            buf[8..16].copy_from_slice(&off.to_be_bytes());
            buf[16..24].copy_from_slice(&0x400000u64.to_be_bytes());
            buf[32..40].copy_from_slice(&filesz.to_be_bytes());
            buf[40..48].copy_from_slice(&memsz.to_be_bytes());
        };
    write_phdr_be(&mut be_raw[64..120], PT_LOAD, PF_R | PF_X, 64 + 112, 32, 64);
    write_phdr_be(&mut be_raw[120..176], PT_GNU_STACK, PF_R | PF_W, 0, 0, 0);

    let be_summary = parse_elf64_magic_and_class(&be_raw).expect("valid BE ELF64");
    let phdrs = validate_elf64_program_headers(&be_raw, &be_summary).expect("valid BE W^X and NX");
    assert_eq!(
        phdrs,
        vec![
            Elf64Phdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 64 + 112,
                p_vaddr: 0x400000,
                p_filesz: 32,
                p_memsz: 64,
            },
            Elf64Phdr {
                p_type: PT_GNU_STACK,
                p_flags: PF_R | PF_W,
                p_offset: 0,
                p_vaddr: 0x400000,
                p_filesz: 0,
                p_memsz: 0,
            },
        ]
    );

    // انتهاك W^X في ترويسة Big-Endian
    let mut be_wx = be_raw.clone();
    write_phdr_be(
        &mut be_wx[64..120],
        PT_LOAD,
        PF_R | PF_W | PF_X,
        64 + 112,
        32,
        64,
    );
    assert_eq!(
        validate_elf64_program_headers(&be_wx, &be_summary),
        Err(ElfError::WritableExecutableSegment)
    );

    // انتهاك NX في PT_GNU_STACK بترتيب Big-Endian
    let mut be_exec_stack = be_raw.clone();
    write_phdr_be(
        &mut be_exec_stack[120..176],
        PT_GNU_STACK,
        PF_R | PF_W | PF_X,
        0,
        0,
        0,
    );
    assert_eq!(
        validate_elf64_program_headers(&be_exec_stack, &be_summary),
        Err(ElfError::ExecutableStack)
    );
}

#[test]
fn verified_program_checks_jumps_and_vm_handles_div_overflow_and_jumps() {
    let valid_ops = [
        Op::Push(20),
        Op::Push(4),
        Op::Div,
        Op::Push(0),
        Op::Jz(6),
        Op::Push(999),
        Op::Halt,
    ];
    let verified = CheckedProgram::verify(&valid_ops).expect("valid jump targets");
    let mut vm = Vm::new();
    assert_eq!(vm.exec_verified(&verified, 16), Ok(5));

    // سلوك Op::Jz عند قيمة غير صفرية: لا يقفز بل يتابع التعليمة التالية (fallthrough)
    let jz_fallthrough_ops = [
        Op::Push(10),
        Op::Push(1),
        Op::Jz(5),
        Op::Push(32),
        Op::Add,
        Op::Halt,
    ];
    let verified_fallthrough =
        CheckedProgram::verify(&jz_fallthrough_ops).expect("valid Jz fallthrough program");
    assert_eq!(vm.exec_verified(&verified_fallthrough, 16), Ok(42));

    // سلوك Op::Jz عند قيمة سالبة غير صفرية: يتابع التنفيذ أيضًا دون قفز
    let jz_neg_fallthrough = [
        Op::Push(10),
        Op::Push(-7),
        Op::Jz(5),
        Op::Push(5),
        Op::Sub,
        Op::Halt,
    ];
    assert_eq!(vm.exec_bounded(&jz_neg_fallthrough, 16), Ok(5));

    // نقصان المكدس عند Op::Jz على مكدس فارغ ورفض هدف قفز خارج الحدود في Op::Jz
    assert_eq!(
        vm.exec_bounded(&[Op::Jz(0), Op::Halt], 10),
        Err(VmError::StackUnderflow)
    );
    assert_eq!(
        CheckedProgram::verify(&[Op::Push(0), Op::Jz(99), Op::Halt]),
        Err(VmError::InvalidJumpTarget(99))
    );
    assert_eq!(
        vm.exec_bounded(&[Op::Push(0), Op::Jz(99), Op::Halt], 10),
        Err(VmError::InvalidJumpTarget(99))
    );

    // Invalid jump target rejected statically before execution
    let bad_jump = [Op::Jmp(99), Op::Halt];
    assert_eq!(
        CheckedProgram::verify(&bad_jump),
        Err(VmError::InvalidJumpTarget(99))
    );

    // Program exceeding MAX_VM_PROGRAM_LEN rejected statically
    let huge = vec![Op::Halt; MAX_VM_PROGRAM_LEN + 1];
    assert_eq!(CheckedProgram::verify(&huge), Err(VmError::ProgramTooLarge));

    // Div by zero and i64::MIN / -1 overflow
    assert_eq!(
        vm.exec_bounded(&[Op::Push(10), Op::Push(0), Op::Div, Op::Halt], 10),
        Err(VmError::DivisionByZero)
    );
    assert_eq!(
        vm.exec_bounded(&[Op::Push(i64::MIN), Op::Push(-1), Op::Div, Op::Halt], 10),
        Err(VmError::ArithmeticOverflow)
    );
}
