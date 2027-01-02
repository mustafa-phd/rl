//! أهداف الاختبار العشوائي الخام والمهيكَل لآلة الشيفرة الوسيطة المحدودة الموارد
//! ([`VmInsn`]، [`encode_vm_program`]، [`fuzz_vm_structured`]، [`fuzz_run_vm`]).

use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::binary_vm;

/// تعليمة شيفرة وسيطة مهيكَلة لتوليد برامج آلة الشيفرة الوسيطة عبر `#[derive(Arbitrary)]`
/// وتجاوز الرفض المبكّر للبايتات العشوائية عند التحقق السكوني.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmInsn {
    Halt,
    PushU8(u8),
    PushI64(i64),
    Add,
    Sub,
    Mul,
    Div,
    Jmp(u8),
    Jz(u8),
    Jnz(u8),
    Store(u8),
    Load(u8),
    HostEmit,
}

impl VmInsn {
    const fn encoded_len(self) -> usize {
        match self {
            Self::Halt | Self::Add | Self::Sub | Self::Mul | Self::Div | Self::HostEmit => 1,
            Self::PushU8(_)
            | Self::Jmp(_)
            | Self::Jz(_)
            | Self::Jnz(_)
            | Self::Store(_)
            | Self::Load(_) => 2,
            Self::PushI64(_) => 9,
        }
    }
}

/// يرمّز تسلسل تعليمات [`VmInsn`] إلى شيفرة وسيطة خام مع خيار تحويل أهداف القفز إلى إزاحات تعليمات
/// صالحة وخيار حصر معاملات الذاكرة ضمن `MAX_MEM` للوصول إلى مسارات التنفيذ العميقة.
pub fn encode_vm_program(insns: &[VmInsn], resolve_jumps: bool, clamp_slots: bool) -> Vec<u8> {
    let mut offsets = Vec::with_capacity(insns.len());
    let mut cur = 0usize;
    for &insn in insns {
        offsets.push(cur);
        cur += insn.encoded_len();
    }
    let valid_jump_offsets: Vec<u8> = offsets
        .iter()
        .copied()
        .filter_map(|off| u8::try_from(off).ok())
        .collect();

    let resolve_target = |raw: u8| -> u8 {
        if resolve_jumps && !valid_jump_offsets.is_empty() {
            valid_jump_offsets
                .get(usize::from(raw) % valid_jump_offsets.len())
                .copied()
                .unwrap_or(raw)
        } else {
            raw
        }
    };
    let resolve_slot = |raw: u8| -> u8 {
        if clamp_slots {
            raw % (binary_vm::MAX_MEM as u8)
        } else {
            raw
        }
    };

    let mut code = Vec::with_capacity(cur);
    for &insn in insns {
        match insn {
            VmInsn::Halt => code.push(binary_vm::OP_HALT),
            VmInsn::PushU8(v) => code.extend_from_slice(&[binary_vm::OP_PUSH_U8, v]),
            VmInsn::PushI64(v) => {
                code.push(binary_vm::OP_PUSH_I64);
                code.extend_from_slice(&v.to_le_bytes());
            }
            VmInsn::Add => code.push(binary_vm::OP_ADD),
            VmInsn::Sub => code.push(binary_vm::OP_SUB),
            VmInsn::Mul => code.push(binary_vm::OP_MUL),
            VmInsn::Div => code.push(binary_vm::OP_DIV),
            VmInsn::Jmp(t) => code.extend_from_slice(&[binary_vm::OP_JMP, resolve_target(t)]),
            VmInsn::Jz(t) => code.extend_from_slice(&[binary_vm::OP_JZ, resolve_target(t)]),
            VmInsn::Jnz(t) => code.extend_from_slice(&[binary_vm::OP_JNZ, resolve_target(t)]),
            VmInsn::Store(s) => code.extend_from_slice(&[binary_vm::OP_STORE, resolve_slot(s)]),
            VmInsn::Load(s) => code.extend_from_slice(&[binary_vm::OP_LOAD, resolve_slot(s)]),
            VmInsn::HostEmit => code.push(binary_vm::OP_HOST_EMIT),
        }
    }
    code
}

/// هدف اختبار عشوائي واعي بالبنية لآلة الشيفرة الوسيطة يولّد تسلسلات [`VmInsn`]
/// ويختبرها عبر [`binary_vm::VerifiedProgram::verify`] ثم `execute` دون `panic!`،
/// مع وضعَي حدود صريحين لطول [`binary_vm::MAX_CODE_LEN`] (`4096`) و`MAX_CODE_LEN + 1` (`4097`).
pub fn fuzz_vm_structured(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    let Ok(mode) = unstructured.arbitrary::<u8>() else {
        return;
    };
    let Ok(resolve_jumps) = unstructured.arbitrary::<bool>() else {
        return;
    };
    let Ok(clamp_slots) = unstructured.arbitrary::<bool>() else {
        return;
    };
    let Ok(count) = unstructured.int_in_range(0..=48usize) else {
        return;
    };
    let mut insns = Vec::with_capacity(count);
    for _ in 0..count {
        let Ok(insn) = VmInsn::arbitrary(&mut unstructured) else {
            break;
        };
        insns.push(insn);
    }

    let boundary_mode = mode % 8;
    if boundary_mode == 6 || boundary_mode == 7 {
        let target_len = if boundary_mode == 6 {
            binary_vm::MAX_CODE_LEN
        } else {
            binary_vm::MAX_CODE_LEN + 1
        };
        let mut code = encode_vm_program(&insns, true, true);
        if code.len() > target_len {
            code.clear();
        }
        code.resize(target_len, binary_vm::OP_HALT);
        if target_len == binary_vm::MAX_CODE_LEN {
            assert!(
                binary_vm::VerifiedProgram::verify(&code).is_ok(),
                "valid structured VM program of exact MAX_CODE_LEN (4096) bytes must verify"
            );
        } else {
            assert_eq!(
                binary_vm::VerifiedProgram::verify(&code),
                Err(binary_vm::VmError::CodeTooLarge),
                "VM program of MAX_CODE_LEN + 1 (4097) bytes must be rejected with CodeTooLarge"
            );
        }
        fuzz_run_vm(&code);
        return;
    }

    let code = encode_vm_program(&insns, resolve_jumps, clamp_slots);
    let has_oob_slot = !clamp_slots
        && insns.iter().any(|insn| match *insn {
            VmInsn::Store(s) | VmInsn::Load(s) => usize::from(s) >= binary_vm::MAX_MEM,
            _ => false,
        });

    if resolve_jumps && !has_oob_slot && code.len() <= binary_vm::MAX_CODE_LEN {
        assert!(
            binary_vm::VerifiedProgram::verify(&code).is_ok(),
            "resolved structured VM program with in-bounds slots must verify"
        );
    } else if has_oob_slot && code.len() <= binary_vm::MAX_CODE_LEN {
        assert!(matches!(
            binary_vm::VerifiedProgram::verify(&code),
            Err(binary_vm::VmError::MemoryOutOfBounds | binary_vm::VmError::InvalidJumpTarget)
        ));
    }

    fuzz_run_vm(&code);
}

fn assert_vm_execution_invariants(
    program: &binary_vm::VerifiedProgram<'_>,
    fuel: u32,
    unknown_caps: u32,
) {
    let unknown_only = unknown_caps & !binary_vm::CAP_EMIT;
    let unprivileged = program.execute(fuel, 0);
    let unprivileged_unknown = program.execute(fuel, unknown_only);
    let privileged = program.execute(fuel, binary_vm::CAP_EMIT);
    let privileged_unknown = program.execute(fuel, binary_vm::CAP_EMIT | unknown_only);

    // خاصية ثابتة: بتّات الصلاحيات غير المعروفة خارج CAP_EMIT لا تمنح صلاحية ولا تغيّر نتيجة التنفيذ.
    assert_eq!(unprivileged_unknown, unprivileged);
    assert_eq!(privileged_unknown, privileged);

    if fuel == 0 && !program.as_bytes().is_empty() {
        assert_eq!(unprivileged, Err(binary_vm::VmError::OutOfFuel));
        assert_eq!(privileged, Err(binary_vm::VmError::OutOfFuel));
    }

    // خاصية ثابتة: التشغيل الممنوح الصلاحية لا يمكن أن يتجاوز سقف مخرجات المضيف MAX_EMIT.
    if let Ok((_, ref emitted)) = privileged {
        assert!(emitted.len() <= binary_vm::MAX_EMIT);
    }

    // خاصية ثابتة: التشغيل بلا صلاحيات لا يمكن أن يصدر أي قيم مضيف،
    // وإذا نجح بلا صلاحيات وجب أن يتطابق تمامًا مع التشغيل الممنوح الصلاحية،
    // وإذا فشل بخطأ غير CapabilityDenied وجب أن يعيد التشغيل الممنوح الصلاحية الخطأ نفسه.
    match unprivileged {
        Ok((val, emitted)) => {
            assert!(emitted.is_empty());
            assert_eq!(privileged, Ok((val, binary_vm::VmOutput::new())));
        }
        Err(err) if err != binary_vm::VmError::CapabilityDenied => {
            assert_eq!(privileged, Err(err));
        }
        Err(_) => {}
    }
}

/// ينفّذ هدف Fuzzing لآلة الشيفرة الوسيطة بميزانية وقود `fuel` وقناع صلاحيات إضافية `unknown_caps`
/// محددين صراحةً لاختبار نفاد الوقود وبتّات الصلاحيات غير المعروفة بصفر تخصيصات.
pub fn fuzz_run_vm_with_params(data: &[u8], fuel: u32, unknown_caps: u32) {
    let Ok(program) = binary_vm::VerifiedProgram::verify(data) else {
        return;
    };
    assert_vm_execution_invariants(&program, fuel, unknown_caps);
}

/// دالة هدف Fuzzing على بايتات خام `&[u8]` لآلة الشيفرة الوسيطة بميزانيات وقود متفاوتة
/// (بما فيها `0` والقيم المنخفضة و`256`) وأقنعة صلاحيات تشمل بتّات غير معروفة خارج `CAP_EMIT`
/// بعد تحقق سكوني واحد عبر [`binary_vm::VerifiedProgram`].
pub fn fuzz_run_vm(data: &[u8]) {
    const FUZZ_VM_FUEL: u32 = 256;
    let Ok(program) = binary_vm::VerifiedProgram::verify(data) else {
        return;
    };
    let derived_fuel = u32::from(data.first().copied().unwrap_or(0)) % 16;
    let derived_unknown_caps =
        (u32::from(data.get(1).copied().unwrap_or(0xFF)) << 1) | (1u32 << 31);
    for fuel in [0, 1, 4, derived_fuel, FUZZ_VM_FUEL] {
        assert_vm_execution_invariants(&program, fuel, derived_unknown_caps);
    }
}
