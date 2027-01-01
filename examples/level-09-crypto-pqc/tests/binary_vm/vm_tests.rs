use level_09_crypto_pqc::binary_vm::{
    CAP_EMIT, MAX_CODE_LEN, MAX_EMIT, MAX_MEM, MAX_STACK, OP_ADD, OP_DIV, OP_HALT, OP_HOST_EMIT,
    OP_JMP, OP_JNZ, OP_JZ, OP_LOAD, OP_MUL, OP_PUSH_I64, OP_PUSH_U8, OP_STORE, OP_SUB,
    VerifiedProgram, VmError, VmOutput, run_vm, verify_jump_targets,
};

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

        // جعل الهدف يقع في منتصف تعليمة OP_PUSH_U8 (بايت المعامل عند target، ورمز العملية (`opcode`) عند target-1)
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
fn verified_program_rejects_mid_push_jump_to_hidden_payload_instruction() {
    // محاولة تهريب تعليمة OP_HOST_EMIT داخل معامل OP_PUSH_U8 والقفز إلى الفهرس 3 (منتصف التعليمة)
    // الفهارس: 0=OP_JMP, 1=3, 2=OP_PUSH_U8, 3=OP_HOST_EMIT (معامل فوري!), 4=OP_HALT
    let smuggled_emit = [OP_JMP, 3, OP_PUSH_U8, OP_HOST_EMIT, OP_HALT];
    assert_eq!(
        VerifiedProgram::verify(&smuggled_emit),
        Err(VmError::InvalidJumpTarget)
    );
    assert_eq!(
        run_vm(&smuggled_emit, 100, CAP_EMIT),
        Err(VmError::InvalidJumpTarget)
    );
}
