#![cfg(test)]

use level_09_fuzz::binary_vm::*;

#[test]
fn fuzz_vm_structured_exercises_max_code_len_4096_and_4097_boundaries() {
    // mode % 8 == 6 يولّد برنامجًا صالحًا بطول MAX_CODE_LEN (4096 بايت)
    let exact_4096_seed = [6u8, 1, 1, 4, 1, 7, 1, 3, 2, 0];
    fuzz_vm_structured(&exact_4096_seed);

    // mode % 8 == 7 يولّد برنامجًا بطول MAX_CODE_LEN + 1 (4097 بايت) يُرفض بـ CodeTooLarge
    let over_4097_seed = [7u8, 1, 1, 4, 1, 7, 1, 3, 2, 0];
    fuzz_vm_structured(&over_4097_seed);

    // وضع عادي (mode % 8 == 0)
    let normal_seed = [0u8, 1, 1, 4, 1, 7, 1, 3, 2, 0];
    fuzz_vm_structured(&normal_seed);
}

#[test]
fn fuzz_run_vm_covers_zero_and_low_fuel_and_unknown_capability_bits() {
    use level_09_crypto_pqc::binary_vm::{
        CAP_EMIT, OP_HALT, OP_HOST_EMIT, OP_PUSH_U8, VerifiedProgram, VmError,
    };

    let emit_prog = [OP_PUSH_U8, 7, OP_HOST_EMIT, OP_PUSH_U8, 42, OP_HALT];
    let verified = VerifiedProgram::verify(&emit_prog).expect("emit program must verify");

    // Zero fuel and low fuel (1, 2) must exhaust with OutOfFuel before completing.
    assert_eq!(verified.execute(0, 0), Err(VmError::OutOfFuel));
    assert_eq!(verified.execute(0, CAP_EMIT), Err(VmError::OutOfFuel));
    assert_eq!(verified.execute(1, CAP_EMIT), Err(VmError::OutOfFuel));

    // Unknown capability bits outside CAP_EMIT must never grant host emit permission.
    let unknown_bits = !CAP_EMIT;
    assert_eq!(verified.execute(16, 0), Err(VmError::CapabilityDenied));
    assert_eq!(
        verified.execute(16, unknown_bits),
        Err(VmError::CapabilityDenied)
    );
    assert_eq!(
        verified.execute(16, CAP_EMIT | unknown_bits),
        verified.execute(16, CAP_EMIT)
    );

    fuzz_run_vm(&emit_prog);
    for fuel in [0, 1, 2, 3, 16] {
        fuzz_run_vm_with_params(&emit_prog, fuel, unknown_bits);
    }
}
