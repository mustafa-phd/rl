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
