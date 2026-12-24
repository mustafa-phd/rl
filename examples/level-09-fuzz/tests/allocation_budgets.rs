#![forbid(unsafe_code)]

use level_09_crypto_pqc::binary_vm::{
    MAX_CODE_LEN, MAX_EMIT, MAX_STACK, OP_ADD, OP_HALT, OP_HOST_EMIT, OP_JMP, OP_JNZ, OP_LOAD,
    OP_PUSH_U8, OP_STORE, OP_SUB,
};
use level_09_fuzz::fuzz_run_vm;
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn fuzz_run_vm_allocation_budgets() {
    let countdown_sum = [
        OP_PUSH_U8, 5, OP_STORE, 0, OP_PUSH_U8, 0, OP_STORE, 1, OP_LOAD, 1, OP_LOAD, 0, OP_ADD,
        OP_STORE, 1, OP_LOAD, 0, OP_PUSH_U8, 1, OP_SUB, OP_STORE, 0, OP_LOAD, 0, OP_JNZ, 8,
        OP_LOAD, 1, OP_HALT,
    ];

    let mut max_stack_prog = Vec::with_capacity(MAX_STACK * 3);
    for _ in 0..MAX_STACK {
        max_stack_prog.extend_from_slice(&[OP_PUSH_U8, 1]);
    }
    max_stack_prog.extend(std::iter::repeat_n(OP_ADD, MAX_STACK - 1));
    max_stack_prog.push(OP_HALT);

    let mut max_emit_prog = Vec::with_capacity(MAX_EMIT * 3 + 3);
    for i in 0..MAX_EMIT {
        max_emit_prog.extend_from_slice(&[OP_PUSH_U8, i as u8, OP_HOST_EMIT]);
    }
    max_emit_prog.extend_from_slice(&[OP_PUSH_U8, 99, OP_HALT]);

    let bad_jmp = [OP_PUSH_U8, 0, OP_JMP, 1, OP_HALT];
    let oversized = vec![OP_HALT; MAX_CODE_LEN + 1];

    let fuzz_samples: &[&[u8]] = &[
        &countdown_sum,
        &max_stack_prog,
        &max_emit_prog,
        &bad_jmp,
        &oversized,
        &[OP_JMP, 0],
        &[],
    ];
    for sample in fuzz_samples {
        let ((), fuzz_delta) = ALLOC.measure_allocs(|| fuzz_run_vm(sample));
        assert_eq!(
            fuzz_delta,
            AllocDelta::ZERO,
            "fuzz_run_vm must perform zero heap allocations: {fuzz_delta:?}"
        );
    }
}
