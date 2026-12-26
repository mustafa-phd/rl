#![forbid(unsafe_code)]

use rl_alloc_counter::CountingAllocator;

#[global_allocator]
pub(crate) static ALLOC: CountingAllocator = CountingAllocator::new();

#[path = "allocation_budgets/aead.rs"]
mod aead;
#[path = "allocation_budgets/framing_and_vm.rs"]
mod framing_and_vm;

/// Runs all level-09-crypto-pqc allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn framing_allocation_budgets() {
    framing_and_vm::assert_quic_varint_zero_allocs();
    framing_and_vm::assert_frame_decoder_zero_allocs();
    framing_and_vm::assert_binary_vm_zero_allocs();
    framing_and_vm::assert_binary_header_parsers_and_display_zero_allocs();
    aead::assert_aead_in_place_zero_allocs();
    aead::assert_oneshot_in_place_zero_allocs();
    aead::assert_envelope_aad_zero_allocs();
}
