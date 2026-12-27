#![forbid(unsafe_code)]

use ex_08_perf_swar::{count_structural_commas, delim_pair_mask_u64, prefix_or_u8};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn ex_08_perf_swar_allocation_budgets() {
    let word = u64::from_le_bytes(*b"a,\"b,c\",");
    let mask = ALLOC.assert_zero_allocs("delim_pair_mask_u64", || {
        delim_pair_mask_u64(word, b',', b'"')
    });
    assert_eq!(mask, 0b1101_0110);

    let propagated = ALLOC.assert_zero_allocs("prefix_or_u8", || prefix_or_u8(0b0000_0100));
    assert_eq!(propagated, 0b1111_1100);

    let commas = ALLOC.assert_zero_allocs("count_structural_commas", || {
        count_structural_commas(b"a,\"b,c\",d,e")
    });
    assert_eq!(commas, 3);
}
