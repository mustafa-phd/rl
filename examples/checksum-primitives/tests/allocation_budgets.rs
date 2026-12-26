#![forbid(unsafe_code)]

use checksum_primitives::{Crc32Ieee, crc32_ieee};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn checksum_primitives_zero_allocation_budgets() {
    let payload = b"The quick brown fox jumps over the lazy dog";

    let one_shot = ALLOC.assert_zero_allocs("crc32_ieee", || crc32_ieee(payload));
    assert_eq!(one_shot, 0x414F_A339);

    let streamed = ALLOC.assert_zero_allocs("Crc32Ieee streaming", || {
        let mut hasher = Crc32Ieee::new();
        hasher.update(&payload[..16]);
        hasher.update(&payload[16..]);
        hasher.finalize()
    });
    assert_eq!(streamed, one_shot);

    let empty = ALLOC.assert_zero_allocs("crc32_ieee(empty)", || crc32_ieee(b""));
    assert_eq!(empty, 0x0000_0000);
}
