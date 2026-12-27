#![forbid(unsafe_code)]

use ex_10_nostd_mmio::{XdpAction, xdp_filter_packet};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn ex_10_nostd_mmio_allocation_budgets() {
    let truncated = [0u8; 8];
    let verdict = ALLOC.assert_zero_allocs("xdp_filter_packet(truncated)", || {
        xdp_filter_packet(&truncated)
    });
    assert_eq!(verdict, XdpAction::Drop);

    let mut unknown_eth = [0u8; 64];
    unknown_eth[12] = 0x88;
    unknown_eth[13] = 0x47;
    let unknown_verdict = ALLOC.assert_zero_allocs("xdp_filter_packet(unknown EtherType)", || {
        xdp_filter_packet(&unknown_eth)
    });
    assert_eq!(unknown_verdict, XdpAction::Drop);
}
