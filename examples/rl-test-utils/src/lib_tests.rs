use super::*;
use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DummyError;

impl fmt::Display for DummyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("dummy")
    }
}

impl Error for DummyError {}

#[test]
fn trait_assertions_and_splitmix64_work_deterministically() {
    assert_copy::<SplitMix64>();
    assert_send::<SplitMix64>();
    assert_send_sync::<SplitMix64>();
    assert_send_sync_static::<SplitMix64>();
    assert_copy_error::<DummyError>();
    let _fut = assert_send_future(core::future::ready(42u8));

    let mut a = SplitMix64::new(2026);
    let mut b = SplitMix64::new(2026);
    for _ in 0..16 {
        assert_eq!(a.next_u64(), b.next_u64());
    }

    let mut raw_a = SplitMix64::from_state(0xDEAD_BEEF);
    let mut raw_b = SplitMix64::from_state(0xDEAD_BEEF);
    assert_eq!(raw_a.next_u64(), raw_b.next_u64());
    assert_eq!(raw_a.next_byte(), raw_b.next_byte());
}
