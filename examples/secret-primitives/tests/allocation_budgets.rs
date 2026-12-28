#![forbid(unsafe_code)]

use rl_alloc_counter::CountingAllocator;
use secret_primitives::{
    AesGcmInboundNonce, AesGcmNonceCounter, CtDigest32, Secret, SecretStr, constant_time_eq,
};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn secret_primitives_zero_allocation_budgets() {
    let a = [0xA5u8; 32];
    let b = [0xA5u8; 32];
    let c = [0x5Au8; 32];

    let eq_true = ALLOC.assert_zero_allocs("constant_time_eq(match)", || constant_time_eq(&a, &b));
    assert!(eq_true);

    let eq_false =
        ALLOC.assert_zero_allocs("constant_time_eq(mismatch)", || constant_time_eq(&a, &c));
    assert!(!eq_false);

    let d1 = CtDigest32::new(a);
    let d2 = CtDigest32::new(b);
    let digest_eq = ALLOC.assert_zero_allocs("CtDigest32::eq", || d1 == d2);
    assert!(digest_eq);

    let mut counter = AesGcmNonceCounter::new([0x11u8; 12]);
    let (nonce, seq) = ALLOC
        .assert_zero_allocs("AesGcmNonceCounter::next_nonce", || counter.next_nonce())
        .expect("fresh nonce counter must yield nonce");
    assert_eq!(seq, 0);
    let inbound = ALLOC
        .assert_zero_allocs(
            "OutboundNonce::consume_with + AesGcmInboundNonce::try_from_slice",
            || nonce.consume_with(|bytes| AesGcmInboundNonce::try_from_slice(bytes)),
        )
        .expect("12-byte nonce must parse");
    assert_eq!(inbound.as_bytes().len(), 12);

    let secret = ALLOC.assert_zero_allocs("Secret<[u8; 16]>::new", || Secret::new([0x33u8; 16]));
    assert_eq!(secret.expose_secret().len(), 16);

    let secret_str = ALLOC.assert_zero_allocs("SecretStr::new", || {
        SecretStr::new("v4.local.zero-alloc-token")
    });
    let exposed_len = ALLOC.assert_zero_allocs("SecretStr::expose_secret/len/is_empty", || {
        assert!(!secret_str.is_empty());
        assert_eq!(secret_str.expose_secret(), "v4.local.zero-alloc-token");
        secret_str.len()
    });
    assert_eq!(exposed_len, "v4.local.zero-alloc-token".len());
}
