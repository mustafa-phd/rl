#![cfg(test)]
#![forbid(unsafe_code)]

use secret_primitives::SecretKeyBytes;
use token_primitives::{Hs256Key, compute_hs256_mac_framed, compute_hs256_mac_length_prefixed};
use ttl_store::keyed::{KeyBlinder, KeyDomain};

ttl_store::define_key_domains! {
    CrossCrateParityDomain => b"test.cross_crate.hmac_parity",
}

#[test]
fn ttl_store_and_token_primitives_produce_bit_identical_macs_for_short_and_long_parts() {
    let raw_key = [0x5Au8; 32];
    let blinder = KeyBlinder::<CrossCrateParityDomain>::from_key(SecretKeyBytes::new(raw_key));
    let token_key = Hs256Key::new(raw_key);
    let domain = CrossCrateParityDomain::DOMAIN.as_bytes();

    // 1. Single-part key (`< 8` stack-framed path in `KeyBlinder::derive_digest`)
    let blinded_single = blinder.blind("session-token-42");
    let token_single =
        compute_hs256_mac_length_prefixed(&token_key, &[domain, b"session-token-42"]);
    assert_eq!(
        blinded_single.as_digest().as_bytes(),
        token_single.as_bytes()
    );

    // 2. Multi-part composite key (`< 8` parts)
    let blinded_pair = blinder.blind_parts(&[b"tenant-alpha", b"req-99"]);
    let token_pair =
        compute_hs256_mac_length_prefixed(&token_key, &[domain, b"tenant-alpha", b"req-99"]);
    assert_eq!(blinded_pair.as_digest().as_bytes(), token_pair.as_bytes());

    // 3. Long composite key (`>= 8` parts — exercises `compute_hs256_mac_framed` path in `ttl-store`)
    let ten_parts: [&[u8]; 10] = [
        b"p0", b"p1", b"p2", b"p3", b"p4", b"p5", b"p6", b"p7", b"p8", b"p9",
    ];
    let blinded_ten = blinder.blind_parts(&ten_parts);

    let mut domain_prefix = Vec::with_capacity(8 + domain.len());
    domain_prefix.extend_from_slice(&(domain.len() as u64).to_be_bytes());
    domain_prefix.extend_from_slice(domain);

    let token_framed = compute_hs256_mac_framed(&token_key, &domain_prefix, &ten_parts);
    let mut all_parts = Vec::with_capacity(11);
    all_parts.push(domain);
    all_parts.extend_from_slice(&ten_parts);
    let token_lp = compute_hs256_mac_length_prefixed(&token_key, &all_parts);

    assert_eq!(blinded_ten.as_digest().as_bytes(), token_framed.as_bytes());
    assert_eq!(blinded_ten.as_digest().as_bytes(), token_lp.as_bytes());
}

#[test]
fn constant_time_eq_choice_supports_branchless_bitwise_composition() {
    use token_primitives::{Choice, constant_time_eq_choice};

    let eq_id: Choice = constant_time_eq_choice(b"key_01", b"key_01");
    let eq_mac: Choice = constant_time_eq_choice(b"mac_abcdef", b"mac_abcdef");
    let neq_id: Choice = constant_time_eq_choice(b"key_01", b"key_02");
    let neq_mac: Choice = constant_time_eq_choice(b"mac_abcdef", b"mac_abcdeg");
    let neq_len: Choice = constant_time_eq_choice(b"short", b"longer");

    assert!(bool::from(eq_id & eq_mac));
    assert!(!bool::from(neq_id & eq_mac));
    assert!(!bool::from(eq_id & neq_mac));
    assert!(!bool::from(neq_id & neq_mac));
    assert!(!bool::from(neq_len & eq_mac));
}
