#![cfg(test)]
#![forbid(unsafe_code)]

use ex_11_hardening::{
    array_index_mask_nospec, rotl32, spectre_safe_get, verify_pinned_fingerprint,
};
rl_alloc_counter::allocation_budget_suite! {
    test ex_11_hardening_allocation_budgets {
    let pin = [0x5Au8; 32];
    let matched = ALLOC.assert_zero_allocs("verify_pinned_fingerprint(equal)", || {
        verify_pinned_fingerprint(&pin, &pin)
    });
    assert!(matched);

    let mask = ALLOC.assert_zero_allocs("array_index_mask_nospec(in bounds)", || {
        array_index_mask_nospec(2, 8)
    });
    assert_eq!(mask, usize::MAX);

    let byte = ALLOC.assert_zero_allocs("spectre_safe_get(in bounds)", || {
        spectre_safe_get(b"hardened", 3)
    });
    assert_eq!(byte, Some(b'd'));

    let rotated = ALLOC.assert_zero_allocs("rotl32", || rotl32(0x1234_5678, 8));
    assert_eq!(rotated, 0x3456_7812);
}
}
