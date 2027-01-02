#![cfg(test)]
#![forbid(unsafe_code)]

use ex_05_web_db::api_keys::{
    ApiKeyError, ApiKeyPepper, ApiKeyRecord, ApiKeyScope, ApiKeyStore, EnvPrefix, IssuedApiKey,
};
use ex_05_web_db::{admit_request, parse_user_id};
rl_alloc_counter::allocation_budget_suite! {
    test ex_05_web_db_allocation_budgets {
    rl_test_utils::assert_zeroize_on_drop::<ApiKeyRecord>();
    rl_test_utils::assert_zeroize_on_drop::<ApiKeyStore>();
    rl_test_utils::assert_zeroize_on_drop::<IssuedApiKey>();

    let parsed_ok = ALLOC.assert_zero_allocs("parse_user_id(valid)", || parse_user_id("/users/42"));
    assert_eq!(parsed_ok, Ok(42));

    let parsed_missing =
        ALLOC.assert_zero_allocs("parse_user_id(not found)", || parse_user_id("/orders/42"));
    assert_eq!(parsed_missing, Err(404));

    let parsed_bad = ALLOC.assert_zero_allocs("parse_user_id(bad id)", || {
        parse_user_id("/users/not-a-number")
    });
    assert_eq!(parsed_bad, Err(400));

    let health = ALLOC.assert_zero_allocs("admit_request(health bypass)", || {
        admit_request(10, 10, "GET", "/health")
    });
    assert_eq!(health, 200);

    let rejected = ALLOC.assert_zero_allocs("admit_request(backpressure 503)", || {
        admit_request(10, 10, "GET", "/users/42")
    });
    assert_eq!(rejected, 503);

    let env_ok = ALLOC.assert_zero_allocs("EnvPrefix::parse(valid)", || EnvPrefix::parse("sk_live"));
    assert_eq!(env_ok, Ok(EnvPrefix::Live));

    let env_err =
        ALLOC.assert_zero_allocs("EnvPrefix::parse(invalid)", || EnvPrefix::parse("pk_live"));
    assert_eq!(env_err, Err(ApiKeyError::MalformedFormat));

    let scope_err = ALLOC.assert_zero_allocs("ApiKeyScope::parse(invalid)", || {
        ApiKeyScope::parse("bad scope")
    });
    assert_eq!(scope_err, Err(ApiKeyError::MalformedFormat));

    let mut store = ApiKeyStore::try_with_capacity(ApiKeyPepper::new([0x5Au8; 32]), 8).unwrap();
    let read_scope = ApiKeyScope::parse("invoices:read").unwrap();
    let issued = store
        .issue(
            "sk_live",
            "k-alloc-1",
            "svc-billing",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &[read_scope],
            Some(2_000),
        )
        .unwrap();
    let verified = ALLOC.assert_zero_allocs("ApiKeyStore::verify (zero-copy)", || {
        store.verify(issued.expose_once(), "invoices:read", 1_000)
    });
    let verified = verified.unwrap();
    assert_eq!(verified.key_id(), "k-alloc-1");
    assert_eq!(verified.owner_id(), "svc-billing");
}
}
