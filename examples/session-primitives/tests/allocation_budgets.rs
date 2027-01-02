#![cfg(test)]
#![forbid(unsafe_code)]

use session_primitives::{
    AuthIssuer, BlindedSessionRegistry, CapabilityVerifier, SessionAdapter, SessionAuthIssuer,
    SessionRegistryError, SessionStatus,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

ttl_store::define_key_domains! {
    AllocSessionDomain => b"session_primitives.alloc_test.session.v1",
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct AllocClaims {
    subject: String,
}

enum AllocAdapter {}

impl SessionAdapter for AllocAdapter {
    type Domain = AllocSessionDomain;
    type Claims = AllocClaims;
    type Error = SessionRegistryError;
    type Capability<'a> = &'a str;

    fn unauthorized() -> Self::Error {
        SessionRegistryError::UnknownToken
    }

    fn mint<'a>(claims: &'a Self::Claims) -> Result<Self::Capability<'a>, Self::Error> {
        Ok(claims.subject.as_str())
    }
}

rl_alloc_counter::allocation_budget_suite! {
    test session_verification_hot_paths_perform_zero_heap_allocations {
    let mut registry =
        BlindedSessionRegistry::<AllocSessionDomain, u64>::try_with_capacity(8, 60).unwrap();
    registry.register("tok-reg", 42, 1_000).unwrap();

    let reg_hit = ALLOC.assert_zero_allocs("BlindedSessionRegistry::verify (hit)", || {
        registry.verify("tok-reg", 1_010).copied()
    });
    assert_eq!(reg_hit, Some(42));

    let reg_status = ALLOC.assert_zero_allocs("BlindedSessionRegistry::verify_status", || {
        registry.verify_status("tok-reg", 1_060)
    });
    assert_eq!(reg_status, SessionStatus::Expired);

    let mut issuer = AuthIssuer::<AllocSessionDomain, u64>::try_with_capacity(8, 60).unwrap();
    issuer
        .register_session_at("tok-auth", 77, 1_000, 60)
        .unwrap();
    let auth_hit = ALLOC.assert_zero_allocs("AuthIssuer::verify_claims_at (hit)", || {
        issuer.verify_claims_at("tok-auth", 1_010).copied()
    });
    assert_eq!(auth_hit, Some(77));

    let mut adapted = SessionAuthIssuer::<AllocAdapter>::try_with_capacity(8, 60).unwrap();
    adapted
        .register_claims_at(
            "tok-cap",
            AllocClaims {
                subject: "alice".to_string(),
            },
            1_000,
            60,
        )
        .unwrap();
    let cap_hit = ALLOC
        .assert_zero_allocs("CapabilityVerifier::verify_capability_at (hit)", || {
            adapted.verify_capability_at("tok-cap", 1_010)
        });
    assert_eq!(cap_hit, Ok("alice"));
    let cap_miss = ALLOC
        .assert_zero_allocs("CapabilityVerifier::verify_capability_at (miss)", || {
            adapted.verify_capability_at("unknown-token", 1_010)
        });
    assert_eq!(cap_miss, Err(SessionRegistryError::UnknownToken));

    let (blinder, mut split_reg) =
        BlindedSessionRegistry::<AllocSessionDomain, u64>::try_split_with_capacity(8, 60).unwrap();
    let split_key = blinder.blind("tok-split");
    split_reg.register_blinded(&split_key, 99, 1_000).unwrap();

    let blind_hit = ALLOC.assert_zero_allocs("KeyBlinder::blind + verify_blinded (hit)", || {
        let key = blinder.blind("tok-split");
        split_reg.verify_blinded(&key, 1_010).copied()
    });
    assert_eq!(blind_hit, Some(99));

    let blind_status = ALLOC.assert_zero_allocs(
        "KeyBlinder::blind + verify_status_blinded (expired)",
        || {
            let key = blinder.blind("tok-split");
            split_reg.verify_status_blinded(&key, 1_060)
        },
    );
    assert_eq!(blind_status, SessionStatus::Expired);

    let parsed_cookie = ALLOC.assert_zero_allocs("CookieValue::parse (valid)", || {
        session_primitives::CookieValue::parse("sid_abc123.mac_XYZ-09")
            .unwrap()
            .as_str()
    });
    assert_eq!(parsed_cookie, "sid_abc123.mac_XYZ-09");
}
}
