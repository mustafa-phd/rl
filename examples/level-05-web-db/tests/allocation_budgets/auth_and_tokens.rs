use level_05_web_db::api_keys::{
    ApiKeyId, ApiKeyPepper, ApiKeyScope, ApiKeyStore, EnvPrefix, OwnerId, compute_api_key_mac,
};
use level_05_web_db::auth::{
    Audience, AuthError, DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES,
    DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES, Ed25519SigningKey, Hs256Key,
    JwkEntry, JwksError, JwksProvider, JwksVerifier, JwtClaims, JwtValidationPolicy, OidcError,
    OidcIdClaims, OidcValidationPolicy, RevocationError, RevocationList, SystemMonotonicClock,
    sign_jwt_eddsa, sign_jwt_eddsa_with_kid, sign_jwt_hs256, validate_oidc_claims,
    verify_jwt_hs256_with_revocation,
};
use level_05_web_db::grpc_web::{
    CorsCredentialsMode, GRPC_WEB_TRAILER_FLAG, GrpcWebContentType, GrpcWebCorsPolicy,
    GrpcWebDecodeLimits, GrpcWebError, GrpcWebFrameIter,
};
use level_05_web_db::sessions::{
    SESSION_ID_ENTROPY_BYTES, SessionCookieConfig, SessionError, SessionStore,
};
use rl_alloc_counter::{
    AllocDelta, assert_allocs_eq, assert_exact_allocs, assert_max_allocs, assert_zero_allocs,
};
use session_primitives::{CookieSameSite, format_set_cookie_header};
use token_primitives::{InlineLabel, JwtError};

use super::ALLOC;

struct DummyJwksProvider;

impl JwksProvider for DummyJwksProvider {
    async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
        Ok(Vec::new())
    }
}

pub(crate) fn assert_compute_api_key_mac_zero_allocs() {
    let pepper = ApiKeyPepper::new([0xA5u8; 32]);
    let secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    let digest = assert_zero_allocs(&ALLOC, "compute_api_key_mac", || {
        compute_api_key_mac(&pepper, "sk_live", "k01", secret)
    });
    assert_ne!(digest.as_bytes(), &[0u8; 32]);
}

pub(crate) fn assert_sign_jwt_eddsa_constant_allocs() {
    let signing_key = Ed25519SigningKey::from_bytes(&[0x33u8; 32]);
    let claims = JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: Audience::from("billing-api"),
        jti: Some("jti-eddsa-1".to_string()),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    };

    let token = assert_exact_allocs(
        &ALLOC,
        "sign_jwt_eddsa",
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        || sign_jwt_eddsa(&signing_key, &claims),
    )
    .expect("sign_jwt_eddsa should succeed");
    assert_eq!(token.as_str().matches('.').count(), 2);
}

pub(crate) fn assert_revocation_list_zero_key_allocs() {
    let list = RevocationList::try_with_max_entries(64).unwrap();
    // Warm up internal HashMap and BinaryHeap tables so steady-state inserts measure key allocations only.
    for i in 0..16u64 {
        let _ = list.revoke_until(format!("warmup-jti-{i}"), 1_000 + i);
    }
    assert_eq!(list.prune_expired(2_000), Ok(16));

    assert_eq!(
        assert_zero_allocs(&ALLOC, "RevocationList::revoke_until", || {
            list.revoke_until("steady-jti-zero-alloc-1", 3_000)
        }),
        Ok(())
    );

    let revoked = assert_zero_allocs(&ALLOC, "RevocationList::is_revoked_at", || {
        list.is_revoked_at("steady-jti-zero-alloc-1", 3_000)
    });
    assert_eq!(revoked, Ok(true));
}

pub(crate) fn assert_eddsa_oversized_rejects_with_zero_allocs() {
    let signing_key = Ed25519SigningKey::from_bytes(&[0x33u8; 32]);
    let entry = JwkEntry::try_ed25519("ed-k1", signing_key.verifying_key()).unwrap();
    let verifier =
        JwksVerifier::with_clock(vec![entry], 60, DummyJwksProvider, SystemMonotonicClock).unwrap();

    // Moving JwkEntry::kid directly into HashMap<String, JwkKeyMaterial> must perform zero
    // per-entry kid String clones regardless of how many entries are loaded.
    let one_entry = vec![JwkEntry::try_ed25519("kid-one", signing_key.verifying_key()).unwrap()];
    let four_entries = vec![
        JwkEntry::try_ed25519("kid-1", signing_key.verifying_key()).unwrap(),
        JwkEntry::try_ed25519("kid-2", signing_key.verifying_key()).unwrap(),
        JwkEntry::try_ed25519("kid-3", signing_key.verifying_key()).unwrap(),
        JwkEntry::try_ed25519("kid-4", signing_key.verifying_key()).unwrap(),
    ];
    let (v1, v4) = assert_allocs_eq(
        &ALLOC,
        "JwksVerifier map construction (1 key vs 4 keys)",
        || {
            JwksVerifier::with_clock(one_entry, 60, DummyJwksProvider, SystemMonotonicClock)
                .unwrap()
        },
        || {
            JwksVerifier::with_clock(four_entries, 60, DummyJwksProvider, SystemMonotonicClock)
                .unwrap()
        },
    );
    assert_eq!(v1.cached_key_count(), 1);
    assert_eq!(v4.cached_key_count(), 4);

    let policy = JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        0,
        3_600,
    )
    .unwrap();

    let oversized_sig_tok = format!(
        "AAAA.BBBB.{}",
        "C".repeat(DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES + 1)
    );
    let oversized_hdr_tok = format!("{}.BBBB.CCCC", "A".repeat(DEFAULT_MAX_JWT_HEADER_BYTES + 1));
    let oversized_claims_tok =
        format!("AAAA.{}.CCCC", "B".repeat(DEFAULT_MAX_JWT_CLAIMS_BYTES + 1));
    let huge_tok = format!(
        "AAAA.BBBB.{}",
        "C".repeat(DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES)
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    let sig_res = assert_zero_allocs(&ALLOC, "verify_jwt oversized signature", || {
        rt.block_on(verifier.verify_jwt(&oversized_sig_tok, &policy, None))
    });
    assert_eq!(
        sig_res,
        Err(AuthError::Jwt(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES + 1,
            max: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES,
        }))
    );

    let hdr_res = assert_zero_allocs(&ALLOC, "verify_jwt oversized header", || {
        rt.block_on(verifier.verify_jwt(&oversized_hdr_tok, &policy, None))
    });
    assert_eq!(
        hdr_res,
        Err(AuthError::Jwt(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_HEADER_BYTES + 1,
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        }))
    );

    let claims_res = assert_zero_allocs(&ALLOC, "verify_jwt oversized claims", || {
        rt.block_on(verifier.verify_jwt(&oversized_claims_tok, &policy, None))
    });
    assert_eq!(
        claims_res,
        Err(AuthError::Jwt(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_CLAIMS_BYTES + 1,
            max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
        }))
    );

    let huge_res = assert_zero_allocs(&ALLOC, "verify_jwt oversized total token", || {
        rt.block_on(verifier.verify_jwt(&huge_tok, &policy, None))
    });
    assert_eq!(
        huge_res,
        Err(AuthError::Jwt(JwtError::TokenTooLarge {
            actual: huge_tok.len(),
            max: DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES,
        }))
    );
}

pub(crate) fn assert_oidc_invalid_azp_zero_allocs() {
    let multi_aud_claims = OidcIdClaims {
        sub: "user-42".to_string(),
        iss: "https://idp.example.test".to_string(),
        aud: Audience::Multiple(vec!["client-web".to_string(), "partner-api".to_string()]),
        azp: Some("wrong-client".to_string()),
        nonce: "nonce-xyz".to_string(),
        iat: 1_700_000_000,
        exp: 1_700_000_600,
        nbf: Some(1_700_000_000),
    };
    let policy = OidcValidationPolicy::strict(
        "state-ok",
        "nonce-xyz",
        "https://idp.example.test",
        "client-web",
        1_700_000_100,
        0,
        3_600,
    )
    .unwrap();

    let multi_res = assert_zero_allocs(
        &ALLOC,
        "validate_oidc_claims (multi-audience InvalidAuthorizedParty)",
        || validate_oidc_claims("state-ok", &multi_aud_claims, &policy),
    );
    assert_eq!(
        multi_res,
        Err(OidcError::InvalidAuthorizedParty {
            expected: "client-web".into(),
            actual: "wrong-client".into(),
        })
    );

    let single_aud_claims = OidcIdClaims {
        aud: Audience::Single("client-web".to_string()),
        azp: Some("a".repeat(256)),
        ..multi_aud_claims
    };
    let single_res = assert_zero_allocs(
        &ALLOC,
        "validate_oidc_claims (single-audience oversized azp)",
        || validate_oidc_claims("state-ok", &single_aud_claims, &policy),
    );
    assert!(matches!(
        single_res,
        Err(OidcError::InvalidAuthorizedParty { .. })
    ));
}

fn assert_preauth_grpc_web_rejections_zero_allocs() {
    let ct_err = assert_zero_allocs(&ALLOC, "grpc-web unsupported content-type", || {
        GrpcWebContentType::parse("application/json; charset=utf-8")
    });
    assert_eq!(
        ct_err,
        Err(GrpcWebError::UnsupportedContentType(
            "application/json; charset=utf-8".into()
        ))
    );

    let limits = GrpcWebDecodeLimits::default();
    let mut bad_line_wire = vec![GRPC_WEB_TRAILER_FLAG];
    let bad_line = b"malformed-no-colon\r\n";
    bad_line_wire.extend_from_slice(&(bad_line.len() as u32).to_be_bytes());
    bad_line_wire.extend_from_slice(bad_line);
    let line_err = assert_zero_allocs(&ALLOC, "grpc-web malformed trailer line", || {
        GrpcWebFrameIter::new(&bad_line_wire, limits)
            .unwrap()
            .next()
            .unwrap()
    });
    assert_eq!(
        line_err.unwrap_err(),
        GrpcWebError::MalformedTrailerLine("malformed-no-colon".into())
    );

    let mut bad_key_wire = vec![GRPC_WEB_TRAILER_FLAG];
    let bad_key = b"Bad Key: 0\r\n";
    bad_key_wire.extend_from_slice(&(bad_key.len() as u32).to_be_bytes());
    bad_key_wire.extend_from_slice(bad_key);
    let key_err = assert_zero_allocs(&ALLOC, "grpc-web invalid trailer key", || {
        GrpcWebFrameIter::new(&bad_key_wire, limits)
            .unwrap()
            .next()
            .unwrap()
    });
    assert_eq!(
        key_err.unwrap_err(),
        GrpcWebError::InvalidTrailerKey("Bad Key".into())
    );

    let mut bad_val_wire = vec![GRPC_WEB_TRAILER_FLAG];
    let bad_val = b"grpc-message: ok\x07bell\r\n";
    bad_val_wire.extend_from_slice(&(bad_val.len() as u32).to_be_bytes());
    bad_val_wire.extend_from_slice(bad_val);
    let val_err = assert_zero_allocs(&ALLOC, "grpc-web invalid trailer value", || {
        GrpcWebFrameIter::new(&bad_val_wire, limits)
            .unwrap()
            .next()
            .unwrap()
    });
    assert_eq!(
        val_err.unwrap_err(),
        GrpcWebError::InvalidTrailerValue("grpc-message".into())
    );

    let cors_err = assert_zero_allocs(&ALLOC, "grpc-web invalid allow-origin", || {
        GrpcWebCorsPolicy::try_new(
            "http://evil.example/path",
            CorsCredentialsMode::AllowCredentials,
            &["POST"],
            &["content-type"],
            &["grpc-status"],
        )
    });
    assert_eq!(
        cors_err.unwrap_err(),
        GrpcWebError::InvalidAllowOrigin("http://evil.example/path".into())
    );
}

fn assert_preauth_jwks_and_revocation_rejections_zero_allocs() {
    let signing_key = Ed25519SigningKey::from_bytes(&[0x33u8; 32]);
    let entry = JwkEntry::try_ed25519("ed-k1", signing_key.verifying_key()).unwrap();
    let verifier =
        JwksVerifier::with_clock(vec![entry], 60, DummyJwksProvider, SystemMonotonicClock).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    let claims = JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: Audience::from("billing-api"),
        jti: Some("jti-jwks-preauth".to_string()),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    };
    let policy = JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        0,
        3_600,
    )
    .unwrap();
    let pinned_policy = policy.try_with_pinned_kid("ed-k1").unwrap();

    let other_kid_tok = sign_jwt_eddsa_with_kid(&signing_key, "ed-other", &claims).unwrap();
    let unpinned_err = assert_zero_allocs(&ALLOC, "jwks preauth UnpinnedKeyId", || {
        rt.block_on(verifier.verify_jwt(other_kid_tok.as_str(), &pinned_policy, None))
    });
    assert_eq!(
        unpinned_err,
        Err(AuthError::Jwt(JwtError::UnpinnedKeyId {
            expected: "ed-k1".into(),
            actual: "ed-other".into(),
        }))
    );

    // Prime the cooldown once (returns EmptyJwks from DummyJwksProvider), then verify cooldown
    // rejection for an unknown kid performs zero heap allocations.
    let unknown_tok = sign_jwt_eddsa_with_kid(&signing_key, "ed-unknown-flood", &claims).unwrap();
    assert_eq!(
        rt.block_on(verifier.verify_jwt(unknown_tok.as_str(), &policy, None)),
        Err(AuthError::Jwks(JwksError::EmptyJwks))
    );
    let cooldown_err = assert_zero_allocs(&ALLOC, "jwks preauth cooldown UnknownKeyId", || {
        rt.block_on(verifier.verify_jwt(unknown_tok.as_str(), &policy, None))
    });
    assert_eq!(
        cooldown_err,
        Err(AuthError::Jwks(JwksError::UnknownKeyId(
            "ed-unknown-flood".into()
        )))
    );

    // Revocation check + RevocationError::TokenRevoked performs zero extra heap allocations.
    let revocations = RevocationList::try_with_max_entries(16).unwrap();
    let _ = revocations.revoke_until("jti-revoked-zero-alloc", 1_750_000_600);
    let rev_err: Result<(), RevocationError> =
        assert_zero_allocs(&ALLOC, "revocation lookup + TokenRevoked error", || {
            if revocations.is_revoked_at("jti-revoked-zero-alloc", 1_750_000_100)? {
                Err(RevocationError::TokenRevoked(InlineLabel::from_str_trunc(
                    "jti-revoked-zero-alloc",
                )))
            } else {
                Ok(())
            }
        });
    assert_eq!(
        rev_err,
        Err(RevocationError::TokenRevoked(
            "jti-revoked-zero-alloc".into()
        ))
    );

    // End-to-end verify_jwt_hs256_with_revocation on a revoked token must reject on borrowed
    // claims with zero heap allocations and zero reallocations.
    let hs_key = Hs256Key::new([0x5Au8; 32]);
    let revoked_claims = JwtClaims {
        jti: Some("jti-revoked-zero-alloc".to_string()),
        ..claims
    };
    let revoked_tok = sign_jwt_hs256(&hs_key, &revoked_claims).unwrap();
    let e2e_res = assert_max_allocs(
        &ALLOC,
        "verify_jwt_hs256_with_revocation (revoked JWT rejection)",
        AllocDelta {
            allocs: 0,
            reallocs: 0,
        },
        || verify_jwt_hs256_with_revocation(revoked_tok.as_str(), &hs_key, &policy, &revocations),
    );
    assert_eq!(
        e2e_res,
        Err(AuthError::Revocation(RevocationError::TokenRevoked(
            "jti-revoked-zero-alloc".into()
        )))
    );

    // End-to-end JwksVerifier::verify_jwt on a revoked EdDSA token must also reject with
    // zero heap allocations and zero reallocations.
    let revoked_eddsa_tok =
        sign_jwt_eddsa_with_kid(&signing_key, "ed-k1", &revoked_claims).unwrap();
    let eddsa_revoked_res = assert_zero_allocs(
        &ALLOC,
        "JwksVerifier::verify_jwt (revoked EdDSA JWT rejection)",
        || {
            rt.block_on(verifier.verify_jwt(
                revoked_eddsa_tok.as_str(),
                &policy,
                Some(&revocations),
            ))
        },
    );
    assert_eq!(
        eddsa_revoked_res,
        Err(AuthError::Revocation(RevocationError::TokenRevoked(
            "jti-revoked-zero-alloc".into()
        )))
    );
}

fn assert_session_store_rotate_and_revoke_budgets() {
    let config = assert_zero_allocs(&ALLOC, "SessionCookieConfig::hardened_default", || {
        SessionCookieConfig::hardened_default(600)
    });
    let one = AllocDelta::new(1, 0);
    for (ss, name, sec) in [
        (CookieSameSite::Lax, "__Host-session", true),
        (CookieSameSite::Lax, "dev_session", false),
        (CookieSameSite::Strict, "__Host-session", true),
        (CookieSameSite::Strict, "dev_session", false),
    ] {
        let h = assert_exact_allocs(&ALLOC, "format_set_cookie_header", one, || {
            format_set_cookie_header(name, "sid_token.mac_token", ss, sec, 600)
        });
        assert!(h.unwrap().as_str().contains("; Max-Age=600"));
    }

    let mut store =
        SessionStore::try_with_capacity(Hs256Key::new([0x4Bu8; 32]), config.clone(), 64).unwrap();
    let mut other_store =
        SessionStore::try_with_capacity(Hs256Key::new([0x4Bu8; 32]), config, 64).unwrap();
    let now = 1_750_000_000;

    // Warm up internal HashTable/Vec/BinaryHeap capacity so steady-state rotation measures
    // only per-session allocations rather than one-time container growth.
    for i in 0..8u8 {
        let entropy = [i.wrapping_add(1); SESSION_ID_ENTROPY_BYTES];
        let warm = store
            .create_session("warmup@example.com", &entropy, now)
            .unwrap();
        store.revoke_cookie(warm.cookie_value()).unwrap();
    }

    let active = store
        .create_session("alice@example.com", &[0x11; SESSION_ID_ENTROPY_BYTES], now)
        .unwrap();
    let expiring = store
        .create_session("bob@example.com", &[0x22; SESSION_ID_ENTROPY_BYTES], now)
        .unwrap();
    let unknown_signed = other_store
        .create_session("ghost@example.com", &[0x33; SESSION_ID_ENTROPY_BYTES], now)
        .unwrap();

    // 1. InvalidCookie rejections must allocate zero bytes for both rotate_session and revoke_cookie.
    let invalid_rotate =
        assert_zero_allocs(&ALLOC, "SessionStore::rotate_session InvalidCookie", || {
            store.rotate_session("not-a-valid-cookie", &[0x44; SESSION_ID_ENTROPY_BYTES], now)
        });
    assert_eq!(invalid_rotate.unwrap_err(), SessionError::InvalidCookie);

    let invalid_revoke =
        assert_zero_allocs(&ALLOC, "SessionStore::revoke_cookie InvalidCookie", || {
            store.revoke_cookie("not-a-valid-cookie")
        });
    assert_eq!(invalid_revoke, Err(SessionError::InvalidCookie));

    // 2. UnknownSession rejections (valid HMAC signature, missing from store) must allocate zero bytes.
    let unknown_rotate = assert_zero_allocs(
        &ALLOC,
        "SessionStore::rotate_session UnknownSession",
        || {
            store.rotate_session(
                unknown_signed.cookie_value(),
                &[0x45; SESSION_ID_ENTROPY_BYTES],
                now,
            )
        },
    );
    assert_eq!(unknown_rotate.unwrap_err(), SessionError::UnknownSession);

    let unknown_revoke =
        assert_zero_allocs(&ALLOC, "SessionStore::revoke_cookie UnknownSession", || {
            store.revoke_cookie(unknown_signed.cookie_value())
        });
    assert_eq!(unknown_revoke, Err(SessionError::UnknownSession));

    // 3. Successful rotate_session performs exact minimal allocations (signed cookie String and
    //    Set-Cookie header String) with 0 reallocations and 0 intermediate base64 Strings.
    let rotated = assert_exact_allocs(
        &ALLOC,
        "SessionStore::rotate_session success",
        AllocDelta::new(2, 0),
        || {
            store.rotate_session(
                active.cookie_value(),
                &[0x47; SESSION_ID_ENTROPY_BYTES],
                now + 10,
            )
        },
    )
    .expect("rotation of active session should succeed");
    assert_eq!(
        store.verify_cookie(active.cookie_value(), now + 10),
        Err(SessionError::UnknownSession)
    );
    assert_eq!(
        store
            .verify_cookie(rotated.cookie_value(), now + 10)
            .unwrap()
            .subject(),
        "alice@example.com"
    );

    // 4. Successful revoke_cookie performs zero heap allocations.
    let revoked = assert_zero_allocs(&ALLOC, "SessionStore::revoke_cookie success", || {
        store.revoke_cookie(rotated.cookie_value())
    });
    assert_eq!(revoked, Ok(()));
    assert_eq!(
        store.verify_cookie(rotated.cookie_value(), now + 10),
        Err(SessionError::UnknownSession)
    );

    // 5. Expired session rejection in rotate_session must allocate zero bytes
    //    (evaluated at now + 600 after earlier now + 10 checks so time advances monotonically).
    let expired_rotate = assert_zero_allocs(&ALLOC, "SessionStore::rotate_session Expired", || {
        store.rotate_session(
            expiring.cookie_value(),
            &[0x46; SESSION_ID_ENTROPY_BYTES],
            now + 600,
        )
    });
    assert_eq!(expired_rotate.unwrap_err(), SessionError::Expired);
}

fn assert_api_key_issue_budget() {
    let mut s = ApiKeyStore::try_with_capacity(ApiKeyPepper::new([0xA5u8; 32]), 64).unwrap();
    let own = OwnerId::parse("owner-1").unwrap();
    let sc = [ApiKeyScope::parse("payments:write").unwrap()];
    let (env, exp) = (EnvPrefix::Live, Some(3_000));
    for i in 0..8u8 {
        let id = ApiKeyId::parse(&format!("warm{i:02}")).unwrap();
        let w = Some(1_000 + u64::from(i));
        let _ = s.issue(env, &id, &own, &[i + 1; 32], &sc, w);
    }
    assert_eq!(s.prune_expired(2_000), 8);
    let (d2, d3) = (AllocDelta::new(2, 0), AllocDelta::new(3, 0));
    let id1 = ApiKeyId::parse("s01").unwrap();
    let k1 = assert_exact_allocs(&ALLOC, "ApiKeyStore::issue (0 scopes)", d2, || {
        s.issue(env, &id1, &own, &[0x55; 32], &[], exp)
    });
    assert!(k1.unwrap().expose_once().starts_with("sk_live_s01_"));
    let id2 = ApiKeyId::parse("s02").unwrap();
    let k2 = assert_max_allocs(&ALLOC, "ApiKeyStore::issue (1 scope)", d3, || {
        s.issue(env, &id2, &own, &[0x66; 32], &sc, exp)
    });
    assert!(k2.unwrap().expose_once().starts_with("sk_live_s02_"));
}

pub(crate) fn assert_preauth_error_rejections_zero_allocs() {
    use rl_test_utils::assert_copy_error;
    assert_copy_error::<GrpcWebError>();
    assert_copy_error::<JwksError>();
    assert_copy_error::<RevocationError>();
    assert_copy_error::<SessionError>();

    assert_preauth_grpc_web_rejections_zero_allocs();
    assert_preauth_jwks_and_revocation_rejections_zero_allocs();
    assert_session_store_rotate_and_revoke_budgets();
    assert_api_key_issue_budget();
}
