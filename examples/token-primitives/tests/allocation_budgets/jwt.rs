use std::borrow::Cow;

use rl_alloc_counter::{AllocDelta, assert_zero_allocs};
use token_primitives::{
    DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES,
    DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES, DEFAULT_MAX_JWT_HS256_TOKEN_BYTES,
    DEFAULT_MAX_JWT_TOKEN_BYTES, DEFAULT_MAX_PASETO_BODY_BYTES, DEFAULT_MAX_PASETO_FOOTER_BYTES,
    Hs256Key, InlineLabel, JwtAudience, JwtClaims, JwtError, JwtHeader, JwtHeaderPolicy,
    JwtValidationPolicy, MAX_DECODED_JWT_HEADER_BYTES, PASETO_V4_LOCAL_HEADER, PasetoLocalKey,
    PrimitiveError, SafeJwtHeader, SignatureRequirement, base64url_encode,
    decode_and_validate_jwt_claims, decode_jwt_header, decode_jwt_header_into,
    open_paseto_v4_local, sign_jws_compact, sign_jwt_hs256, split_jwt_parts, validate_jwt_header,
    validate_jwt_header_ref, verify_jwt_hs256,
};

use super::ALLOC;

fn sample_claims(jti: Option<&str>) -> JwtClaims {
    JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: JwtAudience::from("billing-api"),
        jti: jti.map(str::to_string),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    }
}

fn sample_policy() -> JwtValidationPolicy<'static> {
    JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        0,
        3_600,
    )
    .expect("sample policy must be valid")
}

pub(crate) fn assert_sign_jwt_hs256_constant_allocs() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let claims = sample_claims(Some("jti-001"));

    let token = ALLOC
        .assert_exact_allocs("sign_jwt_hs256", AllocDelta::new(1, 0), || {
            sign_jwt_hs256(&key, Some("hs256-k1"), Some("JWT"), &claims)
        })
        .expect("sign_jwt_hs256 should succeed");
    assert_eq!(token.as_str().matches('.').count(), 2);
}

pub(crate) fn assert_sign_jws_compact_single_output_alloc() {
    let header = SafeJwtHeader::hs256()
        .with_kid("hs256-k1")
        .unwrap()
        .with_typ("JWT")
        .unwrap();
    let claims = sample_claims(Some("jti-001"));

    let token = ALLOC
        .assert_exact_allocs("sign_jws_compact", AllocDelta::new(1, 0), || {
            sign_jws_compact::<64, _, _>(&header, &claims, |_| [0xABu8; 64])
        })
        .expect("sign_jws_compact should succeed");
    assert_eq!(token.as_str().matches('.').count(), 2);
}

pub(crate) fn assert_oversized_tokens_reject_with_zero_allocs() {
    let jwt_key = Hs256Key::new([0x5Au8; 32]);
    let policy = sample_policy();
    let paseto_key = PasetoLocalKey::new([0x77u8; 32]);

    let oversized_jwt_hdr = "A".repeat(DEFAULT_MAX_JWT_HEADER_BYTES + 1);
    let oversized_jwt_hdr_tok = format!("{oversized_jwt_hdr}.AAAA.BBBB");
    let expected_hdr_err = JwtError::TokenTooLarge {
        actual: DEFAULT_MAX_JWT_HEADER_BYTES + 1,
        max: DEFAULT_MAX_JWT_HEADER_BYTES,
    };
    assert_eq!(
        ALLOC.assert_zero_allocs("decode_jwt_header(oversized)", || {
            decode_jwt_header(&oversized_jwt_hdr)
        }),
        Err(expected_hdr_err)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_jwt_hs256(oversized hdr)", || {
            verify_jwt_hs256(&oversized_jwt_hdr_tok, &jwt_key, &policy)
        }),
        Err(expected_hdr_err)
    );

    let oversized_jwt_claims = "A".repeat(DEFAULT_MAX_JWT_CLAIMS_BYTES + 1);
    let oversized_jwt_claims_tok = format!("AAAA.{oversized_jwt_claims}.BBBB");
    let expected_claims_err = Err(JwtError::TokenTooLarge {
        actual: DEFAULT_MAX_JWT_CLAIMS_BYTES + 1,
        max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
    });
    assert_eq!(
        ALLOC.assert_zero_allocs("decode_and_validate_jwt_claims(oversized)", || {
            decode_and_validate_jwt_claims(&oversized_jwt_claims, &policy)
        }),
        expected_claims_err
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_jwt_hs256(oversized claims)", || {
            verify_jwt_hs256(&oversized_jwt_claims_tok, &jwt_key, &policy)
        }),
        expected_claims_err
    );

    let oversized_sig_tok = format!(
        "AAAA.BBBB.{}",
        "C".repeat(DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES + 1)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_jwt_hs256(oversized sig)", || {
            verify_jwt_hs256(&oversized_sig_tok, &jwt_key, &policy)
        }),
        Err(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES + 1,
            max: DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES,
        })
    );

    let one_mib_sig_tok = format!("AAAA.BBBB.{}", "C".repeat(1024 * 1024));
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_jwt_hs256(1MiB)", || {
            verify_jwt_hs256(&one_mib_sig_tok, &jwt_key, &policy)
        }),
        Err(JwtError::TokenTooLarge {
            actual: one_mib_sig_tok.len(),
            max: DEFAULT_MAX_JWT_HS256_TOKEN_BYTES,
        })
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("split_jwt_parts(1MiB)", || {
            split_jwt_parts(&one_mib_sig_tok, SignatureRequirement::Required)
        }),
        Err(JwtError::TokenTooLarge {
            actual: one_mib_sig_tok.len(),
            max: DEFAULT_MAX_JWT_TOKEN_BYTES,
        })
    );

    let oversized_paseto_body = format!(
        "{PASETO_V4_LOCAL_HEADER}{}",
        "A".repeat(DEFAULT_MAX_PASETO_BODY_BYTES + 1)
    );
    assert_eq!(
        ALLOC
            .assert_zero_allocs("open_paseto_v4_local(oversized body)", || {
                open_paseto_v4_local(&paseto_key, &oversized_paseto_body, b"")
            })
            .unwrap_err(),
        PrimitiveError::TokenTooLarge {
            actual: DEFAULT_MAX_PASETO_BODY_BYTES + 1,
            max: DEFAULT_MAX_PASETO_BODY_BYTES,
        }
    );

    let oversized_paseto_footer = format!(
        "{PASETO_V4_LOCAL_HEADER}AAAA.{}",
        "A".repeat(DEFAULT_MAX_PASETO_FOOTER_BYTES + 1)
    );
    assert_eq!(
        ALLOC
            .assert_zero_allocs("open_paseto_v4_local(oversized footer)", || {
                open_paseto_v4_local(&paseto_key, &oversized_paseto_footer, b"")
            })
            .unwrap_err(),
        PrimitiveError::TokenTooLarge {
            actual: DEFAULT_MAX_PASETO_FOOTER_BYTES + 1,
            max: DEFAULT_MAX_PASETO_FOOTER_BYTES,
        }
    );
}

pub(crate) fn assert_verify_jwt_hs256_mac_first_and_valid_budgets() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let wrong_key = Hs256Key::new([0x5Bu8; 32]);
    let claims = sample_claims(Some("jti-001"));
    let policy = sample_policy().try_with_pinned_kid("hs256-k1").unwrap();

    let valid_token = sign_jwt_hs256(&key, Some("hs256-k1"), Some("JWT"), &claims)
        .expect("sign_jwt_hs256 should succeed");
    let parts = split_jwt_parts(valid_token.as_str(), SignatureRequirement::Required).unwrap();

    let alg_none_hdr = base64url_encode(br#"{"alg":"none","typ":"JWT","kid":"hs256-k1"}"#);
    let unsigned_none = format!("{alg_none_hdr}.{}.", parts.claims_b64());
    assert_eq!(
        ALLOC.assert_zero_allocs("unsigned alg:none", || {
            verify_jwt_hs256(&unsigned_none, &key, &policy)
        }),
        Err(JwtError::MalformedToken)
    );

    let forged_sig = base64url_encode(&[0xEEu8; 32]);
    let forged_none = format!("{alg_none_hdr}.{}.{forged_sig}", parts.claims_b64());
    assert_eq!(
        ALLOC.assert_zero_allocs("forged alg:none", || {
            verify_jwt_hs256(&forged_none, &key, &policy)
        }),
        Err(JwtError::InvalidSignature)
    );

    assert_eq!(
        ALLOC.assert_zero_allocs("wrong-key HS256 token", || {
            verify_jwt_hs256(valid_token.as_str(), &wrong_key, &policy)
        }),
        Err(JwtError::InvalidSignature)
    );

    let bad_sig_b64 = format!("{}.not!base64url", parts.signing_input());
    assert_eq!(
        ALLOC.assert_zero_allocs("invalid base64url signature", || {
            verify_jwt_hs256(&bad_sig_b64, &key, &policy)
        }),
        Err(JwtError::InvalidBase64Url)
    );

    let header_policy = JwtHeaderPolicy::with_allowlist(&["HS256"], Some("JWT"));
    let hdr_val_res =
        ALLOC.assert_zero_allocs("decode_jwt_header_into + validate_jwt_header_ref", || {
            let mut buf = [0u8; MAX_DECODED_JWT_HEADER_BYTES];
            let hdr = decode_jwt_header_into(parts.header_b64(), &mut buf)?;
            validate_jwt_header_ref(&hdr, &header_policy)
        });
    assert_eq!(hdr_val_res, Ok(()));

    let valid_res = ALLOC.assert_max_allocs(
        "valid verify_jwt_hs256 (JwtClaims fields only)",
        AllocDelta::new(4, 0),
        || verify_jwt_hs256(valid_token.as_str(), &key, &policy),
    );
    assert_eq!(valid_res, Ok(claims));
}

pub(crate) fn assert_decode_and_validate_jwt_claims_stack_decode_budget() {
    let policy = sample_policy();

    assert_eq!(
        ALLOC.assert_zero_allocs("JwtValidationPolicy::try_with_expected_iss(empty)", || {
            policy.try_with_expected_iss("")
        }),
        Err(JwtError::InvalidIssuer {
            expected: "non-empty issuer".into(),
            actual: "".into(),
        })
    );

    assert_eq!(
        ALLOC.assert_zero_allocs("JwtValidationPolicy::try_with_expected_aud(empty)", || {
            policy.try_with_expected_aud("")
        }),
        Err(JwtError::InvalidAudience {
            expected: "non-empty audience".into(),
            actual: "".into(),
        })
    );

    assert_eq!(
        ALLOC.assert_zero_allocs("decode_and_validate_jwt_claims(bad_b64)", || {
            decode_and_validate_jwt_claims("not!valid!b64", &policy)
        }),
        Err(JwtError::InvalidBase64Url)
    );

    let bad_json_b64 = base64url_encode(b"{not-json");
    assert_eq!(
        ALLOC.assert_max_allocs(
            "decode_and_validate_jwt_claims(bad_json)",
            AllocDelta::new(2, 0),
            || decode_and_validate_jwt_claims(&bad_json_b64, &policy),
        ),
        Err(JwtError::InvalidJson)
    );

    let claims_no_jti = sample_claims(None);
    let no_jti_b64 = base64url_encode(&serde_json::to_vec(&claims_no_jti).unwrap());
    assert_eq!(
        ALLOC.assert_exact_allocs(
            "stack-decoded claims (no jti: 3 String fields)",
            AllocDelta::new(3, 0),
            || decode_and_validate_jwt_claims(&no_jti_b64, &policy),
        ),
        Ok(claims_no_jti)
    );

    let mut large_claims = sample_claims(Some("jti-large"));
    large_claims.sub = "u".repeat(10 * 1024);
    large_claims.nbf = None;
    let large_b64 = base64url_encode(&serde_json::to_vec(&large_claims).unwrap());
    assert!(large_b64.len() <= DEFAULT_MAX_JWT_CLAIMS_BYTES);
    assert_eq!(
        ALLOC.assert_exact_allocs(
            "large stack-decoded claims (4 String fields)",
            AllocDelta::new(4, 0),
            || decode_and_validate_jwt_claims(&large_b64, &policy),
        ),
        Ok(large_claims)
    );
}

pub(crate) fn assert_safe_jwt_header_try_from_owned_zero_allocs() {
    let header = JwtHeader {
        alg: "HS256".to_string(),
        typ: Some("JWT".to_string()),
        kid: Some("hs256-k1".to_string()),
        jku: None,
        x5u: None,
        crit: None,
    };
    let safe = assert_zero_allocs(&ALLOC, "SafeJwtHeader::try_from_header owned move", || {
        SafeJwtHeader::try_from_header(header)
    })
    .expect("valid owned JwtHeader should convert to SafeJwtHeader");
    assert_eq!(safe.alg(), "HS256");
    assert_eq!(safe.typ(), Some("JWT"));
    assert_eq!(safe.kid(), Some("hs256-k1"));

    let single_aud = JwtAudience::from("billing-api");
    let display = assert_zero_allocs(&ALLOC, "JwtAudience::Single as_display_string", || {
        single_aud.as_display_string()
    });
    assert!(matches!(display, Cow::Borrowed("billing-api")));

    let borrowed = token_primitives::JwtHeaderRef::try_new(
        Cow::Borrowed("EdDSA"),
        Some(Cow::Borrowed("JWT")),
        Some(Cow::Borrowed("ed25519-k1")),
        None,
        None,
        None,
    )
    .expect("valid borrowed header");
    let ref_res = assert_zero_allocs(&ALLOC, "SafeJwtHeader::validate_ref", || {
        SafeJwtHeader::validate_ref(&borrowed)
    });
    assert_eq!(ref_res, Ok("EdDSA"));
    let crit_res = assert_zero_allocs(&ALLOC, "SafeJwtHeader::validate_fields crit", || {
        SafeJwtHeader::validate_fields("HS256", Some("JWT"), Some("k1"), None, None, Some(&["exp"]))
    });
    assert_eq!(
        crit_res,
        Err(JwtError::UnsupportedCriticalHeader("exp".into()))
    );
}

pub(crate) fn assert_jwt_preauth_error_rejections_zero_allocs() {
    rl_test_utils::assert_copy_error::<JwtError>();

    let header_policy = JwtHeaderPolicy::with_allowlist(&["HS256"], Some("JWT"));
    let mut stack_buf = [0u8; MAX_DECODED_JWT_HEADER_BYTES];

    let alg_none_b64 = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
    assert_eq!(
        assert_zero_allocs(&ALLOC, "jwt preauth AlgNoneForbidden", || {
            let hdr = decode_jwt_header_into(&alg_none_b64, &mut stack_buf)?;
            validate_jwt_header_ref(&hdr, &header_policy)
        }),
        Err(JwtError::AlgNoneForbidden("none".into()))
    );

    let long_alg = "A".repeat(80);
    let long_alg_b64 =
        base64url_encode(format!(r#"{{"alg":"{long_alg}","typ":"JWT"}}"#).as_bytes());
    assert_eq!(
        assert_zero_allocs(&ALLOC, "jwt preauth DisallowedAlgorithm long", || {
            let hdr = decode_jwt_header_into(&long_alg_b64, &mut stack_buf)?;
            validate_jwt_header_ref(&hdr, &header_policy)
        }),
        Err(JwtError::DisallowedAlgorithm(InlineLabel::from_str_trunc(
            &long_alg
        )))
    );

    let bad_typ_b64 = base64url_encode(br#"{"alg":"HS256","typ":"id_token"}"#);
    assert_eq!(
        assert_zero_allocs(&ALLOC, "jwt preauth InvalidTokenType", || {
            let hdr = decode_jwt_header_into(&bad_typ_b64, &mut stack_buf)?;
            validate_jwt_header_ref(&hdr, &header_policy)
        }),
        Err(JwtError::InvalidTokenType {
            expected: "JWT".into(),
            actual: Some("id_token".into()),
        })
    );

    let crit_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","crit":["b64","exp"]}"#);
    let crit_hdr = decode_jwt_header(&crit_b64).unwrap();
    assert_eq!(
        assert_zero_allocs(&ALLOC, "jwt preauth UnsupportedCriticalHeader", || {
            validate_jwt_header(&crit_hdr, &header_policy)
        }),
        Err(JwtError::UnsupportedCriticalHeader("b64, exp".into()))
    );

    let key = Hs256Key::new([0x5Au8; 32]);
    let base_claims = sample_claims(Some("jti-1"));
    let pinned_policy = sample_policy().try_with_pinned_kid("hs256-k1").unwrap();
    let unpinned_tok = sign_jwt_hs256(&key, Some("hs256-other"), Some("JWT"), &base_claims)
        .expect("sign should succeed");
    assert_eq!(
        assert_zero_allocs(&ALLOC, "jwt preauth UnpinnedKeyId", || {
            verify_jwt_hs256(unpinned_tok.as_str(), &key, &pinned_policy)
        }),
        Err(JwtError::UnpinnedKeyId {
            expected: "hs256-k1".into(),
            actual: "hs256-other".into(),
        })
    );

    let multi_aud = JwtAudience::Multiple(vec!["svc-a".to_string(), "svc-b".to_string()]);
    let label = assert_zero_allocs(&ALLOC, "JwtAudience::Multiple to_inline_label", || {
        multi_aud.to_inline_label()
    });
    assert_eq!(label.as_str(), "svc-a,svc-b");

    let claims_policy = sample_policy();
    let bad_iss_b64 = base64url_encode(
        br#"{"sub":"u1","iss":"https://attacker.example","aud":"billing-api","iat":1750000000,"exp":1750000600}"#,
    );
    assert_eq!(
        assert_zero_allocs(&ALLOC, "InvalidIssuer zero-copy rejection", || {
            decode_and_validate_jwt_claims(&bad_iss_b64, &claims_policy)
        }),
        Err(JwtError::InvalidIssuer {
            expected: "https://auth.example.internal".into(),
            actual: "https://attacker.example".into(),
        })
    );

    let bad_single_aud_b64 = base64url_encode(
        br#"{"sub":"u1","iss":"https://auth.example.internal","aud":"wrong-api","iat":1750000000,"exp":1750000600}"#,
    );
    assert_eq!(
        assert_zero_allocs(&ALLOC, "InvalidAudience single zero-copy rejection", || {
            decode_and_validate_jwt_claims(&bad_single_aud_b64, &claims_policy)
        }),
        Err(JwtError::InvalidAudience {
            expected: "billing-api".into(),
            actual: "wrong-api".into(),
        })
    );

    let ok_multi_aud_b64 = base64url_encode(
        br#"{"sub":"u1","iss":"https://auth.example.internal","aud":["svc-a","billing-api"],"iat":1750000000,"exp":1750000600}"#,
    );
    let bad_aud_b64 = base64url_encode(
        br#"{"sub":"u1","iss":"https://auth.example.internal","aud":["svc-a","svc-b"],"iat":1750000000,"exp":1750000600}"#,
    );
    let ok_aud = decode_and_validate_jwt_claims(&ok_multi_aud_b64, &claims_policy);
    assert!(ok_aud.is_ok());
    let aud_err = ALLOC.assert_max_allocs(
        "InvalidAudience multi-audience borrows strings without owned JwtClaims",
        AllocDelta::new(1, 0),
        || decode_and_validate_jwt_claims(&bad_aud_b64, &claims_policy),
    );
    assert_eq!(
        aud_err,
        Err(JwtError::InvalidAudience {
            expected: "billing-api".into(),
            actual: "svc-a,svc-b".into(),
        })
    );
}

pub(crate) fn assert_sign_jwt_eddsa_constant_allocs() {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
    let verifying_key =
        token_primitives::CanonicalEd25519Key::try_from_verifying_key(signing_key.verifying_key())
            .unwrap();
    let claims = sample_claims(Some("jti-eddsa-budget"));

    let token = ALLOC
        .assert_exact_allocs("sign_jwt_eddsa", AllocDelta::new(1, 0), || {
            token_primitives::sign_jwt_eddsa(&signing_key, &claims)
        })
        .expect("sign_jwt_eddsa should succeed");
    assert!(!token.as_str().is_empty());

    let safe_hdr = SafeJwtHeader::eddsa()
        .with_typ("JWT")
        .unwrap()
        .with_kid("ed-k1")
        .unwrap();
    let hdr_tok = ALLOC
        .assert_exact_allocs("sign_jwt_eddsa_with_header", AllocDelta::new(1, 0), || {
            token_primitives::sign_jwt_eddsa_with_header(&signing_key, &safe_hdr, &claims)
        })
        .expect("sign_jwt_eddsa_with_header should succeed");

    let policy = sample_policy();
    let parts = split_jwt_parts(hdr_tok.as_str(), SignatureRequirement::Required).unwrap();
    let proof =
        token_primitives::ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &policy).unwrap();

    let wrong_pin = policy.try_with_pinned_kid("ed-other").unwrap();
    assert_eq!(
        assert_zero_allocs(&ALLOC, "phase2 eddsa UnpinnedKeyId", || {
            token_primitives::verify_eddsa_signature_and_claims(
                parts,
                proof,
                &verifying_key,
                &wrong_pin,
            )
        }),
        Err(JwtError::UnpinnedKeyId {
            expected: "ed-other".into(),
            actual: "ed-k1".into(),
        })
    );

    let wrong_typ = policy.try_with_expected_typ(Some("at+jwt")).unwrap();
    assert_eq!(
        assert_zero_allocs(&ALLOC, "phase2 eddsa InvalidTokenType", || {
            token_primitives::verify_eddsa_signature_and_claims(
                parts,
                proof,
                &verifying_key,
                &wrong_typ,
            )
        }),
        Err(JwtError::InvalidTokenType {
            expected: "at+jwt".into(),
            actual: Some("JWT".into()),
        })
    );
}

pub(crate) fn assert_borrowed_claims_hook_zero_alloc_rejections() {
    #[derive(Debug, PartialEq, Eq)]
    enum HookErr {
        Jwt(JwtError),
        Revoked(InlineLabel),
    }

    impl From<JwtError> for HookErr {
        fn from(err: JwtError) -> Self {
            Self::Jwt(err)
        }
    }

    let policy = sample_policy();
    let claims = sample_claims(Some("jti-revoked-hook"));

    let hs_key = Hs256Key::new([0x5Au8; 32]);
    let hs_tok = sign_jwt_hs256(&hs_key, Some("hs-k1"), Some("JWT"), &claims).unwrap();
    let hs_res = assert_zero_allocs(&ALLOC, "verify_jwt_hs256_with_claims_hook rejected", || {
        token_primitives::verify_jwt_hs256_with_claims_hook(
            hs_tok.as_str(),
            &hs_key,
            &policy,
            |borrowed| {
                Err(HookErr::Revoked(InlineLabel::from_str_trunc(
                    borrowed.jti().unwrap_or(""),
                )))
            },
        )
    });
    assert_eq!(hs_res, Err(HookErr::Revoked("jti-revoked-hook".into())));

    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
    let ed_vk =
        token_primitives::CanonicalEd25519Key::try_from_verifying_key(ed_sk.verifying_key())
            .unwrap();
    let ed_tok = token_primitives::sign_jwt_eddsa_with_kid(&ed_sk, "ed-k1", &claims).unwrap();
    let parts = split_jwt_parts(ed_tok.as_str(), SignatureRequirement::Required).unwrap();
    let proof =
        token_primitives::ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &policy).unwrap();

    let ed_res = assert_zero_allocs(
        &ALLOC,
        "verify_eddsa_signature_and_claims_with_hook rejected",
        || {
            token_primitives::verify_eddsa_signature_and_claims_with_hook(
                parts,
                proof,
                &ed_vk,
                &policy,
                |borrowed| {
                    Err(HookErr::Revoked(InlineLabel::from_str_trunc(
                        borrowed.jti().unwrap_or(""),
                    )))
                },
            )
        },
    );
    assert_eq!(ed_res, Err(HookErr::Revoked("jti-revoked-hook".into())));
}
