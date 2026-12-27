use super::*;

#[test]
fn double_submit_csrf_binds_token_to_session() {
    let mgr = CsrfTokenManager::try_new(b"csrf-hmac-master-secret-32-bytes".to_vec()).unwrap();
    let token = mgr.issue_token("sess-alpha").unwrap();

    assert!(
        mgr.verify_double_submit("sess-alpha", token.as_str(), token.as_str())
            .is_ok()
    );
    // Session fixation / cross-session replay fails
    assert_eq!(
        mgr.verify_double_submit("sess-beta", token.as_str(), token.as_str()),
        Err(CsrfError::InvalidSignature)
    );
    // Header mismatch fails
    assert_eq!(
        mgr.verify_double_submit("sess-alpha", token.as_str(), "forged.token"),
        Err(CsrfError::TokenMismatch)
    );
}

#[test]
fn csrf_issuers_return_redacted_zeroize_on_drop_secret_string() {
    rl_test_utils::assert_zeroize_on_drop::<SecretString>();
    let mgr = CsrfTokenManager::try_new(b"csrf-hmac-master-secret-32-bytes".to_vec()).unwrap();

    let token = mgr.issue_token("sess-redaction").unwrap();
    assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");
    assert!(!format!("{token:?}").contains(token.as_str()));

    let nonce = CsrfOutboundNonce::from_bytes([0x42; 16]);
    let token_with_nonce = mgr.issue_token_with_nonce("sess-redaction", nonce).unwrap();
    assert_eq!(format!("{token_with_nonce:?}"), "SecretString([REDACTED])");
    assert!(!format!("{token_with_nonce:?}").contains(token_with_nonce.as_str()));
}

#[test]
fn csrf_rejects_empty_whitespace_and_control_session_ids() {
    let mgr = CsrfTokenManager::try_new(b"csrf-hmac-master-secret-32-bytes".to_vec()).unwrap();
    let valid_token = mgr.issue_token("sess-valid").unwrap();

    for bad_sid in ["", "   ", "\t\n", "sess\r\n", "sess\0id", "sess\x7fid"] {
        assert_eq!(
            mgr.issue_token(bad_sid).err(),
            Some(CsrfError::InvalidSessionId),
            "issue_token must reject {bad_sid:?}"
        );
        let nonce = CsrfOutboundNonce::from_bytes([0x11; 16]);
        assert_eq!(
            mgr.issue_token_with_nonce(bad_sid, nonce).err(),
            Some(CsrfError::InvalidSessionId),
            "issue_token_with_nonce must reject {bad_sid:?}"
        );
        assert_eq!(
            mgr.verify_double_submit(bad_sid, valid_token.as_str(), valid_token.as_str()),
            Err(CsrfError::InvalidSessionId),
            "verify_double_submit must reject {bad_sid:?}"
        );
    }
}

#[test]
fn fetch_metadata_blocks_cross_site_mutations() {
    assert!(verify_fetch_metadata("POST", Some("same-origin"), Some("cors")).is_ok());
    assert!(verify_fetch_metadata("GET", Some("cross-site"), Some("navigate")).is_ok());
    assert_eq!(
        verify_fetch_metadata("POST", Some("cross-site"), Some("no-cors")),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("DELETE", Some("same-site"), Some("cors")),
        Err(CsrfError::FetchMetadataBlocked)
    );
}

#[test]
fn origin_cors_content_type_and_headers_enforce_strict_policy() {
    let allowed = AllowedOriginSet::try_new(&["https://app.example.com"]).unwrap();
    assert!(validate_origin_or_referer(Some("https://app.example.com"), None, &allowed).is_ok());
    assert!(
        validate_origin_or_referer(
            None,
            Some("https://app.example.com/settings/profile"),
            &allowed
        )
        .is_ok()
    );
    assert_eq!(
        validate_origin_or_referer(Some("null"), None, &allowed),
        Err(CsrfError::UntrustedOrigin)
    );
    assert_eq!(
        validate_origin_or_referer(Some("https://evil.example"), None, &allowed),
        Err(CsrfError::UntrustedOrigin)
    );

    assert_eq!(
        validate_cors_policy_with_mode(" null ", CorsCredentialsMode::AllowCredentials),
        Err(CsrfError::UntrustedOrigin)
    );
    assert_eq!(
        validate_cors_policy_with_mode("*", CorsCredentialsMode::AllowCredentials),
        Err(CsrfError::InsecureCorsWildcardWithCredentials)
    );
    assert!(validate_cors_policy_with_mode("*", CorsCredentialsMode::DisallowCredentials).is_ok());
    assert!(
        validate_cors_policy_with_mode(
            "https://app.example.com",
            CorsCredentialsMode::AllowCredentials
        )
        .is_ok()
    );

    // Authority smuggling, invalid ports, and control chars in Origin/Referer
    assert!(
        validate_origin_or_referer(None, Some("https://app.example.com?tab=1"), &allowed).is_ok()
    );
    for bad in [
        "https://evil.example?https://app.example.com",
        "https://evil.example#https://app.example.com",
        "https://app.example.com:notaport",
        "https://app.example.com:99999",
        "https://app.example.com:0",
        "https://app.example.com:",
        "https://app.example.com\r\n",
        "https://app.example.com ",
    ] {
        assert_eq!(
            validate_origin_or_referer(Some(bad), None, &allowed),
            Err(CsrfError::UntrustedOrigin),
            "expected origin to be rejected: {bad}"
        );
    }

    assert!(require_json_content_type(Some("application/json; charset=utf-8")).is_ok());
    assert_eq!(
        require_json_content_type(Some("text/plain")),
        Err(CsrfError::InvalidContentType)
    );

    let headers = SecurityHeaders::strict_default();
    assert!(
        headers
            .as_slice()
            .contains(&("Content-Security-Policy", "frame-ancestors 'none'"))
    );
    assert!(headers.as_slice().contains(&("X-Frame-Options", "DENY")));
    assert!(
        headers
            .as_slice()
            .contains(&("X-Content-Type-Options", "nosniff"))
    );
}

#[test]
fn csrf_rejects_short_secrets_and_non_hex_nonce() {
    assert_eq!(
        CsrfTokenManager::try_new(b"short".to_vec()).err(),
        Some(CsrfError::WeakSecret)
    );
    assert_eq!(
        CsrfTokenManager::try_new(b"too-short-secret".to_vec()).err(),
        Some(CsrfError::WeakSecret)
    );

    let mgr = CsrfTokenManager::try_new(b"csrf-hmac-master-secret-32-bytes".to_vec()).unwrap();
    let non_hex_nonce = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    let fake_mac = "0".repeat(64);
    let malformed = format!("{non_hex_nonce}.{fake_mac}");
    assert_eq!(
        mgr.verify_double_submit("sess-1", &malformed, &malformed),
        Err(CsrfError::MalformedToken)
    );
}

#[test]
fn origin_header_requires_bare_origin_while_referer_allows_full_url() {
    let allowed =
        AllowedOriginSet::try_new(&["https://app.example.com", "https://app.example.com:8443"])
            .unwrap();

    // Bare origins pass
    assert!(validate_origin_or_referer(Some("https://app.example.com"), None, &allowed).is_ok());
    assert!(
        validate_origin_or_referer(Some("https://app.example.com:8443"), None, &allowed).is_ok()
    );

    // Origin headers with path, query, or fragment suffixes are rejected
    for bad_origin in [
        "https://app.example.com/",
        "https://app.example.com/settings/profile",
        "https://app.example.com?tab=1",
        "https://app.example.com#section",
        "https://app.example.com:8443/path?a=1#top",
    ] {
        assert_eq!(
            validate_origin_or_referer(Some(bad_origin), None, &allowed),
            Err(CsrfError::UntrustedOrigin),
            "expected non-bare Origin to be rejected: {bad_origin}"
        );
    }

    // Full Referer URLs with paths, queries, and fragments continue to pass
    for valid_referer in [
        "https://app.example.com/",
        "https://app.example.com/settings/profile",
        "https://app.example.com?tab=1",
        "https://app.example.com#section",
        "https://app.example.com:8443/path?a=1#top",
    ] {
        assert!(
            validate_origin_or_referer(None, Some(valid_referer), &allowed).is_ok(),
            "expected valid Referer URL to pass: {valid_referer}"
        );
    }
}

#[test]
fn cors_policy_rejects_empty_whitespace_and_control_char_origins() {
    for bad_origin in [
        "",
        "   ",
        "\t",
        "https://app.example.com\r\nSet-Cookie: pwn=1",
        "https://app.example.com\nX-Injected: 1",
        "https://app.example.com\r",
        "https://app.example.com\0",
    ] {
        for mode in [
            CorsCredentialsMode::DisallowCredentials,
            CorsCredentialsMode::AllowCredentials,
        ] {
            assert_eq!(
                validate_cors_policy_with_mode(bad_origin, mode),
                Err(CsrfError::UntrustedOrigin),
                "expected CORS policy to reject {bad_origin:?} (mode={mode:?})"
            );
        }
    }
    assert!(validate_cors_policy_with_mode("*", CorsCredentialsMode::DisallowCredentials).is_ok());
    assert_eq!(
        validate_cors_policy_with_mode(" * ", CorsCredentialsMode::DisallowCredentials),
        Err(CsrfError::UntrustedOrigin)
    );
    assert_eq!(
        validate_cors_policy_with_mode(" * ", CorsCredentialsMode::AllowCredentials),
        Err(CsrfError::InsecureCorsWildcardWithCredentials)
    );
    assert!(
        validate_cors_policy_with_mode(
            "https://app.example.com",
            CorsCredentialsMode::DisallowCredentials
        )
        .is_ok()
    );
    assert!(
        validate_cors_policy_with_mode(
            "https://app.example.com:8443",
            CorsCredentialsMode::AllowCredentials
        )
        .is_ok()
    );
    assert!(
        validate_cors_policy_with_mode(
            "http://[::1]:3000",
            CorsCredentialsMode::DisallowCredentials
        )
        .is_ok()
    );

    // Reject null regardless of mode, plus multi-origin, paths, and javascript:
    assert_eq!(
        validate_cors_policy_with_mode("null", CorsCredentialsMode::DisallowCredentials),
        Err(CsrfError::UntrustedOrigin)
    );
    assert_eq!(
        validate_cors_policy_with_mode("NULL", CorsCredentialsMode::DisallowCredentials),
        Err(CsrfError::UntrustedOrigin)
    );
    for bad_cors in [
        "https://a.example.com, https://b.example.com",
        "https://a.example.com,https://b.example.com",
        "https://a.example.com,evil.com",
        "https://app.example.com/",
        "https://app.example.com/api",
        "https://app.example.com?x=1",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "app.example.com",
        "https://evil.com@app.example.com",
    ] {
        for mode in [
            CorsCredentialsMode::DisallowCredentials,
            CorsCredentialsMode::AllowCredentials,
        ] {
            assert_eq!(
                validate_cors_policy_with_mode(bad_cors, mode),
                Err(CsrfError::UntrustedOrigin),
                "expected CORS policy to reject {bad_cors:?} (mode={mode:?})"
            );
        }
    }
}

#[test]
fn length_prefixed_hmac_prevents_boundary_confusion() {
    let mgr = CsrfTokenManager::try_new(b"csrf-hmac-master-secret-32-bytes".to_vec()).unwrap();
    let nonce_bytes = [0xAB; 16];
    let tok_a = mgr
        .issue_token_with_nonce("sess:1", CsrfOutboundNonce::from_bytes(nonce_bytes))
        .unwrap();
    let tok_b = mgr
        .issue_token_with_nonce("sess", CsrfOutboundNonce::from_bytes(nonce_bytes))
        .unwrap();
    assert_ne!(tok_a.as_str(), tok_b.as_str());
    assert!(
        mgr.verify_double_submit("sess:1", tok_a.as_str(), tok_a.as_str())
            .is_ok()
    );
    assert_eq!(
        mgr.verify_double_submit("sess", tok_a.as_str(), tok_a.as_str()),
        Err(CsrfError::InvalidSignature)
    );
}

#[test]
fn missing_sec_fetch_site_on_post_requires_origin_fallback() {
    let allowed = AllowedOriginSet::try_new(&["https://app.example.com"]).unwrap();

    // Raw verify_fetch_metadata fails closed on POST when Sec-Fetch-Site is absent
    assert_eq!(
        verify_fetch_metadata("POST", None, None),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert!(verify_fetch_metadata("GET", None, None).is_ok());

    // Fallback helper routes missing Sec-Fetch-Site on POST to strict Origin verification
    assert!(
        verify_fetch_metadata_or_origin(
            "POST",
            None,
            None,
            Some("https://app.example.com"),
            None,
            &allowed
        )
        .is_ok()
    );
    assert_eq!(
        verify_fetch_metadata_or_origin("POST", None, None, None, None, &allowed),
        Err(CsrfError::UntrustedOrigin)
    );
    assert_eq!(
        verify_fetch_metadata_or_origin(
            "POST",
            None,
            None,
            Some("https://evil.example"),
            None,
            &allowed
        ),
        Err(CsrfError::UntrustedOrigin)
    );
    // Present cross-site Sec-Fetch-Site is always blocked even if Origin header is supplied
    assert_eq!(
        verify_fetch_metadata_or_origin(
            "POST",
            Some("cross-site"),
            Some("cors"),
            Some("https://app.example.com"),
            None,
            &allowed
        ),
        Err(CsrfError::FetchMetadataBlocked)
    );
}

#[test]
fn sec_fetch_site_none_allows_safe_methods_and_requires_origin_for_mutations() {
    let allowed = AllowedOriginSet::try_new(&["https://app.example.com"]).unwrap();

    // Safe methods with Sec-Fetch-Site: none succeed in both helpers
    for safe in ["GET", "HEAD", "OPTIONS"] {
        assert!(verify_fetch_metadata(safe, Some("none"), Some("navigate")).is_ok());
        assert!(verify_fetch_metadata(safe, Some("none"), None).is_ok());
        assert!(
            verify_fetch_metadata_or_origin(
                safe,
                Some("none"),
                Some("navigate"),
                None,
                None,
                &allowed
            )
            .is_ok()
        );
    }

    // Mutating methods with Sec-Fetch-Site: none fail closed in verify_fetch_metadata
    // and fall through to strict Origin/Referer validation in verify_fetch_metadata_or_origin
    for mutating in ["POST", "PUT", "PATCH", "DELETE"] {
        assert_eq!(
            verify_fetch_metadata(mutating, Some("none"), None),
            Err(CsrfError::FetchMetadataBlocked),
            "expected verify_fetch_metadata to block {mutating} with Sec-Fetch-Site: none"
        );
        assert_eq!(
            verify_fetch_metadata_or_origin(mutating, Some("none"), None, None, None, &allowed),
            Err(CsrfError::UntrustedOrigin),
            "expected missing Origin on {mutating} + Sec-Fetch-Site: none to be rejected"
        );
        assert_eq!(
            verify_fetch_metadata_or_origin(
                mutating,
                Some("none"),
                None,
                Some("https://evil.example"),
                None,
                &allowed
            ),
            Err(CsrfError::UntrustedOrigin),
            "expected evil Origin on {mutating} + Sec-Fetch-Site: none to be rejected"
        );
        assert!(
            verify_fetch_metadata_or_origin(
                mutating,
                Some("none"),
                None,
                Some("https://app.example.com"),
                None,
                &allowed
            )
            .is_ok(),
            "expected allowed Origin on {mutating} + Sec-Fetch-Site: none to succeed"
        );
        assert!(
            verify_fetch_metadata_or_origin(
                mutating,
                Some("none"),
                None,
                None,
                Some("https://app.example.com/settings"),
                &allowed
            )
            .is_ok(),
            "expected allowed Referer fallback on {mutating} + Sec-Fetch-Site: none to succeed"
        );
    }
}

#[test]
fn origin_and_cors_reject_leading_zero_and_signed_ports() {
    let allowed = AllowedOriginSet::try_new(&[
        "https://app.example.com:443",
        "http://app.example.com:80",
        "https://[::1]:443",
    ])
    .unwrap();

    for bad_origin in [
        "https://app.example.com:0443",
        "http://app.example.com:00080",
        "https://app.example.com:+443",
        "https://[::1]:0443",
        "https://[::1]:00080",
    ] {
        assert_eq!(
            validate_origin_or_referer(Some(bad_origin), None, &allowed),
            Err(CsrfError::UntrustedOrigin),
            "expected Origin {bad_origin:?} to be rejected"
        );
        assert_eq!(
            validate_origin_or_referer(None, Some(&format!("{bad_origin}/settings")), &allowed),
            Err(CsrfError::UntrustedOrigin),
            "expected Referer {bad_origin:?} to be rejected"
        );
        assert_eq!(
            validate_cors_policy_with_mode(bad_origin, CorsCredentialsMode::AllowCredentials),
            Err(CsrfError::UntrustedOrigin),
            "expected CORS origin {bad_origin:?} to be rejected"
        );
    }

    // Canonical ports remain accepted
    assert!(
        validate_cors_policy_with_mode(
            "https://app.example.com:443",
            CorsCredentialsMode::AllowCredentials
        )
        .is_ok()
    );
    assert!(
        validate_cors_policy_with_mode("https://[::1]:443", CorsCredentialsMode::AllowCredentials)
            .is_ok()
    );
}

#[test]
fn origin_matches_canonical_ipv6_and_rejects_bad_dns_labels_and_stray_brackets() {
    let allowed = AllowedOriginSet::try_new(&["https://[2001:db8::1]", "http://[::1]:80"]).unwrap();

    assert!(validate_origin_or_referer(Some("https://[2001:db8::01]"), None, &allowed).is_ok());
    assert!(
        validate_origin_or_referer(
            None,
            Some("https://[2001:0db8:0000:0000:0000:0000:0000:0001]:443/settings"),
            &allowed
        )
        .is_ok()
    );
    assert!(validate_origin_or_referer(Some("http://[0:0:0:0:0:0:0:1]"), None, &allowed).is_ok());
    // Scheme mismatch must still fail
    assert_eq!(
        validate_origin_or_referer(Some("http://[2001:db8::1]"), None, &allowed),
        Err(CsrfError::UntrustedOrigin)
    );

    let overlong_label = format!("https://{}.example.com", "a".repeat(64));
    for bad in [
        "https://-bad.example.com",
        "https://bad-.example.com",
        "https://a..example.com",
        "https://app[1].example.com",
        "https://app.example.com]",
        "https://[2001:db8::1]]",
        overlong_label.as_str(),
    ] {
        assert_eq!(
            AllowedOriginSet::try_new(&[bad]),
            Err(CsrfError::UntrustedOrigin),
            "expected bad Origin to be rejected at AllowedOriginSet construction: {bad}"
        );
        assert_eq!(
            validate_origin_or_referer(Some(bad), None, &allowed),
            Err(CsrfError::UntrustedOrigin),
            "expected bad Origin to be rejected: {bad}"
        );
        assert_eq!(
            validate_cors_policy_with_mode(bad, CorsCredentialsMode::AllowCredentials),
            Err(CsrfError::UntrustedOrigin),
            "expected bad CORS origin to be rejected: {bad}"
        );
    }
}

#[test]
fn allowed_origin_set_try_new_validates_entries_once_and_rejects_malformed() {
    let set =
        AllowedOriginSet::try_new(&["https://app.example.com", "https://admin.example.com:8443"])
            .unwrap();
    assert_eq!(set.len(), 2);
    assert!(!set.is_empty());

    let empty = AllowedOriginSet::try_new(&[]).unwrap();
    assert!(empty.is_empty());
    assert_eq!(
        validate_origin_or_referer(Some("https://app.example.com"), None, &empty),
        Err(CsrfError::UntrustedOrigin)
    );

    for invalid in [
        "",
        "null",
        "NULL",
        "https://app.example.com/",
        "https://app.example.com/path",
        "javascript:alert(1)",
    ] {
        assert_eq!(
            AllowedOriginSet::try_new(&[invalid]),
            Err(CsrfError::UntrustedOrigin),
            "AllowedOriginSet::try_new must reject {invalid:?}"
        );
    }
}
