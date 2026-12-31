use super::*;

#[test]
fn tenant_scoped_enforces_bola_and_cross_tenant_isolation() {
    let invoice = TenantScoped::new(10, 1001, "INV-2026-001".to_string());

    let mut issuer = AuthIssuer::try_new().unwrap();
    issuer
        .register_session("tok-owner", (10, 1001, Role::Member))
        .unwrap();
    issuer
        .register_session("tok-other", (10, 1002, Role::Member))
        .unwrap();
    issuer
        .register_session("tok-admin-10", (10, 9999, Role::Admin))
        .unwrap();
    issuer
        .register_session("tok-admin-20", (20, 9999, Role::Admin))
        .unwrap();

    let owner = Actor::authenticate("tok-owner", &issuer).unwrap();
    let same_tenant_other = Actor::authenticate("tok-other", &issuer).unwrap();
    let same_tenant_admin = Actor::authenticate("tok-admin-10", &issuer).unwrap();
    let other_tenant_admin = Actor::authenticate("tok-admin-20", &issuer).unwrap();

    assert_eq!(owner.tenant_id(), 10);
    assert_eq!(owner.user_id(), 1001);
    assert_eq!(owner.role(), Role::Member);
    assert_eq!(same_tenant_admin.role(), Role::Admin);

    assert_eq!(invoice.access(&owner).unwrap(), "INV-2026-001");
    assert_eq!(invoice.access(&same_tenant_admin).unwrap(), "INV-2026-001");
    assert_eq!(
        invoice.access(&same_tenant_other),
        Err(AccessError::Forbidden)
    );
    assert_eq!(
        invoice.access(&other_tenant_admin),
        Err(AccessError::CrossTenantDenied)
    );

    // Fail-closed authentication rejects unknown, empty, and duplicate tokens
    assert_eq!(
        Actor::authenticate("forged-token", &issuer),
        Err(AccessError::InvalidCredentials)
    );
    assert_eq!(
        Actor::authenticate("   ", &issuer),
        Err(AccessError::InvalidCredentials)
    );
    assert_eq!(
        issuer.register_session("   ", (10, 1003, Role::Member)),
        Err(AccessError::InvalidCredentials)
    );
    assert_eq!(
        issuer.register_session("tok-owner", (10, 1003, Role::Admin)),
        Err(AccessError::InvalidCredentials)
    );
    assert!(!format!("{issuer:?}").contains("tok-owner"));
}

#[test]
fn secret_redacts_debug_and_display() {
    let api_key = Secret::new("sk_live_very_secret_token".to_string());
    assert_eq!(format!("{api_key:?}"), "[REDACTED]");
    assert_eq!(format!("{api_key}"), "[REDACTED]");
    assert_eq!(api_key.expose_secret(), "sk_live_very_secret_token");
}

#[test]
fn csv_sanitizer_neutralizes_formula_prefixes() {
    assert_eq!(
        sanitize_csv_cell("=CMD|' /C calc'!A0"),
        "'=CMD|' /C calc'!A0"
    );
    assert_eq!(sanitize_csv_cell("+1+1"), "'+1+1");
    assert_eq!(sanitize_csv_cell("-2+3"), "'-2+3");
    assert_eq!(sanitize_csv_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
    assert_eq!(sanitize_csv_cell("\t=1+1"), "'\t=1+1");
    assert_eq!(sanitize_csv_cell("\r=1+1"), "'\r=1+1");
    assert_eq!(sanitize_csv_cell("\n=1+1"), "'\n=1+1");
    assert_eq!(sanitize_csv_cell("\t+cmd"), "'\t+cmd");
    assert_eq!(sanitize_csv_cell(" =1+1"), "' =1+1");
    assert_eq!(sanitize_csv_cell("   -2+3"), "'   -2+3");
    assert_eq!(sanitize_csv_cell(" normal"), " normal");
    assert_eq!(sanitize_csv_cell("normal value"), "normal value");
    assert_eq!(sanitize_csv_cell(""), "");

    // Invisible format/control prefixes (soft hyphen, ALM, BOM, ZWSP, ZWNJ, ZWJ, LRM, RLM,
    // bidi embeddings/overrides/isolates, WJ, NUL, C0 controls) before formulas
    for bypassed in [
        "\u{00AD}=1+1",
        "\u{061C}=1+1",
        "\u{FEFF}=1+1",
        "\u{200B}+1+1",
        "\u{200C}-2+3",
        "\u{200D}@SUM(A1:A2)",
        "\u{200E}=1+1",
        "\u{200F}+1+1",
        "\u{202A}-2+3",
        "\u{202E}=CMD|' /C calc'!A0",
        "\u{2060}=HYPERLINK(\"http://evil\")",
        "\u{2066}=1+1",
        "\u{2069}@SUM(A1:A2)",
        "\0=CMD|' /C calc'!A0",
        "\x01\x02 =1+1",
        "\u{FEFF}\u{200B}\u{202E}  =1+1",
    ] {
        assert_eq!(
            sanitize_csv_cell(bypassed),
            format!("'{bypassed}"),
            "expected invisible/control prefix before formula to be neutralized: {bypassed:?}"
        );
    }
    // Benign text with BOM/bidi format chars and no formula prefix remains unchanged
    assert_eq!(sanitize_csv_cell("\u{FEFF}hello"), "\u{FEFF}hello");
    assert_eq!(sanitize_csv_cell("\u{200F}مرحبا"), "\u{200F}مرحبا");
}

#[test]
fn pagination_enforces_max_page_size() {
    assert_eq!(PageRequest::new(0, 20), Err(AccessError::InvalidPage));
    assert_eq!(PageRequest::new(1, 0), Err(AccessError::InvalidPageSize));
    assert_eq!(
        PageRequest::new(1, MAX_PAGE_SIZE + 1),
        Err(AccessError::InvalidPageSize)
    );

    let p = PageRequest::new(3, 25).unwrap();
    assert_eq!(p.offset(), 50);

    let clamped = PageRequest::clamped(0, 999_999);
    assert_eq!(clamped.page(), 1);
    assert_eq!(clamped.per_page(), MAX_PAGE_SIZE);
}

#[test]
fn cross_tenant_denied_always_maps_to_http_404_not_403() {
    assert_eq!(AccessError::InvalidCredentials.http_status_code(), 401);
    assert_eq!(AccessError::CrossTenantDenied.http_status_code(), 404);
    assert_eq!(AccessError::Forbidden.http_status_code(), 403);
    assert_eq!(AccessError::InvalidPage.http_status_code(), 400);
    assert_eq!(AccessError::InvalidPageSize.http_status_code(), 400);
    assert_eq!(AccessError::InvalidSessionTtl.http_status_code(), 400);
    assert_eq!(AccessError::SessionCapacityExceeded.http_status_code(), 503);
    assert_eq!(AccessError::RngUnavailable.http_status_code(), 503);
}

#[test]
fn access_session_registry_error_mapping_and_traits_are_preserved() {
    rl_test_utils::assert_send_sync::<AuthIssuer>();
    rl_test_utils::assert_zeroize_on_drop::<AuthIssuer>();
    assert_eq!(
        DEFAULT_MAX_SESSIONS,
        session_primitives::DEFAULT_MAX_SESSIONS
    );
    assert_eq!(
        DEFAULT_SESSION_TTL_SECS,
        session_primitives::DEFAULT_SESSION_TTL_SECS
    );

    assert_eq!(
        AccessError::from(SessionRegistryError::InvalidTtl),
        AccessError::InvalidSessionTtl
    );
    assert_eq!(
        AccessError::from(SessionRegistryError::CapacityExceeded),
        AccessError::SessionCapacityExceeded
    );
    assert_eq!(
        AccessError::from(SessionRegistryError::RngUnavailable),
        AccessError::RngUnavailable
    );
    assert_eq!(
        AccessError::from(SessionRegistryError::EmptyToken),
        AccessError::InvalidCredentials
    );
    assert_eq!(
        AccessError::from(SessionRegistryError::DuplicateToken),
        AccessError::InvalidCredentials
    );
    assert_eq!(
        AccessError::from(SessionRegistryError::ClockUnavailable),
        AccessError::InvalidCredentials
    );
}

#[test]
fn actor_authenticate_at_and_authenticate_enforce_session_ttl() {
    let mut issuer = AuthIssuer::try_with_capacity(4, 60).unwrap();
    issuer
        .register_session_at("tok-expiring", (10, 1001, Role::Member), 1_000, 60)
        .unwrap();

    let live = Actor::authenticate_at("tok-expiring", &issuer, 1_059).unwrap();
    assert_eq!(live.tenant_id(), 10);
    assert_eq!(live.user_id(), 1001);
    assert_eq!(live.role(), Role::Member);

    assert_eq!(
        Actor::authenticate_at("tok-expiring", &issuer, 1_060),
        Err(AccessError::InvalidCredentials)
    );
    assert_eq!(
        Actor::authenticate("tok-expiring", &issuer),
        Err(AccessError::InvalidCredentials)
    );
}

#[test]
fn actor_authenticate_at_read_only_prevents_clock_rollback_revival() {
    let mut issuer = AuthIssuer::try_with_capacity(4, 60).unwrap();
    issuer
        .register_session_at("tok-rollback", (10, 1001, Role::Member), 1_000, 60)
        .unwrap();

    // Read-only verify at expiry boundary returns InvalidCredentials WITHOUT mutating watermark.
    assert_eq!(
        Actor::authenticate_at("tok-rollback", &issuer, 1_060),
        Err(AccessError::InvalidCredentials)
    );
    assert!(Actor::authenticate_at("tok-rollback", &issuer, 1_059).is_ok());

    // Explicit maintenance prune at expiry boundary advances watermark and blocks rollback revival.
    assert_eq!(issuer.prune_expired_sessions(1_060), 1);
    assert_eq!(
        Actor::authenticate_at("tok-rollback", &issuer, 1_059),
        Err(AccessError::InvalidCredentials)
    );
    assert_eq!(
        issuer.verify_session_at("tok-rollback", 1_010),
        Err(AccessError::InvalidCredentials)
    );
}
