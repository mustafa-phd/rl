use super::*;
use crate::auth_access::{CountingMfaVerifier, CountingPasswordVerifier, dynamic_test_secret};
use std::str::FromStr;

fn verified_mfa_session() -> AuthSession<MfaVerified> {
    let expected_pwd = dynamic_test_secret("milestone-pwd");
    let expected_otp = dynamic_test_secret("milestone-otp");
    let pwd = CountingPasswordVerifier::new(&expected_pwd);
    let otp = CountingMfaVerifier::new(&expected_otp);
    let session = AuthSession::new("sess-milestone")
        .expect("test session id must be non-empty")
        .verify_password(&expected_pwd, &pwd)
        .expect("test password must verify")
        .verify_mfa(&expected_otp, &otp)
        .expect("test MFA must verify");
    assert_eq!(
        pwd.calls(),
        1,
        "verify_password must invoke PasswordVerifier exactly once"
    );
    assert_eq!(
        otp.calls(),
        1,
        "verify_mfa must invoke MfaVerifier exactly once"
    );
    session
}

fn test_policy() -> GatewayPolicy<'static> {
    GatewayPolicy::untrusted_edge(
        &["https://app.example.com"],
        &["app.example.com", "docs.example.com"],
        Path::new("/srv/uploads"),
        &["lang", "page"],
        &["/account", "/api/private"],
    )
}

fn base_authenticated_post<'a>(mfa_session: &'a AuthSession<MfaVerified>) -> GatewayRequest<'a> {
    GatewayRequest {
        method: "POST",
        scheme: "https",
        canonical_host: "app.example.com",
        path: "/api/invoices",
        query: None,
        body_len: 128,
        headers: &[],
        sec_fetch_site: Some("same-origin"),
        sec_fetch_mode: Some("cors"),
        origin: Some("https://app.example.com"),
        actor: Some(ActorContext::verified(
            TenantId::new(10),
            UserId::new(42),
            Role::Member,
            mfa_session,
        )),
        target_resource: Some(ResourceTarget {
            tenant_id: TenantId::new(10),
            owner_id: UserId::new(42),
        }),
        upload_relative_path: Some("invoices/t10/inv-1.png"),
        order_by: Some(("created_at", "desc")),
        webhook_target_ip: Some(IpAddr::from_str("93.184.216.34").unwrap()),
        redirect_target: Some("/dashboard?tab=billing"),
        response_cache_control: Some("no-store, private"),
        response_vary: Some("Accept-Encoding"),
        influencing_headers: &[],
    }
}

#[test]
fn milestone_admits_hardened_authenticated_request_and_masks_cross_tenant_as_404() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
        .expect("milestone.rs must parse cleanly");
    ast.assert_non_exhaustive("src/milestone.rs", &["GatewayRejection"])
        .expect("حارس #[non_exhaustive] على GatewayRejection");
    ast.assert_newtype_private("src/milestone.rs", "TenantId")
        .expect("حارس خصوصية الحقل الداخلي في TenantId");
    ast.assert_newtype_private("src/milestone.rs", "UserId")
        .expect("حارس خصوصية الحقل الداخلي في UserId");
    assert!(
        ast.struct_all_fields_private("ActorContext", &["tenant_id", "user_id", "role", "auth"]),
        "حارس خصوصية حقول ActorContext (tenant_id, user_id, role, auth)"
    );
    assert!(
        ast.struct_all_fields_private(
            "AdmittedRequest",
            &[
                "resolved_upload_path",
                "sanitized_order_by",
                "canonical_cache_key",
            ],
        ),
        "حارس خصوصية حقول AdmittedRequest (resolved_upload_path, sanitized_order_by, canonical_cache_key)"
    );
    assert!(
        ast.struct_all_fields_private(
            "GatewayPolicy",
            &[
                "allowed_origins",
                "allowed_redirect_hosts",
                "upload_root",
                "allowed_cache_query_params",
                "sensitive_cache_prefixes",
                "proxy_trust",
            ],
        ),
        "حارس خصوصية حقول GatewayPolicy"
    );

    let policy = test_policy();
    let mfa_session = verified_mfa_session();
    let req = base_authenticated_post(&mfa_session);

    let admitted = evaluate_gateway(&req, &policy).expect("hardened request must pass");
    assert_eq!(
        admitted.resolved_upload_path(),
        Some(Path::new("/srv/uploads/invoices/t10/inv-1.png"))
    );
    assert_eq!(
        admitted.sanitized_order_by(),
        Some("ORDER BY created_at DESC")
    );
    assert_eq!(admitted.canonical_cache_key(), None);

    // غياب MFA يُرفض قبل التفويض
    let mut no_mfa = req;
    no_mfa.actor = Some(ActorContext::pending_mfa(
        TenantId::new(10),
        UserId::new(42),
        Role::Member,
    ));
    assert_eq!(
        evaluate_gateway(&no_mfa, &policy),
        Err(GatewayRejection::MfaRequired)
    );

    // التجاوز العابر للمستأجرين (حتى من مشرف) يُخفى كـ 404 NotFound لمنع التعداد
    let mut cross_tenant_admin = req;
    cross_tenant_admin.actor = Some(ActorContext::verified(
        TenantId::new(20),
        UserId::new(1),
        Role::Admin,
        &mfa_session,
    ));
    assert_eq!(
        evaluate_gateway(&cross_tenant_admin, &policy),
        Err(GatewayRejection::NotFound)
    );

    // عضو آخر داخل نفس المستأجر يُرفض بـ Forbidden (BOLA)
    let mut same_tenant_bola = req;
    same_tenant_bola.actor = Some(ActorContext::verified(
        TenantId::new(10),
        UserId::new(99),
        Role::Member,
        &mfa_session,
    ));
    assert_eq!(
        evaluate_gateway(&same_tenant_bola, &policy),
        Err(GatewayRejection::Forbidden)
    );

    // طلب GET مصادَق عليه يُقبل ولكن لا يولّد مفتاح تخزين مؤقت مشتركًا أبدًا (canonical_cache_key == None)
    let mut auth_get = req;
    auth_get.method = "GET";
    auth_get.body_len = 0;
    let auth_get_admitted =
        evaluate_gateway(&auth_get, &policy).expect("authenticated GET must pass");
    assert_eq!(auth_get_admitted.canonical_cache_key(), None);

    // طلب غير مصادَق عليه (actor: None) يستهدف موردًا محميًا (target_resource: Some) يُرفض بـ Forbidden
    let mut unauth_resource = auth_get;
    unauth_resource.actor = None;
    unauth_resource.response_cache_control = Some("public, max-age=60");
    assert_eq!(
        evaluate_gateway(&unauth_resource, &policy),
        Err(GatewayRejection::Forbidden)
    );
}

#[test]
fn milestone_blocks_csrf_origin_spoofing_and_admin_patch_bypass() {
    let policy = test_policy();
    let mfa_session = verified_mfa_session();
    let base = base_authenticated_post(&mfa_session);

    // CSRF: cross-site POST يُرفض
    let mut csrf_req = base;
    csrf_req.sec_fetch_site = Some("cross-site");
    assert_eq!(
        evaluate_gateway(&csrf_req, &policy),
        Err(GatewayRejection::CsrfOrCorsBlocked)
    );

    // Origin غير مسموح أو null يُرفض
    for bad_origin in [
        "https://evil.example.com",
        "null",
        "*",
        "https://app.example.com\r\n",
    ] {
        let mut bad = base;
        bad.origin = Some(bad_origin);
        assert_eq!(
            evaluate_gateway(&bad, &policy),
            Err(GatewayRejection::CsrfOrCorsBlocked),
            "must reject origin {bad_origin:?}"
        );
    }

    // دفاع متعمّق ضد تهيئة خاطئة لـ allowed_origins: حتى لو أُدرجت قيم غير صالحة في القائمة،
    // يجب أن يرفضها validate_cors_policy(origin, CorsCredentialsMode::AllowCredentials) بـ CsrfOrCorsBlocked
    let misconfigured_origins = [
        "*",
        "null",
        "https://app.example.com\r\n",
        "https://app.example.com/path",
    ];
    let mut misconfigured_policy = policy;
    misconfigured_policy.allowed_origins = &misconfigured_origins;
    for invalid_allowed in misconfigured_origins {
        let mut req = base;
        req.origin = Some(invalid_allowed);
        assert_eq!(
            evaluate_gateway(&req, &misconfigured_policy),
            Err(GatewayRejection::CsrfOrCorsBlocked),
            "must reject misconfigured allowed origin {invalid_allowed:?} via validate_cors_policy"
        );
    }

    // محاولة تجاوز مسار /admin عبر ..; لعضو عادي تُرفض، وتُقبل لمشرف اجتاز MFA
    let mut bypass_member = base;
    bypass_member.path = "/public/..;/admin/audit";
    assert_eq!(
        evaluate_gateway(&bypass_member, &policy),
        Err(GatewayRejection::Forbidden)
    );

    let mut admin_ok = bypass_member;
    admin_ok.actor = Some(ActorContext::verified(
        TenantId::new(10),
        UserId::new(1),
        Role::Admin,
        &mfa_session,
    ));
    assert!(evaluate_gateway(&admin_ok, &policy).is_ok());

    // وصول غير مصادَق عليه أو لمشرف بلا MFA إلى /admin يُرفض بـ Forbidden
    let mut unauth_admin = bypass_member;
    unauth_admin.actor = None;
    assert_eq!(
        evaluate_gateway(&unauth_admin, &policy),
        Err(GatewayRejection::Forbidden)
    );

    let mut admin_no_mfa = admin_ok;
    admin_no_mfa.actor = Some(ActorContext::pending_mfa(
        TenantId::new(10),
        UserId::new(1),
        Role::Admin,
    ));
    assert_eq!(
        evaluate_gateway(&admin_no_mfa, &policy),
        Err(GatewayRejection::Forbidden)
    );

    // Fetch Metadata يُطبَّق على GET أيضًا (بما فيها الأحرف الصغيرة): cross-site غير ملاحي يُرفض
    for method in ["GET", "get"] {
        let mut cross_site_get = base;
        cross_site_get.method = method;
        cross_site_get.body_len = 0;
        cross_site_get.sec_fetch_site = Some("cross-site");
        cross_site_get.sec_fetch_mode = Some("cors");
        assert_eq!(
            evaluate_gateway(&cross_site_get, &policy),
            Err(GatewayRejection::CsrfOrCorsBlocked),
            "must block cross-site non-navigate {method}"
        );
    }
}

#[test]
fn milestone_blocks_ssrf_open_redirect_path_traversal_and_sqli() {
    let policy = test_policy();
    let mfa_session = verified_mfa_session();
    let base = base_authenticated_post(&mfa_session);

    // SSRF: AWS IMDS و IPv4-mapped IPv6
    for ssrf_ip in ["169.254.169.254", "::ffff:169.254.169.254", "127.0.0.1"] {
        let mut req = base;
        req.webhook_target_ip = Some(IpAddr::from_str(ssrf_ip).unwrap());
        assert_eq!(
            evaluate_gateway(&req, &policy),
            Err(GatewayRejection::SsrfOrRedirectBlocked),
            "must block SSRF IP {ssrf_ip}"
        );
    }

    // Open Redirect: /%5cevil.com و //evil.com تُرفض، بينما رابط https:// ضمن القائمة المسموحة يُقبل
    for bad_redir in ["/%5cevil.com", "//evil.com", "https://evil.com/phish"] {
        let mut req = base;
        req.redirect_target = Some(bad_redir);
        assert_eq!(
            evaluate_gateway(&req, &policy),
            Err(GatewayRejection::SsrfOrRedirectBlocked),
            "must block redirect {bad_redir}"
        );
    }

    let mut allowed_https_redir = base;
    allowed_https_redir.redirect_target = Some("https://docs.example.com/guide");
    assert!(
        evaluate_gateway(&allowed_https_redir, &policy).is_ok(),
        "allowed https redirect host must pass"
    );

    // Path Traversal و SQLi في ORDER BY
    let mut traversal = base;
    traversal.upload_relative_path = Some("../../etc/passwd");
    assert_eq!(
        evaluate_gateway(&traversal, &policy),
        Err(GatewayRejection::InjectionOrPathBlocked)
    );

    let mut sqli = base;
    sqli.order_by = Some(("created_at; DROP TABLE users--", "desc"));
    assert_eq!(
        evaluate_gateway(&sqli, &policy),
        Err(GatewayRejection::InjectionOrPathBlocked)
    );
}

#[test]
fn milestone_enforces_cache_key_canonicalization_and_response_header_policy() {
    let policy = test_policy();

    let public_get = GatewayRequest {
        method: "GET",
        scheme: "HTTPS",
        canonical_host: "App.Example.com",
        path: "/docs/security",
        query: Some("page=2&utm_campaign=x&lang=ar"),
        body_len: 0,
        headers: &[("accept-encoding", "gzip")],
        sec_fetch_site: Some("cross-site"),
        sec_fetch_mode: Some("navigate"),
        origin: None,
        actor: None,
        target_resource: None,
        upload_relative_path: None,
        order_by: None,
        webhook_target_ip: None,
        redirect_target: None,
        response_cache_control: Some("public, max-age=60"),
        response_vary: Some("Accept-Encoding, Accept-Language"),
        influencing_headers: &["Accept-Encoding"],
    };

    let admitted = evaluate_gateway(&public_get, &policy).expect("public GET must pass");
    assert_eq!(
        admitted.canonical_cache_key(),
        Some("GET https://app.example.com/docs/security?lang=ar&page=2")
    );

    // تطبيع الطرق بأحرف صغيرة ("get" و "head") إلى أحرف كبيرة في مفتاح التخزين المؤقت
    let mut lower_get = public_get;
    lower_get.method = "get";
    assert_eq!(
        evaluate_gateway(&lower_get, &policy)
            .expect("lowercase public get must pass")
            .canonical_cache_key(),
        Some("GET https://app.example.com/docs/security?lang=ar&page=2")
    );

    let mut lower_head = public_get;
    lower_head.method = "head";
    assert_eq!(
        evaluate_gateway(&lower_head, &policy)
            .expect("lowercase public head must pass")
            .canonical_cache_key(),
        Some("HEAD https://app.example.com/docs/security?lang=ar&page=2")
    );

    // Fat GET (جسم غير فارغ مع GET) وخداع التخزين المؤقت بمسار حساس وامتداد ثابت يُرفضان
    let mut fat_get = public_get;
    fat_get.body_len = 16;
    assert_eq!(
        evaluate_gateway(&fat_get, &policy),
        Err(GatewayRejection::CachePolicyViolation)
    );

    let mut cache_deception = public_get;
    cache_deception.path = "/account/profile.css";
    assert_eq!(
        evaluate_gateway(&cache_deception, &policy),
        Err(GatewayRejection::CachePolicyViolation)
    );

    // ترويسة تسميم غير مفهرَسة تُرفض
    let mut poisoned = public_get;
    poisoned.headers = &[("X-Forwarded-Host", "evil.com")];
    assert_eq!(
        evaluate_gateway(&poisoned, &policy),
        Err(GatewayRejection::CachePolicyViolation)
    );

    // نقص Vary لترويسة مؤثرة يُرفض
    let mut missing_vary = public_get;
    missing_vary.response_vary = Some("Accept-Language");
    assert_eq!(
        evaluate_gateway(&missing_vary, &policy),
        Err(GatewayRejection::CachePolicyViolation)
    );

    // استجابة مصادَق عليها بتوجيه Cache-Control غير آمن تُرفض
    let mfa_session = verified_mfa_session();
    let mut leaky_auth = base_authenticated_post(&mfa_session);
    leaky_auth.response_cache_control = Some(r#"no-cache="X-Foo, no-store, private""#);
    assert_eq!(
        evaluate_gateway(&leaky_auth, &policy),
        Err(GatewayRejection::CachePolicyViolation)
    );
}
