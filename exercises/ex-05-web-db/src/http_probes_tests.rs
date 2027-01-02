use super::*;

#[test]
fn parse_user_id_extracts_valid_u64_and_distinguishes_400_vs_404() {
    ex_guard_kit::ParsedSource::parse(include_str!("http_probes.rs"))
        .expect("http_probes.rs must parse cleanly")
        .assert_newtype_private("src/http_probes.rs", "EnvSecret")
        .expect("حارس خصوصية الحقل الداخلي في EnvSecret");
    ex_guard_kit::ParsedSource::parse(include_str!("retry.rs"))
        .expect("retry.rs must parse cleanly")
        .assert_non_exhaustive("src/retry.rs", &["RpcError"])
        .expect("حارس #[non_exhaustive] على RpcError");
    let sql_pool_src = include_str!("sql_pool.rs");
    let sql_pool_ast =
        ex_guard_kit::ParsedSource::parse(sql_pool_src).expect("sql_pool.rs must parse cleanly");
    sql_pool_ast
        .assert_non_exhaustive("src/sql_pool.rs", &["PoolError"])
        .expect("حارس #[non_exhaustive] على PoolError");
    let pool_contract = ex_guard_kit::DrillContract::new("src/sql_pool.rs")
        .require_all_fields_private("PoolGuard", &["pool"])
        .require_all_fields_private("Pool", &["active", "max_connections"])
        .forbid_trait_on_type("PoolGuard", "Clone")
        .forbid_trait_on_type("PoolGuard", "Copy");
    pool_contract
        .verify_parsed(sql_pool_src, &sql_pool_ast)
        .expect("حارس خصوصية حقول Pool/PoolGuard ومنع Clone/Copy على PoolGuard");
    pool_contract.assert_rejects_bypasses(&[
        (
            "حقل pool عام في PoolGuard",
            "pub struct PoolGuard<'a> { pub pool: &'a Pool } \
             pub struct Pool { active: std::cell::Cell<usize>, max_connections: usize }",
        ),
        (
            "حقل active عام في Pool",
            "pub struct PoolGuard<'a> { pool: &'a Pool } \
             pub struct Pool { pub active: std::cell::Cell<usize>, max_connections: usize }",
        ),
        (
            "حقل max_connections عام في Pool",
            "pub struct PoolGuard<'a> { pool: &'a Pool } \
             pub struct Pool { active: std::cell::Cell<usize>, pub max_connections: usize }",
        ),
        (
            "اشتقاق Clone على PoolGuard",
            "#[derive(Debug, Clone)] pub struct PoolGuard<'a> { pool: &'a Pool } \
             pub struct Pool { active: std::cell::Cell<usize>, max_connections: usize }",
        ),
        (
            "اشتقاق Copy وClone على PoolGuard",
            "#[derive(Debug, Copy, Clone)] pub struct PoolGuard<'a> { pool: &'a Pool } \
             pub struct Pool { active: std::cell::Cell<usize>, max_connections: usize }",
        ),
        (
            "تطبيق يدوي لـ Clone على PoolGuard",
            "pub struct PoolGuard<'a> { pool: &'a Pool } \
             impl Clone for PoolGuard<'_> { fn clone(&self) -> Self { Self { pool: self.pool } } } \
             pub struct Pool { active: std::cell::Cell<usize>, max_connections: usize }",
        ),
        (
            "تطبيق يدوي لـ Copy على PoolGuard",
            "pub struct PoolGuard<'a> { pool: &'a Pool } \
             impl Copy for PoolGuard<'_> {} \
             pub struct Pool { active: std::cell::Cell<usize>, max_connections: usize }",
        ),
    ]);
    ex_guard_kit::ParsedSource::parse(include_str!("pkce_oidc.rs"))
        .expect("pkce_oidc.rs must parse cleanly")
        .assert_non_exhaustive("src/pkce_oidc.rs", &["PkceError", "OidcError"])
        .expect("حارس #[non_exhaustive] على تعدادات أخطاء pkce_oidc.rs");
    ex_guard_kit::ParsedSource::parse(include_str!("auth_tokens.rs"))
        .expect("auth_tokens.rs must parse cleanly")
        .assert_non_exhaustive(
            "src/auth_tokens.rs",
            &["RotationError", "JtiRevocationError", "SignedTokenError"],
        )
        .expect("حارس #[non_exhaustive] على تعدادات أخطاء auth_tokens.rs");
    ex_guard_kit::ParsedSource::parse(include_str!("auth_tokens_jwks.rs"))
        .expect("auth_tokens_jwks.rs must parse cleanly")
        .assert_non_exhaustive(
            "src/auth_tokens_jwks.rs",
            &["JwtHeaderError", "JwksResolveError"],
        )
        .expect("حارس #[non_exhaustive] على تعدادات أخطاء auth_tokens_jwks.rs");

    assert_eq!(parse_user_id("/users/0"), Ok(0));
    assert_eq!(parse_user_id("/users/42"), Ok(42));
    assert_eq!(parse_user_id("/users/18446744073709551615"), Ok(u64::MAX));

    assert_eq!(parse_user_id("/users/"), Err(400));
    assert_eq!(parse_user_id("/users/abc"), Err(400));
    assert_eq!(parse_user_id("/users/-1"), Err(400));
    assert_eq!(parse_user_id("/users/42/profile"), Err(400));

    assert_eq!(parse_user_id("/health"), Err(404));
    assert_eq!(parse_user_id("/user/42"), Err(404));
    assert_eq!(parse_user_id(""), Err(404));
}

#[test]
fn admit_request_enforces_backpressure_and_routes_http_statuses() {
    assert_eq!(admit_request(0, 2, "GET", "/health"), 200);
    assert_eq!(admit_request(1, 2, "GET", "/users/42"), 200);
    assert_eq!(admit_request(0, 2, "GET", "/users/not-a-number"), 400);
    assert_eq!(admit_request(0, 2, "POST", "/users/42"), 404);
    assert_eq!(admit_request(0, 2, "POST", "/health"), 404);
    assert_eq!(admit_request(0, 2, "GET", "/unknown"), 404);

    // عزل مسبار الصحة: GET /health يعيد 200 حتى تحت التشبع أو عند max_concurrent == 0
    assert_eq!(admit_request(2, 2, "GET", "/health"), 200);
    assert_eq!(admit_request(0, 0, "GET", "/health"), 200);

    // الضغط العكسي يرفض مسارات العمل والمسارات المجهولة وطلبات غير GET على /health بـ 503 فورًا
    assert_eq!(admit_request(2, 2, "GET", "/users/42"), 503);
    assert_eq!(admit_request(0, 0, "GET", "/users/42"), 503);
    assert_eq!(admit_request(5, 2, "GET", "/unknown"), 503);
    assert_eq!(admit_request(2, 2, "POST", "/health"), 503);

    // اختبار مباشر لـ ServerConcurrencyLimiter::try_acquire:
    // حجز حتى max_concurrent، وإرجاع None عند التشبع أو max_concurrent == 0، والتحرير عبر Drop
    let zero_limiter = ServerConcurrencyLimiter::new(0);
    assert!(zero_limiter.try_acquire().is_none());
    assert_eq!(zero_limiter.in_flight(), 0);

    let direct_limiter = ServerConcurrencyLimiter::new(2);
    let p1 = direct_limiter
        .try_acquire()
        .expect("first permit must succeed below max_concurrent");
    assert_eq!(direct_limiter.in_flight(), 1);
    let p2 = direct_limiter
        .try_acquire()
        .expect("second permit must succeed up to max_concurrent");
    assert_eq!(direct_limiter.in_flight(), 2);
    assert!(
        direct_limiter.try_acquire().is_none(),
        "try_acquire must return None when saturated"
    );
    assert_eq!(direct_limiter.in_flight(), 2);
    drop(p1);
    assert_eq!(direct_limiter.in_flight(), 1);
    let p3 = direct_limiter
        .try_acquire()
        .expect("permit must be available again after Drop");
    assert_eq!(direct_limiter.in_flight(), 2);
    drop((p2, p3));
    assert_eq!(direct_limiter.in_flight(), 0);

    // حد التزامن على مستوى الخادم (Server-Wide Concurrency Limit = 1 عبر مسارين مختلفين):
    // طلبان متزامنان على /users/1 و /orders/42 لا يمكن أن يمرّا معًا!
    let limiter = ServerConcurrencyLimiter::new(1);
    assert_eq!(limiter.max_concurrent(), 1);
    assert_eq!(limiter.in_flight(), 0);

    let permit_users = limiter
        .admit_route("GET", "/users/1")
        .expect("first route request must be admitted")
        .expect("non-health route must hold a server-wide permit");
    assert_eq!(limiter.in_flight(), 1);

    // مسار ثانٍ مختلف (/orders/42) يُرفض فورًا بـ 503 ما دام تصريح الخادم مشغولًا
    assert_eq!(limiter.admit_route("GET", "/orders/42").unwrap_err(), 503);
    // بينما مسبار الصحة المعزول GET /health يمرّ دون حجز تصريح
    assert!(
        limiter
            .admit_route("GET", "/health")
            .expect("health probe must bypass server-wide concurrency limit")
            .is_none()
    );
    assert_eq!(limiter.in_flight(), 1);

    // تحرير التصريح عبر Drop يُعيد السعة ليمرّ /orders/42
    drop(permit_users);
    assert_eq!(limiter.in_flight(), 0);
    let permit_orders = limiter
        .admit_route("GET", "/orders/42")
        .expect("second route must succeed after first permit drops")
        .expect("orders route must hold permit");
    drop(permit_orders);
    assert_eq!(limiter.in_flight(), 0);

    // اختبار تزامن فعلي بين خيطين على مسارين مختلفين مع limit = 1: يمرّ واحد فقط ويُرفض الآخر بـ 503
    let barrier = std::sync::Barrier::new(2);
    let hold_barrier = std::sync::Barrier::new(2);
    let (r1, r2) = std::thread::scope(|s| {
        let l1 = &limiter;
        let b1 = &barrier;
        let hb1 = &hold_barrier;
        let t1 = s.spawn(move || {
            b1.wait();
            let res = l1.admit_route("GET", "/users/1");
            hb1.wait();
            res.is_ok()
        });
        let l2 = &limiter;
        let b2 = &barrier;
        let hb2 = &hold_barrier;
        let t2 = s.spawn(move || {
            b2.wait();
            let res = l2.admit_route("GET", "/orders/42");
            hb2.wait();
            res.is_ok()
        });
        (t1.join().unwrap(), t2.join().unwrap())
    });
    assert_eq!(
        usize::from(r1) + usize::from(r2),
        1,
        "with server-wide limit=1, 2 concurrent requests across 2 different routes cannot both pass"
    );
    assert_eq!(limiter.in_flight(), 0);
}

#[test]
fn probe_status_separates_liveness_from_readiness() {
    assert_eq!(probe_status("/healthz", true), 200);
    assert_eq!(probe_status("/healthz", false), 200);

    assert_eq!(probe_status("/readyz", true), 200);
    assert_eq!(probe_status("/readyz", false), 503);

    assert_eq!(probe_status("/metrics", true), 404);
}

#[test]
fn env_secret_rejects_empty_and_whitespace_only_values() {
    assert!(EnvSecret::from_non_empty("").is_none());
    assert!(EnvSecret::from_non_empty("   ").is_none());
    assert!(EnvSecret::from_non_empty("\t\n ").is_none());

    let secret = EnvSecret::from_non_empty("injected-secret-token")
        .expect("القيمة غير الفارغة يجب أن تُقبل كسر صالح");
    assert!(!secret.is_empty());
    assert_eq!(secret.len(), "injected-secret-token".len());

    let debug_compact = format!("{secret:?}");
    let debug_pretty = format!("{secret:#?}");
    assert_eq!(debug_compact, "EnvSecret([REDACTED])");
    assert_eq!(debug_pretty, "EnvSecret([REDACTED])");
    assert!(!debug_compact.contains("injected-secret-token"));
    assert!(!debug_pretty.contains("injected-secret-token"));
}
