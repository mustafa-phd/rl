#![forbid(unsafe_code)]
#![cfg(test)]

//! Allocation-budget integration tests for `mini-cms` using `rl-alloc-counter`.
//!
//! Verifies zero-heap-allocation invariants on hot paths:
//! - `CmsAppState::clone` (single-`Arc` per-request Axum state clone)
//! - `IdempotencyStore::reserve_or_get` replay (including `Bytes` body & `HeaderValue` `ETag`)
//! - `RateLimiter::check` (warm bucket hit & quota rejection)
//! - `can_perform` (RBAC + ABAC authorization checks)
//! - `CmsError::status_and_message`
//! - `validate_filename` & `AllowedImageMime::sniff_magic_bytes`

use std::borrow::Cow;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE, IF_MATCH};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use http_body_util::BodyExt;
use mini_cms::auth::{Action, Role, can_perform, hash_password};
use mini_cms::db::{CmsStore, ContentKind, PublicPostView, Slug};
use mini_cms::error::CmsError;
use mini_cms::hooks::HookRegistry;
use mini_cms::media::{MediaFormat, MediaValidationError, strip_webp_metadata, validate_filename};
use mini_cms::routes::{ClientSourceIp, parse_if_match_version};
use mini_cms::security::{
    CachedIdempotentResponse, IdempotencyDecision, IdempotencyError, RateLimiter,
    new_cms_idempotency_store, reserve_cms_idempotency,
};
use mini_cms::templates::{
    SanitizedHtmlCache, build_csp_header, generate_csp_nonce, render_markdown_safe,
};
use mini_cms::{CmsAppState, build_router};
use rl_alloc_counter::AllocDelta;
use tempfile::tempdir;
use tower::ServiceExt;

rl_alloc_counter::allocation_budget_suite! {
    runner hot_path_allocation_budgets {
        assert_auth_and_error_zero_allocs,
        assert_media_validation_zero_allocs,
        assert_rate_limiter_warm_zero_allocs,
        assert_if_match_parse_zero_allocs,
        assert_idempotency_replay_zero_allocs,
        assert_cms_app_state_clone_zero_allocs,
        assert_stack_csp_and_sanitizer_budgets,
        assert_public_probes_and_cached_post_html_budgets,
    }
}

fn assert_auth_and_error_zero_allocs() {
    ALLOC.assert_zero_allocs("can_perform RBAC/ABAC checks", || {
        assert!(black_box(can_perform(
            "alice",
            Role::Author,
            Action::EditPost { author_id: "alice" }
        )));
        assert!(!black_box(can_perform(
            "bob",
            Role::Author,
            Action::EditPost { author_id: "alice" }
        )));
        assert!(black_box(can_perform(
            "admin",
            Role::Admin,
            Action::ReadAuditLogs
        )));
        assert!(!black_box(can_perform(
            "viewer",
            Role::Viewer,
            Action::CreatePost
        )));
    });

    let err = CmsError::RateLimited;
    ALLOC.assert_zero_allocs("CmsError::status_and_message", || {
        let (code, msg) = err.status_and_message();
        assert_eq!(black_box(code.as_u16()), 429);
        assert!(!black_box(msg).is_empty());
    });

    ALLOC.assert_zero_allocs("static CmsError rejection construction", || {
        let errors = [
            CmsError::BadRequest(Cow::Borrowed("invalid filename")),
            CmsError::Conflict(Cow::Borrowed("idempotency conflict")),
            CmsError::UnsupportedMediaType(Cow::Borrowed("unsupported format")),
            CmsError::HookRejected(Cow::Borrowed("hook rejected")),
            CmsError::ServiceUnavailable(Cow::Borrowed("idempotency store full")),
            CmsError::Internal(Cow::Borrowed("internal failure")),
        ];
        for err in &errors {
            let (code, msg) = err.status_and_message();
            assert!(black_box(code.as_u16()) >= 400);
            assert!(!black_box(msg).is_empty());
        }
    });

    let empty_headers = HeaderMap::new();
    let mut bad_etag_headers = HeaderMap::new();
    bad_etag_headers.insert(
        IF_MATCH,
        HeaderValue::from_static("\"cms-cnt_42-vnotanint\""),
    );
    ALLOC.assert_zero_allocs(
        "static rejection paths (filename, if-match, webp, content kind)",
        || {
            assert!(matches!(
                black_box(validate_filename("../etc/passwd")),
                Err(CmsError::Media(MediaValidationError::InvalidFilename))
            ));
            assert!(matches!(
                black_box(parse_if_match_version(&empty_headers, "cnt_42")),
                Err(CmsError::BadRequest(Cow::Borrowed(_)))
            ));
            assert!(matches!(
                black_box(parse_if_match_version(&bad_etag_headers, "cnt_42")),
                Err(CmsError::BadRequest(Cow::Borrowed(_)))
            ));
            assert!(matches!(
                black_box(strip_webp_metadata(b"not-a-webp")),
                Err(MediaValidationError::MalformedWebp)
            ));
            assert!(matches!(
                black_box(ContentKind::parse("unknown-kind")),
                Err(CmsError::BadRequest(Cow::Borrowed(_)))
            ));
        },
    );
}

fn assert_media_validation_zero_allocs() {
    let png_magic = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    ALLOC.assert_zero_allocs("validate_filename + sniff_magic_bytes", || {
        let name = validate_filename("hero-banner_01.png").unwrap();
        assert_eq!(black_box(name), "hero-banner_01.png");
        let mime = MediaFormat::sniff_magic_bytes(png_magic);
        assert_eq!(black_box(mime), Some(MediaFormat::Png));
    });
}

fn assert_rate_limiter_warm_zero_allocs() {
    let limiter = RateLimiter::try_new(3, 60, 64).unwrap();
    // Warm the bucket outside the measured window.
    limiter.check("public:media").unwrap();

    ALLOC.assert_zero_allocs("RateLimiter::check warm hit and rejection", || {
        limiter.check("public:media").unwrap();
        limiter.check("public:media").unwrap();
        let err = limiter.check("public:media").unwrap_err();
        assert!(matches!(black_box(err), CmsError::RateLimited));
    });

    let parts_limiter = RateLimiter::try_new(3, 60, 64).unwrap();
    parts_limiter
        .check_parts(&[b"admin:media:upload", b"usr_alice"])
        .unwrap();

    ALLOC.assert_zero_allocs("RateLimiter::check_parts warm hit and rejection", || {
        parts_limiter
            .check_parts(&[b"admin:media:upload", b"usr_alice"])
            .unwrap();
        parts_limiter
            .check_parts(&[b"admin:media:upload", b"usr_alice"])
            .unwrap();
        let err = parts_limiter
            .check_parts(&[b"admin:media:upload", b"usr_alice"])
            .unwrap_err();
        assert!(matches!(black_box(err), CmsError::RateLimited));
    });

    let ip_limiter = RateLimiter::try_new(2, 60, 64).unwrap();
    let v4_client = ClientSourceIp::new(Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    let mapped_client = ClientSourceIp::new(Some(IpAddr::V6(Ipv6Addr::new(
        0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001,
    ))));
    assert_eq!(v4_client, mapped_client);
    v4_client
        .check_public_rate_limit(&ip_limiter, "posts")
        .unwrap();

    ALLOC.assert_zero_allocs(
        "ClientSourceIp::check_public_rate_limit warm hit and rejection",
        || {
            mapped_client
                .check_public_rate_limit(&ip_limiter, "posts")
                .unwrap();
            let err = v4_client
                .check_public_rate_limit(&ip_limiter, "posts")
                .unwrap_err();
            assert!(matches!(black_box(err), CmsError::RateLimited));
        },
    );
}

fn assert_if_match_parse_zero_allocs() {
    let mut headers = HeaderMap::new();
    headers.insert(IF_MATCH, HeaderValue::from_static("\"cms-cnt_42-v7\""));

    ALLOC.assert_zero_allocs("parse_if_match_version valid and mismatched ETags", || {
        let version = parse_if_match_version(&headers, "cnt_42").unwrap();
        assert_eq!(black_box(version), 7);
        let mismatch = parse_if_match_version(&headers, "cnt_99").unwrap_err();
        assert!(matches!(
            black_box(mismatch),
            CmsError::VersionConflict { .. }
        ));
    });
}

fn assert_idempotency_replay_zero_allocs() {
    let store = new_cms_idempotency_store(16).unwrap();
    let digest = [0x5Au8; 32];
    let IdempotencyDecision::Proceed(lease) =
        reserve_cms_idempotency(&store, "alice", "admin:create_content", "idem-1", digest).unwrap()
    else {
        panic!("expected fresh idempotency lease");
    };
    lease
        .complete(
            CachedIdempotentResponse {
                status_code: 201,
                body_json: Bytes::from_static(b"{\"id\":\"cnt_1\"}"),
                etag: Some(HeaderValue::from_static("\"cms-cnt_1-v1\"")),
            },
            &ttl_store::SystemClock,
        )
        .unwrap();

    ALLOC.assert_zero_allocs("reserve_cms_idempotency replay + HeaderValue ETag", || {
        let decision =
            reserve_cms_idempotency(&store, "alice", "admin:create_content", "idem-1", digest)
                .unwrap();
        match black_box(decision) {
            IdempotencyDecision::Replay(cached) => {
                assert_eq!(cached.status_code, 201);
                assert_eq!(cached.body_json.len(), 14);
                let etag = cached.etag.expect("ETag must be preserved on replay");
                assert_eq!(etag.as_bytes(), b"\"cms-cnt_1-v1\"");
            }
            other => panic!("expected Replay, got {other:?}"),
        }
    });

    let IdempotencyDecision::Proceed(_inflight_lease) = reserve_cms_idempotency(
        &store,
        "alice",
        "admin:create_content",
        "idem-inflight",
        digest,
    )
    .unwrap() else {
        panic!("expected inflight lease");
    };
    let other_digest = [0xA5u8; 32];

    ALLOC.assert_zero_allocs("reserve_cms_idempotency inflight conflict paths", || {
        assert!(matches!(
            black_box(reserve_cms_idempotency(
                &store,
                "alice",
                "admin:create_content",
                "idem-inflight",
                digest
            )),
            Err(CmsError::Idempotency(IdempotencyError::InFlightConflict))
        ));
        assert!(matches!(
            black_box(reserve_cms_idempotency(
                &store,
                "alice",
                "admin:create_content",
                "idem-inflight",
                other_digest
            )),
            Err(CmsError::Idempotency(IdempotencyError::PayloadMismatch))
        ));
    });
}

fn assert_cms_app_state_clone_zero_allocs() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempdir().unwrap();
    let store = rt.block_on(async { Arc::new(CmsStore::open_in_memory().await.unwrap()) });
    let state = CmsAppState::try_new(store, dir.path(), HookRegistry::new()).unwrap();

    ALLOC.assert_zero_allocs("CmsAppState::clone", || {
        let cloned = black_box(&state).clone();
        drop(black_box(cloned));
    });
}

fn assert_stack_csp_and_sanitizer_budgets() {
    // 1. Stack-buffer CSP nonce and header formatting must perform zero heap allocations.
    ALLOC.assert_zero_allocs("stack CSP nonce + header formatting", || {
        let nonce1 = generate_csp_nonce().unwrap();
        let nonce2 = generate_csp_nonce().unwrap();
        assert_ne!(black_box(nonce1), black_box(nonce2));
        assert_eq!(nonce1.len(), 22);

        let csp = build_csp_header(&nonce1);
        assert!(black_box(csp.as_str()).contains("script-src 'nonce-"));
        assert!(!black_box(csp.as_str()).contains("unsafe-inline"));
    });

    // Constructing HeaderValue from stack CSP bytes must perform at most 1 heap allocation
    // (for HeaderValue's internal Bytes storage) and zero intermediate String allocations.
    let nonce = generate_csp_nonce().unwrap();
    ALLOC.assert_max_allocs(
        "CSP HeaderValue::from_bytes without intermediate String",
        AllocDelta::new(1, 0),
        || {
            let csp = build_csp_header(&nonce);
            let hv = HeaderValue::from_bytes(csp.as_bytes()).unwrap();
            assert_eq!(black_box(hv.as_bytes()), csp.as_bytes());
        },
    );

    // 2. Warm LazyLock ammonia::Builder reuse in render_markdown_safe.
    let sample_md = "# Hello\n\nSafe **Markdown** with [link](https://example.com) and <script>alert(1)</script>.";
    let warmed = render_markdown_safe(sample_md);
    assert!(warmed.contains("<h1>Hello</h1>"));
    assert!(warmed.contains("noopener noreferrer"));
    assert!(!warmed.contains("<script"));

    let (rendered, md_delta) = ALLOC.measure_allocs(|| render_markdown_safe(sample_md));
    assert_eq!(rendered, warmed);
    // Rebuilding ammonia::Builder::default() per call adds 50+ HashSet/HashMap allocations;
    // a warm LazyLock sanitizer stays well under 60 allocs / 24 reallocs for this snippet.
    assert!(
        md_delta.allocs <= 60 && md_delta.reallocs <= 24,
        "render_markdown_safe with warm LazyLock sanitizer exceeded budget: {md_delta:?}"
    );

    // 3. Warm SanitizedHtmlCache::get and get_or_render hits perform zero heap allocations.
    let cache = SanitizedHtmlCache::default();
    let cached_v1 = cache.get_or_render("cnt_budget", 1, sample_md).unwrap();
    ALLOC.assert_zero_allocs("SanitizedHtmlCache::get warm hit", || {
        let hit = cache
            .get("cnt_budget", 1)
            .expect("unpoisoned cache")
            .expect("warm cache entry");
        assert_eq!(black_box(hit.as_str()), cached_v1.as_str());
    });
    ALLOC.assert_zero_allocs("SanitizedHtmlCache::get_or_render warm hit", || {
        let hit = cache
            .get_or_render("cnt_budget", 1, sample_md)
            .expect("unpoisoned cache");
        assert_eq!(black_box(hit.as_str()), cached_v1.as_str());
    });

    // 4. Stack-buffered ETag and Location header formatting perform zero temporary String allocations.
    let sample_view = PublicPostView::new(
        "cnt_0123456789abcdef0123456789abcdef".to_owned(),
        Slug::try_new("cached-public-post").unwrap(),
        42,
        "Cached Public Post".to_owned(),
        String::new(),
        "budget-author".to_owned(),
    );
    ALLOC.assert_zero_allocs(
        "stack ETag formatting via PublicPostView::try_stack_etag",
        || {
            let etag = sample_view.try_stack_etag().unwrap();
            assert_eq!(
                black_box(etag.as_str()),
                "\"cms-cnt_0123456789abcdef0123456789abcdef-v42\""
            );
        },
    );
    ALLOC.assert_max_allocs(
        "ETag HeaderValue::from_bytes without intermediate String",
        AllocDelta::new(1, 0),
        || {
            let etag = sample_view.try_stack_etag().unwrap();
            let hv = HeaderValue::from_bytes(etag.as_bytes()).unwrap();
            assert_eq!(black_box(hv.as_bytes()), etag.as_bytes());
        },
    );
    ALLOC.assert_max_allocs(
        "Location HeaderValue::from_bytes without intermediate String",
        AllocDelta::new(1, 0),
        || {
            let prefix = b"/posts/";
            let slug = sample_view.slug().as_bytes();
            let mut buf = [0u8; 160];
            buf[..prefix.len()].copy_from_slice(prefix);
            buf[prefix.len()..prefix.len() + slug.len()].copy_from_slice(slug);
            let hv = HeaderValue::from_bytes(&buf[..prefix.len() + slug.len()]).unwrap();
            assert_eq!(black_box(hv.as_bytes()), b"/posts/cached-public-post");
        },
    );
}

fn assert_public_probes_and_cached_post_html_budgets() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let dir = tempdir().unwrap();
    let store = rt.block_on(async { Arc::new(CmsStore::open_in_memory().await.unwrap()) });
    let state = CmsAppState::try_new(Arc::clone(&store), dir.path(), HookRegistry::new()).unwrap();
    let app = build_router(state);

    assert_public_probe_budgets(&rt, &app);
    assert_cached_post_html_budgets(&rt, &store, &app);
}

fn assert_public_probe_budgets(rt: &tokio::runtime::Runtime, app: &axum::Router) {
    // Warm /healthz and /readyz outside the measured window.
    let (healthz_status, healthz_ct, healthz_body) = rt.block_on(async {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let ct = resp.headers().get(CONTENT_TYPE).cloned();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, ct, body)
    });
    assert_eq!(healthz_status, StatusCode::OK);
    assert_eq!(
        healthz_ct.as_ref().and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    assert_eq!(healthz_body.as_ref(), br#"{"status":"ok"}"#);

    let (readyz_status, readyz_ct, readyz_body) = rt.block_on(async {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let ct = resp.headers().get(CONTENT_TYPE).cloned();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, ct, body)
    });
    assert_eq!(readyz_status, StatusCode::OK);
    assert_eq!(
        readyz_ct.as_ref().and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    assert_eq!(readyz_body.as_ref(), br#"{"status":"ready"}"#);

    // Measure /healthz static Bytes response (no serde_json::json! map allocations).
    let healthz_req = Request::builder()
        .uri("/healthz")
        .body(Body::empty())
        .unwrap();
    let (healthz_resp, healthz_delta) = ALLOC
        .measure_allocs(|| rt.block_on(async { app.clone().oneshot(healthz_req).await.unwrap() }));
    assert_eq!(healthz_resp.status(), StatusCode::OK);
    assert!(
        healthz_delta.allocs <= 26 && healthz_delta.reallocs == 0,
        "GET /healthz exceeded static probe allocation budget: {healthz_delta:?}"
    );

    // Measure /readyz static Bytes response (DB ping + static Bytes payload).
    let readyz_req = Request::builder()
        .uri("/readyz")
        .body(Body::empty())
        .unwrap();
    let (readyz_resp, readyz_delta) = ALLOC
        .measure_allocs(|| rt.block_on(async { app.clone().oneshot(readyz_req).await.unwrap() }));
    assert_eq!(readyz_resp.status(), StatusCode::OK);
    assert!(
        readyz_delta.allocs <= 45 && readyz_delta.reallocs <= 8,
        "GET /readyz exceeded static probe allocation budget: {readyz_delta:?}"
    );
}

fn assert_cached_post_html_budgets(
    rt: &tokio::runtime::Runtime,
    store: &Arc<CmsStore>,
    app: &axum::Router,
) {
    // Seed a published post with non-trivial Markdown to verify sanitized HTML caching on GET /posts/:slug.
    let (content_id, author_id) = rt.block_on(async {
        let hash = hash_password("AllocationBudget-Pass-2026!").unwrap();
        let author = store
            .insert_user("budget-author", &hash, Role::Admin.as_str())
            .await
            .unwrap();
        let (created, _) = store
            .create_draft(
                ContentKind::Post,
                Slug::try_new("cached-public-post").unwrap(),
                author.id(),
                "Cached Public Post",
                "# Heading\n\nParagraph with **bold**, `code`, [link](https://example.com), and <script>alert(1)</script>.\n\n| A | B |\n| - | - |\n| 1 | 2 |\n",
            )
            .await
            .unwrap();
        let _ = store
            .publish_content(created.id(), None, created.version())
            .await
            .unwrap();
        (created.id().to_owned(), author.id().to_owned())
    });

    // Warm the public rate-limiter bucket for the default client IP before measuring cold vs warm.
    rt.block_on(async {
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/posts/nonexistent-warmup")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
    });

    // Cold GET /posts/cached-public-post (cache miss: runs pulldown-cmark + ammonia and populates cache).
    let cold_req = Request::builder()
        .uri("/posts/cached-public-post")
        .body(Body::empty())
        .unwrap();
    let (cold_resp, cold_delta) = ALLOC
        .measure_allocs(|| rt.block_on(async { app.clone().oneshot(cold_req).await.unwrap() }));
    assert_eq!(cold_resp.status(), StatusCode::OK);
    let cold_csp = cold_resp
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // Warm GET /posts/cached-public-post (cache hit: skips pulldown-cmark + ammonia, fresh CSP nonce).
    let warm_req = Request::builder()
        .uri("/posts/cached-public-post")
        .body(Body::empty())
        .unwrap();
    let (warm_resp, warm_delta) = ALLOC
        .measure_allocs(|| rt.block_on(async { app.clone().oneshot(warm_req).await.unwrap() }));
    assert_eq!(warm_resp.status(), StatusCode::OK);
    let warm_csp = warm_resp
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_ne!(
        cold_csp, warm_csp,
        "cached GET /posts/:slug must still emit a fresh per-request CSP nonce"
    );
    assert!(
        warm_delta.allocs < cold_delta.allocs,
        "cached GET /posts/:slug must allocate fewer heap blocks than a cold miss: warm={warm_delta:?}, cold={cold_delta:?}"
    );
    assert!(
        warm_delta.allocs <= 58 && warm_delta.reallocs <= 8,
        "cached GET /posts/:slug exceeded allocation budget: warm={warm_delta:?}, cold={cold_delta:?}"
    );

    // Publishing a new revision must invalidate the cached v1 HTML automatically.
    let v2_html = rt.block_on(async {
        let current = store.get_content_by_id(&content_id).await.unwrap().unwrap();
        let (updated, _) = store
            .append_revision(
                &content_id,
                &author_id,
                "Cached Public Post v2",
                "Updated **v2** content.",
                current.version(),
                None,
            )
            .await
            .unwrap();
        let _ = store
            .publish_content(&content_id, None, updated.version())
            .await
            .unwrap();

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/posts/cached-public-post")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap()
    });
    assert!(v2_html.contains("Updated <strong>v2</strong> content."));
    assert!(!v2_html.contains("<h1>Heading</h1>"));
}
