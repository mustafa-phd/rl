#![forbid(unsafe_code)]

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

use axum::body::Bytes;
use axum::http::header::IF_MATCH;
use axum::http::{HeaderMap, HeaderValue};
use mini_cms::CmsAppState;
use mini_cms::auth::{Action, Role, can_perform};
use mini_cms::db::{CmsStore, ContentKind};
use mini_cms::error::CmsError;
use mini_cms::hooks::HookRegistry;
use mini_cms::media::{AllowedImageMime, strip_webp_metadata, validate_filename};
use mini_cms::routes::{ClientSourceIp, parse_if_match_version};
use mini_cms::security::{
    CachedIdempotentResponse, IdempotencyReservation, IdempotencyStore, RateLimiter,
};
use rl_alloc_counter::CountingAllocator;
use tempfile::tempdir;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn hot_path_allocation_budgets() {
    assert_auth_and_error_zero_allocs();
    assert_media_validation_zero_allocs();
    assert_rate_limiter_warm_zero_allocs();
    assert_if_match_parse_zero_allocs();
    assert_idempotency_replay_zero_allocs();
    assert_cms_app_state_clone_zero_allocs();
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
                Err(CmsError::BadRequest(Cow::Borrowed(_)))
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
                Err(CmsError::UnsupportedMediaType(Cow::Borrowed(_)))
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
        let mime = AllowedImageMime::sniff_magic_bytes(png_magic);
        assert_eq!(black_box(mime), Some(AllowedImageMime::Png));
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
    let store = IdempotencyStore::try_new(16).unwrap();
    let digest = [0x5Au8; 32];
    let IdempotencyReservation::Acquired(lease) = store
        .reserve_or_get("alice", "admin:create_content", "idem-1", digest)
        .unwrap()
    else {
        panic!("expected fresh idempotency lease");
    };
    lease.complete(CachedIdempotentResponse {
        status_code: 201,
        body_json: Bytes::from_static(b"{\"id\":\"cnt_1\"}"),
        etag: Some(HeaderValue::from_static("\"cms-cnt_1-v1\"")),
    });

    ALLOC.assert_zero_allocs(
        "IdempotencyStore::reserve_or_get replay + HeaderValue ETag",
        || {
            let reservation = store
                .reserve_or_get("alice", "admin:create_content", "idem-1", digest)
                .unwrap();
            match black_box(reservation) {
                IdempotencyReservation::Replay(cached) => {
                    assert_eq!(cached.status_code, 201);
                    assert_eq!(cached.body_json.len(), 14);
                    let etag = cached.etag.expect("ETag must be preserved on replay");
                    assert_eq!(etag.as_bytes(), b"\"cms-cnt_1-v1\"");
                }
                other => panic!("expected Replay, got {other:?}"),
            }
        },
    );

    let IdempotencyReservation::Acquired(_inflight_lease) = store
        .reserve_or_get("alice", "admin:create_content", "idem-inflight", digest)
        .unwrap()
    else {
        panic!("expected inflight lease");
    };
    let other_digest = [0xA5u8; 32];

    ALLOC.assert_zero_allocs(
        "IdempotencyStore::reserve_or_get inflight conflict paths",
        || {
            assert!(matches!(
                black_box(
                    store
                        .reserve_or_get("alice", "admin:create_content", "idem-inflight", digest)
                        .unwrap()
                ),
                IdempotencyReservation::InFlight
            ));
            assert!(matches!(
                black_box(
                    store
                        .reserve_or_get(
                            "alice",
                            "admin:create_content",
                            "idem-inflight",
                            other_digest
                        )
                        .unwrap()
                ),
                IdempotencyReservation::PayloadMismatch
            ));
        },
    );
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
