#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة داخل العملية لمقتطفات دروس المستوى 6 (6.1 إلى 6.7).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    routing::post,
};
use level_06_web_security::access::{AuthIssuer, Role};
use serde::Deserialize;
use tower::{ServiceBuilder, ServiceExt, limit::ConcurrencyLimitLayer};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/auth_and_access.rs"]
mod auth_and_access;
#[path = "lesson_snippets/cache_and_races.rs"]
mod cache_and_races;
#[path = "lesson_snippets/csrf_xss_and_media.rs"]
mod csrf_xss_and_media;
#[path = "lesson_snippets/external_and_totp.rs"]
mod external_and_totp;
#[path = "lesson_snippets/markdown_parity_invariants.rs"]
mod markdown_parity_invariants;
#[path = "lesson_snippets/protocol_ssrf_and_http.rs"]
mod protocol_ssrf_and_http;
#[path = "lesson_snippets/section0_axum_handlers.rs"]
mod section0_axum_handlers;
#[path = "lesson_snippets/webhooks_graphql_and_infra.rs"]
mod webhooks_graphql_and_infra;
