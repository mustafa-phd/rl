#![forbid(unsafe_code)]

//! Dedicated host-only verifier harness crate for external-crate lesson snippets.
//!
//! This crate exists solely so `scripts/verifier/cargo_checks.py` can build and
//! resolve locked `.rmeta` artifacts for host-compilable external crates used in
//! lesson snippets without polluting learner-facing `examples/` crates or
//! compromising `examples/level-10-nostd`'s `#![no_std]` invariant.

// Reference every declared harness dependency so `cargo::unused_dependencies`
// stays clean under `-D warnings`.
use argon2 as _;
use async_graphql as _;
use async_graphql_axum as _;
use axum as _;
use aya as _;
use aya_ebpf as _;
use bindgen as _;
use cap_std as _;
use color_eyre as _;
use compact_str as _;
use critical_section as _;
use cryptoki as _;
use diesel as _;
use embedded_hal as _;
use embedded_hal_mock as _;
use hmac as _;
use jsonwebtoken as _;
use landlock as _;
use miette as _;
use opentelemetry_sdk as _;
use pq_sys as _;
use prost as _;
use reqwest as _;
use rustix as _;
use rustls as _;
use seccompiler as _;
use sha2 as _;
use sqlx as _;
use stm32f4 as _;
use tokio as _;
#[cfg(target_os = "linux")]
use tokio_uring as _;
use tonic as _;
use tonic_build as _;
use tower as _;
use tower_http as _;
use tracing_opentelemetry as _;
use turmoil as _;
use url as _;

/// Marker function confirming the harness crate compiles cleanly.
pub const fn harness_ready() -> bool {
    true
}
