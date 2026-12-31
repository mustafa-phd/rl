#![forbid(unsafe_code)]

//! Dedicated host-only verifier harness crate for external-crate lesson snippets.
//!
//! This crate exists solely so `scripts/verifier/cargo_checks/` can build and
//! resolve locked `.rmeta` artifacts for host-compilable external crates used in
//! lesson snippets without polluting learner-facing `examples/` crates or
//! compromising `examples/level-10-nostd`'s `#![no_std]` invariant.

// Reference every enabled harness dependency so `cargo::unused_dependencies`
// stays clean under `-D warnings`.
#[cfg(feature = "level-06")]
use argon2 as _;
#[cfg(feature = "level-05")]
use async_graphql as _;
#[cfg(feature = "level-05")]
use async_graphql_axum as _;
#[cfg(any(feature = "level-05", feature = "level-06"))]
use axum as _;
#[cfg(feature = "level-10")]
use aya as _;
#[cfg(feature = "level-10")]
use aya_ebpf as _;
#[cfg(feature = "level-07")]
use bindgen as _;
#[cfg(feature = "level-08")]
use bytes as _;
#[cfg(feature = "level-10")]
use cap_std as _;
#[cfg(feature = "level-03")]
use color_eyre as _;
#[cfg(feature = "level-08")]
use compact_str as _;
#[cfg(feature = "level-10")]
use critical_section as _;
#[cfg(feature = "level-11")]
use cryptoki as _;
#[cfg(feature = "level-05")]
use diesel as _;
#[cfg(feature = "level-10")]
use embedded_hal as _;
#[cfg(feature = "level-10")]
use embedded_hal_mock as _;
#[cfg(any(feature = "level-06", feature = "level-11", feature = "level-12"))]
use hmac as _;
#[cfg(feature = "level-09")]
use jsonwebtoken as _;
#[cfg(feature = "level-10")]
use landlock as _;
#[cfg(feature = "level-03")]
use miette as _;
#[cfg(feature = "level-11")]
use opentelemetry_sdk as _;
#[cfg(feature = "level-05")]
use pq_sys as _;
#[cfg(feature = "level-12")]
use proptest as _;
#[cfg(feature = "level-05")]
use prost as _;
#[cfg(any(feature = "level-05", feature = "level-06"))]
use reqwest as _;
#[cfg(feature = "level-10")]
use rustix as _;
#[cfg(feature = "level-11")]
use rustls as _;
#[cfg(feature = "level-10")]
use seccompiler as _;
#[cfg(any(feature = "level-06", feature = "level-11", feature = "level-12"))]
use sha2 as _;
#[cfg(feature = "level-05")]
use sqlx as _;
#[cfg(feature = "level-10")]
use stm32f4 as _;
#[cfg(feature = "level-03")]
use thiserror as _;
#[cfg(any(
    feature = "level-04",
    feature = "level-05",
    feature = "level-06",
    feature = "level-10",
    feature = "level-11",
    feature = "level-12",
    feature = "level-20"
))]
use tokio as _;
#[cfg(all(target_os = "linux", feature = "level-11"))]
use tokio_uring as _;
#[cfg(feature = "level-05")]
use tonic as _;
#[cfg(feature = "level-05")]
use tonic_build as _;
#[cfg(any(feature = "level-05", feature = "level-06"))]
use tower as _;
#[cfg(any(feature = "level-05", feature = "level-06"))]
use tower_http as _;
#[cfg(feature = "level-11")]
use tracing as _;
#[cfg(feature = "level-11")]
use tracing_opentelemetry as _;
#[cfg(feature = "level-11")]
use tracing_subscriber as _;
#[cfg(feature = "level-04")]
use turmoil as _;
#[cfg(feature = "level-06")]
use url as _;
#[cfg(feature = "level-12")]
use zeroize as _;

/// Marker function confirming the harness crate compiles cleanly.
pub const fn harness_ready() -> bool {
    true
}
