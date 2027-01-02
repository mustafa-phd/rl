#![forbid(unsafe_code)]

//! Shared non-stage infrastructure for the **Mini-CMS** capstone workspace (`mini-cms` starter
//! and `mini-cms-reference`).
//!
//! This crate owns stable domain types, typed HTTP error mapping, extension hook contracts,
//! shared constants, router assembly helpers, generic single-`Arc` application state, and
//! server bootstrap utilities so starter and reference crates never duplicate plumbing while
//! keeping all 5 learner stage implementations strictly isolated.

pub mod blocking;
pub mod csp;
pub mod dto;
pub mod error;
pub mod extractors;
pub mod hooks;
pub mod models;
pub mod query_limit;
pub mod routes;
pub mod server;
pub mod state;

/// Maximum concurrent Argon2id password verifications permitted on the blocking pool.
pub const MAX_CONCURRENT_PASSWORD_VERIFICATIONS: usize = 4;

/// Maximum concurrent CPU/blocking media validation & metadata-stripping tasks on the blocking pool.
pub const MAX_CONCURRENT_MEDIA_PREPARATIONS: usize = 4;
