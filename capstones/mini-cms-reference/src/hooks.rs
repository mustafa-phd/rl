//! Native Rust trait extension boundary (`ContentHook`).
//!
//! Shared extension trait, lifecycle context types, and reference hook implementations are
//! re-exported from [`mini_cms_core::hooks`].

pub use mini_cms_core::hooks::{
    ContentHook, ForbiddenTermHook, HookError, HookRegistry, PublishHookContext,
};
