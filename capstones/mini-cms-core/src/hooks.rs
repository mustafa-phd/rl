//! Native Rust trait extension boundary (`ContentHook`) and lifecycle context types.
//!
//! Uses statically-typed Rust traits (`Send + Sync`) for publish lifecycle interceptors
//! rather than untrusted dynamic code loading.

use thiserror::Error;

/// Immutable context passed to native content lifecycle hooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishHookContext {
    pub content_id: String,
    pub slug: String,
    pub title: String,
    pub body_md: String,
    pub actor_id: String,
}

/// Error returned when a lifecycle interceptor blocks a publish transition.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("hook '{hook_name}' rejected publish: {reason}")]
pub struct HookError {
    pub hook_name: &'static str,
    pub reason: String,
}

/// Native Rust extension boundary for CMS publish lifecycle events.
pub trait ContentHook: Send + Sync {
    /// Stable identifier for logging and diagnostics.
    fn name(&self) -> &'static str;

    /// Runs before a revision is marked published. Returning `Err` aborts publication.
    fn on_before_publish(&self, _ctx: &PublishHookContext) -> Result<(), HookError> {
        Ok(())
    }

    /// Runs after a revision is committed as published (e.g., cache invalidation or metrics).
    fn on_after_publish(&self, _ctx: &PublishHookContext) {}
}
