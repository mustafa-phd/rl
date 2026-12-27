//! Native Rust trait extension boundary (`ContentHook`).
//!
//! Uses statically-typed Rust traits (`Send + Sync`) for publish lifecycle hooks
//! rather than untrusted dynamic code loading.

use std::sync::Arc;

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

/// Error returned when a hook blocks a publish transition.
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

/// Thread-safe registry of native [`ContentHook`] implementations.
#[derive(Default, Clone)]
pub struct HookRegistry {
    hooks: Vec<Arc<dyn ContentHook>>,
}

impl HookRegistry {
    /// Creates an empty hook registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a native Rust hook.
    pub fn register(&mut self, hook: Arc<dyn ContentHook>) {
        self.hooks.push(hook);
    }

    /// Runs all registered `on_before_publish` hooks in registration order,
    /// short-circuiting on the first rejection.
    pub fn run_before_publish(&self, ctx: &PublishHookContext) -> Result<(), HookError> {
        for hook in &self.hooks {
            hook.on_before_publish(ctx)?;
        }
        Ok(())
    }

    /// Runs all registered `on_after_publish` hooks in registration order.
    pub fn run_after_publish(&self, ctx: &PublishHookContext) {
        for hook in &self.hooks {
            hook.on_after_publish(ctx);
        }
    }

    /// Returns the number of registered hooks.
    pub fn len(&self) -> usize {
        self.hooks.len()
    }

    /// Returns `true` if no hooks are registered.
    pub fn is_empty(&self) -> bool {
        self.hooks.is_empty()
    }
}

/// Built-in example hook that blocks publishing content containing forbidden terms.
pub struct ForbiddenTermHook {
    forbidden_terms: Vec<String>,
}

impl ForbiddenTermHook {
    /// Creates a hook blocking any title or Markdown body matching the given terms (case-insensitive).
    pub fn new(terms: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            forbidden_terms: terms
                .into_iter()
                .map(|t| t.into().to_ascii_lowercase())
                .collect(),
        }
    }
}

impl ContentHook for ForbiddenTermHook {
    fn name(&self) -> &'static str {
        "forbidden-term-guard"
    }

    fn on_before_publish(&self, ctx: &PublishHookContext) -> Result<(), HookError> {
        let title_lc = ctx.title.to_ascii_lowercase();
        let body_lc = ctx.body_md.to_ascii_lowercase();
        for term in &self.forbidden_terms {
            if !term.is_empty() && (title_lc.contains(term) || body_lc.contains(term)) {
                return Err(HookError {
                    hook_name: self.name(),
                    reason: format!("content contains forbidden term '{term}'"),
                });
            }
        }
        Ok(())
    }
}
