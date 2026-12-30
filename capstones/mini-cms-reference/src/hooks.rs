//! Native Rust trait extension boundary (`ContentHook`).
//!
//! Shared extension trait and lifecycle context types are re-exported from
//! [`mini_cms_core::hooks`].

use std::sync::Arc;

pub use mini_cms_core::hooks::{ContentHook, HookError, PublishHookContext};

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
