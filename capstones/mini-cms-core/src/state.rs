//! Generic single-`Arc` application state container for zero-allocation per-request clones.

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::FromRef;
use media_primitives::MediaPolicy;

use crate::error::CmsError;

/// Type bundle describing the stage-specific components held inside [`SharedAppState`].
pub trait CmsRuntimeComponents: Sized {
    type Store;
    type Sessions;
    type Csrf;
    type Limiter;
    type Idempotency;
    type Storage: Clone;
    type Hooks: Clone;
    type Executor: Clone;
    type HtmlCache;

    /// Builds the default production [`AppStateParts`] for this component bundle.
    fn try_build_parts(
        store: Arc<Self::Store>,
        media_root: PathBuf,
        hooks: Self::Hooks,
    ) -> Result<AppStateParts<Self>, CmsError>;
}

/// Components packed inside the single-`Arc` [`SharedAppState`] container.
pub struct AppStateParts<C: CmsRuntimeComponents> {
    pub store: Arc<C::Store>,
    pub sessions: Arc<C::Sessions>,
    pub csrf: Arc<C::Csrf>,
    pub rate_limiter: Arc<C::Limiter>,
    pub login_rate_limiter: Arc<C::Limiter>,
    pub idempotency: Arc<C::Idempotency>,
    pub media_policy: MediaPolicy,
    pub media_storage: C::Storage,
    pub hooks: C::Hooks,
    pub password_verify_executor: C::Executor,
    pub media_prepare_executor: C::Executor,
    pub html_cache: Arc<C::HtmlCache>,
}

struct SharedAppStateInner<C: CmsRuntimeComponents> {
    store: Arc<C::Store>,
    sessions: Arc<C::Sessions>,
    csrf: Arc<C::Csrf>,
    rate_limiter: Arc<C::Limiter>,
    login_rate_limiter: Arc<C::Limiter>,
    idempotency: Arc<C::Idempotency>,
    media_policy: MediaPolicy,
    media_storage: C::Storage,
    hooks: C::Hooks,
    password_verify_executor: C::Executor,
    media_prepare_executor: C::Executor,
    html_cache: Arc<C::HtmlCache>,
}

impl<C: CmsRuntimeComponents> Clone for SharedAppStateInner<C> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            sessions: Arc::clone(&self.sessions),
            csrf: Arc::clone(&self.csrf),
            rate_limiter: Arc::clone(&self.rate_limiter),
            login_rate_limiter: Arc::clone(&self.login_rate_limiter),
            idempotency: Arc::clone(&self.idempotency),
            media_policy: self.media_policy,
            media_storage: self.media_storage.clone(),
            hooks: self.hooks.clone(),
            password_verify_executor: self.password_verify_executor.clone(),
            media_prepare_executor: self.media_prepare_executor.clone(),
            html_cache: Arc::clone(&self.html_cache),
        }
    }
}

/// Shared application state wired behind a single [`Arc`].
///
/// Cloning performs one atomic reference-count increment and zero heap allocations.
pub struct SharedAppState<C: CmsRuntimeComponents> {
    inner: Arc<SharedAppStateInner<C>>,
}

impl<C: CmsRuntimeComponents> Clone for SharedAppState<C> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<C: CmsRuntimeComponents> SharedAppState<C> {
    /// Constructs a production-ready [`SharedAppState`] using [`CmsRuntimeComponents::try_build_parts`].
    pub fn try_new(
        store: Arc<C::Store>,
        media_root: impl Into<PathBuf>,
        hooks: C::Hooks,
    ) -> Result<Self, CmsError> {
        Ok(Self::from_parts(C::try_build_parts(
            store,
            media_root.into(),
            hooks,
        )?))
    }

    /// Packs the initialized stage components behind a single [`Arc`].
    pub fn from_parts(parts: AppStateParts<C>) -> Self {
        Self {
            inner: Arc::new(SharedAppStateInner {
                store: parts.store,
                sessions: parts.sessions,
                csrf: parts.csrf,
                rate_limiter: parts.rate_limiter,
                login_rate_limiter: parts.login_rate_limiter,
                idempotency: parts.idempotency,
                media_policy: parts.media_policy,
                media_storage: parts.media_storage,
                hooks: parts.hooks,
                password_verify_executor: parts.password_verify_executor,
                media_prepare_executor: parts.media_prepare_executor,
                html_cache: parts.html_cache,
            }),
        }
    }

    /// Replaces the rate limiter (useful for tests or custom quota profiles).
    pub fn with_rate_limiter(mut self, rate_limiter: Arc<C::Limiter>) -> Self {
        Arc::make_mut(&mut self.inner).rate_limiter = rate_limiter;
        self
    }

    /// Replaces the dedicated unauthenticated login rate limiter.
    pub fn with_login_rate_limiter(mut self, login_rate_limiter: Arc<C::Limiter>) -> Self {
        Arc::make_mut(&mut self.inner).login_rate_limiter = login_rate_limiter;
        self
    }

    /// Replaces the media upload/serving policy (useful for tests or custom size caps).
    pub fn with_media_policy(mut self, media_policy: MediaPolicy) -> Self {
        Arc::make_mut(&mut self.inner).media_policy = media_policy;
        self
    }

    pub fn store(&self) -> &Arc<C::Store> {
        &self.inner.store
    }

    pub fn sessions(&self) -> &Arc<C::Sessions> {
        &self.inner.sessions
    }

    pub fn csrf(&self) -> &Arc<C::Csrf> {
        &self.inner.csrf
    }

    pub fn rate_limiter(&self) -> &Arc<C::Limiter> {
        &self.inner.rate_limiter
    }

    pub fn login_rate_limiter(&self) -> &Arc<C::Limiter> {
        &self.inner.login_rate_limiter
    }

    pub fn idempotency(&self) -> &Arc<C::Idempotency> {
        &self.inner.idempotency
    }

    pub fn media_policy(&self) -> &MediaPolicy {
        &self.inner.media_policy
    }

    pub fn media_storage(&self) -> &C::Storage {
        &self.inner.media_storage
    }

    pub fn hooks(&self) -> &C::Hooks {
        &self.inner.hooks
    }

    pub fn password_verify_executor(&self) -> &C::Executor {
        &self.inner.password_verify_executor
    }

    pub fn media_prepare_executor(&self) -> &C::Executor {
        &self.inner.media_prepare_executor
    }

    pub fn html_cache(&self) -> &Arc<C::HtmlCache> {
        &self.inner.html_cache
    }
}

impl<C: CmsRuntimeComponents> FromRef<SharedAppState<C>> for Arc<C::Csrf> {
    fn from_ref(state: &SharedAppState<C>) -> Self {
        Arc::clone(state.csrf())
    }
}
