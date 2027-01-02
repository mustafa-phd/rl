//! طبقة وسيط `tower::Layer` لإضافة بادئة مسار مُتحقَّق منها عند الإقلاع (`PrefixLayer`).

use std::convert::Infallible;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::{
    body::Body,
    http::{Request, StatusCode, Uri, uri::PathAndQuery},
    response::Response,
};
use thiserror::Error;
use tower::{Layer, Service, util::Either, util::future::EitherResponseFuture};

/// خطأ تهيئة بادئة المسار في [`PrefixLayer::try_new`] عند الإقلاع.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PrefixError {
    /// تحتوي البادئة على بايت غير مسموح به في مسار URI (مثل المسافات أو `?` أو `#` أو بايتات التحكم).
    #[error("prefix contains an invalid URI path byte")]
    InvalidByte,
    /// تحتوي البادئة على مقطع اجتياز مسار (`..`).
    #[error("prefix must not contain '..' path segments")]
    ParentDirSegment,
}

fn is_valid_prefix_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'/' | b'-'
                | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'%'
        )
}

/// طبقة وسيط `tower::Layer` حقيقية تضيف بادئة مسار مُتحقَّق منها عند الإقلاع (مثل `"/api/v1"`)
/// إلى URI كل طلب وارد مع الحفاظ على سلسلة الاستعلام (`?query`)، وتفشل بشكل مغلق (`400 Bad Request`)
/// عند تعذّر تركيب URI صالح دون استدعاء الخدمة الداخلية.
#[derive(Debug, Clone)]
pub struct PrefixLayer {
    prefix: Arc<str>,
}

impl PrefixLayer {
    /// يتحقّق من بادئة المسار عند الإقلاع ويطبّعها في تخصيص `Arc<str>` واحد.
    ///
    /// يرفض المسافات و `?` و `#` وبايتات التحكم ASCII وأي بايت غير صالح في مسار URI،
    /// كما يرفض مقاطع `..` لمنع اجتياز المسار (`Path Traversal`).
    pub fn try_new(prefix: impl AsRef<str>) -> Result<Self, PrefixError> {
        let raw = prefix.as_ref();
        if raw
            .bytes()
            .any(|byte| byte.is_ascii_control() || !is_valid_prefix_byte(byte))
        {
            return Err(PrefixError::InvalidByte);
        }
        if raw.split('/').any(|seg| seg == "..") {
            return Err(PrefixError::ParentDirSegment);
        }

        let trimmed = raw.trim_end_matches('/');
        let normalized: Arc<str> = if trimmed.is_empty() {
            Arc::from("")
        } else if trimmed.starts_with('/') {
            Arc::from(trimmed)
        } else if trimmed.len() < 256 {
            let mut stack_buf = [0u8; 256];
            stack_buf[0] = b'/';
            let end = 1 + trimmed.len();
            let dst = stack_buf.get_mut(1..end).ok_or(PrefixError::InvalidByte)?;
            dst.copy_from_slice(trimmed.as_bytes());
            let prefixed = stack_buf
                .get(..end)
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .ok_or(PrefixError::InvalidByte)?;
            Arc::from(prefixed)
        } else {
            let mut owned = String::with_capacity(1 + trimmed.len());
            owned.push('/');
            owned.push_str(trimmed);
            Arc::from(owned)
        };

        Ok(Self { prefix: normalized })
    }

    /// يعيد بادئة المسار المطبَّعة التي تضيفها هذه الطبقة.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }
}

/// مستقبل رفض فوري (`400 Bad Request`) دون تخصيص كومة عند فشل إعادة كتابة URI في [`PrefixService`].
#[derive(Debug)]
pub struct RejectedBadRequestFuture<E = Infallible>(PhantomData<fn() -> E>);

impl<E> Future for RejectedBadRequestFuture<E> {
    type Output = Result<Response, E>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::BAD_REQUEST;
        Poll::Ready(Ok(resp))
    }
}

/// مستقبل ملموس بلا `Box::pin` لخدمة [`PrefixService`]: إمّا رفض مغلق فوري (`400 Bad Request`)
/// أو تفويض مباشر لمستقبل الخدمة الداخلية `F`.
pub type PrefixFuture<F, E = Infallible> = EitherResponseFuture<RejectedBadRequestFuture<E>, F>;

struct BadRequestAdapter<E>(PhantomData<fn() -> E>);

impl<B, E> Service<Request<B>> for BadRequestAdapter<E> {
    type Response = Response;
    type Error = E;
    type Future = RejectedBadRequestFuture<E>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: Request<B>) -> Self::Future {
        RejectedBadRequestFuture(PhantomData)
    }
}

struct InnerPrefixRefSvc<'a, S>(&'a mut S);

impl<S, B> Service<Request<B>> for InnerPrefixRefSvc<'_, S>
where
    S: Service<Request<B>, Response = Response>,
{
    type Response = Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        self.0.call(req)
    }
}

/// السقف الأقصى لطول `PathAndQuery` المعاد كتابته داخل [`PrefixService`] (8 KiB)
/// لمنع تخصيصات الذاكرة غير المحصورة أو فيضان الحساب عند معالجة عناوين URI غير موثوقة.
pub const MAX_REWRITTEN_URI_LEN: usize = 8 * 1024;

pub(super) fn rewrite_uri_with_prefix(uri: &Uri, prefix: &str) -> Result<Uri, ()> {
    // Authority-form URIs (e.g. `CONNECT host:443`) have an authority without a scheme,
    // so attaching a `PathAndQuery` cannot produce a valid `Uri` via `Uri::from_parts`.
    if uri.authority().is_some() && uri.scheme().is_none() {
        return Err(());
    }

    let orig_path = uri.path();
    let orig_query = uri.query();
    let needs_sep = !orig_path.starts_with('/');

    let query_len = match orig_query {
        Some(query) => query.len().checked_add(1).ok_or(())?,
        None => 0,
    };
    let total_len = prefix
        .len()
        .checked_add(usize::from(needs_sep))
        .and_then(|len| len.checked_add(orig_path.len()))
        .and_then(|len| len.checked_add(query_len))
        .ok_or(())?;

    if total_len > MAX_REWRITTEN_URI_LEN {
        return Err(());
    }

    let mut raw = Vec::new();
    raw.try_reserve_exact(total_len).map_err(|_| ())?;
    raw.extend_from_slice(prefix.as_bytes());
    if needs_sep {
        raw.push(b'/');
    }
    raw.extend_from_slice(orig_path.as_bytes());
    if let Some(query) = orig_query {
        raw.push(b'?');
        raw.extend_from_slice(query.as_bytes());
    }

    let parsed_pq =
        PathAndQuery::from_maybe_shared(axum::body::Bytes::from(raw)).map_err(|_| ())?;
    let mut parts = axum::http::uri::Parts::default();
    parts.scheme = uri.scheme().cloned();
    parts.authority = uri.authority().cloned();
    parts.path_and_query = Some(parsed_pq);
    Uri::from_parts(parts).map_err(|_| ())
}

/// خدمة `tower::Service` التي ينتجها [`PrefixLayer`] لإعادة كتابة مسار كل طلب بإضافة البادئة
/// في مخزن واحد وبفشل مغلق (`400 Bad Request`) دون إفساد URI الأصلي.
#[derive(Debug, Clone)]
pub struct PrefixService<S> {
    inner: S,
    prefix: Arc<str>,
}

impl<S> Layer<S> for PrefixLayer {
    type Service = PrefixService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        PrefixService {
            inner,
            prefix: Arc::clone(&self.prefix),
        }
    }
}

impl<S, B> Service<Request<B>> for PrefixService<S>
where
    S: Service<Request<B>, Response = Response>,
{
    type Response = Response;
    type Error = S::Error;
    type Future = PrefixFuture<S::Future, S::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<B>) -> Self::Future {
        if !self.prefix.is_empty() {
            match rewrite_uri_with_prefix(req.uri(), &self.prefix) {
                Ok(new_uri) => *req.uri_mut() = new_uri,
                Err(()) => {
                    return Either::<BadRequestAdapter<S::Error>, InnerPrefixRefSvc<'_, S>>::Left(
                        BadRequestAdapter(PhantomData),
                    )
                    .call(req);
                }
            }
        }
        Either::<BadRequestAdapter<S::Error>, InnerPrefixRefSvc<'_, S>>::Right(InnerPrefixRefSvc(
            &mut self.inner,
        ))
        .call(req)
    }
}
