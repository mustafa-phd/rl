#![forbid(unsafe_code)]

//! بدائيات سجل الجلسات المُعمّى والمُصدِر المختوم (`session-primitives`) تحت `#![forbid(unsafe_code)]`:
//!
//! - [`BlindedSessionRegistry`]: سجل جلسات محدود السعة بمفاتيح مُعمّاة (`HMAC-SHA256`) فوق
//!   [`ttl_store::keyed::MonotonicKeyedTtlStore`]، مع تحقق `O(1)` بصفر تخصيصات كومة، ودعم التدوير
//!   الذرّي (`1:1`) والإلغاء والتقليم وحجب `Debug` وتصفير الذاكرة عند الإسقاط (`ZeroizeOnDrop`).
//! - [`AuthIssuer`] و[`SessionVerifier`]: مُصدِر ومدقّق جلسات مختوم عام عبر سمة مختومة.
//! - [`SessionAdapter`] و[`SessionAuthIssuer`] و[`SessionIssuerRef`] و[`CapabilityVerifier`]:
//!   تجريد محوّل جلسات مختوم وموحّد لسكّ رموز القدرة النطاقية دون تكرار `mod sealed` أو ماكروهات التغليف.

mod adapter;
pub mod cookie;
mod registry;

pub use self::adapter::{
    AuthIssuer, CapabilityVerifier, SessionAdapter, SessionAuthIssuer, SessionIssuerRef,
    SessionVerifier,
};
pub use self::cookie::{
    CookieFormatError, CookieSameSite, CookieValue, format_clear_cookie_header,
    format_set_cookie_header, is_rfc6265_cookie_octet, validate_cookie_name_and_prefix,
};
pub use self::registry::{
    BlindedSessionRegistry, DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL_SECS, SessionRegistryError,
    SessionStatus, current_unix_timestamp,
};
pub use ttl_store::keyed::{BlindedKey, KeyBlinder};
