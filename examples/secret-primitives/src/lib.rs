#![forbid(unsafe_code)]

//! بدائيات نظافة الأسرار المشتركة عبر حزم الأمان في مساحة العمل (المستويات 5 و 6 و 9 و 11).
//!
//! توفّر هذه الحزمة الخفيفة أغلفة قياسية تحت `#![forbid(unsafe_code)]` بالاعتماد على `zeroize`
//! و `subtle` و `getrandom` (مع `hmac` و `sha2` اختياريًا تحت ميزة `hmac-framing`، دون أي
//! تبعيات شبكة أو تسلسل أو تشفير ما بعد كمّي)، بحيث تُفرض ثلاث ضمانات
//! على مستوى نظام الأنواع:
//! - التصفير التلقائي عند التحرير (`Zeroize` و `ZeroizeOnDrop`).
//! - حجب القيم الخام في `fmt::Debug` (`[REDACTED]`) لمنع التسريب في السجلات.
//! - المقارنة ثابتة الزمن عبر `subtle::ConstantTimeEq` مع حجب `PartialEq` القصير-الدائرة على أغلفة
//!   الأسرار الخام، وتنفيذ `PartialEq` على [`CtDigest32`] حصريًا عبر `subtle::ConstantTimeEq`.
//!
//! # منع المقارنة قصيرة الدائرة (`==`) وقت الترجمة على الأغلفة الخام
//!
//! ```compile_fail,E0369
//! use secret_primitives::SecretKeyBytes;
//!
//! let a = SecretKeyBytes::new([0x11u8; 32]);
//! let b = SecretKeyBytes::new([0x11u8; 32]);
//! // ❌ لا يُترجم: SecretKeyBytes لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
//! let _ = a == b;
//! ```
//!
//! ```compile_fail,E0369
//! use secret_primitives::SecretBuffer;
//!
//! let a = SecretBuffer::new(b"secret".to_vec());
//! let b = SecretBuffer::new(b"secret".to_vec());
//! // ❌ لا يُترجم: SecretBuffer لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
//! let _ = a == b;
//! ```
//!
//! ```compile_fail,E0369
//! use secret_primitives::SecretString;
//!
//! let a = SecretString::new("token-1");
//! let b = SecretString::new("token-1");
//! // ❌ لا يُترجم: SecretString لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
//! let _ = a == b;
//! ```
//!
//! ```compile_fail,E0369
//! use secret_primitives::SecretStr;
//!
//! let a = SecretStr::new("token-1");
//! let b = SecretStr::new("token-1");
//! // ❌ لا يُترجم: SecretStr لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
//! let _ = a == b;
//! ```
//!
//! ```compile_fail,E0369
//! use secret_primitives::Secret;
//!
//! let a = Secret::new("token-1".to_string());
//! let b = Secret::new("token-1".to_string());
//! // ❌ لا يُترجم: Secret لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
//! let _ = a == b;
//! ```
//!
//! ```compile_fail,E0369
//! use secret_primitives::MinLenSecret;
//!
//! let a = MinLenSecret::<32>::try_new([0x11u8; 32].as_slice()).unwrap();
//! let b = MinLenSecret::<32>::try_new([0x11u8; 32].as_slice()).unwrap();
//! // ❌ لا يُترجم: MinLenSecret لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
//! let _ = a == b;
//! ```

mod ct;
mod digest;
#[cfg(feature = "hmac-framing")]
pub mod hmac_framing;
mod nonce;
#[cfg(test)]
mod nonce_tests;
mod wrappers;

pub use ct::{constant_time_eq, constant_time_eq_choice};
pub use digest::CtDigest32;
pub use nonce::{
    AesGcmInboundNonce, AesGcmNonceCounter, AesGcmNonceDomain, AesGcmOutboundNonce,
    CsrfInboundNonce, CsrfNonceDomain, CsrfOutboundNonce, InboundNonce, NonceDomain, OutboundNonce,
    PasetoLocalInboundNonce, PasetoLocalNonceDomain, PasetoLocalOutboundNonce,
};
#[allow(deprecated)]
pub use nonce::{CsrfNonce, OneTimeNonce};
pub use subtle::Choice;
pub use wrappers::{
    DomainSecretKey, MinLenSecret, MinLenSecretError, NonEmptySecretDomain, NonEmptySecretString,
    Secret, SecretBuffer, SecretKeyBytes, SecretKeyDomain, SecretStr, SecretString,
};
pub use zeroize::ZeroizeOnDrop;
