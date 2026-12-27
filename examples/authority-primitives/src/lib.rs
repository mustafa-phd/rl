#![forbid(unsafe_code)]

//! بدائيات التحقق الصفري النسخ من المضيفين والسلطات (`Authority`) عبر سياسات مختومة (`Sealed Policies`).
//!
//! تجمع هذه الحزمة الخالية من التبعيات الخارجية (`#![forbid(unsafe_code)]`، Rust 2024)
//! المحلّل القياسي الوحيد لعناوين المضيفين والمنافذ ومخططات HTTP/HTTPS عبر حدود الأمان:
//! - [`AuthorityHost`]: تمثيل صفري النسخ لاسم نطاق RFC 1035 (`DnsName`) أو عنوان `IPv6` قياسي (`Ipv6`)
//!   مع مساواة قياسية (`PartialEq`: غير حساسة لحالة أحرف ASCII لأسماء النطاقات، ومساواة `Ipv6Addr` القياسية لـ IPv6).
//! - [`AuthorityPolicy`]: سمة سياسة مختومة (`Sealed Trait`) للسياسات الثلاث:
//!   [`HostHeader`] (ترويسة `Host` في HTTP/1.1 و HTTP/2)، [`HttpsUrl`] (روابط `https://` لـ JWT `jku`/`x5u`
//!   وإعادة التوجيه الآمنة)، و [`HttpOrigin`] (ترويسات `Origin` و `Referer` و `CORS`).
//! - [`ValidatedAuthority`]: سلطة محقَّقة ومقيَّدة بالسياسة مع فحص صارم للمنافذ (`1..=65535`)
//!   ومنافذ افتراضية فعلية (`443` لـ `https` و `80` لـ `http`) دون أي تخصيص على الكومة.
//! - [`OwnedAuthority`]: النسخة المملوكة المختومة من [`ValidatedAuthority`] للتخزين الآمن طويل الأمد داخل
//!   مدقّقات مثل `WebAuthnVerifier` وسياسات `CORS`.
//! - [`CorsAllowOrigin`]: تمثيل محقَّق لقيمة `Access-Control-Allow-Origin` (`Wildcard` أو `Exact(OwnedAuthority<HttpOrigin>)`)
//!   مع منع البدل `*` عند تفعيل بيانات الاعتماد ورفض `"null"` و`javascript:` وحقن CRLF والقوائم متعددة الأصول.
//! - [`HttpsIssuer`]: معرّف مُصدِر `OAuth 2.0`/`OIDC` مختوم ومحقَّق وفق `RFC 8414` و`RFC 9207`
//!   (`https://` مع مضيف RFC 1035 أو IPv6 ومنفذ صارم اختياري ومسار اختياري دون `userinfo` أو استعلام أو جزء).

mod authority;
mod cors;
mod host;
mod issuer;
mod owned;
mod policy;
mod ssrf;

pub use crate::authority::ValidatedAuthority;
pub use crate::cors::{CorsAllowOrigin, CorsCredentialsMode};
pub use crate::host::{
    AuthorityError, AuthorityHost, AuthorityScheme, ValidatedDnsName, is_valid_dns_name,
    parse_strict_port,
};
pub use crate::issuer::HttpsIssuer;
pub use crate::owned::OwnedAuthority;
pub use crate::policy::{AuthorityPolicy, HostHeader, HttpOrigin, HttpsUrl};
pub use crate::ssrf::is_safe_ssrf_ip;
