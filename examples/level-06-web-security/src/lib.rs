#![forbid(unsafe_code)]

//! التطبيق العملي المرجعي للمستوى 6: أمن الويب وتطبيقات OWASP بلغة Rust (الدروس 6.1–6.7).
//!
//! حزمة محصَّنة بـ `#![forbid(unsafe_code)]` ومصمَّمة بلا أي `panic!` على المدخلات غير الموثوقة،
//! وتغطي سبعة محاور دفاعية متكاملة:
//!
//! - [`auth`] (الدرس 6.1): تطبيع البريد `CanonicalEmail`، مدقّق ترويسة JWT الصارم ضد `alg: none`
//!   و `kid` traversal و `jku`/`x5u` غير الموثوق، آلة حالة `Typestate` لـ `MFA` (`Unauthenticated` ->
//!   `PasswordVerified` -> `MfaVerified`)، مقارنة ثابتة الزمن، ومحدِّد محاولات مع قفل زمني؛
//!   مع تفويض بدائيات `HMAC-SHA256` و `Base64url` إلى الحزمة المشتركة `token-primitives`
//!   (التي يُعاد تصديرها قياسيًا عبر `level-09-crypto-pqc::tokens`).
//! - [`modern_auth`] (الدرسان 6.1ب و 6.1ج): رموز الاسترداد المفصولة بالنطاق `ScopedToken<S>` مع سمة مغلقة
//!   (`Sealed`) و `RecoveryService` (استهلاك أحادي ورفع `session_version`)، مدقّق `WebAuthnVerifier`
//!   (أصل حرفي، `rpIdHash` بزمن ثابت، تحدّي لمرة واحدة، أعلام `UP`/`UV`، ربط المالك، وكشف استنساخ
//!   `signCount` مع قبول `0 -> 0` للمصادِقات بلا عدّاد وفق مواصفة W3C WebAuthn)، حارس `TotpReplayGuard`، مخزن `RememberMeStore`
//!   بنمط `selector + hashed validator` وتدوير فوري وكشف سرقة، وحارس `OAuthMixUpGuard` (`RFC 9207`).
//! - [`access`] (الدرس 6.2): عزل المستأجرين `TenantScoped<T>` ضد BOLA/IDOR، غلاف `Secret<T>`
//!   يحجب الأسرار في `Debug`/`Display` ويصفّرها عند الإسقاط، تعقيم حقن صيغ CSV، وسقف ترقيم الصفحات.
//! - [`policy`] (الدرس 6.2ب): محرّك سياسات التفويض بالرفض الافتراضي (`RbacPolicy`، `evaluate_abac` مع
//!   `SubjectAttributes` المغلّف، و`RebacGraph` ثنائي الطور ومقاوم للدورات بحدّ عمق صارم وشاهد `PolicyDecision`).
//! - [`csrf`] (الدرس 6.3): رموز Double-Submit Cookie موقّعة بـ HMAC-SHA256 ومربوطة بالجلسة،
//!   التحقق من `Fetch Metadata`، قائمة سماح صارمة لـ `Origin`/`Referer` و `CORS`، فرض
//!   `Content-Type: application/json`، وترويسات الحماية ضد Clickjacking.
//! - [`injection`] (الدرس 6.4): قوائم سماح `enum` لـ SQL `ORDER BY`، حلّ مسارات آمن ضد
//!   Path Traversal و Zip Slip، ترميز HTML، التحقق من Magic Bytes للصور، وتجريد بيانات EXIF.
//! - [`protocol`] (الدروس 6.5 و 6.5ب و 6.5ج و 6.6): حارس SSRF (بما يشمل `169.254.169.254` و IPv4-mapped IPv6)،
//!   مُدقّق تهريب HTTP (`CL.TE`/`TE.CL`/`TE.TE`/`H2.CL`)، مطبّع مفتاح التخزين المؤقت وسياسة `Cache-Control`/`Vary`،
//!   حارس Open Redirect (بما فيه صدّ `/%5cevil.com` والترميز المزدوج)، مدقّق [`protocol::WebhookVerifier`]
//!   بـ `HMAC-SHA256` المسبوق بالطول ومنع إعادة التشغيل، ميزانية ومحلّل مقاطع وتفويض حقول GraphQL،
//!   وحارس حجز ذرّي متكافئ + `AtomicQuotaGuard` ضد تجاوز الحدود وسباقات التزامن.
//!
//! # مثال سريع
//!
//! ```
//! use level_06_web_security::auth::{
//!     AuthSession, CanonicalEmail, ConstantTimeOtpVerifier, ConstantTimePasswordVerifier,
//! };
//!
//! let email = CanonicalEmail::parse("  Alice@Company.COM ").unwrap();
//! assert_eq!(email.as_str(), "alice@company.com");
//!
//! let pwd_verifier = ConstantTimePasswordVerifier::new("s3cr3t-pass").unwrap();
//! let mfa_verifier = ConstantTimeOtpVerifier::new("482910").unwrap();
//! let pwd_session = AuthSession::new("sess-101")
//!     .unwrap()
//!     .verify_password("s3cr3t-pass", &pwd_verifier)
//!     .unwrap();
//! let pwd_id = pwd_session.session_id().to_string();
//! assert_ne!(pwd_id, "sess-101");
//! assert_eq!(pwd_id.len(), 64);
//! let session = pwd_session.verify_mfa("482910", &mfa_verifier).unwrap();
//! assert_ne!(session.session_id(), "sess-101");
//! assert_ne!(session.session_id(), pwd_id);
//! assert_eq!(session.session_id().len(), 64);
//! let receipt = session.perform_privileged_action("rotate_keys");
//! assert_eq!(receipt, "[REDACTED]:rotate_keys");
//! assert!(!receipt.contains(session.session_id()));
//! ```
//!
//! التحقق وقت الترجمة من استحالة استدعاء عملية حساسة قبل إتمام `MFA`:
//!
//! ```compile_fail,E0599
//! use level_06_web_security::auth::{AuthSession, ConstantTimePasswordVerifier};
//!
//! let pwd_verifier = ConstantTimePasswordVerifier::new("s3cr3t-pass").unwrap();
//! let password_only = AuthSession::new("sess-102")
//!     .unwrap()
//!     .verify_password("s3cr3t-pass", &pwd_verifier)
//!     .unwrap();
//! // ❌ لا يُترجم: الدالة perform_privileged_action متاحة فقط لـ AuthSession<MfaVerified>
//! let _ = password_only.perform_privileged_action("delete_tenant");
//! ```

pub mod access;
pub mod auth;
pub mod csrf;
pub mod injection;
pub(crate) mod key_domains;
pub mod modern_auth;
pub mod policy;
pub mod protocol;

pub use secret_primitives::{CtDigest32, SecretString};
