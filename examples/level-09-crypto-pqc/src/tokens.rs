//! مختبر أمن الرموز للمستوى 9: `JWS HS256` و`EdDSA` (`Ed25519` عبر `verify_strict`) الصارمين،
//! وترميز `PAE` مع `PASETO v4.local` و`PASETO v4.public`، وتحدي `PKCE S256` (RFC 7636)
//! باستخدام الحزم المثبّتة مسبقًا في مساحة العمل فقط.
//!
//! > **تنبيه أمني (للتعلّم فقط — ليس بديلًا عن مكتبات الإنتاج المدقَّقة):**
//! > هذا المختبر يعرض البدائيات الأمنية الأساسية لفهم آليات التحقق الصارم من `JWS HS256` و`EdDSA`
//! > (بما في ذلك مسار التحقق ثنائي الخطوات عبر [`ValidatedJwtHeader`] و[`verify_eddsa_signature_and_claims`])
//! > وترميز `PAE` وبنية `PASETO v4.local` (باستخدام اشتقاق `BLAKE2b` المفتاحي و`XChaCha20` ووسم `BLAKE2b-256`)
//! > وبنية `PASETO v4.public` (`Ed25519` فوق `PAE([h, m, f, i])`) وتحدي `PKCE S256`.
//! > في الأنظمة الإنتاجية استخدم دائمًا مكتبات معيارية مدقَّقة ومواكبة للمواصفات الكاملة
//! > (مثل `jsonwebtoken` أو `pasetors` أو `oauth2`) مع توليد قيم `nonce` عشوائية تشفيريًا لكل رمز.
//!
//! **تحذيرات أمنية مهمة للإنتاج:**
//! - **مفاتيح JSON المكررة (`Duplicate Keys`):** هياكل `#[derive(Deserialize)]` ذات الحقول الصريحة
//!   (مثل [`JwtHeader`] و[`JwtClaims`]) ترفض مفاتيح JSON المكررة افتراضيًا عبر
//!   `serde::de::Error::duplicate_field`؛ أما `serde_json::Value` والخرائط (`HashMap`/`BTreeMap`)
//!   وحقول `#[serde(flatten)]` فتستبدل المفتاح المكرر بصمت وفق قاعدة «آخر مفتاح يفوز» (مثل
//!   `{"alg":"HS256","alg":"none"}`)، مما قد يُحدث تباينًا خطيرًا بين بوابة API والمخدّم الخلفي.
//!   لذلك تجنّب `Value`/الخرائط/`#[serde(flatten)]` عند فك الترويسات والمطالبات، ولا تلجأ إلى
//!   `serde_with::rust::maps_duplicate_key_is_error` أو `Visitor` مخصّص إلا عند الاضطرار لخرائط ديناميكية.
//! - **توقيعات `Ed25519` (`EdDSA` و`PASETO v4.public`):** عند التحقق من رموز `JWT` أو `PASETO` الموقّعة بـ `Ed25519`
//!   (مثل `ed25519-dalek`) استخدم دائمًا `VerifyingKey::verify_strict` بدل `verify` مع مفاتيح قياسية
//!   عبر [`CanonicalEd25519Key`] لمنع قابلية تطويع التوقيع (malleability) وغموض الزمر الجزئية الصغيرة
//!   (small-subgroup / cofactor ambiguity).

/// إعادة تصدير كامل الواجهة الجذرية للبدائيات السلكية المشتركة من `token-primitives`
/// بوصف المستوى 9 المرجع القياسي دون أي انحراف يدوي في قائمة التصدير.
pub use token_primitives::*;
pub use token_primitives::{
    HttpsUrl, JwtAudienceRef, JwtClaimsRef, JwtHeaderRef, ValidatedAuthority, ValidatedJwtHeader,
    sign_jwt_eddsa, sign_jwt_eddsa_with_header, sign_jwt_eddsa_with_kid, sign_paseto_v4_public,
    sign_paseto_v4_public_into, verify_eddsa_signature_and_claims,
    verify_eddsa_signature_and_claims_with_hook, verify_jwt_eddsa,
    verify_jwt_hs256_with_claims_hook, verify_paseto_v4_public, verify_paseto_v4_public_into,
};
