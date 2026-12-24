#![forbid(unsafe_code)]

//! البدائيات السلكية التشفيرية الموحّدة لرموز المصادقة عبر مستويات الدورة (المستويات 5 و 6 و 9).
//!
//! تُجمّع هذه الحزمة الخفيفة التنفيذ المرجعي الوحيد لبدائيات السلك التشفيرية دون سحب أي
//! اعتماديات ما بعد كمّية (`ml-kem`/`ml-dsa`) أو اعتماديات اختبار عشوائي (`arbitrary`):
//! - ترميز وفك ترميز `Base64url` غير المبطَّن (RFC 4648 §5) عبر `base64ct`.
//! - حساب وسم `HMAC-SHA256` (`compute_hs256_mac`) للتحقق الصارم من `JWS`/`JWT HS256`.
//! - ترميز ما قبل المصادقة القياسي `PAE` (`pae_encode`).
//! - التشفير المصادَق المتوافق سلكيًا مع مواصفة `PASETO v4.local` (`seal_paseto_v4_local` /
//!   `open_paseto_v4_local`) بـ `nonce` طوله 32 بايت مع اشتقاق `BLAKE2b` المفتاحي (`Ek`, `n2`, `Ak`)
//!   وتشفير `XChaCha20` ووسم `BLAKE2b-256` فوق `PAE([h, n, c, f, i])`.
//! - التحقق من `PKCE S256` وفق RFC 7636 (`validate_pkce_verifier`، `derive_pkce_s256_challenge`،
//!   `verify_pkce_s256`) بمقارنة ثابتة الزمن عبر `subtle`.
//! - وحدة [`jwt`]: التحقق الصارم من ترويسات وادعاءات `JWT` (`validate_jwt_header`،
//!   `validate_jwt_temporal_claims`، `JwtAudience`، و `validate_safe_kid`).
//!
//! يُعاد تصدير هذه البدائيات علنًا من `level_09_crypto_pqc::tokens` بوصفه المرجع التعليمي
//! القياسي في المنهج، وتفوّض إليها `level_05_web_db::auth` و `level_06_web_security::auth`.
//!
//! > **تنبيه أمني (للتعلّم فقط — ليس بديلًا عن مكتبات الإنتاج المدقَّقة):**
//! > في الأنظمة الإنتاجية استخدم مكتبات معيارية مدقَّقة ومواكبة للمواصفات الكاملة
//! > (مثل `jsonwebtoken` أو `pasetors` أو `oauth2`) مع توليد قيم `nonce` عشوائية تشفيريًا لكل رمز.

pub mod jwt;
#[cfg(any(test, feature = "test-forged-headers"))]
pub use jwt::sign_jwt_hs256_with_unvalidated_header;
pub use jwt::{
    AlgorithmPolicy, DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES, DEFAULT_MAX_JWT_HS256_SIG_BYTES,
    DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES, DEFAULT_MAX_JWT_HS256_TOKEN_BYTES,
    DEFAULT_MAX_JWT_SIGNATURE_BYTES, DEFAULT_MAX_JWT_TOKEN_BYTES, JwtAudience, JwtClaims, JwtError,
    JwtHeader, JwtHeaderPolicy, JwtHeaderRef, JwtTemporalClaims, JwtTemporalPolicy,
    JwtValidationPolicy, MAX_DECODED_JWT_HEADER_BYTES, MIN_OAUTH_STATE_ENTROPY_BITS, SafeJwtHeader,
    SplitJwtParts, decode_and_validate_jwt_claims, decode_jwt_header, decode_jwt_header_into,
    deserialize_non_null_crit, deserialize_non_null_string, deserialize_non_null_u64,
    is_allowed_https_url, is_allowed_https_url_with_ports, parse_strict_port,
    revocation_retain_until_unix, sign_jws_compact, sign_jwt_hs256, sign_jwt_hs256_with_header,
    split_jwt_parts, validate_jwt_header, validate_jwt_header_ref, validate_jwt_leeway,
    validate_jwt_temporal_claims, validate_safe_kid, verify_jwt_hs256,
};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use blake2::{
    Blake2bMac,
    digest::{
        FixedOutput, KeyInit, Mac,
        consts::{U32, U56},
    },
};
use chacha20::{
    XChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use hmac::Hmac;
pub use secret_primitives::{
    CtDigest32, InboundNonce, MinLenSecret, MinLenSecretError, NonceDomain, OutboundNonce,
    PasetoLocalInboundNonce, PasetoLocalNonceDomain, PasetoLocalOutboundNonce, SecretBuffer,
    SecretKeyBytes, SecretString, constant_time_eq,
};
use sha2::{Digest as Sha2Digest, Sha256};
use std::fmt;
use std::marker::PhantomData;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// نوع `HMAC-SHA256` المشترك عبر حزم مساحة العمل.
pub type HmacSha256 = Hmac<Sha256>;
type Blake2bMac256 = Blake2bMac<U32>;
type Blake2bMac448 = Blake2bMac<U56>;

/// ترويسة الرمز المحلي وفق مواصفة `PASETO v4.local`.
pub const PASETO_V4_LOCAL_HEADER: &str = "v4.local.";

/// طول الـ `nonce` العشوائي في `PASETO v4.local` (32 بايت = 256-bit).
pub const PASETO_V4_LOCAL_NONCE_LEN: usize = 32;

/// السقف الأقصى الافتراضي لطول جسم `PASETO v4.local` المرمَّز بـ `Base64url` قبل فك الترميز (64 KiB).
pub const DEFAULT_MAX_PASETO_BODY_BYTES: usize = 64 * 1024;

/// السقف الأقصى الافتراضي لطول تذييل `PASETO v4.local` المرمَّز بـ `Base64url` قبل فك الترميز (4 KiB).
pub const DEFAULT_MAX_PASETO_FOOTER_BYTES: usize = 4 * 1024;

/// السقف الأقصى الافتراضي لطول رمز `PASETO v4.local` كاملًا قبل التقسيم (`v4.local.<body>` أو `v4.local.<body>.<footer>`).
pub const DEFAULT_MAX_PASETO_TOKEN_BYTES: usize = PASETO_V4_LOCAL_HEADER.len()
    + DEFAULT_MAX_PASETO_BODY_BYTES
    + 1
    + DEFAULT_MAX_PASETO_FOOTER_BYTES;

/// طول وسم المصادقة `BLAKE2b-256` في `PASETO v4.local` (32 بايت = 256-bit).
const PASETO_V4_LOCAL_TAG_LEN: usize = 32;

/// سياق فصل النطاق الرسمي لاشتقاق مفتاح التشفير `Ek` (32 بايت) و `n2` (24 بايت) في `v4.local`.
const PASETO_V4_LOCAL_ENC_DOMAIN: &[u8] = b"paseto-encryption-key";

/// سياق فصل النطاق الرسمي لاشتقاق مفتاح المصادقة `Ak` (32 بايت) في `v4.local`.
const PASETO_V4_LOCAL_AUTH_DOMAIN: &[u8] = b"paseto-auth-key-for-aead";

/// الحد الأدنى لطول `code_verifier` وفق RFC 7636 القسم 4.1.
pub const PKCE_MIN_VERIFIER_LEN: usize = 43;

/// الحد الأقصى لطول `code_verifier` وفق RFC 7636 القسم 4.1.
pub const PKCE_MAX_VERIFIER_LEN: usize = 128;

mod sealed {
    pub trait SealedKeyDomain {}
    pub trait SealedHmacKey {
        fn hmac_key_bytes(&self) -> &[u8];
    }
}

/// وسم نطاق مختوم لمفاتيح 256-bit يمنع خلط مفاتيح بروتوكولات مختلفة وقت الترجمة
/// ويمنع الحزم الخارجية من اختلاق نطاقات غير مصادَق عليها.
///
/// ```compile_fail,E0277
/// use token_primitives::KeyDomain;
///
/// struct ExternalDomain;
/// // ❌ خطأ ترجمة: KeyDomain سمة مختومة لا يمكن تنفيذها خارج token-primitives
/// impl KeyDomain for ExternalDomain {
///     const DEBUG_NAME: &'static str = "ExternalKey";
/// }
/// ```
pub trait KeyDomain: sealed::SealedKeyDomain {
    /// الاسم المعروض في خرج `Debug` المحجوب.
    const DEBUG_NAME: &'static str;
}

/// نطاق مفاتيح توقيع `JWT HS256` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use token_primitives::Hs256Domain;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = Hs256Domain(());
/// ```
pub struct Hs256Domain(());

impl sealed::SealedKeyDomain for Hs256Domain {}

impl KeyDomain for Hs256Domain {
    const DEBUG_NAME: &'static str = "Hs256Key";
}

/// نطاق مفاتيح تشفير `PASETO v4.local` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use token_primitives::PasetoLocalDomain;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = PasetoLocalDomain(());
/// ```
pub struct PasetoLocalDomain(());

impl sealed::SealedKeyDomain for PasetoLocalDomain {}

impl KeyDomain for PasetoLocalDomain {
    const DEBUG_NAME: &'static str = "PasetoLocalKey";
}

/// نطاق مفاتيح فلفل `HMAC-SHA256` لمفاتيح API (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use token_primitives::ApiKeyPepperDomain;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = ApiKeyPepperDomain(());
/// ```
pub struct ApiKeyPepperDomain(());

impl sealed::SealedKeyDomain for ApiKeyPepperDomain {}

impl KeyDomain for ApiKeyPepperDomain {
    const DEBUG_NAME: &'static str = "ApiKeyPepper";
}

/// مفتاح سري بطول 256-bit (32 بايت) مفصول بالنطاق عبر معامل نوع وهمي (`PhantomData<fn() -> Domain>`)
/// يُصفَّر تلقائيًا عند التحرير (`ZeroizeOnDrop`) ويحجب قيمته في `Debug`.
///
/// يمنع خلط مفاتيح النطاقات المختلفة وقت الترجمة:
///
/// ```compile_fail,E0308
/// use token_primitives::{Hs256Key, PasetoLocalKey};
///
/// fn take_paseto(_k: &PasetoLocalKey) {}
/// let hs_key = Hs256Key::new([0x11; 32]);
/// // ❌ خطأ ترجمة E0308: لا يمكن تمرير Hs256Key حيث يُتوقّع PasetoLocalKey
/// take_paseto(&hs_key);
/// ```
///
/// يمنع إنشاء `SecretKey32` بنوع نطاق غير مصادَق عليه:
///
/// ```compile_fail,E0277
/// use token_primitives::SecretKey32;
///
/// struct UnsealedDomain;
/// // ❌ خطأ ترجمة E0277: SecretKey32 يتطلب Domain: KeyDomain
/// let _k: SecretKey32<UnsealedDomain> = SecretKey32::new([0x11; 32]);
/// ```
///
/// كما يمنع المقارنة قصيرة الدائرة (`==`) وقت الترجمة لصالح [`ConstantTimeEq`]:
///
/// ```compile_fail,E0369
/// use token_primitives::PasetoLocalKey;
///
/// let a = PasetoLocalKey::new([0x11; 32]);
/// let b = PasetoLocalKey::new([0x11; 32]);
/// // ❌ خطأ ترجمة E0369: SecretKey32 لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
/// let _ = a == b;
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey32<Domain: KeyDomain> {
    inner: SecretKeyBytes<32>,
    #[zeroize(skip)]
    _domain: PhantomData<fn() -> Domain>,
}

impl<Domain: KeyDomain> SecretKey32<Domain> {
    /// ينشئ مفتاحًا سريًا بطول 32 بايت محميًا بـ `ZeroizeOnDrop`.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self {
            inner: SecretKeyBytes::new(bytes),
            _domain: PhantomData,
        }
    }

    /// يهيّئ `[0u8; 32]` في الموضع ويملؤه دون إنشاء نسخة وسطية غير مصفَّرة على المكدس.
    pub fn from_writer(fill: impl FnOnce(&mut [u8; 32])) -> Self {
        Self {
            inner: SecretKeyBytes::from_writer(fill),
            _domain: PhantomData,
        }
    }

    /// يهيّئ `[0u8; 32]` في الموضع عبر دالة قد تفشل؛ وعند الفشل تُصفَّر البايتات الجزئية تلقائيًا.
    pub fn try_from_writer<E>(
        fill: impl FnOnce(&mut [u8; 32]) -> Result<(), E>,
    ) -> Result<Self, E> {
        Ok(Self {
            inner: SecretKeyBytes::try_from_writer(fill)?,
            _domain: PhantomData,
        })
    }

    /// يعير بايتات المفتاح لبدائيات التوقيع والاشتقاق والتشفير دون نسخ.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.inner.as_bytes()
    }
}

impl<Domain: KeyDomain> ConstantTimeEq for SecretKey32<Domain> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.inner.ct_eq(&other.inner)
    }
}

impl<Domain: KeyDomain> fmt::Debug for SecretKey32<Domain> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}([REDACTED])", Domain::DEBUG_NAME)
    }
}

/// مفتاح توقيع `HMAC-SHA256` بطول 256-bit يُصفَّر تلقائيًا عند التحرير ويحجب قيمته في `Debug`.
pub type Hs256Key = SecretKey32<Hs256Domain>;

/// مفتاح تشفير متماثل بطول 256-bit لرموز `PASETO v4.local` يُصفَّر تلقائيًا عند التحرير ويحجب قيمته في `Debug`.
pub type PasetoLocalKey = SecretKey32<PasetoLocalDomain>;

/// مفتاح فلفل (`Pepper`) خادمي بطول 256-bit لمفاتيح API يُصفَّر تلقائيًا عند التحرير ويحجب قيمته في `Debug`.
pub type ApiKeyPepper = SecretKey32<ApiKeyPepperDomain>;

/// سمة قدرة مختومة (`Sealed Capability Trait`) للمفاتيح المصرَّح لها بحساب `HMAC-SHA256`.
///
/// تُنفَّذ حصريًا لأنواع [`Hs256Key`] و [`ApiKeyPepper`] و [`SecretKeyBytes<32>`] و [`MinLenSecret<32>`]
/// (بحد أدنى مضمون وقت الترجمة لا يقل عن 32 بايت وفق RFC 7518 §3.2)، وتُقصي [`PasetoLocalKey`]
/// و[`SecretBuffer`] والشرائح الخام (`&[u8]`) صراحةً:
///
/// ```compile_fail,E0277
/// use token_primitives::compute_hs256_mac;
///
/// let raw = [0x11u8; 32];
/// // ❌ خطأ ترجمة: لا يمكن تمرير شريحة خام إلى compute_hs256_mac
/// let _ = compute_hs256_mac(&raw, b"header.payload");
/// ```
///
/// ```compile_fail,E0277
/// use token_primitives::{SecretBuffer, compute_hs256_mac};
///
/// let arbitrary = SecretBuffer::from_bytes(b"too-short".to_vec());
/// // ❌ خطأ ترجمة E0277: SecretBuffer لا يطبّق HmacKey لمنع المفاتيح الأقصر من 32 بايت
/// let _ = compute_hs256_mac(&arbitrary, b"header.payload");
/// ```
///
/// ```compile_fail,E0277
/// use token_primitives::{PasetoLocalKey, compute_hs256_mac};
///
/// let paseto_key = PasetoLocalKey::new([0x22u8; 32]);
/// // ❌ خطأ ترجمة: PasetoLocalKey مستثنى صراحةً من HmacKey لمنع خلط مفاتيح النطاقات
/// let _ = compute_hs256_mac(&paseto_key, b"header.payload");
/// ```
///
/// ```compile_fail,E0277
/// use token_primitives::{PasetoLocalKey, compute_hs256_mac_length_prefixed};
///
/// let paseto_key = PasetoLocalKey::new([0x22u8; 32]);
/// // ❌ خطأ ترجمة: PasetoLocalKey مستثنى صراحةً من HmacKey
/// let _ = compute_hs256_mac_length_prefixed(&paseto_key, &[b"a", b"b"]);
/// ```
///
/// ```compile_fail,E0277
/// use token_primitives::{PasetoLocalKey, compute_hs256_mac_pae};
///
/// let paseto_key = PasetoLocalKey::new([0x22u8; 32]);
/// // ❌ خطأ ترجمة: PasetoLocalKey مستثنى صراحةً من HmacKey
/// let _ = compute_hs256_mac_pae(&paseto_key, &[b"a", b"b"]);
/// ```
///
/// ```compile_fail,E0277
/// use token_primitives::{PasetoLocalKey, compute_hs256_mac_framed};
///
/// let paseto_key = PasetoLocalKey::new([0x22u8; 32]);
/// // ❌ خطأ ترجمة: PasetoLocalKey مستثنى صراحةً من HmacKey
/// let _ = compute_hs256_mac_framed(&paseto_key, &0i64.to_be_bytes(), &[b"nonce", b"body"]);
/// ```
pub trait HmacKey: sealed::SealedHmacKey {}

impl sealed::SealedHmacKey for Hs256Key {
    fn hmac_key_bytes(&self) -> &[u8] {
        self.as_bytes()
    }
}
impl HmacKey for Hs256Key {}

impl sealed::SealedHmacKey for ApiKeyPepper {
    fn hmac_key_bytes(&self) -> &[u8] {
        self.as_bytes()
    }
}
impl HmacKey for ApiKeyPepper {}

impl sealed::SealedHmacKey for SecretKeyBytes<32> {
    fn hmac_key_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}
impl HmacKey for SecretKeyBytes<32> {}

impl sealed::SealedHmacKey for MinLenSecret<32> {
    fn hmac_key_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}
impl HmacKey for MinLenSecret<32> {}

/// أخطاء البدائيات السلكية التشفيرية المشتركة (`Base64url`، `PASETO v4.local`، و `PKCE S256`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PrimitiveError {
    #[error("malformed token structure")]
    MalformedToken,
    #[error("encoded token segment length {actual} exceeds maximum allowed {max} bytes")]
    TokenTooLarge { actual: usize, max: usize },
    #[error("invalid unpadded base64url encoding")]
    InvalidBase64Url,
    #[error("decoded base64url length {actual} does not match expected {expected}")]
    InvalidBase64UrlLength { expected: usize, actual: usize },
    #[error("invalid PASETO header (expected 'v4.local.')")]
    InvalidPasetoHeader,
    #[error("PASETO v4.local payload shorter than 32-byte nonce + 32-byte BLAKE2b-256 MAC")]
    PasetoPayloadTooShort,
    #[error("PASETO v4.local encryption failed")]
    PasetoEncryptionFailed,
    #[error("PASETO v4.local authentication or decryption failed")]
    PasetoDecryptionFailed,
    #[error("PAE encoded length overflow")]
    PaeLengthOverflow,
    #[error(
        "PKCE verifier length {0} outside RFC 7636 bounds ({PKCE_MIN_VERIFIER_LEN}..={PKCE_MAX_VERIFIER_LEN})"
    )]
    InvalidPkceVerifierLength(usize),
    #[error("PKCE verifier contains disallowed byte 0x{0:02x}")]
    InvalidPkceVerifierChar(u8),
}

/// يرمّز شريحة بايتات بترميز `Base64` القياسي المبطَّن (RFC 4648 §4).
pub fn base64_encode(input: &[u8]) -> String {
    Base64::encode_string(input)
}

/// يفك ترميز كتلة `Base64` قياسية مبطَّنة (RFC 4648 §4) مباشرةً إلى المخزن `dst`.
pub fn base64_decode_into<'a>(input: &[u8], dst: &'a mut [u8]) -> Result<&'a [u8], PrimitiveError> {
    Base64::decode(input, dst).map_err(|_| PrimitiveError::InvalidBase64Url)
}

/// يرمّز شريحة بايتات إلى سلسلة ست عشرية صغيرة الأحرف (`lowercase hex`) مباشرةً في المخزن `dst` دون أي تخصيص كومة.
pub fn hex_encode_into<'a>(bytes: &[u8], dst: &'a mut [u8]) -> Result<&'a str, PrimitiveError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let required = bytes
        .len()
        .checked_mul(2)
        .ok_or(PrimitiveError::MalformedToken)?;
    if dst.len() < required {
        return Err(PrimitiveError::MalformedToken);
    }
    let out = &mut dst[..required];
    for (idx, &b) in bytes.iter().enumerate() {
        out[idx * 2] = HEX[(b >> 4) as usize];
        out[idx * 2 + 1] = HEX[(b & 0x0F) as usize];
    }
    std::str::from_utf8(out).map_err(|_| PrimitiveError::MalformedToken)
}

/// يرمّز شريحة بايتات إلى سلسلة ست عشرية صغيرة الأحرف (`lowercase hex`).
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// يحوّل بايت ASCII ست عشريًا (`0-9`, `a-f`, `A-F`) إلى قيمته العددية (`0..=15`).
pub const fn hex_digit_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// يفك ترميز سلسلة ست عشرية إلى `Vec<u8>` باستخدام `is_multiple_of` و `as_chunks::<2>` في Rust 2024.
pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi, lo] in pairs {
        out.push((hex_digit_value(hi)? << 4) | hex_digit_value(lo)?);
    }
    Some(out)
}

/// يفك ترميز سلسلة ست عشرية بطول دقيق `2 * N` إلى مصفوفة ثابتة `[u8; N]`.
pub fn hex_decode_fixed<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = [0u8; N];
    for (slot, &[hi, lo]) in out.iter_mut().zip(pairs) {
        *slot = (hex_digit_value(hi)? << 4) | hex_digit_value(lo)?;
    }
    Some(out)
}

/// يحسب الطول الدقيق بالبايتات لترميز `Base64url` غير المبطَّن (RFC 4648 §5) لمدخل بطول `input_len`.
pub const fn base64url_encoded_len(input_len: usize) -> usize {
    let full_chunks = input_len / 3;
    let rem_len = match input_len % 3 {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    full_chunks * 4 + rem_len
}

/// يرمّز شريحة بايتات بترميز `Base64url` غير مبطَّن (RFC 4648 §5) مباشرةً إلى المخزن `dst` دون تخصيص.
pub fn base64url_encode_into<'a>(
    input: &[u8],
    dst: &'a mut [u8],
) -> Result<&'a str, PrimitiveError> {
    Base64UrlUnpadded::encode(input, dst).map_err(|_| PrimitiveError::InvalidBase64Url)
}

/// يرمّز شريحة بايتات بترميز `Base64url` دون حشو (`=` غير مسموح) وفق RFC 4648 §5.
pub fn base64url_encode(input: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(input)
}

/// يفك ترميز نص `Base64url` غير مبطَّن بصرامة (يرفض الحشو والأحرف غير القياسية والبتات الزائدة غير الصفرية).
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, PrimitiveError> {
    Base64UrlUnpadded::decode_vec(input).map_err(|_| PrimitiveError::InvalidBase64Url)
}

/// يفك ترميز نص `Base64url` غير مبطَّن (RFC 4648 §5) مباشرةً إلى المخزن `dst` دون أي تخصيص كومة.
pub fn base64url_decode_into<'a>(
    input: &str,
    dst: &'a mut [u8],
) -> Result<&'a [u8], PrimitiveError> {
    Base64UrlUnpadded::decode(input, dst).map_err(|_| PrimitiveError::InvalidBase64Url)
}

/// يتحقق بصرامة من صلاحية نص `Base64url` غير مبطَّن وفق RFC 4648 §5 (يرفض الحشو والأحرف غير القياسية
/// والبتات الزائدة غير الصفرية) على كتل مكدسية دون أي تخصيص كومة، ويعيد الطول المفكوك بالبايتات.
pub fn base64url_decoded_len_validated(input: &str) -> Result<usize, PrimitiveError> {
    if input.is_empty() {
        return Ok(0);
    }
    if input.len() % 4 == 1 {
        return Err(PrimitiveError::InvalidBase64Url);
    }
    const CHUNK_B64_LEN: usize = 64;
    const CHUNK_RAW_LEN: usize = 48;
    let mut scratch = [0u8; CHUNK_RAW_LEN];
    let mut total_decoded = 0usize;
    let mut rest = input.as_bytes();

    while rest.len() >= CHUNK_B64_LEN {
        let (chunk, tail) = rest.split_at(CHUNK_B64_LEN);
        let decoded = Base64UrlUnpadded::decode(chunk, &mut scratch)
            .map_err(|_| PrimitiveError::InvalidBase64Url)?;
        total_decoded += decoded.len();
        rest = tail;
    }

    if !rest.is_empty() {
        let decoded = Base64UrlUnpadded::decode(rest, &mut scratch)
            .map_err(|_| PrimitiveError::InvalidBase64Url)?;
        total_decoded += decoded.len();
    }

    Ok(total_decoded)
}

/// يفك ترميز نص `Base64url` غير مبطَّن بطول ثابت `N` على المكدس دون أي تخصيص كومة وبزمن `O(1)` عند رفض الطول.
///
/// - عند تطابق الطول (`input.len() == base64url_encoded_len(N)`): يفك الترميز بصرامة عبر `base64ct`
///   ويرفض الأحرف غير القياسية أو الحشو أو البتات الزائدة غير الصفرية بـ [`PrimitiveError::InvalidBase64Url`].
/// - عند عدم تطابق الطول: يرفض فورًا بزمن `O(1)` دون مسح المدخل، فيعيد
///   [`PrimitiveError::InvalidBase64Url`] عندما يكون `input.len() % 4 == 1` (طول مستحيل في Base64url)،
///   ويحسب `actual` جبريًا ليعيد [`PrimitiveError::InvalidBase64UrlLength`] لبقية الأطوال المخالفة
///   (لذلك فإن `"AB"` بطول `2` مع `N = 32` يعيد `InvalidBase64UrlLength { expected: 32, actual: 1 }`
///   عمدًا دون مسح محتوى السلسلة).
pub fn base64url_decode_fixed<const N: usize>(input: &str) -> Result<[u8; N], PrimitiveError> {
    let expected_b64_len = base64url_encoded_len(N);
    if input.len() == expected_b64_len {
        let mut out = [0u8; N];
        let decoded = Base64UrlUnpadded::decode(input, &mut out)
            .map_err(|_| PrimitiveError::InvalidBase64Url)?;
        debug_assert_eq!(decoded.len(), N);
        return Ok(out);
    }

    let rem = input.len() % 4;
    if rem == 1 {
        return Err(PrimitiveError::InvalidBase64Url);
    }

    let actual = (input.len() / 4) * 3
        + match rem {
            0 => 0,
            2 => 1,
            _ => 2,
        };
    Err(PrimitiveError::InvalidBase64UrlLength {
        expected: N,
        actual,
    })
}

/// مهيّئ `HMAC-SHA256` غير قابل للانهيار وفق RFC 2104 (كتلة مفتاح بحجم 64 بايت مصفَّرة تلقائيًا).
fn init_hmac_sha256(key: &[u8]) -> HmacSha256 {
    let mut key_block = Zeroizing::new([0u8; 64]);
    if key.len() > key_block.len() {
        let mut hasher = Sha256::new();
        hasher.update(key);
        if let Some((digest_slot, _)) = key_block.split_first_chunk_mut::<32>() {
            FixedOutput::finalize_into(hasher, digest_slot.into());
        }
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    HmacSha256::new((&*key_block).into())
}

fn finalize_hmac_digest(mac: HmacSha256) -> CtDigest32 {
    CtDigest32::from_writer(|out| {
        hmac::digest::FixedOutput::finalize_into(mac, out.into());
    })
}

/// يحسب وسم `HMAC-SHA256` بطول 32 بايت داخل [`CtDigest32`] على مدخل التوقيع `signing_input`
/// باستخدام مفتاح مصرَّح له عبر السمة المختومة [`HmacKey`].
pub fn compute_hs256_mac(key: &impl HmacKey, signing_input: &[u8]) -> CtDigest32 {
    let mut mac = init_hmac_sha256(key.hmac_key_bytes());
    mac.update(signing_input);
    finalize_hmac_digest(mac)
}

/// يحسب وسم `HMAC-SHA256` بطول 32 بايت بالتدفق المباشر فوق شرائح مسبوقة بالطول (`u64` بترتيب `Big-Endian`)
/// دون أي تخصيص وسيط لـ `Vec<u8>`، مما يمنع غموض اللصق بين الحقول (`["ab", "c"] != ["a", "bc"]`).
pub fn compute_hs256_mac_length_prefixed(key: &impl HmacKey, parts: &[&[u8]]) -> CtDigest32 {
    let mut mac = init_hmac_sha256(key.hmac_key_bytes());
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    finalize_hmac_digest(mac)
}

/// يحسب وسم `HMAC-SHA256` بطول 32 بايت بالتدفق المباشر فوق بادئة ثابتة الطول (`fixed_prefix` مثل طابع
/// زمني `Big-Endian`) متبوعةً بشرائح مسبوقة بالطول (`u64` بترتيب `Big-Endian`) دون أي تخصيص كومة.
pub fn compute_hs256_mac_framed(
    key: &impl HmacKey,
    fixed_prefix: &[u8],
    parts: &[&[u8]],
) -> CtDigest32 {
    let mut mac = init_hmac_sha256(key.hmac_key_bytes());
    mac.update(fixed_prefix);
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    finalize_hmac_digest(mac)
}

/// يغذّي حالة تجزئة أو MAC مباشرةً بترميز ما قبل المصادقة القياسي (`PAE`) دون أي تخصيص كومة.
pub fn pae_update<U: blake2::digest::Update>(state: &mut U, pieces: &[&[u8]]) {
    state.update(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        state.update(&(piece.len() as u64).to_le_bytes());
        state.update(piece);
    }
}

/// يحسب وسم `HMAC-SHA256` بطول 32 بايت بالتدفق المباشر فوق ترميز `PAE` القياسي دون أي تخصيص كومة.
pub fn compute_hs256_mac_pae(key: &impl HmacKey, pieces: &[&[u8]]) -> CtDigest32 {
    let mut mac = init_hmac_sha256(key.hmac_key_bytes());
    pae_update(&mut mac, pieces);
    finalize_hmac_digest(mac)
}

fn pae_encoded_len(
    piece_lens: impl IntoIterator<Item = usize>,
    piece_count: usize,
) -> Option<usize> {
    let header_len = piece_count.checked_mul(8)?.checked_add(8)?;
    piece_lens
        .into_iter()
        .try_fold(header_len, |acc, len| acc.checked_add(len))
}

/// ترميز ما قبل المصادقة القياسي (`PAE` — Pre-Authentication Encoding) وفق مواصفة PASETO.
///
/// يكتب عدد القطع كـ `u64` بترتيب `Little-Endian`، ثم لكل قطعة يكتب طولها كـ `u64` (`LE`)
/// متبوعًا ببايتات القطعة؛ مما يمنع غموض اللصق (`PAE(["ab", "c"]) != PAE(["a", "bc"])`).
/// يعيد `Err(PrimitiveError::PaeLengthOverflow)` عند فيضان حساب الطول الكلي (حماية على معماريات 32-bit).
pub fn pae_encode(pieces: &[&[u8]]) -> Result<Vec<u8>, PrimitiveError> {
    let total_len = pae_encoded_len(pieces.iter().map(|p| p.len()), pieces.len())
        .ok_or(PrimitiveError::PaeLengthOverflow)?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        out.extend_from_slice(&(piece.len() as u64).to_le_bytes());
        out.extend_from_slice(piece);
    }
    Ok(out)
}

type PasetoV4LocalSubkeys = (
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 24]>,
    Zeroizing<[u8; 32]>,
);

fn derive_paseto_v4_local_keys(
    key: &PasetoLocalKey,
    nonce: &[u8; PASETO_V4_LOCAL_NONCE_LEN],
    on_err: PrimitiveError,
) -> Result<PasetoV4LocalSubkeys, PrimitiveError> {
    let mut enc_kdf = Blake2bMac448::new_from_slice(key.as_bytes()).map_err(|_| on_err.clone())?;
    enc_kdf.update(PASETO_V4_LOCAL_ENC_DOMAIN);
    enc_kdf.update(nonce);
    let mut tmp = Zeroizing::new([0u8; 56]);
    FixedOutput::finalize_into(enc_kdf, (&mut *tmp).into());

    let mut enc_key = Zeroizing::new([0u8; 32]);
    enc_key.copy_from_slice(&tmp[..32]);

    let mut xnonce = Zeroizing::new([0u8; 24]);
    xnonce.copy_from_slice(&tmp[32..56]);

    let mut auth_kdf = Blake2bMac256::new_from_slice(key.as_bytes()).map_err(|_| on_err)?;
    auth_kdf.update(PASETO_V4_LOCAL_AUTH_DOMAIN);
    auth_kdf.update(nonce);
    let mut auth_key = Zeroizing::new([0u8; 32]);
    FixedOutput::finalize_into(auth_kdf, (&mut *auth_key).into());

    Ok((enc_key, xnonce, auth_key))
}

fn compute_paseto_v4_local_tag(
    auth_key: &[u8; 32],
    nonce: &[u8; PASETO_V4_LOCAL_NONCE_LEN],
    ciphertext: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
    on_err: PrimitiveError,
) -> Result<CtDigest32, PrimitiveError> {
    let mut mac = Blake2bMac256::new_from_slice(auth_key).map_err(|_| on_err)?;
    pae_update(
        &mut mac,
        &[
            PASETO_V4_LOCAL_HEADER.as_bytes(),
            nonce,
            ciphertext,
            footer,
            implicit_assertion,
        ],
    );
    Ok(CtDigest32::from_writer(|out| {
        FixedOutput::finalize_into(mac, out.into());
    }))
}

/// يشفّر حمولة في رمز محلي متوافق سلكيًا مع مواصفة `PASETO v4.local`:
/// اشتقاق `BLAKE2b` المفتاحي (`Ek`, `n2`, `Ak`) + تشفير `XChaCha20` + وسم `BLAKE2b-256` فوق `PAE([h, n, c, f, i])`.
///
/// يصادق هذا البناء على الترويسة (`v4.local.`)، والـ `nonce` (32 بايت)، والنص المشفّر،
/// والتذييل الاختياري (`footer`)، والادعاء الضمني (`implicit_assertion`) معًا دون السماح بأي عبث.
///
/// **قاعدة أمنية:** تستهلك هذه الدالة [`PasetoLocalOutboundNonce`] بالملكية (`move`) لمنع إعادة
/// استخدام نفس الـ `nonce` مرتين تحت نفس المفتاح وقت الترجمة؛ وتتيح `from_bytes` تحت ميزة
/// `test-vectors` اختبارات حتمية لمتجهات المواصفة دون كشفها في بناء الإنتاج الافتراضي.
///
/// ```compile_fail,E0382
/// use token_primitives::{PasetoLocalKey, PasetoLocalOutboundNonce, seal_paseto_v4_local};
///
/// let key = PasetoLocalKey::new([0x77u8; 32]);
/// let nonce = PasetoLocalOutboundNonce::generate().unwrap();
/// let _t1 = seal_paseto_v4_local(&key, nonce, b"msg-1", b"", b"").unwrap();
/// // ❌ خطأ ترجمة E0382: تم استهلاك الـ nonce بالنقل ولا يمكن إعادة استخدامه
/// let _t2 = seal_paseto_v4_local(&key, nonce, b"msg-2", b"", b"").unwrap();
/// ```
pub fn seal_paseto_v4_local(
    key: &PasetoLocalKey,
    nonce: PasetoLocalOutboundNonce,
    plaintext: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
) -> Result<SecretString, PrimitiveError> {
    nonce.consume_with(|nonce_bytes| {
        let (enc_key, xnonce_bytes, auth_key) =
            derive_paseto_v4_local_keys(key, nonce_bytes, PrimitiveError::PasetoEncryptionFailed)?;

        let body_len = PASETO_V4_LOCAL_NONCE_LEN
            .checked_add(plaintext.len())
            .and_then(|n| n.checked_add(PASETO_V4_LOCAL_TAG_LEN))
            .ok_or(PrimitiveError::PasetoEncryptionFailed)?;
        let mut body = Zeroizing::new(Vec::with_capacity(body_len));
        body.extend_from_slice(nonce_bytes);
        body.extend_from_slice(plaintext);

        let mut cipher = XChaCha20::new(enc_key.as_ref().into(), xnonce_bytes.as_ref().into());
        cipher
            .try_apply_keystream(&mut body[PASETO_V4_LOCAL_NONCE_LEN..])
            .map_err(|_| PrimitiveError::PasetoEncryptionFailed)?;

        let tag = compute_paseto_v4_local_tag(
            &auth_key,
            nonce_bytes,
            &body[PASETO_V4_LOCAL_NONCE_LEN..],
            footer,
            implicit_assertion,
            PrimitiveError::PasetoEncryptionFailed,
        )?;
        body.extend_from_slice(tag.as_slice());

        let header_len = PASETO_V4_LOCAL_HEADER.len();
        let body_b64_len = base64url_encoded_len(body.len());
        let footer_b64_len = if footer.is_empty() {
            0
        } else {
            base64url_encoded_len(footer.len())
        };
        let total_len = header_len
            .checked_add(body_b64_len)
            .and_then(|n| {
                if footer.is_empty() {
                    Some(n)
                } else {
                    n.checked_add(1)?.checked_add(footer_b64_len)
                }
            })
            .ok_or(PrimitiveError::PasetoEncryptionFailed)?;

        let mut out = vec![0u8; total_len];
        out[..header_len].copy_from_slice(PASETO_V4_LOCAL_HEADER.as_bytes());
        let body_end = header_len + body_b64_len;
        base64url_encode_into(&body, &mut out[header_len..body_end])
            .map_err(|_| PrimitiveError::PasetoEncryptionFailed)?;
        if !footer.is_empty() {
            out[body_end] = b'.';
            base64url_encode_into(footer, &mut out[body_end + 1..])
                .map_err(|_| PrimitiveError::PasetoEncryptionFailed)?;
        }
        String::from_utf8(out)
            .map(SecretString::new)
            .map_err(|_| PrimitiveError::PasetoEncryptionFailed)
    })
}

/// يفك تشفير رمز `PASETO v4.local` بعد التحقق ثابت الزمن من وسم `BLAKE2b-256` فوق `PAE([h, n, c, f, i])`.
///
/// تعيد الدالة النص الصريح داخل [`SecretBuffer`] (`ZeroizeOnDrop` مع حجب `Debug` ومنع `==`
/// قصيرة الدائرة) إلى جانب التذييل غير المشفّر (`Vec<u8>`).
pub fn open_paseto_v4_local(
    key: &PasetoLocalKey,
    token: &str,
    implicit_assertion: &[u8],
) -> Result<(SecretBuffer, Vec<u8>), PrimitiveError> {
    if token.len() > DEFAULT_MAX_PASETO_TOKEN_BYTES {
        return Err(PrimitiveError::TokenTooLarge {
            actual: token.len(),
            max: DEFAULT_MAX_PASETO_TOKEN_BYTES,
        });
    }

    let rest = token
        .strip_prefix(PASETO_V4_LOCAL_HEADER)
        .ok_or(PrimitiveError::InvalidPasetoHeader)?;

    let mut parts = rest.split('.');
    let body_b64 = parts.next().ok_or(PrimitiveError::MalformedToken)?;
    let footer_b64 = parts.next();
    if parts.next().is_some() || body_b64.is_empty() {
        return Err(PrimitiveError::MalformedToken);
    }
    if body_b64.len() > DEFAULT_MAX_PASETO_BODY_BYTES {
        return Err(PrimitiveError::TokenTooLarge {
            actual: body_b64.len(),
            max: DEFAULT_MAX_PASETO_BODY_BYTES,
        });
    }
    if let Some(encoded) = footer_b64 {
        if encoded.is_empty() {
            return Err(PrimitiveError::MalformedToken);
        }
        if encoded.len() > DEFAULT_MAX_PASETO_FOOTER_BYTES {
            return Err(PrimitiveError::TokenTooLarge {
                actual: encoded.len(),
                max: DEFAULT_MAX_PASETO_FOOTER_BYTES,
            });
        }
    }

    let footer = match footer_b64 {
        Some(encoded) => base64url_decode(encoded)?,
        None => Vec::new(),
    };

    let mut body = Zeroizing::new(base64url_decode(body_b64)?);
    // 32 بايت للـ nonce + 32 بايت لوسم BLAKE2b-256 كحد أدنى (64 بايت)
    if body.len() < PASETO_V4_LOCAL_NONCE_LEN + PASETO_V4_LOCAL_TAG_LEN {
        return Err(PrimitiveError::PasetoPayloadTooShort);
    }

    let inbound_nonce = PasetoLocalInboundNonce::try_from_slice(&body[..PASETO_V4_LOCAL_NONCE_LEN])
        .ok_or(PrimitiveError::PasetoPayloadTooShort)?;
    let tag_offset = body.len() - PASETO_V4_LOCAL_TAG_LEN;
    let ciphertext = &body[PASETO_V4_LOCAL_NONCE_LEN..tag_offset];
    let tag = &body[tag_offset..];

    let (enc_key, xnonce_bytes, auth_key) = derive_paseto_v4_local_keys(
        key,
        inbound_nonce.as_bytes(),
        PrimitiveError::PasetoDecryptionFailed,
    )?;
    let expected_tag = compute_paseto_v4_local_tag(
        &auth_key,
        inbound_nonce.as_bytes(),
        ciphertext,
        &footer,
        implicit_assertion,
        PrimitiveError::PasetoDecryptionFailed,
    )?;

    // التحقق ثابت الزمن من الوسم قبل فك التشفير (Encrypt-then-MAC)
    if !bool::from(expected_tag.as_slice().ct_eq(tag)) {
        return Err(PrimitiveError::PasetoDecryptionFailed);
    }

    let plaintext_len = tag_offset - PASETO_V4_LOCAL_NONCE_LEN;
    let mut cipher = XChaCha20::new(enc_key.as_ref().into(), xnonce_bytes.as_ref().into());
    cipher
        .try_apply_keystream(&mut body[PASETO_V4_LOCAL_NONCE_LEN..tag_offset])
        .map_err(|_| PrimitiveError::PasetoDecryptionFailed)?;

    body.copy_within(PASETO_V4_LOCAL_NONCE_LEN..tag_offset, 0);
    body[plaintext_len..].zeroize();
    body.truncate(plaintext_len);

    Ok((SecretBuffer::new(std::mem::take(&mut *body)), footer))
}

/// يتحقق من مطابقة `code_verifier` لقيود RFC 7636 (الطول `43..=128` وأحرف `unreserved` فقط).
pub fn validate_pkce_verifier(verifier: &str) -> Result<(), PrimitiveError> {
    let len = verifier.len();
    if !(PKCE_MIN_VERIFIER_LEN..=PKCE_MAX_VERIFIER_LEN).contains(&len) {
        return Err(PrimitiveError::InvalidPkceVerifierLength(len));
    }

    for &byte in verifier.as_bytes() {
        let allowed = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if !allowed {
            return Err(PrimitiveError::InvalidPkceVerifierChar(byte));
        }
    }

    Ok(())
}

/// يشتق تحدي `PKCE S256` (`BASE64URL-NO-PAD(SHA256(ASCII(code_verifier)))`) وفق RFC 7636.
pub fn derive_pkce_s256_challenge(verifier: &str) -> Result<String, PrimitiveError> {
    validate_pkce_verifier(verifier)?;
    let digest = Sha256::digest(verifier.as_bytes());
    Ok(base64url_encode(&digest))
}

/// يتحقق من مطابقة `code_verifier` لتحدي `PKCE S256` المتوقَّع باستخدام مقارنة ثابتة الزمن (`subtle`)
/// على المكدس دون أي تخصيص كومة.
pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> Result<bool, PrimitiveError> {
    validate_pkce_verifier(verifier)?;
    let digest = Sha256::digest(verifier.as_bytes());
    let mut encoded = [0u8; base64url_encoded_len(32)];
    let computed = base64url_encode_into(&digest, &mut encoded)?;
    Ok(bool::from(
        computed.as_bytes().ct_eq(expected_challenge.as_bytes()),
    ))
}

/// عمل وهمي ثابت الزمن محمي بـ `std::hint::black_box` للحسابات غير الموجودة
/// لمنع المحسّن (`LLVM`) من حذف حشو التوقيت في بناء `--release` وتقليص كاشف تعداد المستخدمين.
///
/// يعيد دائمًا `false` بعد تنفيذ `HMAC-SHA256` ومقارنة ثابتة الزمن.
pub fn constant_time_dummy_work(input: &[u8]) -> bool {
    let dummy_key = std::hint::black_box(SecretKeyBytes::new(*b"dummy-user-enum-timing-pad-32b!!"));
    let digest = compute_hs256_mac(&dummy_key, std::hint::black_box(input));
    let _ = std::hint::black_box(constant_time_eq(digest.as_slice(), dummy_key.as_slice()));
    false
}

/// مقارنة وهمية ثابتة الزمن لبصمة بطول 32 بايت ([`CtDigest32`]) محمية بـ `std::hint::black_box`
/// لإخفاء غياب السجل في جداول البحث ومنع المحسّن من حذف المقارنة في بناء `--release`.
///
/// يعيد دائمًا `false` حتى لو كانت البصمة المرشَّحة صفريّة بالكامل.
pub fn constant_time_dummy_digest_eq(candidate: &CtDigest32) -> bool {
    let dummy_digest = std::hint::black_box(CtDigest32::new([0u8; 32]));
    let _ = std::hint::black_box(std::hint::black_box(candidate).ct_eq(&dummy_digest));
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_roundtrip_and_canonical_rejection() {
        let raw = b"\x00\x10\x83\x10\x51\x87\x20\x92\x8b\x30\xd3\x8f\x41\x14\x93";
        let encoded = base64url_encode(raw);
        assert!(!encoded.contains('='));
        assert_eq!(base64url_decode(&encoded).unwrap(), raw);

        // Non-zero trailing bits must be rejected
        assert_eq!(base64url_decode("AA").unwrap(), vec![0]);
        assert_eq!(base64url_decode("AAA").unwrap(), vec![0, 0]);
        assert_eq!(
            base64url_decode("AB"),
            Err(PrimitiveError::InvalidBase64Url)
        );
        assert_eq!(
            base64url_decode("AAB"),
            Err(PrimitiveError::InvalidBase64Url)
        );
    }

    #[test]
    fn hs256_mac_is_deterministic_and_key_sensitive() {
        let key_a = Hs256Key::new([0x11u8; 32]);
        let key_b = Hs256Key::new([0x12u8; 32]);
        let msg = b"header.payload";
        let mac_a1 = compute_hs256_mac(&key_a, msg);
        let mac_a2 = compute_hs256_mac(&key_a, msg);
        let mac_b = compute_hs256_mac(&key_b, msg);
        assert_eq!(mac_a1, mac_a2);
        assert_ne!(mac_a1, mac_b);
    }

    #[test]
    fn hs256_mac_length_prefixed_matches_concatenated_and_prevents_ambiguity() {
        let key = SecretKeyBytes::new([0x5Au8; 32]);
        let parts: [&[u8]; 4] = [b"tenant-a", b"POST", b"/payments", br#"{"amount":500}"#];

        let mut expected_msg = Vec::new();
        for part in parts {
            expected_msg.extend_from_slice(&(part.len() as u64).to_be_bytes());
            expected_msg.extend_from_slice(part);
        }
        let expected = compute_hs256_mac(&key, &expected_msg);
        let streaming = compute_hs256_mac_length_prefixed(&key, &parts);
        assert_eq!(streaming, expected);

        assert_ne!(
            compute_hs256_mac_length_prefixed(&key, &[b"ab", b"c"]),
            compute_hs256_mac_length_prefixed(&key, &[b"a", b"bc"])
        );
        assert_eq!(
            compute_hs256_mac_length_prefixed(&key, &[]),
            compute_hs256_mac(&key, b"")
        );
        assert_ne!(
            compute_hs256_mac_length_prefixed(&key, &[b""]),
            compute_hs256_mac_length_prefixed(&key, &[])
        );

        let prefix = 1_760_000_000i64.to_be_bytes();
        let mut framed_msg = prefix.to_vec();
        for part in [b"nonce-1".as_slice(), b"raw-body".as_slice()] {
            framed_msg.extend_from_slice(&(part.len() as u64).to_be_bytes());
            framed_msg.extend_from_slice(part);
        }
        assert_eq!(
            compute_hs256_mac_framed(&key, &prefix, &[b"nonce-1", b"raw-body"]),
            compute_hs256_mac(&key, &framed_msg)
        );
    }

    #[test]
    fn pae_encode_prevents_concatenation_ambiguity() {
        assert_eq!(pae_encode(&[]).unwrap(), 0u64.to_le_bytes());
        assert_ne!(
            pae_encode(&[b"ab", b"c"]).unwrap(),
            pae_encode(&[b"a", b"bc"]).unwrap()
        );
    }

    #[test]
    fn key_domain_markers_are_zero_sized() {
        assert_eq!(core::mem::size_of::<Hs256Domain>(), 0);
        assert_eq!(core::mem::size_of::<PasetoLocalDomain>(), 0);
        assert_eq!(core::mem::size_of::<ApiKeyPepperDomain>(), 0);
    }

    #[test]
    fn pae_encoded_len_detects_overflow() {
        assert_eq!(pae_encoded_len([], 0), Some(8));
        assert_eq!(pae_encoded_len([2, 1], 2), Some(8 + 16 + 3));
        // فيضان في piece_count * 8
        assert_eq!(pae_encoded_len([], usize::MAX / 8 + 1), None);
        // فيضان في جمع أطوال القطع مع الترويسات
        assert_eq!(pae_encoded_len([usize::MAX - 15], 1), None);
        assert_eq!(pae_encoded_len([usize::MAX / 2, usize::MAX / 2], 2), None);
    }

    #[test]
    fn paseto_v4_local_uses_32_byte_nonce_and_rejects_tampering() {
        let key = PasetoLocalKey::new([0x77u8; 32]);
        let nonce = PasetoLocalOutboundNonce::from_bytes([0x12u8; PASETO_V4_LOCAL_NONCE_LEN]);
        let payload = br#"{"sub":"user-42"}"#;
        let footer = br#"{"kid":"k4.lid.1"}"#;
        let implicit = b"tenant=acme";

        let token = seal_paseto_v4_local(&key, nonce, payload, footer, implicit).unwrap();
        assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");
        assert!(!format!("{token:?}").contains(PASETO_V4_LOCAL_HEADER));
        assert!(token.as_str().starts_with(PASETO_V4_LOCAL_HEADER));

        let (pt, decoded_footer) = open_paseto_v4_local(&key, token.as_str(), implicit).unwrap();
        assert_eq!(pt.as_bytes(), payload);
        assert_eq!(format!("{pt:?}"), "SecretBuffer([REDACTED])");
        assert!(!format!("{pt:?}").contains("user-42"));
        assert_eq!(decoded_footer, footer);

        // العبث بوسم BLAKE2b-256
        let rest = token.as_str().strip_prefix(PASETO_V4_LOCAL_HEADER).unwrap();
        let (body_b64, footer_b64) = rest.split_once('.').unwrap();
        let mut body = base64url_decode(body_b64).unwrap();
        let last = body.len() - 1;
        body[last] ^= 0x01;
        let tampered_tag = format!(
            "{PASETO_V4_LOCAL_HEADER}{}.{footer_b64}",
            base64url_encode(&body)
        );
        assert_eq!(
            open_paseto_v4_local(&key, &tampered_tag, implicit).unwrap_err(),
            PrimitiveError::PasetoDecryptionFailed
        );

        assert_eq!(
            open_paseto_v4_local(&key, token.as_str(), b"tenant=other").unwrap_err(),
            PrimitiveError::PasetoDecryptionFailed
        );
        assert_eq!(
            open_paseto_v4_local(&key, "v2.local.abc", implicit).unwrap_err(),
            PrimitiveError::InvalidPasetoHeader
        );
    }

    #[test]
    fn paseto_v4_local_matches_official_spec_test_vectors() {
        // متجهات اختبار مواصفة PASETO Version 4 الرسمية (4-E-1، 4-E-5، 4-E-6)
        let key_bytes: [u8; 32] = core::array::from_fn(|idx| 0x70u8 + idx as u8);
        let key = PasetoLocalKey::new(key_bytes);

        // 4-E-1: حمولة فارغة بلا تذييل ولا ادعاء ضمني
        let nonce_zero = PasetoLocalOutboundNonce::from_bytes([0u8; PASETO_V4_LOCAL_NONCE_LEN]);
        let expected_4e1 = "v4.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACJ9-FQi28Bj60m8wi4FU0K5kNSrzOWAn0jlvUK52fM_A";
        let tok_4e1 = seal_paseto_v4_local(&key, nonce_zero, b"", b"", b"").unwrap();
        assert_eq!(tok_4e1.as_str(), expected_4e1);
        let (pt_4e1, footer_4e1) = open_paseto_v4_local(&key, expected_4e1, b"").unwrap();
        assert!(pt_4e1.is_empty());
        assert!(footer_4e1.is_empty());

        // 4-E-5: حمولة مع تذييل وبدون ادعاء ضمني
        let nonce_5: [u8; 32] = [
            0x45, 0x74, 0x2c, 0x97, 0x6d, 0x68, 0x4f, 0xf8, 0x4e, 0xbd, 0xc0, 0xde, 0x59, 0x80,
            0x9a, 0x97, 0xcd, 0xa2, 0xf6, 0x4c, 0x84, 0xfd, 0xa1, 0x9b, 0x0e, 0xde, 0x7a, 0x4c,
            0x28, 0x31, 0x23, 0x1c,
        ];
        let payload_5 = br#"{"data":"this is a signed message","exp":"2022-01-01T00:00:00+00:00"}"#;
        let footer_5 = br#"{"kid":"zVhMiPBP9fQp2RzvjOrientohQCrpa16vcnAeroGJwRt"}"#;
        let expected_4e5 = "v4.local.RXQsl21oT_hOvcDeWYCal82i9kyE_aGbDt56TCgxIxxEwglrNPoNKK5hze3aGsXm9duFHfVDd7tvb5QCXS4wcqDv3HwJey7I29wr7p4HOB2Sk4qXR7_16--D1scu6kL7g7QaHRu_9mIa3n2WCDjtd8E7sEcVvmsICLMtqUHKCsq75f7heg.eyJraWQiOiJ6VmhNaVBCUDlmUXAyUnp2ak9yaWVudG9oUUNycGExNnZjbkFlcm9HSndSdCJ9";
        let tok_4e5 = seal_paseto_v4_local(
            &key,
            PasetoLocalOutboundNonce::from_bytes(nonce_5),
            payload_5,
            footer_5,
            b"",
        )
        .unwrap();
        assert_eq!(tok_4e5.as_str(), expected_4e5);
        let (pt_4e5, footer_4e5) = open_paseto_v4_local(&key, expected_4e5, b"").unwrap();
        assert_eq!(pt_4e5.as_bytes(), payload_5);
        assert_eq!(footer_4e5, footer_5);

        // 4-E-6: حمولة مع تذييل وادعاء ضمني
        let implicit_6 = br#"{"test-vector":"4-E-6"}"#;
        let expected_4e6 = "v4.local.RXQsl21oT_hOvcDeWYCal82i9kyE_aGbDt56TCgxIxxEwglrNPoNKK5hze3aGsXm9duFHfVDd7tvb5QCXS4wcqDv3HwJey7I29wr7p4HOB2Sk4qXR7_16--D1scu6kL7g7QaHRvfcYGeRBqGKdqkh0SB3FnL8J641sUxsW5QqZ026TzDnA.eyJraWQiOiJ6VmhNaVBCUDlmUXAyUnp2ak9yaWVudG9oUUNycGExNnZjbkFlcm9HSndSdCJ9";
        let tok_4e6 = seal_paseto_v4_local(
            &key,
            PasetoLocalOutboundNonce::from_bytes(nonce_5),
            payload_5,
            footer_5,
            implicit_6,
        )
        .unwrap();
        assert_eq!(tok_4e6.as_str(), expected_4e6);
        let (pt_4e6, footer_4e6) = open_paseto_v4_local(&key, expected_4e6, implicit_6).unwrap();
        assert_eq!(pt_4e6.as_bytes(), payload_5);
        assert_eq!(footer_4e6, footer_5);
    }

    #[test]
    fn paseto_v4_local_rejects_body_shorter_than_64_bytes() {
        let key = PasetoLocalKey::new([0x77u8; 32]);
        for len in [1usize, 32, 48, 63] {
            let short_body = vec![0xAAu8; len];
            let token = format!("{PASETO_V4_LOCAL_HEADER}{}", base64url_encode(&short_body));
            assert_eq!(
                open_paseto_v4_local(&key, &token, b"").unwrap_err(),
                PrimitiveError::PasetoPayloadTooShort
            );
        }
    }

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(derive_pkce_s256_challenge(verifier).unwrap(), expected);
        assert!(verify_pkce_s256(verifier, expected).unwrap());
        assert!(
            !verify_pkce_s256(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN").unwrap()
        );
    }

    #[test]
    fn secret_key32_aliases_redact_debug_zeroize_and_support_ct_eq_and_writers() {
        use rl_test_utils::assert_zeroize_on_drop;

        assert_zeroize_on_drop::<PasetoLocalKey>();
        assert_zeroize_on_drop::<Hs256Key>();
        assert_zeroize_on_drop::<ApiKeyPepper>();
        assert_zeroize_on_drop::<SecretBuffer>();
        assert_zeroize_on_drop::<MinLenSecret<32>>();
        assert_zeroize_on_drop::<SecretString>();
        assert_zeroize_on_drop::<SecretKeyBytes<32>>();

        let mut paseto_key = PasetoLocalKey::new([0xCDu8; 32]);
        let paseto_same = PasetoLocalKey::from_writer(|out| out.fill(0xCD));
        let paseto_diff = PasetoLocalKey::try_from_writer::<&str>(|out| {
            out.fill(0xCE);
            Ok(())
        })
        .unwrap();
        assert_eq!(format!("{paseto_key:?}"), "PasetoLocalKey([REDACTED])");
        assert!(bool::from(paseto_key.ct_eq(&paseto_same)));
        assert!(!bool::from(paseto_key.ct_eq(&paseto_diff)));
        let paseto_err: Result<PasetoLocalKey, &str> = PasetoLocalKey::try_from_writer(|out| {
            out[0] = 0xFF;
            Err("kdf failure")
        });
        assert_eq!(paseto_err.unwrap_err(), "kdf failure");
        paseto_key.zeroize();
        assert_eq!(paseto_key.as_bytes(), &[0u8; 32]);

        let mut hs_key = Hs256Key::new([0xABu8; 32]);
        let hs_same = Hs256Key::from_writer(|out| out.fill(0xAB));
        let hs_diff = Hs256Key::try_from_writer::<&str>(|out| {
            out.fill(0xAC);
            Ok(())
        })
        .unwrap();
        assert_eq!(format!("{hs_key:?}"), "Hs256Key([REDACTED])");
        assert!(bool::from(hs_key.ct_eq(&hs_same)));
        assert!(!bool::from(hs_key.ct_eq(&hs_diff)));
        hs_key.zeroize();
        assert_eq!(hs_key.as_bytes(), &[0u8; 32]);

        let mut pepper = ApiKeyPepper::new([0xEFu8; 32]);
        let pepper_same = ApiKeyPepper::from_writer(|out| out.fill(0xEF));
        let pepper_diff = ApiKeyPepper::try_from_writer::<&str>(|out| {
            out.fill(0xEE);
            Ok(())
        })
        .unwrap();
        assert_eq!(format!("{pepper:?}"), "ApiKeyPepper([REDACTED])");
        assert!(bool::from(pepper.ct_eq(&pepper_same)));
        assert!(!bool::from(pepper.ct_eq(&pepper_diff)));
        pepper.zeroize();
        assert_eq!(pepper.as_bytes(), &[0u8; 32]);
    }

    #[test]
    fn constant_time_eq_compares_slices_accurately() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"secret-tag-123", b"secret-tag-123"));
        assert!(!constant_time_eq(b"secret-tag-123", b"secret-tag-124"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn constant_time_dummy_helpers_always_return_false() {
        assert!(!constant_time_dummy_work(b""));
        assert!(!constant_time_dummy_work(b"wrong-password-attempt"));
        assert!(!constant_time_dummy_work(
            b"dummy-user-enum-timing-pad-32b!!"
        ));

        let non_zero = CtDigest32::new([0xA5; 32]);
        let all_zero = CtDigest32::new([0u8; 32]);
        assert!(!constant_time_dummy_digest_eq(&non_zero));
        assert!(!constant_time_dummy_digest_eq(&all_zero));
    }

    #[test]
    fn hex_and_base64_helpers_roundtrip_and_reject_malformed_inputs() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(hex_decode("000fA5ff"), Some(vec![0x00, 0x0f, 0xa5, 0xff]));
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("zz"), None);
        assert_eq!(
            hex_decode_fixed::<4>("000fa5ff"),
            Some([0x00, 0x0f, 0xa5, 0xff])
        );
        assert_eq!(hex_decode_fixed::<4>("000fa5"), None);
        assert_eq!(hex_decode_fixed::<4>("000fa5ff00"), None);

        let encoded = base64_encode(b"hello");
        assert_eq!(encoded, "aGVsbG8=");
        let mut buf = [0u8; 5];
        assert_eq!(
            base64_decode_into(encoded.as_bytes(), &mut buf),
            Ok(b"hello".as_slice())
        );

        let url_encoded = base64url_encode(b"hello-url");
        let mut url_buf = [0u8; 16];
        assert_eq!(
            base64url_decode_into(&url_encoded, &mut url_buf),
            Ok(b"hello-url".as_slice())
        );
        let mut tiny_buf = [0u8; 2];
        assert_eq!(
            base64url_decode_into(&url_encoded, &mut tiny_buf),
            Err(PrimitiveError::InvalidBase64Url)
        );
    }

    #[test]
    fn hmac_and_sha256_zeroize_on_drop_components() {
        use hmac::digest::{
            CtOutput,
            block_api::{Buffer, CoreProxy},
        };
        use rl_test_utils::assert_zeroize_on_drop;

        // `sha2/zeroize` enables `ZeroizeOnDrop` on `Sha256` (and its inner `Sha256VarCore`
        // used by `Hmac<Sha256>` for `digest` and `opad_digest`).
        assert_zeroize_on_drop::<Sha256>();
        // `hmac 0.13` does not implement the `ZeroizeOnDrop` marker directly on `Hmac<D>`,
        // but `hmac/zeroize` forwards `digest/zeroize` and `block-buffer/zeroize`, ensuring
        // both `HmacSha256`'s internal block buffer and `CtOutput<HmacSha256>` zeroize on drop.
        assert_zeroize_on_drop::<CtOutput<HmacSha256>>();
        assert_zeroize_on_drop::<Buffer<<HmacSha256 as CoreProxy>::Core>>();
    }

    #[test]
    fn blake2b_mac_zeroize_on_drop_components() {
        use blake2::digest::CtOutput;
        use rl_test_utils::assert_zeroize_on_drop;

        // `blake2 0.11` with `zeroize` implements `ZeroizeOnDrop` directly on
        // `Blake2bMac` instances and their `CtOutput` wrappers.
        assert_zeroize_on_drop::<Blake2bMac256>();
        assert_zeroize_on_drop::<Blake2bMac448>();
        assert_zeroize_on_drop::<CtOutput<Blake2bMac256>>();
        assert_zeroize_on_drop::<CtOutput<Blake2bMac448>>();
    }

    #[test]
    fn hs256_mac_matches_rfc2104_and_rfc4231_for_exact_and_oversized_keys() {
        // RFC 4231 Test Case 6: 131-byte key (0xaa * 131), exceeds 64-byte SHA-256 block size
        let key_131 = MinLenSecret::<32>::try_new(vec![0xAAu8; 131]).unwrap();
        let msg_6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let expected_6 = CtDigest32::new(
            hex_decode_fixed::<32>(
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            )
            .unwrap(),
        );
        assert_eq!(compute_hs256_mac(&key_131, msg_6), expected_6);

        // Short keys (< 32 bytes) are rejected by MinLenSecret::<32>::try_new
        for short_len in [0usize, 1, 31] {
            assert_eq!(
                MinLenSecret::<32>::try_new(vec![0xAAu8; short_len]).unwrap_err(),
                MinLenSecretError {
                    min: 32,
                    actual: short_len
                }
            );
        }

        // Verify parity with HmacSha256::new_from_slice across 32, 63, 64, 65, 131-byte keys
        for key_len in [32usize, 63, 64, 65, 131] {
            let key_raw: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(7)).collect();
            let mut reference = HmacSha256::new_from_slice(&key_raw).unwrap();
            reference.update(b"payload-for-parity");
            let expected = reference.finalize().into_bytes();
            let key = MinLenSecret::<32>::try_new(key_raw).unwrap();
            assert_eq!(
                compute_hs256_mac(&key, b"payload-for-parity").as_slice(),
                expected.as_slice(),
                "mismatch for key length {key_len}"
            );
        }
    }

    #[test]
    fn hs256_mac_matches_rfc4231_tc7_and_all_four_helpers_agree_for_oversized_key() {
        // RFC 4231 Test Case 7: 131-byte key (0xaa * 131) and 152-byte message
        let key_bytes = vec![0xAAu8; 131];
        let key_131 = MinLenSecret::<32>::try_new(key_bytes.clone()).unwrap();
        let msg_7 = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        let expected_7 = CtDigest32::new(
            hex_decode_fixed::<32>(
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            )
            .unwrap(),
        );
        assert_eq!(compute_hs256_mac(&key_131, msg_7), expected_7);

        // Parity across all four public HMAC helpers with the 131-byte oversized key
        let parts: &[&[u8]] = &[b"header-part", msg_7, b"trailer-part"];
        let prefix = 0x0102_0304_0506_0708u64.to_be_bytes();

        let mut lp_wire = Vec::new();
        for part in parts {
            lp_wire.extend_from_slice(&(part.len() as u64).to_be_bytes());
            lp_wire.extend_from_slice(part);
        }
        let mut ref_lp = HmacSha256::new_from_slice(&key_bytes).unwrap();
        ref_lp.update(&lp_wire);
        assert_eq!(
            compute_hs256_mac_length_prefixed(&key_131, parts).as_slice(),
            ref_lp.finalize().into_bytes().as_slice()
        );

        let mut framed_wire = Vec::from(prefix);
        framed_wire.extend_from_slice(&lp_wire);
        let mut ref_framed = HmacSha256::new_from_slice(&key_bytes).unwrap();
        ref_framed.update(&framed_wire);
        assert_eq!(
            compute_hs256_mac_framed(&key_131, &prefix, parts).as_slice(),
            ref_framed.finalize().into_bytes().as_slice()
        );

        let mut ref_pae = HmacSha256::new_from_slice(&key_bytes).unwrap();
        pae_update(&mut ref_pae, parts);
        assert_eq!(
            compute_hs256_mac_pae(&key_131, parts).as_slice(),
            ref_pae.finalize().into_bytes().as_slice()
        );
    }

    #[test]
    fn open_paseto_v4_local_rejects_oversized_body_and_footer_before_decode() {
        let key = PasetoLocalKey::new([0x77u8; 32]);

        let oversized_body = "A".repeat(DEFAULT_MAX_PASETO_BODY_BYTES + 1);
        let body_tok = format!("{PASETO_V4_LOCAL_HEADER}{oversized_body}");
        assert_eq!(
            open_paseto_v4_local(&key, &body_tok, b"").unwrap_err(),
            PrimitiveError::TokenTooLarge {
                actual: DEFAULT_MAX_PASETO_BODY_BYTES + 1,
                max: DEFAULT_MAX_PASETO_BODY_BYTES,
            }
        );

        let oversized_footer = "A".repeat(DEFAULT_MAX_PASETO_FOOTER_BYTES + 1);
        let footer_tok = format!("{PASETO_V4_LOCAL_HEADER}AAAA.{oversized_footer}");
        assert_eq!(
            open_paseto_v4_local(&key, &footer_tok, b"").unwrap_err(),
            PrimitiveError::TokenTooLarge {
                actual: DEFAULT_MAX_PASETO_FOOTER_BYTES + 1,
                max: DEFAULT_MAX_PASETO_FOOTER_BYTES,
            }
        );
    }

    #[test]
    fn open_paseto_v4_local_enforces_o1_total_token_cap_and_exact_boundary() {
        let key = PasetoLocalKey::new([0x77u8; 32]);

        // 1. Oversized dotless body exceeding DEFAULT_MAX_PASETO_TOKEN_BYTES
        let dotless_body_len = DEFAULT_MAX_PASETO_TOKEN_BYTES - PASETO_V4_LOCAL_HEADER.len() + 1;
        let giant_dotless = format!("{PASETO_V4_LOCAL_HEADER}{}", "A".repeat(dotless_body_len));
        assert_eq!(giant_dotless.len(), DEFAULT_MAX_PASETO_TOKEN_BYTES + 1);
        assert_eq!(
            open_paseto_v4_local(&key, &giant_dotless, b"").unwrap_err(),
            PrimitiveError::TokenTooLarge {
                actual: DEFAULT_MAX_PASETO_TOKEN_BYTES + 1,
                max: DEFAULT_MAX_PASETO_TOKEN_BYTES,
            }
        );

        // 2. Oversized footer pushing total token length above DEFAULT_MAX_PASETO_TOKEN_BYTES
        let giant_footer_len = DEFAULT_MAX_PASETO_TOKEN_BYTES - PASETO_V4_LOCAL_HEADER.len() - 4;
        let giant_footer_tok = format!(
            "{PASETO_V4_LOCAL_HEADER}AAAA.{}",
            "A".repeat(giant_footer_len)
        );
        assert_eq!(giant_footer_tok.len(), DEFAULT_MAX_PASETO_TOKEN_BYTES + 1);
        assert_eq!(
            open_paseto_v4_local(&key, &giant_footer_tok, b"").unwrap_err(),
            PrimitiveError::TokenTooLarge {
                actual: DEFAULT_MAX_PASETO_TOKEN_BYTES + 1,
                max: DEFAULT_MAX_PASETO_TOKEN_BYTES,
            }
        );

        // 3. Oversized invalid-header input returns TokenTooLarge before InvalidPasetoHeader
        let giant_invalid_header = format!(
            "v2.public.{}",
            "B".repeat(DEFAULT_MAX_PASETO_TOKEN_BYTES - "v2.public.".len() + 1)
        );
        assert_eq!(
            giant_invalid_header.len(),
            DEFAULT_MAX_PASETO_TOKEN_BYTES + 1
        );
        assert_eq!(
            open_paseto_v4_local(&key, &giant_invalid_header, b"").unwrap_err(),
            PrimitiveError::TokenTooLarge {
                actual: DEFAULT_MAX_PASETO_TOKEN_BYTES + 1,
                max: DEFAULT_MAX_PASETO_TOKEN_BYTES,
            }
        );

        // 4. Exact-boundary valid PASETO v4.local token of length DEFAULT_MAX_PASETO_TOKEN_BYTES
        // Base64url(49_152 bytes) == 65_536 == DEFAULT_MAX_PASETO_BODY_BYTES (64 bytes nonce+tag + 49_088 plaintext)
        // Base64url(3_072 bytes)  == 4_096  == DEFAULT_MAX_PASETO_FOOTER_BYTES
        let max_plaintext = vec![
            0x42u8;
            (DEFAULT_MAX_PASETO_BODY_BYTES / 4) * 3
                - PASETO_V4_LOCAL_NONCE_LEN
                - PASETO_V4_LOCAL_TAG_LEN
        ];
        let max_footer = vec![0x24u8; (DEFAULT_MAX_PASETO_FOOTER_BYTES / 4) * 3];
        let boundary_tok = seal_paseto_v4_local(
            &key,
            PasetoLocalOutboundNonce::from_bytes([0x11u8; PASETO_V4_LOCAL_NONCE_LEN]),
            &max_plaintext,
            &max_footer,
            b"boundary-aad",
        )
        .unwrap();
        assert_eq!(boundary_tok.as_str().len(), DEFAULT_MAX_PASETO_TOKEN_BYTES);
        let (opened_pt, opened_footer) =
            open_paseto_v4_local(&key, boundary_tok.as_str(), b"boundary-aad").unwrap();
        assert_eq!(opened_pt.as_bytes(), max_plaintext.as_slice());
        assert_eq!(opened_footer, max_footer);

        // 5. Exact-boundary total length still enforces per-segment body and footer caps
        let exact_total_oversized_body = format!(
            "{PASETO_V4_LOCAL_HEADER}{}.{}",
            "A".repeat(DEFAULT_MAX_PASETO_BODY_BYTES + 1),
            "A".repeat(DEFAULT_MAX_PASETO_FOOTER_BYTES - 1)
        );
        assert_eq!(
            exact_total_oversized_body.len(),
            DEFAULT_MAX_PASETO_TOKEN_BYTES
        );
        assert_eq!(
            open_paseto_v4_local(&key, &exact_total_oversized_body, b"").unwrap_err(),
            PrimitiveError::TokenTooLarge {
                actual: DEFAULT_MAX_PASETO_BODY_BYTES + 1,
                max: DEFAULT_MAX_PASETO_BODY_BYTES,
            }
        );

        let exact_total_oversized_footer = format!(
            "{PASETO_V4_LOCAL_HEADER}{}.{}",
            "A".repeat(DEFAULT_MAX_PASETO_BODY_BYTES - 1),
            "A".repeat(DEFAULT_MAX_PASETO_FOOTER_BYTES + 1)
        );
        assert_eq!(
            exact_total_oversized_footer.len(),
            DEFAULT_MAX_PASETO_TOKEN_BYTES
        );
        assert_eq!(
            open_paseto_v4_local(&key, &exact_total_oversized_footer, b"").unwrap_err(),
            PrimitiveError::TokenTooLarge {
                actual: DEFAULT_MAX_PASETO_FOOTER_BYTES + 1,
                max: DEFAULT_MAX_PASETO_FOOTER_BYTES,
            }
        );
    }

    #[test]
    fn compute_hs256_mac_pae_matches_pae_encode_and_prevents_ambiguity() {
        let key = ApiKeyPepper::new([0x3Cu8; 32]);
        let pieces: [&[u8]; 3] = [b"sk_live", b"k01", b"secret-token-value"];
        let encoded = pae_encode(&pieces).unwrap();
        assert_eq!(
            compute_hs256_mac_pae(&key, &pieces),
            compute_hs256_mac(&key, &encoded)
        );
        assert_eq!(
            compute_hs256_mac_pae(&key, &[]),
            compute_hs256_mac(&key, &pae_encode(&[]).unwrap())
        );
        assert_ne!(
            compute_hs256_mac_pae(&key, &[b"ab", b"c"]),
            compute_hs256_mac_pae(&key, &[b"a", b"bc"])
        );
    }

    #[test]
    fn base64url_decode_fixed_distinguishes_invalid_encoding_from_wrong_length() {
        let raw_32 = [0x5Au8; 32];
        let encoded_32 = base64url_encode(&raw_32);
        assert_eq!(base64url_decode_fixed::<32>(&encoded_32), Ok(raw_32));
        assert_eq!(base64url_decode_fixed::<0>(""), Ok([]));

        // Valid unpadded base64url with wrong decoded length -> InvalidBase64UrlLength
        assert_eq!(
            base64url_decode_fixed::<32>("AAAA"),
            Err(PrimitiveError::InvalidBase64UrlLength {
                expected: 32,
                actual: 3
            })
        );
        assert_eq!(
            base64url_decode_fixed::<32>(""),
            Err(PrimitiveError::InvalidBase64UrlLength {
                expected: 32,
                actual: 0
            })
        );
        let encoded_64 = base64url_encode(&[0x11u8; 64]);
        assert_eq!(
            base64url_decode_fixed::<32>(&encoded_64),
            Err(PrimitiveError::InvalidBase64UrlLength {
                expected: 32,
                actual: 64
            })
        );

        // Invalid base64url (len % 4 == 1) -> InvalidBase64Url in O(1);
        // mismatched lengths with len % 4 != 1 -> InvalidBase64UrlLength in O(1) without scanning.
        assert_eq!(
            base64url_decode_fixed::<32>("not!valid"),
            Err(PrimitiveError::InvalidBase64Url)
        );
        assert_eq!(
            base64url_decode_fixed::<32>("AAAA="),
            Err(PrimitiveError::InvalidBase64Url)
        );
        assert_eq!(
            base64url_decode_fixed::<32>("A"),
            Err(PrimitiveError::InvalidBase64Url)
        );
        assert_eq!(
            base64url_decode_fixed::<32>("AB"),
            Err(PrimitiveError::InvalidBase64UrlLength {
                expected: 32,
                actual: 1
            })
        );
        assert_eq!(
            base64url_decode_fixed::<1>("AB"),
            Err(PrimitiveError::InvalidBase64Url)
        );

        // 1 MiB oversized string rejects in O(1) via algebraic length check
        let one_mib = "A".repeat(1024 * 1024);
        assert_eq!(
            base64url_decode_fixed::<32>(&one_mib),
            Err(PrimitiveError::InvalidBase64UrlLength {
                expected: 32,
                actual: (1024 * 1024 / 4) * 3,
            })
        );
    }
}
