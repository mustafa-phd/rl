//! دفاعات CSRF المتعددة الطبقات، `Fetch Metadata`، `CORS`، و Clickjacking (الدرس 6.3).
//!
//! يضمّ هذا النموذج:
//! - [`CsrfTokenManager`]: رموز Double-Submit Cookie موقّعة بـ HMAC-SHA256 ومربوطة بـ `session_id`
//!   ومولَّدة عبر CSPRNG (`getrandom`) مع تحقق ثابت الزمن.
//! - [`verify_fetch_metadata`]: سياسة `Sec-Fetch-Site` و `Sec-Fetch-Mode` ضد الطلبات العابرة للمواقع.
//! - [`validate_origin_or_referer`] و [`validate_cors_policy_with_mode`]: قائمة سماح صارمة للأصل
//!   ورفض `null` ورفض فخ `*` مع `CorsCredentialsMode::AllowCredentials`.
//! - [`require_json_content_type`] و [`SecurityHeaders`]: منع `text/plain` JSON CSRF
//!   وترويسات منع Clickjacking و MIME sniffing.

pub use authority_primitives::CorsCredentialsMode;
use authority_primitives::{
    AuthorityError, CorsAllowOrigin, HttpOrigin, OwnedAuthority, ValidatedAuthority,
};
#[allow(deprecated)]
pub use secret_primitives::CsrfNonce;
pub use secret_primitives::{CsrfInboundNonce, CsrfOutboundNonce};
use secret_primitives::{CtDigest32, MinLenSecret, SecretString};
use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use token_primitives::{compute_hs256_mac_length_prefixed, hex_decode_fixed, hex_encode_into};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const MIN_CSRF_SECRET_LEN: usize = 32;

/// أخطاء الحماية من CSRF والوصول عبر الأصول.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CsrfError {
    #[error("CSRF HMAC secret must be at least 32 bytes")]
    WeakSecret,
    #[error("random nonce generation failed")]
    RngFailed,
    #[error("CSRF token mismatch between cookie and header")]
    TokenMismatch,
    #[error("malformed CSRF token")]
    MalformedToken,
    #[error("CSRF HMAC verification failed")]
    InvalidSignature,
    #[error("request blocked by Fetch Metadata policy")]
    FetchMetadataBlocked,
    #[error("missing or untrusted Origin/Referer header")]
    UntrustedOrigin,
    #[error("CORS wildcard '*' cannot be combined with allow_credentials=true")]
    InsecureCorsWildcardWithCredentials,
    #[error("Content-Type must be application/json")]
    InvalidContentType,
    #[error("CSRF session_id must be non-empty and contain no control characters")]
    InvalidSessionId,
}

fn validate_session_id(session_id: &str) -> Result<(), CsrfError> {
    if session_id.trim().is_empty() || session_id.chars().any(char::is_control) {
        return Err(CsrfError::InvalidSessionId);
    }
    Ok(())
}

/// مدير رموز CSRF بنمط HMAC-Signed Session-Bound Double-Submit Cookie.
pub struct CsrfTokenManager {
    secret: MinLenSecret<MIN_CSRF_SECRET_LEN>,
}

impl ZeroizeOnDrop for CsrfTokenManager {}

impl fmt::Debug for CsrfTokenManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CsrfTokenManager")
            .field("secret", &self.secret)
            .finish()
    }
}

impl CsrfTokenManager {
    /// ينشئ مدير رموز مع التحقق الفوري من أن طول المفتاح السري لا يقل عن 32 بايت.
    ///
    /// هذه بوابة البناء الوحيدة بحيث يستحيل وجود [`CsrfTokenManager`] بمفتاح ضعيف.
    pub fn try_new(secret: Vec<u8>) -> Result<Self, CsrfError> {
        let secret = MinLenSecret::<MIN_CSRF_SECRET_LEN>::try_new(secret)
            .map_err(|_| CsrfError::WeakSecret)?;
        Ok(Self { secret })
    }

    /// يولّد رمز CSRF جديدًا مربوطًا بالجلسة بصيغة `<nonce_hex>.<mac_hex>` باستخدام CSPRNG
    /// ويعيده داخل [`SecretString`].
    pub fn issue_token(&self, session_id: &str) -> Result<SecretString, CsrfError> {
        validate_session_id(session_id)?;
        let nonce = CsrfOutboundNonce::generate().map_err(|_| CsrfError::RngFailed)?;
        self.issue_token_with_nonce(session_id, nonce)
    }

    /// يولّد رمز CSRF بنونس صادر أفيني أحادي الاستخدام (`CsrfOutboundNonce`) ويعيده داخل [`SecretString`].
    ///
    /// تستهلك الدالة [`CsrfOutboundNonce`] بالملكية (`move`) لمنع إعادة استخدام قيمة `nonce` نفسها
    /// مرتين وقت الترجمة:
    ///
    /// ```compile_fail,E0382
    /// use level_06_web_security::csrf::{CsrfOutboundNonce, CsrfTokenManager};
    ///
    /// let mgr = CsrfTokenManager::try_new(b"csrf-hmac-master-secret-32-bytes".to_vec()).unwrap();
    /// let nonce = CsrfOutboundNonce::generate().unwrap();
    /// let _tok_a = mgr.issue_token_with_nonce("sess-1", nonce).unwrap();
    /// // ❌ خطأ ترجمة E0382: تم استهلاك CsrfOutboundNonce بالنقل ولا يمكن إعادة استخدامه
    /// let _tok_b = mgr.issue_token_with_nonce("sess-2", nonce).unwrap();
    /// ```
    pub fn issue_token_with_nonce(
        &self,
        session_id: &str,
        nonce: CsrfOutboundNonce,
    ) -> Result<SecretString, CsrfError> {
        validate_session_id(session_id)?;
        nonce.consume_with(|nonce_bytes| {
            let mut buf = Zeroizing::new([0u8; 97]);
            let (nonce_dst, rest) = buf
                .split_at_mut_checked(32)
                .ok_or(CsrfError::MalformedToken)?;
            let (dot_slot, mac_dst) = rest.split_first_mut().ok_or(CsrfError::MalformedToken)?;
            let nonce_hex =
                hex_encode_into(nonce_bytes, nonce_dst).map_err(|_| CsrfError::MalformedToken)?;
            let mac = self.compute_mac(session_id, nonce_hex);
            *dot_slot = b'.';
            let _ =
                hex_encode_into(mac.as_slice(), mac_dst).map_err(|_| CsrfError::MalformedToken)?;
            let token_str =
                std::str::from_utf8(buf.as_slice()).map_err(|_| CsrfError::MalformedToken)?;
            Ok(SecretString::new(token_str.to_owned()))
        })
    }

    /// يتحقق بزمن ثابت من تطابق رمز ملف تعريف الارتباط مع رمز الترويسة ومن صحة توقيع HMAC المربوط بالجلسة.
    pub fn verify_double_submit(
        &self,
        session_id: &str,
        cookie_token: &str,
        header_token: &str,
    ) -> Result<(), CsrfError> {
        validate_session_id(session_id)?;
        let same: bool = cookie_token
            .as_bytes()
            .ct_eq(header_token.as_bytes())
            .into();
        if !same {
            return Err(CsrfError::TokenMismatch);
        }

        let mut parts = header_token.split('.');
        let nonce_hex = parts.next().ok_or(CsrfError::MalformedToken)?;
        let provided_mac_hex = parts.next().ok_or(CsrfError::MalformedToken)?;
        if parts.next().is_some() || nonce_hex.len() != 32 || provided_mac_hex.len() != 64 {
            return Err(CsrfError::MalformedToken);
        }
        let _inbound_nonce = hex_decode_fixed::<16>(nonce_hex)
            .map(CsrfInboundNonce::from_bytes)
            .ok_or(CsrfError::MalformedToken)?;

        let provided_mac = hex_decode_fixed::<32>(provided_mac_hex)
            .map(CtDigest32::new)
            .ok_or(CsrfError::MalformedToken)?;
        let expected_mac = self.compute_mac(session_id, nonce_hex);

        if expected_mac != provided_mac {
            return Err(CsrfError::InvalidSignature);
        }
        Ok(())
    }

    fn compute_mac(&self, session_id: &str, nonce_hex: &str) -> CtDigest32 {
        // ترميز مسبوق بالطول (Length-Prefixed) قبل كل حقل وفق الدرس 6.3 لمنع التباس الحدود تمامًا:
        // len(session_id) || session_id || len(nonce_hex) || nonce_hex
        compute_hs256_mac_length_prefixed(
            &self.secret,
            &[session_id.as_bytes(), nonce_hex.as_bytes()],
        )
    }
}

/// يتحقق من ترويسات `Fetch Metadata` (`Sec-Fetch-Site` و `Sec-Fetch-Mode`) للطلبات الواردة.
///
/// - يسمح دائمًا بـ `same-origin`.
/// - يسمح بـ `none` (دخول مباشر من شريط العنوان/المفضلة) للطرق الآمنة فقط (`GET`/`HEAD`/`OPTIONS`)،
///   ويرفضه (`Err(CsrfError::FetchMetadataBlocked)`) للطرق المغيِّرة للحالة (`POST`/`PUT`/`PATCH`/`DELETE`)
///   حتى لا يُعامل `Sec-Fetch-Site: none` كتصريح مجاني يتجاوز التحقق من `Origin`.
/// - يسمح بالتنقل الآمن عبر المواقع (`GET`/`HEAD`/`OPTIONS` مع `Sec-Fetch-Mode: navigate`).
/// - يرفض الطلبات المغيِّرة للحالة القادمة من `cross-site` أو `same-site` غير الموثوق.
/// - **عند غياب `Sec-Fetch-Site` (`None`) أو ورود `Sec-Fetch-Site: none` على طلبات مغيِّرة للحالة
///   مصادَق عليها بملفات تعريف الارتباط:** يفشل بشكل مغلق (`Err(CsrfError::FetchMetadataBlocked)`). إذا كنت تدعم
///   عملاء/متصفحات قديمة أو طلبات مباشرة تتطلب التحقق الاحتياطي من `Origin`/`Referer` فاستخدم
///   [`verify_fetch_metadata_or_origin`].
pub fn verify_fetch_metadata(
    method: &str,
    sec_fetch_site: Option<&str>,
    sec_fetch_mode: Option<&str>,
) -> Result<(), CsrfError> {
    let is_safe_method = matches!(method, "GET" | "HEAD" | "OPTIONS");
    let Some(site) = sec_fetch_site else {
        // عند غياب الترويسة في متصفح قديم: اسمح بالطرق الآمنة فقط واطلب Origin/CSRF للمغيِّرة.
        return if is_safe_method {
            Ok(())
        } else {
            Err(CsrfError::FetchMetadataBlocked)
        };
    };

    match site {
        "same-origin" => Ok(()),
        "none" => {
            if is_safe_method {
                Ok(())
            } else {
                Err(CsrfError::FetchMetadataBlocked)
            }
        }
        "cross-site" | "same-site" => {
            if is_safe_method && sec_fetch_mode == Some("navigate") {
                Ok(())
            } else {
                Err(CsrfError::FetchMetadataBlocked)
            }
        }
        _ => Err(CsrfError::FetchMetadataBlocked),
    }
}

/// مجموعة أصول `HTTP(S)` موثوقة محلَّلة ومحقَّقة مسبقًا لمرة واحدة عند التهيئة،
/// لتفادي إعادة تحليل قائمة السماح أو تخصيص الذاكرة في المسار الساخن للطلبات.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedOriginSet {
    origins: Box<[OwnedAuthority<HttpOrigin>]>,
}

impl AllowedOriginSet {
    /// يحلّل قائمة الأصول المسموح بها مرة واحدة عند التهيئة، ويرفض أي أصل فارغ أو مشوَّه
    /// أو `null` أو غير قياسي بفشل مغلق (`Err(CsrfError::UntrustedOrigin)`).
    pub fn try_new(origins: &[&str]) -> Result<Self, CsrfError> {
        let mut parsed = Vec::with_capacity(origins.len());
        for &raw in origins {
            if raw.eq_ignore_ascii_case("null") {
                return Err(CsrfError::UntrustedOrigin);
            }
            let origin = OwnedAuthority::<HttpOrigin>::parse_origin(raw)
                .map_err(|_| CsrfError::UntrustedOrigin)?;
            parsed.push(origin);
        }
        Ok(Self {
            origins: parsed.into_boxed_slice(),
        })
    }

    /// يعيد عدد الأصول المسجّلة في المجموعة.
    pub fn len(&self) -> usize {
        self.origins.len()
    }

    /// يعيد `true` إذا كانت المجموعة فارغة.
    pub fn is_empty(&self) -> bool {
        self.origins.is_empty()
    }

    /// يتحقق بصفر تخصيص مما إذا كان الأصل المحلَّل `candidate` يطابق أحد الأصول المسموح بها.
    pub fn contains_validated(&self, candidate: ValidatedAuthority<'_, HttpOrigin>) -> bool {
        self.origins
            .iter()
            .any(|allowed| allowed.as_validated() == candidate)
    }
}

/// يوحّد التحقق بين `Fetch Metadata` و `Origin`/`Referer` للطلبات المغيِّرة للحالة:
///
/// - إذا كانت `Sec-Fetch-Site` موجودة وليست `"none"`: تُطبَّق قواعد [`verify_fetch_metadata`] بصرامة.
/// - إذا كانت `Sec-Fetch-Site` تساوي `Some("none")` أو غائبة (`None`):
///   - يُسمح بالطرق الآمنة (`GET`/`HEAD`/`OPTIONS`).
///   - تُوجَّه الطرق المغيِّرة للحالة (`POST`/`PUT`/`PATCH`/`DELETE`) إلزاميًا إلى
///     [`validate_origin_or_referer`] مقابل قائمة السماح المحلَّلة مسبقًا `allowed_origins`.
pub fn verify_fetch_metadata_or_origin(
    method: &str,
    sec_fetch_site: Option<&str>,
    sec_fetch_mode: Option<&str>,
    origin: Option<&str>,
    referer: Option<&str>,
    allowed_origins: &AllowedOriginSet,
) -> Result<(), CsrfError> {
    match sec_fetch_site {
        Some("none") | None => {
            if matches!(method, "GET" | "HEAD" | "OPTIONS") {
                return Ok(());
            }
            validate_origin_or_referer(origin, referer, allowed_origins)
        }
        Some(_) => verify_fetch_metadata(method, sec_fetch_site, sec_fetch_mode),
    }
}

/// يتحقق من ترويسة `Origin` (أو `Referer` احتياطيًا) مقابل قائمة سماح محلَّلة مسبقًا بصفر تخصيص.
///
/// يرفض `Origin: null` وأي أصل غير مطابق قياسيًا لقائمة السماح.
pub fn validate_origin_or_referer(
    origin: Option<&str>,
    referer: Option<&str>,
    allowed_origins: &AllowedOriginSet,
) -> Result<(), CsrfError> {
    let candidate = if let Some(o) = origin {
        if o.eq_ignore_ascii_case("null") {
            return Err(CsrfError::UntrustedOrigin);
        }
        ValidatedAuthority::<HttpOrigin>::parse_origin(o).ok()
    } else if let Some(r) = referer {
        ValidatedAuthority::<HttpOrigin>::parse_referer(r).ok()
    } else {
        None
    };

    let Some(extracted) = candidate else {
        return Err(CsrfError::UntrustedOrigin);
    };

    if allowed_origins.contains_validated(extracted) {
        Ok(())
    } else {
        Err(CsrfError::UntrustedOrigin)
    }
}

/// يمنع أخطاء تهيئة CORS الكارثية عبر التفويض المباشر وبصفر تخصيص إلى
/// [`CorsAllowOrigin::validate_with_credentials`] في `authority-primitives`:
/// - يرفض الأصل الفارغ أو المحتوي على أحرف تحكم أو مسافات.
/// - يرفض `*` (حتى مع مسافات طرفية) عند [`CorsCredentialsMode::AllowCredentials`]، ويسمح بـ `"*"`
///   الحرفية فقط عند [`CorsCredentialsMode::DisallowCredentials`].
/// - يرفض `"null"` بغض النظر عن وضع بيانات الاعتماد.
/// - يفرض أن تكون أي قيمة أخرى أصل HTTP(S) مجردًا وصالحًا (فيرفض القوائم متعددة الأصول، والمسارات، ومخطط `javascript:`).
pub fn validate_cors_policy_with_mode(
    allow_origin: &str,
    mode: CorsCredentialsMode,
) -> Result<(), CsrfError> {
    CorsAllowOrigin::validate_with_credentials(allow_origin, mode)
        .map(|_| ())
        .map_err(|err| match err {
            AuthorityError::WildcardWithCredentials => {
                CsrfError::InsecureCorsWildcardWithCredentials
            }
            _ => CsrfError::UntrustedOrigin,
        })
}

/// يفرض `Content-Type: application/json` بدقة لمنع هجمات `text/plain` JSON CSRF.
pub fn require_json_content_type(content_type: Option<&str>) -> Result<(), CsrfError> {
    let Some(ct) = content_type else {
        return Err(CsrfError::InvalidContentType);
    };
    let media_type = ct.split(';').next().unwrap_or("").trim();
    if media_type.eq_ignore_ascii_case("application/json") {
        Ok(())
    } else {
        Err(CsrfError::InvalidContentType)
    }
}

const STRICT_DEFAULT_SECURITY_HEADERS: [(&str, &str); 4] = [
    ("Content-Security-Policy", "frame-ancestors 'none'"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
];

/// باني ترويسات الحماية ضد Clickjacking و MIME Sniffing بصفر تخصيص كومة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityHeaders {
    headers: &'static [(&'static str, &'static str)],
}

impl SecurityHeaders {
    /// المجموعة الصارمة القياسية لمنع تضمين الصفحة داخل `<iframe>` ومنع تخمين نوع المحتوى.
    pub const fn strict_default() -> Self {
        Self {
            headers: &STRICT_DEFAULT_SECURITY_HEADERS,
        }
    }

    /// يعيد قائمة أزواج `(Header-Name, Header-Value)`.
    pub const fn as_slice(&self) -> &'static [(&'static str, &'static str)] {
        self.headers
    }
}

#[cfg(test)]
#[path = "csrf_tests.rs"]
mod tests;
