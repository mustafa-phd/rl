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
        let nonce = CsrfOutboundNonce::generate().map_err(|_| CsrfError::RngFailed)?;
        self.issue_token_with_nonce(session_id, nonce)
    }

    /// يولّد رمز CSRF بنونس صادر أفيني أحادي الاستخدام (`CsrfOutboundNonce`) ويعيده داخل [`SecretString`].
    ///
    /// تستهلك الدالة [`CsrfOutboundNonce`] بالملكية (`move`) لمنع إعادة استخدام نفس الـ `nonce`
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
        nonce.consume_with(|nonce_bytes| {
            let mut buf = Zeroizing::new([0u8; 97]);
            let nonce_hex = hex_encode_into(nonce_bytes, &mut buf[..32])
                .map_err(|_| CsrfError::MalformedToken)?;
            let mac = self.compute_mac(session_id, nonce_hex);
            buf[32] = b'.';
            let _ = hex_encode_into(mac.as_slice(), &mut buf[33..97])
                .map_err(|_| CsrfError::MalformedToken)?;
            let token_str = std::str::from_utf8(&buf[..]).map_err(|_| CsrfError::MalformedToken)?;
            Ok(SecretString::new(token_str.to_owned()))
        })
    }

    /// يتحقق بزمن ثابت من تطابق رمز الكعكة مع رمز الترويسة ومن صحة توقيع HMAC المربوط بالجلسة.
    pub fn verify_double_submit(
        &self,
        session_id: &str,
        cookie_token: &str,
        header_token: &str,
    ) -> Result<(), CsrfError> {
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
///   مصادَق عليها بالكعكات:** يفشل بشكل مغلق (`Err(CsrfError::FetchMetadataBlocked)`). إذا كنت تدعم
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
mod tests {
    use super::*;

    #[test]
    fn double_submit_csrf_binds_token_to_session() {
        let mgr = CsrfTokenManager::try_new(b"csrf-hmac-master-secret-32-bytes".to_vec()).unwrap();
        let token = mgr.issue_token("sess-alpha").unwrap();

        assert!(
            mgr.verify_double_submit("sess-alpha", token.as_str(), token.as_str())
                .is_ok()
        );
        // Session fixation / cross-session replay fails
        assert_eq!(
            mgr.verify_double_submit("sess-beta", token.as_str(), token.as_str()),
            Err(CsrfError::InvalidSignature)
        );
        // Header mismatch fails
        assert_eq!(
            mgr.verify_double_submit("sess-alpha", token.as_str(), "forged.token"),
            Err(CsrfError::TokenMismatch)
        );
    }

    #[test]
    fn csrf_issuers_return_redacted_zeroize_on_drop_secret_string() {
        rl_test_utils::assert_zeroize_on_drop::<SecretString>();
        let mgr = CsrfTokenManager::try_new(b"csrf-hmac-master-secret-32-bytes".to_vec()).unwrap();

        let token = mgr.issue_token("sess-redaction").unwrap();
        assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");
        assert!(!format!("{token:?}").contains(token.as_str()));

        let nonce = CsrfOutboundNonce::from_bytes([0x42; 16]);
        let token_with_nonce = mgr.issue_token_with_nonce("sess-redaction", nonce).unwrap();
        assert_eq!(format!("{token_with_nonce:?}"), "SecretString([REDACTED])");
        assert!(!format!("{token_with_nonce:?}").contains(token_with_nonce.as_str()));
    }

    #[test]
    fn fetch_metadata_blocks_cross_site_mutations() {
        assert!(verify_fetch_metadata("POST", Some("same-origin"), Some("cors")).is_ok());
        assert!(verify_fetch_metadata("GET", Some("cross-site"), Some("navigate")).is_ok());
        assert_eq!(
            verify_fetch_metadata("POST", Some("cross-site"), Some("no-cors")),
            Err(CsrfError::FetchMetadataBlocked)
        );
        assert_eq!(
            verify_fetch_metadata("DELETE", Some("same-site"), Some("cors")),
            Err(CsrfError::FetchMetadataBlocked)
        );
    }

    #[test]
    fn origin_cors_content_type_and_headers_enforce_strict_policy() {
        let allowed = AllowedOriginSet::try_new(&["https://app.example.com"]).unwrap();
        assert!(
            validate_origin_or_referer(Some("https://app.example.com"), None, &allowed).is_ok()
        );
        assert!(
            validate_origin_or_referer(
                None,
                Some("https://app.example.com/settings/profile"),
                &allowed
            )
            .is_ok()
        );
        assert_eq!(
            validate_origin_or_referer(Some("null"), None, &allowed),
            Err(CsrfError::UntrustedOrigin)
        );
        assert_eq!(
            validate_origin_or_referer(Some("https://evil.example"), None, &allowed),
            Err(CsrfError::UntrustedOrigin)
        );

        assert_eq!(
            validate_cors_policy_with_mode(" null ", CorsCredentialsMode::AllowCredentials),
            Err(CsrfError::UntrustedOrigin)
        );
        assert_eq!(
            validate_cors_policy_with_mode("*", CorsCredentialsMode::AllowCredentials),
            Err(CsrfError::InsecureCorsWildcardWithCredentials)
        );
        assert!(
            validate_cors_policy_with_mode("*", CorsCredentialsMode::DisallowCredentials).is_ok()
        );
        assert!(
            validate_cors_policy_with_mode(
                "https://app.example.com",
                CorsCredentialsMode::AllowCredentials
            )
            .is_ok()
        );

        // Authority smuggling, invalid ports, and control chars in Origin/Referer
        assert!(
            validate_origin_or_referer(None, Some("https://app.example.com?tab=1"), &allowed)
                .is_ok()
        );
        for bad in [
            "https://evil.example?https://app.example.com",
            "https://evil.example#https://app.example.com",
            "https://app.example.com:notaport",
            "https://app.example.com:99999",
            "https://app.example.com:0",
            "https://app.example.com:",
            "https://app.example.com\r\n",
            "https://app.example.com ",
        ] {
            assert_eq!(
                validate_origin_or_referer(Some(bad), None, &allowed),
                Err(CsrfError::UntrustedOrigin),
                "expected origin to be rejected: {bad}"
            );
        }

        assert!(require_json_content_type(Some("application/json; charset=utf-8")).is_ok());
        assert_eq!(
            require_json_content_type(Some("text/plain")),
            Err(CsrfError::InvalidContentType)
        );

        let headers = SecurityHeaders::strict_default();
        assert!(
            headers
                .as_slice()
                .contains(&("Content-Security-Policy", "frame-ancestors 'none'"))
        );
        assert!(headers.as_slice().contains(&("X-Frame-Options", "DENY")));
        assert!(
            headers
                .as_slice()
                .contains(&("X-Content-Type-Options", "nosniff"))
        );
    }

    #[test]
    fn csrf_rejects_short_secrets_and_non_hex_nonce() {
        assert_eq!(
            CsrfTokenManager::try_new(b"short".to_vec()).err(),
            Some(CsrfError::WeakSecret)
        );
        assert_eq!(
            CsrfTokenManager::try_new(b"too-short-secret".to_vec()).err(),
            Some(CsrfError::WeakSecret)
        );

        let mgr = CsrfTokenManager::try_new(b"csrf-hmac-master-secret-32-bytes".to_vec()).unwrap();
        let non_hex_nonce = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
        let fake_mac = "0".repeat(64);
        let malformed = format!("{non_hex_nonce}.{fake_mac}");
        assert_eq!(
            mgr.verify_double_submit("sess-1", &malformed, &malformed),
            Err(CsrfError::MalformedToken)
        );
    }

    #[test]
    fn origin_header_requires_bare_origin_while_referer_allows_full_url() {
        let allowed =
            AllowedOriginSet::try_new(&["https://app.example.com", "https://app.example.com:8443"])
                .unwrap();

        // Bare origins pass
        assert!(
            validate_origin_or_referer(Some("https://app.example.com"), None, &allowed).is_ok()
        );
        assert!(
            validate_origin_or_referer(Some("https://app.example.com:8443"), None, &allowed)
                .is_ok()
        );

        // Origin headers with path, query, or fragment suffixes are rejected
        for bad_origin in [
            "https://app.example.com/",
            "https://app.example.com/settings/profile",
            "https://app.example.com?tab=1",
            "https://app.example.com#section",
            "https://app.example.com:8443/path?a=1#top",
        ] {
            assert_eq!(
                validate_origin_or_referer(Some(bad_origin), None, &allowed),
                Err(CsrfError::UntrustedOrigin),
                "expected non-bare Origin to be rejected: {bad_origin}"
            );
        }

        // Full Referer URLs with paths, queries, and fragments continue to pass
        for valid_referer in [
            "https://app.example.com/",
            "https://app.example.com/settings/profile",
            "https://app.example.com?tab=1",
            "https://app.example.com#section",
            "https://app.example.com:8443/path?a=1#top",
        ] {
            assert!(
                validate_origin_or_referer(None, Some(valid_referer), &allowed).is_ok(),
                "expected valid Referer URL to pass: {valid_referer}"
            );
        }
    }

    #[test]
    fn cors_policy_rejects_empty_whitespace_and_control_char_origins() {
        for bad_origin in [
            "",
            "   ",
            "\t",
            "https://app.example.com\r\nSet-Cookie: pwn=1",
            "https://app.example.com\nX-Injected: 1",
            "https://app.example.com\r",
            "https://app.example.com\0",
        ] {
            for mode in [
                CorsCredentialsMode::DisallowCredentials,
                CorsCredentialsMode::AllowCredentials,
            ] {
                assert_eq!(
                    validate_cors_policy_with_mode(bad_origin, mode),
                    Err(CsrfError::UntrustedOrigin),
                    "expected CORS policy to reject {bad_origin:?} (mode={mode:?})"
                );
            }
        }
        assert!(
            validate_cors_policy_with_mode("*", CorsCredentialsMode::DisallowCredentials).is_ok()
        );
        assert_eq!(
            validate_cors_policy_with_mode(" * ", CorsCredentialsMode::DisallowCredentials),
            Err(CsrfError::UntrustedOrigin)
        );
        assert_eq!(
            validate_cors_policy_with_mode(" * ", CorsCredentialsMode::AllowCredentials),
            Err(CsrfError::InsecureCorsWildcardWithCredentials)
        );
        assert!(
            validate_cors_policy_with_mode(
                "https://app.example.com",
                CorsCredentialsMode::DisallowCredentials
            )
            .is_ok()
        );
        assert!(
            validate_cors_policy_with_mode(
                "https://app.example.com:8443",
                CorsCredentialsMode::AllowCredentials
            )
            .is_ok()
        );
        assert!(
            validate_cors_policy_with_mode(
                "http://[::1]:3000",
                CorsCredentialsMode::DisallowCredentials
            )
            .is_ok()
        );

        // Reject null regardless of mode, plus multi-origin, paths, and javascript:
        assert_eq!(
            validate_cors_policy_with_mode("null", CorsCredentialsMode::DisallowCredentials),
            Err(CsrfError::UntrustedOrigin)
        );
        assert_eq!(
            validate_cors_policy_with_mode("NULL", CorsCredentialsMode::DisallowCredentials),
            Err(CsrfError::UntrustedOrigin)
        );
        for bad_cors in [
            "https://a.example.com, https://b.example.com",
            "https://a.example.com,https://b.example.com",
            "https://a.example.com,evil.com",
            "https://app.example.com/",
            "https://app.example.com/api",
            "https://app.example.com?x=1",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "app.example.com",
            "https://evil.com@app.example.com",
        ] {
            for mode in [
                CorsCredentialsMode::DisallowCredentials,
                CorsCredentialsMode::AllowCredentials,
            ] {
                assert_eq!(
                    validate_cors_policy_with_mode(bad_cors, mode),
                    Err(CsrfError::UntrustedOrigin),
                    "expected CORS policy to reject {bad_cors:?} (mode={mode:?})"
                );
            }
        }
    }

    #[test]
    fn length_prefixed_hmac_prevents_boundary_confusion() {
        let mgr = CsrfTokenManager::try_new(b"csrf-hmac-master-secret-32-bytes".to_vec()).unwrap();
        let nonce_bytes = [0xAB; 16];
        let tok_a = mgr
            .issue_token_with_nonce("sess:1", CsrfOutboundNonce::from_bytes(nonce_bytes))
            .unwrap();
        let tok_b = mgr
            .issue_token_with_nonce("sess", CsrfOutboundNonce::from_bytes(nonce_bytes))
            .unwrap();
        assert_ne!(tok_a.as_str(), tok_b.as_str());
        assert!(
            mgr.verify_double_submit("sess:1", tok_a.as_str(), tok_a.as_str())
                .is_ok()
        );
        assert_eq!(
            mgr.verify_double_submit("sess", tok_a.as_str(), tok_a.as_str()),
            Err(CsrfError::InvalidSignature)
        );
    }

    #[test]
    fn missing_sec_fetch_site_on_post_requires_origin_fallback() {
        let allowed = AllowedOriginSet::try_new(&["https://app.example.com"]).unwrap();

        // Raw verify_fetch_metadata fails closed on POST when Sec-Fetch-Site is absent
        assert_eq!(
            verify_fetch_metadata("POST", None, None),
            Err(CsrfError::FetchMetadataBlocked)
        );
        assert!(verify_fetch_metadata("GET", None, None).is_ok());

        // Fallback helper routes missing Sec-Fetch-Site on POST to strict Origin verification
        assert!(
            verify_fetch_metadata_or_origin(
                "POST",
                None,
                None,
                Some("https://app.example.com"),
                None,
                &allowed
            )
            .is_ok()
        );
        assert_eq!(
            verify_fetch_metadata_or_origin("POST", None, None, None, None, &allowed),
            Err(CsrfError::UntrustedOrigin)
        );
        assert_eq!(
            verify_fetch_metadata_or_origin(
                "POST",
                None,
                None,
                Some("https://evil.example"),
                None,
                &allowed
            ),
            Err(CsrfError::UntrustedOrigin)
        );
        // Present cross-site Sec-Fetch-Site is always blocked even if Origin header is supplied
        assert_eq!(
            verify_fetch_metadata_or_origin(
                "POST",
                Some("cross-site"),
                Some("cors"),
                Some("https://app.example.com"),
                None,
                &allowed
            ),
            Err(CsrfError::FetchMetadataBlocked)
        );
    }

    #[test]
    fn sec_fetch_site_none_allows_safe_methods_and_requires_origin_for_mutations() {
        let allowed = AllowedOriginSet::try_new(&["https://app.example.com"]).unwrap();

        // Safe methods with Sec-Fetch-Site: none succeed in both helpers
        for safe in ["GET", "HEAD", "OPTIONS"] {
            assert!(verify_fetch_metadata(safe, Some("none"), Some("navigate")).is_ok());
            assert!(verify_fetch_metadata(safe, Some("none"), None).is_ok());
            assert!(
                verify_fetch_metadata_or_origin(
                    safe,
                    Some("none"),
                    Some("navigate"),
                    None,
                    None,
                    &allowed
                )
                .is_ok()
            );
        }

        // Mutating methods with Sec-Fetch-Site: none fail closed in verify_fetch_metadata
        // and fall through to strict Origin/Referer validation in verify_fetch_metadata_or_origin
        for mutating in ["POST", "PUT", "PATCH", "DELETE"] {
            assert_eq!(
                verify_fetch_metadata(mutating, Some("none"), None),
                Err(CsrfError::FetchMetadataBlocked),
                "expected verify_fetch_metadata to block {mutating} with Sec-Fetch-Site: none"
            );
            assert_eq!(
                verify_fetch_metadata_or_origin(mutating, Some("none"), None, None, None, &allowed),
                Err(CsrfError::UntrustedOrigin),
                "expected missing Origin on {mutating} + Sec-Fetch-Site: none to be rejected"
            );
            assert_eq!(
                verify_fetch_metadata_or_origin(
                    mutating,
                    Some("none"),
                    None,
                    Some("https://evil.example"),
                    None,
                    &allowed
                ),
                Err(CsrfError::UntrustedOrigin),
                "expected evil Origin on {mutating} + Sec-Fetch-Site: none to be rejected"
            );
            assert!(
                verify_fetch_metadata_or_origin(
                    mutating,
                    Some("none"),
                    None,
                    Some("https://app.example.com"),
                    None,
                    &allowed
                )
                .is_ok(),
                "expected allowed Origin on {mutating} + Sec-Fetch-Site: none to succeed"
            );
            assert!(
                verify_fetch_metadata_or_origin(
                    mutating,
                    Some("none"),
                    None,
                    None,
                    Some("https://app.example.com/settings"),
                    &allowed
                )
                .is_ok(),
                "expected allowed Referer fallback on {mutating} + Sec-Fetch-Site: none to succeed"
            );
        }
    }

    #[test]
    fn origin_and_cors_reject_leading_zero_and_signed_ports() {
        let allowed = AllowedOriginSet::try_new(&[
            "https://app.example.com:443",
            "http://app.example.com:80",
            "https://[::1]:443",
        ])
        .unwrap();

        for bad_origin in [
            "https://app.example.com:0443",
            "http://app.example.com:00080",
            "https://app.example.com:+443",
            "https://[::1]:0443",
            "https://[::1]:00080",
        ] {
            assert_eq!(
                validate_origin_or_referer(Some(bad_origin), None, &allowed),
                Err(CsrfError::UntrustedOrigin),
                "expected Origin {bad_origin:?} to be rejected"
            );
            assert_eq!(
                validate_origin_or_referer(None, Some(&format!("{bad_origin}/settings")), &allowed),
                Err(CsrfError::UntrustedOrigin),
                "expected Referer {bad_origin:?} to be rejected"
            );
            assert_eq!(
                validate_cors_policy_with_mode(bad_origin, CorsCredentialsMode::AllowCredentials),
                Err(CsrfError::UntrustedOrigin),
                "expected CORS origin {bad_origin:?} to be rejected"
            );
        }

        // Canonical ports remain accepted
        assert!(
            validate_cors_policy_with_mode(
                "https://app.example.com:443",
                CorsCredentialsMode::AllowCredentials
            )
            .is_ok()
        );
        assert!(
            validate_cors_policy_with_mode(
                "https://[::1]:443",
                CorsCredentialsMode::AllowCredentials
            )
            .is_ok()
        );
    }

    #[test]
    fn origin_matches_canonical_ipv6_and_rejects_bad_dns_labels_and_stray_brackets() {
        let allowed =
            AllowedOriginSet::try_new(&["https://[2001:db8::1]", "http://[::1]:80"]).unwrap();

        assert!(validate_origin_or_referer(Some("https://[2001:db8::01]"), None, &allowed).is_ok());
        assert!(
            validate_origin_or_referer(
                None,
                Some("https://[2001:0db8:0000:0000:0000:0000:0000:0001]:443/settings"),
                &allowed
            )
            .is_ok()
        );
        assert!(
            validate_origin_or_referer(Some("http://[0:0:0:0:0:0:0:1]"), None, &allowed).is_ok()
        );
        // Scheme mismatch must still fail
        assert_eq!(
            validate_origin_or_referer(Some("http://[2001:db8::1]"), None, &allowed),
            Err(CsrfError::UntrustedOrigin)
        );

        let overlong_label = format!("https://{}.example.com", "a".repeat(64));
        for bad in [
            "https://-bad.example.com",
            "https://bad-.example.com",
            "https://a..example.com",
            "https://app[1].example.com",
            "https://app.example.com]",
            "https://[2001:db8::1]]",
            overlong_label.as_str(),
        ] {
            assert_eq!(
                AllowedOriginSet::try_new(&[bad]),
                Err(CsrfError::UntrustedOrigin),
                "expected bad Origin to be rejected at AllowedOriginSet construction: {bad}"
            );
            assert_eq!(
                validate_origin_or_referer(Some(bad), None, &allowed),
                Err(CsrfError::UntrustedOrigin),
                "expected bad Origin to be rejected: {bad}"
            );
            assert_eq!(
                validate_cors_policy_with_mode(bad, CorsCredentialsMode::AllowCredentials),
                Err(CsrfError::UntrustedOrigin),
                "expected bad CORS origin to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn allowed_origin_set_try_new_validates_entries_once_and_rejects_malformed() {
        let set = AllowedOriginSet::try_new(&[
            "https://app.example.com",
            "https://admin.example.com:8443",
        ])
        .unwrap();
        assert_eq!(set.len(), 2);
        assert!(!set.is_empty());

        let empty = AllowedOriginSet::try_new(&[]).unwrap();
        assert!(empty.is_empty());
        assert_eq!(
            validate_origin_or_referer(Some("https://app.example.com"), None, &empty),
            Err(CsrfError::UntrustedOrigin)
        );

        for invalid in [
            "",
            "null",
            "NULL",
            "https://app.example.com/",
            "https://app.example.com/path",
            "javascript:alert(1)",
        ] {
            assert_eq!(
                AllowedOriginSet::try_new(&[invalid]),
                Err(CsrfError::UntrustedOrigin),
                "AllowedOriginSet::try_new must reject {invalid:?}"
            );
        }
    }
}
