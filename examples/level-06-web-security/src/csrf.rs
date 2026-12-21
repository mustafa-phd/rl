//! دفاعات CSRF المتعددة الطبقات، `Fetch Metadata`، `CORS`، و Clickjacking (الدرس 6.3).
//!
//! يضمّ هذا النموذج:
//! - [`CsrfTokenManager`]: رموز Double-Submit Cookie موقّعة بـ HMAC-SHA256 ومربوطة بـ `session_id`
//!   ومولَّدة عبر CSPRNG (`getrandom`) مع تحقق ثابت الزمن.
//! - [`verify_fetch_metadata`]: سياسة `Sec-Fetch-Site` و `Sec-Fetch-Mode` ضد الطلبات العابرة للمواقع.
//! - [`validate_origin_or_referer`] و [`validate_cors_policy`]: قائمة سماح صارمة للأصل
//!   ورفض `null` ورفض فخ `*` مع `credentials: true`.
//! - [`require_json_content_type`] و [`SecurityHeaders`]: منع `text/plain` JSON CSRF
//!   وترويسات منع Clickjacking و MIME sniffing.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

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
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CsrfTokenManager {
    secret: Vec<u8>,
}

impl CsrfTokenManager {
    /// ينشئ مدير رموز بمفتاح سري (يرفض الإصدار والتحقق إذا قلّ الطول عن 32 بايت).
    pub fn new(secret: Vec<u8>) -> Self {
        Self { secret }
    }

    /// ينشئ مدير رموز مع التحقق الفوري من أن طول المفتاح السري لا يقل عن 32 بايت.
    pub fn try_new(secret: Vec<u8>) -> Result<Self, CsrfError> {
        if secret.len() < MIN_CSRF_SECRET_LEN {
            return Err(CsrfError::WeakSecret);
        }
        Ok(Self { secret })
    }

    /// يولّد رمز CSRF جديدًا مربوطًا بالجلسة بصيغة `<nonce_hex>.<mac_hex>` باستخدام CSPRNG.
    pub fn issue_token(&self, session_id: &str) -> Result<String, CsrfError> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| CsrfError::RngFailed)?;
        self.issue_token_with_nonce(session_id, &nonce)
    }

    /// يولّد رمز CSRF بنونس محدد (مفيد للاختبارات الحتمية).
    pub fn issue_token_with_nonce(
        &self,
        session_id: &str,
        nonce: &[u8; 16],
    ) -> Result<String, CsrfError> {
        let nonce_hex = hex_encode(nonce);
        let mac = self.compute_mac(session_id, &nonce_hex)?;
        Ok(format!("{nonce_hex}.{}", hex_encode(&mac)))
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
        if parts.next().is_some()
            || nonce_hex.len() != 32
            || !nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
            || provided_mac_hex.len() != 64
        {
            return Err(CsrfError::MalformedToken);
        }

        let provided_mac = hex_decode(provided_mac_hex).ok_or(CsrfError::MalformedToken)?;
        let expected_mac = self.compute_mac(session_id, nonce_hex)?;

        let mac_ok: bool = expected_mac.as_slice().ct_eq(&provided_mac).into();
        if !mac_ok {
            return Err(CsrfError::InvalidSignature);
        }
        Ok(())
    }

    fn compute_mac(&self, session_id: &str, nonce_hex: &str) -> Result<[u8; 32], CsrfError> {
        if self.secret.len() < MIN_CSRF_SECRET_LEN {
            return Err(CsrfError::WeakSecret);
        }
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).map_err(|_| CsrfError::InvalidSignature)?;
        mac.update(session_id.as_bytes());
        mac.update(b":");
        mac.update(nonce_hex.as_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

/// يتحقق من ترويسات `Fetch Metadata` (`Sec-Fetch-Site` و `Sec-Fetch-Mode`) للطلبات الواردة.
///
/// - يسمح دائمًا بـ `same-origin` و `none` (دخول مباشر من شريط العنوان).
/// - يسمح بالتنقل الآمن عبر المواقع (`GET`/`HEAD` مع `Sec-Fetch-Mode: navigate`).
/// - يرفض الطلبات المغيِّرة للحالة القادمة من `cross-site` أو `same-site` غير الموثوق.
pub fn verify_fetch_metadata(
    method: &str,
    sec_fetch_site: Option<&str>,
    sec_fetch_mode: Option<&str>,
) -> Result<(), CsrfError> {
    let is_safe_method = matches!(method, "GET" | "HEAD" | "OPTIONS");
    let Some(site) = sec_fetch_site else {
        // عند غياب الترويسة في متصفح قديم: اسمح بالطرق الآمنة فقط واطلب دفاعات CSRF الأخرى للمغيِّرة.
        return if is_safe_method {
            Ok(())
        } else {
            Err(CsrfError::FetchMetadataBlocked)
        };
    };

    match site {
        "same-origin" | "none" => Ok(()),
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

/// يتحقق من ترويسة `Origin` (أو `Referer` احتياطيًا) مقابل قائمة سماح صارمة.
///
/// يرفض `Origin: null` وأي أصل غير مطابق حرفيًا لقائمة السماح.
pub fn validate_origin_or_referer(
    origin: Option<&str>,
    referer: Option<&str>,
    allowed_origins: &[&str],
) -> Result<(), CsrfError> {
    let candidate = if let Some(o) = origin {
        if o.eq_ignore_ascii_case("null") {
            return Err(CsrfError::UntrustedOrigin);
        }
        parse_bare_origin(o)
    } else if let Some(r) = referer {
        extract_origin(r)
    } else {
        None
    };

    let Some(extracted) = candidate else {
        return Err(CsrfError::UntrustedOrigin);
    };

    if allowed_origins
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&extracted))
    {
        Ok(())
    } else {
        Err(CsrfError::UntrustedOrigin)
    }
}

fn parse_bare_origin(origin: &str) -> Option<String> {
    let extracted = extract_origin(origin)?;
    if extracted == origin {
        Some(extracted)
    } else {
        None
    }
}

fn extract_origin(url: &str) -> Option<String> {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) || url.contains('\\') {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    if !matches!(scheme, "https" | "http") || rest.is_empty() {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() || port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
    }
    Some(format!("{scheme}://{authority}"))
}

/// يمنع خطأ تهيئة CORS الكارثي: الأصل الفارغ أو المحتوي على أحرف تحكم، أو `Access-Control-Allow-Origin: *` أو `null` مع `Allow-Credentials: true`.
pub fn validate_cors_policy(allow_origin: &str, allow_credentials: bool) -> Result<(), CsrfError> {
    let trimmed = allow_origin.trim();
    if trimmed.is_empty() || allow_origin.chars().any(char::is_control) {
        return Err(CsrfError::UntrustedOrigin);
    }
    if allow_credentials && (trimmed == "*" || trimmed.eq_ignore_ascii_case("null")) {
        return Err(CsrfError::InsecureCorsWildcardWithCredentials);
    }
    Ok(())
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

/// باني ترويسات الحماية ضد Clickjacking و MIME Sniffing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityHeaders {
    headers: Vec<(&'static str, &'static str)>,
}

impl SecurityHeaders {
    /// المجموعة الصارمة القياسية لمنع تضمين الصفحة داخل `<iframe>` ومنع تخمين نوع المحتوى.
    pub fn strict_default() -> Self {
        Self {
            headers: vec![
                ("Content-Security-Policy", "frame-ancestors 'none'"),
                ("X-Frame-Options", "DENY"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ],
        }
    }

    /// يعيد قائمة أزواج `(Header-Name, Header-Value)`.
    pub fn as_slice(&self) -> &[(&'static str, &'static str)] {
        &self.headers
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (chunks, _) = bytes.as_chunks::<2>();
    for &[hi_b, lo_b] in chunks {
        let hi = from_hex_digit(hi_b)?;
        let lo = from_hex_digit(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_submit_csrf_binds_token_to_session() {
        let mgr = CsrfTokenManager::new(b"csrf-hmac-master-secret-32-bytes".to_vec());
        let token = mgr.issue_token("sess-alpha").unwrap();

        assert!(mgr
            .verify_double_submit("sess-alpha", &token, &token)
            .is_ok());
        // Session fixation / cross-session replay fails
        assert_eq!(
            mgr.verify_double_submit("sess-beta", &token, &token),
            Err(CsrfError::InvalidSignature)
        );
        // Header mismatch fails
        assert_eq!(
            mgr.verify_double_submit("sess-alpha", &token, "forged.token"),
            Err(CsrfError::TokenMismatch)
        );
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
        let allowed = ["https://app.example.com"];
        assert!(
            validate_origin_or_referer(Some("https://app.example.com"), None, &allowed).is_ok()
        );
        assert!(validate_origin_or_referer(
            None,
            Some("https://app.example.com/settings/profile"),
            &allowed
        )
        .is_ok());
        assert_eq!(
            validate_origin_or_referer(Some("null"), None, &allowed),
            Err(CsrfError::UntrustedOrigin)
        );
        assert_eq!(
            validate_origin_or_referer(Some("https://evil.example"), None, &allowed),
            Err(CsrfError::UntrustedOrigin)
        );

        assert_eq!(
            validate_cors_policy("*", true),
            Err(CsrfError::InsecureCorsWildcardWithCredentials)
        );
        assert_eq!(
            validate_cors_policy(" null ", true),
            Err(CsrfError::InsecureCorsWildcardWithCredentials)
        );
        assert!(validate_cors_policy("https://app.example.com", true).is_ok());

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
        assert!(headers
            .as_slice()
            .contains(&("Content-Security-Policy", "frame-ancestors 'none'")));
        assert!(headers.as_slice().contains(&("X-Frame-Options", "DENY")));
        assert!(headers
            .as_slice()
            .contains(&("X-Content-Type-Options", "nosniff")));
    }

    #[test]
    fn csrf_rejects_short_secrets_and_non_hex_nonce() {
        assert!(CsrfTokenManager::try_new(b"short".to_vec()).is_err());
        let weak_mgr = CsrfTokenManager::new(b"too-short-secret".to_vec());
        assert_eq!(weak_mgr.issue_token("sess-1"), Err(CsrfError::WeakSecret));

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
        let allowed = ["https://app.example.com", "https://app.example.com:8443"];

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
            for allow_credentials in [false, true] {
                assert_eq!(
                    validate_cors_policy(bad_origin, allow_credentials),
                    Err(CsrfError::UntrustedOrigin),
                    "expected CORS policy to reject {bad_origin:?} (allow_credentials={allow_credentials})"
                );
            }
        }
        assert!(validate_cors_policy("*", false).is_ok());
        assert!(validate_cors_policy("https://app.example.com", false).is_ok());
    }
}
