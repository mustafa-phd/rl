//! التمرين 12 (درس 5.4): القوالب الآمنة (`HTML Auto-Escaping`)، رفع الملفات بالبايتات السحرية
//! (`Magic Bytes`)، والجلسات الخادمية وتدوير معرّف الجلسة ضد تثبيت الجلسة (`Session Fixation`).
//!
//! يعمل هذا المختبر بصفر تبعيات خارجية وتحت `#![forbid(unsafe_code)]`، ويقابل الوحدات المرجعية
//! في `examples/level-05-web-db/src/{templates.rs,uploads.rs,sessions.rs}`.

use std::collections::HashMap;
use std::fmt;

// ============================================================================
// القسم 1: تهريب HTML التلقائي ومنع XSS في القوالب
// ============================================================================

/// يهرّب المحارف الخاصة في HTML (`&`, `<`, `>`, `"`, `'`) إلى كياناتها القياسية لمنع حقن `XSS`.
///
/// المواصفة السلوكية:
/// - `&` -> `&amp;`، `<` -> `&lt;`، `>` -> `&gt;`، `"` -> `&quot;`، `'` -> `&#x27;`.
/// - تبقى بقية المحارف (بما فيها العربية وUTF-8) كما هي دون تغيير.
pub fn escape_html_text(_input: &str) -> String {
    todo!("نفّذ escape_html_text لتهريب محارف HTML الخمسة الخاصة")
}

/// غلاف نوع محروس (`Newtype`) يضمن أن النص الداخلي مُهرَّب بالفعل قبل إدراجه في HTML.
///
/// محاولة بناء الحقل الداخلي مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0423`):
/// ```compile_fail,E0423
/// use ex_05_web_db::web_forms::HtmlSafeText;
///
/// fn bypass() -> HtmlSafeText {
///     HtmlSafeText(String::from("<script>alert(1)</script>"))
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlSafeText(String);

impl HtmlSafeText {
    /// يهرّب النص الخام تلقائيًا عبر [`escape_html_text`] ويغلّفه في [`HtmlSafeText`].
    pub fn from_raw(_raw: &str) -> Self {
        todo!("أنشئ HtmlSafeText بتهريب النص الخام تلقائيًا")
    }

    /// يعيد شريحة النص المُهرَّب الآمن.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HtmlSafeText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// يصيّر بطاقة ملف شخصي HTML مع تهريب تلقائي لاسم العرض والسيرة الذاتية.
///
/// الصيغة المطلوبة بالضبط:
/// `<div class="profile" data-name="{safe_name}"><h2>{safe_name}</h2><p>{safe_bio}</p></div>`
pub fn render_profile_badge(_display_name: &str, _bio: &str) -> String {
    todo!("صيّر بطاقة HTML باستخدام HtmlSafeText لكل من الاسم والسيرة")
}

// ============================================================================
// القسم 2: التحقق من رفع الملفات (السقف + اسم الملف + البايتات السحرية + MIME)
// ============================================================================

/// السقف الأقصى لطول اسم الملف الآمن بالبايتات.
pub const MAX_UPLOAD_FILENAME_LEN: usize = 128;

/// أنواع MIME المعترف بها بناءً على البايتات السحرية الفعلية لا الامتداد.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MagicMime {
    Png,
    Jpeg,
    Pdf,
    Webp,
}

impl MagicMime {
    /// يعيد سلسلة MIME القياسية المقابلة للنوع.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Pdf => "application/pdf",
            Self::Webp => "image/webp",
        }
    }

    /// يكشف نوع الملف من البايتات السحرية الفعلية فقط:
    /// - PNG: `\x89PNG\r\n\x1a\n`
    /// - JPEG: `[0xFF, 0xD8, 0xFF]`
    /// - PDF: `%PDF-`
    /// - WebP: طول `>= 12` مع `RIFF` في `[0..4]` و`WEBP` في `[8..12]`
    pub fn sniff(_bytes: &[u8]) -> Option<Self> {
        todo!("اكشف نوع الملف من البايتات السحرية الفعلية")
    }
}

/// أخطاء التحقق من رفع الملفات.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadError {
    EmptyPayload,
    PayloadTooLarge { actual: usize, max: usize },
    InvalidFilename,
    UnsupportedMagicBytes,
    DisallowedMime { detected: &'static str },
    ContentTypeMismatch { detected: &'static str },
}

/// سياسة قبول الملفات المرفوعة (بحقول خاصة لضمان الثوابت).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadGuardPolicy {
    max_bytes: usize,
    allowed: Vec<MagicMime>,
}

impl UploadGuardPolicy {
    /// ينشئ سياسة رفع ملفات بسقف حجم وقائمة بيضاء لأنواع MIME المسموحة.
    pub fn new(max_bytes: usize, allowed: &[MagicMime]) -> Self {
        Self {
            max_bytes,
            allowed: allowed.to_vec(),
        }
    }

    /// يعيد الحد الأقصى لحجم الملف بالبايتات.
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// يعيد القائمة البيضاء للأنواع المسموحة.
    pub fn allowed(&self) -> &[MagicMime] {
        &self.allowed
    }
}

/// ملف مرفوع اجتاز جميع بوابات التحقق.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedFile<'a> {
    filename: &'a str,
    mime: MagicMime,
    bytes: &'a [u8],
}

impl<'a> ValidatedFile<'a> {
    /// يعيد اسم الملف الآمن.
    pub const fn filename(&self) -> &'a str {
        self.filename
    }

    /// يعيد النوع المكتشف من البايتات السحرية.
    pub const fn mime(&self) -> MagicMime {
        self.mime
    }

    /// يعيد بايتات الملف المحقَّقة.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// يتحقق من سلامة اسم الملف ضد اجتياز المسار (`Path Traversal`):
/// غير فارغ، طوله `<= MAX_UPLOAD_FILENAME_LEN`، لا يبدأ بـ `.`، خالٍ من `..` و`/` و`\`،
/// ومكوَّن فقط من أحرف وأرقام ASCII أو `.` أو `-` أو `_`.
pub fn sanitize_upload_filename(_filename: &str) -> Result<&str, UploadError> {
    todo!("تحقق من سلامة اسم الملف ضد Path Traversal")
}

/// يتحقق من ملف مرفوع بالترتيب الإلزامي:
/// 1. رفض الحمولة الفارغة (`EmptyPayload`) أو المتجاوزة لـ `policy.max_bytes()` (`PayloadTooLarge`).
/// 2. تعقيم اسم الملف عبر [`sanitize_upload_filename`].
/// 3. كشف البايتات السحرية عبر [`MagicMime::sniff`] والتحقق من وجود النوع في `policy.allowed()`.
/// 4. إذا وُجدت ترويسة `declared_content_type`، تحقق من مطابقة نوعها الأساسي (قبل `;`) للنوع المكتشف دون حساسية لحالة الأحرف.
pub fn validate_upload_payload<'a>(
    _filename: &'a str,
    _declared_content_type: Option<&str>,
    _bytes: &'a [u8],
    _policy: &UploadGuardPolicy,
) -> Result<ValidatedFile<'a>, UploadError> {
    todo!("نفّذ بوابات التحقق الأربع لرفع الملفات وفق الترتيب الإلزامي")
}

// ============================================================================
// القسم 3: الجلسات الخادمية وتدوير معرّف الجلسة (`Session Fixation Defense`)
// ============================================================================

/// سياسة `SameSite` لملف تعريف ارتباط الجلسة (تستبعد `None` افتراضيًا لحماية CSRF).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieSameSite {
    Lax,
    Strict,
}

impl CookieSameSite {
    /// التمثيل النصي لسمة `SameSite`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
        }
    }
}

/// أخطاء سياسة ملف تعريف الارتباط ومخزن الجلسات الخادمي.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStoreError {
    InvalidCookiePolicy,
    EmptySubject,
    InvalidSessionId,
    UnknownSession,
    Expired,
}

/// سياسة ملف تعريف ارتباط جلسة محصّنة (بحقول خاصة ومُنشئ مُحقَّق).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCookiePolicy {
    name: String,
    same_site: CookieSameSite,
    secure: bool,
    ttl_secs: u64,
}

impl SessionCookiePolicy {
    /// ينشئ سياسة ملف تعريف ارتباط جلسة بعد التحقق من:
    /// - اسم غير فارغ يحتوي فقط على أحرف/أرقام ASCII أو `-` أو `_`.
    /// - `ttl_secs > 0`.
    /// - إذا بدأ الاسم بـ `"__Host-"` فيجب أن يكون `secure == true`.
    pub fn try_new(
        _name: &str,
        _same_site: CookieSameSite,
        _secure: bool,
        _ttl_secs: u64,
    ) -> Result<Self, SessionStoreError> {
        todo!("تحقق من قواعد اسم الكوكي وبادئة __Host- وttl_secs")
    }

    /// يعيد اسم ملف تعريف الارتباط.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// يعيد مدة الصلاحية بالثواني.
    pub const fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    /// يبني ترويسة `Set-Cookie` تتضمن `Path=/; HttpOnly` و`; Secure` عند التفعيل و`SameSite` و`Max-Age`.
    pub fn format_set_cookie(&self, _session_id: &str) -> String {
        todo!("نسّق ترويسة Set-Cookie بالسمات الأمنية المطلوبة")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionEntry {
    subject: String,
    expires_at_unix: u64,
}

/// مخزن جلسات خادمي يفرض تدوير معرّف الجلسة عند تسجيل الدخول لمنع `Session Fixation`.
#[derive(Debug)]
pub struct ServerSessionStore {
    ttl_secs: u64,
    entries: HashMap<String, SessionEntry>,
}

impl ServerSessionStore {
    /// ينشئ مخزن جلسات خادمي فارغ بمدة صلاحية `ttl_secs` (تُضبط على `1` كحد أدنى).
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            ttl_secs: ttl_secs.max(1),
            entries: HashMap::new(),
        }
    }

    /// يعيد عدد الجلسات النشطة المخزَّنة حاليًا.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// ينشئ جلسة جديدة للمستخدم `subject` بمعرّف `session_id` (بطول لا يقل عن 16 بايت ASCII غير فارغ)
    /// وتاريخ انتهاء `now_unix.saturating_add(self.ttl_secs)`.
    pub fn create_session(
        &mut self,
        _session_id: &str,
        _subject: &str,
        _now_unix: u64,
    ) -> Result<(), SessionStoreError> {
        let _ = (&mut self.entries, self.ttl_secs);
        todo!("أنشئ جلسة خادمية جديدة بعد التحقق من subject وsession_id")
    }

    /// يتحقق من وجود `session_id` وعدم انتهاء صلاحيتها (`now_unix < expires_at_unix`) ويعيد اسم المستخدم.
    pub fn verify_session(
        &self,
        _session_id: &str,
        _now_unix: u64,
    ) -> Result<&str, SessionStoreError> {
        let _ = &self.entries;
        todo!("تحقق من صلاحية الجلسة وأعد subject")
    }

    /// يدوّر معرّف الجلسة عند تسجيل الدخول أو ترقية الصلاحيات:
    /// يتحقق من صلاحية `old_id`، يحذفها فورًا من المخزن، ثم ينشئ جلسة جديدة بـ `new_id`
    /// (رافضًا إعادة استخدام نفس المعرّف أو معرّف جديد قصير/موجود مسبقًا).
    pub fn rotate_session(
        &mut self,
        _old_id: &str,
        _new_id: &str,
        _now_unix: u64,
    ) -> Result<(), SessionStoreError> {
        let _ = (&mut self.entries, self.ttl_secs);
        todo!("احذف المعرّف القديم فورًا وأصدر معرّفًا جديدًا لنفس المستخدم لمنع Session Fixation")
    }

    /// يلغي الجلسة فورًا عند تسجيل الخروج.
    pub fn revoke_session(&mut self, _session_id: &str) -> Result<(), SessionStoreError> {
        let _ = &mut self.entries;
        todo!("احذف الجلسة من المخزن وأعد UnknownSession إذا لم تكن موجودة")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escaping_neutralizes_xss_vectors_in_text_and_attributes() {
        assert_eq!(
            escape_html_text(r#"<script>alert("x" & 'y')</script>"#),
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#x27;y&#x27;)&lt;/script&gt;"
        );
        assert_eq!(escape_html_text("مرحبا Rust 2024"), "مرحبا Rust 2024");

        let safe = HtmlSafeText::from_raw(r#"<img src="x" onerror='boom'> & أمين"#);
        assert_eq!(
            safe.as_str(),
            "&lt;img src=&quot;x&quot; onerror=&#x27;boom&#x27;&gt; &amp; أمين"
        );
        assert_eq!(format!("{safe}"), safe.as_str());

        let badge = render_profile_badge(r#"Ali" onclick="evil()"#, "<b>Rust</b>");
        assert_eq!(
            badge,
            "<div class=\"profile\" data-name=\"Ali&quot; onclick=&quot;evil()\"><h2>Ali&quot; onclick=&quot;evil()</h2><p>&lt;b&gt;Rust&lt;/b&gt;</p></div>"
        );
    }

    #[test]
    fn upload_validation_enforces_size_magic_bytes_mime_and_filename() {
        assert_eq!(
            MagicMime::sniff(b"\x89PNG\r\n\x1a\nIHDR"),
            Some(MagicMime::Png)
        );
        assert_eq!(
            MagicMime::sniff(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some(MagicMime::Jpeg)
        );
        assert_eq!(MagicMime::sniff(b"%PDF-1.7\n"), Some(MagicMime::Pdf));
        assert_eq!(
            MagicMime::sniff(b"RIFF\x24\x00\x00\x00WEBP"),
            Some(MagicMime::Webp)
        );
        assert_eq!(MagicMime::sniff(b"RIFF\x24\x00\x00\x00WAVE"), None);
        assert_eq!(MagicMime::sniff(b"RIFF\x00\x00WEB"), None);
        assert_eq!(MagicMime::sniff(b"<html>not an image</html>"), None);

        let policy = UploadGuardPolicy::new(64, &[MagicMime::Png, MagicMime::Pdf]);
        let png = b"\x89PNG\r\n\x1a\nIHDR";
        let ok = validate_upload_payload(
            "avatar_01.png",
            Some("IMAGE/PNG; charset=binary"),
            png,
            &policy,
        )
        .unwrap();
        assert_eq!(ok.mime(), MagicMime::Png);
        assert_eq!(ok.filename(), "avatar_01.png");
        assert_eq!(ok.bytes(), png);

        let ok_no_header =
            validate_upload_payload("doc-1.pdf", None, b"%PDF-1.7", &policy).unwrap();
        assert_eq!(ok_no_header.mime(), MagicMime::Pdf);

        assert_eq!(
            validate_upload_payload("empty.png", Some("image/png"), b"", &policy),
            Err(UploadError::EmptyPayload)
        );
        assert_eq!(
            validate_upload_payload("huge.png", Some("image/png"), &[0u8; 65], &policy),
            Err(UploadError::PayloadTooLarge {
                actual: 65,
                max: 64
            })
        );
        for bad_name in [
            "",
            ".hidden.png",
            "../evil.png",
            "dir/evil.png",
            r"dir\evil.png",
            "bad name.png",
            "ملف.png",
            &"a".repeat(MAX_UPLOAD_FILENAME_LEN + 1),
        ] {
            assert_eq!(
                validate_upload_payload(bad_name, Some("image/png"), png, &policy),
                Err(UploadError::InvalidFilename),
                "filename {bad_name:?} must be rejected"
            );
        }
        assert_eq!(
            validate_upload_payload("script.png", Some("image/png"), b"<svg/>", &policy),
            Err(UploadError::UnsupportedMagicBytes)
        );
        assert_eq!(
            validate_upload_payload(
                "photo.jpg",
                Some("image/jpeg"),
                &[0xFF, 0xD8, 0xFF, 0xE0],
                &policy,
            ),
            Err(UploadError::DisallowedMime {
                detected: "image/jpeg"
            })
        );
        assert_eq!(
            validate_upload_payload("doc.pdf", Some("image/png"), b"%PDF-1.7", &policy),
            Err(UploadError::ContentTypeMismatch {
                detected: "application/pdf"
            })
        );
    }

    #[test]
    fn session_cookie_policy_enforces_host_prefix_and_security_flags() {
        for bad_name in ["", "bad name", "sid;evil", "sid=1", "جلسة"] {
            assert_eq!(
                SessionCookiePolicy::try_new(bad_name, CookieSameSite::Lax, true, 600),
                Err(SessionStoreError::InvalidCookiePolicy),
                "cookie name {bad_name:?} must be rejected"
            );
        }
        assert_eq!(
            SessionCookiePolicy::try_new("__Host-sid", CookieSameSite::Lax, false, 600),
            Err(SessionStoreError::InvalidCookiePolicy)
        );
        assert_eq!(
            SessionCookiePolicy::try_new("sid", CookieSameSite::Strict, true, 0),
            Err(SessionStoreError::InvalidCookiePolicy)
        );

        let host_policy =
            SessionCookiePolicy::try_new("__Host-sid", CookieSameSite::Lax, true, 1800).unwrap();
        let host_header = host_policy.format_set_cookie("opaque_token_123456");
        assert!(host_header.starts_with("__Host-sid=opaque_token_123456;"));
        assert!(host_header.contains("Path=/"));
        assert!(host_header.contains("HttpOnly"));
        assert!(host_header.contains("Secure"));
        assert!(host_header.contains("SameSite=Lax"));
        assert!(host_header.contains("Max-Age=1800"));

        let dev_policy =
            SessionCookiePolicy::try_new("dev_sid", CookieSameSite::Strict, false, 900).unwrap();
        let dev_header = dev_policy.format_set_cookie("opaque_token_dev_01");
        assert!(dev_header.starts_with("dev_sid=opaque_token_dev_01;"));
        assert!(dev_header.contains("Path=/"));
        assert!(dev_header.contains("HttpOnly"));
        assert!(!dev_header.contains("Secure"));
        assert!(dev_header.contains("SameSite=Strict"));
        assert!(dev_header.contains("Max-Age=900"));
    }

    #[test]
    fn server_session_store_rotates_revokes_and_enforces_error_paths() {
        let mut store = ServerSessionStore::new(300);
        let old_id = "sid_before_login_0001";
        let new_id = "sid_after_login_0002";
        let other_id = "sid_other_user_0003";

        // create_session error paths
        assert_eq!(
            store.create_session(old_id, "", 1_000),
            Err(SessionStoreError::EmptySubject)
        );
        assert_eq!(
            store.create_session(old_id, "   ", 1_000),
            Err(SessionStoreError::EmptySubject)
        );
        assert_eq!(
            store.create_session("short_id_15byte", "ali", 1_000),
            Err(SessionStoreError::InvalidSessionId)
        );
        assert_eq!(
            store.create_session("sid_non_ascii_مفتاح", "ali", 1_000),
            Err(SessionStoreError::InvalidSessionId)
        );
        assert_eq!(
            store.create_session("sid with spaces 001", "ali", 1_000),
            Err(SessionStoreError::InvalidSessionId)
        );

        store.create_session(old_id, "ali", 1_000).unwrap();
        store.create_session(other_id, "sara", 1_000).unwrap();
        assert_eq!(store.len(), 2);
        assert_eq!(store.verify_session(old_id, 1_100), Ok("ali"));

        // rotate_session error paths
        assert_eq!(
            store.rotate_session("sid_missing_unknown1", new_id, 1_100),
            Err(SessionStoreError::UnknownSession)
        );
        assert_eq!(
            store.rotate_session(old_id, old_id, 1_100),
            Err(SessionStoreError::InvalidSessionId)
        );
        assert_eq!(
            store.rotate_session(old_id, "too_short", 1_100),
            Err(SessionStoreError::InvalidSessionId)
        );
        assert_eq!(
            store.rotate_session(old_id, other_id, 1_100),
            Err(SessionStoreError::InvalidSessionId)
        );
        assert_eq!(
            store.rotate_session(old_id, new_id, 1_300),
            Err(SessionStoreError::Expired)
        );

        // التدوير الصحيح يحذف المعرّف القديم فورًا ويصدر الجديد
        store.rotate_session(old_id, new_id, 1_100).unwrap();
        assert_eq!(
            store.verify_session(old_id, 1_100),
            Err(SessionStoreError::UnknownSession)
        );
        assert_eq!(store.verify_session(new_id, 1_200), Ok("ali"));
        assert_eq!(
            store.verify_session(new_id, 1_400),
            Err(SessionStoreError::Expired)
        );

        // revoke_session يحذف الجلسة فورًا ويرفض الإلغاء المكرر أو المجهول
        assert_eq!(store.revoke_session(new_id), Ok(()));
        assert_eq!(store.len(), 1);
        assert_eq!(
            store.verify_session(new_id, 1_200),
            Err(SessionStoreError::UnknownSession)
        );
        assert_eq!(
            store.revoke_session(new_id),
            Err(SessionStoreError::UnknownSession)
        );
        assert_eq!(
            store.revoke_session("sid_never_existed_99"),
            Err(SessionStoreError::UnknownSession)
        );
    }
}
