//! اختبارات التدقيق البنيوي (AST) لوحدة `src/web_forms.rs` في `ex-05-web-db`:
//! 1. إلزام `render_profile_badge` بالتفويض إلى `HtmlSafeText::from_raw` أو `escape_html_text`
//!    لمنع استيفاء مدخلات المستخدم الخام مباشرةً في HTML.
//! 2. إلزام `validate_upload_payload` بالتفويض إلى `sanitize_upload_filename` و`MagicMime::sniff`
//!    لمنع تجاوز بوابات اسم الملف أو البايتات السحرية.
//! 3. إلزام `ServerSessionStore::rotate_session` و`ServerSessionStore::revoke_session` بحذف
//!    المعرّف القديم من `entries` عبر `remove` لمنع ثغرة `Session Fixation` أو بقاء الجلسات المُلغاة.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

fn load_web_forms_source() -> ex_guard_kit::ParsedSource {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let raw = fs::read_to_string(manifest_dir.join("src/web_forms.rs"))
        .expect("قراءة src/web_forms.rs للفحص البنيوي");
    ex_guard_kit::ParsedSource::parse_or_panic(&raw)
}

fn render_profile_badge_uses_html_escaping(body: &ex_guard_kit::FnBody<'_>) -> bool {
    body.contains_reachable_call("from_raw") || body.contains_reachable_call("escape_html_text")
}

fn validate_upload_uses_filename_and_magic_gates(body: &ex_guard_kit::FnBody<'_>) -> bool {
    body.contains_reachable_call("sanitize_upload_filename")
        && body.contains_reachable_call("sniff")
}

fn rotate_session_removes_old_and_inserts_new(body: &ex_guard_kit::FnBody<'_>) -> bool {
    body.contains_reachable_call("remove") && body.contains_reachable_call("insert")
}

fn revoke_session_removes_entry(body: &ex_guard_kit::FnBody<'_>) -> bool {
    body.contains_reachable_call("remove")
}

#[test]
fn web_forms_render_profile_badge_enforces_html_escaping() {
    assert_web_forms_guard_self_tests();

    let parsed = load_web_forms_source();
    let body = parsed
        .fn_body("render_profile_badge")
        .expect("تعذّر العثور على الدالة render_profile_badge في src/web_forms.rs");

    assert!(
        render_profile_badge_uses_html_escaping(&body),
        "render_profile_badge في src/web_forms.rs يجب أن تهرب الاسم والسيرة عبر `HtmlSafeText::from_raw` أو `escape_html_text` بدل استيفاء النص الخام"
    );
}

#[test]
fn web_forms_upload_and_session_lifecycle_enforce_security_gates() {
    assert_web_forms_guard_self_tests();
    assert_web_forms_api_types_guarded();

    let parsed = load_web_forms_source();
    let upload_body = parsed
        .fn_body("validate_upload_payload")
        .expect("تعذّر العثور على الدالة validate_upload_payload في src/web_forms.rs");
    assert!(
        validate_upload_uses_filename_and_magic_gates(&upload_body),
        "validate_upload_payload يجب أن تستدعي `sanitize_upload_filename` و `MagicMime::sniff` للتحقق من اسم الملف والبايتات السحرية"
    );

    let rotate_body = parsed
        .unique_method_body("src/web_forms.rs", "ServerSessionStore", "rotate_session")
        .unwrap_or_else(|e| {
            panic!("تعذّر العثور على ServerSessionStore::rotate_session في src/web_forms.rs: {e}")
        });
    assert!(
        rotate_session_removes_old_and_inserts_new(&rotate_body),
        "ServerSessionStore::rotate_session يجب أن تحذف المعرّف القديم (`remove`) وتُدرج المعرّف الجديد (`insert`) لمنع Session Fixation"
    );

    let revoke_body = parsed
        .unique_method_body("src/web_forms.rs", "ServerSessionStore", "revoke_session")
        .unwrap_or_else(|e| {
            panic!("تعذّر العثور على ServerSessionStore::revoke_session في src/web_forms.rs: {e}")
        });
    assert!(
        revoke_session_removes_entry(&revoke_body),
        "ServerSessionStore::revoke_session يجب أن تحذف الجلسة من المخزن عبر `remove`"
    );
}

fn assert_web_forms_guard_self_tests() {
    let raw_html_bypass = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        pub fn render_profile_badge(display_name: &str, bio: &str) -> String {
            format!("<div class=\"profile\" data-name=\"{display_name}\"><h2>{display_name}</h2><p>{bio}</p></div>")
        }
        "#,
    );
    assert!(
        !render_profile_badge_uses_html_escaping(
            &raw_html_bypass.fn_body("render_profile_badge").unwrap()
        ),
        "يجب رفض الاستيفاء المباشر للنص الخام في render_profile_badge"
    );

    let valid_badge = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        pub fn render_profile_badge(display_name: &str, bio: &str) -> String {
            let safe_name = HtmlSafeText::from_raw(display_name);
            let safe_bio = HtmlSafeText::from_raw(bio);
            format!("<div class=\"profile\" data-name=\"{safe_name}\"><h2>{safe_name}</h2><p>{safe_bio}</p></div>")
        }
        "#,
    );
    assert!(
        render_profile_badge_uses_html_escaping(
            &valid_badge.fn_body("render_profile_badge").unwrap()
        ),
        "يجب قبول التفويض إلى HtmlSafeText::from_raw في render_profile_badge"
    );

    let upload_bypass = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        pub fn validate_upload_payload<'a>(
            filename: &'a str,
            _declared_content_type: Option<&str>,
            bytes: &'a [u8],
            _policy: &UploadGuardPolicy,
        ) -> Result<ValidatedFile<'a>, UploadError> {
            Ok(ValidatedFile { filename, mime: MagicMime::Png, bytes })
        }
        "#,
    );
    assert!(
        !validate_upload_uses_filename_and_magic_gates(
            &upload_bypass.fn_body("validate_upload_payload").unwrap()
        ),
        "يجب رفض تجاوز sanitize_upload_filename و MagicMime::sniff"
    );

    let rotate_bypass = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        impl ServerSessionStore {
            pub fn rotate_session(&mut self, old_id: &str, new_id: &str, now_unix: u64) -> Result<(), SessionStoreError> {
                let subject = self.entries.get(old_id).ok_or(SessionStoreError::UnknownSession)?.subject.clone();
                self.entries.insert(new_id.to_string(), SessionEntry { subject, expires_at_unix: now_unix + self.ttl_secs });
                Ok(())
            }
            pub fn revoke_session(&mut self, _session_id: &str) -> Result<(), SessionStoreError> {
                Ok(())
            }
        }
        "#,
    );
    assert!(
        !rotate_session_removes_old_and_inserts_new(
            &rotate_bypass
                .unique_method_body("self_test", "ServerSessionStore", "rotate_session")
                .unwrap()
        ),
        "يجب رفض rotate_session التي لا تحذف المعرّف القديم عبر remove"
    );
    assert!(
        !revoke_session_removes_entry(
            &rotate_bypass
                .unique_method_body("self_test", "ServerSessionStore", "revoke_session")
                .unwrap()
        ),
        "يجب رفض revoke_session التي لا تحذف الجلسة عبر remove"
    );
}

fn assert_web_forms_api_types_guarded() {
    let parsed = load_web_forms_source();
    parsed
        .assert_non_exhaustive("src/web_forms.rs", &["UploadError", "SessionStoreError"])
        .expect("حارس #[non_exhaustive] على UploadError و SessionStoreError");
    parsed
        .assert_newtype_private("src/web_forms.rs", "HtmlSafeText")
        .expect("حارس خصوصية النوع الجديد على HtmlSafeText");

    let missing_ne = ex_guard_kit::ParsedSource::parse_or_panic(
        "pub enum UploadError { Empty } pub enum SessionStoreError { UnknownSession }",
    );
    assert!(
        missing_ne
            .assert_non_exhaustive("canary", &["UploadError", "SessionStoreError"])
            .is_err(),
        "يجب رفض غياب #[non_exhaustive] عن UploadError و SessionStoreError"
    );
    let public_newtype =
        ex_guard_kit::ParsedSource::parse_or_panic("pub struct HtmlSafeText(pub String);");
    assert!(
        public_newtype
            .assert_newtype_private("canary", "HtmlSafeText")
            .is_err(),
        "يجب رفض كشف الحقل الداخلي للنوع الجديد HtmlSafeText"
    );
}
