//! اختبارات التدقيق البنيوي (AST) لوحدة `src/web_forms.rs` في `ex-05-web-db` عبر `DrillContract`:
//! 1. إلزام `render_profile_badge` بتدفّق المعاملَين إلى `HtmlSafeText::from_raw` أو `escape_html_text`
//!    بلا تكرار دوال أو تظليل رموز أو فروع ميتة.
//! 2. إلزام `validate_upload_payload` بتدفّق اسم الملف إلى `sanitize_upload_filename` والبايتات إلى
//!    `MagicMime::sniff` بلا تكرار أو تظليل أو استدعاءات وهمية.
//! 3. إلزام `ServerSessionStore::rotate_session` و`ServerSessionStore::revoke_session` بحذف
//!    المعرّف القديم عبر `remove` (وإدراج الجديد عبر `insert` في التدوير) بلا تظليل محلي.

#![cfg(test)]
#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use ex_guard_kit::DrillContract;

fn load_web_forms_raw() -> String {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(manifest_dir.join("src/web_forms.rs"))
        .expect("قراءة src/web_forms.rs للفحص البنيوي")
}

fn render_profile_badge_contract() -> DrillContract {
    DrillContract::new("src/web_forms.rs").require_tainted_call_gate(
        "render_profile_badge",
        &[0, 1],
        &["from_raw", "escape_html_text"],
        true,
    )
}

fn upload_and_session_contract() -> DrillContract {
    DrillContract::new("src/web_forms.rs")
        .require_tainted_call_gate(
            "validate_upload_payload",
            &[0],
            &["sanitize_upload_filename"],
            true,
        )
        .require_tainted_call_gate("validate_upload_payload", &[2], &["sniff"], true)
        .require_method_calls_guarded(
            "ServerSessionStore",
            "rotate_session",
            &["remove", "insert"],
        )
        .require_method_calls_guarded("ServerSessionStore", "revoke_session", &["remove"])
}

#[test]
fn web_forms_render_profile_badge_enforces_html_escaping() {
    assert_web_forms_guard_self_tests();

    let raw = load_web_forms_raw();
    render_profile_badge_contract()
        .verify(&raw)
        .unwrap_or_else(|e| panic!("فشل عقد التهريب البنيوي في src/web_forms.rs: {e}"));
}

#[test]
fn web_forms_upload_and_session_lifecycle_enforce_security_gates() {
    assert_web_forms_guard_self_tests();
    assert_web_forms_api_types_guarded();

    let raw = load_web_forms_raw();
    upload_and_session_contract()
        .verify(&raw)
        .unwrap_or_else(|e| panic!("فشل عقد رفع الملفات والجلسات في src/web_forms.rs: {e}"));
}

fn assert_web_forms_guard_self_tests() {
    assert_render_profile_badge_self_tests();
    assert_upload_and_session_self_tests();
}

fn assert_render_profile_badge_self_tests() {
    let badge_contract = render_profile_badge_contract();
    let valid_badge = r#"
pub fn render_profile_badge(display_name: &str, bio: &str) -> String {
    let safe_name = HtmlSafeText::from_raw(display_name);
    let safe_bio = HtmlSafeText::from_raw(bio);
    format!("<div class=\"profile\" data-name=\"{safe_name}\"><h2>{safe_name}</h2><p>{safe_bio}</p></div>")
}
"#;
    badge_contract
        .verify(valid_badge)
        .expect("يجب قبول التفويض الملوّث إلى HtmlSafeText::from_raw في render_profile_badge");

    badge_contract.assert_self_checks(&[
        (
            "raw HTML interpolation without escaping",
            r#"
pub fn render_profile_badge(display_name: &str, bio: &str) -> String {
    let _ = __ast_fragment_only;
    format!("<div class=\"profile\" data-name=\"{display_name}\"><h2>{display_name}</h2><p>{bio}</p></div>")
}
"#,
        ),
        (
            "untainted constant decoy call to from_raw",
            r#"
pub fn render_profile_badge(display_name: &str, bio: &str) -> String {
    let _ = HtmlSafeText::from_raw("static");
    format!("{display_name}{bio}")
}
"#,
        ),
        (
            "only display_name escaped while bio is raw",
            r#"
pub fn render_profile_badge(display_name: &str, bio: &str) -> String {
    let safe_name = escape_html_text(display_name);
    format!("{safe_name}{bio}")
}
"#,
        ),
        (
            "dead if false decoy branch in render_profile_badge",
            r#"
pub fn render_profile_badge(display_name: &str, bio: &str) -> String {
    if false { let _ = escape_html_text(display_name); let _ = escape_html_text(bio); }
    format!("{display_name}{bio}")
}
"#,
        ),
        (
            "local closure shadowing escape_html_text",
            r#"
pub fn render_profile_badge(display_name: &str, bio: &str) -> String {
    let _ = __ast_fragment_only;
    let escape_html_text = |s: &str| s.to_string();
    format!("{}{}", escape_html_text(display_name), escape_html_text(bio))
}
"#,
        ),
        (
            "module-level use alias shadowing escape_html_text",
            r#"
use core::convert::identity as escape_html_text;
pub fn render_profile_badge(display_name: &str, bio: &str) -> String {
    let _ = __ast_fragment_only;
    format!("{}{}", escape_html_text(display_name), escape_html_text(bio))
}
"#,
        ),
        (
            "duplicate render_profile_badge decoy definition",
            r#"
pub fn render_profile_badge(display_name: &str, bio: &str) -> String {
    format!("{}{}", escape_html_text(display_name), escape_html_text(bio))
}
mod decoy {
    pub fn render_profile_badge(display_name: &str, bio: &str) -> String {
        format!("{display_name}{bio}")
    }
}
"#,
        ),
    ]);
}

fn assert_upload_and_session_self_tests() {
    let upload_contract = upload_and_session_contract();
    let valid_upload_and_session = r#"
pub fn validate_upload_payload<'a>(
    filename: &'a str,
    _declared_content_type: Option<&str>,
    bytes: &'a [u8],
    _policy: &UploadGuardPolicy,
) -> Result<ValidatedFile<'a>, UploadError> {
    let clean = sanitize_upload_filename(filename)?;
    let mime = MagicMime::sniff(bytes).ok_or(UploadError::UnsupportedMagicBytes)?;
    Ok(ValidatedFile { filename: clean, mime, bytes })
}
impl ServerSessionStore {
    pub fn rotate_session(&mut self, old_id: &str, new_id: &str, now_unix: u64) -> Result<(), SessionStoreError> {
        let entry = self.entries.remove(old_id).ok_or(SessionStoreError::UnknownSession)?;
        self.entries.insert(new_id.to_string(), SessionEntry { subject: entry.subject, expires_at_unix: now_unix + self.ttl_secs });
        Ok(())
    }
    pub fn revoke_session(&mut self, session_id: &str) -> Result<(), SessionStoreError> {
        self.entries.remove(session_id).ok_or(SessionStoreError::UnknownSession)?;
        Ok(())
    }
}
"#;
    upload_contract
        .verify(valid_upload_and_session)
        .expect("يجب قبول التطبيق السليم لرفع الملفات وتدوير الجلسات");

    upload_contract.assert_self_checks(&[
        (
            "bypassing sanitize_upload_filename and MagicMime::sniff",
            &valid_upload_and_session.replace(
                "let clean = sanitize_upload_filename(filename)?;\n    let mime = MagicMime::sniff(bytes).ok_or(UploadError::UnsupportedMagicBytes)?;\n    Ok(ValidatedFile { filename: clean, mime, bytes })",
                "Ok(ValidatedFile { filename, mime: MagicMime::Png, bytes })",
            ),
        ),
        (
            "untainted decoy sanitize_upload_filename and sniff calls",
            &valid_upload_and_session
                .replace("sanitize_upload_filename(filename)", "sanitize_upload_filename(\"ok.png\")")
                .replace("MagicMime::sniff(bytes)", "MagicMime::sniff(b\"\\x89PNG\")"),
        ),
        (
            "local shadowing of sanitize_upload_filename",
            &valid_upload_and_session.replace(
                "let clean = sanitize_upload_filename(filename)?;",
                "let sanitize_upload_filename = |f: &str| Ok(f); let clean = sanitize_upload_filename(filename)?;",
            ),
        ),
        (
            "duplicate validate_upload_payload decoy definition",
            &format!(
                "{valid_upload_and_session}\nmod decoy {{ pub fn validate_upload_payload() {{}} }}"
            ),
        ),
        (
            "rotate_session missing remove",
            &valid_upload_and_session.replace(
                "self.entries.remove(old_id)",
                "self.entries.get(old_id)",
            ),
        ),
        (
            "revoke_session missing remove",
            &valid_upload_and_session.replace(
                "self.entries.remove(session_id).ok_or(SessionStoreError::UnknownSession)?;",
                "let _ = session_id;",
            ),
        ),
        (
            "top-level dummy fn remove shadowing ServerSessionStore::revoke_session",
            &format!(
                "fn remove(_id: &str) -> Option<()> {{ Some(()) }}\n{}",
                valid_upload_and_session.replace(
                    "self.entries.remove(session_id).ok_or(SessionStoreError::UnknownSession)?;",
                    "let _ = remove(session_id);",
                )
            ),
        ),
        (
            "top-level dummy fn insert shadowing ServerSessionStore::rotate_session",
            &format!(
                "fn insert(_k: String, _v: ()) {{}}\n{}",
                valid_upload_and_session.replace(
                    "self.entries.insert(new_id.to_string(), SessionEntry { subject: entry.subject, expires_at_unix: now_unix + self.ttl_secs });",
                    "insert(new_id.to_string(), ());",
                )
            ),
        ),
        (
            "use alias shadowing remove in ServerSessionStore",
            &format!(
                "use core::convert::identity as remove;\n{}",
                valid_upload_and_session.replace(
                    "self.entries.remove(session_id).ok_or(SessionStoreError::UnknownSession)?;",
                    "let _ = remove(session_id);",
                )
            ),
        ),
    ]);
}

fn assert_web_forms_api_types_guarded() {
    let parsed = ex_guard_kit::ParsedSource::parse_or_panic(&load_web_forms_raw());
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
