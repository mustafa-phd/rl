//! مختبر التعايش الواقعي مع مدقق الاستعارة (`Borrow Checker`) — **مختبر مرجعي عابر للمستويات (المستويات 2–3+)**.
//!
//! > **ملاحظة للمبتدئين في المستوى 1:** يستخدم هذا المختبر أنماطًا متقدمة من المستويين 2 و3
//! > (`struct`، `enum`، `impl`، `Cell`، و`impl Iterator`) للمقارنة بعد إتمام المستوى 1.
//! > لأمثلة المستوى 1 الخالصة والمقتضبة، ابدأ بـ `examples/level-01-basics/`.
//!
//! - [`error`]: أخطاء مهيكَلة للتعافي من السطور التالفة بلا `panic!`.
//! - [`parser`]: مدد صلاحية صريحة (`EventView<'a>`, `ParserCursor<'a>`) وتقسيم شرائح صفري النسخ وحدود `UTF-8`.
//! - [`normalize`]: حجب الأسرار في الخدمة والرسالة بالنسخ عند الكتابة (`Cow<'a, str>`) خلف حقول خاصة وموصِلات قراءة.
//! - [`session`]: التعديل الداخلي الصفري الكلفة (`Cell<AuditMetrics>`) واستعلامات بمُكرّرات صفرية التخصيص عبر `&self`.
//!
//! ## فحوصات ترجمة لقواعد `PhantomData` (`Unpin` والتباين)
//!
//! يتحقق هذا الاختبار من أن `PhantomData<(*mut u8, PhantomPinned)>` يُلغي `Unpin`:
//!
//! ```compile_fail,E0277
//! use std::marker::{PhantomData, PhantomPinned};
//!
//! struct OpaqueCtx {
//!     _data: [u8; 0],
//!     _marker: PhantomData<(*mut u8, PhantomPinned)>,
//! }
//!
//! fn require_unpin<T: Unpin>() {}
//!
//! require_unpin::<OpaqueCtx>();
//! ```
//!
//! ويتحقق هذا الاختبار من أن `*mut T` مع `PhantomData<&'a T>` يبقى ثابتًا (`Invariant`) في `T`
//! ولا يقبل تقصير `&'static str` إلى `&'b str`:
//!
//! verify: uncoded-compile-fail
//! ```compile_fail
//! use std::marker::PhantomData;
//!
//! struct MutPtrWithSharedPhantom<'a, T> {
//!     _ptr: *mut T,
//!     _marker: PhantomData<&'a T>,
//! }
//!
//! fn shrink<'a, 'b>(
//!     w: MutPtrWithSharedPhantom<'a, &'static str>,
//! ) -> MutPtrWithSharedPhantom<'a, &'b str> {
//!     w
//! }
//! ```

#![forbid(unsafe_code)]

pub mod error;
pub mod normalize;
pub mod parser;
pub mod session;

use crate::normalize::NormalizedEvent;
use crate::parser::parse_event_line;
use crate::session::AuditSession;

/// يحلّل دفعة سجلات نصية كاملة مع تعافٍ مهيكَل: السطور الصالحة تُفهرس صفريًا،
/// والسطور التالفة تُجمع في `session.rejected()` دون أي `panic!`.
pub fn ingest_batch<'a>(raw: &'a str) -> AuditSession<'a> {
    let mut events = Vec::new();
    let mut rejected = Vec::new();

    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        match parse_event_line(line_no, line) {
            Ok(view) => events.push(NormalizedEvent::from_view(view)),
            Err(err) => rejected.push(err),
        }
    }

    AuditSession::new(events, rejected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ParseErrorKind;
    use crate::normalize::redact_token;
    use crate::parser::{Level, ParserCursor, safe_utf8_preview};
    use std::borrow::Cow;

    #[test]
    fn cursor_decouples_mutable_borrow_from_input_lifetime() {
        let raw = String::from("2026-12-21T10:00Z|AUDIT|auth|login ok");
        let mut cursor = ParserCursor::new(&raw);

        let ts = cursor.take_until('|').expect("timestamp");
        let lvl = cursor.take_until('|').expect("level");
        let svc = cursor.take_until('|').expect("service");
        let msg = cursor.take_rest();

        // جميع الشرائح الأربع حيّة معًا وتشير مباشرةً إلى ذاكرة `raw` (صفر نسخ).
        let base = raw.as_ptr() as usize;
        let end = base + raw.len();
        for part in [ts, lvl, svc, msg] {
            assert!((base..=end).contains(&(part.as_ptr() as usize)));
        }
        assert_eq!(
            (ts, lvl, svc, msg),
            ("2026-12-21T10:00Z", "AUDIT", "auth", "login ok")
        );
    }

    #[test]
    fn cow_redaction_borrows_clean_lines_and_allocates_only_on_secrets() {
        let clean = redact_token("تم التحقق من الهوية بنجاح 🦀");
        assert!(matches!(clean, Cow::Borrowed(_)));
        assert_eq!(clean, "تم التحقق من الهوية بنجاح 🦀");

        // كلمة "token" بدون فاصل مفتاح-قيمة أو ملتصقة بكلمة أخرى تبقى صفرية النسخ.
        let mention_only = redact_token("token refreshed successfully");
        assert!(matches!(mention_only, Cow::Borrowed(_)));
        assert_eq!(mention_only, "token refreshed successfully");

        let unrelated = redact_token("notatoken=public_val");
        assert!(matches!(unrelated, Cow::Borrowed(_)));
        assert_eq!(unrelated, "notatoken=public_val");

        let sensitive = redact_token("user=alice token=sec_9912; ip=10.0.0.1");
        assert!(matches!(sensitive, Cow::Owned(_)));
        assert_eq!(sensitive, "user=alice token=[REDACTED]; ip=10.0.0.1");
    }

    #[test]
    fn redact_token_blocks_whitespace_after_equals_leak() {
        let space = redact_token("token= abc123");
        assert!(matches!(space, Cow::Owned(_)));
        assert!(!space.contains("abc123"));
        assert_eq!(space, "token=[REDACTED]");

        let tab_spaces = redact_token("user=alice token=\t  abc123 next=ok");
        assert!(matches!(tab_spaces, Cow::Owned(_)));
        assert!(!tab_spaces.contains("abc123"));
        assert_eq!(tab_spaces, "user=alice token=[REDACTED] next=ok");
    }

    #[test]
    fn redact_token_handles_case_insensitivity_prefixes_and_colon_syntax() {
        let upper = redact_token("TOKEN=abc123");
        assert!(!upper.contains("abc123"));
        assert_eq!(upper, "TOKEN=[REDACTED]");

        let mixed = redact_token("Token=XyZ_99 ok=true");
        assert!(!mixed.contains("XyZ_99"));
        assert_eq!(mixed, "Token=[REDACTED] ok=true");

        let suffixed = redact_token("api_token=sec_1 access_token=sec_2");
        assert!(!suffixed.contains("sec_1"));
        assert!(!suffixed.contains("sec_2"));
        assert_eq!(suffixed, "api_token=[REDACTED] access_token=[REDACTED]");

        let colon = redact_token("header token: bearer_secret_42, region=eu");
        assert!(!colon.contains("bearer_secret_42"));
        assert_eq!(colon, "header token: [REDACTED], region=eu");
    }

    #[test]
    fn redact_token_handles_quoted_values_url_delimiters_and_empty_values() {
        let double_quoted = redact_token("token=\"sec with spaces\" next=ok");
        assert!(!double_quoted.contains("sec with spaces"));
        assert_eq!(double_quoted, "token=\"[REDACTED]\" next=ok");

        let single_quoted = redact_token("token='my secret val' next=ok");
        assert!(!single_quoted.contains("my secret val"));
        assert_eq!(single_quoted, "token='[REDACTED]' next=ok");

        let comma_val = redact_token("secret=ab,cd AWS_SECRET_ACCESS_KEY=abc123 secrets=xyz");
        for leaked in ["ab", "cd", "abc123", "xyz"] {
            assert!(!comma_val.contains(leaked));
        }
        assert_eq!(
            comma_val,
            "secret=[REDACTED] AWS_SECRET_ACCESS_KEY=[REDACTED] secrets=[REDACTED]"
        );

        let url = redact_token("GET /v1?token=s3cr3t&user=bob (TOKEN=x1) [token=x2] {token:x3}");
        for leaked in ["s3cr3t", "x1", "x2", "x3"] {
            assert!(!url.contains(leaked));
        }
        assert_eq!(
            url,
            "GET /v1?token=[REDACTED]&user=bob (TOKEN=[REDACTED]) [token=[REDACTED]] {token:[REDACTED]}"
        );

        assert_eq!(redact_token("token="), "token=[REDACTED]");
        assert_eq!(redact_token("token= "), "token=[REDACTED]");
    }

    #[test]
    fn redact_token_handles_json_and_single_quoted_keys() {
        let json_simple = redact_token(r#"{"token": "my_secret_123"}"#);
        assert!(matches!(json_simple, Cow::Owned(_)));
        assert!(!json_simple.contains("my_secret_123"));
        assert_eq!(json_simple, r#"{"token": "[REDACTED]"}"#);

        let json_compact = redact_token(r#"{"secret":"abc"}"#);
        assert_eq!(json_compact, r#"{"secret":"[REDACTED]"}"#);

        let json_access =
            redact_token(r#"{"access_token": "eyJhbGciOiJIUzI1NiJ9", "user": "alice"}"#);
        assert!(matches!(json_access, Cow::Owned(_)));
        assert!(!json_access.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert_eq!(
            json_access,
            r#"{"access_token": "[REDACTED]", "user": "alice"}"#
        );

        let single_quoted = redact_token("{'token': 'my_secret_123'}");
        assert!(matches!(single_quoted, Cow::Owned(_)));
        assert!(!single_quoted.contains("my_secret_123"));
        assert_eq!(single_quoted, "{'token': '[REDACTED]'}");

        let spaced_json = redact_token(r#"{"auth-token" : "tok_99"}"#);
        assert!(matches!(spaced_json, Cow::Owned(_)));
        assert!(!spaced_json.contains("tok_99"));
        assert_eq!(spaced_json, r#"{"auth-token" : "[REDACTED]"}"#);

        // كائن JSON نظيف أو مفتاح غير مطابق أو علامات اقتباس غير متطابقة يبقى Cow::Borrowed.
        let clean_json = redact_token(r#"{"user": "alice", "notatoken": "public"}"#);
        assert!(matches!(clean_json, Cow::Borrowed(_)));

        let unmatched_quote = redact_token(r#"token": "no_opening_quote""#);
        assert!(matches!(unmatched_quote, Cow::Borrowed(_)));

        let mismatched_quote = redact_token(r#"'token": "mismatched_quotes""#);
        assert!(matches!(mismatched_quote, Cow::Borrowed(_)));
    }

    #[test]
    fn redact_token_handles_unicode_horizontal_whitespace_and_newline_boundaries() {
        let nbsp_after_eq = redact_token("token=\u{00A0}sec123");
        assert!(matches!(nbsp_after_eq, Cow::Owned(_)));
        assert!(!nbsp_after_eq.contains("sec123"));
        assert_eq!(nbsp_after_eq, "token=[REDACTED]");

        let unicode_before_eq = redact_token("token\u{00A0}=\u{2003}sec123 next=ok");
        assert!(matches!(unicode_before_eq, Cow::Owned(_)));
        assert!(!unicode_before_eq.contains("sec123"));
        assert_eq!(unicode_before_eq, "token=[REDACTED] next=ok");

        let unicode_before_colon = redact_token("header token\u{2009}:\u{00A0}sec456, region=eu");
        assert!(matches!(unicode_before_colon, Cow::Owned(_)));
        assert!(!unicode_before_colon.contains("sec456"));
        assert_eq!(
            unicode_before_colon,
            "header token\u{2009}:\u{00A0}[REDACTED], region=eu"
        );

        // لا يجوز عبور نهاية السطر (\n أو \r) لحجب السطر التالي.
        let newline_boundary = redact_token("token=\nnext=ok");
        assert!(matches!(newline_boundary, Cow::Owned(_)));
        assert_eq!(newline_boundary, "token=[REDACTED]\nnext=ok");

        let crlf_boundary = redact_token("token=\r\nnext=ok");
        assert!(matches!(crlf_boundary, Cow::Owned(_)));
        assert_eq!(crlf_boundary, "token=[REDACTED]\r\nnext=ok");

        // الحفاظ على Cow::Borrowed عند عدم وجود مفتاح token حتى مع وجود مسافات Unicode.
        let clean_unicode_ws = redact_token("user=\u{00A0}alice\u{2003}role=reader");
        assert!(matches!(clean_unicode_ws, Cow::Borrowed(_)));
        assert_eq!(clean_unicode_ws, "user=\u{00A0}alice\u{2003}role=reader");
    }

    #[test]
    fn ingest_batch_recovers_from_malformed_lines_and_tracks_cell_metrics() {
        let batch = "\
2026-12-21T10:00Z|INFO|gateway|طلب سليم من العميل 🦀
malformed_line_without_delimiters
2026-12-21T10:01Z|BOGUS|auth|مستوى غير معروف
2026-12-21T10:02Z|AUDIT|auth|تسجيل دخول token=topsecret_xyz مكتمل
   
2026-12-21T10:03Z|ERROR| |خدمة فارغة";

        let session = ingest_batch(batch);
        assert_eq!(session.events().len(), 2);
        assert_eq!(session.rejected().len(), 4);

        assert_eq!(session.rejected()[0].line_no, 2);
        assert!(matches!(
            session.rejected()[0].kind,
            ParseErrorKind::MissingDelimiter { .. }
        ));
        assert_eq!(session.rejected()[1].line_no, 3);
        assert!(matches!(
            session.rejected()[1].kind,
            ParseErrorKind::UnknownLevel(_)
        ));
        assert_eq!(session.rejected()[2].line_no, 5);
        assert_eq!(session.rejected()[2].kind, ParseErrorKind::EmptyLine);
        assert_eq!(session.rejected()[3].line_no, 6);
        assert_eq!(
            session.rejected()[3].kind,
            ParseErrorKind::EmptyField("service")
        );

        let auth_events: Vec<_> = session.query_by_service("auth").collect();
        assert_eq!(auth_events.len(), 1);
        assert_eq!(auth_events[0].line_no(), 4);
        assert_eq!(auth_events[0].timestamp(), "2026-12-21T10:02Z");
        assert_eq!(auth_events[0].level(), Level::Audit);
        assert_eq!(auth_events[0].service(), "auth");
        assert!(!auth_events[0].is_zero_copy());
        assert_eq!(
            auth_events[0].message(),
            "تسجيل دخول token=[REDACTED] مكتمل"
        );

        let info_events: Vec<_> = session.query_by_level(Level::Info).collect();
        assert_eq!(info_events.len(), 1);
        assert!(info_events[0].is_zero_copy());

        // معاينة UTF-8 آمنة وسط حرف عربي دون panic!
        let preview = session.render_preview(0, 5).expect("event 0 exists");
        assert_eq!(preview, "طل");
        assert_eq!(safe_utf8_preview("مرحبا🦀", 12), "مرحبا");

        let metrics = session.metrics_snapshot();
        assert_eq!(metrics.queries_executed, 2);
        assert_eq!(metrics.previews_rendered, 1);
        assert_eq!(metrics.zero_copy_events, 1);
        assert_eq!(metrics.redacted_events, 1);
    }

    #[test]
    fn service_field_secrets_are_redacted_and_counted_in_metrics() {
        let batch = "\
2026-12-21T10:00Z|INFO|token=super_secret_123|ok
2026-12-21T10:01Z|INFO|gateway|clean";

        let session = ingest_batch(batch);
        assert_eq!(session.events().len(), 2);

        let redacted_event = &session.events()[0];
        assert_eq!(redacted_event.service(), "token=[REDACTED]");
        assert!(!redacted_event.service().contains("super_secret_123"));
        assert_eq!(redacted_event.message(), "ok");
        assert!(!redacted_event.is_zero_copy());

        let clean_event = &session.events()[1];
        assert_eq!(clean_event.service(), "gateway");
        assert!(clean_event.is_zero_copy());

        // الاستعلام بالقيمة الخام لا يطابق، بينما الاستعلام بالقيمة المحجوبة يطابق الحدث.
        assert_eq!(
            session.query_by_service("token=super_secret_123").count(),
            0
        );
        assert_eq!(session.query_by_service("token=[REDACTED]").count(), 1);

        // زيادة عدّاد الاستعلامات فورية حتى لو لم يُستهلك المُكرّر.
        let _unconsumed = session.query_by_level(Level::Info);

        let metrics = session.metrics_snapshot();
        assert_eq!(metrics.zero_copy_events, 1);
        assert_eq!(metrics.redacted_events, 1);
        assert_eq!(metrics.queries_executed, 3);
    }

    #[test]
    fn phantom_data_unpin_and_nonnull_covariance_rules() {
        use std::marker::PhantomData;
        use std::ptr::NonNull;

        fn assert_unpin<T: Unpin>() {}

        // `PhantomData<*mut T>` يبقى `Unpin` لأن `*mut T: Unpin`.
        assert_unpin::<PhantomData<*mut u8>>();

        // `NonNull<T>` + `PhantomData<&'a T>` طردي (`Covariant`) في `T`.
        struct CovariantNonNull<'a, T> {
            ptr: NonNull<T>,
            _marker: PhantomData<&'a T>,
        }

        fn shrink_covariant<'a, 'b>(
            w: CovariantNonNull<'a, &'static str>,
        ) -> CovariantNonNull<'a, &'b str> {
            w
        }

        let wrapper: CovariantNonNull<'static, &'static str> = CovariantNonNull {
            ptr: NonNull::dangling(),
            _marker: PhantomData,
        };
        let narrowed: CovariantNonNull<'_, &str> = shrink_covariant(wrapper);
        assert_eq!(narrowed.ptr, NonNull::dangling());
    }

    #[test]
    fn redact_token_hardens_json_arrays_nested_objects_multiline_and_quoted_auth() {
        // 1) مصفوفات JSON وكائنات متداخلة تحت مفاتيح حساسة
        let arr = redact_token(r#"{"secrets": ["s1", "s2"], "public": "ok"}"#);
        assert!(!arr.contains("s1"));
        assert!(!arr.contains("s2"));
        assert_eq!(arr, r#"{"secrets": "[REDACTED]", "public": "ok"}"#);

        let nested = redact_token(r#"{"secret": {"value": "top_secret"}, "ok": true}"#);
        assert!(!nested.contains("top_secret"));
        assert_eq!(nested, r#"{"secret": "[REDACTED]", "ok": true}"#);

        // كائن خارجي غير حساس يستمر بالنزول للمفاتيح الحساسة الداخلية فقط
        let outer = redact_token(r#"{"outer": {"api_key": "k_99", "user": "alice"}}"#);
        assert_eq!(
            outer,
            r#"{"outer": {"api_key": "[REDACTED]", "user": "alice"}}"#
        );

        // 2) JSON متعدد الأسطر وهروب الفواصل داخل السلاسل
        let multiline = redact_token("{\"secret\":\n  \"top_secret\"}");
        assert!(!multiline.contains("top_secret"));
        assert_eq!(multiline, "{\"secret\":\n  \"[REDACTED]\"}");

        let escaped =
            redact_token(r#"{"secrets": ["a]b", "{\"x\": \"y\\\"z\\\\\"}"], "public": "ok"}"#);
        assert!(!escaped.contains("a]b"));
        assert_eq!(escaped, r#"{"secrets": "[REDACTED]", "public": "ok"}"#);

        // 3) حاويات تالفة أو غير مغلقة تفشل بأمان دون panic أو تسريب
        let unclosed = redact_token(r#"{"secrets": ["s1", "s2""#);
        assert!(!unclosed.contains("s1"));
        assert!(!unclosed.contains("s2"));
        assert_eq!(unclosed, r#"{"secrets": "[REDACTED]""#);

        // 4) مخططات المصادقة المقتبسة في الترويسات والمواضع المستقلة
        assert_eq!(
            redact_token(r#"Authorization: Bearer "my_secret_token" status=200"#),
            r#"Authorization: Bearer "[REDACTED]" status=200"#
        );
        assert_eq!(
            redact_token(r#"Authorization: Basic "dXNlcjpwYXNz" ok=1"#),
            r#"Authorization: Basic "[REDACTED]" ok=1"#
        );
        assert_eq!(
            redact_token("Authorization: Token 'tok_123' ok=1"),
            "Authorization: Token '[REDACTED]' ok=1"
        );
        assert_eq!(
            redact_token(r#"Authorization: Digest "resp=\"abc\"" ok=1"#),
            r#"Authorization: Digest "[REDACTED]" ok=1"#
        );
        assert_eq!(
            redact_token(r#"Basic "dXNlcjpwYXNz" retry=1"#),
            r#"Basic "[REDACTED]" retry=1"#
        );
        assert_eq!(
            redact_token(r#"Bearer "my_secret_token" retry=1"#),
            r#"Bearer "[REDACTED]" retry=1"#
        );
    }
}
