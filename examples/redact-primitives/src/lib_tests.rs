use super::*;

#[test]
fn log_level_parse_and_as_str_roundtrip() {
    for (raw, expected) in [
        ("INFO", LogLevel::Info),
        (" WARN ", LogLevel::Warn),
        ("ERROR", LogLevel::Error),
        ("\tAUDIT\n", LogLevel::Audit),
    ] {
        let parsed = LogLevel::parse(raw).expect("valid level");
        assert_eq!(parsed, expected);
        assert_eq!(LogLevel::parse(parsed.as_str()), Some(expected));
    }
    assert_eq!(LogLevel::parse("BOGUS"), None);
    assert_eq!(LogLevel::parse(""), None);
}

#[test]
fn safe_utf8_prefix_never_splits_multibyte_chars() {
    let mixed = "ع🦀!";
    assert_eq!(safe_utf8_prefix(mixed, 0), "");
    assert_eq!(safe_utf8_prefix(mixed, 1), "");
    assert_eq!(safe_utf8_prefix(mixed, 2), "ع");
    assert_eq!(safe_utf8_prefix(mixed, 5), "ع");
    assert_eq!(safe_utf8_prefix(mixed, 6), "ع🦀");
    assert_eq!(safe_utf8_prefix(mixed, 7), "ع🦀!");
    assert_eq!(safe_utf8_prefix(mixed, usize::MAX), "ع🦀!");
}

#[test]
fn escape_html_borrows_clean_inputs_and_escapes_five_metacharacters() {
    let clean = "مرحبا Rust 2024 — safe text 123";
    let borrowed = escape_html(clean);
    assert!(matches!(borrowed, Cow::Borrowed(_)));
    assert!(std::ptr::eq(borrowed.as_ptr(), clean.as_ptr()));
    assert_eq!(borrowed, clean);

    let dirty = r#"<script>alert("xss" & 'pwnd')</script>"#;
    let escaped = escape_html(dirty);
    assert!(matches!(escaped, Cow::Owned(_)));
    assert_eq!(
        escaped,
        "&lt;script&gt;alert(&quot;xss&quot; &amp; &#x27;pwnd&#x27;)&lt;/script&gt;"
    );

    let trailing = "prefix & suffix";
    assert_eq!(escape_html(trailing), "prefix &amp; suffix");
}

#[test]
fn json_array_and_nested_sensitive_object_redaction() {
    let arr = redact_secrets(r#"{"secrets": ["s1", "s2"], "public": "ok"}"#);
    assert_eq!(arr, r#"{"secrets": "[REDACTED]", "public": "ok"}"#);

    let num_arr = redact_secrets(r#"{"api_key": [1, 2, 3], "ok": true}"#);
    assert_eq!(num_arr, r#"{"api_key": "[REDACTED]", "ok": true}"#);

    let nested_obj =
        redact_secrets(r#"{"secret": {"value": "top_secret", "tags": ["a", "b"]}, "ok": 1}"#);
    assert!(!nested_obj.contains("top_secret"));
    assert_eq!(nested_obj, r#"{"secret": "[REDACTED]", "ok": 1}"#);

    // كائن خارجي غير حساس يواصل النزول لحجب المفاتيح الحساسة الداخلية فقط.
    let non_sensitive_outer = redact_secrets(r#"{"outer": {"api_key": "k_99", "user": "alice"}}"#);
    assert_eq!(
        non_sensitive_outer,
        r#"{"outer": {"api_key": "[REDACTED]", "user": "alice"}}"#
    );
}

#[test]
fn json_escaped_delimiters_and_multiline_whitespace() {
    let escaped = redact_secrets(
        r#"{"secrets": ["a]b", "{\"inner\": \"x\\\"y\\\\\"}", [1, {"k": "]"}]], "public": "ok"}"#,
    );
    assert!(!escaped.contains("a]b"));
    assert!(!escaped.contains("inner"));
    assert_eq!(escaped, r#"{"secrets": "[REDACTED]", "public": "ok"}"#);

    let multiline = redact_secrets("{\"secret\":\n  \"top_secret\",\n  \"ok\": true}");
    assert!(!multiline.contains("top_secret"));
    assert_eq!(
        multiline,
        "{\"secret\":\n  \"[REDACTED]\",\n  \"ok\": true}"
    );

    let multiline_before_colon = redact_secrets("{\"secret\"\n:\r\n  [\"s1\", \"s2\"]}");
    assert!(!multiline_before_colon.contains("s1"));
    assert_eq!(
        multiline_before_colon,
        "{\"secret\"\n:\r\n  \"[REDACTED]\"}"
    );

    // KV العادي يتوقف عند السطر الجديد ولا يبتلع السطر التالي.
    assert_eq!(
        redact_secrets("token=\nnext=ok"),
        "token=[REDACTED]\nnext=ok"
    );
    assert_eq!(
        redact_secrets("token=\r\nnext=ok"),
        "token=[REDACTED]\r\nnext=ok"
    );
}

#[test]
fn malformed_and_deeply_nested_json_containers_fail_closed() {
    let unclosed_arr = redact_secrets(r#"{"secrets": ["s1", "s2""#);
    assert!(!unclosed_arr.contains("s1"));
    assert!(!unclosed_arr.contains("s2"));
    assert_eq!(unclosed_arr, r#"{"secrets": "[REDACTED]""#);

    let mismatched = redact_secrets(r#"{"secrets": ["s1", "s2"}"#);
    assert!(!mismatched.contains("s1"));
    assert!(!mismatched.contains("s2"));
    assert_eq!(mismatched, r#"{"secrets": "[REDACTED]""#);

    let deep_open = "[".repeat(MAX_JSON_NESTING_DEPTH + 10);
    let deep_close = "]".repeat(MAX_JSON_NESTING_DEPTH + 10);
    let adversarial = format!(r#"{{"secrets": {deep_open}"leaked"{deep_close}}}"#);
    let redacted = redact_secrets(&adversarial);
    assert!(!redacted.contains("leaked"));
    assert_eq!(redacted, r#"{"secrets": "[REDACTED]""#);
}

#[test]
fn quoted_and_unquoted_auth_schemes_in_headers_and_standalone() {
    assert_eq!(
        redact_secrets(r#"Authorization: Bearer "my_secret_token" status=200"#),
        r#"Authorization: Bearer "[REDACTED]" status=200"#
    );
    assert_eq!(
        redact_secrets(r#"Authorization: Bearer "a\"b\\c" status=200"#),
        r#"Authorization: Bearer "[REDACTED]" status=200"#
    );
    assert_eq!(
        redact_secrets("Authorization: Basic 'dXNlcjpwYXNz' ok=1"),
        "Authorization: Basic '[REDACTED]' ok=1"
    );
    assert_eq!(
        redact_secrets(r#"Authorization: Token "tok_123" ok=1"#),
        r#"Authorization: Token "[REDACTED]" ok=1"#
    );
    assert_eq!(
        redact_secrets(r#"Authorization: Digest "realm=\"api\", response=\"abc\"" ok=1"#),
        r#"Authorization: Digest "[REDACTED]" ok=1"#
    );

    // مخططات مستقلة مقتبسة وغير مقتبسة
    assert_eq!(
        redact_secrets(r#"Bearer "my_secret_token" retry=1"#),
        r#"Bearer "[REDACTED]" retry=1"#
    );
    assert_eq!(
        redact_secrets(r#"Basic "dXNlcjpwYXNz" retry=1"#),
        r#"Basic "[REDACTED]" retry=1"#
    );
    assert_eq!(
        redact_secrets(r#"Token "tok_standalone" retry=1"#),
        r#"Token "[REDACTED]" retry=1"#
    );
    assert_eq!(
        redact_secrets("Digest 'dig_standalone' retry=1"),
        "Digest '[REDACTED]' retry=1"
    );
    assert_eq!(
        redact_secrets("req failed Bearer tok_9988 retry=1"),
        "req failed Bearer [REDACTED] retry=1"
    );

    // الحفاظ على النصوص النظيفة دون إيجابيات كاذبة
    let clean = "token refreshed successfully";
    let res = redact_secrets(clean);
    assert!(matches!(res, Cow::Borrowed(_)));
    assert!(std::ptr::eq(res.as_ptr(), clean.as_ptr()));
}

#[test]
fn unified_colon_spacing_preserves_header_spaces() {
    assert_eq!(
        redact_secrets("header token: bearer_secret_42, region=eu"),
        "header token: [REDACTED], region=eu"
    );
    assert_eq!(
        redact_secrets("header token\u{2009}:\u{00A0}sec456, region=eu"),
        "header token\u{2009}:\u{00A0}[REDACTED], region=eu"
    );
    assert_eq!(redact_secrets("token= abc123"), "token=[REDACTED]");
}

#[test]
fn acronym_to_titlecase_sensitive_keys_redact_in_kv_and_json_without_false_positives() {
    let sensitive_keys = [
        "JWTSecret",
        "CSRFToken",
        "DBPassword",
        "HTTPAuthorization",
        "TLSPrivateKey",
        "OAuthToken",
        "SSHPrivateKey",
    ];

    for key in sensitive_keys {
        assert!(
            is_sensitive_key(key),
            "expected `{key}` to be recognized as sensitive"
        );

        let kv = format!("{key}=super_secret_val status=200");
        let kv_redacted = redact_secrets(&kv);
        assert!(!kv_redacted.contains("super_secret_val"));
        assert_eq!(kv_redacted, format!("{key}=[REDACTED] status=200"));

        let json = format!(r#"{{"{key}": "super_secret_val", "ok": true}}"#);
        let json_redacted = redact_secrets(&json);
        assert!(!json_redacted.contains("super_secret_val"));
        assert_eq!(
            json_redacted,
            format!(r#"{{"{key}": "[REDACTED]", "ok": true}}"#)
        );
    }

    // عدم إثارة إيجابيات كاذبة على الكلمات الملتصقة غير الحساسة.
    for clean_key in ["notasecret", "notatoken", "HTMLParser", "HTTPStatus"] {
        assert!(
            !is_sensitive_key(clean_key),
            "expected `{clean_key}` not to be sensitive"
        );
        let kv = format!("{clean_key}=public_val");
        let res = redact_secrets(&kv);
        assert!(matches!(res, Cow::Borrowed(_)));
        assert!(std::ptr::eq(res.as_ptr(), kv.as_ptr()));
    }
}

#[test]
fn rfc7616_digest_auth_params_redact_completely_and_preserve_trailing_fields() {
    let header = concat!(
        r#"Authorization: Digest username="Mufasa", realm="http-auth@example.org", "#,
        r#"uri="/dir/index.html", algorithm=SHA-256, "#,
        r#"nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", "#,
        r#"nc=00000001, cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", "#,
        r#"qop=auth, response="753927fa0e85d155564e2e272a28d180", "#,
        r#"opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS" status=200"#
    );
    let redacted = redact_secrets(header);
    for leaked in [
        "Mufasa",
        "http-auth@example.org",
        "7ypf/xlj9XXwfDPEoM4URrv",
        "f2/wE4q74E6zIJEtWaHKaf5wv",
        "753927fa0e85d155564e2e272a28d180",
        "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS",
    ] {
        assert!(
            !redacted.contains(leaked),
            "leaked `{leaked}` in `{redacted}`"
        );
    }
    assert_eq!(redacted, "Authorization: Digest [REDACTED] status=200");

    // الاقتباسات المهربة والفواصل داخل القيم المقتبسة
    let escaped = r#"Authorization: Digest username="a\"b, c", response="deadbeef" status=200"#;
    assert_eq!(
        redact_secrets(escaped),
        "Authorization: Digest [REDACTED] status=200"
    );

    // التوقف قبل السطر الجديد وفواصل الحاويات
    assert_eq!(
        redact_secrets("Authorization: Digest username=\"alice\", response=\"r1\"\nnext=ok"),
        "Authorization: Digest [REDACTED]\nnext=ok"
    );
    assert_eq!(
        redact_secrets("Authorization: Digest username=\"alice\",\nnext=ok"),
        "Authorization: Digest [REDACTED],\nnext=ok"
    );
    assert_eq!(
        redact_secrets("[Authorization: Digest username=alice, response=r1]"),
        "[Authorization: Digest [REDACTED]]"
    );
    assert_eq!(
        redact_secrets("Authorization: Digest username=alice, response=r1; next=ok"),
        "Authorization: Digest [REDACTED]; next=ok"
    );

    // الفشل المغلق عند اقتباس غير مغلق
    let unclosed =
        r#"Authorization: Digest username="alice", response="unclosed_secret status=200"#;
    let unclosed_redacted = redact_secrets(unclosed);
    assert!(!unclosed_redacted.contains("alice"));
    assert!(!unclosed_redacted.contains("unclosed_secret"));
    assert_eq!(unclosed_redacted, "Authorization: Digest [REDACTED]");

    // Digest مستقل مع معاملات مقابل نص عادي نظيف
    assert_eq!(
        redact_secrets(r#"Digest username="alice", nonce="n1", response="r1" status=200"#),
        "Digest [REDACTED] status=200"
    );
    let clean_prose = "Digest check failed for payload";
    let prose_res = redact_secrets(clean_prose);
    assert!(matches!(prose_res, Cow::Borrowed(_)));
    assert!(std::ptr::eq(prose_res.as_ptr(), clean_prose.as_ptr()));
}

#[test]
fn repeated_escaped_quotes_100kb_runs_in_linear_time_and_redacts_nested_secrets() {
    let escaped_prefix = r#"\""#.repeat(50_000); // 100 KB of repeated escaped double quotes

    // 1. Unclosed escaped-quote payload with no secrets stays zero-copy Cow::Borrowed.
    let start_clean = std::time::Instant::now();
    let clean_res = redact_secrets(&escaped_prefix);
    assert!(matches!(clean_res, Cow::Borrowed(_)));
    assert!(std::ptr::eq(clean_res.as_ptr(), escaped_prefix.as_ptr()));
    assert!(
        start_clean.elapsed() < std::time::Duration::from_secs(2),
        "expected linear-time scan on 100 KB unclosed escaped quotes"
    );

    // 2. Unclosed escaped-quote payload with a nested secret assignment still redacts it.
    let unclosed_with_secret = format!("{escaped_prefix} token=top_secret_999 status=200");
    let start_unclosed = std::time::Instant::now();
    let unclosed_res = redact_secrets(&unclosed_with_secret);
    assert!(!unclosed_res.contains("top_secret_999"));
    assert!(unclosed_res.ends_with(" token=[REDACTED] status=200"));
    assert!(
        start_unclosed.elapsed() < std::time::Duration::from_secs(2),
        "expected linear-time scan on 100 KB unclosed escaped quotes with nested secret"
    );

    // 3. Long closed non-sensitive JSON string value with escaped quotes and nested secret assignment.
    let closed_with_secret =
        format!(r#"{{"note": "{escaped_prefix} token=nested_secret_42", "ok": true}}"#);
    let start_closed = std::time::Instant::now();
    let closed_res = redact_secrets(&closed_with_secret);
    assert!(!closed_res.contains("nested_secret_42"));
    assert!(closed_res.ends_with(r#" token=[REDACTED]", "ok": true}"#));
    assert!(
        start_closed.elapsed() < std::time::Duration::from_secs(2),
        "expected linear-time scan on 100 KB closed escaped quotes with nested secret"
    );

    // 4. Long closed non-sensitive quoted key with escaped quotes stays zero-copy in linear time.
    let closed_clean_key = format!(r#""{escaped_prefix}": "ok""#);
    let start_key = std::time::Instant::now();
    let closed_key_res = redact_secrets(&closed_clean_key);
    assert!(matches!(closed_key_res, Cow::Borrowed(_)));
    assert!(std::ptr::eq(
        closed_key_res.as_ptr(),
        closed_clean_key.as_ptr()
    ));
    assert!(
        start_key.elapsed() < std::time::Duration::from_secs(2),
        "expected linear-time scan on 100 KB closed escaped-quote key"
    );
}
