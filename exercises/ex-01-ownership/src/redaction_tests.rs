use super::*;

#[test]
fn stage1_kv_pairs_zero_copy_and_hardened() {
    let clean = redact_kv_stage1("user=alice action=login key=plain_id notasecret=1");
    assert!(matches!(clean, Cow::Borrowed(_)));

    assert_eq!(
        redact_kv_stage1("AWS_SECRET_ACCESS_KEY=abc123 region=eu"),
        "AWS_SECRET_ACCESS_KEY=[REDACTED] region=eu"
    );
    assert_eq!(
        redact_kv_stage1("SECRET_KEY=hunter2 env=prod"),
        "SECRET_KEY=[REDACTED] env=prod"
    );
    assert_eq!(
        redact_kv_stage1("secrets=abc123 ok=1"),
        "secrets=[REDACTED] ok=1"
    );
    assert_eq!(
        redact_kv_stage1("secret=ab,cd next=ok"),
        "secret=[REDACTED] next=ok"
    );
    assert_eq!(
        redact_kv_stage1("secret= top123 next=ok"),
        "secret=[REDACTED] next=ok"
    );
    assert_eq!(
        redact_kv_stage1("secret=\"my top secret\" next=ok"),
        "secret=\"[REDACTED]\" next=ok"
    );
    assert_eq!(
        redact_kv_stage1("secret='a,b' next=ok"),
        "secret='[REDACTED]' next=ok"
    );
    assert_eq!(redact_kv_stage1("secret="), "secret=[REDACTED]");
    assert_eq!(redact_kv_stage1("secret= "), "secret=[REDACTED]");
    assert_eq!(
        redact_kv_stage1("token=\nnext=ok"),
        "token=[REDACTED]\nnext=ok"
    );
}

#[test]
fn stage2_json_strings_preserve_valid_json() {
    let clean = redact_json_strings_stage2(r#"{"user": "alice", "notasecret": "public"}"#);
    assert!(matches!(clean, Cow::Borrowed(_)));

    assert_eq!(
        redact_json_strings_stage2(r#"{"secret":"abc"}"#),
        r#"{"secret":"[REDACTED]"}"#
    );
    assert_eq!(
        redact_json_strings_stage2(
            r#"{"outer":{"api_key":"a\"b\\c","password":"p1","user":"alice"}}"#
        ),
        r#"{"outer":{"api_key":"[REDACTED]","password":"[REDACTED]","user":"alice"}}"#
    );
    assert_eq!(
        redact_json_strings_stage2("{\"secret\":\n  \"top_secret\"}"),
        "{\"secret\":\n  \"[REDACTED]\"}"
    );
}

#[test]
fn stage3_json_arrays_and_objects_under_sensitive_keys() {
    let clean = redact_json_containers_stage3(r#"{"tags": ["a", "b"], "ok": true}"#);
    assert!(matches!(clean, Cow::Borrowed(_)));

    assert_eq!(
        redact_json_containers_stage3(r#"{"secrets": ["s1", "s2"], "public": "ok"}"#),
        r#"{"secrets": "[REDACTED]", "public": "ok"}"#
    );
    assert_eq!(
        redact_json_containers_stage3(r#"{"secret": {"value": "top_secret"}, "ok": true}"#),
        r#"{"secret": "[REDACTED]", "ok": true}"#
    );
    assert_eq!(
        redact_json_containers_stage3(
            r#"{"secrets": ["a]b", "{\"k\": \"v\\\"1\"}"], "public": "ok"}"#
        ),
        r#"{"secrets": "[REDACTED]", "public": "ok"}"#
    );
    let unclosed = redact_json_containers_stage3(r#"{"secrets": ["s1", "s2""#);
    assert!(!unclosed.contains("s1"));
    assert!(!unclosed.contains("s2"));
    assert_eq!(unclosed, r#"{"secrets": "[REDACTED]""#);
}

#[test]
fn stage4_auth_schemes_headers_and_standalone() {
    let clean = redact_auth_schemes_stage4("GET /health status=200");
    assert!(matches!(clean, Cow::Borrowed(_)));

    assert_eq!(
        redact_auth_schemes_stage4("Authorization: Bearer eyJ.sig.123 status=200"),
        "Authorization: Bearer [REDACTED] status=200"
    );
    assert_eq!(
        redact_auth_schemes_stage4(r#"Authorization: Bearer "my_secret_token" status=200"#),
        r#"Authorization: Bearer "[REDACTED]" status=200"#
    );
    assert_eq!(
        redact_auth_schemes_stage4("retry Bearer tok_9988 ok=1"),
        "retry Bearer [REDACTED] ok=1"
    );
    assert_eq!(
        redact_auth_schemes_stage4(r#"Basic "dXNlcjpwYXNz" retry=1"#),
        r#"Basic "[REDACTED]" retry=1"#
    );
    assert_eq!(
        redact_auth_schemes_stage4("Authorization: Token 'tok_123' ok=1"),
        "Authorization: Token '[REDACTED]' ok=1"
    );
}
