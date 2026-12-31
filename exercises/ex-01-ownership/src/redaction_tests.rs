use super::*;

fn run_stage(f: fn(&str, &mut String) -> bool, line: &str) -> (bool, String) {
    let mut out = String::new();
    let changed = f(line, &mut out);
    (changed, out)
}

#[test]
fn stage1_kv_pairs_and_hardened() {
    let (changed, clean) = run_stage(
        redact_kv_stage1,
        "user=alice action=login key=plain_id notasecret=1",
    );
    assert!(!changed);
    assert_eq!(clean, "user=alice action=login key=plain_id notasecret=1");

    assert_eq!(
        run_stage(redact_kv_stage1, "AWS_SECRET_ACCESS_KEY=abc123 region=eu"),
        (
            true,
            String::from("AWS_SECRET_ACCESS_KEY=[REDACTED] region=eu")
        )
    );
    assert_eq!(
        run_stage(redact_kv_stage1, "SECRET_KEY=hunter2 env=prod").1,
        "SECRET_KEY=[REDACTED] env=prod"
    );
    assert_eq!(
        run_stage(redact_kv_stage1, "secrets=abc123 ok=1").1,
        "secrets=[REDACTED] ok=1"
    );
    assert_eq!(
        run_stage(redact_kv_stage1, "secret=ab,cd next=ok").1,
        "secret=[REDACTED] next=ok"
    );
    assert_eq!(
        run_stage(redact_kv_stage1, "secret= top123 next=ok").1,
        "secret=[REDACTED] next=ok"
    );
    assert_eq!(
        run_stage(redact_kv_stage1, "secret=\"my top secret\" next=ok").1,
        "secret=\"[REDACTED]\" next=ok"
    );
    assert_eq!(
        run_stage(redact_kv_stage1, "secret='a,b' next=ok").1,
        "secret='[REDACTED]' next=ok"
    );
    assert_eq!(
        run_stage(redact_kv_stage1, "secret=").1,
        "secret=[REDACTED]"
    );
    assert_eq!(
        run_stage(redact_kv_stage1, "secret= ").1,
        "secret=[REDACTED]"
    );
    assert_eq!(
        run_stage(redact_kv_stage1, "token=\nnext=ok").1,
        "token=[REDACTED]\nnext=ok"
    );
}

#[test]
fn stage2_json_strings_preserve_valid_json() {
    let (changed, clean) = run_stage(
        redact_json_strings_stage2,
        r#"{"user": "alice", "notasecret": "public"}"#,
    );
    assert!(!changed);
    assert_eq!(clean, r#"{"user": "alice", "notasecret": "public"}"#);

    assert_eq!(
        run_stage(redact_json_strings_stage2, r#"{"secret":"abc"}"#),
        (true, String::from(r#"{"secret":"[REDACTED]"}"#))
    );
    assert_eq!(
        run_stage(
            redact_json_strings_stage2,
            r#"{"outer":{"api_key":"a\"b\\c","password":"p1","user":"alice"}}"#
        )
        .1,
        r#"{"outer":{"api_key":"[REDACTED]","password":"[REDACTED]","user":"alice"}}"#
    );
    assert_eq!(
        run_stage(
            redact_json_strings_stage2,
            "{\"secret\":\n  \"top_secret\"}"
        )
        .1,
        "{\"secret\":\n  \"[REDACTED]\"}"
    );
}

#[test]
fn stage3_json_arrays_and_objects_under_sensitive_keys() {
    let (changed, clean) = run_stage(
        redact_json_containers_stage3,
        r#"{"tags": ["a", "b"], "ok": true}"#,
    );
    assert!(!changed);
    assert_eq!(clean, r#"{"tags": ["a", "b"], "ok": true}"#);

    assert_eq!(
        run_stage(
            redact_json_containers_stage3,
            r#"{"secrets": ["s1", "s2"], "public": "ok"}"#
        ),
        (
            true,
            String::from(r#"{"secrets": "[REDACTED]", "public": "ok"}"#)
        )
    );
    assert_eq!(
        run_stage(
            redact_json_containers_stage3,
            r#"{"secret": {"value": "top_secret"}, "ok": true}"#
        )
        .1,
        r#"{"secret": "[REDACTED]", "ok": true}"#
    );
    assert_eq!(
        run_stage(
            redact_json_containers_stage3,
            r#"{"secrets": ["a]b", "{\"k\": \"v\\\"1\"}"], "public": "ok"}"#
        )
        .1,
        r#"{"secrets": "[REDACTED]", "public": "ok"}"#
    );
    let (unclosed_redacted, unclosed) =
        run_stage(redact_json_containers_stage3, r#"{"secrets": ["s1", "s2""#);
    assert!(unclosed_redacted);
    assert!(!unclosed.contains("s1"));
    assert!(!unclosed.contains("s2"));
    assert_eq!(unclosed, r#"{"secrets": "[REDACTED]""#);
}

#[test]
fn stage4_auth_schemes_headers_and_standalone() {
    let (changed, clean) = run_stage(redact_auth_schemes_stage4, "GET /health status=200");
    assert!(!changed);
    assert_eq!(clean, "GET /health status=200");

    assert_eq!(
        run_stage(
            redact_auth_schemes_stage4,
            "Authorization: Bearer eyJ.sig.123 status=200"
        ),
        (
            true,
            String::from("Authorization: Bearer [REDACTED] status=200")
        )
    );
    assert_eq!(
        run_stage(
            redact_auth_schemes_stage4,
            r#"Authorization: Bearer "my_secret_token" status=200"#
        )
        .1,
        r#"Authorization: Bearer "[REDACTED]" status=200"#
    );
    assert_eq!(
        run_stage(redact_auth_schemes_stage4, "retry Bearer tok_9988 ok=1").1,
        "retry Bearer [REDACTED] ok=1"
    );
    assert_eq!(
        run_stage(
            redact_auth_schemes_stage4,
            r#"Basic "dXNlcjpwYXNz" retry=1"#
        )
        .1,
        r#"Basic "[REDACTED]" retry=1"#
    );
    assert_eq!(
        run_stage(
            redact_auth_schemes_stage4,
            "Authorization: Token 'tok_123' ok=1"
        )
        .1,
        "Authorization: Token '[REDACTED]' ok=1"
    );
}
