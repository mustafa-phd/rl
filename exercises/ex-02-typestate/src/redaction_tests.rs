use super::*;

pub(crate) fn assert_cow_redaction_bridge_cases() {
    let clean_kv = redact_kv_stage1("user=alice action=login key=plain_id notasecret=1");
    assert!(matches!(clean_kv, Cow::Borrowed(_)));
    assert_eq!(
        redact_kv_stage1("AWS_SECRET_ACCESS_KEY=abc123 region=eu"),
        "AWS_SECRET_ACCESS_KEY=[REDACTED] region=eu"
    );
    assert_eq!(
        redact_kv_stage1("secret=ab,cd next=ok"),
        "secret=[REDACTED] next=ok"
    );
    assert_eq!(
        redact_kv_stage1("token=\nnext=ok"),
        "token=[REDACTED]\nnext=ok"
    );

    let clean_json = redact_json_strings_stage2(r#"{"user": "alice", "notasecret": "public"}"#);
    assert!(matches!(clean_json, Cow::Borrowed(_)));
    assert_eq!(
        redact_json_strings_stage2(r#"{"secret":"abc"}"#),
        r#"{"secret":"[REDACTED]"}"#
    );

    let clean_arr = redact_json_containers_stage3(r#"{"tags": ["a", "b"], "ok": true}"#);
    assert!(matches!(clean_arr, Cow::Borrowed(_)));
    assert_eq!(
        redact_json_containers_stage3(r#"{"secrets": ["s1", "s2"], "public": "ok"}"#),
        r#"{"secrets": "[REDACTED]", "public": "ok"}"#
    );
    assert_eq!(
        redact_json_containers_stage3(r#"{"secrets": ["s1", "s2""#),
        r#"{"secrets": "[REDACTED]""#
    );

    let clean_auth = redact_auth_schemes_stage4("GET /health status=200");
    assert!(matches!(clean_auth, Cow::Borrowed(_)));
    assert_eq!(
        redact_auth_schemes_stage4(r#"Authorization: Bearer "my_secret_token" status=200"#),
        r#"Authorization: Bearer "[REDACTED]" status=200"#
    );

    let clean_unified = redact_secret_cow("user=alice action=login");
    assert!(matches!(clean_unified, Cow::Borrowed(_)));
    let dirty_unified = redact_secret_cow(r#"{"secret":"top_99"} Authorization: Bearer tok_12"#);
    assert!(matches!(dirty_unified, Cow::Owned(_)));
    assert_eq!(
        dirty_unified,
        r#"{"secret":"[REDACTED]"} Authorization: Bearer [REDACTED]"#
    );

    let clean_rec = parse_and_redact_record("INFO|auth-svc|سلام 🦀 login ok").expect("سطر صالح");
    assert_eq!(clean_rec.0, "INFO");
    assert_eq!(clean_rec.1, "auth-svc");
    assert!(matches!(clean_rec.2, Cow::Borrowed("سلام 🦀 login ok")));
    assert_eq!(parse_and_redact_record("broken_line"), None);
}
