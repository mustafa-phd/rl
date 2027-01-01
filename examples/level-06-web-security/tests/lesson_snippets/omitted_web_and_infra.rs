use std::path::{Path, PathBuf};

use crate::{
    l63_cors_credentials_mode, l64_build_pdfinfo_command, l64_crc32_ieee, l64_join_confined_path,
    l64_json_and_log_hygiene, l64_parse_order_clause, l64_welcome_template,
    l65b_normalize_idempotency_key, l65c_check_graphql_limits, l65c_graphql_multiplicative_cost,
    l65c_safe_path_segment, l66_has_critical_unknown_tag, l66_is_dangling_cname,
    l66_reject_iis_tilde, l67_dispatch_llm_tool,
};

#[test]
fn l63_and_l64_omitted_security_snippets_behavioral_parity() {
    l63_cors_credentials_mode::run();
    assert!(l63_cors_credentials_mode::allow_wildcard_origin(
        l63_cors_credentials_mode::CorsCredentialsMode::DisallowCredentials
    ));
    assert!(!l63_cors_credentials_mode::allow_wildcard_origin(
        l63_cors_credentials_mode::CorsCredentialsMode::AllowCredentials
    ));

    l64_parse_order_clause::run();
    assert_eq!(
        l64_parse_order_clause::parse_order_clause("created_at", "asc"),
        Ok("ORDER BY created_at ASC")
    );
    assert_eq!(
        l64_parse_order_clause::parse_order_clause("id", "asc"),
        Err(l64_parse_order_clause::OrderByError::InvalidColumnOrDirection)
    );

    l64_join_confined_path::run();
    assert_eq!(
        l64_join_confined_path::join_confined_path(Path::new("/uploads"), "dir/file.txt"),
        Ok(PathBuf::from("/uploads/dir/file.txt"))
    );
    assert_eq!(
        l64_join_confined_path::join_confined_path(Path::new("/uploads"), "/etc/passwd"),
        Err(l64_join_confined_path::PathConfineError::ForbiddenCharacters)
    );
    assert_eq!(
        l64_join_confined_path::join_confined_path(Path::new("/uploads"), "C:evil.txt"),
        Err(l64_join_confined_path::PathConfineError::TraversalAttempt)
    );
    assert_eq!(
        l64_join_confined_path::join_confined_path(Path::new("/uploads"), "."),
        Err(l64_join_confined_path::PathConfineError::EmptyRelativePath)
    );

    l64_build_pdfinfo_command::run();
    let cmd = l64_build_pdfinfo_command::build_pdfinfo_command(Path::new("-v"));
    let args: Vec<_> = cmd.get_args().collect();
    assert_eq!(args, ["--", "-v"]);

    l64_crc32_ieee::run();
    assert_eq!(l64_crc32_ieee::crc32_ieee(b"IEND"), 0xAE42_6082);
    assert_eq!(l64_crc32_ieee::crc32_ieee(b"123456789"), 0xCBF4_3926);

    l64_welcome_template::run();
    let tpl = l64_welcome_template::WelcomeTemplate {
        username: "<script>alert(1)</script>",
    };
    assert_eq!(
        tpl.render(),
        "<p>Hello, &lt;script&gt;alert(1)&lt;/script&gt;</p>"
    );

    l64_json_and_log_hygiene::run();
    assert!(!l64_json_and_log_hygiene::requires_string_in_json(
        l64_json_and_log_hygiene::JS_MAX_SAFE_INTEGER
    ));
    assert!(l64_json_and_log_hygiene::requires_string_in_json(
        l64_json_and_log_hygiene::JS_MAX_SAFE_INTEGER + 1
    ));
    let clean_log = l64_json_and_log_hygiene::sanitize_log_field("ok\r\n\x1b[31m");
    assert!(!clean_log.contains(['\r', '\n', '\x1b']));
}

#[test]
fn l65b_l65c_l66_and_l67_omitted_security_snippets_behavioral_parity() {
    l65b_normalize_idempotency_key::run();
    assert_eq!(
        l65b_normalize_idempotency_key::normalize_idempotency_key("  key-1 "),
        Ok("key-1")
    );
    assert_eq!(
        l65b_normalize_idempotency_key::normalize_idempotency_key("a\nb"),
        Err(l65b_normalize_idempotency_key::IdempotencyKeyError::Invalid)
    );
    assert_eq!(
        l65b_normalize_idempotency_key::normalize_idempotency_key(&"x".repeat(65)),
        Err(l65b_normalize_idempotency_key::IdempotencyKeyError::Invalid)
    );

    l65c_safe_path_segment::run();
    assert_eq!(l65c_safe_path_segment::safe_path_segment(".."), None);
    assert_eq!(l65c_safe_path_segment::safe_path_segment("."), None);
    assert_eq!(
        l65c_safe_path_segment::safe_path_segment("order-9_a"),
        Some("order-9_a")
    );
    assert_eq!(
        l65c_safe_path_segment::encode_query_param("a&b=c"),
        "a%26b%3Dc"
    );

    l65c_graphql_multiplicative_cost::run();
    assert_eq!(
        l65c_graphql_multiplicative_cost::graphql_multiplicative_cost(&[10, 5], 100),
        Ok(60)
    );
    assert_eq!(
        l65c_graphql_multiplicative_cost::graphql_multiplicative_cost(&[100, 100], 100),
        Err(l65c_graphql_multiplicative_cost::GraphqlCostError::CostLimitExceeded)
    );

    l65c_check_graphql_limits::run();
    assert_eq!(
        l65c_check_graphql_limits::check_graphql_limits(2, 3, 5, 5),
        Ok(())
    );
    assert_eq!(
        l65c_check_graphql_limits::check_graphql_limits(6, 1, 5, 5),
        Err(l65c_check_graphql_limits::GraphqlLimitError::DepthExceeded)
    );
    assert_eq!(
        l65c_check_graphql_limits::check_graphql_limits(1, 6, 5, 5),
        Err(l65c_check_graphql_limits::GraphqlLimitError::AliasesExceeded)
    );

    l66_is_dangling_cname::run();
    assert!(l66_is_dangling_cname::is_dangling_cname(
        "dead.azurewebsites.net.",
        &["live.azurewebsites.net"]
    ));

    l66_reject_iis_tilde::run();
    for tilde_probe in [
        "/BACKUP~1.ZIP",
        "/secret%7e1/",
        "/secret%7E1/",
        "/secret%257e1/",
        "/secret%257E1/",
        "/secret%25%37%651/",
        "/secret%25257e1/",
        "/secret\u{FF05}7e1/",
        "/secret%\u{FF17}\u{FF45}1/",
        "/BACKUP\u{FF5E}1.ZIP",
        "/BACKUP%ef%bd%9e1.ZIP",
    ] {
        assert_eq!(
            l66_reject_iis_tilde::reject_iis_tilde(tilde_probe),
            Err(l66_reject_iis_tilde::PathProbeError::IisTildeProbe),
            "reject_iis_tilde must reject {tilde_probe:?}"
        );
    }
    for malformed in ["/secret%7", "/secret%ZZ", "/secret%ff"] {
        assert_eq!(
            l66_reject_iis_tilde::reject_iis_tilde(malformed),
            Err(l66_reject_iis_tilde::PathProbeError::MalformedPercentEncoding),
            "reject_iis_tilde must reject malformed percent escape {malformed:?}"
        );
    }
    assert_eq!(
        l66_reject_iis_tilde::reject_iis_tilde("/secret%2525257e1/"),
        Err(l66_reject_iis_tilde::PathProbeError::ExcessiveEncodingDepth)
    );
    assert_eq!(
        l66_reject_iis_tilde::reject_iis_tilde("/public/report.pdf"),
        Ok("/public/report.pdf")
    );
    assert_eq!(
        l66_reject_iis_tilde::reject_iis_tilde("/public/my%20report.pdf"),
        Ok("/public/my%20report.pdf")
    );

    l66_has_critical_unknown_tag::run();
    assert!(!l66_has_critical_unknown_tag::has_critical_unknown_tag(&[
        l66_has_critical_unknown_tag::CaaRecord {
            flags: 0x80,
            tag: "issuewild",
            value: ";",
        }
    ]));

    l67_dispatch_llm_tool::run();
    assert_eq!(
        l67_dispatch_llm_tool::dispatch_llm_tool("search_docs", "  rust  ", 3),
        Ok("tenant=3 docs=rust".to_string())
    );
    assert_eq!(
        l67_dispatch_llm_tool::dispatch_llm_tool("get_order_status", "not-a-num", 3),
        Err(l67_dispatch_llm_tool::ToolDispatchError::InvalidOrderId)
    );
    assert_eq!(
        l67_dispatch_llm_tool::dispatch_llm_tool("exec_shell", "id", 3),
        Err(l67_dispatch_llm_tool::ToolDispatchError::UnapprovedTool)
    );
}
