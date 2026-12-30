use rl_snippet_harness::SnippetSpec;

pub fn specs() -> Vec<SnippetSpec<'static>> {
    let mut out = l65c_specs();
    out.extend(l66_l67_specs());
    out.extend(wave47_split_specs());
    out
}

fn l65c_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l65c_safe_login_redirect",
            "05c-routing-webhooks-and-graphql-security.md",
            &["async fn safe_login_redirect("],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn safe_login_redirect(",
            "pub(crate) async fn safe_login_redirect(",
        )]),
        SnippetSpec::new(
            "l65c_webhook_guard",
            "05c-routing-webhooks-and-graphql-security.md",
            &["struct WebhookGuard"],
        ),
        SnippetSpec::new(
            "l65c_hmac_sha256_verifier",
            "05c-routing-webhooks-and-graphql-security.md",
            &["struct HmacSha256Verifier"],
        )
        .with_replacements(&[
            ("type HmacSha256 =", "pub(crate) type HmacSha256 ="),
            (
                "fn frame_webhook_payload(",
                "pub(crate) fn frame_webhook_payload(",
            ),
            ("trait MacVerifier {", "pub(crate) trait MacVerifier {"),
            (
                "struct HmacSha256Verifier {",
                "pub(crate) struct HmacSha256Verifier {",
            ),
            ("    fn new(", "    pub(crate) fn new("),
        ]),
        SnippetSpec::new(
            "l65c_preflight_depth",
            "05c-routing-webhooks-and-graphql-security.md",
            &["fn preflight_depth("],
        )
        .with_replacements(&[
            (
                "enum GraphqlScanError {",
                "pub(crate) enum GraphqlScanError {",
            ),
            ("fn preflight_depth(", "pub(crate) fn preflight_depth("),
        ])
        .with_module_and_run_from("let legitimate ="),
        SnippetSpec::new(
            "l65c_safe_redirect_path",
            "05c-routing-webhooks-and-graphql-security.md",
            &["fn safe_redirect_path("],
        )
        .with_replacements(&[(
            "fn safe_redirect_path(",
            "pub(crate) fn safe_redirect_path(",
        )])
        .with_module_and_run_from("assert_eq!(\n    build_reset_link("),
        SnippetSpec::new(
            "l65c_safe_relative_redirect",
            "05c-routing-webhooks-and-graphql-security.md",
            &["fn safe_relative_redirect("],
        )
        .with_replacements(&[
            (
                "fn safe_relative_redirect(",
                "pub(crate) fn safe_relative_redirect(",
            ),
            (
                "fn decode_percent_once(",
                "pub(crate) fn decode_percent_once(",
            ),
        ])
        .with_module_and_run_from("assert_eq!(safe_relative_redirect("),
        SnippetSpec::new(
            "l65c_can_read",
            "05c-routing-webhooks-and-graphql-security.md",
            &["pub fn can_read("],
        )
        .with_replacements(&[("mod authz {", "pub(crate) mod authz {")])
        .with_module_and_run_from("use authz::{FieldAccessDecision as Decision"),
        SnippetSpec::new(
            "l65c_can_read_raw",
            "05c-routing-webhooks-and-graphql-security.md",
            &["pub fn can_read("],
        )
        .with_raw_only(),
    ]
}

fn l66_l67_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l66_safe_route_gate",
            "06-infrastructure-dos-and-patch-bypass.md",
            &["async fn safe_route_gate("],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn safe_route_gate(",
            "pub(crate) async fn safe_route_gate(",
        )]),
        SnippetSpec::new(
            "l66_hardened_upload_router",
            "06-infrastructure-dos-and-patch-bypass.md",
            &["fn hardened_upload_router("],
        )
        .with_replacements(&[(
            "fn hardened_upload_router(",
            "pub(crate) fn hardened_upload_router(",
        )]),
        SnippetSpec::new(
            "l66_classify_route",
            "06-infrastructure-dos-and-patch-bypass.md",
            &["fn classify_route("],
        )
        .with_replacements(&[
            ("enum RouteClass {", "pub(crate) enum RouteClass {"),
            ("fn classify_route(", "pub(crate) fn classify_route("),
        ])
        .with_module_and_run_from("assert_eq!(classify_route("),
        SnippetSpec::new(
            "l66_streaming_inflation_guard",
            "06-infrastructure-dos-and-patch-bypass.md",
            &["struct StreamingInflationGuard"],
        )
        .with_replacements(&[
            ("enum InflationError {", "pub(crate) enum InflationError {"),
            (
                "struct StreamingInflationGuard {",
                "pub(crate) struct StreamingInflationGuard {",
            ),
            ("    fn new(", "    pub(crate) fn new("),
            ("    fn record_chunk(", "    pub(crate) fn record_chunk("),
        ])
        .with_module_and_run_from("let mut guard = StreamingInflationGuard::new("),
        SnippetSpec::new(
            "l66_parse_tlv",
            "06-infrastructure-dos-and-patch-bypass.md",
            &["fn parse_tlv("],
        )
        .with_replacements(&[
            (
                "struct TlvRecord<'a> {",
                "pub(crate) struct TlvRecord<'a> {",
            ),
            ("    tag:", "    pub(crate) tag:"),
            ("    flags:", "    pub(crate) flags:"),
            ("    value:", "    pub(crate) value:"),
            ("enum TlvParseError {", "pub(crate) enum TlvParseError {"),
            ("fn parse_tlv(", "pub(crate) fn parse_tlv("),
        ])
        .with_module_and_run_from("let record = parse_tlv("),
        SnippetSpec::new(
            "l66_is_ca_authorized",
            "06-infrastructure-dos-and-patch-bypass.md",
            &["fn is_ca_authorized("],
        )
        .with_replacements(&[("fn is_ca_authorized(", "pub(crate) fn is_ca_authorized(")])
        .with_module_and_run_from("assert!(is_ca_authorized("),
        SnippetSpec::new(
            "l67_safe_tenant_gate",
            "07-owasp-2020-2026-matrix-and-rust-defenses.md",
            &["async fn safe_tenant_gate("],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn safe_tenant_gate(",
            "pub(crate) async fn safe_tenant_gate(",
        )]),
        SnippetSpec::new(
            "l67_release_proofs",
            "07-owasp-2020-2026-matrix-and-rust-defenses.md",
            &["mod release_proofs"],
        )
        .with_replacements(&[("mod release_proofs {", "pub(crate) mod release_proofs {")])
        .with_module_and_run_from("use release_proofs::{"),
        SnippetSpec::new(
            "l67_release_proofs_raw",
            "07-owasp-2020-2026-matrix-and-rust-defenses.md",
            &["mod release_proofs"],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l67_mcp_tool_registry",
            "07-owasp-2020-2026-matrix-and-rust-defenses.md",
            &["struct McpToolRegistry"],
        )
        .with_replacements(&[
            ("enum McpVerifyError {", "pub(crate) enum McpVerifyError {"),
            (
                "struct Sha256Digest([u8; 32]);",
                "pub(crate) struct Sha256Digest(pub(crate) [u8; 32]);",
            ),
            (
                "struct McpToolRegistry {",
                "pub(crate) struct McpToolRegistry {",
            ),
            ("    fn new()", "    pub(crate) fn new()"),
            ("    fn approve(", "    pub(crate) fn approve("),
            ("    fn verify(", "    pub(crate) fn verify("),
        ])
        .with_module_and_run_from("let mut registry = McpToolRegistry::new();"),
    ]
}

fn wave47_split_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l61c_build_recovery_url",
            "01c-account-recovery-and-enterprise-identity.md",
            &["fn build_recovery_url("],
        )
        .with_replacements(&[
            ("enum RecoveryUrlError {", "pub(crate) enum RecoveryUrlError {"),
            ("fn build_recovery_url(", "pub(crate) fn build_recovery_url("),
        ])
        .with_module_and_run_from("assert_eq!("),
        SnippetSpec::new(
            "l65c_build_reset_link_part",
            "05c-routing-webhooks-and-graphql-security.md",
            &[
                "fn is_safe_redirect_layer(",
                "assert!(is_safe_redirect_layer(\"/dashboard\")",
            ],
        )
        .with_run_fn_return(
            "(build_reset_link(\"abc123\"), is_safe_redirect_layer(\"/dashboard\"))",
            "(Option<String>, bool)",
        ),
        SnippetSpec::new(
            "l65c_verify_redirect_layers_part",
            "05c-routing-webhooks-and-graphql-security.md",
            &["fn verify_redirect_layers("],
        )
        .with_run_fn_return(
            "(verify_redirect_layers(\"/dashboard\").is_some(), verify_redirect_layers(\"/%5cevil.com\").is_none())",
            "(bool, bool)",
        ),
        SnippetSpec::new(
            "l65c_skip_graphql_string_part",
            "05c-routing-webhooks-and-graphql-security.md",
            &["enum StringScanError", "fn skip_graphql_string("],
        )
        .with_run_fn_return(
            "skip_graphql_string(br#\"\"a\\\"b { }\" rest\"#, 0).ok()",
            "Option<usize>",
        ),
        SnippetSpec::new(
            "l65c_measure_selection_depth_part",
            "05c-routing-webhooks-and-graphql-security.md",
            &["enum DepthError", "fn measure_selection_depth("],
        )
        .with_run_fn_return(
            "(measure_selection_depth(\"query { id }\", 4096, 3).ok(), measure_selection_depth(&depth_31_attack, 4096, 3).is_err())",
            "(Option<usize>, bool)",
        ),
        SnippetSpec::new(
            "l66_decode_ascii_path_part",
            "06-infrastructure-dos-and-patch-bypass.md",
            &[
                "enum PathDecodeError",
                "assert_eq!(decode_ascii_path(\"/%6detrics\")",
            ],
        )
        .with_run_fn_return("decode_ascii_path(\"/%6detrics\").ok()", "Option<String>"),
        SnippetSpec::new(
            "l66_classify_normalized_path_part",
            "06-infrastructure-dos-and-patch-bypass.md",
            &["enum NormalizedRoute", "fn classify_normalized_path("],
        )
        .with_run_fn_return(
            "(classify_normalized_path(\"/metrics;v=1\") == NormalizedRoute::Internal, classify_normalized_path(\"/health\") == NormalizedRoute::Public)",
            "(bool, bool)",
        ),
        SnippetSpec::new(
            "l67_container_gate_part",
            "07-owasp-2020-2026-matrix-and-rust-defenses.md",
            &["mod container_gate", "NonRootContainer::verify(1000"],
        )
        .with_run_fn_return(
            "NonRootContainer::verify(1000, RootFsPolicy::ReadOnly).unwrap().uid()",
            "u32",
        ),
        SnippetSpec::new(
            "l67_supply_gate_part",
            "07-owasp-2020-2026-matrix-and-rust-defenses.md",
            &["mod supply_gate", "approve_summary"],
        )
        .with_run_fn_return("supply_gate::approve_summary(&tenant, &supply)", "(u64, usize)"),
        SnippetSpec::new(
            "l61_session_tier_part",
            "01-authentication-identity-and-ato.md",
            &["mod session_tier", "issue_fresh"],
        )
        .with_run_fn_return("session.id().to_owned()", "String"),
        SnippetSpec::new(
            "l61_auth_verifier_part",
            "01-authentication-identity-and-ato.md",
            &["struct AuthVerifier", "fn upgrade("],
        )
        .with_run_fn_return("upgraded.session_id", "String"),
    ]
}
