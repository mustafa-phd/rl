use rl_snippet_harness::SnippetSpec;

pub fn specs() -> Vec<SnippetSpec<'static>> {
    let mut out = auth_external_and_totp_specs();
    out.extend(access_csrf_injection_external_specs());
    out.extend(protocol_infra_owasp_external_specs());
    out
}

fn auth_external_and_totp_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l61_ext_vuln_rotate_key",
            "01-authentication-identity-and-ato.md",
            &[
                "async fn rotate_signing_key(",
                "token.starts_with(\"primary-\")",
            ],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn rotate_signing_key(",
            "pub(crate) async fn rotate_signing_key(",
        )]),
        SnippetSpec::new(
            "l61_ext_verify_otp_ct",
            "01-authentication-identity-and-ato.md",
            &["fn verify_otp_constant_time(", "expected.ct_eq(provided)"],
        )
        .with_replacements(&[(
            "fn verify_otp_constant_time(",
            "pub(crate) fn verify_otp_constant_time(",
        )]),
        SnippetSpec::new(
            "l61_ext_register_deny_unknown",
            "01-authentication-identity-and-ato.md",
            &["#[serde(deny_unknown_fields)]", "struct RegisterRequest {"],
        )
        .with_replacements(&[
            (
                "struct RegisterRequest {",
                "pub(crate) struct RegisterRequest {",
            ),
            ("email: String,", "pub(crate) email: String,"),
        ]),
        SnippetSpec::new(
            "l61_ext_auth_machine",
            "01-authentication-identity-and-ato.md",
            &["mod auth_machine {", "pub fn step_up("],
        )
        .with_replacements(&[("mod auth_machine {", "pub(crate) mod auth_machine {")]),
        SnippetSpec::new(
            "l61b_ext_vuln_finish_login",
            "01b-passkeys-argon2id-and-mfa-hardening.md",
            &["async fn finish_login(", "pending_challenges.contains("],
        )
        .with_strip_tokio_main()
        .with_replacements(&[
            ("struct AuthState {", "pub(crate) struct AuthState {"),
            (
                "pending_challenges: HashSet<&'static str>,",
                "pub(crate) pending_challenges: HashSet<&'static str>,",
            ),
            ("issued_sessions: u32,", "pub(crate) issued_sessions: u32,"),
            (
                "async fn finish_login(",
                "pub(crate) async fn finish_login(",
            ),
        ]),
        SnippetSpec::new(
            "l61b_ext_register_hardware_passkey",
            "01b-passkeys-argon2id-and-mfa-hardening.md",
            &[
                "fn register_hardware_passkey(",
                "PasskeySyncState::DeviceBound",
            ],
        )
        .with_replacements(&[(
            "fn register_hardware_passkey(",
            "pub(crate) fn register_hardware_passkey(",
        )]),
        SnippetSpec::new(
            "l61b_record_totp_step",
            "01b-passkeys-argon2id-and-mfa-hardening.md",
            &[
                "fn record_totp_step(",
                "candidate_slot.abs_diff(now_slot) > clock_skew",
            ],
        )
        .with_replacements(&[
            ("enum TotpError {", "pub(crate) enum TotpError {"),
            ("fn record_totp_step(", "pub(crate) fn record_totp_step("),
        ])
        .with_module_and_run_from("let mut high_water = HashMap::new();"),
        SnippetSpec::new(
            "l61c_ext_vuln_recover",
            "01c-account-recovery-and-enterprise-identity.md",
            &["async fn vulnerable_recover(", "password reset unlocked"],
        )
        .with_strip_tokio_main()
        .with_replacements(&[
            ("type RecoveryTokens =", "pub(crate) type RecoveryTokens ="),
            (
                "async fn vulnerable_recover(",
                "pub(crate) async fn vulnerable_recover(",
            ),
        ]),
        SnippetSpec::new(
            "l61c_ext_remember_me_test",
            "01c-account-recovery-and-enterprise-identity.md",
            &["fn remember_me_rotates_and_revokes_on_theft()"],
        )
        .with_replacements(&[
            ("#[test]", ""),
            (
                "fn remember_me_rotates_and_revokes_on_theft()",
                "pub(crate) fn remember_me_rotates_and_revokes_on_theft()",
            ),
        ]),
    ]
}

fn access_csrf_injection_external_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l62_ext_vuln_get_invoice",
            "02-authorization-idor-and-data-exposure.md",
            &[
                "async fn get_invoice(",
                "INVOICES.iter().find(",
                "ثغرة IDOR",
            ],
        )
        .with_strip_tokio_main()
        .with_replacements(&[("async fn get_invoice(", "pub(crate) async fn get_invoice(")]),
        SnippetSpec::new(
            "l62_ext_fetch_invoice",
            "02-authorization-idor-and-data-exposure.md",
            &["fn fetch_invoice<'a>(", "TenantScoped<Invoice>"],
        )
        .with_replacements(&[
            ("struct Invoice {", "pub(crate) struct Invoice {"),
            ("    id: u64,", "    pub(crate) id: u64,"),
            ("    owner_id: u64,", "    pub(crate) owner_id: u64,"),
            (
                "    memo: &'static str,",
                "    pub(crate) memo: &'static str,",
            ),
            ("fn fetch_invoice<'a>(", "pub(crate) fn fetch_invoice<'a>("),
        ]),
        SnippetSpec::new(
            "l62_ext_strip_jpeg_app1",
            "02-authorization-idor-and-data-exposure.md",
            &["fn strip_jpeg_app1_segments(", "strip_jpeg_exif_metadata"],
        )
        .with_replacements(&[(
            "fn strip_jpeg_app1_segments(",
            "pub(crate) fn strip_jpeg_app1_segments(",
        )]),
        SnippetSpec::new(
            "l62b_ext_vuln_delete_deployment",
            "02b-rbac-abac-rebac-and-policy-engines.md",
            &[
                "async fn delete_deployment(",
                "deleted deployment {deploy_id}",
            ],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn delete_deployment(",
            "pub(crate) async fn delete_deployment(",
        )]),
        SnippetSpec::new(
            "l63_ext_vuln_transfer_funds",
            "03-csrf-clickjacking-cors-and-cswsh.md",
            &[
                "async fn transfer_funds(",
                "remaining balance=$",
                "ثغرة CSRF",
            ],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn transfer_funds(",
            "pub(crate) async fn transfer_funds(",
        )]),
        SnippetSpec::new(
            "l63_ext_strict_cors_layer",
            "03-csrf-clickjacking-cors-and-cswsh.md",
            &["fn strict_cors_layer() -> CorsLayer"],
        )
        .with_replacements(&[(
            "fn strict_cors_layer() -> CorsLayer",
            "pub(crate) fn strict_cors_layer() -> CorsLayer",
        )]),
        SnippetSpec::new(
            "l64_ext_vuln_list_and_upload",
            "04-injection-xss-file-upload-and-parsing.md",
            &[
                "async fn list_items(",
                "async fn upload_avatar(",
                "ثغرة SQLi",
            ],
        )
        .with_strip_tokio_main()
        .with_replacements(&[
            ("async fn list_items(", "pub(crate) async fn list_items("),
            (
                "async fn upload_avatar(",
                "pub(crate) async fn upload_avatar(",
            ),
        ]),
        SnippetSpec::new(
            "l64_ext_linear_regex",
            "04-injection-xss-file-upload-and-parsing.md",
            &["fn match_linear_time(", "no_catastrophic_backtracking"],
        )
        .with_replacements(&[("fn match_linear_time(", "pub(crate) fn match_linear_time(")]),
    ]
}

fn protocol_infra_owasp_external_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l65_ext_vuln_webhook_preview",
            "05-protocol-ssrf-and-request-smuggling.md",
            &["async fn vulnerable_webhook_preview(", "169.254.169.254"],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn vulnerable_webhook_preview(",
            "pub(crate) async fn vulnerable_webhook_preview(",
        )]),
        SnippetSpec::new(
            "l65_ext_webhook_target_test",
            "05-protocol-ssrf-and-request-smuggling.md",
            &["fn webhook_target_rejects_legacy_ip_and_localhost()"],
        )
        .with_replacements(&[
            ("#[test]", ""),
            (
                "fn webhook_target_rejects_legacy_ip_and_localhost()",
                "pub(crate) fn webhook_target_rejects_legacy_ip_and_localhost()",
            ),
        ]),
        SnippetSpec::new(
            "l65_ext_protocol_smuggling_test",
            "05-protocol-ssrf-and-request-smuggling.md",
            &["fn protocol_smuggling_guards_reject_h1_and_h2_desync()"],
        )
        .with_replacements(&[
            ("#[test]", ""),
            (
                "fn protocol_smuggling_guards_reject_h1_and_h2_desync()",
                "pub(crate) fn protocol_smuggling_guards_reject_h1_and_h2_desync()",
            ),
        ]),
        SnippetSpec::new(
            "l65b_ext_vuln_account_page",
            "05b-cache-poisoning-and-race-conditions.md",
            &["async fn vulnerable_account_page(", "x-forwarded-host"],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn vulnerable_account_page(",
            "pub(crate) async fn vulnerable_account_page(",
        )]),
        SnippetSpec::new(
            "l65b_ext_cache_key_test",
            "05b-cache-poisoning-and-race-conditions.md",
            &["fn cache_key_rejects_deception_and_double_encoding()"],
        )
        .with_replacements(&[
            ("#[test]", ""),
            (
                "fn cache_key_rejects_deception_and_double_encoding()",
                "pub(crate) fn cache_key_rejects_deception_and_double_encoding()",
            ),
        ]),
        SnippetSpec::new(
            "l65c_ext_vuln_login_redirect",
            "05c-routing-webhooks-and-graphql-security.md",
            &["async fn vulnerable_login_redirect(", "x-next-path"],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn vulnerable_login_redirect(",
            "pub(crate) async fn vulnerable_login_redirect(",
        )]),
        SnippetSpec::new(
            "l65c_ext_webhook_verifier_test",
            "05c-routing-webhooks-and-graphql-security.md",
            &["fn webhook_verifier_enforces_internal_hmac_and_replay()"],
        )
        .with_replacements(&[
            ("#[test]", ""),
            (
                "fn webhook_verifier_enforces_internal_hmac_and_replay()",
                "pub(crate) fn webhook_verifier_enforces_internal_hmac_and_replay()",
            ),
        ]),
        SnippetSpec::new(
            "l65c_ext_graphql_budget_test",
            "05c-routing-webhooks-and-graphql-security.md",
            &["fn graphql_budget_rejects_depth_31_aliases_and_introspection()"],
        )
        .with_replacements(&[
            ("#[test]", ""),
            (
                "fn graphql_budget_rejects_depth_31_aliases_and_introspection()",
                "pub(crate) fn graphql_budget_rejects_depth_31_aliases_and_introspection()",
            ),
        ]),
        SnippetSpec::new(
            "l66_ext_vuln_route_gate",
            "06-infrastructure-dos-and-patch-bypass.md",
            &[
                "async fn vulnerable_route_gate(",
                "LEAKED INTERNAL /metrics",
            ],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn vulnerable_route_gate(",
            "pub(crate) async fn vulnerable_route_gate(",
        )]),
        SnippetSpec::new(
            "l66_ext_bounded_blocking_executor",
            "06-infrastructure-dos-and-patch-bypass.md",
            &[
                "struct BoundedBlockingExecutor {",
                "async fn run_blocking<F, R>(",
            ],
        )
        .with_replacements(&[
            ("enum CmsError {", "pub(crate) enum CmsError {"),
            (
                "struct BoundedBlockingExecutor {",
                "pub(crate) struct BoundedBlockingExecutor {",
            ),
            (
                "fn new(max_concurrent: usize)",
                "pub(crate) fn new(max_concurrent: usize)",
            ),
            (
                "fn available_permits(&self)",
                "pub(crate) fn available_permits(&self)",
            ),
            ("fn close(&self)", "pub(crate) fn close(&self)"),
            (
                "async fn run_blocking<F, R>(",
                "pub(crate) async fn run_blocking<F, R>(",
            ),
        ]),
        SnippetSpec::new(
            "l67_ext_vuln_tenant_gate",
            "07-owasp-2020-2026-matrix-and-rust-defenses.md",
            &["async fn vulnerable_tenant_gate(", "LEAKED tenant="],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn vulnerable_tenant_gate(",
            "pub(crate) async fn vulnerable_tenant_gate(",
        )]),
    ]
}
