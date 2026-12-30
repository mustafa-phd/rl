use rl_snippet_harness::SnippetSpec;

pub fn specs() -> Vec<SnippetSpec<'static>> {
    let mut out = section0_specs();
    out.extend(l61_inline_specs());
    out.extend(l62_inline_specs());
    out
}

fn section0_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l61_rotate_signing_key",
            "01-authentication-identity-and-ato.md",
            &["async fn rotate_signing_key(", "Some(\"stepup-9f2a\")"],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn rotate_signing_key(",
            "pub(crate) async fn rotate_signing_key(",
        )]),
        SnippetSpec::new(
            "l61b_finish_login",
            "01b-passkeys-argon2id-and-mfa-hardening.md",
            &["async fn finish_login(", "pending_challenges.remove("],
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
            "l61c_redeem_recovery",
            "01c-account-recovery-and-enterprise-identity.md",
            &[
                "async fn confirm_recovery_page(",
                "async fn redeem_recovery_token(",
            ],
        )
        .with_strip_tokio_main()
        .with_replacements(&[
            ("type RecoveryTokens =", "pub(crate) type RecoveryTokens ="),
            (
                "async fn confirm_recovery_page(",
                "pub(crate) async fn confirm_recovery_page(",
            ),
            (
                "async fn redeem_recovery_token(",
                "pub(crate) async fn redeem_recovery_token(",
            ),
        ]),
        SnippetSpec::new(
            "l62_get_invoice",
            "02-authorization-idor-and-data-exposure.md",
            &["async fn get_invoice(", "owner == tenant_id"],
        )
        .with_strip_tokio_main()
        .with_replacements(&[("async fn get_invoice(", "pub(crate) async fn get_invoice(")]),
        SnippetSpec::new(
            "l62_authenticated_user",
            "02-authorization-idor-and-data-exposure.md",
            &[
                "struct AuthenticatedUser",
                "impl FromRequestParts<Arc<AuthIssuer>> for AuthenticatedUser",
            ],
        )
        .with_replacements(&[
            (
                "struct AuthenticatedUser {",
                "pub(crate) struct AuthenticatedUser {",
            ),
            ("actor: Actor,", "pub(crate) actor: Actor,"),
        ]),
        SnippetSpec::new(
            "l62_update_profile",
            "02-authorization-idor-and-data-exposure.md",
            &["struct UpdateProfileRequest", "async fn update_profile("],
        )
        .with_replacements(&[
            (
                "struct UpdateProfileRequest",
                "pub(crate) struct UpdateProfileRequest",
            ),
            (
                "async fn update_profile(",
                "pub(crate) async fn update_profile(",
            ),
        ]),
        SnippetSpec::new(
            "l62_extract_actor",
            "02-authorization-idor-and-data-exposure.md",
            &["fn extract_actor("],
        )
        .with_replacements(&[("fn extract_actor(", "pub(crate) fn extract_actor(")]),
        SnippetSpec::new(
            "l62b_delete_deployment_safe",
            "02b-rbac-abac-rebac-and-policy-engines.md",
            &[
                "struct VerifiedPrincipal",
                "async fn delete_deployment_safe(",
            ],
        )
        .with_strip_tokio_main()
        .with_replacements(&[
            ("const TOKEN_DOMAIN", "pub(crate) const TOKEN_DOMAIN"),
            ("struct AuthState {", "pub(crate) struct AuthState {"),
            (
                "struct VerifiedPrincipal {",
                "pub(crate) struct VerifiedPrincipal {",
            ),
            (
                "signing_key: [u8; 32],",
                "pub(crate) signing_key: [u8; 32],",
            ),
            (
                "async fn delete_deployment_safe(",
                "pub(crate) async fn delete_deployment_safe(",
            ),
        ]),
    ]
}

fn l61_inline_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l61_sealed_verifier",
            "01-authentication-identity-and-ato.md",
            &["pub mod sealed_verifier"],
        ),
        SnippetSpec::new(
            "l61_sealed_verifier_raw",
            "01-authentication-identity-and-ato.md",
            &["pub mod sealed_verifier"],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l61_otp_guard",
            "01-authentication-identity-and-ato.md",
            &["pub struct OtpGuard"],
        )
        .with_replacements(&[("enum OtpGuardError {", "pub(crate) enum OtpGuardError {")])
        .with_module_and_run_from("let mut single_use = OtpGuard::new("),
        SnippetSpec::new(
            "l61_canonical_subject_id",
            "01-authentication-identity-and-ato.md",
            &["struct CanonicalSubjectId"],
        )
        .with_replacements(&[
            ("enum SubjectIdError {", "pub(crate) enum SubjectIdError {"),
            (
                "struct CanonicalSubjectId(String);",
                "pub(crate) struct CanonicalSubjectId(String);",
            ),
            ("    fn parse(", "    pub(crate) fn parse("),
            ("    fn as_str(", "    pub(crate) fn as_str("),
        ])
        .with_module_and_run_from("let parsed = CanonicalSubjectId::parse("),
        SnippetSpec::new(
            "l61_auth_flow",
            "01-authentication-identity-and-ato.md",
            &["mod auth_flow"],
        )
        .with_replacements(&[("mod auth_flow {", "pub(crate) mod auth_flow {")])
        .with_module_and_run_from("let store = auth_flow::ServerAuthStore::for_server();"),
        SnippetSpec::new(
            "l61_auth_flow_raw",
            "01-authentication-identity-and-ato.md",
            &["mod auth_flow"],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l61b_counter_guard",
            "01b-passkeys-argon2id-and-mfa-hardening.md",
            &["pub mod counter_guard"],
        ),
        SnippetSpec::new(
            "l61b_counter_guard_raw",
            "01b-passkeys-argon2id-and-mfa-hardening.md",
            &["pub mod counter_guard"],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l61b_check_counter",
            "01b-passkeys-argon2id-and-mfa-hardening.md",
            &["enum PasskeyStatus", "fn check_counter("],
        )
        .with_first_match()
        .with_replacements(&[
            ("enum PasskeyStatus {", "pub(crate) enum PasskeyStatus {"),
            ("enum CounterError {", "pub(crate) enum CounterError {"),
            ("fn check_counter(", "pub(crate) fn check_counter("),
        ])
        .with_module_and_run_from("let mut no_counter_stored ="),
        SnippetSpec::new(
            "l61b_hash_password_argon2id",
            "01b-passkeys-argon2id-and-mfa-hardening.md",
            &["fn hash_password_argon2id("],
        )
        .with_replacements(&[
            (
                "enum HashPasswordError {",
                "pub(crate) enum HashPasswordError {",
            ),
            (
                "fn hash_password_argon2id(",
                "pub(crate) fn hash_password_argon2id(",
            ),
        ]),
        SnippetSpec::new(
            "l61b_verify_login_equalized",
            "01b-passkeys-argon2id-and-mfa-hardening.md",
            &["fn verify_login_equalized("],
        )
        .with_replacements(&[
            (
                "enum LoginVerifyError {",
                "pub(crate) enum LoginVerifyError {",
            ),
            (
                "fn verify_login_equalized(",
                "pub(crate) fn verify_login_equalized(",
            ),
        ]),
        SnippetSpec::new(
            "l61c_device_token_vault",
            "01c-account-recovery-and-enterprise-identity.md",
            &["struct DeviceTokenVault"],
        )
        .with_replacements(&[
            ("enum VaultError {", "pub(crate) enum VaultError {"),
            (
                "struct DeviceTokenVault {",
                "pub(crate) struct DeviceTokenVault {",
            ),
            ("    fn new()", "    pub(crate) fn new()"),
            (
                "    fn register_device(",
                "    pub(crate) fn register_device(",
            ),
            (
                "    fn rotate_or_revoke(",
                "    pub(crate) fn rotate_or_revoke(",
            ),
        ])
        .with_module_and_run_from("let mut vault = DeviceTokenVault::new();"),
    ]
}

fn l62_inline_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l62_classify_tsv_cell",
            "02-authorization-idor-and-data-exposure.md",
            &["pub fn classify_tsv_cell("],
        ),
        SnippetSpec::new(
            "l62_auth_mod",
            "02-authorization-idor-and-data-exposure.md",
            &["pub mod auth"],
        ),
        SnippetSpec::new(
            "l62_tenant_vault",
            "02-authorization-idor-and-data-exposure.md",
            &["pub mod tenant_vault"],
        ),
        SnippetSpec::new(
            "l62_tenant_vault_raw",
            "02-authorization-idor-and-data-exposure.md",
            &["pub mod tenant_vault"],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l62_access_control",
            "02-authorization-idor-and-data-exposure.md",
            &["pub mod access_control"],
        ),
        SnippetSpec::new(
            "l62_access_control_raw",
            "02-authorization-idor-and-data-exposure.md",
            &["pub mod access_control"],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l62_auth_issuer",
            "02-authorization-idor-and-data-exposure.md",
            &["struct AuthIssuer {"],
        )
        .with_replacements(&[
            (
                "enum SessionLookupError {",
                "pub(crate) enum SessionLookupError {",
            ),
            ("struct AuthIssuer {", "pub(crate) struct AuthIssuer {"),
            ("    fn try_new()", "    pub(crate) fn try_new()"),
            ("    fn register(", "    pub(crate) fn register("),
            ("    fn verify_at(", "    pub(crate) fn verify_at("),
        ])
        .with_module_and_run_from("let mut issuer = AuthIssuer::try_new()"),
        SnippetSpec::new(
            "l62_scan_jpeg_entropy",
            "02-authorization-idor-and-data-exposure.md",
            &["fn scan_jpeg_entropy("],
        )
        .with_replacements(&[
            ("enum JpegScanError {", "pub(crate) enum JpegScanError {"),
            ("fn scan_jpeg_entropy(", "pub(crate) fn scan_jpeg_entropy("),
        ])
        .with_module_and_run_from("let sample_scan ="),
        SnippetSpec::new(
            "l62b_can_view_object",
            "02b-rbac-abac-rebac-and-policy-engines.md",
            &["fn can_view_object"],
        )
        .with_replacements(&[
            ("enum Relation {", "pub(crate) enum Relation {"),
            (
                "struct RelationTuple<'a> {",
                "pub(crate) struct RelationTuple<'a> {",
            ),
            ("    subject:", "    pub(crate) subject:"),
            ("    relation:", "    pub(crate) relation:"),
            ("    object:", "    pub(crate) object:"),
            ("enum RebacError {", "pub(crate) enum RebacError {"),
            (
                "fn can_view_object<'a>(",
                "pub(crate) fn can_view_object<'a>(",
            ),
        ])
        .with_module_and_run_from("let combined ="),
        SnippetSpec::new(
            "l62b_authorize_export",
            "02b-rbac-abac-rebac-and-policy-engines.md",
            &["fn authorize_export"],
        )
        .with_run_fn_return(
            "(authorize_export(&authorized_actor, &sensitive).is_ok(), authorize_export(&authorized_actor, &other).is_err(), authorize_export(&no_mfa_actor, &sensitive).is_err())",
            "(bool, bool, bool)",
        ),
    ]
}
