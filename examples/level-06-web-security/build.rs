#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn auth_and_access_specs() -> Vec<SnippetSpec<'static>> {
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

fn protocol_and_infra_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l63_transfer_funds",
            "03-csrf-clickjacking-cors-and-cswsh.md",
            &["const ALLOWED_ORIGIN", "async fn transfer_funds("],
        )
        .with_strip_tokio_main()
        .with_replacements(&[
            ("const ALLOWED_ORIGIN", "pub(crate) const ALLOWED_ORIGIN"),
            (
                "async fn transfer_funds(",
                "pub(crate) async fn transfer_funds(",
            ),
        ]),
        SnippetSpec::new(
            "l64_items_and_upload",
            "04-injection-xss-file-upload-and-parsing.md",
            &[
                "const PNG_SIGNATURE",
                "async fn list_items(",
                "async fn upload_avatar(",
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
            "l64_find_role_by_email",
            "04-injection-xss-file-upload-and-parsing.md",
            &["async fn find_role_by_email("],
        )
        .with_replacements(&[(
            "async fn find_role_by_email(",
            "pub(crate) async fn find_role_by_email(",
        )]),
        SnippetSpec::new(
            "l64_validate_upload",
            "04-injection-xss-file-upload-and-parsing.md",
            &["pub fn validate_upload("],
        ),
        SnippetSpec::new(
            "l65_safe_webhook_preview",
            "05-protocol-ssrf-and-request-smuggling.md",
            &["async fn safe_webhook_preview("],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn safe_webhook_preview(",
            "pub(crate) async fn safe_webhook_preview(",
        )]),
        SnippetSpec::new(
            "l65b_safe_account_page",
            "05b-cache-poisoning-and-race-conditions.md",
            &["async fn safe_account_page("],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn safe_account_page(",
            "pub(crate) async fn safe_account_page(",
        )]),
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
            "l67_safe_tenant_gate",
            "07-owasp-2020-2026-matrix-and-rust-defenses.md",
            &["async fn safe_tenant_gate("],
        )
        .with_strip_tokio_main()
        .with_replacements(&[(
            "async fn safe_tenant_gate(",
            "pub(crate) async fn safe_tenant_gate(",
        )]),
    ]
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-06-web-and-application-security");

    let mut specs = auth_and_access_specs();
    specs.extend(protocol_and_infra_specs());
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
