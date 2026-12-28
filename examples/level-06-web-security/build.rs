#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-06-web-and-application-security");

    let specs = [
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
            "l64_find_role_by_email",
            "04-injection-xss-file-upload-and-parsing.md",
            &["async fn find_role_by_email("],
        )
        .with_replacements(&[(
            "async fn find_role_by_email(",
            "pub(crate) async fn find_role_by_email(",
        )]),
        // Forward-compatible bridge: once Lesson 6.4 markdown adds the JPEG SOS header+scan byte
        // to `valid_jpeg`, this replacement becomes a harmless no-op.
        SnippetSpec::new(
            "l64_validate_upload",
            "04-injection-xss-file-upload-and-parsing.md",
            &["pub fn validate_upload("],
        )
        .with_replacements(&[(
            "0x11, 0, 0xFF, 0xD9];",
            "0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 0x3F, 0, 0x12, 0xFF, 0xD9];",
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
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
