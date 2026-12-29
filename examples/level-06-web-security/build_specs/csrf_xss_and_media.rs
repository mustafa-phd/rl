use rl_snippet_harness::SnippetSpec;

pub fn specs() -> Vec<SnippetSpec<'static>> {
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
            "l63_sign_csrf_token",
            "03-csrf-clickjacking-cors-and-cswsh.md",
            &["fn sign_csrf_token("],
        )
        .with_replacements(&[
            ("enum CsrfSignError {", "pub(crate) enum CsrfSignError {"),
            ("fn sign_csrf_token(", "pub(crate) fn sign_csrf_token("),
            (
                "fn verify_hmac_constant_time(",
                "pub(crate) fn verify_hmac_constant_time(",
            ),
        ]),
        SnippetSpec::new(
            "l63_validate_request",
            "03-csrf-clickjacking-cors-and-cswsh.md",
            &["pub fn validate_request("],
        ),
        SnippetSpec::new(
            "l63_csrf_guard",
            "03-csrf-clickjacking-cors-and-cswsh.md",
            &["struct CsrfGuard"],
        )
        .with_replacements(&[
            ("enum CsrfIssueError {", "pub(crate) enum CsrfIssueError {"),
            ("trait MacVerifier {", "pub(crate) trait MacVerifier {"),
            ("struct StubHmac;", "pub(crate) struct StubHmac;"),
            ("struct CsrfGuard<", "pub(crate) struct CsrfGuard<"),
            ("    fn new(", "    pub(crate) fn new("),
            ("    fn issue(", "    pub(crate) fn issue("),
        ])
        .with_module_and_run_from("let guard = CsrfGuard::new("),
        SnippetSpec::new(
            "l63_verify_csrf",
            "03-csrf-clickjacking-cors-and-cswsh.md",
            &["fn verify_csrf("],
        )
        .with_replacements(&[("fn verify_csrf(", "pub(crate) fn verify_csrf(")])
        .with_module_and_run_from("let demo_sign ="),
        SnippetSpec::new(
            "l63_allow_mutating_fetch",
            "03-csrf-clickjacking-cors-and-cswsh.md",
            &["fn allow_mutating_fetch("],
        )
        .with_replacements(&[(
            "fn allow_mutating_fetch(",
            "pub(crate) fn allow_mutating_fetch(",
        )])
        .with_module_and_run_from("let trusted_origin ="),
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
            "l64_sanitize_user_html",
            "04-injection-xss-file-upload-and-parsing.md",
            &["fn sanitize_user_html("],
        )
        .with_replacements(&[(
            "fn sanitize_user_html(",
            "pub(crate) fn sanitize_user_html(",
        )]),
        SnippetSpec::new(
            "l64_jpeg_sof_dims",
            "04-injection-xss-file-upload-and-parsing.md",
            &["pub fn jpeg_sof_dims("],
        ),
        SnippetSpec::new(
            "l64_check_png_ihdr",
            "04-injection-xss-file-upload-and-parsing.md",
            &["fn check_png_ihdr("],
        )
        .with_replacements(&[
            (
                "const MAX_IMAGE_PIXELS:",
                "pub(crate) const MAX_IMAGE_PIXELS:",
            ),
            (
                "enum PngValidationError {",
                "pub(crate) enum PngValidationError {",
            ),
            ("fn check_png_ihdr(", "pub(crate) fn check_png_ihdr("),
            ("fn build_test_png(", "pub(crate) fn build_test_png("),
        ])
        .with_module_and_run_from("assert_eq!(check_png_ihdr("),
        SnippetSpec::new(
            "l64_encode_for_context",
            "04-injection-xss-file-upload-and-parsing.md",
            &["fn encode_for_context("],
        )
        .with_replacements(&[
            ("enum OutputContext {", "pub(crate) enum OutputContext {"),
            (
                "fn encode_for_context(",
                "pub(crate) fn encode_for_context(",
            ),
            ("fn escape_js_string(", "pub(crate) fn escape_js_string("),
        ])
        .with_module_and_run_from("let html_out ="),
    ]
}
