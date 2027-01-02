const L61_MD: &str = include_str!(
    "../../../../level-06-web-and-application-security/01-authentication-identity-and-ato.md"
);
const L61B_MD: &str = include_str!(
    "../../../../level-06-web-and-application-security/01b-passkeys-argon2id-and-mfa-hardening.md"
);
const L61C_MD: &str = include_str!(
    "../../../../level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md"
);
const L62_MD: &str = include_str!(
    "../../../../level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md"
);
const L62B_MD: &str = include_str!(
    "../../../../level-06-web-and-application-security/02b-rbac-abac-rebac-and-policy-engines.md"
);
const L63_MD: &str = include_str!(
    "../../../../level-06-web-and-application-security/03-csrf-clickjacking-cors-and-cswsh.md"
);
const L64_MD: &str = include_str!(
    "../../../../level-06-web-and-application-security/04-injection-xss-file-upload-and-parsing.md"
);
const L65_MD: &str = include_str!(
    "../../../../level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md"
);
const L65B_MD: &str = include_str!(
    "../../../../level-06-web-and-application-security/05b-cache-poisoning-and-race-conditions.md"
);
const L65C_MD: &str = include_str!(
    "../../../../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md"
);
const L66_MD: &str = include_str!(
    "../../../../level-06-web-and-application-security/06-infrastructure-dos-and-patch-bypass.md"
);
const L67_MD: &str = include_str!(
    "../../../../level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md"
);
const EX06_CSRF_SRC: &str =
    include_str!("../../../../exercises/ex-06-web-security/src/injection_csrf.rs");

#[test]
fn l61_to_l64_markdown_and_exercise_parity_invariants() {
    assert!(!L61_MD.contains("rust,ignore"));
    assert!(!L61_MD.contains("format!(\"sha256:"));
    assert!(
        !L61_MD.contains("pass_primary(self, ok: bool")
            && !L61_MD.contains("elevate(self, ok: bool")
    );
    assert!(!L61_MD.contains("pub fn rotate<") && !L61_MD.contains("pub fn token(&self)"));
    assert!(!L61_MD.contains("ومصفوفة `JWT` أعلاه"));
    assert!(L61_MD.contains("StepUpVerifier") && L61_MD.contains("ServerAuthStore"));
    assert!(
        L61_MD.contains("verify_otp_constant_time") && L61_MD.contains("subtle::ConstantTimeEq")
    );
    assert!(L61_MD.contains("src/auth.rs") && L61_MD.contains("level_06_web_security::auth"));
    assert!(L61_MD.contains("verify_password") && L61_MD.contains("verify_mfa"));

    assert!(
        !L61B_MD.contains("record_totp_slot")
            && !L61B_MD.contains("OtpWindowTracker")
            && !L61B_MD.contains("record_slot")
            && !L61B_MD.contains("now_slot ± skew")
            && !L61B_MD.contains("clock_skew: u64")
            && !L61B_MD.contains("let _ = self.blinding_key[0]")
            && L61B_MD.contains("pub struct TotpMaxSkew(u64)")
            && L61B_MD.contains("MAX_TOTP_SKEW_STEPS")
            && L61B_MD.contains("TotpError::SkewOutOfBounds")
            && L61B_MD.contains("candidate_slot.abs_diff(now_slot) <= max_skew.steps()")
    );

    assert!(!L61C_MD.contains("rust,ignore") && !L61C_MD.contains("format!(\"sha256:"));
    assert!(!L61C_MD.contains("CorsCredentialsMode") && !L61C_MD.contains("split_jwt_parts"));
    assert!(
        L61C_MD.contains("CVE-2026-55075")
            && L61C_MD.contains("https://nvd.nist.gov/vuln/detail/CVE-2026-55075")
            && L61C_MD.contains("email_verified")
    );
    assert!(L61C_MD.contains("حرفيًا وبحساسية لحالة الأحرف (`==`)"));
    assert!(
        L61C_MD.contains("RememberMeStore")
            && L61C_MD.contains("is_valid_cookie_part")
            && L61C_MD.contains("fn rotate_or_revoke(")
            && L61C_MD.contains("DeviceTokenVault")
            && L61C_MD
                .contains("level_06_web_security::modern_auth::{RememberMeError, RememberMeStore}")
            && L61C_MD.contains("SessionEpochExhausted")
            && !L61C_MD.contains("epoch.saturating_add(1)")
    );

    assert!(!L62_MD.contains("rust,ignore"));
    assert!(!L62_MD.contains("نزيف المستأجر") && L62_MD.contains("تسرّب بيانات المستأجر"));
    assert!(L62_MD.contains("E0451") && L62_MD.contains("TenantScoped"));
    assert!(
        L62_MD.contains("pub enum Role")
            && L62_MD.contains("Role::Admin")
            && L62_MD.contains("is_admin()")
    );
    assert!(
        L62_MD.contains("parts.headers.get(header::AUTHORIZATION)")
            && L62_MD.contains("SystemTime::now()")
            && L62_MD.contains("Actor::authenticate_at(token, issuer_state.as_ref(), now)")
            && L62_MD.contains("level_06_web_security::injection")
            && L62_MD.contains("strip_jpeg_exif_metadata")
    );

    assert!(!L62B_MD.contains("rust,ignore"));
    assert!(
        L62B_MD.contains("fn can_view_object")
            && L62B_MD.contains("RebacError::DepthLimitExceeded")
            && L62B_MD.contains("RebacError::NodeBudgetExceeded")
            && L62B_MD.contains("PolicyAuthority")
            && L62B_MD.contains("evaluate_abac")
            && L62B_MD.contains("E0451")
            && !L62B_MD.contains(".\n---")
    );

    assert!(!L63_MD.contains("rust,ignore"));
    assert!(!L63_MD.contains("CVE-2026-28363") && !L63_MD.contains("ClawJacked"));
    assert!(
        L63_MD.contains("frame_csrf_payload")
            && L63_MD.contains("CsrfGuard")
            && L63_MD.contains("checked_sub(500)")
            && L63_MD.contains("StatusCode::CONFLICT")
    );
    for port in [":0443", ":00080", ":+443"] {
        assert!(
            EX06_CSRF_SRC.contains(port),
            "starter exercise must test {port:?}"
        );
    }

    assert!(!L64_MD.contains("rust,ignore"));
    assert!(L64_MD.contains("libsql::params!") && L64_MD.contains("?1"));
    assert!(L64_MD.contains("escape_js_string") && L64_MD.contains("sanitize_user_html"));
    assert!(
        L64_MD.contains("level_06_web_security::injection")
            && L64_MD.contains("validate_image_upload")
    );
}

#[test]
fn l65_to_l67_markdown_parity_invariants() {
    assert!(!L65_MD.contains("rust,ignore"));
    assert!(
        !L65_MD.contains("validate_h2_final")
            && !L65_MD.contains("مراجعة سريعة لصياغة Rust")
            && !L65_MD.contains("is_public_endpoint_ip")
            && !L65_MD.contains("is_allowed_ip: fn(IpAddr) -> bool")
            && !L65_MD.contains("b\"@/\\\\?#:[]\".contains")
            && !L65_MD.contains("b\"@/?#\\\\\".contains")
    );
    assert!(
        L65_MD.contains("100.64.0.1")
            && L65_MD.contains("0x7f000001")
            && L65_MD.contains("2606:4700:4700::1111")
    );
    assert!(
        L65_MD.contains("validate_pinned_webhook_target")
            && L65_MD.contains("validate_h2_downgrade_headers")
            && L65_MD.contains("PinnedPublicEndpoint")
            && L65_MD.contains("Ipv6Addr")
            && L65_MD.contains("fn is_public_ipv4(")
            && L65_MD.contains("fn parse_authority(")
            && L65_MD.contains("is_multicast()")
            && L65_MD.contains("is_safe_h2_pair")
            && L65_MD.contains("ChunkParseError::TruncatedSize")
            && L65_MD.contains("ChunkParseError::TruncatedPayload")
            && L65_MD.contains("\"+5\"")
    );

    assert!(!L65B_MD.contains("rust,ignore"));
    assert!(!L65B_MD.contains("impl IntoResponse") && !L65B_MD.contains("response::IntoResponse"));
    assert!(
        !L65B_MD.contains("تطبيع المقاطع")
            && !L65B_MD.contains("طبّع المقاطع")
            && !L65B_MD.contains("وتطبيع `..`")
            && !L65B_MD.contains("يطبّع مقاطع المسار")
            && !L65B_MD.contains("وطبّع مقاطع")
            && !L65B_MD.contains("تطبيع المسار")
            && !L65B_MD.contains("`HashSet::insert` فحصًا وتسجيلًا قبل خصم")
    );
    assert!(
        L65B_MD.contains("canonicalize_cache_key")
            && L65B_MD.contains("level_06_web_security::protocol")
            && L65B_MD.contains("mod billing")
            && L65B_MD.contains("checked_sub(off)")
    );

    assert!(!L65C_MD.contains("rust,ignore"));
    assert!(L65C_MD.contains("Role::Admin") && !L65C_MD.contains("pub admin: bool"));
    assert!(
        L65C_MD.contains("WebhookVerifier")
            && L65C_MD.contains("WebhookVerifier::try_with_config")
            && L65C_MD.contains("WebhookError::ReplayedNonce")
            && L65C_MD.contains("examples/level-06-web-security/src/protocol/webhook.rs")
            && L65C_MD.contains("fn safe_relative_redirect(")
            && L65C_MD.contains("check_graphql_budget")
            && L65C_MD.contains("IntrospectionPolicy")
            && L65C_MD.contains("FieldSuggestionPolicy")
            && L65C_MD.contains("GraphqlScanError::UnterminatedString")
            && L65C_MD.contains("GraphqlScanError::UnterminatedBlockString")
            && L65C_MD.contains("FieldAuthzPolicy")
            && L65C_MD.contains("ActorContext")
    );

    assert!(!L66_MD.contains("rust,ignore"));
    assert!(
        L66_MD.contains("RouteClass::InternalOnly")
            && !L66_MD.contains("RouteClass::Internal)")
            && !L66_MD.contains("RouteClass::Internal,")
            && !L66_MD.contains("RouteClass::Internal ")
            && L66_MD.contains("split(['?', '#'])")
            && L66_MD.contains("/%6detrics")
            && L66_MD.contains("ｍｅｔｒｉｃｓ")
            && L66_MD.contains("CVE-2024-28182")
            && L66_MD.contains("RUSTSEC-2024-0332")
            && !L66_MD.contains("CVE-2024-27316")
            && L66_MD.contains("issuewild")
            && L66_MD.contains("rfc8659")
            && L66_MD.contains("IIS Tilde")
            && L66_MD.contains("~1")
            && L66_MD.contains("8.3")
    );

    assert!(!L67_MD.contains(".leak()"));
    assert!(!L67_MD.contains("fn verify(uid: u32, ro_fs: bool)"));
    assert!(!L67_MD.contains("؟\n---") && !L67_MD.contains("---\n\n---"));
    assert!(L67_MD.contains("36") && L67_MD.contains("31") && L67_MD.contains("67"));
    assert!(
        L67_MD.contains("struct VerifiedTenant")
            && L67_MD.contains("impl FromRequestParts<Arc<AuthState>> for VerifiedTenant")
    );
}

#[path = "omitted_auth_and_access.rs"]
mod omitted_auth_and_access;
#[path = "omitted_web_and_infra.rs"]
mod omitted_web_and_infra;

const SNIPPETS_TOML: &str = include_str!("../../snippets.toml");

const LEVEL6_LESSONS: [(&str, &str); 12] = [
    ("01-authentication-identity-and-ato.md", L61_MD),
    ("01b-passkeys-argon2id-and-mfa-hardening.md", L61B_MD),
    ("01c-account-recovery-and-enterprise-identity.md", L61C_MD),
    ("02-authorization-idor-and-data-exposure.md", L62_MD),
    ("02b-rbac-abac-rebac-and-policy-engines.md", L62B_MD),
    ("03-csrf-clickjacking-cors-and-cswsh.md", L63_MD),
    ("04-injection-xss-file-upload-and-parsing.md", L64_MD),
    ("05-protocol-ssrf-and-request-smuggling.md", L65_MD),
    ("05b-cache-poisoning-and-race-conditions.md", L65B_MD),
    ("05c-routing-webhooks-and-graphql-security.md", L65C_MD),
    ("06-infrastructure-dos-and-patch-bypass.md", L66_MD),
    ("07-owasp-2020-2026-matrix-and-rust-defenses.md", L67_MD),
];

fn unescape_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '"' {
            continue;
        }
        let mut buf = String::new();
        while let Some(inner) = chars.next() {
            if inner == '\\' {
                buf.push('\\');
                if let Some(escaped) = chars.next() {
                    buf.push(escaped);
                }
            } else if inner == '"' {
                break;
            } else {
                buf.push(inner);
            }
        }
        items.push(unescape_toml_basic_string(&buf));
    }
    items
}

fn parse_manifest_entries() -> Vec<(String, Vec<String>)> {
    let mut entries = Vec::new();
    let mut current_lesson: Option<String> = None;
    let mut current_needles: Option<Vec<String>> = None;

    for line in SNIPPETS_TOML.lines() {
        let trimmed = line.trim();
        if trimmed == "[[snippet]]" {
            if let (Some(lesson), Some(needles)) = (current_lesson.take(), current_needles.take()) {
                entries.push((lesson, needles));
            }
        } else if let Some(rest) = trimmed.strip_prefix("lesson = ") {
            if let Some(val) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                current_lesson = Some(val.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("needles = ") {
            current_needles = Some(parse_toml_string_array(rest));
        }
    }
    if let (Some(lesson), Some(needles)) = (current_lesson, current_needles) {
        entries.push((lesson, needles));
    }
    entries
}

#[test]
fn l6_snippets_manifest_covers_all_substantive_rust_blocks() {
    let manifest_entries = parse_manifest_entries();
    let mut missing = Vec::new();

    for (lesson_file, md) in LEVEL6_LESSONS {
        let lesson_needles: Vec<&[String]> = manifest_entries
            .iter()
            .filter(|(lesson, _)| lesson == lesson_file)
            .map(|(_, needles)| needles.as_slice())
            .collect();

        let mut in_block = false;
        let mut fence_info = String::new();
        let mut start_line = 0usize;
        let mut buf = String::new();
        let mut last_heading = String::new();

        for (idx, line) in md.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if !in_block {
                if trimmed.starts_with('#') {
                    last_heading = trimmed.to_string();
                }
                if let Some(info) = trimmed.strip_prefix("```rust") {
                    in_block = true;
                    fence_info = info.trim().to_string();
                    start_line = line_no;
                    buf.clear();
                }
            } else if trimmed == "```" {
                in_block = false;
                let matched = lesson_needles
                    .iter()
                    .any(|needles| needles.iter().all(|n| buf.contains(n.as_str())));
                if matched {
                    continue;
                }
                let bad_demo_marker = concat!("/", "/ ", '\u{274C}');
                let is_near_miss = last_heading.contains("Near-Miss")
                    || fence_info.contains("compile_fail")
                    || buf.contains(bad_demo_marker);
                let is_predict_output_quiz = last_heading.contains("توقّع النتيجة");
                if !is_near_miss && !is_predict_output_quiz {
                    let preview = buf.lines().next().unwrap_or("").trim();
                    missing.push(format!("{lesson_file}:L{start_line} ({preview})"));
                }
            } else {
                buf.push_str(line);
                buf.push('\n');
            }
        }
    }

    assert!(
        missing.is_empty(),
        "Found substantive non-vulnerable Level 6 Rust blocks omitted from snippets.toml:\n{}",
        missing.join("\n")
    );
}
