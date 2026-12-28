#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات الدروس الخارجية في المستوى 6 (الدروس 6.1ب، 6.2، 6.3، 6.4، 6.5ب، 6.5ج، و6.6).

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    Json, Router,
    body::Body,
    extract::FromRequestParts,
    http::{Request, StatusCode, header, request::Parts},
    routing::post,
};
use level_06_web_security::access::{Actor, AuthIssuer, Role};
use serde::Deserialize;
use tower::{ServiceBuilder, ServiceExt, limit::ConcurrencyLimitLayer};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};

// --- مقتطف الدرس 6.2: DTO صارم مع #[serde(deny_unknown_fields)] ومستخرج هوية موثَّق ---

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateProfileRequest {
    display_name: String,
    bio: Option<String>,
}

struct AuthenticatedUser {
    actor: Actor,
}

impl AuthenticatedUser {
    const fn user_id(&self) -> u64 {
        self.actor.user_id()
    }

    const fn tenant_id(&self) -> u64 {
        self.actor.tenant_id()
    }
}

impl FromRequestParts<Arc<AuthIssuer>> for AuthenticatedUser {
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AuthIssuer>,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| StatusCode::UNAUTHORIZED)?
            .as_secs();
        let actor = Actor::authenticate_at(token, state.as_ref(), now_unix)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        Ok(Self { actor })
    }
}

async fn update_profile(
    actor: AuthenticatedUser,
    Json(req): Json<UpdateProfileRequest>,
) -> StatusCode {
    let _ = (
        actor.user_id(),
        actor.tenant_id(),
        req.display_name,
        req.bio,
    );
    StatusCode::NO_CONTENT
}

// --- مقتطف الدرس 6.6: طبقات حماية التوافر في Axum / tower_http ---

fn hardened_router() -> Router {
    Router::new()
        .route("/api/upload", post(|| async { "ok" }))
        .layer(
            ServiceBuilder::new()
                .layer(RequestBodyLimitLayer::new(1024 * 1024))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    Duration::from_secs(10),
                ))
                .layer(ConcurrencyLimitLayer::new(256)),
        )
}

fn level_06_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../level-06-web-and-application-security")
}

fn read_l06_lesson(file: &str) -> String {
    std::fs::read_to_string(level_06_dir().join(file))
        .unwrap_or_else(|e| panic!("failed to read Level 6 lesson `{file}`: {e}"))
}

fn extract_l06_rust_block(md: &str, needle: &str) -> String {
    let mut in_rust = false;
    let mut cur = String::new();
    for line in md.lines() {
        if !in_rust {
            if matches!(line.trim(), "```rust" | "```rust,lib") {
                in_rust = true;
                cur.clear();
            }
        } else if line.trim() == "```" {
            in_rust = false;
            if cur.contains(needle) {
                return cur;
            }
        } else {
            cur.push_str(line);
            cur.push('\n');
        }
    }
    panic!("missing ```rust block containing `{needle}`");
}

fn compile_and_run_l06_std_snippet(tag: &str, snippet: &str, extra_asserts: &str) {
    use std::process::Command;
    let dir = std::env::temp_dir().join(format!("rl_l06_repro_{}_{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("main.rs");
    let bin = dir.join("runner");
    let wrapped = format!("fn main() {{\n{snippet}\n{extra_asserts}\n}}\n");
    std::fs::write(&src, wrapped).unwrap();
    let compile = Command::new("rustc")
        .args(["--edition=2024", "-D", "warnings"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("rustc must run");
    assert!(
        compile.status.success(),
        "snippet `{tag}` failed to compile:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(&bin)
        .output()
        .expect("compiled snippet must run");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "snippet `{tag}` failed behavioral assertions:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

fn compile_and_run_l06_lib_consumer(tag: &str, lib_snippet: &str, consumer_main: &str) {
    use std::process::Command;
    let dir = std::env::temp_dir().join(format!("rl_l06_lib_{}_{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let lib_src = dir.join("lib.rs");
    let rlib = dir.join("libl06_snippet.rlib");
    let bin_src = dir.join("consumer.rs");
    let bin = dir.join("consumer");
    std::fs::write(&lib_src, lib_snippet).unwrap();
    let lib_out = Command::new("rustc")
        .args([
            "--edition=2024",
            "--crate-type=lib",
            "--crate-name=l06_snippet",
            "-D",
            "warnings",
        ])
        .arg(&lib_src)
        .arg("-o")
        .arg(&rlib)
        .output()
        .expect("rustc must compile lib snippet");
    assert!(
        lib_out.status.success(),
        "rust,lib snippet `{tag}` failed to compile:\n{}",
        String::from_utf8_lossy(&lib_out.stderr)
    );
    let wrapped = format!("fn main() {{\n{consumer_main}\n}}\n");
    std::fs::write(&bin_src, wrapped).unwrap();
    let bin_out = Command::new("rustc")
        .args(["--edition=2024", "-D", "warnings", "--extern"])
        .arg(format!("l06_snippet={}", rlib.display()))
        .arg(&bin_src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("rustc must compile external consumer");
    assert!(
        bin_out.status.success(),
        "external consumer for `{tag}` failed to compile:\n{}",
        String::from_utf8_lossy(&bin_out.stderr)
    );
    let run = Command::new(&bin)
        .output()
        .expect("compiled consumer must run");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "external consumer for `{tag}` failed at runtime:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

static CARGO_HARNESS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn compile_and_run_l06_cargo_snippet(
    tag: &str,
    snippet: &str,
    extra_test_body: &str,
    deps_toml: &str,
) {
    use std::process::Command;
    let _guard = CARGO_HARNESS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("rl_l06_cargo_{}_{tag}", std::process::id()));
    let src_dir = dir.join("src");
    let target_dir = std::env::temp_dir().join("rl_l06_snippet_cargo_target");
    std::fs::create_dir_all(&src_dir).unwrap();
    let manifest = format!(
        "[package]\nname = \"l06_snippet_harness\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{deps_toml}\n"
    );
    std::fs::write(dir.join("Cargo.toml"), manifest).unwrap();
    let lib_rs = format!(
        "{snippet}\n\n#[test]\nfn harness_behavioral_assertions() {{\n{extra_test_body}\n}}\n"
    );
    std::fs::write(src_dir.join("lib.rs"), lib_rs).unwrap();
    let out = Command::new("cargo")
        .args(["test", "--offline", "--quiet", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", &target_dir)
        .output()
        .expect("cargo test must run on extracted external snippet");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "external snippet `{tag}` failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_l06_std_snippet_compile_fails_impl(
    tag: &str,
    snippet: &str,
    extra_forged: &str,
    expected_code: Option<&str>,
) {
    use std::process::Command;
    let dir = std::env::temp_dir().join(format!("rl_l06_cf_{}_{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("main.rs");
    let bin = dir.join("runner");
    let wrapped = format!("fn main() {{\n{snippet}\n{extra_forged}\n}}\n");
    std::fs::write(&src, wrapped).unwrap();
    let compile = Command::new("rustc")
        .args(["--edition=2024"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("rustc must run");
    let _ = std::fs::remove_dir_all(&dir);
    let stderr = String::from_utf8_lossy(&compile.stderr);
    assert!(
        !compile.status.success(),
        "snippet `{tag}` unexpectedly compiled forged bypass!"
    );
    if let Some(code) = expected_code {
        let needle = format!("error[{code}]");
        assert!(
            stderr.contains(&needle),
            "snippet `{tag}` failed to compile, but stderr did not contain `{needle}`:\n{stderr}"
        );
    }
}

fn assert_l06_std_snippet_compile_fails(tag: &str, snippet: &str, extra_forged: &str) {
    assert_l06_std_snippet_compile_fails_impl(tag, snippet, extra_forged, None);
}

fn assert_l06_std_snippet_compile_fails_with_code(
    tag: &str,
    snippet: &str,
    extra_forged: &str,
    expected_code: &str,
) {
    assert_l06_std_snippet_compile_fails_impl(tag, snippet, extra_forged, Some(expected_code));
}

#[path = "lesson_snippets/audit_parity_guards.rs"]
mod audit_parity_guards;
#[path = "lesson_snippets/axum_and_core_parity.rs"]
mod axum_and_core_parity;
#[path = "lesson_snippets/extracted_security_protections.rs"]
mod extracted_security_protections;
#[path = "lesson_snippets/h2_and_webhook_parity.rs"]
mod h2_and_webhook_parity;
#[path = "lesson_snippets/hardening_guards.rs"]
mod hardening_guards;
#[path = "lesson_snippets/protocol_and_media_parity.rs"]
mod protocol_and_media_parity;
#[path = "lesson_snippets/redteam_l65_parity.rs"]
mod redteam_l65_parity;
#[path = "lesson_snippets/redteam_l65c_to_l67_parity.rs"]
mod redteam_l65c_to_l67_parity;
#[path = "lesson_snippets/seven_bypass_guards.rs"]
mod seven_bypass_guards;
#[path = "lesson_snippets/snippet_compile_guards.rs"]
mod snippet_compile_guards;
#[path = "lesson_snippets/wave10a_adversarial_parity.rs"]
mod wave10a_adversarial_parity;
#[path = "lesson_snippets/wave5_invariants.rs"]
mod wave5_invariants;
#[path = "lesson_snippets/wave9i_hardening_guards.rs"]
mod wave9i_hardening_guards;
