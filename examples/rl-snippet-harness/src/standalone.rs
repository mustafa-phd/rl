//! التحقق من ترجمة المقتطفات كحزم Rust 2024 مستقلة (`rustc --edition=2024`)
//! وحقن التقاط/تحقق مخرجات `println!` في الوحدات المولّدة.

use std::fs;
use std::process::Command;

use crate::unique_temp_dir;

pub use crate::stdout_capture::{
    capture_stdout, capture_stdout_async, capture_stdout_spawned_async, record_stdout_line,
    verify_stdout_async, verify_stdout_sync,
};

/// يترجم مقتطفًا كحزمة Rust 2024 مستقلة (`--crate-type=lib --emit=metadata`) دون تخفيف
/// سمات الأمان (`#![forbid(unsafe_code)]`) أو `#![no_std]` أو `#[unsafe(no_mangle)]`.
pub fn verify_standalone_crate_result(
    tag: &str,
    source: &str,
    cfg_flags: &[&str],
) -> Result<(), String> {
    let dir = unique_temp_dir("rl_snip_standalone", tag);
    fs::create_dir_all(&dir).map_err(|err| format!("create standalone temp dir: {err}"))?;
    let src_path = dir.join("lib.rs");
    let out_path = dir.join("libsnippet.rmeta");
    fs::write(&src_path, source).map_err(|err| format!("write standalone lib.rs: {err}"))?;

    let mut cmd = Command::new("rustc");
    cmd.args([
        "--edition=2024",
        "--crate-type=lib",
        "--emit=metadata",
        "-A",
        "dead_code",
        "-A",
        "unused_imports",
        "-A",
        "unused_variables",
        "-A",
        "unexpected_cfgs",
    ]);
    for cfg in cfg_flags {
        cmd.args(["--cfg", cfg]);
    }
    cmd.arg(&src_path).arg("-o").arg(&out_path);

    let output = cmd
        .output()
        .map_err(|err| format!("failed to spawn rustc for `{tag}`: {err}"))?;
    let _ = fs::remove_dir_all(&dir);

    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

/// يتحقق من نجاح ترجمة المقتطف كحزمة Rust 2024 مستقلة ويفشل صراحةً عند أي خطأ ترجمة.
#[expect(
    clippy::panic,
    reason = "test harness assertion intentionally fails the test when standalone rustc check fails"
)]
pub fn verify_standalone_crate(tag: &str, source: &str, cfg_flags: &[&str]) {
    if let Err(stderr) = verify_standalone_crate_result(tag, source, cfg_flags) {
        panic!(
            "rl-snippet-harness: standalone Rust 2024 crate check failed for `{tag}`:\n{stderr}"
        );
    }
}

#[expect(
    clippy::panic,
    reason = "build-script harness fails the build explicitly when wrapper split marker is absent"
)]
pub(crate) fn build_standalone_source(
    raw: &str,
    wrapper: crate::SnippetWrapper<'_>,
    label: &str,
) -> String {
    match wrapper {
        crate::SnippetWrapper::Module | crate::SnippetWrapper::RawOnly => raw.to_owned(),
        crate::SnippetWrapper::RunFn | crate::SnippetWrapper::RunFnReturn { .. } => {
            let extracted = crate::extract_inner_attributes(raw);
            let mut out = String::new();
            for attr in &extracted.hoisted_module_attrs {
                out.push_str(attr);
                out.push('\n');
            }
            if extracted.has_no_std {
                out.push_str("#![no_std]\n");
            }
            out.push_str("pub fn __rl_standalone_run() {\n");
            out.push_str(&extracted.body);
            out.push_str("\n}\n");
            out
        }
        crate::SnippetWrapper::ModuleAndRunFrom(marker) => {
            let Some(idx) = raw.find(marker) else {
                panic!(
                    "rl-snippet-harness: wrapper split marker `{marker}` not found in `{label}`"
                );
            };
            let (head, tail) = raw.split_at(idx);
            crate::split::validate_module_head(head, label);
            format!("{head}\npub fn __rl_standalone_run() {{\n{tail}\n}}\n")
        }
        crate::SnippetWrapper::AutoModuleAndRun => {
            let (head, tail) = crate::split::split_auto_module_and_run(raw, label);
            format!("{head}\npub fn __rl_standalone_run() {{\n{tail}\n}}\n")
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn inject_stdout_capture(
    source: &str,
    module_name: &str,
    wrapper: crate::SnippetWrapper<'_>,
    entrypoint: Option<&str>,
    has_main: bool,
    main_is_async: bool,
    expected_stdout: &[String],
    verify_stdout: bool,
    has_impl_drop: bool,
) -> String {
    const PRINTLN_SHADOW: &str = "\
#[allow(unused_macros)]
macro_rules! println {
    () => {{
        ::rl_snippet_harness::record_stdout_line(::std::string::String::new());
    }};
    ($($arg:tt)*) => {{
        ::rl_snippet_harness::record_stdout_line(::std::format!($($arg)*));
    }};
}
";
    let verify_target: Option<(&str, bool)> = match wrapper {
        crate::SnippetWrapper::RunFn
        | crate::SnippetWrapper::ModuleAndRunFrom(_)
        | crate::SnippetWrapper::AutoModuleAndRun
        | crate::SnippetWrapper::RunFnReturn { .. } => Some(("run", false)),
        crate::SnippetWrapper::Module if has_main => {
            Some((entrypoint.unwrap_or("main"), main_is_async))
        }
        _ => None,
    };
    let rewritten_body = if verify_stdout && !expected_stdout.is_empty() {
        if let Some((target_fn, target_is_async)) = verify_target {
            crate::stdout_capture::wrap_fn_body_with_stdout_verify(
                source,
                target_fn,
                target_is_async,
                module_name,
                expected_stdout,
                has_impl_drop,
            )
        } else {
            source.to_owned()
        }
    } else {
        source.to_owned()
    };

    let mut out = String::with_capacity(rewritten_body.len() + PRINTLN_SHADOW.len() + 256);
    out.push_str(PRINTLN_SHADOW);
    out.push_str(&rewritten_body);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    let call_target = match wrapper {
        crate::SnippetWrapper::RunFn
        | crate::SnippetWrapper::ModuleAndRunFrom(_)
        | crate::SnippetWrapper::AutoModuleAndRun => Some(("run", false)),
        crate::SnippetWrapper::Module if has_main => {
            Some((entrypoint.unwrap_or("main"), main_is_async))
        }
        _ => None,
    };
    if let Some((target, is_async)) = call_target {
        if is_async {
            out.push_str(
                "pub(crate) async fn run_captured_async() -> ::std::vec::Vec<::std::string::String> {\n",
            );
            out.push_str("    ::rl_snippet_harness::capture_stdout_async(async { let _ = ");
            out.push_str(target);
            out.push_str("().await; }).await.1\n}\n");
        } else {
            out.push_str(
                "pub(crate) fn run_captured() -> ::std::vec::Vec<::std::string::String> {\n",
            );
            out.push_str("    ::rl_snippet_harness::capture_stdout(|| { let _ = ");
            out.push_str(target);
            out.push_str("(); }).1\n}\n");
        }
    }
    out
}

/// يتحقق من فشل ترجمة مقتطف `std` (مثل محاولة تجاوز نوع خاص) مع فحص رمز الخطأ الاختياري.
#[expect(
    clippy::expect_used,
    reason = "compile-fail test harness helper intentionally panics on temp I/O or rustc spawn failure"
)]
pub fn assert_std_snippet_compile_fails(
    tag: &str,
    snippet: &str,
    extra_forged: &str,
    expected_code: Option<&str>,
) {
    let dir = unique_temp_dir("rl_snip_cf", tag);
    fs::create_dir_all(&dir).expect("create compile-fail temp dir");
    let src = dir.join("main.rs");
    let bin = dir.join("runner");
    let wrapped = format!("fn main() {{\n{snippet}\n{extra_forged}\n}}\n");
    fs::write(&src, wrapped).expect("write compile-fail main.rs");

    let compile = Command::new("rustc")
        .args(["--edition=2024"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("rustc must run");
    let _ = fs::remove_dir_all(&dir);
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
