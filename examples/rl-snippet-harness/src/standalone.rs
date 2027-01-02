//! التحقق من ترجمة المقتطفات كحزم Rust 2024 مستقلة (`rustc --edition=2024`)
//! والتقاط مخرجات `println!` داخل العملية بأمان خيطي (`thread_local!`).

use std::cell::RefCell;
use std::fs;
use std::process::Command;

use crate::unique_temp_dir;

thread_local! {
    static CAPTURED_STDOUT: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
}

struct CaptureGuard {
    previous: Option<Vec<String>>,
}

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        CAPTURED_STDOUT.with(|slot| {
            *slot.borrow_mut() = previous;
        });
    }
}

/// يسجّل سطرًا واحدًا صادرًا عن `println!` داخل وحدة مفعّل فيها `capture_stdout`.
///
/// إذا لم يكن هناك التقاط نشط على الخيط الحالي، يطبع السطر إلى المخرج القياسي كالمعتاد.
pub fn record_stdout_line(line: String) {
    let fallback = CAPTURED_STDOUT.with(|slot| {
        let mut guard = slot.borrow_mut();
        if let Some(buf) = guard.as_mut() {
            buf.push(line);
            None
        } else {
            Some(line)
        }
    });
    if let Some(line) = fallback {
        println!("{line}");
    }
}

/// ينفّذ الدالة `f` مع التقاط جميع استدعاءات `println!` في الوحدات المولّدة بـ `capture_stdout = true`
/// على الخيط الحالي، ويعيد `(قيمة_الإرجاع, الأسطر_الملتقطة)`.
pub fn capture_stdout<R>(f: impl FnOnce() -> R) -> (R, Vec<String>) {
    let previous = CAPTURED_STDOUT.with(|slot| slot.borrow_mut().replace(Vec::new()));
    let mut guard = CaptureGuard { previous };
    let result = f();
    let lines = CAPTURED_STDOUT.with(|slot| {
        let prev = guard.previous.take();
        slot.borrow_mut().replace_or_take(prev)
    });
    std::mem::forget(guard);
    (result, lines)
}

trait OptionReplaceExt {
    fn replace_or_take(&mut self, previous: Option<Vec<String>>) -> Vec<String>;
}

impl OptionReplaceExt for Option<Vec<String>> {
    fn replace_or_take(&mut self, previous: Option<Vec<String>>) -> Vec<String> {
        let captured = self.take().unwrap_or_default();
        *self = previous;
        captured
    }
}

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
pub fn verify_standalone_crate(tag: &str, source: &str, cfg_flags: &[&str]) {
    if let Err(stderr) = verify_standalone_crate_result(tag, source, cfg_flags) {
        panic!(
            "rl-snippet-harness: standalone Rust 2024 crate check failed for `{tag}`:\n{stderr}"
        );
    }
}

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

pub(crate) fn inject_stdout_capture(
    source: &str,
    wrapper: crate::SnippetWrapper<'_>,
    entrypoint: Option<&str>,
    has_main: bool,
    main_is_async: bool,
) -> String {
    const PRINTLN_SHADOW: &str = "\
#[allow(unused_macros)]
macro_rules! println {
    () => {
        ::rl_snippet_harness::record_stdout_line(::std::string::String::new());
    };
    ($($arg:tt)*) => {
        ::rl_snippet_harness::record_stdout_line(::std::format!($($arg)*));
    };
}
";
    let mut out = String::with_capacity(source.len() + PRINTLN_SHADOW.len() + 192);
    out.push_str(PRINTLN_SHADOW);
    out.push_str(source);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    let call_target = match wrapper {
        crate::SnippetWrapper::RunFn
        | crate::SnippetWrapper::ModuleAndRunFrom(_)
        | crate::SnippetWrapper::AutoModuleAndRun => Some("run"),
        crate::SnippetWrapper::Module if has_main && !main_is_async => {
            Some(entrypoint.unwrap_or("main"))
        }
        _ => None,
    };
    if let Some(target) = call_target {
        out.push_str("pub(crate) fn run_captured() -> ::std::vec::Vec<::std::string::String> {\n");
        out.push_str("    ::rl_snippet_harness::capture_stdout(|| { let _ = ");
        out.push_str(target);
        out.push_str("(); }).1\n}\n");
    }
    out
}

/// يتحقق من فشل ترجمة مقتطف `std` (مثل محاولة تجاوز نوع خاص) مع فحص رمز الخطأ الاختياري.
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
