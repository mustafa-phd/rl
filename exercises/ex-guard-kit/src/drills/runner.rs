//! مشغّل تمارين المكتبات المقترنة بسائق اختبار في `drills`.

use super::*;

/// مواصفات اختبار كناري مترجم مربوط بنطاق دالة محدّدة (`compile_expect_error_in_fn`).
#[derive(Debug, Clone, Copy)]
pub struct CompileErrorInFnSpec<'a> {
    pub name: &'a str,
    pub src: &'a str,
    pub args: &'a [&'a str],
    pub target_fn: &'a str,
    pub code: &'a str,
    pub sym: &'a str,
    pub ok_msg: &'a str,
}

pub(super) fn run_lib_with_driver_drill(
    src_path: &Path,
    out_dir: &Path,
    crate_name: &str,
    forbid_unsafe: bool,
    driver_src: &str,
) -> Result<(), String> {
    let rlib_path = out_dir.join(format!("lib{crate_name}.rlib"));
    let mut cmd = Command::new("rustc");
    cmd.args(["--crate-type", "lib"])
        .args(DRILL_RUSTC_LINT_FLAGS);
    if forbid_unsafe {
        cmd.args(["-F", "unsafe_code"]);
    }
    cmd.args(["--crate-name", crate_name])
        .arg(src_path)
        .arg("-o")
        .arg(&rlib_path);

    let compile_lib = cmd
        .output()
        .map_err(|err| format!("فشل تشغيل rustc لترجمة مكتبة التدريب: {err}"))?;

    if !compile_lib.status.success() {
        let stderr = String::from_utf8_lossy(&compile_lib.stderr);
        return Err(format!("فشل ترجمة التدريب:\n{stderr}"));
    }

    let driver_rs = out_dir.join(format!("{crate_name}_driver.rs"));
    let driver_bin = out_dir.join(format!("{crate_name}_driver"));
    fs::write(&driver_rs, driver_src)
        .map_err(|err| format!("فشل كتابة سائق اختبار التدريب: {err}"))?;

    let extern_arg = format!("{crate_name}={}", rlib_path.display());
    let compile_driver = Command::new("rustc")
        .args(DRILL_RUSTC_LINT_FLAGS)
        .arg("--extern")
        .arg(&extern_arg)
        .arg(&driver_rs)
        .arg("-o")
        .arg(&driver_bin)
        .output()
        .map_err(|err| format!("فشل تشغيل rustc لترجمة سائق التدريب: {err}"))?;

    if !compile_driver.status.success() {
        let stderr = String::from_utf8_lossy(&compile_driver.stderr);
        return Err(format!("فشل تحقق عقد الأنواع في سائق الاختبار:\n{stderr}"));
    }

    let run = Command::new(&driver_bin)
        .output()
        .map_err(|err| format!("فشل تشغيل سائق اختبار التدريب: {err}"))?;
    if !run.status.success() {
        let stderr = String::from_utf8_lossy(&run.stderr);
        return Err(format!("فشل التشغيل السلوكي:\n{stderr}"));
    }

    Ok(())
}

pub(super) fn verify_negative_trait_proof_impl(
    out_dir: &Path,
    probe_name: &str,
    raw_src: &str,
    type_path: &str,
    trait_path: &str,
) -> Result<(), String> {
    let canonical_trait = match trait_path {
        "Copy" => "::core::marker::Copy",
        "Clone" => "::core::clone::Clone",
        "Debug" => "::core::fmt::Debug",
        "Default" => "::core::default::Default",
        "Unpin" => "::core::marker::Unpin",
        other => other,
    };
    let probe_src = format!(
        "{raw_src}\n\n#[allow(dead_code)]\nfn __ex_guard_kit_negative_trait_proof() {{\n    fn __require_trait<T: {canonical_trait} + ?Sized>() {{}}\n    __require_trait::<{type_path}>();\n}}\n"
    );
    let probe_path = out_dir.join(format!("{probe_name}.rs"));
    let rmeta_path = out_dir.join(format!("{probe_name}.rmeta"));
    fs::write(&probe_path, probe_src)
        .map_err(|err| format!("فشل كتابة إثبات حظر السمة المؤقت: {err}"))?;

    let compile = Command::new("rustc")
        .args([
            "--edition",
            "2024",
            "--crate-type",
            "lib",
            "--emit=metadata",
        ])
        .arg(&probe_path)
        .arg("-o")
        .arg(&rmeta_path)
        .output()
        .map_err(|err| format!("فشل تشغيل rustc لإثبات حظر السمة: {err}"))?;

    if compile.status.success() {
        return Err(format!(
            "انتهاك إثبات المترجم (`compile_fail`): النوع `{type_path}` يطبّق السمة المحظورة `{trait_path}`، وهذا مرفوض بغضّ النظر عن الصياغة أو الماكرو."
        ));
    }

    let stderr = String::from_utf8_lossy(&compile.stderr);
    if !stderr.contains("error[E0277]") {
        return Err(format!(
            "فشل إثبات حظر السمة `{trait_path}` على `{type_path}` لسبب غير `E0277`:\n{stderr}"
        ));
    }

    Ok(())
}

pub(super) struct ExternalCompileFailProbe {
    pub(super) file_name: &'static str,
    pub(super) expected_error_code: &'static str,
    pub(super) expected_symbol: &'static str,
    pub(super) probe_src: &'static str,
    pub(super) unexpected_success_msg: &'static str,
}

pub(super) fn run_external_compile_fail_probe(
    out_dir: &Path,
    crate_name: &str,
    probe_name: &str,
    probe: &ExternalCompileFailProbe,
) -> Result<(), String> {
    let rlib_path = out_dir.join(format!("lib{crate_name}.rlib"));
    let extern_arg = format!("{crate_name}={}", rlib_path.display());
    DrillSuite::compile_expect_error(
        out_dir,
        probe_name,
        probe.probe_src,
        &["--extern", &extern_arg],
        probe.expected_error_code,
        probe.expected_symbol,
        probe.unexpected_success_msg,
    )
}
