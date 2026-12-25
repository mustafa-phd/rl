//! مشغّل تمارين المكتبات المقترنة بسائق اختبار في `drills`.

use super::*;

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
