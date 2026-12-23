//! حارس تدريبات المترجم للمستوى 5 (`exercises/ex-05-web-db/drills/*.rs`).
//!
//! مفصول عن `src/lib.rs` حتى لا تتسرب أدوات التحليل أو أي حلول مرجعية إلى شيفرة المتعلم.

#![forbid(unsafe_code)]

mod drill_engine;

#[test]
fn drills_compile_and_pass() {
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;

    drill_engine::assert_drill_harness_self_checks();

    let drills_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("drills");
    let expected_drills = [
        "01_sealed_auth_typestate.rs",
        "02_send_sync_app_state.rs",
        "03_oneshot_idempotency_lease.rs",
        "04_hrtb_from_row_lifetime.rs",
    ];

    let out_dir = std::env::temp_dir().join(format!(
        "ex05-web-db-drills-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    fs::create_dir_all(&out_dir).expect("إنشاء مجلد مؤقت لترجمة التدريبات");

    let mut failures = Vec::new();
    for file_name in expected_drills {
        let src_path = drills_dir.join(file_name);
        let raw_src = fs::read_to_string(&src_path).expect("قراءة ملف التدريب للتحقق من ثوابته");
        if let Err(msg) = drill_engine::verify_drill_source_invariants(file_name, &raw_src) {
            failures.push(format!("[{file_name}] {msg}"));
            continue;
        }

        let bin_name = file_name.trim_end_matches(".rs");
        let bin_path = out_dir.join(bin_name);

        let compile = Command::new("rustc")
            .args(["--edition", "2024", "-D", "warnings"])
            .arg(&src_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .expect("فشل تشغيل rustc لترجمة ملف التدريب");

        if !compile.status.success() {
            let stderr = String::from_utf8_lossy(&compile.stderr);
            failures.push(format!("[{file_name}] فشل الترجمة:\n{stderr}"));
            continue;
        }

        let run = Command::new(&bin_path)
            .output()
            .expect("فشل تشغيل الملف الثنائي للتدريب");
        if !run.status.success() {
            let stderr = String::from_utf8_lossy(&run.stderr);
            failures.push(format!("[{file_name}] فشل التشغيل:\n{stderr}"));
        }
    }

    let _ = fs::remove_dir_all(&out_dir);

    assert!(
        failures.is_empty(),
        "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
        failures.join("\n---\n")
    );
}
