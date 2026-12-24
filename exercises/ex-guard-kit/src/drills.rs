//! مشغّل تدريبات المترجم الموحّد (`DrillSuite`) مع تنظيف تلقائي للمجلد المؤقت (RAII).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ast::ParsedSource;
use crate::contract::DrillContract;
use crate::verifier_audit::audit_parsed_verifiers;

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// قائمة التحذيرات الشاملة أو الحرجة في Rust 2024 التي يُحظر كتمها بـ `allow`/`expect`
/// (بما في ذلك عبر `cfg_attr`) في جميع ملفات التدريبات.
const FORBIDDEN_BLANKET_LINTS: &[&str] = &[
    "warnings",
    "rust_2024_compatibility",
    "future_incompatible",
    "unsafe_op_in_unsafe_fn",
];

/// أعلام `rustc` الموحّدة لتدريبات Rust 2024: تفرض `-F warnings` وتحذيرات أمان Rust 2024 الحرجة
/// لمنع أي كتم للتحذيرات عبر `#[allow(...)]` أو `#[expect(...)]` حتى لو حُقن عبر `macro_rules!`.
const DRILL_RUSTC_LINT_FLAGS: &[&str] = &[
    "--edition",
    "2024",
    "-F",
    "warnings",
    "-F",
    "forbidden_lint_groups",
    "-F",
    "unsafe_op_in_unsafe_fn",
    "-F",
    "rust_2024_compatibility",
];

fn check_forbidden_lint_suppressions(parsed: &ParsedSource) -> Result<(), String> {
    for &lint in FORBIDDEN_BLANKET_LINTS {
        if parsed.has_allow_lint(lint) {
            return Err(format!(
                "انتهاك حارس التحذيرات الشامل: يُمنع تعطيل تحذير `{lint}` عبر `allow` أو `expect` (بما في ذلك `cfg_attr` و`macro_rules!`) في ملفات التدريب؛ أصلح السبب الجذري بدل كتم تحذيرات Rust 2024."
            ));
        }
    }
    Ok(())
}

fn check_forbidden_drill_directives(parsed: &ParsedSource) -> Result<(), String> {
    if let Some(directive) = parsed.forbidden_file_inclusion_directive() {
        return Err(format!(
            "انتهاك حارس تضمين الملفات: يُمنع استخدام `{directive}` داخل ملفات التدريب لمنع تهريب شيفرة خارجية خارج نطاق الفحص البنيوي."
        ));
    }
    Ok(())
}

fn check_verifier_sealing_audit(parsed: &ParsedSource) -> Result<(), String> {
    let findings = audit_parsed_verifiers(parsed);
    if findings.is_empty() {
        return Ok(());
    }
    let summary = findings
        .iter()
        .map(|f| format!("- [{}] {}", f.item_name, f.detail))
        .collect::<Vec<_>>()
        .join("\n");
    Err(format!("انتهاك تدقيق ختم التحقق وحجب الأسرار:\n{summary}"))
}

/// حارس RAII ينشئ مجلدًا مؤقتًا ويحذفه حتميًا عند الخروج حتى في حالة الذعر (`panic!`).
pub struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    /// ينشئ مجلدًا مؤقتًا فريدًا ببادئة محددة داخل مجلد النظام المؤقت.
    pub fn new(prefix: &str) -> Self {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path =
            std::env::temp_dir().join(format!("{prefix}_{}_{}_{}", std::process::id(), nanos, seq));
        fs::create_dir_all(&path).expect("إنشاء مجلد مؤقت لترجمة التدريبات");
        Self { path }
    }

    /// يعيد مسار المجلد المؤقت.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

type CustomDrillFn = fn(&Path, &Path) -> Result<(), String>;
type SourceGuardFn = Box<dyn Fn(&str, &str) -> Result<(), String>>;
type ParsedGuardFn = Box<dyn Fn(&str, &str, &ParsedSource) -> Result<(), String>>;

/// نمط تشغيل تدريب واحد داخل `DrillSuite`.
pub enum DrillKind {
    /// ترجمة الملف كبرنامج ثنائي (`rustc --edition 2024 -D warnings`) ثم تشغيله.
    Binary,
    /// ترجمة الملف كمكتبة (`--crate-type lib --edition 2024 -D warnings`) دون تشغيل ثنائي (مناسب لـ `#![no_std]`).
    NoStdLib,
    /// ترجمة الملف كمكتبة (`--crate-type lib` مع خيار `-F unsafe_code`) ثم ترجمة وتشغيل سائق خارجي مرتبط بـ `--extern`.
    LibWithDriver {
        /// اسم المكتبة الممرّر إلى `--crate-name` و`--extern`.
        crate_name: &'static str,
        /// تفعيل `-F unsafe_code` أثناء ترجمة مكتبة التدريب.
        forbid_unsafe: bool,
        /// الشيفرة المصدرية لسائق الاختبار الخارجي الذي يتحقق من عقود الأنواع والسلوك.
        driver_src: &'static str,
    },
    /// دالة تحقق مخصصة تستلم `(drills_dir, out_dir)` (مثل اختبارات الكناري ثنائية المرور `E0004`).
    Custom(CustomDrillFn),
}

/// توصيف تدريب واحد داخل مجموعة التدريبات.
pub struct DrillSpec {
    /// اسم الملف داخل مجلد `drills/`.
    pub file_name: &'static str,
    /// نمط ترجمة وتشغيل التدريب.
    pub kind: DrillKind,
}

/// حارس مصدري خفيف (بلا إعادة تحليل `syn`) للمجموعات التي سجّلت عقودها عبر [`DrillContract`]
/// داخل [`DrillSuite`]: يتحقق من عدم فراغ الملف المصدري ويترك التحقق البنيوي لمرور
/// `ParsedSource` الوحيد داخل `DrillSuite`.
pub fn contract_backed_source_guard(file_name: &str, raw_src: &str) -> Result<(), String> {
    if raw_src.trim().is_empty() {
        return Err(format!(
            "انتهاك بنية التدريب `{file_name}`: ملف التدريب فارغ تمامًا."
        ));
    }
    Ok(())
}

/// إثبات سلبي بـ `rustc` (`compile_fail`, `E0277`) يؤكّد أن نوعًا محدّدًا لا يطبّق سمةً محظورة
/// (مثل `Copy` أو `Clone` أو `Debug`) بغضّ النظر عن الأسماء المستعارة أو توسعة الماكرو.
struct NegativeTraitProof {
    file_name: &'static str,
    type_path: &'static str,
    trait_path: &'static str,
}

/// مشغّل موحّد لتدريبات `drills/` على إصدار Rust 2024 مع `-F warnings` وتنظيف RAII للملفات المؤقتة.
pub struct DrillSuite {
    crate_label: String,
    drills_dir: PathBuf,
    specs: Vec<DrillSpec>,
    contracts: Vec<DrillContract>,
    parsed_guard: Option<ParsedGuardFn>,
    source_guard: Option<SourceGuardFn>,
    allow_cfg_not_test: bool,
    negative_trait_proofs: Vec<NegativeTraitProof>,
}

impl DrillSuite {
    /// يُنشئ مشغّل تدريبات لمختبر محدّد انطلاقًا من `env!("CARGO_MANIFEST_DIR")`.
    pub fn new(crate_label: impl Into<String>, manifest_dir: impl AsRef<Path>) -> Self {
        Self {
            crate_label: crate_label.into(),
            drills_dir: manifest_dir.as_ref().join("drills"),
            specs: Vec::new(),
            contracts: Vec::new(),
            parsed_guard: None,
            source_guard: None,
            allow_cfg_not_test: false,
            negative_trait_proofs: Vec::new(),
        }
    }

    /// يسمح بتحليل تدريبات سائق الاختبار (`--cfg test`) التي تتضمن `#[cfg(not(test))]`
    /// عبر [`ParsedSource::parse_for_test_harness_drill`].
    pub fn allow_cfg_not_test_drills(mut self) -> Self {
        self.allow_cfg_not_test = true;
        self
    }

    /// يضبط مسار مجلد التدريبات صراحةً (مفيد للاختبارات الذاتية على مجلدات مؤقتة).
    pub fn with_drills_dir(mut self, drills_dir: impl Into<PathBuf>) -> Self {
        self.drills_dir = drills_dir.into();
        self
    }

    /// يضيف قائمة تدريبات ثنائية قياسية.
    ///
    /// **مهمل (`Deprecated`):** استخدم [`DrillSuite::add_lib_with_driver_contract`] لعزل السائق الخارجي
    /// ومنع التلاعب بتأكيدات `fn main()`. يُحتفظ بهذه الدالة مؤقتًا فقط من أجل `ex-10-nostd-mmio`
    /// واختبارات الحزمة الذاتية تحت `-D warnings` حتى استكمال هجرة المستوى 10.
    pub fn binary_drills(mut self, file_names: &[&'static str]) -> Self {
        for &file_name in file_names {
            self.specs.push(DrillSpec {
                file_name,
                kind: DrillKind::Binary,
            });
        }
        self
    }

    /// يضيف تدريبًا ثنائيًا واحدًا.
    ///
    /// **مهمل (`Deprecated`):** استخدم [`DrillSuite::add_lib_with_driver_contract`] لعزل السائق الخارجي
    /// ومنع التلاعب بتأكيدات `fn main()`.
    pub fn add_binary(mut self, file_name: &'static str) -> Self {
        self.specs.push(DrillSpec {
            file_name,
            kind: DrillKind::Binary,
        });
        self
    }

    /// يضيف تدريبًا ثنائيًا مع عقده التصريحي [`DrillContract`] بمرور تحليل AST واحد.
    ///
    /// **مهمل (`Deprecated`):** استخدم [`DrillSuite::add_lib_with_driver_contract`] لعزل السائق الخارجي
    /// ومنع التلاعب بتأكيدات `fn main()`.
    pub fn add_binary_contract(mut self, contract: DrillContract) -> Self {
        let file_name = contract.file_label();
        self.specs.push(DrillSpec {
            file_name,
            kind: DrillKind::Binary,
        });
        self.contracts.push(contract);
        self
    }

    /// يضيف تدريب مكتبة `#![no_std]` يُفحص بـ `--crate-type lib`.
    pub fn add_nostd_lib(mut self, file_name: &'static str) -> Self {
        self.specs.push(DrillSpec {
            file_name,
            kind: DrillKind::NoStdLib,
        });
        self
    }

    /// يضيف تدريب مكتبة `#![no_std]` مع عقده التصريحي [`DrillContract`] بمرور تحليل AST واحد.
    pub fn add_nostd_lib_contract(mut self, contract: DrillContract) -> Self {
        let file_name = contract.file_label();
        self.specs.push(DrillSpec {
            file_name,
            kind: DrillKind::NoStdLib,
        });
        self.contracts.push(contract);
        self
    }

    /// يضيف تدريبًا يُترجم كمكتبة مع سائق اختبار خارجي للتحقق من عقود الأنواع والسلوك.
    pub fn add_lib_with_driver(
        mut self,
        file_name: &'static str,
        crate_name: &'static str,
        forbid_unsafe: bool,
        driver_src: &'static str,
    ) -> Self {
        self.specs.push(DrillSpec {
            file_name,
            kind: DrillKind::LibWithDriver {
                crate_name,
                forbid_unsafe,
                driver_src,
            },
        });
        self
    }

    /// يضيف تدريب مكتبة مع سائق اختبار خارجي وعقد [`DrillContract`] تصريحي بمرور تحليل واحد.
    pub fn add_lib_with_driver_contract(
        mut self,
        contract: DrillContract,
        crate_name: &'static str,
        forbid_unsafe: bool,
        driver_src: &'static str,
    ) -> Self {
        let file_name = contract.file_label();
        self.specs.push(DrillSpec {
            file_name,
            kind: DrillKind::LibWithDriver {
                crate_name,
                forbid_unsafe,
                driver_src,
            },
        });
        self.contracts.push(contract);
        self
    }

    /// يضيف تدريبًا بدالة تحقق مخصصة `(drills_dir, out_dir) -> Result<(), String>`.
    pub fn add_custom(mut self, file_name: &'static str, check: CustomDrillFn) -> Self {
        self.specs.push(DrillSpec {
            file_name,
            kind: DrillKind::Custom(check),
        });
        self
    }

    /// يضيف تدريبًا بدالة تحقق مخصصة مع عقده التصريحي [`DrillContract`] بمرور تحليل واحد.
    pub fn add_custom_contract(mut self, contract: DrillContract, check: CustomDrillFn) -> Self {
        let file_name = contract.file_label();
        self.specs.push(DrillSpec {
            file_name,
            kind: DrillKind::Custom(check),
        });
        self.contracts.push(contract);
        self
    }

    /// يرفق عقد [`DrillContract`] بتدريب مُضاف مسبقًا يطابق اسمه `contract.file_label()`.
    pub fn with_contract(mut self, contract: DrillContract) -> Self {
        self.contracts.push(contract);
        self
    }

    /// يضيف حارس ثوابت يستلم الشجرة المحلَّلة مرة واحدة `(file_name, raw_src, &ParsedSource)`
    /// دون إعادة استدعاء `ParsedSource::parse`.
    pub fn with_parsed_guard<F>(mut self, guard: F) -> Self
    where
        F: Fn(&str, &str, &ParsedSource) -> Result<(), String> + 'static,
    {
        self.parsed_guard = Some(Box::new(guard));
        self
    }

    /// يضيف حارس ثوابت مصدري يُنفَّذ قبل ترجمة كل تدريب `(file_name, raw_src)`.
    pub fn with_source_guard<F>(mut self, guard: F) -> Self
    where
        F: Fn(&str, &str) -> Result<(), String> + 'static,
    {
        self.source_guard = Some(Box::new(guard));
        self
    }

    /// يضيف إثباتًا سلبيًا (`compile_fail` بـ `E0277`) عبر `rustc` يؤكّد أن `type_path`
    /// داخل `file_name` لا يطبّق السمة `trait_path` (مثل `"Copy"` أو `"Clone"` أو `"Debug"`).
    pub fn forbid_trait_compile_fail(
        mut self,
        file_name: &'static str,
        type_path: &'static str,
        trait_path: &'static str,
    ) -> Self {
        self.negative_trait_proofs.push(NegativeTraitProof {
            file_name,
            type_path,
            trait_path,
        });
        self
    }

    /// ينفّذ جميع التدريبات ويعيد قائمة الأخطاء بدل الذعر (مفيد للاختبارات الذاتية).
    pub fn run_collecting_errors(&self) -> Vec<String> {
        let temp = TempDirGuard::new(&format!("{}_drills", self.crate_label));
        let out_dir = temp.path();
        let mut failures = Vec::new();

        for spec in &self.specs {
            let file_name = spec.file_name;
            let src_path = self.drills_dir.join(file_name);

            let raw_src = match fs::read_to_string(&src_path) {
                Ok(s) => s,
                Err(err) => {
                    failures.push(format!(
                        "[{file_name}] تعذّرت قراءة ملف التدريب للتحقق من ثوابته: {err}"
                    ));
                    continue;
                }
            };

            let parse_res = if self.allow_cfg_not_test {
                ParsedSource::parse_for_test_harness_drill(&raw_src)
            } else {
                ParsedSource::parse(&raw_src)
            };

            let matching_contracts: Vec<&DrillContract> = self
                .contracts
                .iter()
                .filter(|c| c.file_label() == file_name)
                .collect();

            match parse_res {
                Ok(parsed) => {
                    if let Err(msg) = check_forbidden_lint_suppressions(&parsed) {
                        failures.push(format!("[{file_name}] {msg}"));
                        continue;
                    }

                    if let Err(msg) = check_forbidden_drill_directives(&parsed) {
                        failures.push(format!("[{file_name}] {msg}"));
                        continue;
                    }

                    if let Err(msg) = check_verifier_sealing_audit(&parsed) {
                        failures.push(format!("[{file_name}] {msg}"));
                        continue;
                    }

                    let mut contract_failed = false;
                    for contract in matching_contracts {
                        if let Err(msg) = contract.verify_parsed(&raw_src, &parsed) {
                            failures.push(format!("[{file_name}] {msg}"));
                            contract_failed = true;
                            break;
                        }
                    }
                    if contract_failed {
                        continue;
                    }

                    if let Some(guard) = &self.parsed_guard
                        && let Err(msg) = guard(file_name, &raw_src, &parsed)
                    {
                        failures.push(format!("[{file_name}] {msg}"));
                        continue;
                    }
                }
                Err(parse_err) => {
                    failures.push(format!("[{file_name}] {parse_err}"));
                    continue;
                }
            }

            if let Some(guard) = &self.source_guard
                && let Err(msg) = guard(file_name, &raw_src)
            {
                failures.push(format!("[{file_name}] {msg}"));
                continue;
            }

            let res = match &spec.kind {
                DrillKind::Binary => run_binary_drill(&src_path, file_name, out_dir),
                DrillKind::NoStdLib => run_nostd_lib_drill(&src_path, file_name, out_dir),
                DrillKind::LibWithDriver {
                    crate_name,
                    forbid_unsafe,
                    driver_src,
                } => run_lib_with_driver_drill(
                    &src_path,
                    out_dir,
                    crate_name,
                    *forbid_unsafe,
                    driver_src,
                ),
                DrillKind::Custom(check) => check(&self.drills_dir, out_dir),
            };

            if let Err(msg) = res {
                failures.push(format!("[{file_name}] {msg}"));
                continue;
            }

            for (idx, proof) in self
                .negative_trait_proofs
                .iter()
                .filter(|p| p.file_name == file_name)
                .enumerate()
            {
                let probe_name = format!("{}_neg_trait_{idx}", file_name.trim_end_matches(".rs"));
                if let Err(msg) = Self::verify_negative_trait_proof(
                    out_dir,
                    &probe_name,
                    &raw_src,
                    proof.type_path,
                    proof.trait_path,
                ) {
                    failures.push(format!("[{file_name}] {msg}"));
                }
            }
        }

        failures
    }

    /// ينفّذ جميع التدريبات ويذعر برسالة عربية واضحة إذا بقي أي تدريب غير مُصلَح.
    pub fn run(&self) {
        let failures = self.run_collecting_errors();
        assert!(
            failures.is_empty(),
            "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
            failures.join("\n---\n")
        );
    }

    /// مساعد لكتابة سائق اختبار مؤقت وترجمته بـ `DRILL_RUSTC_LINT_FLAGS` (`--edition 2024 -F warnings`) وتشغيله.
    pub fn compile_and_run_driver(
        out_dir: &Path,
        driver_name: &str,
        driver_source: &str,
        extra_args: &[&str],
    ) -> Result<(), String> {
        let driver_path = out_dir.join(format!("{driver_name}.rs"));
        let bin_path = out_dir.join(driver_name);
        fs::write(&driver_path, driver_source)
            .map_err(|err| format!("فشل كتابة حارس الترجمة المؤقت: {err}"))?;

        let compile = Command::new("rustc")
            .args(DRILL_RUSTC_LINT_FLAGS)
            .args(extra_args)
            .arg(&driver_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .map_err(|err| format!("فشل تشغيل rustc: {err}"))?;

        if !compile.status.success() {
            let stderr = String::from_utf8_lossy(&compile.stderr);
            return Err(format!("فشل الترجمة:\n{stderr}"));
        }

        let run = Command::new(&bin_path)
            .output()
            .map_err(|err| format!("فشل تشغيل الملف الثنائي: {err}"))?;
        if !run.status.success() {
            let stderr = String::from_utf8_lossy(&run.stderr);
            return Err(format!("فشل التشغيل:\n{stderr}"));
        }

        Ok(())
    }

    /// مساعد لاختبارات الكناري: يتحقق من فشل الترجمة برسالة خطأ متوقعة (مثل `error[E0004]`).
    pub fn compile_expect_error(
        out_dir: &Path,
        driver_name: &str,
        driver_source: &str,
        extra_args: &[&str],
        expected_error_code: &str,
        expected_symbol: &str,
        unexpected_success_msg: &str,
    ) -> Result<(), String> {
        let driver_path = out_dir.join(format!("{driver_name}.rs"));
        let bin_path = out_dir.join(driver_name);
        fs::write(&driver_path, driver_source)
            .map_err(|err| format!("فشل كتابة اختبار الكناري: {err}"))?;

        let compile = Command::new("rustc")
            .args(["--edition", "2024", "-D", "warnings"])
            .args(extra_args)
            .arg(&driver_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .map_err(|err| format!("فشل تشغيل rustc لاختبار الكناري: {err}"))?;

        if compile.status.success() {
            return Err(unexpected_success_msg.to_string());
        }

        let stderr = String::from_utf8_lossy(&compile.stderr);
        if !stderr.contains(expected_error_code) || !stderr.contains(expected_symbol) {
            return Err(format!(
                "فشل اختبار الكناري لسبب غير متوقّع (المتوقع `{expected_error_code}` على `{expected_symbol}`):\n{stderr}"
            ));
        }

        Ok(())
    }

    /// إثبات سلبي على مستوى المترجم (`compile_fail` بـ `E0277`) يتحقق من أن النوع `type_path`
    /// داخل الشيفرة المصدرية `raw_src` لا يطبّق السمة `trait_path` بأي وسيلة (سواءً اشتقاقًا مباشرًا
    /// أو باسم مستعار `use ... as Alias` أو عبر `macro_rules!`).
    pub fn verify_negative_trait_proof(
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
}

fn run_binary_drill(src_path: &Path, file_name: &str, out_dir: &Path) -> Result<(), String> {
    let bin_name = file_name.trim_end_matches(".rs");
    let bin_path = out_dir.join(bin_name);

    let compile = Command::new("rustc")
        .args(DRILL_RUSTC_LINT_FLAGS)
        .arg(src_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .map_err(|err| format!("فشل تشغيل rustc لترجمة ملف التدريب: {err}"))?;

    if !compile.status.success() {
        let stderr = String::from_utf8_lossy(&compile.stderr);
        return Err(format!("فشل الترجمة:\n{stderr}"));
    }

    let run = Command::new(&bin_path)
        .output()
        .map_err(|err| format!("فشل تشغيل الملف الثنائي للتدريب: {err}"))?;
    if !run.status.success() {
        let stderr = String::from_utf8_lossy(&run.stderr);
        return Err(format!("فشل التشغيل:\n{stderr}"));
    }

    Ok(())
}

fn run_nostd_lib_drill(src_path: &Path, file_name: &str, out_dir: &Path) -> Result<(), String> {
    let stem = file_name.trim_end_matches(".rs");
    let out_path = out_dir.join(format!("lib{stem}.rlib"));

    let compile = Command::new("rustc")
        .args(DRILL_RUSTC_LINT_FLAGS)
        .args(["--crate-type", "lib"])
        .arg(src_path)
        .arg("-o")
        .arg(&out_path)
        .output()
        .map_err(|err| format!("فشل تشغيل rustc لترجمة ملف التدريب: {err}"))?;

    if !compile.status.success() {
        let stderr = String::from_utf8_lossy(&compile.stderr);
        return Err(format!("فشل الترجمة:\n{stderr}"));
    }

    Ok(())
}

fn run_lib_with_driver_drill(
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
