//! مشغّل تدريبات المترجم الموحّد (`DrillSuite`) مع تنظيف تلقائي للمجلد المؤقت (RAII).

mod runner;
use runner::*;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, process::Command};

use crate::ast::ParsedSource;
use crate::contract::{BypassCase, DrillContract};
use crate::verifier_audit::audit_parsed_verifiers;

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// قائمة التحذيرات الشاملة أو الحرجة في Rust 2024 التي يُحظر كتمها بـ `allow`/`expect`.
const FORBIDDEN_BLANKET_LINTS: &[&str] = &[
    "warnings",
    "rust_2024_compatibility",
    "future_incompatible",
    "unsafe_op_in_unsafe_fn",
];

/// أعلام `rustc` الموحّدة لتدريبات Rust 2024 (`-F warnings` وتحذيرات أمان Rust 2024).
const DRILL_RUSTC_LINT_FLAGS: &[&str] = &[
    "--edition=2024",
    "-Fwarnings",
    "-Fforbidden_lint_groups",
    "-Funsafe_op_in_unsafe_fn",
    "-Frust_2024_compatibility",
];

pub(crate) fn check_forbidden_lint_suppressions(parsed: &ParsedSource) -> Result<(), String> {
    for &lint in FORBIDDEN_BLANKET_LINTS {
        if parsed.has_allow_lint(lint) {
            return Err(format!(
                "انتهاك حارس التحذيرات الشامل: يُمنع تعطيل تحذير `{lint}` عبر `allow` أو `expect` (بما في ذلك `cfg_attr` و`macro_rules!`) في ملفات التدريب؛ أصلح السبب الجذري بدل كتم تحذيرات Rust 2024."
            ));
        }
    }
    Ok(())
}

pub(crate) fn check_forbidden_drill_directives(parsed: &ParsedSource) -> Result<(), String> {
    if let Some(d) = parsed.forbidden_file_inclusion_directive() {
        return Err(format!(
            "انتهاك حارس تضمين الملفات: يُمنع استخدام `{d}` داخل ملفات التدريب لمنع تهريب شيفرة خارجية خارج نطاق الفحص البنيوي."
        ));
    }
    Ok(())
}

fn check_verifier_sealing_audit(parsed: &ParsedSource) -> Result<(), String> {
    let findings = audit_parsed_verifiers(parsed);
    if findings.is_empty() {
        return Ok(());
    }
    let s: Vec<_> = findings
        .iter()
        .map(|f| format!("- [{}] {}", f.item_name, f.detail))
        .collect();
    Err(format!(
        "انتهاك تدقيق ختم التحقق وحجب الأسرار:\n{}",
        s.join("\n")
    ))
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
            std::env::temp_dir().join(format!("{prefix}_{}_{nanos}_{seq}", std::process::id()));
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

/// نمط تشغيل تدريب واحد داخل `DrillSuite`.
pub enum DrillKind {
    /// ترجمة الملف كمكتبة مع سائق اختبار خارجي مرتبط بـ `--extern`.
    LibWithDriver {
        crate_name: &'static str,
        forbid_unsafe: bool,
        driver_src: &'static str,
    },
    /// دالة تحقق مخصصة تستلم `(drills_dir, out_dir)`.
    Custom(CustomDrillFn),
}

/// توصيف تدريب واحد داخل مجموعة التدريبات.
pub struct DrillSpec {
    pub file_name: &'static str,
    pub kind: DrillKind,
}

/// حارس مصدري خفيف للمجموعات المسجّلة بعقود [`DrillContract`] (بلا إعادة تحليل `syn`).
pub fn contract_backed_source_guard(file_name: &str, raw_src: &str) -> Result<(), String> {
    if raw_src.trim().is_empty() {
        return Err(format!(
            "انتهاك بنية التدريب `{file_name}`: ملف التدريب فارغ تمامًا."
        ));
    }
    Ok(())
}

/// إثبات سلبي (`compile_fail`, `E0277`) يؤكّد عدم تطبيق سمة محظورة على نوع محدّد.
struct NegativeTraitProof(&'static str, &'static str, &'static str);

/// مشغّل موحّد لتدريبات `drills/` على إصدار Rust 2024 مع `-F warnings` وتنظيف RAII للملفات المؤقتة.
#[derive(Default)]
pub struct DrillSuite {
    crate_label: String,
    drills_dir: PathBuf,
    specs: Vec<DrillSpec>,
    contracts: Vec<DrillContract>,
    source_guard: Option<SourceGuardFn>,
    allow_cfg_not_test: bool,
    negative_trait_proofs: Vec<NegativeTraitProof>,
    external_compile_fail_probes: Vec<ExternalCompileFailProbe>,
}

impl DrillSuite {
    /// يُنشئ مشغّل تدريبات لمختبر محدّد انطلاقًا من `env!("CARGO_MANIFEST_DIR")`.
    pub fn new(crate_label: impl Into<String>, manifest_dir: impl AsRef<Path>) -> Self {
        Self {
            crate_label: crate_label.into(),
            drills_dir: manifest_dir.as_ref().join("drills"),
            ..Self::default()
        }
    }

    /// يسمح بتحليل تدريبات سائق الاختبار (`--cfg test`) التي تتضمن `#[cfg(not(test))]`.
    pub fn allow_cfg_not_test_drills(mut self) -> Self {
        self.allow_cfg_not_test = true;
        self
    }

    /// يضبط مسار مجلد التدريبات صراحةً (مفيد للاختبارات الذاتية على مجلدات مؤقتة).
    pub fn with_drills_dir(mut self, drills_dir: impl Into<PathBuf>) -> Self {
        self.drills_dir = drills_dir.into();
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
        let kind = DrillKind::LibWithDriver {
            crate_name,
            forbid_unsafe,
            driver_src,
        };
        self.specs.push(DrillSpec { file_name, kind });
        self
    }

    /// يضيف تدريب مكتبة مع سائق اختبار خارجي وعقد [`DrillContract`] تصريحي بمرور تحليل واحد.
    pub fn add_lib_with_driver_contract(
        self,
        contract: DrillContract,
        crate_name: &'static str,
        forbid_unsafe: bool,
        driver_src: &'static str,
    ) -> Self {
        let f = contract.file_label();
        self.add_lib_with_driver(f, crate_name, forbid_unsafe, driver_src)
            .with_contract(contract)
    }

    /// يضيف تدريبًا بدالة تحقق مخصصة مع عقده التصريحي [`DrillContract`] بمرور تحليل واحد.
    pub fn add_custom_contract(mut self, contract: DrillContract, check: CustomDrillFn) -> Self {
        let (file_name, kind) = (contract.file_label(), DrillKind::Custom(check));
        self.specs.push(DrillSpec { file_name, kind });
        self.with_contract(contract)
    }

    /// يرفق عقد [`DrillContract`] بتدريب مُضاف مسبقًا يطابق اسمه `contract.file_label()`.
    pub fn with_contract(mut self, contract: DrillContract) -> Self {
        self.contracts.push(contract);
        self
    }

    /// يضيف حارس ثوابت مصدري يُنفَّذ قبل ترجمة كل تدريب `(file_name, raw_src)`.
    pub fn with_source_guard<F: Fn(&str, &str) -> Result<(), String> + 'static>(
        mut self,
        guard: F,
    ) -> Self {
        self.source_guard = Some(Box::new(guard));
        self
    }

    /// يضيف إثباتًا سلبيًا (`compile_fail` بـ `E0277`) يؤكّد أن `type_path` لا يطبّق `trait_path`.
    pub fn forbid_trait_compile_fail(
        mut self,
        file_name: &'static str,
        type_path: &'static str,
        trait_path: &'static str,
    ) -> Self {
        self.negative_trait_proofs
            .push(NegativeTraitProof(file_name, type_path, trait_path));
        self
    }

    /// يضيف مسبار فشل ترجمة خارجي (`rustc --extern`) يتوقّع رمز خطأ محددًا ضد مكتبة التدريب.
    pub fn expect_external_compile_fail(
        mut self,
        file_name: &'static str,
        expected_error_code: &'static str,
        expected_symbol: &'static str,
        probe_src: &'static str,
        unexpected_success_msg: &'static str,
    ) -> Self {
        self.external_compile_fail_probes
            .push(ExternalCompileFailProbe {
                file_name,
                expected_error_code,
                expected_symbol,
                probe_src,
                unexpected_success_msg,
            });
        self
    }

    /// ينفّذ جميع التدريبات ويعيد قائمة الأخطاء بدل الذعر (مفيد للاختبارات الذاتية).
    pub fn run_collecting_errors(&self) -> Vec<String> {
        let temp = TempDirGuard::new(&format!("{}_drills", self.crate_label));
        let out_dir = temp.path();
        let mut failures = Vec::new();
        for spec in &self.specs {
            let f = spec.file_name;
            let src_path = self.drills_dir.join(f);
            let Ok(raw) = fs::read_to_string(&src_path) else {
                failures.push(format!("[{f}] تعذّرت قراءة ملف التدريب للتحقق من ثوابته."));
                continue;
            };
            let parsed = if self.allow_cfg_not_test {
                ParsedSource::parse_for_test_harness_drill(&raw)
            } else {
                ParsedSource::parse(&raw)
            };
            let parsed = match parsed {
                Ok(p) => p,
                Err(e) => {
                    failures.push(format!("[{f}] {e}"));
                    continue;
                }
            };
            if let Err(msg) = check_forbidden_lint_suppressions(&parsed)
                .and_then(|()| check_forbidden_drill_directives(&parsed))
                .and_then(|()| check_verifier_sealing_audit(&parsed))
            {
                failures.push(format!("[{f}] {msg}"));
                continue;
            }
            if let Some(msg) = self
                .contracts
                .iter()
                .filter(|c| c.file_label() == f)
                .find_map(|c| c.verify_parsed(&raw, &parsed).err())
            {
                failures.push(format!("[{f}] {msg}"));
                continue;
            }
            if let Some(g) = &self.source_guard
                && let Err(msg) = g(f, &raw)
            {
                failures.push(format!("[{f}] {msg}"));
                continue;
            }
            let res = match &spec.kind {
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
                failures.push(format!("[{f}] {msg}"));
                continue;
            }
            let stem = f.trim_end_matches(".rs");
            for (i, p) in self
                .negative_trait_proofs
                .iter()
                .filter(|p| p.0 == f)
                .enumerate()
            {
                let name = format!("{stem}_neg_trait_{i}");
                if let Err(m) = Self::verify_negative_trait_proof(out_dir, &name, &raw, p.1, p.2) {
                    failures.push(format!("[{f}] {m}"));
                }
            }
            if let DrillKind::LibWithDriver { crate_name, .. } = &spec.kind {
                for (i, p) in self
                    .external_compile_fail_probes
                    .iter()
                    .filter(|p| p.file_name == f)
                    .enumerate()
                {
                    let name = format!("{stem}_ext_probe_{i}");
                    if let Err(m) = run_external_compile_fail_probe(out_dir, crate_name, &name, p) {
                        failures.push(format!("[{f}] {m}"));
                    }
                }
            }
        }
        failures
    }

    fn assert_single_contract_bypass(&self, f: &str, desc: &str, src: &str) {
        let mut any = false;
        let mut rejected = false;
        for c in self.contracts.iter().filter(|c| c.file_label() == f) {
            any = true;
            rejected |= if self.allow_cfg_not_test {
                c.verify_for_test_harness(src).is_err()
            } else {
                c.verify(src).is_err()
            };
        }
        assert!(
            any,
            "فشل الفحص الذاتي لمجموعة `{}`: لا يوجد عقد `DrillContract` مسجّل للملف `{f}` عند فحص ({desc}).",
            self.crate_label
        );
        assert!(
            rejected,
            "فشل الفحص الذاتي للعقد `{f}` في مجموعة `{}`: كان يجب رفض محاولة التحايل ({desc}).",
            self.crate_label
        );
    }

    /// ينفّذ الفحوص الذاتية الموحّدة لجميع عقود [`DrillContract`] المسجّلة داخل المجموعة.
    pub fn assert_contract_self_checks(&self, extra_bypasses: &[(&str, &str, &str)]) {
        assert!(
            !self.contracts.is_empty(),
            "فشل الفحص الذاتي لمجموعة `{}`: لم يُسجَّل أي عقد `DrillContract` داخل `DrillSuite`.",
            self.crate_label
        );
        for c in &self.contracts {
            c.assert_baseline_bypasses_with_policy(self.allow_cfg_not_test);
        }
        for &(f, desc, src) in extra_bypasses {
            self.assert_single_contract_bypass(f, desc, src);
        }
    }

    /// يتحقق من رفض جميع حالات التحايل المولَّدة عبر [`BypassCase`] / [`crate::BypassMutator`].
    pub fn assert_contract_bypasses(&self, cases: &[BypassCase]) {
        for c in cases {
            self.assert_single_contract_bypass(c.file_name, &c.description, &c.mutated_src);
        }
    }

    /// ينفّذ جميع التدريبات ويذعر برسالة عربية واضحة إذا بقي أي تدريب غير مُصلَح.
    pub fn run(&self) {
        let f = self.run_collecting_errors();
        assert!(
            f.is_empty(),
            "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
            f.join("\n---\n")
        );
    }

    /// مساعد لكتابة سائق اختبار مؤقت وترجمته بـ `DRILL_RUSTC_LINT_FLAGS` وتشغيله.
    pub fn compile_and_run_driver(
        out_dir: &Path,
        driver_name: &str,
        driver_source: &str,
        extra_args: &[&str],
    ) -> Result<(), String> {
        let mut flags = DRILL_RUSTC_LINT_FLAGS.to_vec();
        flags.extend_from_slice(extra_args);
        let c = invoke_rustc(out_dir, driver_name, driver_source, &flags)?;
        if !c.status.success() {
            return Err(format!(
                "فشل الترجمة:\n{}",
                String::from_utf8_lossy(&c.stderr)
            ));
        }
        let r = Command::new(out_dir.join(driver_name))
            .output()
            .map_err(|e| format!("فشل تشغيل الملف الثنائي: {e}"))?;
        if !r.status.success() {
            return Err(format!(
                "فشل التشغيل:\n{}",
                String::from_utf8_lossy(&r.stderr)
            ));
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
        let mut flags = vec!["--edition=2024", "-Dwarnings"];
        flags.extend_from_slice(extra_args);
        let c = invoke_rustc(out_dir, driver_name, driver_source, &flags)?;
        if c.status.success() {
            return Err(unexpected_success_msg.to_string());
        }
        let stderr = String::from_utf8_lossy(&c.stderr);
        if !stderr.contains(expected_error_code) || !stderr.contains(expected_symbol) {
            return Err(format!(
                "فشل اختبار الكناري لسبب غير متوقّع (المتوقع `{expected_error_code}` على `{expected_symbol}`):\n{stderr}"
            ));
        }
        Ok(())
    }

    /// إثبات سلبي (`compile_fail` بـ `E0277`) يؤكّد أن `type_path` لا يطبّق `trait_path`.
    pub fn verify_negative_trait_proof(
        out_dir: &Path,
        probe_name: &str,
        raw_src: &str,
        type_path: &str,
        trait_path: &str,
    ) -> Result<(), String> {
        verify_negative_trait_proof_impl(out_dir, probe_name, raw_src, type_path, trait_path)
    }

    /// يشغّل مسابر `expect_external_compile_fail` و`forbid_trait_compile_fail` ضد حزمة مكتبة مترجمة.
    pub fn run_crate_probes(&self, crate_name: &str, source_override: Option<&str>) -> Vec<String> {
        let temp = TempDirGuard::new(&format!("{}_crate_probes", self.crate_label));
        let (rlib, dep_dirs) = match source_override {
            Some(raw) => {
                let (name, cn) = (
                    format!("lib{crate_name}.rlib"),
                    format!("--crate-name={crate_name}"),
                );
                match invoke_rustc(
                    temp.path(),
                    &name,
                    raw,
                    &["--edition=2024", "--crate-type=lib", &cn],
                ) {
                    Ok(o) if o.status.success() => {
                        (temp.path().join(name), vec![temp.path().to_path_buf()])
                    }
                    Ok(o) => {
                        return vec![format!(
                            "فشل ترجمة الحزمة المؤقتة:\n{}",
                            String::from_utf8_lossy(&o.stderr)
                        )];
                    }
                    Err(e) => return vec![e],
                }
            }
            None => match locate_crate_rlib(crate_name) {
                Ok(pair) => pair,
                Err(e) => return vec![e],
            },
        };
        let mut owned: Vec<String> = dep_dirs
            .iter()
            .map(|d| format!("-Ldependency={}", d.display()))
            .collect();
        owned.push(format!("--extern={crate_name}={}", rlib.display()));
        let mut args = vec!["--crate-type=lib", "--emit=metadata"];
        args.extend(owned.iter().map(String::as_str));
        let (mut errs, mut idx) = (Vec::new(), 0usize);
        let mut run = |f, src: &str, code, sym, msg: &str| {
            let k = format!("p_{idx}");
            idx += 1;
            if let Err(e) = Self::compile_expect_error(temp.path(), &k, src, &args, code, sym, msg)
            {
                errs.push(format!("[{f}] {e}"));
            }
        };
        for p in &self.external_compile_fail_probes {
            run(
                p.file_name,
                p.probe_src,
                p.expected_error_code,
                p.expected_symbol,
                p.unexpected_success_msg,
            );
        }
        for p in &self.negative_trait_proofs {
            let tr = match p.2 {
                "Copy" => "::core::marker::Copy",
                "Clone" => "::core::clone::Clone",
                "Debug" => "::core::fmt::Debug",
                "Unpin" => "::core::marker::Unpin",
                o => o,
            };
            let src = format!(
                "extern crate {crate_name};\n#[allow(dead_code)]\nfn __p() {{ fn __r<T: {tr} + ?Sized>() {{}} __r::<{crate_name}::{}>(); }}\n",
                p.1
            );
            let msg = format!("انتهاك إثبات المترجم (`E0277`): `{}` يطبّق `{}`.", p.1, p.2);
            run(p.0, &src, "error[E0277]", p.2, &msg);
        }
        errs
    }
}

fn invoke_rustc(
    dir: &Path,
    name: &str,
    src: &str,
    flags: &[&str],
) -> Result<std::process::Output, String> {
    let src_path = dir.join(format!("{name}.rs"));
    fs::write(&src_path, src).map_err(|e| format!("فشل كتابة الملف المؤقت: {e}"))?;
    Command::new("rustc")
        .args(flags)
        .args([
            src_path.as_os_str(),
            "-o".as_ref(),
            dir.join(name).as_os_str(),
        ])
        .output()
        .map_err(|e| format!("فشل تشغيل rustc: {e}"))
}

fn locate_crate_rlib(crate_name: &str) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let exe = std::env::current_exe().map_err(|e| format!("تعذّر تحديد مسار الاختبار: {e}"))?;
    let rd = |p: &Path| {
        fs::read_dir(p)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
    };
    let dirs: Vec<PathBuf> = if let Some(b) = exe
        .ancestors()
        .find(|a| a.file_name() == Some("build".as_ref()))
    {
        rd(b)
            .flat_map(|p| rd(&p))
            .map(|h| h.join("out"))
            .filter(|o| o.is_dir())
            .collect()
    } else {
        exe.parent().map(Path::to_path_buf).into_iter().collect()
    };
    let (exact, prefix) = (format!("lib{crate_name}.rlib"), format!("lib{crate_name}-"));
    let best = dirs
        .iter()
        .flat_map(|d| rd(d))
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n == exact || (n.starts_with(&prefix) && n.ends_with(".rlib")))
        })
        .max_by_key(|p| fs::metadata(p).and_then(|m| m.modified()).ok())
        .ok_or_else(|| format!("لم يُعثر على lib{crate_name}*.rlib داخل مخرجات Cargo"))?;
    Ok((best, dirs))
}
