//! مشغّل تدريبات المترجم الموحّد (`DrillSuite`) مع تنظيف تلقائي للمجلد المؤقت (RAII).

mod crate_probes;
mod runner;
use crate_probes::*;
pub use runner::CompileErrorInFnSpec;
use runner::*;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, process::Command};

use crate::contract::{BypassCase, DrillContract};
use ex_ast_core::ast::ParsedSource;
#[cfg(feature = "verifier-audit")]
use ex_guard_audit::verifier_audit::{VerifierAuditKind, audit_parsed_verifiers};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

const FORBIDDEN_BLANKET_LINTS: &[&str] = &[
    "warnings",
    "rust_2024_compatibility",
    "future_incompatible",
    "unsafe_op_in_unsafe_fn",
];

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

#[cfg(feature = "verifier-audit")]
fn check_verifier_sealing_audit(
    parsed: &ParsedSource,
    enforce_drop_scrubbing: bool,
    file_contracts: &[&DrillContract],
) -> Result<(), String> {
    let findings: Vec<_> = audit_parsed_verifiers(parsed)
        .into_iter()
        .filter(|f| {
            if f.kind != VerifierAuditKind::MissingSecretDropScrubbing {
                return true;
            }
            enforce_drop_scrubbing
                && !file_contracts
                    .iter()
                    .any(|c| c.enforces_volatile_drop_for(&f.item_name))
        })
        .collect();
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

#[cfg(not(feature = "verifier-audit"))]
fn check_verifier_sealing_audit(
    _parsed: &ParsedSource,
    _enforce_drop_scrubbing: bool,
    _file_contracts: &[&DrillContract],
) -> Result<(), String> {
    Err(
        "انتهاك إعدادات الحارس: يتطلّب `DrillSuite` تفعيل ميزة `verifier-audit` في `ex-guard-kit` لتدقيق ختم التحقق وحجب الأسرار (فشل مغلق بدل التخطي الصامت)."
            .to_string(),
    )
}

pub struct TempDirGuard {
    path: PathBuf,
}
impl TempDirGuard {
    /// ينشئ مجلدًا مؤقتًا فريدًا لترجمة التدريبات ويعيد خطأ الإدخال/الإخراج بدل الذعر.
    pub fn try_new(prefix: &str) -> std::io::Result<Self> {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let ns = SystemTime::now().duration_since(UNIX_EPOCH);
        let ns = ns.map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{ns}_{seq}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
    pub fn new(prefix: &str) -> Self {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{seq}", std::process::id()));
        let _ = fs::create_dir_all(&path);
        Self { path }
    }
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
pub enum DrillKind {
    LibWithDriver {
        crate_name: &'static str,
        forbid_unsafe: bool,
        driver_src: &'static str,
    },
    Custom(CustomDrillFn),
}
pub struct DrillSpec {
    pub file_name: &'static str,
    pub kind: DrillKind,
    enforce_drop_scrubbing: bool,
}
pub fn contract_backed_source_guard(file_name: &str, raw_src: &str) -> Result<(), String> {
    if raw_src.trim().is_empty() {
        return Err(format!(
            "انتهاك بنية التدريب `{file_name}`: ملف التدريب فارغ تمامًا."
        ));
    }
    Ok(())
}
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
    pub fn new(crate_label: impl Into<String>, manifest_dir: impl AsRef<Path>) -> Self {
        Self {
            crate_label: crate_label.into(),
            drills_dir: manifest_dir.as_ref().join("drills"),
            ..Self::default()
        }
    }
    pub fn allow_cfg_not_test_drills(mut self) -> Self {
        self.allow_cfg_not_test = true;
        self
    }
    pub fn with_drills_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.drills_dir = dir.into();
        self
    }
    pub fn add_lib_with_driver(
        mut self,
        f: &'static str,
        c: &'static str,
        u: bool,
        d: &'static str,
    ) -> Self {
        self.specs.push(DrillSpec {
            file_name: f,
            kind: DrillKind::LibWithDriver {
                crate_name: c,
                forbid_unsafe: u,
                driver_src: d,
            },
            enforce_drop_scrubbing: !u,
        });
        self
    }
    pub fn add_lib_with_driver_contract(
        self,
        contract: DrillContract,
        c: &'static str,
        u: bool,
        d: &'static str,
    ) -> Self {
        let f = contract.file_label();
        self.add_lib_with_driver(f, c, u, d).with_contract(contract)
    }
    pub fn add_custom_contract(mut self, contract: DrillContract, check: CustomDrillFn) -> Self {
        self.specs.push(DrillSpec {
            file_name: contract.file_label(),
            kind: DrillKind::Custom(check),
            enforce_drop_scrubbing: true,
        });
        self.with_contract(contract)
    }
    /// يسجّل تدريبًا مخصّصًا مستقلًا يحظر `unsafe` دون حزم تصفير خارجية (يعطّل فقط `MissingSecretDropScrubbing`).
    pub fn add_custom_safe_contract(
        mut self,
        contract: DrillContract,
        check: CustomDrillFn,
    ) -> Self {
        self.specs.push(DrillSpec {
            file_name: contract.file_label(),
            kind: DrillKind::Custom(check),
            enforce_drop_scrubbing: false,
        });
        self.with_contract(contract)
    }
    /// يُفعّل تدقيق `MissingSecretDropScrubbing` صراحةً لملف تدريب محدّد حتى لو كان يحظر `unsafe`.
    pub fn require_secret_drop_scrubbing(mut self, file_name: &'static str) -> Self {
        for spec in &mut self.specs {
            if spec.file_name == file_name {
                spec.enforce_drop_scrubbing = true;
            }
        }
        self
    }
    pub fn with_contract(mut self, contract: DrillContract) -> Self {
        self.contracts.push(contract);
        self
    }
    pub fn with_source_guard<F: Fn(&str, &str) -> Result<(), String> + 'static>(
        mut self,
        g: F,
    ) -> Self {
        self.source_guard = Some(Box::new(g));
        self
    }
    pub fn forbid_trait_compile_fail(
        mut self,
        f: &'static str,
        ty: &'static str,
        tr: &'static str,
    ) -> Self {
        self.negative_trait_proofs
            .push(NegativeTraitProof(f, ty, tr));
        self
    }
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
    ///
    /// عند ضبط المتغيّر البيئي الداخلي `EX_GUARD_DRILL_FILTER=<file.rs>` (تستخدمه بوابة
    /// `verify_drill_stub_rejection` فقط لتسريع اختبار رفض الهياكل الفارغة)، يُنفَّذ ذلك
    /// التدريب وحده مع فشل مغلق إذا لم يُطابق أي ملف مسجّل. يبقى المتغيّر غير مضبوط في
    /// تشغيل `cargo test` الاعتيادي حتى تُفحص المجموعة كاملة دائمًا.
    pub fn run_collecting_errors(&self) -> Vec<String> {
        let env_filter = std::env::var("EX_GUARD_DRILL_FILTER")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        self.run_specs_in_dir(&self.drills_dir, env_filter.as_deref())
    }

    fn run_specs_in_dir(&self, drills_dir: &Path, only_file: Option<&str>) -> Vec<String> {
        let temp = TempDirGuard::new(&format!("{}_drills", self.crate_label));
        let out_dir = temp.path();
        let mut failures = Vec::new();
        let mut matched_any = false;
        for spec in &self.specs {
            let f = spec.file_name;
            if only_file.is_some_and(|target| target != f) {
                continue;
            }
            matched_any = true;
            let src_path = drills_dir.join(f);
            let Ok(raw) = fs::read_to_string(&src_path) else {
                failures.push(format!("[{f}] تعذّرت قراءة ملف التدريب للتحقق من ثوابته."));
                continue;
            };
            let parsed = match if self.allow_cfg_not_test {
                ParsedSource::parse_for_test_harness_drill(&raw)
            } else {
                ParsedSource::parse(&raw)
            } {
                Ok(p) => p,
                Err(e) => {
                    failures.push(format!("[{f}] {e}"));
                    continue;
                }
            };
            let file_contracts: Vec<&DrillContract> = self
                .contracts
                .iter()
                .filter(|c| c.file_label() == f)
                .collect();
            if let Err(m) = check_forbidden_lint_suppressions(&parsed)
                .and_then(|()| check_forbidden_drill_directives(&parsed))
                .and_then(|()| {
                    check_verifier_sealing_audit(
                        &parsed,
                        spec.enforce_drop_scrubbing,
                        &file_contracts,
                    )
                })
                .and_then(|()| {
                    file_contracts
                        .iter()
                        .try_for_each(|c| c.verify_parsed(&raw, &parsed))
                })
                .and_then(|()| self.source_guard.as_ref().map_or(Ok(()), |g| g(f, &raw)))
            {
                failures.push(format!("[{f}] {m}"));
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
                DrillKind::Custom(check) => check(drills_dir, out_dir),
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
                let n = format!("{stem}_neg_trait_{i}");
                if let Err(m) = Self::verify_negative_trait_proof(out_dir, &n, &raw, p.1, p.2) {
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
                    let n = format!("{stem}_ext_probe_{i}");
                    if let Err(m) = run_external_compile_fail_probe(out_dir, crate_name, &n, p) {
                        failures.push(format!("[{f}] {m}"));
                    }
                }
            }
        }
        if let Some(target) = only_file
            && !matched_any
        {
            failures.push(format!(
                "[{target}] انتهاك مرشّح التدريب (`EX_GUARD_DRILL_FILTER`): لم يُطابق أي تدريب مسجّل الملف `{target}` في `{}`.",
                self.crate_label
            ));
        }
        failures
    }

    fn assert_single_contract_bypass(&self, f: &str, desc: &str, src: &str) {
        let (mut any, mut rejected) = (false, false);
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

    pub fn assert_contract_bypasses(&self, cases: &[BypassCase]) {
        for c in cases {
            self.assert_single_contract_bypass(c.file_name, &c.description, &c.mutated_src);
        }
    }

    /// يتحقّق من نجاح حلول مرجعية صالحة عبر خط `DrillSuite` الكامل (AST + تدقيق + ترجمة + تشغيل).
    pub fn assert_positive_solutions(&self, files: &[(&str, &str)]) {
        let temp = TempDirGuard::new(&format!("{}_positive_selfcheck", self.crate_label));
        let drills_dir = temp.path().join("drills");
        fs::create_dir_all(&drills_dir).expect("إنشاء مجلد مؤقت للحلول المرجعية");
        for &(file_name, src) in files {
            fs::write(drills_dir.join(file_name), src).expect("كتابة حل مرجعي مؤقت");
        }
        let errs = self.run_specs_in_dir(&drills_dir, None);
        assert!(
            errs.is_empty(),
            "فشل الفحص الذاتي الإيجابي لمجموعة `{}` عبر DrillSuite الكامل:\n{}",
            self.crate_label,
            errs.join("\n---\n")
        );
    }

    /// يتحقّق من فشل نسخة محوّرة من تدريب واحد في مرحلة محدّدة (مثل التشغيل السلوكي دون حجب AST).
    pub fn assert_drill_fails_with(
        &self,
        file_name: &str,
        mutated_src: &str,
        expected_needle: &str,
        forbidden_needle: Option<&str>,
    ) {
        let temp = TempDirGuard::new(&format!("{}_stage_selfcheck", self.crate_label));
        let drills_dir = temp.path().join("drills");
        fs::create_dir_all(&drills_dir).expect("إنشاء مجلد مؤقت لفحص مرحلة الفشل");
        fs::write(drills_dir.join(file_name), mutated_src).expect("كتابة نسخة تدريب محوّرة");
        let errs = self.run_specs_in_dir(&drills_dir, Some(file_name));
        assert!(
            !errs.is_empty(),
            "فشل الفحص الذاتي لـ `{file_name}` في `{}`: كان يجب أن تفشل النسخة المحوّرة بـ `{expected_needle}`.",
            self.crate_label
        );
        let joined = errs.join("\n");
        assert!(
            joined.contains(expected_needle),
            "فشل الفحص الذاتي لـ `{file_name}` في `{}`: المتوقّع خطأ يحتوي `{expected_needle}`، لكن وُجد:\n{joined}",
            self.crate_label
        );
        if let Some(forb) = forbidden_needle {
            assert!(
                !joined.contains(forb),
                "فشل الفحص الذاتي لـ `{file_name}` في `{}`: حُجبت النسخة المحوّرة مبكرًا بـ `{forb}` بدل المرحلة المقصودة:\n{joined}",
                self.crate_label
            );
        }
    }

    pub fn run(&self) {
        let f = self.run_collecting_errors();
        assert!(
            f.is_empty(),
            "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
            f.join("\n---\n")
        );
    }

    pub fn compile_and_run_driver(
        out: &Path,
        name: &str,
        src: &str,
        args: &[&str],
    ) -> Result<(), String> {
        let mut flags = DRILL_RUSTC_LINT_FLAGS.to_vec();
        flags.extend_from_slice(args);
        let c = invoke_rustc(out, name, src, &flags)?;
        if !c.status.success() {
            return Err(format!(
                "فشل الترجمة:\n{}",
                String::from_utf8_lossy(&c.stderr)
            ));
        }
        let r = Command::new(out.join(name))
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
        out: &Path,
        name: &str,
        src: &str,
        args: &[&str],
        code: &str,
        sym: &str,
        ok_msg: &str,
    ) -> Result<(), String> {
        let mut flags = vec!["--edition=2024", "-Dwarnings"];
        flags.extend_from_slice(args);
        let c = invoke_rustc(out, name, src, &flags)?;
        if c.status.success() {
            return Err(ok_msg.to_string());
        }
        let stderr = String::from_utf8_lossy(&c.stderr);
        if !stderr.contains(code) || !stderr.contains(sym) {
            return Err(format!(
                "فشل اختبار الكناري لسبب غير متوقّع (المتوقع `{code}` على `{sym}`):\n{stderr}"
            ));
        }
        Ok(())
    }

    /// مساعد لاختبارات الكناري المربوطة بنطاق دالة محدّدة عبر `--error-format=json` لمنع التحايل بدالة طُعم.
    pub fn compile_expect_error_in_fn(
        out: &Path,
        spec: CompileErrorInFnSpec<'_>,
    ) -> Result<(), String> {
        let parsed = ParsedSource::parse(spec.src)?;
        let body = parsed.unique_fn_body(spec.name, spec.target_fn)?;
        let start = body.sig().map_or_else(
            || body.block().brace_token.span.open().start().line,
            |s| syn::spanned::Spanned::span(s).start().line,
        );
        let end = body.block().brace_token.span.close().end().line;
        let mut flags = vec!["--edition=2024", "-Dwarnings", "--error-format=json"];
        flags.extend_from_slice(spec.args);
        let c = invoke_rustc(out, spec.name, spec.src, &flags)?;
        if c.status.success() {
            return Err(spec.ok_msg.to_string());
        }
        let stderr = String::from_utf8_lossy(&c.stderr);
        let code = spec.code.trim_start_matches("error[").trim_end_matches(']');
        let (cn, fn_need) = (
            format!("\"code\":\"{code}\""),
            format!("{}.rs\"", spec.name),
        );
        let ok = stderr.lines().any(|l| {
            l.contains(&cn) && l.contains(spec.sym) && json_span_in(l, &fn_need, start, end)
        });
        if !ok {
            return Err(format!(
                "فشل اختبار الكناري المربوط بالدالة `{}` (الأسطر {start}..={end}): لم يُصدر المترجم `{code}` لـ `{}` داخل نطاق `{}`.\n{stderr}",
                spec.target_fn, spec.sym, spec.target_fn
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
}
