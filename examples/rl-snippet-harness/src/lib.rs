#![forbid(unsafe_code)]

//! أداة استخراج وتشغيل مقتطفات الدروس المشتركة (`rl-snippet-harness`) بلا تبعيات خارجية.
//!
//! توحّد هذه الحزمة نمط `build.rs` + `tests/lesson_snippets.rs` عبر مستويات الدورة:
//! - استخراج كتل ` ```rust ` و` ```rust,lib ` من ملفات الدروس وفق إبر بحث مطلوبة (`required_needles`)
//!   مع الرفض الصريح عند الغياب أو الغموض (أكثر من كتلة مطابقة).
//! - إصدار توجيهات `cargo::rerun-if-changed=` وتوليد وحدات `OUT_DIR` وملف التضمين الموحّد
//!   `lesson_snippets_gen.rs`.
//! - دالة التحقق من فشل الترجمة `assert_std_snippet_compile_fails` لاختبارات `compile_fail` عبر `rustc --edition=2024`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

mod attributes;
mod extract;
mod lexer;
mod manifest;
mod split;
mod standalone;
mod stdout_capture;
mod stdout_extract;
mod visibility;

pub use attributes::{
    ExtractedAttributes, detect_and_strip_no_mangle_for_in_process, extract_inner_attributes,
    is_forbidden_attr_strip_target, rewrite_main_entrypoint, strip_entry_attributes,
};
use extract::extract_first_rust_block_str;
pub use extract::{
    extract_first_rust_block_by_needle, extract_first_rust_block_by_needle_str, extract_rust_block,
    extract_rust_block_by_needle, extract_rust_block_by_needle_str, extract_rust_block_str,
    read_lesson, read_lesson_with_rerun,
};
pub use manifest::{
    ManifestSnippetSpec, ManifestWrapper, SnippetManifest, emit_snippet_modules_from_manifest,
    parse_snippet_manifest,
};
pub use standalone::{
    assert_std_snippet_compile_fails, capture_stdout, capture_stdout_async,
    capture_stdout_spawned_async, record_stdout_line, verify_standalone_crate,
    verify_standalone_crate_result, verify_stdout_async, verify_stdout_sync,
};
pub use stdout_extract::{extract_expected_stdout_lines, has_nondeterministic_stdout_marker};
pub use visibility::{hoist_macro_exports_for_include, promote_pub_crate};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(prefix: &str, tag: &str) -> PathBuf {
    let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let sanitized: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    std::env::temp_dir().join(format!("{prefix}_{}_{seq}_{sanitized}", std::process::id()))
}

/// يصدر توجيه `cargo::rerun-if-changed=` بصيغة Cargo الحديثة لمسار معطى.
pub fn emit_rerun_if_changed(path: impl AsRef<Path>) {
    println!("cargo::rerun-if-changed={}", path.as_ref().display());
}

/// يقتطع ذيل `#[tokio::main]` وما بعده إن وُجد لتحويل مقتطف تنفيذي إلى وحدة قابلة للاختبار.
pub fn strip_tokio_main(src: &str) -> &str {
    src.split("#[tokio::main]").next().unwrap_or(src)
}

/// يطبّق قائمة استبدالات صريحة (مثل ترقية الرؤية إلى `pub(crate)`) بالترتيب.
pub fn apply_replacements(mut src: String, replacements: &[(&str, &str)]) -> String {
    for &(from, to) in replacements {
        src = src.replace(from, to);
    }
    src
}

/// نمط تغليف المقتطف المستخرج داخل الوحدة المولّدة في `OUT_DIR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnippetWrapper<'a> {
    /// يُدرَج المقتطف كما هو كعناصر وحدة (`fn`, `struct`, `enum`, `const`, ...).
    Module,
    /// يُغلَّف كامل المقتطف داخل `pub(crate) fn run() { ... }` لترجمة الجمل العليا بلا `fn main()`.
    RunFn,
    /// يُدرَج ما قبل `marker` كعناصر وحدة ويُغلَّف ما يبدأ من `marker` داخل `pub(crate) fn run() { ... }`.
    ModuleAndRunFrom(&'a str),
    /// يفصل تلقائيًا عبر الماسح اللغوي بين العناصر العليا والجمل التنفيذية اللاحقة داخل `pub(crate) fn run() { ... }`.
    AutoModuleAndRun,
    /// يُغلَّف المقتطف داخل `pub(crate) fn run() -> return_ty { ...; return_expr }` لتمكين التأكيدات السلوكية.
    RunFnReturn {
        return_expr: &'a str,
        return_ty: &'a str,
    },
    /// يكتب المقتطف الخام إلى `OUT_DIR/<module_name>.rs` دون تضمينه في `lesson_snippets_gen.rs`
    /// (مخصّص لاختبارات `assert_std_snippet_compile_fails` عبر `include_str!`).
    RawOnly,
}

impl SnippetWrapper<'_> {
    fn as_manifest_kind(self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::RunFn => "run_fn",
            Self::ModuleAndRunFrom(_) => "module_and_run",
            Self::AutoModuleAndRun => "auto_module_and_run",
            Self::RunFnReturn { .. } => "run_fn_return",
            Self::RawOnly => "raw_only",
        }
    }
}

/// يحسب بصمة حتمية ثابتة (FNV-1a 64-bit hex) لنص كتلة Rust المستخرجة.
pub fn snippet_fingerprint(raw_block: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in raw_block.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

#[expect(
    clippy::panic,
    reason = "build-script harness fails the build explicitly when a configured wrapper split marker is missing"
)]
fn apply_wrapper_with_promotion(
    source: String,
    wrapper: SnippetWrapper<'_>,
    auto_pub_crate: bool,
    label: &str,
) -> String {
    match wrapper {
        SnippetWrapper::Module => {
            if auto_pub_crate {
                promote_pub_crate(&source)
            } else {
                source
            }
        }
        SnippetWrapper::RawOnly => source,
        SnippetWrapper::RunFn => format!("pub(crate) fn run() {{\n{source}\n}}\n"),
        SnippetWrapper::ModuleAndRunFrom(marker) => {
            let Some(idx) = source.find(marker) else {
                panic!(
                    "rl-snippet-harness: wrapper split marker `{marker}` not found in `{label}`"
                );
            };
            let (head, tail) = source.split_at(idx);
            split::validate_module_head(head, label);
            let promoted_head = if auto_pub_crate {
                promote_pub_crate(head)
            } else {
                head.to_owned()
            };
            format!("{promoted_head}\npub(crate) fn run() {{\n{tail}\n}}\n")
        }
        SnippetWrapper::AutoModuleAndRun => {
            let (head, tail) = split::split_auto_module_and_run(&source, label);
            let promoted_head = if auto_pub_crate {
                promote_pub_crate(head)
            } else {
                head.to_owned()
            };
            format!("{promoted_head}\npub(crate) fn run() {{\n{tail}\n}}\n")
        }
        SnippetWrapper::RunFnReturn {
            return_expr,
            return_ty,
        } => {
            format!("pub(crate) fn run() -> {return_ty} {{\n{source}\n{return_expr}\n}}\n")
        }
    }
}

/// مواصفة استخراج وحدة مقتطف واحدة في `build.rs`.
#[derive(Debug, Clone, Copy)]
pub struct SnippetSpec<'a> {
    pub module_name: &'a str,
    pub lesson_file: &'a str,
    pub required_needles: &'a [&'a str],
    pub strip_tokio_main: bool,
    pub auto_pub_crate: bool,
    pub replacements: &'a [(&'a str, &'a str)],
    pub wrapper: SnippetWrapper<'a>,
    pub first_match: bool,
    pub entrypoint: Option<&'a str>,
    pub capture_stdout: bool,
    pub skip_stdout_check: bool,
    pub skip_stdout_reason: Option<&'a str>,
    pub standalone: Option<bool>,
}

impl<'a> SnippetSpec<'a> {
    /// ينشئ مواصفة استخراج أساسية لوحدة `module_name` من ملف الدرس `lesson_file`.
    pub const fn new(
        module_name: &'a str,
        lesson_file: &'a str,
        required_needles: &'a [&'a str],
    ) -> Self {
        Self {
            module_name,
            lesson_file,
            required_needles,
            strip_tokio_main: false,
            auto_pub_crate: false,
            replacements: &[],
            wrapper: SnippetWrapper::Module,
            first_match: false,
            entrypoint: None,
            capture_stdout: false,
            skip_stdout_check: false,
            skip_stdout_reason: None,
            standalone: None,
        }
    }

    /// يفعّل الترقية التلقائية لرؤية العناصر العليا وحقول `struct` وطرق `impl` الذاتية إلى `pub(crate)`.
    pub const fn with_auto_pub_crate(mut self) -> Self {
        self.auto_pub_crate = true;
        self
    }

    /// يفعّل إزالة `#[tokio::main]` وما بعده من المقتطف المستخرج.
    pub const fn with_strip_tokio_main(mut self) -> Self {
        self.strip_tokio_main = true;
        self
    }

    /// يضيف استبدالات اختيارية (مثل ترقية الرؤية `fn foo(` -> `pub(crate) fn foo(`).
    pub const fn with_replacements(mut self, replacements: &'a [(&'a str, &'a str)]) -> Self {
        self.replacements = replacements;
        self
    }

    /// يحدّد نمط تغليف صريحًا للمقتطف المستخرج.
    pub const fn with_wrapper(mut self, wrapper: SnippetWrapper<'a>) -> Self {
        self.wrapper = wrapper;
        self
    }

    /// يغلّف المقتطف داخل `pub(crate) fn run() { ... }` لترجمة الجمل العليا بلا `fn main()`.
    pub const fn with_run_fn(mut self) -> Self {
        self.wrapper = SnippetWrapper::RunFn;
        self
    }

    /// يُبقي العناصر قبل `marker` على مستوى الوحدة ويغلّف ما يليها داخل `pub(crate) fn run()`.
    pub const fn with_module_and_run_from(mut self, marker: &'a str) -> Self {
        self.wrapper = SnippetWrapper::ModuleAndRunFrom(marker);
        self
    }

    /// يفصل العناصر العليا تلقائيًا عن الجمل التنفيذية اللاحقة ويغلّف الأخيرة داخل `pub(crate) fn run()`.
    pub const fn with_auto_module_and_run(mut self) -> Self {
        self.wrapper = SnippetWrapper::AutoModuleAndRun;
        self
    }

    /// يغلّف المقتطف داخل `pub(crate) fn run() -> return_ty { ...; return_expr }`.
    pub const fn with_run_fn_return(mut self, return_expr: &'a str, return_ty: &'a str) -> Self {
        self.wrapper = SnippetWrapper::RunFnReturn {
            return_expr,
            return_ty,
        };
        self
    }

    /// يكتب المقتطف الخام فقط في `OUT_DIR` لاختبارات `compile_fail` دون تضمينه كوحدة.
    pub const fn with_raw_only(mut self) -> Self {
        self.wrapper = SnippetWrapper::RawOnly;
        self
    }

    /// يسمح باختيار أول كتلة مطابقة عند وجود كتلة قابلة للاختراق وأخرى محصّنة بالاسم نفسه.
    pub const fn with_first_match(mut self) -> Self {
        self.first_match = true;
        self
    }

    /// يعيد تسمية دالة `fn main` العليا إلى `name` برؤية `pub(crate)` دون استبدال نصي هش.
    pub const fn with_entrypoint(mut self, name: &'a str) -> Self {
        self.entrypoint = Some(name);
        self
    }

    /// يفعّل التقاط مخرجات `println!` داخل الوحدة عبر ماكرو محلي وتوليد دالة `run_captured()`.
    pub const fn with_capture_stdout(mut self) -> Self {
        self.capture_stdout = true;
        self
    }

    /// يستثني المقتطف صراحةً من التحقق التلقائي لمخرجات `println!` مع سبب إلزامي غير فارغ.
    pub const fn with_skip_stdout_check(mut self, reason: &'a str) -> Self {
        self.skip_stdout_check = true;
        self.skip_stdout_reason = Some(reason);
        self
    }

    /// يحدّد صراحةً ما إذا كان المقتطف سيُتحقّق منه كحزمة Rust 2024 مستقلة عبر `rustc`.
    pub const fn with_standalone(mut self, enabled: bool) -> Self {
        self.standalone = Some(enabled);
        self
    }
}

/// يكتب ملف وحدة واحدًا داخل `out_dir`.
#[expect(
    clippy::panic,
    reason = "build-script harness fails the build explicitly if writing generated module to OUT_DIR fails"
)]
pub fn write_module(out_dir: &Path, file_name: &str, content: &str) {
    let dest = out_dir.join(file_name);
    fs::write(&dest, content).unwrap_or_else(|err| {
        panic!(
            "rl-snippet-harness: failed to write {}: {err}",
            dest.display()
        )
    });
}

fn prepare_snippet_source(
    md: &str,
    raw: &str,
    transformed: String,
    in_proc_no_mangle: &str,
    spec: SnippetSpec<'_>,
) -> (String, Vec<String>) {
    if spec.wrapper == SnippetWrapper::RawOnly {
        return (transformed, Vec::new());
    }
    let expected_stdout = stdout_extract::extract_expected_stdout_lines(raw);
    let nondeterministic =
        spec.skip_stdout_check || stdout_extract::has_nondeterministic_stdout_marker(md, raw);
    let verify_stdout = !expected_stdout.is_empty() && !nondeterministic;
    let should_capture = spec.capture_stdout || !expected_stdout.is_empty();
    let has_impl_drop = raw.contains("impl Drop for");
    let stripped_entry = strip_entry_attributes(in_proc_no_mangle, true, true);
    let (after_entry, has_main, main_is_async) =
        rewrite_main_entrypoint(&stripped_entry, spec.entrypoint, should_capture);
    let wrapped = apply_wrapper_with_promotion(
        after_entry,
        spec.wrapper,
        spec.auto_pub_crate,
        spec.module_name,
    );
    let (hoisted_src, macros) = if matches!(
        spec.wrapper,
        SnippetWrapper::Module
            | SnippetWrapper::ModuleAndRunFrom(_)
            | SnippetWrapper::AutoModuleAndRun
    ) {
        hoist_macro_exports_for_include(&wrapped)
    } else {
        (wrapped, Vec::new())
    };
    let captured_src = if should_capture {
        standalone::inject_stdout_capture(
            &hoisted_src,
            spec.module_name,
            spec.wrapper,
            spec.entrypoint,
            has_main,
            main_is_async,
            &expected_stdout,
            verify_stdout,
            has_impl_drop,
        )
    } else {
        hoisted_src
    };
    (captured_src, macros)
}

#[expect(
    clippy::panic,
    reason = "build-script harness fails the build explicitly on forbidden attribute stripping or missing skip_stdout_reason"
)]
fn emit_single_snippet(
    lessons_dir: &Path,
    out_dir: &Path,
    lesson_cache: &mut BTreeMap<String, String>,
    index_file: &mut String,
    manifest: &mut String,
    idx: usize,
    spec: SnippetSpec<'_>,
) {
    for &(from, to) in spec.replacements {
        if let Some(reason) = is_forbidden_attr_strip_target(from, to) {
            panic!(
                "rl-snippet-harness: forbidden replacement in `{}` ({reason}): `{from}` -> `{to}`",
                spec.module_name
            );
        }
    }
    if spec.skip_stdout_check
        && !spec
            .skip_stdout_reason
            .is_some_and(|r| !r.trim().is_empty())
    {
        panic!(
            "rl-snippet-harness: `{}` sets `skip_stdout_check = true` without a non-empty `skip_stdout_reason`",
            spec.module_name
        );
    }
    let md = lesson_cache
        .entry(spec.lesson_file.to_owned())
        .or_insert_with(|| read_lesson_with_rerun(lessons_dir, spec.lesson_file));
    let raw = if spec.first_match {
        extract_first_rust_block_str(md, spec.required_needles, spec.module_name)
    } else {
        extract_rust_block_str(md, spec.required_needles, spec.module_name)
    };
    let fingerprint = snippet_fingerprint(raw);
    let body = if spec.strip_tokio_main {
        strip_tokio_main(raw).to_owned()
    } else {
        raw.to_owned()
    };
    let transformed = apply_replacements(body, spec.replacements);
    let extracted = extract_inner_attributes(&transformed);
    let (in_proc_no_mangle, has_no_mangle) =
        detect_and_strip_no_mangle_for_in_process(&extracted.body);
    let run_standalone = spec.wrapper != SnippetWrapper::RawOnly
        && spec.standalone.unwrap_or(
            (extracted.has_no_std || has_no_mangle) && !attributes::is_external_crate_snippet(raw),
        );
    if run_standalone {
        let standalone_src =
            standalone::build_standalone_source(raw, spec.wrapper, spec.module_name);
        let standalone_file = format!("{}.standalone.rs", spec.module_name);
        write_module(out_dir, &standalone_file, &standalone_src);
    }

    let (final_source, hoisted_macros) =
        prepare_snippet_source(md, raw, transformed, &in_proc_no_mangle, spec);
    let file_name = format!("{}.rs", spec.module_name);
    write_module(out_dir, &file_name, &final_source);

    if spec.wrapper != SnippetWrapper::RawOnly {
        index_file.push_str(
            "#[allow(dead_code, unused_imports, unused_variables, unexpected_cfgs, clippy::all)]\n",
        );
        index_file.push_str("mod ");
        index_file.push_str(spec.module_name);
        index_file.push_str(" {\n");
        for attr in &extracted.hoisted_module_attrs {
            index_file.push_str("    ");
            index_file.push_str(attr);
            index_file.push('\n');
        }
        index_file.push_str("    include!(concat!(env!(\"OUT_DIR\"), \"/");
        index_file.push_str(&file_name);
        index_file.push_str("\"));\n");
        if run_standalone {
            index_file.push_str("    #[test]\n");
            index_file.push_str("    fn __rl_verify_standalone_crate() {\n");
            index_file.push_str("        ::rl_snippet_harness::verify_standalone_crate(\"");
            index_file.push_str(spec.module_name);
            index_file.push_str("\", include_str!(concat!(env!(\"OUT_DIR\"), \"/");
            index_file.push_str(spec.module_name);
            index_file.push_str(".standalone.rs\")), &[]);\n    }\n");
        }
        index_file.push_str("}\n");
        for macro_name in &hoisted_macros {
            index_file.push_str("#[allow(unused_imports)]\npub(crate) use ");
            index_file.push_str(spec.module_name);
            index_file.push_str("::");
            index_file.push_str(macro_name);
            index_file.push_str(";\n");
        }
        index_file.push('\n');
    }

    if idx > 0 {
        manifest.push_str(",\n");
    }
    manifest.push_str("    {\"module_name\": \"");
    manifest.push_str(&json_escape(spec.module_name));
    manifest.push_str("\", \"lesson_file\": \"");
    manifest.push_str(&json_escape(spec.lesson_file));
    manifest.push_str("\", \"block_fingerprint\": \"");
    manifest.push_str(&fingerprint);
    manifest.push_str("\", \"wrapper\": \"");
    manifest.push_str(spec.wrapper.as_manifest_kind());
    manifest.push_str("\"}");
}

/// يستخرج جميع الوحدات الموصوفة في `specs` داخل `out_dir` ويولّد ملف التضمين الموحّد
/// `lesson_snippets_gen.rs` وملف الفهرس `lesson_snippets_manifest.json` مع إصدار
/// `cargo::rerun-if-changed=` لكل ملف درس فريد.
pub fn emit_snippet_modules(lessons_dir: &Path, out_dir: &Path, specs: &[SnippetSpec<'_>]) {
    emit_rerun_if_changed("build.rs");

    let mut lesson_cache: BTreeMap<String, String> = BTreeMap::new();
    let mut index_file = String::new();
    let mut manifest = String::from("{\n  \"schema_version\": 1,\n  \"snippets\": [\n");

    for (idx, &spec) in specs.iter().enumerate() {
        emit_single_snippet(
            lessons_dir,
            out_dir,
            &mut lesson_cache,
            &mut index_file,
            &mut manifest,
            idx,
            spec,
        );
    }

    manifest.push_str("\n  ]\n}\n");
    write_module(out_dir, "lesson_snippets_gen.rs", &index_file);
    write_module(out_dir, "lesson_snippets_manifest.json", &manifest);
}

pub(crate) fn emit_manifest_specs(
    lessons_dir: &Path,
    out_dir: &Path,
    specs: &[ManifestSnippetSpec],
) {
    let mut lesson_cache: BTreeMap<String, String> = BTreeMap::new();
    let mut index_file = String::new();
    let mut manifest = String::from("{\n  \"schema_version\": 1,\n  \"snippets\": [\n");

    for (idx, spec) in specs.iter().enumerate() {
        let needle_refs: Vec<&str> = spec.required_needles().iter().map(String::as_str).collect();
        let repl_refs: Vec<(&str, &str)> = spec
            .replacements()
            .iter()
            .map(|(f, t)| (f.as_str(), t.as_str()))
            .collect();
        let wrapper = match spec.wrapper() {
            ManifestWrapper::Module => SnippetWrapper::Module,
            ManifestWrapper::RunFn => SnippetWrapper::RunFn,
            ManifestWrapper::ModuleAndRunFrom(marker) => {
                SnippetWrapper::ModuleAndRunFrom(marker.as_str())
            }
            ManifestWrapper::AutoModuleAndRun => SnippetWrapper::AutoModuleAndRun,
            ManifestWrapper::RunFnReturn {
                return_expr,
                return_ty,
            } => SnippetWrapper::RunFnReturn {
                return_expr: return_expr.as_str(),
                return_ty: return_ty.as_str(),
            },
            ManifestWrapper::RawOnly => SnippetWrapper::RawOnly,
        };
        let borrowed = SnippetSpec {
            module_name: spec.module_name(),
            lesson_file: spec.lesson_file(),
            required_needles: &needle_refs,
            strip_tokio_main: spec.strip_tokio_main(),
            auto_pub_crate: spec.auto_pub_crate(),
            replacements: &repl_refs,
            wrapper,
            first_match: spec.first_match(),
            entrypoint: spec.entrypoint(),
            capture_stdout: spec.capture_stdout(),
            skip_stdout_check: spec.skip_stdout_check(),
            skip_stdout_reason: spec.skip_stdout_reason(),
            standalone: spec.standalone(),
        };
        emit_single_snippet(
            lessons_dir,
            out_dir,
            &mut lesson_cache,
            &mut index_file,
            &mut manifest,
            idx,
            borrowed,
        );
    }

    manifest.push_str("\n  ]\n}\n");
    write_module(out_dir, "lesson_snippets_gen.rs", &index_file);
    write_module(out_dir, "lesson_snippets_manifest.json", &manifest);
}
