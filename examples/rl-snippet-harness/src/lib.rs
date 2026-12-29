#![forbid(unsafe_code)]

//! أداة استخراج وتشغيل مقتطفات الدروس المشتركة (`rl-snippet-harness`) بلا تبعيات خارجية.
//!
//! توحّد هذه الحزمة نمط `build.rs` + `tests/lesson_snippets.rs` عبر مستويات الدورة:
//! - استخراج كتل ` ```rust ` و` ```rust,lib ` من ملفات الدروس وفق إبر بحث مطلوبة (`required_needles`)
//!   مع الرفض الصريح عند الغياب أو الغموض (أكثر من كتلة مطابقة).
//! - إصدار توجيهات `cargo::rerun-if-changed=` وتوليد وحدات `OUT_DIR` وملف التضمين الموحّد
//!   `lesson_snippets_gen.rs`.
//! - دوال تشغيل اختبارات `rustc --edition=2024` المستقلة واختبارات `compile_fail` و`lib` consumer
//!   ومقتطفات `cargo test --offline`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);
static CARGO_HARNESS_LOCK: Mutex<()> = Mutex::new(());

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

/// يقرأ ملف درس من `lessons_dir` ويصدر `cargo::rerun-if-changed=` تلقائيًا.
pub fn read_lesson_with_rerun(lessons_dir: &Path, file_name: &str) -> String {
    let path = lessons_dir.join(file_name);
    emit_rerun_if_changed(&path);
    fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "rl-snippet-harness: failed to read {}: {err}",
            path.display()
        )
    })
}

/// يقرأ ملف درس أثناء الاختبارات دون إصدار توجيهات `cargo::`.
pub fn read_lesson(lessons_dir: &Path, file_name: &str) -> String {
    let path = lessons_dir.join(file_name);
    fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "rl-snippet-harness: failed to read {}: {err}",
            path.display()
        )
    })
}

/// يستخرج كتلة ` ```rust ` أو ` ```rust,lib ` وحيدة تحتوي على جميع `required_needles`.
///
/// يفشل صراحةً (`panic!`) إذا لم تطابق أي كتلة، أو إذا طابقت أكثر من كتلة (غموض).
pub fn extract_rust_block(md: &str, required_needles: &[&str], label: &str) -> String {
    assert!(
        !required_needles.is_empty(),
        "rl-snippet-harness: required_needles must not be empty for `{label}`"
    );

    let mut in_rust = false;
    let mut current = String::new();
    let mut matches = Vec::new();

    for line in md.lines() {
        let trimmed = line.trim();
        if !in_rust {
            if matches!(trimmed, "```rust" | "```rust,lib") {
                in_rust = true;
                current.clear();
            }
        } else if trimmed == "```" {
            in_rust = false;
            if required_needles
                .iter()
                .all(|needle| current.contains(needle))
            {
                matches.push(current.clone());
            }
        } else {
            current.push_str(line);
            current.push('\n');
        }
    }

    match matches.len() {
        0 => panic!("rl-snippet-harness: missing ```rust block for `{label}`"),
        1 => matches.swap_remove(0),
        n => {
            panic!("rl-snippet-harness: ambiguous ```rust block for `{label}`: matched {n} blocks")
        }
    }
}

/// اختصار لاستخراج كتلة وحيدة بإبرة بحث واحدة (يرفض الغموض إذا طابقت أكثر من كتلة).
pub fn extract_rust_block_by_needle(md: &str, needle: &str) -> String {
    extract_rust_block(md, &[needle], needle)
}

/// يستخرج أول كتلة ` ```rust ` أو ` ```rust,lib ` تحتوي على `needle` (لتوافق المستدعين الذين
/// يتوقعون أول ظهور عند وجود كتلة قابلة للاختراق تليها كتلة محصّنة في الدرس نفسه).
pub fn extract_first_rust_block_by_needle(md: &str, needle: &str) -> String {
    let mut in_rust = false;
    let mut current = String::new();
    for line in md.lines() {
        let trimmed = line.trim();
        if !in_rust {
            if matches!(trimmed, "```rust" | "```rust,lib") {
                in_rust = true;
                current.clear();
            }
        } else if trimmed == "```" {
            in_rust = false;
            if current.contains(needle) {
                return current;
            }
        } else {
            current.push_str(line);
            current.push('\n');
        }
    }
    panic!("rl-snippet-harness: missing ```rust block containing `{needle}`");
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

fn extract_first_rust_block(md: &str, required_needles: &[&str], label: &str) -> String {
    assert!(
        !required_needles.is_empty(),
        "rl-snippet-harness: required_needles must not be empty for `{label}`"
    );

    let mut in_rust = false;
    let mut current = String::new();
    for line in md.lines() {
        let trimmed = line.trim();
        if !in_rust {
            if matches!(trimmed, "```rust" | "```rust,lib") {
                in_rust = true;
                current.clear();
            }
        } else if trimmed == "```" {
            in_rust = false;
            if required_needles
                .iter()
                .all(|needle| current.contains(needle))
            {
                return current;
            }
        } else {
            current.push_str(line);
            current.push('\n');
        }
    }
    panic!("rl-snippet-harness: missing ```rust block for `{label}`");
}

fn apply_wrapper(source: String, wrapper: SnippetWrapper<'_>, label: &str) -> String {
    match wrapper {
        SnippetWrapper::Module | SnippetWrapper::RawOnly => source,
        SnippetWrapper::RunFn => format!("pub(crate) fn run() {{\n{source}\n}}\n"),
        SnippetWrapper::ModuleAndRunFrom(marker) => {
            let Some(idx) = source.find(marker) else {
                panic!(
                    "rl-snippet-harness: wrapper split marker `{marker}` not found in `{label}`"
                );
            };
            let (head, tail) = source.split_at(idx);
            format!("{head}\npub(crate) fn run() {{\n{tail}\n}}\n")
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
    pub replacements: &'a [(&'a str, &'a str)],
    pub wrapper: SnippetWrapper<'a>,
    pub first_match: bool,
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
            replacements: &[],
            wrapper: SnippetWrapper::Module,
            first_match: false,
        }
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
}

/// يكتب ملف وحدة واحدًا داخل `out_dir`.
pub fn write_module(out_dir: &Path, file_name: &str, content: &str) {
    let dest = out_dir.join(file_name);
    fs::write(&dest, content).unwrap_or_else(|err| {
        panic!(
            "rl-snippet-harness: failed to write {}: {err}",
            dest.display()
        )
    });
}

/// يستخرج جميع الوحدات الموصوفة في `specs` داخل `out_dir` ويولّد ملف التضمين الموحّد
/// `lesson_snippets_gen.rs` وملف الفهرس `lesson_snippets_manifest.json` مع إصدار
/// `cargo::rerun-if-changed=` لكل ملف درس فريد.
pub fn emit_snippet_modules(lessons_dir: &Path, out_dir: &Path, specs: &[SnippetSpec<'_>]) {
    emit_rerun_if_changed("build.rs");

    let mut lesson_cache: BTreeMap<&str, String> = BTreeMap::new();
    let mut index_file = String::new();
    let mut manifest = String::from("{\n  \"schema_version\": 1,\n  \"snippets\": [\n");

    for (idx, spec) in specs.iter().enumerate() {
        let md = lesson_cache
            .entry(spec.lesson_file)
            .or_insert_with(|| read_lesson_with_rerun(lessons_dir, spec.lesson_file));
        let raw = if spec.first_match {
            extract_first_rust_block(md, spec.required_needles, spec.module_name)
        } else {
            extract_rust_block(md, spec.required_needles, spec.module_name)
        };
        let fingerprint = snippet_fingerprint(&raw);
        let body = if spec.strip_tokio_main {
            strip_tokio_main(&raw).to_owned()
        } else {
            raw
        };
        let transformed = apply_replacements(body, spec.replacements);
        let wrapped = apply_wrapper(transformed, spec.wrapper, spec.module_name);
        let file_name = format!("{}.rs", spec.module_name);
        write_module(out_dir, &file_name, &wrapped);

        if spec.wrapper != SnippetWrapper::RawOnly {
            index_file
                .push_str("#[allow(dead_code, unused_imports, unused_variables, clippy::all)]\n");
            index_file.push_str("mod ");
            index_file.push_str(spec.module_name);
            index_file.push_str(" {\n    include!(concat!(env!(\"OUT_DIR\"), \"/");
            index_file.push_str(&file_name);
            index_file.push_str("\"));\n}\n\n");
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

    manifest.push_str("\n  ]\n}\n");
    write_module(out_dir, "lesson_snippets_gen.rs", &index_file);
    write_module(out_dir, "lesson_snippets_manifest.json", &manifest);
}

/// يترجم ويشغّل مقتطف `std` مستقل عبر `rustc --edition=2024 -D warnings`.
pub fn compile_and_run_std_snippet(tag: &str, snippet: &str, extra_asserts: &str) {
    let dir = unique_temp_dir("rl_snip_std", tag);
    fs::create_dir_all(&dir).expect("create snippet temp dir");
    let src = dir.join("main.rs");
    let bin = dir.join("runner");
    let wrapped = format!("fn main() {{\n{snippet}\n{extra_asserts}\n}}\n");
    fs::write(&src, wrapped).expect("write snippet main.rs");

    let compile = Command::new("rustc")
        .args(["--edition=2024", "-D", "warnings"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("rustc must run");
    if !compile.status.success() {
        let _ = fs::remove_dir_all(&dir);
        panic!(
            "snippet `{tag}` failed to compile:\n{}",
            String::from_utf8_lossy(&compile.stderr)
        );
    }

    let run = Command::new(&bin)
        .output()
        .expect("compiled snippet must run");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "snippet `{tag}` failed behavioral assertions:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// يترجم مقتطف `rust,lib` كمكتبة ثم يترجم ويشغّل مستهلكًا خارجيًا يعتمد عليها.
pub fn compile_and_run_lib_consumer(
    tag: &str,
    crate_name: &str,
    lib_snippet: &str,
    consumer_main: &str,
) {
    let dir = unique_temp_dir("rl_snip_lib", tag);
    fs::create_dir_all(&dir).expect("create lib snippet temp dir");
    let lib_src = dir.join("lib.rs");
    let rlib = dir.join(format!("lib{crate_name}.rlib"));
    let bin_src = dir.join("consumer.rs");
    let bin = dir.join("consumer");
    fs::write(&lib_src, lib_snippet).expect("write snippet lib.rs");

    let lib_out = Command::new("rustc")
        .args([
            "--edition=2024",
            "--crate-type=lib",
            "-D",
            "warnings",
            "--crate-name",
            crate_name,
        ])
        .arg(&lib_src)
        .arg("-o")
        .arg(&rlib)
        .output()
        .expect("rustc must compile lib snippet");
    if !lib_out.status.success() {
        let _ = fs::remove_dir_all(&dir);
        panic!(
            "rust,lib snippet `{tag}` failed to compile:\n{}",
            String::from_utf8_lossy(&lib_out.stderr)
        );
    }

    let wrapped = format!("fn main() {{\n{consumer_main}\n}}\n");
    fs::write(&bin_src, wrapped).expect("write consumer.rs");
    let bin_out = Command::new("rustc")
        .args(["--edition=2024", "-D", "warnings", "--extern"])
        .arg(format!("{crate_name}={}", rlib.display()))
        .arg(&bin_src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("rustc must compile external consumer");
    if !bin_out.status.success() {
        let _ = fs::remove_dir_all(&dir);
        panic!(
            "external consumer for `{tag}` failed to compile:\n{}",
            String::from_utf8_lossy(&bin_out.stderr)
        );
    }

    let run = Command::new(&bin)
        .output()
        .expect("compiled consumer must run");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "external consumer for `{tag}` failed at runtime:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// يترجم ويشغّل مقتطفًا يعتمد على حزم Cargo عبر `cargo test --offline`.
pub fn compile_and_run_cargo_snippet(
    tag: &str,
    snippet: &str,
    extra_test_body: &str,
    deps_toml: &str,
) {
    let _guard = CARGO_HARNESS_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = unique_temp_dir("rl_snip_cargo", tag);
    let src_dir = dir.join("src");
    let target_dir = std::env::temp_dir().join("rl_snippet_harness_cargo_target");
    fs::create_dir_all(&src_dir).expect("create cargo snippet src dir");

    let manifest = format!(
        "[package]\nname = \"rl_snippet_runner\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{deps_toml}\n"
    );
    fs::write(dir.join("Cargo.toml"), manifest).expect("write snippet Cargo.toml");
    let lib_rs = format!(
        "{snippet}\n\n#[test]\nfn harness_behavioral_assertions() {{\n{extra_test_body}\n}}\n"
    );
    fs::write(src_dir.join("lib.rs"), lib_rs).expect("write snippet lib.rs");

    let out = Command::new("cargo")
        .args(["test", "--offline", "--quiet", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", &target_dir)
        .output()
        .expect("cargo test must run on extracted external snippet");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "external snippet `{tag}` failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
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
