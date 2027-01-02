#![cfg(test)]
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rl_snippet_harness::{
    SnippetSpec, apply_replacements, emit_snippet_modules, extract_rust_block, snippet_fingerprint,
    strip_tokio_main,
};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn unique_test_temp_dir(prefix: &str, tag: &str) -> PathBuf {
    let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{prefix}_{}_{seq}_{tag}", std::process::id()))
}

const SAMPLE_MD: &str = "\
# Lesson

```rust
fn alpha() -> u32 {
    1
}
```

```rust,lib
pub fn beta(x: u32) -> u32 {
    x + 1
}
```

```rust
fn dup() {}
```

```rust
fn dup() {}
```
";

#[test]
fn extracts_rust_and_rust_lib_blocks_uniquely() {
    let a = extract_rust_block(SAMPLE_MD, &["fn alpha()"], "alpha");
    assert!(a.contains("fn alpha()"));

    let b = extract_rust_block(SAMPLE_MD, &["pub fn beta("], "beta");
    assert!(b.contains("x + 1"));
}

#[test]
#[should_panic(expected = "missing ```rust block")]
fn panics_when_block_is_missing() {
    let _ = extract_rust_block(SAMPLE_MD, &["fn nonexistent()"], "missing");
}

#[test]
#[should_panic(expected = "ambiguous ```rust block")]
fn panics_when_multiple_blocks_match() {
    let _ = extract_rust_block(SAMPLE_MD, &["fn dup()"], "ambiguous");
}

#[test]
fn strip_tokio_main_and_apply_replacements_transform_source() {
    let raw = "fn helper() {}\n#[tokio::main]\nasync fn main() {}\n";
    let stripped = strip_tokio_main(raw);
    assert!(!stripped.contains("#[tokio::main]"));
    let promoted = apply_replacements(
        stripped.to_owned(),
        &[("fn helper()", "pub(crate) fn helper()")],
    );
    assert!(promoted.contains("pub(crate) fn helper()"));
}

#[test]
fn emit_snippet_modules_writes_modules_and_index() {
    let dir = unique_test_temp_dir("rl_snip_unit", "emit");
    let lessons = dir.join("lessons");
    let out = dir.join("out");
    fs::create_dir_all(&lessons).unwrap();
    fs::create_dir_all(&out).unwrap();
    fs::write(lessons.join("01.md"), SAMPLE_MD).unwrap();

    let specs = [
        SnippetSpec::new("mod_alpha", "01.md", &["fn alpha()"])
            .with_replacements(&[("fn alpha()", "pub(crate) fn alpha()")]),
        SnippetSpec::new("mod_beta", "01.md", &["pub fn beta("]),
    ];
    emit_snippet_modules(&lessons, &out, &specs);

    let alpha_rs = fs::read_to_string(out.join("mod_alpha.rs")).unwrap();
    assert!(alpha_rs.contains("pub(crate) fn alpha()"));
    let beta_rs = fs::read_to_string(out.join("mod_beta.rs")).unwrap();
    assert!(beta_rs.contains("pub fn beta("));
    let gen_rs = fs::read_to_string(out.join("lesson_snippets_gen.rs")).unwrap();
    assert!(gen_rs.contains("mod mod_alpha"));
    assert!(gen_rs.contains("mod mod_beta"));

    let manifest = fs::read_to_string(out.join("lesson_snippets_manifest.json")).unwrap();
    assert!(manifest.contains("\"schema_version\": 1"));
    assert!(manifest.contains("\"module_name\": \"mod_alpha\""));
    assert!(manifest.contains("\"lesson_file\": \"01.md\""));
    assert!(manifest.contains("\"wrapper\": \"module\""));
    let expected_fp = snippet_fingerprint(&extract_rust_block(SAMPLE_MD, &["fn alpha()"], "alpha"));
    assert!(manifest.contains(&expected_fp));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn emit_snippet_modules_supports_wrappers_and_raw_only_in_manifest() {
    let dir = unique_test_temp_dir("rl_snip_unit", "wrappers");
    let lessons = dir.join("lessons");
    let out = dir.join("out");
    fs::create_dir_all(&lessons).unwrap();
    fs::create_dir_all(&out).unwrap();
    let md = "\
```rust
let a = 2u32;
let b = a + 3;
```

```rust
fn double(x: u32) -> u32 { x * 2 }
let out = double(4);
assert_eq!(out, 8);
```

```rust
let broken: u32 = \"nope\";
```
";
    fs::write(lessons.join("02.md"), md).unwrap();

    let specs = [
        SnippetSpec::new("stmt_run", "02.md", &["let a = 2u32;"]).with_run_fn(),
        SnippetSpec::new("stmt_ret", "02.md", &["let a = 2u32;"])
            .with_run_fn_return("(a, b)", "(u32, u32)"),
        SnippetSpec::new("split_mod", "02.md", &["fn double("])
            .with_replacements(&[("fn double(", "pub(crate) fn double(")])
            .with_module_and_run_from("let out ="),
        SnippetSpec::new("cf_raw", "02.md", &["let broken"]).with_raw_only(),
    ];
    emit_snippet_modules(&lessons, &out, &specs);

    let stmt_run = fs::read_to_string(out.join("stmt_run.rs")).unwrap();
    assert!(stmt_run.starts_with("pub(crate) fn run() {"));
    let stmt_ret = fs::read_to_string(out.join("stmt_ret.rs")).unwrap();
    assert!(stmt_ret.contains("pub(crate) fn run() -> (u32, u32) {"));
    assert!(stmt_ret.contains("(a, b)"));
    let split_mod = fs::read_to_string(out.join("split_mod.rs")).unwrap();
    assert!(split_mod.contains("pub(crate) fn double("));
    assert!(split_mod.contains("pub(crate) fn run() {\nlet out ="));

    let gen_rs = fs::read_to_string(out.join("lesson_snippets_gen.rs")).unwrap();
    assert!(gen_rs.contains("mod stmt_run"));
    assert!(gen_rs.contains("mod split_mod"));
    assert!(!gen_rs.contains("mod cf_raw"));

    let manifest = fs::read_to_string(out.join("lesson_snippets_manifest.json")).unwrap();
    assert!(manifest.contains("\"wrapper\": \"run_fn\""));
    assert!(manifest.contains("\"wrapper\": \"run_fn_return\""));
    assert!(manifest.contains("\"wrapper\": \"module_and_run\""));
    assert!(manifest.contains("\"wrapper\": \"raw_only\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn auto_module_and_run_splits_leading_items_from_trailing_statements() {
    let dir = unique_test_temp_dir("rl_snip_unit", "auto_split");
    let lessons = dir.join("lessons");
    let out = dir.join("out");
    fs::create_dir_all(&lessons).unwrap();
    fs::create_dir_all(&out).unwrap();
    let md = "\
```rust
use std::sync::Mutex;
#[derive(Debug, PartialEq, Eq)]
struct Slot(u8);
impl Slot {
    fn value(&self) -> u8 { self.0 }
}
fn wrap(v: u8) -> Box<Slot> { Box::new(Slot(v)) }
let mk = |v| wrap(v);
let m = Mutex::new(mk(7));
assert_eq!(m.lock().unwrap().value(), 7);
```
";
    fs::write(lessons.join("12.md"), md).unwrap();

    let specs = [
        SnippetSpec::new("auto_slot", "12.md", &["struct Slot(u8);"])
            .with_auto_pub_crate()
            .with_auto_module_and_run(),
    ];
    emit_snippet_modules(&lessons, &out, &specs);

    let generated = fs::read_to_string(out.join("auto_slot.rs")).unwrap();
    assert!(generated.contains("pub(crate) struct Slot(pub(crate) u8);"));
    assert!(generated.contains("pub(crate) fn value(&self)"));
    assert!(generated.contains("pub(crate) fn wrap("));
    assert!(generated.contains("pub(crate) fn run() {\nlet mk = |v| wrap(v);"));
    let head = generated.split("pub(crate) fn run()").next().unwrap();
    assert!(!head.contains("let mk ="));

    let manifest = fs::read_to_string(out.join("lesson_snippets_manifest.json")).unwrap();
    assert!(manifest.contains("\"wrapper\": \"auto_module_and_run\""));

    let parsed = rl_snippet_harness::parse_snippet_manifest(
        "lessons_dir = \".\"\n[[snippet]]\nmodule = \"auto_slot\"\nlesson = \"12.md\"\nneedles = [\"struct Slot(u8);\"]\nwrapper = \"auto_module_and_run\"\n",
    )
    .expect("auto_module_and_run manifest parses");
    assert_eq!(
        parsed.snippets[0].wrapper(),
        &rl_snippet_harness::ManifestWrapper::AutoModuleAndRun
    );
    assert!(
        rl_snippet_harness::parse_snippet_manifest(
            "lessons_dir = \".\"\n[[snippet]]\nmodule = \"bad\"\nlesson = \"12.md\"\nneedles = [\"x\"]\nwrapper = \"auto_module_and_run\"\nrun_from = \"let x\"\n",
        )
        .is_err()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[should_panic(expected = "non-item statement found before `run_from` in `stale_marker_mod`")]
fn module_and_run_from_rejects_let_statement_before_marker() {
    let dir = unique_test_temp_dir("rl_snip_unit", "stale_marker");
    let lessons = dir.join("lessons");
    let out = dir.join("out");
    fs::create_dir_all(&lessons).unwrap();
    fs::create_dir_all(&out).unwrap();
    let md = "\
```rust
struct Slot(u8);
let prep = Slot(1);
let target = prep.0;
assert_eq!(target, 1);
```
";
    fs::write(lessons.join("12.md"), md).unwrap();

    let specs = [
        SnippetSpec::new("stale_marker_mod", "12.md", &["struct Slot(u8);"])
            .with_module_and_run_from("let target ="),
    ];
    emit_snippet_modules(&lessons, &out, &specs);
}
