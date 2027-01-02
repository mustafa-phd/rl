#![cfg(test)]
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rl_snippet_harness::{
    ManifestWrapper, emit_snippet_modules_from_manifest, parse_snippet_manifest, promote_pub_crate,
    verify_standalone_crate_result,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "rl_harness_test_{}_{seq}_{tag}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

#[test]
fn promotes_all_top_level_private_items_and_preserves_attributes() {
    let src = r#"
#[inline]
fn alpha() {}

async fn beta() {}

const fn gamma() -> u32 { 7 }

unsafe fn delta() {}

#[derive(Debug)]
struct Point {
    #[allow(dead_code)]
    x: i32,
    pub y: i32,
}

struct Wrapper(u64, pub u8);

enum Mode { Fast, Safe }

trait Verifier {
    fn verify(&self) -> bool;
}

type Alias = u32;

const LIMIT: usize = 16;

const _: () = assert!(LIMIT > 0);

static COUNTER: usize = 0;

mod inner {
    fn inside_mod() {}
}
"#;
    let out = promote_pub_crate(src);
    assert!(out.contains("#[inline]\npub(crate) fn alpha()"));
    assert!(out.contains("pub(crate) async fn beta()"));
    assert!(out.contains("pub(crate) const fn gamma()"));
    assert!(out.contains("pub(crate) unsafe fn delta()"));
    assert!(out.contains("#[derive(Debug)]\npub(crate) struct Point"));
    assert!(out.contains("#[allow(dead_code)]\n    pub(crate) x: i32,"));
    assert!(out.contains("    pub y: i32,"));
    assert!(!out.contains("pub(crate) pub y"));
    assert!(out.contains("pub(crate) struct Wrapper(pub(crate) u64, pub u8);"));
    assert!(out.contains("pub(crate) enum Mode { Fast, Safe }"));
    assert!(out.contains("pub(crate) trait Verifier {\n    fn verify(&self) -> bool;\n}"));
    assert!(out.contains("pub(crate) type Alias = u32;"));
    assert!(out.contains("pub(crate) const LIMIT: usize = 16;"));
    assert!(out.contains("const _: () = assert!(LIMIT > 0);"));
    assert!(!out.contains("pub(crate) const _:"));
    assert!(out.contains("pub(crate) static COUNTER: usize = 0;"));
    assert!(out.contains("pub(crate) mod inner {\n    pub(crate) fn inside_mod() {}\n}"));
}

#[test]
fn skips_comments_strings_raw_strings_and_byte_strings() {
    let src = r###"
// fn in_line_comment() {}
/* struct InBlockComment { x: u32 }
   /* nested /* const NESTED: u8 = 1; */ enum StillComment { A } */
   fn after_nested_close() {}
*/
const RAW: &str = r#"
fn in_raw_string() {}
struct AlsoInRaw { a: u8 }
"#;
const BYTES: &[u8] = br##"fn in_raw_bytes() {}"##;
const REGULAR: &str = "fn in_string() {} \"struct Escaped {}\"";
const BYTE_LIT: &[u8] = b"static IN_BYTES: u8 = 0;";
fn real_fn() {
    let _c = '"';
    let _esc = '\'';
}
"###;
    let out = promote_pub_crate(src);
    assert!(out.contains("// fn in_line_comment() {}"));
    assert!(out.contains("/* struct InBlockComment"));
    assert!(out.contains("fn in_raw_string() {}"));
    assert!(out.contains("fn in_raw_bytes() {}"));
    assert!(out.contains("\"fn in_string() {} \\\"struct Escaped {}\\\"\""));
    assert!(out.contains("b\"static IN_BYTES: u8 = 0;\""));
    assert!(out.contains("pub(crate) const RAW: &str"));
    assert!(out.contains("pub(crate) fn real_fn()"));
}

#[test]
fn skips_already_public_items_trait_impls_and_nested_fn_items() {
    let src = r#"
pub fn already_pub() {}
pub(crate) struct AlreadyCrate { pub(super) field: u8 }
pub(super) enum AlreadySuper { A }

struct Counter {
    value: u32,
}

impl Counter {
    fn new() -> Self {
        fn nested_helper() -> u32 { 0 }
        struct NestedLocal { x: u32 }
        Self { value: nested_helper() }
    }

    pub fn already_pub_method(&self) -> u32 { self.value }
}

impl std::fmt::Display for Counter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.value)
    }
}

impl<T: for<'a> From<&'a str>> Wrapper<T> {
    fn build(v: T) -> Self { Self(v) }
}
"#;
    let out = promote_pub_crate(src);
    assert!(out.contains("pub fn already_pub()"));
    assert!(!out.contains("pub(crate) pub fn already_pub"));
    assert!(out.contains("pub(crate) struct AlreadyCrate { pub(super) field: u8 }"));
    assert!(out.contains("pub(super) enum AlreadySuper"));
    assert!(out.contains("impl Counter {\n    pub(crate) fn new()"));
    assert!(!out.contains("pub(crate) impl Counter"));
    assert!(out.contains("fn nested_helper() -> u32"));
    assert!(!out.contains("pub(crate) fn nested_helper"));
    assert!(out.contains("struct NestedLocal { x: u32 }"));
    assert!(!out.contains("pub(crate) struct NestedLocal"));
    assert!(out.contains("    pub fn already_pub_method(&self)"));
    assert!(out.contains("impl std::fmt::Display for Counter {\n    fn fmt("));
    assert!(!out.contains("pub(crate) fn fmt("));
    assert!(out.contains("impl<T: for<'a> From<&'a str>> Wrapper<T> {\n    pub(crate) fn build("));
}

#[test]
fn parses_declarative_manifest_with_all_wrappers_and_escapes() {
    let manifest_text = r##"
# Comment line
lessons_dir = "../../level-01-foundations"

[[snippet]]
module = "l11_demo"
lesson = "01-intro.md"
needles = ["fn alpha(", "let x = \"hi\";"]
auto_pub_crate = true
first_match = true
wrapper = "module_and_run_from"
run_from = "let out ="
entrypoint = "run"
capture_stdout = true
standalone = false
replacements = [
  ["#[cfg(feature = \"alloc\")]\n", ""],
]

[[snippet]]
module = "l11_ret"
lesson = "01-intro.md"
needles = ["let a = 1;"]
wrapper = "run_fn_return"
return_expr = "a"
return_ty = "u32"

[[snippet]]
module = "l11_raw"
lesson = "01-intro.md"
needles = ["compile_fail"]
wrapper = "raw_only"
"##;

    let parsed = parse_snippet_manifest(manifest_text).expect("manifest parses");
    assert_eq!(parsed.lessons_dir, "../../level-01-foundations");
    assert_eq!(parsed.snippets.len(), 3);

    let first = &parsed.snippets[0];
    assert_eq!(first.module_name(), "l11_demo");
    assert_eq!(first.lesson_file(), "01-intro.md");
    assert_eq!(
        first.required_needles(),
        &["fn alpha(".to_owned(), "let x = \"hi\";".to_owned()]
    );
    assert!(first.auto_pub_crate());
    assert!(first.first_match());
    assert!(!first.strip_tokio_main());
    assert_eq!(
        first.wrapper(),
        &ManifestWrapper::ModuleAndRunFrom("let out =".to_owned())
    );
    assert_eq!(first.entrypoint(), Some("run"));
    assert!(first.capture_stdout());
    assert_eq!(first.standalone(), Some(false));
    assert_eq!(
        first.replacements(),
        &[("#[cfg(feature = \"alloc\")]\n".to_owned(), String::new())]
    );

    assert_eq!(
        parsed.snippets[1].wrapper(),
        &ManifestWrapper::RunFnReturn {
            return_expr: "a".to_owned(),
            return_ty: "u32".to_owned(),
        }
    );
    assert_eq!(parsed.snippets[2].wrapper(), &ManifestWrapper::RawOnly);
}

#[test]
fn rejects_malformed_manifest_entries() {
    assert!(parse_snippet_manifest("[[snippet]]\nmodule = \"a\"\n").is_err());
    assert!(
        parse_snippet_manifest(
            "lessons_dir = \".\"\n[[snippet]]\nmodule = \"a\"\nlesson = \"01.md\"\nneedles = []\n"
        )
        .is_err()
    );
    assert!(
        parse_snippet_manifest(
            "lessons_dir = \".\"\n[[snippet]]\nmodule = \"a\"\nlesson = \"01.md\"\nneedles = [\"x\"]\nwrapper = \"bogus\"\n"
        )
        .is_err()
    );
}

#[test]
fn emits_gen_and_manifest_json_from_declarative_manifest() {
    let dir = temp_dir("emit");
    let lessons = dir.join("lessons");
    let out = dir.join("out");
    fs::create_dir_all(&lessons).expect("create lessons dir");
    fs::create_dir_all(&out).expect("create out dir");

    fs::write(
        lessons.join("01-demo.md"),
        "# Demo\n```rust\nstruct Pair { a: u32 }\nfn make() -> Pair { Pair { a: 7 } }\n```\n",
    )
    .expect("write lesson");

    let manifest_path = dir.join("snippets.toml");
    fs::write(
        &manifest_path,
        r#"
lessons_dir = "lessons"

[[snippet]]
module = "demo_pair"
lesson = "01-demo.md"
needles = ["struct Pair", "fn make()"]
auto_pub_crate = true
"#,
    )
    .expect("write manifest");

    emit_snippet_modules_from_manifest(&dir, &manifest_path, &out);

    let generated_mod = fs::read_to_string(out.join("demo_pair.rs")).expect("read demo_pair.rs");
    assert!(generated_mod.contains("pub(crate) struct Pair { pub(crate) a: u32 }"));
    assert!(generated_mod.contains("pub(crate) fn make() -> Pair"));

    let gen_rs = fs::read_to_string(out.join("lesson_snippets_gen.rs")).expect("read gen");
    assert!(gen_rs.contains("mod demo_pair {"));
    assert!(gen_rs.contains("include!(concat!(env!(\"OUT_DIR\"), \"/demo_pair.rs\"));"));

    let manifest_json =
        fs::read_to_string(out.join("lesson_snippets_manifest.json")).expect("read json");
    assert!(manifest_json.contains("\"schema_version\": 1"));
    assert!(manifest_json.contains("\"module_name\": \"demo_pair\""));
    assert!(manifest_json.contains("\"wrapper\": \"module\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hoists_macro_export_to_module_scoped_pub_crate_reexport() {
    let src = r##"
// #[macro_export] inside comment must be ignored
pub fn helper() -> &'static str { "#[macro_export] macro_rules! fake {}" }

#[macro_export]
#[doc(hidden)]
macro_rules! kv_spec {
    () => { 1 };
}
"##;
    let (rewritten, exported) = rl_snippet_harness::hoist_macro_exports_for_include(src);
    assert_eq!(exported, vec!["kv_spec"]);
    assert!(!rewritten.contains("\n#[macro_export]\n"));
    assert!(rewritten.contains("// #[macro_export] inside comment must be ignored"));
    assert!(rewritten.contains(r##""#[macro_export] macro_rules! fake {}""##));
    assert!(rewritten.contains("#[doc(hidden)]\nmacro_rules! kv_spec"));
    assert!(rewritten.contains("pub(crate) use kv_spec;"));
}

#[test]
fn manifest_emission_reexports_hoisted_macros_at_crate_root() {
    let dir = temp_dir("macro_hoist");
    let lessons = dir.join("lessons");
    let out = dir.join("out");
    fs::create_dir_all(&lessons).expect("create lessons dir");
    fs::create_dir_all(&out).expect("create out dir");

    fs::write(
        lessons.join("04-macros.md"),
        "```rust,lib\n#[macro_export]\nmacro_rules! my_tag {\n    ($x:expr) => { $crate::my_tag!(@inner $x) };\n    (@inner $x:expr) => { $x };\n}\n```\n",
    )
    .expect("write lesson");

    let manifest_path = dir.join("snippets.toml");
    fs::write(
        &manifest_path,
        "lessons_dir = \"lessons\"\n\n[[snippet]]\nmodule = \"l34_my_tag\"\nlesson = \"04-macros.md\"\nneedles = [\"macro_rules! my_tag\"]\n",
    )
    .expect("write manifest");

    emit_snippet_modules_from_manifest(&dir, &manifest_path, &out);

    let generated_mod = fs::read_to_string(out.join("l34_my_tag.rs")).expect("read module");
    assert!(!generated_mod.contains("#[macro_export]"));
    assert!(generated_mod.contains("pub(crate) use my_tag;"));

    let gen_rs = fs::read_to_string(out.join("lesson_snippets_gen.rs")).expect("read gen");
    assert!(gen_rs.contains("pub(crate) use l34_my_tag::my_tag;"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn promotes_structs_and_impls_with_closure_return_arrow_bounds() {
    let src = r#"
struct Wrapper<F: Fn() -> (u8, u8)> {
    inner: F,
    tag: u8,
}

struct TupleWrapper<F: Fn() -> (u8, u8), G>(F, G);

struct WhereWrapper<F>
where
    F: Fn(u8) -> (u8, u8),
{
    callback: F,
}

struct CallbackHolder {
    handler: Box<dyn Fn(u8, u8) -> (u8, u8)>,
    count: usize,
}

impl<F: Fn() -> (u8, u8)> Wrapper<F> {
    fn invoke(&self) -> (u8, u8) {
        (self.inner)()
    }
}

impl<F: Fn() -> (u8, u8), G: for<'a> From<&'a str>> TupleWrapper<F, G> {
    fn tag_value(&self) -> &G {
        &self.1
    }
}

trait Runner {
    fn run_pair(&self) -> (u8, u8);
}

impl<F: Fn() -> (u8, u8)> Runner for Wrapper<F> {
    fn run_pair(&self) -> (u8, u8) {
        (self.inner)()
    }
}
"#;
    let out = promote_pub_crate(src);
    assert!(out.contains("pub(crate) struct Wrapper<F: Fn() -> (u8, u8)> {"));
    assert!(out.contains("    pub(crate) inner: F,"));
    assert!(out.contains("    pub(crate) tag: u8,"));
    assert!(!out.contains("-> (pub(crate)"));
    assert!(out.contains(
        "pub(crate) struct TupleWrapper<F: Fn() -> (u8, u8), G>(pub(crate) F, pub(crate) G);"
    ));
    assert!(out.contains("    F: Fn(u8) -> (u8, u8),\n{\n    pub(crate) callback: F,"));
    assert!(out.contains("    pub(crate) handler: Box<dyn Fn(u8, u8) -> (u8, u8)>,"));
    assert!(out.contains("    pub(crate) count: usize,"));
    assert!(out.contains("impl<F: Fn() -> (u8, u8)> Wrapper<F> {\n    pub(crate) fn invoke("));
    assert!(out.contains(
        "impl<F: Fn() -> (u8, u8), G: for<'a> From<&'a str>> TupleWrapper<F, G> {\n    pub(crate) fn tag_value("
    ));
    assert!(out.contains("impl<F: Fn() -> (u8, u8)> Runner for Wrapper<F> {\n    fn run_pair("));
    assert!(!out.contains("pub(crate) fn run_pair"));

    verify_standalone_crate_result("closure_bounds_promote", &out, &[])
        .expect("promoted closure-bound structs and impls must compile cleanly");
}

#[test]
fn splits_auto_module_and_run_and_validates_head_with_closure_bounds() {
    let dir = temp_dir("closure_split");
    let lessons = dir.join("lessons");
    let out = dir.join("out");
    fs::create_dir_all(&lessons).expect("create lessons dir");
    fs::create_dir_all(&out).expect("create out dir");

    let snippet = r#"```rust
struct Wrapper<F: Fn() -> (u8, u8)> {
    inner: F,
}

impl<F: Fn() -> (u8, u8)> Wrapper<F> {
    fn call(&self) -> (u8, u8) {
        (self.inner)()
    }
}

fn invoke<F: Fn() -> (u8, u8)>(f: F) -> (u8, u8) {
    f()
}

let w = Wrapper { inner: || (3, 4) };
let pair = invoke(|| w.call());
assert_eq!(pair, (3, 4));
```
"#;
    fs::write(lessons.join("01-closures.md"), snippet).expect("write lesson");

    let manifest_path = dir.join("snippets.toml");
    fs::write(
        &manifest_path,
        r#"
lessons_dir = "lessons"

[[snippet]]
module = "auto_closure_bounds"
lesson = "01-closures.md"
needles = ["struct Wrapper", "let w = Wrapper"]
auto_pub_crate = true
wrapper = "auto_module_and_run"

[[snippet]]
module = "marked_closure_bounds"
lesson = "01-closures.md"
needles = ["struct Wrapper", "let w = Wrapper"]
auto_pub_crate = true
wrapper = "module_and_run_from"
run_from = "let w = Wrapper"
"#,
    )
    .expect("write manifest");

    emit_snippet_modules_from_manifest(&dir, &manifest_path, &out);

    for module_file in ["auto_closure_bounds.rs", "marked_closure_bounds.rs"] {
        let generated = fs::read_to_string(out.join(module_file)).expect("read generated module");
        let run_pos = generated
            .find("pub(crate) fn run()")
            .expect("generated module must contain run()");
        let invoke_pos = generated
            .find("pub(crate) fn invoke<F: Fn() -> (u8, u8)>")
            .expect("generated module must promote fn invoke before run()");
        let let_pos = generated
            .find("let w = Wrapper")
            .expect("generated module must keep executable statement");
        assert!(
            invoke_pos < run_pos && run_pos < let_pos,
            "expected split between items and statements in {module_file}:\n{generated}"
        );
        verify_standalone_crate_result(module_file.trim_end_matches(".rs"), &generated, &[])
            .expect("generated closure-bound module must compile cleanly");
    }

    let _ = fs::remove_dir_all(&dir);
}
