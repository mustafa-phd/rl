//! اختبارات `symbol_index` البنيوية وخرج JSON الحتمي وثابت التحليل الوحيد لـ `ex-guard-audit`.

use std::io::Write;
use std::process::{Command, Stdio};

use ex_guard_audit::json_mini::{JsonValue, parse_json};
use ex_guard_audit::{ParsedSource, extract_symbol_index};

fn assert_symbol_index_structs_and_items(idx: &ex_guard_audit::SymbolIndex) {
    let frame = idx
        .structs
        .iter()
        .find(|s| s.name == "ProtocolFrame")
        .expect("ProtocolFrame struct");
    assert_eq!(frame.visibility, "pub");
    assert_eq!(frame.kind, "named");
    assert!(frame.is_non_exhaustive);
    assert_eq!(frame.derives, vec!["Debug", "Clone"]);
    assert_eq!(frame.serde_attrs, vec!["deny_unknown_fields"]);
    assert_eq!(frame.reprs, vec!["C"]);
    assert_eq!(frame.fields.len(), 3);
    assert_eq!(frame.fields[0].name.as_deref(), Some("header"));
    assert_eq!(frame.fields[0].visibility, "pub");
    assert_eq!(frame.fields[0].ty, "u32");
    assert_eq!(frame.fields[1].visibility, "pub(crate)");
    assert_eq!(frame.fields[2].visibility, "private");
    assert_eq!(frame.fields[2].ty, "[u8; 32]");

    let wrapper = idx
        .structs
        .iter()
        .find(|s| s.name == "Wrapper")
        .expect("Wrapper");
    assert_eq!(wrapper.kind, "tuple");
    assert_eq!(wrapper.fields[0].visibility, "pub");
    assert_eq!(wrapper.fields[1].visibility, "private");

    let marker = idx
        .structs
        .iter()
        .find(|s| s.name == "Marker")
        .expect("Marker");
    assert_eq!(marker.kind, "unit");

    let err_enum = idx
        .enums
        .iter()
        .find(|e| e.name == "ParseError")
        .expect("ParseError");
    assert!(err_enum.is_non_exhaustive);
    assert_eq!(err_enum.variants, vec!["Truncated", "ControlChar"]);

    assert!(
        idx.traits
            .iter()
            .any(|t| t.name.as_ref() == "Codec" && t.visibility == "pub")
    );
    assert!(
        idx.impls
            .iter()
            .any(|i| i.self_ty.as_ref() == "Marker" && i.trait_name.as_deref() == Some("Codec"))
    );
    assert!(idx.type_aliases.iter().any(|t| t.name == "FrameAlias"));
    assert!(
        idx.consts
            .iter()
            .any(|c| c.name == "MAX_LEN" && c.kind == "const" && c.ty == "usize" && c.expr == "64")
    );
    assert!(
        idx.consts
            .iter()
            .any(|c| c.name == "GLOBAL_TAG" && c.kind == "static")
    );
    assert!(
        idx.mods
            .iter()
            .any(|m| m.name == "inner" && m.visibility == "pub" && m.is_inline)
    );
    let pub_use = idx
        .uses
        .iter()
        .find(|u| u.visibility == "pub")
        .expect("pub use");
    assert_eq!(pub_use.imported_names, vec!["MAX_LEN", "Frame"]);
    assert!(
        idx.macros
            .iter()
            .any(|m| m.name == "make_frame" && m.kind == "macro_rules" && m.is_exported)
    );
}

fn assert_symbol_index_functions(idx: &ex_guard_audit::SymbolIndex) {
    let fetch = idx
        .functions
        .iter()
        .find(|f| f.name == "fetch_one")
        .expect("fetch_one");
    assert!(fetch.is_async);
    assert!(fetch.has_hrtb);
    assert!(fetch.has_todo_or_unimplemented);
    assert!(fetch.is_stub_body);
    assert_eq!(fetch.generics, vec!["T"]);

    let empty = idx
        .functions
        .iter()
        .find(|f| f.name == "empty_stub")
        .expect("empty_stub");
    assert!(empty.is_empty_body);
    assert!(!empty.has_todo_or_unimplemented);
    assert!(empty.is_stub_body);

    let simd = idx
        .functions
        .iter()
        .find(|f| f.name == "simd_kernel")
        .expect("simd_kernel");
    assert!(simd.has_target_feature);

    let abi = idx
        .functions
        .iter()
        .find(|f| f.name == "abi_proof")
        .expect("abi_proof");
    assert!(abi.in_cfg_test);
    assert!(abi.is_test);
    assert!(abi.is_extern);
    assert_eq!(abi.abi.as_deref(), Some("C"));
    assert!(abi.has_deny_improper_ctypes);
}

fn test_complex_rust2024_symbol_index_facts() {
    let src = r#"
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]
#![cfg_attr(feature = "strict", forbid(unsafe_code))]
#![deny(missing_docs, clippy::unwrap_used)]
#![allow(dead_code)]

pub mod inner {
    #[derive(Debug, Clone)]
    #[serde(deny_unknown_fields)]
    #[repr(C)]
    #[non_exhaustive]
    pub struct ProtocolFrame<T>
    where
        T: for<'a> Fn(&'a [u8]) -> bool,
    {
        pub header: u32,
        pub(crate) payload: T,
        secret: [u8; 32],
    }

    pub struct Wrapper(pub u64, u32);
    pub struct Marker;

    #[non_exhaustive]
    pub enum ParseError {
        Truncated,
        ControlChar,
    }

    pub trait Codec {
        type Output;
        const VERSION: u8 = 1;
        fn decode(&self) -> Self::Output;
        fn default_stub(&self) {
            todo!()
        }
    }

    impl Codec for Marker {
        type Output = usize;
        const VERSION: u8 = 2;
        fn decode(&self) -> Self::Output {
            42
        }
    }

    pub type FrameAlias = Wrapper;
    pub const MAX_LEN: usize = 64;
    pub static GLOBAL_TAG: u8 = 7;

    #[macro_export]
    macro_rules! make_frame {
        () => {};
    }
}

pub use inner::{MAX_LEN, ProtocolFrame as Frame};

pub async fn fetch_one<T: for<'r> Fn(&'r str) -> bool>(
    _pred: T,
) -> usize {
    todo!("implement later")
}

pub fn empty_stub() {}

#[target_feature(enable = "avx2")]
pub fn simd_kernel() {}

#[cfg(test)]
mod tests {
    #[test]
    #[deny(improper_ctypes_definitions)]
    extern "C" fn abi_proof() {}
}
"#;

    let parsed = ParsedSource::parse_preserving_tests(src).expect("valid Rust 2024 source");
    let idx = extract_symbol_index(&parsed, 0);
    assert!(idx.parse_ok);

    assert!(idx.crate_attrs.forbid_unsafe_code);
    assert!(!idx.crate_attrs.no_std);
    assert!(idx.crate_attrs.cfg_attr_no_std);
    assert_eq!(
        idx.crate_attrs
            .cfg_attr_forbid_unsafe_code
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<_>>(),
        vec!["feature = \"strict\""]
    );
    assert!(idx.crate_attrs.forbid.contains(&"unsafe_code".to_owned()));
    assert!(idx.crate_attrs.deny.contains(&"missing_docs".to_owned()));
    assert!(idx.crate_attrs.allow.contains(&"dead_code".to_owned()));

    assert_symbol_index_structs_and_items(&idx);
    assert_symbol_index_functions(&idx);
}

fn test_batch_stdin_symbol_index_deterministic_and_single_parse() {
    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let manifest = r##"{"requests":[{"id":"demo.rs","source":"#![forbid(unsafe_code)]\npub struct Key { secret: [u8; 32] }\npub fn fetch<T: for<'a> Fn(&'a str)>(_f: T) { todo!() }\n","checks":["lex","exercise_inspect","symbol_index","safety","verifier"]}]}"##;

    let run_once = || -> String {
        let mut child = Command::new(bin)
            .arg("--batch-stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ex-guard-audit");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(manifest.as_bytes())
            .expect("write manifest");
        let output = child.wait_with_output().expect("wait ex-guard-audit");
        assert!(
            output.status.success(),
            "ex-guard-audit failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("utf8 stdout")
    };

    let out1 = run_once();
    let out2 = run_once();
    assert_eq!(out1, out2, "symbol_index JSON output must be deterministic");

    let parsed = parse_json(out1.trim()).expect("valid JSON output");
    assert_eq!(
        parsed.get("parse_calls"),
        Some(&JsonValue::Number(1)),
        "single-parse invariant violated when combining symbol_index with other AST checks"
    );
    let results = parsed
        .get("results")
        .and_then(JsonValue::as_array)
        .expect("results array");
    assert_eq!(results.len(), 1);
    let sym = results[0]
        .get("symbol_index")
        .expect("symbol_index present in batch output");
    assert_eq!(sym.get("parse_ok"), Some(&JsonValue::Bool(true)));
    let crate_attrs = sym.get("crate_attrs").expect("crate_attrs");
    assert_eq!(
        crate_attrs.get("forbid_unsafe_code"),
        Some(&JsonValue::Bool(true))
    );
    let funcs = sym
        .get("functions")
        .and_then(JsonValue::as_array)
        .expect("functions array");
    assert_eq!(funcs.len(), 1);
    assert_eq!(
        funcs[0].get("name").and_then(JsonValue::as_str),
        Some("fetch")
    );
    assert_eq!(funcs[0].get("has_hrtb"), Some(&JsonValue::Bool(true)));
    assert_eq!(funcs[0].get("is_stub_body"), Some(&JsonValue::Bool(true)));
}

fn test_stmt_local_nested_items_indexed() {
    let src = r#"
pub fn outer(opt: Option<u32>) -> u32 {
    let x = {
        fn inner_init() -> u32 { 1 }
        inner_init()
    };
    let Some(y) = opt else {
        fn inner_diverge() -> u32 { 2 }
        return inner_diverge();
    };
    x + y
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(src).expect("valid Rust 2024 source");
    let idx = extract_symbol_index(&parsed, 0);
    let fn_names: Vec<&str> = idx.functions.iter().map(|f| f.name.as_str()).collect();
    assert!(
        fn_names.contains(&"inner_init"),
        "nested fn inside Stmt::Local initializer must be indexed: {fn_names:?}"
    );
    assert!(
        fn_names.contains(&"inner_diverge"),
        "nested fn inside Stmt::Local diverge block must be indexed: {fn_names:?}"
    );
    let init_fn = idx
        .functions
        .iter()
        .find(|f| f.name == "inner_init")
        .expect("inner_init");
    assert!(init_fn.in_fn_body);
    let diverge_fn = idx
        .functions
        .iter()
        .find(|f| f.name == "inner_diverge")
        .expect("inner_diverge");
    assert!(diverge_fn.in_fn_body);
}

fn test_lex_export_excludes_inner_attrs_and_preserves_in_attr() {
    let src = concat!(
        "#![allow(/* inner comment */ dead_code)]\n",
        "#[cfg(/* outer comment */ test)]\n",
        "fn demo() {}\n",
    );
    let lex = ex_guard_audit::lex_rust2024_for_export(src);
    assert_eq!(
        lex.attr_spans.len(),
        1,
        "only outer #[...] attribute must be recorded in attr_spans: {:?}",
        lex.attr_spans
    );
    let (s, e) = lex.attr_spans[0];
    let attr_text: String = src.chars().skip(s).take(e - s).collect();
    assert_eq!(attr_text, "#[cfg(/* outer comment */ test)]");
    assert_eq!(lex.comment_spans.len(), 2);
    assert!(lex.comment_spans[0].in_attr);
    assert!(lex.comment_spans[1].in_attr);
}

fn test_fn_symbol_param_types_and_return_type() {
    let src = r#"
pub fn try_insert(keys: &mut Vec<&'static str>, cap: usize) -> Result<(), &'static str> {
    let _ = (keys, cap);
    Ok(())
}
struct Handle;
impl Handle {
    pub fn write(&mut self, msg: &str) { let _ = msg; }
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(src).expect("valid Rust 2024 source");
    let idx = extract_symbol_index(&parsed, 0);
    let f = idx
        .functions
        .iter()
        .find(|f| f.name == "try_insert")
        .expect("try_insert");
    assert_eq!(f.param_types, vec!["&mut Vec<&'static str>", "usize"]);
    assert_eq!(f.return_type.as_deref(), Some("Result<(), &'static str>"));
    let m = idx
        .functions
        .iter()
        .find(|f| f.name == "write")
        .expect("write");
    assert_eq!(m.param_types, vec!["&mut self", "&str"]);
    assert_eq!(m.return_type, None);
}

fn test_is_infallible_result_main() {
    let fallible_return = r#"
fn helper() -> Result<(), &'static str> { Err("boom") }
fn main() -> Result<(), &'static str> {
    if true {
        return helper();
    }
    Ok(())
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(fallible_return).expect("valid");
    let idx = extract_symbol_index(&parsed, 0);
    let main_fn = idx
        .functions
        .iter()
        .find(|f| f.name == "main")
        .expect("main");
    assert!(
        !main_fn.is_infallible_result_main,
        "fn main with `return helper();` must NOT be marked infallible"
    );

    let infallible_with_nested_try = r#"
fn main() -> std::io::Result<()> {
    fn inner() -> Result<(), &'static str> {
        let _ = Ok::<(), &'static str>(())?;
        Err("only in inner")
    }
    let _ = inner();
    Ok(())
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(infallible_with_nested_try).expect("valid");
    let idx = extract_symbol_index(&parsed, 0);
    let main_fn = idx
        .functions
        .iter()
        .find(|f| f.name == "main" && !f.in_fn_body)
        .expect("main");
    assert!(
        main_fn.is_infallible_result_main,
        "fn main returning unconditional Ok(()) must be marked infallible"
    );
}

fn test_macro_rules_symbol_index_spans_and_nesting() {
    let src = concat!(
        "macro_rules! foo { () => {}; }\n",
        "\n",
        "macro_rules! multi_arm {\n",
        "    ($x:expr) => {\n",
        "        $x + 1\n",
        "    };\n",
        "}\n",
        "\n",
        "mod outer {\n",
        "    pub mod inner {\n",
        "        #[macro_export]\n",
        "        macro_rules! nested_mac {\n",
        "            () => {};\n",
        "        }\n",
        "    }\n",
        "}\n",
        "\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    macro_rules! test_only_mac ( () => {}; );\n",
        "}\n",
        "\n",
        "some_other_macro! { ignored_item }\n",
    );
    let parsed = ParsedSource::parse_preserving_tests(src).expect("valid Rust 2024 source");
    let idx = extract_symbol_index(&parsed, 0);
    assert_eq!(idx.macros.len(), 4, "unexpected macros: {:?}", idx.macros);

    let single = idx.macros.iter().find(|m| m.name == "foo").expect("foo");
    assert_eq!(single.kind, "macro_rules");
    assert_eq!(single.start_line, 1);
    assert_eq!(single.end_line, 1);
    assert_eq!(single.start_line, single.end_line);
    assert!(!single.is_exported);
    assert!(!single.in_cfg_test);
    assert!(!single.in_fn_body);

    let multi = idx
        .macros
        .iter()
        .find(|m| m.name == "multi_arm")
        .expect("multi_arm");
    assert_eq!(multi.kind, "macro_rules");
    assert_eq!(multi.start_line, 3);
    assert_eq!(multi.end_line, 7);
    assert!(multi.start_line < multi.end_line);

    let nested = idx
        .macros
        .iter()
        .find(|m| m.name == "nested_mac")
        .expect("nested_mac");
    assert_eq!(nested.kind, "macro_rules");
    assert_eq!(nested.start_line, 11);
    assert_eq!(nested.end_line, 14);
    assert!(nested.is_exported);
    assert!(!nested.in_cfg_test);

    let test_mac = idx
        .macros
        .iter()
        .find(|m| m.name == "test_only_mac")
        .expect("test_only_mac");
    assert_eq!(test_mac.kind, "macro_rules");
    assert_eq!(test_mac.start_line, 20);
    assert_eq!(test_mac.end_line, 20);
    assert!(test_mac.in_cfg_test);

    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let manifest = r##"{"requests":[{"id":"macros.rs","source":"macro_rules! foo { () => {}; }\nmod m {\n    macro_rules! bar {\n        () => {};\n    }\n}\n","checks":["symbol_index"]}]}"##;
    let mut child = Command::new(bin)
        .arg("--batch-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ex-guard-audit");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(manifest.as_bytes())
        .expect("write manifest");
    let output = child.wait_with_output().expect("wait ex-guard-audit");
    assert!(
        output.status.success(),
        "ex-guard-audit failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let json = parse_json(stdout.trim()).expect("valid JSON");
    let macros = json
        .get("results")
        .and_then(JsonValue::as_array)
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("symbol_index"))
        .and_then(|sym| sym.get("macros"))
        .and_then(JsonValue::as_array)
        .expect("macros array in symbol_index JSON");
    assert_eq!(macros.len(), 2);
    assert_eq!(
        macros[0].get("name").and_then(JsonValue::as_str),
        Some("foo")
    );
    assert_eq!(
        macros[0].get("kind").and_then(JsonValue::as_str),
        Some("macro_rules")
    );
    assert_eq!(macros[0].get("start_line"), Some(&JsonValue::Number(1)));
    assert_eq!(macros[0].get("end_line"), Some(&JsonValue::Number(1)));
    assert_eq!(
        macros[1].get("name").and_then(JsonValue::as_str),
        Some("bar")
    );
    assert_eq!(
        macros[1].get("kind").and_then(JsonValue::as_str),
        Some("macro_rules")
    );
    assert_eq!(macros[1].get("start_line"), Some(&JsonValue::Number(3)));
    assert_eq!(macros[1].get("end_line"), Some(&JsonValue::Number(5)));
}

pub fn run() {
    test_complex_rust2024_symbol_index_facts();
    test_batch_stdin_symbol_index_deterministic_and_single_parse();
    test_stmt_local_nested_items_indexed();
    test_lex_export_excludes_inner_attrs_and_preserves_in_attr();
    test_fn_symbol_param_types_and_return_type();
    test_is_infallible_result_main();
    test_macro_rules_symbol_index_spans_and_nesting();
}
