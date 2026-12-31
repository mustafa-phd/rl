#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

mod build_specs {
    pub(crate) mod extra;
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-01-foundations");

    let mut specs = core_specs();
    specs.extend(extended_specs());
    specs.extend(build_specs::extra::extra_specs());
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}

fn core_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l11_constants_and_tuples",
            "01-cargo-variables-and-types.md",
            &["const TIMEOUT_MS: u32", "static APP_NAME: &str"],
        )
        .with_run_fn_return("(service, retries, total)", "(&'static str, u32, u32)"),
        SnippetSpec::new(
            "l12_first_multiple_of_7",
            "02-functions-and-control-flow.md",
            &["fn first_multiple_of_7("],
        )
        .with_replacements(&[(
            "fn first_multiple_of_7(",
            "pub(crate) fn first_multiple_of_7(",
        )])
        .with_module_and_run_from("let out ="),
        SnippetSpec::new(
            "l13_append_tag",
            "03-memory-model-and-ownership.md",
            &["fn append_tag("],
        )
        .with_replacements(&[("fn append_tag(", "pub(crate) fn append_tag(")])
        .with_module_and_run_from("let scratch ="),
        SnippetSpec::new(
            "l14_trim_bearer",
            "04-borrowing-and-slices.md",
            &["fn trim_bearer("],
        )
        .with_replacements(&[("fn trim_bearer(", "pub(crate) fn trim_bearer(")])
        .with_module_and_run_from("let header ="),
        SnippetSpec::new("l15_take_word", "05-lifetimes.md", &["fn take_word<"])
            .with_replacements(&[("fn take_word<", "pub(crate) fn take_word<")])
            .with_module_and_run_from("let mut rest ="),
        SnippetSpec::new(
            "l16_safe_path",
            "06-utf8-strings-and-os-paths.md",
            &["fn safe_path("],
        )
        .with_replacements(&[("fn safe_path(", "pub(crate) fn safe_path(")])
        .with_module_and_run_from("let (ok_good, good_path) ="),
        SnippetSpec::new(
            "l17_next_retry",
            "07-day-one-tooling-and-debugging.md",
            &["fn next_retry("],
        )
        .with_replacements(&[("fn next_retry(", "pub(crate) fn next_retry(")])
        .with_module_and_run_from("let task_name ="),
        SnippetSpec::new(
            "l11_wrapping_add",
            "01-cargo-variables-and-types.md",
            &["let wrapped = 255u8.wrapping_add(1);"],
        )
        .with_run_fn_return("(wrapped, saturated)", "(u8, u8)"),
        SnippetSpec::new(
            "l11_narrowed_cast",
            "01-cargo-variables-and-types.md",
            &["let narrowed = 300u16 as u8;"],
        )
        .with_run_fn_return("(narrowed, extended, nan_int)", "(u8, u16, u32)"),
        SnippetSpec::new(
            "l11_mut_reassign",
            "01-cargo-variables-and-types.md",
            &["let mut retries = 3;", "retries = 2;"],
        )
        .with_run_fn_return("retries", "i32"),
        SnippetSpec::new(
            "l11_shadow_scope",
            "01-cargo-variables-and-types.md",
            &["let count = count + 1;", "let count = count * 2;"],
        )
        .with_run_fn_return("count", "i32"),
        SnippetSpec::new(
            "l11_explicit_types",
            "01-cargo-variables-and-types.md",
            &["let port: u16 = 300;", "let delta: i8 = -1;"],
        )
        .with_run_fn_return("(port, delta)", "(u16, i8)"),
        SnippetSpec::new(
            "l12_clamp_port",
            "02-functions-and-control-flow.md",
            &["fn clamp_port(port: u16) -> u16 {"],
        )
        .with_replacements(&[("fn clamp_port(", "pub(crate) fn clamp_port(")])
        .with_module_and_run_from("let chosen = clamp_port(80);"),
        SnippetSpec::new(
            "l12_add_offset",
            "02-functions-and-control-flow.md",
            &["fn add_offset(port: u16, offset: u16) -> u16 {"],
        )
        .with_replacements(&[("fn add_offset(", "pub(crate) fn add_offset(")])
        .with_module_and_run_from("let chosen = add_offset(8000, 80);"),
        SnippetSpec::new(
            "l12_while_for_loops",
            "02-functions-and-control-flow.md",
            &["let mut retries = 3u8;", "for step in 1..=3"],
        )
        .with_run_fn_return("(retries, sum)", "(u8, u16)"),
        SnippetSpec::new(
            "l13_temp_buf_scope",
            "03-memory-model-and-ownership.md",
            &["let temp_buf = String::from(\"temporary-session-payload\");"],
        )
        .with_run_fn_return("local_1", "String"),
        SnippetSpec::new(
            "l13_vec_services_remove",
            "03-memory-model-and-ownership.md",
            &["let mut services = vec![String::from(\"auth\"), String::from(\"billing\")];"],
        )
        .with_run_fn_return("(total, services.len(), last)", "(usize, usize, String)"),
    ]
}

fn extended_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l14_first_word",
            "04-borrowing-and-slices.md",
            &["fn first_word(text: &str) -> &str {"],
        )
        .with_replacements(&[("fn first_word(", "pub(crate) fn first_word(")])
        .with_module_and_run_from("let title = String::from(\"Rust Systems\");"),
        SnippetSpec::new(
            "l14_fat_pointer_size",
            "04-borrowing-and-slices.md",
            &["let thin = std::mem::size_of::<&u8>();"],
        )
        .with_run_fn_return("(thin, str_slice, owned_str)", "(usize, usize, usize)"),
        SnippetSpec::new(
            "l14_push_byte",
            "04-borrowing-and-slices.md",
            &["fn push_byte(buf: &mut Vec<u8>, byte: u8) {"],
        )
        .with_run_fn_return("packet", "Vec<u8>"),
        SnippetSpec::new(
            "l15_packet_header",
            "05-lifetimes.md",
            &["fn packet_header(raw: &[u8], len: usize) -> &[u8] {"],
        )
        .with_replacements(&[("fn packet_header(", "pub(crate) fn packet_header(")])
        .with_module_and_run_from("let raw = [0xDE, 0xAD, 0xBE, 0xEF];"),
        SnippetSpec::new(
            "l15_longest_lifetime",
            "05-lifetimes.md",
            &["fn longest<'a>(left: &'a str, right: &'a str) -> &'a str {"],
        )
        .with_replacements(&[("fn longest<'a>(", "pub(crate) fn longest<'a>(")])
        .with_module_and_run_from("let s1 = String::from(\"systems\");"),
        SnippetSpec::new(
            "l15_first_only_two_lifetimes",
            "05-lifetimes.md",
            &["fn first_only<'a, 'b>(first: &'a str, _second: &'b str) -> &'a str {"],
        )
        .with_replacements(&[(
            "fn first_only<'a, 'b>(",
            "pub(crate) fn first_only<'a, 'b>(",
        )])
        .with_module_and_run_from("let outer = String::from(\"systems\");"),
        SnippetSpec::new(
            "l16_split_at_ceil",
            "06-utf8-strings-and-os-paths.md",
            &["fn split_at_ceil_boundary(text: &str, min_bytes: usize) -> (&str, &str) {"],
        )
        .with_replacements(&[(
            "fn split_at_ceil_boundary(",
            "pub(crate) fn split_at_ceil_boundary(",
        )])
        .with_module_and_run_from("let ar = split_at_ceil_boundary("),
        SnippetSpec::new(
            "l16_config_path",
            "06-utf8-strings-and-os-paths.md",
            &["fn config_path(base: &std::path::Path, name: &str) -> std::path::PathBuf {"],
        )
        .with_replacements(&[("fn config_path(", "pub(crate) fn config_path(")])
        .with_module_and_run_from("let root = std::path::Path::new(\"/etc/app\");"),
        SnippetSpec::new(
            "l17_check_port",
            "07-day-one-tooling-and-debugging.md",
            &["fn check_port(port: u16) -> bool {"],
        )
        .with_replacements(&[("fn check_port(", "pub(crate) fn check_port(")])
        .with_module_and_run_from("let ok = check_port(8080);"),
        SnippetSpec::new(
            "l17_normalize_score",
            "07-day-one-tooling-and-debugging.md",
            &["fn normalize_score(raw: i32, bonus: i32) -> i32 {"],
        )
        .with_replacements(&[("fn normalize_score(", "pub(crate) fn normalize_score(")])
        .with_module_and_run_from("let score = normalize_score(85, 20);"),
        SnippetSpec::new(
            "l18_call_on_local",
            "08-lifetime-variance.md",
            &["fn call_on_local(callback: for<'a> fn(&'a str) -> usize) -> usize {"],
        )
        .with_run_fn_return("count", "usize"),
        SnippetSpec::new(
            "l18_reborrow_append_tag",
            "08-lifetime-variance.md",
            &[
                "let mut text = String::from(\"release\");",
                "let text_ref: &mut String = &mut text;",
            ],
        )
        .with_run_fn_return("text", "String"),
        SnippetSpec::new(
            "l18_pick_longer_lived",
            "08-lifetime-variance.md",
            &["fn pick_longer_lived<"],
        )
        .with_replacements(&[("fn pick_longer_lived<", "pub(crate) fn pick_longer_lived<")])
        .with_module_and_run_from("let static_s:"),
    ]
}
