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
    let lessons_dir = manifest_dir.join("../../level-02-domain-and-abstractions");

    let mut specs = core_specs();
    specs.extend(extended_specs());
    specs.extend(extended_specs_part2());
    specs.extend(build_specs::extra::extra_specs());
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}

fn core_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l21_api_error_adt",
            "01-structs-enums-and-adts.md",
            &["enum ApiError", "fn handle(err: &ApiError)"],
        )
        .with_replacements(&[
            ("enum ApiError {", "pub(crate) enum ApiError {"),
            (
                "fn handle(err: &ApiError)",
                "pub(crate) fn handle(err: &ApiError)",
            ),
        ])
        .with_module_and_run_from("let timeout_err ="),
        SnippetSpec::new(
            "l22_vecn_const_generics",
            "02-generics-and-trait-bounds.md",
            &["struct VecN<const N: usize>", "let sum_vec = VecN::<2>"],
        )
        .with_replacements(&[
            (
                "struct VecN<const N: usize> {",
                "pub(crate) struct VecN<const N: usize> {",
            ),
            ("vals: [f64; N],", "pub(crate) vals: [f64; N],"),
            (
                "fn add(self, rhs: Self)",
                "pub(crate) fn add(self, rhs: Self)",
            ),
        ])
        .with_module_and_run_from("let sum_vec = VecN::<2>"),
        SnippetSpec::new(
            "l23_access_rule_dyn",
            "03-associated-types-and-trait-objects.md",
            &["trait AccessRule", "fn any_allows("],
        )
        .with_replacements(&[
            ("trait AccessRule {", "pub(crate) trait AccessRule {"),
            (
                "struct PrefixRule(&'static str);",
                "pub(crate) struct PrefixRule(pub(crate) &'static str);",
            ),
            (
                "struct ExactRule(&'static str);",
                "pub(crate) struct ExactRule(pub(crate) &'static str);",
            ),
            ("fn any_allows(", "pub(crate) fn any_allows("),
        ])
        .with_module_and_run_from("let api_rule ="),
        SnippetSpec::new(
            "l24_sanitize_log_line",
            "04-smart-pointers-and-interior-mutability.md",
            &["fn sanitize_log_line("],
        )
        .with_replacements(&[("fn sanitize_log_line(", "pub(crate) fn sanitize_log_line(")])
        .with_module_and_run_from("let clean ="),
        SnippetSpec::new(
            "l25_step_range",
            "05-iterators-and-closures.md",
            &["struct StepRange"],
        )
        .with_replacements(&[
            ("struct StepRange {", "pub(crate) struct StepRange {"),
            ("cur: u32,", "pub(crate) cur: u32,"),
            ("end: u32,", "pub(crate) end: u32,"),
            ("step: u32,", "pub(crate) step: u32,"),
        ])
        .with_module_and_run_from("println!(\"{:?}\""),
        SnippetSpec::new(
            "l26_sealed_typestate",
            "06-typestate-and-invariants.md",
            &[
                "pub trait State: sealed::Sealed",
                "pub fn manifest(plan: &Plan<Approved>)",
            ],
        )
        .with_replacements(&[("mod release {", "pub(crate) mod release {")])
        .with_module_and_run_from("println!(\"ready="),
        SnippetSpec::new(
            "l26_sealed_typestate_raw",
            "06-typestate-and-invariants.md",
            &[
                "pub trait State: sealed::Sealed",
                "pub fn manifest(plan: &Plan<Approved>)",
            ],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l26b_valid_port_try_from",
            "06b-typestate-hardening-and-type-level-programming.md",
            &[
                "struct ValidPort(u16);",
                "impl std::str::FromStr for ValidPort",
            ],
        )
        .with_replacements(&[(
            "struct ValidPort(u16);",
            "pub(crate) struct ValidPort(pub(crate) u16);",
        )])
        .with_module_and_run_from("println!(\"parsed="),
    ]
}

fn extended_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l21_port_or_default",
            "01-structs-enums-and-adts.md",
            &["fn port_or_default(line: &str) -> u16 {"],
        )
        .with_run_fn_return(
            "(port_or_default(\"PORT=443\"), port_or_default(\"BAD\"), total)",
            "(u16, u16, u8)",
        ),
        SnippetSpec::new(
            "l21_classify_port",
            "01-structs-enums-and-adts.md",
            &["fn classify(port: u16) -> &'static str {"],
        )
        .with_run_fn_return(
            "(classify(0), classify(80), classify(443), classify(9000))",
            "(&'static str, &'static str, &'static str, &'static str)",
        ),
        SnippetSpec::new(
            "l21_summarize_slice",
            "01-structs-enums-and-adts.md",
            &["fn summarize(nums: &[u8]) -> String {"],
        )
        .with_run_fn_return(
            "(redirected.id, redirected.payload, summarize(&[]), summarize(&[7]), summarize(&[10, 20, 30]))",
            "(u16, String, String, String, String)",
        ),
        SnippetSpec::new(
            "l21_format_addr",
            "01-structs-enums-and-adts.md",
            &["let host = \"127.0.0.1\";", "let addr = format!(\"{host}:{port}\");"],
        )
        .with_run_fn_return("addr", "String"),
        SnippetSpec::new(
            "l21_rust_vs_c_layout",
            "01-structs-enums-and-adts.md",
            &["struct RustLayout {", "struct CLayout {"],
        )
        .with_run_fn_return(
            "(std::mem::size_of::<RustLayout>(), std::mem::size_of::<CLayout>())",
            "(usize, usize)",
        ),
        SnippetSpec::new(
            "l21_wire_status_repr",
            "01-structs-enums-and-adts.md",
            &["enum WireStatus {", "Denied = 1,"],
        )
        .with_run_fn_return(
            "(std::mem::size_of::<WireStatus>(), WireStatus::Ok as u8, WireStatus::Denied as u8)",
            "(usize, u8, u8)",
        ),
        SnippetSpec::new(
            "l21_command_execute",
            "01-structs-enums-and-adts.md",
            &["enum Command {", "fn execute(cmd: &Command) -> String {"],
        )
        .with_replacements(&[
            ("enum Command {", "pub(crate) enum Command {"),
            ("fn execute(cmd: &Command)", "pub(crate) fn execute(cmd: &Command)"),
        ])
        .with_module_and_run_from("let cmd ="),
        SnippetSpec::new(
            "l22_count_nonzero",
            "02-generics-and-trait-bounds.md",
            &["fn count_nonzero_inner(data: &[u8]) -> usize {"],
        )
        .with_run_fn_return(
            "(count_nonzero(\"rust\\0\"), count_nonzero(vec![1u8, 0, 2]))",
            "(usize, usize)",
        ),
        SnippetSpec::new(
            "l22_byte_size_of_val",
            "02-generics-and-trait-bounds.md",
            &["fn byte_size_of_val<T: ?Sized>(val: &T) -> usize {"],
        )
        .with_run_fn_return(
            "(byte_size_of_val(\"rust\"), byte_size_of_val(&[1u8, 2, 3][..]))",
            "(usize, usize)",
        ),
        SnippetSpec::new(
            "l22_summarize_alert",
            "02-generics-and-trait-bounds.md",
            &["trait Summarize {", "fn badge(&self) -> String {", "struct Alert(&'static str);"],
        )
        .with_run_fn_return("Alert(\"disk_full\").badge()", "String"),
        SnippetSpec::new(
            "l22_turbofish_parse",
            "02-generics-and-trait-bounds.md",
            &["let port = \"8080\".parse::<u16>().unwrap();", "Vec::<u16>::default()"],
        )
        .with_run_fn_return("(port, empty.len())", "(u16, usize)"),
        SnippetSpec::new(
            "l22_quota_default_from",
            "02-generics-and-trait-bounds.md",
            &["struct Quota(u64);", "impl Default for Quota {"],
        )
        .with_run_fn_return("total", "u64"),
        SnippetSpec::new(
            "l22_protocol_assoc_const",
            "02-generics-and-trait-bounds.md",
            &["trait Protocol {", "struct FastProto;"],
        )
        .with_run_fn_return("(FastProto.id(), FastProto::MAX_FRAME)", "(u8, usize)"),
        SnippetSpec::new(
            "l23_hash_static",
            "03-associated-types-and-trait-objects.md",
            &["fn hash_static<H: Hasher>(hasher: &H, data: &[u8]) -> u64 {"],
        )
        .with_run_fn_return(
            "(hash_static(&LenHash, b\"rust\"), hash_static(&LenHash, b\"\"))",
            "(u64, u64)",
        ),
        SnippetSpec::new(
            "l23_raw_codec",
            "03-associated-types-and-trait-objects.md",
            &["trait RawCodec {"],
        )
        .with_run_fn_return("<Token as RawCodec>::encode(&Token(7))", "u16"),
        SnippetSpec::new(
            "l23_len_parser_assoc",
            "03-associated-types-and-trait-objects.md",
            &["trait Parser {", "struct LenParser;"],
        )
        .with_run_fn_return("LenParser.parse(b\"rust\")", "usize"),
        SnippetSpec::new(
            "l23_valid_port_try_from",
            "03-associated-types-and-trait-objects.md",
            &["struct ValidPort(u16);", "impl TryFrom<u16> for ValidPort {"],
        )
        .with_run_fn_return(
            "(ValidPort::try_from(8080).is_ok(), ValidPort::try_from(80).is_err())",
            "(bool, bool)",
        ),
        SnippetSpec::new(
            "l23_step_meter_dyn",
            "03-associated-types-and-trait-objects.md",
            &["trait Meter {", "struct StepMeter(u32);"],
        )
        .with_run_fn_return("meter.0", "u32"),
    ]
}

fn extended_specs_part2() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l24_strip_cr",
            "04-smart-pointers-and-interior-mutability.md",
            &["fn strip_cr<'a>(text: &'a str) -> std::borrow::Cow<'a, str> {"],
        )
        .with_run_fn_return(
            "(matches!(clean, std::borrow::Cow::Borrowed(_)), strip_cr(\"a\\rb\").into_owned())",
            "(bool, String)",
        ),
        SnippetSpec::new(
            "l24_clamp_bytes",
            "04-smart-pointers-and-interior-mutability.md",
            &["fn clamp_bytes<'a>(buf: &'a [u8], max: u8) -> std::borrow::Cow<'a, [u8]> {"],
        )
        .with_run_fn_return("clamp_bytes(&[1, 99, 3], 10).into_owned()", "Vec<u8>"),
        SnippetSpec::new(
            "l24_expr_box_eval",
            "04-smart-pointers-and-interior-mutability.md",
            &["enum Expr {", "Add(Box<Expr>, Box<Expr>),"],
        )
        .with_run_fn_return("ast.eval()", "i32"),
        SnippetSpec::new(
            "l24_boxed_slice_sizes",
            "04-smart-pointers-and-interior-mutability.md",
            &["let boxed_slice: Box<[u8]> = vec![1, 2, 3, 4].into_boxed_slice();"],
        )
        .with_run_fn_return(
            "(std::mem::size_of::<Box<[u8]>>() < std::mem::size_of::<Vec<u8>>(), boxed_slice.len())",
            "(bool, usize)",
        ),
        SnippetSpec::new(
            "l24_once_lazy_cell",
            "04-smart-pointers-and-interior-mutability.md",
            &["fn build_banner() -> String {", "fn init_once() -> String {"],
        )
        .with_run_fn_return("(v1 == v2, v1.clone(), (*banner).clone())", "(bool, String, String)"),
        SnippetSpec::new(
            "l25_make_scaler",
            "05-iterators-and-closures.md",
            &["fn make_scaler(factor: u32) -> impl Fn(u32) -> u32 {"],
        )
        .with_run_fn_return("(op(scale(5)), make_op(false)(scale(5)))", "(u32, u32)"),
        SnippetSpec::new(
            "l25_countdown_iter",
            "05-iterators-and-closures.md",
            &["struct Countdown(u32);"],
        )
        .with_run_fn_return("out", "Vec<u32>"),
        SnippetSpec::new(
            "l26_fs_handle",
            "06-typestate-and-invariants.md",
            &["pub mod fs_handle {"],
        )
        .with_run_fn_return("closed_again.contents().to_string()", "String"),
        SnippetSpec::new(
            "l26_valid_port_transparent",
            "06-typestate-and-invariants.md",
            &["#[repr(transparent)]", "struct ValidPort(u16);"],
        )
        .with_run_fn_return("(ValidPort::new(80).is_none(), port.get())", "(bool, u16)"),
        SnippetSpec::new(
            "l26_deploy_draft_zst",
            "06-typestate-and-invariants.md",
            &["pub trait DeployState: sealed::Sealed {}", "pub struct Draft(());"],
        )
        .with_run_fn_return("std::mem::size_of::<deploy::Draft>()", "usize"),
        SnippetSpec::new(
            "l26b_secret_gate_byte_seal",
            "06b-typestate-hardening-and-type-level-programming.md",
            &["trait SecretGate {", "struct ByteSeal(u8);"],
        )
        .with_run_fn_return("(seal.matches_byte(0xA5), seal.matches_byte(0x5A))", "(bool, bool)"),
        SnippetSpec::new(
            "l26b_zst_slot_sizes",
            "06b-typestate-hardening-and-type-level-programming.md",
            &["struct Approved;", "struct Unset;", "struct Set<T>(T);"],
        )
        .with_run_fn_return(
            "(std::mem::size_of::<Approved>(), std::mem::size_of::<Unset>(), std::mem::size_of::<Set<u16>>() == std::mem::size_of::<u16>())",
            "(usize, usize, bool)",
        ),
        SnippetSpec::new(
            "l27_btree_ports",
            "07-collections-complexity-and-hashing.md",
            &["let ports = std::collections::BTreeMap::from(["],
        )
        .with_run_fn_return(
            "(well_known.len(), first, alerts.pop())",
            "(usize, Option<&'static str>, Option<(u8, &'static str)>)",
        ),
        SnippetSpec::new(
            "l27_min_heap",
            "07-collections-complexity-and-hashing.md",
            &["let mut min_heap = std::collections::BinaryHeap::from(["],
        )
        .with_run_fn_return(
            "(min_heap.is_empty(), { let mut h = std::collections::BinaryHeap::from([std::cmp::Reverse(30), std::cmp::Reverse(10), std::cmp::Reverse(20)]); h.pop().map(|r| r.0) })",
            "(bool, Option<i32>)",
        ),
        SnippetSpec::new(
            "l27_sliding_window_max_sum",
            "07-collections-complexity-and-hashing.md",
            &["fn sliding_window_max_sum("],
        )
        .with_replacements(&[(
            "fn sliding_window_max_sum(",
            "pub(crate) fn sliding_window_max_sum(",
        )])
        .with_module_and_run_from("let ok ="),
    ]
}
