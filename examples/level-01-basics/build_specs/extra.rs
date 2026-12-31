use rl_snippet_harness::SnippetSpec;

pub(crate) fn extra_specs() -> Vec<SnippetSpec<'static>> {
    let mut specs = extra_specs_part1();
    specs.extend(extra_specs_part2());
    specs
}

fn extra_specs_part1() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l11_numeric_literals",
            "01-cargo-variables-and-types.md",
            &["let port = 300u16;", "let mask: u8 = 0xFF;"],
        )
        .with_run_fn_return("(port, retries, max_conn, mask)", "(u16, u8, u16, u8)"),
        SnippetSpec::new(
            "l11_float_and_bool",
            "01-cargo-variables-and-types.md",
            &["let ratio: f64 = 0.75;", "let active: bool = true;"],
        )
        .with_run_fn_return("(ratio, active)", "(f64, bool)"),
        SnippetSpec::new(
            "l11_char_and_str",
            "01-cargo-variables-and-types.md",
            &["let letter: char = 'م';", "let label: &str = \"core-rx\";"],
        )
        .with_run_fn_return("(letter, label.len())", "(char, usize)"),
        SnippetSpec::new(
            "l11_const_and_static",
            "01-cargo-variables-and-types.md",
            &["const MAX_CONN: u16 = 4_096;", "static SERVICE_TAG: &str"],
        )
        .with_run_fn_return("(MAX_CONN, SERVICE_TAG)", "(u16, &'static str)"),
        SnippetSpec::new(
            "l11_fixed_array",
            "01-cargo-variables-and-types.md",
            &["let bytes: [u8; 3] = [65, 66, 67];"],
        )
        .with_run_fn_return("bytes", "[u8; 3]"),
        SnippetSpec::new(
            "l11_tuple_unpack",
            "01-cargo-variables-and-types.md",
            &["let endpoint: (u16, bool) = (8080, true);"],
        )
        .with_run_fn_return("(port, active)", "(u16, bool)"),
        SnippetSpec::new(
            "l11_as_casts",
            "01-cargo-variables-and-types.md",
            &["let small: u8 = 42;", "let trimmed: i32 = 3.9 as i32;"],
        )
        .with_run_fn_return("(wide, as_float, trimmed)", "(u16, f64, i32)"),
        SnippetSpec::new(
            "l11_size_and_align",
            "01-cargo-variables-and-types.md",
            &["let u64_size = std::mem::size_of::<u64>();"],
        )
        .with_run_fn_return(
            "(u64_size, u64_align, char_size, arr_size, tup_size, tup_align)",
            "(usize, usize, usize, usize, usize, usize)",
        ),
        SnippetSpec::new(
            "l12_mut_score",
            "02-functions-and-control-flow.md",
            &["let mut score = 10u16;", "score -= 3;"],
        )
        .with_run_fn_return("score", "u16"),
        SnippetSpec::new(
            "l12_loop_break_value",
            "02-functions-and-control-flow.md",
            &["let first_big = loop {"],
        )
        .with_run_fn_return("first_big", "u8"),
        SnippetSpec::new(
            "l12_match_port_tier",
            "02-functions-and-control-flow.md",
            &[
                "let port: u16 = 443;",
                "let is_web = matches!(port, 80 | 443);",
            ],
        )
        .with_run_fn_return("(tier, is_web)", "(char, bool)"),
        SnippetSpec::new(
            "l12_labeled_block_matrix",
            "02-functions-and-control-flow.md",
            &["let matrix = [[10u16, 20, 30], [40, 55, 60]];"],
        )
        .with_run_fn_return("(found, row, col)", "(bool, usize, usize)"),
        SnippetSpec::new(
            "l12_block_expr_and_search",
            "02-functions-and-control-flow.md",
            &["let picked = 'search: {"],
        )
        .with_run_fn_return("(val, picked)", "(i32, i32)"),
    ]
}

fn extra_specs_part2() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l13_copy_primitive",
            "03-memory-model-and-ownership.md",
            &["let orig: i32 = 42;", "let copy_val = orig;"],
        )
        .with_run_fn_return("(orig, copy_val)", "(i32, i32)"),
        SnippetSpec::new(
            "l14_split_tuple_and_slice",
            "04-borrowing-and-slices.md",
            &[
                "let mut metrics: (u64, u64) = (10, 20);",
                "frame.split_at_mut(2)",
            ],
        )
        .with_run_fn_return("(metrics, frame)", "((u64, u64), [u8; 4])"),
        SnippetSpec::new(
            "l14_two_phase_borrow",
            "04-borrowing-and-slices.md",
            &["nums.push(nums.len());", "let ro: &Vec<usize> = &*mut_ref;"],
        )
        .with_run_fn_return("nums", "Vec<usize>"),
        SnippetSpec::new(
            "l15_pick_or_fallback",
            "05-lifetimes.md",
            &["fn pick_or_fallback<'a: 'b, 'b>("],
        )
        .with_run_fn_return(
            "(static_tag, pick_or_fallback(&outer, \"short\", false).to_string())",
            "(&'static str, String)",
        ),
        SnippetSpec::new(
            "l15_first_only",
            "05-lifetimes.md",
            &["fn first_only<'a>(first: &'a str, _second: &str) -> &'a str"],
        )
        .with_run_fn_return("result.to_string()", "String"),
        SnippetSpec::new(
            "l16_utf8_boundaries",
            "06-utf8-strings-and-os-paths.md",
            &["let text = \"Aع€🦀\";", "let bad_overlong ="],
        )
        .with_run_fn_return(
            "(lead_ascii, lead_ar, cont_mask, on_boundary, cut, bad_overlong)",
            "(u8, u8, u8, bool, usize, bool)",
        ),
        SnippetSpec::new(
            "l16_cstr_and_cstring",
            "06-utf8-strings-and-os-paths.md",
            &["let literal: &std::ffi::CStr = c\"hello-ffi\";"],
        )
        .with_run_fn_return("(raw.len(), rejected_nul)", "(usize, bool)"),
        SnippetSpec::new(
            "l16_path_join_absolute_override",
            "06-utf8-strings-and-os-paths.md",
            &[
                "let root = std::path::Path::new(\"/srv\");",
                "root.join(\"/etc/passwd\")",
            ],
        )
        .with_run_fn_return("escaped.to_string_lossy().into_owned()", "String"),
        SnippetSpec::new(
            "l17_clamp_port",
            "07-day-one-tooling-and-debugging.md",
            &["fn clamp_port(port: u16) -> u16"],
        )
        .with_run_fn_return("(low, high)", "(u16, u16)"),
    ]
}
