use rl_snippet_harness::SnippetSpec;

pub(crate) fn extra_specs() -> Vec<SnippetSpec<'static>> {
    let mut specs = extra_specs_part1();
    specs.extend(extra_specs_part2());
    specs
}

fn extra_specs_part1() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l21_endpoint_and_port",
            "01-structs-enums-and-adts.md",
            &["struct Port(u16);", "let https = Port(443);"],
        )
        .with_run_fn_return("(ep.host, ep.port, https.0)", "(String, u16, u16)"),
        SnippetSpec::new(
            "l21_auth_event_audit",
            "01-structs-enums-and-adts.md",
            &["enum AuthEvent {", "fn audit(ev: &AuthEvent) -> String"],
        )
        .with_run_fn_return(
            "(audit(&AuthEvent::Anonymous), audit(&AuthEvent::Token { user_id: 7, scope: \"admin\" }))",
            "(String, String)",
        ),
        SnippetSpec::new(
            "l21_parse_bind_addr",
            "01-structs-enums-and-adts.md",
            &["enum ConfigError {", "fn parse_bind_addr(raw: &str)"],
        )
        .with_run_fn_return(
            "(parse_bind_addr(\"localhost:8080\").ok(), parse_bind_addr(\"bad\").is_err())",
            "(Option<(String, u16)>, bool)",
        ),
        SnippetSpec::new(
            "l21_niche_sizes",
            "01-structs-enums-and-adts.md",
            &["std::mem::size_of::<Option<std::num::NonZeroU64>>()"],
        )
        .with_run_fn_return(
            "(std::mem::size_of::<Option<u64>>(), std::mem::size_of::<Option<std::num::NonZeroU64>>(), std::mem::size_of::<Option<Option<bool>>>())",
            "(usize, usize, usize)",
        ),
        SnippetSpec::new(
            "l22_blanket_audit_log",
            "02-generics-and-trait-bounds.md",
            &["trait AuditLog {", "impl<T: std::fmt::Debug> AuditLog for T"],
        )
        .with_run_fn_return("alert.log_line()", "String"),
        SnippetSpec::new(
            "l22_print_audit_summarize",
            "02-generics-and-trait-bounds.md",
            &["trait Summarize {", "fn print_audit<T: Summarize + std::fmt::Debug>"],
        )
        .with_run_fn_return("Alert(\"disk_full\").title().to_string()", "String"),
        SnippetSpec::new(
            "l22_precise_capture_use_t",
            "02-generics-and-trait-bounds.md",
            &["fn make_owned_label<T: std::fmt::Display>("],
        )
        .with_run_fn_return("format!(\"{ctx} -> {label}\")", "String"),
        SnippetSpec::new(
            "l22_quota_ord",
            "02-generics-and-trait-bounds.md",
            &["struct Quota(u64);", "let min_q = Quota(6144).min(Quota(1024));"],
        )
        .with_run_fn_return("min_q.0", "u64"),
        SnippetSpec::new(
            "l22_display_list",
            "02-generics-and-trait-bounds.md",
            &["struct DisplayList(Vec<String>);", "println!(\"tags={tags}\");"],
        )
        .with_run_fn_return("tags.to_string()", "String"),
        SnippetSpec::new(
            "l23_ufcs_text_codec",
            "03-associated-types-and-trait-objects.md",
            &["trait TextCodec {", "<Token as TextCodec>::encode(&Token(7))"],
        )
        .with_run_fn_return(
            "(Token(7).encode(), <Token as TextCodec>::encode(&Token(7)))",
            "(u16, String)",
        ),
        SnippetSpec::new(
            "l23_xor_hasher",
            "03-associated-types-and-trait-objects.md",
            &["struct XorHash;", "XorHash.digest(b\"aa\")"],
        )
        .with_run_fn_return("(XorHash.digest(b\"aa\"), XorHash.digest(b\"ab\"))", "(u64, u64)"),
        SnippetSpec::new(
            "l23_plugin_sized_method",
            "03-associated-types-and-trait-objects.md",
            &["trait Plugin {", "struct AuthPlugin;"],
        )
        .with_run_fn_return(
            "((&plugin as &dyn Plugin).name(), plugin.tag_with(2026))",
            "(&'static str, String)",
        ),
        SnippetSpec::new(
            "l24_fat_vs_lean_event",
            "04-smart-pointers-and-interior-mutability.md",
            &["enum FatEvent {", "enum LeanEvent {"],
        )
        .with_run_fn_return(
            "(std::mem::size_of::<FatEvent>() > std::mem::size_of::<LeanEvent>(), std::mem::size_of::<LeanEvent>())",
            "(bool, usize)",
        ),
        SnippetSpec::new(
            "l24_deref_mut_guard",
            "04-smart-pointers-and-interior-mutability.md",
            &["struct Guard(String);", "impl std::ops::DerefMut for Guard"],
        )
        .with_run_fn_return("(guard.len(), guard.0)", "(usize, String)"),
        SnippetSpec::new(
            "l24_rc_weak_upgrade",
            "04-smart-pointers-and-interior-mutability.md",
            &["let root = std::rc::Rc::new(\"config-v1\");", "std::rc::Rc::downgrade(&root)"],
        )
        .with_run_fn_return("observer.upgrade().is_none()", "bool"),
        SnippetSpec::new(
            "l24_cell_retry_budget",
            "04-smart-pointers-and-interior-mutability.md",
            &["struct RetryBudget {", "last_reason: std::cell::Cell<String>"],
        )
        .with_run_fn_return("(budget.record(\"retry\"), budget.last_reason.take())", "(u32, String)"),
    ]
}

fn extra_specs_part2() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l25_fn_and_fnmut_closures",
            "05-iterators-and-closures.md",
            &[
                "let is_slow = |ms: u32| ms > threshold;",
                "let mut count_hit =",
            ],
        )
        .with_run_fn_return("(is_slow(45), hits)", "(bool, u32)"),
        SnippetSpec::new(
            "l25_latencies_filter_map_sum",
            "05-iterators-and-closures.md",
            &["let latencies_ms = [12u32, 45, 8, 120, 30, 5];"],
        )
        .with_run_fn_return("(slow_sum, hits)", "(u32, u32)"),
        SnippetSpec::new(
            "l25_move_fn_and_fn_ptr",
            "05-iterators-and-closures.md",
            &[
                "fn call_twice<F: Fn(&str) -> String>(",
                "let add: fn(i32, i32) -> i32",
            ],
        )
        .with_run_fn_return("(first, second, add(2, 3))", "(String, String, i32)"),
        SnippetSpec::new(
            "l25_from_iterator_sum_stats",
            "05-iterators-and-closures.md",
            &["struct SumStats {", "impl FromIterator<u32> for SumStats"],
        )
        .with_run_fn_return("(stats.count, stats.total)", "(usize, u32)"),
        SnippetSpec::new(
            "l25_collect_result_short_circuit",
            "05-iterators-and-closures.md",
            &["let raw = [\"80\", \"443\", \"not-a-port\", \"8080\"];"],
        )
        .with_run_fn_return(
            "(parsed.is_err(), evaluated, ok.unwrap())",
            "(bool, usize, Vec<u16>)",
        ),
        SnippetSpec::new(
            "l25_inspect_find_lazy",
            "05-iterators-and-closures.md",
            &["let first_big = [1, 2, 10, 20, 30]"],
        )
        .with_run_fn_return("first_big.copied()", "Option<i32>"),
        SnippetSpec::new(
            "l26_covariant_plan",
            "06-typestate-and-invariants.md",
            &["pub struct CovariantPlan<T: Tag>(", "plan::label(plan::new::<&'static str>"],
        )
        .with_run_fn_return(
            "plan::label(plan::new::<&'static str>(\"edge\"), &local)",
            "String",
        ),
        SnippetSpec::new(
            "l26_tagged_port_transparent",
            "06-typestate-and-invariants.md",
            &["pub struct TaggedPort<T: Tag>(", "ports::inspect(443)"],
        )
        .with_run_fn_return("(port, sz, al)", "(u16, usize, usize)"),
        SnippetSpec::new(
            "l26_pipeline_debug",
            "06-typestate-and-invariants.md",
            &["pub struct Pipeline<S: State>(", "pub const LIVE: Pipeline<Live>"],
        )
        .with_run_fn_return("format!(\"{:?}\", pipe::LIVE)", "String"),
        SnippetSpec::new(
            "l26_plan_size_zero_overhead",
            "06-typestate-and-invariants.md",
            &["type P = release::Plan<release::Approved>;", "std::mem::size_of::<P>()"],
        )
        .with_run_fn_return(
            "(std::mem::size_of::<String>(), std::mem::size_of::<P>())",
            "(usize, usize)",
        ),
        SnippetSpec::new(
            "l26b_sealed_release_state_zst",
            "06b-typestate-hardening-and-type-level-programming.md",
            &[
                "pub trait ReleaseState: sealed::Sealed {}",
                "fn takes_state<",
            ],
        )
        .with_run_fn_return("std::mem::size_of::<release::Pending>()", "usize"),
        SnippetSpec::new(
            "l26b_deploy_approve_manifest",
            "06b-typestate-hardening-and-type-level-programming.md",
            &["pub fn approve(service: &str) -> Gate<Approved>"],
        )
        .with_run_fn_return("deploy::manifest(&deploy::approve(\"edge-api\"))", "String"),
        SnippetSpec::new(
            "l26b_cfg_builder_slot",
            "06b-typestate-hardening-and-type-level-programming.md",
            &[
                "pub struct Builder<H: Slot>(H);",
                "cfg::host(\"api.internal\")",
            ],
        )
        .with_run_fn_return("cfg::build(cfg::host(\"api.internal\"))", "String"),
        SnippetSpec::new(
            "l27_hashmap_word_freq",
            "07-collections-complexity-and-hashing.md",
            &["let mut freq: std::collections::HashMap<&str, u32>"],
        )
        .with_run_fn_return("(freq[\"rust\"], freq.len())", "(u32, usize)"),
        SnippetSpec::new(
            "l27_borrow_str_lookup",
            "07-collections-complexity-and-hashing.md",
            &[
                "struct ServiceName(String);",
                "impl std::borrow::Borrow<str> for ServiceName",
            ],
        )
        .with_run_fn_return("ports.get(\"auth\").copied()", "Option<u16>"),
    ]
}
