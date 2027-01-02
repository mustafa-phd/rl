//! Declarative policy metadata and prewarm contracts for `AUDIT_REGISTRY`.
//!
//! Exports complete scoping, level tags, finding message templates, and prewarm
//! contracts via `--dump-registry` so Python verifier layers require zero manual
//! mirroring.

use ex_guard_audit::json_mini::push_json_str;

#[derive(Clone, Copy)]
pub(super) struct AuditPolicyMeta {
    pub(super) path_prefixes: &'static [&'static str],
    pub(super) exact_paths: &'static [&'static str],
    pub(super) exclude_path_parts: &'static [&'static str],
    pub(super) exclude_path_prefixes: &'static [&'static str],
    pub(super) exclude_test_filenames: bool,
    pub(super) require_src_segment: bool,
    pub(super) filename_prefixes: &'static [&'static str],
    pub(super) source_any_substrings: &'static [&'static str],
    pub(super) source_all_substrings: &'static [&'static str],
    pub(super) case_insensitive_substrings: bool,
    pub(super) level_tags: &'static [&'static str],
    pub(super) repo_guard_name: Option<&'static str>,
    pub(super) allowed_kinds: &'static [&'static str],
    pub(super) message_template: &'static str,
    pub(super) fallback_detail: &'static str,
    pub(super) requires_dir: Option<&'static str>,
    pub(super) include_in_scoped: bool,
    pub(super) facade_export: bool,
    pub(super) strip_file_exemptions: bool,
    pub(super) include_line_in_loc: bool,
}

impl AuditPolicyMeta {
    pub(super) const fn empty() -> Self {
        Self {
            path_prefixes: &[],
            exact_paths: &[],
            exclude_path_parts: &[],
            exclude_path_prefixes: &[],
            exclude_test_filenames: false,
            require_src_segment: false,
            filename_prefixes: &[],
            source_any_substrings: &[],
            source_all_substrings: &[],
            case_insensitive_substrings: false,
            level_tags: &[],
            repo_guard_name: None,
            allowed_kinds: &[],
            message_template: "{rel}:{line}: {detail}",
            fallback_detail: "",
            requires_dir: None,
            include_in_scoped: true,
            facade_export: false,
            strip_file_exemptions: false,
            include_line_in_loc: true,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct PrewarmContractSpec {
    pub(super) name: &'static str,
    pub(super) checks: &'static [&'static str],
    pub(super) skip_cfg_test: bool,
    pub(super) path_prefixes: &'static [&'static str],
    pub(super) exact_paths: &'static [&'static str],
    pub(super) exclude_path_parts: &'static [&'static str],
    pub(super) exclude_path_prefixes: &'static [&'static str],
    pub(super) exclude_test_filenames: bool,
    pub(super) require_src_segment: bool,
    pub(super) src_or_tests_at_index_2: bool,
    pub(super) src_at_index_2: bool,
    pub(super) filename_prefixes: &'static [&'static str],
    pub(super) source_any_substrings: &'static [&'static str],
    pub(super) source_all_substrings: &'static [&'static str],
}

impl PrewarmContractSpec {
    const fn new(name: &'static str, checks: &'static [&'static str], skip_cfg_test: bool) -> Self {
        Self {
            name,
            checks,
            skip_cfg_test,
            path_prefixes: &[],
            exact_paths: &[],
            exclude_path_parts: &[],
            exclude_path_prefixes: &[],
            exclude_test_filenames: false,
            require_src_segment: false,
            src_or_tests_at_index_2: false,
            src_at_index_2: false,
            filename_prefixes: &[],
            source_any_substrings: &[],
            source_all_substrings: &[],
        }
    }

    const fn with_path_prefixes(mut self, v: &'static [&'static str]) -> Self {
        self.path_prefixes = v;
        self
    }

    const fn with_exact_paths(mut self, v: &'static [&'static str]) -> Self {
        self.exact_paths = v;
        self
    }

    const fn with_exclude_path_parts(mut self, v: &'static [&'static str]) -> Self {
        self.exclude_path_parts = v;
        self
    }

    const fn with_exclude_path_prefixes(mut self, v: &'static [&'static str]) -> Self {
        self.exclude_path_prefixes = v;
        self
    }

    const fn with_exclude_test_filenames(mut self, v: bool) -> Self {
        self.exclude_test_filenames = v;
        self
    }

    const fn with_require_src_segment(mut self, v: bool) -> Self {
        self.require_src_segment = v;
        self
    }

    const fn with_src_at_index_2(mut self, v: bool) -> Self {
        self.src_at_index_2 = v;
        self
    }

    const fn with_src_or_tests_at_index_2(mut self, v: bool) -> Self {
        self.src_or_tests_at_index_2 = v;
        self
    }

    const fn with_filename_prefixes(mut self, v: &'static [&'static str]) -> Self {
        self.filename_prefixes = v;
        self
    }

    const fn with_source_any(mut self, v: &'static [&'static str]) -> Self {
        self.source_any_substrings = v;
        self
    }

    const fn with_source_all(mut self, v: &'static [&'static str]) -> Self {
        self.source_all_substrings = v;
        self
    }
}

pub(super) const TOOLING_CRATE_PREFIXES: &[&str] = &[
    "exercises/ex-ast-core/",
    "exercises/ex-guard-kit/",
    "exercises/ex-guard-audit/",
];

pub(super) const CSP_PREFILTER_MARKERS: &[&str] = &[
    "content-security-policy",
    "default-src",
    "script-src",
    "style-src",
    "frame-ancestors",
    "object-src",
    "base-uri",
    "connect-src",
    "img-src",
    "'unsafe-inline'",
    "'unsafe-eval'",
    "nonce-",
];

pub(super) const PREWARM_CONTRACTS: &[PrewarmContractSpec] = &[
    PrewarmContractSpec::new("core:newtype_privacy", &["newtype_privacy"], false)
        .with_path_prefixes(&["examples/", "exercises/ex-"])
        .with_exclude_path_prefixes(TOOLING_CRATE_PREFIXES)
        .with_src_at_index_2(true),
    PrewarmContractSpec::new("core:api_guard_calls", &["api_guard_calls"], false)
        .with_path_prefixes(&["exercises/ex-"])
        .with_exclude_path_prefixes(TOOLING_CRATE_PREFIXES)
        .with_exclude_path_parts(&["ui"])
        .with_src_or_tests_at_index_2(true),
    PrewarmContractSpec::new(
        "core:primitives_boilerplate_alloc",
        &["primitives_boilerplate"],
        false,
    )
    .with_filename_prefixes(&["allocation_budgets"]),
    PrewarmContractSpec::new(
        "core:primitives_boilerplate_markers",
        &["primitives_boilerplate"],
        false,
    )
    .with_source_any(&["HEX", "hex_nibble", "global_allocator"]),
    PrewarmContractSpec::new(
        "core:generic_zeroize_on_drop",
        &["generic_zeroize_on_drop"],
        true,
    )
    .with_source_any(&["ZeroizeOnDrop"]),
    PrewarmContractSpec::new("core:ctor_safety", &["ctor_safety"], true)
        .with_path_prefixes(&["examples/", "exercises/", "capstones/"])
        .with_exclude_path_parts(&["tests", "benches"])
        .with_exclude_test_filenames(true)
        .with_require_src_segment(true),
    PrewarmContractSpec::new(
        "guard_hygiene_extra:json_redaction",
        &["guard_hygiene_extra"],
        false,
    )
    .with_path_prefixes(&["examples/", "exercises/"])
    .with_source_any(&["[REDACTED]"]),
    PrewarmContractSpec::new(
        "guard_hygiene_extra:redact_primitives",
        &["guard_hygiene_extra"],
        false,
    )
    .with_exact_paths(&["examples/redact-primitives/src/lib.rs"]),
    PrewarmContractSpec::new(
        "guard_hygiene_extra:scope_tokens",
        &["guard_hygiene_extra"],
        false,
    )
    .with_path_prefixes(&["exercises/"])
    .with_source_any(&["enter_scope", "leave_scope"]),
    PrewarmContractSpec::new(
        "guard_hygiene_extra:ident_to_string",
        &["guard_hygiene_extra"],
        false,
    )
    .with_path_prefixes(&[
        "exercises/ex-ast-core/src/",
        "exercises/ex-guard-audit/src/",
    ])
    .with_source_all(&["ident", "to_string"]),
    PrewarmContractSpec::new(
        "guard_hygiene_extra:alloc_budgets",
        &["guard_hygiene_extra"],
        false,
    )
    .with_filename_prefixes(&["allocation_budgets"]),
    PrewarmContractSpec::new(
        "plaintext_and_ssrf:ex05_parity",
        &["plaintext_and_ssrf"],
        false,
    )
    .with_exact_paths(&[
        "exercises/ex-05-web-db/src/web_forms.rs",
        "exercises/ex-05-web-db/src/api_keys.rs",
    ]),
    PrewarmContractSpec::new("plaintext_and_ssrf:addr_of", &["plaintext_and_ssrf"], false)
        .with_path_prefixes(&["examples/", "exercises/"])
        .with_source_any(&["addr_of"]),
    PrewarmContractSpec::new(
        "parity_and_bounds:targeted_parity",
        &["parity_and_bounds"],
        false,
    )
    .with_exact_paths(&[
        "examples/level-20-network-edge/src/cloud_primitives/multipart.rs",
        "examples/level-20-network-edge/src/cloud_primitives.rs",
        "exercises/ex-04-atomics/src/durable_queue.rs",
        "exercises/ex-06-web-security/src/auth_access.rs",
        "exercises/ex-05-web-db/src/web_forms.rs",
    ]),
    PrewarmContractSpec::new(
        "level_hygiene:jwt_strict_doctest",
        &["level_hygiene"],
        false,
    )
    .with_path_prefixes(&["examples/"])
    .with_source_any(&["JwtValidationPolicy::strict"]),
];

fn push_str_array(out: &mut String, items: &[&str]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(out, item);
    }
    out.push(']');
}

fn push_bool(out: &mut String, v: bool) {
    out.push_str(if v { "true" } else { "false" });
}

fn push_opt_str(out: &mut String, v: Option<&str>) {
    match v {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

pub(super) fn push_policy_json_fields(out: &mut String, policy: &AuditPolicyMeta) {
    out.push_str(r#","path_prefixes":"#);
    push_str_array(out, policy.path_prefixes);
    out.push_str(r#","exact_paths":"#);
    push_str_array(out, policy.exact_paths);
    out.push_str(r#","exclude_path_parts":"#);
    push_str_array(out, policy.exclude_path_parts);
    out.push_str(r#","exclude_path_prefixes":"#);
    push_str_array(out, policy.exclude_path_prefixes);
    out.push_str(r#","exclude_test_filenames":"#);
    push_bool(out, policy.exclude_test_filenames);
    out.push_str(r#","require_src_segment":"#);
    push_bool(out, policy.require_src_segment);
    out.push_str(r#","filename_prefixes":"#);
    push_str_array(out, policy.filename_prefixes);
    out.push_str(r#","source_any_substrings":"#);
    push_str_array(out, policy.source_any_substrings);
    out.push_str(r#","source_all_substrings":"#);
    push_str_array(out, policy.source_all_substrings);
    out.push_str(r#","case_insensitive_substrings":"#);
    push_bool(out, policy.case_insensitive_substrings);
    out.push_str(r#","level_tags":"#);
    push_str_array(out, policy.level_tags);
    out.push_str(r#","repo_guard_name":"#);
    push_opt_str(out, policy.repo_guard_name);
    out.push_str(r#","allowed_kinds":"#);
    push_str_array(out, policy.allowed_kinds);
    out.push_str(r#","message_template":"#);
    push_json_str(out, policy.message_template);
    out.push_str(r#","fallback_detail":"#);
    push_json_str(out, policy.fallback_detail);
    out.push_str(r#","requires_dir":"#);
    push_opt_str(out, policy.requires_dir);
    out.push_str(r#","include_in_scoped":"#);
    push_bool(out, policy.include_in_scoped);
    out.push_str(r#","facade_export":"#);
    push_bool(out, policy.facade_export);
    out.push_str(r#","strip_file_exemptions":"#);
    push_bool(out, policy.strip_file_exemptions);
    out.push_str(r#","include_line_in_loc":"#);
    push_bool(out, policy.include_line_in_loc);
}

pub(super) fn push_prewarm_contracts_json(out: &mut String) {
    out.push_str(r#","prewarm_contracts":["#);
    for (idx, c) in PREWARM_CONTRACTS.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(r#"{"name":"#);
        push_json_str(out, c.name);
        out.push_str(r#","checks":"#);
        push_str_array(out, c.checks);
        out.push_str(r#","skip_cfg_test":"#);
        push_bool(out, c.skip_cfg_test);
        out.push_str(r#","path_prefixes":"#);
        push_str_array(out, c.path_prefixes);
        out.push_str(r#","exact_paths":"#);
        push_str_array(out, c.exact_paths);
        out.push_str(r#","exclude_path_parts":"#);
        push_str_array(out, c.exclude_path_parts);
        out.push_str(r#","exclude_path_prefixes":"#);
        push_str_array(out, c.exclude_path_prefixes);
        out.push_str(r#","exclude_test_filenames":"#);
        push_bool(out, c.exclude_test_filenames);
        out.push_str(r#","require_src_segment":"#);
        push_bool(out, c.require_src_segment);
        out.push_str(r#","src_at_index_2":"#);
        push_bool(out, c.src_at_index_2);
        out.push_str(r#","src_or_tests_at_index_2":"#);
        push_bool(out, c.src_or_tests_at_index_2);
        out.push_str(r#","filename_prefixes":"#);
        push_str_array(out, c.filename_prefixes);
        out.push_str(r#","source_any_substrings":"#);
        push_str_array(out, c.source_any_substrings);
        out.push_str(r#","source_all_substrings":"#);
        push_str_array(out, c.source_all_substrings);
        out.push('}');
    }
    out.push(']');
}
