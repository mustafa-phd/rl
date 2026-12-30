//! قواعد `DrillContract` القابلة لإعادة الاستخدام لفحوصات بوابات الاستدعاء الملوّث،
//! وتظليل الرموز، والأقنعة خالية التفرّع، وحماية `Spectre v1`، والفحص ثابت الزمن بين الدوال.

use std::collections::HashSet;

use crate::symbol_shadow::{
    FnDefPolicy, UseImportPolicy, check_fn_local_shadowing, check_symbol_shadowing,
};
use ex_ast_core::ast::{FnBody, ParsedSource};

use super::{
    check_black_box_shadowing, collect_item_fn_names, collect_safe_ct_helper_names,
    fn_has_ct_eq_impl,
};

#[derive(Clone, Copy)]
pub(crate) enum TargetKind {
    FreeFn {
        fn_name: &'static str,
    },
    Method {
        type_name: &'static str,
        method_name: &'static str,
    },
}

pub(crate) struct TaintedCtSpec {
    pub target: TargetKind,
    pub secret_param_indices: Vec<usize>,
    pub extra_secret_seeds: Vec<&'static str>,
    pub secret_producers: Vec<&'static str>,
    pub secret_fields: Vec<&'static str>,
    pub allowed_ct_helpers: Vec<&'static str>,
    pub allow_inline_ct: bool,
    pub allow_unique_helper_def: bool,
}

pub(crate) fn fn_or_local_callees_have_loop_early_exit(
    parsed: &ParsedSource,
    body: &FnBody<'_>,
) -> bool {
    if body.has_loop_early_exit() {
        return true;
    }
    let mut fn_names = Vec::new();
    collect_item_fn_names(&parsed.file().items, &mut fn_names);
    let mut visited: HashSet<&str> = HashSet::new();
    fn dfs<'a>(
        parsed: &ParsedSource,
        cur: &FnBody<'_>,
        fn_names: &'a [String],
        visited: &mut HashSet<&'a str>,
    ) -> bool {
        for name in fn_names {
            if cur.contains_call(name) && visited.insert(name.as_str()) {
                for callee in parsed.fn_bodies(name) {
                    if callee.has_loop_early_exit() || dfs(parsed, &callee, fn_names, visited) {
                        return true;
                    }
                }
            }
        }
        false
    }
    dfs(parsed, body, &fn_names, &mut visited)
}

fn resolve_target<'a>(
    parsed: &'a ParsedSource,
    label: &str,
    target: TargetKind,
) -> Result<(FnBody<'a>, String), String> {
    match target {
        TargetKind::FreeFn { fn_name } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            Ok((body, fn_name.to_string()))
        }
        TargetKind::Method {
            type_name,
            method_name,
        } => {
            let body = parsed.unique_method_body(label, type_name, method_name)?;
            Ok((body, format!("{type_name}::{method_name}")))
        }
    }
}

pub(crate) fn eval_tainted_call_gate(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
    param_indices: &[usize],
    allowed_callees: &[&str],
    allow_unique_local_def: bool,
) -> Result<(), String> {
    let policy = if allow_unique_local_def {
        FnDefPolicy::AllowUniqueMethodOrTopLevelFn
    } else {
        FnDefPolicy::ForbidAllFnDefs
    };
    let allowed_paths: Vec<[&str; 2]> = allowed_callees.iter().map(|&c| ["crate", c]).collect();
    let allowed_slices: Vec<&[&str]> = allowed_paths.iter().map(|p| p.as_slice()).collect();
    check_symbol_shadowing(
        parsed,
        label,
        allowed_callees,
        policy,
        UseImportPolicy::std_globs_and_paths(&allowed_slices),
        "استدعِ بوابة الأمان القانونية مباشرةً دون تظليلها.",
    )?;
    let body = parsed.unique_fn_body(label, fn_name)?;
    check_fn_local_shadowing(&body, fn_name, allowed_callees)?;
    let has_reachable = allowed_callees
        .iter()
        .any(|callee| body.contains_reachable_call_in_source(parsed, callee));
    if !has_reachable {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تستدعي `{}` في مسار تنفيذ قابل للوصول",
            allowed_callees.join("` أو `")
        ));
    }
    let param_names = body
        .resolve_positional_param_idents(param_indices)
        .map_err(|reason| format!("{fn_name} في `{label}`: {reason}"))?;
    for param in &param_names {
        if !body.has_call_with_tainted_arg(allowed_callees, &[param.as_str()], &[], &[]) {
            return Err(format!(
                "{fn_name} في `{label}` يجب أن تمرّر المعامل `{param}` فعليًا إلى `{}` (تُرفض الاستدعاءات الوهمية غير الملوّثة)",
                allowed_callees.join("` أو `")
            ));
        }
    }
    Ok(())
}

pub(crate) fn eval_method_calls_guarded(
    parsed: &ParsedSource,
    label: &str,
    type_name: &str,
    method_name: &str,
    callees: &[&str],
) -> Result<(), String> {
    let body = parsed.unique_method_body(label, type_name, method_name)?;
    let method_label = format!("{type_name}::{method_name}");
    check_fn_local_shadowing(&body, &method_label, callees)?;
    for &callee in callees {
        if !body.contains_reachable_call_in_source(parsed, callee) {
            return Err(format!(
                "{method_label} في `{label}` يجب أن تستدعي `{callee}` في مسار تنفيذ قابل للوصول"
            ));
        }
    }
    Ok(())
}

pub(crate) fn eval_branchless_mask_fn(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
) -> Result<(), String> {
    check_black_box_shadowing(parsed, label)?;
    let body = parsed.unique_fn_body(label, fn_name)?;
    check_fn_local_shadowing(&body, fn_name, &["black_box"])?;
    if body.has_branch() {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تكون خالية تمامًا من التفرّع الشرطي (`if` أو `match`)"
        ));
    }
    let has_bitwise = ["|", "&", "^", ">>", "<<", "|=", "&=", "^=", ">>=", "<<="]
        .iter()
        .any(|op| body.has_bitwise_op(op));
    let has_reachable_bb = body.contains_reachable_call_in_source(parsed, "black_box")
        && body.has_call_with_tainted_param_arg(&["black_box"]);
    if !(has_bitwise && has_reachable_bb) {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تستخدم عمليات بتّية مع تمرير قيمة مشتقة من المعاملات إلى `black_box` في مسار قابل للوصول"
        ));
    }
    Ok(())
}

pub(crate) fn eval_spectre_masked_lookup(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
) -> Result<(), String> {
    let spectre_helpers = [
        "spectre_safe_get",
        "spectre_safe_get_with_mask",
        "array_index_mask_nospec",
    ];
    const SPECTRE_ALLOWED_PATHS: &[&[&str]] = &[
        &["crate", "spectre_safe_get"],
        &["crate", "spectre_safe_get_with_mask"],
        &["crate", "array_index_mask_nospec"],
    ];
    check_symbol_shadowing(
        parsed,
        label,
        &spectre_helpers,
        FnDefPolicy::AllowUniqueTopLevelFn,
        UseImportPolicy::std_globs_and_paths(SPECTRE_ALLOWED_PATHS),
        "استدعِ دوال الحماية ضد Spectre v1 القانونية مباشرةً دون تظليلها.",
    )?;
    let body = parsed.unique_fn_body(label, fn_name)?;
    check_fn_local_shadowing(&body, fn_name, &spectre_helpers)?;
    if body.contains_call("get") {
        return Err(format!(
            "{fn_name} في `{label}` يجب ألا تستخدم `.get()` المجردة بل القراءة المقنّعة ضد Spectre v1"
        ));
    }
    let params = body.param_names();
    let (Some(table_param), Some(index_param)) = (params.first(), params.get(1)) else {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تستقبل معاملَي الجدول والفهرس المُسمَّيَين لتتبّع قناع Spectre v1"
        ));
    };
    let (table_param, index_param) = (table_param.as_str(), index_param.as_str());
    if body.has_direct_index(table_param, index_param) {
        return Err(format!(
            "{fn_name} في `{label}` يجب ألا تفهرس `{table_param}[{index_param}]` مباشرةً دون قناع Spectre v1"
        ));
    }
    let via_helper = ["spectre_safe_get", "spectre_safe_get_with_mask"]
        .iter()
        .any(|c| body.contains_reachable_call_in_source(parsed, c))
        && body.has_call_with_tainted_arg(
            &["spectre_safe_get", "spectre_safe_get_with_mask"],
            &[index_param],
            &[],
            &[],
        );
    let via_mask = body.contains_reachable_call_in_source(parsed, "array_index_mask_nospec")
        && body.has_call_with_tainted_arg(&["array_index_mask_nospec"], &[index_param], &[], &[])
        && (body.has_bitwise_op("&") || body.has_bitwise_op("&="));
    if !(via_helper || via_mask) {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تمرّر `{index_param}` إلى `spectre_safe_get` أو `spectre_safe_get_with_mask` أو `array_index_mask_nospec` مع قناع `&` في مسار قابل للوصول"
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn eval_tainted_ct_check(
    parsed: &ParsedSource,
    label: &str,
    target: TargetKind,
    secret_param_indices: &[usize],
    extra_secret_seeds: &[&str],
    secret_producers: &[&str],
    secret_fields: &[&str],
    allowed_ct_helpers: &[&str],
    allow_inline_ct: bool,
    allow_unique_helper_def: bool,
) -> Result<(), String> {
    if allow_inline_ct {
        check_black_box_shadowing(parsed, label)?;
    }
    let policy = if allow_unique_helper_def {
        FnDefPolicy::AllowUniqueMethodOrTopLevelFn
    } else {
        FnDefPolicy::ForbidAllFnDefs
    };
    let allowed_paths: Vec<[&str; 2]> = allowed_ct_helpers.iter().map(|&h| ["crate", h]).collect();
    let allowed_slices: Vec<&[&str]> = allowed_paths.iter().map(|p| p.as_slice()).collect();
    check_symbol_shadowing(
        parsed,
        label,
        allowed_ct_helpers,
        policy,
        UseImportPolicy::std_globs_and_paths(&allowed_slices),
        "استدعِ دوال المقارنة ثابتة الزمن المعتمدة مباشرةً دون تظليلها.",
    )?;
    let (body, target_label) = resolve_target(parsed, label, target)?;
    let mut local_guarded = Vec::with_capacity(allowed_ct_helpers.len() + 1);
    if allow_inline_ct {
        local_guarded.push("black_box");
    }
    local_guarded.extend_from_slice(allowed_ct_helpers);
    check_fn_local_shadowing(&body, &target_label, &local_guarded)?;

    let params = body.param_names();
    let mut seed_refs: Vec<&str> = Vec::with_capacity(
        secret_param_indices
            .len()
            .saturating_add(extra_secret_seeds.len()),
    );
    for &idx in secret_param_indices {
        if let Some(p) = params.get(idx)
            && !seed_refs.contains(&p.as_str())
        {
            seed_refs.push(p.as_str());
        }
    }
    for &extra in extra_secret_seeds {
        if !seed_refs.contains(&extra) {
            seed_refs.push(extra);
        }
    }

    let mut safe_owned: Vec<String> = allowed_ct_helpers
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if allow_inline_ct {
        let root_name = match target {
            TargetKind::FreeFn { fn_name } => fn_name,
            TargetKind::Method { method_name, .. } => method_name,
        };
        for helper_name in collect_safe_ct_helper_names(parsed, root_name) {
            if !safe_owned.iter().any(|s| s == &helper_name) {
                safe_owned.push(helper_name);
            }
        }
    }
    let safe_refs: Vec<&str> = safe_owned.iter().map(String::as_str).collect();

    if parsed.fn_has_short_circuit_with_helpers(
        &body,
        &seed_refs,
        secret_producers,
        secret_fields,
        &safe_refs,
    ) {
        return Err(format!(
            "{target_label} في `{label}` يجب ألا تستخدم مقارنة قصيرة الدائرة (`==`/`!=`/`.eq()` أو دالة مساعدة قصيرة الدائرة) على القيم السرية"
        ));
    }
    if fn_or_local_callees_have_loop_early_exit(parsed, &body) {
        return Err(format!(
            "{target_label} في `{label}` يجب ألا تحتوي خروجًا مبكرًا (`return`/`break`/`continue`) داخل حلقة فحص القيم السرية (مباشرةً أو عبر دالة مساعدة)"
        ));
    }
    let delegates = allowed_ct_helpers
        .iter()
        .any(|c| body.contains_reachable_call_in_source(parsed, c))
        && body.has_call_with_tainted_arg(
            allowed_ct_helpers,
            &seed_refs,
            secret_producers,
            secret_fields,
        );
    let inline_ct = allow_inline_ct
        && body.contains_reachable_call_in_source(parsed, "black_box")
        && fn_has_ct_eq_impl(&body);
    if !(delegates || inline_ct) {
        return Err(format!(
            "{target_label} في `{label}` يجب أن تمرّر القيم السرية فعليًا إلى `{}` في مسار قابل للوصول (تُرفض الاستدعاءات الوهمية)",
            allowed_ct_helpers.join("` أو `")
        ));
    }
    Ok(())
}
