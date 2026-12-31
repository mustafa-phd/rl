//! قواعد `DrillContract` القابلة لإعادة الاستخدام لفحوصات بوابات الاستدعاء الملوّث،
//! وتظليل الرموز، والأقنعة خالية التفرّع، وحماية `Spectre v1`، والفحص ثابت الزمن بين الدوال.

use crate::reachability::{reachable_callable_bodies, spectre_mask_dataflow};
use crate::symbol_shadow::{
    FnDefPolicy, UseImportPolicy, check_fn_local_shadowing, check_symbol_shadowing,
};
use ex_ast_core::ast::{FnBody, ParsedSource};

use super::{check_black_box_shadowing, collect_safe_ct_helper_names, fn_has_ct_eq_impl};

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
    pub delegate_method: Option<&'static str>,
}

pub(crate) fn fn_or_local_callees_have_loop_early_exit(
    parsed: &ParsedSource,
    body: &FnBody<'_>,
) -> bool {
    if body.has_loop_early_exit() {
        return true;
    }
    reachable_callable_bodies(parsed, body)
        .iter()
        .any(|(_, callee)| callee.has_loop_early_exit())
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
    check_symbol_shadowing(
        parsed,
        label,
        callees,
        FnDefPolicy::ForbidAllFnDefs,
        UseImportPolicy::std_globs_and_paths(&[]),
        "استدعِ الأساليب المطلوبة مباشرةً دون تعريف دوال وهمية أو إعادة تسمية استيرادات تظلّلها.",
    )?;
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
    let reachable = reachable_callable_bodies(parsed, &body);
    if body.has_branch() || reachable.iter().any(|(_, c)| c.has_branch()) {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تكون خالية تمامًا من التفرّع الشرطي (`if` أو `match`) سواءً مباشرةً أو عبر دالة مساعدة"
        ));
    }
    let has_bitwise = ["|", "&", "^", ">>", "<<", "|=", "&=", "^=", ">>=", "<<="]
        .iter()
        .any(|op| body.has_bitwise_op(op) || reachable.iter().any(|(_, c)| c.has_bitwise_op(op)));
    let has_reachable_bb = body.contains_reachable_call_in_source(parsed, "black_box")
        && body.has_call_with_tainted_param_arg(&["black_box"]);
    let helper_bb = reachable.iter().any(|(name, c)| {
        let short = name.rsplit("::").next().unwrap_or(name);
        body.has_call_with_tainted_param_arg(&[short])
            && c.contains_reachable_call_in_source(parsed, "black_box")
            && c.has_call_with_tainted_param_arg(&["black_box"])
    });
    if !(has_bitwise && (has_reachable_bb || helper_bb)) {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تستخدم عمليات بتّية مع تمرير قيمة مشتقة من المعاملات إلى `black_box` في مسار قابل للوصول"
        ));
    }
    Ok(())
}

fn callee_has_unmasked_direct_index(
    parsed: &ParsedSource,
    callee: &FnBody<'_>,
    table_param: &str,
    index_param: &str,
) -> bool {
    if spectre_mask_dataflow(parsed, callee, table_param, index_param).unmasked_index {
        return true;
    }
    let params = callee.param_names();
    params.iter().enumerate().any(|(i, p1)| {
        params
            .iter()
            .enumerate()
            .any(|(j, p2)| i != j && spectre_mask_dataflow(parsed, callee, p1, p2).unmasked_index)
    })
}

fn body_calls_spectre_helper(parsed: &ParsedSource, body: &FnBody<'_>, index_param: &str) -> bool {
    ["spectre_safe_get", "spectre_safe_get_with_mask"]
        .iter()
        .any(|c| body.contains_reachable_call_in_source(parsed, c))
        && body.has_call_with_tainted_arg(
            &["spectre_safe_get", "spectre_safe_get_with_mask"],
            &[index_param],
            &[],
            &[],
        )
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
    let reachable = reachable_callable_bodies(parsed, &body);
    if body.contains_call("get") || reachable.iter().any(|(_, c)| c.contains_call("get")) {
        return Err(format!(
            "{fn_name} في `{label}` يجب ألا تستخدم `.get()` المجردة (مباشرةً أو عبر دالة مساعدة) بل القراءة المقنّعة ضد Spectre v1"
        ));
    }
    let params = body.param_names();
    let (Some(table_param), Some(index_param)) = (params.first(), params.get(1)) else {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تستقبل معاملَي الجدول والفهرس المُسمَّيَين لتتبّع قناع Spectre v1"
        ));
    };
    let (table_param, index_param) = (table_param.as_str(), index_param.as_str());
    let root_flow = spectre_mask_dataflow(parsed, &body, table_param, index_param);
    if root_flow.unmasked_index
        || reachable
            .iter()
            .any(|(_, c)| callee_has_unmasked_direct_index(parsed, c, table_param, index_param))
    {
        return Err(format!(
            "{fn_name} في `{label}` يجب ألا تفهرس `{table_param}[{index_param}]` مباشرةً دون قناع Spectre v1 (مباشرةً أو عبر دالة مساعدة)"
        ));
    }
    let via_helper = body_calls_spectre_helper(parsed, &body, index_param);
    let via_mask = body.contains_reachable_call_in_source(parsed, "array_index_mask_nospec")
        && body.has_call_with_tainted_arg(&["array_index_mask_nospec"], &[index_param], &[], &[])
        && root_flow.masked_index;
    let via_delegated = reachable.iter().any(|(name, c)| {
        let short = name.rsplit("::").next().unwrap_or(name);
        if !body.has_call_with_tainted_arg(&[short], &[index_param], &[], &[]) {
            return false;
        }
        let cp = c.param_names();
        cp.iter().any(|p| body_calls_spectre_helper(parsed, c, p))
            || cp.iter().enumerate().any(|(i, t)| {
                cp.iter()
                    .enumerate()
                    .any(|(j, idx)| i != j && spectre_mask_dataflow(parsed, c, t, idx).masked_index)
            })
    });
    if !(via_helper || via_mask || via_delegated) {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تمرّر `{index_param}` إلى `spectre_safe_get` أو `spectre_safe_get_with_mask` أو `array_index_mask_nospec` مع تدفّق القناع عبر `&` إلى فهرسة الجدول في مسار قابل للوصول"
        ));
    }
    Ok(())
}

fn verify_sibling_delegation_call(
    parsed: &ParsedSource,
    label: &str,
    body: &FnBody<'_>,
    target_label: &str,
    type_name: &'static str,
    delegate_name: &'static str,
    spec: &TaintedCtSpec,
) -> Result<(), String> {
    let is_type_call = body.contains_method_call(delegate_name)
        || body.contains_reachable_associated_call("Self", delegate_name)
        || body.contains_reachable_associated_call(type_name, delegate_name);
    let receiver_ok = !body.has_receiver_param()
        || body.has_call_with_tainted_arg(&[delegate_name], &["self"], &[], &[]);
    if !(body.contains_reachable_call_in_source(parsed, delegate_name)
        && is_type_call
        && receiver_ok)
    {
        return Err(format!(
            "{target_label} في `{label}` يجب أن تفوّض فعليًا إلى `{type_name}::{delegate_name}` في مسار قابل للوصول"
        ));
    }

    if !spec.secret_param_indices.is_empty() {
        let receiver_offset = usize::from(body.has_receiver_param());
        let sig_indices: Vec<usize> = spec
            .secret_param_indices
            .iter()
            .map(|&idx| idx.saturating_add(receiver_offset))
            .collect();
        let required_params = body
            .resolve_positional_param_idents(&sig_indices)
            .map_err(|reason| format!("{target_label} في `{label}`: {reason}"))?;
        for param in &required_params {
            if !body.has_call_with_tainted_arg(&[delegate_name], &[param.as_str()], &[], &[]) {
                return Err(format!(
                    "{target_label} في `{label}` يجب أن تمرّر المعامل السري `{param}` إلى `{type_name}::{delegate_name}` دون استدعاءات وهمية"
                ));
            }
        }
    } else {
        let typed_param_count = body.sig().map_or(0, |sig| {
            sig.inputs
                .iter()
                .filter(|arg| matches!(arg, syn::FnArg::Typed(_)))
                .count()
        });
        let named_params = body.param_names();
        if typed_param_count > 0 && named_params.len() < typed_param_count {
            return Err(format!(
                "{target_label} في `{label}` يجب أن تمرّر معاملاتها المُسمّاة فعليًا إلى `{type_name}::{delegate_name}` دون تجاهلها"
            ));
        }
        for param in &named_params {
            if !body.has_call_with_tainted_arg(&[delegate_name], &[param.as_str()], &[], &[]) {
                return Err(format!(
                    "{target_label} في `{label}` يجب أن تمرّر المعامل `{param}` إلى `{type_name}::{delegate_name}` دون استدعاءات وهمية"
                ));
            }
        }
    }

    Ok(())
}

fn evaluate_delegate_spec(
    parsed: &ParsedSource,
    label: &str,
    spec: &TaintedCtSpec,
    target: TargetKind,
    delegate_method: Option<&'static str>,
) -> Option<Result<(), String>> {
    let (
        TargetKind::Method {
            type_name,
            method_name,
        },
        Some(delegate_name),
    ) = (target, delegate_method)
    else {
        return None;
    };
    if delegate_name == method_name {
        return None;
    }
    Some(eval_tainted_ct_check_inner(
        parsed,
        label,
        spec,
        TargetKind::Method {
            type_name,
            method_name: delegate_name,
        },
        None,
    ))
}

fn body_has_tainted_short_circuit(
    parsed: &ParsedSource,
    body: &FnBody<'_>,
    spec: &TaintedCtSpec,
    delegate_method: Option<&'static str>,
    delegate_ok: bool,
    seed_refs: &[&str],
    safe_refs: &[&str],
) -> bool {
    let only_verified_delegate_in_file = match (delegate_method, delegate_ok) {
        (Some(delegate_name), true) => !parsed.callable_index().callable_names().any(|name| {
            name != delegate_name && !safe_refs.contains(&name) && body.contains_call(name)
        }),
        _ => false,
    };
    if only_verified_delegate_in_file {
        body.has_short_circuit_on_tainted_bindings(
            seed_refs,
            &spec.secret_producers,
            &spec.secret_fields,
            safe_refs,
        )
    } else {
        parsed.fn_has_short_circuit_with_helpers(
            body,
            seed_refs,
            &spec.secret_producers,
            &spec.secret_fields,
            safe_refs,
        )
    }
}

pub(crate) fn eval_tainted_ct_check(
    parsed: &ParsedSource,
    label: &str,
    spec: &TaintedCtSpec,
) -> Result<(), String> {
    eval_tainted_ct_check_inner(parsed, label, spec, spec.target, spec.delegate_method)
}

fn check_ct_helper_shadowing(
    parsed: &ParsedSource,
    label: &str,
    spec: &TaintedCtSpec,
) -> Result<(), String> {
    let uses_black_box = spec.allow_inline_ct || spec.allowed_ct_helpers.contains(&"black_box");
    if uses_black_box {
        check_black_box_shadowing(parsed, label)?;
    }
    let policy = if spec.allow_unique_helper_def {
        FnDefPolicy::AllowUniqueMethodOrTopLevelFn
    } else {
        FnDefPolicy::ForbidAllFnDefs
    };
    let non_bb_helpers: Vec<&str> = spec
        .allowed_ct_helpers
        .iter()
        .copied()
        .filter(|&h| h != "black_box")
        .collect();
    if non_bb_helpers.is_empty() {
        return Ok(());
    }
    let allowed_two_seg: Vec<[&str; 2]> = non_bb_helpers
        .iter()
        .flat_map(|&h| [["crate", h], ["super", h]])
        .collect();
    let mut allowed_slices: Vec<&[&str]> = allowed_two_seg.iter().map(|p| p.as_slice()).collect();
    if non_bb_helpers.contains(&"constant_time_eq") {
        allowed_slices.push(&["crate", "auth_access", "constant_time_eq"]);
    }
    check_symbol_shadowing(
        parsed,
        label,
        &non_bb_helpers,
        policy,
        UseImportPolicy::std_globs_and_paths(&allowed_slices),
        "استدعِ دوال المقارنة ثابتة الزمن المعتمدة مباشرةً دون تظليلها.",
    )
}

fn collect_tainted_ct_seeds<'a>(params: &'a [String], spec: &'a TaintedCtSpec) -> Vec<&'a str> {
    let mut seed_refs: Vec<&str> = Vec::with_capacity(
        spec.secret_param_indices
            .len()
            .saturating_add(spec.extra_secret_seeds.len()),
    );
    for &idx in &spec.secret_param_indices {
        if let Some(p) = params.get(idx)
            && !seed_refs.contains(&p.as_str())
        {
            seed_refs.push(p.as_str());
        }
    }
    for &extra in &spec.extra_secret_seeds {
        if !seed_refs.contains(&extra) {
            seed_refs.push(extra);
        }
    }
    seed_refs
}

fn eval_tainted_ct_check_inner(
    parsed: &ParsedSource,
    label: &str,
    spec: &TaintedCtSpec,
    target: TargetKind,
    delegate_method: Option<&'static str>,
) -> Result<(), String> {
    check_ct_helper_shadowing(parsed, label, spec)?;
    let (body, target_label) = resolve_target(parsed, label, target)?;
    let mut local_guarded = Vec::with_capacity(spec.allowed_ct_helpers.len() + 2);
    if spec.allow_inline_ct {
        local_guarded.push("black_box");
    }
    local_guarded.extend_from_slice(&spec.allowed_ct_helpers);
    if let Some(delegate_name) = delegate_method {
        local_guarded.push(delegate_name);
    }
    check_fn_local_shadowing(&body, &target_label, &local_guarded)?;

    let params = body.param_names();
    let seed_refs = collect_tainted_ct_seeds(&params, spec);

    let mut safe_owned: Vec<String> = spec
        .allowed_ct_helpers
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if spec.allow_inline_ct {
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
    let delegate_check = evaluate_delegate_spec(parsed, label, spec, target, delegate_method);
    let delegate_ok = matches!(delegate_check, Some(Ok(())));
    if let (Some(delegate_name), true) = (delegate_method, delegate_ok)
        && !safe_owned.iter().any(|s| s == delegate_name)
    {
        safe_owned.push(delegate_name.to_string());
    }
    let safe_refs: Vec<&str> = safe_owned.iter().map(String::as_str).collect();

    if body_has_tainted_short_circuit(
        parsed,
        &body,
        spec,
        delegate_method,
        delegate_ok,
        &seed_refs,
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
    let delegates = spec
        .allowed_ct_helpers
        .iter()
        .any(|c| body.contains_reachable_call_in_source(parsed, c))
        && body.has_call_with_tainted_arg(
            &spec.allowed_ct_helpers,
            &seed_refs,
            &spec.secret_producers,
            &spec.secret_fields,
        );
    let inline_ct = spec.allow_inline_ct
        && body.contains_reachable_call_in_source(parsed, "black_box")
        && fn_has_ct_eq_impl(&body);
    if delegates || inline_ct {
        return Ok(());
    }
    if let (
        TargetKind::Method {
            type_name,
            method_name,
        },
        Some(delegate_name),
        Some(delegate_res),
    ) = (target, delegate_method, delegate_check)
        && delegate_name != method_name
    {
        verify_sibling_delegation_call(
            parsed,
            label,
            &body,
            &target_label,
            type_name,
            delegate_name,
            spec,
        )?;
        return delegate_res;
    }
    Err(format!(
        "{target_label} في `{label}` يجب أن تمرّر القيم السرية فعليًا إلى `{}` في مسار قابل للوصول (تُرفض الاستدعاءات الوهمية)",
        spec.allowed_ct_helpers.join("` أو `")
    ))
}
