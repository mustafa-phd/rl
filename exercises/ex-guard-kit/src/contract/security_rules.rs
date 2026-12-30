//! قواعد `DrillContract` التصريحية لأمان الوصول المتطاير (`MMIO`) والثبات الزمني والتصفير
//! الآمن وحماية فيضان `PAE` وتدفق الأسرار في البوابة (`ex-09` و`ex-10`).

pub(crate) mod legacy_guards;

use legacy_guards::fn_or_local_callees_have_loop_early_exit;

#[cfg(feature = "mmio-guard")]
use crate::mmio_guard::body_has_ufcs_ptr_volatile_call;
#[cfg(feature = "mmio-guard")]
use crate::symbol_shadow::VOLATILE_MMIO_STD_PATHS;
use crate::symbol_shadow::{
    BLACK_BOX_STD_PATHS, FnDefPolicy, GATEWAY_CT_ALLOWED_PATHS, PAE_HELPER_ALLOWED_PATHS,
    POSITIONAL_CT_ALLOWED_PATHS, UseImportPolicy, VOLATILE_ZEROIZE_STD_PATHS,
    check_crate_helper_shadowing, check_fn_local_shadowing, check_symbol_shadowing,
};
use ex_ast_core::ast::{FnBody, ParsedSource};

fn check_black_box_shadowing(parsed: &ParsedSource, label: &str) -> Result<(), String> {
    check_symbol_shadowing(
        parsed,
        label,
        &["black_box"],
        FnDefPolicy::ForbidAllFnDefs,
        UseImportPolicy::std_globs_and_paths(BLACK_BOX_STD_PATHS),
        "استدعِ `core::hint::black_box` أو `std::hint::black_box` مباشرةً.",
    )
}

#[cfg(feature = "mmio-guard")]
pub(crate) fn eval_volatile_mmio_fn(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
    intrinsic: &str,
    required_tainted_params: usize,
    require_self: bool,
) -> Result<(), String> {
    check_symbol_shadowing(
        parsed,
        label,
        &["read_volatile", "write_volatile"],
        FnDefPolicy::ForbidAllFnDefs,
        UseImportPolicy::std_globs_and_paths(VOLATILE_MMIO_STD_PATHS),
        "استدعِ `core::ptr::read_volatile` و`core::ptr::write_volatile` مباشرةً.",
    )?;
    let body = parsed.unique_fn_body(label, fn_name)?;
    check_fn_local_shadowing(&body, fn_name, &["read_volatile", "write_volatile"])?;
    let core_ptr_aliases = parsed.use_aliases_for_path(&["core", "ptr"]);
    let has_core_ptr_glob = parsed.has_use_glob(&["core", "ptr"]);
    let uses_volatile = body.contains_method_call(intrinsic)
        || body_has_ufcs_ptr_volatile_call(&body, parsed, intrinsic)
        || body.contains_path(&["core", "ptr", intrinsic])
        || parsed.has_use_path(&["core", "ptr", intrinsic])
        || has_core_ptr_glob
        || core_ptr_aliases
            .iter()
            .any(|alias| body.contains_path(&[alias.as_str(), intrinsic]));
    if !uses_volatile {
        return Err(format!(
            "انتهاك مسار الوصول المتطاير في `{label}`: يجب أن تستدعي `{fn_name}` الدالة `core::ptr::{intrinsic}` أو أسلوب المؤشر `.{intrinsic}()`."
        ));
    }
    if !body.contains_call_in_unsafe_block_in_source(parsed, intrinsic) {
        return Err(format!(
            "انتهاك MMIO في `{label}`: يجب أن تستدعي `{fn_name}` الدالة `{intrinsic}(...)` داخل كتلة `unsafe {{ ... }}` صريحة."
        ));
    }
    if !body.has_only_diverging_preconditions_in_source(parsed, intrinsic) {
        return Err(format!(
            "انتهاك مسار التنفيذ في `{label}`: يُمنع إخفاء `{intrinsic}` خلف تفرّع شرطي أو حلقة داخل `{fn_name}`."
        ));
    }
    let params = body.param_names();
    if params.len() < required_tainted_params {
        return Err(format!(
            "انتهاك تدفّق MMIO في `{label}`: يجب أن تستقبل `{fn_name}` على الأقل {required_tainted_params} معامل(ات) مُسمّاة لتمريرها إلى `{intrinsic}` داخل كتلة `unsafe {{ ... }}`."
        ));
    }
    let mut required_groups: Vec<[&str; 1]> =
        Vec::with_capacity(usize::from(require_self) + required_tainted_params);
    if require_self {
        required_groups.push(["self"]);
    }
    required_groups.extend(
        params
            .iter()
            .take(required_tainted_params)
            .map(|p| [p.as_str()]),
    );
    let group_slices: Vec<&[&str]> = required_groups.iter().map(|g| g.as_slice()).collect();
    if !body.has_unsafe_call_with_all_tainted_args_in_source(parsed, &[intrinsic], &group_slices) {
        return Err(format!(
            "انتهاك تدفّق MMIO في `{label}`: يجب أن تتدفّق المعاملات المطلوبة معًا إلى استدعاء `{intrinsic}` واحد داخل كتلة `unsafe {{ ... }}` في `{fn_name}`."
        ));
    }
    Ok(())
}

// security-drift-lint: allow(ct_helpers)
fn fn_has_ct_eq_impl(body: &FnBody<'_>) -> bool {
    body.has_tainted_param_ct_cmp_bitwise_ops()
        && body.has_call_with_tainted_param_arg(&["black_box"])
}

fn fn_has_ct_select_impl(body: &FnBody<'_>) -> bool {
    (body.has_bitwise_op_or_trait_fn("&")
        || body.has_bitwise_op_or_trait_fn("|")
        || body.has_bitwise_op_or_trait_fn("^")
        || body.has_bitwise_op_or_trait_fn("&=")
        || body.has_bitwise_op_or_trait_fn("|=")
        || body.has_bitwise_op_or_trait_fn("^="))
        && body.has_call_with_tainted_param_arg(&["black_box"])
}

// security-drift-lint: allow(ct_helpers)
pub(crate) fn eval_ct_eq_fn(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
) -> Result<(), String> {
    check_black_box_shadowing(parsed, label)?;
    let body = parsed.unique_fn_body(label, fn_name)?;
    check_fn_local_shadowing(&body, fn_name, &["black_box"])?;
    if parsed.fn_params_have_short_circuit_with_helpers(&body, &[]) {
        return Err(format!(
            "{fn_name} في `{label}` يجب ألا تستخدم مقارنة قصيرة الدائرة (`==`/`!=`/`.eq()`/`.cmp()` أو دالة مساعدة قصيرة الدائرة) على المعاملات أو أسمائها البديلة"
        ));
    }
    if fn_or_local_callees_have_loop_early_exit(parsed, &body) {
        return Err(format!(
            "{fn_name} في `{label}` يجب ألا تحتوي خروجًا مبكرًا (`return` أو `break` أو `?`) داخل حلقة المقارنة"
        ));
    }
    if !fn_has_ct_eq_impl(&body) {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تستخدم تراكمًا بتّيًا (`^` و `|`) مع تمرير القيمة المتراكمة عبر `black_box` عبر جميع البايتات"
        ));
    }
    Ok(())
}

// security-drift-lint: allow(ct_helpers)
pub(crate) fn eval_ct_eq_method(
    parsed: &ParsedSource,
    label: &str,
    type_name: &str,
    method_name: &str,
    delegate_fn: &str,
) -> Result<(), String> {
    check_black_box_shadowing(parsed, label)?;
    check_crate_helper_shadowing(
        parsed,
        label,
        &[delegate_fn],
        FnDefPolicy::AllowUniqueTopLevelFn,
        "استدعِ دالة المقارنة ثابتة الزمن القانونية مباشرةً دون تظليلها.",
    )?;
    let body = parsed.unique_method_body(label, type_name, method_name)?;
    let method_label = format!("{type_name}::{method_name}");
    check_fn_local_shadowing(&body, &method_label, &["black_box", delegate_fn])?;
    if parsed.fn_params_have_short_circuit_with_helpers(&body, &[delegate_fn])
        || fn_or_local_callees_have_loop_early_exit(parsed, &body)
        || body.contains_call(method_name)
    {
        return Err(format!(
            "{type_name}::{method_name} في `{label}` يجب ألا تستخدم مقارنة قصيرة الدائرة أو خروجًا مبكرًا أو استدعاءً ذاتيًا"
        ));
    }
    let delegates = body.contains_reachable_call_in_source(parsed, delegate_fn)
        && body.has_call_with_tainted_arg(&[delegate_fn], &["self"], &[], &[])
        && body.param_names().first().is_some_and(|p| {
            body.has_call_with_tainted_arg(&[delegate_fn], &[p.as_str()], &[], &[])
        });
    if !delegates && !fn_has_ct_eq_impl(&body) {
        return Err(format!(
            "{type_name}::{method_name} في `{label}` يجب أن تفوّض إلى `{delegate_fn}` بتمرير بايتات `self` والوسيط فعليًا أو تنفّذ تراكمًا بتّيًا ثابت الزمن مع `black_box`"
        ));
    }
    Ok(())
}

pub(crate) fn eval_branchless_ct_select(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
) -> Result<(), String> {
    let body = parsed.unique_fn_body(label, fn_name)?;
    if body.has_unsafe_block()
        || body.has_branch()
        || !body.is_branchless_integer_select_in_source(parsed)
    {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تقتصر على حسابات أعداد صحيحة بلا تفرّع أو `unsafe` أو فهرسة أو حلقات أو مصفوفات أو إغلاقات أو تظليل لـ `black_box`/سمات البت"
        ));
    }
    if !fn_has_ct_select_impl(&body) {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تستخدم قناعًا بتّيًا مع تمرير قيمة مشتقة من المعاملات عبر `black_box`"
        ));
    }
    Ok(())
}

pub(crate) fn eval_volatile_zeroize_fn(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
    buf_param: &str,
) -> Result<(), String> {
    check_symbol_shadowing(
        parsed,
        label,
        &["write_volatile", "compiler_fence"],
        FnDefPolicy::ForbidAllFnDefs,
        UseImportPolicy::std_globs_and_paths(VOLATILE_ZEROIZE_STD_PATHS),
        "استدعِ `core::ptr::write_volatile` و`core::sync::atomic::compiler_fence` مباشرةً.",
    )?;
    let body = parsed.unique_fn_body(label, fn_name)?;
    check_fn_local_shadowing(&body, fn_name, &["write_volatile", "compiler_fence"])?;
    if body.contains_call("fill") {
        return Err(format!(
            "{fn_name} في `{label}` يجب ألا تستخدم `.fill(0)` القابل للحذف بتحسين Dead Store Elimination"
        ));
    }
    if body.has_non_volatile_write_to_buf_in_source(parsed, buf_param)
        || !body.has_volatile_zeroize_in_loop_in_source(parsed, buf_param)
        || !body.has_compiler_fence_seq_cst_for_buf_in_source(parsed, buf_param)
    {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تمرّر مؤشرًا مشتقًا من `{buf_param}` إلى `write_volatile` داخل حلقة وتستدعي `compiler_fence(Ordering::SeqCst)`"
        ));
    }
    Ok(())
}

pub(crate) fn eval_zeroize_drop_impl(
    parsed: &ParsedSource,
    label: &str,
    type_name: &str,
    zeroize_fn: &str,
) -> Result<(), String> {
    check_crate_helper_shadowing(
        parsed,
        label,
        &[zeroize_fn],
        FnDefPolicy::AllowUniqueTopLevelFn,
        "استدعِ دالة التصفير القانونية مباشرةً دون تظليلها.",
    )?;
    let body = parsed
        .drop_impl_body(type_name)
        .ok_or_else(|| format!("تعذّر العثور على الدالة `{type_name}::drop` في `{label}`"))?;
    check_fn_local_shadowing(&body, &format!("{type_name}::drop"), &[zeroize_fn])?;
    if body.contains_call("fill") {
        return Err(format!(
            "{type_name}::drop في `{label}` يجب ألا تستخدم `.fill(0)` القابل للحذف بتحسين Dead Store Elimination"
        ));
    }
    if body.contains_call("panicking") {
        return Err(format!(
            "{type_name}::drop في `{label}` يجب ألا تُقيَّد بشرط `panicking()` بل تصفّر الذاكرة دائمًا حتى أثناء فك المكدس"
        ));
    }
    if !body.has_zeroize_drop_on_self(zeroize_fn) {
        return Err(format!(
            "{type_name}::drop في `{label}` يجب أن تستدعي `{zeroize_fn}` بتمرير شريحة مشتقة من `self` (لا شريحة وهمية مثل `&mut []`) لتصفير بايتات السر عند الهدم"
        ));
    }
    Ok(())
}

pub(crate) fn eval_pkce_ct_fn(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
    allowed_ct_helpers: &[&str],
) -> Result<(), String> {
    check_black_box_shadowing(parsed, label)?;
    check_crate_helper_shadowing(
        parsed,
        label,
        allowed_ct_helpers,
        FnDefPolicy::ForbidAllFnDefs,
        "استدعِ دوال المقارنة ثابتة الزمن المعتمدة مباشرةً دون تظليلها.",
    )?;
    let body = parsed.unique_fn_body(label, fn_name)?;
    let mut local_guarded = Vec::with_capacity(allowed_ct_helpers.len() + 1);
    local_guarded.push("black_box");
    local_guarded.extend_from_slice(allowed_ct_helpers);
    check_fn_local_shadowing(&body, fn_name, &local_guarded)?;
    if parsed.fn_params_have_short_circuit_with_helpers(&body, allowed_ct_helpers) {
        return Err(format!(
            "{fn_name} في `{label}` يجب ألا تستخدم مقارنة قصيرة الدائرة على المعاملات أو أسمائها البديلة أو عبر دالة مساعدة"
        ));
    }
    if fn_or_local_callees_have_loop_early_exit(parsed, &body) {
        return Err(format!(
            "{fn_name} في `{label}` يجب ألا تحتوي خروجًا مبكرًا (`return` أو `break` أو `?`) داخل حلقة"
        ));
    }
    let params = body.param_names();
    let has_reachable_delegate = allowed_ct_helpers
        .iter()
        .any(|&callee| body.contains_reachable_call_in_source(parsed, callee));
    let delegates = has_reachable_delegate
        && params.len() >= 2
        && params
            .iter()
            .take(2)
            .all(|p| body.has_call_with_tainted_arg(allowed_ct_helpers, &[p.as_str()], &[], &[]));
    if !delegates && !fn_has_ct_eq_impl(&body) {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تفوّض إلى `{}` بتمرير المعاملات فعليًا أو تنفّذ تراكمًا بتّيًا (`^` و `|`) مع `black_box`",
            allowed_ct_helpers.join("` أو `")
        ));
    }
    Ok(())
}

const PAE_CHECKED_AND_PREALLOC_SYMS: &[&str] = &[
    "checked_add",
    "checked_mul",
    "try_fold",
    "with_capacity",
    "try_reserve_exact",
    "try_reserve",
];
const PAE_ALL_GUARDED_SYMS: &[&str] = &[
    "pae_encoded_len",
    "checked_add",
    "checked_mul",
    "try_fold",
    "with_capacity",
    "try_reserve_exact",
    "try_reserve",
];
const PAE_PREALLOC_CALLS: &[&str] = &["with_capacity", "try_reserve_exact", "try_reserve"];

pub(crate) fn eval_pae_overflow_guard(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
) -> Result<(), String> {
    check_symbol_shadowing(
        parsed,
        label,
        &["pae_encoded_len"],
        FnDefPolicy::AllowUniqueTopLevelFn,
        UseImportPolicy::std_globs_and_paths(PAE_HELPER_ALLOWED_PATHS),
        "استدعِ الدالة القانونية `pae_encoded_len` مباشرةً دون تظليلها.",
    )?;
    check_symbol_shadowing(
        parsed,
        label,
        PAE_CHECKED_AND_PREALLOC_SYMS,
        FnDefPolicy::ForbidAllFnDefs,
        UseImportPolicy::std_globs_and_paths(&[]),
        "استدعِ دوال الحساب المفحوص والتخصيص المسبق القياسية مباشرةً دون تظليلها.",
    )?;
    let body = parsed.unique_fn_body(label, fn_name)?;
    check_fn_local_shadowing(&body, fn_name, PAE_ALL_GUARDED_SYMS)?;
    let params = body.param_names();
    let Some(pieces_param) = params.first().map(String::as_str) else {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تستقبل معاملًا مُسمّى لتتبّع تدفّق أطوال القطع إلى الحساب المفحوص والتخصيص المسبق"
        ));
    };
    let has_reachable_prealloc = PAE_PREALLOC_CALLS
        .iter()
        .any(|&c| body.contains_reachable_call_in_source(parsed, c));
    let via_helper = body.contains_reachable_call_in_source(parsed, "pae_encoded_len")
        && body.has_call_with_tainted_arg_preserving_len(
            &["pae_encoded_len"],
            &[pieces_param],
            &[],
            &[],
        )
        && body.has_call_with_tainted_arg_preserving_len(
            PAE_PREALLOC_CALLS,
            &[],
            &["pae_encoded_len"],
            &[],
        );
    let via_mul_add = body.contains_reachable_call_in_source(parsed, "checked_mul")
        && body.contains_reachable_call_in_source(parsed, "checked_add")
        && body.has_call_with_tainted_arg_preserving_len(
            &["checked_mul"],
            &[pieces_param],
            &[],
            &[],
        )
        && body.has_call_with_tainted_arg_preserving_len(
            &["checked_add"],
            &[pieces_param],
            &[],
            &[],
        )
        && body.has_call_with_tainted_arg_preserving_len(
            PAE_PREALLOC_CALLS,
            &[],
            &["checked_add", "checked_mul"],
            &[],
        );
    let via_try_fold = body.contains_reachable_call_in_source(parsed, "try_fold")
        && body.contains_reachable_call_in_source(parsed, "checked_add")
        && body.has_call_with_tainted_arg_preserving_len(&["try_fold"], &[pieces_param], &[], &[])
        && body.has_call_with_tainted_arg_preserving_len(
            &["checked_add"],
            &[pieces_param],
            &[],
            &[],
        )
        && body.has_call_with_tainted_arg_preserving_len(
            PAE_PREALLOC_CALLS,
            &[],
            &["try_fold", "checked_add"],
            &[],
        );
    let via_loop_add = body.contains_reachable_call_in_loop_in_source(parsed, "checked_add")
        && body.count_calls("checked_add") >= 2
        && body.has_call_with_tainted_arg_preserving_len(
            &["checked_add"],
            &[pieces_param],
            &[],
            &[],
        )
        && body.has_call_with_tainted_arg_preserving_len(
            PAE_PREALLOC_CALLS,
            &[],
            &["checked_add"],
            &[],
        );
    if !(has_reachable_prealloc && (via_helper || via_mul_add || via_try_fold || via_loop_add)) {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تحسب الطول الإجمالي بأمان ضد الفيضان انطلاقًا من `{pieces_param}` في مسار قابل للوصول (عبر `pae_encoded_len` أو `checked_add`+`checked_mul` أو `try_fold` مع `checked_add`) وأن تمرّر الناتج فعليًا إلى `with_capacity` أو `try_reserve_exact` أو `try_reserve`"
        ));
    }
    Ok(())
}

pub(crate) fn eval_gateway_ct_flows(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
    mac_producer: &str,
    pkce_field: &str,
) -> Result<(), String> {
    let safe_ct_calls = ["ct_eq", "constant_time_eq", "ct_verify_pkce_s256_digest"];
    check_symbol_shadowing(
        parsed,
        label,
        &safe_ct_calls,
        FnDefPolicy::ForbidAllFnDefs,
        UseImportPolicy::std_globs_and_paths(GATEWAY_CT_ALLOWED_PATHS),
        "استدعِ دوال المقارنة ثابتة الزمن القانونية مباشرةً دون تظليلها.",
    )?;
    let body = parsed.unique_fn_body(label, fn_name)?;
    check_fn_local_shadowing(&body, fn_name, &safe_ct_calls)?;
    if parsed.fn_has_short_circuit_with_helpers(
        &body,
        &[],
        &[mac_producer, pkce_field],
        &[pkce_field],
        &safe_ct_calls,
    ) {
        return Err(format!(
            "{fn_name} في `{label}` يجب ألا تستخدم مقارنة قصيرة الدائرة (مباشرةً أو عبر دالة مساعدة) على وسم MAC أو بصمة PKCE"
        ));
    }
    let has_reachable_ct_eq = body.contains_reachable_call_in_source(parsed, "ct_eq")
        || body.contains_reachable_call_in_source(parsed, "constant_time_eq");
    let has_reachable_pkce_ct =
        body.contains_reachable_call_in_source(parsed, "ct_verify_pkce_s256_digest");
    let ct_eq_calls = body.count_calls("ct_eq") + body.count_calls("constant_time_eq");
    let mac_flows =
        body.has_call_with_secret_arg(&["ct_eq", "constant_time_eq"], &[mac_producer], &[]);
    let pkce_flows = body.has_call_with_secret_arg(&safe_ct_calls, &[pkce_field], &[pkce_field]);
    if !(has_reachable_ct_eq
        && (ct_eq_calls >= 2 || has_reachable_pkce_ct)
        && mac_flows
        && pkce_flows)
    {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تمرّر وسم MAC المحسوب من `{mac_producer}` فعليًا إلى `ct_eq` أو `SecretBuf::constant_time_eq` وأن تمرّر `{pkce_field}` فعليًا إلى `ct_eq` أو `SecretBuf::constant_time_eq` أو `ct_verify_pkce_s256_digest` (دون استدعاءات وهمية)"
        ));
    }
    Ok(())
}

pub(crate) fn collect_item_fn_names(items: &[syn::Item], out: &mut Vec<String>) {
    for item in items {
        match item {
            syn::Item::Fn(item_fn) => out.push(item_fn.sig.ident.to_string()),
            syn::Item::Impl(item_impl) => {
                for impl_item in &item_impl.items {
                    if let syn::ImplItem::Fn(method) = impl_item {
                        out.push(method.sig.ident.to_string());
                    }
                }
            }
            syn::Item::Mod(item_mod) => {
                if let Some((_, sub_items)) = &item_mod.content {
                    collect_item_fn_names(sub_items, out);
                }
            }
            _ => {}
        }
    }
}

pub(crate) fn collect_safe_ct_helper_names(
    parsed: &ParsedSource,
    root_fn_name: &str,
) -> Vec<String> {
    let mut safe = vec!["ct_eq".to_string(), "constant_time_eq".to_string()];
    let mut remaining = Vec::new();
    collect_item_fn_names(&parsed.file().items, &mut remaining);
    loop {
        let mut added = false;
        let mut next_remaining = Vec::with_capacity(remaining.len());
        for name in remaining {
            if name == root_fn_name || safe.iter().any(|existing| existing == &name) {
                continue;
            }
            let bodies = parsed.fn_bodies(&name);
            if bodies.is_empty() {
                continue;
            }
            let safe_refs: Vec<&str> = safe.iter().map(String::as_str).collect();
            let all_valid = bodies.iter().all(|helper| {
                let params = helper.param_names();
                helper.returns_scalar_or_bool()
                    && !params.is_empty()
                    && !fn_or_local_callees_have_loop_early_exit(parsed, helper)
                    && !parsed.fn_params_have_short_circuit_with_helpers(helper, &safe_refs)
                    && params
                        .iter()
                        .any(|p| helper.has_reachable_bitwise_accum_from_in_source(parsed, p))
            });
            if all_valid {
                safe.push(name);
                added = true;
            } else {
                next_remaining.push(name);
            }
        }
        if !added {
            break;
        }
        remaining = next_remaining;
    }
    safe
}

pub(crate) fn eval_positional_secret_ct_accum(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
    secret_param_indices: &[usize],
) -> Result<(), String> {
    check_symbol_shadowing(
        parsed,
        label,
        &["ct_eq", "constant_time_eq"],
        FnDefPolicy::ForbidAllFnDefs,
        UseImportPolicy::std_globs_and_paths(POSITIONAL_CT_ALLOWED_PATHS),
        "استدعِ دوال المقارنة ثابتة الزمن القانونية مباشرةً دون تظليلها.",
    )?;
    let body = parsed.unique_fn_body(label, fn_name)?;
    check_fn_local_shadowing(&body, fn_name, &["ct_eq", "constant_time_eq"])?;
    let secret_names = body
        .resolve_positional_param_idents(secret_param_indices)
        .map_err(|reason| format!("{fn_name} في `{label}`: {reason}"))?;
    let secret_refs: Vec<&str> = secret_names.iter().map(String::as_str).collect();
    let safe_ct_owned = collect_safe_ct_helper_names(parsed, fn_name);
    let safe_ct_refs: Vec<&str> = safe_ct_owned.iter().map(String::as_str).collect();
    if parsed.fn_has_short_circuit_with_helpers(&body, &secret_refs, &[], &[], &safe_ct_refs) {
        return Err(format!(
            "{fn_name} في `{label}` يمنع المقارنة قصيرة الدائرة على المعاملات السرية ({})",
            secret_refs.join("، ")
        ));
    }
    if fn_or_local_callees_have_loop_early_exit(parsed, &body) {
        return Err(format!(
            "{fn_name} في `{label}` يمنع الخروج المبكر داخل حلقة فحص الأسرار"
        ));
    }
    for secret in &secret_refs {
        if !body.has_reachable_bitwise_accum_from_in_source(parsed, secret) {
            return Err(format!(
                "{fn_name} في `{label}` يتطلب تدفّق المعامل السري `{secret}` إلى عملية تراكم بتّي قابلة للوصول (`|`/`|=`/`^`/`^=`)"
            ));
        }
    }
    Ok(())
}
