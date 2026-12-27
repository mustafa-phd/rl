//! قواعد `DrillContract` التصريحية لأمان الوصول المتطاير (`MMIO`) والثبات الزمني والتصفير
//! الآمن وحماية فيضان `PAE` وتدفق الأسرار في البوابة (`ex-09` و`ex-10`).

#[cfg(feature = "mmio-guard")]
use crate::mmio_guard::body_has_ufcs_ptr_volatile_call;
use crate::symbol_shadow::{check_fn_local_shadowing, check_mmio_symbol_shadowing};
use ex_ast_core::ast::{FnBody, ParsedSource};

#[cfg(feature = "mmio-guard")]
pub(crate) fn eval_volatile_mmio_fn(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
    intrinsic: &str,
    required_tainted_params: usize,
) -> Result<(), String> {
    check_mmio_symbol_shadowing(
        parsed,
        label,
        &["read_volatile", "write_volatile"],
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
    let required_groups: Vec<[&str; 1]> = params
        .iter()
        .take(required_tainted_params)
        .map(|p| [p.as_str()])
        .collect();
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
    let body = parsed.unique_fn_body(label, fn_name)?;
    if parsed.fn_params_have_short_circuit_with_helpers(&body, &[]) {
        return Err(format!(
            "{fn_name} في `{label}` يجب ألا تستخدم مقارنة قصيرة الدائرة (`==`/`!=`/`.eq()`/`.cmp()` أو دالة مساعدة قصيرة الدائرة) على المعاملات أو أسمائها البديلة"
        ));
    }
    if body.has_loop_early_exit() {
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
    let body = parsed.unique_method_body(label, type_name, method_name)?;
    if parsed.fn_params_have_short_circuit_with_helpers(&body, &[delegate_fn])
        || body.has_loop_early_exit()
        || body.contains_call(method_name)
    {
        return Err(format!(
            "{type_name}::{method_name} في `{label}` يجب ألا تستخدم مقارنة قصيرة الدائرة أو خروجًا مبكرًا أو استدعاءً ذاتيًا"
        ));
    }
    let delegates = body.contains_call(delegate_fn)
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
    check_mmio_symbol_shadowing(
        parsed,
        label,
        &["write_volatile", "compiler_fence"],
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
    let body = parsed
        .drop_impl_body(type_name)
        .ok_or_else(|| format!("تعذّر العثور على الدالة `{type_name}::drop` في `{label}`"))?;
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
    let body = parsed.unique_fn_body(label, fn_name)?;
    if parsed.fn_params_have_short_circuit_with_helpers(&body, allowed_ct_helpers) {
        return Err(format!(
            "{fn_name} في `{label}` يجب ألا تستخدم مقارنة قصيرة الدائرة على المعاملات أو أسمائها البديلة أو عبر دالة مساعدة"
        ));
    }
    if body.has_loop_early_exit() {
        return Err(format!(
            "{fn_name} في `{label}` يجب ألا تحتوي خروجًا مبكرًا (`return` أو `break` أو `?`) داخل حلقة"
        ));
    }
    let delegates = body.has_call_with_tainted_param_arg(allowed_ct_helpers);
    if !delegates && !fn_has_ct_eq_impl(&body) {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تفوّض إلى `{}` بتمرير المعاملات فعليًا أو تنفّذ تراكمًا بتّيًا (`^` و `|`) مع `black_box`",
            allowed_ct_helpers.join("` أو `")
        ));
    }
    Ok(())
}

pub(crate) fn eval_pae_overflow_guard(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
) -> Result<(), String> {
    let body = parsed.unique_fn_body(label, fn_name)?;
    let has_checked_len = body.contains_call("pae_encoded_len")
        || (body.contains_call("checked_add") && body.contains_call("checked_mul"))
        || (body.contains_call("try_fold") && body.contains_call("checked_add"))
        || (body.count_calls("checked_add") >= 2 && body.has_loop());
    let has_prealloc = body.contains_call("with_capacity")
        || body.contains_call("try_reserve_exact")
        || body.contains_call("try_reserve");
    if !(has_checked_len && has_prealloc) {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تحسب الطول الإجمالي بأمان ضد الفيضان (عبر `pae_encoded_len` أو `checked_add`+`checked_mul` أو `try_fold` مع `checked_add`) وأن تخصّص المخزن مسبقًا عبر `with_capacity` أو `try_reserve_exact` أو `try_reserve`"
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
    let body = parsed.unique_fn_body(label, fn_name)?;
    let safe_ct_calls = ["ct_eq", "constant_time_eq", "ct_verify_pkce_s256_digest"];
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
    let ct_eq_calls = body.count_calls("ct_eq") + body.count_calls("constant_time_eq");
    let pkce_ct_calls = body.count_calls("ct_verify_pkce_s256_digest");
    let mac_flows =
        body.has_call_with_secret_arg(&["ct_eq", "constant_time_eq"], &[mac_producer], &[]);
    let pkce_flows = body.has_call_with_secret_arg(&safe_ct_calls, &[pkce_field], &[pkce_field]);
    if !(ct_eq_calls >= 1 && (ct_eq_calls >= 2 || pkce_ct_calls >= 1) && mac_flows && pkce_flows) {
        return Err(format!(
            "{fn_name} في `{label}` يجب أن تمرّر وسم MAC المحسوب من `{mac_producer}` فعليًا إلى `ct_eq` أو `SecretBuf::constant_time_eq` وأن تمرّر `{pkce_field}` فعليًا إلى `ct_eq` أو `SecretBuf::constant_time_eq` أو `ct_verify_pkce_s256_digest` (دون استدعاءات وهمية)"
        ));
    }
    Ok(())
}

fn collect_item_fn_names(items: &[syn::Item], out: &mut Vec<String>) {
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

fn collect_safe_ct_helper_names(parsed: &ParsedSource, root_fn_name: &str) -> Vec<String> {
    let mut safe = vec!["ct_eq".to_string(), "constant_time_eq".to_string()];
    let mut fn_names = Vec::new();
    collect_item_fn_names(&parsed.file().items, &mut fn_names);
    for name in fn_names {
        if name == root_fn_name || safe.iter().any(|existing| existing == &name) {
            continue;
        }
        let bodies = parsed.fn_bodies(&name);
        if bodies.is_empty() {
            continue;
        }
        let all_valid_ct_helpers = bodies.iter().all(|helper| {
            if !helper.returns_scalar_or_bool() {
                return false;
            }
            let params = helper.param_names();
            !params.is_empty()
                && params
                    .iter()
                    .any(|p| helper.has_reachable_bitwise_accum_from_in_source(parsed, p))
        });
        if all_valid_ct_helpers {
            safe.push(name);
        }
    }
    safe
}

pub(crate) fn eval_positional_secret_ct_accum(
    parsed: &ParsedSource,
    label: &str,
    fn_name: &str,
    secret_param_indices: &[usize],
) -> Result<(), String> {
    let body = parsed.unique_fn_body(label, fn_name)?;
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
    if body.has_loop_early_exit() {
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
