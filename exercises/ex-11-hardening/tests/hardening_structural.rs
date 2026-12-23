//! اختبارات تكامل وتدقيق بنيوي وفك مكدس للمستوى 11 (`ex-11-hardening`):
//! 1. فحص بنيوي لدالة `verify_pinned_fingerprint`: منع المقارنة قصيرة الدائرة (`==` / `!=` على
//!    شرائح الإدخال، `.eq(`، `PartialEq::eq`، `.all(`، `.any(`، والخروج المبكر داخل حلقات البايتات)
//!    مع السماح بفحص الطول الابتدائي (`.len()`) وإلزام التراكم البتّي (`^` و `|`) مع `black_box`.
//! 2. فحص بنيوي لدالة `array_index_mask_nospec`: منع أي تفرّع شرطي (`if` / `match`) وإلزام
//!    العمليات البتّية مع `black_box`.
//! 3. فحص بنيوي لدالة `SecretBuf::drop`: منع حراس `panicking(` ومنع `.fill(0)` المجردة دون
//!    حواجز منع حذف الكتابة الميتة (`DSE`)، وإلزام وجود `black_box` و `compiler_fence`.
//! 4. اختبار فك المكدس عند الذعر (`catch_unwind` + `AssertUnwindSafe`) للتحقق من أن `SecretBuf`
//!    يصفّر الشريحة الخلفية بالكامل حتى أثناء `panic unwind`.
//! 5. فحص بنيوي لدالة `lookup_policy_flag` في `src/milestone.rs`: إلزام التقييد ضد `Spectre v1`
//!    (`spectre_safe_get` أو `spectre_safe_get_with_mask` أو `array_index_mask_nospec` مع قناع `&`)
//!    ومنع `.get(` المجردة أو الفهرسة المباشرة غير المقنَّعة.
//! 6. فحص بنيوي لدالة `dispatch_with_secret` في `src/milestone.rs`: إلزام تغليف `ephemeral_token`
//!    داخل `SecretBuf` والتحقق بزمن ثابت (`verify_pinned_fingerprint` أو تراكم بتّي مع `black_box`)
//!    ومنع المقارنات قصيرة الدائرة والخروج المبكر داخل الحلقات.

#![forbid(unsafe_code)]

use ex_11_hardening::SecretBuf;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

fn load_production_source(rel_path: &str) -> ex_guard_kit::ParsedSource {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let raw = fs::read_to_string(manifest_dir.join(rel_path))
        .unwrap_or_else(|e| panic!("قراءة {rel_path} للفحص البنيوي: {e}"));
    ex_guard_kit::ParsedSource::parse_or_panic(&raw)
}

fn load_production_lib_source() -> ex_guard_kit::ParsedSource {
    load_production_source("src/lib.rs")
}

fn load_production_milestone_source() -> ex_guard_kit::ParsedSource {
    load_production_source("src/milestone.rs")
}

#[test]
fn verify_pinned_fingerprint_enforces_constant_time_structure() {
    let lib_parsed = load_production_lib_source();
    let body = lib_parsed
        .fn_body("verify_pinned_fingerprint")
        .expect("تعذّر العثور على الدالة verify_pinned_fingerprint في src/lib.rs");
    let params = body.param_names();

    let direct_slice_eq = params
        .iter()
        .any(|param| body.has_equality_on_ident(param, false));
    let has_short_circuit_calls = body.contains_call("eq")
        || body.contains_path(&["PartialEq", "eq"])
        || body.contains_call("all")
        || body.contains_call("any");
    assert!(
        !direct_slice_eq && !has_short_circuit_calls,
        "verify_pinned_fingerprint يجب ألا تستخدم مقارنة قصيرة الدائرة مثل `expected == received` أو `!=` على شرائح الإدخال أو `.eq()` أو `PartialEq::eq` أو `.all()` أو `.any()` (يُسمح فقط بفحص الطول الابتدائي `.len()`)"
    );
    assert!(
        !body.has_loop_early_exit(),
        "verify_pinned_fingerprint يجب ألا تحتوي على خروج مبكر (`return` أو `break`) داخل حلقة مقارنة البايتات"
    );
    assert!(
        (body.has_bitwise_op("^") || body.has_bitwise_op("^="))
            && (body.has_bitwise_op("|") || body.has_bitwise_op("|="))
            && body.contains_call("black_box"),
        "verify_pinned_fingerprint يجب أن تستخدم تراكمًا بتّيًا (`^` و `|`) مع `black_box` عبر جميع البايتات"
    );
}

#[test]
fn array_index_mask_nospec_enforces_branchless_structure() {
    let lib_parsed = load_production_lib_source();
    let body = lib_parsed
        .fn_body("array_index_mask_nospec")
        .expect("تعذّر العثور على الدالة array_index_mask_nospec في src/lib.rs");

    assert!(
        !body.has_branch(),
        "array_index_mask_nospec يجب أن تكون خالية تمامًا من التفرّع الشرطي (`if` أو `match`)"
    );
    let has_bitwise_ops = body.has_bitwise_op("|")
        || body.has_bitwise_op("&")
        || body.has_bitwise_op("^")
        || body.has_bitwise_op(">>")
        || body.has_bitwise_op("<<")
        || body.has_bitwise_op("|=")
        || body.has_bitwise_op("&=")
        || body.has_bitwise_op("^=")
        || body.has_bitwise_op(">>=")
        || body.has_bitwise_op("<<=");
    assert!(
        has_bitwise_ops && body.contains_call("black_box"),
        "array_index_mask_nospec يجب أن تستخدم عمليات بتّية مع حاجز اعتمادية البيانات `black_box`"
    );
}

#[test]
fn secret_buf_drop_enforces_dse_barriers_without_panicking_guard() {
    let lib_parsed = load_production_lib_source();
    let drop_body = lib_parsed
        .drop_impl_body("SecretBuf")
        .expect("تعذّر العثور على الدالة SecretBuf::drop في src/lib.rs");

    assert!(
        !drop_body.contains_call("panicking"),
        "SecretBuf::drop يجب ألا تُقيَّد بشرط `panicking()` بل تصفّر الذاكرة دائمًا حتى أثناء فك المكدس"
    );
    let has_dse_barriers =
        drop_body.contains_call("black_box") && drop_body.contains_call("compiler_fence");
    assert!(
        !(drop_body.contains_call("fill") && !has_dse_barriers),
        "SecretBuf::drop يجب ألا تكتفي بـ `.fill(0)` المجردة القابلة للحذف بتحسين Dead Store Elimination دون حواجز `black_box` و `compiler_fence`"
    );
    assert!(
        has_dse_barriers,
        "SecretBuf::drop يجب أن تستخدم حاجزَي `black_box` و `compiler_fence` لمنع حذف الكتابة الميتة (DSE) تحت `#![forbid(unsafe_code)]`"
    );
}

#[test]
fn secret_buf_zeroizes_backing_slice_on_panic_unwind() {
    let mut backing = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
    let unwind_result = catch_unwind(AssertUnwindSafe(|| {
        let secret = SecretBuf::new(&mut backing);
        assert_eq!(
            secret.as_bytes(),
            &[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE]
        );
        panic!("فك مكدس متعمّد للتحقق من تصفير SecretBuf أثناء الذعر");
    }));

    assert!(
        unwind_result.is_err(),
        "يجب أن يلتقط catch_unwind حالة الذعر المتعمّدة"
    );
    assert_eq!(
        backing, [0u8; 8],
        "SecretBuf::drop يجب أن تصفّر الشريحة الخلفية بالكامل حتى أثناء فك المكدس (panic unwind)"
    );
}

#[test]
fn milestone_lookup_policy_flag_enforces_spectre_masking_structure() {
    let milestone_parsed = load_production_milestone_source();
    let body = milestone_parsed
        .fn_body("lookup_policy_flag")
        .expect("تعذّر العثور على الدالة lookup_policy_flag في src/milestone.rs");
    let params = body.param_names();

    assert!(
        !body.contains_call("get"),
        "lookup_policy_flag في src/milestone.rs يجب ألا تستخدم `.get()` المجردة بل القراءة المقنّعة ضد Spectre v1"
    );

    let uses_spectre_helper =
        body.contains_call("spectre_safe_get") || body.contains_call("spectre_safe_get_with_mask");
    let uses_mask_nospec = body.contains_call("array_index_mask_nospec");

    let direct_unmasked_index = params
        .first()
        .zip(params.get(1))
        .is_some_and(|(table_param, index_param)| body.has_direct_index(table_param, index_param));
    assert!(
        !direct_unmasked_index,
        "lookup_policy_flag في src/milestone.rs يجب ألا تفهرس شريحة السياسة مباشرةً دون تطبيق قناع Spectre v1"
    );

    assert!(
        uses_spectre_helper
            || (uses_mask_nospec && (body.has_bitwise_op("&") || body.has_bitwise_op("&="))),
        "lookup_policy_flag في src/milestone.rs يجب أن تستخدم `spectre_safe_get` أو `spectre_safe_get_with_mask` أو `array_index_mask_nospec` مع قناع `&` البتّي"
    );
}

#[test]
fn milestone_dispatch_with_secret_enforces_secret_buf_and_constant_time_structure() {
    let milestone_parsed = load_production_milestone_source();
    let body = milestone_parsed
        .fn_body("dispatch_with_secret")
        .expect("تعذّر العثور على الدالة dispatch_with_secret في src/milestone.rs");
    let params = body.param_names();

    let wraps_ephemeral_in_secret_buf = params.get(1).is_some_and(|ephemeral_param| {
        body.has_call_with_arg_ident(&["SecretBuf", "new"], ephemeral_param)
    });
    assert!(
        wraps_ephemeral_in_secret_buf,
        "dispatch_with_secret في src/milestone.rs يجب أن تغلّف رمز التفويض العابر (`ephemeral_token`) داخل `SecretBuf::new(...)` لضمان تصفيره حتميًا عند الخروج"
    );

    let direct_token_eq = params
        .iter()
        .take(2)
        .any(|param| body.has_equality_on_ident(param, false))
        || body.has_equality_on_call("as_bytes");
    let has_short_circuit_calls = body.contains_call("eq")
        || body.contains_path(&["PartialEq", "eq"])
        || body.contains_call("all")
        || body.contains_call("any");
    assert!(
        !direct_token_eq && !has_short_circuit_calls,
        "dispatch_with_secret في src/milestone.rs يجب ألا تستخدم مقارنة قصيرة الدائرة (`==` أو `!=` أو `.eq()` أو `PartialEq::eq` أو `.all()` أو `.any()`) على معاملات الرمز"
    );

    assert!(
        !body.has_loop_early_exit(),
        "dispatch_with_secret في src/milestone.rs يجب ألا تحتوي على خروج مبكر (`return` أو `break`) داخل حلقة مقارنة الرمز"
    );

    let uses_ct_helper = body.contains_call("verify_pinned_fingerprint");
    let uses_inline_ct = (body.has_bitwise_op("^") || body.has_bitwise_op("^="))
        && (body.has_bitwise_op("|") || body.has_bitwise_op("|="))
        && body.contains_call("black_box");
    assert!(
        uses_ct_helper || uses_inline_ct,
        "dispatch_with_secret في src/milestone.rs يجب أن تتحقق من الرمز بزمن ثابت عبر `verify_pinned_fingerprint` أو عبر تراكم بتّي (`^` و `|`) مع `black_box`"
    );
}
