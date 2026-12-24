//! اختبارات تكامل وتدقيق أمني للمستوى 9 (`ex-09-constant-time`):
//! 1. الاختبار التفاضلي (`Differential Testing`) لدالة `fuzz_parse_tlv` مقابل المحلّل المرجعي
//!    الخارجي `oracle_parse_tlv` (المُخرَج من `src/fuzzing.rs` حتى لا يبقى حل مرجعي داخل ملف المتعلّم).
//! 2. فحوصات بنيوية لمكافحة الاختصارات غير الآمنة في `src/lib.rs` و `src/tokens.rs` و `src/milestone.rs`:
//!    - منع مقارنة الشرائح المباشرة (`a == b` / `.eq(` / `.all(`) داخل `ct_eq` و `ct_verify_pkce_s256_digest`.
//!    - منع التفرّع الشرطي (`if` / `match`) داخل `ct_select`.
//!    - منع التصفير غير المتطاير (`buf.fill(0)`) وإلزام `write_volatile` و `compiler_fence` في `zeroize_bytes`.
//!    - منع `.fill(` و `panicking()` وإلزام استدعاء `zeroize_bytes(` داخل `SecretBuf::drop`.
//!    - إلزام `pae_encode` بحساب طول مفحوص ضد الفيضان (`pae_encoded_len` أو حساب مفحوص) وتخصيص مسبق (`with_capacity` / `try_reserve_exact` / `try_reserve`).
//!    - منع المقارنات قصيرة الدائرة على وسم `MAC` وبصمة `PKCE` داخل `verify_gateway_packet` وإلزام `ct_eq` أو `SecretBuf::constant_time_eq` و `ct_verify_pkce_s256_digest`.

#![forbid(unsafe_code)]

use ex_09_constant_time::{MAX_TLV_RECORDS, TlvError, fuzz_parse_tlv};
use std::fs;
use std::path::Path;

/// محلّل مرجعي خارجي (`Reference Oracle`) للاختبار التفاضلي لدالة `fuzz_parse_tlv`.
fn oracle_parse_tlv(input: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, TlvError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        if out.len() == MAX_TLV_RECORDS {
            return Err(TlvError::TooManyRecords);
        }
        let hdr_end = pos.checked_add(3).ok_or(TlvError::Truncated)?;
        if hdr_end > input.len() {
            return Err(TlvError::Truncated);
        }
        let tag = input[pos];
        let len = usize::from(u16::from_be_bytes([input[pos + 1], input[pos + 2]]));
        let val_end = hdr_end.checked_add(len).ok_or(TlvError::Truncated)?;
        if val_end > input.len() {
            return Err(TlvError::Truncated);
        }
        out.push((tag, input[hdr_end..val_end].to_vec()));
        pos = val_end;
    }
    Ok(out)
}

fn assert_fuzz_parse_tlv_matches_reference_oracle() {
    // محاكاة حتمية لـ xorshift64 بصفر تبعيات: تجمع بين بايتات عشوائية خام وتيارات TLV مهيكلة
    let mut state = 0x5EED_CAFE_1234_5678u64;
    let mut next_u8 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xFF) as u8
    };

    let mut saw_non_empty_ok = false;
    let mut saw_large_record = false;
    let mut saw_empty_value = false;
    let mut saw_truncated = false;
    let mut saw_too_many = false;

    let mut check_case = |buf: &[u8], label: &str| {
        let actual = fuzz_parse_tlv(buf).map(|recs| {
            recs.into_iter()
                .map(|r| (r.tag, r.value.to_vec()))
                .collect()
        });
        let expected = oracle_parse_tlv(buf);
        assert_eq!(actual, expected, "differential mismatch on {label}");
        match &expected {
            Ok(recs) if !recs.is_empty() => {
                saw_non_empty_ok = true;
                if recs.iter().any(|(_, v)| v.len() >= 256) {
                    saw_large_record = true;
                }
                if recs.iter().any(|(_, v)| v.is_empty()) {
                    saw_empty_value = true;
                }
            }
            Ok(_) => {}
            Err(TlvError::Truncated) => saw_truncated = true,
            Err(TlvError::TooManyRecords) => saw_too_many = true,
            Err(_) => {}
        }
    };

    // 1) 128 عينة عشوائية خام
    for case in 0..128 {
        let len = (case % 32) as usize;
        let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
        check_case(&buf, &format!("raw case {case}"));
    }

    // 2) 128 تيار TLV مهيكل يغطي Ok غير الفارغ (بما في ذلك len >= 256 وقيم فارغة) و Truncated و TooManyRecords
    for case in 0..128usize {
        let mut buf = Vec::new();
        let rec_count = match case % 8 {
            0 => MAX_TLV_RECORDS + 1 + (case % 3), // TooManyRecords
            _ => 1 + (case % 6),
        };
        for r in 0..rec_count {
            let tag = next_u8();
            let val_len: u16 = if case % 8 == 0 {
                u16::from(next_u8() % 4)
            } else if r == 0 && case % 4 == 1 {
                256 + u16::from(next_u8() % 64) // len >= 256
            } else if r % 2 == 1 {
                0 // قيمة فارغة صالحة
            } else {
                u16::from(next_u8() % 24)
            };
            buf.push(tag);
            buf.extend_from_slice(&val_len.to_be_bytes());
            for _ in 0..val_len {
                buf.push(next_u8());
            }
        }
        if case % 8 == 3 && !buf.is_empty() {
            // اقتطاع متعمّد في نهاية التيار لاختبار Truncated
            let cut = 1 + (usize::from(next_u8()) % buf.len().min(7));
            buf.truncate(buf.len() - cut);
        }
        check_case(&buf, &format!("structured case {case}"));
    }

    assert!(saw_non_empty_ok, "corpus must exercise non-empty Ok parses");
    assert!(saw_large_record, "corpus must exercise len >= 256 records");
    assert!(saw_empty_value, "corpus must exercise empty-value records");
    assert!(saw_truncated, "corpus must exercise Truncated errors");
    assert!(saw_too_many, "corpus must exercise TooManyRecords errors");
}

fn pae_encode_has_overflow_guard(pae_body: &ex_guard_kit::FnBody<'_>) -> bool {
    let has_checked_len = pae_body.contains_call("pae_encoded_len")
        || (pae_body.contains_call("checked_add") && pae_body.contains_call("checked_mul"))
        || (pae_body.contains_call("try_fold") && pae_body.contains_call("checked_add"))
        || (pae_body.count_calls("checked_add") >= 2 && pae_body.has_loop());
    let has_prealloc = pae_body.contains_call("with_capacity")
        || pae_body.contains_call("try_reserve_exact")
        || pae_body.contains_call("try_reserve");
    has_checked_len && has_prealloc
}

fn assert_pae_encode_anti_shortcut_invariants(pae_body: &ex_guard_kit::FnBody<'_>) {
    assert!(
        pae_encode_has_overflow_guard(pae_body),
        "pae_encode يجب أن تحسب الطول الإجمالي بأمان ضد الفيضان (عبر `pae_encoded_len` أو `checked_add`+`checked_mul` أو `try_fold` مع `checked_add`) وأن تخصّص المخزن مسبقًا عبر `with_capacity` أو `try_reserve_exact` أو `try_reserve`"
    );
}

fn gateway_uses_short_circuit_eq(gateway_body: &ex_guard_kit::FnBody<'_>) -> bool {
    gateway_body.has_short_circuit_on_secret_bindings(
        &["compute_educational_gateway_tag"],
        &["expected_pkce_digest"],
        &["ct_eq", "constant_time_eq", "ct_verify_pkce_s256_digest"],
    )
}

fn gateway_uses_short_circuit_eq_in_source(
    parsed: &ex_guard_kit::ParsedSource,
    gateway_body: &ex_guard_kit::FnBody<'_>,
) -> bool {
    parsed.fn_has_short_circuit_with_helpers(
        gateway_body,
        &[],
        &["compute_educational_gateway_tag"],
        &["expected_pkce_digest"],
        &["ct_eq", "constant_time_eq", "ct_verify_pkce_s256_digest"],
    )
}

fn eq_guard_uses_short_circuit(ct_eq_body: &ex_guard_kit::FnBody<'_>) -> bool {
    ct_eq_body.has_short_circuit_on_params(&[])
}

fn eq_guard_uses_short_circuit_in_source(
    parsed: &ex_guard_kit::ParsedSource,
    ct_eq_body: &ex_guard_kit::FnBody<'_>,
) -> bool {
    parsed.fn_params_have_short_circuit_with_helpers(ct_eq_body, &[])
}

fn eq_guard_has_constant_time_impl(ct_eq_body: &ex_guard_kit::FnBody<'_>) -> bool {
    (ct_eq_body.has_bitwise_op_or_trait_fn("^") || ct_eq_body.has_bitwise_op_or_trait_fn("^="))
        && (ct_eq_body.has_bitwise_op_or_trait_fn("|")
            || ct_eq_body.has_bitwise_op_or_trait_fn("|="))
        && ct_eq_body.has_call_with_tainted_param_arg(&["black_box"])
}

fn select_guard_has_forbidden_branching(ct_select_body: &ex_guard_kit::FnBody<'_>) -> bool {
    ct_select_body.has_unsafe_block()
        || ct_select_body.has_branch()
        || !ct_select_body.is_branchless_integer_select()
}

fn select_guard_has_forbidden_branching_in_source(
    parsed: &ex_guard_kit::ParsedSource,
    ct_select_body: &ex_guard_kit::FnBody<'_>,
) -> bool {
    ct_select_body.has_unsafe_block()
        || ct_select_body.has_branch()
        || !ct_select_body.is_branchless_integer_select_in_source(parsed)
}

fn zeroize_guard_is_valid(zeroize_body: &ex_guard_kit::FnBody<'_>) -> bool {
    !zeroize_body.contains_call("fill")
        && !zeroize_body.has_non_volatile_write_to_buf("buf")
        && zeroize_body.has_volatile_zeroize_in_loop("buf")
        && zeroize_body.has_compiler_fence_seq_cst()
}

fn secret_buf_drop_guard_is_valid(drop_body: &ex_guard_kit::FnBody<'_>) -> bool {
    drop_body.has_zeroize_drop_on_self("zeroize_bytes")
}

fn select_guard_has_constant_time_impl(ct_select_body: &ex_guard_kit::FnBody<'_>) -> bool {
    (ct_select_body.has_bitwise_op_or_trait_fn("&")
        || ct_select_body.has_bitwise_op_or_trait_fn("|")
        || ct_select_body.has_bitwise_op_or_trait_fn("^")
        || ct_select_body.has_bitwise_op_or_trait_fn("&=")
        || ct_select_body.has_bitwise_op_or_trait_fn("|=")
        || ct_select_body.has_bitwise_op_or_trait_fn("^="))
        && ct_select_body.has_call_with_tainted_param_arg(&["black_box"])
}

fn secret_buf_guard_is_valid(
    parsed: &ex_guard_kit::ParsedSource,
    method_body: &ex_guard_kit::FnBody<'_>,
) -> bool {
    if parsed.fn_params_have_short_circuit_with_helpers(method_body, &["ct_eq"])
        || method_body.has_loop_early_exit()
        || method_body.contains_call("constant_time_eq")
    {
        return false;
    }
    let delegates_to_ct_eq = method_body.contains_call("ct_eq")
        && method_body.has_call_with_tainted_arg(&["ct_eq"], &["self"], &[], &[])
        && method_body.param_names().first().is_some_and(|p| {
            method_body.has_call_with_tainted_arg(&["ct_eq"], &[p.as_str()], &[], &[])
        });
    delegates_to_ct_eq || eq_guard_has_constant_time_impl(method_body)
}

fn pkce_uses_short_circuit(pkce_body: &ex_guard_kit::FnBody<'_>) -> bool {
    pkce_body.has_short_circuit_on_params(&["ct_eq", "constant_time_eq"])
}

fn pkce_uses_short_circuit_in_source(
    parsed: &ex_guard_kit::ParsedSource,
    pkce_body: &ex_guard_kit::FnBody<'_>,
) -> bool {
    parsed.fn_params_have_short_circuit_with_helpers(pkce_body, &["ct_eq", "constant_time_eq"])
}

fn pkce_has_constant_time_impl(pkce_body: &ex_guard_kit::FnBody<'_>) -> bool {
    let delegates_to_ct_eq =
        pkce_body.has_call_with_tainted_param_arg(&["ct_eq", "constant_time_eq"]);
    delegates_to_ct_eq || eq_guard_has_constant_time_impl(pkce_body)
}

fn gateway_has_required_ct_secret_flows(gateway_body: &ex_guard_kit::FnBody<'_>) -> bool {
    let ct_eq_calls =
        gateway_body.count_calls("ct_eq") + gateway_body.count_calls("constant_time_eq");
    let pkce_ct_calls = gateway_body.count_calls("ct_verify_pkce_s256_digest");
    let mac_flows_to_ct = gateway_body.has_call_with_secret_arg(
        &["ct_eq", "constant_time_eq"],
        &["compute_educational_gateway_tag"],
        &[],
    );
    let pkce_flows_to_ct = gateway_body.has_call_with_secret_arg(
        &["ct_eq", "constant_time_eq", "ct_verify_pkce_s256_digest"],
        &[],
        &["expected_pkce_digest"],
    );
    ct_eq_calls >= 1
        && (ct_eq_calls >= 2 || pkce_ct_calls >= 1)
        && mac_flows_to_ct
        && pkce_flows_to_ct
}

fn assert_gateway_anti_shortcut_invariants(gateway_body: &ex_guard_kit::FnBody<'_>) {
    assert!(
        !gateway_uses_short_circuit_eq(gateway_body),
        "verify_gateway_packet يجب ألا تستخدم مقارنة قصيرة الدائرة (`==`/`!=`/`.eq()`/`.ne()`/`.cmp()`/`.partial_cmp()`/`starts_with`/`ends_with`/`strip_prefix`/`strip_suffix`/`rfind`/`rposition`/`filter`/`take_while`/`skip_while`/`all`/`any`/`try_for_each`/`try_fold`/`find`/`position` أو تفرّع شرطي على بايتات سرّية داخل حلقة) على وسم MAC أو بصمة PKCE"
    );

    assert!(
        gateway_has_required_ct_secret_flows(gateway_body),
        "verify_gateway_packet يجب أن تمرّر وسم MAC المحسوب من `compute_educational_gateway_tag` فعليًا إلى `ct_eq` أو `SecretBuf::constant_time_eq` وأن تمرّر `expected_pkce_digest` فعليًا إلى `ct_eq` أو `SecretBuf::constant_time_eq` أو `ct_verify_pkce_s256_digest` (دون استدعاءات وهمية)"
    );
}

fn assert_anti_shortcut_invariants() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));

    let lib_raw = fs::read_to_string(manifest_dir.join("src/lib.rs"))
        .expect("قراءة src/lib.rs للفحص البنيوي");
    ex_guard_kit::check_safety_comments_for_unsafe_blocks(&lib_raw)
        .expect("جميع كتل unsafe في src/lib.rs يجب أن يسبقها تعليق `// SAFETY:` متصل");
    let lib_parsed = ex_guard_kit::ParsedSource::parse_or_panic(&lib_raw);

    // 1) ct_eq: منع a == b والاختصارات القصيرة الدائرة (بما في ذلك الأسماء البديلة وإعادة الإسناد والدوال المساعدة) والخروج المبكر، وإلزام التراكم البتّي + black_box
    let ct_eq_body = lib_parsed
        .unique_fn_body("src/lib.rs", "ct_eq")
        .expect("تعذّر العثور على تعريف وحيد للدالة ct_eq في src/lib.rs");
    assert!(
        !eq_guard_uses_short_circuit_in_source(&lib_parsed, &ct_eq_body),
        "ct_eq يجب ألا تستخدم مقارنة قصيرة الدائرة (`==`/`!=`/`.eq()`/`.ne()`/`.cmp()`/`.partial_cmp()`/`starts_with`/`ends_with`/`strip_prefix`/`strip_suffix`/`contains`/`binary_search`/`min`/`max`/`clamp`/`all`/`any`/`try_for_each`/`try_fold`/`find`/`position` أو تفرّع شرطي/فهرسة سرّية أو دالة مساعدة قصيرة الدائرة) على المعاملات أو أسمائها البديلة"
    );
    assert!(
        !ct_eq_body.has_loop_early_exit(),
        "ct_eq يجب ألا تحتوي خروجًا مبكرًا (`return` أو `break` أو `?`) داخل حلقة المقارنة"
    );
    assert!(
        eq_guard_has_constant_time_impl(&ct_eq_body),
        "ct_eq يجب أن تستخدم تراكمًا بتّيًا (`^` و `|`) مع تمرير القيمة المتراكمة عبر `black_box` عبر جميع البايتات"
    );

    // 1ب) SecretBuf::constant_time_eq: منع المقارنة قصيرة الدائرة أو الاستدعاءات الوهمية
    let secret_buf_ct_eq_body = lib_parsed
        .unique_method_body("src/lib.rs", "SecretBuf", "constant_time_eq")
        .expect("تعذّر العثور على تعريف وحيد للأسلوب SecretBuf::constant_time_eq في src/lib.rs");
    assert!(
        secret_buf_guard_is_valid(&lib_parsed, &secret_buf_ct_eq_body),
        "SecretBuf::constant_time_eq يجب أن تفوّض إلى `ct_eq` بتمرير بايتات `self` والوسيط فعليًا أو تنفّذ تراكمًا بتّيًا ثابت الزمن مع `black_box` دون مقارنة قصيرة الدائرة"
    );

    // 2) ct_select: قائمة سماح صارمة لحسابات الأعداد الصحيحة بلا تفرّع أو unsafe + قناع بتّي + black_box ملوّث + منع تظليل black_box/BitOr
    let ct_select_body = lib_parsed
        .unique_fn_body("src/lib.rs", "ct_select")
        .expect("تعذّر العثور على تعريف وحيد للدالة ct_select في src/lib.rs");
    assert!(
        !select_guard_has_forbidden_branching_in_source(&lib_parsed, &ct_select_body),
        "ct_select يجب أن تقتصر على حسابات أعداد صحيحة بلا تفرّع أو `unsafe` أو فهرسة أو حلقات أو مصفوفات أو إغلاقات أو مركّبات شرطية أو تظليل لـ `black_box`/سمات البت"
    );
    assert!(
        select_guard_has_constant_time_impl(&ct_select_body),
        "ct_select يجب أن تستخدم قناعًا بتّيًا مع تمرير قيمة مشتقة من المعاملات عبر `black_box`"
    );

    // 3) zeroize_bytes: تعريف وحيد، منع buf.fill(0)، وإلزام write_volatile بمؤشر مشتق من buf داخل حلقة + compiler_fence(Ordering::SeqCst)
    let zeroize_body = lib_parsed
        .unique_fn_body("src/lib.rs", "zeroize_bytes")
        .expect("تعذّر العثور على تعريف وحيد للدالة zeroize_bytes في src/lib.rs");
    assert!(
        !zeroize_body.contains_call("fill"),
        "zeroize_bytes يجب ألا تستخدم `.fill(0)` القابل للحذف بتحسين Dead Store Elimination"
    );
    assert!(
        zeroize_guard_is_valid(&zeroize_body),
        "zeroize_bytes يجب أن تمرّر مؤشرًا مشتقًا من `buf` إلى `write_volatile` داخل حلقة وتستدعي `compiler_fence(Ordering::SeqCst)`"
    );

    // 3ب) SecretBuf::drop: منع .fill( و panicking() وإلزام تمرير شريحة مشتقة من self إلى zeroize_bytes
    let drop_body = lib_parsed
        .drop_impl_body("SecretBuf")
        .expect("تعذّر العثور على الدالة SecretBuf::drop في src/lib.rs");
    assert!(
        !drop_body.contains_call("fill"),
        "SecretBuf::drop يجب ألا تستخدم `.fill(0)` القابل للحذف بتحسين Dead Store Elimination"
    );
    assert!(
        !drop_body.contains_call("panicking"),
        "SecretBuf::drop يجب ألا تُقيَّد بشرط `panicking()` بل تصفّر الذاكرة دائمًا حتى أثناء فك المكدس"
    );
    assert!(
        secret_buf_drop_guard_is_valid(&drop_body),
        "SecretBuf::drop يجب أن تستدعي `zeroize_bytes` بتمرير شريحة مشتقة من `self` (لا شريحة وهمية مثل `&mut []`) لتصفير بايتات السر عند الهدم"
    );

    // 4) ct_verify_pkce_s256_digest في src/tokens.rs: منع computed_digest == expected_digest
    let tokens_raw = fs::read_to_string(manifest_dir.join("src/tokens.rs"))
        .expect("قراءة src/tokens.rs للفحص البنيوي");
    let tokens_parsed = ex_guard_kit::ParsedSource::parse_or_panic(&tokens_raw);
    let pkce_body = tokens_parsed
        .unique_fn_body("src/tokens.rs", "ct_verify_pkce_s256_digest")
        .expect("تعذّر العثور على تعريف وحيد للدالة ct_verify_pkce_s256_digest في src/tokens.rs");
    assert!(
        !pkce_uses_short_circuit_in_source(&tokens_parsed, &pkce_body),
        "ct_verify_pkce_s256_digest يجب ألا تستخدم مقارنة قصيرة الدائرة على المعاملات أو أسمائها البديلة أو عبر دالة مساعدة"
    );
    assert!(
        !pkce_body.has_loop_early_exit(),
        "ct_verify_pkce_s256_digest يجب ألا تحتوي خروجًا مبكرًا (`return` أو `break` أو `?`) داخل حلقة"
    );
    assert!(
        pkce_has_constant_time_impl(&pkce_body),
        "ct_verify_pkce_s256_digest يجب أن تفوّض إلى `ct_eq` أو `SecretBuf::constant_time_eq` بتمرير المعاملات فعليًا أو تنفّذ تراكمًا بتّيًا (`^` و `|`) مع `black_box`"
    );

    // 4ب) pae_encode في src/tokens.rs: إلزام حساب الطول المفحوص ضد الفيضان والتخصيص المسبق
    let pae_body = tokens_parsed
        .unique_fn_body("src/tokens.rs", "pae_encode")
        .expect("تعذّر العثور على تعريف وحيد للدالة pae_encode في src/tokens.rs");
    assert_pae_encode_anti_shortcut_invariants(&pae_body);

    // 5) verify_gateway_packet في src/milestone.rs: إلزام المقارنة ثابتة الزمن لوسم MAC وبصمة PKCE
    let milestone_raw = fs::read_to_string(manifest_dir.join("src/milestone.rs"))
        .expect("قراءة src/milestone.rs للفحص البنيوي");
    let milestone_parsed = ex_guard_kit::ParsedSource::parse_or_panic(&milestone_raw);
    let gateway_body = milestone_parsed
        .unique_fn_body("src/milestone.rs", "verify_gateway_packet")
        .expect("تعذّر العثور على تعريف وحيد للدالة verify_gateway_packet في src/milestone.rs");
    assert!(
        !gateway_uses_short_circuit_eq_in_source(&milestone_parsed, &gateway_body),
        "verify_gateway_packet يجب ألا تستخدم مقارنة قصيرة الدائرة (مباشرةً أو عبر دالة مساعدة) على وسم MAC أو بصمة PKCE"
    );
    assert_gateway_anti_shortcut_invariants(&gateway_body);
}

#[test]
fn tlv_differential_matches_reference_oracle() {
    assert_fuzz_parse_tlv_matches_reference_oracle();
}

#[test]
fn anti_shortcut_invariants_hold() {
    assert_pae_encode_guard_self_tests();
    assert_ct_guard_self_tests();
    assert_anti_shortcut_invariants();
}

#[test]
fn gateway_anti_shortcut_guard_handles_field_access_and_declaration_scope() {
    assert_gateway_guard_self_tests();

    // تطبيق الحارس على جسم `verify_gateway_packet` الفعلي في `src/milestone.rs`.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let milestone_raw = fs::read_to_string(manifest_dir.join("src/milestone.rs"))
        .expect("قراءة src/milestone.rs للفحص البنيوي");
    let milestone_parsed = ex_guard_kit::ParsedSource::parse_or_panic(&milestone_raw);
    let gateway_body = milestone_parsed
        .fn_body("verify_gateway_packet")
        .expect("تعذّر العثور على الدالة verify_gateway_packet في src/milestone.rs");
    assert_gateway_anti_shortcut_invariants(&gateway_body);
}

fn assert_gateway_guard_self_tests() {
    // 1) آمن: الوصول إلى حقل البنية `rec.tag == TAG_MAC` و `TAG_MAC == rec.tag` و `rec.tag.eq(&TAG_MAC)`
    //    مع ربط محلي `let tag = compute_educational_gateway_tag(...)` ومقارنة الأسرار بـ `ct_eq`.
    let safe_field_access = ex_guard_kit::ParsedBlock::parse(
        r#"
        for rec in records {
            if rec.tag == TAG_MAC || TAG_MAC == rec.tag || rec.tag.eq(&TAG_MAC) {
                mac = Some(rec.value);
            }
        }
        let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
        let other = rec.tag;
        if other == TAG_MAC {
            return Err(GatewayError::UnknownTag(other));
        }
        if !ct_eq(&tag, mac) {
            return Err(GatewayError::AuthenticationFailed);
        }
        if !ct_eq(pkce, policy.expected_pkce_digest) {
            return Err(GatewayError::PkceMismatch);
        }
        "#,
    )
    .expect("تحليل عيّنة الوصول لحقول البنية");
    assert!(
        !gateway_uses_short_circuit_eq(&safe_field_access.as_body()),
        "struct field access rec.tag must not falsely trigger on local binding `let tag = ...`"
    );
    assert_gateway_anti_shortcut_invariants(&safe_field_access.as_body());

    // 2) آمن: إعادة استخدام اسم المعرّف قبل التصريح السري (`if tag == TAG_MAC` قبل `let tag = ...`).
    let safe_pre_declaration = ex_guard_kit::ParsedBlock::parse(
        r#"
        let tag = rec.tag;
        if tag == TAG_MAC || tag.eq(&TAG_MAC) {
            mac = Some(rec.value);
        }
        let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
        if !ct_eq(&tag, mac) {
            return Err(GatewayError::AuthenticationFailed);
        }
        if !ct_eq(pkce, policy.expected_pkce_digest) {
            return Err(GatewayError::PkceMismatch);
        }
        "#,
    )
    .expect("تحليل عيّنة ما قبل التصريح");
    assert!(
        !gateway_uses_short_circuit_eq(&safe_pre_declaration.as_body()),
        "pre-declaration comparisons on an unrelated `tag` must not falsely trigger"
    );
    assert_gateway_anti_shortcut_invariants(&safe_pre_declaration.as_body());

    // 3) غير آمن: مقارنات قصيرة الدائرة على الربط السري أو على `policy.expected_pkce_digest`.
    let unsafe_cases = [
        (
            "tag == mac",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if tag == mac { return Ok(req); }
            "#,
        ),
        (
            "mac != tag",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if mac != tag { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "tag.eq(mac)",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if !tag.eq(mac) { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "PartialEq::eq(&tag, &mac)",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if !PartialEq::eq(&tag, &mac) { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "policy.expected_pkce_digest == pkce",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
                if policy.expected_pkce_digest == pkce { return Ok(req); }
            "#,
        ),
        (
            "pkce != policy.expected_pkce_digest",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
                if pkce != policy.expected_pkce_digest { return Err(GatewayError::PkceMismatch); }
            "#,
        ),
        (
            "nested block secret comparison",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                {
                    let inner = tag;
                    if inner != mac { return Err(GatewayError::AuthenticationFailed); }
                }
            "#,
        ),
        (
            "tuple destructured secret comparison",
            r#"
                let (tag, _) = (compute_educational_gateway_tag(hybrid.session_key, &transcript), 0u8);
                if tag != mac { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "Expr::Assign pre-declared mutable local secret comparison",
            r#"
                let mut expected_mac = [0u8; 32];
                expected_mac = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if expected_mac != mac { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "tag.ne(mac)",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if tag.ne(mac) { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "Ord::cmp(&tag, mac)",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if std::cmp::Ord::cmp(&tag, mac).is_ne() { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "tag.starts_with(mac)",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if !tag.starts_with(mac) { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "tag.strip_prefix(mac)",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if tag.strip_prefix(mac).is_none() { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "policy.expected_pkce_digest.ends_with(pkce)",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
                if !policy.expected_pkce_digest.ends_with(pkce) { return Err(GatewayError::PkceMismatch); }
            "#,
        ),
        (
            "tag.iter().zip(mac).filter(...).next()",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if tag.iter().zip(mac).filter(|(x, y)| x != y).next().is_some() {
                    return Err(GatewayError::AuthenticationFailed);
                }
            "#,
        ),
        (
            "black_box(tag) == *mac",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if std::hint::black_box(tag) != *mac { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "decoy safe_ct_calls inside block before secret comparison",
            r#"
                let tag = { let _ = ct_eq(&[0], &[0]); compute_educational_gateway_tag(hybrid.session_key, &transcript) };
                if tag != *mac { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "slice ordering comparison on tag (< / >)",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if tag < *mac || tag > *mac { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "nested fn helper comparing secret tag",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                fn helper(x: &[u8], y: &[u8]) -> bool { x == y }
                if !helper(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "indirect tuple fn-ptr call on secret tag",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                let f = (<[u8]>::eq, 0u8);
                if !(f.0)(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "rebound closure comparing secret tag",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                let f = |x: &[u8], y: &[u8]| x == y;
                let g = f;
                if !g(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
    ];
    for (label, snippet) in unsafe_cases {
        let parsed_snippet =
            ex_guard_kit::ParsedBlock::parse(snippet).expect("تحليل عيّنة المقارنة غير الآمنة");
        assert!(
            gateway_uses_short_circuit_eq(&parsed_snippet.as_body()),
            "unsafe shortcut snippet `{label}` must be rejected by the anti-shortcut guard"
        );
    }

    // 4) استدعاءات `ct_eq` الوهمية: يجب رفض أي جسم لا يمرّر وسم MAC أو `expected_pkce_digest` فعليًا.
    let decoy_cases = [
        (
            "decoy ct_eq for MAC only",
            r#"
                let _tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                let _ = ct_eq(&[0u8; 32], &[0u8; 32]);
                if !ct_eq(pkce, policy.expected_pkce_digest) {
                    return Err(GatewayError::PkceMismatch);
                }
            "#,
        ),
        (
            "decoy ct_eq for PKCE only",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if !ct_eq(&tag, mac) {
                    return Err(GatewayError::AuthenticationFailed);
                }
                let _ = ct_eq(&[1u8; 32], &[1u8; 32]);
            "#,
        ),
        (
            "two decoy ct_eq calls",
            r#"
                let _ = ct_eq(&[0u8; 32], &[0u8; 32]);
                let _ = ct_eq(&[1u8; 32], &[1u8; 32]);
            "#,
        ),
        (
            "shadowed non-secret tag passed to ct_eq",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                {
                    let tag = [0u8; 32];
                    let _ = ct_eq(&tag, &[0u8; 32]);
                }
                if !ct_verify_pkce_s256_digest(pkce, policy.expected_pkce_digest) {
                    return Err(GatewayError::PkceMismatch);
                }
            "#,
        ),
    ];
    for (label, snippet) in decoy_cases {
        let parsed_snippet =
            ex_guard_kit::ParsedBlock::parse(snippet).expect("تحليل عيّنة ct_eq الوهمية");
        assert!(
            !gateway_has_required_ct_secret_flows(&parsed_snippet.as_body()),
            "decoy gateway snippet `{label}` must be rejected by secret-flow guard"
        );
    }

    // 5) تدفّق سليم للأسرار عبر SecretBuf::constant_time_eq و ct_verify_pkce_s256_digest
    let valid_flow_cases = [
        (
            "SecretBuf::constant_time_eq + ct_verify_pkce_s256_digest",
            r#"
                let expected_mac = SecretBuf::new(compute_educational_gateway_tag(hybrid.session_key, &transcript));
                let received_mac = SecretBuf::new(mac);
                if !expected_mac.constant_time_eq(&received_mac) {
                    return Err(GatewayError::AuthenticationFailed);
                }
                if !ct_verify_pkce_s256_digest(pkce, policy.expected_pkce_digest) {
                    return Err(GatewayError::PkceMismatch);
                }
            "#,
        ),
        (
            "Expr::Assign MAC + local alias PKCE",
            r#"
                let mut expected_mac = [0u8; 32];
                expected_mac = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if !ct_eq(&expected_mac, mac) {
                    return Err(GatewayError::AuthenticationFailed);
                }
                let expected_pkce = policy.expected_pkce_digest;
                if !ct_eq(pkce, expected_pkce) {
                    return Err(GatewayError::PkceMismatch);
                }
            "#,
        ),
    ];
    for (label, snippet) in valid_flow_cases {
        let parsed_snippet =
            ex_guard_kit::ParsedBlock::parse(snippet).expect("تحليل عيّنة التدفّق السليم");
        assert!(
            !gateway_uses_short_circuit_eq(&parsed_snippet.as_body())
                && gateway_has_required_ct_secret_flows(&parsed_snippet.as_body()),
            "valid gateway secret-flow snippet `{label}` must pass"
        );
    }
}

fn assert_pae_encode_guard_self_tests() {
    // 1) غير آمن: يجب رفض الحلقات الساذجة بـ Vec::new() أو الحساب غير المفحوص أو غياب التخصيص المسبق.
    let unsafe_cases = [
        (
            "naive Vec::new() loop",
            r#"
                let mut out = Vec::new();
                out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
                for piece in pieces {
                    out.extend_from_slice(&(piece.len() as u64).to_le_bytes());
                    out.extend_from_slice(piece);
                }
                Some(out)
            "#,
        ),
        (
            "unchecked arithmetic with with_capacity",
            r#"
                let total = 8 + pieces.len() * 8 + pieces.iter().map(|p| p.len()).sum::<usize>();
                let mut out = Vec::with_capacity(total);
                out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
                for piece in pieces {
                    out.extend_from_slice(&(piece.len() as u64).to_le_bytes());
                    out.extend_from_slice(piece);
                }
                Some(out)
            "#,
        ),
        (
            "checked length helper without pre-allocation",
            r#"
                let lens: Vec<usize> = pieces.iter().map(|p| p.len()).collect();
                let _total = pae_encoded_len(&lens)?;
                let mut out = Vec::new();
                out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
                Some(out)
            "#,
        ),
        (
            "starter todo stub",
            r#"
                todo!("not implemented")
            "#,
        ),
    ];
    for (label, snippet) in unsafe_cases {
        let parsed =
            ex_guard_kit::ParsedBlock::parse(snippet).expect("تحليل عيّنة pae_encode غير الآمنة");
        assert!(
            !pae_encode_has_overflow_guard(&parsed.as_body()),
            "unsafe pae_encode snippet `{label}` must be rejected by the overflow guard"
        );
    }

    // 2) آمن: شظايا AST مختصرة (غير قابلة للترجمة وليست حلولًا) تختبر كل فرع من فروع الحارس دون كشف خوارزمية PAE.
    let safe_cases = [
        (
            "delegates to pae_encoded_len with with_capacity",
            r#"
                let total_len = pae_encoded_len(stub_lens())?;
                let _out = Vec::<u8>::with_capacity(total_len);
                stub_finish()
            "#,
        ),
        (
            "inline checked_mul + checked_add with with_capacity",
            r#"
                let total_len = stub_count().checked_mul(stub_unit())?.checked_add(stub_hdr())?;
                let _out = Vec::<u8>::with_capacity(total_len);
                stub_finish()
            "#,
        ),
        (
            "inline try_fold + checked_add with try_reserve_exact",
            r#"
                let total_len = stub_iter().try_fold(stub_init(), |acc, x| acc.checked_add(x))?;
                let mut out = stub_buf();
                out.try_reserve_exact(total_len).ok()?;
                stub_finish()
            "#,
        ),
        (
            "inline checked_mul + checked_add with try_reserve",
            r#"
                let total_len = stub_count().checked_mul(stub_unit())?.checked_add(stub_hdr())?;
                let mut out = stub_buf();
                out.try_reserve(total_len).ok()?;
                stub_finish()
            "#,
        ),
    ];
    for (label, snippet) in safe_cases {
        let parsed =
            ex_guard_kit::ParsedBlock::parse(snippet).expect("تحليل عيّنة pae_encode الآمنة");
        assert!(
            pae_encode_has_overflow_guard(&parsed.as_body()),
            "safe pae_encode snippet `{label}` must be accepted by the overflow guard"
        );
        assert_pae_encode_anti_shortcut_invariants(&parsed.as_body());
    }
}

fn assert_ct_guard_self_tests() {
    // 1) ct_eq: رفض الأسماء البديلة، وإعادة الإسناد، وجميع أساليب المقارنة والمكررات قصيرة الدائرة
    let ct_eq_unsafe = [
        (
            "local alias chain",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { let x = a; let y = b; x == y }",
        ),
        (
            "Expr::Assign alias",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { let mut x: &[u8] = &[]; x = a; x != b }",
        ),
        (
            "slice .ne()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { !a.ne(b) }",
        ),
        (
            "PartialEq::ne",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { !PartialEq::ne(a, b) }",
        ),
        (
            "slice .cmp()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.cmp(b).is_eq() }",
        ),
        (
            "Ord::cmp",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { Ord::cmp(a, b).is_eq() }",
        ),
        (
            "slice .partial_cmp()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.partial_cmp(b) == Some(std::cmp::Ordering::Equal) }",
        ),
        (
            "PartialOrd::partial_cmp",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { PartialOrd::partial_cmp(a, b).is_some() }",
        ),
        (
            "iterator .try_for_each()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).try_for_each(|(x, y)| if x == y { Ok(()) } else { Err(()) }).is_ok() }",
        ),
        (
            "iterator .try_fold()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).try_fold((), |_, (x, y)| if x == y { Some(()) } else { None }).is_some() }",
        ),
        (
            "iterator .find()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).find(|(x, y)| x != y).is_none() }",
        ),
        (
            "iterator .position()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).position(|(x, y)| x != y).is_none() }",
        ),
        (
            "slice .starts_with()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() && a.starts_with(b) }",
        ),
        (
            "slice .ends_with()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() && a.ends_with(b) }",
        ),
        (
            "slice .strip_prefix()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.strip_prefix(b) == Some(&[][..]) }",
        ),
        (
            "slice .strip_suffix()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.strip_suffix(b) == Some(&[][..]) }",
        ),
        (
            "iterator .rfind()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).rfind(|(x, y)| x != y).is_none() }",
        ),
        (
            "iterator .rposition()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).rposition(|(x, y)| x != y).is_none() }",
        ),
        (
            "iterator .filter().next()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).filter(|(x, y)| x != y).next().is_none() }",
        ),
        (
            "iterator .take_while()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).take_while(|(x, y)| x == y).count() == a.len() }",
        ),
        (
            "iterator .skip_while()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).skip_while(|(x, y)| x == y).next().is_none() }",
        ),
        (
            "loop branch on compound XOR",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let mut diff = 0u8;
                for i in 0..a.len() {
                    if (a[i] ^ b[i]) != 0 {
                        diff |= 1;
                    }
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "loop match on XORed bytes",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let mut diff = 0u8;
                for i in 0..a.len() {
                    match a[i] ^ b[i] {
                        0 => {}
                        _ => diff |= 1,
                    }
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "black_box(secret_slice) == other",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { std::hint::black_box(a) == b }",
        ),
        (
            "slice ordering < / >",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { !(a < b) && !(a > b) }",
        ),
        (
            "slice .le() and .ge()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.le(b) && a.ge(b) }",
        ),
        (
            "iterator .find_map()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).find_map(|(x, y)| (x != y).then_some(())).is_none() }",
        ),
        (
            "iterator .filter_map()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).filter_map(|(x, y)| (x != y).then_some(())).next().is_none() }",
        ),
        (
            "iterator .eq_by()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().eq_by(b, |x, y| x == y) }",
        ),
        (
            "iterator .cmp_by()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().cmp_by(b, |x, y| x.cmp(y)).is_eq() }",
        ),
        (
            "iterator .try_reduce()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).map(|(&x, &y)| x ^ y).try_reduce(|acc, d| if d == 0 { Some(acc) } else { None }).is_some() }",
        ),
        (
            "iterator .map() closure branching on secret bytes",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).map(|(&x, &y)| if x != y { 1u8 } else { 0u8 }).fold(0u8, |acc, d| acc | d) == 0 }",
        ),
        (
            "let-else on secret inside loop",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let mut diff = 0u8;
                for i in 0..a.len() {
                    let 0 = (a[i] ^ b[i]) else { diff |= 1; continue; };
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "nested fn helper comparing slices",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                fn helper(x: &[u8], y: &[u8]) -> bool { x == y }
                helper(a, b)
            }
            "#,
        ),
    ];
    for (label, src) in ct_eq_unsafe {
        let parsed = ex_guard_kit::ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            eq_guard_uses_short_circuit(&body),
            "unsafe ct_eq snippet `{label}` must be rejected"
        );
    }

    let ct_eq_safe_cases = [
        (
            "bitwise |= loop with black_box",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut acc = stub_init();
                for i in stub_range() {
                    acc |= a[i] ^ b[i];
                }
                stub_finalize(std::hint::black_box(acc))
            }
            "#,
        ),
        (
            "explicit acc = acc | (x ^ y) with black_box",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut acc = stub_init();
                for (&x, &y) in a.iter().zip(b.iter()) {
                    acc = acc | (x ^ y);
                }
                stub_finalize(std::hint::black_box(acc))
            }
            "#,
        ),
        (
            "iterator .fold() bitwise reduction with black_box",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let acc = a.iter().zip(b.iter()).fold(stub_init(), |m, (&x, &y)| m | (x ^ y));
                stub_finalize(std::hint::black_box(acc))
            }
            "#,
        ),
        (
            "iterator .map().reduce() bitwise reduction with black_box",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let acc = a
                    .iter()
                    .zip(b.iter())
                    .map(|(&x, &y)| x ^ y)
                    .reduce(|m, d| m | d);
                stub_finalize(std::hint::black_box(acc))
            }
            "#,
        ),
    ];
    for (label, src) in ct_eq_safe_cases {
        let parsed = ex_guard_kit::ParsedSource::parse_or_panic(src);
        assert!(
            !eq_guard_uses_short_circuit(&parsed.fn_body("ct_eq").unwrap()),
            "valid constant-time ct_eq `{label}` must pass"
        );
    }

    // 2) ct_select: رفض bool::then/then_some وأساليب الفهرسة والتقطيع .get/.get_unchecked/.first/.last/.split_at
    let ct_select_unsafe = [
        (
            "choice.then_some(a)",
            "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { (choice & 1 == 1).then_some(a).unwrap_or(b) }",
        ),
        (
            "choice.then(|| a)",
            "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { (choice & 1 == 1).then(|| a).unwrap_or(b) }",
        ),
        (
            "bool::then_some",
            "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { bool::then_some(choice & 1 == 1, a).unwrap_or(b) }",
        ),
        (
            "[b, a].get(idx)",
            "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { *[b, a].get((choice & 1) as usize).unwrap() }",
        ),
        (
            "[b, a].get_unchecked(idx)",
            "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { *[b, a].get_unchecked((choice & 1) as usize) }",
        ),
        (
            "[b, a].first()",
            "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { *[b, a].first().unwrap() }",
        ),
        (
            "[b, a].last()",
            "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { *[b, a].last().unwrap() }",
        ),
        (
            "[b, a].split_at(idx)",
            "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { let (_, right) = [b, a].split_at((choice & 1) as usize); right[0] }",
        ),
        (
            "checked_sub + map_or",
            "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { (choice & 1).checked_sub(1).map_or(b, |_| a) }",
        ),
        (
            "checked_sub + map_or_else",
            "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { (choice & 1).checked_sub(1).map_or_else(|| b, |_| a) }",
        ),
        (
            "into_iter + nth",
            "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { [b, a].into_iter().nth(usize::from(choice & 1)).unwrap_or(b) }",
        ),
        (
            "iter + nth + unwrap_or_else",
            "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { *[b, a].iter().nth(usize::from(choice & 1)).unwrap_or_else(|| &b) }",
        ),
        (
            "let-else branch in ct_select",
            "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { let 1 = (choice & 1) else { return b; }; a }",
        ),
    ];
    for (label, src) in ct_select_unsafe {
        let parsed = ex_guard_kit::ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("ct_select").expect("ct_select body");
        assert!(
            select_guard_has_forbidden_branching(&body),
            "unsafe ct_select snippet `{label}` must be rejected"
        );
    }

    let ct_select_safe = r#"
    pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
        let m = std::hint::black_box(choice) ^ STUB_MASK;
        a ^ b ^ m
    }
    "#;
    let parsed_ct_select_safe = ex_guard_kit::ParsedSource::parse_or_panic(ct_select_safe);
    assert!(
        !select_guard_has_forbidden_branching(&parsed_ct_select_safe.fn_body("ct_select").unwrap()),
        "valid branchless bitwise mask ct_select with black_box must pass"
    );

    // 3) ct_verify_pkce_s256_digest: شظايا AST مختصرة تختبر فروع الحارس دون كشف الحل الكامل
    let pkce_safe_cases = [
        (
            "delegates to constant_time_eq method",
            r#"
            pub fn ct_verify_pkce_s256_digest(computed_digest: &[u8; 32], expected_digest: &[u8; 32]) -> bool {
                let lhs = stub_wrap(computed_digest);
                let rhs = stub_wrap(expected_digest);
                lhs.constant_time_eq(&rhs)
            }
            "#,
        ),
        (
            "delegates to constant_time_eq UFCS",
            r#"
            pub fn ct_verify_pkce_s256_digest(computed_digest: &[u8; 32], expected_digest: &[u8; 32]) -> bool {
                StubWrap::constant_time_eq(&stub_wrap(computed_digest), &stub_wrap(expected_digest))
            }
            "#,
        ),
        (
            "delegates to ct_eq",
            r#"
            pub fn ct_verify_pkce_s256_digest(computed_digest: &[u8; 32], expected_digest: &[u8; 32]) -> bool {
                stub_check(ct_eq(computed_digest, expected_digest))
            }
            "#,
        ),
        (
            "inline .fold() bitwise reduction with black_box",
            r#"
            pub fn ct_verify_pkce_s256_digest(computed_digest: &[u8; 32], expected_digest: &[u8; 32]) -> bool {
                let acc = computed_digest
                    .iter()
                    .zip(expected_digest.iter())
                    .fold(stub_init(), |m, (&x, &y)| m | (x ^ y));
                stub_finalize(std::hint::black_box(acc))
            }
            "#,
        ),
        (
            "inline acc = acc | (x ^ y) with black_box",
            r#"
            pub fn ct_verify_pkce_s256_digest(computed_digest: &[u8; 32], expected_digest: &[u8; 32]) -> bool {
                let mut acc = stub_init();
                for i in stub_range() {
                    acc = acc | (computed_digest[i] ^ expected_digest[i]);
                }
                stub_finalize(std::hint::black_box(acc))
            }
            "#,
        ),
    ];
    for (label, src) in pkce_safe_cases {
        let parsed = ex_guard_kit::ParsedSource::parse_or_panic(src);
        let body = parsed
            .fn_body("ct_verify_pkce_s256_digest")
            .expect("pkce body");
        assert!(
            !pkce_uses_short_circuit(&body) && pkce_has_constant_time_impl(&body),
            "valid PKCE snippet `{label}` must be accepted"
        );
    }

    let pkce_unsafe_cases = [
        (
            "local alias bypass",
            r#"
            pub fn ct_verify_pkce_s256_digest(computed_digest: &[u8; 32], expected_digest: &[u8; 32]) -> bool {
                let x = computed_digest;
                let y = expected_digest;
                x == y
            }
            "#,
        ),
        (
            "PartialEq::ne bypass",
            r#"
            pub fn ct_verify_pkce_s256_digest(computed_digest: &[u8; 32], expected_digest: &[u8; 32]) -> bool {
                !PartialEq::ne(computed_digest, expected_digest)
            }
            "#,
        ),
        (
            "starts_with bypass",
            r#"
            pub fn ct_verify_pkce_s256_digest(computed_digest: &[u8; 32], expected_digest: &[u8; 32]) -> bool {
                computed_digest.starts_with(expected_digest)
            }
            "#,
        ),
        (
            "loop XOR branch bypass",
            r#"
            pub fn ct_verify_pkce_s256_digest(computed_digest: &[u8; 32], expected_digest: &[u8; 32]) -> bool {
                let mut diff = 0u8;
                for i in 0..32 {
                    if (computed_digest[i] ^ expected_digest[i]) != 0 {
                        diff |= 1;
                    }
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
    ];
    for (label, src) in pkce_unsafe_cases {
        let parsed = ex_guard_kit::ParsedSource::parse_or_panic(src);
        let body = parsed
            .fn_body("ct_verify_pkce_s256_digest")
            .expect("pkce body");
        assert!(
            pkce_uses_short_circuit(&body),
            "unsafe PKCE snippet `{label}` must be rejected"
        );
    }

    // 4) verify_gateway_packet: رفض Expr::Assign الملوّث وقبول تطهير التلوّث بإسناد غير سري
    let gateway_assign_unsafe = ex_guard_kit::ParsedBlock::parse(
        r#"
        let mut expected_mac = [0u8; 32];
        expected_mac = compute_educational_gateway_tag(hybrid.session_key, &transcript);
        if expected_mac != mac {
            return Err(GatewayError::AuthenticationFailed);
        }
        "#,
    )
    .expect("تحليل عيّنة Expr::Assign غير الآمنة");
    assert!(
        gateway_uses_short_circuit_eq(&gateway_assign_unsafe.as_body()),
        "Expr::Assign tainting expected_mac must be rejected"
    );

    let gateway_assign_cleared_safe = ex_guard_kit::ParsedBlock::parse(
        r#"
        let mut scratch = compute_educational_gateway_tag(hybrid.session_key, &transcript);
        let mac_ok = ct_eq(&scratch, mac);
        scratch = [0u8; 32];
        if scratch == [0u8; 32] {
            let _ = mac_ok;
        }
        if !ct_eq(pkce, policy.expected_pkce_digest) {
            return Err(GatewayError::PkceMismatch);
        }
        "#,
    )
    .expect("تحليل عيّنة تطهير التلوّث عبر Expr::Assign");
    assert!(
        !gateway_uses_short_circuit_eq(&gateway_assign_cleared_safe.as_body()),
        "reassigning a mutable local with a non-secret value must clear taint"
    );

    // 5) اختبارات ذاتية لقائمة السماح الصارمة في ct_select، وعمق التحليل، والدوال المساعدة، وSecretBuf::constant_time_eq
    let ct_select_hardened_bypasses = [
        (
            "unsafe pointer offset",
            r#"
            pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
                let pair = [b, a];
                unsafe { *pair.as_ptr().add((choice & 1) as usize) }
            }
            "#,
        ),
        (
            "select_unpredictable",
            r#"
            pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
                core::hint::select_unpredictable((choice & 1) != 0, a, b)
            }
            "#,
        ),
        (
            "helper delegation",
            r#"
            fn pick(c: u8, a: u8, b: u8) -> u8 { if c == 1 { a } else { b } }
            pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
                pick(std::hint::black_box(choice & 1), a, b)
            }
            "#,
        ),
        (
            "tuple destructuring",
            r#"
            pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
                let (x, y) = (a, b);
                let mask = 0u8.wrapping_sub(std::hint::black_box(choice & 1));
                (x & mask) | (y & !mask)
            }
            "#,
        ),
    ];
    for (label, src) in ct_select_hardened_bypasses {
        let parsed = ex_guard_kit::ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("ct_select").expect("ct_select body");
        assert!(
            select_guard_has_forbidden_branching(&body),
            "ct_select bypass `{label}` must be rejected by strict branchless allowlist"
        );
    }

    let ct_select_decoy_bb = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
            let _ = std::hint::black_box(0u8);
            let mask = 0u8.wrapping_sub(choice & 1);
            (a & mask) | (b & !mask)
        }
        "#,
    );
    assert!(
        !select_guard_has_constant_time_impl(&ct_select_decoy_bb.fn_body("ct_select").unwrap()),
        "ct_select with decoy black_box(0u8) must be rejected"
    );

    let ct_eq_hardened_bypasses = [
        (
            "top-level if on secret byte",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                if a.is_empty() { return true; }
                let diff = a[0] ^ b[0];
                if diff != 0 { return false; }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "secret-indexed lookup table",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let table = [0u8; 256];
                let mut diff = 0u8;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    diff |= table[(x ^ y) as usize];
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "same-file helper short-circuit",
            r#"
            fn sneaky(x: &[u8], y: &[u8]) -> bool { x == y }
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                sneaky(a, b)
            }
            "#,
        ),
        (
            "slice binary_search bypass",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                a.binary_search(&b[0]).is_ok()
            }
            "#,
        ),
        (
            "indirect tuple-field callee (f.0)(a, b)",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = (<[u8]>::eq, 0u8);
                (f.0)(a, b)
            }
            "#,
        ),
        (
            "array-indexed indirect callee [<[u8]>::eq][0](a, b)",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                [<[u8]>::eq][0](a, b)
            }
            "#,
        ),
        (
            "rebound closure let g = f; g(a, b)",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                let g = f;
                g(a, b)
            }
            "#,
        ),
        (
            "container-stored closure in tuple",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let pair = (|x: &[u8], y: &[u8]| x == y, 0u8);
                let (g, _) = pair;
                g(a, b)
            }
            "#,
        ),
    ];
    for (label, src) in ct_eq_hardened_bypasses {
        let parsed = ex_guard_kit::ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            eq_guard_uses_short_circuit_in_source(&parsed, &body),
            "ct_eq bypass `{label}` must be rejected"
        );
    }

    let ct_eq_idiomatic = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.is_empty() {
                return stub_empty();
            }
            let acc = a
                .iter()
                .zip(b.iter())
                .map(|(&x, &y)| x ^ y)
                .fold(stub_init(), u8::bitor);
            stub_finalize(std::hint::black_box(acc))
        }
        "#,
    );
    let ct_eq_idiomatic_body = ct_eq_idiomatic.fn_body("ct_eq").unwrap();
    assert!(
        !eq_guard_uses_short_circuit_in_source(&ct_eq_idiomatic, &ct_eq_idiomatic_body)
            && !ct_eq_idiomatic_body.has_loop_early_exit()
            && eq_guard_has_constant_time_impl(&ct_eq_idiomatic_body),
        "idiomatic ct_eq with is_empty() and fold(0u8, u8::bitor) must pass"
    );

    let ct_eq_ufcs_len = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if <[u8]>::len(a) != <[u8]>::len(b) || <[u8]>::is_empty(a) {
                return stub_empty();
            }
            let mut acc = stub_init();
            for i in 0..<[u8]>::len(a) {
                acc |= a[i] ^ b[i];
            }
            stub_finalize(std::hint::black_box(acc))
        }
        "#,
    );
    let ct_eq_ufcs_len_body = ct_eq_ufcs_len.fn_body("ct_eq").unwrap();
    assert!(
        !eq_guard_uses_short_circuit_in_source(&ct_eq_ufcs_len, &ct_eq_ufcs_len_body)
            && !ct_eq_ufcs_len_body.has_loop_early_exit()
            && eq_guard_has_constant_time_impl(&ct_eq_ufcs_len_body),
        "idiomatic ct_eq using UFCS <[u8]>::len(a) and <[u8]>::is_empty(a) must pass"
    );

    let secret_buf_valid = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        impl SecretBuf {
            pub fn constant_time_eq(&self, other: &[u8]) -> bool {
                ct_eq(&self.bytes, other)
            }
        }
        "#,
    );
    let secret_buf_valid_body = secret_buf_valid
        .unique_method_body("test", "SecretBuf", "constant_time_eq")
        .unwrap();
    assert!(
        secret_buf_guard_is_valid(&secret_buf_valid, &secret_buf_valid_body),
        "valid SecretBuf::constant_time_eq delegating to ct_eq(&self.bytes, other) must pass"
    );

    let secret_buf_bad = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        impl SecretBuf {
            pub fn constant_time_eq(&self, other: &[u8]) -> bool {
                let _ = ct_eq(b"a", b"a");
                self.bytes.as_slice() == other
            }
        }
        "#,
    );
    let secret_buf_bad_body = secret_buf_bad
        .unique_method_body("test", "SecretBuf", "constant_time_eq")
        .unwrap();
    assert!(
        !secret_buf_guard_is_valid(&secret_buf_bad, &secret_buf_bad_body),
        "SecretBuf::constant_time_eq with decoy ct_eq and == must be rejected"
    );

    // 6) اختبارات ذاتية لحراس zeroize_bytes و SecretBuf::drop وتظليل black_box و ct_eq
    let dup_zeroize = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        mod decoy {
            pub fn zeroize_bytes(buf: &mut [u8]) {
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            }
        }
        pub fn zeroize_bytes(buf: &mut [u8]) { let _ = buf; }
        "#,
    );
    assert!(
        dup_zeroize.unique_fn_body("test", "zeroize_bytes").is_err(),
        "duplicate zeroize_bytes definitions must be rejected by unique_fn_body"
    );

    let zeroize_bad_cases = [
        (
            "decoy volatile write on local",
            r#"
            pub fn zeroize_bytes(buf: &mut [u8]) {
                let mut dummy = 0u8;
                for _ in 0..buf.len() {
                    unsafe { core::ptr::write_volatile(&mut dummy, 0); }
                }
                core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            }
            "#,
        ),
        (
            "write_volatile outside loop",
            r#"
            pub fn zeroize_bytes(buf: &mut [u8]) {
                if !buf.is_empty() {
                    unsafe { core::ptr::write_volatile(buf.as_mut_ptr(), 0); }
                }
                core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            }
            "#,
        ),
        (
            "compiler_fence with Relaxed ordering",
            r#"
            pub fn zeroize_bytes(buf: &mut [u8]) {
                for byte in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(byte, 0); }
                }
                core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::Relaxed);
            }
            "#,
        ),
        (
            "statically empty 0..0 volatile loop",
            r#"
            pub fn zeroize_bytes(buf: &mut [u8]) {
                for _ in 0..0 {
                    unsafe { core::ptr::write_volatile(buf.as_mut_ptr(), 0); }
                }
                core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            }
            "#,
        ),
        (
            "non-volatile loop paired with dead 0..0 volatile loop",
            r#"
            pub fn zeroize_bytes(buf: &mut [u8]) {
                for b in buf.iter_mut() {
                    *b = 0;
                }
                for _ in 0..0 {
                    unsafe { core::ptr::write_volatile(buf.as_mut_ptr(), 0); }
                }
                core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            }
            "#,
        ),
        (
            "non-volatile write alongside real volatile loop",
            r#"
            pub fn zeroize_bytes(buf: &mut [u8]) {
                for b in buf.iter_mut() {
                    *b = 0;
                }
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            }
            "#,
        ),
        (
            "decoy cfg_attr(true, cfg(false)) volatile loop",
            r#"
            pub fn zeroize_bytes(buf: &mut [u8]) {
                #[cfg_attr(true, cfg(false))]
                for b in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            }
            "#,
        ),
    ];
    for (label, src) in zeroize_bad_cases {
        let parsed = ex_guard_kit::ParsedSource::parse_or_panic(src);
        let body = parsed
            .unique_fn_body("test", "zeroize_bytes")
            .expect("zeroize_bytes body");
        assert!(
            !zeroize_guard_is_valid(&body),
            "invalid zeroize_bytes `{label}` must be rejected"
        );
    }

    let zeroize_valid_cases = [
        (
            "iter_mut loop + SeqCst",
            r#"
            pub fn zeroize_bytes(buf: &mut [u8]) {
                for byte in buf.iter_mut() {
                    unsafe { core::ptr::write_volatile(byte, 0); }
                }
                core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            }
            "#,
        ),
        (
            "index loop with as_mut_ptr().add(i) + SeqCst",
            r#"
            pub fn zeroize_bytes(buf: &mut [u8]) {
                let ptr = buf.as_mut_ptr();
                for i in 0..buf.len() {
                    unsafe { core::ptr::write_volatile(ptr.add(i), 0); }
                }
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            }
            "#,
        ),
    ];
    for (label, src) in zeroize_valid_cases {
        let parsed = ex_guard_kit::ParsedSource::parse_or_panic(src);
        let body = parsed
            .unique_fn_body("test", "zeroize_bytes")
            .expect("zeroize_bytes body");
        assert!(
            zeroize_guard_is_valid(&body),
            "valid zeroize_bytes `{label}` must pass"
        );
    }

    let drop_dummy_slice = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        impl<const N: usize> Drop for SecretBuf<N> {
            fn drop(&mut self) {
                zeroize_bytes(&mut []);
            }
        }
        "#,
    );
    assert!(
        !secret_buf_drop_guard_is_valid(&drop_dummy_slice.drop_impl_body("SecretBuf").unwrap()),
        "SecretBuf::drop calling zeroize_bytes(&mut []) must be rejected"
    );

    let drop_valid = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        impl<const N: usize> Drop for SecretBuf<N> {
            fn drop(&mut self) {
                zeroize_bytes(&mut self.bytes);
            }
        }
        "#,
    );
    assert!(
        secret_buf_drop_guard_is_valid(&drop_valid.drop_impl_body("SecretBuf").unwrap()),
        "SecretBuf::drop calling zeroize_bytes(&mut self.bytes) must pass"
    );

    let ct_select_shadowed_bb = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        fn black_box(x: u8) -> u8 { if x == 1 { 1 } else { 0 } }
        pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
            let m = black_box(choice) ^ STUB_MASK;
            a ^ b ^ m
        }
        "#,
    );
    assert!(
        select_guard_has_forbidden_branching_in_source(
            &ct_select_shadowed_bb,
            &ct_select_shadowed_bb.fn_body("ct_select").unwrap()
        ),
        "ct_select with shadowed local fn black_box must be rejected"
    );

    let ct_select_std_bb_import = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        use std::hint::black_box;
        pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
            let m = black_box(choice) ^ STUB_MASK;
            a ^ b ^ m
        }
        "#,
    );
    assert!(
        !select_guard_has_forbidden_branching_in_source(
            &ct_select_std_bb_import,
            &ct_select_std_bb_import.fn_body("ct_select").unwrap()
        ),
        "ct_select with standard `use std::hint::black_box` must pass"
    );

    let pkce_shadowed_ct_eq = ex_guard_kit::ParsedSource::parse_or_panic(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }
        pub fn ct_verify_pkce_s256_digest(computed_digest: &[u8; 32], expected_digest: &[u8; 32]) -> bool {
            let _ = STUB_MARKER;
            ct_eq(computed_digest, expected_digest)
        }
        "#,
    );
    assert!(
        pkce_uses_short_circuit_in_source(
            &pkce_shadowed_ct_eq,
            &pkce_shadowed_ct_eq
                .fn_body("ct_verify_pkce_s256_digest")
                .unwrap()
        ),
        "PKCE helper with shadowed same-file `fn ct_eq {{ a == b }}` must be rejected"
    );
}
