//! حراس AST الموحّدة لسجلات العتاد المتطايرة (`VolatileReg` / `MMIO`) في المستوى 10.
//!
//! تُستدعى هذه الدوال من اختبارات وحدة `exercises/ex-10-nostd-mmio/src/mmio.rs`
//! بينما تُختبَر مقاومة التحايل عليها في `exercises/ex-guard-kit/tests/` حتى يظلّ
//! المختبر الابتدائي غير المحلول يُسجّل `0 passed` تحت `verify_starter_tests_fail`.

use crate::ParsedSource;
use crate::ast::{FnBody, visit_prod_items};

fn token_stream_emits_shadow_item(tokens: proc_macro2::TokenStream, symbols: &[&str]) -> bool {
    let trees: Vec<proc_macro2::TokenTree> = tokens.into_iter().collect();
    for (idx, tt) in trees.iter().enumerate() {
        match tt {
            proc_macro2::TokenTree::Group(g) => {
                if token_stream_emits_shadow_item(g.stream(), symbols) {
                    return true;
                }
            }
            proc_macro2::TokenTree::Ident(id) => {
                let kw = id.to_string();
                if matches!(kw.as_str(), "fn" | "struct" | "const" | "static")
                    && let Some(proc_macro2::TokenTree::Ident(next_id)) = trees.get(idx + 1)
                    && symbols.iter().any(|&sym| next_id == sym)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn parsed_has_type_or_macro_shadow(parsed: &ParsedSource, symbols: &[&str]) -> bool {
    let mut found = false;
    visit_prod_items(&parsed.file().items, &mut |item| {
        if found {
            return;
        }
        match item {
            syn::Item::Struct(st) if symbols.iter().any(|&sym| st.ident == sym) => {
                found = true;
            }
            syn::Item::Enum(en)
                if en
                    .variants
                    .iter()
                    .any(|v| symbols.iter().any(|&sym| v.ident == sym)) =>
            {
                found = true;
            }
            syn::Item::Macro(mac) => {
                let name_matches = mac
                    .ident
                    .as_ref()
                    .is_some_and(|id| symbols.iter().any(|&sym| id == sym));
                if name_matches || token_stream_emits_shadow_item(mac.mac.tokens.clone(), symbols) {
                    found = true;
                }
            }
            _ => {}
        }
    });
    found
}

pub(crate) fn check_mmio_symbol_shadowing(
    parsed: &ParsedSource,
    file_label: &str,
    symbols: &[&str],
    guidance: &str,
) -> Result<(), String> {
    if symbols.iter().any(|&sym| !parsed.fn_bodies(sym).is_empty()) {
        return Err(format!(
            "انتهاك التظليل: يُمنع تعريف دالة محلية باسم `{}` في `{file_label}`؛ {guidance}",
            symbols.join("` أو `")
        ));
    }
    let use_aliases = parsed.use_aliases();
    if symbols.iter().any(|&sym| use_aliases.contains_key(sym)) {
        return Err(format!(
            "انتهاك التظليل: يُمنع إعادة تسمية استيراد (`use ... as`) باسم `{}` في `{file_label}`؛ {guidance}",
            symbols.join("` أو `")
        ));
    }
    if symbols
        .iter()
        .any(|&sym| parsed.has_const_or_static_item(sym))
    {
        return Err(format!(
            "انتهاك التظليل: يُمنع تعريف ثابت (`const`) أو متغير ساكن (`static`) باسم `{}` في `{file_label}`؛ {guidance}",
            symbols.join("` أو `")
        ));
    }
    if parsed_has_type_or_macro_shadow(parsed, symbols) {
        return Err(format!(
            "انتهاك التظليل: يُمنع تعريف بنية أو متغير تعداد أو ماكرو (`macro_rules!`) يظلّل `{}` في `{file_label}`؛ {guidance}",
            symbols.join("` أو `")
        ));
    }
    Ok(())
}

pub(crate) fn check_fn_local_shadowing(
    body: &FnBody<'_>,
    fn_label: &str,
    symbols: &[&str],
) -> Result<(), String> {
    if symbols.iter().any(|&sym| body.has_local_binding(sym)) {
        return Err(format!(
            "انتهاك التظليل: يُمنع ربط متغير أو إغلاق محلي باسم `{}` داخل `{fn_label}`.",
            symbols.join("` أو `")
        ));
    }
    Ok(())
}

/// يتحقق من أن `VolatileReg::read` و`VolatileReg::write` تنفّذان وصولًا متطايرًا حقيقيًا
/// (`read_volatile`/`write_volatile`) داخل كتلة `unsafe { ... }` صريحة دون تظليل محلي
/// أو تفرّع/حلقة، ومع تدفّق أصل المؤشّر الصارم من `self` (ورفض `*ptr` و`&local`/`&mut local`).
pub fn verify_volatile_read_write_guard(
    file_label: &str,
    parsed: &ParsedSource,
) -> Result<(), String> {
    check_mmio_symbol_shadowing(
        parsed,
        file_label,
        &["read_volatile", "write_volatile"],
        "استدعِ `core::ptr::read_volatile` و`core::ptr::write_volatile` (أو أساليب المؤشر) مباشرةً.",
    )?;

    let core_ptr_aliases = parsed.use_aliases_for_path(&["core", "ptr"]);
    let has_core_ptr_glob = parsed.has_use_glob(&["core", "ptr"]);

    let read_body = parsed.unique_fn_body(file_label, "read")?;
    check_fn_local_shadowing(
        &read_body,
        "VolatileReg::read",
        &["read_volatile", "write_volatile"],
    )?;
    let uses_core_ptr_read = read_body.contains_method_call("read_volatile")
        || read_body.contains_path(&["core", "ptr", "read_volatile"])
        || parsed.has_use_path(&["core", "ptr", "read_volatile"])
        || has_core_ptr_glob
        || core_ptr_aliases
            .iter()
            .any(|alias| read_body.contains_path(&[alias.as_str(), "read_volatile"]));
    if !uses_core_ptr_read {
        return Err(
            "انتهاك مسار الوصول المتطاير: يجب أن تستدعي `VolatileReg::read` الدالة `core::ptr::read_volatile` أو أسلوب المؤشر `.read_volatile()`."
                .to_string(),
        );
    }
    if !read_body.contains_call_in_unsafe_block_in_source(parsed, "read_volatile") {
        return Err(
            "انتهاك MMIO: يجب أن تستدعي `VolatileReg::read` الدالة `read_volatile(...)` داخل كتلة `unsafe { ... }` صريحة بدل فك المرجعية الخام."
                .to_string(),
        );
    }
    if !read_body.has_only_diverging_preconditions_in_source(parsed, "read_volatile") {
        return Err(
            "انتهاك مسار التنفيذ: يُمنع إخفاء `read_volatile` خلف تفرّع شرطي أو حلقة داخل `VolatileReg::read`."
                .to_string(),
        );
    }
    if !read_body.has_unsafe_call_with_all_tainted_args_in_source(
        parsed,
        &["read_volatile"],
        &[&["self"]],
    ) {
        return Err(
            "انتهاك تدفّق MMIO: يجب أن يتدفّق مؤشّر السجل المشتق من `self` مباشرةً إلى استدعاء `read_volatile` داخل كتلة `unsafe { ... }` في `VolatileReg::read` دون فك مرجعية خام `*ptr` أو تهريب عبر `&local`."
                .to_string(),
        );
    }

    let write_body = parsed.unique_fn_body(file_label, "write")?;
    check_fn_local_shadowing(
        &write_body,
        "VolatileReg::write",
        &["write_volatile", "read_volatile"],
    )?;
    let uses_core_ptr_write = write_body.contains_method_call("write_volatile")
        || write_body.contains_path(&["core", "ptr", "write_volatile"])
        || parsed.has_use_path(&["core", "ptr", "write_volatile"])
        || has_core_ptr_glob
        || core_ptr_aliases
            .iter()
            .any(|alias| write_body.contains_path(&[alias.as_str(), "write_volatile"]));
    if !uses_core_ptr_write {
        return Err(
            "انتهاك مسار الوصول المتطاير: يجب أن تستدعي `VolatileReg::write` الدالة `core::ptr::write_volatile` أو أسلوب المؤشر `.write_volatile()`."
                .to_string(),
        );
    }
    if !write_body.contains_call_in_unsafe_block_in_source(parsed, "write_volatile") {
        return Err(
            "انتهاك MMIO: يجب أن تستدعي `VolatileReg::write` الدالة `write_volatile(...)` داخل كتلة `unsafe { ... }` صريحة بدل الكتابة غير المتطايرة."
                .to_string(),
        );
    }
    if !write_body.has_only_diverging_preconditions_in_source(parsed, "write_volatile") {
        return Err(
            "انتهاك مسار التنفيذ: يُمنع إخفاء `write_volatile` خلف تفرّع شرطي أو حلقة داخل `VolatileReg::write`."
                .to_string(),
        );
    }
    let write_params = write_body.param_names();
    let Some(val_param) = write_params.first().map(String::as_str) else {
        return Err(
            "انتهاك تدفّق MMIO: يجب أن تستقبل `VolatileReg::write` قيمة مُسمّاة لتمريرها إلى `write_volatile` داخل كتلة `unsafe { ... }`."
                .to_string(),
        );
    };
    if !write_body.has_unsafe_call_with_all_tainted_args_in_source(
        parsed,
        &["write_volatile"],
        &[&["self"], &[val_param]],
    ) {
        return Err(
            "انتهاك تدفّق MMIO: يجب أن يتدفّق مؤشّر السجل المشتق من `self` والقيمة `val` معًا إلى استدعاء `write_volatile` واحد داخل كتلة `unsafe { ... }` في `VolatileReg::write` دون فك مرجعية خام `*ptr` أو تهريب عبر `&mut local`."
                .to_string(),
        );
    }

    Ok(())
}

/// يتحقق من أن `VolatileReg::wait_ready` تفوّض القراءة إلى `self.read()` وتستدعي
/// `core::hint::spin_loop()` داخل حلقة نشطة قابلة للوصول (خارج الفروع الميتة مثل `if false`)
/// دون تظليل محلي أو استخدام `unsafe` مباشر.
pub fn verify_volatile_wait_ready_guard(
    file_label: &str,
    parsed: &ParsedSource,
) -> Result<(), String> {
    check_mmio_symbol_shadowing(
        parsed,
        file_label,
        &["spin_loop"],
        "استدعِ `core::hint::spin_loop()` مباشرةً.",
    )?;
    let body = parsed.unique_fn_body(file_label, "wait_ready")?;
    check_fn_local_shadowing(&body, "VolatileReg::wait_ready", &["spin_loop"])?;
    if body.has_unsafe_block() || body.is_unsafe_fn() {
        return Err(
            "انتهاك عزل `unsafe`: يُمنع استخدام `unsafe` مباشرةً داخل `VolatileReg::wait_ready`؛ فوّض القراءة المتطايرة إلى `self.read()`."
                .to_string(),
        );
    }
    let core_hint_aliases = parsed.use_aliases_for_path(&["core", "hint"]);
    let std_hint_aliases = parsed.use_aliases_for_path(&["std", "hint"]);
    let spin_loop_aliases = parsed.use_aliases_for_path(&["core", "hint", "spin_loop"]);
    let std_spin_loop_aliases = parsed.use_aliases_for_path(&["std", "hint", "spin_loop"]);
    let uses_core_hint_spin_loop = body.contains_path(&["core", "hint", "spin_loop"])
        || body.contains_path(&["std", "hint", "spin_loop"])
        || parsed.has_use_path(&["core", "hint", "spin_loop"])
        || parsed.has_use_path(&["std", "hint", "spin_loop"])
        || parsed.has_use_glob(&["core", "hint"])
        || parsed.has_use_glob(&["std", "hint"])
        || core_hint_aliases
            .iter()
            .chain(std_hint_aliases.iter())
            .any(|alias| body.contains_path(&[alias.as_str(), "spin_loop"]))
        || spin_loop_aliases
            .iter()
            .chain(std_spin_loop_aliases.iter())
            .any(|alias| body.contains_call(alias));
    if !uses_core_hint_spin_loop {
        return Err(
            "انتهاك مصدر الانتظار النشط: يجب أن تستدعي `VolatileReg::wait_ready` الدالة `core::hint::spin_loop()` (أو اسمًا مستعارًا من `core::hint::spin_loop`)."
                .to_string(),
        );
    }
    if !body.contains_reachable_call_in_loop_in_source(parsed, "read") {
        return Err(
            "انتهاك MMIO: يجب أن تستدعي `VolatileReg::wait_ready` الدالة `self.read()` داخل حلقة استطلاع نشطة وقابلة للوصول."
                .to_string(),
        );
    }
    if !body.contains_reachable_call_in_loop_in_source(parsed, "spin_loop") {
        return Err(
            "انتهاك الانتظار النشط: يجب استدعاء `core::hint::spin_loop()` داخل حلقة نشطة وقابلة للوصول في `VolatileReg::wait_ready` (وليس داخل فرع ميت مثل `if false` أو خارج الحلقة)."
                .to_string(),
        );
    }
    if !body.contains_all_reachable_calls_in_same_loop_in_source(parsed, &["read", "spin_loop"]) {
        return Err(
            "انتهاك الانتظار النشط: يجب أن تستدعي `VolatileReg::wait_ready` كلًا من `self.read()` و`core::hint::spin_loop()` داخل نفس الحلقة النشطة القابلة للوصول (وليس في حلقتين منفصلتين)."
                .to_string(),
        );
    }
    Ok(())
}
