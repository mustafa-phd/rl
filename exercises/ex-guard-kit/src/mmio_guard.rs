//! حراس AST الموحّدة لسجلات العتاد المتطايرة (`VolatileReg` / `MMIO`) في المستوى 10.
//!
//! تُستدعى هذه الدوال من اختبارات وحدة `exercises/ex-10-nostd-mmio/src/mmio.rs`
//! بينما تُختبَر مقاومة التحايل عليها في `exercises/ex-guard-kit/tests/` حتى يظلّ
//! المختبر الابتدائي غير المحلول يُسجّل `0 passed` تحت `verify_starter_tests_fail`.

use crate::ParsedSource;

/// يتحقق من أن `VolatileReg::read` و`VolatileReg::write` تنفّذان وصولًا متطايرًا حقيقيًا
/// (`read_volatile`/`write_volatile`) داخل كتلة `unsafe { ... }` صريحة دون تظليل محلي
/// أو تفرّع/حلقة، ومع تدفّق أصل المؤشّر الصارم من `self` (ورفض `*ptr` و`&local`/`&mut local`).
pub fn verify_volatile_read_write_guard(
    file_label: &str,
    parsed: &ParsedSource,
) -> Result<(), String> {
    if !parsed.fn_bodies("read_volatile").is_empty()
        || !parsed.fn_bodies("write_volatile").is_empty()
    {
        return Err(
            "انتهاك التظليل: يُمنع تعريف دالة محلية باسم `read_volatile` أو `write_volatile` في `src/mmio.rs`؛ استدعِ `core::ptr::read_volatile` و`core::ptr::write_volatile` (أو أساليب المؤشر) مباشرةً."
                .to_string(),
        );
    }
    let use_aliases = parsed.use_aliases();
    if use_aliases.contains_key("read_volatile") || use_aliases.contains_key("write_volatile") {
        return Err(
            "انتهاك التظليل: يُمنع إعادة تسمية استيراد (`use ... as`) باسم `read_volatile` أو `write_volatile` في `src/mmio.rs`؛ استدعِ `core::ptr::read_volatile` و`core::ptr::write_volatile` (أو أساليب المؤشر) مباشرةً."
                .to_string(),
        );
    }

    if parsed.has_const_or_static_item("read_volatile")
        || parsed.has_const_or_static_item("write_volatile")
    {
        return Err(
            "انتهاك التظليل: يُمنع تعريف ثابت (`const`) أو متغير ساكن (`static`) باسم `read_volatile` أو `write_volatile` في `src/mmio.rs`؛ استدعِ `core::ptr::read_volatile` و`core::ptr::write_volatile` (أو أساليب المؤشر) مباشرةً."
                .to_string(),
        );
    }

    let core_ptr_aliases = parsed.use_aliases_for_path(&["core", "ptr"]);
    let has_core_ptr_glob = parsed.has_use_glob(&["core", "ptr"]);

    let read_body = parsed.unique_fn_body(file_label, "read")?;
    if read_body.has_local_binding("read_volatile") || read_body.has_local_binding("write_volatile")
    {
        return Err(
            "انتهاك التظليل: يُمنع ربط متغير أو إغلاق محلي باسم `read_volatile` أو `write_volatile` داخل `VolatileReg::read`."
                .to_string(),
        );
    }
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
    if !read_body.contains_call_in_unsafe_block("read_volatile") {
        return Err(
            "انتهاك MMIO: يجب أن تستدعي `VolatileReg::read` الدالة `read_volatile(...)` داخل كتلة `unsafe { ... }` صريحة بدل فك المرجعية الخام."
                .to_string(),
        );
    }
    if read_body.has_branch() || read_body.has_loop() {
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
    if write_body.has_local_binding("write_volatile")
        || write_body.has_local_binding("read_volatile")
    {
        return Err(
            "انتهاك التظليل: يُمنع ربط متغير أو إغلاق محلي باسم `write_volatile` أو `read_volatile` داخل `VolatileReg::write`."
                .to_string(),
        );
    }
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
    if !write_body.contains_call_in_unsafe_block("write_volatile") {
        return Err(
            "انتهاك MMIO: يجب أن تستدعي `VolatileReg::write` الدالة `write_volatile(...)` داخل كتلة `unsafe { ... }` صريحة بدل الكتابة غير المتطايرة."
                .to_string(),
        );
    }
    if write_body.has_branch() || write_body.has_loop() {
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
    if !parsed.fn_bodies("spin_loop").is_empty() {
        return Err(
            "انتهاك التظليل: يُمنع تعريف دالة محلية باسم `spin_loop` في `src/mmio.rs`؛ استدعِ `core::hint::spin_loop()` مباشرةً."
                .to_string(),
        );
    }
    if parsed.use_aliases().contains_key("spin_loop") {
        return Err(
            "انتهاك التظليل: يُمنع إعادة تسمية استيراد (`use ... as`) باسم `spin_loop` في `src/mmio.rs`؛ استدعِ `core::hint::spin_loop()` مباشرةً."
                .to_string(),
        );
    }
    if parsed.has_const_or_static_item("spin_loop") {
        return Err(
            "انتهاك التظليل: يُمنع تعريف ثابت (`const`) أو متغير ساكن (`static`) باسم `spin_loop` في `src/mmio.rs`؛ استدعِ `core::hint::spin_loop()` مباشرةً."
                .to_string(),
        );
    }
    let body = parsed.unique_fn_body(file_label, "wait_ready")?;
    if body.has_local_binding("spin_loop") {
        return Err(
            "انتهاك التظليل: يُمنع ربط متغير أو إغلاق محلي باسم `spin_loop` داخل `VolatileReg::wait_ready`."
                .to_string(),
        );
    }
    if body.has_unsafe_block() || body.is_unsafe_fn() {
        return Err(
            "انتهاك عزل `unsafe`: يُمنع استخدام `unsafe` مباشرةً داخل `VolatileReg::wait_ready`؛ فوّض القراءة المتطايرة إلى `self.read()`."
                .to_string(),
        );
    }
    if !body.contains_reachable_call_in_loop("read") {
        return Err(
            "انتهاك MMIO: يجب أن تستدعي `VolatileReg::wait_ready` الدالة `self.read()` داخل حلقة استطلاع نشطة وقابلة للوصول."
                .to_string(),
        );
    }
    if !body.contains_reachable_call_in_loop("spin_loop") {
        return Err(
            "انتهاك الانتظار النشط: يجب استدعاء `core::hint::spin_loop()` داخل حلقة نشطة وقابلة للوصول في `VolatileReg::wait_ready` (وليس داخل فرع ميت مثل `if false` أو خارج الحلقة)."
                .to_string(),
        );
    }
    if !body.contains_all_reachable_calls_in_same_loop(&["read", "spin_loop"]) {
        return Err(
            "انتهاك الانتظار النشط: يجب أن تستدعي `VolatileReg::wait_ready` كلًا من `self.read()` و`core::hint::spin_loop()` داخل نفس الحلقة النشطة القابلة للوصول (وليس في حلقتين منفصلتين)."
                .to_string(),
        );
    }
    Ok(())
}
