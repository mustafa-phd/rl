//! دوال بناء إضافية لعقود `DrillContract` ومساعد `assert_guard_rejects_bypasses`.

use super::*;

impl DrillContract {
    /// يفرض أن تكون الدالة الوحيدة `fn_name` معرّفة بـ `unsafe fn`.
    #[must_use]
    pub fn require_unsafe_fn(mut self, fn_name: &'static str) -> Self {
        self.rules.push(ContractRule::RequireUnsafeFn { fn_name });
        self
    }

    /// يفرض وجود استدعاءات الدوال/الأساليب `callees` داخل الدالة الوحيدة `fn_name`.
    #[must_use]
    pub fn require_fn_calls(mut self, fn_name: &'static str, callees: &[&'static str]) -> Self {
        self.rules.push(ContractRule::RequireFnCalls {
            fn_name,
            callees: callees.to_vec(),
        });
        self
    }

    /// يفرض وجود استدعاءات الماكرو `macros` داخل الدالة الوحيدة `fn_name`.
    #[must_use]
    pub fn require_fn_macro_calls(
        mut self,
        fn_name: &'static str,
        macros: &[&'static str],
    ) -> Self {
        self.rules.push(ContractRule::RequireFnMacroCalls {
            fn_name,
            macros: macros.to_vec(),
        });
        self
    }

    /// يحظر استدعاء الدالة/الأسلوب `callee` في أي موضع إنتاجي داخل ملف التدريب.
    #[must_use]
    pub fn forbid_call(mut self, callee: &'static str) -> Self {
        self.rules.push(ContractRule::ForbidCall { callee });
        self
    }

    /// يحظر استدعاء الدالة/الأسلوب `callee` داخل الدالة الوحيدة `fn_name`.
    #[must_use]
    pub fn forbid_call_in_fn(mut self, fn_name: &'static str, callee: &'static str) -> Self {
        self.rules
            .push(ContractRule::ForbidCallInFn { fn_name, callee });
        self
    }

    /// يفرض وجود تعريف تعداد `enum <enum_name>` يحتوي جميع المتغيرات `variants`.
    #[must_use]
    pub fn require_enum_variants(
        mut self,
        enum_name: &'static str,
        variants: &[&'static str],
    ) -> Self {
        self.rules.push(ContractRule::EnumVariants {
            enum_name,
            variants: variants.to_vec(),
        });
        self
    }

    /// يحظر وجود أي ذراع شاملة (`_` أو ربط عام) في تعابير `match`.
    #[must_use]
    pub fn forbid_wildcard_match_arms(mut self) -> Self {
        self.rules.push(ContractRule::ForbidWildcardMatchArms);
        self
    }

    /// يحظر استخدام عنصر `static` أو مدة صلاحية `'static`.
    #[must_use]
    pub fn forbid_static_or_static_lifetime(mut self) -> Self {
        self.rules.push(ContractRule::ForbidStaticOrStaticLifetime);
        self
    }

    /// يفرض أن تستهلك الدالة الوحيدة `fn_name` معاملًا مملوكًا من النوع `type_name`
    /// ويحظر تمريره كمرجع (`&T` أو `&mut T`).
    #[must_use]
    pub fn require_param_owned_type(
        mut self,
        fn_name: &'static str,
        type_name: &'static str,
    ) -> Self {
        self.rules
            .push(ContractRule::RequireParamOwnedType { fn_name, type_name });
        self
    }

    /// يفرض وجود سمة `#[repr(<repr_attr>)]` على جميع تعريفات `struct <struct_name>`.
    #[must_use]
    pub fn require_struct_repr(
        mut self,
        struct_name: &'static str,
        repr_attr: &'static str,
    ) -> Self {
        self.rules.push(ContractRule::StructRepr {
            struct_name,
            repr_attr,
        });
        self
    }

    /// يفرض أن تكون جميع حقول `struct <struct_name>` خاصة تمامًا مع وجود `required_fields`.
    #[must_use]
    pub fn require_all_fields_private(
        mut self,
        struct_name: &'static str,
        required_fields: &[&'static str],
    ) -> Self {
        self.rules.push(ContractRule::AllFieldsPrivate {
            struct_name,
            required_fields: required_fields.to_vec(),
        });
        self
    }

    /// يفرض عزل جميع تعريفات `struct <struct_name>` داخل وحدة متداخلة (`mod`).
    #[must_use]
    pub fn require_encapsulated_in_mod(mut self, struct_name: &'static str) -> Self {
        self.rules
            .push(ContractRule::EncapsulatedInMod { struct_name });
        self
    }

    /// يفرض أن تحتوي جميع تعريفات `struct <struct_name>` حقلًا يشير نوعه إلى `ident`.
    #[must_use]
    pub fn require_field_type_ident(
        mut self,
        struct_name: &'static str,
        ident: &'static str,
    ) -> Self {
        self.rules
            .push(ContractRule::FieldTypeIdent { struct_name, ident });
        self
    }

    /// يحظر اشتقاق أو تطبيق السمة `trait_name` على النوع `type_name` (مع السماح بها على الأنواع المساعدة).
    #[must_use]
    pub fn forbid_trait_on_type(
        mut self,
        type_name: &'static str,
        trait_name: &'static str,
    ) -> Self {
        self.rules.push(ContractRule::ForbidTraitOnType {
            type_name,
            trait_name,
        });
        self
    }

    /// يفعّل فحص توثيق `// SAFETY:` التلقائي لجميع كتل `unsafe { ... }` في ملف التدريب.
    #[cfg(feature = "safety")]
    #[must_use]
    pub fn require_unsafe_safety_comments(mut self) -> Self {
        self.check_safety_comments = true;
        self
    }

    /// يفرض وجود كتلة `unsafe { ... }` داخل الدالة `fn_name` ويفعّل تلقائيًا
    /// فحص تعليقات `// SAFETY:` عبر `check_safety_comments_for_parsed`.
    #[cfg(all(feature = "safety", feature = "taint"))]
    #[must_use]
    pub fn require_unsafe_in_fn(mut self, fn_name: &'static str) -> Self {
        self.check_safety_comments = true;
        self.rules
            .push(ContractRule::RequireUnsafeBlockInFn { fn_name });
        self
    }

    /// يفرض استدعاء `callee` فعليًا داخل كتلة `unsafe { ... }` صريحة ضمن الدالة الوحيدة `fn_name`
    /// (لإحباط كتل `unsafe {}` التمويهية المنفصلة عن الاستدعاء) ويفعّل تلقائيًا فحص تعليقات `// SAFETY:`.
    #[cfg(all(feature = "safety", feature = "taint"))]
    #[must_use]
    pub fn require_call_in_unsafe_block(
        mut self,
        fn_name: &'static str,
        callee: &'static str,
    ) -> Self {
        self.check_safety_comments = true;
        self.rules
            .push(ContractRule::RequireCallInUnsafeBlock { fn_name, callee });
        self
    }

    /// يفرض أن تستدعي `fn_name` الوصول المتطاير الحقيقي (`core::ptr::read_volatile`/`write_volatile`
    /// أو أساليب المؤشر) داخل كتلة `unsafe` بلا تفرّع/حلقة وبلا تظليل محلي مع تدفّق المعاملات المسمّاة.
    #[cfg(feature = "mmio-guard")]
    #[must_use]
    pub fn require_volatile_mmio_fn(
        mut self,
        fn_name: &'static str,
        intrinsic: &'static str,
        required_tainted_params: usize,
    ) -> Self {
        self.check_safety_comments = true;
        self.rules.push(ContractRule::RequireCallInUnsafeBlock {
            fn_name,
            callee: intrinsic,
        });
        self.rules.push(ContractRule::RequireVolatileMmioFn {
            fn_name,
            intrinsic,
            required_tainted_params,
        });
        self
    }

    // security-drift-lint: allow(ct_helpers)
    /// يفرض تنفيذ مقارنة ثابتة الزمن (`^`/`|` + `black_box`) بلا اختصار قصير الدائرة أو خروج مبكر.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_ct_eq_fn(mut self, fn_name: &'static str) -> Self {
        self.rules.push(ContractRule::RequireCtEqFn { fn_name });
        self
    }

    // security-drift-lint: allow(ct_helpers)
    /// يفرض تفويض أسلوب مقارنة ثابتة الزمن إلى `delegate_fn` بتمرير `self` والوسيط أو تنفيذًا بتّيًا ثابت الزمن.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_ct_eq_method(
        mut self,
        type_name: &'static str,
        method_name: &'static str,
        delegate_fn: &'static str,
    ) -> Self {
        self.rules.push(ContractRule::RequireCtEqMethod {
            type_name,
            method_name,
            delegate_fn,
        });
        self
    }

    /// يفرض تنفيذ اختيار عدد صحيح ثابت الزمن بلا تفرّع أو `unsafe` مع قناع بتّي و`black_box`.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_branchless_ct_select(mut self, fn_name: &'static str) -> Self {
        self.rules
            .push(ContractRule::RequireBranchlessCtSelect { fn_name });
        self
    }

    /// يفرض التصفير المتطاير داخل حلقة مع `compiler_fence(Ordering::SeqCst)` وحظر `.fill(0)`.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_volatile_zeroize_fn(
        mut self,
        fn_name: &'static str,
        buf_param: &'static str,
    ) -> Self {
        self.rules
            .push(ContractRule::RequireVolatileZeroizeFn { fn_name, buf_param });
        self
    }

    /// يفرض تنفيذ `Drop` على `type_name` بتمرير `self` إلى `zeroize_fn` وحظر `.fill(0)` و`panicking()`.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_zeroize_drop_impl(
        mut self,
        type_name: &'static str,
        zeroize_fn: &'static str,
    ) -> Self {
        self.rules.push(ContractRule::RequireZeroizeDropImpl {
            type_name,
            zeroize_fn,
        });
        self
    }

    /// يفرض مقارنة `PKCE` ثابتة الزمن عبر أحد المساعدين المسموحين أو تراكم بتّي ثابت الزمن.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_pkce_ct_fn(
        mut self,
        fn_name: &'static str,
        allowed_ct_helpers: &[&'static str],
    ) -> Self {
        self.rules.push(ContractRule::RequirePkceCtFn {
            fn_name,
            allowed_ct_helpers: allowed_ct_helpers.to_vec(),
        });
        self
    }

    /// يفرض حساب طول `PAE` بأمان ضد الفيضان والتخصيص المسبق للـ `Vec`.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_pae_overflow_guard(mut self, fn_name: &'static str) -> Self {
        self.rules
            .push(ContractRule::RequirePaeOverflowGuard { fn_name });
        self
    }

    /// يفرض تدفّق وسم `MAC` وبصمة `PKCE` إلى دوال المقارنة ثابتة الزمن بلا مقارنات قصيرة الدائرة.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_gateway_ct_flows(
        mut self,
        fn_name: &'static str,
        mac_producer: &'static str,
        pkce_field: &'static str,
    ) -> Self {
        self.rules.push(ContractRule::RequireGatewayCtFlows {
            fn_name,
            mac_producer,
            pkce_field,
        });
        self
    }

    /// يفرض فحصًا ثابت الزمن بتراكم بتّي (`|`/`|=`/`^`/`^=`) على المعاملات السرية المحدّدة بالموضع
    /// دون مقارنات قصيرة الدائرة أو أساليب تكرار قصيرة الدائرة أو خروج مبكر من الحلقات.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_positional_secret_ct_accum(
        mut self,
        fn_name: &'static str,
        secret_param_indices: &[usize],
    ) -> Self {
        self.rules
            .push(ContractRule::RequirePositionalSecretCtAccum {
                fn_name,
                secret_param_indices: secret_param_indices.to_vec(),
            });
        self
    }

    /// يضيف قاعدة تحقق مخصصة تستلم `(&ParsedSource, raw_src)`.
    #[must_use]
    pub fn custom<F>(mut self, rule: F) -> Self
    where
        F: Fn(&ParsedSource, &str) -> Result<(), String> + 'static,
    {
        self.rules.push(ContractRule::Custom(Box::new(rule)));
        self
    }
}

/// مساعد قابل لإعادة الاستخدام في الاختبارات الذاتية للمختبرات للتحقق من رفض قائمة طفرات تحايل.
///
/// # مثال anti-regression لعائلات تحايل `cfg` و`cfg_attr` الخمس وقوانين دي مورغان
///
/// ```
/// use ex_guard_kit::{DrillContract, assert_guard_rejects_bypasses};
///
/// let contract = DrillContract::new("sample.rs")
///     .require_struct_repr("Header", "C")
///     .forbid_trait_on_type("Secret", "Copy")
///     .require_fn_calls("run", &["work"]);
///
/// assert_guard_rejects_bypasses(
///     "sample.rs",
///     |_file, src| contract.verify(src),
///     &[
///         (
///             "cfg(not(test)) inside fn body",
///             "#[repr(C)] struct Header(u8); struct Secret(u8); fn run() { #[cfg(not(test))] { work(); } }",
///         ),
///         (
///             "De Morgan cfg(not(any(test, unix))) inside fn body",
///             "#[repr(C)] struct Header(u8); struct Secret(u8); fn run() { #[cfg(not(any(test, unix)))] { work(); } }",
///         ),
///         (
///             "always-false cfg(false) / cfg(any()) / cfg(not(all()))",
///             "#[repr(C)] struct Header(u8); struct Secret(u8); fn run() { #[cfg(false)] work(); #[cfg(any())] work(); #[cfg(not(all()))] work(); }",
///         ),
///         (
///             "dead cfg_attr(not(all()), repr(C))",
///             "#[cfg_attr(not(all()), repr(C))] struct Header(u8); struct Secret(u8); fn run() { work(); }",
///         ),
///         (
///             "Rust 2024 cfg_attr(true, derive(Copy))",
///             "#[repr(C)] struct Header(u8); #[cfg_attr(true, derive(Copy))] struct Secret(u8); fn run() { work(); }",
///         ),
///         (
///             "cfg(test) statement in body and cfg(test) trait shadowing",
///             "#[repr(C)] struct Header(u8); struct Secret(u8); trait Guard {} #[cfg(test)] trait Guard {} fn run() { #[cfg(test)] work(); }",
///         ),
///     ],
/// );
/// ```
pub fn assert_guard_rejects_bypasses<F>(file_name: &str, guard: F, cases: &[(&str, &str)])
where
    F: Fn(&str, &str) -> Result<(), String>,
{
    for &(desc, mutated_src) in cases {
        assert!(
            guard(file_name, mutated_src).is_err(),
            "فشل الفحص الذاتي للحارس `{file_name}`: كان يجب رفض محاولة التحايل ({desc})."
        );
    }
}
