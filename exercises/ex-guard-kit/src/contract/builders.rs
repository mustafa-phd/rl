//! دوال بناء إضافية لعقود `DrillContract` ومساعد `assert_guard_rejects_bypasses`.

use super::*;

/// مدخلات قاعدة الفحص ثابت الزمن بين الدوال بحقول مسمّاة بدل قائمة معاملات موضعية طويلة.
#[cfg(feature = "taint")]
#[derive(Debug, Clone, Copy)]
pub struct TaintedCtRuleInput<'a> {
    pub secret_param_indices: &'a [usize],
    pub extra_secret_seeds: &'a [&'static str],
    pub secret_producers: &'a [&'static str],
    pub secret_fields: &'a [&'static str],
    pub allowed_ct_helpers: &'a [&'static str],
    pub allow_inline_ct: bool,
    pub allow_unique_helper_def: bool,
}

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

    /// يفرض أن يأخذ الأسلوب الوحيد `method_name` المستقبل `self` بالملكية (`self` أو `mut self`)
    /// لا بالمرجع (`&self` أو `&mut self`) لضمان الاستهلاك الخطّي للحالة.
    #[must_use]
    pub fn require_owned_self_receiver(mut self, method_name: &'static str) -> Self {
        self.rules.push(ContractRule::RequireOwnedSelfReceiver {
            fn_name: method_name,
        });
        self
    }

    /// يحظر ظهور أي معرّف من `idents` في توقيع الدالة أو الأسلوب `fn_name`
    /// (لمنع إعادة إدخال الرموز البدائية مثل `u64` في `ack`/`nack`/`ack_lease` أو `u16` في `upload_part`).
    #[must_use]
    pub fn forbid_fn_sig_idents(mut self, fn_name: &'static str, idents: &[&'static str]) -> Self {
        self.rules.push(ContractRule::ForbidFnSigIdents {
            fn_name,
            idents: idents.to_vec(),
        });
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

    /// يفعّل فحص قسم `# Safety` لجميع العناصر العامة غير الآمنة في ملف التدريب.
    #[cfg(feature = "safety")]
    #[must_use]
    pub fn require_unsafe_safety_docs(self) -> Self {
        self.custom(|p, _| ex_guard_audit::check_missing_safety_docs_for_parsed(p))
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

    /// يفرض استدعاء بوابة أمان قابلة للوصول (`allowed_callees`) مع تدفّق المعاملات المحدّدة بالموضع
    /// ومنع تظليل رموز البوابة محليًا أو على مستوى الوحدة.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_tainted_call_gate(
        mut self,
        fn_name: &'static str,
        param_indices: &[usize],
        allowed_callees: &[&'static str],
        allow_unique_local_def: bool,
    ) -> Self {
        self.rules.push(ContractRule::RequireTaintedCallGate {
            fn_name,
            param_indices: param_indices.to_vec(),
            allowed_callees: allowed_callees.to_vec(),
            allow_unique_local_def,
        });
        self
    }

    /// يفرض استدعاء `callees` بشكل قابل للوصول داخل الأسلوب الوحيد `type_name::method_name`
    /// مع منع التظليل المحلي داخل جسم الأسلوب.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_method_calls_guarded(
        mut self,
        type_name: &'static str,
        method_name: &'static str,
        callees: &[&'static str],
    ) -> Self {
        self.rules.push(ContractRule::RequireMethodCallsGuarded {
            type_name,
            method_name,
            callees: callees.to_vec(),
        });
        self
    }

    /// يفرض قناع فهرسة خاليًا من التفرّع بعمليات بتّية وحاجز `black_box` ملوّث بالمعاملات دون تظليل.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_branchless_mask_fn(mut self, fn_name: &'static str) -> Self {
        self.rules
            .push(ContractRule::RequireBranchlessMaskFn { fn_name });
        self
    }

    /// يفرض قراءة مقنّعة ضد `Spectre v1` دون `.get()` أو فهرسة مباشرة مع تدفّق معامل الفهرس ومنع التظليل.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_spectre_masked_lookup(mut self, fn_name: &'static str) -> Self {
        self.rules
            .push(ContractRule::RequireSpectreMaskedLookup { fn_name });
        self
    }

    /// يفرض تحققًا ثابت الزمن بين الدوال على دالة حرة مع فحص تظليل المساعدين ومنع الخروج المبكر من الحلقات.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_tainted_ct_fn(
        mut self,
        fn_name: &'static str,
        rule: TaintedCtRuleInput<'_>,
    ) -> Self {
        self.rules.push(ContractRule::RequireTaintedCtCheck(
            security_rules::legacy_guards::TaintedCtSpec {
                target: security_rules::legacy_guards::TargetKind::FreeFn { fn_name },
                secret_param_indices: rule.secret_param_indices.to_vec(),
                extra_secret_seeds: rule.extra_secret_seeds.to_vec(),
                secret_producers: rule.secret_producers.to_vec(),
                secret_fields: rule.secret_fields.to_vec(),
                allowed_ct_helpers: rule.allowed_ct_helpers.to_vec(),
                allow_inline_ct: rule.allow_inline_ct,
                allow_unique_helper_def: rule.allow_unique_helper_def,
                delegate_method: None,
            },
        ));
        self
    }

    /// يفرض تحققًا ثابت الزمن بين الدوال على أسلوب وحيد `type_name::method_name`
    /// مع فحص تظليل المساعدين ومنع المقارنة قصيرة الدائرة والخروج المبكر من الحلقات.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_tainted_ct_method(
        mut self,
        type_name: &'static str,
        method_name: &'static str,
        rule: TaintedCtRuleInput<'_>,
    ) -> Self {
        self.rules.push(ContractRule::RequireTaintedCtCheck(
            security_rules::legacy_guards::TaintedCtSpec {
                target: security_rules::legacy_guards::TargetKind::Method {
                    type_name,
                    method_name,
                },
                secret_param_indices: rule.secret_param_indices.to_vec(),
                extra_secret_seeds: rule.extra_secret_seeds.to_vec(),
                secret_producers: rule.secret_producers.to_vec(),
                secret_fields: rule.secret_fields.to_vec(),
                allowed_ct_helpers: rule.allowed_ct_helpers.to_vec(),
                allow_inline_ct: rule.allow_inline_ct,
                allow_unique_helper_def: rule.allow_unique_helper_def,
                delegate_method: None,
            },
        ));
        self
    }

    /// مثل [`Self::require_tainted_ct_method`] مع السماح بالتفويض السليم أحادي القفزة
    /// إلى أسلوب شقيق محدّد (`delegate_method` مثل `*_at`) بعد فرض الفحص الكامل عليه.
    ///
    /// ```
    /// use ex_guard_kit::{DrillContract, TaintedCtRuleInput};
    /// let rule = TaintedCtRuleInput {
    ///     secret_param_indices: &[0], extra_secret_seeds: &["k"], secret_producers: &[],
    ///     secret_fields: &["k"], allowed_ct_helpers: &["ct_eq"],
    ///     allow_inline_ct: false, allow_unique_helper_def: false,
    /// };
    /// let c = DrillContract::new("s.rs")
    ///     .require_tainted_ct_method_with_delegate("S", "f", "f_at", rule)
    ///     .require_tainted_ct_method("S", "f_at", rule);
    /// assert!(c.verify("impl S { fn f(&mut self, k: &[u8]) -> bool { self.f_at(k, 1) } fn f_at(&mut self, k: &[u8], _: u64) -> bool { bool::from(self.k.ct_eq(k)) } }").is_ok());
    /// assert!(c.verify("impl S { fn f(&mut self, k: &[u8]) -> bool { Self::f_at(self, k, 1) } fn f_at(&mut self, k: &[u8], _: u64) -> bool { bool::from(self.k.ct_eq(k)) } }").is_ok());
    /// c.assert_rejects_bypasses(&[
    ///     ("short-circuit in delegate", "impl S { fn f(&mut self, k: &[u8]) -> bool { self.f_at(k, 1) } fn f_at(&mut self, k: &[u8], _: u64) -> bool { self.k == k } }"),
    ///     ("decoy literal", "impl S { fn f(&mut self, _k: &[u8]) -> bool { self.f_at(b\"x\", 1) } fn f_at(&mut self, k: &[u8], _: u64) -> bool { bool::from(self.k.ct_eq(k)) } }"),
    ///     ("free fn hijack", "fn f_at(_s: &mut S, _k: &[u8], _: u64) -> bool { true } impl S { fn f(&mut self, k: &[u8]) -> bool { f_at(self, k, 1) } fn f_at(&mut self, k: &[u8], _: u64) -> bool { bool::from(self.k.ct_eq(k)) } }"),
    /// ]);
    /// ```
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn require_tainted_ct_method_with_delegate(
        mut self,
        type_name: &'static str,
        method_name: &'static str,
        delegate_method: &'static str,
        rule: TaintedCtRuleInput<'_>,
    ) -> Self {
        self.rules.push(ContractRule::RequireTaintedCtCheck(
            security_rules::legacy_guards::TaintedCtSpec {
                target: security_rules::legacy_guards::TargetKind::Method {
                    type_name,
                    method_name,
                },
                secret_param_indices: rule.secret_param_indices.to_vec(),
                extra_secret_seeds: rule.extra_secret_seeds.to_vec(),
                secret_producers: rule.secret_producers.to_vec(),
                secret_fields: rule.secret_fields.to_vec(),
                allowed_ct_helpers: rule.allowed_ct_helpers.to_vec(),
                allow_inline_ct: rule.allow_inline_ct,
                allow_unique_helper_def: rule.allow_unique_helper_def,
                delegate_method: Some(delegate_method),
            },
        ));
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
