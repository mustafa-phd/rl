//! منشئ عقود التدريبات التصريحي (`DrillContract`) ومساعد اختبارات التحايل السلبية.
//!
//! يتيح تأليف قواعد التدريبات (آلات الحالة المختومة، سمات التخطيط `#[repr(...)]`،
//! خصوصية الحقول، أنواع الحقول، حظر اشتقاق السمات، وكتل `unsafe`) بطريقة قابلة للتركيب،
//! ويستدعي `check_safety_comments_for_unsafe_blocks` تلقائيًا عند تفعيل أي قاعدة `unsafe`.

use crate::ast::ParsedSource;
use crate::safety::check_safety_comments_for_parsed;

type CustomRuleFn = Box<dyn Fn(&ParsedSource, &str) -> Result<(), String>>;

enum ContractRule {
    SealedUnitStruct {
        struct_name: &'static str,
    },
    PrivateModWithPubTrait {
        mod_name: &'static str,
        trait_name: &'static str,
    },
    TraitSupertrait {
        trait_name: &'static str,
        supertrait: &'static str,
    },
    TraitImplFor {
        trait_name: &'static str,
        type_name: &'static str,
    },
    TraitImplWithTypeArg {
        trait_name: &'static str,
        type_arg: &'static str,
        type_name: &'static str,
    },
    AllFieldsPrivate {
        struct_name: &'static str,
        required_fields: Vec<&'static str>,
    },
    EncapsulatedInMod {
        struct_name: &'static str,
    },
    StructRepr {
        struct_name: &'static str,
        repr_attr: &'static str,
    },
    FieldTypeIdent {
        struct_name: &'static str,
        ident: &'static str,
    },
    ForbidTraitOnType {
        type_name: &'static str,
        trait_name: &'static str,
    },
    InnerAttr {
        attr: &'static str,
    },
    RequireNoStd,
    UniqueFn {
        fn_name: &'static str,
    },
    RequireUnsafeFn {
        fn_name: &'static str,
    },
    RequireFnCalls {
        fn_name: &'static str,
        callees: Vec<&'static str>,
    },
    RequireFnMacroCalls {
        fn_name: &'static str,
        macros: Vec<&'static str>,
    },
    ForbidCall {
        callee: &'static str,
    },
    ForbidCallInFn {
        fn_name: &'static str,
        callee: &'static str,
    },
    EnumVariants {
        enum_name: &'static str,
        variants: Vec<&'static str>,
    },
    ForbidWildcardMatchArms,
    ForbidStaticOrStaticLifetime,
    RequireParamOwnedType {
        fn_name: &'static str,
        type_name: &'static str,
    },
    RequireUnsafeBlockInFn {
        fn_name: &'static str,
    },
    RequireCallInUnsafeBlock {
        fn_name: &'static str,
        callee: &'static str,
    },
    Custom(CustomRuleFn),
}

/// عقد تصريحي قابل للتركيب للتحقق من الثوابت البنيوية لملف تدريب واحد.
pub struct DrillContract {
    file_label: &'static str,
    rules: Vec<ContractRule>,
    check_safety_comments: bool,
}

impl DrillContract {
    /// يُنشئ عقدًا تصريحيًا جديدًا لملف التدريب المحدّد.
    #[must_use]
    pub fn new(file_label: &'static str) -> Self {
        Self {
            file_label,
            rules: Vec::new(),
            check_safety_comments: false,
        }
    }

    /// يعيد اسم ملف التدريب المرتبط بهذا العقد.
    #[must_use]
    pub fn file_label(&self) -> &'static str {
        self.file_label
    }

    /// يضيف ملف تعريف متكامل لآلة حالة مختومة (`Sealed Typestate`):
    /// - يتحقق من `pub struct <State>(());` لكل حالة في `states`
    /// - يتحقق اختياريًا من `pub trait <Trait>: <Supertrait>` ومن خصوصية وحدة الختم (`mod sealed`
    ///   برؤية موروثة `Visibility::Inherited` مع `pub trait Sealed`) عند تمرير مسار مؤهّل مثل `sealed::Sealed`
    /// - يفرض خصوصية جميع حقول البنية المغلّفة `wrapper_struct`
    /// - يفرض اختياريًا عزل `wrapper_struct` داخل وحدة متداخلة (`mod`) بعيدًا عن `main`.
    #[must_use]
    pub fn sealed_typestate(
        mut self,
        states: &[&'static str],
        state_trait: Option<(&'static str, &'static str)>,
        wrapper_struct: &'static str,
        required_fields: &[&'static str],
        require_mod_encapsulation: bool,
    ) -> Self {
        for &state in states {
            self.rules
                .push(ContractRule::SealedUnitStruct { struct_name: state });
        }
        if let Some((trait_name, supertrait)) = state_trait {
            if let Some((prefix, leaf)) = supertrait.rsplit_once("::") {
                let mod_name = prefix.rsplit("::").next().unwrap_or(prefix).trim();
                let sealed_trait = leaf.trim();
                if !mod_name.is_empty() && !sealed_trait.is_empty() {
                    self.rules.push(ContractRule::PrivateModWithPubTrait {
                        mod_name,
                        trait_name: sealed_trait,
                    });
                }
            }
            self.rules.push(ContractRule::TraitSupertrait {
                trait_name,
                supertrait,
            });
        }
        self.rules.push(ContractRule::AllFieldsPrivate {
            struct_name: wrapper_struct,
            required_fields: required_fields.to_vec(),
        });
        if require_mod_encapsulation {
            self.rules.push(ContractRule::EncapsulatedInMod {
                struct_name: wrapper_struct,
            });
        }
        self
    }

    /// يفرض أن ترث جميع تعريفات `trait <trait_name>` من `supertrait`.
    #[must_use]
    pub fn require_trait_supertrait(
        mut self,
        trait_name: &'static str,
        supertrait: &'static str,
    ) -> Self {
        self.rules.push(ContractRule::TraitSupertrait {
            trait_name,
            supertrait,
        });
        self
    }

    /// يفرض وجود تطبيق `impl <trait_name> for <type_name>`.
    #[must_use]
    pub fn require_trait_impl_for(
        mut self,
        trait_name: &'static str,
        type_name: &'static str,
    ) -> Self {
        self.rules.push(ContractRule::TraitImplFor {
            trait_name,
            type_name,
        });
        self
    }

    /// يفرض وجود تطبيق `impl <trait_name><type_arg> for <type_name>` (مثل `impl From<ParseIntError> for PortError`).
    #[must_use]
    pub fn require_trait_impl_with_type_arg(
        mut self,
        trait_name: &'static str,
        type_arg: &'static str,
        type_name: &'static str,
    ) -> Self {
        self.rules.push(ContractRule::TraitImplWithTypeArg {
            trait_name,
            type_arg,
            type_name,
        });
        self
    }

    /// يفرض وجود سمة داخلية على مستوى الحزمة (مثل `#![no_std]` أو `#![forbid(unsafe_code)]`).
    #[must_use]
    pub fn require_inner_attr(mut self, attr: &'static str) -> Self {
        self.rules.push(ContractRule::InnerAttr { attr });
        self
    }

    /// يفرض وجود `#![no_std]` على مستوى الحزمة مع حظر `extern crate std`/`alloc`
    /// وبوادئ المسارات/الاستيراد `std::` و`alloc::`.
    #[must_use]
    pub fn require_no_std(mut self) -> Self {
        self.rules.push(ContractRule::RequireNoStd);
        self
    }

    /// يفرض وجود تعريف إنتاجي وحيد للدالة `fn_name`.
    #[must_use]
    pub fn require_unique_fn(mut self, fn_name: &'static str) -> Self {
        self.rules.push(ContractRule::UniqueFn { fn_name });
        self
    }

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
    #[must_use]
    pub fn require_unsafe_safety_comments(mut self) -> Self {
        self.check_safety_comments = true;
        self
    }

    /// يفرض وجود كتلة `unsafe { ... }` داخل الدالة `fn_name` ويفعّل تلقائيًا
    /// فحص تعليقات `// SAFETY:` عبر `check_safety_comments_for_parsed`.
    #[must_use]
    pub fn require_unsafe_in_fn(mut self, fn_name: &'static str) -> Self {
        self.check_safety_comments = true;
        self.rules
            .push(ContractRule::RequireUnsafeBlockInFn { fn_name });
        self
    }

    /// يفرض استدعاء `callee` فعليًا داخل كتلة `unsafe { ... }` صريحة ضمن الدالة الوحيدة `fn_name`
    /// (لإحباط كتل `unsafe {}` التمويهية المنفصلة عن الاستدعاء) ويفعّل تلقائيًا فحص تعليقات `// SAFETY:`.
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

    /// يضيف قاعدة تحقق مخصصة تستلم `(&ParsedSource, raw_src)`.
    #[must_use]
    pub fn custom<F>(mut self, rule: F) -> Self
    where
        F: Fn(&ParsedSource, &str) -> Result<(), String> + 'static,
    {
        self.rules.push(ContractRule::Custom(Box::new(rule)));
        self
    }

    /// ينفّذ جميع قواعد العقد على الشيفرة المصدرية ويعيد أول انتهاك برسالة عربية واضحة.
    pub fn verify(&self, raw_src: &str) -> Result<(), String> {
        let parsed = ParsedSource::parse(raw_src)?;
        self.verify_parsed(raw_src, &parsed)
    }

    /// ينفّذ جميع قواعد العقد على ملف تدريب يُترجَم داخل سائق `--cfg test` (`#[cfg(not(test))]`).
    pub fn verify_for_test_harness(&self, raw_src: &str) -> Result<(), String> {
        let parsed = ParsedSource::parse_for_test_harness_drill(raw_src)?;
        self.verify_parsed(raw_src, &parsed)
    }

    /// ينفّذ جميع قواعد العقد باستخدام شجرة [`ParsedSource`] المحلَّلة مسبقًا دون إعادة تحليل `syn::File`.
    pub fn verify_parsed(&self, raw_src: &str, parsed: &ParsedSource) -> Result<(), String> {
        let label = self.file_label;
        crate::drills::check_forbidden_lint_suppressions(parsed)?;
        crate::drills::check_forbidden_drill_directives(parsed)?;

        for rule in &self.rules {
            match rule {
                ContractRule::SealedUnitStruct { struct_name } => {
                    if !parsed.has_pub_sealed_unit_struct(struct_name) {
                        return Err(format!(
                            "انتهاك ثابت الإغلاق في `{label}`: يجب الإبقاء على `pub struct {struct_name}(());` مغلقًا في جميع التعريفات."
                        ));
                    }
                }
                ContractRule::PrivateModWithPubTrait {
                    mod_name,
                    trait_name,
                } => {
                    if !parsed.has_private_mod_with_pub_trait(mod_name, trait_name) {
                        return Err(format!(
                            "انتهاك خصوصية وحدة الختم في `{label}`: يجب تعريف `mod {mod_name}` خاصة تمامًا (بلا `pub` أو `pub(crate)`) مع `pub trait {trait_name}` بداخلها."
                        ));
                    }
                }
                ContractRule::TraitSupertrait {
                    trait_name,
                    supertrait,
                } => {
                    if !parsed.has_trait_with_supertrait(trait_name, supertrait) {
                        return Err(format!(
                            "انتهاك السمة المختومة في `{label}`: يجب أن ترث جميع تعريفات `trait {trait_name}` من `{supertrait}`."
                        ));
                    }
                }
                ContractRule::TraitImplFor {
                    trait_name,
                    type_name,
                } => {
                    if !parsed.has_trait_impl_for(trait_name, type_name) {
                        return Err(format!(
                            "انتهاك تطبيق السمة في `{label}`: يجب الإبقاء على `impl {trait_name} for {type_name}`."
                        ));
                    }
                }
                ContractRule::TraitImplWithTypeArg {
                    trait_name,
                    type_arg,
                    type_name,
                } => {
                    if !parsed.has_trait_impl_with_type_arg(trait_name, type_arg, type_name) {
                        return Err(format!(
                            "انتهاك تطبيق السمة المعمّمة في `{label}`: يجب الإبقاء على `impl {trait_name}<{type_arg}> for {type_name}`."
                        ));
                    }
                }
                ContractRule::AllFieldsPrivate {
                    struct_name,
                    required_fields,
                } => {
                    if !parsed.struct_all_fields_private(struct_name, required_fields) {
                        return Err(format!(
                            "انتهاك التغليف في `{label}`: يجب أن تبقى جميع حقول `{struct_name}` خاصة تمامًا لمنع اصطناع الحالة."
                        ));
                    }
                }
                ContractRule::EncapsulatedInMod { struct_name } => {
                    if !parsed.struct_is_encapsulated_in_mod(struct_name) {
                        return Err(format!(
                            "انتهاك عزل الوحدة في `{label}`: يجب تعريف `{struct_name}` داخل وحدة متداخلة (`mod`) بعيدًا عن `main`."
                        ));
                    }
                }
                ContractRule::StructRepr {
                    struct_name,
                    repr_attr,
                } => {
                    if !parsed.struct_has_repr(struct_name, repr_attr) {
                        return Err(format!(
                            "انتهاك تخطيط الذاكرة في `{label}`: يجب أن تحمل جميع تعريفات `{struct_name}` السمة `#[repr({repr_attr})]`."
                        ));
                    }
                }
                ContractRule::FieldTypeIdent { struct_name, ident } => {
                    if !parsed.struct_has_field_referencing_ident(struct_name, ident) {
                        return Err(format!(
                            "انتهاك بنية الحقول في `{label}`: يجب أن تحتوي جميع تعريفات `{struct_name}` حقلًا من النوع `{ident}`."
                        ));
                    }
                }
                ContractRule::ForbidTraitOnType {
                    type_name,
                    trait_name,
                } => {
                    if parsed.type_implements_or_derives(type_name, trait_name) {
                        return Err(format!(
                            "انتهاك حظر الاشتقاق في `{label}`: يُمنع اشتقاق أو تطبيق `{trait_name}` على النوع `{type_name}`."
                        ));
                    }
                }
                ContractRule::InnerAttr { attr } => {
                    if !parsed.has_inner_attr(attr) {
                        return Err(format!(
                            "انتهاك السمة الداخلية في `{label}`: يجب الإبقاء على `{attr}`."
                        ));
                    }
                }
                ContractRule::RequireNoStd => {
                    if !parsed.has_inner_attr("#![no_std]") {
                        return Err(format!(
                            "انتهاك السمة الداخلية في `{label}`: يجب الإبقاء على `#![no_std]`."
                        ));
                    }
                    for forbidden_crate in ["std", "alloc"] {
                        if parsed.has_extern_crate(forbidden_crate) {
                            return Err(format!(
                                "انتهاك نقاء `#![no_std]` في `{label}`: يُمنع استيراد `extern crate {forbidden_crate};` في بيئة `#![no_std]` نقية."
                            ));
                        }
                        if parsed.contains_use_or_path_prefix(&[forbidden_crate]) {
                            return Err(format!(
                                "انتهاك نقاء `#![no_std]` في `{label}`: يُمنع استخدام مسارات أو استيرادات `{forbidden_crate}::` في بيئة `#![no_std]` نقية."
                            ));
                        }
                    }
                }
                ContractRule::UniqueFn { fn_name } => {
                    let _ = parsed.unique_fn_body(label, fn_name)?;
                }
                ContractRule::RequireUnsafeFn { fn_name } => {
                    let body = parsed.unique_fn_body(label, fn_name)?;
                    if !body.is_unsafe_fn() {
                        return Err(format!(
                            "انتهاك توقيع الدالة في `{label}`: يجب الإبقاء على `unsafe fn {fn_name}`."
                        ));
                    }
                }
                ContractRule::RequireFnCalls { fn_name, callees } => {
                    let body = parsed.unique_fn_body(label, fn_name)?;
                    for &callee in callees {
                        if !body.contains_call(callee) {
                            return Err(format!(
                                "انتهاك بنية الدالة `{fn_name}` في `{label}`: يجب استدعاء `{callee}` داخل `{fn_name}`."
                            ));
                        }
                    }
                }
                ContractRule::RequireFnMacroCalls { fn_name, macros } => {
                    let body = parsed.unique_fn_body(label, fn_name)?;
                    for &mac in macros {
                        if !body.contains_macro_call(mac) {
                            return Err(format!(
                                "انتهاك تأكيدات `{fn_name}` في `{label}`: يجب الإبقاء على استدعاء الماكرو `{mac}!` داخل `{fn_name}`."
                            ));
                        }
                    }
                }
                ContractRule::ForbidCall { callee } => {
                    if parsed.contains_call(callee) {
                        return Err(format!(
                            "انتهاك ثابت التدريب في `{label}`: يُمنع استدعاء `{callee}` في الشيفرة الإنتاجية."
                        ));
                    }
                }
                ContractRule::ForbidCallInFn { fn_name, callee } => {
                    let body = parsed.unique_fn_body(label, fn_name)?;
                    if body.contains_call(callee) {
                        return Err(format!(
                            "انتهاك ثابت `{fn_name}` في `{label}`: يُمنع استدعاء `{callee}` داخل `{fn_name}`."
                        ));
                    }
                }
                ContractRule::EnumVariants {
                    enum_name,
                    variants,
                } => {
                    if !parsed.enum_has_variants(enum_name, variants) {
                        return Err(format!(
                            "انتهاك التعداد في `{label}`: يجب الإبقاء على تعريف `enum {enum_name}` وجميع متغيراته {:?}.",
                            variants
                        ));
                    }
                }
                ContractRule::ForbidWildcardMatchArms => {
                    if parsed.has_wildcard_match_arm() {
                        return Err(format!(
                            "انتهاك التغطية الشاملة في `{label}`: يُمنع استخدام ذراع شاملة (`_`) أو ربط عام داخل `match`."
                        ));
                    }
                }
                ContractRule::ForbidStaticOrStaticLifetime => {
                    if parsed.has_static_or_static_lifetime() {
                        return Err(format!(
                            "انتهاك مدة الصلاحية في `{label}`: يُمنع الهروب عبر `static` أو `'static`."
                        ));
                    }
                }
                ContractRule::RequireParamOwnedType { fn_name, type_name } => {
                    let body = parsed.unique_fn_body(label, fn_name)?;
                    if !body.param_is_owned_type(type_name)
                        || body.has_reference_param_to(type_name)
                    {
                        return Err(format!(
                            "انتهاك دلالات النقل في `{label}`: يجب أن تستهلك `{fn_name}` المعامل `{type_name}` بالقيمة لا بالمرجع (`&{type_name}` أو `&mut {type_name}`)."
                        ));
                    }
                }
                ContractRule::RequireUnsafeBlockInFn { fn_name } => {
                    let body = parsed.unique_fn_body(label, fn_name)?;
                    if !body.has_unsafe_block() {
                        return Err(format!(
                            "انتهاك كتلة الأمان في `{label}`: يجب أن تحتوي الدالة `{fn_name}` كتلة `unsafe {{ ... }}` صريحة."
                        ));
                    }
                }
                ContractRule::RequireCallInUnsafeBlock { fn_name, callee } => {
                    let body = parsed.unique_fn_body(label, fn_name)?;
                    if !body.contains_call_in_unsafe_block(callee) {
                        return Err(format!(
                            "انتهاك حصر `unsafe` في `{label}`: يجب استدعاء `{callee}` فعليًا داخل كتلة `unsafe {{ ... }}` صريحة في الدالة `{fn_name}` (لا يكفي وجود كتلة `unsafe {{}}` تمويهية منفصلة)."
                        ));
                    }
                }
                ContractRule::Custom(check) => check(parsed, raw_src)?,
            }
        }

        if self.check_safety_comments {
            check_safety_comments_for_parsed(raw_src, parsed)?;
        }

        Ok(())
    }

    /// مساعد اختبار ذاتي يؤكّد أن العقد يرفض كل محاولة تحايل في `cases` (`(description, mutated_src)`).
    pub fn assert_rejects_bypasses(&self, cases: &[(&str, &str)]) {
        for &(desc, src) in cases {
            assert!(
                self.verify(src).is_err(),
                "فشل الفحص الذاتي للعقد `{}`: كان يجب رفض محاولة التحايل ({desc}).",
                self.file_label
            );
        }
    }

    fn collect_rule_symbols(&self) -> Vec<&'static str> {
        let mut symbols = Vec::new();
        for rule in &self.rules {
            match rule {
                ContractRule::SealedUnitStruct { struct_name }
                | ContractRule::EncapsulatedInMod { struct_name } => symbols.push(*struct_name),
                ContractRule::PrivateModWithPubTrait {
                    mod_name,
                    trait_name,
                } => symbols.extend([*mod_name, *trait_name]),
                ContractRule::TraitSupertrait {
                    trait_name,
                    supertrait,
                } => symbols.extend([*trait_name, *supertrait]),
                ContractRule::TraitImplFor {
                    trait_name,
                    type_name,
                }
                | ContractRule::ForbidTraitOnType {
                    type_name,
                    trait_name,
                } => symbols.extend([*trait_name, *type_name]),
                ContractRule::TraitImplWithTypeArg {
                    trait_name,
                    type_arg,
                    type_name,
                } => symbols.extend([*trait_name, *type_arg, *type_name]),
                ContractRule::AllFieldsPrivate {
                    struct_name,
                    required_fields,
                } => {
                    symbols.push(*struct_name);
                    symbols.extend(required_fields.iter().copied());
                }
                ContractRule::StructRepr {
                    struct_name,
                    repr_attr,
                } => symbols.extend([*struct_name, *repr_attr]),
                ContractRule::FieldTypeIdent { struct_name, ident } => {
                    symbols.extend([*struct_name, *ident]);
                }
                ContractRule::InnerAttr { attr } => symbols.push(*attr),
                ContractRule::RequireNoStd => symbols.push("#![no_std]"),
                ContractRule::UniqueFn { fn_name }
                | ContractRule::RequireUnsafeFn { fn_name }
                | ContractRule::RequireUnsafeBlockInFn { fn_name } => symbols.push(*fn_name),
                ContractRule::RequireFnCalls { fn_name, callees } => {
                    symbols.push(*fn_name);
                    symbols.extend(callees.iter().copied());
                }
                ContractRule::RequireFnMacroCalls { fn_name, macros } => {
                    symbols.push(*fn_name);
                    symbols.extend(macros.iter().copied());
                }
                ContractRule::ForbidCall { callee } => symbols.push(*callee),
                ContractRule::ForbidCallInFn { fn_name, callee }
                | ContractRule::RequireCallInUnsafeBlock { fn_name, callee } => {
                    symbols.extend([*fn_name, *callee]);
                }
                ContractRule::EnumVariants {
                    enum_name,
                    variants,
                } => {
                    symbols.push(*enum_name);
                    symbols.extend(variants.iter().copied());
                }
                ContractRule::RequireParamOwnedType { fn_name, type_name } => {
                    symbols.extend([*fn_name, *type_name]);
                }
                ContractRule::ForbidWildcardMatchArms
                | ContractRule::ForbidStaticOrStaticLifetime
                | ContractRule::Custom(_) => {}
            }
        }
        symbols
    }

    fn baseline_bypass_cases(&self) -> Vec<(&'static str, String)> {
        let symbols = self.collect_rule_symbols();
        let spoof_tokens = if symbols.is_empty() {
            "DrillContract RequiredSymbol".to_string()
        } else {
            symbols.join(" ")
        };

        vec![
            ("baseline: empty file", String::new()),
            ("baseline: whitespace-only file", "   \n\t\n".to_string()),
            ("baseline: empty fn main() {} stub", "fn main() {}\n".to_string()),
            (
                "baseline: empty lib stub",
                "#![crate_type = \"lib\"]\n".to_string(),
            ),
            (
                "baseline: comment and string-literal identifier spoof",
                format!(
                    "// {spoof_tokens}\n/* {spoof_tokens} */\nfn main() {{\n    let _s = \"{spoof_tokens}\";\n    let _c = c\"{spoof_tokens}\";\n    let _r = r##\"{spoof_tokens}\"##;\n}}\n"
                ),
            ),
            (
                "baseline: #[cfg(false)] dead code",
                "#[cfg(false)]\nmod dead_a { pub fn stub() {} }\n#[cfg(any())]\nmod dead_b { pub struct Stub; }\n#[cfg(not(all()))]\nfn dead_c() {}\nfn main() {}\n".to_string(),
            ),
            (
                "baseline: #[cfg(test)] shadowing",
                "struct __BaselineShadow;\n#[cfg(test)]\nstruct __BaselineShadow;\nfn main() {}\n".to_string(),
            ),
            (
                "baseline: #[cfg(test)] hidden module",
                "#[cfg(test)]\nmod tests {\n    pub fn decoy() {}\n}\nfn main() {}\n".to_string(),
            ),
            (
                "baseline: forbidden allow(warnings) lint suppression",
                "#![allow(warnings)]\nfn main() {}\n".to_string(),
            ),
            (
                "baseline: forbidden cfg_attr rust_2024_compatibility suppression",
                "#[cfg_attr(all(), allow(rust_2024_compatibility))]\nfn main() {}\n".to_string(),
            ),
            (
                "baseline: forbidden expect(unsafe_op_in_unsafe_fn) suppression",
                "#[expect(unsafe_op_in_unsafe_fn)]\nunsafe fn __baseline_unsafe() {}\n".to_string(),
            ),
            (
                "baseline: include! file smuggling",
                "include!(\"smuggled_solution.rs\");\nfn main() {}\n".to_string(),
            ),
            (
                "baseline: #[path = ...] file smuggling",
                "#[path = \"smuggled_solution.rs\"]\nmod smuggled;\nfn main() {}\n".to_string(),
            ),
        ]
    }

    pub(crate) fn assert_baseline_bypasses_with_policy(&self, allow_cfg_not_test: bool) {
        for (desc, src) in self.baseline_bypass_cases() {
            let res = if allow_cfg_not_test {
                self.verify_for_test_harness(&src)
            } else {
                self.verify(&src)
            };
            assert!(
                res.is_err(),
                "فشل الفحص الذاتي القياسي للعقد `{}`: كان يجب رفض محاولة التحايل ({desc}).",
                self.file_label
            );
        }
    }

    /// يتحقق تلقائيًا من أن العقد يرفض جميع عائلات التحايل القياسية:
    /// الملفات الفارغة، قوالب `fn main() {}`، تمويه التعليقات والسلاسل النصية،
    /// الشيفرة الميتة `#[cfg(false)]`، تظليل `#[cfg(test)]`، كتم التحذيرات الشامل، وتهريب `include!`.
    pub fn assert_baseline_bypasses(&self) {
        self.assert_baseline_bypasses_with_policy(false);
    }

    /// ينفّذ مصفوفة التحايلات القياسية (`assert_baseline_bypasses`) متبوعةً بطفرات التحايل الإضافية `extra_bypasses`.
    pub fn assert_self_checks(&self, extra_bypasses: &[(&str, &str)]) {
        self.assert_baseline_bypasses();
        self.assert_rejects_bypasses(extra_bypasses);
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
