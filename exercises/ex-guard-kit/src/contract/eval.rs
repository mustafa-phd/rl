//! تنفيذ قواعد `DrillContract` والتحقق من مصفوفة التحايلات القياسية.

mod rules;

use ex_ast_core::ast::ParsedSource;
#[cfg(feature = "safety")]
use ex_guard_audit::safety::check_safety_comments_for_parsed;

#[cfg(feature = "taint")]
use super::security_rules;
use super::{ContractRule, DrillContract};

impl DrillContract {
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
            eval_contract_rule(rule, label, raw_src, parsed)?;
        }

        #[cfg(feature = "safety")]
        if self.check_safety_comments {
            check_safety_comments_for_parsed(raw_src, parsed)?;
        }

        Ok(())
    }
}

fn eval_contract_rule(
    rule: &ContractRule,
    label: &str,
    raw_src: &str,
    parsed: &ParsedSource,
) -> Result<(), String> {
    match rule {
        ContractRule::SealedUnitStruct { .. }
        | ContractRule::PrivateModWithPubTrait { .. }
        | ContractRule::TraitSupertrait { .. }
        | ContractRule::TraitImplFor { .. }
        | ContractRule::TraitImplWithTypeArg { .. }
        | ContractRule::AllFieldsPrivate { .. }
        | ContractRule::EncapsulatedInMod { .. }
        | ContractRule::StructRepr { .. }
        | ContractRule::FieldTypeIdent { .. }
        | ContractRule::StructFieldTypeAny { .. }
        | ContractRule::ForbidTraitOnType { .. }
        | ContractRule::EnumVariants { .. } => eval_type_and_trait_rule(rule, label, parsed),
        ContractRule::InnerAttr { .. }
        | ContractRule::RequireNoStd
        | ContractRule::ForbidAllowLints { .. }
        | ContractRule::RequireUseOrPathPrefix { .. }
        | ContractRule::ForbidUseOrPathPrefix { .. }
        | ContractRule::ForbidPath { .. }
        | ContractRule::RequireIdent { .. }
        | ContractRule::ForbidIdents { .. }
        | ContractRule::ForbidCall { .. }
        | ContractRule::ForbidWildcardMatchArms
        | ContractRule::ForbidStaticOrStaticLifetime => {
            eval_module_and_path_rule(rule, label, parsed)
        }
        ContractRule::UniqueFn { .. }
        | ContractRule::RequirePubFn { .. }
        | ContractRule::RequireFnSigIdents { .. }
        | ContractRule::ForbidFnSigIdents { .. }
        | ContractRule::RequireUnsafeAttr { .. }
        | ContractRule::RequireExternAbi { .. }
        | ContractRule::RequireTypeParamBounds { .. }
        | ContractRule::RequireHrtbBound { .. }
        | ContractRule::ForbidUnsafeInFn { .. }
        | ContractRule::RequireFnAttrPath { .. }
        | ContractRule::RequireFnAssociatedCall { .. }
        | ContractRule::RequireUnsafeFn { .. }
        | ContractRule::RequireFnCalls { .. }
        | ContractRule::RequireFnMacroCalls { .. }
        | ContractRule::ForbidCallInFn { .. }
        | ContractRule::RequireParamOwnedType { .. }
        | ContractRule::RequireOwnedSelfReceiver { .. } => eval_fn_rule(rule, label, parsed),
        #[cfg(all(feature = "safety", feature = "taint"))]
        ContractRule::RequireUnsafeBlockInFn { .. }
        | ContractRule::RequireCallInUnsafeBlock { .. } => eval_fn_rule(rule, label, parsed),
        #[cfg(feature = "mmio-guard")]
        ContractRule::RequireVolatileMmioFn { .. } => {
            rules::eval_security_and_custom_rule(rule, label, raw_src, parsed)
        }
        #[cfg(feature = "taint")]
        ContractRule::RequireCtEqFn { .. }
        | ContractRule::RequireCtEqMethod { .. }
        | ContractRule::RequireBranchlessCtSelect { .. }
        | ContractRule::RequireVolatileZeroizeFn { .. }
        | ContractRule::RequireZeroizeDropImpl { .. }
        | ContractRule::RequirePkceCtFn { .. }
        | ContractRule::RequirePaeOverflowGuard { .. }
        | ContractRule::RequireGatewayCtFlows { .. }
        | ContractRule::RequirePositionalSecretCtAccum { .. }
        | ContractRule::RequireTaintedCallGate { .. }
        | ContractRule::RequireMethodCallsGuarded { .. }
        | ContractRule::RequireBranchlessMaskFn { .. }
        | ContractRule::RequireSpectreMaskedLookup { .. }
        | ContractRule::RequireTaintedCtCheck(_) => {
            rules::eval_security_and_custom_rule(rule, label, raw_src, parsed)
        }
        ContractRule::Custom(_) => {
            rules::eval_security_and_custom_rule(rule, label, raw_src, parsed)
        }
    }
}

fn eval_type_and_trait_rule(
    rule: &ContractRule,
    label: &str,
    parsed: &ParsedSource,
) -> Result<(), String> {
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
                    "انتهاك خصوصية وحدة الختم في `{label}`: يجب تعريف `mod {mod_name}` خاصة تمامًا (بلا `pub` أو `pub(crate)`) مع `pub trait {trait_name}` بداخلها دون أي إعادة تصدير عامة (`pub use`) للوحدة أو السمة."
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
        ContractRule::StructFieldTypeAny {
            struct_name,
            field_name,
            allowed_idents,
        } => {
            if !parsed.struct_field_type_contains_any_ident(struct_name, field_name, allowed_idents)
            {
                return Err(format!(
                    "انتهاك نوع الحقل في `{label}`: يجب أن يستخدم الحقل `{struct_name}::{field_name}` أحد الأنواع المسموح بها {:?}.",
                    allowed_idents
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
        _ => unreachable!(),
    }
    Ok(())
}

fn eval_module_and_path_rule(
    rule: &ContractRule,
    label: &str,
    parsed: &ParsedSource,
) -> Result<(), String> {
    match rule {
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
        ContractRule::ForbidAllowLints { lints } => {
            for &lint in lints {
                if parsed.has_allow_lint(lint) {
                    return Err(format!(
                        "انتهاك قاعدة التحذيرات في `{label}`: يُمنع تعطيل التحذير `{lint}` عبر `allow` أو `expect`."
                    ));
                }
            }
        }
        ContractRule::RequireUseOrPathPrefix { prefix } => {
            if !parsed.contains_use_or_path_prefix(prefix) {
                return Err(format!(
                    "انتهاك المسار المطلوب في `{label}`: يجب استخدام مسار أو استيراد يبدأ بـ `{}`.",
                    prefix.join("::")
                ));
            }
        }
        ContractRule::ForbidUseOrPathPrefix { prefix } => {
            if parsed.contains_use_or_path_prefix(prefix) {
                return Err(format!(
                    "انتهاك المسار المحظور في `{label}`: يُمنع استخدام المسار أو الاستيراد `{}`.",
                    prefix.join("::")
                ));
            }
        }
        ContractRule::ForbidPath { segments } => {
            if parsed.contains_path(segments) {
                return Err(format!(
                    "انتهاك المسار المحظور في `{label}`: يُمنع استخدام المسار `{}`.",
                    segments.join("::")
                ));
            }
        }
        ContractRule::RequireIdent { ident } => {
            if !parsed.contains_ident(ident) {
                return Err(format!(
                    "انتهاك بنية `{label}`: يجب الإبقاء على المعرّف `{ident}` في الشيفرة الإنتاجية."
                ));
            }
        }
        ContractRule::ForbidIdents { idents } => {
            for &ident in idents {
                if parsed.contains_ident(ident) {
                    return Err(format!(
                        "انتهاك ثابت `{label}`: يُمنع استخدام المعرّف `{ident}` في الشيفرة الإنتاجية."
                    ));
                }
            }
        }
        ContractRule::ForbidCall { callee } => {
            if parsed.contains_callable_ref(callee) {
                return Err(format!(
                    "انتهاك ثابت التدريب في `{label}`: يُمنع استدعاء `{callee}` أو ربطه كقيمة قابلة للاستدعاء في الشيفرة الإنتاجية."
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
        _ => unreachable!(),
    }
    Ok(())
}

fn eval_fn_rule(rule: &ContractRule, label: &str, parsed: &ParsedSource) -> Result<(), String> {
    match rule {
        ContractRule::UniqueFn { fn_name } => {
            let _ = parsed.unique_fn_body(label, fn_name)?;
        }
        ContractRule::RequirePubFn { fn_name } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            if !body.is_pub() {
                return Err(format!(
                    "انتهاك الرؤية في `{label}`: يجب أن تبقى الدالة `{fn_name}` عامة (`pub`)."
                ));
            }
        }
        ContractRule::RequireFnSigIdents { fn_name, idents } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            for &ident in idents {
                if !body.sig_contains_ident(ident) {
                    return Err(format!(
                        "انتهاك توقيع الدالة `{fn_name}` في `{label}`: يجب أن يحتوي التوقيع المعرّف `{ident}`."
                    ));
                }
            }
        }
        ContractRule::ForbidFnSigIdents { fn_name, idents } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            for &ident in idents {
                if body.sig_contains_ident(ident) {
                    return Err(format!(
                        "انتهاك توقيع الدالة `{fn_name}` في `{label}`: يُمنع استخدام المعرّف البدائي `{ident}` في توقيع `{fn_name}`."
                    ));
                }
            }
        }
        ContractRule::RequireUnsafeAttr {
            fn_name,
            attr_name,
            expected_value,
        } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            if !body.has_unsafe_attr(attr_name, *expected_value) {
                let attr_fmt = match expected_value {
                    Some(val) => format!("#[unsafe({attr_name} = \"{val}\")]"),
                    None => format!("#[unsafe({attr_name})]"),
                };
                return Err(format!(
                    "انتهاك سمة Rust 2024 في `{label}`: يجب وضع `{attr_fmt}` مباشرةً فوق الدالة `{fn_name}`."
                ));
            }
        }
        ContractRule::RequireExternAbi { fn_name, abi } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            if !body.has_extern_abi(abi) {
                return Err(format!(
                    "انتهاك توقيع ABI في `{label}`: يجب الإبقاء على `extern \"{abi}\" fn {fn_name}`."
                ));
            }
        }
        ContractRule::RequireTypeParamBounds {
            fn_name,
            required_traits,
            require_static,
        } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            if !body.has_type_param_bounds(required_traits, *require_static) {
                let static_suffix = if *require_static { " + 'static" } else { "" };
                return Err(format!(
                    "انتهاك قيود الأنواع في `{label}`: يجب الإبقاء على القيود `{}{static_suffix}` (بأي ترتيب) في توقيع `{fn_name}`.",
                    required_traits.join(" + ")
                ));
            }
        }
        ContractRule::RequireHrtbBound {
            fn_name,
            trait_name,
        } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            if !body.has_hrtb_trait_bound(trait_name) {
                return Err(format!(
                    "انتهاك ثابت HRTB في `{label}`: يجب استخدام قيد عالي الرتبة `for<'...> {trait_name}<'...>` في توقيع `{fn_name}`."
                ));
            }
        }
        ContractRule::ForbidUnsafeInFn { fn_name } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            if body.is_unsafe_fn() || body.has_unsafe_block() {
                return Err(format!(
                    "انتهاك عزل `unsafe` في `{label}`: يُمنع استخدام `unsafe fn` أو كتلة `unsafe {{ ... }}` داخل `{fn_name}`."
                ));
            }
        }
        ContractRule::RequireFnAttrPath { fn_name, attr_name } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            if !body.has_attr_path(attr_name) {
                return Err(format!(
                    "انتهاك سمة الدالة في `{label}`: يجب الإبقاء على `#[{attr_name}]` مباشرةً فوق `{fn_name}`."
                ));
            }
        }
        _ => return eval_fn_body_rule(rule, label, parsed),
    }
    Ok(())
}

fn eval_fn_body_rule(
    rule: &ContractRule,
    label: &str,
    parsed: &ParsedSource,
) -> Result<(), String> {
    match rule {
        ContractRule::RequireFnAssociatedCall {
            fn_name,
            type_name,
            method_name,
        } => {
            #[cfg(feature = "taint")]
            {
                let body = parsed.unique_fn_body(label, fn_name)?;
                if !body.contains_reachable_associated_call(type_name, method_name) {
                    return Err(format!(
                        "انتهاك استدعاء الدالة المرتبطة في `{label}`: يجب الإبقاء على استدعاء `{type_name}::{method_name}(...)` أو `<{type_name} as ...>::{method_name}(...)` داخل `{fn_name}`."
                    ));
                }
            }
            #[cfg(not(feature = "taint"))]
            {
                let _ = (fn_name, type_name, method_name, parsed);
                return Err(format!(
                    "انتهاك إعدادات الحارس في `{label}`: يتطلّب فحص قابلية الوصول في `require_fn_associated_call` تفعيل ميزة `taint` في `ex-guard-kit` (فشل مغلق بدل التراجع غير الآمن)."
                ));
            }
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
            #[cfg(feature = "taint")]
            {
                let body = parsed.unique_fn_body(label, fn_name)?;
                for &callee in callees {
                    if !body.contains_reachable_call_in_source(parsed, callee) {
                        return Err(format!(
                            "انتهاك بنية الدالة `{fn_name}` في `{label}`: يجب استدعاء `{callee}` بشكل قابل للوصول داخل `{fn_name}`."
                        ));
                    }
                }
            }
            #[cfg(not(feature = "taint"))]
            {
                let _ = (fn_name, callees, parsed);
                return Err(format!(
                    "انتهاك إعدادات الحارس في `{label}`: يتطلّب فحص قابلية الوصول في `require_fn_calls` تفعيل ميزة `taint` في `ex-guard-kit` (فشل مغلق بدل التراجع غير الآمن)."
                ));
            }
        }
        ContractRule::RequireFnMacroCalls { fn_name, macros } => {
            #[cfg(feature = "taint")]
            {
                let body = parsed.unique_fn_body(label, fn_name)?;
                for &mac in macros {
                    if !body.contains_reachable_macro_call(mac) {
                        return Err(format!(
                            "انتهاك تأكيدات `{fn_name}` في `{label}`: يجب الإبقاء على استدعاء الماكرو `{mac}!` داخل `{fn_name}`."
                        ));
                    }
                }
            }
            #[cfg(not(feature = "taint"))]
            {
                let _ = (fn_name, macros, parsed);
                return Err(format!(
                    "انتهاك إعدادات الحارس في `{label}`: يتطلّب فحص قابلية الوصول في `require_fn_macro_calls` تفعيل ميزة `taint` في `ex-guard-kit` (فشل مغلق بدل التراجع غير الآمن)."
                ));
            }
        }
        ContractRule::ForbidCallInFn { fn_name, callee } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            if body.contains_callable_ref_in_source(parsed, callee) {
                return Err(format!(
                    "انتهاك ثابت `{fn_name}` في `{label}`: يُمنع استدعاء `{callee}` أو ربطه كقيمة قابلة للاستدعاء داخل `{fn_name}`."
                ));
            }
        }
        ContractRule::RequireParamOwnedType { fn_name, type_name } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            if !body.param_is_owned_type(type_name) || body.has_reference_param_to(type_name) {
                return Err(format!(
                    "انتهاك دلالات النقل في `{label}`: يجب أن تستهلك `{fn_name}` المعامل `{type_name}` بالقيمة لا بالمرجع (`&{type_name}` أو `&mut {type_name}`)."
                ));
            }
        }
        ContractRule::RequireOwnedSelfReceiver { fn_name } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            let owned_self = body.sig().is_some_and(|sig| {
                matches!(
                    sig.inputs.first(),
                    Some(syn::FnArg::Receiver(recv))
                        if recv.reference.is_none() && recv.colon_token.is_none()
                )
            });
            if !owned_self {
                return Err(format!(
                    "انتهاك الاستهلاك الخطّي في `{label}`: يجب أن يأخذ الأسلوب `{fn_name}` المستقبل `self` بالملكية لا بالمرجع (`&self` أو `&mut self`)."
                ));
            }
        }
        #[cfg(all(feature = "safety", feature = "taint"))]
        ContractRule::RequireUnsafeBlockInFn { fn_name } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            if !body.has_reachable_unsafe_block() {
                return Err(format!(
                    "انتهاك كتلة الأمان في `{label}`: يجب أن تحتوي الدالة `{fn_name}` كتلة `unsafe {{ ... }}` صريحة."
                ));
            }
        }
        #[cfg(all(feature = "safety", feature = "taint"))]
        ContractRule::RequireCallInUnsafeBlock { fn_name, callee } => {
            let body = parsed.unique_fn_body(label, fn_name)?;
            if !body.contains_call_in_unsafe_block_in_source(parsed, callee) {
                return Err(format!(
                    "انتهاك حصر `unsafe` في `{label}`: يجب استدعاء `{callee}` فعليًا داخل كتلة `unsafe {{ ... }}` صريحة في الدالة `{fn_name}` (لا يكفي وجود كتلة `unsafe {{}}` تمويهية منفصلة)."
                ));
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}
