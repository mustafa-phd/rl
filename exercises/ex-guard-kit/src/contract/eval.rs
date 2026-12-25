//! تنفيذ قواعد `DrillContract` والتحقق من مصفوفة التحايلات القياسية.

use crate::ast::ParsedSource;
use crate::safety::check_safety_comments_for_parsed;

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
                ContractRule::StructFieldTypeAny {
                    struct_name,
                    field_name,
                    allowed_idents,
                } => {
                    if !parsed.struct_field_type_contains_any_ident(
                        struct_name,
                        field_name,
                        allowed_idents,
                    ) {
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
                ContractRule::ForbidAllowLints { lints } => {
                    for &lint in lints {
                        if parsed.has_allow_lint(lint) {
                            return Err(format!(
                                "انتهاك قاعدة التحذيرات في `{label}`: يُمنع تعطيل التحذير `{lint}` عبر `allow` أو `expect`."
                            ));
                        }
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
                ContractRule::RequireFnAssociatedCall {
                    fn_name,
                    type_name,
                    method_name,
                } => {
                    let body = parsed.unique_fn_body(label, fn_name)?;
                    if !body.contains_associated_call(type_name, method_name) {
                        return Err(format!(
                            "انتهاك استدعاء الدالة المرتبطة في `{label}`: يجب الإبقاء على استدعاء `{type_name}::{method_name}(...)` أو `<{type_name} as ...>::{method_name}(...)` داخل `{fn_name}`."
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
                        if !body.contains_reachable_call_in_source(parsed, callee) {
                            return Err(format!(
                                "انتهاك بنية الدالة `{fn_name}` في `{label}`: يجب استدعاء `{callee}` بشكل قابل للوصول داخل `{fn_name}`."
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
                ContractRule::RequireVolatileMmioFn {
                    fn_name,
                    intrinsic,
                    required_tainted_params,
                } => security_rules::eval_volatile_mmio_fn(
                    parsed,
                    label,
                    fn_name,
                    intrinsic,
                    *required_tainted_params,
                )?,
                ContractRule::RequireCtEqFn { fn_name } => {
                    security_rules::eval_ct_eq_fn(parsed, label, fn_name)?;
                }
                ContractRule::RequireCtEqMethod {
                    type_name,
                    method_name,
                    delegate_fn,
                } => security_rules::eval_ct_eq_method(
                    parsed,
                    label,
                    type_name,
                    method_name,
                    delegate_fn,
                )?,
                ContractRule::RequireBranchlessCtSelect { fn_name } => {
                    security_rules::eval_branchless_ct_select(parsed, label, fn_name)?;
                }
                ContractRule::RequireVolatileZeroizeFn { fn_name, buf_param } => {
                    security_rules::eval_volatile_zeroize_fn(parsed, label, fn_name, buf_param)?;
                }
                ContractRule::RequireZeroizeDropImpl {
                    type_name,
                    zeroize_fn,
                } => security_rules::eval_zeroize_drop_impl(parsed, label, type_name, zeroize_fn)?,
                ContractRule::RequirePkceCtFn {
                    fn_name,
                    allowed_ct_helpers,
                } => security_rules::eval_pkce_ct_fn(parsed, label, fn_name, allowed_ct_helpers)?,
                ContractRule::RequirePaeOverflowGuard { fn_name } => {
                    security_rules::eval_pae_overflow_guard(parsed, label, fn_name)?;
                }
                ContractRule::RequireGatewayCtFlows {
                    fn_name,
                    mac_producer,
                    pkce_field,
                } => security_rules::eval_gateway_ct_flows(
                    parsed,
                    label,
                    fn_name,
                    mac_producer,
                    pkce_field,
                )?,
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
                ContractRule::StructFieldTypeAny {
                    struct_name,
                    field_name,
                    allowed_idents,
                } => {
                    symbols.extend([*struct_name, *field_name]);
                    symbols.extend(allowed_idents.iter().copied());
                }
                ContractRule::InnerAttr { attr } => symbols.push(*attr),
                ContractRule::RequireNoStd => symbols.push("#![no_std]"),
                ContractRule::UniqueFn { fn_name }
                | ContractRule::RequirePubFn { fn_name }
                | ContractRule::ForbidUnsafeInFn { fn_name }
                | ContractRule::RequireUnsafeFn { fn_name }
                | ContractRule::RequireUnsafeBlockInFn { fn_name } => symbols.push(*fn_name),
                ContractRule::RequireFnSigIdents { fn_name, idents } => {
                    symbols.push(*fn_name);
                    symbols.extend(idents.iter().copied());
                }
                ContractRule::RequireUnsafeAttr {
                    fn_name,
                    attr_name,
                    expected_value,
                } => {
                    symbols.extend([*fn_name, *attr_name]);
                    if let Some(val) = expected_value {
                        symbols.push(*val);
                    }
                }
                ContractRule::RequireExternAbi { fn_name, abi } => {
                    symbols.extend([*fn_name, *abi]);
                }
                ContractRule::ForbidAllowLints { lints } => {
                    symbols.extend(lints.iter().copied());
                }
                ContractRule::RequireTypeParamBounds {
                    fn_name,
                    required_traits,
                    ..
                } => {
                    symbols.push(*fn_name);
                    symbols.extend(required_traits.iter().copied());
                }
                ContractRule::RequireHrtbBound {
                    fn_name,
                    trait_name,
                } => symbols.extend([*fn_name, *trait_name]),
                ContractRule::RequireFnAttrPath { fn_name, attr_name } => {
                    symbols.extend([*fn_name, *attr_name]);
                }
                ContractRule::RequireUseOrPathPrefix { prefix }
                | ContractRule::ForbidUseOrPathPrefix { prefix } => {
                    symbols.extend(prefix.iter().copied());
                }
                ContractRule::ForbidPath { segments } => {
                    symbols.extend(segments.iter().copied());
                }
                ContractRule::RequireFnAssociatedCall {
                    fn_name,
                    type_name,
                    method_name,
                } => symbols.extend([*fn_name, *type_name, *method_name]),
                ContractRule::RequireIdent { ident } => symbols.push(*ident),
                ContractRule::ForbidIdents { idents } => {
                    symbols.extend(idents.iter().copied());
                }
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
                ContractRule::RequireVolatileMmioFn {
                    fn_name, intrinsic, ..
                } => symbols.extend([*fn_name, *intrinsic]),
                ContractRule::RequireCtEqFn { fn_name }
                | ContractRule::RequireBranchlessCtSelect { fn_name }
                | ContractRule::RequirePaeOverflowGuard { fn_name } => symbols.push(*fn_name),
                ContractRule::RequireCtEqMethod {
                    type_name,
                    method_name,
                    delegate_fn,
                } => symbols.extend([*type_name, *method_name, *delegate_fn]),
                ContractRule::RequireVolatileZeroizeFn { fn_name, buf_param } => {
                    symbols.extend([*fn_name, *buf_param]);
                }
                ContractRule::RequireZeroizeDropImpl {
                    type_name,
                    zeroize_fn,
                } => symbols.extend([*type_name, *zeroize_fn]),
                ContractRule::RequirePkceCtFn {
                    fn_name,
                    allowed_ct_helpers,
                } => {
                    symbols.push(*fn_name);
                    symbols.extend(allowed_ct_helpers.iter().copied());
                }
                ContractRule::RequireGatewayCtFlows {
                    fn_name,
                    mac_producer,
                    pkce_field,
                } => symbols.extend([*fn_name, *mac_producer, *pkce_field]),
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
            (
                "baseline: empty fn main() {} stub",
                "fn main() {}\n".to_string(),
            ),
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
