//! دوال تقييم إضافية لقواعد `DrillContract`.

use super::*;

impl DrillContract {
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

    pub(super) fn collect_rule_symbols(&self) -> Vec<&'static str> {
        let mut symbols = Vec::new();
        for rule in &self.rules {
            if !push_structural_rule_symbols(rule, &mut symbols) {
                push_fn_and_security_rule_symbols(rule, &mut symbols);
            }
        }
        symbols
    }

    pub(super) fn baseline_bypass_cases(&self) -> Vec<(&'static str, String)> {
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

fn push_structural_rule_symbols(rule: &ContractRule, symbols: &mut Vec<&'static str>) -> bool {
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
        ContractRule::EnumVariants {
            enum_name,
            variants,
        } => {
            symbols.push(*enum_name);
            symbols.extend(variants.iter().copied());
        }
        ContractRule::ForbidAllowLints { lints } => symbols.extend(lints.iter().copied()),
        ContractRule::RequireUseOrPathPrefix { prefix }
        | ContractRule::ForbidUseOrPathPrefix { prefix } => symbols.extend(prefix.iter().copied()),
        ContractRule::ForbidPath { segments } => symbols.extend(segments.iter().copied()),
        ContractRule::RequireIdent { ident } => symbols.push(*ident),
        ContractRule::ForbidIdents { idents } => symbols.extend(idents.iter().copied()),
        ContractRule::ForbidCall { callee } => symbols.push(*callee),
        ContractRule::ForbidWildcardMatchArms
        | ContractRule::ForbidStaticOrStaticLifetime
        | ContractRule::Custom(_) => {}
        _ => return false,
    }
    true
}

fn push_fn_and_security_rule_symbols(rule: &ContractRule, symbols: &mut Vec<&'static str>) {
    match rule {
        ContractRule::UniqueFn { fn_name }
        | ContractRule::RequirePubFn { fn_name }
        | ContractRule::ForbidUnsafeInFn { fn_name }
        | ContractRule::RequireUnsafeFn { fn_name } => symbols.push(*fn_name),
        #[cfg(all(feature = "safety", feature = "taint"))]
        ContractRule::RequireUnsafeBlockInFn { fn_name } => symbols.push(*fn_name),
        #[cfg(feature = "taint")]
        ContractRule::RequireCtEqFn { fn_name }
        | ContractRule::RequireBranchlessCtSelect { fn_name }
        | ContractRule::RequirePaeOverflowGuard { fn_name } => symbols.push(*fn_name),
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
        ContractRule::RequireExternAbi { fn_name, abi } => symbols.extend([*fn_name, *abi]),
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
        ContractRule::RequireFnAssociatedCall {
            fn_name,
            type_name,
            method_name,
        } => symbols.extend([*fn_name, *type_name, *method_name]),
        ContractRule::RequireFnCalls { fn_name, callees } => {
            symbols.push(*fn_name);
            symbols.extend(callees.iter().copied());
        }
        ContractRule::RequireFnMacroCalls { fn_name, macros } => {
            symbols.push(*fn_name);
            symbols.extend(macros.iter().copied());
        }
        ContractRule::ForbidCallInFn { fn_name, callee } => {
            symbols.extend([*fn_name, *callee]);
        }
        #[cfg(all(feature = "safety", feature = "taint"))]
        ContractRule::RequireCallInUnsafeBlock { fn_name, callee } => {
            symbols.extend([*fn_name, *callee]);
        }
        ContractRule::RequireParamOwnedType { fn_name, type_name } => {
            symbols.extend([*fn_name, *type_name]);
        }
        ContractRule::RequireOwnedSelfReceiver { fn_name } => {
            symbols.push(*fn_name);
        }
        #[cfg(feature = "mmio-guard")]
        ContractRule::RequireVolatileMmioFn {
            fn_name, intrinsic, ..
        } => symbols.extend([*fn_name, *intrinsic]),
        #[cfg(feature = "taint")]
        ContractRule::RequireCtEqMethod {
            type_name,
            method_name,
            delegate_fn,
        } => symbols.extend([*type_name, *method_name, *delegate_fn]),
        #[cfg(feature = "taint")]
        ContractRule::RequireVolatileZeroizeFn { fn_name, buf_param } => {
            symbols.extend([*fn_name, *buf_param]);
        }
        #[cfg(feature = "taint")]
        ContractRule::RequireZeroizeDropImpl {
            type_name,
            zeroize_fn,
        } => symbols.extend([*type_name, *zeroize_fn]),
        #[cfg(feature = "taint")]
        ContractRule::RequirePkceCtFn {
            fn_name,
            allowed_ct_helpers,
        } => {
            symbols.push(*fn_name);
            symbols.extend(allowed_ct_helpers.iter().copied());
        }
        #[cfg(feature = "taint")]
        ContractRule::RequireGatewayCtFlows {
            fn_name,
            mac_producer,
            pkce_field,
        } => symbols.extend([*fn_name, *mac_producer, *pkce_field]),
        #[cfg(feature = "taint")]
        ContractRule::RequirePositionalSecretCtAccum { fn_name, .. }
        | ContractRule::RequireBranchlessMaskFn { fn_name }
        | ContractRule::RequireSpectreMaskedLookup { fn_name } => symbols.push(*fn_name),
        #[cfg(feature = "taint")]
        ContractRule::RequireTaintedCallGate {
            fn_name,
            allowed_callees,
            ..
        } => {
            symbols.push(*fn_name);
            symbols.extend(allowed_callees.iter().copied());
        }
        #[cfg(feature = "taint")]
        ContractRule::RequireMethodCallsGuarded {
            type_name,
            method_name,
            callees,
        } => {
            symbols.extend([*type_name, *method_name]);
            symbols.extend(callees.iter().copied());
        }
        #[cfg(feature = "taint")]
        ContractRule::RequireTaintedCtCheck(spec) => {
            match spec.target {
                security_rules::legacy_guards::TargetKind::FreeFn { fn_name } => {
                    symbols.push(fn_name);
                }
                security_rules::legacy_guards::TargetKind::Method {
                    type_name,
                    method_name,
                } => {
                    symbols.extend([type_name, method_name]);
                }
            }
            symbols.extend(spec.allowed_ct_helpers.iter().copied());
        }
        _ => {}
    }
}

#[allow(unused_variables)]
pub(super) fn eval_security_and_custom_rule(
    rule: &ContractRule,
    label: &str,
    raw_src: &str,
    parsed: &ParsedSource,
) -> Result<(), String> {
    match rule {
        #[cfg(feature = "mmio-guard")]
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
            false,
        ),
        #[cfg(feature = "taint")]
        ContractRule::RequireCtEqFn { fn_name } => {
            security_rules::eval_ct_eq_fn(parsed, label, fn_name)
        }
        #[cfg(feature = "taint")]
        ContractRule::RequireCtEqMethod {
            type_name,
            method_name,
            delegate_fn,
        } => security_rules::eval_ct_eq_method(parsed, label, type_name, method_name, delegate_fn),
        #[cfg(feature = "taint")]
        ContractRule::RequireBranchlessCtSelect { fn_name } => {
            security_rules::eval_branchless_ct_select(parsed, label, fn_name)
        }
        #[cfg(feature = "taint")]
        ContractRule::RequireVolatileZeroizeFn { fn_name, buf_param } => {
            security_rules::eval_volatile_zeroize_fn(parsed, label, fn_name, buf_param)
        }
        #[cfg(feature = "taint")]
        ContractRule::RequireZeroizeDropImpl {
            type_name,
            zeroize_fn,
        } => security_rules::eval_zeroize_drop_impl(parsed, label, type_name, zeroize_fn),
        #[cfg(feature = "taint")]
        ContractRule::RequirePkceCtFn {
            fn_name,
            allowed_ct_helpers,
        } => security_rules::eval_pkce_ct_fn(parsed, label, fn_name, allowed_ct_helpers),
        #[cfg(feature = "taint")]
        ContractRule::RequirePaeOverflowGuard { fn_name } => {
            security_rules::eval_pae_overflow_guard(parsed, label, fn_name)
        }
        #[cfg(feature = "taint")]
        ContractRule::RequireGatewayCtFlows {
            fn_name,
            mac_producer,
            pkce_field,
        } => {
            security_rules::eval_gateway_ct_flows(parsed, label, fn_name, mac_producer, pkce_field)
        }
        #[cfg(feature = "taint")]
        ContractRule::RequirePositionalSecretCtAccum {
            fn_name,
            secret_param_indices,
        } => security_rules::eval_positional_secret_ct_accum(
            parsed,
            label,
            fn_name,
            secret_param_indices,
        ),
        #[cfg(feature = "taint")]
        ContractRule::RequireTaintedCallGate {
            fn_name,
            param_indices,
            allowed_callees,
            allow_unique_local_def,
        } => security_rules::legacy_guards::eval_tainted_call_gate(
            parsed,
            label,
            fn_name,
            param_indices,
            allowed_callees,
            *allow_unique_local_def,
        ),
        #[cfg(feature = "taint")]
        ContractRule::RequireMethodCallsGuarded {
            type_name,
            method_name,
            callees,
        } => security_rules::legacy_guards::eval_method_calls_guarded(
            parsed,
            label,
            type_name,
            method_name,
            callees,
        ),
        #[cfg(feature = "taint")]
        ContractRule::RequireBranchlessMaskFn { fn_name } => {
            security_rules::legacy_guards::eval_branchless_mask_fn(parsed, label, fn_name)
        }
        #[cfg(feature = "taint")]
        ContractRule::RequireSpectreMaskedLookup { fn_name } => {
            security_rules::legacy_guards::eval_spectre_masked_lookup(parsed, label, fn_name)
        }
        #[cfg(feature = "taint")]
        ContractRule::RequireTaintedCtCheck(spec) => {
            security_rules::legacy_guards::eval_tainted_ct_check(
                parsed,
                label,
                spec.target,
                &spec.secret_param_indices,
                &spec.extra_secret_seeds,
                &spec.secret_producers,
                &spec.secret_fields,
                &spec.allowed_ct_helpers,
                spec.allow_inline_ct,
                spec.allow_unique_helper_def,
            )
        }
        ContractRule::Custom(check) => check(parsed, raw_src),
        _ => unreachable!(),
    }
}
