//! منشئ عقود التدريبات التصريحي (`DrillContract`) ومساعد اختبارات التحايل السلبية.
//!
//! يتيح تأليف قواعد التدريبات (آلات الحالة المختومة، سمات التخطيط `#[repr(...)]`،
//! خصوصية الحقول، أنواع الحقول، حظر اشتقاق السمات، وكتل `unsafe`، وسمات Rust 2024،
//! وتوقيعات الدوال وقيود الأنواع وHRTB) بطريقة قابلة للتركيب،
//! ويستدعي `check_safety_comments_for_unsafe_blocks` تلقائيًا عند تفعيل أي قاعدة `unsafe`.

mod builders;
#[cfg(feature = "taint")]
pub use builders::TaintedCtRuleInput;
pub use builders::assert_guard_rejects_bypasses;
mod bypasses;
pub use bypasses::{
    BypassCase, BypassMutator, mutate_inject_unsafe_helper, mutate_prepend_decoy,
    mutate_pub_crate_field, mutate_pub_field, mutate_pub_sealed_mod,
};
mod eval;
#[cfg(feature = "taint")]
pub(crate) mod security_rules;

use ex_ast_core::ast::ParsedSource;

pub(crate) type CustomRuleFn = Box<dyn Fn(&ParsedSource, &str) -> Result<(), String>>;

pub(crate) enum ContractRule {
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
    StructFieldTypeAny {
        struct_name: &'static str,
        field_name: &'static str,
        allowed_idents: Vec<&'static str>,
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
    RequirePubFn {
        fn_name: &'static str,
    },
    RequireFnSigIdents {
        fn_name: &'static str,
        idents: Vec<&'static str>,
    },
    ForbidFnSigIdents {
        fn_name: &'static str,
        idents: Vec<&'static str>,
    },
    RequireUnsafeAttr {
        fn_name: &'static str,
        attr_name: &'static str,
        expected_value: Option<&'static str>,
    },
    RequireExternAbi {
        fn_name: &'static str,
        abi: &'static str,
    },
    ForbidAllowLints {
        lints: Vec<&'static str>,
    },
    RequireTypeParamBounds {
        fn_name: &'static str,
        required_traits: Vec<&'static str>,
        require_static: bool,
    },
    RequireHrtbBound {
        fn_name: &'static str,
        trait_name: &'static str,
    },
    ForbidUnsafeInFn {
        fn_name: &'static str,
    },
    RequireFnAttrPath {
        fn_name: &'static str,
        attr_name: &'static str,
    },
    RequireUseOrPathPrefix {
        prefix: Vec<&'static str>,
    },
    ForbidUseOrPathPrefix {
        prefix: Vec<&'static str>,
    },
    ForbidPath {
        segments: Vec<&'static str>,
    },
    RequireFnAssociatedCall {
        fn_name: &'static str,
        type_name: &'static str,
        method_name: &'static str,
    },
    RequireIdent {
        ident: &'static str,
    },
    ForbidIdents {
        idents: Vec<&'static str>,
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
    RequireOwnedSelfReceiver {
        fn_name: &'static str,
    },
    #[cfg(all(feature = "safety", feature = "taint"))]
    RequireUnsafeBlockInFn {
        fn_name: &'static str,
    },
    #[cfg(all(feature = "safety", feature = "taint"))]
    RequireCallInUnsafeBlock {
        fn_name: &'static str,
        callee: &'static str,
    },
    #[cfg(feature = "mmio-guard")]
    RequireVolatileMmioFn {
        fn_name: &'static str,
        intrinsic: &'static str,
        required_tainted_params: usize,
    },
    #[cfg(feature = "taint")]
    RequireCtEqFn {
        fn_name: &'static str,
    },
    #[cfg(feature = "taint")]
    RequireCtEqMethod {
        type_name: &'static str,
        method_name: &'static str,
        delegate_fn: &'static str,
    },
    #[cfg(feature = "taint")]
    RequireBranchlessCtSelect {
        fn_name: &'static str,
    },
    #[cfg(feature = "taint")]
    RequireVolatileZeroizeFn {
        fn_name: &'static str,
        buf_param: &'static str,
    },
    #[cfg(feature = "taint")]
    RequireZeroizeDropImpl {
        type_name: &'static str,
        zeroize_fn: &'static str,
    },
    #[cfg(feature = "taint")]
    RequirePkceCtFn {
        fn_name: &'static str,
        allowed_ct_helpers: Vec<&'static str>,
    },
    #[cfg(feature = "taint")]
    RequirePaeOverflowGuard {
        fn_name: &'static str,
    },
    #[cfg(feature = "taint")]
    RequireGatewayCtFlows {
        fn_name: &'static str,
        mac_producer: &'static str,
        pkce_field: &'static str,
    },
    #[cfg(feature = "taint")]
    RequirePositionalSecretCtAccum {
        fn_name: &'static str,
        secret_param_indices: Vec<usize>,
    },
    #[cfg(feature = "taint")]
    RequireTaintedCallGate {
        fn_name: &'static str,
        param_indices: Vec<usize>,
        allowed_callees: Vec<&'static str>,
        allow_unique_local_def: bool,
    },
    #[cfg(feature = "taint")]
    RequireMethodCallsGuarded {
        type_name: &'static str,
        method_name: &'static str,
        callees: Vec<&'static str>,
    },
    #[cfg(feature = "taint")]
    RequireBranchlessMaskFn {
        fn_name: &'static str,
    },
    #[cfg(feature = "taint")]
    RequireSpectreMaskedLookup {
        fn_name: &'static str,
    },
    #[cfg(feature = "taint")]
    RequireTaintedCtCheck(security_rules::legacy_guards::TaintedCtSpec),
    Custom(CustomRuleFn),
}

/// عقد تصريحي قابل للتركيب للتحقق من الثوابت البنيوية لملف تدريب واحد.
pub struct DrillContract {
    pub(crate) file_label: &'static str,
    pub(crate) rules: Vec<ContractRule>,
    #[cfg(feature = "safety")]
    pub(crate) check_safety_comments: bool,
}

impl DrillContract {
    /// يُنشئ عقدًا تصريحيًا جديدًا لملف التدريب المحدّد.
    #[must_use]
    pub fn new(file_label: &'static str) -> Self {
        Self {
            file_label,
            rules: Vec::new(),
            #[cfg(feature = "safety")]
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
    ///   برؤية موروثة `Visibility::Inherited` مع `pub trait Sealed` ودون أي `pub use` يعيد تصديرها)
    ///   عند تمرير مسار مؤهّل مثل `sealed::Sealed`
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
                let raw_mod = prefix.rsplit("::").next().unwrap_or(prefix).trim();
                let mod_name = raw_mod.strip_prefix("r#").unwrap_or(raw_mod);
                let raw_trait = leaf.trim();
                let sealed_trait = raw_trait.strip_prefix("r#").unwrap_or(raw_trait);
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
        self.rules.push(ContractRule::ForbidTraitOnType {
            type_name: wrapper_struct,
            trait_name: "Copy",
        });
        self.rules.push(ContractRule::ForbidTraitOnType {
            type_name: wrapper_struct,
            trait_name: "Clone",
        });
        self.rules.push(ContractRule::ForbidTraitOnType {
            type_name: wrapper_struct,
            trait_name: "Default",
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

    /// يفرض أن تكون الدالة الوحيدة `fn_name` عامة (`pub`).
    #[must_use]
    pub fn require_pub_fn(mut self, fn_name: &'static str) -> Self {
        self.rules.push(ContractRule::RequirePubFn { fn_name });
        self
    }

    /// يفرض أن يحتوي توقيع الدالة الوحيدة `fn_name` جميع المعرّفات المطلوبة `idents`.
    #[must_use]
    pub fn require_fn_sig_idents(mut self, fn_name: &'static str, idents: &[&'static str]) -> Self {
        self.rules.push(ContractRule::RequireFnSigIdents {
            fn_name,
            idents: idents.to_vec(),
        });
        self
    }

    /// يفرض وجود سمة Rust 2024 `#[unsafe(<attr_name>)]` أو `#[unsafe(<attr_name> = "<value>")]`
    /// مباشرةً فوق الدالة الوحيدة `fn_name`.
    #[must_use]
    pub fn require_unsafe_attr(
        mut self,
        fn_name: &'static str,
        attr_name: &'static str,
        expected_value: Option<&'static str>,
    ) -> Self {
        self.rules.push(ContractRule::RequireUnsafeAttr {
            fn_name,
            attr_name,
            expected_value,
        });
        self
    }

    /// يفرض أن تكون الدالة الوحيدة `fn_name` معرّفة بـ `extern "<abi>"`.
    #[must_use]
    pub fn require_extern_abi(mut self, fn_name: &'static str, abi: &'static str) -> Self {
        self.rules
            .push(ContractRule::RequireExternAbi { fn_name, abi });
        self
    }

    /// يحظر كتم أي من التحذيرات في `lints` عبر `#[allow(...)]` أو `#![allow(...)]`
    /// أو `#[expect(...)]` أو `#![expect(...)]` (بما في ذلك داخل `cfg_attr` و`macro_rules!`).
    #[must_use]
    pub fn forbid_allow_lints(mut self, lints: &[&'static str]) -> Self {
        self.rules.push(ContractRule::ForbidAllowLints {
            lints: lints.to_vec(),
        });
        self
    }

    /// يفرض أن تحتوي جميع تعريفات `struct <struct_name>` الحقل `<field_name>` بنوع يشير
    /// إلى أحد المعرّفات المسموح بها في `allowed_idents`.
    #[must_use]
    pub fn require_struct_field_type_any(
        mut self,
        struct_name: &'static str,
        field_name: &'static str,
        allowed_idents: &[&'static str],
    ) -> Self {
        self.rules.push(ContractRule::StructFieldTypeAny {
            struct_name,
            field_name,
            allowed_idents: allowed_idents.to_vec(),
        });
        self
    }

    /// يفرض بشكل مستقل عن الترتيب أن يحمل أحد معاملات النوع في الدالة الوحيدة `fn_name`
    /// جميع قيود السمات `required_traits` (ومدة `'static` اختياريًا عند `require_static = true`).
    #[must_use]
    pub fn require_type_param_bounds(
        mut self,
        fn_name: &'static str,
        required_traits: &[&'static str],
        require_static: bool,
    ) -> Self {
        self.rules.push(ContractRule::RequireTypeParamBounds {
            fn_name,
            required_traits: required_traits.to_vec(),
            require_static,
        });
        self
    }

    /// يفرض وجود قيد عالي الرتبة (HRTB) مثل `for<'r> <trait_name><'r>` في توقيع الدالة الوحيدة `fn_name`.
    #[must_use]
    pub fn require_hrtb_bound(mut self, fn_name: &'static str, trait_name: &'static str) -> Self {
        self.rules.push(ContractRule::RequireHrtbBound {
            fn_name,
            trait_name,
        });
        self
    }

    /// يحظر استخدام `unsafe fn` أو أي كتلة `unsafe { ... }` داخل الدالة الوحيدة `fn_name`.
    #[must_use]
    pub fn forbid_unsafe_in_fn(mut self, fn_name: &'static str) -> Self {
        self.rules.push(ContractRule::ForbidUnsafeInFn { fn_name });
        self
    }

    /// يفرض وجود سمة باسم المسار `attr_name` (مثل `#[must_use]` أو `#[must_use = "..."]`)
    /// مباشرةً فوق الدالة الوحيدة `fn_name`.
    #[must_use]
    pub fn require_fn_attr_path(mut self, fn_name: &'static str, attr_name: &'static str) -> Self {
        self.rules
            .push(ContractRule::RequireFnAttrPath { fn_name, attr_name });
        self
    }

    /// يفرض وجود استيراد `use` أو مسار يبدأ بالمقاطع `prefix` (مثل `&["core", "fmt"]`).
    #[must_use]
    pub fn require_use_or_path_prefix(mut self, prefix: &[&'static str]) -> Self {
        self.rules.push(ContractRule::RequireUseOrPathPrefix {
            prefix: prefix.to_vec(),
        });
        self
    }

    /// يحظر أي استيراد `use` أو مسار يبدأ بالمقاطع `prefix` (مثل `&["std", "ptr"]`).
    #[must_use]
    pub fn forbid_use_or_path_prefix(mut self, prefix: &[&'static str]) -> Self {
        self.rules.push(ContractRule::ForbidUseOrPathPrefix {
            prefix: prefix.to_vec(),
        });
        self
    }

    /// يحظر أي مسار ينتهي بالمقاطع `segments` (مثل `&["Box", "leak"]`).
    #[must_use]
    pub fn forbid_path(mut self, segments: &[&'static str]) -> Self {
        self.rules.push(ContractRule::ForbidPath {
            segments: segments.to_vec(),
        });
        self
    }

    /// يفرض وجود استدعاء مرتبط `type_name::method_name(...)` أو `<type_name as ...>::method_name(...)`
    /// داخل الدالة الوحيدة `fn_name`.
    #[must_use]
    pub fn require_fn_associated_call(
        mut self,
        fn_name: &'static str,
        type_name: &'static str,
        method_name: &'static str,
    ) -> Self {
        self.rules.push(ContractRule::RequireFnAssociatedCall {
            fn_name,
            type_name,
            method_name,
        });
        self
    }

    /// يفرض وجود المعرّف `ident` في شجرة الـ AST الإنتاجية لملف التدريب.
    #[must_use]
    pub fn require_ident(mut self, ident: &'static str) -> Self {
        self.rules.push(ContractRule::RequireIdent { ident });
        self
    }

    /// يحظر ظهور أي معرّف من `idents` في شجرة الـ AST الإنتاجية لملف التدريب.
    #[must_use]
    pub fn forbid_idents(mut self, idents: &[&'static str]) -> Self {
        self.rules.push(ContractRule::ForbidIdents {
            idents: idents.to_vec(),
        });
        self
    }
}
