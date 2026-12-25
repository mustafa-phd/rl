//! منشئ عقود التدريبات التصريحي (`DrillContract`) ومساعد اختبارات التحايل السلبية.
//!
//! يتيح تأليف قواعد التدريبات (آلات الحالة المختومة، سمات التخطيط `#[repr(...)]`،
//! خصوصية الحقول، أنواع الحقول، حظر اشتقاق السمات، وكتل `unsafe`، وسمات Rust 2024،
//! وتوقيعات الدوال وقيود الأنواع وHRTB) بطريقة قابلة للتركيب،
//! ويستدعي `check_safety_comments_for_unsafe_blocks` تلقائيًا عند تفعيل أي قاعدة `unsafe`.

mod eval;
mod security_rules;

use crate::ast::ParsedSource;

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
    RequireUnsafeBlockInFn {
        fn_name: &'static str,
    },
    RequireCallInUnsafeBlock {
        fn_name: &'static str,
        callee: &'static str,
    },
    RequireVolatileMmioFn {
        fn_name: &'static str,
        intrinsic: &'static str,
        required_tainted_params: usize,
    },
    RequireCtEqFn {
        fn_name: &'static str,
    },
    RequireCtEqMethod {
        type_name: &'static str,
        method_name: &'static str,
        delegate_fn: &'static str,
    },
    RequireBranchlessCtSelect {
        fn_name: &'static str,
    },
    RequireVolatileZeroizeFn {
        fn_name: &'static str,
        buf_param: &'static str,
    },
    RequireZeroizeDropImpl {
        type_name: &'static str,
        zeroize_fn: &'static str,
    },
    RequirePkceCtFn {
        fn_name: &'static str,
        allowed_ct_helpers: Vec<&'static str>,
    },
    RequirePaeOverflowGuard {
        fn_name: &'static str,
    },
    RequireGatewayCtFlows {
        fn_name: &'static str,
        mac_producer: &'static str,
        pkce_field: &'static str,
    },
    Custom(CustomRuleFn),
}

/// عقد تصريحي قابل للتركيب للتحقق من الثوابت البنيوية لملف تدريب واحد.
pub struct DrillContract {
    pub(crate) file_label: &'static str,
    pub(crate) rules: Vec<ContractRule>,
    pub(crate) check_safety_comments: bool,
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

    /// يفرض أن تستدعي `fn_name` الوصول المتطاير الحقيقي (`core::ptr::read_volatile`/`write_volatile`
    /// أو أساليب المؤشر) داخل كتلة `unsafe` بلا تفرّع/حلقة وبلا تظليل محلي مع تدفّق المعاملات المسمّاة.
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

// security-drift-lint: allow-file
    /// يفرض تنفيذ مقارنة ثابتة الزمن (`^`/`|` + `black_box`) بلا اختصار قصير الدائرة أو خروج مبكر.
    #[must_use]
    pub fn require_ct_eq_fn(mut self, fn_name: &'static str) -> Self {
        self.rules.push(ContractRule::RequireCtEqFn { fn_name });
        self
    }

    /// يفرض تفويض أسلوب مقارنة ثابتة الزمن إلى `delegate_fn` بتمرير `self` والوسيط أو تنفيذًا بتّيًا ثابت الزمن.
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
    #[must_use]
    pub fn require_branchless_ct_select(mut self, fn_name: &'static str) -> Self {
        self.rules
            .push(ContractRule::RequireBranchlessCtSelect { fn_name });
        self
    }

    /// يفرض التصفير المتطاير داخل حلقة مع `compiler_fence(Ordering::SeqCst)` وحظر `.fill(0)`.
    #[must_use]
    pub fn require_volatile_zeroize_fn(
        mut self,
        fn_name: &'static str,
        buf_param: &'static str,
    ) -> Self {
        self.rules.push(ContractRule::RequireVolatileZeroizeFn {
            fn_name,
            buf_param,
        });
        self
    }

    /// يفرض تنفيذ `Drop` على `type_name` بتمرير `self` إلى `zeroize_fn` وحظر `.fill(0)` و`panicking()`.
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
    #[must_use]
    pub fn require_pae_overflow_guard(mut self, fn_name: &'static str) -> Self {
        self.rules
            .push(ContractRule::RequirePaeOverflowGuard { fn_name });
        self
    }

    /// يفرض تدفّق وسم `MAC` وبصمة `PKCE` إلى دوال المقارنة ثابتة الزمن بلا مقارنات قصيرة الدائرة.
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
