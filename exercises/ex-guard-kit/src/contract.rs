//! منشئ عقود التدريبات التصريحي (`DrillContract`) ومساعد اختبارات التحايل السلبية.
//!
//! يتيح تأليف قواعد التدريبات (آلات الحالة المختومة، سمات التخطيط `#[repr(...)]`،
//! خصوصية الحقول، أنواع الحقول، حظر اشتقاق السمات، وكتل `unsafe`) بطريقة قابلة للتركيب،
//! ويستدعي `check_safety_comments_for_unsafe_blocks` تلقائيًا عند تفعيل أي قاعدة `unsafe`.

use crate::ast::ParsedSource;
use crate::safety::check_safety_comments_for_unsafe_blocks;

type CustomRuleFn = Box<dyn Fn(&ParsedSource, &str) -> Result<(), String>>;

enum ContractRule {
    SealedUnitStruct {
        struct_name: &'static str,
    },
    TraitSupertrait {
        trait_name: &'static str,
        supertrait: &'static str,
    },
    AllFieldsPrivate {
        struct_name: &'static str,
        required_fields: Vec<&'static str>,
    },
    FieldPrivate {
        struct_name: &'static str,
        field: &'static str,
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
    FieldTypeAnyIdent {
        struct_name: &'static str,
        field_name: &'static str,
        idents: Vec<&'static str>,
    },
    ForbidTraitOnType {
        type_name: &'static str,
        trait_name: &'static str,
    },
    RequireUnsafeBlockInFn {
        fn_name: &'static str,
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

    /// يضيف ملف تعريف متكامل لآلة حالة مختومة (`Sealed Typestate`):
    /// - يتحقق من `pub struct <State>(());` لكل حالة في `states`
    /// - يتحقق اختياريًا من `pub trait <Trait>: <Supertrait>`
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

    /// يفرض خصوصية الحقل المسمّى أو الفهرسي `field` في جميع تعريفات `struct <struct_name>`.
    #[must_use]
    pub fn require_field_private(mut self, struct_name: &'static str, field: &'static str) -> Self {
        self.rules
            .push(ContractRule::FieldPrivate { struct_name, field });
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

    /// يفرض أن يحتوي نوع الحقل `field_name` في جميع تعريفات `struct <struct_name>` أحد المعرّفات `idents`.
    #[must_use]
    pub fn require_field_type_any_ident(
        mut self,
        struct_name: &'static str,
        field_name: &'static str,
        idents: &[&'static str],
    ) -> Self {
        self.rules.push(ContractRule::FieldTypeAnyIdent {
            struct_name,
            field_name,
            idents: idents.to_vec(),
        });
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
    /// فحص تعليقات `// SAFETY:` عبر `check_safety_comments_for_unsafe_blocks`.
    #[must_use]
    pub fn require_unsafe_in_fn(mut self, fn_name: &'static str) -> Self {
        self.check_safety_comments = true;
        self.rules
            .push(ContractRule::RequireUnsafeBlockInFn { fn_name });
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
        let label = self.file_label;

        for rule in &self.rules {
            match rule {
                ContractRule::SealedUnitStruct { struct_name } => {
                    if !parsed.has_pub_sealed_unit_struct(struct_name) {
                        return Err(format!(
                            "انتهاك ثابت الإغلاق في `{label}`: يجب الإبقاء على `pub struct {struct_name}(());` مغلقًا في جميع التعريفات."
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
                ContractRule::FieldPrivate { struct_name, field } => {
                    if !parsed.struct_field_is_private(struct_name, field) {
                        return Err(format!(
                            "انتهاك التغليف في `{label}`: يجب أن يبقى الحقل `{struct_name}::{field}` خاصًا في جميع التعريفات."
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
                ContractRule::FieldTypeAnyIdent {
                    struct_name,
                    field_name,
                    idents,
                } => {
                    if !parsed.struct_field_type_contains_any_ident(struct_name, field_name, idents)
                    {
                        return Err(format!(
                            "انتهاك نوع الحقل في `{label}`: يجب أن يستخدم الحقل `{struct_name}::{field_name}` أحد الأنواع {:?}.",
                            idents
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
                ContractRule::RequireUnsafeBlockInFn { fn_name } => {
                    let body = parsed.unique_fn_body(label, fn_name)?;
                    if !body.has_unsafe_block() {
                        return Err(format!(
                            "انتهاك كتلة الأمان في `{label}`: يجب أن تحتوي الدالة `{fn_name}` كتلة `unsafe {{ ... }}` صريحة."
                        ));
                    }
                }
                ContractRule::Custom(check) => check(&parsed, raw_src)?,
            }
        }

        if self.check_safety_comments {
            check_safety_comments_for_unsafe_blocks(raw_src)?;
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
}

/// مساعد قابل لإعادة الاستخدام في الاختبارات الذاتية للمختبرات للتحقق من رفض قائمة طفرات تحايل.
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
