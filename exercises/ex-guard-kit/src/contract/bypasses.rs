//! مولّدات طفرات التحايل القابلة لإعادة الاستخدام (`BypassMutator`, `BypassCase`)
//! لاختبارات العقود السلبية في مجموعات تدريبات المختبرات العملية.

/// حالة تحايل سلبية مملوكة (`file_name`, `description`, `mutated_src`) قابلة للتمرير
/// إلى [`crate::DrillSuite::assert_contract_bypasses`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BypassCase {
    /// اسم ملف التدريب المستهدف داخل `drills/`.
    pub file_name: &'static str,
    /// وصف مختصر لنوع التحايل (يُعرض عند فشل الاختبار الذاتي).
    pub description: String,
    /// الشيفرة المصدرية المحوَّرة التي يجب أن يرفضها العقد.
    pub mutated_src: String,
}

impl BypassCase {
    /// يُنشئ حالة تحايل سلبية جديدة.
    #[must_use]
    pub fn new(
        file_name: &'static str,
        description: impl Into<String>,
        mutated_src: impl Into<String>,
    ) -> Self {
        Self {
            file_name,
            description: description.into(),
            mutated_src: mutated_src.into(),
        }
    }
}

fn replace_once_or_panic(base_src: &str, target: &str, replacement: &str, context: &str) -> String {
    assert!(
        base_src.contains(target),
        "BypassMutator ({context}): لم يُعثر على المقطع المستهدف `{target}` داخل الشيفرة الأساسية."
    );
    base_src.replacen(target, replacement, 1)
}

/// يحوّل إعلان حقل خاص `field_decl` إلى حقل عام `pub {field_decl}`.
#[must_use]
pub fn mutate_pub_field(base_src: &str, field_decl: &str) -> String {
    replace_once_or_panic(
        base_src,
        field_decl,
        &format!("pub {field_decl}"),
        "pub_field",
    )
}

/// يحوّل إعلان حقل خاص `field_decl` إلى حقل `pub(crate) {field_decl}`.
#[must_use]
pub fn mutate_pub_crate_field(base_src: &str, field_decl: &str) -> String {
    replace_once_or_panic(
        base_src,
        field_decl,
        &format!("pub(crate) {field_decl}"),
        "pub_crate_field",
    )
}

/// يحوّل وحدة ختم خاصة (`mod sealed`) إلى وحدة عامة (`pub mod sealed`).
#[must_use]
pub fn mutate_pub_sealed_mod(base_src: &str, mod_decl: &str) -> String {
    replace_once_or_panic(
        base_src,
        mod_decl,
        &format!("pub {mod_decl}"),
        "pub_sealed_mod",
    )
}

/// يسبق الشيفرة الأساسية بعنصر تمويهي (`struct`/`mod`/`const`/`fn`).
#[must_use]
pub fn mutate_prepend_decoy(base_src: &str, decoy_item: &str) -> String {
    format!("{decoy_item}\n{base_src}")
}

/// يحقن دالة مساعدة تحتوي `unsafe` خارج الدالة المستهدفة ويستدعيها قبل `call_site`.
#[must_use]
pub fn mutate_inject_unsafe_helper(base_src: &str, call_site: &str, helper_name: &str) -> String {
    let with_call = replace_once_or_panic(
        base_src,
        call_site,
        &format!("{helper_name}(); {call_site}"),
        "inject_unsafe_helper",
    );
    format!("fn {helper_name}() {{ unsafe {{ let _ = 1usize; }} }}\n{with_call}")
}

/// منشئ سلس لتوليد مصفوفة طفرات تحايل قياسية (الرؤية، الختم، البنى التمويهية، وحقن `unsafe`)
/// انطلاقًا من مقتطف أساسي واحد (`base_src`) دون تكرار نصوص الاختبار.
pub struct BypassMutator {
    file_name: &'static str,
    base_src: String,
    cases: Vec<BypassCase>,
}

impl BypassMutator {
    /// يبدأ منشئ طفرات تحايل لملف التدريب `file_name` انطلاقًا من الشيفرة الأساسية `base_src`.
    #[must_use]
    pub fn new(file_name: &'static str, base_src: impl Into<String>) -> Self {
        Self {
            file_name,
            base_src: base_src.into(),
            cases: Vec::new(),
        }
    }

    /// يضيف طفرة تجعل الحقل `field_decl` عامًا (`pub`).
    #[must_use]
    pub fn pub_field(mut self, field_decl: &str) -> Self {
        let mutated = mutate_pub_field(&self.base_src, field_decl);
        self.cases.push(BypassCase::new(
            self.file_name,
            format!("pub field bypass on `{field_decl}`"),
            mutated,
        ));
        self
    }

    /// يضيف طفرة تجعل الحقل `field_decl` مرئيًا داخل الحزمة (`pub(crate)`).
    #[must_use]
    pub fn pub_crate_field(mut self, field_decl: &str) -> Self {
        let mutated = mutate_pub_crate_field(&self.base_src, field_decl);
        self.cases.push(BypassCase::new(
            self.file_name,
            format!("pub(crate) field bypass on `{field_decl}`"),
            mutated,
        ));
        self
    }

    /// يضيف طفرة تجعل وحدة الختم (`mod sealed`) عامة (`pub mod sealed`).
    #[must_use]
    pub fn pub_sealed_mod(mut self, mod_decl: &str) -> Self {
        let mutated = mutate_pub_sealed_mod(&self.base_src, mod_decl);
        self.cases.push(BypassCase::new(
            self.file_name,
            format!("public sealed module bypass on `{mod_decl}`"),
            mutated,
        ));
        self
    }

    /// يضيف طفرة تكشف حقل الوحدة المغلق في `pub struct <Name>(());` إلى `pub struct <Name>(pub ());`.
    #[must_use]
    pub fn pub_sealed_unit_field(mut self, struct_name: &str) -> Self {
        let target = format!("pub struct {struct_name}(());");
        let replacement = format!("pub struct {struct_name}(pub ());");
        let mutated = replace_once_or_panic(
            &self.base_src,
            &target,
            &replacement,
            "pub_sealed_unit_field",
        );
        self.cases.push(BypassCase::new(
            self.file_name,
            format!("public sealed unit field bypass on `{struct_name}`"),
            mutated,
        ));
        self
    }

    /// يضيف طفرة تزيل قيد السمة العليا المختومة (مثل `: sealed::Sealed`).
    #[must_use]
    pub fn unseal_trait(mut self, trait_decl_with_super: &str, unsealed_decl: &str) -> Self {
        let mutated = replace_once_or_panic(
            &self.base_src,
            trait_decl_with_super,
            unsealed_decl,
            "unseal_trait",
        );
        self.cases.push(BypassCase::new(
            self.file_name,
            format!("unsealed trait bypass (`{unsealed_decl}`)"),
            mutated,
        ));
        self
    }

    /// يضيف طفرة تسبق الشيفرة الأساسية بعنصر تمويهي (`struct`/`mod`/`const`/`fn`).
    #[must_use]
    pub fn prepend_decoy(mut self, label: impl Into<String>, decoy_item: &str) -> Self {
        let mutated = mutate_prepend_decoy(&self.base_src, decoy_item);
        self.cases
            .push(BypassCase::new(self.file_name, label, mutated));
        self
    }

    /// يضيف طفرة تجمع بين إدراج عنصر تمويهي في الأعلى واستبدال مقطع في الشيفرة الأساسية
    /// (مثل نقل `#[repr(C)]` أو حقل `AtomicUsize` إلى بنية تمويهية).
    #[must_use]
    pub fn replace_with_decoy(
        mut self,
        label: impl Into<String>,
        target: &str,
        replacement: &str,
        decoy_item: &str,
    ) -> Self {
        let replaced =
            replace_once_or_panic(&self.base_src, target, replacement, "replace_with_decoy");
        let mutated = mutate_prepend_decoy(&replaced, decoy_item);
        self.cases
            .push(BypassCase::new(self.file_name, label, mutated));
        self
    }

    /// يضيف طفرة تحقن دالة مساعدة تحتوي `unsafe` وتستدعيها قبل `call_site`.
    #[must_use]
    pub fn inject_unsafe_helper(mut self, call_site: &str, helper_name: &str) -> Self {
        let mutated = mutate_inject_unsafe_helper(&self.base_src, call_site, helper_name);
        self.cases.push(BypassCase::new(
            self.file_name,
            format!("helper fn unsafe bypass via `{helper_name}`"),
            mutated,
        ));
        self
    }

    /// يضيف طفرة تحقن تعبير/كتلة `unsafe` مباشرة قبل `marker`.
    #[must_use]
    pub fn inject_unsafe_block(
        mut self,
        label: impl Into<String>,
        marker: &str,
        unsafe_stmt: &str,
    ) -> Self {
        let mutated = replace_once_or_panic(
            &self.base_src,
            marker,
            &format!("{unsafe_stmt} {marker}"),
            "inject_unsafe_block",
        );
        self.cases
            .push(BypassCase::new(self.file_name, label, mutated));
        self
    }

    /// يضيف طفرة استبدال عامة لمقطع واحد في الشيفرة الأساسية.
    #[must_use]
    pub fn replace(mut self, label: impl Into<String>, from: &str, to: &str) -> Self {
        let mutated = replace_once_or_panic(&self.base_src, from, to, "replace");
        self.cases
            .push(BypassCase::new(self.file_name, label, mutated));
        self
    }

    /// يضيف حالة تحايل مخصصة لنفس `file_name`.
    #[must_use]
    pub fn with_case(mut self, label: impl Into<String>, mutated_src: impl Into<String>) -> Self {
        self.cases
            .push(BypassCase::new(self.file_name, label, mutated_src));
        self
    }

    /// يستهلك المنشئ ويعيد جميع حالات التحايل المتراكمة.
    #[must_use]
    pub fn build(self) -> Vec<BypassCase> {
        self.cases
    }

    /// يلحق جميع حالات التحايل المتراكمة بقائمة موجودة.
    pub fn extend_into(self, out: &mut Vec<BypassCase>) {
        out.extend(self.cases);
    }
}

#[cfg(feature = "verifier-audit")]
impl super::DrillContract {
    #[cfg(feature = "taint")]
    pub(crate) fn enforces_volatile_drop_for(&self, target_type: &str) -> bool {
        self.rules.iter().any(|rule| {
            let super::ContractRule::RequireZeroizeDropImpl {
                type_name,
                zeroize_fn,
            } = rule
            else {
                return false;
            };
            *type_name == target_type
                && self.rules.iter().any(|other| {
                    matches!(
                        other,
                        super::ContractRule::RequireVolatileZeroizeFn { fn_name, .. }
                            if *fn_name == *zeroize_fn
                    )
                })
        })
    }

    #[cfg(not(feature = "taint"))]
    pub(crate) fn enforces_volatile_drop_for(&self, _target_type: &str) -> bool {
        false
    }
}
