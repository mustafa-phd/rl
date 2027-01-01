//! قوالب تصريحية مشتركة لبناء عقود التدريبات (`DrillContract`) وتشغيل مجموعات (`DrillSuite`).
//!
//! تجمع الأنماط المتكررة عبر حزم `exercises/ex-*/tests/*drill*.rs` دون إضعاف أي عقد أمني
//! أو فحص سلبي، مع الحفاظ الكامل على وضوح `fn drills_compile_and_pass()` واستدعاء
//! `DrillSuite::assert_contract_self_checks(...)` في كل حزمة.

use crate::contract::DrillContract;
use crate::drills::{DrillSuite, TempDirGuard};

/// المسار الكامل لسمة `Default` في اختبارات `forbid_trait_compile_fail`.
pub const DEFAULT_TRAIT_PATH: &str = "::core::default::Default";

/// ثلاثية السمات الخطية المحظورة على الأنواع وحيدة الاستهلاك (`Copy`, `Clone`, `Default`).
pub const LINEAR_FORBIDDEN_TRAITS: &[&str] = &["Copy", "Clone", DEFAULT_TRAIT_PATH];

/// مواصفة تصريحية لتدريب مكتبي معزول يُتحقّق منه عبر سائق خارجي غير قابل للتلاعب.
#[derive(Clone, Copy)]
pub struct LibDrillSpec {
    pub file_name: &'static str,
    pub crate_name: &'static str,
    pub forbid_unsafe: bool,
    pub driver_src: &'static str,
}

impl LibDrillSpec {
    /// يُنشئ مواصفة تدريب مكتبي يحظر `unsafe` (`forbid_unsafe = true`).
    #[must_use]
    pub const fn safe(
        file_name: &'static str,
        crate_name: &'static str,
        driver_src: &'static str,
    ) -> Self {
        Self {
            file_name,
            crate_name,
            forbid_unsafe: true,
            driver_src,
        }
    }

    /// يُنشئ مواصفة تدريب مكتبي يسمح بكتل `unsafe` خاضعة للتدقيق (`forbid_unsafe = false`).
    #[must_use]
    pub const fn allow_unsafe(
        file_name: &'static str,
        crate_name: &'static str,
        driver_src: &'static str,
    ) -> Self {
        Self {
            file_name,
            crate_name,
            forbid_unsafe: false,
            driver_src,
        }
    }
}

/// مواصفة تصريحية لمسبار فشل ترجمة خارجي (`compile_fail`) ضد مكتبة تدريب.
#[derive(Clone, Copy)]
pub struct ExternalCompileFailSpec {
    pub file_name: &'static str,
    pub expected_error_code: &'static str,
    pub expected_symbol: &'static str,
    pub probe_src: &'static str,
    pub unexpected_success_msg: &'static str,
}

impl ExternalCompileFailSpec {
    #[must_use]
    pub const fn new(
        file_name: &'static str,
        expected_error_code: &'static str,
        expected_symbol: &'static str,
        probe_src: &'static str,
        unexpected_success_msg: &'static str,
    ) -> Self {
        Self {
            file_name,
            expected_error_code,
            expected_symbol,
            probe_src,
            unexpected_success_msg,
        }
    }
}

/// مواصفة تصريحية لعقد آلة حالة مختومة (`sealed_typestate`) مقترنة بشاهد خطي مغلّف.
#[derive(Clone, Copy)]
pub struct SealedTypestateWitnessSpec {
    pub file_name: &'static str,
    pub state_markers: &'static [&'static str],
    pub state_trait: (&'static str, &'static str),
    pub container_type: &'static str,
    pub container_fields: &'static [&'static str],
    pub witness_type: &'static str,
    pub witness_fields: &'static [&'static str],
    pub transition_method: &'static str,
    pub entry_fn: &'static str,
    pub entry_calls: &'static [&'static str],
}

impl DrillContract {
    /// يفرض وجود السمة الداخلية `#![forbid(unsafe_code)]` في ملف التدريب.
    #[must_use]
    pub fn forbid_unsafe_attr(self) -> Self {
        self.require_inner_attr("#![forbid(unsafe_code)]")
    }

    /// يفرض خصوصية جميع حقول البنية `struct_name` وعزلها داخل وحدة (`mod`).
    #[must_use]
    pub fn private_encapsulated_struct(
        self,
        struct_name: &'static str,
        required_fields: &[&'static str],
    ) -> Self {
        self.require_all_fields_private(struct_name, required_fields)
            .require_encapsulated_in_mod(struct_name)
    }

    /// يحظر قائمة من السمات (`trait_names`) على النوع `type_name`.
    #[must_use]
    pub fn forbid_traits_on_type(
        mut self,
        type_name: &'static str,
        trait_names: &[&'static str],
    ) -> Self {
        for &trait_name in trait_names {
            self = self.forbid_trait_on_type(type_name, trait_name);
        }
        self
    }

    /// يحظر `Copy` و`Clone` على النوع `type_name`.
    #[must_use]
    pub fn forbid_copy_clone(self, type_name: &'static str) -> Self {
        self.forbid_traits_on_type(type_name, &["Copy", "Clone"])
    }

    /// يحظر `Copy` و`Clone` و`Default` على النوع `type_name`.
    #[must_use]
    pub fn forbid_copy_clone_default(self, type_name: &'static str) -> Self {
        self.forbid_traits_on_type(type_name, &["Copy", "Clone", "Default"])
    }

    /// يحظر استدعاء أي دالة من `callees` في أي موضع إنتاجي داخل ملف التدريب.
    #[must_use]
    pub fn forbid_calls(mut self, callees: &[&'static str]) -> Self {
        for &callee in callees {
            self = self.forbid_call(callee);
        }
        self
    }

    /// يحظر استدعاء أي دالة من `callees` داخل الدالة الوحيدة `fn_name`.
    #[must_use]
    pub fn forbid_calls_in_fn(mut self, fn_name: &'static str, callees: &[&'static str]) -> Self {
        for &callee in callees {
            self = self.forbid_call_in_fn(fn_name, callee);
        }
        self
    }

    /// يحظر أي استخدام لـ `unsafe` داخل ملف التدريب برسالة خطأ محددة.
    #[must_use]
    pub fn forbid_any_unsafe(self, err_msg: &'static str) -> Self {
        self.custom(move |parsed, _raw| {
            if parsed.has_any_unsafe_code() {
                return Err(err_msg.to_string());
            }
            Ok(())
        })
    }

    /// يبني عقدًا قياسيًا لآلة حالة مختومة مقترنة بشاهد خطي مغلّف يمنع `Copy`/`Clone`/`Default`.
    #[must_use]
    pub fn sealed_typestate_with_witness(spec: SealedTypestateWitnessSpec) -> Self {
        Self::new(spec.file_name)
            .sealed_typestate(
                spec.state_markers,
                Some(spec.state_trait),
                spec.container_type,
                spec.container_fields,
                true,
            )
            .forbid_unsafe_attr()
            .private_encapsulated_struct(spec.witness_type, spec.witness_fields)
            .forbid_copy_clone_default(spec.witness_type)
            .forbid_copy_clone_default(spec.container_type)
            .require_owned_self_receiver(spec.transition_method)
            .require_fn_calls(spec.entry_fn, spec.entry_calls)
    }
}

impl DrillSuite {
    /// يسجّل دفعة من التدريبات المكتبية المعزولة مع ربط كل تدريب بعقده عبر `contract_for`.
    #[must_use]
    pub fn add_lib_drills_with_contracts<F>(
        mut self,
        specs: &[LibDrillSpec],
        mut contract_for: F,
    ) -> Self
    where
        F: FnMut(&'static str) -> DrillContract,
    {
        for spec in specs {
            self = self.add_lib_with_driver_contract(
                contract_for(spec.file_name),
                spec.crate_name,
                spec.forbid_unsafe,
                spec.driver_src,
            );
        }
        self
    }

    /// يسجّل دفعة من مسابير فشل الترجمة الخارجية (`compile_fail`).
    #[must_use]
    pub fn expect_external_compile_fails(mut self, probes: &[ExternalCompileFailSpec]) -> Self {
        for probe in probes {
            self = self.expect_external_compile_fail(
                probe.file_name,
                probe.expected_error_code,
                probe.expected_symbol,
                probe.probe_src,
                probe.unexpected_success_msg,
            );
        }
        self
    }

    /// يضيف إثباتات سلبية (`E0277`) تؤكد أن `type_path` لا يطبّق أي سمة من `traits`.
    #[must_use]
    pub fn forbid_traits_compile_fail(
        mut self,
        file_name: &'static str,
        type_path: &'static str,
        traits: &[&'static str],
    ) -> Self {
        for &trait_path in traits {
            self = self.forbid_trait_compile_fail(file_name, type_path, trait_path);
        }
        self
    }

    /// يضيف إثباتات سلبية (`Copy`, `Clone`, `Default`) لجميع الأنواع الخطية في `type_paths`.
    #[must_use]
    pub fn forbid_linear_traits_compile_fail(
        mut self,
        file_name: &'static str,
        type_paths: &[&'static str],
    ) -> Self {
        for &type_path in type_paths {
            self = self.forbid_traits_compile_fail(file_name, type_path, LINEAR_FORBIDDEN_TRAITS);
        }
        self
    }

    /// يتحقّق في مجلد مؤقت معزول من رفض السائق الخارجي لتطبيق مزيف يجتاز حارس AST.
    pub fn assert_stub_driver_rejection(
        label: &str,
        spec: LibDrillSpec,
        contract: DrillContract,
        stub_src: &str,
    ) {
        let temp = TempDirGuard::new(label);
        let drills_dir = temp.path().join("drills");
        std::fs::create_dir_all(&drills_dir).expect("إنشاء مجلد مؤقت لفحص رفض التطبيق المزيف");
        std::fs::write(drills_dir.join(spec.file_name), stub_src)
            .expect("كتابة ملف التدريب المزيف");
        let errs = Self::new(label, temp.path())
            .add_lib_with_driver_contract(
                contract,
                spec.crate_name,
                spec.forbid_unsafe,
                spec.driver_src,
            )
            .run_collecting_errors();
        assert!(
            !errs.is_empty(),
            "فشل الفحص الذاتي لـ `{}`: كان يجب أن يرفض السائق الخارجي التطبيق المزيف حتى مع اجتياز حارس AST.",
            spec.file_name
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_typestate_with_witness_accepts_valid_and_rejects_clone_bypass() {
        let contract = DrillContract::sealed_typestate_with_witness(SealedTypestateWitnessSpec {
            file_name: "preset_test.rs",
            state_markers: &["Draft", "Approved"],
            state_trait: ("Stage", "sealed::Sealed"),
            container_type: "Ticket",
            container_fields: &["id", "_stage"],
            witness_type: "Permit",
            witness_fields: &["0"],
            transition_method: "approve",
            entry_fn: "run_flow",
            entry_calls: &["issue_permit", "new", "approve"],
        });

        let valid = r#"
#![forbid(unsafe_code)]
pub mod flow {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait Stage: sealed::Sealed {}
    pub struct Draft(());
    pub struct Approved(());
    impl sealed::Sealed for Draft {}
    impl sealed::Sealed for Approved {}
    impl Stage for Draft {}
    impl Stage for Approved {}
    pub struct Permit(());
    pub fn issue_permit() -> Permit { Permit(()) }
    pub struct Ticket<S: Stage> { id: u32, _stage: PhantomData<fn() -> S> }
    impl Ticket<Draft> {
        pub fn new(id: u32) -> Self { Self { id, _stage: PhantomData } }
        pub fn approve(self, _p: Permit) -> Ticket<Approved> {
            Ticket { id: self.id, _stage: PhantomData }
        }
    }
}
pub fn run_flow() -> flow::Ticket<flow::Approved> {
    let p = flow::issue_permit();
    flow::Ticket::new(1).approve(p)
}
"#;
        assert!(contract.verify(valid).is_ok());

        let clone_bypass = valid.replace(
            "pub struct Permit(());",
            "#[derive(Clone)]\npub struct Permit(());",
        );
        assert!(contract.verify(&clone_bypass).is_err());
    }

    #[test]
    fn forbid_calls_and_private_encapsulated_struct_enforce_invariants() {
        let contract = DrillContract::new("preset_helper.rs")
            .forbid_unsafe_attr()
            .private_encapsulated_struct("Token", &["0"])
            .forbid_calls(&["clone", "to_owned"])
            .forbid_copy_clone("Token");

        let valid = r#"
#![forbid(unsafe_code)]
pub mod gate {
    pub struct Token(u64);
    pub fn make(v: u64) -> Token { Token(v) }
}
"#;
        assert!(contract.verify(valid).is_ok());

        let pub_field_bypass = valid.replace("Token(u64)", "Token(pub u64)");
        assert!(contract.verify(&pub_field_bypass).is_err());

        let clone_call_bypass = valid.replace("Token(v)", "let _ = v.clone(); Token(v)");
        assert!(contract.verify(&clone_call_bypass).is_err());
    }
}
