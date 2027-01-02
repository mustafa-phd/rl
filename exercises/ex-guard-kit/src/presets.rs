//! قوالب تصريحية مشتركة لبناء عقود التدريبات (`DrillContract`) وتشغيل مجموعات (`DrillSuite`).
//!
//! تجمع الأنماط المتكررة عبر حزم `exercises/ex-*/tests/*drill*.rs` دون إضعاف أي عقد أمني
//! أو فحص سلبي، مع الحفاظ الكامل على وضوح `fn drills_compile_and_pass()` واستدعاء
//! `DrillSuite::assert_contract_self_checks(...)` في كل حزمة.

use crate::contract::DrillContract;
use crate::drills::{DrillSuite, TempDirGuard};
#[cfg(feature = "taint")]
use crate::reachability::reachable_local_helper_bodies;
#[cfg(feature = "taint")]
use ex_ast_core::{FnBody, ParsedSource};

/// المسار الكامل لسمة `Default` في اختبارات `forbid_trait_compile_fail`.
pub const DEFAULT_TRAIT_PATH: &str = "::core::default::Default";

/// ثلاثية السمات الخطية المحظورة على الأنواع وحيدة الاستهلاك (`Copy`, `Clone`, `Default`).
pub const LINEAR_FORBIDDEN_TRAITS: &[&str] = &["Copy", "Clone", DEFAULT_TRAIT_PATH];

/// قائمة الدوال والأساليب القابلة للانهيار المحظورة في العقود الخالية من الذعر.
pub const PANIC_FREE_FORBIDDEN_CALLS: &[&str] = &[
    "unwrap",
    "expect",
    "unwrap_unchecked",
    "unwrap_err",
    "expect_err",
    "panic_any",
    "split_at",
    "split_at_mut",
    "copy_from_slice",
];

/// قائمة ماكروز الانهيار المحظورة على الدوال الجذرية (مع السماح بـ `todo!` في قوالب البداية).
pub const PANIC_FREE_ROOT_MACROS: &[&str] = &[
    "panic",
    "unreachable",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "unimplemented",
];

/// قائمة ماكروز الانهيار المحظورة على الدوال المساعدة المحلية (بما فيها `todo!`).
pub const PANIC_FREE_HELPER_MACROS: &[&str] = &[
    "panic",
    "unreachable",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "unimplemented",
    "todo",
];

#[cfg(feature = "taint")]
fn check_single_body_panic_free_and_checked(
    parsed: &ParsedSource,
    body: &FnBody<'_>,
    label: &str,
    owner: &str,
    forbid_todo: bool,
) -> Result<(), String> {
    let forbidden_macros = if forbid_todo {
        PANIC_FREE_HELPER_MACROS
    } else {
        PANIC_FREE_ROOT_MACROS
    };
    if body.contains_any_macro_call(forbidden_macros) {
        return Err(format!(
            "انتهاك انعدام الانهيارات في `{label}`: يُمنع استدعاء ماكروز الانهيار (`panic!`/`unreachable!`/`assert*!`/`debug_assert*!`/`unimplemented!`) داخل `{owner}`."
        ));
    }
    if body.has_index_expr_in_source(parsed) {
        return Err(format!(
            "انتهاك الفهرسة الآمنة في `{label}`: تُمنع الفهرسة المباشرة `[...]` أو `core::ops::Index`/`IndexMut` القابلة للانهيار داخل `{owner}`؛ استخدم `.get(...)` أو `split_at_checked(...)`."
        ));
    }
    if body.has_as_cast_to_in_source(parsed, "usize") {
        return Err(format!(
            "انتهاك تحويل الإزاحات في `{label}`: يُمنع اقتطاع `as usize` (مباشرةً أو عبر مسار/اسم مستعار) داخل `{owner}`؛ استخدم `usize::try_from` أو `usize::from`."
        ));
    }
    if body.has_unchecked_arith_op_in_source(parsed) {
        return Err(format!(
            "انتهاك الحساب الآمن في `{label}`: يُمنع الحساب أو الإزاحة غير المفحوصة (`+`/`-`/`*`/`/`/`%`/`<<`/`>>` أو `core::ops::*`) داخل `{owner}`؛ استخدم `checked_*` أو `saturating_*`."
        ));
    }
    Ok(())
}

#[cfg(feature = "taint")]
fn check_body_and_reachable_helpers(
    parsed: &ParsedSource,
    body: &FnBody<'_>,
    label: &str,
    owner: &str,
    exempt_helpers: &[&str],
) -> Result<(), String> {
    check_single_body_panic_free_and_checked(parsed, body, label, owner, false)?;
    for (helper_name, helper_body) in reachable_local_helper_bodies(parsed, body) {
        if exempt_helpers.contains(&helper_name.as_str()) {
            continue;
        }
        let helper_owner = format!("{owner} -> {helper_name}");
        check_single_body_panic_free_and_checked(parsed, &helper_body, label, &helper_owner, true)?;
    }
    Ok(())
}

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

    /// قالب تصريحي مشترك يفرض انعدام `unsafe` وانعدام الانهيارات والفهرسة والحساب غير المفحوص
    /// واقتطاع `as usize` على مستوى الوحدة والدوال والأساليب الجذرية وجميع دوالها المساعدة المحلية.
    #[cfg(feature = "taint")]
    #[must_use]
    pub fn panic_free_checked_module(
        self,
        fn_names: &'static [&'static str],
        method_targets: &'static [(&'static str, &'static str)],
        exempt_helpers: &'static [&'static str],
    ) -> Self {
        let label = self.file_label();
        self.forbid_any_unsafe(
            "انتهاك الأمان الصفري: يُمنع استخدام `unsafe` في هذه الوحدة الخالية من الذعر؛ التزم بواجهات Rust 2024 الآمنة.",
        )
        .forbid_calls(PANIC_FREE_FORBIDDEN_CALLS)
        .custom(move |parsed, _| {
            for &fn_name in fn_names {
                let body = parsed.unique_fn_body(label, fn_name)?;
                check_body_and_reachable_helpers(parsed, &body, label, fn_name, exempt_helpers)?;
            }
            for &(type_name, method_name) in method_targets {
                let body = parsed.unique_method_body(label, type_name, method_name)?;
                let owner = format!("{type_name}::{method_name}");
                check_body_and_reachable_helpers(parsed, &body, label, &owner, exempt_helpers)?;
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
        assert!(
            std::fs::create_dir_all(&drills_dir).is_ok(),
            "إنشاء مجلد مؤقت لفحص رفض التطبيق المزيف"
        );
        assert!(
            std::fs::write(drills_dir.join(spec.file_name), stub_src).is_ok(),
            "كتابة ملف التدريب المزيف"
        );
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
