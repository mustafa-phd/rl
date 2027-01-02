#![cfg(test)]
#![forbid(unsafe_code)]

mod drill_drivers;
mod drills_self_checks;

use ex_guard_kit::{DrillContract, DrillSuite, ParsedSource};

fn assert_crate_safety_invariants() {
    let lib_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("lib.rs");
    let raw_src =
        std::fs::read_to_string(&lib_path).expect("قراءة src/lib.rs للتحقق من ثوابت أمان الحزمة");
    let parsed = ParsedSource::parse_cached_or_panic(&raw_src);

    assert!(
        parsed.has_inner_attr("#![cfg_attr(not(test), no_std)]"),
        "انتهاك ثابت `#![no_std]`: يجب الإبقاء على `#![cfg_attr(not(test), no_std)]` في `src/lib.rs`."
    );

    for safe_mod in ["fixed_buf", "hal", "milestone", "sandbox", "xdp"] {
        assert!(
            parsed.mod_has_attr(safe_mod, "#[forbid(unsafe_code)]"),
            "انتهاك ثابت عزل `unsafe`: يجب الإبقاء على `#[forbid(unsafe_code)]` مباشرةً فوق `pub mod {safe_mod};` في `src/lib.rs`."
        );
    }
}

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_nostd_core_not_std.rs" => DrillContract::new("01_nostd_core_not_std.rs")
            .require_no_std()
            .require_trait_impl_for("Write", "TinyLog")
            .require_use_or_path_prefix(&["core", "fmt"])
            .require_pub_fn("format_boot_tag"),
        "02_rust2024_unsafe_attr.rs" => DrillContract::new("02_rust2024_unsafe_attr.rs")
            .require_pub_fn("xdp_status_code")
            .require_extern_abi("xdp_status_code", "C")
            .require_unsafe_attr("xdp_status_code", "no_mangle", None)
            .require_unsafe_attr("xdp_status_code", "link_section", Some(".text"))
            .forbid_unsafe_in_fn("xdp_status_code"),
        "03_unsafe_op_in_unsafe_fn_mmio.rs" => {
            DrillContract::new("03_unsafe_op_in_unsafe_fn_mmio.rs")
                .require_pub_fn("mmio_read_u32")
                .require_unsafe_fn("mmio_read_u32")
                .require_volatile_mmio_fn("mmio_read_u32", "read_volatile", 1)
                .require_pub_fn("mmio_write_u32")
                .require_unsafe_fn("mmio_write_u32")
                .require_volatile_mmio_fn("mmio_write_u32", "write_volatile", 2)
                .forbid_allow_lints(&[
                    "unsafe_op_in_unsafe_fn",
                    "warnings",
                    "rust_2024_compatibility",
                ])
                .forbid_idents(&["unsafe_op_in_unsafe_fn"])
                .forbid_use_or_path_prefix(&["std", "ptr"])
        }
        "04_sealed_sandbox_typestate.rs" => DrillContract::new("04_sealed_sandbox_typestate.rs")
            .sealed_typestate(
                &["Unverified", "Sandboxed"],
                Some(("SandboxState", "sealed::Sealed")),
                "WorkerContext",
                &["worker_id", "_state"],
                true,
            )
            .forbid_unsafe_attr()
            .require_fn_calls(
                "launch_isolated_worker",
                &["new", "apply_sandbox", "run_isolated_worker"],
            )
            .custom(|parsed, _| {
                let body = parsed.unique_fn_body(
                    "04_sealed_sandbox_typestate.rs",
                    "launch_isolated_worker",
                )?;
                for callee in ["new", "apply_sandbox", "run_isolated_worker"] {
                    if !body.has_only_diverging_preconditions_in_source(parsed, callee) {
                        return Err(format!(
                            "انتهاك مسار التنفيذ في `04_sealed_sandbox_typestate.rs`: يجب أن تستدعي `launch_isolated_worker` الدالة `{callee}` على مسار غير مشروط دون إخفائها خلف تفرّع شرطي أو حلقة."
                        ));
                    }
                }
                Ok(())
            })
            .require_fn_attr_path("apply_sandbox", "must_use")
            .require_pub_fn("launch_isolated_worker"),
        "05_xdp_slice_lifetime_escape.rs" => DrillContract::new("05_xdp_slice_lifetime_escape.rs")
            .forbid_call("leak")
            .forbid_static_or_static_lifetime()
            .forbid_path(&["Box", "leak"])
            .forbid_path(&["Vec", "leak"])
            .require_pub_fn("extract_l3_header")
            .forbid_unsafe_in_fn("extract_l3_header")
            .custom(|parsed, _| {
                if parsed.has_any_unsafe_code() || parsed.has_any_unsafe_impl() {
                    return Err(
                        "انتهاك أمان الذاكرة في `05_xdp_slice_lifetime_escape.rs`: يُمنع استخدام أي كتلة أو دالة أو تنفيذ `unsafe` في كامل ملف التدريب."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        other => panic!("unexpected drill file name: {other}"),
    }
}

#[test]
fn drills_compile_and_pass() {
    assert_crate_safety_invariants();

    let suite = DrillSuite::new("ex_10", env!("CARGO_MANIFEST_DIR"))
        .add_lib_drills_with_contracts(drill_drivers::DRILL_SPECS, drill_contract)
        .expect_external_compile_fails(drill_drivers::EXTERNAL_PROBES);

    let cases = drills_self_checks::negative_cases();
    let borrowed: Vec<(&str, &str, &str)> = cases
        .iter()
        .map(|(file, desc, src)| (*file, *desc, src.as_ref()))
        .collect();
    suite.assert_contract_self_checks(&borrowed);
    drills_self_checks::assert_positive_and_lint_checks();
    suite.run();
}
