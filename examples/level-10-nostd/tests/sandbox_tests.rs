#![cfg(test)]

//! اختبارات التوافق الموحّدة لمرشّح `Seccomp` واحتواء مسارات `Landlock` عبر `rl-test-utils`.

rl_test_utils::define_level10_sandbox_conformance_tests!(
    sandbox = level_10_nostd::sandbox,
    fixed_str = level_10_nostd::fixed_buf::FixedStr,
    include_path_error_unit_test = true,
    pre_landlock_hook = {},
);
