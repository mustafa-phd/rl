#![cfg(test)]

//! اختبارات التوافق الموحّدة لطبقة تجريد العتاد في `level-10-nostd` عبر `rl-test-utils`.

rl_test_utils::define_level10_hal_conformance_tests!(
    hal = level_10_nostd::hal,
    fixed_str = level_10_nostd::fixed_buf::FixedStr,
    include_delay_unit_test = true,
    pre_temp_sensor_hook = {},
);
