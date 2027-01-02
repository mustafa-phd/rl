//! اختبارات التوافق الموحّدة لتمرين تجريد العتاد المحمول (`SpiDevice` و`OutputPin` و`DelayNs` و`I2c`).
//!
//! تستدعي هذه الحزمة مواصفة الاختبار المشتركة في `rl-test-utils` مع حراس البنية (`ex-guard-kit`)
//! لضمان مطابقة تمرين البداية للمواصفة المرجعية في `examples/level-10-nostd`.

#![cfg(test)]
rl_test_utils::define_level10_hal_conformance_helpers!(
    hal = ex_10_nostd_mmio::hal,
    fixed_str = ex_10_nostd_mmio::fixed_buf::FixedStr,
);

#[test]
fn temp_sensor_toggles_alert_led_and_propagates_concrete_errors() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("../src/hal.rs"))
        .expect("hal.rs must parse cleanly");
    ast.assert_non_exhaustive("src/hal.rs", &["DriverError"])
        .expect("حارس #[non_exhaustive] على DriverError");
    let _ = TempSensor::<MockSpi, MockPin>::poll_and_alert;
    run_temp_sensor_conformance();
}

#[test]
fn pulse_reset_drives_low_then_high_and_stops_on_error() {
    run_pulse_reset_conformance();
}

#[test]
fn pulse_reset_with_delay_chunks_10_000_ms_without_u32_saturation() {
    run_pulse_reset_with_delay_conformance();
}

#[test]
fn i2c_temp_sensor_invokes_real_driver_with_mock_bus_and_delay() {
    let _ = I2cTempSensor::<MockI2c, MockDelay>::read_raw_temp;
    run_i2c_temp_sensor_conformance();
}
