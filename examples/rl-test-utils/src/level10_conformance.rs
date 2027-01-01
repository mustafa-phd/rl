//! حزمة اختبارات التوافق المعيارية للمستوى 10 (`HAL` وعزل `Seccomp/Landlock`).
//!
//! توحّد هذه الماكروهات الاختبارات بين الحزمة المرجعية `examples/level-10-nostd`
//! وتمرين البداية `exercises/ex-10-nostd-mmio` تحت `#![no_std]` و`#![forbid(unsafe_code)]`
//! بصفر اعتماديات إضافية، بحيث تُختبر قوالب المتعلّم مقابل المواصفة نفسها تمامًا.

/// يولّد دوال التحقّق المشتركة لطبقة تجريد العتاد (`SpiDevice` و`OutputPin` و`DelayNs` و`I2c`).
#[macro_export]
macro_rules! define_level10_hal_conformance_helpers {
    (
        hal = $hal:path,
        fixed_str = $fixed_str:path $(,)?
    ) => {
        use core::error::Error;
        use core::fmt::{self, Write as _};
        use $fixed_str as FixedStr;
        use $hal::{
            DelayNs, DriverError, I2c, I2cTempSensor, OutputPin, SpiDevice, TempSensor,
            pulse_reset, pulse_reset_with_delay,
        };

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum MockSpiError {
            BusBusy,
            FrameLenMismatch,
        }

        impl fmt::Display for MockSpiError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::BusBusy => f.write_str("الناقل مشغول"),
                    Self::FrameLenMismatch => f.write_str("طول الإطار غير متطابق"),
                }
            }
        }

        impl Error for MockSpiError {}

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum MockPinError {
            LowFault,
            HighFault,
        }

        impl fmt::Display for MockPinError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::LowFault => f.write_str("تعذّر خفض الدبوس"),
                    Self::HighFault => f.write_str("تعذّر رفع الدبوس"),
                }
            }
        }

        impl Error for MockPinError {}

        struct MockSpi {
            temp: u8,
            fail: bool,
            last_tx: [u8; 2],
        }

        impl MockSpi {
            fn new(temp: u8) -> Self {
                Self {
                    temp,
                    fail: false,
                    last_tx: [0, 0],
                }
            }
        }

        impl SpiDevice for MockSpi {
            type Error = MockSpiError;

            fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), Self::Error> {
                if self.fail {
                    return Err(MockSpiError::BusBusy);
                }
                if write.len() != 2 || read.len() != 2 {
                    return Err(MockSpiError::FrameLenMismatch);
                }
                self.last_tx = [write[0], write[1]];
                read[0] = 0x00;
                read[1] = self.temp;
                Ok(())
            }
        }

        struct MockPin {
            history: [bool; 4],
            count: usize,
            fail_on_low: bool,
            fail_on_high: bool,
        }

        impl MockPin {
            fn new() -> Self {
                Self {
                    history: [false; 4],
                    count: 0,
                    fail_on_low: false,
                    fail_on_high: false,
                }
            }

            fn states(&self) -> &[bool] {
                &self.history[..self.count]
            }
        }

        impl OutputPin for MockPin {
            type Error = MockPinError;

            fn set_high(&mut self) -> Result<(), Self::Error> {
                if self.fail_on_high {
                    return Err(MockPinError::HighFault);
                }
                if self.count < self.history.len() {
                    self.history[self.count] = true;
                    self.count += 1;
                }
                Ok(())
            }

            fn set_low(&mut self) -> Result<(), Self::Error> {
                if self.fail_on_low {
                    return Err(MockPinError::LowFault);
                }
                if self.count < self.history.len() {
                    self.history[self.count] = false;
                    self.count += 1;
                }
                Ok(())
            }
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum MockI2cError {
            Nack,
            InvalidLen,
        }

        impl fmt::Display for MockI2cError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::Nack => f.write_str("لم يستجب جهاز I2C (NACK)"),
                    Self::InvalidLen => f.write_str("طول معاملة I2C غير متطابق"),
                }
            }
        }

        impl Error for MockI2cError {}

        struct MockDelay {
            total_ns: u64,
            chunks: [u32; 8],
            chunk_count: usize,
        }

        impl MockDelay {
            fn new() -> Self {
                Self {
                    total_ns: 0,
                    chunks: [0; 8],
                    chunk_count: 0,
                }
            }

            fn chunks(&self) -> &[u32] {
                &self.chunks[..self.chunk_count]
            }
        }

        impl DelayNs for MockDelay {
            fn delay_ns(&mut self, ns: u32) {
                self.total_ns += u64::from(ns);
                if self.chunk_count < self.chunks.len() {
                    self.chunks[self.chunk_count] = ns;
                    self.chunk_count += 1;
                }
            }
        }

        struct MockI2c {
            expected_addr: u8,
            response: [u8; 2],
            fail_nack: bool,
            last_addr: Option<u8>,
            last_tx: [u8; 1],
        }

        impl MockI2c {
            fn new(expected_addr: u8, response: [u8; 2]) -> Self {
                Self {
                    expected_addr,
                    response,
                    fail_nack: false,
                    last_addr: None,
                    last_tx: [0],
                }
            }
        }

        impl I2c for MockI2c {
            type Error = MockI2cError;

            fn write_read(
                &mut self,
                address: u8,
                write: &[u8],
                read: &mut [u8],
            ) -> Result<(), Self::Error> {
                self.last_addr = Some(address);
                if self.fail_nack || address != self.expected_addr {
                    return Err(MockI2cError::Nack);
                }
                if write.len() != 1 || read.len() != 2 {
                    return Err(MockI2cError::InvalidLen);
                }
                self.last_tx = [write[0]];
                read.copy_from_slice(&self.response);
                Ok(())
            }
        }

        fn assert_core_error<E: Error>(err: &E) {
            assert!(err.source().is_some());
        }

        fn run_temp_sensor_conformance() {
            let mut hot = TempSensor::new(MockSpi::new(82), MockPin::new());
            assert_eq!(hot.poll_and_alert(75), Ok(82));
            assert_eq!(hot.spi.last_tx, [0x01, 0x00]);
            assert_eq!(hot.alert_led.states(), &[true]);

            let mut at_limit = TempSensor::new(MockSpi::new(75), MockPin::new());
            assert_eq!(at_limit.poll_and_alert(75), Ok(75));
            assert_eq!(at_limit.alert_led.states(), &[true]);

            let mut cool = TempSensor::new(MockSpi::new(60), MockPin::new());
            assert_eq!(cool.poll_and_alert(75), Ok(60));
            assert_eq!(cool.alert_led.states(), &[false]);

            let mut spi_err = MockSpi::new(82);
            spi_err.fail = true;
            let mut broken_spi = TempSensor::new(spi_err, MockPin::new());
            let err_spi = broken_spi.poll_and_alert(75).unwrap_err();
            assert_eq!(err_spi, DriverError::Spi(MockSpiError::BusBusy));
            assert_core_error(&err_spi);
            assert_eq!(broken_spi.alert_led.states(), &[] as &[bool]);

            let mut msg = FixedStr::<64>::new();
            write!(&mut msg, "{err_spi}").unwrap();
            assert_eq!(msg.as_str(), "فشل ناقل SPI: الناقل مشغول");

            let mut pin_err = MockPin::new();
            pin_err.fail_on_low = true;
            let mut broken_pin = TempSensor::new(MockSpi::new(60), pin_err);
            let err_low = broken_pin.poll_and_alert(75).unwrap_err();
            assert_eq!(err_low, DriverError::Pin(MockPinError::LowFault));
            assert_core_error(&err_low);

            let mut pin_high_err = MockPin::new();
            pin_high_err.fail_on_high = true;
            let mut broken_high = TempSensor::new(MockSpi::new(80), pin_high_err);
            let err_high = broken_high.poll_and_alert(75).unwrap_err();
            assert_eq!(err_high, DriverError::Pin(MockPinError::HighFault));
            assert_core_error(&err_high);

            msg.clear();
            write!(&mut msg, "{err_high}").unwrap();
            assert_eq!(msg.as_str(), "فشل دبوس GPIO: تعذّر رفع الدبوس");
        }

        fn run_pulse_reset_conformance() {
            let mut pin = MockPin::new();
            assert_eq!(pulse_reset(&mut pin), Ok(()));
            assert_eq!(pin.states(), &[false, true]);

            let mut failing = MockPin::new();
            failing.fail_on_low = true;
            assert_eq!(pulse_reset(&mut failing), Err(MockPinError::LowFault));
            assert_eq!(failing.states(), &[] as &[bool]);

            let mut failing_high = MockPin::new();
            failing_high.fail_on_high = true;
            assert_eq!(pulse_reset(&mut failing_high), Err(MockPinError::HighFault));
            assert_eq!(failing_high.states(), &[false]);
        }

        fn run_pulse_reset_with_delay_conformance() {
            let mut pin = MockPin::new();
            let mut delay = MockDelay::new();
            assert_eq!(pulse_reset_with_delay(&mut pin, &mut delay, 10_000), Ok(()));
            assert_eq!(pin.states(), &[false, true]);
            assert!(delay.total_ns > u64::from(u32::MAX));
            assert_eq!(delay.total_ns, 10_000_000_000);
            assert_eq!(
                delay.chunks(),
                &[4_000_000_000, 4_000_000_000, 2_000_000_000]
            );

            let mut failing_pin = MockPin::new();
            failing_pin.fail_on_low = true;
            let mut unused_delay = MockDelay::new();
            assert_eq!(
                pulse_reset_with_delay(&mut failing_pin, &mut unused_delay, 10_000),
                Err(MockPinError::LowFault)
            );
            assert_eq!(failing_pin.states(), &[] as &[bool]);
            assert_eq!(unused_delay.total_ns, 0);
        }

        fn run_i2c_temp_sensor_conformance() {
            let mut sensor =
                I2cTempSensor::new(MockI2c::new(0x48, [0x19, 0x80]), 0x48, MockDelay::new());
            assert_eq!(sensor.read_raw_temp(10_000), Ok(0x1980));
            assert_eq!(sensor.bus.last_addr, Some(0x48));
            assert_eq!(sensor.bus.last_tx, [0x00]);
            assert_eq!(sensor.delay.total_ns, 10_000_000_000);

            let mut nack_bus = MockI2c::new(0x48, [0x00, 0x00]);
            nack_bus.fail_nack = true;
            let mut broken = I2cTempSensor::new(nack_bus, 0x48, MockDelay::new());
            assert_eq!(broken.read_raw_temp(5), Err(MockI2cError::Nack));
            assert_eq!(broken.delay.total_ns, 5_000_000);
        }

        #[allow(dead_code)]
        fn run_delay_ms_10_000_conformance() {
            let mut delay = MockDelay::new();
            delay.delay_ms(10_000);
            assert!(delay.total_ns > u64::from(u32::MAX));
            assert_eq!(delay.total_ns, 10_000_000_000);
            assert_eq!(
                delay.chunks(),
                &[4_000_000_000, 4_000_000_000, 2_000_000_000]
            );

            let mut us_delay = MockDelay::new();
            us_delay.delay_us(10_000_000);
            assert_eq!(us_delay.total_ns, 10_000_000_000);
            assert_eq!(
                us_delay.chunks(),
                &[4_000_000_000, 4_000_000_000, 2_000_000_000]
            );

            let mut boundary = MockDelay::new();
            boundary.delay_ms(0);
            boundary.delay_ms(4_000);
            boundary.delay_ms(4_001);
            assert_eq!(boundary.total_ns, 8_001_000_000);
            assert_eq!(
                boundary.chunks(),
                &[0, 4_000_000_000, 4_000_000_000, 1_000_000]
            );
        }
    };
}

/// يولّد اختبارات التوافق الكاملة لتجريد العتاد المحمول (`SpiDevice` و`OutputPin` و`DelayNs` و`I2c`).
#[macro_export]
macro_rules! define_level10_hal_conformance_tests {
    (
        hal = $hal:path,
        fixed_str = $fixed_str:path,
        include_delay_unit_test = $include_delay:tt,
        pre_temp_sensor_hook = $pre_hook:block $(,)?
    ) => {
        $crate::define_level10_hal_conformance_helpers!(hal = $hal, fixed_str = $fixed_str);

        #[test]
        fn temp_sensor_toggles_alert_led_and_propagates_concrete_errors() {
            $pre_hook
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
            run_i2c_temp_sensor_conformance();
        }
        $crate::__level10_optional_delay_unit_test!($include_delay);
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __level10_optional_delay_unit_test {
    (true) => {
        #[test]
        fn delay_ms_10_000_accounts_for_full_duration_across_chunks() {
            run_delay_ms_10_000_conformance();
        }
    };
    (false) => {};
}

/// يولّد دوال التحقّق المشتركة لمرشّح `Seccomp` واحتواء مسارات `Landlock` النسبية.
#[macro_export]
macro_rules! define_level10_sandbox_conformance_helpers {
    (
        sandbox = $sb:path,
        fixed_str = $fixed_str:path $(,)?
    ) => {
        use core::error::Error;
        use core::fmt::Write as _;
        use $fixed_str as FixedStr;
        use $sb::{
            AuditArch, ENOSYS, PathError, SYS_STATX, SeccompData, SeccompVerdict,
            WORKER_ALLOWED_SYSCALLS, X32_SYSCALL_BIT, eval_seccomp_filter,
            validate_landlock_rel_path,
        };

        fn run_seccomp_conformance() {
            for nr in WORKER_ALLOWED_SYSCALLS {
                assert_eq!(
                    eval_seccomp_filter(SeccompData {
                        arch: AuditArch::X86_64,
                        nr
                    }),
                    SeccompVerdict::Allow
                );
            }
            assert_eq!(
                eval_seccomp_filter(SeccompData {
                    arch: AuditArch::X86_64,
                    nr: SYS_STATX
                }),
                SeccompVerdict::Errno(ENOSYS)
            );
            for (arch, nr) in [
                (AuditArch::I386Compat, 11),
                (AuditArch::Aarch64, 0),
                (AuditArch::I386Compat, SYS_STATX),
                (AuditArch::X86_64, 11 | X32_SYSCALL_BIT),
                (AuditArch::X86_64, 59),
                (AuditArch::X86_64, 41),
            ] {
                assert_eq!(
                    eval_seccomp_filter(SeccompData { arch, nr }),
                    SeccompVerdict::KillProcess
                );
            }
        }

        fn assert_path_error_display_in_nostd() {
            fn assert_core_error<E: Error>(err: &E) {
                assert!(err.source().is_none());
            }
            let mut msg = FixedStr::<96>::new();
            for err in [
                PathError::Empty,
                PathError::NulByte,
                PathError::ControlChar,
                PathError::AbsolutePath,
                PathError::ParentTraversal,
                PathError::Backslash,
            ] {
                assert_core_error(&err);
                msg.clear();
                write!(&mut msg, "{err}").unwrap();
                assert!(!msg.as_str().is_empty());
            }
        }

        fn run_landlock_conformance() {
            for valid in [
                "a.txt",
                "pub/docs/readme.md",
                "report..v1.txt",
                "..hidden",
                "notes..",
                "pub/..hidden",
                "pub/./a.txt",
            ] {
                let checked = validate_landlock_rel_path(valid).unwrap();
                assert_eq!(checked.as_str(), valid);
                assert_eq!(checked.as_ref(), valid);
            }

            assert_eq!(validate_landlock_rel_path(""), Err(PathError::Empty));
            assert_eq!(
                validate_landlock_rel_path("/etc/passwd"),
                Err(PathError::AbsolutePath)
            );
            assert_eq!(
                validate_landlock_rel_path("\\Windows\\System32"),
                Err(PathError::AbsolutePath)
            );
            for traversal in [
                "../etc/passwd",
                "pub/../../etc/shadow",
                "pub\\..\\secret",
                "pub/..\\secret",
                "pub\\../secret",
                "..\\etc\\passwd",
                "..",
                "pub/..",
                "pub\\..",
            ] {
                assert_eq!(
                    validate_landlock_rel_path(traversal),
                    Err(PathError::ParentTraversal)
                );
            }
            assert_eq!(
                validate_landlock_rel_path("/../etc/passwd"),
                Err(PathError::AbsolutePath)
            );
            for nul in ["pub/ok.txt\0.jpg", "/etc/passwd\0", "../\0", "a\n\0b"] {
                assert_eq!(validate_landlock_rel_path(nul), Err(PathError::NulByte));
            }
            for ctrl in [
                "a\nxdp=pass\npath=ok:forged",
                "pub/file\rname.txt",
                "pub/tab\tfile.txt",
                "pub/esc\x1b[31m.txt",
                "pub/unit\x1fsep.txt",
                "pub/del\x7fname.txt",
                "pub/nel\u{0085}forged.txt",
                "pub/ls\u{2028}forged.txt",
                "pub/ps\u{2029}forged.txt",
                "pub/alm\u{061C}spoof.txt",
                "pub/lrm\u{200E}spoof.txt",
                "pub/rlm\u{200F}spoof.txt",
                "pub/lre\u{202A}spoof.txt",
                "pub/rlo\u{202E}txt.exe",
                "pub/lri\u{2066}hidden.txt",
                "pub/pdi\u{2069}hidden.txt",
                "/etc/\npasswd",
                "../\nsecret",
            ] {
                assert_eq!(
                    validate_landlock_rel_path(ctrl),
                    Err(PathError::ControlChar),
                    "يجب رفض محرف التحكّم أو التمويه البصري في المسار: {ctrl:?}"
                );
            }
            assert_eq!(
                validate_landlock_rel_path("pub\\secret.txt"),
                Err(PathError::Backslash)
            );
            assert_path_error_display_in_nostd();
        }
    };
}

/// يولّد اختبارات التوافق الكاملة لمرشّح `Seccomp` واحتواء مسارات `Landlock` النسبية.
#[macro_export]
macro_rules! define_level10_sandbox_conformance_tests {
    (
        sandbox = $sb:path,
        fixed_str = $fixed_str:path,
        include_path_error_unit_test = $include_err_test:tt,
        pre_landlock_hook = $pre_hook:block $(,)?
    ) => {
        $crate::define_level10_sandbox_conformance_helpers!(sandbox = $sb, fixed_str = $fixed_str);

        #[test]
        fn seccomp_filter_checks_audit_arch_before_nr_and_defaults_to_kill() {
            run_seccomp_conformance();
        }
        #[test]
        fn landlock_rel_path_rejects_absolute_traversal_and_nul_bytes() {
            $pre_hook
            run_landlock_conformance();
        }
        $crate::__level10_optional_path_error_test!($include_err_test);
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __level10_optional_path_error_test {
    (true) => {
        #[test]
        fn path_error_implements_display_and_core_error_in_nostd() {
            assert_path_error_display_in_nostd();
        }
    };
    (false) => {};
}
