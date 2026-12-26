use super::*;
use crate::fixed_buf::FixedStr;
use core::fmt::Write;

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

fn assert_core_error<E: Error>(err: &E) {
    assert!(err.source().is_some());
}

#[test]
fn temp_sensor_toggles_alert_led_and_propagates_errors() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("hal.rs"))
        .expect("hal.rs must parse cleanly");
    ast.assert_non_exhaustive("src/hal.rs", &["DriverError"])
        .expect("حارس #[non_exhaustive] على DriverError");

    let mut hot = TempSensor::new(MockSpi::new(82), MockPin::new());
    assert_eq!(hot.poll_and_alert(75), Ok(82));
    assert_eq!(hot.spi.last_tx, [0x01, 0x00]);
    assert_eq!(hot.alert_led.states(), &[true]);

    // التحقق من الحدّ الدقيق: rx[1] == limit (75 >= 75) يجب أن يفعّل set_high()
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
    assert_eq!(broken_spi.alert_led.states(), &[]);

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

#[test]
fn pulse_reset_drives_low_then_high_and_stops_on_error() {
    let mut pin = MockPin::new();
    assert_eq!(pulse_reset(&mut pin), Ok(()));
    assert_eq!(pin.states(), &[false, true]);

    let mut failing = MockPin::new();
    failing.fail_on_low = true;
    assert_eq!(pulse_reset(&mut failing), Err(MockPinError::LowFault));
    assert_eq!(failing.states(), &[]);

    let mut failing_high = MockPin::new();
    failing_high.fail_on_high = true;
    assert_eq!(pulse_reset(&mut failing_high), Err(MockPinError::HighFault));
    assert_eq!(failing_high.states(), &[false]);
}
