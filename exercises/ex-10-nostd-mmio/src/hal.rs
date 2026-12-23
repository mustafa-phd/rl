//! التمرين 3 (درس 10.2ب): تجريد العتاد المحمول (`embedded-hal`-style) مع Mock.

/// سمة دبوس إخراج رقمي محمولة على غرار `embedded_hal::digital::OutputPin`.
pub trait OutputPin {
    type Error;

    fn set_high(&mut self) -> Result<(), Self::Error>;
    fn set_low(&mut self) -> Result<(), Self::Error>;
}

/// سمة جهاز SPI محمولة على غرار `embedded_hal::spi::SpiDevice` (تدير خط `CS` تلقائيًا).
pub trait SpiDevice {
    type Error;

    fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), Self::Error>;
}

/// أخطاء مشغّل المستشعر المحمول.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverError {
    Spi,
    Pin,
}

/// مشغّل مستشعر حرارة محمول 100%: لا يعرف نوع الشريحة ولا عناوين MMIO،
/// ويعمل بلا تعديل على MCU حقيقي أو Linux SBC أو Mock في الاختبارات.
pub struct TempSensor<SPI, LED> {
    pub spi: SPI,
    pub alert_led: LED,
}

impl<SPI: SpiDevice, LED: OutputPin> TempSensor<SPI, LED> {
    /// ينشئ مشغّل المستشعر من واجهتَي `SPI` و `LED` المحمولتين.
    pub const fn new(spi: SPI, alert_led: LED) -> Self {
        Self { spi, alert_led }
    }

    /// اقرأ درجة الحرارة عبر SPI ثم تحكّم بدبوس الإنذار `alert_led`.
    ///
    /// العقد البروتوكولي:
    /// 1. أرسل أمر القراءة ذي البايتَين `[0x01, 0x00]` واستقبل بايتَين عبر `SpiDevice::transfer`
    ///    (حوّل أي عطل ناقل إلى `DriverError::Spi`).
    /// 2. درجة الحرارة المقروءة تقع في البايت الثاني من الاستجابة (`rx[1]`):
    ///    - فعّل الإنذار (`high`) عند بلوغ أو تجاوز العتبة `limit` (`>=`)، وإلا أطفئه (`low`)،
    ///      مع تحويل أي عطل دبوس إلى `DriverError::Pin`.
    /// 3. أعد درجة الحرارة المقروءة عند النجاح.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn poll_and_alert(&mut self, limit: u8) -> Result<u8, DriverError> {
        todo!("نفّذ قراءة المستشعر عبر SPI والتحكم بدبوس الإنذار وفق العقد البروتوكولي")
    }
}

/// أرسل نبضة إعادة ضبط (Reset Pulse) على دبوس إخراج: خفض (`low`) ثم رفع (`high`).
///
/// إذا فشل الخفض الأولي يجب التوقف فورًا وتمرير الخطأ دون محاولة رفع الدبوس.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn pulse_reset<P: OutputPin>(pin: &mut P) -> Result<(), P::Error> {
    todo!("نفّذ نبضة إعادة الضبط مع تمرير أخطاء العتاد فورًا")
}

#[cfg(test)]
mod tests {
    use super::*;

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
        type Error = ();

        fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), Self::Error> {
            if self.fail {
                return Err(());
            }
            if write.len() != 2 || read.len() != 2 {
                return Err(());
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
        type Error = ();

        fn set_high(&mut self) -> Result<(), Self::Error> {
            if self.fail_on_high {
                return Err(());
            }
            if self.count < self.history.len() {
                self.history[self.count] = true;
                self.count += 1;
            }
            Ok(())
        }

        fn set_low(&mut self) -> Result<(), Self::Error> {
            if self.fail_on_low {
                return Err(());
            }
            if self.count < self.history.len() {
                self.history[self.count] = false;
                self.count += 1;
            }
            Ok(())
        }
    }

    #[test]
    fn temp_sensor_toggles_alert_led_and_propagates_errors() {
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
        assert_eq!(broken_spi.poll_and_alert(75), Err(DriverError::Spi));
        assert_eq!(broken_spi.alert_led.states(), &[]);

        let mut pin_err = MockPin::new();
        pin_err.fail_on_low = true;
        let mut broken_pin = TempSensor::new(MockSpi::new(60), pin_err);
        assert_eq!(broken_pin.poll_and_alert(75), Err(DriverError::Pin));

        let mut pin_high_err = MockPin::new();
        pin_high_err.fail_on_high = true;
        let mut broken_high = TempSensor::new(MockSpi::new(80), pin_high_err);
        assert_eq!(broken_high.poll_and_alert(75), Err(DriverError::Pin));
    }

    #[test]
    fn pulse_reset_drives_low_then_high_and_stops_on_error() {
        let mut pin = MockPin::new();
        assert_eq!(pulse_reset(&mut pin), Ok(()));
        assert_eq!(pin.states(), &[false, true]);

        let mut failing = MockPin::new();
        failing.fail_on_low = true;
        assert_eq!(pulse_reset(&mut failing), Err(()));
        assert_eq!(failing.states(), &[]);

        let mut failing_high = MockPin::new();
        failing_high.fail_on_high = true;
        assert_eq!(pulse_reset(&mut failing_high), Err(()));
        assert_eq!(failing_high.states(), &[false]);
    }
}
