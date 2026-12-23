//! الدرس 10.2ب: طبقة تجريد العتاد المحمولة بأسلوب `embedded-hal` في `#![no_std]` (بصفر `unsafe`).
//!
//! **القاعدة الجوهرية:** افصل منطق المشغّل عن عناوين `MMIO` الخاصة بكل شريحة عبر سمات محمولة
//! (`OutputPin` و `SpiDevice`)؛ بذلك يعمل المشغّل نفسه بلا تعديل على متحكّم دقيق (`MCU`)
//! أو حاسوب لوحي (`Linux SBC`) أو محاكٍ حتمي (`Mock`) داخل اختبارات الذاكرة.

/// سمة دبوس إخراج رقمي محمولة على غرار `embedded_hal::digital::OutputPin`.
pub trait OutputPin {
    type Error;

    /// يرفع مستوى الدبوس إلى الحالة المنطقية المرتفعة (`High`).
    fn set_high(&mut self) -> Result<(), Self::Error>;

    /// يخفض مستوى الدبوس إلى الحالة المنطقية المنخفضة (`Low`).
    fn set_low(&mut self) -> Result<(), Self::Error>;
}

/// سمة جهاز `SPI` محمولة على غرار `embedded_hal::spi::SpiDevice` (تدير خط `CS` تلقائيًا).
pub trait SpiDevice {
    type Error;

    /// ينفّذ معاملة `SPI` ثنائية الاتجاه (إرسال `write` واستقبال `read` ضمن معاملة واحدة).
    fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), Self::Error>;
}

/// أخطاء مشغّل المستشعر المحمول مفصولة حسب المصدر العتادي (`SPI` مقابل دبوس الإخراج).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverError {
    /// فشل الاتصال عبر ناقل `SPI`.
    Spi,
    /// فشل ضبط حالة دبوس الإخراج `GPIO`.
    Pin,
}

/// مشغّل مستشعر حرارة محمول 100%: لا يعرف نوع الشريحة ولا عناوين `MMIO`،
/// ويعتمد فقط على سمتَي [`SpiDevice`] و [`OutputPin`].
pub struct TempSensor<SPI, LED> {
    pub spi: SPI,
    pub alert_led: LED,
}

impl<SPI: SpiDevice, LED: OutputPin> TempSensor<SPI, LED> {
    /// ينشئ مشغّل المستشعر من واجهتَي `SPI` و `LED` المحمولتين.
    pub const fn new(spi: SPI, alert_led: LED) -> Self {
        Self { spi, alert_led }
    }

    /// يقرأ درجة الحرارة عبر `SPI` بالأمر `[0x01, 0x00]` ثم يضبط دبوس الإنذار `alert_led`:
    ///
    /// - إذا كانت القراءة `rx[1] >= limit` يُفعَّل الإنذار عبر `set_high()`.
    /// - إذا كانت أقل من `limit` يُطفأ الإنذار عبر `set_low()`.
    /// - يُحوَّل أي فشل في `SPI` إلى [`DriverError::Spi`] وأي فشل في الدبوس إلى [`DriverError::Pin`].
    pub fn poll_and_alert(&mut self, limit: u8) -> Result<u8, DriverError> {
        let mut rx = [0u8; 2];
        self.spi
            .transfer(&mut rx, &[0x01, 0x00])
            .map_err(|_| DriverError::Spi)?;

        let temp = rx[1];
        if temp >= limit {
            self.alert_led.set_high().map_err(|_| DriverError::Pin)?;
        } else {
            self.alert_led.set_low().map_err(|_| DriverError::Pin)?;
        }
        Ok(temp)
    }
}

/// يرسل نبضة إعادة ضبط (`Reset Pulse`) على دبوس إخراج: `set_low()` ثم `set_high()`.
///
/// يتوقف التنفيذ فورًا عبر `?` إذا فشل `set_low()` دون محاولة رفع الدبوس.
pub fn pulse_reset<P: OutputPin>(pin: &mut P) -> Result<(), P::Error> {
    pin.set_low()?;
    pin.set_high()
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

        // الحدّ الدقيق: temp == limit يجب أن يفعّل set_high()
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
