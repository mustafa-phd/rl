//! التمرين 3 (درس 10.2ب): تجريد العتاد المحمول (`embedded-hal`-style) مع Mock
//! والاحتفاظ الكامل بأخطاء الطرفيات عبر `DriverError<SpiE, PinE>`.

use core::error::Error;
use core::fmt;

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

/// سمة جهاز `I2C` محمولة على غرار `embedded_hal::i2c::I2c` (معاملة `write_read` ببدء متكرر).
pub trait I2c {
    type Error;

    fn write_read(&mut self, address: u8, write: &[u8], read: &mut [u8])
    -> Result<(), Self::Error>;
}

/// سمة تأخير محمولة على غرار `embedded_hal::delay::DelayNs`.
///
/// تقسّم الدالتان الافتراضيتان [`DelayNs::delay_us`] و[`DelayNs::delay_ms`] المدد الطويلة
/// إلى دفعات لا تتجاوز `4_000_000_000` نانوثانية لكل دفعة (أقل من `u32::MAX = 4_294_967_295`)
/// لتفادي فيضان `u32` أو بتر `saturating_mul` عند مدد مثل `delay_ms(10_000)`.
pub trait DelayNs {
    fn delay_ns(&mut self, ns: u32);

    #[inline]
    fn delay_us(&mut self, mut us: u32) {
        while us > 4_000_000 {
            self.delay_ns(4_000_000_000);
            us -= 4_000_000;
        }
        self.delay_ns(us * 1_000);
    }

    #[inline]
    fn delay_ms(&mut self, mut ms: u32) {
        while ms > 4_000 {
            self.delay_ns(4_000_000_000);
            ms -= 4_000;
        }
        self.delay_ns(ms * 1_000_000);
    }
}

/// أخطاء مشغّل المستشعر المحمول مفصولة حسب المصدر العتادي (`SPI` مقابل دبوس الإخراج)
/// مع الاحتفاظ الكامل بقيمة الخطأ الأصلية لكل طرفية دون محوها.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverError<SpiE, PinE> {
    /// فشل الاتصال عبر ناقل `SPI` مع الاحتفاظ بالخطأ الأصلي للناقل.
    Spi(SpiE),
    /// فشل ضبط حالة دبوس الإخراج `GPIO` مع الاحتفاظ بالخطأ الأصلي للدبوس.
    Pin(PinE),
}

impl<SpiE: fmt::Display, PinE: fmt::Display> fmt::Display for DriverError<SpiE, PinE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spi(err) => write!(f, "فشل ناقل SPI: {err}"),
            Self::Pin(err) => write!(f, "فشل دبوس GPIO: {err}"),
        }
    }
}

impl<SpiE, PinE> Error for DriverError<SpiE, PinE>
where
    SpiE: Error + 'static,
    PinE: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Spi(err) => Some(err),
            Self::Pin(err) => Some(err),
        }
    }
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
    ///    (غلّف أي عطل ناقل داخل `DriverError::Spi(err)` دون فقدان الخطأ الأصلي).
    /// 2. درجة الحرارة المقروءة تقع في البايت الثاني من الاستجابة (`rx[1]`):
    ///    - فعّل الإنذار (`high`) عند بلوغ أو تجاوز العتبة `limit` (`>=`)، وإلا أطفئه (`low`)،
    ///      مع تغليف أي عطل دبوس داخل `DriverError::Pin(err)`.
    /// 3. أعد درجة الحرارة المقروءة عند النجاح.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn poll_and_alert(&mut self, limit: u8) -> Result<u8, DriverError<SPI::Error, LED::Error>> {
        todo!("نفّذ قراءة المستشعر عبر SPI والتحكم بدبوس الإنذار مع حفظ أخطاء الطرفيات")
    }
}

/// مشغّل مستشعر حرارة محمول عبر `I2C` وتأخير `DelayNs` (بصفر `unsafe` وبلا تبعية شريحة).
pub struct I2cTempSensor<I2C, D> {
    pub bus: I2C,
    pub addr: u8,
    pub delay: D,
}

impl<I2C: I2c, D: DelayNs> I2cTempSensor<I2C, D> {
    /// ينشئ مشغّل المستشعر المحمول من ناقل `I2C` وعنوانه 7-بت ومؤقّت `DelayNs`.
    pub const fn new(bus: I2C, addr: u8, delay: D) -> Self {
        Self { bus, addr, delay }
    }

    /// انتظر مدة الاستقرار `settle_ms` عبر [`DelayNs::delay_ms`] ثم اقرأ سجل الحرارة (`0x00`)
    /// ببايتين بترتيب Big-Endian عبر معاملة [`I2c::write_read`] وأعد القيمة كـ `u16`.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn read_raw_temp(&mut self, settle_ms: u32) -> Result<u16, I2C::Error> {
        todo!("نفّذ انتظار الاستقرار عبر DelayNs::delay_ms ثم القراءة عبر I2c::write_read")
    }
}

/// أرسل نبضة إعادة ضبط (Reset Pulse) على دبوس إخراج: خفض (`low`) ثم رفع (`high`).
///
/// إذا فشل الخفض الأولي يجب التوقف فورًا وتمرير الخطأ دون محاولة رفع الدبوس.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn pulse_reset<P: OutputPin>(pin: &mut P) -> Result<(), P::Error> {
    todo!("نفّذ نبضة إعادة الضبط مع تمرير أخطاء العتاد فورًا")
}

/// أرسل نبضة إعادة ضبط زمنية: خفض (`low`) ثم انتظار `hold_ms` عبر [`DelayNs::delay_ms`] ثم رفع (`high`).
///
/// إذا فشل `set_low()` يجب التوقف فورًا وتمرير الخطأ دون تأخير أو رفع الدبوس.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn pulse_reset_with_delay<P: OutputPin, D: DelayNs>(
    pin: &mut P,
    delay: &mut D,
    hold_ms: u32,
) -> Result<(), P::Error> {
    todo!("نفّذ نبضة إعادة الضبط الزمنية باستخدام DelayNs::delay_ms")
}

#[cfg(test)]
mod tests {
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
}
