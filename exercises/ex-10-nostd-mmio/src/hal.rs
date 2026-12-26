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
#[path = "hal_tests.rs"]
mod tests;
