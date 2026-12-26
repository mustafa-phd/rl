//! الدرس 10.2ب: طبقة تجريد العتاد المحمولة بأسلوب `embedded-hal` في `#![no_std]` (بصفر `unsafe`).
//!
//! **القاعدة الجوهرية:** افصل منطق المشغّل عن عناوين `MMIO` الخاصة بكل شريحة عبر سمات محمولة
//! (`OutputPin` و `SpiDevice`)؛ بذلك يعمل المشغّل نفسه بلا تعديل على متحكّم دقيق (`MCU`)
//! أو حاسوب لوحي (`Linux SBC`) أو محاكٍ حتمي (`Mock`) داخل اختبارات الذاكرة.

use core::error::Error;
use core::fmt;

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

/// سمة جهاز `I2C` محمولة على غرار `embedded_hal::i2c::I2c` (معاملة `write_read` ببدء متكرر).
pub trait I2c {
    type Error;

    /// يكتب `write` إلى الجهاز ذي العنوان `address` ثم يقرأ `read` ضمن معاملة واحدة ببدء متكرر (`Repeated Start`).
    fn write_read(&mut self, address: u8, write: &[u8], read: &mut [u8])
    -> Result<(), Self::Error>;
}

/// سمة تأخير محمولة على غرار `embedded_hal::delay::DelayNs`.
///
/// تقسّم الدالتان الافتراضيتان [`DelayNs::delay_us`] و[`DelayNs::delay_ms`] المدد الطويلة
/// إلى دفعات لا تتجاوز `4_000_000_000` نانوثانية لكل دفعة (أقل من `u32::MAX = 4_294_967_295`)
/// لتفادي فيضان `u32` أو بتر `saturating_mul` عند مدد مثل `delay_ms(10_000)`.
pub trait DelayNs {
    /// يؤخّر التنفيذ لمدة لا تقل عن `ns` نانوثانية.
    fn delay_ns(&mut self, ns: u32);

    /// يؤخّر التنفيذ لمدة لا تقل عن `us` ميكروثانية بحلقة مقسّمة إلى دفعات آمنة.
    #[inline]
    fn delay_us(&mut self, mut us: u32) {
        while us > 4_000_000 {
            self.delay_ns(4_000_000_000);
            us -= 4_000_000;
        }
        self.delay_ns(us * 1_000);
    }

    /// يؤخّر التنفيذ لمدة لا تقل عن `ms` ملّي ثانية بحلقة مقسّمة إلى دفعات آمنة.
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
/// مع الاحتفاظ الكامل بقيمة الخطأ الأصلية لكل طرفية دون فقدانها.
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
    /// - يحفظ أي فشل في `SPI` داخل [`DriverError::Spi`] وأي فشل في الدبوس داخل [`DriverError::Pin`].
    pub fn poll_and_alert(&mut self, limit: u8) -> Result<u8, DriverError<SPI::Error, LED::Error>> {
        let mut rx = [0u8; 2];
        self.spi
            .transfer(&mut rx, &[0x01, 0x00])
            .map_err(DriverError::Spi)?;

        let temp = rx[1];
        if temp >= limit {
            self.alert_led.set_high().map_err(DriverError::Pin)?;
        } else {
            self.alert_led.set_low().map_err(DriverError::Pin)?;
        }
        Ok(temp)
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

    /// ينتظر مدة الاستقرار `settle_ms` عبر [`DelayNs::delay_ms`] ثم يقرأ سجل الحرارة (`0x00`)
    /// ببايتين بترتيب Big-Endian عبر معاملة [`I2c::write_read`] ذات بدء متكرر.
    pub fn read_raw_temp(&mut self, settle_ms: u32) -> Result<u16, I2C::Error> {
        self.delay.delay_ms(settle_ms);
        let mut rx = [0u8; 2];
        self.bus.write_read(self.addr, &[0x00], &mut rx)?;
        Ok(u16::from_be_bytes(rx))
    }
}

/// يرسل نبضة إعادة ضبط (`Reset Pulse`) على دبوس إخراج: `set_low()` ثم `set_high()`.
///
/// يتوقف التنفيذ فورًا عبر `?` إذا فشل `set_low()` دون محاولة رفع الدبوس.
pub fn pulse_reset<P: OutputPin>(pin: &mut P) -> Result<(), P::Error> {
    pin.set_low()?;
    pin.set_high()
}

/// يرسل نبضة إعادة ضبط زمنية: `set_low()` ثم انتظار `hold_ms` عبر [`DelayNs::delay_ms`] ثم `set_high()`.
///
/// إذا فشل `set_low()` يتوقف فورًا عبر `?` دون تأخير أو رفع الدبوس.
pub fn pulse_reset_with_delay<P: OutputPin, D: DelayNs>(
    pin: &mut P,
    delay: &mut D,
    hold_ms: u32,
) -> Result<(), P::Error> {
    pin.set_low()?;
    delay.delay_ms(hold_ms);
    pin.set_high()
}
