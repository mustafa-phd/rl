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

/// يرسل نبضة إعادة ضبط (`Reset Pulse`) على دبوس إخراج: `set_low()` ثم `set_high()`.
///
/// يتوقف التنفيذ فورًا عبر `?` إذا فشل `set_low()` دون محاولة رفع الدبوس.
pub fn pulse_reset<P: OutputPin>(pin: &mut P) -> Result<(), P::Error> {
    pin.set_low()?;
    pin.set_high()
}
