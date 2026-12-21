# 9.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)

حزمة **`embedded-hal`** توفّر سمات (Traits) معيارية لـ `no_std` (مثل **`OutputPin`** و **`SpiDevice`** و **`I2c`** و **`DelayNs`**) تفصل مشغّل المستشعر (Driver) عن شريحة المتحكم الدقيق (STM32 / ESP32 / nRF / RP2040)، فتكتب المشغّل **مرة واحدة** وتختبره على الحاسوب عبر محاكاة (Mock) بلا عتاد فعلي!

## مثال عملي: مشغّل محمول عام على `OutputPin` و `SpiDevice` مع اختبار Mock

```rust
// نمذجة مبسطة لسمتَي embedded-hal 1.0 (OutputPin و SpiDevice) قابلة للتشغيل بـ std
trait OutputPin { type Error; fn set_high(&mut self) -> Result<(), Self::Error>; fn set_low(&mut self) -> Result<(), Self::Error>; }
trait SpiDevice { type Error; fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), Self::Error>; }

// مشغّل مستشعر محمول 100%: لا يعرف نوع الشريحة ولا عناوين MMIO!
struct TempSensor<SPI, LED> { spi: SPI, alert_led: LED }
impl<SPI: SpiDevice, LED: OutputPin> TempSensor<SPI, LED> {
    fn poll_and_alert(&mut self, limit: u8) -> Result<u8, &'static str> {
        let mut rx = [0u8; 2];
        self.spi.transfer(&mut rx, &[0x01, 0x00]).map_err(|_| "spi")?;
        if rx[1] >= limit { self.alert_led.set_high().map_err(|_| "led")?; }
        else { self.alert_led.set_low().map_err(|_| "led")?; }
        Ok(rx[1])
    }
}
struct MockSpi(u8);
impl SpiDevice for MockSpi { type Error = (); fn transfer(&mut self, r: &mut [u8], _: &[u8]) -> Result<(), ()> { r[1] = self.0; Ok(()) } }
struct MockLed(bool);
impl OutputPin for MockLed { type Error = (); fn set_high(&mut self) -> Result<(), ()> { self.0 = true; Ok(()) } fn set_low(&mut self) -> Result<(), ()> { self.0 = false; Ok(()) } }
fn main() {
    let mut s = TempSensor { spi: MockSpi(82), alert_led: MockLed(false) };
    assert_eq!((s.poll_and_alert(75).unwrap(), s.alert_led.0), (82, true));
    println!("temp=82C | alert_led={}", s.alert_led.0);
}
```

### الاستخدام الحقيقي مع `embedded-hal` (الإصدار 1.0) في `#![no_std]`

```rust
// [خارجي: يتطلب embedded-hal = "1.0" داخل حزمة #![no_std]]
use embedded_hal::{digital::OutputPin, spi::SpiDevice};
pub fn read_id<P: OutputPin, S: SpiDevice>(led: &mut P, spi: &mut S) -> Result<u8, ()> {
    led.set_high().map_err(|_| ())?;
    let mut buf = [0u8; 2];
    spi.transfer(&mut buf, &[0x9F, 0x00]).map_err(|_| ())?;
    led.set_low().map_err(|_| ())?; Ok(buf[1])
}
```

### خطأ قريب (Near-Miss)

```rust
trait OutputPin { fn set_high(&mut self); }
// ❌ نسيان قيد السمة OutputPin على النوع العام P عند استدعاء set_high
fn activate<P>(pin: &mut P) { pin.set_high(); } // E0599: no method named `set_high` found
fn main() {}
```

**لماذا يفشل؟** بدون قيد السمة `P: OutputPin` لا يعلم المترجم أن `P` يدعم `set_high()`. التعميم المقيّد بالسمات يحقق تجريدًا صفري التكلفة (Monomorphization) بلا `dyn` أو Heap.

## مقارنة طبقات البرمجيات المدمجة في Rust

| الطبقة | المسؤولية | مثال في منظومة Rust |
| --- | --- | --- |
| **PAC (Peripheral Access)** | تغليف آلي لسجلات MMIO لشريحة محددة | `stm32f4`, `nrf52840-pac` |
| **HAL (Chip HAL)** | واجهة مريحة للشريحة تطبّق سمات `embedded-hal` | `stm32f4xx-hal`, `esp-hal`, `embassy-rp` |
| **Driver (`embedded-hal`)** | منطق المستشعر/الشاشة مستقل تمامًا عن الشريحة | مشغّل عام `<S: SpiDevice, P: OutputPin>` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `SpiDevice` بدل `SpiBus` في `embedded-hal 1.0`؟** `SpiDevice` يدير خط اختيار الشريحة (`CS`) تلقائيًا حول المعاملة، فيسمح بمشاركة نفس ناقل SPI بين عدة مستشعرات بأمان.
- **متى تحتاج `embedded-hal-async`؟** في الأنظمة غير المتزامنة (`embassy`) لتجنب الانتظار النشط (Busy-waiting) وتوفير الطاقة أثناء DMA.

## خطأ شائع

> **الخطأ:** ربط المشغّل مباشرةً بنوع دبوس شريحة محددة (مثل `stm32f4xx_hal::gpio::PA5`) بدل السمة العامة `OutputPin`.
> **التصحيح:** اجعل المشغّل عامًا على سمات `embedded-hal` (`OutputPin`, `SpiDevice`, `I2c`) ليصبح محمولًا وقابلًا للاختبار على الحاسوب عبر `embedded-hal-mock`.

## توقّع النتيجة

ماذا يطبع الكود عند تمرير حرارة أقل من الحدّ؟

```rust
trait OutputPin { fn set_high(&mut self); fn set_low(&mut self); }
struct Led(bool);
impl OutputPin for Led { fn set_high(&mut self) { self.0 = true; } fn set_low(&mut self) { self.0 = false; } }
fn check<P: OutputPin>(temp: u8, led: &mut P) { if temp >= 80 { led.set_high(); } else { led.set_low(); } }
fn main() { let mut led = Led(true); check(60, &mut led); println!("led_on={}", led.0); }
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`led_on=false`**؛ لأن `60 < 80` فاستُدعيت `set_low()` عبر نفس السمة المحمولة بصفر تكلفة وقت تشغيل.
</details>

## تحدي

اكتب `pulse_reset<P: OutputPin>(pin: &mut P) -> Result<(), P::Error>` تضبط الدبوس على `low` ثم `high`، واختبرها بـ `MockPin(Vec<bool>)` للتحقق أن التسلسل `[false, true]`.

<details><summary>الحل المقترح</summary>

```rust
trait OutputPin { type Error; fn set_high(&mut self) -> Result<(), Self::Error>; fn set_low(&mut self) -> Result<(), Self::Error>; }
fn pulse_reset<P: OutputPin>(pin: &mut P) -> Result<(), P::Error> { pin.set_low()?; pin.set_high() }
struct MockPin(Vec<bool>);
impl OutputPin for MockPin {
    type Error = ();
    fn set_high(&mut self) -> Result<(), ()> { self.0.push(true); Ok(()) }
    fn set_low(&mut self) -> Result<(), ()> { self.0.push(false); Ok(()) }
}
fn main() {
    let mut pin = MockPin(Vec::new());
    pulse_reset(&mut pin).unwrap();
    assert_eq!(pin.0, vec![false, true]);
    println!("pulse={:?}", pin.0);
}
```

</details>

---

- **`embedded-hal`** يفصل منطق المشغّل عن الشريحة عبر سمات `no_std` صفرية التكلفة (`OutputPin`, `SpiDevice`, `I2c`).
- فضّل **`SpiDevice`** على `SpiBus` لمشاركة الناقل بأمان مع إدارة تلقائية لخط `CS`.
- اختبر المشغّلات على الحاسوب بمحاكاة (`Mock`) قبل تنزيلها على العتاد الحقيقي.

**المصادر:** The Embedded Rust Book (`embedded-hal`), `docs.rs/embedded-hal` (v1.0) | **السابق:** [9.2 العتاد، MMIO، والمقاطعات](02-mmio-volatile-and-interrupts.md) | **التالي:** [9.3 استدعاءات النظام والعزل الأمني](03-syscalls-and-sandboxing.md)
