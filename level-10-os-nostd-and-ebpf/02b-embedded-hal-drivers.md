# 10.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)

توفّر حزمة **`embedded-hal`** (الإصدار 1.0) **طبقة تجريد عتاد (`HAL`)** مبنية من سمات `#![no_std]` تفصل منطق مشغّل المستشعر عن الشريحة ونظام التشغيل؛ فيعمل المشغّل نفسه بلا تعديل على المتحكمات الدقيقة (مثل `nrf-hal` و`stm32f4xx-hal` و`esp-hal`) وحواسيب اللوحة الواحدة (مثل `rppal`)، وتختبره حتميًا بمحاكيات **`Mock`** بلا عتاد فعلي.

**خريطة الدرس:** برنامج عملي لدبوس محمول بلا عتاد ← المعمارية رباعية الطبقات ← النوع المرتبط للأخطاء ← مشغّل مستشعر الضغط مع اختبارات المحاكاة ← الاستخدام الحقيقي مع حزمة `embedded-hal` ← ناقلا الاتصال التسلسلي (**`SPI`** السريع، و **`I2C`** ذو السلكَين) وسمة التأخير `DelayNs` ← ملحق التحصين الإنتاجي.

## مثال عملي: مشغّل دبوس محمول يعمل بلا عتاد فعلي

**المشكلة في جملة واحدة:** كيف تكتب دالة تتحكّم في دبوس إنذار رقمي وتختبرها على حاسوبك دون ربطها بشريحة محددة؟

**تشبيه ملموس وحدوده:** تعمل سمة `OutputPin` كزرّ تشغيل قياسي: لا يهم المشغّل إن كان الزر متصلاً بمصباح حقيقي أو بمحاكٍ برمجي في الاختبار. **أين ينكسر التشبيه؟** عند الترجمة يذيب المترجم السمة عبر **التخصيص الساكن (`Monomorphization`)** فتتولّد تعليمات عتاد مباشرة بصفر كلفة.

نشغّل المثال التالي على الحاسوب المضيف ببيئة `std` (للتحقق بالطباعة فقط، بينما لا تعتمد `activate_alarm` على `std` إطلاقًا):

```rust
trait OutputPin {
    fn set_high(&mut self);
}
impl OutputPin for bool {
    fn set_high(&mut self) {
        *self = true;
    }
}
fn activate_alarm<P: OutputPin>(mut pin: P) -> P {
    pin.set_high();
    pin
}
fn main() {
    println!("alarm_high={}", activate_alarm(false)); // alarm_high=true
}
```

**لماذا يعمل المشغّل نفسه على `bool` وعلى العتاد الحقيقي؟** تعرّف `OutputPin` العقد الوحيد (`set_high`)، فيعمل `bool` كمحاكٍ مبسّط للاختبار بينما تقبل `activate_alarm<P: OutputPin>` أي دبوس حقيقي (`nrf-hal` أو `rppal`) بصفر كلفة عبر `Monomorphization`.

---

## 1. المعمارية رباعية الطبقات لـ Embedded Rust

**المشكلة في جملة واحدة:** كيف يمنع نظام Embedded Rust إعادة كتابة مشغّل كل مستشعر من الصفر عند الانتقال من شريحة إلى أخرى؟

**تشبيه ملموس وحدوده:** تعمل `embedded-hal` كـ **مقبس كهربائي قياسي**: صانع الجهاز (`Driver`) يصمّم القابس على المعيار فقط، ومزوّد الكهرباء (`HAL`) يطبّق المقبس سواء كان من بطارية متحكم (`nrf-hal`) أو حاسوب Linux (`rppal`). **أين ينكسر التشبيه؟** في Rust لا توجد «قطعة تحويل مادية» وقت التشغيل؛ فالمترجم يذيب المقبس عبر `Monomorphization` ويُدمج تعليمات سجل العتاد مباشرةً داخل دالة المشغّل!

يفصل النظام المسؤوليات إلى أربع طبقات فوق البروتوكولات القياسية (دبابيس الإدخال/الإخراج العامة **`GPIO`** وناقلَي `SPI` و`I2C`)، مع تهيئة أوضاع الدبابيس بنمط **آلة الحالة بالأنواع (`Typestate`)** لمنع استخدام دبوس إدخال كإخراج وقت الترجمة:

```text
  [4. Driver (مشغّل محمول)]    PressureGauge<SPI, PIN> (صفر كود خاص بالشريحة)
               │ Monomorphization (Zero-Cost)
               ▼
  [3. embedded-hal 1.0]        OutputPin, SpiDevice, I2c, DelayNs (#![no_std])
        ┌──────┴──────┬──────────────────┐
        ▼             ▼                  ▼
  [2. MCU HAL]   [Linux SBC HAL]   [CI Test Mock]
   (nrf-hal)       (rppal)       (embedded-hal-mock)
        │
        ▼
  [1. PAC (svd2rust)] ──> سجلات MMIO الفيزيائية (read_volatile / write_volatile)
```

يوضّح الجدول التالي مسؤولية كل طبقة وبيئتها وأبرز حزمها في منظومة Rust:

| الطبقة | المسؤولية | البيئة | أمثلة في منظومة Rust |
| --- | --- | --- | --- |
| **1. `PAC` (حزمة وصول المحيطيات)** | تغليف آلي (`svd2rust`) لسجلات العتاد المربوطة بالذاكرة (`MMIO`) مع `Peripherals::take()` | `#![no_std]` | `stm32f4`, `nrf52840-pac`, `esp32c3` |
| **2. `MCU HAL` / `Linux SBC HAL` (حاسوب اللوحة الواحدة)** | تهيئة الساعات وتكوين الدبابيس (بنمط `Typestate`: `Input`/`Output`) وتطبيق سمات `embedded-hal` 1.0 | `no_std` (للمتحكمات) أو `std` (لـ Linux SBC) | **`nrf-hal`**, `stm32f4xx-hal`, `esp-hal` — أو **`rppal`** و`linux-embedded-hal` على Raspberry Pi |
| **3. `embedded-hal` 1.0 (السمات المعيارية)** | عقد تجريد نقي بصفر كود خاص بشريحة (`OutputPin`, `SpiDevice`, `SpiBus`, `I2c`, `DelayNs`) | `#![no_std]` (صفر تبعيات) | `embedded-hal`, `embedded-hal-bus`, `embedded-hal-async` |
| **4. `Driver` (مشغّل المستشعر/الجهاز)** | منطق البروتوكول فقط (`PressureGauge<SPI, PIN>`, `bme280`, `ssd1306`)؛ يعمل بلا تعديل على أي HAL أو Mock | `#![no_std]` | مشغّل عام `<S: SpiDevice, P: OutputPin>` |

---

## 2. النوع المرتبط (`type Error`) والوصول إلى النوع المرتبط (`P::Error`)

**المشكلة في جملة واحدة:** تختلف أنواع أعطال العتاد من شريحة لأخرى، ولا نملك `Box<dyn Error>` في `#![no_std]`؛ فكيف تمرّر الدالة العامة خطأ الشريحة الدقيق بلا `Heap`؟

**تشبيه ملموس وحدوده:** تخيّل عقد شحن ينصّ على أن «لكل شركة نقل نموذج إشعار عطل خاص بها» (`type Error`)، فيعيد الوسيط إشعار الشركة نفسها (`P::Error`) دون استبداله بنموذج عام مفرّغ. **أين ينكسر التشبيه؟** يُعرَف نوع الخطأ `P::Error` تمامًا وقت الترجمة فلا توجد أي كلفة فحص ديناميكي.

يحدّد كل طرف عتادي نوع خطئه داخل السمة عبر `type Error`، وتصل إليه الدالة العامة مباشرةً عبر **الوصول إلى النوع المرتبط (`P::Error`)**:

```rust,lib
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PinError {
    BusFault,
}

pub trait OutputPin {
    type Error;
    fn set_high(&mut self) -> Result<(), Self::Error>;
}

pub struct DummyPin(pub bool);

impl OutputPin for DummyPin {
    type Error = PinError;

    fn set_high(&mut self) -> Result<(), PinError> {
        self.0 = true;
        Ok(())
    }
}

pub fn enable_pin<P: OutputPin>(pin: &mut P) -> Result<(), P::Error> {
    pin.set_high()
}
```

**لماذا يحافظ `P::Error` على دقة الخطأ بلا `Heap`؟** يحدّد كل تنفيذ للسمة نوع خطئه عبر `type Error` (`PinError` في `DummyPin`)، فتعيد `enable_pin<P: OutputPin>` النوع `Result<(), P::Error>` بدقة وقت الترجمة دون تخصيص ديناميكي.

---

## 3. مشغّل `PressureGauge<SPI, PIN>` واختباره بـ `Mock`

**المشكلة في جملة واحدة:** كيف تبني مشغّلًا يجمع طرفيتين (`SPI` لقراءة الضغط و`PIN` لفتح صمّام الأمان) وتختبر مسارات الأعطال حتميًا قبل لمس أي عتاد؟

**تشبيه ملموس وحدوده:** تخيّل جهاز محاكاة طيران يضخّ أعطال محرك ومستشعر مصطنعة داخل قمرة القيادة نفسها لاختبار استجابة الطيّار الآلي دون المخاطرة بطائرة حقيقية. **أين ينكسر التشبيه؟** محاكي الاختبار هنا يطبّق السمات نفسها في `#![no_std]` فلا يتغيّر سطر واحد في شيفرة المشغّل الحقيقية.

### أ) تعريف المشغّل `PressureGauge<S, P>` وتعداد الخطأ `GaugeError<S, P>`

**التشبيه:** `GaugeError<S, P>` كلوحة أعطال تفصل بين مصباح عطل المستشعر (`Spi`) ومصباح عطل الصمّام (`Pin`) بدل إشعال مصباح عام واحد؛ وينكسر التشبيه في أن التعداد يحمل نوع الخطأ الأصلي لكل طرفية بلا أي تخصيص ديناميكي.

نُبقي الهيكل `PressureGauge<S, P>(pub S, pub P)` خاليًا من القيود ونضعها على `impl` فقط، ونغلّف خطأ كل طرفية في `GaugeError<S, P>` كي لا تضيع معلومة العطل:

```rust,lib
#[derive(Debug, PartialEq, Eq)]
pub enum GaugeError<S, P> {
    Spi(S),
    Pin(P),
}

pub struct PressureGauge<S, P> {
    pub spi: S,
    pub valve: P,
}
```

**لماذا نُبقي `PressureGauge<S, P>` بلا قيود ونفصل فروع `GaugeError<S, P>`؟** عزل خطأ `SPI` عن خطأ `Pin` يحفظ مصدر العطل للمستدعي دون محوه، وإبقاء قيود السمات على `impl` فقط يُبقي الهيكل مرنًا عند البناء.

ثم نضيف دالة `sample_and_flag` على `PressureGauge<S, P>` نفسه فتقرأ عبر `self.spi.transfer` وتفتح الصمّام عبر `self.valve.set_high`:

```rust
// [خارجي: يتطلب حزمة مساحة العمل level-10-nostd]
use level_10_nostd::hal::{DriverError as GaugeError, OutputPin, SpiDevice};

pub struct PressureGauge<S, P> {
    pub spi: S,
    pub valve: P,
}

impl<S: SpiDevice, P: OutputPin> PressureGauge<S, P> {
    pub fn sample_and_flag(&mut self, max: u8) -> Result<u8, GaugeError<S::Error, P::Error>> {
        let mut rx = [0u8; 2];
        self.spi.transfer(&mut rx, &[4, 0]).map_err(GaugeError::Spi)?;
        if rx[1] > max {
            self.valve.set_high().map_err(GaugeError::Pin)?;
        }
        Ok(rx[1])
    }
}
```

**كيف تحفظ `sample_and_flag` مصدر كل عطل؟** تقرأ بايتين عبر `self.spi.transfer` وتحوّل أي عطل ناقل بـ `map_err(GaugeError::Spi)`، وإذا تجاوزت `rx[1]` الحدّ `max` تفتح الصمّام وتحوّل أي عطل دبوس إلى `GaugeError::Pin`.

### ب) محاكاة `MockSpi` و `MockValve` واختبار فتح الصمّام عند تجاوز الحدّ

**التشبيه:** `MockSpi` و`MockValve` كقابسَي اختبار مخبريين يُركَّبان مكان المستشعر والصمّام الحقيقيين ليعيدا قراءات مضبوطة ويسجّلا استجابة المشغّل؛ وينكسر التشبيه في أن المحاكي لا يكشف أخطاء التوقيت الكهربائي الفيزيائي على اللوحة.

نبني أولًا المحاكيَين **`MockSpi`** (`impl SpiDevice` مع التحقق من بايتات الأمر `[4, 0]`) و **`MockValve`** (`impl OutputPin`) بشكل مستقل فوق `level_10_nostd::hal` (راجع التنفيذ المرجعي الموسّع في [`examples/level-10-nostd/src/hal.rs`](../examples/level-10-nostd/src/hal.rs)):

```rust
// [خارجي: يتطلب حزمة مساحة العمل level-10-nostd]
use level_10_nostd::hal::{OutputPin, SpiDevice};
pub struct MockSpi {
    pub reading: Result<u8, u8>,
}
impl SpiDevice for MockSpi {
    type Error = u8;
    fn transfer(&mut self, rx: &mut [u8], tx: &[u8]) -> Result<(), u8> {
        if tx == [4, 0] {
            self.reading.map(|reading| rx[1] = reading)
        } else {
            Err(9)
        }
    }
}
pub struct MockValve {
    pub is_open: bool,
}
impl OutputPin for MockValve {
    type Error = u8;
    fn set_high(&mut self) -> Result<(), u8> {
        self.is_open = true;
        Ok(())
    }
    fn set_low(&mut self) -> Result<(), u8> {
        self.is_open = false;
        Ok(())
    }
}
```

لماذا يعمل الاختبار دون عتاد حقيقي؟ لأن `PressureGauge<S, P>` يعتمد على سمتَي `SpiDevice` و`OutputPin` فقط، فيُحقن فيه `MockSpi` (التحقق من أمر `[4, 0]` قبل ملء `rx[1]`) و`MockValve` (تسجيل حالة الفتح والإغلاق في `is_open: bool`).

عند قراءة `60` تحت الحدّ `70` لا يُستدعى `set_high` ويبقى الصمّام مغلقًا، أما عند قراءة `80` فوق الحدّ فيُفتح الصمّام فورًا.
يمكنك الآن مطالعة الاختبار المجمّع الكامل الذي يربط `PressureGauge<S, P>` بالمحاكيين معًا:

<details><summary>الاختبار المجمّع الكامل: ربط المشغّل بالمحاكيَين</summary>

```rust
// [خارجي: يتطلب حزمة مساحة العمل level-10-nostd]
use level_10_nostd::hal::{DriverError as GaugeError, OutputPin, SpiDevice};
pub struct PressureGauge<S, P> {
    pub spi: S,
    pub valve: P,
}
impl<S: SpiDevice, P: OutputPin> PressureGauge<S, P> {
    pub fn sample_and_flag(&mut self, max: u8) -> Result<u8, GaugeError<S::Error, P::Error>> {
        let mut rx = [0u8; 2];
        self.spi.transfer(&mut rx, &[4, 0]).map_err(GaugeError::Spi)?;
        if rx[1] > max {
            self.valve.set_high().map_err(GaugeError::Pin)?;
        }
        Ok(rx[1])
    }
}
pub struct MockSpi {
    pub reading: Result<u8, u8>,
}
impl SpiDevice for MockSpi {
    type Error = u8;
    fn transfer(&mut self, rx: &mut [u8], tx: &[u8]) -> Result<(), u8> {
        if tx == [4, 0] {
            self.reading.map(|reading| rx[1] = reading)
        } else {
            Err(9)
        }
    }
}
pub struct MockValve {
    pub is_open: bool,
}
impl OutputPin for MockValve {
    type Error = u8;
    fn set_high(&mut self) -> Result<(), u8> {
        self.is_open = true;
        Ok(())
    }
    fn set_low(&mut self) -> Result<(), u8> {
        self.is_open = false;
        Ok(())
    }
}
#[test]
fn opens_valve_only_above_limit() {
    let mut safe_gauge = PressureGauge {
        spi: MockSpi { reading: Ok(60) },
        valve: MockValve { is_open: false },
    };
    assert_eq!(safe_gauge.sample_and_flag(70), Ok(60));
    assert!(!safe_gauge.valve.is_open);
    let mut high_gauge = PressureGauge {
        spi: MockSpi { reading: Ok(80) },
        valve: MockValve { is_open: false },
    };
    assert_eq!(high_gauge.sample_and_flag(70), Ok(80));
    assert!(high_gauge.valve.is_open);
}
```

</details>

### ج) حقن الأعطال والتحقّق من مسارات `Spi` و `Pin`

**التشبيه:** حقن الأعطال عبر `Err(1)` و`Err(2)` يشبه فصل حساس الضغط أو تعليق صمّام الأمان عمدًا للتأكد أن لوحة التحكم تبلغ بالعطل الصحيح فورًا؛ وينكسر التشبيه في أن الاختبار هنا يتكرر حتميًا في أجزاء من المللي ثانية داخل `cargo test`.

في الاختبار التالي نحقن عطل الناقل `Err(1)` وعطل الصمّام `Err(2)` لنثبت أن `PressureGauge::sample_and_flag` يعزل كل عطل في فرعه الصحيح داخل `GaugeError` قبل وصول الشيفرة إلى اللوحة.
بهذا يضمن الاختبار عدم خلط أخطاء الاتصال على الناقل بأخطاء تشغيل الصمّام الميكانيكي:

```rust
// [خارجي: يتطلب حزمة مساحة العمل level-10-nostd]
use level_10_nostd::hal::{DriverError as GaugeError, OutputPin, SpiDevice};
pub struct PressureGauge<S, P> {
    pub spi: S,
    pub valve: P,
}
impl<S: SpiDevice, P: OutputPin> PressureGauge<S, P> {
    pub fn sample_and_flag(&mut self, max: u8) -> Result<u8, GaugeError<S::Error, P::Error>> {
        let mut rx = [0u8; 2];
        self.spi.transfer(&mut rx, &[4, 0]).map_err(GaugeError::Spi)?;
        if rx[1] > max {
            self.valve.set_high().map_err(GaugeError::Pin)?;
        }
        Ok(rx[1])
    }
}
pub struct MockSpi {
    pub reading: Result<u8, u8>,
}
impl SpiDevice for MockSpi {
    type Error = u8;
    fn transfer(&mut self, rx: &mut [u8], tx: &[u8]) -> Result<(), u8> {
        if tx == [4, 0] {
            self.reading.map(|reading| rx[1] = reading)
        } else {
            Err(9)
        }
    }
}
pub struct MockValve;
impl OutputPin for MockValve {
    type Error = u8;
    fn set_high(&mut self) -> Result<(), u8> {
        Err(2)
    }
    fn set_low(&mut self) -> Result<(), u8> {
        Ok(())
    }
}
#[test]
fn isolates_spi_and_pin_faults() {
    let mut spi_fault = PressureGauge { spi: MockSpi { reading: Err(1) }, valve: MockValve };
    assert_eq!(spi_fault.sample_and_flag(70), Err(GaugeError::Spi(1)));
    let mut pin_fault = PressureGauge { spi: MockSpi { reading: Ok(80) }, valve: MockValve };
    assert_eq!(pin_fault.sample_and_flag(70), Err(GaugeError::Pin(2)));
}
```

**ماذا يثبت هذا الاختبار؟** عند تمرير `MockSpi(Err(1))` يفشل `SpiDevice::transfer` ويُحوَّل فورًا عبر `map_err(GaugeError::Spi)` إلى `Err(GaugeError::Spi(1))` قبل لمس الصمّام، وعند تمرير `MockSpi(Ok(80))` بحدّ `70` يستدعي المشغّل `OutputPin::set_high` فتُغلّف `sample_and_flag` الخطأ في `Err(GaugeError::Pin(2))`.
- **تطبيق عملي قابل للتشغيل:** افحص النسخة المرجعية (`TempSensor` و`I2cTempSensor`) في [`examples/level-10-nostd/src/hal.rs`](../examples/level-10-nostd/src/hal.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق مشغّل `TempSensor` و`pulse_reset` في [`ex-10-nostd-mmio` (`hal.rs`)](../exercises/ex-10-nostd-mmio/src/hal.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.
---

## 4. الاستخدام الحقيقي مع حزمة `embedded-hal` (الإصدار 1.0)

**المشكلة في جملة واحدة:** كيف تكتب دالة مشغّل حقيقية تستورد `embedded-hal` 1.0 مع الحفاظ على فئة العطل المعيارية (`Error::kind()`) للتعافي المحمول؟
**تشبيه ملموس وحدوده:** تخيّل رمز عطل سيارة موحّد (OBD-II) يعرض الفئة القياسية («خلل إشعال») مع الإبقاء على الرمز التفصيلي الخاص بالمصنّع. **أين ينكسر التشبيه؟** في Rust يحتفظ التعداد `ReadIdError<P::Error, S::Error>` بالخطأ الأصلي كاملًا دون تخصيص ديناميكي.

نحتفظ بالأخطاء الملموسة `P::Error` و`S::Error` بدل محوها إلى `()` حتى يتمكّن المستدعي من استدعاء `Error::kind()` والتعافي بدقة:

```rust
// [خارجي: يتطلب embedded-hal = "1.0" داخل حزمة #![no_std]]
use embedded_hal::{digital::OutputPin, spi::SpiDevice};
pub enum ReadIdError<P, S> {
    Pin(P),
    Spi(S),
}
pub fn read_id<P: OutputPin, S: SpiDevice>(
    led: &mut P, spi: &mut S,
) -> Result<u8, ReadIdError<P::Error, S::Error>> {
    led.set_high().map_err(ReadIdError::Pin)?;
    let mut buf = [0u8; 2];
    spi.transfer(&mut buf, &[0x9F, 0x00]).map_err(ReadIdError::Spi)?;
    led.set_low().map_err(ReadIdError::Pin)?;
    Ok(buf[1])
}
```

**لماذا نُبقي `P::Error` و`S::Error` داخل `ReadIdError` بدل محوهما؟** تقرأ الدالة معرّف الشريحة بالأمر `0x9F` مع التحكم بالمؤشّر `led` فوق سمتَي `embedded_hal` القياسيتين، وحفظ نوعَي الخطأ الأصليين يتيح للمستدعي فحص `Error::kind()` والتعافي بدقة.

### خطأ قريب (Near-Miss)

يتطلّب التعميم الساكن في مشغّلات `embedded-hal` التصريح بقيد السمة (`P: OutputPin`) على المعامل العام كي يتمكّن المترجم من إيجاد دوال الدبوس وقت الترجمة:

```rust
trait OutputPin {
    fn set_high(&mut self);
}
// ❌ نسيان قيد السمة OutputPin على النوع العام P عند استدعاء set_high
fn activate<P>(pin: &mut P) {
    pin.set_high(); // E0599: no method named `set_high` found
}
```

**لماذا يفشل؟** بدون قيد السمة `P: OutputPin` لا يعلم المترجم أن `P` يدعم `set_high()`. التعميم المقيّد بالسمات يحقق تجريدًا صفري التكلفة (`Monomorphization`) بلا `dyn` أو `Heap`.
---

## 5. سمة `SpiDevice` مقابل `SpiBus` ومعاملة `transaction`

**المشكلة في جملة واحدة:** عندما تتشارك عدة مستشعرات خطوط ناقل `SPI` الأربعة، كيف تمنع تداخل بايتات مشغّل مع آخر؟

**تشبيه ملموس وحدوده:** تخيّل خط هاتف مشتركًا بين مكتبين: **`SpiBus`** هو السلك العاري بلا مفتاح تحويل، أما **`SpiDevice`** فهو جهاز يحجز الخط (`cs_low`) طوال المكالمة (`transaction`) ويغلقه تلقائيًا (`cs_high`) عند الانتهاء أو وقوع خطأ. **أين ينكسر التشبيه؟** تتيح `transaction` دمج خطوات `Write` و`DelayNs` و`Read` في معاملة ذرّية واحدة دون تحرير `CS` بينها.

تتألف خطوط `SPI` الأربعة من ساعة التزامن (**`SCLK`**)، وخط الإرسال من السيّد للتابع (**`MOSI`**)، وخط الاستقبال من التابع للسيّد (**`MISO`**)، وخط اختيار الشريحة (**`CS`**).

| السمة | ماذا تملك؟ | متى تستخدمها في مشغّل؟ |
| --- | --- | --- |
| **`SpiBus`** | خطوط الناقل الخام فقط (`MOSI`/`MISO`/`SCLK`) **دون** إدارة خط اختيار الشريحة (`CS`) | داخل حزم الـ HAL أو عند كتابة مكيّف ناقل مخصّص؛ **تجنّبها في مشغّلات المستشعرات** لأنها لا تدعم مشاركة الناقل بأمان |
| **`SpiDevice`** | جهازًا واحدًا على الناقل مع إدارة **تلقائية وذرّية لخط `CS`** طوال المعاملة (`transaction`) | **الخيار الإلزامي لمشغّلات المستشعرات!** تُمكّن عدة مشغّلات من مشاركة نفس وحدة SPI عبر **`embedded-hal-bus`** (`ExclusiveDevice`, `RefCellDevice`, `CriticalSectionDevice`, `MutexDevice`) |

### أ) تعريف معاملة `SpiDeviceTx` ودالة `read_sensor_reg`

**التشبيه:** تمرير شريحة `ops` إلى `transaction` يشبه تسليم قائمة مهام متصلة لموظف واحد لا يترك الشباك (`CS`) حتى يُنهي الكتابة والانتظار والقراءة؛ وينكسر التشبيه في أن خطأ أي خطوة يُلغي بقية السلسلة ويرفع `CS` تلقائيًا.

تجمع `read_sensor_reg` إرسال عنوان السجل والانتظار والقراءة في مصفوفة عمليات واحدة:

```rust
#![no_std]
pub enum Operation<'a> {
    Write(&'a [u8]),
    Read(&'a mut [u8]),
    DelayNs(u32),
}
pub trait SpiDeviceTx {
    type Error;
    fn transaction(&mut self, ops: &mut [Operation<'_>]) -> Result<(), Self::Error>;
}
pub fn read_sensor_reg<S: SpiDeviceTx>(spi: &mut S, reg: u8) -> Result<[u8; 2], S::Error> {
    let mut rx = [0u8; 2];
    let mut ops = [Operation::Write(&[reg]), Operation::DelayNs(500), Operation::Read(&mut rx)];
    spi.transaction(&mut ops).map(|_| rx)
}
```

**لماذا ندمج الكتابة والانتظار والقراءة في `transaction` واحدة؟** تمرّر `read_sensor_reg` مصفوفة `ops` (كتابة رقم السجل، تأخير `500ns`، قراءة بايتين) لتضمن إبقاء خط `CS` منخفضًا طوال الخطوات الثلاث ثم رفعه تلقائيًا عند الانتهاء أو الخطأ.

### ب) اختبار المشغّل `read_sensor_reg` بمحاكٍ حقيقي (`MockSpiTx`)

نطبّق سمة `SpiDeviceTx` على محاكٍ فعلي `MockSpiTx` يسجّل إشارات `cs_low` و`cs_high` وكل عملية بالترتيب، ثم نستدعي دالة المشغّل الحقيقية **`read_sensor_reg(&mut spi, 0x0F)`** مباشرةً دون إعادة كتابة منطقها في دالة موازية:

<details>
<summary>تطبيق `SpiDeviceTx` على `MockSpiTx` واستدعاء المشغّل الحقيقي `read_sensor_reg`</summary>

```rust
struct Op(&'static str);
trait SpiDeviceTx {
    fn transaction(&mut self, ops: &mut [Op]);
}
fn read_sensor_reg<S: SpiDeviceTx>(spi: &mut S, _reg: u8) -> &mut S {
    spi.transaction(&mut [Op("w"), Op("d"), Op("r")]);
    spi
}
struct MockSpiTx(Vec<&'static str>);
impl SpiDeviceTx for MockSpiTx {
    fn transaction(&mut self, ops: &mut [Op]) {
        self.0.extend(["cs_low"].into_iter().chain(ops.iter().map(|op| op.0)).chain(["cs_high"]));
    }
}
assert_eq!(read_sensor_reg(&mut MockSpiTx(vec![]), 0x0F).0, ["cs_low", "w", "d", "r", "cs_high"]);
```

**ماذا يثبت اختبار `MockSpiTx`؟** يسجّل `MockSpiTx::transaction` إشارة `"cs_low"` ثم كل عملية (`w`/`d`/`r`) ثم `"cs_high"`، فتتحقّق `assert_eq!` عند استدعاء المشغّل الحقيقي `read_sensor_reg` من ذرّية التسلسل الكامل.

</details>

---

## 6. ناقل `I2c`: عنونة 7-بت والبدء المتكرر (`write_read`)

**المشكلة في جملة واحدة:** إذا قرأت سجل مستشعر `I2C` باستدعاء `write()` ثم `read()` منفصلتين، تصدر `write()` إشارة `STOP` فتحرّر الناقل وقد يصفّر المستشعر مؤشّر السجل أو يتدخّل سيّد آخر؛ فكيف نبدّل الاتجاه ذرّيًا؟

**تشبيه ملموس وحدوده:** تخيّل طلب رقم ملف من أمين الأرشيف ثم انتظار تسليمه دون مغادرة الشباك؛ إغلاق النافذة (`STOP`) يسمح لعميل آخر بأخذ الدور. **أين ينكسر التشبيه؟** في `I2C` يرفض المستشعر العنوان الخطأ بإشارة عدم إقرار (**`NACK`** — Not Acknowledge)، بينما تحافظ **`write_read`** على الناقل بإشارة **بدء متكرر (`Repeated Start`)**.

### أ) سمة `I2c` ودالة `read_temp_raw`

**التشبيه:** `write_read` تشبه تسليم رقم السجل لأمين الأرشيف والبقاء على الشباك لاستلام الورقة فورًا قبل مغادرة الدور؛ وينكسر التشبيه في أن فشل العنوان يعيد إشارة `NACK` عتادية فورية بدل الانتظار.

تستخدم `read_temp_raw` عنوان 7-بت (`0x48`) وتقرأ بايتين بترتيب `Big-Endian` في معاملة `write_read` واحدة:

```rust
#![no_std]
pub trait I2c {
    type Error;
    fn write_read(&mut self, addr: u8, write: &[u8], read: &mut [u8]) -> Result<(), Self::Error>;
}

pub fn read_temp_raw<B: I2c>(bus: &mut B) -> Result<u16, B::Error> {
    let mut rx = [0u8; 2];
    bus.write_read(0x48, &[0x00], &mut rx)?;
    Ok(u16::from_be_bytes(rx))
}
```

**لماذا نعتمد `write_read` بدل `write` ثم `read`؟** ترسل `write_read` العنوان `0x48` ورقم السجل `0x00` ثم تُصدر `Repeated Start` لقراءة بايتين في `rx` دون تحرير الناقل، قبل تحويلهما بـ `u16::from_be_bytes`.

### ب) اختبار المشغّل `read_temp_raw` بمحاكٍ حقيقي (`MockI2c`)

نطبّق سمة `I2c` على محاكٍ فعلي `MockI2c` ثم نستدعي دالة المشغّل الحقيقية **`read_temp_raw(&mut bus)`** مباشرةً للتحقّق من القراءة السليمة عند العنوان `0x48` ورفض العنوان المختلف بـ `NACK`:

<details>
<summary>تطبيق `I2c` على `MockI2c` واستدعاء المشغّل الحقيقي `read_temp_raw`</summary>

```rust
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum I2cError {
    Nack,
}

trait I2c {
    fn write_read(&mut self, addr: u8, tx: &[u8], rx: &mut [u8]) -> Result<(), I2cError>;
}

fn read_temp_raw<B: I2c>(bus: &mut B) -> Result<u16, I2cError> {
    let mut rx = [0u8; 2];
    bus.write_read(0x48, &[0x00], &mut rx)?;
    Ok(u16::from_be_bytes(rx))
}

struct MockI2c {
    expected_addr: u8,
}

impl I2c for MockI2c {
    fn write_read(&mut self, addr: u8, tx: &[u8], rx: &mut [u8]) -> Result<(), I2cError> {
        if addr == self.expected_addr && tx == [0x00] {
            rx.copy_from_slice(&[0x01, 0x90]);
            Ok(())
        } else {
            Err(I2cError::Nack)
        }
    }
}

assert_eq!(read_temp_raw(&mut MockI2c { expected_addr: 0x48 }), Ok(400));
assert_eq!(read_temp_raw(&mut MockI2c { expected_addr: 0x49 }), Err(I2cError::Nack));
```

**ماذا يثبت اختبار `MockI2c`؟** يقبل المحاكي العنوان `0x48` مع السجل `[0x00]` ويعيد `[0x01, 0x90]` (`Ok(400)`)، ويرفض العنوان الخاطئ `0x49` بمتغيّر الخطأ المعرَّف `Err(I2cError::Nack)` عند استدعاء `read_temp_raw`.

</details>

---

## 7. سمة `DelayNs`: التأخيرات المحمولة بلا حلقات انتظار ولا اقتطاع فيضان

**المشكلة في جملة واحدة:** كتابة حلقة انتظار يدوية `for _ in 0..10_000 {}` تتغيّر سرعتها بتردد المعالج وقد يحذفها محسّن `LLVM`؛ كيف ننتظر استقرار محوّل التناظري إلى رقمي (**`ADC`**) أو تأخيرًا طويلًا مثل `10_000` ملّي ثانية بدقة محمولة؟

**تشبيه ملموس وحدوده:** بدل العدّ في ذهنك («واحد، اثنان...») الذي يختلف من شخص لآخر، تطلب من ساعة توقيت معيارية (`DelayNs`) الانتظار `2ms` أو `10_000ms`. **أين ينكسر التشبيه؟** سعة `u32` بالنانوثانية لا تتجاوز `4_294_967_295ns` (نحو **4.29 ثانية** فقط)؛ لذا فإن استخدام `saturating_mul(1_000)` في `delay_us`/`delay_ms` يقتطع `delay_ms(10_000)` بصمت عند 4.29 ثانية!

الحل الصحيح — كما تفعل حزمة **`embedded-hal` 1.0** الحقيقية — هو تجزئة التأخير الطويل في حلقة بدفعات آمنة قدرها ثانية واحدة (`1_000_000_000ns`) كي ينتظر `delay_ms(10_000)` عشر ثوانٍ كاملة بلا فيضان ولا اقتطاع:

<details>
<summary>تنفيذ `DelayNs` بحلقة تجزئة آمنة واختبار `delay_ms(10_000)` على `MockDelay`</summary>

```rust,lib
pub trait DelayNs {
    fn delay_ns(&mut self, ns: u32);
    fn delay_us(&mut self, mut us: u32) {
        while us.checked_sub(1_000_000).inspect(|&rem| us = rem).is_some() {
            self.delay_ns(1_000_000_000);
        }
        self.delay_ns(us * 1_000);
    }
    fn delay_ms(&mut self, mut ms: u32) {
        while ms.checked_sub(1_000).inspect(|&rem| ms = rem).is_some() {
            self.delay_ns(1_000_000_000);
        }
        self.delay_ns(ms * 1_000_000);
    }
}
```

**كيف تمنع حلقة التجزئة اقتطاع `4.29s`؟** تجزّئ `delay_us` و`delay_ms` التأخيرات الطويلة إلى دفعات ثانية واحدة (`1_000_000_000ns`) تستدعي `self.delay_ns` ثم تمرّر الباقي، فتتفادى فيضان `u32` بالكامل.

ونطبّق الآن سمة `DelayNs` من الحزمة المرجعية على `MockDelay` للتحقّق من تراكم `delay_ms(10_000)` حتميًا:

```rust
// [خارجي: يتطلب حزمة مساحة العمل level-10-nostd]
use level_10_nostd::hal::DelayNs;
struct MockDelay(u64);
impl DelayNs for MockDelay {
    fn delay_ns(&mut self, ns: u32) {
        self.0 += u64::from(ns);
    }
}
#[test]
fn delay_ms_10_000_accumulates_full_ten_seconds() {
    let mut timer = MockDelay(0);
    timer.delay_ms(10_000);
    assert_eq!(timer.0, 10_000_000_000);
}
```

**ماذا يثبت `MockDelay` دون نوم فعلي؟** يراكم المحاكي كل دفعة نانوثانية في عدّاد `u64`، فيثبت الاختبار حتميًا أن `delay_ms(10_000)` ينتظر `10_000_000_000ns` كاملةً (10 ثوانٍ) دون اقتطاع.

</details>

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **`nrf-hal` مقابل `rppal` بمشغّل واحد:** `nrf-hal` يخاطب سجلات شريحة المتحكّم الدقيق (`Nordic nRF`) في بيئة `#![no_std]` بلا نظام تشغيل، بينما **`rppal`** يخاطب `GPIO`/`SPI`/`I2C` في Raspberry Pi فوق Linux؛ ولأن كليهما يطبّق سمات `embedded-hal`، يعمل `PressureGauge<SPI, PIN>` عليهما دون إعادة كتابة منطق المشغّل!
- **متى تتجاوز `embedded-hal` إلى الـ HAL أو الـ PAC مباشرةً؟** عند الحاجة لميزة خاصة بالشريحة غير معيارية (مثل توقيت الوصول المباشر للذاكرة `DMA` مزدوج المخزن، أو مؤقّتات تعديل عرض النبضة **`PWM`** للتحكم الحرج بالمحركات، أو مقاطعة عتادية مخصّصة) — اعزل ذلك الجزء فقط في طبقة التكييف وأبقِ بقية المشغّل محمولًا.

## خطأ شائع

> **الخطأ:** ربط المشغّل مباشرةً بنوع دبوس شريحة محددة (مثل `nrf_hal::gpio::Pin` أو `rppal::gpio::OutputPin`) أو قبول `SpiBus` بدل `SpiDevice`.
> **التصحيح:** اجعل المشغّل عامًا على سمات `embedded-hal` 1.0 (`OutputPin`, `SpiDevice`, `I2c`, `DelayNs`) ليصبح محمولًا بين `nrf-hal` و`rppal` وقابلًا لمشاركة الناقل عبر `embedded-hal-bus` والاختبار الحتمي بـ `embedded-hal-mock`.

## توقّع النتيجة

ماذا يطبع الكود عند تمرير حرارة أقل من الحدّ؟

```rust
trait OutputPin {
    fn set_low(&mut self);
}
struct Led(bool);
impl OutputPin for Led {
    fn set_low(&mut self) {
        self.0 = false;
    }
}
let mut led = Led(true);
if 60 < 80 {
    led.set_low();
}
println!("led_on={}", led.0);
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`led_on=false`**؛ لأن `60 < 80` فاستُدعيت `set_low()` عبر نفس السمة المحمولة بصفر تكلفة وقت تشغيل (`Monomorphization`).

</details>

## تحدي

اكتب `strobe_latch<P: OutputPin>(pin: &mut P) -> Result<(), P::Error>` تُصدر نبضة إغلاق على خط التحكم بتسلسل `high` ثم `low` ثم `high`، واختبرها بـ `MockPin(Vec<bool>)` للتحقق أن التسلسل `[true, false, true]`.

<details>
<summary>الحل المقترح</summary>

```rust
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum PinError {}

trait OutputPin {
    type Error;
    fn write(&mut self, high: bool) -> Result<(), Self::Error>;
}

fn strobe_latch<P: OutputPin>(pin: &mut P) -> Result<(), P::Error> {
    pin.write(true)?;
    pin.write(false)?;
    pin.write(true)
}

struct MockPin(Vec<bool>);

impl OutputPin for MockPin {
    type Error = PinError;

    fn write(&mut self, high: bool) -> Result<(), PinError> {
        self.0.push(high);
        Ok(())
    }
}

let mut pin = MockPin(Vec::new());
assert_eq!(strobe_latch(&mut pin), Ok(()));
assert_eq!(pin.0, [true, false, true]);
```

**لماذا نربط الخطوات بعامل الانتشار `?`؟** تصدر `strobe_latch` التسلسل `high → low → high` وتنشر أي عطل من نوع `P::Error` فورًا دون إكمال النبضة، بينما يثبت `MockPin` تطابق السجل `[true, false, true]` حتميًا.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

### 1. السمة العليا `ErrorType` (`E0437`) وتصنيف `Error::kind()` وحجم `Flash`

- **فصل `ErrorType` في `embedded-hal` 1.0:** في الأمثلة التعليمية أعلاه وضعنا `type Error;` داخل `OutputPin` و`SpiDevice` للإيجاز؛ أما في **`embedded-hal` 1.0** الحقيقية فيُعرَّف `type Error` في السمة العليا **`ErrorType`** (`digital::ErrorType`، `spi::ErrorType`، `i2c::ErrorType`) التي ترثها كل سمة (`pub trait OutputPin: ErrorType`) — لذا يجب تنفيذ `impl ErrorType for MyPin` منفصلًا لتفادي خطأ الترجمة **`E0437`**.
- **تصنيف الأخطاء المحمول (`ErrorKind`):** يفرض كل نوع خطأ دالة **`Error::kind(&self) -> ErrorKind`** (مثل `i2c::ErrorKind::NoAcknowledge`) للتعافي المحمول من أعطال الناقل دون محو دلالة الخطأ.
- **ضبط حجم `Flash` مع `Monomorphization`:** تكرار مشغّل ضخم مع 10 أنواع SPI مختلفة يكرّر شيفرته 10 مرات؛ اعزل المنطق الحسابي غير المرتبط بالعتاد في دوال غير معمّمة لتقليص حجم الثنائي.

### 2. أعطال ميدان `I2C`: تمديد الساعة (`Clock Stretching`) وتعافي الناقل (`Bus Recovery`)

- **تمديد الساعة (`Clock Stretching`):** قد يُبقي المستشعر البطيء خط الساعة (**`SCL`**) منخفضًا لتأخير السيّد، ما يتطلب تفعيل مهلة زمنية (`Timeout`) في الـ HAL لتفادي التجمّد الأبدي.
- **تعليق خط البيانات (`Stuck-Low SDA`):** إذا أُعيد إقلاع المتحكم فجأةً في منتصف معاملة قراءة قد يعلق التابع منتظرًا إكمال البايت فيُبقي `SDA` منخفضًا. **تسلسل التعافي عند الإقلاع:** قبل تهيئة طرفية I2C، تحكّم بالدبابيس كـ `GPIO` مفتوح المصرف (`Open-Drain`) وأصدر حتى **9 نبضات ساعة على `SCL`** حتى يتحرر `SDA` إلى المستوى المرتفع، ثم أصدِر شرط **`STOP`** لتحرير الناقل بالكامل.

### 3. `embedded-hal-async` + `embassy` (نقل `DMA` غير متزامن بصفر `Heap`)

سمات `embedded-hal` القياسية **حاجزة (Blocking)**: أثناء انتظار `spi.transfer(...)` أو `delay.delay_ms(50)` يدور المعالج في انتظار نشط مهدرًا الطاقة. توفّر **`embedded-hal-async`** نظائر `async fn` (`SpiDevice::transaction().await`، `I2c::write_read().await`، `DelayNs::delay_ms().await`) يعمل عليها وقت تشغيل **`embassy`**:

- **صفر تخصيص `Heap`:** كل مهمة `#[embassy_executor::task]` تُخصّص ساكنًا في `.bss` وقت الترجمة.
- **نوم عميق تلقائي (`WFI`/`WFE` — Wait For Interrupt/Event):** يطلق المشغّل نقل **`DMA`** ويعيد `Poll::Pending`، فينام المعالج باستهلاك ميكروأمبير حتى توقظه مقاطعة اكتمال DMA!

### 4. الاختبار الحتمي في CI عبر `embedded-hal-mock`

قبل لمس أي لوحة إلكترونية، تحقّق من كل تسلسل سلكي وحالات الأعطال على خادم CI (`x86_64`) عبر **`embedded-hal-mock`** الذي يطابق المعاملات بالترتيب الدقيق ويتحقق عبر `mock.done()` من عدم بقاء أي معاملة غير منفّذة:

```rust
// [خارجي: يتطلب embedded-hal-mock = "0.11" في dev-dependencies]
use {embedded_hal::spi::SpiDevice, embedded_hal_mock::eh1::spi::{Mock, Transaction as Tx}};
fn read_chip_id<S: SpiDevice>(spi: &mut S) -> Result<u8, S::Error> {
    let mut rx = [0u8; 2];
    spi.transfer(&mut rx, &[0x01, 0x00])?;
    Ok(rx[1])
}
#[test]
fn reads_sensor_over_mock_spi() {
    let tx = Tx::transfer(vec![0x01, 0x00], vec![0x00, 82]);
    let expectations = [Tx::transaction_start(), tx, Tx::transaction_end()];
    let mut spi = Mock::new(&expectations);
    assert_eq!(read_chip_id(&mut spi).unwrap(), 82);
    spi.done();
}
```

**لماذا يُعدّ `spi.done()` ضروريًا في نهاية الاختبار؟** تطابق `expectations` التسلسل السلكي بدقة (`start` ثم تبادل `[0x01, 0x00]` بـ `[0x00, 82]` ثم `end`)، وتؤكّد `spi.done()` استهلاك كل معاملة متوقّعة دون نقص أو زيادة.

---

- تفصل المعمارية رباعية الطبقات (**`PAC` → `HAL` → `embedded-hal` 1.0 → `Driver`**) تفاصيل السيليكون عن منطق المشغّل، فيعمل نفس المشغّل على متحكمات مجردة (**`nrf-hal`**) وحواسيب Linux المدمجة (**`rppal`**) بصفر كلفة عبر `Monomorphization`.
- فضّل **`SpiDevice`** (مع `transaction` و`embedded-hal-bus`) على `SpiBus` لإدارة خط `CS` ذرّيًا، واستخدم **`I2c::write_read`** لبدء متكرر (`Repeated Start`)، و **`DelayNs`** للتأخيرات المحمولة، و **`embedded-hal-async` + `embassy`** لتفادي الانتظار النشط عبر `DMA`.
- اختبر المشغّلات حتميًا في CI باستخدام **`embedded-hal-mock`** (`mock.done()`) قبل تنزيل الشيفرة على العتاد الحقيقي.

**المصادر:** [The Embedded Rust Book (`embedded-hal`)](https://docs.rust-embedded.org/book/)، [`docs.rs/embedded-hal`](https://docs.rs/embedded-hal/) (v1.0)، [`docs.rs/embedded-hal-bus`](https://docs.rs/embedded-hal-bus/)، [`docs.rs/embedded-hal-async`](https://docs.rs/embedded-hal-async/)، [`docs.rs/embedded-hal-mock`](https://docs.rs/embedded-hal-mock/)، [`docs.rs/nrf-hal`](https://docs.rs/nrf-hal/)، [`docs.rs/rppal`](https://docs.rs/rppal/) | **السابق:** [10.2 العتاد، MMIO، والمقاطعات](02-mmio-volatile-and-interrupts.md) | **التالي:** [10.3 استدعاءات النظام والعزل الأمني](03-syscalls-and-sandboxing.md) | **الدليل:** [دليل المستوى](./README.md)
