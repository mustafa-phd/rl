# 10.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)

توفّر حزمة **`embedded-hal`** (الإصدار 1.0) **طبقة تجريد عتاد (`HAL`)** مبنية من سمات `#![no_std]` تفصل منطق مشغّل المستشعر عن الشريحة ونظام التشغيل؛ فيعمل المشغّل نفسه بلا تعديل على المتحكمات الدقيقة (مثل `nrf-hal` و`stm32f4xx-hal` و`esp-hal`) وحواسيب اللوحة الواحدة (مثل `rppal`)، وتختبره حتميًا بمحاكيات **`Mock`** بلا عتاد فعلي.

**خريطة الدرس:** برنامج عملي لدبوس محمول بلا عتاد ← المعمارية رباعية الطبقات ← النوع المرتبط للأخطاء ← مشغّل مستشعر الضغط مع اختبارات المحاكاة ← الاستخدام الحقيقي مع حزمة `embedded-hal` ← ناقلا الاتصال التسلسلي (**`SPI`** السريع، و **`I2C`** ذو السلكَين) وسمة التأخير `DelayNs` ← ملحق التحصين الإنتاجي.

## مثال عملي: مشغّل دبوس محمول يعمل بلا عتاد فعلي

**المشكلة في جملة واحدة:** كيف تكتب دالة تتحكّم في دبوس إنذار رقمي وتختبرها على حاسوبك دون ربطها بشريحة محددة؟

**تشبيه ملموس وحدوده:** تعمل سمة `OutputPin` كزرّ تشغيل قياسي: لا يهم المشغّل إن كان الزر متصلاً بمصباح حقيقي أو بمحاكٍ برمجي في الاختبار. **أين ينكسر التشبيه؟** عند الترجمة يذيب المترجم السمة عبر **التخصيص الساكن (`Monomorphization`)** فتتولّد تعليمات عتاد مباشرة بصفر كلفة.

نشغّل المثال التالي على الحاسوب المضيف ببيئة `std` (فقط لأجل `println!` و`MockPin`، بينما لا تعتمد `activate_alarm` على `std` إطلاقًا):

```rust
trait OutputPin { fn set_high(&mut self); }

struct MockPin(bool);
impl OutputPin for MockPin {
    fn set_high(&mut self) { self.0 = true; }
}

fn activate_alarm<P: OutputPin>(pin: &mut P) {
    pin.set_high();
}

let mut pin = MockPin(false);
activate_alarm(&mut pin);
println!("alarm_pin_high={}", pin.0);
// alarm_pin_high=true
```

**شرح خطوة بخطوة:**
1. تعرّف سمة `OutputPin` العقد الوحيد المطلوب (رفع الجهد عبر `set_high`).
2. يطبّق `MockPin` السمة بحقل منطقي بسيط يسمح باختبار المشغّل بلا أي لوحة إلكترونية.
3. تقبل `activate_alarm<P: OutputPin>` أي دبوس يطبّق السمة — سواء كان `MockPin` أو دبوس `nrf-hal` أو `rppal`.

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
| **1. `PAC` (حزمة وصول المحيطيات)** | تغليف آلي (عبر `svd2rust`) لسجلات `MMIO` الخاصة بالشريحة مع `Peripherals::take()` | `#![no_std]` | `stm32f4`, `nrf52840-pac`, `esp32c3` |
| **2. `MCU HAL` / `Linux SBC HAL`** | تهيئة الساعات وتكوين الدبابيس (بنمط `Typestate`: `Input`/`Output`) وتطبيق سمات `embedded-hal` 1.0 | `no_std` (للمتحكمات) أو `std` (لـ Linux SBC) | **`nrf-hal`**, `stm32f4xx-hal`, `esp-hal` — أو **`rppal`** و`linux-embedded-hal` على Raspberry Pi |
| **3. `embedded-hal` 1.0 (السمات المعيارية)** | عقد تجريد نقي بصفر كود خاص بشريحة (`OutputPin`, `SpiDevice`, `SpiBus`, `I2c`, `DelayNs`) | `#![no_std]` (صفر تبعيات) | `embedded-hal`, `embedded-hal-bus`, `embedded-hal-async` |
| **4. `Driver` (مشغّل المستشعر/الجهاز)** | منطق البروتوكول فقط (`PressureGauge<SPI, PIN>`, `bme280`, `ssd1306`)؛ يعمل بلا تعديل على أي HAL أو Mock | `#![no_std]` | مشغّل عام `<S: SpiDevice, P: OutputPin>` |

---

## 2. النوع المرتبط (`type Error`) والوصول إلى النوع المرتبط (`P::Error`)

**المشكلة في جملة واحدة:** تختلف أنواع أعطال العتاد من شريحة لأخرى، ولا نملك `Box<dyn Error>` في `#![no_std]`؛ فكيف تمرّر الدالة العامة خطأ الشريحة الدقيق بلا `Heap`؟

**تشبيه ملموس وحدوده:** تخيّل عقد شحن ينصّ على أن «لكل شركة نقل نموذج إشعار عطل خاص بها» (`type Error`)، فيعيد الوسيط إشعار الشركة نفسها (`P::Error`) دون استبداله بنموذج عام مفرّغ. **أين ينكسر التشبيه؟** يُعرَف نوع الخطأ `P::Error` تمامًا وقت الترجمة فلا توجد أي كلفة فحص ديناميكي.

يحدّد كل طرف عتادي نوع خطئه داخل السمة عبر `type Error`، وتصل إليه الدالة العامة مباشرةً عبر **الوصول إلى النوع المرتبط (`P::Error`)**:

```rust
trait OutputPin { type Error;
    fn set_high(&mut self) -> Result<(), Self::Error>; }
struct DummyPin(bool);
impl OutputPin for DummyPin {
    type Error = ();
    fn set_high(&mut self) -> Result<(), ()> {
        self.0 = true;
        Ok(())
    }
}
fn enable_pin<P: OutputPin>(pin: &mut P) -> Result<(), P::Error> { pin.set_high() }
let mut p = DummyPin(false);
println!("pin enabled={}", enable_pin(&mut p).is_ok() && p.0);
// pin enabled=true
```

**شرح خطوة بخطوة:**
1. يعلن السطر `type Error;` أن كل نوع يطبّق `OutputPin` يختار نوع خطئه الملموس (`()` هنا في `DummyPin`).
2. تعيد `enable_pin<P: OutputPin>` النوع `Result<(), P::Error>` فتحفظ خطأ الشريحة بدقة بصفر تخصيص كومة.
3. نختبر الدالة على `DummyPin` ونتأكد من نجاحها وتغيّر حالة الدبوس إلى `true`.

---

## 3. مشغّل `PressureGauge<SPI, PIN>` واختباره بـ `Mock`

**المشكلة في جملة واحدة:** كيف تبني مشغّلًا يجمع طرفيتين (`SPI` لقراءة الضغط و`PIN` لفتح صمّام الأمان) وتختبر مسارات الأعطال حتميًا قبل لمس أي عتاد؟

**تشبيه ملموس وحدوده:** تخيّل جهاز محاكاة طيران يضخّ أعطال محرك ومستشعر مصطنعة داخل قمرة القيادة نفسها لاختبار استجابة الطيّار الآلي دون المخاطرة بطائرة حقيقية. **أين ينكسر التشبيه؟** محاكي الاختبار هنا يطبّق السمات نفسها في `#![no_std]` فلا يتغيّر سطر واحد في شيفرة المشغّل الحقيقية.

### أ) تعريف المشغّل `PressureGauge<S, P>` وتعداد الخطأ `GaugeError<S, P>`

نُبقي الهيكل خاليًا من القيود ونضعها على `impl` فقط، ونغلّف خطأ كل طرفية في `GaugeError<S, P>` كي لا تضيع معلومة العطل:

```rust
#![no_std]
pub trait OutputPin { type Error;
    fn set_high(&mut self) -> Result<(), Self::Error>; }
pub trait SpiDevice { type Error;
    fn transfer(&mut self, r: &mut [u8], w: &[u8]) -> Result<(), Self::Error>; }
#[derive(Debug, PartialEq, Eq)] pub enum GaugeError<S, P> { Spi(S), Pin(P) }
pub struct PressureGauge<S, P> { spi: S, valve: P }
impl<S: SpiDevice, P: OutputPin> PressureGauge<S, P> {
    pub fn sample_and_flag(&mut self, max: u8) -> Result<u8, GaugeError<S::Error, P::Error>> {
        let mut rx = [0u8; 2];
        self.spi.transfer(&mut rx, &[4, 0]).map_err(GaugeError::Spi)?;
        if rx[1] > max { self.valve.set_high().map_err(GaugeError::Pin)?; }
        Ok(rx[1])
    }
}
```

**شرح خطوة بخطوة:**
1. تقرأ `sample_and_flag` بايتين عبر `self.spi.transfer` وتُحوّل أي عطل ناقل إلى `GaugeError::Spi`.
2. إذا تجاوزت القراءة `rx[1]` الحدّ `max` تفتح الصمّام (`set_high`) وتحوّل أي عطل دبوس إلى `GaugeError::Pin`.

### ب) تعريف المحاكيَين `MockSpi` و `MockValve` لـ `PressureGauge<S, P>`

نطبّق الآن سمتَي `SpiDevice` (مع الاحتفاظ بمعامل الكتابة `write: &[u8]`) و`OutputPin` على المحاكيَين `MockSpi` و`MockValve` دون إعادة سرد بنية `PressureGauge` نفسها؛ ثم نضع النسخة القائمة بذاتها الكاملة داخل كتلة قابلة للفتح لمن أراد تشغيلها مستقلّةً:

```rust
#![no_std]
pub trait OutputPin { type Error;
    fn set_high(&mut self) -> Result<(), Self::Error>; }
pub trait SpiDevice { type Error;
    fn transfer(&mut self, rx: &mut [u8], write: &[u8]) -> Result<(), Self::Error>; }
pub struct MockSpi(pub Result<u8, u8>);
pub struct MockValve(pub Result<(), u8>);
impl SpiDevice for MockSpi {
    type Error = u8;
    fn transfer(&mut self, rx: &mut [u8], _write: &[u8]) -> Result<(), u8> {
        self.0.map(|val| rx[1] = val)
    }
}
impl OutputPin for MockValve { type Error = u8;
    fn set_high(&mut self) -> Result<(), u8> { self.0 } }
```

ولمن أراد تجربة المحاكيَين جنبًا إلى جنب مع `PressureGauge<S, P>` في ملف واحد مستقل، إليك النسخة القائمة بذاتها:

<details>
<summary>النسخة الكاملة القائمة بذاتها مع PressureGauge&lt;S, P&gt; (اختياري)</summary>

```rust
#![no_std]
pub trait OutputPin { type Error;
    fn set_high(&mut self) -> Result<(), Self::Error>; }
pub trait SpiDevice { type Error;
    fn transfer(&mut self, rx: &mut [u8], write: &[u8]) -> Result<(), Self::Error>; }
#[derive(Debug, PartialEq, Eq)]
pub enum GaugeError<S, P> { Spi(S), Pin(P) }
pub struct PressureGauge<S, P> { spi: S, valve: P }
impl<S: SpiDevice, P: OutputPin> PressureGauge<S, P> {
    pub fn sample_and_flag(&mut self, max: u8) -> Result<u8, GaugeError<S::Error, P::Error>> {
        let mut rx = [0u8; 2];
        self.spi.transfer(&mut rx, &[4, 0]).map_err(GaugeError::Spi)?;
        if rx[1] > max { self.valve.set_high().map_err(GaugeError::Pin)?; }
        Ok(rx[1])
    }
}
pub struct MockSpi(pub Result<u8, u8>);
pub struct MockValve(pub Result<(), u8>);
impl SpiDevice for MockSpi { type Error = u8;
    fn transfer(&mut self, rx: &mut [u8], _write: &[u8]) -> Result<(), u8> {
        self.0.map(|val| rx[1] = val) } }
impl OutputPin for MockValve { type Error = u8;
    fn set_high(&mut self) -> Result<(), u8> { self.0 } }
```

</details>

**شرح خطوة بخطوة:**
1. يطبّق `MockSpi` سمة `SpiDevice` كاملةً (بما فيها `write: &[u8]`) ويكتب القراءة المحقونة في `rx[1]` عبر `self.0.map(...)`، بينما يطبّق `MockValve` سمة `OutputPin` عبر `set_high`.
2. يبقى المشغّل `PressureGauge<S, P>` من القسم 3.أ عامًا بالكامل على السمتين؛ فلا يعرف إن كان يتحدّث إلى شريحة حقيقية أم إلى محاكيَي الاختبار.

### ج) حقن الأعطال والتحقّق من مسارات `Spi` و `Pin`

نستدعي الآن مشغّل الحزمة المرجعية `TempSensor` من [`examples/level-10-nostd/src/hal.rs`](../examples/level-10-nostd/src/hal.rs) مع `MockSpi` و`MockValve` لحقن عطل الناقل `DriverError::Spi(1)` وعطل الصمّام `DriverError::Pin(2)` في 15 سطرًا دون تكرار تعريفات السمات (وتجد اختبار `PressureGauge::sample_and_flag` القائم بذاته مع `GaugeError::Spi`/`Pin` في الكتلة المطوية أسفله):

```rust
// [خارجي: يتطلب حزمة مساحة العمل level-10-nostd]
use level_10_nostd::hal::{DriverError, OutputPin, SpiDevice, TempSensor};
struct MockSpi(Result<u8, u8>);
struct MockValve(Result<(), u8>);
impl SpiDevice for MockSpi { type Error = u8;
    fn transfer(&mut self, rx: &mut [u8], _: &[u8]) -> Result<(), u8> {
        self.0.map(|val| rx[1] = val) } }
impl OutputPin for MockValve { type Error = u8;
    fn set_high(&mut self) -> Result<(), u8> { self.0 }
    fn set_low(&mut self) -> Result<(), u8> { Ok(()) } }
#[test] fn injects_spi_and_pin_faults() {
    let mut spi_err = TempSensor::new(MockSpi(Err(1)), MockValve(Ok(())));
    assert_eq!(spi_err.poll_and_alert(80), Err(DriverError::Spi(1)));
    let mut pin_err = TempSensor::new(MockSpi(Ok(95)), MockValve(Err(2)));
    assert_eq!(pin_err.poll_and_alert(80), Err(DriverError::Pin(2))); }
```

ولمقارنة حقن الأعطال نفسه على `PressureGauge::sample_and_flag` في مثال مستقل كامل، افتح الكتلة التالية:

<details>
<summary>اختبار حقن الأعطال القائم بذاته لـ PressureGauge::sample_and_flag (اختياري)</summary>

```rust
trait OutputPin { type Error;
    fn set_high(&mut self) -> Result<(), Self::Error>; }
trait SpiDevice { type Error;
    fn transfer(&mut self, rx: &mut [u8], write: &[u8]) -> Result<(), Self::Error>; }
#[derive(Debug, PartialEq, Eq)]
enum GaugeError<S, P> { Spi(S), Pin(P) }
struct PressureGauge<S, P> { spi: S, valve: P }
impl<S: SpiDevice, P: OutputPin> PressureGauge<S, P> {
    fn sample_and_flag(&mut self, max: u8) -> Result<u8, GaugeError<S::Error, P::Error>> {
        let mut rx = [0u8; 2];
        self.spi.transfer(&mut rx, &[4, 0]).map_err(GaugeError::Spi)?;
        if rx[1] > max { self.valve.set_high().map_err(GaugeError::Pin)?; }
        Ok(rx[1])
    }
}
struct MockSpi(Result<u8, u8>);
struct MockValve(Result<(), u8>);
impl SpiDevice for MockSpi { type Error = u8;
    fn transfer(&mut self, rx: &mut [u8], _write: &[u8]) -> Result<(), u8> {
        self.0.map(|val| rx[1] = val) } }
impl OutputPin for MockValve { type Error = u8;
    fn set_high(&mut self) -> Result<(), u8> { self.0 } }
let mut ok_gauge = PressureGauge { spi: MockSpi(Ok(95)), valve: MockValve(Ok(())) };
assert_eq!(ok_gauge.sample_and_flag(80), Ok(95));
let mut spi_err = PressureGauge { spi: MockSpi(Err(1)), valve: MockValve(Ok(())) };
assert_eq!(spi_err.sample_and_flag(80), Err(GaugeError::Spi(1)));
let mut pin_err = PressureGauge { spi: MockSpi(Ok(95)), valve: MockValve(Err(2)) };
assert_eq!(pin_err.sample_and_flag(80), Err(GaugeError::Pin(2)));
println!("fault injection ok");
// fault injection ok
```

</details>

**شرح خطوة بخطوة:**
1. يمرّر الاختبار `MockSpi` و`MockValve` مباشرةً إلى مشغّل الحزمة المرجعية `TempSensor::poll_and_alert(80)` (وكذلك `PressureGauge::sample_and_flag(80)` في النسخة القائمة بذاتها) دون تكرار تعريف السمات في القسم الرئيسي.
2. تتحقّق التأكيدات من عزل عطل الناقل `Spi(1)` وعطل الدبوس `Pin(2)` حتميًا على المضيف بلا لوحة عتادية.

> **تطبيق عملي قابل للتشغيل:** افحص النسخة المرجعية الكاملة في `#![no_std]` (`OutputPin` و`SpiDevice` و`TempSensor` و`DriverError<SpiE, PinE>` و`pulse_reset`) في [`examples/level-10-nostd/src/hal.rs`](../examples/level-10-nostd/src/hal.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق مشغّل `TempSensor` مع `DriverError<SpiE, PinE>` و`pulse_reset` فوق سمتَي `OutputPin` و`SpiDevice` مع اختبارات Mock في [`ex-10-nostd-mmio` (`hal.rs`)](../exercises/ex-10-nostd-mmio/src/hal.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

---

## 4. الاستخدام الحقيقي مع حزمة `embedded-hal` (الإصدار 1.0)

**المشكلة في جملة واحدة:** كيف تكتب دالة مشغّل حقيقية تستورد `embedded-hal` 1.0 مع الحفاظ على فئة العطل المعيارية (`Error::kind()`) للتعافي المحمول؟

**تشبيه ملموس وحدوده:** تخيّل رمز عطل سيارة موحّد (OBD-II) يعرض الفئة القياسية («خلل إشعال») مع الإبقاء على الرمز التفصيلي الخاص بالمصنّع. **أين ينكسر التشبيه؟** في Rust يحتفظ التعداد `ReadIdError<P::Error, S::Error>` بالخطأ الأصلي كاملًا دون تخصيص ديناميكي.

نحتفظ بالأخطاء الملموسة `P::Error` و`S::Error` بدل محوها إلى `()` حتى يتمكّن المستدعي من استدعاء `Error::kind()` والتعافي بدقة:

```rust
// [خارجي: يتطلب embedded-hal = "1.0" داخل حزمة #![no_std]]
use embedded_hal::{digital::OutputPin, spi::SpiDevice};

#[derive(Debug, PartialEq, Eq)]
pub enum ReadIdError<P, S> { Pin(P), Spi(S) }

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

**شرح خطوة بخطوة:**
1. تستورد الدالة السمتين القياسيتين `OutputPin` و`SpiDevice` مباشرةً من `embedded_hal`.
2. تُفعّل المؤشّر `led`، وتقرأ معرّف الشريحة عبر الأمر `0x9F`، ثم تُطفئ المؤشّر وتعيد البايت `buf[1]`.
3. يحفظ `ReadIdError<P::Error, S::Error>` نوعَي الخطأ الأصليين ليتمكن التطبيق من فحص `Error::kind()`.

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

**المشكلة في جملة واحدة:** عندما تتشارك عدة مستشعرات خطوط `SPI` الأربعة — ساعة التزامن (**`SCLK`**)، وخط الإرسال من السيّد للتابع (**`MOSI`**)، وخط الاستقبال من التابع للسيّد (**`MISO`**)، وخط اختيار الشريحة (**`CS`**) — كيف تمنع تداخل بايتات مشغّل مع آخر؟

**تشبيه ملموس وحدوده:** تخيّل خط هاتف مشتركًا بين مكتبين: **`SpiBus`** هو السلك العاري بلا مفتاح تحويل، أما **`SpiDevice`** فهو جهاز يحجز الخط (`cs_low`) طوال المكالمة (`transaction`) ويغلقه تلقائيًا (`cs_high`) عند الانتهاء أو وقوع خطأ. **أين ينكسر التشبيه؟** تتيح `transaction` دمج خطوات `Write` و`DelayNs` و`Read` في معاملة ذرّية واحدة دون تحرير `CS` بينها.

| السمة | ماذا تملك؟ | متى تستخدمها في مشغّل؟ |
| --- | --- | --- |
| **`SpiBus`** | خطوط الناقل الخام فقط (`MOSI`/`MISO`/`SCLK`) **دون** إدارة خط اختيار الشريحة (`CS`) | داخل حزم الـ HAL أو عند كتابة مكيّف ناقل مخصّص؛ **تجنّبها في مشغّلات المستشعرات** لأنها لا تدعم مشاركة الناقل بأمان |
| **`SpiDevice`** | جهازًا واحدًا على الناقل مع إدارة **تلقائية وذرّية لخط `CS`** طوال المعاملة (`transaction`) | **الخيار الإلزامي لمشغّلات المستشعرات!** تُمكّن عدة مشغّلات من مشاركة نفس وحدة SPI عبر **`embedded-hal-bus`** (`ExclusiveDevice`, `RefCellDevice`, `CriticalSectionDevice`, `MutexDevice`) |

### أ) تعريف معاملة `SpiDeviceTx` ودالة `read_sensor_reg`

تجمع `read_sensor_reg` إرسال عنوان السجل والانتظار والقراءة في مصفوفة عمليات واحدة:

```rust
#![no_std]
pub enum Operation<'a> { Write(&'a [u8]), Read(&'a mut [u8]), DelayNs(u32) }
pub trait SpiDeviceTx {
    type Error;
    fn transaction(&mut self, ops: &mut [Operation<'_>]) -> Result<(), Self::Error>;
}
pub fn read_sensor_reg<S: SpiDeviceTx>(spi: &mut S, reg: u8) -> Result<[u8; 2], S::Error> {
    let mut rx = [0u8; 2];
    let mut ops = [
        Operation::Write(&[reg]), Operation::DelayNs(500), Operation::Read(&mut rx),
    ];
    spi.transaction(&mut ops)?;
    Ok(rx)
}
```

**شرح خطوة بخطوة:**
1. تمرّر `read_sensor_reg` مصفوفة `ops` تضم كتابة رقم السجل، ثم تأخير `500ns`، ثم قراءة بايتين.
2. تضمن `spi.transaction(&mut ops)` بقاء خط `CS` منخفضًا طوال الخطوات الثلاث ثم رفعه تلقائيًا.

### ب) اختبار المشغّل `read_sensor_reg` بمحاكٍ حقيقي (`MockSpiTx`)

نطبّق سمة `SpiDeviceTx` على محاكٍ فعلي `MockSpiTx` يسجّل إشارات `cs_low` و`cs_high` وكل عملية بالترتيب، ثم نستدعي دالة المشغّل الحقيقية **`read_sensor_reg(&mut spi, 0x0F)`** مباشرةً دون إعادة كتابة منطقها في دالة موازية:

<details>
<summary>تطبيق SpiDeviceTx على MockSpiTx واستدعاء المشغّل الحقيقي read_sensor_reg</summary>

```rust
enum Operation<'a> { Write(&'a [u8]), Read(&'a mut [u8]), DelayNs(u32) }
trait SpiDeviceTx {
    type Error;
    fn transaction(&mut self, ops: &mut [Operation<'_>]) -> Result<(), Self::Error>;
}
fn read_sensor_reg<S: SpiDeviceTx>(spi: &mut S, reg: u8) -> Result<[u8; 2], S::Error> {
    let mut rx = [0u8; 2];
    let mut ops = [
        Operation::Write(&[reg]), Operation::DelayNs(500), Operation::Read(&mut rx),
    ];
    spi.transaction(&mut ops)?;
    Ok(rx)
}
struct MockSpiTx { resp: [u8; 2], log: Vec<&'static str>, wrote: Vec<u8>, delay_ns: u32 }
impl SpiDeviceTx for MockSpiTx {
    type Error = ();
    fn transaction(&mut self, ops: &mut [Operation<'_>]) -> Result<(), ()> {
        self.log.push("cs_low");
        for op in ops {
            match op {
                Operation::Write(w) => {
                    self.wrote.extend_from_slice(w);
                    self.log.push("write");
                }
                Operation::DelayNs(ns) => {
                    self.delay_ns += *ns;
                    self.log.push("delay");
                }
                Operation::Read(r) => {
                    r.copy_from_slice(&self.resp);
                    self.log.push("read");
                }
            }
        }
        self.log.push("cs_high");
        Ok(())
    }
}
let mut spi = MockSpiTx { resp: [0x12, 0x34], log: Vec::new(), wrote: Vec::new(), delay_ns: 0 };
let rx = read_sensor_reg(&mut spi, 0x0F).unwrap();
assert_eq!((rx, spi.wrote.as_slice(), spi.delay_ns), ([0x12, 0x34], &[0x0F][..], 500));
println!("spi tx={:?} rx={rx:?}", spi.log);
// spi tx=["cs_low", "write", "delay", "read", "cs_high"] rx=[18, 52]
```

</details>

**شرح خطوة بخطوة:**
1. يستدعي الاختبار دالة المشغّل الحقيقية `read_sensor_reg(&mut spi, 0x0F)` ضد `MockSpiTx` الذي يطبّق `SpiDeviceTx` بالكامل.
2. يتحقّق الاختبار من إرسال عنوان السجل `0x0F`، واستلام الاستجابة `[0x12, 0x34]`، وتطابق تسلسل المعاملة `["cs_low", "write", "delay", "read", "cs_high"]`.

---

## 6. ناقل `I2c`: عنونة 7-بت والبدء المتكرر (`write_read`)

**المشكلة في جملة واحدة:** إذا قرأت سجل مستشعر `I2C` باستدعاء `write()` ثم `read()` منفصلتين، تصدر `write()` إشارة `STOP` فتحرّر الناقل وقد يصفّر المستشعر مؤشّر السجل أو يتدخّل سيّد آخر؛ فكيف نبدّل الاتجاه ذرّيًا؟

**تشبيه ملموس وحدوده:** تخيّل طلب رقم ملف من أمين الأرشيف ثم انتظار تسليمه دون مغادرة الشباك؛ إغلاق النافذة (`STOP`) يسمح لعميل آخر بأخذ الدور. **أين ينكسر التشبيه؟** في `I2C` يرفض المستشعر العنوان الخطأ بإشارة عدم إقرار (**`NACK`** — Not Acknowledge)، بينما تحافظ **`write_read`** على الناقل بإشارة **بدء متكرر (`Repeated Start`)**.

### أ) سمة `I2c` ودالة `read_temp_raw`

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

**شرح خطوة بخطوة:**
1. ترسل `write_read` عنوان المستشعر `0x48` ورقم السجل `0x00`، ثم تُصدر `Repeated Start` وتقرأ بايتين في `rx`.
2. يحوّل `u16::from_be_bytes(rx)` البايتين إلى قيمة حرارة خام `u16`.

### ب) اختبار المشغّل `read_temp_raw` بمحاكٍ حقيقي (`MockI2c`)

نطبّق سمة `I2c` على محاكٍ فعلي `MockI2c` ثم نستدعي دالة المشغّل الحقيقية **`read_temp_raw(&mut bus)`** مباشرةً للتحقّق من القراءة السليمة عند العنوان `0x48` ورفض العنوان المختلف بـ `NACK`:

<details>
<summary>تطبيق I2c على MockI2c واستدعاء المشغّل الحقيقي read_temp_raw</summary>

```rust
trait I2c {
    type Error;
    fn write_read(&mut self, addr: u8, write: &[u8], read: &mut [u8]) -> Result<(), Self::Error>;
}
fn read_temp_raw<B: I2c>(bus: &mut B) -> Result<u16, B::Error> {
    let mut rx = [0u8; 2];
    bus.write_read(0x48, &[0x00], &mut rx)?;
    Ok(u16::from_be_bytes(rx))
}
struct MockI2c { expected_addr: u8, events: Vec<&'static str> }
impl I2c for MockI2c {
    type Error = &'static str;
    fn write_read(&mut self, addr: u8, write: &[u8], read: &mut [u8]) -> Result<(), Self::Error> {
        if addr != self.expected_addr || write != [0x00] {
            return Err("nack");
        }
        read.copy_from_slice(&[0x01, 0x90]);
        self.events.extend(["start", "write_reg", "repeated_start", "read", "stop"]);
        Ok(())
    }
}
let mut ok_bus = MockI2c { expected_addr: 0x48, events: Vec::new() };
assert_eq!(read_temp_raw(&mut ok_bus), Ok(400));
let mut bad_bus = MockI2c { expected_addr: 0x49, events: Vec::new() };
assert_eq!(read_temp_raw(&mut bad_bus), Err("nack"));
println!("i2c write_read ok: {:?}", ok_bus.events);
// i2c write_read ok: ["start", "write_reg", "repeated_start", "read", "stop"]
```

</details>

**شرح خطوة بخطوة:**
1. يستدعي الاختبار دالة المشغّل الحقيقية `read_temp_raw(&mut ok_bus)` التي تمرّر العنوان `0x48` والسجل `[0x00]` وتفكّ البايتين `[0x01, 0x90]` إلى `400`.
2. عند تهيئة المحاكي بعنوان متوقَّع مختلف (`0x49`)، يرفض العنوان `0x48` بإرجاع `Err("nack")` وتُعيد `read_temp_raw` الخطأ نفسه دون تعديل.

---

## 7. سمة `DelayNs`: التأخيرات المحمولة بلا حلقات انتظار ولا اقتطاع فيضان

**المشكلة في جملة واحدة:** كتابة حلقة انتظار يدوية `for _ in 0..10_000 {}` تتغيّر سرعتها بتردد المعالج وقد يحذفها محسّن `LLVM`؛ كيف ننتظر استقرار محوّل التناظري إلى رقمي (**`ADC`**) أو تأخيرًا طويلًا مثل `10_000` ملّي ثانية بدقة محمولة؟

**تشبيه ملموس وحدوده:** بدل العدّ في ذهنك («واحد، اثنان...») الذي يختلف من شخص لآخر، تطلب من ساعة توقيت معيارية (`DelayNs`) الانتظار `2ms` أو `10_000ms`. **أين ينكسر التشبيه؟** سعة `u32` بالنانوثانية لا تتجاوز `4_294_967_295ns` (نحو **4.29 ثانية** فقط)؛ لذا فإن استخدام `saturating_mul(1_000)` في `delay_us`/`delay_ms` يقتطع `delay_ms(10_000)` بصمت عند 4.29 ثانية!

الحل الصحيح — كما تفعل حزمة **`embedded-hal` 1.0** الحقيقية — هو تجزئة التأخير الطويل في حلقة بدفعات آمنة قدرها ثانية واحدة (`1_000_000_000ns`) كي ينتظر `delay_ms(10_000)` عشر ثوانٍ كاملة بلا فيضان ولا اقتطاع:

<details>
<summary>تنفيذ DelayNs بحلقة تجزئة آمنة واختبار delay_ms(10_000) على MockDelay</summary>

```rust
trait DelayNs {
    fn delay_ns(&mut self, ns: u32);
    fn delay_us(&mut self, mut us: u32) {
        while us > 1_000_000 {
            self.delay_ns(1_000_000_000);
            us -= 1_000_000;
        }
        self.delay_ns(us * 1_000);
    }
    fn delay_ms(&mut self, mut ms: u32) {
        while ms > 1_000 {
            self.delay_ns(1_000_000_000);
            ms -= 1_000;
        }
        self.delay_ns(ms * 1_000_000);
    }
}
struct MockDelay(u64);
impl DelayNs for MockDelay {
    fn delay_ns(&mut self, ns: u32) { self.0 += u64::from(ns); }
}
fn stabilize_adc<D: DelayNs>(d: &mut D) {
    d.delay_ms(2);
    d.delay_us(500);
}
let mut timer = MockDelay(0);
stabilize_adc(&mut timer);
assert_eq!(timer.0, 2_500_000);
let mut long_timer = MockDelay(0);
long_timer.delay_ms(10_000);
assert_eq!(long_timer.0, 10_000_000_000);
println!("adc={}ns | long={}ns", timer.0, long_timer.0);
// adc=2500000ns | long=10000000000ns
```

</details>

**شرح خطوة بخطوة:**
1. تُجزّئ `delay_us` و`delay_ms` القيم الكبيرة إلى دفعات لا تتجاوز `1_000_000_000ns`، فيستحيل حدوث فيضان في `u32` أو اقتطاع صامت عند `4.29s`.
2. يثبت الاختبار الأول استقرار `ADC` عند `2_500_000ns`، ويثبت الاختبار الثاني أن `delay_ms(10_000)` ينتظر `10_000_000_000ns` كاملةً (10 ثوانٍ) حتميًا بلا نوم فعلي.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **`nrf-hal` مقابل `rppal` بمشغّل واحد:** `nrf-hal` يخاطب سجلات شريحة Nordic nRF في بيئة `#![no_std]` بلا نظام تشغيل، بينما **`rppal`** يخاطب `GPIO`/`SPI`/`I2C` في Raspberry Pi فوق Linux؛ ولأن كليهما يطبّق سمات `embedded-hal`، يعمل `PressureGauge<SPI, PIN>` عليهما دون إعادة كتابة منطق المشغّل!
- **متى تتجاوز `embedded-hal` إلى الـ HAL أو الـ PAC مباشرةً؟** عند الحاجة لميزة خاصة بالشريحة غير معيارية (مثل توقيت `DMA` مزدوج المخزن، أو مؤقّتات تعديل عرض النبضة **`PWM`** للتحكم الحرج بالمحركات، أو مقاطعة عتادية مخصّصة) — اعزل ذلك الجزء فقط في طبقة التكييف وأبقِ بقية المشغّل محمولًا.

## خطأ شائع

> **الخطأ:** ربط المشغّل مباشرةً بنوع دبوس شريحة محددة (مثل `nrf_hal::gpio::Pin` أو `rppal::gpio::OutputPin`) أو قبول `SpiBus` بدل `SpiDevice`.
> **التصحيح:** اجعل المشغّل عامًا على سمات `embedded-hal` 1.0 (`OutputPin`, `SpiDevice`, `I2c`, `DelayNs`) ليصبح محمولًا بين `nrf-hal` و`rppal` وقابلًا لمشاركة الناقل عبر `embedded-hal-bus` والاختبار الحتمي بـ `embedded-hal-mock`.

## توقّع النتيجة

ماذا يطبع الكود عند تمرير حرارة أقل من الحدّ؟

```rust
trait OutputPin {
    fn set_high(&mut self);
    fn set_low(&mut self);
}
struct Led(bool);
impl OutputPin for Led {
    fn set_high(&mut self) { self.0 = true; }
    fn set_low(&mut self) { self.0 = false; }
}
fn check<P: OutputPin>(temp: u8, led: &mut P) {
    if temp >= 80 { led.set_high(); } else { led.set_low(); }
}
let mut led = Led(true);
check(60, &mut led);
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
trait OutputPin {
    type Error;
    fn set_high(&mut self) -> Result<(), Self::Error>;
    fn set_low(&mut self) -> Result<(), Self::Error>;
}
fn strobe_latch<P: OutputPin>(pin: &mut P) -> Result<(), P::Error> {
    pin.set_high()?;
    pin.set_low()?;
    pin.set_high()
}
struct MockPin(Vec<bool>);
impl OutputPin for MockPin {
    type Error = ();
    fn set_high(&mut self) -> Result<(), ()> {
        self.0.push(true);
        Ok(())
    }
    fn set_low(&mut self) -> Result<(), ()> {
        self.0.push(false);
        Ok(())
    }
}
let mut pin = MockPin(Vec::new());
assert_eq!(strobe_latch(&mut pin), Ok(()));
assert_eq!(pin.0, vec![true, false, true]);
```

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
use embedded_hal::spi::SpiDevice;
use embedded_hal_mock::eh1::spi::{Mock as SpiMock, Transaction as SpiTx};

fn read_chip_id<S: SpiDevice>(spi: &mut S) -> Result<u8, S::Error> {
    let mut rx = [0u8; 2];
    spi.transfer(&mut rx, &[0x01, 0x00])?;
    Ok(rx[1])
}

#[test]
fn reads_sensor_over_mock_spi() {
    let expectations = [
        SpiTx::transaction_start(),
        SpiTx::transfer(vec![0x01, 0x00], vec![0x00, 82]),
        SpiTx::transaction_end(),
    ];
    let mut spi = SpiMock::new(&expectations);
    assert_eq!(read_chip_id(&mut spi).unwrap(), 82);
    spi.done(); // يفشل الاختبار إذا أرسل المشغّل بايتًا زائدًا أو نسي إغلاق المعاملة
}
```

**شرح خطوة بخطوة:**
1. تسجّل مصفوفة `expectations` التسلسل السلكي المتوقّع بدقة: بدء المعاملة، ثم تبادل `[0x01, 0x00]` مقابل `[0x00, 82]`، ثم إنهاء المعاملة.
2. يستدعي الاختبار دالة المشغّل الحقيقية `read_chip_id(&mut spi)` ويتحقّق من القيمة `82`، ثم يؤكّد `spi.done()` استهلاك كل التوقعات دون معاملات ناقصة أو زائدة.

---

- تفصل المعمارية رباعية الطبقات (**`PAC` → `HAL` → `embedded-hal` 1.0 → `Driver`**) تفاصيل السيليكون عن منطق المشغّل، فيعمل نفس المشغّل على متحكمات مجردة (**`nrf-hal`**) وحواسيب Linux المدمجة (**`rppal`**) بصفر كلفة عبر `Monomorphization`.
- فضّل **`SpiDevice`** (مع `transaction` و`embedded-hal-bus`) على `SpiBus` لإدارة خط `CS` ذرّيًا، واستخدم **`I2c::write_read`** لبدء متكرر (`Repeated Start`)، و **`DelayNs`** للتأخيرات المحمولة، و **`embedded-hal-async` + `embassy`** لتفادي الانتظار النشط عبر `DMA`.
- اختبر المشغّلات حتميًا في CI باستخدام **`embedded-hal-mock`** (`mock.done()`) قبل تنزيل الشيفرة على العتاد الحقيقي.

**المصادر:** [The Embedded Rust Book (`embedded-hal`)](https://docs.rust-embedded.org/book/)، [`docs.rs/embedded-hal`](https://docs.rs/embedded-hal/) (v1.0)، [`docs.rs/embedded-hal-bus`](https://docs.rs/embedded-hal-bus/)، [`docs.rs/embedded-hal-async`](https://docs.rs/embedded-hal-async/)، [`docs.rs/embedded-hal-mock`](https://docs.rs/embedded-hal-mock/)، [`docs.rs/nrf-hal`](https://docs.rs/nrf-hal/)، [`docs.rs/rppal`](https://docs.rs/rppal/) | **السابق:** [10.2 العتاد، MMIO، والمقاطعات](02-mmio-volatile-and-interrupts.md) | **التالي:** [10.3 استدعاءات النظام والعزل الأمني](03-syscalls-and-sandboxing.md) | **الدليل:** [دليل المستوى](./README.md)
