# 10.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)

حزمة **`embedded-hal`** (الإصدار 1.0) توفّر سمات (Traits) معيارية لـ `no_std` (مثل **`OutputPin`** و **`SpiDevice`** و **`I2c`** و **`DelayNs`**) تفصل منطق مشغّل المستشعر (Driver) عن تفاصيل الشريحة ونظام التشغيل، فيعمل **نفس المشغّل بلا تعديل** على المتحكمات المجردة (Bare-Metal مثل **`nrf-hal`** و`stm32f4xx-hal` و`esp-hal`) وحواسيب Linux المدمجة (SBC مثل **`rppal`** على Raspberry Pi) وتختبره حتميًا في CI بـ **`embedded-hal-mock`**!

**خريطة الدرس:** نبدأ بالمعمارية رباعية الطبقات لـ Embedded Rust (لماذا نفصل المشغّل عن السيليكون)، ثم نفكّك تراكيب `embedded-hal` 1.0 تدريجيًا (`ErrorType` وإسقاط `P::Error` والتخصيص الساكن) بمثال مصغّر قبل بناء مشغّل `PressureGauge<SPI, PIN>` الكامل، ثم نشرح سمات الناقل (`SpiDevice` و`I2c` و`DelayNs` و`embedded-hal-async`) ونختم بالأخطاء الشائعة والتحدي.

## المعمارية رباعية الطبقات لـ Embedded Rust

لكي يعمل مشغّل المستشعر نفسه عبر شرائح مختلفة وبيئات اختبار محلية بلا تعديل، يفصل نظام Embedded Rust المسؤوليات إلى أربع طبقات متدرّجة من منطق التطبيق وصولًا إلى سجلات العتاد:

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
| **1. PAC (Peripheral Access Crate)** | تغليف آلي (عبر `svd2rust`) لسجلات MMIO المحددة للشريحة مع `Peripherals::take()` | `#![no_std]` | `stm32f4`, `nrf52840-pac`, `esp32c3` |
| **2. MCU HAL / Linux SBC HAL** | تهيئة الساعات وتكوين الدبابيس (بنمط `Typestate`: `Input`/`Output`) وتطبيق سمات `embedded-hal` 1.0 | `no_std` (للمتحكمات) أو `std` (لـ Linux SBC) | **`nrf-hal`**, `stm32f4xx-hal`, `esp-hal` — أو **`rppal`** و`linux-embedded-hal` على Raspberry Pi |
| **3. `embedded-hal` 1.0 (السمات المعيارية)** | عقد تجريد نقي بصفر كود خاص بشريحة (`OutputPin`, `SpiDevice`, `SpiBus`, `I2c`, `DelayNs`) | `#![no_std]` (صفر تبعيات) | `embedded-hal`, `embedded-hal-bus`, `embedded-hal-async` |
| **4. Driver (مشغّل المستشعر/الجهاز)** | منطق البروتوكول فقط (`PressureGauge<SPI, PIN>`, `bme280`, `ssd1306`)؛ يعمل بلا تعديل على أي HAL أو Mock | `#![no_std]` | مشغّل عام `<S: SpiDevice, P: OutputPin>` |

> **تشبيه وحدوده:** تعمل `embedded-hal` كـ **مقبس كهربائي قياسي**: صانع الجهاز (Driver) يصمّم القابس على المعيار فقط، ومزوّد الكهرباء (HAL) يطبّق المقبس سواء كان من بطارية متحكم (`nrf-hal`) أو شبكة Linux (`rppal`). **أين ينكسر التشبيه؟** في Rust لا توجد «قطعة تحويل مادية» وقت التشغيل؛ فالمترجم يذيب المقبس بالكامل عبر **Monomorphization** ويُدمج تعليمات سجل العتاد مباشرةً داخل دالة المشغّل!

## بناء مشغّل محمول من المبادئ الأولى (`type Error` وإسقاط `P::Error`)

قبل كتابة مشغّل يجمع `SPI` ودبوس تحكّم، نفهم الآلية الأساسية التي تعتمد عليها `embedded-hal`: **النوع المرتبط (`type Error`)** مع **إسقاط المسار (`P::Error`)**.

بدل تمرير معامل عام ثانٍ للخطأ أو تخصيص `Box<dyn Error>` على الكومة، يحدّد كل طرف عتادي نوع خطئه داخل السمة (وفي `embedded-hal` 1.0 الحقيقية عبر السمة العليا `ErrorType` مع `Error::kind()`). بذلك تمرّر الدالة العامة `<P: OutputPin>` خطأ العتاد الأصلي بدقة عبر `Result<(), P::Error>` وبصفر كلفة بفضل **التخصيص الساكن (`Monomorphization`)**:

```rust
trait OutputPin {
    type Error;
    fn set_high(&mut self) -> Result<(), Self::Error>;
}
struct DummyPin(bool);
impl OutputPin for DummyPin {
    type Error = ();
    fn set_high(&mut self) -> Result<(), ()> {
        self.0 = true;
        Ok(())
    }
}
let mut p = DummyPin(false);
assert!(p.set_high().is_ok() && p.0);
```

عند دمج طرفيتين (`SPI` و `PIN`) في مشغّل واحد، نُبقي تعريف الهيكل `struct PressureGauge<SPI, PIN>` خاليًا من القيود ونضعها فقط على كتلة التنفيذ `impl<SPI: SpiDevice, PIN: OutputPin>`، مع تغليف خطأ كل طرفية في `enum GaugeError<S, P>` كي لا تضيع معلومة العطل.

وانتبه في `no_std` إلى **حجم Flash**: تكرار مشغّل ضخم مع 10 أنواع SPI مختلفة يكرّر شيفرته 10 مرات عبر `Monomorphization`؛ والحل حينها عزل المنطق الحسابي غير المرتبط بالعتاد في دوال غير معمّمة.

وللتحقق من سلامة المسار السليم ومسارات الخطأ دون لمس أي لوحة مادية، نبني محاكيَين على المضيف لاختبار القراءة الطبيعية (`MockSpi` و `MockValve`) وحقن العطلَين `BusFault` و `PinFault` حتميًا عبر `FaultySpi` و `FaultyValve`.

## مثال عملي: مشغّل محمول عام على `OutputPin` و `SpiDevice` مع اختبار Mock

نبني المشغّل على خطوتين واضحتين: أولًا نعزل عقد السمات ومنطق المشغّل المستقل تمامًا عن العتاد، ثم نبني محاكيَي الاختبار (`MockSpi` و `MockValve`) للتحقق من المسار السليم وحقن الأعطال حتميًا.

### الجزء 1: عقد السمات وتعريف المشغّل المحمول (`PressureGauge` و `GaugeError`)

يعتمد المشغّل على السمتين `OutputPin` و `SpiDevice` فقط، ويحفظ خطأ كل طرفية داخل `GaugeError<S, P>` دون محو نوع العطل:

```rust
// [no_std: الجزء 1 — مشغّل مستشعر ضغط محمول بصفر اعتماد على العتاد الفيزيائي]
#![no_std]

pub trait OutputPin {
    type Error;
    fn set_high(&mut self) -> Result<(), Self::Error>;
    fn set_low(&mut self) -> Result<(), Self::Error>;
}

pub trait SpiDevice {
    type Error;
    fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), Self::Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum GaugeError<S, P> {
    Spi(S),
    Pin(P),
}

pub struct PressureGauge<SPI, PIN> {
    pub spi: SPI,
    pub valve_pin: PIN,
}

impl<SPI: SpiDevice, PIN: OutputPin> PressureGauge<SPI, PIN> {
    pub fn sample_and_flag(&mut self, max_kpa: u8) -> Result<u8, GaugeError<SPI::Error, PIN::Error>> {
        let mut rx = [0u8; 2];
        self.spi.transfer(&mut rx, &[0x04, 0x00]).map_err(GaugeError::Spi)?;
        if rx[1] > max_kpa {
            self.valve_pin.set_high().map_err(GaugeError::Pin)?;
        } else {
            self.valve_pin.set_low().map_err(GaugeError::Pin)?;
        }
        Ok(rx[1])
    }
}
```

### الجزء 2: محاكاة الطرفيات (`MockSpi` / `MockValve`) وحقن الأعطال على المضيف

لأن `PressureGauge<SPI, PIN>` لا يعتمد إلا على سمتَين مجرّدتَين، يمكننا اختبار كل مساراته على جهاز التطوير في ثلاث خطوات سريعة بلا شريحة عتاد:

- **المسار السليم:** نُمرّر `MockSpi(Ok(120))` مع `MockValve` فنتحقّق من قراءة `120kPa` وفتح الصمّام (`open == true`).
- **حقن عطل الناقل (`BusFault`):** نُعيد `Err(BusFault)` من `MockSpi` فنتحقّق من تغليفه داخل `GaugeError::Spi(BusFault)` دون لمس الصمّام.
- **حقن عطل الطرفية (`PinFault`):** نُفعّل `fail: true` في `MockValve` فنتحقّق من وصول `GaugeError::Pin(PinFault)` بوضوح للمستدعي.

#### 2أ) اختبار المسار السليم عبر `MockSpi` و`MockValve`

نبني محاكيين صغيرين يطبّقان `SpiDevice` و`OutputPin` للتحقق أولًا من المسار السليم: قراءة `120kPa` تتجاوز الحدّ `100` فتفتح الصمّام (`open == true`):

```rust
trait OutputPin {
    type Error;
    fn set_high(&mut self) -> Result<(), Self::Error>;
    fn set_low(&mut self) -> Result<(), Self::Error>;
}
trait SpiDevice {
    type Error;
    fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), Self::Error>;
}
#[derive(Debug, PartialEq, Eq)]
enum GaugeError<S, P> { Spi(S), Pin(P) }
struct PressureGauge<SPI, PIN> { spi: SPI, valve_pin: PIN }
impl<SPI: SpiDevice, PIN: OutputPin> PressureGauge<SPI, PIN> {
    fn sample_and_flag(&mut self, max_kpa: u8) -> Result<u8, GaugeError<SPI::Error, PIN::Error>> {
        let mut rx = [0u8; 2];
        self.spi.transfer(&mut rx, &[0x04, 0x00]).map_err(GaugeError::Spi)?;
        if rx[1] > max_kpa { self.valve_pin.set_high().map_err(GaugeError::Pin)?; }
        else { self.valve_pin.set_low().map_err(GaugeError::Pin)?; }
        Ok(rx[1])
    }
}
struct MockSpi(u8);
impl SpiDevice for MockSpi {
    type Error = ();
    fn transfer(&mut self, r: &mut [u8], _: &[u8]) -> Result<(), ()> {
        r[1] = self.0;
        Ok(())
    }
}
struct MockValve { open: bool }
impl OutputPin for MockValve {
    type Error = ();
    fn set_high(&mut self) -> Result<(), ()> {
        self.open = true;
        Ok(())
    }
    fn set_low(&mut self) -> Result<(), ()> {
        self.open = false;
        Ok(())
    }
}
let mut g = PressureGauge { spi: MockSpi(120), valve_pin: MockValve { open: false } };
assert_eq!((g.sample_and_flag(100), g.valve_pin.open), (Ok(120), true));
println!("pressure=120kPa | valve_open={}", g.valve_pin.open);
// pressure=120kPa | valve_open=true
```

#### 2ب) حقن الأعطال الحتمي (`BusFault` و`PinFault`) دون محو نوع الخطأ

بعد تثبيت المسار السليم، نُدخل خطأَين ملموسَين (`BusFault` للناقل و`PinFault` للدبوس) لنتحقّق أن `GaugeError<S, P>` يمرّر كل عطل بنوعه الدقيق دون لمس الصمّام عند تعطل الناقل:

```rust
trait OutputPin {
    type Error;
    fn set_high(&mut self) -> Result<(), Self::Error>;
}
trait SpiDevice {
    type Error;
    fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), Self::Error>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BusFault;
#[derive(Debug, PartialEq, Eq)]
struct PinFault;
#[derive(Debug, PartialEq, Eq)]
enum GaugeError<S, P> { Spi(S), Pin(P) }

struct FaultySpi(Result<u8, BusFault>);
impl SpiDevice for FaultySpi {
    type Error = BusFault;
    fn transfer(&mut self, r: &mut [u8], _: &[u8]) -> Result<(), BusFault> {
        r[1] = self.0?;
        Ok(())
    }
}

struct FaultyValve { fail: bool }
impl OutputPin for FaultyValve {
    type Error = PinFault;
    fn set_high(&mut self) -> Result<(), PinFault> {
        if self.fail { Err(PinFault) } else { Ok(()) }
    }
}

fn trigger<S: SpiDevice, P: OutputPin>(spi: &mut S, pin: &mut P) -> Result<u8, GaugeError<S::Error, P::Error>> {
    let mut rx = [0u8; 2];
    spi.transfer(&mut rx, &[0x04, 0x00]).map_err(GaugeError::Spi)?;
    pin.set_high().map_err(GaugeError::Pin)?;
    Ok(rx[1])
}

assert_eq!(trigger(&mut FaultySpi(Err(BusFault)), &mut FaultyValve { fail: false }), Err(GaugeError::Spi(BusFault)));
assert_eq!(trigger(&mut FaultySpi(Ok(120)), &mut FaultyValve { fail: true }), Err(GaugeError::Pin(PinFault)));
println!("fault injection verified: BusFault & PinFault");
// fault injection verified: BusFault & PinFault
```

**ملاحظة معمارية (`embedded-hal` 1.0):**

- **فصل `ErrorType`:** في المثال المبسط أعلاه وضعنا `type Error;` داخل `OutputPin` و`SpiDevice` للإيجاز؛ أما في **`embedded-hal` 1.0** الحقيقية فيُعرَّف `type Error` في السمة العليا **`ErrorType`** (`digital::ErrorType`، `spi::ErrorType`، `i2c::ErrorType`) التي ترثها كل سمة (`pub trait OutputPin: ErrorType`) — لذا يجب تنفيذ `impl ErrorType for MyPin` منفصلًا لتفادي خطأ الترجمة **`E0437`**.
- **تصنيف الأخطاء المحمول:** يفرض كل نوع خطأ دالة **`Error::kind(&self) -> ErrorKind`** (مثل `i2c::ErrorKind::NoAcknowledge`) للتعافي المحمول من أعطال الناقل دون محو دلالة الخطأ.

> **تطبيق عملي قابل للتشغيل:** افحص النسخة المرجعية الكاملة في `#![no_std]` (`OutputPin` و`SpiDevice` و`TempSensor` و`DriverError<SpiE, PinE>` الحافظ لأخطاء الطرفيات الملموسة و`pulse_reset`) في [`examples/level-10-nostd/src/hal.rs`](../examples/level-10-nostd/src/hal.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق مشغّل `TempSensor` مع `DriverError<SpiE, PinE>` و `pulse_reset` فوق سمتَي `OutputPin` و `SpiDevice` مع اختبارات Mock في [`ex-10-nostd-mmio` (`hal.rs`)](../exercises/ex-10-nostd-mmio/src/hal.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

### الاستخدام الحقيقي مع `embedded-hal` (الإصدار 1.0) في `#![no_std]`

عند ربط الدالة بحزمة **`embedded-hal` 1.0** الحقيقية، نحتفظ بالأخطاء الملموسة **`P::Error`** و **`S::Error`** داخل تعداد خطأ عام بدل محوها إلى `()` حتى يتمكّن المستدعي من فحص `Error::kind()` والتعافي بدقة:

```rust
// [خارجي: يتطلب embedded-hal = "1.0" داخل حزمة #![no_std]]
use embedded_hal::{digital::OutputPin, spi::SpiDevice};

#[derive(Debug, PartialEq, Eq)]
pub enum ReadIdError<P, S> {
    Pin(P),
    Spi(S),
}

pub fn read_id<P: OutputPin, S: SpiDevice>(
    led: &mut P,
    spi: &mut S,
) -> Result<u8, ReadIdError<P::Error, S::Error>> {
    led.set_high().map_err(ReadIdError::Pin)?;
    let mut buf = [0u8; 2];
    spi.transfer(&mut buf, &[0x9F, 0x00]).map_err(ReadIdError::Spi)?;
    led.set_low().map_err(ReadIdError::Pin)?;
    Ok(buf[1])
}
```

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

**لماذا يفشل؟** بدون قيد السمة `P: OutputPin` لا يعلم المترجم أن `P` يدعم `set_high()`. التعميم المقيّد بالسمات يحقق تجريدًا صفري التكلفة (Monomorphization) بلا `dyn` أو Heap.

## سمات `embedded-hal` 1.0 الجوهرية: `SpiDevice` و `I2c` و `DelayNs`

### 1. `SpiDevice` مقابل `SpiBus` ومشاركة الناقل (`embedded-hal-bus`)

في `embedded-hal` 1.0، فُصلت واجهة SPI إلى سمتين بمسؤوليتين مختلفتين تمامًا:

| السمة | ماذا تملك؟ | متى تستخدمها في مشغّل؟ |
| --- | --- | --- |
| **`SpiBus`** | خطوط الناقل الخام فقط (`MOSI`/`MISO`/`SCLK`) **دون** إدارة خط اختيار الشريحة (`CS`) | داخل حزم الـ HAL أو عند كتابة مكيّف ناقل مخصّص؛ **تجنّبها في مشغّلات المستشعرات** لأنها لا تدعم مشاركة الناقل بأمان |
| **`SpiDevice`** | جهازًا واحدًا على الناقل مع إدارة **تلقائية وذرّية لخط `CS`** طوال المعاملة (`transaction`) | **الخيار الإلزامي لمشغّلات المستشعرات!** تُمكّن عدة مشغّلات من مشاركة نفس وحدة SPI عبر **`embedded-hal-bus`** (`ExclusiveDevice`, `RefCellDevice`, `CriticalSectionDevice`, `MutexDevice`) دون تداخل البايتات أو بقاء `CS` منخفضًا عند خطأ |

أقوى ميزة في `SpiDevice` هي دالة **`transaction(&mut [Operation])`** التي تُبقي خط `CS` مُفعّلًا (Low) طوال سلسلة عمليات متتابعة (`Write` ثم `DelayNs` ثم `Read` أو `Transfer`) ثم ترفعه تلقائيًا عند النهاية أو عند أي خطأ.

قبل بناء محاكي الناقل الكامل، لاحظ كيف يصف التعداد `Operation<'a>` سلسلة خطوات المعاملة في شريحة واحدة قابلة للمرور عليها وتنفيذ كل متغيّر (`Write` ثم `DelayNs` ثم `Read`) بالترتيب:

```rust
enum Operation<'a> {
    Write(&'a [u8]),
    Read(&'a mut [u8]),
    DelayNs(u32),
}

let mut rx = [0u8; 2];
let mut ops = [
    Operation::Write(&[0x0F]),
    Operation::DelayNs(500),
    Operation::Read(&mut rx),
];
for op in &mut ops {
    match op {
        Operation::Write(tx) => println!("write {}B", tx.len()),
        // write 1B
        Operation::DelayNs(ns) => println!("delay {ns}ns"),
        // delay 500ns
        Operation::Read(buf) => {
            buf.copy_from_slice(&[0x12, 0x34]);
            println!("read {:02X?}", buf);
            // read [12, 34]
        }
    }
}
assert_eq!(rx, [0x12, 0x34]);
```

الآن نبني المحاكي **`SharedSpiMock`** الذي يطبّق `SpiDeviceTx::transaction`: يفعّل خط `CS` (`cs_low`) قبل أول خطوة، ثم ينفّذ كل `Operation` بالترتيب ويسجّل أحداث الناقل، ثم يحرّر `CS` (`cs_high`) تلقائيًا فور انتهاء المعاملة:

```rust
enum Operation<'a> { Write(&'a [u8]), Read(&'a mut [u8]), DelayNs(u32) }
trait SpiDeviceTx {
    type Error;
    fn transaction(&mut self, ops: &mut [Operation<'_>]) -> Result<(), Self::Error>;
}
#[derive(Default)]
struct SharedSpiMock {
    events: Vec<&'static str>, last_tx: Vec<u8>, total_delay_ns: u32, response: [u8; 2],
}
impl SpiDeviceTx for SharedSpiMock {
    type Error = ();
    fn transaction(&mut self, ops: &mut [Operation<'_>]) -> Result<(), ()> {
        self.events.push("cs_low");
        for op in ops {
            match op {
                Operation::Write(tx) => {
                    self.last_tx.extend_from_slice(tx);
                    self.events.push("write");
                }
                Operation::DelayNs(ns) => {
                    self.total_delay_ns += *ns;
                    self.events.push("delay");
                }
                Operation::Read(buf) => {
                    buf.copy_from_slice(&self.response[..buf.len()]);
                    self.events.push("read");
                }
            }
        }
        self.events.push("cs_high");
        Ok(())
    }
}
fn read_sensor_reg<S: SpiDeviceTx>(spi: &mut S, reg: u8) -> Result<[u8; 2], S::Error> {
    let mut rx = [0u8; 2];
    spi.transaction(&mut [Operation::Write(&[reg]), Operation::DelayNs(500), Operation::Read(&mut rx)])?;
    Ok(rx)
}
let mut dev = SharedSpiMock { response: [0x12, 0x34], ..Default::default() };
assert_eq!(read_sensor_reg(&mut dev, 0x0F).unwrap(), [0x12, 0x34]);
assert!(dev.last_tx == [0x0F] && dev.total_delay_ns == 500);
assert_eq!(dev.events, vec!["cs_low", "write", "delay", "read", "cs_high"]);
println!("spi transaction ok: {:?}", dev.events);
// spi transaction ok: ["cs_low", "write", "delay", "read", "cs_high"]
```

### 2. ناقل `I2c` (عنونة 7-بت و`Repeated Start` عبر `write_read`) وسمة `DelayNs`

- **`I2c` (عنونة 7-بت و`write_read`):** يتشارك عدة مستشعرات سلكَين فقط (`SDA`/`SCL`) ويُخاطَب كل مستشعر بعنوان **7-بت** (مثل `0x48`). لقراءة سجل داخل مستشعر I2C، لا تستدعِ `write()` ثم `read()` منفصلتين — لأن `write()` تصدر إشارة `STOP` فتُحرّر الناقل وقد يتدخل سيّد آخر أو يصفر المستشعر مؤشّره! استخدم دائمًا **`i2c.write_read(0x48, &[REG_TEMP], &mut rx)`** التي تصدر إشارة **بدء متكرر (`Repeated Start — Sr`)** دون تحرير الناقل.
- **تمديد الساعة وتعافي ناقل `I2C` (`Clock Stretching` & `Bus Recovery`):**
  - **أعطال الميدان الشائعة:** (1) إبقاء المستشعر البطيء خط **`SCL`** منخفضًا لتأخير السيّد (**Clock Stretching**)، ما يتطلب تفعيل مهلة زمنية (Timeout) في الـ HAL لتفادي التجمّد الأبدي؛ و(2) تعليق خط **`SDA`** منخفضًا (**Stuck-Low SDA**) إذا أُعيد إقلاع المتحكم فجأةً في منتصف معاملة قراءة وبقي التابع ينتظر إكمال البايت.
  - **تسلسل تعافي الناقل عند الإقلاع:** قبل تهيئة طرفية I2C، تحكّم بالدبابيس كـ GPIO مفتوح المصرف (`Open-Drain`) وأصدر حتى **9 نبضات ساعة على `SCL`** حتى يتحرر `SDA` إلى المستوى المرتفع، ثم أصدِر شرط **`STOP`** لتحرير الناقل بالكامل.
- **`DelayNs`:** توفر تأخيرات محمولة بدقة النانوثانية/الميكروثانية/المليثانية (`delay_ns`, `delay_us`, `delay_ms`) لنبضات إعادة الضبط (Reset) وزمن استقرار محوّل ADC دون كتابة حلقات انتظار تعتمد على تردد معالج معين.

### 3. `embedded-hal-async` + `embassy` (نقل `DMA` غير متزامن بصفر Heap)

سمات `embedded-hal` القياسية **حاجزة (Blocking)**: أثناء انتظار `spi.transfer(...)` أو `delay.delay_ms(50)` يدور المعالج في انتظار نشط (Busy-waiting) مهدرًا الطاقة وزمن المعالجة.
حزمة **`embedded-hal-async`** توفر نظائر `async fn` (`SpiDevice::transaction().await`, `I2c::write_read().await`, `DelayNs::delay_ms().await`) يعمل عليها وقت تشغيل **`embassy`**:

- **صفر تخصيص Heap:** كل مهمة `#[embassy_executor::task]` تُخصّص ساكنًا في `.bss` وقت الترجمة.
- **نوم عميق تلقائي (`WFI`/`WFE`):** يطلق المشغّل نقل **DMA** ويعيد `Poll::Pending`، فينام المعالج باستهلاك ميكروأمبير حتى توقظه مقاطعة اكتمال DMA!

### 4. الاختبار الحتمي في CI عبر `embedded-hal-mock`

قبل لمس أي لوحة إلكترونية، تحقّق من كل تسلسل سلكي وحالات الأعطال على خادم CI (`x86_64`) عبر **`embedded-hal-mock`** الذي يطابق المعاملات بالترتيب الدقيق ويتحقق عبر `mock.done()` من عدم بقاء أي معاملة غير منفّذة:

```rust
// [خارجي: يتطلب embedded-hal-mock = "0.11" في dev-dependencies]
use embedded_hal::spi::SpiDevice;
use embedded_hal_mock::eh1::spi::{Mock as SpiMock, Transaction as SpiTx};

#[test]
fn reads_sensor_over_mock_spi() {
    let expectations = [
        SpiTx::transaction_start(),
        SpiTx::transfer(vec![0x01, 0x00], vec![0x00, 82]),
        SpiTx::transaction_end(),
    ];
    let mut spi = SpiMock::new(&expectations);
    let mut rx = [0u8; 2];
    spi.transfer(&mut rx, &[0x01, 0x00]).unwrap();
    assert_eq!(rx[1], 82);
    spi.done(); // يفشل الاختبار إذا أرسل المشغّل بايتًا زائدًا أو نسي إغلاق المعاملة
}
```

## لماذا يعمل هكذا ومتى يتوقف؟

- **`nrf-hal` مقابل `rppal` بمشغّل واحد:** `nrf-hal` يخاطب سجلات شريحة Nordic nRF في بيئة `#![no_std]` بلا نظام تشغيل، بينما **`rppal`** يخاطب GPIO/SPI/I2C في Raspberry Pi فوق Linux؛ ولأن كليهما يطبّق سمات `embedded-hal`، يعمل `PressureGauge<SPI, PIN>` عليهما دون إعادة كتابة منطق المشغّل!
- **متى تتجاوز `embedded-hal` إلى الـ HAL أو الـ PAC مباشرةً؟** عند الحاجة لميزة خاصة بالشريحة غير معيارية (مثل توقيت DMA مزدوج المخزن، أو مؤقّتات PWM متقدمة للتحكم الحرج، أو قراءة مقاطعة عتادية مخصّصة) — اعزل ذلك الجزء فقط في طبقة التكييف وأبقِ بقية المشغّل محمولًا.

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
    fn set_high(&mut self) {
        self.0 = true;
    }
    fn set_low(&mut self) {
        self.0 = false;
    }
}

fn check<P: OutputPin>(temp: u8, led: &mut P) {
    if temp >= 80 {
        led.set_high();
    } else {
        led.set_low();
    }
}

let mut led = Led(true);
check(60, &mut led);
println!("led_on={}", led.0);
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`led_on=false`**؛ لأن `60 < 80` فاستُدعيت `set_low()` عبر نفس السمة المحمولة بصفر تكلفة وقت تشغيل (Monomorphization).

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
strobe_latch(&mut pin).unwrap();
assert_eq!(pin.0, vec![true, false, true]);
println!("strobe={:?}", pin.0);
// strobe=[true, false, true]
```

</details>

---

- تفصل المعمارية رباعية الطبقات (**PAC → HAL → `embedded-hal` 1.0 → Driver**) تفاصيل السيليكون عن منطق المشغّل، فيعمل نفس المشغّل على متحكمات مجردة (**`nrf-hal`**) وحواسيب Linux المدمجة (**`rppal`**) بصفر كلفة عبر Monomorphization.
- فضّل **`SpiDevice`** (مع `transaction` و`embedded-hal-bus`) على `SpiBus` لإدارة خط `CS` ذرّيًا، واستخدم **`I2c::write_read`** لبدء متكرر (`Repeated Start`)، و **`DelayNs`** للتأخيرات المحمولة، و **`embedded-hal-async` + `embassy`** لتفادي الانتظار النشط عبر DMA.
- اختبر المشغّلات حتميًا في CI باستخدام **`embedded-hal-mock`** (`mock.done()`) قبل تنزيل الشيفرة على العتاد الحقيقي.

**المصادر:** [The Embedded Rust Book (`embedded-hal`)](https://docs.rust-embedded.org/book/)، [`docs.rs/embedded-hal`](https://docs.rs/embedded-hal/) (v1.0)، [`docs.rs/embedded-hal-bus`](https://docs.rs/embedded-hal-bus/)، [`docs.rs/embedded-hal-async`](https://docs.rs/embedded-hal-async/)، [`docs.rs/embedded-hal-mock`](https://docs.rs/embedded-hal-mock/)، [`docs.rs/nrf-hal`](https://docs.rs/nrf-hal/)، [`docs.rs/rppal`](https://docs.rs/rppal/) | **السابق:** [10.2 العتاد، MMIO، والمقاطعات](02-mmio-volatile-and-interrupts.md) | **التالي:** [10.3 استدعاءات النظام والعزل الأمني](03-syscalls-and-sandboxing.md) | **الدليل:** [دليل المستوى](./README.md)
