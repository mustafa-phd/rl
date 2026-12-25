# 10.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)

حزمة **`embedded-hal`** (الإصدار 1.0) توفّر **طبقة تجريد عتاد (`HAL` — Hardware Abstraction Layer)** مكونة من سمات (Traits) معيارية لـ `#![no_std]` تفصل منطق مشغّل المستشعر (**Driver**) عن تفاصيل الشريحة ونظام التشغيل؛ فيعمل **نفس المشغّل بلا تعديل** على المتحكمات المجردة (**`MCU`** مثل `nrf-hal` و`stm32f4xx-hal` و`esp-hal`) وحواسيب اللوحة الواحدة (**`SBC`** مثل `rppal` على Raspberry Pi) وتختبره حتميًا في CI بمحاكيات **`Mock`**!

**خريطة الدرس:** برنامج عملي لدبوس محمول بلا عتاد ← المعمارية رباعية الطبقات ← النوع المرتبط (`type Error`) ← مشغّل `PressureGauge<SPI, PIN>` مع اختبارات حقن الأعطال ← الاستخدام الحقيقي مع `embedded-hal` 1.0 ← `SpiDevice` مقابل `SpiBus` ومعاملة `transaction` ← ناقل `I2c` (`write_read`) ← سمة `DelayNs` ← ملحق التحصين (`ErrorType` و`E0437`، تعافي `I2C`، `embedded-hal-async` + `embassy`، و`embedded-hal-mock`).

## مثال عملي: مشغّل دبوس محمول يعمل بلا عتاد فعلي

قبل أي مخطط أو جدول، لنشغّل مشغّلًا عامًا يتحكّم في **دبوس إخراج رقمي (`OutputPin`)** دون معرفة نوع الشريحة؛ نمرّر له دبوس محاكاة (`MockPin`) فيعمل على جهاز التطوير مباشرةً:

```rust
trait OutputPin {
    fn set_high(&mut self);
}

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

الفكرة بسيطة وقوية: دالة `activate_alarm` لا تعرف إن كان `P` دبوسًا على شريحة nRF أو Raspberry Pi أو مجرد `MockPin` في اختبار وحدة؛ وعند الترجمة يُذيب المترجم السمة عبر **التخصيص الساكن (`Monomorphization`)** فتتولّد تعليمات عتاد مباشرة بصفر كلفة. الآن نبني الصورة الكاملة خطوةً بخطوة.

---

## 1. المعمارية رباعية الطبقات لـ Embedded Rust

لكي يعمل مشغّل المستشعر نفسه عبر شرائح مختلفة وبيئات اختبار محلية بلا تعديل، يفصل نظام Embedded Rust المسؤوليات إلى أربع طبقات متدرّجة من منطق المشغّل وصولًا إلى سجلات `MMIO`، باستخدام بروتوكولات الناقل القياسية: **`GPIO`** (دبابيس الإدخال/الإخراج العامة)، **`SPI`** (واجهة الطرفيات التسلسلية السريعة)، و **`I2C`** (ناقل السلكَين بين الدوائر):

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
| **1. `PAC` (Peripheral Access Crate)** | تغليف آلي (عبر `svd2rust`) لسجلات MMIO المحددة للشريحة مع `Peripherals::take()` | `#![no_std]` | `stm32f4`, `nrf52840-pac`, `esp32c3` |
| **2. `MCU HAL` / `Linux SBC HAL`** | تهيئة الساعات وتكوين الدبابيس (بنمط `Typestate`: `Input`/`Output`) وتطبيق سمات `embedded-hal` 1.0 | `no_std` (للمتحكمات) أو `std` (لـ Linux SBC) | **`nrf-hal`**, `stm32f4xx-hal`, `esp-hal` — أو **`rppal`** و`linux-embedded-hal` على Raspberry Pi |
| **3. `embedded-hal` 1.0 (السمات المعيارية)** | عقد تجريد نقي بصفر كود خاص بشريحة (`OutputPin`, `SpiDevice`, `SpiBus`, `I2c`, `DelayNs`) | `#![no_std]` (صفر تبعيات) | `embedded-hal`, `embedded-hal-bus`, `embedded-hal-async` |
| **4. `Driver` (مشغّل المستشعر/الجهاز)** | منطق البروتوكول فقط (`PressureGauge<SPI, PIN>`, `bme280`, `ssd1306`)؛ يعمل بلا تعديل على أي HAL أو Mock | `#![no_std]` | مشغّل عام `<S: SpiDevice, P: OutputPin>` |

> **تشبيه وحدوده:** تعمل `embedded-hal` كـ **مقبس كهربائي قياسي**: صانع الجهاز (`Driver`) يصمّم القابس على المعيار فقط، ومزوّد الكهرباء (`HAL`) يطبّق المقبس سواء كان من بطارية متحكم (`nrf-hal`) أو حاسوب Linux (`rppal`). **أين ينكسر التشبيه؟** في Rust لا توجد «قطعة تحويل مادية» وقت التشغيل؛ فالمترجم يذيب المقبس بالكامل عبر **Monomorphization** ويُدمج تعليمات سجل العتاد مباشرةً داخل دالة المشغّل!

---

## 2. النوع المرتبط (`type Error`) وإسقاط المسار (`P::Error`)

في العتاد الحقيقي قد يفشل ضبط الدبوس أو إرسال `SPI` (بسبب عطل ناقل أو انقطاع تيار)، وتختلف أنواع الأخطاء بين شريحة وأخرى. بدل تخصيص `Box<dyn Error>` على الكومة (المستحيل في `no_std` بلا `alloc`)، يحدّد كل طرف عتادي نوع خطئه داخل السمة عبر **نوع مرتبط (`type Error`)**، وتمرّره الدالة العامة بدقة عبر **إسقاط المسار (`P::Error`)**:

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

fn enable_pin<P: OutputPin>(pin: &mut P) -> Result<(), P::Error> {
    pin.set_high()
}

let mut p = DummyPin(false);
assert!(enable_pin(&mut p).is_ok() && p.0);
println!("pin enabled={}", p.0);
// pin enabled=true
```

وعندما يجمع مشغّل واحد بين طرفيتين (`SPI` و`PIN`)، نُبقي تعريف الهيكل `struct PressureGauge<SPI, PIN>` خاليًا من القيود ونضع القيود على كتلة التنفيذ `impl<SPI: SpiDevice, PIN: OutputPin>` فقط، مع تغليف خطأ كل طرفية في تعداد `enum GaugeError<S, P>` كي لا تضيع معلومة العطل.

---

## 3. مثال عملي: مشغّل `PressureGauge<SPI, PIN>` واختباره بـ `Mock`

نبني الآن مشغّل مستشعر ضغط محمولًا (`PressureGauge<SPI, PIN>`) يقرأ القيمة عبر **`SpiDevice::transfer`** ويفتح صمّام الأمان عبر **`OutputPin::set_high`** إذا تجاوز الضغط الحدّ `max_kpa`.

وباستخدام محاكيَين (`MockSpi` و`MockValve`) يدعمان حقن الأعطال (`BusFault` و`PinFault`)، نختبر **في الكتلة نفسها** المسار السليم ومسارَي العطل حتميًا على جهاز التطوير دون أي لوحة مادية:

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
#[derive(Debug, PartialEq, Eq)] struct BusFault;
#[derive(Debug, PartialEq, Eq)] struct PinFault;
#[derive(Debug, PartialEq, Eq)] enum GaugeError<S, P> { Spi(S), Pin(P) }
struct PressureGauge<S, P> { spi: S, valve: P }
impl<S: SpiDevice, P: OutputPin> PressureGauge<S, P> {
    fn sample_and_flag(&mut self, max_kpa: u8) -> Result<u8, GaugeError<S::Error, P::Error>> {
        let mut rx = [0u8; 2];
        self.spi.transfer(&mut rx, &[0x04, 0x00]).map_err(GaugeError::Spi)?;
        let r = if rx[1] > max_kpa { self.valve.set_high() } else { self.valve.set_low() };
        r.map_err(GaugeError::Pin).map(|()| rx[1])
    }
}
struct MockSpi(Result<u8, BusFault>);
impl SpiDevice for MockSpi {
    type Error = BusFault;
    fn transfer(&mut self, r: &mut [u8], _: &[u8]) -> Result<(), BusFault> {
        self.0.as_ref().map(|&v| r[1] = v).map_err(|_| BusFault)
    }
}
struct MockValve { open: bool, fail: bool }
impl OutputPin for MockValve {
    type Error = PinFault;
    fn set_high(&mut self) -> Result<(), PinFault> {
        (!self.fail).then(|| self.open = true).ok_or(PinFault)
    }
    fn set_low(&mut self) -> Result<(), PinFault> {
        (!self.fail).then(|| self.open = false).ok_or(PinFault)
    }
}
let mk = |s, fail| PressureGauge { spi: MockSpi(s), valve: MockValve { open: false, fail } };
let mut ok_g = mk(Ok(95), false);
assert_eq!((ok_g.sample_and_flag(80), ok_g.valve.open), (Ok(95), true));
assert_eq!(mk(Err(BusFault), false).sample_and_flag(80), Err(GaugeError::Spi(BusFault)));
assert_eq!(mk(Ok(95), true).sample_and_flag(80), Err(GaugeError::Pin(PinFault)));
println!("pressure gauge mock checks passed");
// pressure gauge mock checks passed
```

> **تطبيق عملي قابل للتشغيل:** افحص النسخة المرجعية الكاملة في `#![no_std]` (`OutputPin` و`SpiDevice` و`TempSensor` و`DriverError<SpiE, PinE>` الحافظ لأخطاء الطرفيات الملموسة و`pulse_reset`) في [`examples/level-10-nostd/src/hal.rs`](../examples/level-10-nostd/src/hal.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق مشغّل `TempSensor` مع `DriverError<SpiE, PinE>` و `pulse_reset` فوق سمتَي `OutputPin` و `SpiDevice` مع اختبارات Mock في [`ex-10-nostd-mmio` (`hal.rs`)](../exercises/ex-10-nostd-mmio/src/hal.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

---

## 4. الاستخدام الحقيقي مع حزمة `embedded-hal` (الإصدار 1.0)

عند ربط مشغّلك بحزمة **`embedded-hal` 1.0** الحقيقية داخل مكتبة `#![no_std]`، يفرض المعيار على كل نوع خطأ عتادي تنفيذ دالة تصنيف محمولة تُسمّى **`Error::kind()`** تُعيد فئة العطل المعيارية (مثل «انشغال الناقل» أو «عدم الاستجابة») دون فقدان نوع الخطأ الأصلي للشريحة. لذلك نحتفظ بالأخطاء الملموسة **`P::Error`** و **`S::Error`** داخل تعداد خطأ عام بدل محوها إلى `()` حتى يتمكّن المستدعي من استدعاء `Error::kind()` والتعافي بدقة:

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

**لماذا يفشل؟** بدون قيد السمة `P: OutputPin` لا يعلم المترجم أن `P` يدعم `set_high()`. التعميم المقيّد بالسمات يحقق تجريدًا صفري التكلفة (`Monomorphization`) بلا `dyn` أو `Heap`.

---

## 5. سمة `SpiDevice` مقابل `SpiBus` ومعاملة `transaction`

يتكوّن ناقل **`SPI`** من أربعة أسلاك: خط الساعة (`SCLK`)، وخطا البيانات (`MOSI` من السيّد للتابع و`MISO` من التابع للسيّد)، وخط **اختيار الشريحة (`CS` — Chip Select)** الذي يحدّد أي مستشعر على الناقل يُنصت حاليًا. في `embedded-hal` 1.0 فُصلت الواجهة إلى سمتين بمسؤوليتين مختلفتين:

| السمة | ماذا تملك؟ | متى تستخدمها في مشغّل؟ |
| --- | --- | --- |
| **`SpiBus`** | خطوط الناقل الخام فقط (`MOSI`/`MISO`/`SCLK`) **دون** إدارة خط اختيار الشريحة (`CS`) | داخل حزم الـ HAL أو عند كتابة مكيّف ناقل مخصّص؛ **تجنّبها في مشغّلات المستشعرات** لأنها لا تدعم مشاركة الناقل بأمان |
| **`SpiDevice`** | جهازًا واحدًا على الناقل مع إدارة **تلقائية وذرّية لخط `CS`** طوال المعاملة (`transaction`) | **الخيار الإلزامي لمشغّلات المستشعرات!** تُمكّن عدة مشغّلات من مشاركة نفس وحدة SPI عبر **`embedded-hal-bus`** (`ExclusiveDevice`, `RefCellDevice`, `CriticalSectionDevice`, `MutexDevice`) دون تداخل البايتات |

أقوى ميزة في `SpiDevice` هي دالة **`transaction(&mut [Operation])`** التي تُبقي خط `CS` مُفعّلًا (`cs_low`) طوال سلسلة خطوات متتابعة (`Write` ثم `DelayNs` ثم `Read`) ثم تحرّره تلقائيًا (`cs_high`) عند النهاية أو عند أي خطأ:

```rust
enum Operation<'a> { Write(&'a [u8]), Read(&'a mut [u8]), DelayNs(u32) }
trait SpiDeviceTx {
    type Error;
    fn transaction(&mut self, ops: &mut [Operation<'_>]) -> Result<(), Self::Error>;
}
#[derive(Default)]
struct SharedSpiMock {
    events: Vec<&'static str>,
    last_tx: Vec<u8>,
    response: [u8; 2],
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
                Operation::DelayNs(ns) => self.events.push(if *ns > 0 { "delay" } else { "noop" }),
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
    let mut ops = [Operation::Write(&[reg]), Operation::DelayNs(500), Operation::Read(&mut rx)];
    spi.transaction(&mut ops)?;
    Ok(rx)
}
let mut dev = SharedSpiMock { response: [0x12, 0x34], ..Default::default() };
assert_eq!(read_sensor_reg(&mut dev, 0x0F).unwrap(), [0x12, 0x34]);
println!("spi transaction ok: {:?}", dev.events);
// spi transaction ok: ["cs_low", "write", "delay", "read", "cs_high"]
```

---

## 6. ناقل `I2c`: عنونة 7-بت والبدء المتكرر (`write_read`)

يجمع ناقل **`I2C`** عدة مستشعرات على سلكَين فقط: سلك البيانات **`SDA`** وسلك الساعة **`SCL`**، ويُخاطَب كل مستشعر بعنوان **7-بت** (مثل `0x48`).

لقراءة سجل داخل مستشعر `I2C`، لا تستدعِ `write()` ثم `read()` منفصلتين — لأن `write()` تُصدر إشارة توقّف **`STOP`** فتُحرّر الناقل، ما يسمح لسيّد آخر بالتدخل أو للمستشعر بتصفير مؤشّر السجل! بدلًا من ذلك، نستخدم **`write_read(addr, &[reg], &mut rx)`** التي تُصدر إشارة **بدء متكرر (`Repeated Start — Sr`)** لتبديل اتجاه النقل دون تحرير الناقل:

```rust
trait I2c {
    type Error;
    fn write_read(&mut self, addr: u8, write: &[u8], read: &mut [u8]) -> Result<(), Self::Error>;
}

struct MockI2c { expected_addr: u8, events: Vec<&'static str>, reg_val: [u8; 2] }
impl I2c for MockI2c {
    type Error = &'static str;
    fn write_read(&mut self, addr: u8, write: &[u8], read: &mut [u8]) -> Result<(), Self::Error> {
        if addr != self.expected_addr || write.is_empty() {
            return Err("nack");
        }
        self.events.extend(["start", "write_reg", "repeated_start", "read", "stop"]);
        read.copy_from_slice(&self.reg_val[..read.len()]);
        Ok(())
    }
}

fn read_temp_raw<B: I2c>(bus: &mut B) -> Result<u16, B::Error> {
    let mut rx = [0u8; 2];
    bus.write_read(0x48, &[0x00], &mut rx)?;
    Ok(u16::from_be_bytes(rx))
}

let mut bus = MockI2c { expected_addr: 0x48, events: Vec::new(), reg_val: [0x01, 0x90] };
assert_eq!(read_temp_raw(&mut bus), Ok(400));
assert_eq!(bus.events, ["start", "write_reg", "repeated_start", "read", "stop"]);
println!("i2c write_read ok: {:?}", bus.events);
// i2c write_read ok: ["start", "write_reg", "repeated_start", "read", "stop"]
```

---

## 7. سمة `DelayNs`: التأخيرات المحمولة بلا حلقات انتظار

تحتاج كثير من المستشعرات إلى فترة انتظار دقيقة بعد نبضة إعادة الضبط (`Reset`) أو قبل قراءة **محوّل التناظري إلى رقمي (`ADC`)**. كتابة حلقة `for _ in 0..10_000 {}` يدوية خطأ شائع؛ لأن سرعتها تتغيّر باختلاف تردد المعالج وقد يحذفها محسّن LLVM بالكامل!

توفّر سمة **`DelayNs`** في `embedded-hal` 1.0 تأخيرات محمولة بدقة النانوثانية والميكروثانية والمليثانية (`delay_ns`، `delay_us`، `delay_ms`)، وتتيح اختبار أزمنة الانتظار حتميًا عبر `MockDelay` دون أي نوم فعلي في CI:

```rust
trait DelayNs {
    fn delay_ns(&mut self, ns: u32);
    fn delay_us(&mut self, us: u32) { self.delay_ns(us.saturating_mul(1_000)); }
    fn delay_ms(&mut self, ms: u32) { self.delay_us(ms.saturating_mul(1_000)); }
}

#[derive(Default)]
struct MockDelay { total_ns: u64 }
impl DelayNs for MockDelay {
    fn delay_ns(&mut self, ns: u32) { self.total_ns += u64::from(ns); }
}

fn stabilize_adc<D: DelayNs>(delay: &mut D) {
    delay.delay_ms(2);
    delay.delay_us(500);
}

let mut timer = MockDelay::default();
stabilize_adc(&mut timer);
assert_eq!(timer.total_ns, 2_500_000);
println!("delay_ns total={}ns", timer.total_ns);
// delay_ns total=2500000ns
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **`nrf-hal` مقابل `rppal` بمشغّل واحد:** `nrf-hal` يخاطب سجلات شريحة Nordic nRF في بيئة `#![no_std]` بلا نظام تشغيل، بينما **`rppal`** يخاطب `GPIO`/`SPI`/`I2C` في Raspberry Pi فوق Linux؛ ولأن كليهما يطبّق سمات `embedded-hal`، يعمل `PressureGauge<SPI, PIN>` عليهما دون إعادة كتابة منطق المشغّل!
- **متى تتجاوز `embedded-hal` إلى الـ HAL أو الـ PAC مباشرةً؟** عند الحاجة لميزة خاصة بالشريحة غير معيارية (مثل توقيت `DMA` مزدوج المخزن، أو مؤقّتات PWM متقدمة للتحكم الحرج، أو قراءة مقاطعة عتادية مخصّصة) — اعزل ذلك الجزء فقط في طبقة التكييف وأبقِ بقية المشغّل محمولًا.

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

## ملحق: التحصين المتقدّم للإنتاج

### 1. السمة العليا `ErrorType` (`E0437`) وتصنيف `Error::kind()` وحجم `Flash`

- **فصل `ErrorType` في `embedded-hal` 1.0:** في الأمثلة التعليمية أعلاه وضعنا `type Error;` داخل `OutputPin` و`SpiDevice` للإيجاز؛ أما في **`embedded-hal` 1.0** الحقيقية فيُعرَّف `type Error` في السمة العليا **`ErrorType`** (`digital::ErrorType`، `spi::ErrorType`، `i2c::ErrorType`) التي ترثها كل سمة (`pub trait OutputPin: ErrorType`) — لذا يجب تنفيذ `impl ErrorType for MyPin` منفصلًا لتفادي خطأ الترجمة **`E0437`**.
- **تصنيف الأخطاء المحمول (`ErrorKind`):** يفرض كل نوع خطأ دالة **`Error::kind(&self) -> ErrorKind`** (مثل `i2c::ErrorKind::NoAcknowledge`) للتعافي المحمول من أعطال الناقل دون محو دلالة الخطأ.
- **ضبط حجم `Flash` مع `Monomorphization`:** تكرار مشغّل ضخم مع 10 أنواع SPI مختلفة يكرّر شيفرته 10 مرات؛ اعزل المنطق الحسابي غير المرتبط بالعتاد في دوال غير معمّمة لتقليص حجم الثنائي.

### 2. أعطال ميدان `I2C`: تمديد الساعة (`Clock Stretching`) وتعافي الناقل (`Bus Recovery`)

- **تمديد الساعة (`Clock Stretching`):** قد يُبقي المستشعر البطيء خط **`SCL`** منخفضًا لتأخير السيّد، ما يتطلب تفعيل مهلة زمنية (`Timeout`) في الـ HAL لتفادي التجمّد الأبدي.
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

---

- تفصل المعمارية رباعية الطبقات (**`PAC` → `HAL` → `embedded-hal` 1.0 → `Driver`**) تفاصيل السيليكون عن منطق المشغّل، فيعمل نفس المشغّل على متحكمات مجردة (**`nrf-hal`**) وحواسيب Linux المدمجة (**`rppal`**) بصفر كلفة عبر `Monomorphization`.
- فضّل **`SpiDevice`** (مع `transaction` و`embedded-hal-bus`) على `SpiBus` لإدارة خط `CS` ذرّيًا، واستخدم **`I2c::write_read`** لبدء متكرر (`Repeated Start`)، و **`DelayNs`** للتأخيرات المحمولة، و **`embedded-hal-async` + `embassy`** لتفادي الانتظار النشط عبر `DMA`.
- اختبر المشغّلات حتميًا في CI باستخدام **`embedded-hal-mock`** (`mock.done()`) قبل تنزيل الشيفرة على العتاد الحقيقي.

**المصادر:** [The Embedded Rust Book (`embedded-hal`)](https://docs.rust-embedded.org/book/)، [`docs.rs/embedded-hal`](https://docs.rs/embedded-hal/) (v1.0)، [`docs.rs/embedded-hal-bus`](https://docs.rs/embedded-hal-bus/)، [`docs.rs/embedded-hal-async`](https://docs.rs/embedded-hal-async/)، [`docs.rs/embedded-hal-mock`](https://docs.rs/embedded-hal-mock/)، [`docs.rs/nrf-hal`](https://docs.rs/nrf-hal/)، [`docs.rs/rppal`](https://docs.rs/rppal/) | **السابق:** [10.2 العتاد، MMIO، والمقاطعات](02-mmio-volatile-and-interrupts.md) | **التالي:** [10.3 استدعاءات النظام والعزل الأمني](03-syscalls-and-sandboxing.md) | **الدليل:** [دليل المستوى](./README.md)
