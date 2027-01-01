# 10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `core` و `alloc` و `std`)

عندما تكتب نواة نظام تشغيل أو مُحمّل إقلاع أو برنامجًا لمتحكم دقيق (`Bare-Metal`)، لا يوجد نظام تشغيل تحته يوفّر ملفات أو خيوطًا أو ذاكرة كومة (`Heap`) ديناميكية؛ لذلك تقسم Rust مكتبتها إلى ثلاث طبقات: **`core`** (تعمل في كل مكان بلا نظام تشغيل)، ثم **`alloc`** (تضيف `Vec`/`String`/`Box` متى وفّرت مخصّص ذاكرة)، ثم **`std`** (تضيف خدمات نظام التشغيل الكاملة).

**خريطة الدرس:** تنسيق نص على المكدّس بلا كومة ← مقارنة الطبقات الثلاث للغة ← السعة الثابتة وقت الترجمة ← مكتبة تسجيل آمنة ← الملف التنفيذي المجرد وتشغيله عمليًا على محاكي `QEMU` ← الحزم مزدوجة الوضع ← استراتيجيات التوقف والمجموعات الثابتة ← ملحق التحصين الإنتاجي.

## مثال عملي: تنسيق نص كامل بلا `Heap`

**المشكلة في جملة واحدة:** كيف تنسّق نصًا مثل `"boot: cpu=0"` في بيئة لا تملك `String` ولا `Heap`؟

**تشبيه ملموس وحدوده:** تخيّل نموذجًا ورقيًا مطبوعًا فيه 16 مربعًا فارغًا فقط؛ تكتب الحروف مربعًا بعد مربع، وإذا نفدت المربعات تتوقف وتُبلغ عن الامتلاء بدل تمزيق الورقة. **أين ينكسر التشبيه؟** المصفوفة `[u8; 16]` تعيش على المكدّس (`Stack`) وتُحرَّر تلقائيًا فور خروج الدالة بصفر كلفة تخصيص.

نشغّل المثال التالي على الحاسوب المضيف (لذا يعمل `println!` من `std` للعرض فقط، بينما يعتمد `LineBuf` على `core::fmt::Write` وحدها):

```rust
use core::fmt::{self, Write};
struct LineBuf {
    buf: [u8; 16],
    len: usize,
}
impl LineBuf {
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).expect("valid UTF-8")
    }
}
impl Write for LineBuf {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let dst = self.buf.get_mut(self.len..)
            .and_then(|rest| rest.get_mut(..text.len())).ok_or(fmt::Error)?;
        dst.copy_from_slice(text.as_bytes());
        self.len += text.len();
        Ok(())
    }
}
fn main() {
    let mut line = LineBuf { buf: [0; 16], len: 0 };
    write!(&mut line, "boot: cpu={}", 0).unwrap();
    println!("{}", line.as_str());
    // boot: cpu=0
}
```

**كيف ينسّق `LineBuf` النص دون `Heap` أو `panic!`؟** يستورد `core::fmt::Write` وحدها ويفحص المساحة عبر `self.buf.get_mut(self.len..)` و`get_mut(..text.len())` ليعيد `Err(fmt::Error)` عند الامتلاء بدل التجاوز، ثم ينسخ البايتات ويحدّث العدّاد `self.len` على المكدّس.

## 1. الطبقات الثلاث: `core` مقابل `alloc` مقابل `std`

**المشكلة في جملة واحدة:** كيف تعمل لغة واحدة على متحكم دقيق بذاكرة 16 كيلوبايت وعلى خادم سحابي متعدد النوى دون فرض تبعيات نظام التشغيل على العتاد الصغير؟

**تشبيه ملموس وحدوده:** تخيّل ثلاث طبقات بناء فوق بعضها: الأساس الخرساني (`core`) لا يحتاج كهرباء ولا ماء، والطابق الأول (`alloc`) يضيف خزانات مرنة متى وفّرت مضخة ذاكرة، والطابق الثاني (`std`) يضيف كل مرافق المدينة (الملفات والشبكة والخيوط). **أين ينكسر التشبيه؟** في Rust لا توجد كلفة تشغيل للانتقال بين الطبقات؛ إذ تُجمع الدوال المطلوبة فقط داخل الثنائي النهائي.

يوضّح المخطط التالي تراكب الطبقات الثلاث بحيث تعتمد كل طبقة على ما تحتها فقط:

```text
+-------------------------------------------------------------------+
|  std   (نظام تشغيل كامل: fs, net, thread, Mutex, HashMap, OS I/O) |
+-------------------------------------------------------------------+
|  alloc (يتطلب #[global_allocator]: Box, Vec, String, Arc, format!)|
+-------------------------------------------------------------------+
|  core  (صفر تبعيات، بلا OS ولا Heap: Option, Result, fmt::Write,  |
|         Atomic*, Pin, slice, ptr — يعمل في أي بيئة #![no_std])     |
+-------------------------------------------------------------------+
```

يختصر الجدول التالي متطلبات كل طبقة وكيفية تعاملها مع **نفاد الذاكرة (`OOM` — Out of Memory)**:

| الطبقة | المتطلبات | ما الذي توفره؟ | التعامل مع نفاد الذاكرة (OOM) | أين تُستخدم؟ |
| --- | --- | --- | --- | --- |
| **`core`** | **لا شيء** (مترجم Rust فقط) | `Option`, `Result`, `Iterator`, `Atomic*`, `Pin`, `fmt::Write`, `slice`, `ptr` | **لا يوجد Heap أصلًا** (كل الذاكرة معروفة وقت الترجمة) | النوى (Kernels)، محمّلات الإقلاع (Bootloaders)، المتحكمات، مكتبات التشفير |
| **`alloc`** | `#[global_allocator]` (`GlobalAlloc`) فقط | `Box`, `Vec`, `String`, `Arc`, `BTreeMap`, `alloc::format!` | `Vec::push` يُنهي التنفيذ (`abort`/`panic`) عند OOM؛ استخدم `try_reserve` للفشل الآمن | نواة نظام تشغيل بعد تهيئة Heap، أو البرامج الثابتة (Firmware) بمخصّص ذاكرة مخصّص |
| **`std`** | نظام تشغيل كامل (OS) | `fs`, `net`, `thread`, `Mutex`, `HashMap`, `println!` | يعيد تصدير `core` و`alloc` مع مخصّص النظام الافتراضي (`malloc`/`jemalloc`) | تطبيقات وخوادم User-space |

---

## 2. سعة ثابتة وقت الترجمة (`<const N: usize>` و `const fn`)

**المشكلة في جملة واحدة:** في مثال `LineBuf` الافتتاحي كان الحجم مقفولًا على `16` بايت؛ فكيف يختار كل مستدعٍ السعة التي يحتاجها (`32` أو `128` بايت) دون اللجوء إلى `Heap`؟

**تشبيه ملموس وحدوده:** تخيّل قالب صبّ قابل للضبط في المصنع: تحدّد طول الصندوق `N` قبل الصبّ، فيُنتج المصنع قالبًا مخصّصًا لهذا الطول بالذات (**التخصيص الساكن — `Monomorphization`**، أي توليد المترجم لنسخة شيفرة مخصّصة لكل قيمة ثابتة وقت الترجمة). **أين ينكسر التشبيه؟** كل حجم `N` مختلف يُنتج نوعًا مستقلًا في Rust، فـ `FixedBytes<4>` لا يطابق `FixedBytes<8>` في التواقيع.

نجمع **`<const N: usize>`** مع **`const fn`** (دالة تُنفَّذ وقت الترجمة نفسه لتهيئة المتغيرات الساكنة قبل أول تعليمة إقلاع):

```rust
struct FixedBytes<const N: usize> {
    buf: [u8; N],
    used: usize,
}
impl<const N: usize> FixedBytes<N> {
    const fn new() -> Self {
        Self { buf: [0; N], used: 0 }
    }
}
let mut store = FixedBytes::<4>::new();
store.buf[0] = b'O';
store.used = 1;
assert_eq!(&store.buf[..store.used], b"O");
println!("used={}", store.used);
// used=1
```

**لماذا نجمع `<const N: usize>` مع `const fn new()`؟** يربط المعامل العام `N` حجم المصفوفة بالنوع وقت الترجمة دون تخصيص ديناميكي، وتتيح `const fn new()` تهيئة المخزن داخل المتغيرات الساكنة (`static`) قبل أول تعليمة إقلاع.

---

## 3. مكتبة `#![no_std]` حقيقية (`StackLog<N>`)

**المشكلة في جملة واحدة:** كيف تكتب مكتبة سجلّات تترجَم صافيةً في `#![no_std]` دون `unsafe` ودون فرض معالج `panic` على التطبيق النهائي؟

**تشبيه ملموس وحدوده:** المكتبة في `#![no_std]` كبطارية قياسية تُسلّم للمصنع؛ هي لا تقرّر ماذا يحدث عند احتراق الجهاز، بل تترك قرار الطوارئ (`#[panic_handler]`) للجهاز النهائي (الملف التنفيذي) الذي يركّبها. **أين ينكسر التشبيه؟** يجب أن تعيد المكتبة كل خطأ امتلاء أو ترميز كقيمة `Result` بدل الاعتماد على `panic!`.

### أ) هيكل `StackLog<N>` وإضافة البايتات بأمان

**التشبيه:** يشبه `StackLog<N>` دفترًا بـ `N` سطرًا مرقّمًا مسبقًا؛ عند كل كتابة نتحقق من وجود سطر فارغ قبل تدوين البايت بدل الكتابة خارج الصفحة. وينكسر التشبيه في أن `#![forbid(unsafe_code)]` تمنع أي تجاوز للحدود وقت الترجمة وتجعل كل فشل امتلاء قيمة خطأ نطاق صريحة (`Err(StackLogError::BufferFull)`) بدل نوع وحدة مبهم.

تمنع السمة **`#![no_std]`** ربط `std`، وتمنع **`#![forbid(unsafe_code)]`** أي كتلة `unsafe` في الحزمة. نعرّف تعداد الخطأ `StackLogError` بسمة `Copy` بلا تخصيص كومة، ثم نبني الهيكل ودالة الإضافة:

```rust
#![no_std]
#![forbid(unsafe_code)]

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum StackLogError {
    BufferFull,
}

pub struct StackLog<const N: usize> {
    buf: [u8; N],
    used: usize,
}

impl<const N: usize> StackLog<N> {
    pub fn append_u8(&mut self, byte: u8) -> Result<(), StackLogError> {
        let slot = self.buf.get_mut(self.used).ok_or(StackLogError::BufferFull)?;
        *slot = byte;
        self.used += 1;
        Ok(())
    }
}
```

**كيف تحفظ `StackLog` الثابت `self.used <= N` بلا `unsafe`؟** تفرض السمتان العلويتان بناء مكتبة `#![no_std]` صافية دون `#[panic_handler]`، وتفحص `append_u8` السعة عبر `self.buf.get_mut(self.used)` لتعيد `Err(StackLogError::BufferFull)` بوضوح عند الامتلاء دون أي تخصيص على الكومة.

### ب) فحص `UTF-8` والتنسيق عبر `core::fmt::Display` بلا كومة

**التشبيه:** تنفيذ `core::fmt::Display` يشبه ملء استمارة مطبوعة مباشرةً في صندوق البريد بدل طباعة نسخة وسطية في `String` على الكومة. وينكسر التشبيه في أن الوجهة قد تمتلئ منتصف الكتابة، فيعيد `write!` قيمة `fmt::Result` للفشل النظيف.

في بيئة `#![no_std]` لا نملك `String` افتراضيًا، لذا نتعامل مع النصوص عبر شرائح `&[u8]` ذات طول محصور ونفحص صلاحية **`UTF-8`** (الترميز المعياري متعدد البايتات للنصوص في Rust) صراحةً عبر `core::str::from_utf8` قبل قراءة أي رسالة خام. ولإخراج القيم المهيكلة إلى أي وجهة تنسيق دون تخصيص، ننفّذ سمة **`core::fmt::Display`** على نوع نطاق محلي مثل قراءة مستشعر حرارة:

```rust
#![no_std]
use core::fmt;
pub struct SensorSample {
    pub id: u8,
    pub milli_c: i32,
}
impl fmt::Display for SensorSample {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sensor#{}:{}mC", self.id, self.milli_c)
    }
}
```

**لماذا يكفي `core::fmt::Display` للتنسيق في `#![no_std]`؟** تعتمد السمة على `core::fmt` وحدها وتبثّ البايتات مباشرةً عبر `write!` إلى أي وجهة تطبّق `core::fmt::Write` بصفر تخصيص كومة (مع فحص `N - len` قبل النسخ و`core::str::from_utf8` عند القراءة).

> **تطبيق عملي قابل للتشغيل:** جرّب `FixedBuf<N>` (بعقد UTF-8 صريح عبر `try_as_str` في [`fixed_buf.rs`](../examples/stack-buf-primitives/src/fixed_buf.rs)) و`FixedStr<N>` في [`stack-buf-primitives/src/lib.rs`](../examples/stack-buf-primitives/src/lib.rs) (المُعاد تصديرهما مباشرةً ضمن [`level-10-nostd`](../examples/level-10-nostd/)) عبر:
> `cargo check --manifest-path examples/Cargo.toml -p level-10-nostd` و `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `FixedBuf<N>` و`FixedStr<N>` مع `core::fmt::Write` و`BufFull` بلا Heap في [`ex-10-nostd-mmio` (`fixed_buf.rs`)](../exercises/ex-10-nostd-mmio/src/fixed_buf.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

### خطأ قريب (Near-Miss)

لأن مكتبة `core` مستقلة تمامًا عن نظام التشغيل، يرفض المترجم استيراد أي وحدة تعتمد على النواة مثل `core::thread` أو `core::fs` مباشرةً وقت الترجمة:

```rust
// ❌ خطأ ترجمة عند استخدام `core` بميزة غير موجودة فيه (لا يوجد `core::fs` أو `core::thread`!)
use core::thread; // خطأ ترجمة E0432: unresolved import `core::thread`

let _ = thread::current();
```

**لماذا يفشل؟** `core` مستقلة تمامًا عن نظام التشغيل؛ كل ما يحتاج نواة OS (`thread`, `fs`, `net`, `Instant`, `println!`) موجود في `std` فقط، وليس في `core`.

---

## 4. هيكل الملف التنفيذي المجرد (`#![no_main]` و `#[panic_handler]` و `_start`)

**المشكلة في جملة واحدة:** عند تشغيل شريحة بلا نظام تشغيل، لا يوجد أحد يستدعي `main()` ولا نظام يتلقّى رمز الخروج عند الخطأ؛ فمن أين يبدأ المعالج وإلى أين يذهب عند الذعر (`panic`)؟

**تشبيه ملموس وحدوده:** تخيّل طائرة إقلاع ذاتي في مدرج فارغ بلا برج مراقبة: تحتاج نقطة انطلاق مرسومة باسم متفق عليه (`_start`) وخطة طوارئ نهائية لا عودة بعدها (`#[panic_handler] -> !`). **أين ينكسر التشبيه؟** المعالج لا «يتوقف عن العمل» تلقائيًا بعد انتهاء `_start`؛ بل يواصل تنفيذ البايتات التالية في الذاكرة إن لم تبقِه داخل حلقة أبدية أو إعادة تشغيل.

تُعطّل السمة **`#![no_main]`** نقطة الدخول القياسية، وتحدّد **`#[panic_handler]`** سلوك معالج الذعر (`panic`) بنوع إرجاع متباعد **`!` (Never Type)**. كما نصدّر نقطة الدخول **`_start`** بتوافق نداء لغة C (`extern "C"`) ومع السمة **`#[unsafe(no_mangle)]`** في Rust 2024 لتعطيل **ترميز اسم الرمز (`Name Mangling`)** حتى يجده الرابط (`Linker`):

```rust
#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {} // لا يوجد OS للخروج إليه: أوقف المعالج أو أعد الإقلاع
}

// SAFETY: `_start` هي نقطة الدخول الوحيدة للرابط في هدف bare-metal هذا.
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    loop {}
}
```

**لماذا يفرض الثنائي المجرد `-> !` و`#[unsafe(no_mangle)]`؟** تُلغي `#![no_main]` وقت تشغيل النظام، ويثبت نوع `!` أن معالج الذعر (`panic`) و`_start` لن يعودا أبدًا، بينما تحفظ `#[unsafe(no_mangle)]` اسم `_start` حرفيًا للرابط مع تحمّلك مسؤولية منع تصادم الرموز في Rust 2024.

### تشغيل ثنائي `#![no_std]` فعلي ورؤية مخرجه على محاكي `QEMU`

**التشبيه:** محاكي `QEMU` مع `semihosting` يشبه نفق اختبار هوائي يعرض قراءات الطائرة على شاشة المختبر قبل صنع الهيكل المعدني؛ وينكسر التشبيه في أن `semihosting` يوقف المعالج مؤقتًا عند كل طباعة، لذا يُستخدم للاختبار فقط لا للإنتاج.

كي لا يبقى كود `#![no_std]` نظريًا، يمكنك بناء ملف تنفيذي حقيقي لمتحكم **ARM Cortex-M3** (`lm3s6965evb`) وتشغيله مباشرةً على حاسوبك عبر محاكي **`QEMU`** (`qemu-system-arm`) مع الطباعة عبر بروتوكول **الاستضافة النصفية (`semihosting`)** — وهو بروتوكول يسمح للبرنامج المدمج داخل المحاكي بتمرير أوامر الطباعة والإغلاق إلى طرفية الحاسوب المضيف عبر حزمة `cortex-m-semihosting`:

أولًا، أضف هدف الترجمة المقطعيّة `thumbv7m-none-eabi` وثبّت محاكي `qemu-system-arm`:

```bash
rustup target add thumbv7m-none-eabi
sudo apt-get install -y qemu-system-arm
cargo new --bin qemu-nostd && cd qemu-nostd
```

ثانيًا، أضف تبعيات الإقلاع والطباعة في `Cargo.toml`، وحدّد خريطة ذاكرة اللوحة في `memory.x`:

```toml
[dependencies]
cortex-m = "0.7"
cortex-m-rt = "0.7"
cortex-m-semihosting = "0.5"
panic-halt = "1.0"
```

ثم أنشئ ملف `memory.x` في جذر المشروع لوصف ذاكرة `Flash` (256 KiB) و`RAM` (64 KiB) للوحة `lm3s6965evb`:

```ld
MEMORY
{
  FLASH : ORIGIN = 0x00000000, LENGTH = 256K
  RAM   : ORIGIN = 0x20000000, LENGTH = 64K
}
```

ثالثًا، أنشئ `.cargo/config.toml` لتمرير سكربت الرابط `-Tlink.x` وربط `cargo run` مباشرةً بـ `qemu-system-arm`:

```toml
[build]
target = "thumbv7m-none-eabi"

[target.thumbv7m-none-eabi]
rustflags = ["-C", "link-arg=-Tlink.x"]
runner = [
  "qemu-system-arm", "-cpu", "cortex-m3", "-machine", "lm3s6965evb",
  "-nographic", "-semihosting-config", "enable=on,target=native", "-kernel",
]
```

رابعًا، اكتب برنامج البداية في `src/main.rs` ليطبع `"boot: cpu=0"` من قلب المحاكي ثم يُنهي `QEMU` بنجاح:

```rust
// [خارجي: يتطلب هدف thumbv7m-none-eabi وحزم cortex-m-rt و cortex-m-semihosting و panic-halt]
#![no_std]
#![no_main]
use cortex_m_rt::entry;
use cortex_m_semihosting::{debug, hprintln};
use panic_halt as _;

#[entry]
fn main() -> ! {
    hprintln!("boot: cpu=0");
    debug::exit(debug::EXIT_SUCCESS);
    loop {}
}
```

**ماذا يفعل `#[entry]` قبل دخول `main()`؟** يولّد جدول المتجهات ويهيّئ تلقائيًا قسم **`.data`** (بنسخ المتغيرات المهيّأة من `Flash` إلى `RAM`) وقسم **`.bss`** (بتصفير المتغيرات الصفرية في `RAM`)، ثم يطبع `hprintln!` عبر `semihosting` ويُنهي `debug::exit` المحاكي.

أخيرًا، شغّل البرنامج عبر `cargo run --release` لترى المخرج الحقيقي من قلب `QEMU`:

```bash
cargo run --release
# boot: cpu=0
```

---

## 5. تصميم حزمة مزدوجة الوضع (`#![cfg_attr(not(feature = "std"), no_std)]`)

**المشكلة في جملة واحدة:** كيف تكتب مكتبة تعمل نقيّةً في `#![no_std]` على متحكم دقيق، وفي الوقت نفسه تُختبر بسهولة عبر `cargo test` على جهاز التطوير؟

**تشبيه ملموس وحدوده:** تخيّل حقيبة أدوات أساسية تعمل باليد في الصحراء (`core`)، مع مقبس اختياري يركّب عليها محرّكًا كهربائيًا حين تتوفر الكهرباء (`std`/`alloc`). **أين ينكسر التشبيه؟** يجب أن تبقى كل الاستيرادات المشتركة من `core::` لا `std::` وإلا انكسر البناء بمجرد تعطيل ميزة `std`.

نفعّل `#![no_std]` شرطيًا عندما تكون ميزة `std` معطّلة، ونستورد دائمًا من `core::`:

```rust
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;

use core::fmt;

pub fn write_tag(out: &mut impl fmt::Write, tag: &str) -> fmt::Result {
    out.write_str(tag)
}
```

**كيف تنجح الحزمة نفسها في الأوضاع الثلاثة (`core` و`alloc` و`std`)؟** تفعّل `#![cfg_attr(not(feature = "std"), no_std)]` وضع `no_std` تلقائيًا عند تعطيل `std`، ولا تربط `extern crate alloc` إلا بطلب الميزة، وتستورد `core::fmt::Write` لتبقى محايدة عبر جميع الأوضاع.

وفي ملف `Cargo.toml` الخاص بالحزمة نُعرّف الميزات بحيث يفعّل `std` طبقة `alloc` تلقائيًا:

```toml
[features]
default = ["std"]
std = ["alloc"] # تفعيل std يفعّل alloc تلقائيًا
alloc = []      # يسمح بـ Vec/String في بيئات no_std التي تملك GlobalAlloc
```

- **التحقق في التكامل المستمر (`CI` — Continuous Integration، نظام الاختبار الآلي لكل تعديل):** اختبر دائمًا `cargo check --no-default-features` (لإثبات نقاء `core` فقط)، ثم `--features alloc`، ثم `cargo test` على المضيف.
- **نمط `#![cfg_attr(not(test), no_std)]`:** تستخدمه حزمتا [`examples/level-10-nostd`](../examples/level-10-nostd/src/lib.rs) و[`exercises/ex-10-nostd-mmio`](../exercises/ex-10-nostd-mmio/src/lib.rs) لتبقى المكتبة `no_std` صافية أثناء `cargo check` مع إتاحة `std` لمُشغّل الاختبارات فقط.

---

## 6. استراتيجيات `panic` في الأنظمة المدمجة

**المشكلة في جملة واحدة:** عند وقوع `panic` على متحكم بذاكرة **`Flash`** (ذاكرة القراءة الدائمة التي تحفظ البرنامج) محدودة، قد يستهلك تضمين `core::fmt` لطباعة الرسالة 10–30 KiB وحدها؛ فكيف نختار سلوك الطوارئ؟

**تشبيه ملموس وحدوده:** الصندوق الأسود في الطائرة يسجّل رموز أعطال رقمية مضغوطة بدل مقالات نصية طويلة، ثم يترجمها الحاسوب الأرضي لاحقًا. **أين ينكسر التشبيه؟** في الأنظمة الميدانية غير المراقَبة لا يكفي التوقّف للتشخيص، بل يجب إعادة الإقلاع تلقائيًا لتفادي تعليق الجهاز للأبد.

تعتمد الاستراتيجيات الميدانية على أداتين: قناة التنقيح الفوري **`RTT/SWD`** (نقل رسائل التنقيح إلى الحاسوب المضيف عبر واجهة السلك التسلسلي دون إبطاء الشريحة)، و**مؤقّت الحراسة العتادي (`Watchdog`)** الذي يعيد تشغيل الشريحة إذا تجمّد البرنامج ولم يُعد ضبطه دوريًا:

| الاستراتيجية / الحزمة | السلوك عند الذعر (`panic`) | الكلفة على `Flash` | متى تختارها؟ |
| --- | --- | --- | --- |
| **`panic-halt`** | يدخل حلقة أبدية (`loop {}`) مع إبقاء حالة السجلات للمنقّح | **ضئيلة جدًا** (بضعة بايتات) | اختبارات أولية أو إيقاف فوري بانتظار منقّح الأخطاء (**`GDB`** — GNU Debugger، أو أداة التفليش والتنقيح المدمجة **`probe-rs`**) |
| **`panic-probe` + `defmt`** | يرسل معرّف الرسالة المضغوطة عبر **`RTT/SWD`** ويُنسّق النص على المضيف (`Deferred Formatting`) | **منخفضة جدًا** (لا يضمّن `core::fmt` في ذاكرة `Flash`!) | التطوير والتنقيح الاحترافي على المتحكمات الدقيقة |
| **`panic-reset`** / **`Watchdog`** | يسجّل سبب العطل في سجل ذاكرة الوصول العشوائي (`RAM`) محفوظ ويعيد تشغيل الشريحة عتاديًا | ضئيلة | الإنتاج الميداني (أنظمة لا يراقبها بشر لمنع التجمّد الدائم) |

---

## 7. مجموعات `heapless` ثابتة السعة بلا `Heap`

**المشكلة في جملة واحدة:** كيف تستخدم متّجهات ونصوصًا وطوابير مرنة في `#![no_std]` دون تفعيل مخصّص `Heap` ودون خطر تجزئة الذاكرة؟

**تشبيه ملموس وحدوده:** تخيّل موقف سيارات بعدد خانات مرسوم مسبقًا (`N`): تعرف أقصى سعة قبل البناء، وإذا امتلأت الخانات يُرفض الدخول بلطف (`Err`) بدل هدم الجدار لتوسيع الموقف. **أين ينكسر التشبيه؟** تحجز هياكل `heapless` كامل مساحتها `N` فورًا على المكدّس أو داخل قسم **`.bss`** (قسم الذاكرة الساكنة في `RAM` للمتغيرات القابلة للتعديل المهيّأة بصفر)، حتى لو استُخدم منها عنصر واحد فقط.

- **أبرز هياكلها:** `heapless::Vec<T, N>` و `heapless::String<N>` وطابور `heapless::spsc::Queue<T, N>`.
- **ميزة الأمان والحتمية:** تعيد `Err(...)` صراحةً عند الامتلاء بدل إسقاط البرنامج بـ `abort`، وتضمن **صفر تجزئة ذاكرة (`Zero Fragmentation`)** وزمن تنفيذ حتميًا (`O(1)`).

يوضّح الهيكل التالي (`FixedVec<N>`) الآلية الداخلية نفسها التي تعتمدها `heapless::Vec<T, N>` فوق مصفوفة مكدّس ثابتة السعة مع إرجاع `Err(value)` عند الامتلاء دون أي تخصيص كومة:

```rust
struct FixedVec<const N: usize> {
    buf: [u16; N],
    len: usize,
}
impl<const N: usize> FixedVec<N> {
    fn push(&mut self, value: u16) -> Result<(), u16> {
        *self.buf.get_mut(self.len).ok_or(value)? = value;
        self.len += 1;
        Ok(())
    }
}
let mut readings = FixedVec { buf: [0; 2], len: 0 };
assert_eq!(readings.push(42), Ok(()));
assert_eq!(readings.push(99), Ok(()));
assert_eq!(readings.push(7), Err(7));
assert_eq!(&readings.buf[..readings.len], &[42, 99]);
```

**لماذا تعيد `push` القيمة `Err(value)` بدل `panic!`؟** يحجز `FixedVec` سعة عنصرين على المكدّس دون `Heap`، وتفحص `self.buf.get_mut(self.len).ok_or(value)?` السعة قبل الكتابة، فتنفّذ إضافتَي `42` و`99` وترفض `7` بـ `Err(7)` كما في `heapless::Vec::push`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نتحقق من `b.len() > N - self.used` (كما في `FixedBuf::push_slice` بمختبر `exercises/ex-10-nostd-mmio/src/fixed_buf.rs`، وبالمثل `self.len < N` في `FixedVec::push` أعلاه) بدل `self.used + b.len() > N`؟**
  - في Rust لا يتجاوز طول أي شريحة صالحة `isize::MAX`، لكن صيغة الطرح `N - self.used` تبقى آمنة من فيضان الجمع حتى مع أطوال `usize` غير موثوقة قادمة من محلّلات بروتوكولات، بينما يضمن الثابت `self.used <= N` استحالة النقصان (`Underflow`).
- **متى تتوقف عن `core` وحدها وتضيف `alloc`؟** عندما يكون حجم الهياكل متغيرًا جوهريًا وقت التشغيل (مثل جداول عمليات ديناميكية في نواة نظام تشغيل أو محلّل رسائل متداخلة غير معروفة العمق)؛ وحتى حينها، احمِ كل تخصيص بسقف أقصى و`try_reserve` لمنع استنزاف الذاكرة.

## خطأ شائع

- **الخطأ:** الظن بأن `#![no_std]` يمنعك من التنسيق النصي أو المكرّرات أو الذرّيات — أو الظن بأن ماكرو `format!` يعمل داخل مكتبة `core` وحدها.
- **التصحيح:** كل قوة Rust الأساسية (مثل `Option` و`Result` والمكرّرات و`write!` والعمليات الذرّية) موجودة في **`core`** وتعمل بلا نظام تشغيل ولا كومة؛ أما `format!` فيُخصّص نصًا على الكومة، لذا يتطلب حزمة **`alloc`** مع مخصّص ذاكرة عام.

## توقّع النتيجة

لماذا يرجع `#[panic_handler]` النوع **`!`** (النوع المتباعد — Never Type)، وكيف يقبل المترجم دمج `halt_forever() -> !` مع الرقم `7: u32` في نفس تعبير `if`؟

```rust
fn halt_forever() -> ! {
    loop {}
}

let flag = false;
let val: u32 = if flag {
    halt_forever()
} else {
    7
};
println!("x={val}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`x=7`**.
النوع `!` يعني أن الدالة **لن تعود أبدًا** إلى المستدعي (تتوقف أو تدخل حلقة أبدية أو تعيد إقلاع المعالج)، لذلك لا يمكن أن ينتج عن الفرع الأول قيمة من نوع متعارض، فيسمح نظام الأنواع بتحويل `!` ضمنيًا إلى `u32` (أو أي نوع آخر)؛ وهو ضروري لمعالج الذعر (`panic`) و`_start` لأنه يستحيل متابعة التنفيذ بعدهما في بيئة `no_std`.

</details>

## تحدي

في بيئات `#![no_std]` بلا مخصّص `Heap`، تحتاج كثيرًا إلى تقطيع شرائح محاذاة من مصفوفة ساكنة دون أي `unsafe`.

ابنِ هيكلًا آمنًا `BumpSlab<const N: usize>` يضمّ مصفوفة `[u8; N]` ومؤشّر إزاحة `cursor: usize`، ونفّذ دالة `fn alloc_aligned(&mut self, len: usize, align: usize) -> Option<&mut [u8]>` بالضوابط التالية:
- تتحقّق أن `align.is_power_of_two()`، وتحسب الإزاحة المحاذاة عبر `checked_add` دون فيضان، وتعيد `None` دون تحريك `cursor` عند نفاد السعة `N`.
- اختبرها بسعة 16 بايت مع محاذاة 1 و4 و8 وحالة تجاوز السعة.

<details>
<summary>الحل المقترح</summary>

```rust
struct BumpSlab<const N: usize> {
    buf: [u8; N],
    cursor: usize,
}
impl<const N: usize> BumpSlab<N> {
    fn alloc_aligned(&mut self, len: usize, align: usize) -> Option<&mut [u8]> {
        let mask = align.is_power_of_two().then(|| align - 1)?;
        let start = self.cursor.checked_add(mask)? & !mask;
        self.cursor = start.checked_add(len).filter(|&end| end <= N)?;
        Some(&mut self.buf[start..self.cursor])
    }
}
let mut slab = BumpSlab { buf: [0; 16], cursor: 0 };
let got = [1, 4, 8, 1].map(|align| slab.alloc_aligned(align, align).is_some());
assert_eq!(got, [true, true, true, false]);
assert_eq!(slab.cursor, 16);
```

**كيف تمنع `alloc_aligned` الفيضان وتبقي `cursor` سليمًا عند الفشل؟** تتحقّق أولًا من كون `align` قوة للعدد `2`، ثم تحسب `start` المحاذى و`end` عبر `checked_add` فلا تحدّث `self.cursor` إلا عند نجاح `end <= N`، فتعود `None` مع بقاء `cursor == 16` عند التجاوز.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

بعد إتقان أساسيات `#![no_std]` و `core` و `StackLog<N>`، يغطّي هذا الملحق أربع مهارات إنتاجية متقدمة: الإقلاع المجرد ومخطط الرابط، وبناء مخصّص `BumpAlloc` الذرّي، وتصفير الأسرار المقاوم لحذف الكتابة الميتة (`DSE`) وعزل `stack-buf-primitives`، وآلة الحالة المختومة (`SecureFrame`).

### 1. الإقلاع المجرد ومخطط الرابط (`Bare-Metal Boot & Linker Script`)

في تطبيق `std` عادي، يُحمّل نظام التشغيل ملف **`ELF`** (صيغة التنفيذ والربط في Linux) في الذاكرة ويهيّئ المكدّس قبل `main()`. أما على عتاد مجرد عند تشغيل الطاقة (**Power-On Reset**)، فلا يوجد محمّل نظام تشغيل.

في متحكمات **ARM Cortex-M** يقرأ العتاد جدول المتجهات مباشرةً من `Flash` ليهيّئ مؤشّر المكدّس (`SP`) عند أعلى عنوان في `RAM` ثم يقفز إلى معالج الإقلاع (**Reset Handler**).

أما معماريات `x86_64` و`AArch64` و`RISC-V` فتُهيّئ سجل `SP` برمجيًا في كود التجميع الابتدائي قبل تجهيز أقسام الذاكرة التالية (حيث **`LMA`** هو عنوان التحميل في الثنائي و **`VMA`** هو العنوان الافتراضي وقت التشغيل، وقسم **`.rodata`** يحفظ الثوابت النصية المقروءة فقط):

| القسم (Section) | موقعه في الثنائي (`LMA`) | موقعه وقت التشغيل (`VMA`) | ما الذي يحويه؟ | ماذا يفعل كود الإقلاع قبل `_start`؟ |
| --- | --- | --- | --- | --- |
| **`.text`** | `Flash` | `Flash` | تعليمات المعالج القابلة للتنفيذ وجدول المتجهات | يُنفَّذ مباشرةً من ذاكرة `Flash` (التنفيذ في الموضع — `XiP`) دون نسخ |
| **`.rodata`** | `Flash` | `Flash` | الثوابت النصية وجداول البحث (`static` غير القابلة للتعديل) | يُقرأ مباشرةً من ذاكرة `Flash` لتوفير `RAM` الثمينة |
| **`.data`** | `Flash` | **`RAM`** | المتغيرات الساكنة المهيّأة بقيمة غير صفرية (`static mut X: u32 = 42`) | **ينسخها** من `Flash` إلى `RAM` بايتًا ببايت قبل أول سطر Rust |
| **`.bss`** | لا يشغل مساحة في `Flash` | **`RAM`** | المتغيرات الساكنة المهيّأة بصفر (`static mut` أو `Atomic*`) | **يصفّرها** بالكامل في `RAM` قبل `_start` (وإلا حوت قمامة عشوائية!) |
| **المكدّس (`Stack`)** | — | أعلى **`RAM`** (ينمو للأسفل) | إطارات الدوال والمتغيرات المحلية مثل `StackLog<N>` | يضبط سجل `SP` على `_stack_start`؛ تجاوزه يصطدم بـ `.bss`/`.data` |

> **تنبيه ELF مهم:** يميّز `ELF` بين أقسام **`PROGBITS`** (تحفظ بيانات فعلية داخل الثنائي/`Flash`) وأقسام **`NOBITS`** (لا تشغل مساحة في الثنائي وتُصفَّر في `RAM` عند الإقلاع). لذلك يضع `rustc` الثابت الصفري غير القابل للتعديل (مثل `static BUF: [u8; 4096] = [0; 4096]`) في قسم `.rodata` للبيانات الثابتة (`PROGBITS`) لا في قسم `.bss` للبيانات الصفرية (`NOBITS`)، ولا ينقله إلى `.bss` إلا مع `static mut` أو `UnsafeCell`.

> **تشبيه وحدوده:** ملف الرابط (`memory.x` + `link.x`) كمخطط طابقين: `Flash` خزانة ثابتة للتعليمات، و`RAM` طاولة عمل سريعة تُمسح بانقطاع الطاقة.
> **أين ينكسر التشبيه؟** دون وحدة حماية الذاكرة (**`MPU`**) أو وحدة إدارة الذاكرة (**`MMU`**) لا جدران بين المكدّس و`.bss`؛ لذا تقلب `flip-link` التخطيط ليطلق الفيضان خطأً عتاديًا حرجًا (**`HardFault`**) بدل إفساد الذاكرة صامتًا.

في منظومة ARM Cortex-M (`cortex-m-rt`)، يصف ملف **`memory.x`** حدود الذاكرة الفيزيائية للشريحة:

```ld
/* memory.x: خريطة الذاكرة الفيزيائية لمتحكم ARM Cortex-M (مثل STM32F4) */
MEMORY
{
  /* Flash للقراءة والتنفيذ: تبدأ عند 0x0800_0000 بحجم 512 KiB */
  FLASH : ORIGIN = 0x08000000, LENGTH = 512K
  /* SRAM للقراءة والكتابة (.data + .bss + Stack + Heap اختياري) */
  RAM   : ORIGIN = 0x20000000, LENGTH = 128K
}
```

إغفال نسخ `.data` أو تصفير `.bss` في كود الإقلاع المخصّص يعني دخول `_start` بقيم ذاكرة غير مهيّأة (**سلوك غير معرّف `UB` صامت**). يستورد معالج الإقلاع (**Reset Handler**) التالي رموز حدود القسمَين من مخطط الرابط عبر `unsafe extern "C"` ويستخدم `&raw const` و`&raw mut` لنسخ `.data` وتصفير `.bss` دون إنشاء مراجع Rust لذاكرة غير مهيّأة:

```rust
#![no_std]
use core::ptr::copy_nonoverlapping;
// SAFETY: رموز حدود .data يصدّرها مخطط الرابط memory.x.
unsafe extern "C" {
    static _sidata: u8;
    static mut _sdata: u8;
    static mut _edata: u8;
}
pub fn copy_data_section() {
    let data_len = &raw mut _edata as usize - &raw mut _sdata as usize;
    // SAFETY: نطاق .data في Flash وRAM منفصل وصالح قبل _start.
    unsafe {
        copy_nonoverlapping(&raw const _sidata, &raw mut _sdata, data_len);
    }
}
```

**لماذا نستخدم `&raw const` و`&raw mut` لرموز الرابط؟** لأن تكوين مرجع Rust (`&`/`&mut`) لذاكرة لم تُهيَّأ بعد هو سلوك غير معرّف (`UB`)؛ فتمرّر الدالة العناوين الخام إلى `copy_nonoverlapping` لنسخ `.data` من `Flash` إلى `RAM` قبل بدء كود Rust.

ثم يصفّر معالج الإقلاع `Reset` كامل قسم `.bss` عبر `core::ptr::write_bytes`:

```rust
#![no_std]
// SAFETY: رموز حدود .bss يصدّرها مخطط الرابط memory.x.
unsafe extern "C" {
    static mut _sbss: u8;
    static mut _ebss: u8;
}
// SAFETY: نقطة الإقلاع الوحيدة؛ لا تضارب رموز مع Reset.
#[unsafe(no_mangle)]
pub extern "C" fn Reset() -> ! {
    let len = &raw mut _ebss as usize - &raw mut _sbss as usize;
    // SAFETY: نطاق .bss صالح في RAM ولا يشاركه أي مرجع قبل _start.
    unsafe { core::ptr::write_bytes(&raw mut _sbss, 0, len); }
    loop {}
}
```

**لماذا يُصفَّر `.bss` عبر `write_bytes` قبل `_start`؟** يستورد `Reset` حدود `_sbss` و`_ebss` بـ `&raw mut` دون مراجع لذاكرة غير مهيّأة، ويصفّر النطاق كاملًا في `RAM` (إلى جانب `copy_data_section`) حتى لا تقرأ المتغيرات الساكنة قمامة عشوائية.

- **أصل المؤشر (`Pointer Provenance`) وعلامات الرابط:** رموز الرابط (`_sidata`, `_sdata`, `_edata`, `_sbss`, `_ebss`) هي **علامات عناوين** لا متغيرات `u8` فعلية؛ واستدعاء `pointer::offset_from` بين رمزَين منفصلين أو الكتابة خارج حدود `static u8` يخالف أصل المؤشر. لذلك تهيّئ حزم الإنتاج مثل **`cortex-m-rt` (`>= 0.7`)** قسمَي `.data` و`.bss` عبر **`core::arch::asm!`** قبل دخول أي كود Rust.

### 2. تفعيل `alloc` وبناء مخصّص `BumpAlloc` الذرّي (`GlobalAlloc` و `try_reserve`)

لإضافة `Vec` و`Box` و`String` في نواة أو Firmware بدون `std`، نستورد `extern crate alloc;` ونوفّر مخصّصًا يطبّق السمة غير الآمنة **`core::alloc::GlobalAlloc`** ووسمه بـ `#[global_allocator]`. ومنذ **Rust 1.68**، يوفّر المترجم معالج `OOM` افتراضيًا يحوّل فشل التخصيص مباشرةً إلى `#[panic_handler]` دون الحاجة لأي ميزة ليلية.

في مخصّص **`BumpAlloc`** التالي، نغلّف المخزن داخل `UnsafeCell<[u8; HEAP_SIZE]>` للتعديل الداخلي خلف `&self`، ونستخدم **`AtomicUsize`** مع `try_update` لحجز شرائح غير متداخلة مع ثلاث ضمانات حاسمة:

- **منع الأنواع صفرية الحجم (`ZST`):** وفق عقد `GlobalAlloc::alloc` ([الدرس 7.4](../level-07-unsafe-ffi-and-miri/04-custom-allocators-and-miri.md))، تمرير `layout.size() == 0` هو **UB**؛ يلتقطه `debug_assert!(layout.size() > 0)` في التطوير.
- **حساب المحاذاة بلا فيضان (`checked_add`) والحفاظ على أصل المؤشّر (`Provenance`):** نُحاذي العنوان وفق `layout.align()` ونشتقّ المؤشّر العائد من `base_ptr.add(offset)`:

```rust
#![no_std]
use core::alloc::Layout;
pub fn next_aligned_slot(
    base: usize, current: usize, layout: Layout, cap: usize,
) -> Option<(usize, usize)> {
    debug_assert!(layout.size() > 0, "GlobalAlloc::alloc forbids ZST (UB)");
    let mask = layout.align() - 1;
    let aligned = base.checked_add(current)?.checked_add(mask)? & !mask;
    let offset = aligned - base;
    let new_next = offset.checked_add(layout.size()).filter(|&next| next <= cap)?;
    Some((offset, new_next))
}
```

**كيف تلتزم `next_aligned_slot` بعقد `GlobalAlloc`؟** ترفض `debug_assert!(layout.size() > 0)` الأنواع صفرية الحجم (`ZST`)، ثم تحسب الإزاحة المحاذاة `offset` وسقف `cap` عبر `checked_add` لمنع أي فيضان حسابي.

وفوق هذا الحساب، يغلّف `BumpAlloc` المخزن داخل الحقل الأول `arena: UnsafeCell<[u8; ARENA_CAPACITY]>` مع `#[repr(C, align(16))]` لضمان بقاء `arena` عند الإزاحة `0` محاذًى على `16` بايت، ثم يفصل حساب المحاذاة عبر `checked_next_multiple_of` وحساب النهاية عبر `checked_add` داخل التحديث الذرّي `self.cursor.try_update` مع اشتقاق المؤشّر العائد من `self.arena.get().cast::<u8>().add(aligned_offset)`:

```rust,lib
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

const ARENA_CAPACITY: usize = 512;
const MAX_ALIGN: usize = 16;

#[repr(C, align(16))]
pub struct BumpAlloc {
    arena: UnsafeCell<[u8; ARENA_CAPACITY]>,
    cursor: AtomicUsize,
}
// SAFETY: الحقلان `arena` و`cursor` خاصّان فيمنعان أي تعديل آمن من خارج الوحدة،
// ويوزّع `try_update` شرائح غير متداخلة بين الخيوط.
unsafe impl Sync for BumpAlloc {}
impl BumpAlloc {
    pub const fn new() -> Self {
        Self { arena: UnsafeCell::new([0; ARENA_CAPACITY]), cursor: AtomicUsize::new(0) }
    }
}
// SAFETY: يعيد `alloc` شرائح غير متداخلة محاذاة (<= 16B) ضمن 512B أو `null_mut()`.
unsafe impl GlobalAlloc for BumpAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align();
        if align > MAX_ALIGN {
            return null_mut();
        }
        let size = layout.size();
        let reserved = self.cursor.try_update(Ordering::AcqRel, Ordering::Relaxed, |cursor| {
            let aligned_offset = cursor.checked_next_multiple_of(align)?;
            let next_cursor = aligned_offset.checked_add(size)?;
            (next_cursor <= ARENA_CAPACITY).then_some(next_cursor)
        });
        let Ok(previous_cursor) = reserved else { return null_mut(); };
        let Some(aligned_offset) = previous_cursor.checked_next_multiple_of(align) else {
            return null_mut();
        };
        // SAFETY: الشريحة ضمن `ARENA_CAPACITY` وبمحاذاة <= 16B مع `repr(C)` عند الإزاحة 0.
        unsafe { self.arena.get().cast::<u8>().add(aligned_offset) }
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // المخصّص الخطّي (Bump Allocator) لا يحرّر الكتل الفردية.
    }
}
```

**كيف يحفظ `BumpAlloc` المحاذاة وأصل المؤشّر (`Provenance`)؟** يثبّت `#[repr(C, align(16))]` الحقل الأول `arena` عند الإزاحة `0` بمحاذاة `16` بايت، وترفض الدالة فورًا أي محاذاة تتجاوز `MAX_ALIGN` قبل الدخول في `try_update`، ثم تحجز شريحة غير متداخلة عبر `checked_next_multiple_of` و`checked_add` وتشتق المؤشّر من `self.arena.get().cast::<u8>().add(aligned_offset)` أو تعيد `null_mut()` عند الامتلاء.

**لماذا يصحّ `unsafe impl Sync for BumpAlloc`؟** يتطلّب `#[global_allocator]` أن يكون المخصّص `Sync` لمشاركته بين الخيوط. بقاء الحقلين `arena` و`cursor` خاصّين داخل الوحدة يمنع أي كود آمن خارجي من إعادة تعيين المؤشّر أو الوصول المباشر إلى المخزن، بينما يضمن `try_update` توزيع شرائح غير متداخلة.

وبعد تسجيل المخصّص عبر `#[global_allocator]`، قد تنفد سعة الكومة المحدودة أثناء التشغيل؛ ولتفادي إسقاط النظام بـ `abort` عند امتلاء الذاكرة، نستخدم **`try_reserve`** قبل توسيع `Vec` لالتقاط `TryReserveError` كقيمة `Result` قابلة للاسترداد:

```rust
#![no_std]
extern crate alloc;
use alloc::{collections::TryReserveError, vec::Vec};

pub fn append_safe(buf: &mut Vec<u8>, chunk: &[u8]) -> Result<(), TryReserveError> {
    buf.try_reserve(chunk.len())?;
    buf.extend_from_slice(chunk);
    Ok(())
}
```

**لماذا نسبق `extend_from_slice` بـ `try_reserve`؟** يحجز `buf.try_reserve(chunk.len())?` المساحة مسبقًا ويعيد `Err(TryReserveError)` عند نفاد الكومة بدل إسقاط النظام بـ `abort`، فتنسخ `extend_from_slice` البيانات بأمان دون إعادة تخصيص مفاجئة.

### 3. تصفير الأسرار المقاوم لـ `DSE` وعزل `stack-buf-primitives` و`InlineLabel`

عند التعامل مع مخازن سريّة أو ملصقات تشخيصية على المكدّس في الإنتاج، تبرز ثلاث ضمانات متقدّمة تجمع بين **مترجم `LLVM`** (البنية الخلفية للتحسين وتوليد الشيفرة في `rustc`)، ومفسّر فحص السلوك غير المعرّف **`Miri`** (أداة رسمية تنفّذ شيفرة Rust الوسيطة لكشف `UB` وأخطاء الذاكرة):

- **مقاومة حذف الكتابة الميتة (`DSE` — Dead Store Elimination):** قد يحذف محسّن `LLVM` كتابة الأصفار فوق مخزن سري إذا رأى أنه لن يُقرأ بعد ذلك؛ لذلك يمسح `volatile_zeroize` (`write_volatile` + `compiler_fence(Ordering::SeqCst)`) كامل `[0..N]` لمنع الحذف.
- **عزل `unsafe` في `stack-buf-primitives`:** تعزل [`raw_buf.rs`](../examples/stack-buf-primitives/src/raw_buf.rs) (وتُعيد [`lib.rs`](../examples/stack-buf-primitives/src/lib.rs) تصديرها) 5 كتل `unsafe` مدقّقة بـ `Miri` (`volatile_zeroize` و`FixedStr::as_str` و`FixedAscii::as_str` و`StackScratch`)، بينما يبقى [`fixed_buf.rs`](../examples/stack-buf-primitives/src/fixed_buf.rs) آمنًا بلا `unsafe`.
- **نطاق `#[forbid(unsafe_code)]` في `level-10-nostd`:** تفرض [`examples/level-10-nostd/src/lib.rs`](../examples/level-10-nostd/src/lib.rs) سمة `#[forbid(unsafe_code)]` على الوحدات المحلية **frame** و **hal** و **sandbox** و **xdp** (بينما تُعيد تصدير **fixed_buf** مباشرةً من `stack-buf-primitives`) وتستثني **mmio** فقط.
- **تهريب محارف عكس الاتجاه (Bidi) في `InlineLabel`:** يوفّر [`inline_label.rs`](../examples/stack-buf-primitives/src/inline_label.rs) نوع `InlineLabel` (`Copy` على المكدّس بلا `unsafe` ولا كومة) لرسائل الأخطاء، مع تهريب محارف التحكم ومحارف عكس الاتجاه البصري (**Bidi**: `U+061C` و`U+200E`/`U+200F` و`U+202A..=U+202E` و`U+2066..=U+2069`) عند عرض أي ملصق خارجي لمنع تزوير السجلات (`Log Injection`).

### 4. آلة الحالة المختومة في `#![no_std]`: `SecureFrame` و`PhantomData<fn() -> State>`

يمنع نمط **آلة الحالة المختومة (`Sealed-Trait Typestate`)** قراءة حمولة إطار غير موثّق وقت الترجمة بكلفة **0 بايت** ودون `std` أو `unsafe`، كما في [`SecureFrame<'a, State>`](../examples/level-10-nostd/src/frame.rs) (مع أخطاء `KernelErr` ومعرّف الحزمة `HYBRID_PQC_SUITE_ID`).

- **ختم السمة (`mod sealed { pub trait Sealed {} }`):** يمنع أي حزمة خارجية من تزوير حالة جديدة عبر `impl FrameState for ForgedState`.
- **حالات صفرية مغلقة البناء (`pub struct Unverified(());` و`pub struct Verified(());`):** الحقل الخاص `()` يمنع بناء الحالة من الخارج مع حجم `0` بايت (`ZST`).
- **`PhantomData<fn() -> State>` بدل `PhantomData<State>`:** يفصل علامة الحالة عن الملكية ومدقّق الإسقاط (**`dropck`**) ويحفظ حيادية `Send`/`Sync` تلقائيًا؛ ولفرض **عدم التغاير (`Invariance`)** مع الأعمار استخدم `PhantomData<fn(State) -> State>`.

| الخاصية | `PhantomData<State>` | `PhantomData<fn() -> State>` |
| --- | --- | --- |
| **الحجم في الذاكرة** | `0` بايت (`ZST`) | `0` بايت (`ZST`) |
| **الملكية وفحص `Drop` (`dropck`)** | يعامل النوع كأنه **يملك** `State` وقد يفعّل قيود `Drop` | **لا ملكية ولا `dropck`** — علامة نوع خالصة |
| **السمات التلقائية (`Send`/`Sync`)** | يسرّب `!Send`/`!Sync` إذا كان `State` غير آمن بين الخيوط | **محايد دائمًا** لأن مؤشّر الدالة `fn() -> State` هو `Send + Sync` دومًا |
| **التباين (`Variance`)** | متغيّر طرديًا (`Covariant`) مع `State` | متغيّر طرديًا (واستخدم `fn(State) -> State` عند الحاجة إلى **Invariance** صارمة) |

في الخطوة الأولى نغلق هرمية الحالات داخل وحدة خاصة `sealed` ونعرّف `payload(&self)` حصريًا على `SecureFrame<'a, Verified>` بحيث يمنع المترجم قراءة الحمولة قبل التحقق:

```rust,lib
pub mod frame {
    mod sealed {
        pub trait Sealed {}
    }
    pub trait FrameState: sealed::Sealed {}
    pub struct Verified(());
    impl sealed::Sealed for Verified {}
    impl FrameState for Verified {}
    pub struct SecureFrame<'a, S: FrameState>(&'a [u8], core::marker::PhantomData<fn() -> S>);
    impl<'a> SecureFrame<'a, Verified> {
        pub fn payload(&self) -> &'a [u8] {
            self.0
        }
    }
}
```

**كيف يمنع المترجم قراءة حمولة غير موثّقة بصفر كلفة؟** تغلق الوحدة الخاصة `sealed` السمة `FrameState`، ويبقى `PhantomData<fn() -> S>` صفري الحجم ومحايدًا للتزامن، بينما لا تُعرَّف `payload(&self)` إلا على `SecureFrame<'a, Verified>`.

وفي الخطوة الثانية نستخدم التنفيذ المختوم في [`examples/level-10-nostd/src/frame.rs`](../examples/level-10-nostd/src/frame.rs) (`cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`) حيث تستهلك `verify_tag(self, expected_xor)` الإطار غير الموثّق بالقيمة ولا تُتاح `payload(&self)` إلا بعد التحقق:

```rust
// [خارجي: يتطلب حزمة مساحة العمل level-10-nostd]
use core::{marker::PhantomData, mem::size_of};
use level_10_nostd::{SecureFrame, Verified};
#[test]
fn verify_frame_demo() {
    let wire = [0x01, 0x01, 0x00, 0x00, 0x00, 0x07, 0x10, 0x20];
    let raw = SecureFrame::parse(&wire).unwrap();
    let ok = raw.verify_tag(0x30).unwrap();
    assert_eq!(ok.payload(), &[0x10, 0x20]);
    assert_eq!(size_of::<PhantomData<fn() -> Verified>>(), 0);
}
```

**لماذا تستهلك `verify_tag(self, ...)` الإطار بالقيمة؟** نقل الملكية يمنع إعادة استخدام `raw` غير الموثّق بعد التحقق، ولا تُتاح `payload(&self)` إلا على `Verified` مع إثبات `size_of::<PhantomData<fn() -> Verified>>() == 0`.
---
- `core` لا تحتاج نظام تشغيل ولا `Heap`؛ `alloc` تحتاج `#[global_allocator]` (`GlobalAlloc`) فقط وتستدعي `try_reserve` لتفادي `abort` عند `OOM`؛ `std` تحتاج نظام تشغيل كامل.
- في Bare-Metal يحدّد `memory.x` حدود `Flash`/`RAM`، وينسخ كود الإقلاع `.data` ويصفّر `.bss` قبل `_start() -> !`؛ صمّم مكتباتك بوضع مزدوج (`#![cfg_attr(not(feature = "std"), no_std)]`) مع `core::fmt::Write` و`const N: usize` و`defmt`.

**المصادر:** [The Embedded Rust Book](https://docs.rust-embedded.org/book/)، [Writing an OS in Rust (Philipp Oppermann)](https://os.phil-opp.com/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF64`) وآلات الشيفرة الوسيطة الآمنة](../level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md) | **التالي:** [10.2 العتاد، MMIO، والمقاطعات](02-mmio-volatile-and-interrupts.md) | **الدليل:** [دليل المستوى](./README.md)
