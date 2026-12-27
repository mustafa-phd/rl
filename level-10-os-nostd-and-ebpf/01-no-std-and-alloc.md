# 10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `core` و `alloc` و `std`)

عندما تكتب نواة نظام تشغيل أو مُحمّل إقلاع أو برنامجًا لمتحكم دقيق (`Bare-Metal`)، لا يوجد نظام تشغيل تحته يوفّر ملفات أو خيوطًا أو ذاكرة كومة (`Heap`) ديناميكية؛ لذلك تقسم Rust مكتبتها إلى ثلاث طبقات: **`core`** (تعمل في كل مكان بلا نظام تشغيل)، ثم **`alloc`** (تضيف `Vec`/`String`/`Box` متى وفّرت مخصّص ذاكرة)، ثم **`std`** (تضيف خدمات نظام التشغيل الكاملة).

**خريطة الدرس:** تنسيق نص على المكدّس بلا كومة ← مقارنة الطبقات الثلاث للغة ← السعة الثابتة وقت الترجمة ← مكتبة تسجيل آمنة ← الملف التنفيذي المجرد وتشغيله عمليًا على محاكي `QEMU` ← الحزم مزدوجة الوضع ← استراتيجيات التوقف والمجموعات الثابتة ← ملحق التحصين الإنتاجي.

## مثال عملي: تنسيق نص كامل بلا `Heap`

**المشكلة في جملة واحدة:** كيف تنسّق نصًا مثل `"boot: cpu=0"` في بيئة لا تملك `String` ولا `Heap`؟

**تشبيه ملموس وحدوده:** تخيّل نموذجًا ورقيًا مطبوعًا فيه 16 مربعًا فارغًا فقط؛ تكتب الحروف مربعًا بعد مربع، وإذا نفدت المربعات تتوقف وتُبلغ عن الامتلاء بدل تمزيق الورقة. **أين ينكسر التشبيه؟** المصفوفة `[u8; 16]` تعيش على المكدّس (`Stack`) وتُحرَّر تلقائيًا فور خروج الدالة بصفر كلفة تخصيص.

نشغّل المثال التالي على الحاسوب المضيف (لذا يعمل `println!` من `std` للعرض فقط، بينما يعتمد `LineBuf` على `core::fmt::Write` وحدها):

```rust
use core::fmt::{self, Write};
struct LineBuf([u8; 16], usize);
impl Write for LineBuf {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let dst = self.0.get_mut(self.1..).and_then(|s| s.get_mut(..text.len())).ok_or(fmt::Error)?;
        dst.copy_from_slice(text.as_bytes());
        self.1 += text.len();
        Ok(())
    }
}
fn main() {
    let mut line = LineBuf([0; 16], 0);
    write!(&mut line, "boot: cpu={}", 0).unwrap();
    println!("{}", core::str::from_utf8(&line.0[..line.1]).unwrap()); // boot: cpu=0
}
```

**شرح خطوة بخطوة:**
1. يستورد السطر الأول `core::fmt::Write` من نواة اللغة `core` دون لمس `std`.
2. يفحص `write_str` المساحة المتبقية عبر `self.0.get_mut(self.1..)` و`s.get_mut(..text.len())` أولًا؛ فإذا لم تكفِ أعاد `Err(fmt::Error)` بأمان بدل تجاوز المصفوفة.
3. ينسخ `copy_from_slice` البايتات داخل المصفوفة ويحدّث العداد `self.1`، ثم ينسّق الماكرو `write!` النص `"boot: cpu=0"` بالكامل على المكدّس.

---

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
| **`core`** | **لا شيء** (مترجم Rust فقط) | `Option`, `Result`, `Iterator`, `Atomic*`, `Pin`, `fmt::Write`, `slice`, `ptr` | **لا يوجد Heap أصلًا** (كل الذاكرة معروفة وقت الترجمة) | النوى (Kernels)، Bootloaders، المتحكمات، مكتبات التشفير |
| **`alloc`** | `#[global_allocator]` (`GlobalAlloc`) فقط | `Box`, `Vec`, `String`, `Arc`, `BTreeMap`, `alloc::format!` | `Vec::push` يُنهي التنفيذ (`abort`/`panic`) عند OOM؛ استخدم `try_reserve` للفشل الآمن | نواة نظام تشغيل بعد تهيئة Heap، أو Firmware بمخصّص ذاكرة مخصّص |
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

**شرح خطوة بخطوة:**
1. يربط `<const N: usize>` طول المصفوفة `[u8; N]` بالنوع نفسه، فيعرف المترجم حجم الهيكل بدقة دون تخصيص ديناميكي.
2. تسمح `const fn new()` بإنشاء المخزن داخل متغيرات `static` في وقت الترجمة قبل تشغيل أي شيفرة على الشريحة.
3. ينشئ `FixedBytes::<4>::new()` مخزنًا بسعة 4 بايتات على المكدّس، ثم نكتب بايتًا واحدًا ونثبت طوله عبر `assert_eq!`.

---

## 3. مكتبة `#![no_std]` حقيقية (`StackLog<N>`)

**المشكلة في جملة واحدة:** كيف تكتب مكتبة سجلّات تترجَم صافيةً في `#![no_std]` دون `unsafe` ودون فرض معالج `panic` على التطبيق النهائي؟

**تشبيه ملموس وحدوده:** المكتبة في `#![no_std]` كبطارية قياسية تُسلّم للمصنع؛ هي لا تقرّر ماذا يحدث عند احتراق الجهاز، بل تترك قرار الطوارئ (`#[panic_handler]`) للجهاز النهائي (الملف التنفيذي) الذي يركّبها. **أين ينكسر التشبيه؟** يجب أن تعيد المكتبة كل خطأ امتلاء أو ترميز كقيمة `Result` بدل الاعتماد على `panic!`.

### أ) هيكل `StackLog<N>` وإضافة البايتات بأمان

تمنع السمة **`#![no_std]`** ربط `std`، وتمنع **`#![forbid(unsafe_code)]`** أي كتلة `unsafe` في الحزمة. نبدأ بتعريف الهيكل ودالة الإضافة:

```rust
#![no_std]
#![forbid(unsafe_code)]
pub struct StackLog<const N: usize> {
    buf: [u8; N],
    used: usize,
}
impl<const N: usize> StackLog<N> {
    pub fn append_u8(&mut self, byte: u8) -> Result<(), ()> {
        (!(self.used >= N)).then_some(()).ok_or(())?;
        self.buf[self.used] = byte;
        self.used += 1;
        Ok(())
    }
}
```

**شرح خطوة بخطوة:**
1. تفرض السمتان العلويتان بناء مكتبة `#![no_std]` خالية من `unsafe` دون الحاجة إلى `#[panic_handler]`.
2. تفحص `append_u8` الشرط `self.used >= N` قبل الفهرسة؛ فتعيد `Err(())` عند الامتلاء وتحافظ دائمًا على الثابت `self.used <= N`.

### ب) فحص `UTF-8` والتنسيق عبر `core::fmt::Display` بلا كومة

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

**شرح خطوة بخطوة:**
1. تعتمد `fmt::Display` على `core::fmt` فقط؛ فتعمل في الأنوية والأنظمة المدمجة بصفر تخصيص على الكومة.
2. يستدعي `write!` المنسّق `f` مباشرةً ليبث البايتات إلى أي مخزن ثابت يطبّق `core::fmt::Write` (مع التحقّق من المساحة المتبقية `N - len` قبل النسخ لمنع فيضان الجمع، والتحقّق من `core::str::from_utf8` عند القراءة النصية).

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

**المشكلة في جملة واحدة:** عند تشغيل شريحة بلا نظام تشغيل، لا يوجد أحد يستدعي `main()` ولا نظام يتلقّى رمز الخروج عند الخطأ؛ فمن أين يبدأ المعالج وإلى أين يذهب عند الـ `panic`؟

**تشبيه ملموس وحدوده:** تخيّل طائرة إقلاع ذاتي في مدرج فارغ بلا برج مراقبة: تحتاج نقطة انطلاق مرسومة باسم متفق عليه (`_start`) وخطة طوارئ نهائية لا عودة بعدها (`#[panic_handler] -> !`). **أين ينكسر التشبيه؟** المعالج لا «يتوقف عن العمل» تلقائيًا بعد انتهاء `_start`؛ بل يواصل تنفيذ البايتات التالية في الذاكرة إن لم تبقِه داخل حلقة أبدية أو إعادة تشغيل.

تُعطّل السمة **`#![no_main]`** نقطة الدخول القياسية، وتحدّد **`#[panic_handler]`** سلوك معالج الـ `panic` بنوع إرجاع متباعد **`!` (Never Type)**. كما نصدّر نقطة الدخول **`_start`** بتوافق نداء لغة C (`extern "C"`) ومع السمة **`#[unsafe(no_mangle)]`** في Rust 2024 لتعطيل **ترميز اسم الرمز (`Name Mangling`)** حتى يجده الرابط (`Linker`):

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

**شرح خطوة بخطوة:**
1. تُلغي `#![no_main]` افتراض وجود دالة `main()` ومكتبة تشغيل النظام.
2. يُعيد معالج الـ `panic` النوع `!` ليثبت للمترجم أن الدالة لن تعود أبدًا بعد وقوع الخطأ.
3. تحفظ `#[unsafe(no_mangle)]` اسم الرمز `_start` حرفيًا للرابط مع تذكيرك بمسؤولية منع تصادم الأسماء عالميًا في Rust 2024.

### تشغيل ثنائي `#![no_std]` فعلي ورؤية مخرجه على محاكي `QEMU`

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
// [no_std: يتطلب هدف thumbv7m-none-eabi وحزم cortex-m-rt و cortex-m-semihosting]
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

**شرح خطوة بخطوة:**
1. يولّد الماكرو `#[entry]` جدول المتجهات ويستدعي كود تهيئة قسمَين أساسيين في الذاكرة تلقائيًا قبل الدخول إلى `main()`: قسم **`.data`** (المتغيرات الساكنة المهيّأة بقيم أولية تُنسخ من `Flash` إلى `RAM` عند الإقلاع) وقسم **`.bss`** (المتغيرات الساكنة القابلة للتعديل التي تُصفَّر بالكامل في `RAM`).
2. يطبع `hprintln!` الرسالة إلى طرفية المضيف عبر بروتوكول الاستضافة النصفية (`semihosting`)، ويُنهي `debug::exit(EXIT_SUCCESS)` المحاكي فورًا.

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

**شرح خطوة بخطوة:**
1. يفعّل السطر الأول `#![no_std]` تلقائيًا عند البناء بـ `--no-default-features`، ويبقي `std` متاحة عند تفعيل ميزة `std`.
2. يربط `#[cfg(feature = "alloc")] extern crate alloc;` طبقة التخصيص الديناميكي فقط لمن يطلبها.
3. تستخدم الدالة `core::fmt::Write` فتنجح الترجمة في الأوضاع الثلاثة (`core` فقط، `alloc`، و`std`).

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

| الاستراتيجية / الحزمة | السلوك عند الـ `panic` | الكلفة على `Flash` | متى تختارها؟ |
| --- | --- | --- | --- |
| **`panic-halt`** | يدخل حلقة أبدية (`loop {}`) مع إبقاء حالة السجلات للمنقّح | **ضئيلة جدًا** (بضعة بايتات) | اختبارات أولية أو إيقاف فوري بانتظار منقّح الأخطاء (**`GDB`** — GNU Debugger، أو أداة التفليش والتنقيح المدمجة **`probe-rs`**) |
| **`panic-probe` + `defmt`** | يرسل معرّف الرسالة المضغوطة عبر **`RTT/SWD`** ويُنسّق النص على المضيف (`Deferred Formatting`) | **منخفضة جدًا** (لا يضمّن `core::fmt` في Flash!) | التطوير والتنقيح الاحترافي على المتحكمات الدقيقة |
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
        (!(self.len == N)).then_some(()).ok_or(value)?;
        self.buf[self.len] = value;
        self.len += 1;
        Ok(())
    }
}
let mut readings = FixedVec { buf: [0; 2], len: 0 };
assert_eq!((readings.push(42), readings.push(99), readings.push(7)), (Ok(()), Ok(()), Err(7)));
assert_eq!(&readings.buf[..readings.len], &[42, 99]);
```

**شرح خطوة بخطوة:**
1. يحجز `FixedVec { buf: [0; 2], len: 0 }` سعة عنصرين فقط على المكدّس دون `Heap`، وتفحص `push` امتلاء السعة `self.len == N` قبل الكتابة.
2. تنجح الإضافتان `42` و `99` وتُرفض الثالثة بإرجاع `Err(7)` بأمان (كما تفعل `heapless::Vec::push`)، ثم تعرض `&readings.buf[..readings.len]` الجزء المستخدَم فقط `[42, 99]`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نتحقق من `b.len() > N - self.used` بدل `self.used + b.len() > N`؟**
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
let x: u32 = if flag { halt_forever() } else { 7 }; // `!` يتوافق مع أي نوع u32!
println!("x={x}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`x=7`**.
النوع `!` يعني أن الدالة **لن تعود أبدًا** إلى المستدعي (تتوقف أو تدخل حلقة أبدية أو تعيد إقلاع المعالج)، لذلك لا يمكن أن ينتج عن الفرع الأول قيمة من نوع متعارض، فيسمح نظام الأنواع بتحويل `!` ضمنيًا إلى `u32` (أو أي نوع آخر)؛ وهو ضروري لمعالج الـ `panic` و`_start` لأنه يستحيل متابعة التنفيذ بعدهما في بيئة `no_std`.

</details>

## تحدي

في بيئات `#![no_std]` بلا مخصّص `Heap`، تحتاج كثيرًا إلى تقطيع شرائح محاذاة من مصفوفة ساكنة دون أي `unsafe`.

ابنِ هيكلًا آمنًا `BumpSlab<const N: usize>` يضمّ مصفوفة `[u8; N]` ومؤشّر إزاحة `cursor: usize`، ونفّذ دالة `fn alloc_aligned(&mut self, len: usize, align: usize) -> Option<&mut [u8]>` تتحقّق أن `align.is_power_of_two()`، وتحسب الإزاحة المحاذاة عبر `checked_add` دون فيضان، وتعيد `None` دون تحريك `cursor` عند نفاد السعة `N`؛ ثم اختبرها بسعة `16` مع محاذاة `1` و `4` و `8` وحالة تجاوز السعة.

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
        let end = start.checked_add(len).filter(|&end| end <= N)?;
        self.cursor = end;
        Some(&mut self.buf[start..end])
    }
}
let mut s = BumpSlab { buf: [0; 16], cursor: 0 };
assert_eq!([1, 4, 8, 1].map(|a| s.alloc_aligned(a, a).is_some()), [true, true, true, false]);
```

**شرح خطوةً بخطوة:**
1. تتحقّق `alloc_aligned` أولًا من أن `align` قوة للعدد `2`، ثم تحسب `start` المحاذى و`end` عبر `checked_add`.
2. تختبر التأكيدات محاذاة `1` و`4` و`8` حتى امتلاء السعة `16`، ثم تؤكّد إعادة `None` دون تحريك `cursor` عند تجاوز السعة.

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
| **`.text`** | `Flash` | `Flash` | تعليمات المعالج القابلة للتنفيذ وجدول المتجهات | يُنفَّذ مباشرةً من Flash (XiP — Execute in Place) دون نسخ |
| **`.rodata`** | `Flash` | `Flash` | الثوابت النصية وجداول البحث (`static` غير القابلة للتعديل) | يُقرأ مباشرةً من Flash لتوفير RAM الثمينة |
| **`.data`** | `Flash` | **`RAM`** | المتغيرات الساكنة المهيّأة بقيمة غير صفرية (`static mut X: u32 = 42`) | **ينسخها** من `Flash` إلى `RAM` بايتًا ببايت قبل أول سطر Rust |
| **`.bss`** | لا يشغل مساحة في `Flash` | **`RAM`** | المتغيرات الساكنة المهيّأة بصفر (`static mut` أو `Atomic*`) | **يصفّرها** بالكامل في `RAM` قبل `_start` (وإلا حوت قمامة عشوائية!) |
| **المكدّس (`Stack`)** | — | أعلى **`RAM`** (ينمو للأسفل) | إطارات الدوال والمتغيرات المحلية مثل `StackLog<N>` | يضبط سجل `SP` على `_stack_start`؛ تجاوزه يصطدم بـ `.bss`/`.data` |

> **تنبيه ELF مهم:** يميّز `ELF` بين أقسام **`PROGBITS`** (تحفظ بيانات فعلية داخل الثنائي/`Flash`) وأقسام **`NOBITS`** (لا تشغل مساحة في الثنائي وتُصفَّر في `RAM` عند الإقلاع). لذلك يضع `rustc` الثابت الصفري غير القابل للتعديل (مثل `static BUF: [u8; 4096] = [0; 4096]`) في `.rodata` (`PROGBITS`) لا في `.bss` (`NOBITS`)، ولا ينقله إلى `.bss` إلا مع `static mut` أو `UnsafeCell`.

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
    unsafe { copy_nonoverlapping(&raw const _sidata, &raw mut _sdata, data_len); }
}
```

**شرح خطوةً بخطوة:**
1. تستورد الدالة رموز حدود `.data` عبر `unsafe extern "C"` وتمرّر عناوينها بـ `&raw const` و`&raw mut` دون إنشاء مراجع Rust لذاكرة غير مهيّأة.
2. ينسخ `core::ptr::copy_nonoverlapping` القيم الأولية من `Flash` إلى `RAM` قبل بدء أي كود Rust.

ثم يصفّر معالج الإقلاع `Reset` كامل قسم `.bss` عبر `core::ptr::write_bytes`:

```rust
#![no_std]
use core::ptr::write_bytes;
// SAFETY: رموز حدود .bss يصدّرها مخطط الرابط memory.x.
unsafe extern "C" {
    static mut _sbss: u8;
    static mut _ebss: u8;
}
// SAFETY: نقطة الإقلاع الوحيدة؛ لا تضارب رموز مع Reset.
#[unsafe(no_mangle)]
pub extern "C" fn Reset() -> ! {
    let bss_len = &raw mut _ebss as usize - &raw mut _sbss as usize;
    // SAFETY: نطاق .bss صالح في RAM ولا يشاركه أي مرجع قبل _start.
    unsafe { write_bytes(&raw mut _sbss, 0, bss_len); }
    loop {}
}
```

**شرح خطوةً بخطوة:**
1. يستورد معالج الإقلاع `Reset` رموز حدود `.bss` (`_sbss` و`_ebss`) عبر `unsafe extern "C"` ويمرّر عناوينها بـ `&raw mut` دون إنشاء مراجع Rust لذاكرة غير مهيّأة.
2. يصفّر `core::ptr::write_bytes` كامل نطاق `.bss` في `RAM` قبل دخول حلقة الإقلاع (إلى جانب استدعاء `copy_data_section` لنسخ `.data` كما في المقتطف السابق).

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

**شرح خطوةً بخطوة:**
1. ترفض `debug_assert!(layout.size() > 0)` الأنواع صفرية الحجم (`ZST`) وفق عقد `GlobalAlloc::alloc`.
2. تحسب `next_aligned_slot` الإزاحة المحاذاة `offset` وسقف `cap` عبر `checked_add` دون فيضان.

وفوق هذا الحساب، يغلّف `BumpAlloc` المخزن داخل `UnsafeCell<[u8; 512]>` مع `#[repr(C, align(16))]` لضمان بقاء الحقل `0` عند الإزاحة `0` محاذًى على `16` بايت، ثم يطبّق المحاذاة بلا فيضان عبر `checked_add` داخل التحديث الذرّي `try_update` مع اشتقاق المؤشّر العائد من `self.0.get().cast::<u8>().add(at)`:

```rust,lib
use core::{alloc::*, cell::UnsafeCell, ptr::null_mut, sync::atomic::{AtomicUsize, Ordering::*}};
#[repr(C, align(16))] pub struct BumpAlloc(UnsafeCell<[u8; 512]>, AtomicUsize);
// SAFETY: التحديث الذرّي عبر try_update يمنع تداخل الشرائح.
unsafe impl Sync for BumpAlloc {}
// SAFETY: يعيد alloc شرائح محاذية (<= 16B) ضمن 512B أو null_mut.
unsafe impl GlobalAlloc for BumpAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let up = |p: usize| p.checked_next_multiple_of(l.align()).filter(|_| l.align() <= 16);
        self.1.try_update(AcqRel, Relaxed, |p| up(p)?.checked_add(l.size()).filter(|&n| n <= 512))
            // SAFETY: الشريحة ضمن 512B ومحاذاة <= 16B مع repr(C) عند الإزاحة 0.
            .ok().and_then(up).map_or(null_mut(), |at| unsafe { self.0.get().cast::<u8>().add(at) })
    }
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {
    }
}
```

**شرح خطوةً بخطوة:**
1. يثبّت `#[repr(C, align(16))]` موقع المخزن `UnsafeCell<[u8; 512]>` عند الإزاحة `0` بمحاذاة `16` بايت، ويحجز `try_update` الشريحة ذرّيًا ضمن سقف `n <= 512` مع حساب محاذاة بلا فيضان عبر `checked_add`.
2. عند نجاح الحجز (`Ok(_)`), تشتق `alloc` المؤشّر العائد من `self.0.get().cast::<u8>().add(at)` حفاظًا على أصل المؤشّر (`Provenance`)، وتُعيد `ptr::null_mut()` عند الامتلاء.

ولتفادي إسقاط النظام بـ `abort` عند نفاد الذاكرة بعد تسجيل `#[global_allocator]`، نستخدم **`try_reserve`** لالتقاط `TryReserveError` كقيمة `Result` قابلة للاسترداد:

```rust
#![no_std]
extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

// في حزمتك: #[global_allocator] static ALLOCATOR: BumpAlloc = BumpAlloc::new();

pub fn append_safe(buf: &mut Vec<u8>, chunk: &[u8]) -> Result<(), TryReserveError> {
    buf.try_reserve(chunk.len())?;
    buf.extend_from_slice(chunk);
    Ok(())
}
```

**شرح خطوة بخطوة:**
1. يحجز `buf.try_reserve(chunk.len())?` المساحة مسبقًا ويعيد `Err(TryReserveError)` عند نفاد الكومة بدل إنهاء النظام بـ `abort`.
2. بعد نجاح الحجز، تنسخ `extend_from_slice` البيانات بأمان دون إعادة تخصيص مفاجئة.

### 3. تصفير الأسرار المقاوم لـ `DSE` وعزل `stack-buf-primitives` و`InlineLabel`

عند التعامل مع مخازن سريّة أو ملصقات تشخيصية على المكدّس في الإنتاج، تبرز ثلاث ضمانات متقدّمة تجمع بين **مترجم `LLVM`** (البنية الخلفية للتحسين وتوليد الشيفرة في `rustc`)، ومفسّر فحص السلوك غير المعرّف **`Miri`** (أداة رسمية تنفّذ شيفرة Rust الوسيطة لكشف `UB` وأخطاء الذاكرة):

- **مقاومة حذف الكتابة الميتة (`DSE` — Dead Store Elimination):** قد يحذف محسّن `LLVM` كتابة الأصفار فوق مخزن سري إذا رأى أنه لن يُقرأ بعد ذلك؛ لذلك يمسح `volatile_zeroize` (`write_volatile` + `compiler_fence(Ordering::SeqCst)`) كامل `[0..N]` لمنع الحذف.
- **عزل `unsafe` في `stack-buf-primitives`:** تجمع [`examples/stack-buf-primitives/src/lib.rs`](../examples/stack-buf-primitives/src/lib.rs) جميع كتل `unsafe` الخمس المدقّقة بـ `Miri` (5 كتل `unsafe`: `volatile_zeroize` و`FixedStr::as_str` و`FixedAscii::as_str` و`StackScratch`)، بينما يبقى [`fixed_buf.rs`](../examples/stack-buf-primitives/src/fixed_buf.rs) آمنًا بالكامل (`0` كتل `unsafe`).
- **نطاق `#[forbid(unsafe_code)]` في `level-10-nostd`:** تفرض [`examples/level-10-nostd/src/lib.rs`](../examples/level-10-nostd/src/lib.rs) سمة `#[forbid(unsafe_code)]` على الوحدات المحلية **frame** و **hal** و **sandbox** و **xdp** (بينما تُعيد تصدير **fixed_buf** مباشرةً من `stack-buf-primitives`) وتستثني **mmio** فقط.
- **تهريب محارف عكس الاتجاه (Bidi) في `InlineLabel`:** يوفّر [`inline_label.rs`](../examples/stack-buf-primitives/src/inline_label.rs) نوع `InlineLabel` (`Copy` على المكدّس بلا `unsafe` ولا كومة) لرسائل الأخطاء، مع تهريب محارف التحكم ومحارف عكس الاتجاه البصري (**Bidi**: `U+061C` و`U+200E`/`U+200F` و`U+202A..=U+202E` و`U+2066..=U+2069`) عند عرض أي ملصق خارجي لمنع تزوير السجلات (`Log Injection`).

### 4. آلة الحالة المختومة في `#![no_std]`: `SecureFrame` و`PhantomData<fn() -> State>`

يمنع نمط **آلة الحالة المختومة (`Sealed-Trait Typestate`)** قراءة حمولة إطار غير موثّق وقت الترجمة بكلفة **0 بايت** ودون `std` أو `unsafe`، كما في [`SecureFrame<'a, State>`](../examples/level-10-nostd/src/frame.rs).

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

```rust
#![no_std]
pub mod frame {
    mod sealed { pub trait Sealed {} }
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

**شرح خطوةً بخطوة:**
1. تغلق الوحدة الخاصة `sealed` داخل `pub mod frame` السمة `FrameState`، مع استخدام `PhantomData<fn() -> S>` كعلامة صفرية الحجم ومحايدة لسمات التزامن.
2. لا تُعرَّف الدالة `payload(&self)` إلا على `SecureFrame<'a, Verified>`، فيمنع المترجم قراءة الحمولة من إطار غير متحقق منه.

ثم نعرّف انتقال الحالة `verify(self, expected_xor)` على `SecureFrame<'a, Unverified>` لكي يستهلك الإطار غير الموثّق بالقيمة ولا يُرجع `SecureFrame<'a, Verified>` إلا عند مطابقة التوقيع:

```rust
#![no_std]
pub mod frame {
    mod sealed { pub trait Sealed {} }
    pub trait FrameState: sealed::Sealed {}
    macro_rules! state { ($($n:ident),+) => { $(pub struct $n(());
        impl sealed::Sealed for $n {}
        impl FrameState for $n {})+ }; }
    state!(Unverified, Verified);
    pub struct SecureFrame<'a, S: FrameState>(&'a [u8], core::marker::PhantomData<fn() -> S>);
    impl<'a> SecureFrame<'a, Unverified> {
        pub fn verify(self, expected_xor: u8) -> Option<SecureFrame<'a, Verified>> {
            (self.0.iter().fold(0, |acc, &b| acc ^ b) == expected_xor)
                .then_some(SecureFrame(self.0, core::marker::PhantomData)) }
    }
}
```

**شرح خطوةً بخطوة:**
1. تستهلك `verify(self, expected_xor)` الإطار غير الموثّق بالقيمة داخل الوحدة `frame` فلا يمكن إعادة استخدامه بعد التحقق.
2. عند تطابق مجموع العملية البتّية الحصرية (`XOR`) مع `expected_xor` فقط، تنتقل القيمة إلى `SecureFrame<'a, Verified>` بعلامة `PhantomData<fn() -> S>` الصفرية الحجم.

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

**شرح خطوةً بخطوة:**
1. تستهلك `verify_tag(self, 0x30)` الإطار غير الموثّق `raw` بالقيمة فلا يعود قابلًا للاستخدام بعد التحقق.
2. لا تُعرَّف `payload(&self)` إلا على `Verified`، وتُثبت `assert_eq!` أن `PhantomData<fn() -> Verified>` صفري الحجم.

---

- `core` لا تحتاج نظام تشغيل ولا `Heap`؛ `alloc` تحتاج `#[global_allocator]` (`GlobalAlloc`) فقط وتستدعي `try_reserve` لتفادي `abort` عند `OOM`؛ `std` تحتاج نظام تشغيل كامل.
- في Bare-Metal يحدّد `memory.x` حدود `Flash`/`RAM`، ويجب على كود الإقلاع نسخ `.data` وتصفير `.bss` وضبط `SP` قبل الدخول إلى `#[unsafe(no_mangle)] pub extern "C" fn _start() -> !`.
- صمّم مكتباتك بوضع مزدوج (`#![cfg_attr(not(feature = "std"), no_std)]`)، واستخدم `core::fmt::Write` و`const N: usize` أو `heapless` للذاكرة الحتمية، و`defmt` + `panic-probe` لتفادي تضخم `Flash` في التنقيح.

**المصادر:** [The Embedded Rust Book](https://docs.rust-embedded.org/book/)، [Writing an OS in Rust (Philipp Oppermann)](https://os.phil-opp.com/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF64`) وآلات الشيفرة الوسيطة الآمنة](../level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md) | **التالي:** [10.2 العتاد، MMIO، والمقاطعات](02-mmio-volatile-and-interrupts.md) | **الدليل:** [دليل المستوى](./README.md)
