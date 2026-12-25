# 10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `core` و `alloc` و `std`)

عندما تكتب نواة نظام تشغيل (Kernel) أو مُحمّل إقلاع (Bootloader) أو برنامجًا لمتحكم دقيق (Bare-Metal)، لا يوجد نظام تشغيل تحته يوفّر ملفات أو خيوطًا أو **ذاكرة كومة (`Heap`)** ديناميكية؛ لذلك تقسم Rust مكتبتها إلى ثلاث طبقات: **`core`** (تعمل في كل مكان بلا نظام تشغيل)، ثم **`alloc`** (تضيف `Vec`/`String`/`Box` إذا وفّرت مخصّص ذاكرة)، ثم **`std`** (تضيف خدمات نظام التشغيل الكاملة).

**خريطة الدرس:** تنسيق نص على المكدّس بلا `Heap` ← مقارنة `core` و`alloc` و`std` ← السعة الثابتة (`<const N: usize>` و`const fn`) ← مكتبة `StackLog<N>` ← الملف التنفيذي المجرد (`#![no_main]` و`#[panic_handler]` و`_start`) ← الحزم مزدوجة الوضع ← استراتيجيات `panic` ومجموعات `heapless` ← ملحق التحصين (`memory.x`، و`BumpAlloc`، و`SecureFrame`).

## مثال عملي: تنسيق نص كامل بلا ذاكرة كومة (`Heap`)

قبل أي جداول أو مخططات، لنشغّل برنامجًا قصيرًا يعتمد على **`core::fmt::Write`** فقط لتنسيق النص `"boot: cpu=0"` داخل مصفوفة ثابتة على **المكدّس (`Stack`)** — دون `String` ودون أي تخصيص ديناميكي على `Heap`:

```rust
use core::fmt::{self, Write};

struct LineBuf { buf: [u8; 16], used: usize }
impl Write for LineBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if bytes.len() > self.buf.len() - self.used { return Err(fmt::Error); }
        self.buf[self.used..self.used + bytes.len()].copy_from_slice(bytes);
        self.used += bytes.len();
        Ok(())
    }
}
let mut line = LineBuf { buf: [0; 16], used: 0 };
write!(&mut line, "boot: cpu={}", 0).unwrap();
println!("{}", core::str::from_utf8(&line.buf[..line.used]).unwrap());
// boot: cpu=0
```

تأمّل ما حدث هنا: حصلنا على ماكرو `write!` الكامل لتنسيق الأرقام والنصوص، لكن كل بايت كُتب مباشرةً داخل مصفوفة `[u8; 16]` ثابتة الحجم؛ فإذا امتلأ المخزن يعيد `Err(fmt::Error)` بأمان بدل نفاد الذاكرة. الآن نبني كل فكرة من هذه البنية خطوةً بخطوة.

---

## 1. الطبقات الثلاث: `core` مقابل `alloc` مقابل `std`

لكي تعمل Rust على متحكم دقيق بذاكرة 16 كيلوبايت كما تعمل على خادم سحابي ضخم، تفصل اللغة مكتبتها إلى ثلاث طبقات متراكبة؛ كل طبقة تعتمد على ما تحتها فقط:

- **`core` (النواة الأساسية):** لا تحتاج نظام تشغيل ولا ذاكرة كومة (`Heap`)؛ توفّر الأنواع والسمات الجوهرية (`Option`, `Result`, `Iterator`, `Atomic*`, `Pin`, `core::fmt::Write`, `slice`, `ptr`) وتعمل في كل بيئة `#![no_std]`.
- **`alloc` (طبقة التخصيص الديناميكي):** تبني فوق `core` لتوفّر الهياكل التي تنمو على الكومة (`Box`, `Vec`, `String`, `Arc`, `BTreeMap`, `alloc::format!`)، ولا تشترط إلا تسجيل **مخصّص ذاكرة عام (`GlobalAlloc`)** عبر السمة `#[global_allocator]`.
- **`std` (المكتبة القياسية الكاملة):** تبني فوق `core` و`alloc` وتضيف كل ما يتطلب نظام تشغيل فعليًا (ملفات `fs`، شبكات `net`، خيوط `thread`، أقفال `Mutex`، وماكرو الطباعة `println!`).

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
| **`std`** | نظام تشغيل كامل (OS) | `fs`, `net`, `thread`, `Mutex`, `HashMap`, `println!` | يعيد تصدير `core` و`alloc` مع مخصّص النظام الافتراضي (مثل `malloc` على Linux، و`jemalloc` اختياري) | تطبيقات وخوادم User-space |

---

## 2. سعة ثابتة وقت الترجمة (`<const N: usize>` و `const fn`)

في مثال `LineBuf` الافتتاحي كان حجم المصفوفة مقفولًا على `16` بايت فقط. كيف نُعمّم المخزن ليختار كل مستدعٍ السعة التي يحتاجها (`32` أو `128` بايت مثلًا) دون اللجوء إلى `Heap`؟

نستخدم ميزتين من قلب `core`:

- **معاملات الثوابت المعمّمة (`<const N: usize>`):** تجعل السعة `N` جزءًا من النوع نفسه، فيولّد المترجم نسخةً مخصّصة لكل حجم (`Monomorphization`) بذاكرة معروفة تمامًا وقت الترجمة.
- **الدالة الثابتة (`const fn`):** تتيح تهيئة المخزن في وقت الترجمة نفسه (حتى داخل متغير `static` قبل تشغيل أي تعليمة عند الإقلاع):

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

let mut f = FixedBytes::<4>::new();
f.buf[0] = b'O';
f.used = 1;
assert_eq!(&f.buf[..f.used], b"O");
println!("used={}", f.used);
// used=1
```

---

## 3. مثال عملي: مكتبة `#![no_std]` حقيقية (`StackLog<N>`)

تمنع السمة الداخلية **`#![no_std]`** في أعلى ملف الحزمة ربط `std` وتبقيك على `core` وحدها، وتمنع **`#![forbid(unsafe_code)]`** أي كتلة `unsafe` في الحزمة كاملةً.

على خلاف الملف التنفيذي المجرد، **المكتبة (`lib`) في `#![no_std]` لا تحتاج إلى `#[panic_handler]`**؛ لأنها تترك اختيار استراتيجية التعامل مع الـ `panic` للتطبيق النهائي الذي يربطها. بدمج `<const N: usize>` و`const fn` و`core::fmt::Write` مع فحص ترميز **`UTF-8`** عبر `try_as_str`، نحصل على مكتبة سجلّات تترجَم مباشرةً على متحكم دقيق أو داخل نواة دون سطر واحد من `std`:

```rust
#![no_std]
#![forbid(unsafe_code)]

use core::fmt::{self, Write};

pub struct StackLog<const N: usize> {
    buf: [u8; N],
    used: usize,
}

impl<const N: usize> StackLog<N> {
    pub const fn new() -> Self {
        Self { buf: [0; N], used: 0 }
    }

    pub fn append_u8(&mut self, byte: u8) -> Result<(), ()> {
        if self.used >= N {
            return Err(());
        }
        self.buf[self.used] = byte;
        self.used += 1;
        Ok(())
    }

    pub fn try_as_str(&self) -> Result<&str, core::str::Utf8Error> {
        core::str::from_utf8(&self.buf[..self.used])
    }
}

impl<const N: usize> Write for StackLog<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if bytes.len() > N - self.used {
            return Err(fmt::Error);
        }
        self.buf[self.used..self.used + bytes.len()].copy_from_slice(bytes);
        self.used += bytes.len();
        Ok(())
    }
}
```

> **تطبيق عملي قابل للتشغيل:** جرّب وحدتَي `FixedBuf` (بعقد UTF-8 صريح عبر `try_as_str`) و`FixedStr<N>` (بنص UTF-8 مضمون عبر `as_str`) في [`src/fixed_buf.rs`](../examples/level-10-nostd/src/fixed_buf.rs) ضمن حزمة [`level-10-nostd`](../examples/level-10-nostd/) (بصفر تبعيات خارجية) عبر:
> `cargo check --manifest-path examples/Cargo.toml -p level-10-nostd` و `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `FixedBuf<N>` (بعقد UTF-8 صريح عبر `try_as_str`) و`FixedStr<N>` مع `core::fmt::Write` و`BufFull` بلا Heap في [`ex-10-nostd-mmio` (`fixed_buf.rs`)](../exercises/ex-10-nostd-mmio/src/fixed_buf.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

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

عند بناء **ملف تنفيذي مجرد (Bare-Metal Binary)** لا يوجد نظام تشغيل يجهّز البيئة ثم يستدعي `main()`؛ لذا نفصل بناءه إلى خطوتين واضحتين:

### 1. تعطيل نقطة الدخول القياسية (`#![no_main]`) وتعريف معالج الهلع (`#[panic_handler]`)

تُخبر السمة **`#![no_main]`** المترجم بألا يولّد نقطة الدخول القياسية المرتبطة بوقت تشغيل نظام التشغيل. ولأن الملف التنفيذي المجرد هو البرنامج النهائي على الشريحة، يجب أن يحدّد عبر **`#[panic_handler]`** ماذا يفعل المعالج عند وقوع خطأ غير قابل للاسترداد؛ ويُعيد هذا المعالج النوع المتباعد **`!` (Never Type)** أي أن الدالة لن تعود أبدًا إلى المستدعي (تتوقف في حلقة أبدية أو تعيد إقلاع الشريحة).

### 2. تصدير نقطة الدخول `_start` بـ `#[unsafe(no_mangle)]` في Rust 2024

بغياب `main()`، يبحث **الرابط (`Linker`)** عن رمز دخول صريح يُسمّى **`_start`** بتوافق نداء لغة C (`extern "C"`) ونوع إرجاع متباعد `-> !`. وفي **Rust 2024** نكتب السمة صراحةً **`#[unsafe(no_mangle)]`** لتعطيل تشويه اسم الرمز وتذكيرك بمسؤولية منع تصادم أسماء الرموز عالميًا:

```rust
#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {} // لا يوجد OS للخروج إليه: أوقف المعالج أو أعد الإقلاع
}

// في Rust 2024 تُكتب السمة صراحةً `#[unsafe(no_mangle)]` لمنع تصادم الرموز
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    loop {}
}
```

---

## 5. تصميم حزمة مزدوجة الوضع (`#![cfg_attr(not(feature = "std"), no_std)]`)

أفضل قاعدة لتصميم مكتبات Rust المحمولة: **اكتب مكتبتك فوق `core` افتراضيًا، واجعل `std` و`alloc` ميزات اختيارية (`Feature Flags`)**؛ عندها تترجَم الحزمة نفسها نقيّةً على متحكم دقيق وتُختبر بالكامل على Linux بأمر `cargo test`:

```rust
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;

// استورد دائمًا من `core::` لا `std::` حتى ينجح البناء عند تعطيل ميزة std
use core::fmt;

pub fn write_tag(out: &mut impl fmt::Write, tag: &str) -> fmt::Result {
    out.write_str(tag)
}
```

وفي ملف `Cargo.toml` الخاص بالحزمة نُعرّف الميزات بحيث يفعّل `std` طبقة `alloc` تلقائيًا:

```toml
[features]
default = ["std"]
std = ["alloc"] # تفعيل std يفعّل alloc تلقائيًا
alloc = []      # يسمح بـ Vec/String في بيئات no_std التي تملك GlobalAlloc
```

- **التحقق في CI:** اختبر دائمًا `cargo check --no-default-features` (لإثبات نقاء `core` فقط)، ثم `cargo check --no-default-features --features alloc`، ثم `cargo test` (بـ `std` على الحاسوب المضيف).
- **نمط `#![cfg_attr(not(test), no_std)]`:** لاحظ أن حزمتَي [`examples/level-10-nostd`](../examples/level-10-nostd/src/lib.rs) و[`exercises/ex-10-nostd-mmio`](../exercises/ex-10-nostd-mmio/src/lib.rs) تستخدمانه لتبقى المكتبة `no_std` صافية أثناء `cargo check` مع إتاحة مُشغّل الاختبارات على المضيف أثناء `cargo test`.

---

## 6. استراتيجيات `panic` في الأنظمة المدمجة

عند وقوع خطأ غير قابل للاسترداد (مثل تجاوز فهرس مصفوفة)، يقرّر `#[panic_handler]` مصير الشريحة مع مراعاة **حجم ذاكرة `Flash`** (ذاكرة القراءة الدائمة في المتحكم)؛ لأن تضمين آلية `core::fmt` لطباعة رسائل الـ `panic` وحدها قد يضيف 10–30 KiB إلى الثنائي!

تعتمد استراتيجيات التعامل الميداني على أداتين شائعتين في المتحكمات: قناة التنقيح الفوري **`RTT/SWD`** (النقل الفوري للبيانات عبر واجهة التنقيح السلكي `Real-Time Transfer / Serial Wire Debug` التي تنقل الرسائل إلى الحاسوب المضيف دون إبطاء الشريحة)، و**مؤقّت الحراسة العتادي (`Watchdog`)** وهو مؤقّت مستقل داخل الشريحة يعيد تشغيل المتحكم تلقائيًا إذا تجمد البرنامج ولم يُعد ضبطه دوريًا:

| الاستراتيجية / الحزمة | السلوك عند الـ `panic` | الكلفة على `Flash` | متى تختارها؟ |
| --- | --- | --- | --- |
| **`panic-halt`** | يدخل حلقة أبدية (`loop {}`) مع إبقاء حالة السجلات للمنقّح | **ضئيلة جدًا** (بضعة بايتات) | اختبارات أولية أو إيقاف فوري بانتظار المنقّح (`GDB`/`probe-rs`) |
| **`panic-probe` + `defmt`** | يرسل معرّف الرسالة المضغوطة عبر قناة التنقيح **`RTT/SWD`** ويُنسّق النص على الحاسوب المضيف (`Deferred Formatting`) | **منخفضة جدًا** (لا يضمّن `core::fmt` في Flash!) | التطوير والتنقيح الاحترافي على المتحكمات الدقيقة |
| **`panic-reset`** / **`Watchdog`** | يسجّل سبب العطل في سجل RAM محفوظ ويعيد تشغيل الشريحة عتاديًا | ضئيلة | الإنتاج الميداني (أنظمة لا يراقبها بشر لمنع التجمّد الدائم) |

---

## 7. مجموعات `heapless` ثابتة السعة بلا `Heap`

عندما تحتاج إلى متّجهات أو نصوص أو طوابير في بيئة `#![no_std]` دون تفعيل مخصّص `Heap`، توفّر حزمة **`heapless`** هياكل بيانات حتمية ثابتة السعة تُحجز على المكدّس أو داخل قسم **`.bss`** (وهو قسم الذاكرة الساكنة في `RAM` المخصّص للمتغيرات القابلة للتعديل المهيّأة بصفر).

- **أبرز هياكلها:** `heapless::Vec<T, N>` و`heapless::String<N>` وطابور `heapless::spsc::Queue<T, N>`.
- **ميزة الأمان والحتمية:** تعيد `Err(...)` صراحةً عند الامتلاء بدل إسقاط البرنامج بـ `abort`، وتضمن **صفر تجزئة ذاكرة (`Zero Fragmentation`)** وزمن تنفيذ حتميًا ($O(1)$).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نتحقق من `bytes.len() > N - self.used` بدل `self.used + bytes.len() > N`؟**
  - **ثابت الشرائح في Rust:** لا يمكن لأي شريحة صالحة أن يتجاوز طولها `isize::MAX` (لذا لا يتجاوز `self.used + bytes.len()` القيمة `usize::MAX - 1` لشريحتين صالحتين).
  - **النمط الدفاعي ضد الفيضان (Overflow):** تبقى صيغة `bytes.len() > N - self.used` آمنة من الالتفاف حتى مع أطوال `usize` غير موثوقة قادمة من محلّلات بروتوكولات أو FFI، بينما يضمن الثابت `self.used <= N` استحالة النقصان (Underflow) — وهو النهج نفسه في [`examples/level-10-nostd/src/fixed_buf.rs`](../examples/level-10-nostd/src/fixed_buf.rs) و[`exercises/ex-10-nostd-mmio/src/fixed_buf.rs`](../exercises/ex-10-nostd-mmio/src/fixed_buf.rs).
- **عزل `unsafe` والتصفير المقاوم لـ `DSE` (`stack-buf-primitives`):**
  - **مشكلة `DSE` (Dead Store Elimination — حذف عمليات الكتابة الميتة):** قد يحذف محسّن المترجم كتابة الأصفار فوق مخزن سري إذا رأى أنه لن يُقرأ بعد ذلك؛ لذلك يمسح `volatile_zeroize` (`write_volatile` + `compiler_fence(Ordering::SeqCst)`) كامل `[0..N]` لمنع حذف عمليات الكتابة الميتة.
  - **عزل `unsafe` في ميكرو-كريت مستقل:** تُعيد حزمة `level-10-nostd` تصدير `FixedBuf` و`FixedStr` من `stack-buf-primitives`، فتعمل `FixedStr::as_str` بزمن $O(1)$ بلا `panic!` عبر حدّ `unsafe` واحد مدقّق بـ Miri مع إبقاء `fixed_buf.rs` تحت `#[forbid(unsafe_code)]`.
- **متى تتوقف عن `core` وحدها وتضيف `alloc`؟** عندما يكون حجم الهياكل متغيرًا جوهريًا وقت التشغيل (مثل جداول عمليات ديناميكية في نواة نظام تشغيل أو محلّل رسائل متداخلة غير معروفة العمق)؛ وحتى حينها، احمِ كل تخصيص بسقف أقصى و`try_reserve` لمنع استنزاف الذاكرة.

## خطأ شائع

> **الخطأ:** الظن بأن `#![no_std]` يمنعك من التنسيق النصي (`write!`) أو `Iterator` أو `Result` أو `AtomicUsize` — أو الظن بأن `format!` يعمل داخل `core` وحدها.
> **التصحيح:** كل قوة Rust الأساسية (`Option`, `Result`, `Iterator`, `core::fmt::Write` مع `write!`, `core::sync::atomic`) موجودة داخل **`core`** وتعمل في `#![no_std]` بلا OS ولا Heap؛ أما `format!` فيُخصّص `String` على الـ Heap، لذا لا يتوفر في `core` بل يتطلب حزمة **`alloc`** (`alloc::format!`) مع مخصّص `GlobalAlloc`.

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
    mem: [u8; N],
    cursor: usize,
}

impl<const N: usize> BumpSlab<N> {
    const fn new() -> Self {
        Self { mem: [0; N], cursor: 0 }
    }

    fn alloc_aligned(&mut self, len: usize, align: usize) -> Option<&mut [u8]> {
        if !align.is_power_of_two() {
            return None;
        }
        let mask = align - 1;
        let start = self.cursor.checked_add(mask)? & !mask;
        let end = start.checked_add(len)?;
        if end > N {
            return None;
        }
        self.cursor = end;
        Some(&mut self.mem[start..end])
    }

    const fn used(&self) -> usize {
        self.cursor
    }
}

let mut slab = BumpSlab::<16>::new();
assert!(slab.alloc_aligned(1, 3).is_none()); // محاذاة ليست قوة للعدد 2
let a = slab.alloc_aligned(1, 1).unwrap();
a[0] = 0xAA;
let b = slab.alloc_aligned(4, 4).unwrap(); // تبدأ عند الإزاحة 4 وتنتهي عند 8
b.copy_from_slice(&[1, 2, 3, 4]);
assert_eq!(slab.used(), 8);
assert!(slab.alloc_aligned(10, 8).is_none()); // يتجاوز السعة 16 -> لا يتغيّر cursor
assert_eq!(slab.used(), 8);
let c = slab.alloc_aligned(8, 8).unwrap();
c.fill(0xFF);
assert_eq!(slab.used(), 16);
println!("bump slab aligned used={}", slab.used());
// bump slab aligned used=16
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

بعد إتقان أساسيات `#![no_std]` و`core` و`StackLog<N>`، يغطّي هذا الملحق ثلاث مهارات إنتاجية متقدمة: تهيئة الذاكرة عند الإقلاع المجرد، بناء مخصّص `GlobalAlloc` ذرّي مع التعامل الآمن مع `OOM`، وحماية البروتوكولات بآلة الحالة المختومة (`Sealed-Trait Typestate`).

### 1. الإقلاع المجرد ومخطط الرابط (`Bare-Metal Boot & Linker Script`)

في تطبيق `std` عادي، يُحمّل نظام التشغيل ملف **`ELF`** (صيغة التنفيذ والربط في Linux) في الذاكرة ويهيّئ المكدّس قبل `main()`. أما على عتاد مجرد عند تشغيل الطاقة (**Power-On Reset**)، فلا يوجد محمّل نظام تشغيل.

في متحكمات **ARM Cortex-M** يقرأ العتاد جدول المتجهات مباشرةً من **`Flash` (ذاكرة القراءة الدائمة)** ليهيّئ **مؤشّر المكدّس (`SP` — Stack Pointer)** عند أعلى عنوان في **`RAM` (ذاكرة الوصول العشوائي)** ثم يقفز إلى معالج الإقلاع (**Reset Handler**).

أما معماريات `x86_64` و`AArch64` و`RISC-V` فتُهيّئ سجل `SP` برمجيًا في كود التجميع الابتدائي قبل تجهيز أقسام الذاكرة التالية (حيث **`LMA`** هو عنوان التحميل في الثنائي و **`VMA`** هو العنوان الافتراضي وقت التشغيل):

| القسم (Section) | موقعه في الثنائي (`LMA`) | موقعه وقت التشغيل (`VMA`) | ما الذي يحويه؟ | ماذا يفعل كود الإقلاع قبل `_start`؟ |
| --- | --- | --- | --- | --- |
| **`.text`** | `Flash` | `Flash` | تعليمات المعالج القابلة للتنفيذ وجدول المتجهات | يُنفَّذ مباشرةً من Flash (XiP — Execute in Place) دون نسخ |
| **`.rodata`** | `Flash` | `Flash` | الثوابت النصية وجداول البحث (`static` غير القابلة للتعديل) | يُقرأ مباشرةً من Flash لتوفير RAM الثمينة |
| **`.data`** | `Flash` | **`RAM`** | المتغيرات الساكنة المهيّأة بقيمة غير صفرية (`static mut X: u32 = 42`) | **ينسخها** من `Flash` إلى `RAM` بايتًا ببايت قبل أول سطر Rust |
| **`.bss`** | لا يشغل مساحة في `Flash` | **`RAM`** | المتغيرات الساكنة القابلة للتعديل أو ذات التعديل الداخلي المهيّأة بصفر (`static mut` أو `Atomic*`) | **يصفّرها** بالكامل في `RAM` قبل `_start` (وإلا حوت قمامة عشوائية!) |
| **المكدّس (`Stack`)** | — | أعلى **`RAM`** (ينمو للأسفل) | إطارات الدوال والمتغيرات المحلية مثل `StackLog<N>` | يضبط سجل `SP` على `_stack_start`؛ تجاوزه يصطدم بـ `.bss`/`.data` |

> **تنبيه ELF مهم:** يميّز `ELF` بين أقسام **`PROGBITS`** (تحفظ بيانات فعلية داخل الثنائي/`Flash`) وأقسام **`NOBITS`** (لا تشغل مساحة في الثنائي وتُصفَّر في `RAM` عند الإقلاع). لذلك يضع `rustc` الثابت الصفري غير القابل للتعديل (مثل `static BUF: [u8; 4096] = [0; 4096]`) في **`.rodata`** (`PROGBITS`) لا في **`.bss`** (`NOBITS`)، ولا ينقله إلى `.bss` إلا مع `static mut` أو `UnsafeCell`.

> **تشبيه وحدوده:** ملف الرابط (`memory.x` + `link.x`) كمخطط طابقين: `Flash` خزانة ثابتة للتعليمات، و`RAM` طاولة عمل سريعة تُمسح بانقطاع الطاقة. **أين ينكسر التشبيه؟** دون **وحدة حماية الذاكرة (`MPU`)** لا توجد جدران بين المكدّس و`.bss`؛ لذا تقلب أدوات مثل `flip-link` التخطيط لتضع المكدّس أسفل `RAM` فيُطلق الفيضان **خطأً عتاديًا حرجًا (`HardFault`)** بدل إفساد الذاكرة صامتًا.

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

إغفال نسخ `.data` أو تصفير `.bss` في كود الإقلاع المخصّص يعني دخول `_start` بقيم ذاكرة غير مهيّأة (**UB صامت**). يوضح معالج الإقلاع (**Reset Handler**) التالي كيفية استيراد رموز الرابط عبر `unsafe extern "C"` واستخدام `&raw const` و`&raw mut` لنسخ `.data` وتصفير `.bss` دون إنشاء مراجع Rust لذاكرة غير مهيّأة:

```rust
#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::ptr;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

unsafe extern "C" {
    static _sidata: u8;     // بداية قيم .data الأولية في Flash (LMA)
    static mut _sdata: u8;  // بداية .data في RAM (VMA)
    static mut _edata: u8;  // نهاية .data في RAM
    static mut _sbss: u8;   // بداية .bss في RAM
    static mut _ebss: u8;   // نهاية .bss في RAM
}

/// # Safety
/// يجب استدعاؤها مرةً واحدة فقط من جدول المتجهات عند الإقلاع مع صحة رموز الرابط.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Reset() -> ! {
    // SAFETY: نموذج توضيحي للإقلاع — يحسب الأطوال بطرح العناوين الصحيحة لتفادي UB الناتج عن
    // `offset_from` عبر رموز رابط منفصلة، مع تفادي إنشاء مراجع Rust لذاكرة غير مهيّأة.
    unsafe {
        let data_len = (&raw mut _edata as usize) - (&raw mut _sdata as usize);
        ptr::copy_nonoverlapping(&raw const _sidata, &raw mut _sdata, data_len);

        let bss_len = (&raw mut _ebss as usize) - (&raw mut _sbss as usize);
        ptr::write_bytes(&raw mut _sbss, 0, bss_len);
    }
    loop {} // في المشروع الحقيقي: استدعِ دالة الإقلاع `main()` بعد تهيئة .data و.bss
}
```

- **أصل المؤشر (`Pointer Provenance`) وعلامات الرابط:** رموز الرابط (`_sidata`, `_sdata`, `_edata`, `_sbss`, `_ebss`) هي **علامات عناوين** لا متغيرات `u8` فعلية؛ واستدعاء `pointer::offset_from` بين رمزَين منفصلين أو الكتابة خارج حدود `static u8` يخالف أصل المؤشر. لذلك تهيّئ حزم الإنتاج مثل **`cortex-m-rt` (`>= 0.7`)** قسمَي `.data` و`.bss` عبر **`core::arch::asm!`** قبل دخول أي كود Rust.

### 2. تفعيل `alloc` وبناء مخصّص `BumpAlloc` الذرّي (`GlobalAlloc` و `try_reserve`)

لإضافة `Vec` و`Box` و`String` في نواة أو Firmware بدون `std`، نستورد `extern crate alloc;` ونوفّر مخصّصًا يطبّق السمة غير الآمنة **`core::alloc::GlobalAlloc`** ووسمه بـ `#[global_allocator]`. ومنذ **Rust 1.68**، يوفّر المترجم معالج `OOM` افتراضيًا يحوّل فشل التخصيص مباشرةً إلى `#[panic_handler]` دون الحاجة لأي ميزة ليلية.

في مخصّص **`BumpAlloc`** التالي، نغلّف المخزن داخل `UnsafeCell<[u8; HEAP_SIZE]>` للتعديل الداخلي خلف `&self`، ونستخدم **`AtomicUsize`** مع عملية **`CAS` (Compare-And-Swap عبر `compare_exchange_weak`)** لحجز شرائح غير متداخلة، مع ثلاث ضمانات حاسمة:

- **منع الأنواع صفرية الحجم (`ZST` — Zero-Sized Types):** وفق عقد `GlobalAlloc::alloc` ([الدرس 7.4](../level-07-unsafe-ffi-and-miri/04-custom-allocators-and-miri.md))، تمرير `layout.size() == 0` هو **UB**؛ يلتقطه `debug_assert!(layout.size() > 0)` في التطوير.
- **حساب المحاذاة بلا فيضان (`checked_add`):** نُحاذي العنوان وفق `layout.align()` ونفحص تجاوز `HEAP_SIZE` لإعادة `ptr::null_mut()`.
- **الحفاظ على أصل المؤشّر (`Provenance`):** نشتقّ المؤشّر العائد من `base_ptr.add(offset)` لا من تحويل عدد صحيح خام:

```rust
#![no_std]
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

const HEAP_SIZE: usize = 64 * 1024;
#[repr(align(16))]
pub struct BumpAlloc {
    heap: UnsafeCell<[u8; HEAP_SIZE]>,
    next: AtomicUsize,
}
// SAFETY: التحديث الذرّي لـ `next` عبر compare_exchange_weak يمنع تداخل الكتل المخصّصة.
unsafe impl Sync for BumpAlloc {}
impl BumpAlloc {
    pub const fn new() -> Self {
        Self { heap: UnsafeCell::new([0; HEAP_SIZE]), next: AtomicUsize::new(0) }
    }
}
// SAFETY: نحاذي العنوان وفق layout.align() مع فحص الفيضان والسقف ونشتق المؤشر من base_ptr.
unsafe impl GlobalAlloc for BumpAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        debug_assert!(layout.size() > 0, "GlobalAlloc::alloc forbids ZST (UB)");
        let base_ptr = self.heap.get().cast::<u8>();
        let (base, mask) = (base_ptr as usize, layout.align() - 1);
        loop {
            let cur = self.next.load(Ordering::Relaxed);
            let Some(aligned) = base.checked_add(cur)
                .and_then(|r| r.checked_add(mask)).map(|a| a & !mask)
            else { return ptr::null_mut(); };
            let offset = aligned - base;
            let Some(new_next) = offset.checked_add(layout.size())
                .filter(|&n| n <= HEAP_SIZE)
            else { return ptr::null_mut(); };
            if self.next.compare_exchange_weak(
                cur, new_next, Ordering::AcqRel, Ordering::Relaxed
            ).is_ok() {
                // SAFETY: `offset + layout.size() <= HEAP_SIZE` والمؤشر مشتق من `base_ptr`.
                return unsafe { base_ptr.add(offset) };
            }
        }
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}
```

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

### 3. آلة الحالة المختومة في `#![no_std]`: `SecureFrame` و`PhantomData<fn() -> State>`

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

في المثال التالي تستهلك `verify(self, expected_xor)` الإطار غير الموثّق بالملكية، فلا تُتاح `payload()` إلا بعد استلام `SecureFrame<'a, Verified>`:

```rust
mod frame {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait FrameState: sealed::Sealed {}
    pub struct Unverified(());
    pub struct Verified(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Verified {}
    impl FrameState for Unverified {}
    impl FrameState for Verified {}

    pub struct SecureFrame<'a, State: FrameState> {
        payload: &'a [u8],
        _state: PhantomData<fn() -> State>,
    }
    impl<'a> SecureFrame<'a, Unverified> {
        pub const fn parse(payload: &'a [u8]) -> Self {
            Self { payload, _state: PhantomData }
        }
        pub fn verify(self, expected_xor: u8) -> Result<SecureFrame<'a, Verified>, ()> {
            let tag = self.payload.iter().fold(0u8, |acc, &b| acc ^ b);
            if tag == expected_xor {
                Ok(SecureFrame { payload: self.payload, _state: PhantomData })
            } else {
                Err(())
            }
        }
    }
    impl<'a> SecureFrame<'a, Verified> {
        pub const fn payload(&self) -> &'a [u8] { self.payload }
    }
}

use core::{marker::PhantomData, mem::size_of};
fn assert_send_sync<T: Send + Sync>() {}

let raw = [0x10u8, 0x20];
let verified = frame::SecureFrame::parse(&raw).verify(0x30).unwrap();
assert_eq!(verified.payload(), &[0x10, 0x20]);
assert_eq!(size_of::<PhantomData<fn() -> frame::Verified>>(), 0);
assert_send_sync::<frame::SecureFrame<'_, frame::Verified>>();
println!("sealed typestate ok");
// sealed typestate ok
```

---

- `core` لا تحتاج نظام تشغيل ولا `Heap`؛ `alloc` تحتاج `#[global_allocator]` (`GlobalAlloc`) فقط وتستدعي `try_reserve` لتفادي `abort` عند `OOM`؛ `std` تحتاج نظام تشغيل كامل.
- في Bare-Metal يحدّد `memory.x` حدود `Flash`/`RAM`، ويجب على كود الإقلاع نسخ `.data` وتصفير `.bss` وضبط `SP` قبل الدخول إلى `#[unsafe(no_mangle)] pub extern "C" fn _start() -> !`.
- صمّم مكتباتك بوضع مزدوج (`#![cfg_attr(not(feature = "std"), no_std)]`)، واستخدم `core::fmt::Write` و`const N: usize` أو `heapless` للذاكرة الحتمية، و`defmt` + `panic-probe` لتفادي تضخم `Flash` في التنقيح.

**المصادر:** [The Embedded Rust Book](https://docs.rust-embedded.org/book/)، [Writing an OS in Rust (Philipp Oppermann)](https://os.phil-opp.com/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF`/`PE`) وآلات البايت كود الآمنة](../level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md) | **التالي:** [10.2 العتاد، MMIO، والمقاطعات](02-mmio-volatile-and-interrupts.md) | **الدليل:** [دليل المستوى](./README.md)
