# 10.1 البرمجة بدون مكتبة قياسية (`#![no_std]`, `core` vs `alloc` vs `std`)

عندما تكتب نواة نظام تشغيل أو مُحمّل إقلاع (Bootloader) أو متحكمًا دقيقًا (Embedded/Bare-Metal)، لا يوجد نظام تشغيل تحته يوفر ملفات أو خيوطًا أو مخصّص Heap؛ لذلك تفصل Rust مكتبتها إلى ثلاث طبقات: **`core`** (تعمل في كل مكان بلا OS)، ثم **`alloc`** (تضيف `Vec`/`String`/`Box` إذا وفّرت `GlobalAlloc`)، ثم **`std`** (تضيف OS I/O والخيوط).

**خريطة الدرس:** نبدأ بمقارنة الطبقات الثلاث (`core` مقابل `alloc` مقابل `std`) من المبادئ الأولى، ثم نبني أدوات `no_std` خطوة بخطوة (`<const N: usize>` و`const fn` ثم `core::fmt::Write`) قبل دمجها في مثال `StackLog` وهيكل الإقلاع المجرد، ثم نشرح مخطط الرابط (`Linker Script`) وتفعيل `alloc`، ونغطي الحزم مزدوجة الوضع ومجموعات `heapless` وآلة الحالة المختومة (`SecureFrame`).

## مقارنة الطبقات الثلاث: `core` مقابل `alloc` مقابل `std`

يوضح التدرّج الهرمي التالي كيف تبني كل طبقة من مكتبة Rust القياسية فوق سابقتها وما المتطلبات التي تفرضها على البيئة المستهدفة:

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

| الطبقة | المتطلبات | ما الذي توفره؟ | التعامل مع نفاد الذاكرة (OOM) | أين تُستخدم؟ |
| --- | --- | --- | --- | --- |
| **`core`** | **لا شيء** (مترجم Rust فقط) | `Option`, `Result`, `Iterator`, `Atomic*`, `Pin`, `fmt::Write`, `slice`, `ptr` | **لا يوجد Heap أصلًا** (كل الذاكرة معروفة وقت الترجمة) | النوى (Kernels)، Bootloaders، المتحكمات، مكتبات التشفير |
| **`alloc`** | `#[global_allocator]` (`GlobalAlloc`) فقط | `Box`, `Vec`, `String`, `Arc`, `BTreeMap`, `alloc::format!` | `Vec::push` يُنهي التنفيذ (`abort`/`panic`) عند OOM؛ استخدم `try_reserve` للفشل الآمن | نواة نظام تشغيل بعد تهيئة Heap، أو Firmware بمخصّص ذاكرة مخصّص |
| **`std`** | نظام تشغيل كامل (OS) | `fs`, `net`, `thread`, `Mutex`, `HashMap`, `println!` | يعيد تصدير `core` و`alloc` مع مخصّص النظام الافتراضي منذ Rust 1.32 (مثل `malloc` على Unix/Linux، و`jemalloc` اختياري عبر `#[global_allocator]`) | تطبيقات وخوادم User-space |

## بناء سجلّ بلا `Heap` من المبادئ الأولى (`#![no_std]`، `<const N>`، و `core::fmt::Write`)

قبل كتابة `StackLog` الكامل، نرى كيف تعوّض `core` غياب `String` و `Heap` عبر فكرتين متكاملتين:

### الخطوة 1: سعة ثابتة وقت الترجمة (`<const N: usize>` و `const fn`)

بدل `String` على الكومة، نثبّت سعة المصفوفة `[u8; N]` داخل النوع عبر معامل ثابت `<const N: usize>` (يولّد المترجم نسخة مخصّصة لكل `N` بـ Monomorphization)، ونُعلن `const fn new()` للتهيئة وقت الترجمة قبل الإقلاع:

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
```

### الخطوة 2: التنسيق النصي بلا `Heap` عبر `core::fmt::Write` و `#![no_std]`

تمنع السمة الداخلية `#![no_std]` ربط `std` وتبقيك على `core` وحدها (وتمنع `#![forbid(unsafe_code)]` أي كتلة `unsafe` في الحزمة كاملةً).

وحتى يعمل ماكرو `write!` دون `Heap` ولا `io::Error`، نوفّر سمة `core::fmt::Write` بتطبيق دالة واحدة هي `write_str(&mut self, s: &str) -> fmt::Result`؛ فإذا تجاوزت البايتات المساحة المتبقية `N - self.used` نعيد `Err(fmt::Error)` بأمان.

الآن نجمع `<const N: usize>` و `const fn` و `core::fmt::Write` في مخزن السجلّات الكامل:

## مثال عملي

يوضح المثال التالي مخزن سجلّات ثابت السعة على المكدّس (`StackLog<const N: usize>`) يعتمد على `core` فقط ويدعم ماكرو التنسيق `write!` دون أي تخصيص Heap أو استدعاء نظام تشغيل:

```rust
// كود يعتمد على `core` فقط (صالح للعمل في #![no_std] دون أي Heap أو OS!)
use core::fmt::{self, Write};

// مخزن سجلّات ثابت الحجم على Stack بديل عن String في بيئات no_std
struct StackLog<const N: usize> {
    buf: [u8; N],
    used: usize,
}

impl<const N: usize> StackLog<N> {
    const fn new() -> Self { Self { buf: [0; N], used: 0 } }
    fn try_as_str(&self) -> Result<&str, core::str::Utf8Error> {
        core::str::from_utf8(&self.buf[..self.used])
    }
}

impl<const N: usize> Write for StackLog<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if bytes.len() > N - self.used { return Err(fmt::Error); }
        self.buf[self.used..self.used + bytes.len()].copy_from_slice(bytes);
        self.used += bytes.len();
        Ok(())
    }
}

let mut log = StackLog::<32>::new();
write!(&mut log, "boot: cpu={} ok", 0).unwrap(); // تنسيق نصي كامل بدون Heap!
println!("{}", log.try_as_str().unwrap());
// boot: cpu=0 ok
```

### نسخة مكتبة `#![no_std]` حقيقية (تُترجَم بـ `--crate-type lib` بلا `std`)

على خلاف الملف التنفيذي المجرد، **المكتبة (`lib`) في `#![no_std]` لا تحتاج إلى `#[panic_handler]`**؛ لأنها تترك اختيار استراتيجية التعامل مع الـ `panic` للتطبيق النهائي الذي يربطها. وبما أننا نستورد `core::fmt::Write` فقط ونُفعّل `#[forbid(unsafe_code)]`، تترجَم هذه الوحدة نفسها مباشرةً على متحكم دقيق أو داخل نواة دون سطر واحد من `std`:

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
> `cargo check --manifest-path examples/Cargo.toml -p level-10-nostd` (بتفعيل `#![no_std]` الصارم) و `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `FixedBuf<N>` (بعقد UTF-8 صريح عبر `try_as_str`) و`FixedStr<N>` مع `core::fmt::Write` و`BufFull` بلا Heap في [`ex-10-nostd-mmio` (`fixed_buf.rs`)](../exercises/ex-10-nostd-mmio/src/fixed_buf.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

### هيكل ملف تنفيذي Bare-Metal حقيقي (`#![no_std]` + `#![no_main]`)

في الملف التنفيذي المجرد لا يوجد نظام تشغيل يستدعي `main()`؛ لذا نُلغي نقطة الدخول القياسية بـ **`#![no_main]`**، ونعرّف **`#[panic_handler]`** بنوع الإرجاع المتباعد **`-> !`** (لا يعود أبدًا ويتحول ضمنيًا لأي نوع)، ثم نصدّر `_start` عبر **`#[unsafe(no_mangle)]`** و **`extern "C"`** (صياغة Rust 2024 لمنع تصادم الرموز وتشويه الاسم عند الرابط):

```rust
// [no_std: يتطلب هدف bare-metal مثل thumbv7em-none-eabihf أو x86_64-unknown-none]
#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {} // في النواة أو المتحكم: لا يوجد OS للخروج إليه، أوقف المعالج أو أعد الإقلاع
}

// في إصدار Rust 2024 تُكتب السمة صراحةً `#[unsafe(no_mangle)]` لمنع تصادم الرموز
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    loop {}
}
```

### خطأ قريب (Near-Miss)

لأن مكتبة `core` مستقلة تمامًا عن نظام التشغيل، يرفض المترجم استيراد أي وحدة تعتمد على النواة مثل `core::thread` أو `core::fs` مباشرةً وقت الترجمة:

```rust
// ❌ خطأ ترجمة عند استخدام `core` بميزة غير موجودة فيه (لا يوجد `core::fs` أو `core::thread`!)
use core::thread; // خطأ ترجمة E0432: unresolved import `core::thread`

let _ = thread::current();
```

**لماذا يفشل؟** `core` مستقلة تمامًا عن نظام التشغيل؛ كل ما يحتاج نواة OS (`thread`, `fs`, `net`, `Instant`, `println!`) موجود في `std` فقط، وليس في `core`.

## الإقلاع المجرد ومخطط الرابط (`Bare-Metal Boot & Linker Script`)

في تطبيق `std` عادي، يُحمّل نظام التشغيل ملف `ELF` في الذاكرة ويهيّئ المكدّس ويستدعي `crt0` قبل `main()`. أما على عتاد مجرد (Bare-Metal) عند تشغيل الطاقة (**Power-On Reset**)، فلا يوجد محمّل نظام تشغيل.

في متحكمات **ARM Cortex-M** يقرأ العتاد جدول المتجهات مباشرةً من **`Flash` (ROM)** ليهيّئ مؤشّر المكدّس (**`SP`**) عند أعلى عنوان في **`RAM`** ثم يقفز إلى معالج الإقلاع (**Reset Handler**)، بينما تُهيّئ معماريات `x86_64` و`AArch64` و`RISC-V` سجل `SP` برمجيًا في كود التجميع الابتدائي أو الـ Firmware قبل تجهيز أقسام الذاكرة التالية:

| القسم (Section) | موقعه في الثنائي (`LMA`) | موقعه وقت التشغيل (`VMA`) | ما الذي يحويه؟ | ماذا يفعل كود الإقلاع قبل `_start`؟ |
| --- | --- | --- | --- | --- |
| **`.text`** | `Flash` | `Flash` | تعليمات المعالج القابلة للتنفيذ وجدول المتجهات | يُنفَّذ مباشرةً من Flash (XiP — Execute in Place) دون نسخ |
| **`.rodata`** | `Flash` | `Flash` | الثوابت النصية وجداول البحث (`static` غير القابلة للتعديل) | يُقرأ مباشرةً من Flash لتوفير RAM الثمينة |
| **`.data`** | `Flash` | **`RAM`** | المتغيرات الساكنة المهيّأة بقيمة غير صفرية (`static mut X: u32 = 42`) | **ينسخها** من `Flash` إلى `RAM` بايتًا ببايت قبل أول سطر Rust |
| **`.bss`** | لا يشغل مساحة في `Flash` | **`RAM`** | المتغيرات الساكنة القابلة للتعديل أو ذات التعديل الداخلي المهيّأة بصفر (`static mut BUF: [u8; 4096] = [0; 4096]` أو `static COUNTER: AtomicUsize = AtomicUsize::new(0)`) | **يصفّرها** بالكامل في `RAM` قبل `_start` (وإلا حوت قمامة عشوائية!) |
| **المكدّس (`Stack`)** | — | أعلى **`RAM`** (ينمو للأسفل) | إطارات الدوال والمتغيرات المحلية مثل `StackLog<N>` | يضبط سجل `SP` على `_stack_start`؛ تجاوزه يصطدم بـ `.bss`/`.data` |

> **تنبيه ELF مهم:** المتغيّر الساكن غير القابل للتعديل والمُهيّأ بصفر **دون تعديل داخلي** (مثل `static BUF: [u8; 4096] = [0; 4096]`) يضعه `rustc` في قسم **`.rodata`** (`PROGBITS` في `Flash`) لا في **`.bss`** (`NOBITS` في `RAM`)؛ ولا ينتقل إلى `.bss` إلا إذا كان `static mut` أو يحوي `UnsafeCell` (مثل `Atomic*`).

> **تشبيه وحدوده:** ملف الرابط (`memory.x` + `link.x`) كمخطط طابقين: `Flash` خزانة صخرية تحفظ التعليمات بعد انقطاع الكهرباء، و`RAM` طاولة عمل سريعة تُمسح عند انقطاع الطاقة. **أين ينكسر التشبيه؟** دون **MPU** لا توجد جدران بين المكدّس و`.bss`: فيضان المكدّس يكتب صامتًا فوق `.bss`، لذا تقلب أدوات مثل `flip-link` التخطيط وتضع المكدّس أسفل RAM ليُنتج الفيضان `HardFault` فوريًا.

في منظومة ARM Cortex-M (`cortex-m-rt`)، تكتب ملف **`memory.x`** يخبر الرابط بحدود الذاكرة الفيزيائية للشريحة:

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

الخطوة الحرجة أمنيًا: إغفال نسخ `.data` أو تصفير `.bss` في كود الإقلاع المخصّص يعني دخول `_start` بقيم ذاكرة غير مهيّأة (**UB صامت**) تكسر جميع ثوابت Rust قبل تنفيذ سطر واحد. يوضح معالج الإقلاع (**Reset Handler**) التالي كيفية استيراد رموز الرابط عبر `unsafe extern "C"` واستخدام معاملَي الاستعارة الخام في Rust 2024 (`&raw const` و `&raw mut`) لنسخ `.data` وتصفير `.bss` دون إنشاء أي مرجع Rust (`&T` أو `&mut T`) لذاكرة غير مهيّأة:

```rust
// [no_std: معالج إقلاع Bare-Metal ينسخ .data من Flash إلى RAM ويصفّر .bss قبل _start]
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

**قاعدة أصل المؤشر (`Pointer Provenance`) وعلامات الرابط في كود الإقلاع:**

- **لماذا نُعلن `static _sidata: u8` دون قراءتها كقيمة `u8` أبدًا؟** رموز الرابط (`_sidata`, `_sdata`, `_edata`, `_sbss`, `_ebss`) هي **علامات عناوين (Address Markers)** يُصدّرها ملف الرابط وليست متغيرات `u8` فعلية؛ لذلك لا تُستخدم داخل `unsafe` إلا لأخذ مؤشّرها الخام عبر `&raw const`/`&raw mut`، وقراءتها كقيمة `u8` خطأ منطقي (خصوصًا `_edata` و`_ebss` اللذين يشيران إلى أول بايت *بعد* نهاية القسم).
- **أصل المؤشر (`Provenance`):** استدعاء `pointer::offset_from` بين رمزَي رابط منفصلين (`_edata`/`_sdata` أو `_ebss`/`_sbss`) هو **UB** لأن نموذج ذاكرة Rust يشترط انتماء المؤشرين للكائن نفسه؛ كما أن `copy_nonoverlapping`/`write_bytes` خارج حدود `static u8` تخالف أصل المؤشر. لذلك تهيّئ حزم الإنتاج مثل **`cortex-m-rt` (`>= 0.7`)** قسمَي `.data` و`.bss` عبر **`core::arch::asm!`** قبل دخول أي كود Rust.

## تفعيل `alloc` في بيئة `#![no_std]` وضبط نفاد الذاكرة (OOM)

لإضافة `Vec` و `Box` و `String` في نواة أو Firmware بدون `std`، تحتاج خطوتين: استيراد `extern crate alloc;` وتوفير مخصّص عام يطبّق السمة غير الآمنة `core::alloc::GlobalAlloc` ووسمه بـ `#[global_allocator]`. ومنذ **Rust 1.68**، لم تعد حزم `#![no_std]` بحاجة إلى السمة الليلية `#![feature(alloc_error_handler)]`؛ إذ يوفّر المترجم معالج أخطاء تخصيص افتراضيًا مستقرًا يحوّل فشل التخصيص (OOM) مباشرةً إلى `#[panic_handler]` الخاص بحزمتك.

لنبني مخصّص **`BumpAlloc`** ذرّيًا خطوة بخطوة، ونرى كيف يحافظ كل جزء على ثوابت الذاكرة:

### المرحلة 1: حجز المخزن الساكن وتفعيل التعديل الداخلي الآمن (`UnsafeCell` + `AtomicUsize`)

المخصّص العام يُستدعى عبر مرجع مشترك `&self` من أي خيط أو مقاطعة، لذا نغلّف مصفوفة البايتات داخل **`UnsafeCell<[u8; HEAP_SIZE]>`** للسماح بالكتابة خلف `&self`، ونستخدم مؤشّر إزاحة ذرّي **`AtomicUsize`** يحجز لكل مستدعٍ شريحةً غير متداخلة، مع محاذاة الهيكل بـ **`#[repr(align(16))]`**:

```rust
// [no_std: المرحلة 1 — تعريف هيكل BumpAlloc الساكن ومخزن Heap المحاذى]
#![no_std]

use core::cell::UnsafeCell;
use core::sync::atomic::AtomicUsize;

const HEAP_SIZE: usize = 64 * 1024;

#[repr(align(16))]
pub struct BumpAlloc {
    heap: UnsafeCell<[u8; HEAP_SIZE]>,
    next: AtomicUsize,
}

// SAFETY: التحديث الذرّي لـ `next` عبر compare_exchange_weak يمنع تداخل الكتل المخصّصة بين الخيوط أو المقاطعات.
unsafe impl Sync for BumpAlloc {}

impl BumpAlloc {
    pub const fn new() -> Self {
        Self {
            heap: UnsafeCell::new([0; HEAP_SIZE]),
            next: AtomicUsize::new(0),
        }
    }
}
```

### المرحلة 2: تنفيذ `GlobalAlloc` مع المحاذاة وفحص الفيضان وأصل المؤشر (`Provenance`)

قبل كتابة جسم `alloc(&self, layout)`، ثبّت هذه القواعد الثلاث التي تمنع الـ UB والفيضان في المخصّصات الذرّية:

- **منع الأحجام الصفرية (`ZST`):** يلتقط `debug_assert!(layout.size() > 0)` أي خرق لعقد `GlobalAlloc::alloc` وقت التطوير بلا كلفة في الإصدار.
- **حساب المحاذاة بلا فيضان (`checked_add`):** نُحاذي العنوان وفق `layout.align()` ونجمع `layout.size()` بحساب مفحوص، ونعيد `null_mut()` فور تجاوز `HEAP_SIZE`.
- **الحفاظ على أصل المؤشّر (`Provenance`):** نشتقّ المؤشّر العائد عبر `base_ptr.add(offset)` من `self.heap.get()` لا بتحويل عدد صحيح خام إلى مؤشّر.

#### 2أ) حساب الإزاحة المحاذاة بلا فيضان (`align_up_checked`)

قبل كتابة حلقة `CAS` الذرّية، نعزل حساب المحاذاة وفحص سقف `HEAP_SIZE` في دالة نقية تستخدم `checked_add` لتفادي أي التفاف عددي عند طلبات ضخمة:

```rust
fn align_up_checked(base: usize, cur: usize, size: usize, align: usize, cap: usize) -> Option<(usize, usize)> {
    let mask = align - 1; // align مضمون كقوة للعدد 2
    let aligned = base.checked_add(cur)?.checked_add(mask)? & !mask;
    let offset = aligned - base;
    let new_next = offset.checked_add(size)?;
    (new_next <= cap).then_some((offset, new_next))
}

assert_eq!(align_up_checked(0x1000, 3, 8, 8, 64), Some((8, 16)));
assert_eq!(align_up_checked(0x1000, 60, 8, 8, 64), None);
```

#### 2ب) تنفيذ `GlobalAlloc` الذرّي عبر `compare_exchange_weak` وأصل المؤشّر

الآن نربط هذا الحساب داخل `BumpAlloc` في `#![no_std]` مع `compare_exchange_weak(Ordering::AcqRel, Ordering::Relaxed)` واشتقاق المؤشّر العائد من `base_ptr.add(offset)` لحفظ `Provenance`:

```rust
// [no_std: المرحلة 2 — تنفيذ GlobalAlloc::alloc و dealloc بالمحاذاة وفحص OOM]
#![no_std]

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

const HEAP_SIZE: usize = 64 * 1024;

#[repr(align(16))]
struct BumpAlloc { heap: UnsafeCell<[u8; HEAP_SIZE]>, next: AtomicUsize }

// SAFETY: الحجز الذرّي عبر compare_exchange_weak يمنع أي تداخل بين المتزامنين.
unsafe impl Sync for BumpAlloc {}

// SAFETY: نُحاذي العنوان وفق layout.align() مع فحص الفيضان والسقف، ونشتق المؤشر من base_ptr للحفاظ على أصل المؤشر.
unsafe impl GlobalAlloc for BumpAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        debug_assert!(layout.size() > 0, "GlobalAlloc::alloc forbids zero-sized layouts (UB)");
        let base_ptr = self.heap.get().cast::<u8>();
        let (base, mask) = (base_ptr as usize, layout.align() - 1);
        loop {
            let cur = self.next.load(Ordering::Relaxed);
            let Some(aligned) = base.checked_add(cur).and_then(|r| r.checked_add(mask)).map(|a| a & !mask) else {
                return ptr::null_mut();
            };
            let offset = aligned - base;
            let Some(new_next) = offset.checked_add(layout.size()).filter(|&n| n <= HEAP_SIZE) else {
                return ptr::null_mut(); // OOM: يتعامل معه try_reserve أو معالج OOM الافتراضي
            };
            if self.next.compare_exchange_weak(cur, new_next, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                // SAFETY: `offset + layout.size() <= HEAP_SIZE` محقّق أعلاه، والمؤشر مشتق من `base_ptr` بمحاذاة `layout.align()`.
                return unsafe { base_ptr.add(offset) };
            }
        }
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}
```

### المرحلة 3: تسجيل المخصّص العام والتخصيص القابل للاسترداد (`try_reserve`)

بعد اكتمال تنفيذ `GlobalAlloc`، تبقى ثلاث خطوات عملية لربط `alloc` في الأنظمة الحرجة بأمان:

- **تسجيل المخصّص العام:** تُربط نسخة ساكنة واحدة من `BumpAlloc` بسمة `#[global_allocator]` في جذر الحزمة التنفيذية.
- **تفعيل `extern crate alloc;`:** يتيح استيراد `Vec` و `Box` دون جلب نظام التشغيل (`std`).
- **التعافي من نفاد الذاكرة (`try_reserve`):** نتحقّق من توفّر السعة قبل الإضافة لالتقاط `TryReserveError` كـ `Result` بدل إسقاط النظام بـ `abort` فوري.

```rust
// [no_std: المرحلة 3 — ربط #[global_allocator] واستخدام try_reserve ضد OOM]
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

> **تنبيه عقد `GlobalAlloc::alloc` (الحجم الصفري = UB):** وفق عقد `GlobalAlloc` ([الدرس 7.4](../level-07-unsafe-ffi-and-miri/04-custom-allocators-and-miri.md))، تمرير `Layout` بحجم `0` إلى `alloc` هو **UB**؛ يجب على المستدعي (`Vec`/`Box`) معالجة `ZST` عبر `NonNull::dangling()` دون استدعاء المخصّص. يلتقط `debug_assert!(layout.size() > 0)` هذا الخرق في التطوير بلا كلفة في الإصدار.

## تصميم حزمة مزدوجة الوضع (`#![cfg_attr(not(feature = "std"), no_std)]`)

قاعدة تصميم المكتبات عالية المستوى في Rust: **اكتب مكتبتك بـ `core` افتراضيًا واجعل `std` و `alloc` ميزات اختيارية (`Feature Flags`)** عبر السمة الداخلية `#![cfg_attr(not(feature = "std"), no_std)]` على جذر الحزمة، فيُترجَم `lib.rs` نفسه نقيًا على متحكم دقيق ويُختبر بالكامل على Linux بـ `cargo test`:

```rust
// [خارجي: بنية lib.rs في حزمة تدعم no_std و alloc و std معًا]
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;

// استورد دائمًا من `core::` لا `std::` حتى ينجح البناء عند تعطيل ميزة std
use core::fmt;

pub fn write_tag(out: &mut impl fmt::Write, tag: &str) -> fmt::Result {
    out.write_str(tag)
}
```

وفي `Cargo.toml` الخاص بالحزمة:

```toml
[features]
default = ["std"]
std = ["alloc"] # تفعيل std يفعّل alloc تلقائيًا
alloc = []      # يسمح بـ Vec/String في بيئات no_std التي تملك GlobalAlloc
```

- **التحقق في CI:** اختبر دائمًا `cargo check --no-default-features` (لإثبات نقاء `core` فقط)، ثم `cargo check --no-default-features --features alloc`، ثم `cargo test` (بـ `std` على الحاسوب المضيف).
- **نمط `#![cfg_attr(not(test), no_std)]`:** لاحظ أن حزمتَي [`examples/level-10-nostd`](../examples/level-10-nostd/src/lib.rs) و[`exercises/ex-10-nostd-mmio`](../exercises/ex-10-nostd-mmio/src/lib.rs) تستخدمانه لتبقى المكتبة `no_std` صافية أثناء `cargo check` مع إتاحة مُشغّل الاختبارات على المضيف أثناء `cargo test`.

## استراتيجيات `panic` ومجموعات `heapless` في الأنظمة المدمجة

عند وقوع خطأ غير قابل للاسترداد (`unwrap()` على `None` أو تجاوز فهرس)، يجب أن يقرر معالج `#[panic_handler]` مصير المعالج، مع مراعاة **حجم Flash** (تضمين آلية `core::fmt` لرسائل الـ panic وحدها قد يضيف 10–30 KiB إلى الثنائي!):

| الاستراتيجية / الحزمة | السلوك عند الـ `panic` | الكلفة على `Flash` | متى تختارها؟ |
| --- | --- | --- | --- |
| **`panic-halt`** | يدخل حلقة أبدية (`loop {}`) مع إبقاء حالة السجلات للمنقّح | **ضئيلة جدًا** (بضعة بايتات) | اختبارات أولية أو إيقاف فوري بانتظار المنقّح (`GDB`/`probe-rs`) |
| **`panic-probe` + `defmt`** | يرسل معرّف الرسالة المضغوطة عبر قناة **RTT/SWD** ويُنسّق النص على الحاسوب المضيف (`Deferred Formatting`) | **منخفضة جدًا** (لا يضمّن `core::fmt` في Flash!) | التطوير والتنقيح الاحترافي على المتحكمات الدقيقة |
| **`panic-reset`** / Watchdog | يسجّل سبب العطل في سجل RAM محفوظ ويعيد تشغيل الشريحة عتاديًا | ضئيلة | الإنتاج الميداني (أنظمة لا يراقبها بشر لمنع التجمّد الدائم) |

- **مكتبة `heapless`:** في بيئات `no_std` بلا مخصّص Heap، توفر حزمة `heapless` هياكل بيانات حتمية ذات سعة ثابتة على المكدّس أو في `.bss` (`heapless::Vec<T, N>`, `heapless::String<N>`, `heapless::spsc::Queue<T, N>`)؛ تعيد `Err(...)` صراحةً عند الامتلاء بدل `abort` وتضمن **صفر تجزئة ذاكرة (Zero Fragmentation)** وزمن تنفيذ حتميًا ($O(1)$).

## آلة الحالة المختومة في `#![no_std]`: `SecureFrame` و`PhantomData<fn() -> State>`

يمنع نمط **آلة الحالة المختومة (`Sealed-Trait Typestate`)** قراءة حمولة إطار غير موثّق وقت الترجمة بكلفة **0 بايت** في الذاكرة ودون `std` أو `unsafe`، كما في [`SecureFrame<'a, State>`](../examples/level-10-nostd/src/frame.rs).

يرتكز التصميم على ركيزتين متكاملتين داخل `core` فقط:

- **ختم السمة (`mod sealed { pub trait Sealed {} }`):** تورّث السمة العامة `pub trait FrameState: sealed::Sealed {}` من سمة داخلية داخل وحدة خاصة `mod sealed`؛ فيستطيع المستدعي الخارجي استخدام `FrameState` كقيد نوع، لكنه يعجز عن كتابة `impl FrameState for ForgedState {}` لتزوير حالة جديدة.
- **حالات صفرية مغلقة البناء (`pub struct Unverified(());` و`pub struct Verified(());`):** الحقل الخاص `()` يمنع أي حزمة خارجية من إنشاء قيمة حالة مباشرةً، بينما يبقى حجمها `0` بايت (`ZST`) فلا تضيف أي بايت إلى `SecureFrame`.
- **لماذا `PhantomData<fn() -> State>` بدل `PhantomData<State>`؟** يفصل مؤشّر الدالة `fn() -> State` علامة الحالة عن الملكية (`Drop`) ويحفظ حيادية `Send`/`Sync` تلقائيًا؛ وإذا احتجت أيضًا عدم تغيّر صارم (**Invariance**) مع حالات تحمل أعمارًا فاستخدم `PhantomData<fn(State) -> State>`.

| الخاصية | `PhantomData<State>` | `PhantomData<fn() -> State>` |
| --- | --- | --- |
| **الحجم في الذاكرة** | `0` بايت (`ZST`) | `0` بايت (`ZST`) |
| **الملكية وفحص `Drop` (`dropck`)** | يعامل النوع كأنه **يملك** `State` وقد يفعّل قيود `Drop` | **لا ملكية ولا `dropck`** — علامة نوع خالصة |
| **السمات التلقائية (`Send`/`Sync`)** | يسرّب `!Send`/`!Sync` إذا كان `State` غير آمن بين الخيوط | **محايد دائمًا** لأن مؤشّر الدالة `fn() -> State` هو `Send + Sync` دومًا |
| **التباين (`Variance`)** | متغيّر طرديًا (`Covariant`) مع `State` | متغيّر طرديًا (واستخدم `fn(State) -> State` عند الحاجة إلى **Invariance** صارمة) |

### 1. ختم السمة والحالات الصفرية (`mod sealed` و`PhantomData<fn() -> State>`)

نبدأ بتعريف وحدة `mod frame` التي تختم سمة `FrameState` بـ `mod sealed` وتغلق بنّاءَي `Unverified(())` و`Verified(())`، ثم نتحقّق أن حجم علامة الحالة صفر بايت وأن `SecureFrame` يحتفظ بـ `Send + Sync`:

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
        pub const fn parse(payload: &'a [u8]) -> Self { Self { payload, _state: PhantomData } }
        pub const fn len(&self) -> usize { self.payload.len() }
    }
}

use core::{marker::PhantomData, mem::size_of};
fn assert_send_sync<T: Send + Sync>() {}

let raw = frame::SecureFrame::parse(&[0x10u8, 0x20]);
assert_eq!(raw.len(), 2);
assert_eq!(size_of::<PhantomData<fn() -> frame::Verified>>(), 0);
assert_eq!(size_of::<frame::Verified>(), 0);
assert_send_sync::<frame::SecureFrame<'_, frame::Verified>>();
```

### 2. انتقال الحالة باستهلاك الملكية (`parse` ← `verify` ← `payload`)

لأن `verify(self, expected_xor)` تستهلك `SecureFrame<'a, Unverified>` بالملكية، لا يمكن إعادة استخدام الإطار غير الموثّق بعد التحقق، ولا تتاح `payload()` إلا بعد استلام `SecureFrame<'a, Verified>` (كما في [`examples/level-10-nostd/src/frame.rs`](../examples/level-10-nostd/src/frame.rs)):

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
        pub const fn parse(payload: &'a [u8]) -> Self { Self { payload, _state: PhantomData } }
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

let raw = [0x10u8, 0x20];
let verified = frame::SecureFrame::parse(&raw).verify(0x30).unwrap();
assert_eq!(verified.payload(), &[0x10, 0x20]);
println!("sealed typestate ok");
// sealed typestate ok
```

> **لماذا لا تكفي سمة عامة بلا `mod sealed`؟** لو كانت `FrameState` مفتوحة لأمكن لحزمة خارجية تعريف `struct Fake; impl FrameState for Fake {}`، وبتنفيذ `payload()` على `SecureFrame<'a, Verified>` فقط مع حقل خاص `Verified(())` يصبح الطريق الوحيد للوصول إلى الحمولة هو المرور عبر `verify()`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نتحقق من `bytes.len() > N - self.used` بدل `self.used + bytes.len() > N`؟**
  - **ثابت الشرائح في Rust:** لا يمكن لأي شريحة صالحة أن يتجاوز طولها `isize::MAX` (لذا لا يتجاوز `self.used + bytes.len()` القيمة `usize::MAX - 1` لشريحتين صالحتين).
  - **النمط الدفاعي ضد Overflow:** تبقى صيغة `bytes.len() > N - self.used` آمنة من الالتفاف حتى مع أطوال `usize` غير موثوقة قادمة من محلّلات بروتوكولات أو FFI، بينما يضمن الثابت `self.used <= N` استحالة Underflow — وهو النهج نفسه في [`examples/level-10-nostd/src/fixed_buf.rs`](../examples/level-10-nostd/src/fixed_buf.rs) و[`exercises/ex-10-nostd-mmio/src/fixed_buf.rs`](../exercises/ex-10-nostd-mmio/src/fixed_buf.rs).
- **عزل `unsafe` والتصفير المقاوم لـ DSE (`stack-buf-primitives`):** تُعيد حزمة `level-10-nostd` تصدير `FixedBuf` و`FixedStr` من الميكرو-كريت الصفري التبعيات `stack-buf-primitives`؛ حيث يمسح `volatile_zeroize` (`write_volatile` + `compiler_fence(Ordering::SeqCst)`) كامل `[0..N]` لمنع حذف المخازن الميتة (DSE)، وتعمل `FixedStr::as_str` بزمن $O(1)$ بلا `panic!` عبر حدّ `unsafe` واحد مدقّق بـ Miri مع إبقاء `fixed_buf.rs` تحت `#[forbid(unsafe_code)]`.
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

- `core` لا تحتاج نظام تشغيل ولا Heap؛ `alloc` تحتاج `#[global_allocator]` (`GlobalAlloc`) فقط وتستدعي `try_reserve` لتفادي `abort` عند OOM؛ `std` تحتاج نظام تشغيل كامل.
- في Bare-Metal يحدّد `memory.x` حدود `Flash`/`RAM`، ويجب على كود الإقلاع نسخ `.data` وتصفير `.bss` وضبط `SP` قبل الدخول إلى `#[unsafe(no_mangle)] pub extern "C" fn _start() -> !`.
- صمّم مكتباتك بوضع مزدوج (`#![cfg_attr(not(feature = "std"), no_std)]`)، واستخدم `core::fmt::Write` و`const N: usize` أو `heapless` للذاكرة الحتمية، و`defmt` + `panic-probe` لتفادي تضخم Flash في التنقيح.

**المصادر:** [The Embedded Rust Book](https://docs.rust-embedded.org/book/)، [Writing an OS in Rust (Philipp Oppermann)](https://os.phil-opp.com/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF`/`PE`) وآلات البايت كود الآمنة](../level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md) | **التالي:** [10.2 العتاد، MMIO، والمقاطعات](02-mmio-volatile-and-interrupts.md) | **الدليل:** [دليل المستوى](./README.md)
