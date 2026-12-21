# 9.1 البرمجة بدون مكتبة قياسية (`#![no_std]`, `core` vs `alloc` vs `std`)

عندما تكتب نواة نظام تشغيل أو مُحمّل إقلاع (Bootloader) أو متحكمًا دقيقًا (Embedded/Bare-Metal)، لا يوجد نظام تشغيل تحته يوفر ملفات أو خيوطًا أو مخصّص Heap؛ لذلك تفصل Rust مكتبتها إلى ثلاث طبقات: **`core`** (تعمل في كل مكان بلا OS)، ثم **`alloc`** (تضيف `Vec`/`String`/`Box` إذا وفّرت `GlobalAlloc`)، ثم **`std`** (تضيف OS I/O والخيوط).

## مثال عملي

```rust
// كود يعتمد على `core` فقط (صالح للعمل في #![no_std] دون أي Heap أو OS!)
use core::fmt::{self, Write};

// مخزن كتابة ثابت الحجم على Stack بديل عن String في بيئات no_std
struct FixedBuf<const N: usize> {
    data: [u8; N],
    len: usize,
}

impl<const N: usize> FixedBuf<N> {
    const fn new() -> Self { Self { data: [0; N], len: 0 } }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.data[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> Write for FixedBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > N { return Err(fmt::Error); }
        self.data[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

fn main() {
    let mut buf = FixedBuf::<32>::new();
    write!(&mut buf, "boot: cpu={} ok", 0).unwrap(); // تنسيق نصي كامل بدون Heap!
    println!("{}", buf.as_str());
}
```

### نسخة مكتبة `#![no_std]` حقيقية (تُترجَم بـ `--crate-type lib` بلا `std`)

```rust
#![no_std]
#![forbid(unsafe_code)]

use core::fmt::{self, Write};

pub struct FixedBuf<const N: usize> {
    data: [u8; N],
    len: usize,
}

impl<const N: usize> FixedBuf<N> {
    pub const fn new() -> Self {
        Self { data: [0; N], len: 0 }
    }

    pub fn push_byte(&mut self, byte: u8) -> Result<(), ()> {
        if self.len >= N {
            return Err(());
        }
        self.data[self.len] = byte;
        self.len += 1;
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.data[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> Write for FixedBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if bytes.len() > N - self.len {
            return Err(fmt::Error);
        }
        self.data[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}
```

> **تطبيق عملي قابل للتشغيل:** جرّب وحدة `FixedBuf` الكاملة في [`src/fixed_buf.rs`](../examples/level-09-nostd/src/fixed_buf.rs) ضمن حزمة [`level-09-nostd`](../examples/level-09-nostd/) (بصفر تبعيات خارجية) عبر:
> `cargo check --manifest-path examples/Cargo.toml -p level-09-nostd` (بتفعيل `#![no_std]` الصارم) و `cargo test --manifest-path examples/Cargo.toml -p level-09-nostd`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `FixedBuf<N>` مع `core::fmt::Write` وفحص السعة بلا تخصيص Heap في [`ex-09-nostd-mmio`](../exercises/ex-09-nostd-mmio/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-nostd-mmio`.

### هيكل ملف تنفيذي Bare-Metal حقيقي (`#![no_std]` + `#![no_main]`)

```rust
// [no_std: يتطلب هدف bare-metal مثل thumbv7em-none-eabihf أو x86_64-unknown-none]
#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {} // في النواة أو المتحكم: لا يوجد OS للخروج إليه، أوقف المعالج أو أعد الإقلاع
}

// في إصدار Rust 2024 تُكتب السمة صراحةً `#[unsafe(no_mangle)]` لمنع تصادم الرموز (متوافقة منذ Rust 1.82)
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    loop {}
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ خطأ ترجمة عند استخدام `core` بميزة غير موجودة فيه (لا يوجد `core::fs` أو `core::thread`!)
use core::thread; // خطأ ترجمة E0432: unresolved import `core::thread`

fn main() { let _ = thread::current(); }
```

**لماذا يفشل؟** `core` مستقلة تمامًا عن نظام التشغيل؛ كل ما يحتاج نواة OS (`thread`, `fs`, `net`, `Instant`, `println!`) موجود في `std` فقط، وليس في `core`.

## مقارنة الطبقات الثلاث: `core` مقابل `alloc` مقابل `std`

| الطبقة | المتطلبات | ما الذي توفره؟ | أين تُستخدم؟ |
| --- | --- | --- | --- |
| **`core`** | **لا شيء** (مترجم Rust فقط) | `Option`, `Result`, `Iterator`, `Atomic*`, `Pin`, `fmt::Write`, `slice`, `ptr` | النوى (Kernels)، Bootloaders، المتحكمات، مكتبات التشفير |
| **`alloc`** | `#[global_allocator]` فقط | `Box`, `Vec`, `String`, `Arc`, `BTreeMap` | نواة نظام تشغيل بعد تهيئة Heap، أو برمجيات مدمجة (Firmware) بمخصّص ذاكرة |
| **`std`** | نظام تشغيل كامل (OS) | `fs`, `net`, `thread`, `Mutex`, `HashMap`, `println!` | تطبيقات وخوادم User-space |

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة تصميم المكتبات عالية المستوى:** اجعل مكتبتك الأساسية تدعم `#![cfg_attr(not(feature = "std"), no_std)]` واستورد من `core::` بدل `std::`؛ هكذا تعمل مكتبتك بسلاسة على خوادم Linux ومُحمّلات الإقلاع (Bootloaders) والمتحكمات الدقيقة ونوى أنظمة التشغيل معًا!
- **مكتبة `heapless`:** في بيئات `no_std` بلا مخصّص Heap، توفر حزمة `heapless` بدائل آمنة ذات سعة ثابتة على Stack (`heapless::Vec<T, N>`, `heapless::String<N>`, `heapless::spsc::Queue`).

## خطأ شائع

> **الخطأ:** الظن بأن `#![no_std]` يمنعك من التنسيق النصي (`write!`) أو `Iterator` أو `Result` أو `AtomicUsize` — أو الظن بأن `format!` يعمل داخل `core` وحدها.
> **التصحيح:** كل قوة Rust الأساسية (`Option`, `Result`, `Iterator`, `core::fmt::Write` مع `write!`, `core::sync::atomic`) موجودة داخل **`core`** وتعمل في `#![no_std]` بلا OS ولا Heap؛ أما `format!` فيُخصّص `String` على الـ Heap، لذا لا يتوفر في `core` بل يتطلب حزمة **`alloc`** (`alloc::format!`) مع مخصّص `GlobalAlloc`.

## توقّع النتيجة

لماذا يرجع `#[panic_handler]` النوع **`!`** (النوع المتباعد — Never Type)؟

```rust
fn halt_forever() -> ! {
    loop {}
}

fn main() {
    let flag = false;
    let x: u32 = if flag { halt_forever() } else { 7 }; // `!` يتوافق مع أي نوع u32!
    println!("x={x}");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`x=7`**.
النوع `!` يعني أن الدالة **لن تعود أبدًا** إلى المستدعي (تتوقف أو تدخل حلقة أبدية أو تعيد إقلاع المعالج)؛ وهو ضروري لمعالج الـ `panic` لأنه يستحيل متابعة التنفيذ بعد `panic` في بيئة `no_std`.

</details>

## تحدي

أضف إلى `FixedBuf<N>` دالتين: `fn push_slice(&mut self, bytes: &[u8]) -> Result<(), ()>` تتحقق من `bytes.len() > N - self.len` قبل أي تعديل لرفض الإدخال الزائد بـ `Err(())` دون كتابة جزئية أو فيضان، ودالة `fn clear(&mut self)` لتفريغ المخزن وإعادة استخدامه؛ ثم اختبرهما بسعة `4` عبر تعبئة جزء من المخزن ورفض شريحة زائدة مع بقاء المحتوى سليمًا، ثم التفريغ وإعادة الكتابة في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
struct FixedBuf<const N: usize> {
    data: [u8; N],
    len: usize,
}

impl<const N: usize> FixedBuf<N> {
    const fn new() -> Self { Self { data: [0; N], len: 0 } }

    fn push_slice(&mut self, bytes: &[u8]) -> Result<(), ()> {
        if bytes.len() > N - self.len {
            return Err(());
        }
        self.data[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }

    fn clear(&mut self) {
        self.len = 0;
    }

    fn as_slice(&self) -> &[u8] { &self.data[..self.len] }
}

fn main() {
    let mut b = FixedBuf::<4>::new();
    assert!(b.push_slice(&[0x10, 0x20]).is_ok());
    assert!(b.push_slice(&[0x30, 0x40, 0x50]).is_err()); // لا كتابة جزئية عند تجاوز السعة
    assert_eq!(b.as_slice(), &[0x10, 0x20]);
    b.clear();
    assert_eq!(b.as_slice(), &[]);
    assert!(b.push_slice(&[0xAA, 0xBB, 0xCC, 0xDD]).is_ok());
    assert_eq!(b.as_slice(), &[0xAA, 0xBB, 0xCC, 0xDD]);
    println!("fixed buf slice/clear ok");
}
```

</details>

---

- `core` لا تحتاج نظام تشغيل ولا Heap؛ `alloc` تحتاج مخصّصًا فقط؛ `std` تحتاج نظام تشغيل كامل.
- في `no_std` استخدم `core::fmt::Write` وهياكل ثابتة السعة (`const N: usize` أو `heapless`) بدل `String`/`Vec`.
- ملفات Bare-Metal التنفيذية تتطلب `#![no_std]` و `#![no_main]` ودالة `#[panic_handler] -> !`.

**المصادر:** The Embedded Rust Book، Writing an OS in Rust (Philipp Oppermann)، High Assurance Rust | **السابق:** [8.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF`/`PE`) وآلات البايت كود الآمنة](../level-08-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md) | **التالي:** [9.2 العتاد، MMIO، والمقاطعات](02-mmio-volatile-and-interrupts.md)
