# 7.3 التكامل مع C و ABI (`extern "C"`, `#[repr(C)]`, `CStr`, `catch_unwind`)

للتخاطب الثنائي الآمن مع مكتبات C (أو تصدير دوال Rust إلى C/Python/Go)، يجب توحيد **تخطيط البيانات (`#[repr(C)]`)** و**اتفاقية الاستدعاء (`extern "C"`)** وتحويل النصوص عبر **`CStr`/`CString`**، مع التقاط **`panic!`** بـ **`catch_unwind`** لأن تفريغ الذعر عبر `extern "C"` يجهض العملية (وتفريغ C الأجنبي يسبّب **سلوكًا غير معرّفًا (`UB`)**).

**خريطة الدرس:** برنامج عملي قصير يمرّر هيكل `#[repr(C)]` ونص `CStr` ← الفروق الثنائية بين Rust وC ← ترجمة وربط ملف C حقيقي عبر `build.rs` ومقارنة `#[repr(C)]` ← `CString`/`CStr` و`unsafe extern "C"` ← مثال عملي مع فحص `null` و`catch_unwind` ← ملحق التحصين (`#[repr(transparent)]` و`for<'a>` و`bindgen`/`cbindgen` والأفخاخ الخمسة).

## برنامجك الأول: هيكل `#[repr(C)]` ورحلة ذهاب وإياب مع `CStr`

**المشكلة:** يعيد مترجم Rust ترتيب حقول الهياكل ولا ينهي النصوص بالبايت الصفري `\0`، ما يفسد تبادل البيانات الثنائية مع مكتبات C.

**التشبيه:** فكّر في `#[repr(C)]` و`CStr` كـ **استمارة شحن دولية موحّدة الخانات ومختومة بعلامة نهاية واضحة (`\0`)**: تضمن أن الطرف الآخر يقرأ كل حقل في موضعه الدقيق، ويتوقف التشبيه عند الترميز لأن `CStr` يضمن النهاية الصفرية فقط بينما يتحقق `.to_str()` لاحقًا من صلاحية `UTF-8`.

```rust
use std::ffi::{CStr, c_char, c_int};
#[repr(C)]
struct PacketMeta {
    status: c_int,
    tag_ptr: *const c_char,
}
fn main() {
    let raw_bytes = b"rust-ffi\0";
    let meta = PacketMeta { status: 0, tag_ptr: raw_bytes.as_ptr().cast::<c_char>() };
    // SAFETY: `raw_bytes` حيّة وتنتهي ببايت NUL صالح طوال القراءة.
    let text = unsafe { CStr::from_ptr(meta.tag_ptr) }.to_str().unwrap();
    println!("status={}, text={text}", meta.status);
    // status=0, text=rust-ffi
}
```

**شرح خطوةً بخطوة:**
1. تثبّت السمة `#[repr(C)]` ترتيب حقلَي `status` و`tag_ptr` وفق تخطيط C باستخدام أنواع `std::ffi` المحمولة (`c_int` و`c_char`).
2. ننهي البايتات صراحةً ببايت الصفر `\0` ثم نلفّ المؤشّر عبر `CStr::from_ptr` داخل `unsafe` موثّق.
3. يحوّل `.to_str()` النص إلى `&str` صالح وتُطبع النتيجة `status=0, text=rust-ffi`؛ والآن نفصّل كل لبنة من لبنات الواجهة الثنائية (`ABI`) على حدة.

---

## 1. أين تختلف Rust عن C على مستوى الـ ABI؟

**الواجهة الثنائية للتطبيق (`ABI`)** تحدّد ترتيب الحقول في الذاكرة وكيفية تمرير الوسائط في السجلات ومعالجة الأخطاء. قبل كتابة أي حدود **FFI** (واجهة الدوال الأجنبية)، ميّز أربع فجوات أساسية:

| في Rust | المكافئ الآمن عبر FFI | الخطر عند الخلط |
| --- | --- | --- |
| `&str` / `String` (طول صريح، بلا `\0`) | **`CStr`** (مستعار) / **`CString`** (مملوك، ينتهي بـ `\0`) | تمرير `&str.as_ptr()` لـ C يقرأ خارج الحدود لغياب `\0` |
| `struct` عادي | **`#[repr(C)] struct`** | Rust يعيد ترتيب الحقول لتقليل الحشو فيفسد التوافق |
| `Result<T, E>` | كود خطأ `c_int` + مؤشّر مخرج `out: *mut T` | تخطيط `Result` غير مضمون في C ABI |
| `panic!` | **`catch_unwind`** أو `extern "C-unwind"` | تفريغ `panic!` عبر `extern "C"` يجهض العملية، وتفريغ C الأجنبي **UB** |

> **تحذير إنتاجي (`panic = "abort"`):** إذا بُنيت المكتبة بـ `panic = "abort"` فلن يلتقط `catch_unwind` الذعر بل ستُجهض عملية المضيف فورًا؛ تجنّب إطلاق `panic!` في حدود FFI باستخدام `checked_add`/`checked_div` وإرجاع كود خطأ صريح.

---

## 2. ترجمة وربط ملف C حقيقي عبر `build.rs` ومقارنة تخطيط `#[repr(C)]`

**المشكلة:** كيف يترجم Cargo ملف `.c` حقيقيًا ويربطه ببرنامج Rust، وكيف نتحقّق عمليًا أن تخطيط `#[repr(C)]` يطابق `sizeof` و`offsetof` في مترجم C بينما يختلف تخطيط Rust الافتراضي؟

**التشبيه:** ملف **`build.rs`** يعمل كـ **ورشة تجهيز قبل التجميع**: يستدعي مترجم C (`gcc`/`clang`) عبر حزمة `cc` لبناء مكتبة ساكنة (`libffi_demo.a`) ويخبر الرابط بربطها تلقائيًا؛ ويتوقف التشبيه هنا لأن أي اختلاف في ترتيب الحقول أو حشو المحاذاة بين `.h` وRust يسبّب قراءة بايتات خاطئة (**UB فوري**) دون أي تحذير من الرابط.

في [`csrc/ffi_demo.c`](../examples/level-07-unsafe-miri/csrc/ffi_demo.c) نعرّف هيكل C حقيقيًا ودوال تعيد الحجم والإزاحات وتقرأ الحقول الممرَّرة من Rust:

```c
#include "ffi_demo.h"

size_t c_frame_header_size(void) { return sizeof(CFrameHeader); }
size_t c_frame_header_offset_length(void) { return offsetof(CFrameHeader, length); }
size_t c_frame_header_offset_flags(void) { return offsetof(CFrameHeader, flags); }

int32_t c_frame_header_checksum(const CFrameHeader *hdr) {
    if (hdr == NULL) return -1;
    uint32_t acc = (uint32_t)hdr->tag + hdr->length + (uint32_t)hdr->flags;
    return (int32_t)(acc & 0x7FFFFFFFu);
}
```

ثم نترجمه ونربطه تلقائيًا داخل [`build.rs`](../examples/level-07-unsafe-miri/build.rs) عبر حزمة البناء (cc):

```rust
// [أداة: ملف build.rs في examples/level-07-unsafe-miri/build.rs — يُنفّذه Cargo تلقائيًا]
fn main() {
    println!("cargo::rerun-if-changed=csrc/ffi_demo.c");
    println!("cargo::rerun-if-changed=csrc/ffi_demo.h");
    cc::Build::new()
        .file("csrc/ffi_demo.c")
        .include("csrc")
        .warnings(true)
        .warnings_into_errors(true)
        .compile("ffi_demo");
}
```

**شرح خطوةً بخطوة:**
1. تُبلّغ توجيهات `cargo::rerun-if-changed` أداة Cargo بألّا تعيد ترجمة ملف C إلا عند تعديل `csrc/ffi_demo.c` أو الترويسة `csrc/ffi_demo.h`.
2. يترجم `cc::Build` الملف مع تحويل التحذيرات إلى أخطاء (`warnings_into_errors(true)`) ويربط المكتبة الثابتة `ffi_demo` تلقائيًا بحزمة Rust.

**لماذا `#[repr(C)]` إلزامي هنا؟** قارن حجم وإزاحات نفس الحقول الثلاثة (`u8`، `u32`، `u16`) بين `#[repr(C)]` وتخطيط Rust الافتراضي (`#[repr(Rust)]`):

```rust
use std::mem::{offset_of, size_of};
#[repr(C)]
struct CFrameHeader {
    tag: u8,
    length: u32,
    flags: u16,
}
let hdr = CFrameHeader { tag: 7, length: 1024, flags: 16 };
println!(
    "tag={} | repr(C)={}B (len@{}, flags@{})",
    hdr.tag, size_of::<CFrameHeader>(),
    offset_of!(CFrameHeader, length), offset_of!(CFrameHeader, flags),
);
// tag=7 | repr(C)=12B (len@4, flags@8)
```

**شرح خطوةً بخطوة:**
1. يُلزم `#[repr(C)]` المترجم بالحفاظ على ترتيب الحقول `tag` ثم `length` ثم `flags` مع حشو المحاذاة المطابق لـ C.
2. يُظهر `size_of` و `offset_of!` أن الحجم الكلي هو 12 بايتًا مع إزاحة `length` عند 4 و `flags` عند 8.

وبالمقابل، انظر كيف يعيد التخطيط الافتراضي **`#[repr(Rust)]`** ترتيب الحقول لتقليص الحشو إلى **8 بايتات** فقط:

```rust
use std::mem::size_of;
struct RustFrameHeader {
    _tag: u8,
    _length: u32,
    _flags: u16,
}
println!("repr(Rust)={}B", size_of::<RustFrameHeader>());
// repr(Rust)=8B
```

**شرح خطوةً بخطوة:**
1. في `CFrameHeader` (`#[repr(C)]`) يحافظ المترجم على الترتيب الحرفي: `tag` عند `0` (+ 3 بايتات حشو) ثم `length` عند `4` ثم `flags` عند `8` (+ 2 بايت حشو نهائي) = **12 بايتًا** تطابق `c_frame_header_size()` في C.
2. في `RustFrameHeader` يعيد Rust ترتيب الحقول (`length` ثم `flags` ثم `tag`) ليقلّص الحجم إلى **8 بايتات** — تمرير هذا الهيكل أو أي نوع Rust غير مضمون التخطيط (`String`، `Vec`، `Result`، أو `struct` عادي) عبر `extern "C" fn` يفسد الذاكرة فورًا، ولذلك يقتصر التوقيع المصدَّر على الأوليّات والمؤشرات الخام و`Option<extern "C" fn(...)>` والأنواع الموسومة بـ `#[repr(C)]` أو `#[repr(transparent)]`.
3. في [`src/c_bridge.rs`](../examples/level-07-unsafe-miri/src/c_bridge.rs) نعلن دوال `ffi_demo.c` داخل `unsafe extern "C"` ونثبت تطابق الحجم والإزاحات مع مترجم C الحقيقي عبر `c_frame_header_size` و`c_frame_header_offset_length`.

---

## 3. بناء نصوص C عبر `CString` واستيراد دوال `unsafe extern "C"`

**المشكلة:** نصوص Rust (`&str`) تحفظ الطول منفصلًا ولا تنتهي ببايت صفري `\0`، فكيف نمرّر نصًا إلى C دون أن يقرأ خارج حدود الذاكرة؟

**التشبيه:** فكّر في `CString::new` كـ **إضافة نقطة نهاية (`\0`) في آخر برقية تلغراف** مع رفض أي برقية تحوي نقطةً مبكرة في وسطها (`NulError`)؛ ويتوقف التشبيه هنا لأن `CString` يخصّص ذاكرة جديدة على الكومة ويجب أن يبقى حيًا طوال قراءة C لمؤشّره.

```rust
use std::ffi::{CStr, CString};

let owned = CString::new("node-v7").expect("بلا بايت NUL داخلي");
// SAFETY: `owned` حيّ و`as_ptr()` يشير إلى نص C صالح ومنتهٍ بـ NUL.
let borrowed = unsafe { CStr::from_ptr(owned.as_ptr()) };
assert_eq!(borrowed.to_bytes(), b"node-v7");
println!("len={}", borrowed.to_bytes().len());
// len=7
```

**شرح خطوةً بخطوة:**
1. يبني `CString::new("node-v7")` نص C مملوكًا يلحق البايت `\0` تلقائيًا ويرفض أي `\0` داخلي.
2. تقرأ `CStr::from_ptr(owned.as_ptr())` النص كشريحة مستعارة داخل `unsafe` مع ضمان بقاء `owned` حيًا.
3. تُعيد `borrowed.to_bytes()` البايتات دون `\0` فيطبع `len=7`.

وعند استيراد دالة من مكتبة C القياسية (`libc::abs`) في **Rust 2024** نكتبها داخل كتلة **`unsafe extern "C"`** لتوثيق صحة توقيع الـ ABI صراحةً (وتبقى `abs` دالة `unsafe` لأن `abs(c_int::MIN)` يسبّب فيضانًا موقّعًا):

```rust
use std::ffi::c_int;

// SAFETY: يطابق التوقيع دالة `abs` القياسية في `libc` وفق `C ABI`.
unsafe extern "C" {
    fn abs(input: c_int) -> c_int;
}

// SAFETY: `-7 != c_int::MIN` لذا لا يحدث فيضان عدد صحيح بإشارة في `libc::abs`.
let positive = unsafe { abs(-7) };
assert_eq!(positive, 7);
println!("abs={positive}");
// abs=7
```

**شرح خطوةً بخطوة:**
1. نُعلن دالة `abs` داخل `unsafe extern "C"` بنوع `c_int` المحمول من `std::ffi`.
2. نُثبت في تعليق `// SAFETY:` أن `-7 != c_int::MIN` قبل استدعائها داخل `unsafe`.
3. تعود النتيجة `7` دون أي تحويل نوع يدوي خطِر.

## مثال عملي: حدود C FFI محمية بفحص `null` والمحاذاة و`catch_unwind`

### أ. تصدير دالة `extern "C"` آمنة: `#[unsafe(no_mangle)]`، `#[repr(C)]`، `catch_unwind`، وعقد `# Safety`

**المشكلة:** كيف نُغلق أخطار حدود C الثلاثة معًا في دالة مصدَّرة واحدة: مؤشّر `NULL`، وتسرّب `panic!` عبر `extern "C"`، واختلاف تخطيط الهيكل بلا `#[repr(C)]`؟

**التشبيه:** الدالة المصدَّرة تعمل كـ **منفذ جمركي بثلاث بوابات**: تفحص `ptr.is_null()` لرفض الفراغ، وتثبّت التخطيط بـ `#[repr(C)]`، وتحتجز أي ذعر بـ `catch_unwind` لتحويله إلى رمز خطأ؛ **ويتوقف التشبيه** لأن الفحص لا يكشف المؤشّر المعلّق، لذا تبقى `unsafe extern "C" fn` بعقد `/// # Safety` و`// SAFETY:` (وهي القواعد التي يدقّقها `ex-guard-audit` آليًا).

```rust
use std::{ffi::{CStr, CString, c_char, c_int}, panic::{AssertUnwindSafe, catch_unwind}};
/// # Safety: إن لم يكن `ptr` صفريًا، يجب أن يشير إلى نص C صالح ومنتهٍ بـ NUL.
// SAFETY: اسم الرمز `rust_count_digits` فريد ولا يتصادم مع رموز الرابط.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_count_digits(ptr: *const c_char) -> c_int {
    let false = ptr.is_null() else { return -1; };
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `ptr` غير صفري وعقد `# Safety` يضمن نص C صالحًا ومنتهيًا بـ NUL.
        unsafe { CStr::from_ptr(ptr) }.to_bytes().iter().filter(|b| b.is_ascii_digit()).count()
    })).map_or(-2, |n| n as c_int)
}
let tag = CString::new("node-2024-v7").unwrap();
// SAFETY: `tag` حيّ و`as_ptr()` يشير إلى نص C صالح ومنتهٍ بـ NUL.
println!("digits={}", unsafe { rust_count_digits(tag.as_ptr()) });
// digits=5
```

**شرح خطوةً بخطوة:**
1. نحفظ الاسم الثنائي بـ `#[unsafe(no_mangle)]` ونستخدم أنواع C المحمولة (`*const c_char` و`c_int`) مع عقد `/// # Safety` وتعليق `// SAFETY:` الصريحَين.
2. نفحص `ptr.is_null()` أولًا لنعيد `-1` فورًا قبل لمس الذاكرة، ثم نغلّف القراءة والحساب داخل `catch_unwind` لتحويل أي `panic!` محتمل إلى `-2`.
3. نقرأ البايتات عبر `CStr::from_ptr` ونعدّ الأرقام العشرية بترميز المحارف القياسي (**ASCII**) فيطبع `digits=5`.

### ب. حجز الذعر (`panic!`) عبر الحدود: `extern "C"` مقابل `extern "C-unwind"` و`catch_unwind`

**المشكلة:** لأن **`extern "C"`** في **Rust 2024** تُجهض العملية بـ **`SIGABRT`** عند أي `panic!`، كيف نمرّر ذعر ردّ النداء (`Callback`) إلى **`catch_unwind`** ليُحوَّل إلى **`FFI_ERR_PANIC`** (`-2`)؟

**التشبيه:** تخيّل حدود C كـ **بوابة مطار** ودالة ردّ النداء كـ **قاعة داخلية**: الواجهة **`extern "C"`** باب طوارئ يُجهض العملية (`abort`) فور وصول أي ذعر إليه، بينما تعمل **`extern "C-unwind"`** كممرّ تفريغ موثَّق يسمح لذعر `FfiCallback` ببلوغ جدار الحريق `catch_unwind` داخل `ffi_invoke_callback` ليُترجم إلى `FFI_ERR_PANIC` قبل البوابة؛ **ويتوقف التشبيه** عند البناء بـ **`panic = "abort"`** إذ يُجهض البرنامج فورًا ولا يعترضه `catch_unwind`.

```rust
use std::{ffi::c_int, panic::{AssertUnwindSafe, catch_unwind}};
type FfiCallback = Option<extern "C-unwind" fn(c_int) -> c_int>;
// SAFETY: اسم الرمز `ffi_invoke_callback` فريد في مساحة الربط.
#[unsafe(no_mangle)]
pub extern "C" fn ffi_invoke_callback(cb: FfiCallback, v: c_int) -> c_int {
    let Some(func) = cb else { return -1; };
    catch_unwind(AssertUnwindSafe(|| func(v))).unwrap_or(-2)
}
extern "C-unwind" fn double_ok(x: c_int) -> c_int {
    x.saturating_mul(2)
}
println!("ok={}", ffi_invoke_callback(Some(double_ok), 21));
// ok=42
```

**شرح خطوةً بخطوة:**
1. يقبل `ffi_invoke_callback` ردّ نداء اختياري من نوع `extern "C-unwind" fn(c_int) -> c_int` ويرفض المؤشّر الصفري (`None`) بإرجاع `-1` فورًا.
2. يغلّف `catch_unwind(AssertUnwindSafe(|| func(v)))` تنفيذ ردّ النداء فيعيد نتيجته (`42`) عند النجاح أو يحوّل أي ذعر إلى رمز الخطأ `-2` دون إجهاض العملية.

أما عند وقوع ذعر داخل ردّ النداء **`panic_cb`**، فيمرّ التفريغ عبر `extern "C-unwind"` ليحتويه `catch_unwind` ويحوّله إلى رمز الخطأ `-2` (`FFI_ERR_PANIC`):

```rust
use std::{ffi::c_int, panic::{AssertUnwindSafe, catch_unwind}};
const FFI_ERR_NULL: c_int = -1;
const FFI_ERR_PANIC: c_int = -2;
type FfiCallback = Option<extern "C-unwind" fn(c_int) -> c_int>;
pub extern "C" fn ffi_invoke_callback(cb: FfiCallback, v: c_int) -> c_int {
    let Some(func) = cb else { return FFI_ERR_NULL; };
    catch_unwind(AssertUnwindSafe(|| func(v))).unwrap_or(FFI_ERR_PANIC)
}
/// تفرّغ الذعر عبر `C-unwind` ليحتويه `catch_unwind` على الجانب المضيف.
extern "C-unwind" fn panic_cb(_: c_int) -> c_int {
    panic!("callback failure")
}
let null_err = ffi_invoke_callback(None, 21);
let panic_err = ffi_invoke_callback(Some(panic_cb), 21);
println!("null={null_err} | panic={panic_err}"); // null=-1 | panic=-2
```

**شرح خطوةً بخطوة:**
1. يعرّف `FfiCallback = Option<extern "C-unwind" fn(c_int) -> c_int>` دالة ردّ نداء قابلة للفراغ (`None` ← `FFI_ERR_NULL`) وتسمح بالتفريغ عبر حدّها، بخلاف `extern "C"` (`nounwind`) التي تجهض العملية قبل وصول الذعر إلى `catch_unwind`.
2. تبقى الدالة المصدَّرة `ffi_invoke_callback` بواجهة **`extern "C"`** وتغلّف استدعاء `func(v)` داخل `catch_unwind(AssertUnwindSafe(|| ...))` لتحويل أي ذعر قادم من `panic_cb` إلى `FFI_ERR_PANIC` (`-2`) قبل العودة إلى C.
3. يعيد تمرير `None` الرمز `FFI_ERR_NULL` (`-1`) فورًا، بينما يُحتوى ذعر `panic_cb` بأمان ويعود الرمز `FFI_ERR_PANIC` (`-2`)؛ مع تذكّر أن خيار **`panic = "abort"`** يعطّل التفريغ كليًا. *(راجع التنفيذ الكامل واختباراته في [`src/ffi.rs`](../examples/level-07-unsafe-miri/src/ffi.rs)).*

### ج. التحقق من محاذاة مؤشّر المخرج عبر `pointer::is_aligned()` و`FFI_ERR_UNALIGNED`

**المشكلة:** الكتابة بـ `out.write(val)` على مؤشّر C غير صفري لكنه غير محاذٍ لمضاعفات `c_int` (مثل حقل داخل هيكل مضغوط `packed`) تُحدث **سلوكًا غير معرّف (`UB`) فوريًا**.

**التشبيه:** يتحقّق `out.is_null()` من أن العنوان ليس فارغًا، بينما يتحقّق **`pointer::is_aligned()`** (`out.is_aligned()`) من أن العنوان يقف على مضاعفات محاذاة النوع (`align_of::<c_int>()`) قبل الكتابة؛ وعند الإخلال نعيد **`FFI_ERR_UNALIGNED`** (`-4`) فورًا. **ويتوقف التشبيه** هنا لأن المحاذاة لا تضمن حياة الذاكرة، لذا يبقى عقد `# Safety` إلزاميًا.

```rust
use std::{ffi::c_int, panic::{AssertUnwindSafe, catch_unwind}};
const FFI_ERR_NULL: c_int = -1;
const FFI_ERR_PANIC: c_int = -2;
const FFI_ERR_UNALIGNED: c_int = -4;
/// # Safety: إن كان `out` غير صفري ومحاذًى، يجب أن يكون صالحًا للكتابة لـ `c_int`.
pub unsafe extern "C" fn guarded_add(a: c_int, b: c_int, out: *mut c_int) -> c_int {
    let false = out.is_null() else { return FFI_ERR_NULL; };
    let true = out.is_aligned() else { return FFI_ERR_UNALIGNED; };
    // SAFETY: `out` غير صفري ومحاذٍ وعقد `# Safety` يضمن صلاحيته للكتابة.
    catch_unwind(AssertUnwindSafe(|| unsafe { out.write(a + b) })).map_or(FFI_ERR_PANIC, |()| 0)
}
let mut buf = [0u64; 1];
// SAFETY: `+1` داخل `buf` غير محاذٍ لـ `c_int` فترفضه الدالة قبل أي كتابة.
println!("bad={}", unsafe { guarded_add(1, 2, buf.as_mut_ptr().cast::<u8>().add(1).cast()) });
// bad=-4
```

**شرح خطوةً بخطوة:**
1. نفحص `out.is_null()` أولًا (لأن العنوان الصفري `0` يُعدّ محاذًى حسابيًا)، ثم نفحص `!out.is_aligned()` لنعيد **`FFI_ERR_UNALIGNED`** (`-4`) فورًا دون أي كتابة.
2. نغلّف الحساب والكتابة داخل `catch_unwind` ونستخدم `out.write(...)` لتفادي تشغيل `Drop` على ذاكرة غير مهيّأة ولحجز أي ذعر بـ `FFI_ERR_PANIC`.
3. نزيح المؤشّر بايتًا واحدًا داخل تخصيص `buf` لإنتاج `*mut c_int` غير محاذٍ بطريقة نظيفة تحت مُفسّر **Miri**، فتعيد الدالة `-4` بأمان. *(في [`src/ffi.rs`](../examples/level-07-unsafe-miri/src/ffi.rs) نجمّع فحصي `is_null()` و`is_aligned()` في مساعد حدود مشترك تستدعيه `ffi_add_checked` و`ffi_guarded_div`).*

> **تطبيق عملي قابل للتشغيل (`level-07-unsafe-miri`):**

- **اختبارات Miri لمساعدات سلامة FFI:** تحقّق من `PacketStat` و`ffi_inspect_cstr` و`ffi_add_checked` و`ffi_guarded_div` و`checked_ffi_slice` و`FfiStatus` و`ffi_bool_from_u8` و`is_valid_ffi_slice_len` و`with_ffi_bytes` و`OpaqueCContext`/`OpaqueHandle` و`ffi_invoke_callback` في [`src/ffi.rs`](../examples/level-07-unsafe-miri/src/ffi.rs) عبر `cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --lib`.
- **مثال حدود C FFI المعزول (`libc::abs` وجسر C المُترجَم `csrc/ffi_demo.c` و`src/c_bridge.rs`):** شغّل [`examples/c_ffi_boundary.rs`](../examples/level-07-unsafe-miri/examples/c_ffi_boundary.rs) عبر `cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example c_ffi_boundary` (ولردود النداء الإنتاجية استخدم `checked_mul` أو `wrapping_mul` لتجنّب الذعر حتى مع `extern "C-unwind"` تحسّبًا لملفات `panic = "abort"`).

### خطأ قريب (Near-Miss): استدعاء دالة `extern "C"` بلا `unsafe`

استدعاء أي دالة مصرَّح عنها داخل `unsafe extern "C"` دون كتلة `unsafe` يُرفض وقت الترجمة (`E0133`):

```rust
use std::ffi::c_int;

unsafe extern "C" {
    fn abs(input: c_int) -> c_int;
}

// ❌ استدعاء دالة extern "C" بدون كتلة unsafe
let v = abs(-7); // خطأ ترجمة E0133: call to extern function `abs` is unsafe
println!("{v}");
```

**لماذا يفشل؟** المترجم لا يتحقق من كود C الخارجي (تجاوز حدود، مؤشّرات معلّقة، سباقات بيانات)، لذا كل استدعاء لدالة `extern` يكون `unsafe` إجباريًا ما لم تُعلَن `safe fn` صراحةً.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **تطابق المخصّص (`Allocator Mismatch`):** ما خُصّص في Rust (`Box::into_raw` / `CString::into_raw`) يجب أن يُحرَّر في Rust (`Box::from_raw` / `CString::from_raw`)، وما خُصّص بـ `malloc` في C يُحرَّر بـ `free`؛ الخلط بينهما يتلف الكومة فورًا.
- **مؤشّر المخرج غير المهيّأ أو غير المحاذى:** تحقق دائمًا من `!out.is_null()` و`out.is_aligned()` (مع إرجاع `FFI_ERR_NULL` أو `FFI_ERR_UNALIGNED`) ثم استخدم `out.write(val)` بدل `*out = val` عند الكتابة في مؤشّر مخرج قادم من C لتفادي تشغيل `Drop` على ذاكرة غير مهيّأة أو الكتابة على عنوان غير محاذٍ.
- **إشارة `c_char` المحمولة:** `c_char` يساوي `i8` على `x86_64` Linux لكنه `u8` على `aarch64` Linux؛ استخدم `std::ffi::c_char` دائمًا بدل `i8`/`u8`.

## خطأ شائع

> **الخطأ:** كتابة `let ptr = CString::new("hi").unwrap().as_ptr();` ثم تمرير `ptr` لدالة C.
> **التصحيح:** `CString` المؤقت يُحرَّر بنهاية السطر فيصبح `ptr` مؤشّرًا معلّقًا (**استخدام بعد التحرير — `UAF`**)؛ اربطه بمتغيّر محلي (`let s = ...;`) يبقى حيًا طوال الاستدعاء.

## توقّع النتيجة

لماذا يرجع `CString::new("abc\0def")` قيمة `Err`؟

```rust
use std::ffi::CString;

println!("{:?}", CString::new("abc\0def").is_err());
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`true`** (`Err(NulError)`). لأن C تعتبر أول بايت `\0` نهاية النص؛ وجود `\0` داخلي يقصّ النص بصمت ويفتح ثغرات حقن (`Null-Byte Injection`).
</details>

## تحدي

اكتب دالة `pub unsafe extern "C" fn rust_add_checked(a: c_int, b: c_int, out: *mut c_int) -> c_int` مع `# Safety` تتحقق من `!out.is_null()` (`-1`) و`out.is_aligned()` (`-4`) ومن عدم فيضان `a.checked_add(b)` (`-3`)، وتكتب النتيجة بـ `out.write(sum)` وتعيد `0` عند النجاح.

<details>
<summary>الحل المقترح</summary>

```rust
use std::{ffi::c_int, panic::{AssertUnwindSafe, catch_unwind}};
/// # Safety: إن كان `out` غير صفري ومحاذًى، يجب أن يكون صالحًا للكتابة لـ `c_int`.
// SAFETY: اسم الرمز `rust_add_checked` فريد ولا يتصادم مع رموز الرابط.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_add_checked(a: c_int, b: c_int, out: *mut c_int) -> c_int {
    let false = out.is_null() else { return -1; };
    let true = out.is_aligned() else { return -4; };
    let Some(sum) = a.checked_add(b) else { return -3; };
    // SAFETY: `out` غير صفري ومحاذٍ وعقد `# Safety` يضمن صلاحيته؛ `write` تتفادى `Drop`.
    catch_unwind(AssertUnwindSafe(|| unsafe { out.write(sum) })).map_or(-2, |()| 0)
}
let mut res: c_int = 0;
// SAFETY: `&raw mut res` مؤشّر صالح ومحاذٍ لـ `c_int` حيّ.
assert_eq!((unsafe { rust_add_checked(10, 32, &raw mut res) }, res), (0, 42));
```

**شرح خطوةً بخطوة:**
1. تتحقّق `rust_add_checked` من عدم صفرية المؤشّر `out.is_null()` ومحاذاته `out.is_aligned()` ومن عدم فيضان الجمع عبر `a.checked_add(b)`، وتعيد رموز خطأ صريحة (`-1`، `-4`، `-3`) قبل أي كتابة.
2. تحتجز `catch_unwind` أي ذعر محتمل وتكتب الناتج عبر `out.write(sum)` (لتفادي تشغيل `Drop` على قيمة غير مهيّأة) ثم تُعيد `0` عند النجاح.

</details>

> **مختبر بداية عملي (`Starter Lab`) في [`ex-07-unsafe-ffi/src/ffi.rs`](../exercises/ex-07-unsafe-ffi/src/ffi.rs):**

- **التمارين (بصفر تبعيات ومتوافقة مع Miri):** طبّق `with_ffi_bytes` (`for<'a> FnOnce(&'a [u8]) -> R`)، و`FfiInspectResult`، و`ffi_inspect_cstr`، و`ffi_guarded_div`، و`FfiStatus` (`TryFrom<c_int>`)، و`OpaqueHandle` (`#[repr(transparent)]` حول `NonNull<OpaqueCContext>`).
- **أوامر التحقق:** `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi --doc` ثم `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و`cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

## ملحق: `#[repr(transparent)]`، إغلاقات `for<'a>`، `bindgen`/`cbindgen`، والأفخاخ الخمسة

### 1. أنماط السلامة الخمسة وركائز نظام الأنواع على حدود FFI

1. **فك التعدادات (`#[repr(i32)]`) و`bool` بـ `TryFrom` و`raw != 0`:** قبول `enum` أو `bool` مباشرةً عبر `extern "C"` يُحدث UB فوريًا إذا مرّر C قيمة غير صالحة.
2. **إغلاقات الرتبة العليا `for<'a>` (HRTB):** تعني صيغة **`for<'a> FnOnce(&'a [u8]) -> R`** «إغلاق يعمل لأي عمر `'a` تختاره الدالة بنفسها» بدل أن يختاره المستدعي؛ فإرجاع `&'a [u8]` مباشرةً من `*const u8` يترك `'a` غير مقيّد (فيُرقّى إلى `'static` ويحدث UAF)، أما تمريره إلى إغلاق `for<'a>` فيمنع تهريب الشريحة للخارج وقت الترجمة (`E0521`).
3. **قاعدة `(NULL, 0)` وفحص الطول:** افحص `count == 0` قبل `is_null()` و`ptr.is_aligned()` و`checked_mul(size_of::<T>()).is_some_and(|b| b <= isize::MAX as usize)` (لا تقارن بـ `<= Some(...)` لأن `None < Some(_)`!).

نبدأ بتحويل تعداد C وقيمة `bool` الخام بأمان عبر `TryFrom<c_int>` و`raw != 0`:

```rust
use std::ffi::c_int;
#[repr(i32)]
#[derive(Debug, PartialEq, Eq)]
enum CodecMode {
    Fast = 0,
    Verified = 1,
}
impl TryFrom<c_int> for CodecMode {
    type Error = c_int;
    fn try_from(v: c_int) -> Result<Self, c_int> {
        if v == 0 { Ok(Self::Fast) } else if v == 1 { Ok(Self::Verified) } else { Err(v) }
    }
}
assert_eq!((CodecMode::try_from(0), CodecMode::try_from(99)), (Ok(CodecMode::Fast), Err(99)));
```

**شرح خطوةً بخطوة:**
1. يحوّل `CodecMode::try_from` القيمة `c_int` القادمة من C إلى `Fast` (`0`) أو `Verified` (`1`) ويرفض أي قيمة أخرى (`99`) بـ `Err(v)` بدل قبول `enum` مباشرةً.
2. ولتحويل قيمة `bool` خام من C نستخدم `raw != 0` بدل التحويل المباشر لتفادي UB مع أي بايت يختلف عن `0` أو `1`.

وفي المقطع التالي نطبّق قاعدة `(NULL, 0)` وفحص المحاذاة وفيضان الحجم مع إغلاق `for<'a>` لحصر عمر الشريحة:

```rust
use std::{mem::size_of, ptr, slice};
/// # Safety: عند `count > 0` يشير `ptr` لـ `count` عنصر `u16` ثابت طوال `f`.
unsafe fn with_c_u16_samples<R>(
    ptr: *const u16, count: usize, f: impl for<'a> FnOnce(&'a [u16]) -> R,
) -> Result<R, &'static str> {
    let false = count == 0 else { return Ok(f(&[])); };
    (!ptr.is_null() && ptr.is_aligned()).then_some(()).ok_or("bad-ptr")?;
    if count.checked_mul(size_of::<u16>()).is_none_or(|b| b > isize::MAX as usize) {
        return Err("overflow");
    }
    // SAFETY: `ptr` غير صفري ومحاذٍ والحجم سليم، و`# Safety` يضمن ثباته طوال `f`.
    Ok(f(unsafe { slice::from_raw_parts(ptr, count) }))
}
// SAFETY: `(NULL, 0)` يُعالَج كشريحة فارغة قبل `from_raw_parts`.
assert_eq!(unsafe { with_c_u16_samples(ptr::null(), 0, |s| s.len()) }, Ok(0));
```

**شرح خطوةً بخطوة:**
1. تفحص `with_c_u16_samples` حالة `(NULL, 0)` أولًا فتمرّر `&[]` دون استدعاء `from_raw_parts` على مؤشّر صفري.
2. تتحقّق الدالة بعد ذلك من `is_null()` و`is_aligned()` وفيضان `checked_mul(size_of::<u16>())` ثم تحصر الشريحة داخل إغلاق `for<'a>` لمنع تهريبها خارج عمرها.

4. **المقابض المعتمة (`Opaque Handles`) بـ `#[repr(transparent)]` وتحسين الفجوة الصفرية (`NPO`) و`ManuallyDrop`:** عرّف هيكل C المعتم بـ `PhantomData<(*mut u8, PhantomPinned)>` لإلغاء `Send`/`Sync`/`Unpin` فقط (Auto-Trait Opt-Out)، وغلّفه بـ **`#[repr(transparent)] struct TimerGuard(NonNull<OpaqueTimer>)`** (حقل واحد غير صفري وإلا خطأ `E0690`) فيحصل `Option<TimerGuard>` على **NPO**، ولنقل الملكية للخارج دون `Drop` استخدم `ManuallyDrop::new(self)`.
5. **ردود النداء القابلة للفراغ (`Option<extern "C" fn(...)>` و`Option<extern "C-unwind" fn(...)>`):** تطابق مؤشّر دالة C قابلًا للفراغ عبر **NPO** (`NULL` ↔ `None`)؛ استخدم `extern "C-unwind"` حين قد يُفرّغ ردّ النداء ذعرًا ليُحتوى بـ `catch_unwind`.
6. **إشارة `c_char` المحمولة:** استخدم `c_char` دائمًا للتوافق بين `x86_64` و`aarch64`.

نطبّق أولًا تعريف المقبض المعتم **`OpaqueTimer`** وغلاف **`TimerGuard`** للتحقّق من تحسين الفجوة الصفرية (`NPO`):

```rust
use std::{marker::{PhantomData, PhantomPinned}, mem::size_of, ptr::{self, NonNull}};

#[repr(C)]
struct OpaqueTimer {
    _data: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}
#[repr(transparent)]
struct TimerGuard(NonNull<OpaqueTimer>);

assert_eq!(size_of::<Option<TimerGuard>>(), size_of::<*mut OpaqueTimer>());
assert!(NonNull::new(ptr::null_mut::<OpaqueTimer>()).map(TimerGuard).is_none());
```

**شرح خطوةً بخطوة:**
1. يمنع `OpaqueTimer` النقل والمشاركة والتلاعب الداخلي عبر `PhantomData<(*mut u8, PhantomPinned)>`.
2. يغلّف `TimerGuard(NonNull<OpaqueTimer>)` المقبض بسمة `#[repr(transparent)]` فتطابق `Option<TimerGuard>` حجم مؤشّر واحد (NPO).

ثم نربط الفتح المقيّد بـ `catch_unwind` والتحرير التلقائي عبر `Drop` (التنفيذ المرجعي الكامل في [`ffi.rs`](../examples/level-07-unsafe-miri/src/ffi.rs)):

```rust
use std::{panic::catch_unwind, ptr::{self, NonNull}};

extern "C" fn sim_timer_open() -> *mut u32 {
    catch_unwind(|| Box::into_raw(Box::new(0u32))).unwrap_or(ptr::null_mut())
}
#[repr(transparent)]
struct TimerGuard(NonNull<u32>);
impl Drop for TimerGuard {
    fn drop(&mut self) {
        // SAFETY: المقبض مملوك حصريًا من `sim_timer_open` ويُحرَّر مرة واحدة.
        unsafe { drop(Box::from_raw(self.0.as_ptr())); }
    }
}
let _timer = NonNull::new(sim_timer_open()).map(TimerGuard).expect("non-null");
```

**شرح خطوةً بخطوة:**
1. يحتوي `sim_timer_open` أي ذعر عبر `catch_unwind` ويعيد `null_mut()` بدل عبور حدود C-ABI.
2. يستعيد `TimerGuard::drop` الملكية عبر `Box::from_raw` ويحرّر `_timer` تلقائيًا عند خروجه من النطاق.

وفي المقطع التالي نعرض ردود النداء القابلة للفراغ (`Option<extern "C" fn(...)>`) ونوع الحرف المحمول `c_char`:

```rust
use std::ffi::{c_char, c_int};

type NullableCb = Option<extern "C" fn(c_int) -> c_int>;

extern "C" fn scale_by_two(x: c_int) -> c_int {
    x.wrapping_mul(2)
}

let cb: NullableCb = Some(scale_by_two);
let _ch: c_char = b'A' as c_char;
println!("cb={}", cb.map_or(-1, |f| f(21)));
// cb=42
```

**شرح خطوةً بخطوة:**
1. يطابق `NullableCb` مؤشّر دالة C قابلًا للفراغ عبر NPO (`NULL` ↔ `None`)، وتستخدم `scale_by_two` العملية `wrapping_mul(2)` لتجنّب فيضان الضرب.
2. يحافظ النوع `c_char` على التوافق بين `x86_64` و`aarch64`، ويطبع الاستدعاء `cb=42`.

### 2. توليد الروابط آليًا (`bindgen` و`cbindgen`)

كتابة تواقيع C يدويًا تسبّب انحراف ABI صامتًا (UB)؛ استخدم **`bindgen`** لتوليد Rust من `.h` داخل `build.rs`، و **`cbindgen`** لتوليد `.h` من Rust:

| الاتجاه | الأداة | المدخل ← المخرج | نقطة التشغيل |
| --- | --- | --- | --- |
| **`C → Rust`** | **`bindgen`** | `wrapper.h` → `$OUT_DIR/bindings.rs` | داخل `build.rs` ثم `include!` في `src/lib.rs` |
| **`Rust → C`** | **`cbindgen`** | `src/lib.rs` → `include/my_ffi.h` | أمر سطر الأوامر (**CLI**) أو خطوة التكامل المستمر (**CI**) (`git diff --exit-code`) |

```rust
// [خارجي: يتطلب bindgen في [build-dependencies] وlibclang — يُستدعى من build.rs]
use std::{env, path::PathBuf};
fn generate_bindings() {
    println!("cargo::rerun-if-changed=wrapper.h");
    println!("cargo::rustc-link-lib=mylib");
    let bindings = bindgen::Builder::default()
        .header("wrapper.h")
        .allowlist_function("mylib_.*")
        .allowlist_type("MyLibCtx")
        .opaque_type("MyLibCtx")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .generate().expect("فشل توليد روابط bindgen");
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR غير مضبوط"));
    bindings.write_to_file(out.join("bindings.rs")).expect("فشل الكتابة");
}
```

**شرح خطوةً بخطوة:**
1. تُبلّغ `generate_bindings` أداة Cargo بإعادة البناء عند تعديل `wrapper.h` (`cargo::rerun-if-changed`) وبربط المكتبة `mylib` (`cargo::rustc-link-lib`).
2. يقيّد `bindgen::Builder` التوليد بالدوال المطابقة لـ `mylib_.*` والنوع المعتم `MyLibCtx` (`allowlist_function`/`allowlist_type`/`opaque_type`) مع تسجيل `bindgen::CargoCallbacks` لتتبّع الترويسات المضمَّنة.
3. تُكتب النتيجة في `$OUT_DIR/bindings.rs` عبر `write_to_file` لتُضمَّن لاحقًا في `src/lib.rs` بـ `include!`.

ولتوليد ترويسة C عبر `cbindgen`:

```bash
cargo install --locked cbindgen
cbindgen --config cbindgen.toml --crate my_ffi_crate --output include/my_ffi.h
```

يولّد هذا الأمر ترويسة C محدَّثة من شيفرة Rust، وبتشغيل `git diff --exit-code` في التكامل المستمر تضمن عدم انحراف واجهة C عن التعديلات الجديدة.

### 3. خمسة أفخاخ كلاسيكية عند حدود C FFI

| الفخ الكلاسيكي | لماذا يسبّب UB أو عطلًا؟ | البديل الهندسي السليم |
| --- | --- | --- |
| **1. دوال متغيّرة الوسائط (`printf`, `ioctl`)** | عدم تطابق ترقيات C الافتراضية يفسد المكدّس والسجلات | غلّفها بدالة C ثابتة التوقيع |
| **2. `setjmp` / `longjmp` عبر إطارات Rust** | يتجاوز تفريغ إطارات Rust ويسقط `Drop` (**UB فوري**) | اعزله بالكامل داخل C وأعِد كود خطأ |
| **3. معالجات الإشارات (`sigaction`)** | استدعاء `malloc`/`Mutex`/`println!` يسبّب جمودًا أو فساد كومة | اقتصر على عمليات `async-signal-safe` (`AtomicBool`/`write`) |
| **4. `fork()` ودوال غير آمنة للخيوط (`strtok`)** | `fork()` في عملية متعددة الخيوط يترك أقفالًا مقفلة؛ و`strtok`/`strerror`/`localtime` تسبّب سباق بيانات | فضّل `posix_spawn`/`Command` والبدائل `strtok_r`/`strerror_r`/`localtime_r` |
| **5. بايتات الحشو غير المهيّأة في `#[repr(C)]`** | قراءة بايتات الحشو كـ `&[u8]` للنسخ أو التجزئة = **UB فوري** | استقبل الهيكل في `MaybeUninit<T>` أو انسخ كل حقل صراحةً |

---

- واجهة FFI السليمة تجمع: `#[repr(C)]` + `unsafe extern "C"` مع `# Safety` + `CStr`/`CString` + فحص `null` و`pointer::is_aligned()` (`FFI_ERR_UNALIGNED`) و`(NULL, 0)` + `TryFrom`/`u8 != 0` + `out.write(...)` + احتواء الذعر بـ `catch_unwind` و`extern "C-unwind"` لردود النداء.
- أغلق مدد الصلاحية غير المقيّدة بإغلاق الرتبة العليا **`for<'a> FnOnce(&'a [u8]) -> R`**، وغلّف المقابض المعتمة بـ **`#[repr(transparent)]`** حول `NonNull` مع `Drop` وNPO.
- حرّر كل ذاكرة في الجهة التي خصّصتها، ولا تُنشئ `CString::new(...).as_ptr()` كقيمة مؤقتة، وولّد التواقيع آليًا بـ `bindgen`/`cbindgen`.

**المصادر:** [The Rustonomicon (FFI)](https://doc.rust-lang.org/nomicon/)، [The Rust Reference (ABI)](https://doc.rust-lang.org/reference/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [7.2 الترادف ونموذج Stacked/Tree Borrows](02-aliasing-and-stacked-borrows.md) | **التالي:** [7.4 المخصصات المخصصة والتحقق بـ Miri](04-custom-allocators-and-miri.md) | **الدليل:** [دليل المستوى](./README.md)
