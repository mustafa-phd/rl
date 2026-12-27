# 7.6 قواعد `unsafe` و FFI والمتانة في إصدار Rust 2024

يُغلق إصدار **Rust 2024** ستّ ثغرات تدقيق كانت تسمح بتسلّل **السلوك غير المعرّف (UB)** دون وسم `unsafe` صريح: إلزام **`unsafe extern`** وسمات الرابط **`#[unsafe(...)]`**، وتفعيل **`unsafe_op_in_unsafe_fn`** افتراضيًا، وحظر مراجع `static mut` عبر **`static_mut_refs`** لصالح **`&raw`** والأنواع الذرّية، وتحويل **`std::env::set_var`** إلى `unsafe fn`، وتغيير ارتداد النوع **`Never` (`!`)**.

**خريطة الدرس:** برنامج عملي قصير يجمع `unsafe extern "C"` و`#[unsafe(export_name = ...)]` و`&raw const` ← حدود واجهة الدوال الأجنبية (`FFI`) والرابط وحرفيات `c"..."` ← تقليص مساحة التدقيق بـ `unsafe_op_in_unsafe_fn` و`static_mut_refs` ← سباق `environ` في `std::env::set_var` ← أخطاء قريبة في Rust 2024 ← ملحق التحصين (جدول البوابات الست وقواعد ارتداد `Never` (`!`)).

## برنامجك الأول: `unsafe extern "C"` و`#[unsafe(export_name)]` و`&raw const`

**المشكلة:** في الإصدارات الأقدم كانت سمات الرابط مثل `#[no_mangle]` و`#[export_name]` وكتل `extern "C"` تمرّ دون وسم `unsafe` صريح رغم قدرتها على إحداث سلوك غير معرّف (`UB`) صامت.

**التشبيه:** فكّر في قواعد **Rust 2024** كـ **أختام تفتيش إجبارية على كل باب خلفي للمبنى**: لا يُمنع فتح الباب عند الحاجة، لكن يجب وضع ختم `unsafe` ظاهر عند التصدير والاستيراد واشتقاق المؤشّر الخام، ويتوقف التشبيه هنا لأن الختم يلفت عين المدقّق ولا يثبت وحده صحة توقيع C.

```rust
use std::ffi::c_int;
// SAFETY: اسم الرمز `rl_clamp_pct` فريد ولا يتصادم مع رموز الرابط.
#[unsafe(export_name = "rl_clamp_pct")]
pub extern "C" fn clamp_impl(v: c_int) -> c_int {
    v.clamp(0, 100)
}
// SAFETY: يطابق التوقيع الدالة المصدَّرة `rl_clamp_pct` وهي كلية بلا شروط مسبقة.
unsafe extern "C" { safe fn rl_clamp_pct(v: c_int) -> c_int; }
fn main() {
    let raw_input: c_int = 140;
    // SAFETY: `raw_input` حيّ على المكدس والمؤشّر محاذٍ وصالح للقراءة.
    let clamped = rl_clamp_pct(unsafe { *(&raw const raw_input) });
    println!("input={raw_input}, clamped={clamped}");
    // input=140, clamped=100
}
```

**شرح خطوةً بخطوة:**
1. تحيط `#[unsafe(export_name = "rl_clamp_pct")]` تصدير الرمز بوسم أمان صريح، وتُعلن `unsafe extern "C"` عن الدالة كـ `safe fn` لأنها كلّية بلا شروط مسبقة.
2. يشتق `&raw const raw_input` مؤشّرًا خامًا دون إنشاء مرجع وسيط، ثم يُقرأ داخل `unsafe` موثّق وتُستدعى `rl_clamp_pct` كدالة آمنة.
3. تُطبع النتيجة `input=140, clamped=100` مع إبقاء كل موضع خطر مرئيًا للمدقّقين؛ والآن نفصّل كل بوابة تدقيق على حدة.

---

## 1. حدود واجهة الدوال الأجنبية (`FFI`) والرابط: `unsafe extern "C"`، `#[unsafe(...)]`، وحرفيات `c"..."`

- **سمات الرابط `#[unsafe(...)]`:** سمات مثل **`#[unsafe(no_mangle)]`** و **`#[unsafe(export_name = "...")]`** و **`#[unsafe(link_section = "...")]`** قد تسبّب تصادم رموز الرابط (قاعدة التعريف الواحد — `ODR`) أو وضع بيانات في قسم غير متوافق (**UB صامت**)، لذا أصبحت تتطلب غلاف `unsafe(...)`.
- **`unsafe extern "C"` والتمييز بين `safe fn` و`unsafe fn`:** إعلان كتلة `extern` نفسها يتطلب `unsafe` لأن خطأ توقيع الواجهة الثنائية للتطبيق (`ABI`) يسبّب UB؛ داخلها نُعلّم الدوال الكلّية الخالية من الشروط المسبقة بـ **`safe fn`** (فتُستدعى بلا `unsafe`) بينما تبقى الدوال المشروطة مثل `libc::abs` و`strlen` بصيغة **`unsafe fn`**.
- **حرفيات نصوص C (`c"rust2024"`):** تُنتج مرجع **`&'static CStr`** منتهيًا ببايت `\0` وقت الترجمة بصفر تخصيص.

## مثال عملي: تصدير واستيراد دوال C ABI وحرفيات `c"..."` في Rust 2024

### أ. التصدير بـ `#[unsafe(export_name)]` واستيراد `safe fn`

**المشكلة:** كيف نفرّق في Rust 2024 بين دالة C كلّية خالية من الشروط المسبقة (`safe fn`) وبين تصدير رمز رابط باسم مخصّص قد يتصادم مع رموز أخرى (`#[unsafe(export_name)]`)؟

**التشبيه:** تخيّل **سجّل أسماء تجارية موحّدًا**: تسجيل اسم عام (`#[unsafe(no_mangle)]` أو `export_name`) مسؤولية خطرة لأن تكرار الاسم يفسد الرابط، أما دالة كلّية مثل `add_sat` فتعمل كـ **آلة حاسبة لا تقبل أي مدخل غير صالح** فيجوز استيرادها كـ `safe fn` داخل `unsafe extern "C"`؛ ويتوقف التشبيه عند أي دالة قد تسبّب فيضانًا أو تتوقع مؤشّرًا غير صفري.

```rust
use std::ffi::c_int;
mod c_abi {
    // SAFETY: اسم الرمز `rl_add_saturating_c` فريد ولا يتصادم مع رموز الرابط.
    #[unsafe(export_name = "rl_add_saturating_c")]
    pub extern "C" fn add_sat(a: std::ffi::c_int, b: std::ffi::c_int) -> std::ffi::c_int {
        a.saturating_add(b)
    }
}
// SAFETY: يطابق التوقيع الدالة المصدَّرة أعلاه وهي كلية بلا شروط مسبقة.
unsafe extern "C" {
    #[link_name = "rl_add_saturating_c"]
    safe fn add_saturating_c(a: c_int, b: c_int) -> c_int;
}
println!("sat={}", add_saturating_c(c_int::MAX, 10));
// sat=2147483647
```

**شرح خطوةً بخطوة:**
1. تُصدّر الوحدة `c_abi` الدالة بسمة `#[unsafe(export_name = "rl_add_saturating_c")]` الإلزامية في Rust 2024.
2. تُستورَد داخل `unsafe extern "C"` بسمة `#[link_name = ...]` كـ `safe fn` لأنها كلية بلا أي شرط مسبق.
3. نستدعيها مباشرةً في كود آمن دون كتلة `unsafe` فيطبع `sat=2147483647`.

### ب. دوال `unsafe fn` المشروطة وحرفيات نصوص C (`c"..."`)

**المشكلة:** كيف نستدعي دوال `libc` ذات الشروط المسبقة (`abs` و`strlen`) مع تمرير نص C ثابت بصفر تخصيص؟

**التشبيه:** حرفية **`c"rust2024"`** تشبه **لافتة مطبوعة مسبقًا تنتهي بـ `\0` في الذاكرة الساكنة**: لا تحتاج إلى `CString::new` على الكومة، لكن استدعاء `abs` و`strlen` يظل داخل `unsafe` لأن لكل منهما شرطًا مسبقًا (`x != c_int::MIN` ونهاية `\0`)؛ ويتوقف التشبيه إذا احتجت لبناء النص ديناميكيًا وقت التشغيل فهنا تعود إلى `CString`.

```rust
use std::ffi::{c_char, c_int};
// SAFETY: تطابق التوقيعات دوال `abs` و`strlen` القياسية في `libc` وفق `C ABI`.
unsafe extern "C" {
    // تبقى unsafe لأن abs(c_int::MIN) يسبّب فيضان عدد صحيح بإشارة (UB) في ISO C
    unsafe fn abs(x: c_int) -> c_int;
    // تبقى unsafe لأن strlen تشترط نصًا منتهيًا بـ NUL
    unsafe fn strlen(s: *const c_char) -> usize;
}
// SAFETY: `-9 != c_int::MIN` لذا لا يقع فيضان إشارة في `libc::abs`.
let mag = unsafe { abs(-9) };
// SAFETY: `c"rust2024"` نص C ثابت ومنتهٍ بـ NUL طوال استدعاء `strlen`.
let c_len = unsafe { strlen(c"rust2024".as_ptr()) };
println!("mag={mag} | c_len={c_len}");
// mag=9 | c_len=8
```

**شرح خطوةً بخطوة:**
1. تبقى `abs` و`strlen` موسومتين بـ `unsafe fn` داخل `unsafe extern "C"` لوجود شروط مسبقة صارمة.
2. تُنتج الحرفية `c"rust2024"` مرجع `&'static CStr` منتهيًا بـ `\0` وقت الترجمة بصفر تخصيص.
3. نوثّق تعليق `// SAFETY:` فوق كل استدعاء فيطبع `mag=9 | c_len=8`.

---

## 2. تقليص مساحة التدقيق: `unsafe_op_in_unsafe_fn` و`static_mut_refs`

**المشكلة:** كيف نقلّص مساحة التدقيق داخل `unsafe fn` ونتجنب خرق `noalias` العالمي عند التعامل مع حالة ساكنة مشتركة؟

**التشبيه:** تفعيل **`unsafe_op_in_unsafe_fn`** يشبه **وضع سياج داخلي حول الموقد داخل المطبخ نفسه**: كون الدالة `unsafe fn` لا يعني أن كل سطر فيها خطر؛ بل نُحيط كل تفكيك مؤشّر بـ `unsafe { ... }` صريحة. أما **`static_mut_refs`** فتمنع أخذ `&mut` لمتغيّر عام قابل للتعديل لأن ذلك يدّعي تفردًا عالميًا، فنستبدله بـ **`AtomicU64`** أو نشتقّ مؤشّرًا خامًا عبر **`&raw mut`** و **`&raw const`**؛ ويتوقف التشبيه هنا لأن `&raw mut` لا يضيف قفلًا بين الخيوط.

```rust
use std::sync::atomic::{AtomicU64, Ordering};
static SAFE_REQUESTS: AtomicU64 = AtomicU64::new(0);
static mut RAW_COUNTER: u32 = 0;
/// # Safety: استدعاء وحيد الخيط فقط بلا ترادف على `RAW_COUNTER`.
unsafe fn bump_raw() -> u32 {
    // SAFETY: يضمن عقد `# Safety` استدعاءً وحيد الخيط بلا ترادف على `RAW_COUNTER`.
    unsafe {
        *(&raw mut RAW_COUNTER) += 1;
        *(&raw const RAW_COUNTER)
    }
}
SAFE_REQUESTS.fetch_add(1, Ordering::Relaxed);
// SAFETY: البرنامج وحيد الخيط ولا يوجد أي مؤشّر آخر نشط إلى `RAW_COUNTER`.
let raw = unsafe { bump_raw() };
assert_eq!((SAFE_REQUESTS.load(Ordering::Relaxed), raw), (1, 1));
```

**شرح خطوةً بخطوة:**
1. يمثّل `SAFE_REQUESTS: AtomicU64` البديل الآمن المفضّل للحالة العالمية دون أي `unsafe`.
2. داخل `unsafe fn bump_raw()` نحصر الوصول إلى `RAW_COUNTER` داخل كتلة `unsafe { ... }` صريحة التزامًا بـ `unsafe_op_in_unsafe_fn`.
3. نشتق المؤشّرين بـ `&raw mut` و`&raw const` بدل `&mut RAW_COUNTER` التزامًا بقاعدة `static_mut_refs`.

---

## 3. أخطاء قريبة في Rust 2024 (Near-Miss)

**المشكلة:** الإبقاء على صيغ Rust 2021 مثل `#[no_mangle]` العارية و`extern "C"` و`&mut static mut` و`std::env::set_var` بلا `unsafe` يُخفي التزامات السلامة عن المترجم وعن `#![deny(unsafe_code)]`.

**التشبيه:** قواعد Rust 2024 تشبه **ملصقات تحذير إلزامية على مفاتيح الجهد العالي**: لم تغيّر الكهرباء نفسها، بل ألزمتك بوضع علامة `unsafe` على كل مفتاح قد يسبّب سلوكًا غير معرّف كي يراه المراجع والمترجم فورًا؛ وحدّ التشبيه أن العلامة وحدها لا تضمن السلامة دون استيفاء عقد `# Safety`.

### خطأ قريب 1: رفض `extern "C"` و`#[no_mangle]` و`&mut GLOBAL_STATE`

الكتابات التالية كانت شائعة قبل Rust 2024، لكنها تُرفض الآن فورًا لأنها تخفي شروط السلامة عن المترجم وعن `#![deny(unsafe_code)]`:

<!-- verify: uncoded-compile-fail -->
```rust
// ❌ في Rust 2024 تُرفض سمات الرابط العارية وextern بلا unsafe ومراجع static mut
#[no_mangle]
pub extern "C" fn bad_export() -> i32 {
    1
}

extern "C" {
    fn abs(x: i32) -> i32;
}

static mut GLOBAL_STATE: u32 = 0;
let _ = unsafe { abs(-1) };
let _r: &mut u32 = unsafe { &mut GLOBAL_STATE };
```

**ما يحدث خطوة خطوة:**
1. يرفض Rust 2024 السمة العارية `#[no_mangle]` على `bad_export` وكتلة الاستيراد `extern "C"` لـ `abs` ما لم تُوسم صراحةً بـ `#[unsafe(no_mangle)]` و`unsafe extern "C"`.
2. يحظر فحص `static_mut_refs` إنشاء مرجع `&mut GLOBAL_STATE` لأن المرجع الحصري يَعد محسّن المترجم **LLVM** بتفرد عالمي (`noalias`) يسهل خرقه عبر الخيوط.

### خطأ قريب 2: استدعاء `std::env::set_var` بلا `unsafe` (`E0133`)

على أنظمة واجهة التشغيل القياسية (**POSIX** مثل Linux وUnix) يقرأ كل من `getenv` (في C/FFI) و`std::env::var` مؤشّر **`environ`** العام دون قفل؛ لذلك أصبحت `std::env::set_var` و`remove_var` دوال `unsafe fn` في Rust 2024:

```rust
// ❌ في Rust 2024 أصبحت std::env::set_var و std::env::remove_var دوال unsafe fn
std::env::set_var("APP_MODE", "prod"); // خطأ ترجمة E0133: call to unsafe function
```

**لماذا يفشل؟** تعديل `environ` بينما يقرأ خيط آخر أو مكتبة C يسبّب **سباق بيانات (Data Race = UB)**. احصر استدعاءها في بداية `main()` قبل إنشاء أي خيط، أو استخدم **`std::process::Command::env`** الآمنة للعمليات الفرعية.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **شرط `safe fn` داخل `unsafe extern "C"`:** لا تَسمْ دالة FFI بـ `safe fn` إلا إذا كانت **كلّية (`Total`)** بلا أي شرط مسبق وبلا تفريغ `panic!`؛ لذلك تبقى `libc::abs` بصيغة `unsafe fn` بسبب `abs(c_int::MIN)`.
- **حدود `&raw` على `static mut`:** يمنع `&raw mut` إنشاء مرجع `&mut` يفرض `noalias` فوريًا، لكنه **لا يمنع سباق البيانات** إذا وصل خيطان دون مزامنة؛ فضّل `Atomic*`/`Mutex`/`OnceLock`/`LazyLock` دائمًا.
- **البديل الآمن لـ `env::set_var`:** مرّر هيكل `Config` صريحًا داخليًا، واستخدم `Command::env` للعمليات الفرعية.

## خطأ شائع

> **الخطأ:** وضع `#[allow(static_mut_refs)]` أو `#[allow(unsafe_op_in_unsafe_fn)]` لإسكات المترجم بعد الترقية إلى `edition = "2024"`، أو وسم `libc::abs` بـ `safe fn`.
> **التصحيح:** استبدل `static mut` بـ `Atomic*`/`Mutex` (أو `&raw` في المسار وحيد الخيط الموثّق)، واعزل كل عملية خطرة داخل `unsafe fn` بكتلة `unsafe { ... }` مرفقة بـ `// SAFETY:`.

## توقّع النتيجة

هل تُترجم الدالة التالية في `edition = "2024"` تحت `-D warnings` مع تفعيل `unsafe_op_in_unsafe_fn` افتراضيًا؟

```rust
/// # Safety
/// يجب أن يشير `p` إلى `i32` مهيّأ ومحاذٍ وصالح للقراءة.
unsafe fn read_i32(p: *const i32) -> i32 {
    // SAFETY: يضمن عقد `# Safety` صلاحية ومحاذاة `p` لقيمة `i32` مهيّأة.
    unsafe { *p }
}

let x = 77;
// SAFETY: `&raw const x` يشير إلى `x` الحيّ والمحاذى.
let v = unsafe { read_i32(&raw const x) };
println!("v={v}");
```

<details><summary>تحقق من توقعك</summary>

تُترجم بلا أي تحذير حتى تحت `-D warnings` وتطبع **`v=77`**! لأن التفكيك `*p` محصور داخل كتلة `unsafe { ... }` صريحة مع `// SAFETY:`.
</details>

## تحدي

اكتب في `edition = "2024"` دالة `unsafe fn toggle_flag_bit(flags: *mut u32, mask: u32) -> u32` تقلب بتّات `mask` (`^=`) داخل `*flags` وتلتزم بـ `unsafe_op_in_unsafe_fn`، ثم استدعِها عبر **`&raw mut`** وتحقّق من النتيجة عبر **`&raw const`**.

<details><summary>الحل المقترح</summary>

```rust
/// # Safety: يجب أن يكون `flags` محاذًى وصالحًا للقراءة والكتابة لـ `u32` دون ترادف.
unsafe fn toggle_flag_bit(flags: *mut u32, mask: u32) -> u32 {
    // SAFETY: يضمن عقد `# Safety` صلاحية ومحاذاة `flags` وعدم ترادفه.
    unsafe {
        *flags ^= mask;
        *flags
    }
}
let mut reg = 0b0101u32;
// SAFETY: `&raw mut reg` يشير إلى `reg` الحيّ والمحاذى دون مراجع متداخلة.
let updated = unsafe { toggle_flag_bit(&raw mut reg, 0b0011) };
// SAFETY: انتهى التعديل و`reg` حيّ ومهيّأ.
let observed = unsafe { *(&raw const reg) };
println!("updated={updated:#06b}, observed={observed:#06b}");
// updated=0b0110, observed=0b0110
```

**شرح خطوةً بخطوة:**
1. تحصر `toggle_flag_bit` عملية فكّ الإشارة والتعديل `*flags ^= mask` داخل كتلة `unsafe` صريحة امتثالًا لقواعد `unsafe_op_in_unsafe_fn` في Rust 2024.
2. يشتق المستدعي مؤشّرات خامًا عبر `&raw mut reg` للتعديل و`&raw const reg` للقراءة دون إنشاء مراجع وسيطة، فتتحوّل القيمة من `0b0101` إلى `0b0110`.

</details>

> **مختبر بداية عملي (`Starter Lab`) في [`ex-07-unsafe-ffi/src/edition2024.rs`](../exercises/ex-07-unsafe-ffi/src/edition2024.rs):**

- **التمارين:** طبّق `swap_with_raw_ptrs` (`unsafe_op_in_unsafe_fn`)، و`increment_via_raw_mut` (`&raw mut`/`&raw const`)، و`bump_static_mut_counter` (`static_mut_refs`)، و`double_via_safe_extern_c` مع `rl_ed2024_double_wrapping` (`#[unsafe(no_mangle)]` و`unsafe extern "C"` مع `safe fn`).
- **أوامر التحقق:** `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و`cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

## ملحق: جدول البوابات الست في Rust 2024 وقواعد ارتداد النوع `Never` (`!`)

### 1. بوابات التدقيق الست ومخطط مساحة التدقيق

تفرض كل بوابة في **Rust 2024** وسم `unsafe` صريحًا في نقطة الخطر نفسها — بدءًا من حدود `C ABI` وأقسام الملفات التنفيذية **Linux ELF** لدى الرابط، وحتى سباقات `environ` في POSIX وارتداد النوع `Never` (`!`) — كما يلخّص الجدول التالي:

| البوابة في Rust 2024 | الصيغة الإلزامية | ما الذي يُرفَض؟ | الخطر الأمني المُغلَق |
| --- | --- | --- | --- |
| **`unsafe extern "C"`** | `unsafe extern "C"` مع `safe fn`/`unsafe fn` | `extern "C"` بلا `unsafe` | توثيق صحة ABI وإخضاعها لـ `#![deny(unsafe_code)]` |
| **سمات الرابط `#[unsafe(...)]`** | `#[unsafe(no_mangle)]` / `export_name` / `link_section` | سمات رابط عارية بلا `unsafe(...)` | منع تصادم الرموز (`ODR`) وفساد أقسام Linux ELF |
| **`unsafe_op_in_unsafe_fn`** | حصر العمليات الخطرة داخل `unsafe { ... }` | عمليات خطرة مباشرة في جسم `unsafe fn` | تقليص مساحة التدقيق وفصل عقد `# Safety` |
| **`static_mut_refs` و`&raw`** | `Atomic*`/`Mutex`/`OnceLock` أو `&raw` | `&`/`&mut` لمتغيّر `static mut` | منع انتهاك `noalias` العالمي على `static mut` |
| **`std::env::set_var`/`remove_var`** | `unsafe { ... }` قبل الخيوط أو `Command::env` | استدعاؤهما كدوال آمنة | منع سباق البيانات على `environ` في POSIX |
| **ارتداد النوع `Never` (`!`)** | تقييد معامل النوع صراحةً بـ `::<T>` | ترك التعبيرات المتفرّعة غير مقيّدة | منع تصنيع قيمة غير مسكونة `!` في `unsafe` |

```text
                نمط مرفوض (خطر ضمني)                بوابة Rust 2024 الصريحة
                ────────────────────                ─────────────────────────────
FFI Block   :   extern "C" { fn f(); }       ===>   unsafe extern "C" { safe/unsafe fn f(); }
Linker Attr :   #[no_mangle]                 ===>   #[unsafe(no_mangle)]
unsafe fn   :   unsafe fn g() { *p; }        ===>   unsafe fn g() { unsafe { *p } }
static mut  :   &mut GLOBAL (noalias UB!)    ===>   &raw mut GLOBAL (أو Atomic*/Mutex)
POSIX env   :   env::set_var(...)            ===>   unsafe { env::set_var(...) }
```

### 2. النوع المتباعد **`Never` (`!`)** وارتداده في Rust 2024

النوع **`!`** (**Never Type**) نوع غير مسكون لا يحمل أي قيمة في الذاكرة؛ تعيده الدوال والتعبيرات التي **لا تعود أبدًا** (`panic!`، `std::process::exit`، أو حلقة `loop {}` بلا `break`). ولأنه مستحيل القيمة، **يتحوّل `!` تلقائيًا إلى أي نوع متوقّع** في أذرع `match` أو `if/else` (مثل `u32` أو `&str`):

```rust
fn abort_protocol(code: i32) -> ! {
    panic!("fatal FFI protocol error: {code}")
}
fn parse_port(raw: Result<u16, i32>) -> u16 {
    match raw {
        Ok(port) => port,
        Err(code) => abort_protocol(code), // `!` يتحوّل تلقائيًا إلى `u16`
    }
}
let port = parse_port(Ok(8080));
// SAFETY: نثبّت معامل النوع صراحةً بـ `::<u32>` منعًا لأي ارتداد ضمني إلى `!`.
let zeroed_u32 = unsafe { std::mem::MaybeUninit::<u32>::zeroed().assume_init() };
println!("port={port}, zeroed={zeroed_u32}");
// port=8080, zeroed=0
```

**شرح خطوةً بخطوة:**
1. تعيد الدالة `abort_protocol(code: i32) -> !` النوع المتباعد `!` لأنها تُطلق `panic!` ولا تعود أبدًا، فيتحوّل `!` تلقائيًا إلى `u16` في ذراع `Err` داخل `parse_port`.
2. نثبّت معامل النوع صراحةً بـ `MaybeUninit::<u32>::zeroed().assume_init()` لإنتاج `zeroed_u32 = 0` دون السماح بارتداد ضمني إلى `!`.

**لماذا يهمّ هذا في `unsafe` داخل Rust 2024؟** في **Rust 2024** ترتدّ التعبيرات المتباعدة غير المقيّدة إلى **`!`** بدل `()`. فإذا استدعيت دالة خطرة معمّمة مثل `std::mem::zeroed()` أو `ptr.read()` في فرع غير مقيّد النوع يرتدّ إلى `!`، فإن تصنيع قيمة من `!` يُعدّ **UB فوريًا** (أو ذعرًا في `zeroed::<!>()`). راجع تحذير `never_type_fallback_flowing_into_unsafe` عند الترقية وثبّت معامل النوع صراحةً بـ turbofish مثل `MaybeUninit::<u32>::zeroed()`.

---

- اعتمد **`unsafe extern "C"`** (مع التمييز بين `safe fn` الكلّية و`unsafe fn`) وسمات **`#[unsafe(no_mangle)]`** و **`#[unsafe(export_name)]`** و **`#[unsafe(link_section)]`** لتدقيق كامل حدود FFI.
- التزم بكتل `unsafe { ... }` داخل كل `unsafe fn` (`unsafe_op_in_unsafe_fn`)، واستبدل مراجع `static mut` بـ `Atomic*`/`Mutex`/`OnceLock` أو **`&raw const`/`&raw mut`**.
- تعامل مع **`std::env::set_var`/`remove_var`** كدوال `unsafe` بسبب سباق `environ` في POSIX، وثبّت معاملات النوع صراحةً في كود `unsafe` المعمّم أمام ارتداد النوع **`Never` (`!`)**.

**المصادر:** [The Rust 2024 Edition Guide (`unsafe extern`, Unsafe Attributes, `static_mut_refs`, `unsafe_op_in_unsafe_fn`, `set_var`, Never Type Fallback)](https://doc.rust-lang.org/edition-guide/rust-2024/)، [The Rust Reference (External Blocks & Attributes)](https://doc.rust-lang.org/reference/items/external-blocks.html)، [`std::env::set_var` Docs](https://doc.rust-lang.org/std/env/fn.set_var.html) | **السابق:** [7.5 المعقّمات والتتبع المهيكَل وتفريغ الذاكرة](05-sanitizers-tracing-and-core-dumps.md) | **التالي:** [8.1 تخطيط الذاكرة، محلية التخزين المؤقت، التشارك الزائف، و `SoA` مقابل `AoS`](../level-08-performance-profiling-simd/01-memory-layout-and-cache-locality.md) | **الدليل:** [دليل المستوى](./README.md)
