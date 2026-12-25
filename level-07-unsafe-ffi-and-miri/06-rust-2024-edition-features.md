# 7.6 قواعد `unsafe` و FFI والمتانة في إصدار Rust 2024

يُغلق إصدار **Rust 2024** ستّ ثغرات تدقيق ومتانة كانت تسمح بتسلّل **السلوك غير المعرّف (UB)** دون وسم `unsafe` صريح: إلزام **`unsafe extern`** وسمات الرابط **`#[unsafe(...)]`** في FFI، وتفعيل تحذير **`unsafe_op_in_unsafe_fn`** افتراضيًا لتقليص مساحة التدقيق داخل `unsafe fn`.

كما يحظر مراجع `static mut` عبر **`static_mut_refs`** لصالح **`&raw const`** / **`&raw mut`** والأنواع المتزامنة، ويحوّل **`std::env::set_var`** / **`remove_var`** إلى `unsafe fn` بسبب سباق البيانات على `environ` في POSIX، ويغيّر ارتداد النوع **`Never` (`!`)** لحماية الكود المعمّم و`unsafe` من تصنيع قيم `()` صامتًا.

**خريطة الدرس:**
- **الخريطة الشاملة (بوابات التدقيق الست في Rust 2024):** القاعدة الإلزامية لكل بوابة ومخطط مساحة التدقيق قبل كتابة الكود.
- **حدود FFI والرابط:** حرفيات `c"..."`، سمات `#[unsafe(...)]`، و`unsafe extern "C"` (`safe fn` مقابل `unsafe fn`).
- **تقليص مساحة التدقيق ومنع الترادف العالمي:** `unsafe_op_in_unsafe_fn` و`static_mut_refs` والاعتماد على `&raw const`/`&raw mut` أو `Atomic*`.
- **ارتداد نوع `Never` (`!`) وسباقات POSIX في `std::env::set_var`:** الأمثلة العملية وأخطاء القرب.

## بوابات التدقيق الست لـ `unsafe` و FFI والمتانة في Rust 2024

قبل التطبيق العملي، يلخّص الجدول التالي البوابات الست الإلزامية في **Rust 2024**، والنمط المرفوض الذي يمنعه المترجم في كل منها:

| البوابة في Rust 2024 | الصيغة الإلزامية | ما الذي يُرفَض؟ | الخطر الأمني الذي تُغلقه |
| --- | --- | --- | --- |
| **`unsafe extern "C"` (`safe fn`/`unsafe fn`)** | `unsafe extern "C"` للكتلة، مع تمييز صريح بين `safe fn` (كليّة بلا شروط) و`unsafe fn` | كتلة `extern "C"` بلا `unsafe` | توثيق صحة تواقيع ABI عند مصدرها وإخضاعها لـ `#![deny(unsafe_code)]` |
| **سمات الرابط `#[unsafe(...)]`** | `#[unsafe(no_mangle)]`، `#[unsafe(export_name = "...")]`، و`#[unsafe(link_section = "...")]` | سمات الرابط العارية بلا غلاف `unsafe(...)` | منع تصادم رموز الرابط (`ODR`/Symbol Collision) وأخطاء أقسام ELF/Mach-O الصامتة |
| **`unsafe_op_in_unsafe_fn`** | حصر كل عملية خطرة داخل `unsafe { ... }` مع تعليق `// SAFETY:` حتى داخل `unsafe fn` | تنفيذ عمليات خطرة مباشرةً في جسم `unsafe fn` بلا كتلة `unsafe` | فصل عقد المستدعي (`# Safety`) عن العمليات الخطرة وتقليص مساحة التدقيق عند الصيانة |
| **`static_mut_refs` و `&raw`** | `Atomic*`/`Mutex`/`OnceLock`/`LazyLock`، أو **`&raw const`** / **`&raw mut`** عند الضرورة | إنشاء مراجع `&`/`&mut` لمتغير `static mut` (`deny` افتراضيًا) | منع انتهاك `noalias` العالمي على `static mut` في الخيوط أو الاستدعاء المتكرّر |
| **`std::env::set_var` / `remove_var`** | استدعاء صريح داخل `unsafe { ... }` (وحصره قبل إنشاء الخيوط) أو استخدام `Command::env` | استدعاء `set_var`/`remove_var` كدوال آمنة بلا `unsafe` | منع سباق البيانات (`UB`) مع `getenv` في C/FFI أو خيوط Rust الأخرى |
| **ارتداد النوع `Never` (`!`)** | تقييد معامل النوع صراحةً بـ turbofish (مثل `::<u32>`) عند استدعاء دوال معمّمة أو `unsafe` | ترك التعبيرات المتفرّعة غير المقيّدة تعتمد على استدلال ضمني | كشف الاستدعاءات المعمّمة و`unsafe` (مثل `mem::zeroed` / `Default`) التي قد تصنّع قيمة غير مسكونة `!` |

### مخطط حدود التدقيق في Rust 2024 (`unsafe` Audit Surface)

يبيّن المخطط التالي كيف يضيّق Rust 2024 مساحة التدقيق ويُلزم بوسم كل بوابة خطر صراحةً قبل أن يقبل المترجم الشيفرة:

```text
                نمط مرفوض (خطر ضمني)                بوابة Rust 2024 الصريحة
                ────────────────────                ─────────────────────────────
FFI Block   :   extern "C" { fn f(); }       ===>   unsafe extern "C" { safe/unsafe fn f(); }
Linker Attr :   #[no_mangle]                 ===>   #[unsafe(no_mangle)]
unsafe fn   :   unsafe fn g() { *p; }        ===>   unsafe fn g() { unsafe { *p } }
static mut  :   &mut GLOBAL (noalias UB!)    ===>   &raw mut GLOBAL (أو Atomic*/Mutex)
POSIX env   :   env::set_var(...)            ===>   unsafe { env::set_var(...) }
```

بفضل هذه البوابات الخمس يصبح كل موضع قد يُنتج UB مرئيًا لمراجعي الأمن ولسمة `#![deny(unsafe_code)]` دون استثناءات خفية.

## مثال عملي: `unsafe extern "C"` وسمات الرابط `#[unsafe(...)]`

قبل قراءة المثال الجامع، لاحظ ثلاث لبنات بسيطة في Rust 2024:
- **`#[unsafe(no_mangle)]` و `#[unsafe(export_name = "...")]`:** تُصدّران الدالة باسم رمز محدد وتُوسمان بـ `unsafe(...)` لأن تصادم الأسماء في الرابط يسبّب UB.
- **`unsafe extern "C" { ... }` مع `safe fn` و `#[link_name = "..."]`:** تُغلَّف الكتلة كاملة بـ `unsafe`، ثم نُعلّم الدوال الكلّية الخالية من الشروط المسبقة بـ `safe fn` (تُستدعى بلا `unsafe`) بينما تبقى المشروطة `unsafe fn`.
- **حرفيات نصوص C (`c"rust2024"`):** تُنتج مرجع `&'static CStr` منتهيًا ببايت `\0` وقت الترجمة بصفر تخصيص:

```rust
let label = c"rust2024";
assert_eq!(label.to_bytes(), b"rust2024");
```

والآن نجمع التصدير والاستيراد الآمن والمشروط وحرفية `c"..."` في مثال واحد متكامل:

```rust
use std::ffi::{c_char, c_int};

mod c_abi {
    use std::ffi::c_int;

    // في Rust 2024: السمات التي تؤثّر في رموز الرابط تتطلب وسم `unsafe(...)` صراحةً
    #[unsafe(no_mangle)]
    pub extern "C" fn clamp_percent_c(v: c_int) -> c_int {
        v.clamp(0, 100)
    }

    #[unsafe(export_name = "rl_add_saturating_c")]
    pub extern "C" fn add_saturating_internal(a: c_int, b: c_int) -> c_int {
        a.saturating_add(b)
    }
}

// في Rust 2024: إعلان كتلة `extern` نفسها يتطلب `unsafe` لأن توقيع ABI خاطئ يسبّب UB
unsafe extern "C" {
    // ✅ دالتان كليّتان (Total) بلا شروط مسبقة ولا تفريغ panic عبر C ABI
    safe fn clamp_percent_c(v: c_int) -> c_int;
    #[link_name = "rl_add_saturating_c"]
    safe fn add_saturating_c(a: c_int, b: c_int) -> c_int;

    // ⚠️ تبقى unsafe لأن abs(c_int::MIN) يسبّب فيضان عدد صحيح بإشارة (UB) في ISO C
    unsafe fn abs(x: c_int) -> c_int;
    // ⚠️ تبقى unsafe لأن strlen تشترط مؤشّرًا غير صفري لبايتات منتهية بـ NUL
    unsafe fn strlen(s: *const c_char) -> usize;
}

// SAFETY: القيمة `-9` ليست `c_int::MIN`، لذا لا يقع فيضان إشارة في `libc::abs`.
let mag = unsafe { abs(-9) };
// استدعاءان آمنان بلا كتلة `unsafe` لأنهما مُعلنان `safe fn` وكلّيان على كل `c_int`
let pct = clamp_percent_c(mag * 20);
let clamped = add_saturating_c(c_int::MAX, 10);

// SAFETY: `c"rust2024"` نص C ثابت ومنتهٍ ببايت NUL صالح طوال استدعاء `strlen`.
let c_len = unsafe { strlen(c"rust2024".as_ptr()) };

assert_eq!((pct, clamped, c_len), (100, c_int::MAX, 8));
println!("pct={pct} | clamped={clamped} | c_len={c_len}");
// pct=100 | clamped=2147483647 | c_len=8
```

### مثال عملي: `unsafe_op_in_unsafe_fn`، `static_mut_refs`، والترحيل إلى `&raw` و`Atomic*`

يُغلق Rust 2024 ثغرتَين متلازمتَين في التدقيق والحالة العالمية قبل تشغيل الشيفرة التالية:

- **`unsafe_op_in_unsafe_fn`:** حتى داخل دالة مُعلَنة `unsafe fn`، يجب حصر كل عملية خطرة داخل كتلة `unsafe { ... }` صريحة مع تعليق `// SAFETY:` بدل عدّ جسم الدالة كاملًا غير آمن.
- **`static_mut_refs` والبديلان الآمنان:** يُحظر إنشاء مراجع `&`/`&mut` لمتغير `static mut` لمنع الترادف متعدد الخيوط؛ استبدلها أولًا بنوع ذرّي متزامن مثل `AtomicU64`، وعند الضرورة القصوى اشتقّ مؤشّرًا خامًا مباشرةً بـ **`&raw mut`** و **`&raw const`** دون إنشاء مرجع وسيط.

```rust
use std::sync::atomic::{AtomicU64, Ordering};

// الخيار الأوّل (المفضّل دائمًا للحالة العالمية المشتركة): نوع متزامن آمن بلا `static mut`
static SAFE_REQUESTS: AtomicU64 = AtomicU64::new(0);

// الخيار الثاني (فقط عند الحاجة المبرّرة لـ `static mut` مثل حدود FFI/مقاطعات):
static mut RAW_COUNTER: u32 = 0;

/// # Safety
/// يجب استدعاؤها من خيط واحد فقط دون أي مؤشّر آخر نشط إلى `RAW_COUNTER`.
unsafe fn bump_raw_counter() -> u32 {
    // في Rust 2024: تحذير `unsafe_op_in_unsafe_fn` مفعّل افتراضيًا (ويفشل مع `-D warnings`)؛
    // يجب حصر العمليات الخطرة داخل كتلة `unsafe { ... }` صريحة مع تعليق `// SAFETY:`.
    // كما ترفض قاعدة `static_mut_refs` إنشاء `&RAW_COUNTER` أو `&mut RAW_COUNTER`؛
    // لذا نشتق مؤشّرات خامًا مباشرةً عبر `&raw mut` و `&raw const`.
    // SAFETY: يضمن عقد `# Safety` استدعاءً وحيد الخيط بلا ترادف على `RAW_COUNTER`.
    unsafe {
        let ptr: *mut u32 = &raw mut RAW_COUNTER;
        *ptr += 1;
        *(&raw const RAW_COUNTER)
    }
}

SAFE_REQUESTS.fetch_add(1, Ordering::Relaxed);
// SAFETY: البرنامج وحيد الخيط ولا يوجد أي مؤشّر آخر نشط إلى `RAW_COUNTER`.
let raw_val = unsafe { bump_raw_counter() };

assert_eq!(SAFE_REQUESTS.load(Ordering::Relaxed), 1);
assert_eq!(raw_val, 1);
println!("safe_requests=1 | raw_counter={raw_val}");
// safe_requests=1 | raw_counter=1
```

### مثال عملي: ارتداد نوع `Never` (`!`) في Rust 2024 وأثره على الدوال المعمّمة و`unsafe`

في **Rust 2024** ترتدّ التعبيرات المتفرّعة غير المقيّدة (`diverging expressions`) افتراضيًا إلى النوع غير المسكون **`!`** (**Never Type** — نوع لا يملك **أي** قيمة صالحة في الذاكرة!).

- **الأثر الحرج على المتانة (`Soundness`) وكود `unsafe`/FFI:**
  - إذا استدعيت دالة معمّمة خطرة مثل `unsafe { std::mem::zeroed() }` أو `unsafe { ptr.read() }` في سياق يرتدّ فيه نوع الإرجاع إلى **`!`**، فإن تصنيع قيمة من نوع غير مسكون `!` يُعدّ **UB فوريًا** (أو يطلق ذعرًا فوريًا في `zeroed::<!>()`!).
  - وبالمثل، إذا اعتمدت دالة FFI معمّمة على سمة مثل `FromRaw` أو `Default` في فرع متفرّع، فإن ارتداد النوع إلى `!` يمنع تصنيع قيمة `()` صامتًا ويجبرك على تحديد النوع صراحةً (مثل `foo::<()>()`) لتفادي أخطاء متانة خفية.

```rust
// في Rust 2024: دالة معمّمة تقبل نوعًا محدّدًا (أو متفرّعًا) دون الاعتماد على ارتداد `()` الضمني
fn decode_or_abort<T: Default>(ok: bool) -> T {
    if ok {
        T::default()
    } else {
        panic!("unrecoverable FFI status")
    }
}

// عند استدعاء دالة معمّمة في مسار عادي، حدّد النوع صراحةً بدل تركه يعتمد على ارتداد النوع
let val: u32 = decode_or_abort(true);
assert_eq!(val, 0);

// مثال توضيحي لقاعدة ارتداد `!` في Rust 2024:
// لو كُتب `let _x = if flag { return; } else { std::mem::zeroed() };`
// سيرتدّ النوع غير المقيّد إلى `!` (نوع غير مسكون -> UB/ذعر فوري!).
// الحل السليم دائمًا: تقييد النوع صراحةً بـ turbofish مثل `MaybeUninit::<u32>::zeroed()`.
// SAFETY: جميع البتات الصفرية تمثيل صالح ومهيّأ للنوع البدائي `u32` (مقيّد صراحةً دون ارتداد إلى `!`).
let zeroed_u32 = unsafe { std::mem::MaybeUninit::<u32>::zeroed().assume_init() };
assert_eq!(zeroed_u32, 0);
println!("never-fallback-safe: val={val}, zeroed={zeroed_u32}");
// never-fallback-safe: val=0, zeroed=0
```

### خطأ قريب (Near-Miss): رفض `extern "C"` و`#[no_mangle]` و`&mut STATIC_MUT` في Rust 2024

فيما يلي ثلاث كتابات كانت شائعة في إصدارات Rust السابقة، لكنها تفشل فورًا في **Rust 2024** لأنها تُخفي شروط السلامة عن المترجم وعن `#![deny(unsafe_code)]`:

<!-- verify: uncoded-compile-fail -->
```rust
// ❌ في Rust 2024 تُرفض سمات الرابط العارية و extern بلا unsafe ومراجع static mut!
#[no_mangle]
pub extern "C" fn bad_export() -> i32 { 1 }

extern "C" {
    fn abs(x: i32) -> i32;
}

static mut GLOBAL_STATE: u32 = 0;

let _ = unsafe { abs(-1) };
// ❌ static_mut_refs: خطأ ترجمة في 2024 (مرفوض افتراضيًا — يجب استخدام &raw mut أو AtomicU32)
let _r: &mut u32 = unsafe { &mut GLOBAL_STATE };
```

**لماذا يفشل؟** يفرض **Rust 2024** ثلاث بوابات تدقيق إلزامية:
1. **`#[unsafe(no_mangle)]`** (ومثله `#[unsafe(export_name = "...")]` و`#[unsafe(link_section = "...")]`) لأن تصادم الرموز في الرابط أو وضع بيانات في قسم غير متوافق (مثل قسم قراءة فقط أو غير قابل للتنفيذ) يسبّب **UB صامتًا**، كما يسمح لـ `#![deny(unsafe_code)]` باكتشافها فورًا.
2. **`unsafe extern "C"`** لأن تصريح توقيع FFI خاطئ يُفسد الـ ABI حتى قبل استدعاء الدالة.
3. **`static_mut_refs`** لأن إنشاء `&mut GLOBAL_STATE` يَعد LLVM بتفرد عالمي (`noalias`) يسهل خرقه عبر تعدد الخيوط أو الاستدعاء المتكرّر (Reentrancy).

### خطأ قريب إضافي (Near-Miss): استدعاء `std::env::set_var` بلا `unsafe` في Rust 2024

تعديل متغيرات البيئة أثناء تشغيل خيوط أخرى قد يسبّب سباق بيانات في مؤشّر `environ` على أنظمة POSIX، لذلك أصبحت `std::env::set_var` في Rust 2024 دالة `unsafe fn` يرفض المترجم استدعاءها مباشرةً (`E0133`):

```rust
// ❌ في Rust 2024 أصبحت std::env::set_var و std::env::remove_var دوال unsafe fn!
std::env::set_var("APP_MODE", "prod"); // خطأ ترجمة E0133: call to unsafe function `std::env::set_var` is unsafe
```

**لماذا يفشل؟** على أنظمة POSIX يقرأ كل من `getenv` (في مكتبات C وFFI) و`std::env::var` مؤشّر **`environ`** العام دون قفل متزامن؛ فاستدعاء `setenv`/`unsetenv` من خيط بينما يقرأ خيط آخر أو مكتبة C يسبّب **سباق بيانات (Data Race = UB)** وتحطمًا عشوائيًا في الذاكرة.

## لماذا يعمل هكذا ومتى يتوقف؟

- **شرط سلامة `safe fn` داخل `unsafe extern "C"`:** لا يجوز وسم دالة FFI بـ `safe fn` إلا إذا كانت **كليّة (Total)** ولا تحمل أي شرط مسبق على المستدعي (يستحيل أن تُحدث UB لأي مدخلات آمنة ولا تُفرّغ استثناء/ذعر عبر C ABI). لذلك يجب أن تبقى `libc::abs` بصيغة `unsafe fn` لأن `abs(c_int::MIN)` يسبّب فيضان عدد صحيح بإشارة (**UB** في ISO C)، بينما تصح `safe fn` لدالة مثل `clamp_percent_c` المبنية على `clamp(0, 100)`.
- **حدود `&raw const` / `&raw mut` على `static mut`:** تفادي `static_mut_refs` عبر `&raw mut` **لا يجعل الوصول آمنًا بين الخيوط تلقائيًا**! هو يمنع فقط إنشاء مرجع `&mut` يفرض `noalias` فوريًا؛ أما إن وصل خيطان إلى `static mut` دون مزامنة فسيظل **سباق بيانات (UB)** يكشفه Miri وTSan. استخدم `Atomic*` أو `Mutex` أو `OnceLock`/`LazyLock` متى أمكن، واحصر `static mut` + `&raw` في حالات وحيدة الخيط أو حدود عتاد/FFI مُثبتة العزل.
- **البديل الآمن لـ `std::env::set_var` و`remove_var`:** لا تستدعهما إلا في بداية `main()` **قبل إنشاء أي خيط** (ومع التأكّد من عدم وجود مكتبات C تنشئ خيوطًا خفية في الخلفية). لتمرير متغيرات بيئة إلى عملية فرعية دون تعديل بيئة العملية الحالية، استخدم **`std::process::Command::env`** الآمنة تمامًا؛ وللإعدادات الداخلية مرّر هيكل `Config` صريحًا.
- **متى يبرز خطر ارتداد `!` عند الترقية إلى Rust 2024؟** عند ترقية شيفرة `unsafe` تستخدم `mem::zeroed()` أو `ptr::read()` أو دوال FFI معمّمة `fn call<T>() -> T` داخل فرع متفرّع أو غير مقيد النوع؛ راجع تحذيرات `never_type_fallback_flowing_into_unsafe` قبل الترقية وثبّت معامل النوع صراحةً بـ turbofish (`::<()>` أو `::<u32>`).

## خطأ شائع

> **الخطأ:** وضع `#[allow(static_mut_refs)]` أو `#[allow(unsafe_op_in_unsafe_fn)]` لإسكات المترجم بعد الترقية إلى `edition = "2024"`، أو وسم دالة C مثل `libc::abs` بـ `safe fn` داخل `unsafe extern "C"`.
> **التصحيح:** أزِل `static mut` لصالح `Atomic*`/`Mutex`/`OnceLock` (أو `&raw mut` في المسار وحيد الخيط الموثّق)، واعزل كل عملية خطرة داخل `unsafe fn` بكتلة `unsafe { ... }` مرفقة بتعليق `// SAFETY:`، ولا تسمّ أي دالة FFI بـ `safe fn` إلا بعد إثبات أنها كليّة بلا أي شرط مسبق.

## توقّع النتيجة

ما الفرق عند ترجمة الدالة التالية في `edition = "2024"` مع العلم أن `unsafe_op_in_unsafe_fn` مفعّل كتحذير افتراضي (`-D warnings` يرفضه)؟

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

تُترجم بلا أي تحذير حتى تحت `-D warnings` وتطبع **`v=77`**!
لأن التفكيك `*p` محصور داخل كتلة **`unsafe { ... }`** صريحة مع تعليق `// SAFETY:`، بينما لو حُذفت الكتلة الداخلية لرفضها `unsafe_op_in_unsafe_fn` تحت `-D warnings` في Rust 2024.
</details>

## تحدي

اكتب في `edition = "2024"` دالة `unsafe fn toggle_flag_bit(flags: *mut u32, mask: u32) -> u32` تقلب بتّات القناع `mask` (`^=`) داخل `*flags` وتلتزم بقاعدة `unsafe_op_in_unsafe_fn` (كتلة `unsafe { ... }` داخلية مع `// SAFETY:` وقسم `# Safety`)، ثم استدعِها بتمرير مؤشّر خام مشتق عبر **`&raw mut`** وتحقق من النتيجة عبر **`&raw const`**.

<details><summary>الحل المقترح</summary>

```rust
/// # Safety
/// يجب أن يكون `flags` مؤشّرًا محاذًى وصالحًا للقراءة والكتابة لقيمة `u32` مهيّأة
/// دون أي مرجع أو مؤشّر متداخل نشط طوال الاستدعاء.
unsafe fn toggle_flag_bit(flags: *mut u32, mask: u32) -> u32 {
    // SAFETY: يضمن عقد `# Safety` صلاحية ومحاذاة `flags` وعدم ترادفه.
    unsafe {
        *flags ^= mask;
        *flags
    }
}

let mut reg = 0b0101u32;
let p_mut: *mut u32 = &raw mut reg;
// SAFETY: `p_mut` مشتق للتو من `reg` الحيّ والمحاذى ولا توجد مراجع أخرى نشطة.
let updated = unsafe { toggle_flag_bit(p_mut, 0b0011) };

let p_const: *const u32 = &raw const reg;
// SAFETY: انتهى استخدام `p_mut` قبل اشتقاق `p_const`، و `reg` حيّ ومهيّأ.
let observed = unsafe { *p_const };
assert_eq!((updated, observed), (0b0110, 0b0110));
println!("flags={updated:#06b}");
// flags=0b0110
```

</details>

> **مختبر بداية عملي (`Starter Lab`) في [`ex-07-unsafe-ffi/src/edition2024.rs`](../exercises/ex-07-unsafe-ffi/src/edition2024.rs):**

- **التمارين (قواعد `unsafe` و FFI في Rust 2024):** طبّق `swap_with_raw_ptrs` (`unsafe_op_in_unsafe_fn`)، `increment_via_raw_mut` (`&raw mut`/`&raw const`)، `bump_static_mut_counter` (`static_mut_refs`)، و`double_via_safe_extern_c` مع `rl_ed2024_double_wrapping` (`#[unsafe(no_mangle)]` و`unsafe extern "C"` مع `safe fn`).
- **أوامر التحقق:** `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و `cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

- اعتمد **`unsafe extern "C"`** (مع التمييز الدقيق بين `safe fn` الكليّة و`unsafe fn`) وسمات الرابط **`#[unsafe(no_mangle)]`** و **`#[unsafe(export_name = "...")]`** و **`#[unsafe(link_section = "...")]`** لتدقيق كامل حدود FFI تحت `#![deny(unsafe_code)]`.
- التزم بكتل `unsafe { ... }` الداخلية داخل كل `unsafe fn` (`unsafe_op_in_unsafe_fn`)، واستبدل مراجع `static mut` (`static_mut_refs`) بـ `Atomic*`/`Mutex`/`OnceLock` أو **`&raw const`** / **`&raw mut`**.
- تعامل مع **`std::env::set_var`** و **`std::env::remove_var`** كدوال `unsafe` بسبب سباق البيانات على `environ` في POSIX عند تعدد الخيوط أو C FFI، وفضّل `Command::env` للعمليات الفرعية.
- انتبه لارتداد النوع **`Never` (`!`)** في Rust 2024 عند استدعاء دوال معمّمة أو `unsafe` (مثل `mem::zeroed`/`ptr::read`) وثبّت معامل النوع صراحةً لتفادي UB أو أخطاء استدلال صامتة.

**المصادر:** [The Rust 2024 Edition Guide (`unsafe extern`, Unsafe Attributes, `static_mut_refs`, `unsafe_op_in_unsafe_fn`, `set_var`, Never Type Fallback)](https://doc.rust-lang.org/edition-guide/rust-2024/)، [The Rust Reference (External Blocks & Attributes)](https://doc.rust-lang.org/reference/items/external-blocks.html)، [`std::env::set_var` Docs](https://doc.rust-lang.org/std/env/fn.set_var.html) | **السابق:** [7.5 المعقّمات والتتبع المهيكَل وتفريغ النواة](05-sanitizers-tracing-and-core-dumps.md) | **التالي:** [8.1 تخطيط الذاكرة، محلية الكاش، التشارك الزائف، و `SoA` مقابل `AoS`](../level-08-performance-profiling-simd/01-memory-layout-and-cache-locality.md) | **الدليل:** [دليل المستوى](./README.md)
