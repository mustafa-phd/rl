# 7.6 ميزات إصدار Rust 2024 الحديثة (`async || {}`, `use<..>`, `unsafe extern`, `LazyLock`)

يُعزّز إصدار **Rust 2024** الأمان الصريح ومرونة التزامن عبر ركائز متكاملة: الدوال المغلقة غير المتزامنة (**`async || {}`**)، والالتقاط الدقيق في `impl Trait` بـ **`use<..>`**، ووسم **`unsafe extern`** و **`#[unsafe(no_mangle)]`** الصريح في FFI، والتهيئة الكسولة الآمنة عبر الخيوط بـ **`std::sync::LazyLock`** و **`OnceLock`**، وحجز الكلمة المفتاحية **`gen`** (**`r#gen`**) وإسقاط المؤقتات المبكر في **`if let`**، إلى جانب قواعد `unsafe` الصارمة (**`unsafe_op_in_unsafe_fn`**، و **`static_mut_refs`**، ومعاملي **`&raw const`** / **`&raw mut`**).

## مثال عملي: `async || {}` و `use<..>` و `unsafe extern` و `LazyLock`/`OnceLock`

```rust,edition2024
use std::{ffi::{c_char, c_int}, pin::pin, sync::{LazyLock, OnceLock}, task::{Context, Poll, Waker}};

static ENGINE: LazyLock<&'static str> = LazyLock::new(|| "rust-2024");
static MAX_CONN: OnceLock<usize> = OnceLock::new();

mod c_abi {
    use std::ffi::c_int;

    #[unsafe(no_mangle)]
    pub extern "C" fn double_wrapping_c(x: c_int) -> c_int {
        x.wrapping_mul(2)
    }
}

unsafe extern "C" {
    safe fn double_wrapping_c(x: c_int) -> c_int; // ✅ دالة كلية بلا شروط مسبقة أو UB لأي قيمة c_int
    unsafe fn abs(x: c_int) -> c_int;             // ⚠️ تبقى unsafe لأن abs(c_int::MIN) يسبّب فيضانًا (UB) في C
    unsafe fn strlen(s: *const c_char) -> usize;  // تتطلب كتلة unsafe عند الاستدعاء
}

// التقاط دقيق: يلتقط 'a فقط لا 'b، فيسمح بإسقاط _label مبكرًا!
fn take_chars<'a, 'b>(s: &'a str, _label: &'b str) -> impl Iterator<Item = char> + use<'a> {
    s.chars().take(4)
}

fn poll_once<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(fut).poll(&mut cx) { Poll::Ready(v) => v, Poll::Pending => panic!("pending") }
}

fn main() {
    let _ = MAX_CONN.set(128);
    let mut log = String::from(*ENGINE);
    let mut append = async |suffix: &str| { log.push_str(suffix); log.len() }; // ✅ Async Closure
    let len = poll_once(append(":ok"));
    let iter = { let tmp = String::from("drop-me"); take_chars("rust2024", &tmp) };
    let head: String = iter.collect();
    // SAFETY: القيمة `-9` لا تساوي `c_int::MIN`، لذا لا يقع فيضان إشارة (UB) في `libc::abs`.
    let mag = unsafe { abs(-9) };
    let doubled = double_wrapping_c(mag); // لا تحتاج unsafe لأنها مُعلنة كـ safe fn وكلية على كل c_int
    // SAFETY: `c"rust"` نص C ثابت ومنتهٍ ببايت NUL صالح طوال استدعاء `strlen`.
    let c_len = unsafe { strlen(c"rust".as_ptr()) };
    assert_eq!((head.as_str(), doubled, c_len, *MAX_CONN.get().unwrap(), len), ("rust", 18, 4, 128, 12));
    println!("edition=2024 | head={head} | abs*2={doubled} | c_len={c_len} | max_conn={}", MAX_CONN.get().unwrap());
}
```

### مثال عملي: قواعد `unsafe` في Rust 2024 (`unsafe_op_in_unsafe_fn` و `&raw mut`)

```rust,edition2024
static mut COUNTER: u32 = 0;

/// # Safety
/// يجب استدعاؤها من خيط واحد فقط دون أي مرجع أو مؤشر آخر نشط إلى `COUNTER`.
unsafe fn bump_counter() -> u32 {
    // في Rust 2024: قاعدة unsafe_op_in_unsafe_fn مفعّلة كتحذير افتراضي (warn-by-default) وتُرفض مع -D warnings
    // واستخدام &raw mut / &raw const يمنع إنشاء مراجع محظورة (static_mut_refs)
    // SAFETY: يضمن عقد `# Safety` أعلاه استدعاءً وحيد الخيط دون ترادف على `COUNTER`،
    // لذا فإن تفكيك المؤشر الخام المشتق عبر `&raw mut`/`&raw const` سليم وخالٍ من سباق البيانات.
    unsafe {
        let ptr: *mut u32 = &raw mut COUNTER;
        *ptr += 1;
        *(&raw const COUNTER)
    }
}

fn main() {
    // SAFETY: البرنامج وحيد الخيط ولا يوجد أي مرجع أو مؤشر آخر نشط إلى `COUNTER`.
    let val = unsafe { bump_counter() };
    assert_eq!(val, 1);
    println!("counter={val}");
}
```

### مثال عملي: الكلمة المحجوزة `gen` (`r#gen`) وترتيب إسقاط المؤقتات في `if let`

```rust,edition2024
use std::sync::RwLock;

// في Rust 2024: `gen` كلمة محجوزة للمولّدات المستقبلية، لذا يلزم المعرّف الخام `r#gen`
fn next_gen(r#gen: u32) -> u32 {
    r#gen + 1
}

fn main() {
    let r#gen = next_gen(41);
    assert_eq!(r#gen, 42);

    let cache = RwLock::new(Vec::<u32>::new());

    // في Rust 2024: يسقط الحارس المؤقت `RwLockReadGuard` (أو `MutexGuard`) الناتج عن شرط `if let`
    // فور فشل النمط وقبل دخول فرع `else` — ما يمنع Deadlock كان يقع في Rust 2021 عند استدعاء `.write()`!
    let current = if let Some(&first) = cache.read().unwrap().first() {
        first
    } else {
        let mut w = cache.write().unwrap(); // ✅ يعمل بلا Deadlock في Rust 2024
        w.push(r#gen);
        w[0]
    };

    assert_eq!(current, 42);
    println!("gen={} | cached={current}", r#gen);
}
```

### خطأ قريب (Near-Miss)

```rust,edition2024
// ❌ كتابة extern "C" أو #[no_mangle] بدون unsafe في إصدار Rust 2024
#[no_mangle]
pub extern "C" fn bad_export() -> i32 { 1 }
extern "C" { fn abs(x: i32) -> i32; } // خطأ ترجمة في 2024: يجب كتابة `unsafe extern "C"` و `#[unsafe(no_mangle)]`
fn main() { let _ = unsafe { abs(-1) }; }
```

**لماذا يفشل؟** في **Rust 2024**، سمات الرابط مثل `no_mangle` و `export_name = "..."` و `link_section = "..."` قد تسبّب تصادم رموز أو وضع بيانات في قسم ذاكرة غير متوافق (UB)، وتصريح توقيع FFI خاطئ في `extern` يفسد الـ ABI؛ لذا يشترط المترجم **`#[unsafe(no_mangle)]`** و **`#[unsafe(export_name = "...")]`** و **`#[unsafe(link_section = "...")]`** و **`unsafe extern`** صراحةً!

## مقارنة ميزات Rust 2024 الأساسية

| الميزة | قبل Rust 2024 | في Rust 2024 | الفائدة الهندسية |
| --- | --- | --- | --- |
| **`async \|\| {}`** | `\|\| async move { ... }` (قيود استعارة صارمة) | دالة مغلقة غير متزامنة تستعير من بيئتها مباشرة | كتابة Callbacks غير متزامنة (مع `AsyncFn`/`AsyncFnMut`) بلا `Arc::clone` متكرر |
| **`impl Trait + use<..>`** | التقاط ضمني يربك مدد الصلاحية في RPIT | `impl Trait` يلتقط كل المدد افتراضيًا، و`use<'a>` يقيّدها بدقة | إسقاط المراجع المؤقتة مبكرًا دون أخطاء Borrow Checker |
| **`unsafe extern` / سمات الرابط** | `extern "C"` و `#[no_mangle]` و `#[export_name]` و `#[link_section]` بلا `unsafe` | إلزام `unsafe extern` و `#[unsafe(no_mangle)]` و `#[unsafe(export_name = "...")]` و `#[unsafe(link_section = "...")]` مع دعم `safe fn` و `unsafe fn` داخل الكتلة | تدقيق أمني دقيق لكل حدود FFI والرابط عبر `#![deny(unsafe_code)]` |
| **`std::env::set_var` / `remove_var`** | دالتان آمنتان رغم سباق البيانات في `environ` على POSIX | أصبحتا **`unsafe fn`** في Rust 2024 | منع سباقات البيانات الصامتة (UB) في البرامج متعددة الخيوط أو عبر C FFI |
| **`LazyLock` / `OnceLock`** | حزم خارجية (`lazy_static`, `once_cell`) | مدمجة في `std::sync` (آمنة للخيوط وصفر تبعيات) | تهيئة `static` كسولة أو لمرة واحدة بقيم وقت التشغيل |
| **`unsafe_op_in_unsafe_fn`** | جسم `unsafe fn` يعمل ككتلة `unsafe` ضمنية (`allow`) | تحذير افتراضي (`warn`) يدفع لعزل العمليات الخطرة داخل كتلة `unsafe { ... }` (ويفشل مع `-D warnings`) | فصل شروط المستدعي عن العمليات الخطرة وتقليص مساحة التدقيق |
| **`static_mut_refs`** | إنشاء `&` أو `&mut` لـ `static mut` مسموح مع خطر ترادف | مرفوض افتراضيًا (`deny`) لأي مرجع مشترك أو حصري لـ `static mut` | منع UB الصامت الناتج عن تداخل الاستعارات وتوجيه الكود لـ `Atomic*`/`Mutex` أو المؤشرات الخام |
| **`&raw const` / `&raw mut`** | ماكرو `addr_of!` / `addr_of_mut!` لإنشاء مؤشر خام | معاملان أصيلان في اللغة (منذ Rust 1.82) ينشئان `*const T` / `*mut T` مباشرةً | الوصول الآمن لمؤشرات `static mut` والحقول غير المحاذاة دون مرجع وسيط يسبب UB |
| **الكلمة المحجوزة `gen` (`r#gen`)** | معرّف عادي صالح لأسماء المتغيرات والدوال والحقول | كلمة مفتاحية محجوزة للمولّدات المستقبلية؛ يلزم استخدام `r#gen` عند التسمية | تهيئة اللغة لميزة المولّدات دون كسر لاحق؛ ويحوّلها `cargo fix --edition` تلقائيًا |
| **إسقاط مؤقتات `if let`** | تبقى القيم المؤقتة في شرط `if let` حية حتى نهاية فرع `else` | تسقط المؤقتات فور عدم تطابق النمط **قبل** دخول فرع `else` | منع اختناق الأقفال (Deadlocks) مع `MutexGuard`/`RwLockGuard` داخل فرع `else` |
| **نطاق مؤقتات التعبير الذيلّي (`Tail Expression Temporary Scope`)** | تبقى المؤقتات في السطر الأخير (التعبير المُعاد) للدالة أو الكتلة حيّة حتى **بعد** إسقاط المتغيرات المحلية | تسقط مؤقتات التعبير الذيلّي **قبل** إسقاط المتغيرات المحلية في نهاية الكتلة | تفادي اختناق الأقفال (`Deadlocks`) وتضارب الاستعارة في السطر الأخير من الدوال والكتل (بشكل مماثل لـ `if let`) |
| **`Future` و `IntoFuture` في الـ Prelude** | يلزم استيراد `std::future::{Future, IntoFuture}` صراحةً في كل ملف | مُدرجتان تلقائيًا في الـ Prelude (مثل `fn poll_once<F: Future>` أعلاه) | كتابة تواقيع غير متزامنة أنظف بلا استيرادات متكررة |

## تفكيك التواقيع الدقيقة: `+ use<'a, T, U>` و `pin!(fut)` و `F::Output`

تجمع أمثلة Rust 2024 ثلاث صيغ نوعية كثيفة؛ فهم آلية كل واحدة يمنع أخطاء الاستعارة والتثبيت المبهمة:

| الصيغة | الآلية الأساسية | فخ قريب (Near-Miss) |
| --- | --- | --- |
| **`impl Iterator<Item = &'a T> + use<'a, T, U>`** | في Rust 2024 يلتقط `-> impl Trait` **كل** معاملات النوع والثوابت والمدد في النطاق افتراضيًا؛ وعند كتابة `+ use<..>` لاستثناء مدة مؤقتة (مثل `'b`) يجب إدراج **جميع معاملات النوع (`T, U`) والمعاملات الثابتة (`const N`) الموجودة في النطاق** حتى لو لم تظهر في نوع الإرجاع — فقط **مدد الصلاحية** هي التي يجوز استثناؤها. | لدالة `<'a, 'b, T, U>` تُعيد `impl Iterator<Item = &'a T>`، كتابة `+ use<'a, T>` يرفضها المترجم لأن `U` موجود في النطاق ولم يُدرج في `use<..>`؛ الصحيح هو `+ use<'a, T, U>`. |
| **`pin!(fut)`** (`std::pin::pin!`) | تتطلب `Future::poll` مرجعًا مثبّتًا `Pin<&mut Self>` لأن آلة الحالة غير المتزامنة قد تحوي مراجع ذاتية لا يجوز نقلها بعد أول `poll`؛ يثبّت `pin!(fut)` المستقبل **على المكدس (Stack)** بصفر تخصيص على الكومة بدل `Box::pin(fut)`. | محاولة نقل `fut` خارج النطاق بعد `pin!(fut)` مرفوضة من المترجم لأن `pin!` يستهلكه داخل خانة محلية مثبّتة حتى سقوطها. |
| **`F::Output`** | **إسقاط نوع مرتبط (Associated Type Projection):** السمة `Future` تُعرّف نوعًا داخليًا `type Output;`، فكتابة `fn poll_once<F: Future>(fut: F) -> F::Output` تستخرج نوع النتيجة مباشرةً من `F` دون إضافة معامل نوع ثانٍ `<F, O>`. | الخلط بين `F::Output` (نوع مرتبط بسمة) و`F::new()` (دالة مرتبطة) يُربك قراءة التوقيع؛ الأوضح تذكّر أنه يُكافئ `<F as Future>::Output`. |

## لماذا يعمل هكذا ومتى يتوقف؟

- **شرط سلامة `safe fn` داخل `unsafe extern`:** لا يجوز وسم دالة FFI بـ `safe fn` إلا إذا كانت **كليّة (Total)** وتعمل بلا أي شروط مسبقة على المستدعي (مستحيل أن تُحدث UB لأي مدخلات آمنة ولا تُفرّغ `panic!` عبر C ABI). لذلك يجب أن تبقى `libc::abs` بصيغة `unsafe fn` لأن `abs(c_int::MIN)` يسبّب فيضان عدد صحيح بإشارة (**UB** في ISO C/POSIX)، بينما تصح `safe fn` لدالة مثل `double_wrapping_c` المبنية على `wrapping_mul`.
- **الالتقاط الافتراضي في Rust 2024:** كل `-> impl Trait` يلتقط تلقائيًا **كل** معاملات النوع والثوابت ومدد الصلاحية في النطاق؛ أضف **`+ use<'a>`** (أو `+ use<'a, T, U>` مع إدراج كل معاملات النوع والثوابت في النطاق، أو `+ use<>` عند غياب معاملات نوع/ثوابت) فقط عندما تريد استثناء مدة استعارة مؤقتة.
- **`LazyLock` مقابل `OnceLock` وتسمّم `LazyLock` (`Poisoning`):** استخدم **`LazyLock`** عندما تكون دالة التهيئة ثابتة ومعروفة مسبقًا، و**`OnceLock`** عندما تأتي القيمة لاحقًا من إعدادات وقت التشغيل (`.set(v)` أو `.get_or_init(...)`). **تنبيه مهم:** إذا أطلقت دالة التهيئة المغلقة داخل **`LazyLock`** ذعرًا (`panic!`)، يصبح الـ `LazyLock` **مسمومًا (`poisoned`)** فتُطلق كل محاولة وصول لاحقة إليه ذعرًا فوريًا (بخلاف `OnceLock::get_or_init` الذي لا يتسمّم ويسمح لمستدعٍ لاحق بإعادة محاولة التهيئة).
- **لماذا أصبحت `std::env::set_var` و `std::env::remove_var` دوال `unsafe` في Rust 2024؟** على أنظمة POSIX، يعتمد تعديل متغيرات البيئة على مؤشر `environ` العام غير المحمي بقفل؛ فتعديله أثناء قراءة خيط آخر أو مكتبة C عبر FFI (مثل `getenv` أو `std::env::var`) يسبّب سباق بيانات (Data Race = UB). لا تستدعهما إلا في برنامج وحيد الخيط قبل إطلاق أي خيوط، وفضّل تمرير الإعدادات عبر هياكل صريحة أو `Command::env` للعمليات الفرعية.
- **لماذا يُحذّر Rust 2024 من العمليات الخطرة داخل `unsafe fn` ويمنع مراجع `static mut`؟** وسم `unsafe fn` يعني أن على **المستدعي** الوفاء بشروط السلامة، لا أن كل سطر داخل الدالة خطير؛ لذا يُفعِّل Rust 2024 قاعدة `unsafe_op_in_unsafe_fn` كتحذير افتراضي (`warn`) لعزل العمليات الخطرة داخل `unsafe { ... }` ومنع أخطاء غير مقصودة أثناء التعديل. أما `static_mut_refs` فيرفض `&`/`&mut` لـ `static mut` لأن أي مرجع `&mut` يَعِد LLVM بتفرد عالمي (`noalias`) يسهل خرقه مع تعدد الخيوط أو الاستدعاء المتكرر (Reentrancy) مُحدِثًا UB فوريًا؛ استبدله بـ `Atomic*`/`Mutex`/`LazyLock` أو اشتق مؤشرًا خامًا عبر `&raw mut`/`&raw const`.
- **حدود ترتيب إسقاط المؤقتات في `if let` و `Tail Expression Temporary Scope` وحجز `gen`:** يسقط `MutexGuard`/`RwLockGuard` المؤقت قبل دخول فرع **`else`** فقط؛ أما داخل فرع التطابق (**`then`**) فيبقى الحارس حيًا حتى نهاية الكتلة، لذا لا تطلب قفلًا ثانيًا على نفس الكائن داخل فرع `then`. وبالمثل، يُسقِط نطاق مؤقتات التعبير الذيلّي (**`Tail Expression Temporary Scope`**) في Edition 2024 الحراس المؤقتين في السطر الأخير للكتلة أو الدالة **قبل** المتغيرات المحلية، مما يمنع اختناقات أقفال (`Deadlocks`) وتضارب أعمار كانت تقع في Edition 2021. أما `gen` فحُجزت تحضيرًا للمولّدات؛ استخدم `r#gen` عند الترحيل أو أعد تسمية المعرّف.

## خطأ شائع

> **الخطأ:** الاستمرار في إضافة حزم `lazy_static` أو `once_cell` لمشاريع جديدة، أو نسيان تحويل `#[no_mangle]` و `#[export_name = "..."]` و `#[link_section = "..."]` إلى صيغة `#[unsafe(...)]` عند الترقية إلى `edition = "2024"`.
> **التصحيح:** استخدم **`std::sync::LazyLock`** و **`OnceLock`** مباشرة من المكتبة القياسية، وغلّف سمات الرابط بـ **`#[unsafe(no_mangle)]`** و **`#[unsafe(export_name = "...")]`** و **`#[unsafe(link_section = "...")]`**، وشغّل `cargo fix --edition` قبل ترقية `Cargo.toml` إلى `edition = "2024"`.

## توقّع النتيجة

ماذا يطبع الكود عند استدعاء `OnceLock::set` مرتين على نفس المتغير الثابت؟

```rust,edition2024
use std::sync::OnceLock;
static CFG: OnceLock<u16> = OnceLock::new();
fn main() {
    println!("first={} | second={} | val={}", CFG.set(8080).is_ok(), CFG.set(9090).is_ok(), CFG.get().unwrap());
}
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`first=true | second=false | val=8080`**؛ لأن `OnceLock` يُهيّأ **مرة واحدة فقط** بشكل ذرّي وآمن بين الخيوط، وأي استدعاء لاحق لـ `set` يُعيد `Err(9090)` ويحافظ على القيمة الأولى.
</details>

## تحدي

اكتب في `edition = "2024"` دالة `first_n<'a, 'b>(nums: &'a [i32], _tag: &'b str, n: usize) -> impl Iterator<Item = &'a i32> + use<'a>` تعيد أول `n` عناصر وتسمح بإسقاط `_tag` قبل استهلاك المكرر، ثم اختبرها في `main`.

<details><summary>الحل المقترح</summary>

```rust,edition2024
fn first_n<'a, 'b>(nums: &'a [i32], _tag: &'b str, n: usize) -> impl Iterator<Item = &'a i32> + use<'a> {
    nums.iter().take(n)
}
fn main() {
    let data = [10, 20, 30, 40];
    let it = { let tag = String::from("temp"); first_n(&data, &tag, 2) };
    let out: Vec<i32> = it.copied().collect();
    assert_eq!(out, vec![10, 20]);
    println!("{out:?}");
}
```

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق تمارين Rust 2024: `swap_with_raw_ptrs` (`unsafe_op_in_unsafe_fn`)، و `increment_via_raw_mut` (`&raw mut`/`&raw const`)، و `default_runtime_tag`/`init_once_port` (`LazyLock`/`OnceLock`)، و `take_first_n` (`impl Iterator + use<'a, T>`) من اختبارات فاشلة بصفر تبعيات في [`ex-07-unsafe-ffi/src/edition2024.rs`](../exercises/ex-07-unsafe-ffi/src/edition2024.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و `cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

- استخدم **`async || {}`** لتبسيط الدوال المغلقة غير المتزامنة، و**`+ use<..>`** (بإدراج كل معاملات النوع والثوابت في النطاق) لضبط التقاط مدد الصلاحية في `impl Trait`.
- اعتمد **`unsafe extern`** (مع التمييز بين `safe fn` و `unsafe fn` داخله) و **`#[unsafe(no_mangle)]`** و **`#[unsafe(export_name = "...")]`** و **`#[unsafe(link_section = "...")]`** لجعل كل عقد FFI واضحًا وقابلًا للتدقيق في Rust 2024.
- تعامل مع **`std::env::set_var`** و **`std::env::remove_var`** كدوال `unsafe` بسبب سباق البيانات على `environ` في POSIX عند تعدد الخيوط أو C FFI، وفضّل تمرير الإعدادات صراحةً أو عبر `Command::env`.
- التزم بكتل `unsafe { ... }` الداخلية داخل `unsafe fn` (`unsafe_op_in_unsafe_fn`، تحذير افتراضي `warn`)، وتجنّب مراجع `static mut` (`static_mut_refs`) عبر `Atomic*`/`LazyLock` أو **`&raw const`** / **`&raw mut`**.
- استبدل `lazy_static`/`once_cell` بـ **`std::sync::LazyLock`** و **`OnceLock`**، واستخدم **`r#gen`** للمعرّفات المتعارضة مع الكلمة المحجوزة `gen`، واستفد من إسقاط مؤقتات `if let` قبل `else` لتفادي اختناق الأقفال.

**المصادر:** [The Rust 2024 Edition Guide](https://doc.rust-lang.org/edition-guide/rust-2024/)، توثيق [`std::sync::LazyLock`](https://doc.rust-lang.org/std/sync/struct.LazyLock.html) و [`OnceLock`](https://doc.rust-lang.org/std/sync/struct.OnceLock.html) | **السابق:** [7.5 المعقّمات والتتبع المهيكَل وتفريغ النواة](05-sanitizers-tracing-and-core-dumps.md) | **التالي:** [8.1 تخطيط الذاكرة، محلية الكاش، التشارك الزائف، و `SoA` مقابل `AoS`](../level-08-performance-profiling-simd/01-memory-layout-and-cache-locality.md)
