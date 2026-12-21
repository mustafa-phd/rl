# 7.6 ميزات إصدار Rust 2024 الحديثة (`async || {}`, `use<..>`, `unsafe extern`, `LazyLock`)

يُعزّز إصدار **Rust 2024** الأمان الصريح ومرونة التزامن عبر ركائز متكاملة: الدوال المغلقة غير المتزامنة (**`async || {}`**)، والالتقاط الدقيق في `impl Trait` بـ **`use<..>`**، ووسم **`unsafe extern`** و **`#[unsafe(no_mangle)]`** الصريح في FFI، والتهيئة الكسولة الآمنة عبر الخيوط بـ **`std::sync::LazyLock`** و **`OnceLock`**، إلى جانب قواعد `unsafe` الصارمة (**`unsafe_op_in_unsafe_fn`**، و **`static_mut_refs`**، ومعاملي **`&raw const`** / **`&raw mut`**).

## مثال عملي: `async || {}` و `use<..>` و `unsafe extern` و `LazyLock`/`OnceLock`

```rust,edition2024
use std::{ffi::c_char, pin::pin, sync::{LazyLock, OnceLock}, task::{Context, Poll, Waker}};

static ENGINE: LazyLock<&'static str> = LazyLock::new(|| "rust-2024");
static MAX_CONN: OnceLock<usize> = OnceLock::new();

#[unsafe(no_mangle)]
pub extern "C" fn double_val(x: i32) -> i32 { x * 2 }

unsafe extern "C" {
    safe fn abs(x: i32) -> i32;               // ✅ إعلان دالة FFI آمنة: تُستدعى بلا كتلة unsafe
    unsafe fn strlen(s: *const c_char) -> usize; // تتطلب كتلة unsafe عند الاستدعاء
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
    let mag = abs(-9); // لا تحتاج unsafe لأنها مُعلنة كـ safe fn
    // SAFETY: `c"rust"` نص C ثابت ومنتهٍ ببايت NUL صالح طوال استدعاء `strlen`.
    let c_len = unsafe { strlen(c"rust".as_ptr()) };
    assert_eq!((head.as_str(), double_val(mag), c_len, *MAX_CONN.get().unwrap(), len), ("rust", 18, 4, 128, 12));
    println!("edition=2024 | head={head} | abs*2={} | c_len={c_len} | max_conn={}", double_val(mag), MAX_CONN.get().unwrap());
}
```

### مثال عملي: قواعد `unsafe` في Rust 2024 (`unsafe_op_in_unsafe_fn` و `&raw mut`)

```rust,edition2024
static mut COUNTER: u32 = 0;

/// # Safety
/// يجب استدعاؤها من خيط واحد فقط دون أي مرجع أو مؤشر آخر نشط إلى `COUNTER`.
unsafe fn bump_counter() -> u32 {
    // في Rust 2024: كتلة unsafe داخلية إلزامية (unsafe_op_in_unsafe_fn)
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
| **`unsafe_op_in_unsafe_fn`** | جسم `unsafe fn` يعمل ككتلة `unsafe` ضمنية (`allow`) | تحذير افتراضي (`warn`) يُلزم بكتلة `unsafe { ... }` داخلية | فصل شروط المستدعي عن العمليات الخطرة وتقليص مساحة التدقيق |
| **`static_mut_refs`** | إنشاء `&` أو `&mut` لـ `static mut` مسموح مع خطر ترادف | مرفوض افتراضيًا (`deny`) لأي مرجع مشترك أو حصري لـ `static mut` | منع UB الصامت الناتج عن تداخل الاستعارات وتوجيه الكود لـ `Atomic*`/`Mutex` أو المؤشرات الخام |
| **`&raw const` / `&raw mut`** | ماكرو `addr_of!` / `addr_of_mut!` لإنشاء مؤشر خام | معاملان أصيلان في اللغة (منذ Rust 1.82) ينشئان `*const T` / `*mut T` مباشرةً | الوصول الآمن لمؤشرات `static mut` والحقول غير المحاذاة دون مرجع وسيط يسبب UB |

## لماذا يعمل هكذا ومتى يتوقف؟

- **الالتقاط الافتراضي في Rust 2024:** كل `-> impl Trait` يلتقط تلقائيًا **كل** معاملات النوع ومدد الصلاحية في النطاق؛ أضف **`+ use<'a>`** (أو `+ use<>`) فقط عندما تريد استثناء استعارة مؤقتة.
- **`LazyLock` مقابل `OnceLock`:** استخدم **`LazyLock`** عندما تكون دالة التهيئة ثابتة ومعروفة مسبقًا، و**`OnceLock`** عندما تأتي القيمة لاحقًا من إعدادات وقت التشغيل (`.set(v)` أو `.get_or_init(...)`).
- **لماذا أصبحت `std::env::set_var` و `std::env::remove_var` دوال `unsafe` في Rust 2024؟** على أنظمة POSIX، يعتمد تعديل متغيرات البيئة على مؤشر `environ` العام غير المحمي بقفل؛ فتعديله أثناء قراءة خيط آخر أو مكتبة C عبر FFI (مثل `getenv` أو `std::env::var`) يسبّب سباق بيانات (Data Race = UB). لا تستدعهما إلا في برنامج وحيد الخيط قبل إطلاق أي خيوط، وفضّل تمرير الإعدادات عبر هياكل صريحة أو `Command::env` للعمليات الفرعية.
- **لماذا يفرض Rust 2024 كتلة `unsafe` داخل `unsafe fn` ويمنع مراجع `static mut`؟** وسم `unsafe fn` يعني أن على **المستدعي** الوفاء بشروط السلامة، لا أن كل سطر داخل الدالة خطير؛ لذا يُلزم `unsafe_op_in_unsafe_fn` بعزل العمليات الخطرة داخل `unsafe { ... }` لمنع أخطاء غير مقصودة أثناء التعديل. أما `static_mut_refs` فيرفض `&`/`&mut` لـ `static mut` لأن أي مرجع `&mut` يَعِد LLVM بتفرد عالمي (`noalias`) يسهل خرقه مع تعدد الخيوط أو الاستدعاء المتكرر (Reentrancy) مُحدِثًا UB فوريًا؛ استبدله بـ `Atomic*`/`Mutex`/`LazyLock` أو اشتق مؤشرًا خامًا عبر `&raw mut`/`&raw const`.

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

- استخدم **`async || {}`** لتبسيط الدوال المغلقة غير المتزامنة، و**`+ use<..>`** لضبط التقاط مدد الصلاحية في `impl Trait`.
- اعتمد **`unsafe extern`** (مع التمييز بين `safe fn` و `unsafe fn` داخله) و **`#[unsafe(no_mangle)]`** و **`#[unsafe(export_name = "...")]`** و **`#[unsafe(link_section = "...")]`** لجعل كل عقد FFI واضحًا وقابلًا للتدقيق في Rust 2024.
- تعامل مع **`std::env::set_var`** و **`std::env::remove_var`** كدوال `unsafe` بسبب سباق البيانات على `environ` في POSIX عند تعدد الخيوط أو C FFI، وفضّل تمرير الإعدادات صراحةً أو عبر `Command::env`.
- التزم بكتل `unsafe { ... }` الداخلية داخل `unsafe fn` (`unsafe_op_in_unsafe_fn`)، وتجنّب مراجع `static mut` (`static_mut_refs`) عبر `Atomic*`/`LazyLock` أو **`&raw const`** / **`&raw mut`**.
- استبدل `lazy_static`/`once_cell` بـ **`std::sync::LazyLock`** و **`OnceLock`** المدمجين في المكتبة القياسية.

**المصادر:** The Rust 2024 Edition Guide (`doc.rust-lang.org/edition-guide/rust-2024/`), `std::sync::LazyLock` & `OnceLock` Docs | **السابق:** [7.5 المعقّمات والتتبع المهيكَل وتفريغ النواة](05-sanitizers-tracing-and-core-dumps.md) | **التالي:** [8.1 البروتوكولات الثنائية والتحليل الصفري النسخ](../level-08-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md)
