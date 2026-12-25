# 7.3 التكامل مع C و ABI (`extern "C"`, `#[repr(C)]`, `CStr`, `catch_unwind`)

للتخاطب الثنائي الآمن مع مكتبات C (أو تصدير دوال Rust إلى C/Python/Go)، يجب توحيد **تخطيط البيانات (`#[repr(C)]`)** و**اتفاقية الاستدعاء (`extern "C"`)** وتحويل النصوص عبر **`CStr`/`CString`**، مع التقاط **`panic!`** بـ **`catch_unwind`** — فمنذ Rust 1.81 يُنهي تفريغ `panic!` من Rust عبر `extern "C"` العملية فورًا (abort)، بينما يبقى التفريغ الأجنبي **UB**.

**خريطة الدرس:** نبدأ بمقارنة تخطيط الذاكرة والنصوص والأخطاء بين Rust وC، ثم نبني تدريجيًا لبنات حدود FFI (`#[repr(C)]`، `CString`/`CStr`، و`unsafe extern "C"`/`catch_unwind`) حتى المثال العملي الجامع، ثم ننتقل إلى أنماط السلامة الخمسة و`#[repr(i32)]`/`#[repr(transparent)]`/`PhantomData`.

## مقارنة تحويل النصوص والأنواع عبر حدود FFI

قبل كتابة أي دالة تعبر حدود C، افهم أين تختلف Rust عن C في تمثيل الذاكرة والأخطاء على المستوى الثنائي (**ABI**):

| في Rust | المكافئ الآمن عبر FFI | الخطر عند الخلط |
| --- | --- | --- |
| `&str` / `String` (طول صريح، بلا `\0`) | **`CStr`** (مستعار) / **`CString`** (مملوك، ينتهي بـ `\0`) | تمرير `&str.as_ptr()` لـ C يقرأ خارج الحدود لعدم وجود `\0`! |
| `struct` عادي | **`#[repr(C)] struct`** | Rust يعيد ترتيب الحقول فيفسد التوافق مع C |
| `Result<T, E>` | كود خطأ `c_int` + مؤشر مخرج `out: *mut T` | تخطيط `Result` غير مضمون في C ABI |
| `panic!` | **`catch_unwind`** أو `extern "C-unwind"` | منذ Rust 1.81 تفريغ `panic!` من Rust عبر `extern "C"` يُجهض العملية (abort)، والتفريغ الأجنبي يبقى **UB** — لذا `catch_unwind` لا يزال إلزاميًا (بشرط `panic = "unwind"`) |

> **تحذير إنتاجي حاسم (`panic = "abort"`):** إذا بُنيت المكتبة (`cdylib`/`staticlib`) بالإعداد **`[profile.release] panic = "abort"`** فإن **`catch_unwind` لن يلتقط `panic!`** بل ستُنهي Rust كامل عملية المضيف (`host process`) فورًا! لذلك يجب أن تتجنّب حدود FFI الإنتاجية إطلاق `panic!` من الأساس (استخدم مثلًا **`checked_div`** و **`checked_add`** بدل `/` و`+`، وأعد رمز خطأ صريحًا).

## البناء المتدرّج: لبنات حدود C FFI في Rust 2024

نبني الآن كل لبنة من لبنات C FFI في مثال مستقل صغير قبل دمجها معًا.

### الخطوة 1: توحيد تخطيط الذاكرة بـ `#[repr(C)]` وأنواع `std::ffi`

يحق لمترجم Rust إعادة ترتيب حقول `struct` لتقليل الحشو، بينما يتوقع كود C ترتيبًا ثابتًا للحقول. تفرض السمة **`#[repr(C)]`** تخطيط C القياسي، وتوفّر `std::ffi` أنواعًا محمولة مثل `c_int` و`c_char`:

```rust
use std::ffi::c_int;

#[repr(C)]
struct PairC {
    status: c_int,
    count: u32,
}

let p = PairC { status: 0, count: 3 };
assert_eq!((p.status, p.count), (0, 3));
```

هكذا نضمن أن يقرأ C وRust الحقلين `status` و`count` عند نفس الإزاحات بالضبط.

### الخطوة 2: النصوص المنتهية ببايت صفري (`CString` و `CStr`)

لا تنتهي نصوص Rust (`&str`) ببايت صفري `\0`؛ لذلك نستخدم **`CString`** لبناء نص مملوك ينتهي بـ `\0` (ويرفض أي `\0` داخلي)، ونستخدم **`CStr::from_ptr`** داخل `unsafe` لقراءة مؤشّر نص قادم من C:

```rust
use std::ffi::{CStr, CString};

let owned = CString::new("rust-ffi").expect("بلا بايت NUL داخلي");
// SAFETY: `owned` حيّ و`as_ptr()` يشير إلى نص صالح منتهٍ ببايت NUL.
let borrowed = unsafe { CStr::from_ptr(owned.as_ptr()) };
assert_eq!(borrowed.to_bytes(), b"rust-ffi");
```

بفضل `CString`/`CStr` نضمن أن حدود النص واضحة تمامًا للطرفين دون قراءة خارج المخزن.

### الخطوة 3: استيراد دالة C (`unsafe extern "C"`) وتصدير دالة Rust (`#[unsafe(no_mangle)]` + `catch_unwind`)

في **Rust 2024** نوسم كتلة الاستيراد بـ **`unsafe extern "C"`** لأن خطأ التوقيع يسبّب UB، كما نوسم منع تشويه اسم الرمز بـ **`#[unsafe(no_mangle)]`** لأن تصادم الرموز في الرابط يسبّب UB. وعند تصدير دالة لـ C نلتقط أي ذعر بـ **`catch_unwind(AssertUnwindSafe(|| ...))`** ونحوّله إلى كود خطأ:

```rust
use std::ffi::c_int;

unsafe extern "C" {
    fn abs(input: c_int) -> c_int;
}

// SAFETY: `-7 != c_int::MIN` لذا لا يحدث فيضان عدد صحيح بإشارة في `libc::abs`.
let positive = unsafe { abs(-7) };
assert_eq!(positive, 7);
```

الآن نجمع الخطوات الثلاث معًا في مثال عملي متكامل يصدّر دالة محمية بـ `catch_unwind` ويستدعي `libc::abs`.

## مثال عملي

يطبّق المثال التالي حدود C FFI آمنة تتحقق من مؤشر `CStr` غير الفارغ وتحبس أي `panic!` عبر `catch_unwind` قبل عبور حدود `extern "C"`:

```rust
use std::ffi::{c_char, c_int, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};

// 1) هيكل بتخطيط مطابق تمامًا لـ C struct
#[repr(C)]
pub struct TagAudit {
    status: c_int,
    ascii_digits: u32,
}

// 2) دالة مصدرة بواجهة C ABI: تتحقق من null وتلتقط أي panic قبل العودة إلى C
/// # Safety
/// إذا لم يكن `ptr` صفريًا، يجب أن يشير إلى نص C صالح ومنتهٍ ببايت NUL طوال الاستدعاء.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_count_c_digits(ptr: *const c_char) -> TagAudit {
    if ptr.is_null() {
        return TagAudit { status: -1, ascii_digits: 0 };
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: تحققنا من عدم كونه null؛ ويضمن عقد `# Safety` نصًا صالحًا منتهيًا ببايت NUL.
        let cstr = unsafe { CStr::from_ptr(ptr) };
        let digits = cstr
            .to_bytes()
            .iter()
            .filter(|b| b.is_ascii_digit())
            .count() as u32;
        TagAudit { status: 0, ascii_digits: digits }
    }));
    res.unwrap_or(TagAudit { status: -2, ascii_digits: 0 }) // تحويل أي panic إلى كود خطأ C
}

// 3) استدعاء دالة من مكتبة C القياسية (libc)
unsafe extern "C" {
    fn abs(input: c_int) -> c_int;
}

let tag = CString::new("node-2024-v7").expect("لا يحتوي بايت NUL داخلي");
// SAFETY: `tag` كائن `CString` حيّ، لذا `tag.as_ptr()` يشير إلى نص C صالح ومنتهٍ بـ NUL.
let audit = unsafe { rust_count_c_digits(tag.as_ptr()) };
// SAFETY: الدالة `abs` من libc صالحة لأي `c_int` ما عدا `c_int::MIN` (فيضان بإشارة = UB)، وهنا `-42 != c_int::MIN`.
let positive = unsafe { abs(-42) }; // استدعاء دالة C
println!("status={}, digits={}, abs={positive}", audit.status, audit.ascii_digits);
// status=0, digits=5, abs=42
```

> **تطبيق عملي قابل للتشغيل (`level-07-unsafe-miri`):**

- **اختبارات Miri لمساعدات سلامة FFI:** تحقّق من `PacketStat` و`ffi_inspect_cstr` و`ffi_add_checked` و`ffi_guarded_div` و`checked_ffi_slice` و`FfiStatus` و`ffi_bool_from_u8` و`is_valid_ffi_slice_len` و`with_ffi_bytes` و`OpaqueCContext`/`OpaqueHandle` و`ffi_invoke_callback` في [`src/ffi.rs`](../examples/level-07-unsafe-miri/src/ffi.rs) عبر `cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --lib`.
- **مثال حدود C FFI المعزول (`libc::abs`):** شغّل [`examples/c_ffi_boundary.rs`](../examples/level-07-unsafe-miri/examples/c_ffi_boundary.rs) عبر `cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example c_ffi_boundary`.

### خطأ قريب (Near-Miss)

حتى لو كانت دالة C الخارجية تبدو بسيطة مثل `abs`، فإن استدعاء أي دالة مصرَّح عنها داخل `unsafe extern "C"` من دون كتلة `unsafe` يفشل وقت الترجمة (`E0133`):

```rust
use std::ffi::c_int;

unsafe extern "C" {
    fn abs(input: c_int) -> c_int;
}

// ❌ استدعاء دالة extern "C" بدون كتلة unsafe
let v = abs(-7); // خطأ ترجمة E0133: call to extern function `abs` is unsafe
println!("{v}");
```

**لماذا يفشل؟** المترجم لا يستطيع التحقق من كود C الخارجي (تجاوز حدود، مؤشرات معلقة، سباقات بيانات)، لذا كل استدعاء لدالة `extern` يكون `unsafe` إجباريًا.

## أنماط السلامة الخمسة عند حدود C/Rust FFI

في الأنظمة الإنتاجية، تتكرر خمس ثغرات **UB** صامتة على حدود FFI رغم صحة `#[repr(C)]`:

1. **فك ترميز التعدادات (`enum`) و`bool` بدل قبولها مباشرةً:** استقبال `enum` أو `bool` مباشرةً عبر `extern "C"` يُحدث **UB فوريًا** عند دخول الدالة إذا مرّر كود C قيمة مميّز (`discriminant`) خارج النطاق أو بايتًا غير `0`/`1`. استقبل دائمًا عددًا خامًا (`c_int` أو `u8`) ثم حوّله بـ **`TryFrom`** للتعدادات وبـ **`raw != 0`** لـ `bool`.
2. **قاعدة `(NULL, 0)` و `slice::from_raw_parts` داخل إغلاق مقيّد النطاق:** تشترط `from_raw_parts` مؤشرًا غير صفري ومحاذًى حتى عند `len == 0`، بينما تمرّر C الزوج `(NULL, 0)` لمخزن فارغ. افحص `if len == 0 { return Ok(f(&[])); }` قبل `is_null()` و `isize::MAX` ومرّر الشريحة لإغلاق `for<'a> FnOnce(&'a [u8]) -> R` كما في `with_ffi_bytes` داخل [`ex-07-unsafe-ffi/src/ffi.rs`](../exercises/ex-07-unsafe-ffi/src/ffi.rs).
   - **تعميم العقد على `*const T`:** مع `u8` المحاذاة تساوي `1` وحجم العنصر `1` بايت، أما لأي `*const T` عام فيلزم أيضًا فحص المحاذاة (`ptr.is_aligned()`) وحساب الحجم الكلي بالبايت عبر `len.checked_mul(size_of::<T>())` بحيث لا يتجاوز `isize::MAX as usize`.
3. **المقابض المعتمة (`Opaque Handles`) بغلاف RAII (`NonNull` + `Drop` + `#[repr(transparent)]`):**
   - لتمثيل هيكل C مجهول التخطيط، عرّفه وفق Rustonomicon بـ `#[repr(C)] pub struct OpaqueTimer { _data: [u8; 0], _marker: PhantomData<(*mut u8, PhantomPinned)> }` (حجم صفري مع إلغاء `Send`/`Sync`/`Unpin`).
   - غلّف مؤشره في غلاف ملكية **`#[repr(transparent)] struct TimerGuard(NonNull<OpaqueTimer>)`** مع **`Drop`** لتحرير المورد تلقائيًا؛ وبفضل `NonNull` يمنحك تحسين المؤشر الصفري (**NPO**) حجمًا مطابقًا تمامًا لـ `*mut OpaqueTimer` للنوع **`Option<TimerGuard>`** (`None` ↔ `NULL`).
4. **ردود النداء القابلة للفراغ عبر `Option<extern "C" fn(...)>`:** يضمن تحسين المؤشر الصفري (**NPO**) أن يكون حجم وABI النوع `Option<extern "C" fn(...)>` مطابقًا تمامًا لمؤشر دالة C قابل للفراغ (`NULL` ↔ `None`)، مما يمنع UB استدعاء مؤشر دالة صفري.
5. **إشارة `c_char` المحمولة عبر المعماريات:** `c_char` يساوي `i8` على `x86_64` Linux لكنه `u8` على `aarch64` Linux؛ كتابة `*const i8` أو `*const u8` في تواقيع FFI يكسر البناء المتقاطع — استخدم **`std::ffi::c_char`** دائمًا وحوّل صراحةً عند الحاجة.

## ركائز نظام الأنواع على حدود FFI: `#[repr(i32)]`، `PhantomData`، `#[repr(transparent)]`، و `for<'a>`

لتحويل الأنماط الخمسة السابقة إلى شيفرة محمية وقت الترجمة، يعتمد Rust على أربع ركائز نوعية تغلق أخطاء ABI والملكية قبل الوصول إلى زمن التشغيل:

### أ. `#[repr(i32)]` و `PhantomData`

- **`#[repr(i32)]` على التعدادات (`enum`):** يثبّت حجم المميّز العددي للتعداد على عرض `i32` (32-بت) لمطابقة تعدادات C، مع استقبال القيمة الخام عبر `c_int` وتحويلها بـ `TryFrom` بدل تمرير الـ `enum` مباشرةً.
- **تفكيك `PhantomData<(*mut u8, PhantomPinned)>` على `OpaqueTimer` غير العام مقابل `PhantomData<*mut T>` العام:** نوع بحجم `0` بايت لا يغيّر تخطيط الهيكل في الذاكرة، لكن يجب التمييز بدقة بين حالتين:
  - **على نوع غير عام مثل `OpaqueTimer` (إلغاء السمات التلقائية فقط — Auto-Trait Opt-Out):** لأن `OpaqueTimer` لا يحمل أي معامل نوع `T` أو مدة صلاحية `'a`، فلا معنى هنا للتغاير (`Variance`) أو `dropck`؛ كل ما يفعله **`*mut u8`** هو إزالة **`Send` و `Sync`** تلقائيًا (لمنع نقل أو مشاركة مقبض C مجهول التزامن بين الخيوط دون إثبات يدوي)، وكل ما يفعله **`PhantomPinned`** هو إزالة **`Unpin`** (لمنع تحريك بنية C ذاتية الإشارة في الذاكرة عبر `mem::swap` أو `Pin::get_mut`).
  - **على غلاف عام `Wrapper<T>` (التغاير `Variance` و `dropck`):** عندما يكون الهيكل عامًا على `T`، فإن إضافة **`PhantomData<*mut T>`** هي ما تفرض **عدم التغاير (`Invariant`)** على `T` (فتمنع تقليص/توسيع مدد صلاحية داخل مؤشر قابل للكتابة) **دون** ادّعاء ملكية لمدقق الإسقاط (`dropck`)؛ أما لإعلان الملكية الفعلية لـ `dropck` فنستخدم `PhantomData<T>` كما في الدرس [7.4](04-custom-allocators-and-miri.md).

### ب. `#[repr(transparent)]` و NPO و `ManuallyDrop`

- **قاعدة الحقل الوحيد غير الصفري لـ `#[repr(transparent)]` و NPO و `ManuallyDrop` في `TimerGuard`:**
  - **ضمان ABI و NPO:** تضمن السمة تطابق التخطيط والـ ABI تمامًا مع الحقل الداخلي (فيُمرَّر `TimerGuard(NonNull<OpaqueTimer>)` إلى C كأنه `*mut OpaqueTimer` بصفر تكلفة، بينما يطابق `Option<TimerGuard>` حجم `*mut OpaqueTimer` بفضل NPO ويتكفّل `Drop` بالتحرير الحتمي RAII).
  - **الشرط الصارم وفخ قريب:** يجب أن يحوي الهيكل **حقلًا واحدًا فقط غير صفري الحجم** (مع إمكانية وجود أي عدد من الحقول صفرية الحجم بمحاذاة `1` مثل `PhantomData`)؛ إضافة حقل ثانٍ غير صفري مثل `struct Bad(NonNull<OpaqueTimer>, usize)` مع `#[repr(transparent)]` يرفضه المترجم فورًا بخطأ `E0690`.
  - **نقل الملكية للخارج بـ `ManuallyDrop::new(self)` (`into_raw`):** عندما تحتاج إلى إرجاع المؤشّر الخام `*mut OpaqueTimer` إلى كود C دون تشغيل `Drop::drop` (لمنع التحرير المزدوج)، غلّف `self` داخل **`std::mem::ManuallyDrop::new(self)`** ثم استخرج `this.0.as_ptr()` فيتوقف الإسقاط التلقائي وتنتقل مسؤولية التحرير إلى المستدعي.

### ج. فخ مدة الصلاحية غير المقيدة `'a` وكيف تغلقه إغلاقات الرتبة العليا (`for<'a>`)

إرجاع شريحة `&'a [u8]` مباشرةً من مؤشّر خام `*const u8` يفتح ثغرة سلامة صامتة تُسمّى **مدة الصلاحية غير المقيدة (Unbounded Lifetime)**، والحل الجذري الذي يغلقها وقت الترجمة هو حصر الشريحة داخل **إغلاق رتبة عليا مقيّد النطاق (`for<'a> FnOnce(&'a [u8]) -> R`)**.

**لماذا يفشل إرجاع `&'a [u8]` مباشرةً؟** عندما يظهر `'a` في نوع الإرجاع فقط (`unsafe fn f<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], FfiError>`) دون أي مرجع مُدخل يربطه به، فإن **المستدعي** — لا الدالة — هو من يختار قيمة `'a`. يستطيع المستدعي حينها اختيار **`'static`** حتى لو كان `ptr` يشير إلى مخزن محلي مؤقت سيُحرَّر بنهاية الدالة، فينتج **Use-After-Free** صامتًا دون أن يعترض المترجم.

**كيف يغلق توقيع الرتبة العليا (**HRTB**) هذا المنفذ؟** عندما نستبدل الإرجاع المباشر بالمعامل **`f: impl for<'a> FnOnce(&'a [u8]) -> R`**، تنقلب المعادلة تمامًا: العبارة `for<'a>` تعني «اقبل إغلاقًا يصلح **لأي** مدة صلاحية `'a` تختارها الدالة نفسها». بما أن الإغلاق يجب أن يعمل لأقصر عمر ممكن، يمنع مدقّق الاستعارة فورًا (بخطأ **`E0521`**) تهريب الشريحة إلى متغير خارجي أو ترقيتها إلى `'static`؛ فلا تعيش الشريحة لحظةً واحدةً بعد انتهاء استدعاء `f`.

| النمط | من يختار مدة الصلاحية `'a`؟ | النتيجة عند محاولة التهريب أو الترقية إلى `'static` |
| --- | --- | --- |
| إرجاع مباشر `-> Result<&'a [u8], E>` | **المستدعي** (مدة غير مقيدة) | ينجح الترجمة ويحدث **Use-After-Free** صامت بعد تحرير المخزن |
| إغلاق مقيّد النطاق `f: impl for<'a> FnOnce(&'a [u8]) -> R` | **الدالة نفسها** (عمر محصور بزمن `f`) | يرفضه المترجم فورًا بخطأ **`E0521`** وقت الترجمة |

لاحظ كيف يقيّد `for<'a> FnOnce(&'a [u8]) -> R` الاستعارة بحدود الاستدعاء في أربعة أسطر فقط:

```rust
fn with_local_slice<R>(buf: &[u8], f: impl for<'a> FnOnce(&'a [u8]) -> R) -> R {
    f(buf)
}
assert_eq!(with_local_slice(&[10, 20, 30], |s| s.len()), 3);
```

وبالآلية نفسها تعمل الدالة **`with_c_u16_samples`** في التطبيق العملي التالي (وكذلك دوال الشرائح والمؤشرات الموسومة في مختبر البداية [`exercises/ex-07-unsafe-ffi`](../exercises/ex-07-unsafe-ffi/src/ffi.rs)): تحقّق من ثوابت المؤشّر الخام أولًا، ثم مرّر المرجع إلى الإغلاق `f` وأعِد القيمة المملوكة `R` فقط دون أي مرجع هارب.

### تطبيق عملي على الأنماط الخمسة (مقسَّم إلى خطوتين)

بدل تكديس جميع الأنماط في كتلة واحدة، نفصلها إلى خطوتين مركّزتين (وتجد الحزمة الكاملة المختبَرة تحت Miri في [`examples/level-07-unsafe-miri/src/ffi.rs`](../examples/level-07-unsafe-miri/src/ffi.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`):

#### 1) فك التعداد بـ `TryFrom<c_int>` والشريحة المقيّدة بالنطاق (`with_c_u16_samples`)

نحوّل العدد الصحيح القادم من C عبر `TryFrom<c_int>` بدل قبول `enum`/`bool` مباشرةً، ونفحص `(NULL, 0)` والمحاذاة والفيضان قبل `slice::from_raw_parts`:

```rust
use std::{ffi::c_int, mem::size_of, ptr, slice};

#[repr(i32)]
#[derive(Debug, PartialEq, Eq)]
enum CodecMode { Fast = 0, Verified = 1 }

impl TryFrom<c_int> for CodecMode {
    type Error = c_int;
    fn try_from(v: c_int) -> Result<Self, c_int> {
        match v { 0 => Ok(Self::Fast), 1 => Ok(Self::Verified), other => Err(other) }
    }
}

/// # Safety
/// إذا كان `count > 0`، يجب أن يشير `ptr` إلى تخصيص متصل واحد يحوي `count` عنصر `u16`
/// مهيّأ ومحاذٍ وثابت (غير معدَّل) طوال تنفيذ الإغلاق `f`.
unsafe fn with_c_u16_samples<R>(
    ptr: *const u16,
    count: usize,
    f: impl for<'a> FnOnce(&'a [u16]) -> R,
) -> Result<R, &'static str> {
    if count == 0 { return Ok(f(&[])); } // يمنع UB في from_raw_parts(NULL, 0)
    if ptr.is_null() { return Err("null"); }
    if !ptr.is_aligned() { return Err("unaligned"); }
    if !count.checked_mul(size_of::<u16>()).is_some_and(|b| b <= isize::MAX as usize) {
        return Err("overflow");
    }
    // SAFETY: تحققنا من عدم الفراغ والمحاذاة وسلامة الحجم، ويضمن `# Safety` تخصيصًا متصلًا وثابتًا طوال `f`.
    let samples = unsafe { slice::from_raw_parts(ptr, count) };
    Ok(f(samples))
}

assert_eq!((CodecMode::try_from(0), CodecMode::try_from(99)), (Ok(CodecMode::Fast), Err(99)));
let flag: bool = 2u8 != 0; // تحويل آمن بدل قبول bool عبر FFI
// SAFETY: (NULL, 0) يُمرَّر كشريحة فارغة للإغلاق قبل استدعاء from_raw_parts.
assert_eq!(unsafe { with_c_u16_samples(ptr::null(), 0, |s| s.len()) }, Ok(0));
println!("flag={flag}");
// flag=true
```

#### 2) المقبض المعتم (`OpaqueTimer`) وحارس `RAII` بـ `NPO` وردّ النداء القابل للفراغ

في الخطوة الثانية نغلّف مقبض C المعتم داخل `#[repr(transparent)] struct TimerGuard(NonNull<OpaqueTimer>)` ليستفيد من تحسين المؤشّر الصفري (`NPO`) مع تحرير تلقائي في `Drop`، ونمثّل مؤشّر دالة C القابل للفراغ عبر `Option<extern "C" fn(...)>`:

```rust
use std::{ffi::{c_char, c_int}, marker::{PhantomData, PhantomPinned}, mem::size_of, ptr::{self, NonNull}};

#[repr(C)]
struct OpaqueTimer { _data: [u8; 0], _marker: PhantomData<(*mut u8, PhantomPinned)> }

extern "C" fn sim_timer_open() -> *mut OpaqueTimer {
    Box::into_raw(Box::new(0u32)).cast::<OpaqueTimer>()
}
unsafe extern "C" fn sim_timer_close(ptr: *mut OpaqueTimer) {
    if !ptr.is_null() {
        // SAFETY: `ptr` أُنشئ عبر `sim_timer_open` ويُحرّر مرة واحدة فقط.
        unsafe { drop(Box::from_raw(ptr.cast::<u32>())); }
    }
}

#[repr(transparent)]
struct TimerGuard(NonNull<OpaqueTimer>);
impl TimerGuard {
    /// # Safety
    /// إذا لم يكن `ptr` صفريًا، يجب أن يكون مقبض مؤقّت مملوكًا وحصريًا من `sim_timer_open`.
    unsafe fn adopt(ptr: *mut OpaqueTimer) -> Option<Self> { NonNull::new(ptr).map(Self) }
}
impl Drop for TimerGuard {
    fn drop(&mut self) {
        // SAFETY: `TimerGuard` يملك المؤقّت حصريًا ويغلقه مرة واحدة عند خروجه من النطاق (RAII).
        unsafe { sim_timer_close(self.0.as_ptr()); }
    }
}

type NullableCb = Option<extern "C" fn(c_int) -> c_int>;
extern "C" fn scale_by_two(x: c_int) -> c_int { x.wrapping_mul(2) }

assert_eq!(size_of::<Option<TimerGuard>>(), size_of::<*mut OpaqueTimer>()); // NPO
// SAFETY: تمرير null آمن ويعيد None دون استدعاء Drop.
assert!(unsafe { TimerGuard::adopt(ptr::null_mut()) }.is_none());
// SAFETY: `sim_timer_open` يعيد مؤقّتًا مملوكًا جديدًا سيُغلق تلقائيًا عبر Drop.
let _timer: TimerGuard = unsafe { TimerGuard::adopt(sim_timer_open()) }.expect("non-null");
assert_eq!(size_of::<NullableCb>(), size_of::<usize>());
let cb: NullableCb = Some(scale_by_two);
let _portable_ch: c_char = b'A' as c_char;
println!("cb={}", cb.map_or(-1, |f| f(21)));
// cb=42
```

> **تحذير `Option::Ord` عند فحص فيضان الشرائح (`checked_mul`):** لا تقارن ناتج `checked_mul`/`checked_add`/`checked_sub` بـ `<= Some(...)` أو `< Some(...)`! لأن `Option<T>` يشتق `Ord` بترتيب **`None < Some(_)`**، فعند الفيضان (`len = usize::MAX` مع `T = u64`) يعيد `checked_mul` القيمة **`None`** فتتحقق `None <= Some(isize::MAX as usize)` كـ **`true`** ويحدث **UB فوري** في `slice::from_raw_parts`.

- **القاعدة الآمنة:** استخدم دائمًا **`len.checked_mul(size_of::<T>()).is_some_and(|bytes| bytes <= isize::MAX as usize)`** كي يُرفض `None` صراحةً بوصفه `false`.

### مخطط حدود Rust ↔ C FFI وجدار حماية `catch_unwind` و `TimerGuard`/`OpaqueTimer`

يوضّح المخطط التالي المسار الكامل لطلب يعبر `extern "C"`، وكيف تمنع طبقات التحقق تسرب `NULL` أو المميّزات غير الصالحة أو `panic!` عبر الـ ABI:

```text
C Caller ──(ptr, len, raw_status, out_ptr)──> #[unsafe(no_mangle)] extern "C"
                                                       │
  1) فحص الحدود أولًا: (NULL, 0) => &[] | out.is_null() => FFI_ERR_NULL (-1)
  2) فك التعداد بـ TryFrom<c_int> (لا قبول مباشر لـ enum أو bool)
  3) جدار catch_unwind(AssertUnwindSafe(|| ...)):
        ├── Ok(val)  ──> out.write(val)  ──> return FFI_OK (0)
        └── Err(_)   ──> لا كتابة في out ──> return FFI_ERR_PANIC (-2)
  4) ملكية المقابض:
        *mut OpaqueTimer ──adopt──> Option<TimerGuard(NonNull)> [NPO = 8B]
                                         ├── Drop::drop  ──> sim_timer_close(ptr)
                                         └── into_raw()  ──> ManuallyDrop -> *mut
```

بهذا الفصل الطبقي يبقى كود C معزولًا عن تفاصيل Rust الداخلية ولا يعبر أي ذعر أو مؤشر غير مفحوص عبر الحدود الثنائية.

## لماذا يعمل هكذا ومتى يتوقف؟

- **ملكية الذاكرة عبر الحدود (Allocator Mismatch):** ما خُصّص في Rust (عبر `Box::into_raw` أو `CString::into_raw`) **يجب أن يُحرّر في Rust** (`Box::from_raw` / `CString::from_raw`)، وما خُصّص بـ `malloc` في C يجب أن يُحرّر بـ `free`؛ الخلط بينهما يتلف الـ Heap فورًا!
- **توليد الروابط آليًا (`bindgen` و `cbindgen`):** كتابة تواقيع C يدويًا تسبّب انحراف ABI صامتًا عند تغيّر الترويسات (UB فوري)؛ استخدم **`bindgen`** لتوليد Rust من `.h` (اتجاه `C → Rust`) و **`cbindgen`** لتوليد `.h` من Rust (اتجاه `Rust → C`) وفق سير العمل العملي أدناه.
- **صيغة Rust 2024 الصريحة:** يشترط إصدار **Rust 2024** كتابة **`#[unsafe(no_mangle)]`** و **`unsafe extern "C"`** صراحةً لأن تصادم الرموز أو خطأ توقيع ABI يسبّب UB.

### سير عمل توليد الروابط آليًا (`bindgen` و `cbindgen`)

| الاتجاه | الأداة | المدخل → المخرج | نقطة التشغيل |
| --- | --- | --- | --- |
| **`C → Rust`** | **`bindgen`** | `wrapper.h` → `$OUT_DIR/bindings.rs` | داخل `build.rs` (بـ `build-dependencies`) ثم `include!` في `src/lib.rs` |
| **`Rust → C`** | **`cbindgen`** | `src/lib.rs` (`#[repr(C)]` + `extern "C"`) → `include/my_ffi.h` | أمر CLI أو خطوة CI تُنتج الترويسة وتفحص ثباتها (`git diff --exit-code`) |

**1) اتجاه `C → Rust` عبر `bindgen` داخل `build.rs`:**

```rust
// [خارجي: يتطلب bindgen في [build-dependencies] ومكتبة libclang على النظام — يُستدعى من build.rs]
use std::{env, path::PathBuf};

fn generate_bindings() {
    println!("cargo::rerun-if-changed=wrapper.h");
    println!("cargo::rustc-link-lib=mylib");

    let bindings = bindgen::Builder::default()
        .header("wrapper.h")
        .allowlist_function("mylib_.*")       // قيّد التوليد بالدوال المطلوبة فقط
        .allowlist_type("MyLibCtx")
        .opaque_type("MyLibCtx")              // ولّد نوعًا معتمًا بدل تعريض الحقول الداخلية
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .generate()
        .expect("فشل توليد روابط bindgen من wrapper.h");

    let out_path = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR غير مضبوط"));
    bindings
        .write_to_file(out_path.join("bindings.rs"))
        .expect("فشل كتابة bindings.rs");
}
// في src/lib.rs:
// include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
```

**2) اتجاه `Rust → C` عبر `cbindgen` (`cbindgen.toml` + CLI):**

```toml
# cbindgen.toml
language = "C"
include_guard = "MY_FFI_H"
autogen_warning = "/* ملف مولَّد آليًا بواسطة cbindgen — لا تعدّله يدويًا */"
no_includes = false
sys_includes = ["stdint.h", "stddef.h"]
```

بعد حفظ ملف التهيئة، نفّذ الأوامر التالية لتوليد ملف الترويسة `C` مباشرةً من دوال `extern "C"` في الصندوق:

```bash
# توليد ملف الترويسة C مباشرةً من دوال `extern "C"` وهياكل `#[repr(C)]` في الصندوق:
cargo install --locked cbindgen
cbindgen --config cbindgen.toml --crate my_ffi_crate --output include/my_ffi.h
```

### 5 أفخاخ كلاسيكية عند حدود C FFI

| الفخ الكلاسيكي | لماذا يسبّب UB أو عطلًا صامتًا؟ | البديل الهندسي السليم |
| --- | --- | --- |
| **1. دوال C متغيّرة الوسائط (`printf`, `ioctl`)** | تمرير أنواع غير متوافقة مع قواعد الترقية في C (`default argument promotions`) يفسد المكدّس والسجلات، وتعريف دوال variadic في Rust غير مستقر | غلّفها بدالة C ثابتة التوقيع (`snprintf` عبر غلاف C) أو استخدم ربطًا دقيقًا للـ `ioctl` لكل أمر |
| **2. `setjmp` / `longjmp` عبر إطارات مكدّس Rust** | القفز يتجاوز تفريغ إطارات Rust ويسقط `Drop` ويُعدّ **UB فوريًا** بمجرد عبور إطار Rust | اعزل `setjmp`/`longjmp` بالكامل داخل كود C (مثل `libpng`/`libjpeg`) وأعِد كود خطأ عاديًا إلى Rust |
| **3. معالجات الإشارات (`sigaction` و `async-signal-safety`)** | استدعاء `malloc` أو الأقفال (`Mutex`) أو `println!` داخل معالج إشارة يسبّب جمودًا (`Deadlock`) أو فساد كومة فوريًا | اقتصر داخل المعالج على عمليات `async-signal-safe` فقط (مثل الكتابة على `AtomicBool` أو `write` إلى pipe/self-pipe) |
| **4. `fork()` ودوال C غير الآمنة للخيوط (`strtok`, `strerror`, `localtime`)** | بعد `fork()` في عملية متعددة الخيوط يبقى خيط واحد فقط حيًا وقد تظل أقفال الكومة/المكتبات مقفلة للأبد؛ كما تستخدم `strtok`/`strerror`/`localtime` مخازن ساكنة مشتركة تسبّب سباق بيانات | فضّل `posix_spawn`/`Command` بدل `fork()`، واستخدم البدائل الآمنة للخيوط (`strtok_r`, `strerror_r`, `localtime_r`) |
| **5. بايتات الحشو غير المهيأة في `#[repr(C)]`** | قد يترك C بايتات الحشو (`padding`) غير مهيأة عند إرجاع هيكل `#[repr(C)]`؛ قراءتها كمصفوفة بايتات للنسخ أو التجزئة (`hash`/`memcmp`) = **UB فوري** | استقبل الهيكل في **`MaybeUninit<T>`** أو انسخ/جزّئ كل حقل صراحةً بدل قراءة التمثيل الخام للهيكل كـ `&[u8]` |

## خطأ شائع

> **الخطأ:** كتابة `let ptr = CString::new("hi").unwrap().as_ptr();` ثم تمرير `ptr` لدالة C.
> **التصحيح:** `CString` مؤقت هنا ويُحرّر فور انتهاء السطر (قبل استدعاء دالة C!)، فيصبح `ptr` مؤشرًا معلقًا (Use-After-Free). اربط `CString` بمتغير محلي (`let s = ...;`) يظل حيًا طوال الاستدعاء.

## توقّع النتيجة

لماذا يرجع `CString::new("abc\0def")` قيمة `Err`؟

```rust
use std::ffi::CString;

println!("{:?}", CString::new("abc\0def").is_err());
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`true`** (`Err(NulError)`).
لأن C تعتبر أول بايت `\0` نهاية النص؛ وجود `\0` في المنتصف يقص النص بصمت ويسبّب ثغرات أمنية (Null-Byte Injection)، فيرفضه `CString::new` فورًا.

</details>

## تحدي

اكتب دالة `pub unsafe extern "C" fn rust_add_checked(a: c_int, b: c_int, out: *mut c_int) -> c_int` مع توثيق `# Safety` تتحقق من أن `out` غير صفري ومن عدم فيضان `a.checked_add(b)`، وتكتب النتيجة في `*out` وتعيد `0` عند النجاح أو `-1` عند الخطأ، ثم اختبرها داخل `unsafe` بـ `assert_eq!`.

<details>
<summary>الحل المقترح</summary>

```rust
use std::ffi::c_int;

/// # Safety
/// إذا لم يكن `out` صفريًا، يجب أن يكون مؤشرًا محاذًى وصالحًا للكتابة لـ `c_int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_add_checked(a: c_int, b: c_int, out: *mut c_int) -> c_int {
    if out.is_null() { return -1; }
    match a.checked_add(b) {
        Some(sum) => {
            // SAFETY: تحققنا من أن `out` غير صفري ويضمن عقد `# Safety` أنه محاذًى وصالح للكتابة؛
            // نستخدم `out.write(sum)` بدل `*out = sum` لتفادي تشغيل `Drop` على ذاكرة C غير مهيأة.
            unsafe { out.write(sum); }
            0
        }
        None => -1,
    }
}

let mut res: c_int = 0;
// SAFETY: `&mut res` مؤشر صالح ومحاذًى لمتغير `c_int` حيّ قابل للكتابة.
assert_eq!(unsafe { rust_add_checked(10, 32, &mut res) }, 0);
assert_eq!(res, 42);
// SAFETY: `&mut res` مؤشر صالح ومحاذًى لمتغير `c_int` حيّ قابل للكتابة.
assert_eq!(unsafe { rust_add_checked(c_int::MAX, 1, &mut res) }, -1);
println!("res={res}");
// res=42
```

> **لماذا `out.write(sum)` بدل `*out = sum`؟** الإسناد `*out = val` يُشغّل `Drop` على القيمة السابقة في `*out` قبل الكتابة؛ إذا مرّر كود C مؤشر مخرج غير مهيأ (`uninitialized out-pointer`) لنوع غير بدائي يملك `Drop` فسيقع **UB فوريًا**! استخدام `out.write(...)` (المطبَّق أيضًا في `ffi_add_checked` داخل [`src/ffi.rs`](../examples/level-07-unsafe-miri/src/ffi.rs)) يكتب القيمة مباشرةً دون إسقاط محتوى قديم غير مهيأ.

</details>

> **مختبر بداية عملي (`Starter Lab`) في [`ex-07-unsafe-ffi/src/ffi.rs`](../exercises/ex-07-unsafe-ffi/src/ffi.rs):**

- **التمارين (بصفر تبعيات ومتوافقة مع Miri):** طبّق `with_ffi_bytes` (إغلاق الرتبة العليا المقيّد النطاق `for<'a> FnOnce(&'a [u8]) -> R` المحمي باختبارَي توثيق لمنع تهريب الشريحة أو ترقيتها إلى `'static`)، و`FfiInspectResult`، و`ffi_inspect_cstr` (`CStr::from_ptr`)، و`ffi_guarded_div` (`catch_unwind` و`out.write`)، و`FfiStatus` (`TryFrom<c_int>`)، و`OpaqueHandle` (`#[repr(transparent)]` حول `NonNull<OpaqueCContext>` مع `Drop` و NPO).
- **أوامر التحقق:** `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi --doc` للتحقق من اختبارات المنع وقت الترجمة، ثم `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و `cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

- واجهة FFI السليمة تتطلب: `#[repr(C)]` + `unsafe extern "C"` مع توثيق `# Safety` + `CStr`/`CString` + فحص `null` و`(NULL, 0)` داخل إغلاق مقيّد النطاق `for<'a> FnOnce(&'a [u8]) -> R` + `TryFrom`/`u8 != 0` + `out.write(...)` + `catch_unwind`.
- مثّل المقابض المعتمة بـ `PhantomData<(*mut u8, PhantomPinned)>` (لإلغاء `Send`/`Sync`/`Unpin` فقط على النوع غير العام) وغلّفها بـ `#[repr(transparent)] struct TimerGuard(NonNull<OpaqueTimer>)` مع `Drop` (RAII) و`Option<TimerGuard>` (NPO)، واستخدم `Option<extern "C" fn(...)>` لردود النداء القابلة للفراغ و`c_char` لقابلية النقل بين `x86_64` و`aarch64`.
- حرّر كل ذاكرة في نفس الجهة التي خصّصتها، ولا تُنشئ `CString::new(...).as_ptr()` كقيمة مؤقتة، واستخدم `bindgen`/`cbindgen` لتوليد التواقيع آليًا.

**المصادر:** [The Rustonomicon (FFI)](https://doc.rust-lang.org/nomicon/)، [The Rust Reference (ABI)](https://doc.rust-lang.org/reference/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [7.2 الترادف ونموذج Stacked/Tree Borrows](02-aliasing-and-stacked-borrows.md) | **التالي:** [7.4 المخصصات المخصصة والتحقق بـ Miri](04-custom-allocators-and-miri.md) | **الدليل:** [دليل المستوى](./README.md)
