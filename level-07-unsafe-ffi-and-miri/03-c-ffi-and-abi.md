# 7.3 التكامل مع C و ABI (`extern "C"`, `#[repr(C)]`, `CStr`, `catch_unwind`)

للتخاطب الثنائي الآمن مع مكتبات C (أو تصدير دوال Rust إلى C/Python/Go)، يجب توحيد **تخطيط البيانات (`#[repr(C)]`)** و**اتفاقية الاستدعاء (`extern "C"`)** وتحويل النصوص عبر **`CStr`/`CString`**، مع التقاط **`panic!`** بـ **`catch_unwind`** — فمنذ Rust 1.81 يُنهي تفريغ `panic!` من Rust عبر `extern "C"` العملية فورًا (abort)، بينما يبقى التفريغ الأجنبي **UB**.

## مثال عملي

```rust
use std::ffi::{c_char, c_int, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};

// 1) هيكل بتخطيط مطابق تمامًا لـ C struct
#[repr(C)]
pub struct PacketStat {
    code: c_int,
    len: usize,
}

// 2) دالة مصدرة بواجهة C ABI: تتحقق من null وتلتقط أي panic قبل العودة إلى C
/// # Safety
/// إذا لم يكن `ptr` صفريًا، يجب أن يشير إلى نص C صالح ومنتهٍ ببايت NUL طوال الاستدعاء.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_inspect_cstr(ptr: *const c_char) -> PacketStat {
    if ptr.is_null() {
        return PacketStat { code: -1, len: 0 };
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: تحققنا من عدم كونه null؛ ويضمن عقد `# Safety` نصًا صالحًا منتهيًا ببايت NUL.
        let cstr = unsafe { CStr::from_ptr(ptr) };
        PacketStat { code: 0, len: cstr.to_bytes().len() }
    }));
    res.unwrap_or(PacketStat { code: -2, len: 0 }) // تحويل أي panic إلى كود خطأ C
}

// 3) استدعاء دالة من مكتبة C القياسية (libc)
unsafe extern "C" {
    fn abs(input: c_int) -> c_int;
}

fn main() {
    let msg = CString::new("hello-ffi").expect("لا يحتوي بايت NUL داخلي");
    // SAFETY: `msg` كائن `CString` حيّ، لذا `msg.as_ptr()` يشير إلى نص C صالح ومنتهٍ بـ NUL.
    let stat = unsafe { rust_inspect_cstr(msg.as_ptr()) };
    let positive = unsafe { abs(-42) }; // استدعاء دالة C
    println!("code={}, len={}, abs={positive}", stat.code, stat.len);
}
```

> **تطبيق عملي قابل للتشغيل:**
> - تحقّق من دوال C ABI المصدَّرة ومساعدات سلامة FFI (`PacketStat` و `ffi_inspect_cstr` و `ffi_add_checked` و `ffi_guarded_div` و `checked_ffi_slice` و `FfiStatus` و `ffi_bool_from_u8` و `ffi_bytes_from_raw` و `OpaqueCContext`/`OpaqueHandle` و `ffi_invoke_callback`) تحت **Miri** في [`src/lib.rs`](../examples/level-07-unsafe-miri/src/lib.rs):
>   `cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --lib`
> - شغّل مثال حدود C FFI المعزول (مع استدعاء `libc::abs`) في [`examples/c_ffi_boundary.rs`](../examples/level-07-unsafe-miri/examples/c_ffi_boundary.rs):
>   `cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example c_ffi_boundary`

### خطأ قريب (Near-Miss)

```rust
use std::ffi::c_int;

unsafe extern "C" {
    fn abs(input: c_int) -> c_int;
}

// ❌ استدعاء دالة extern "C" بدون كتلة unsafe
fn main() {
    let v = abs(-7); // خطأ ترجمة E0133: call to extern function `abs` is unsafe
    println!("{v}");
}
```

**لماذا يفشل؟** المترجم لا يستطيع التحقق من كود C الخارجي (تجاوز حدود، مؤشرات معلقة، سباقات بيانات)، لذا كل استدعاء لدالة `extern` يكون `unsafe` إجباريًا.

## مقارنة تحويل النصوص والأنواع عبر حدود FFI

| في Rust | المكافئ الآمن عبر FFI | الخطر عند الخلط |
| --- | --- | --- |
| `&str` / `String` (طول صريح، بلا `\0`) | **`CStr`** (مستعار) / **`CString`** (مملوك، ينتهي بـ `\0`) | تمرير `&str.as_ptr()` لـ C يقرأ خارج الحدود لعدم وجود `\0`! |
| `struct` عادي | **`#[repr(C)] struct`** | Rust يعيد ترتيب الحقول فيفسد التوافق مع C |
| `Result<T, E>` | كود خطأ `c_int` + مؤشر مخرج `out: *mut T` | تخطيط `Result` غير مضمون في C ABI |
| `panic!` | **`catch_unwind`** أو `extern "C-unwind"` | منذ Rust 1.81 تفريغ `panic!` من Rust عبر `extern "C"` يُجهض العملية (abort)، والتفريغ الأجنبي يبقى **UB** — لذا `catch_unwind` لا يزال إلزاميًا |

## أنماط السلامة الخمسة عند حدود C/Rust FFI

في الأنظمة الإنتاجية، تتكرر خمس ثغرات **UB** صامتة على حدود FFI رغم صحة `#[repr(C)]`:

1. **فك ترميز التعدادات (`enum`) و`bool` بدل قبولها مباشرةً:** استقبال `enum` أو `bool` مباشرةً عبر `extern "C"` يُحدث **UB فوريًا** عند دخول الدالة إذا مرّر كود C قيمة مميّز (`discriminant`) خارج النطاق أو بايتًا غير `0`/`1`. استقبل دائمًا عددًا خامًا (`c_int` أو `u8`) ثم حوّله بـ **`TryFrom`** للتعدادات وبـ **`raw != 0`** لـ `bool`.
2. **قاعدة الشريحة الفارغة `(NULL, 0)` في `slice::from_raw_parts`:** تشترط `std::slice::from_raw_parts(ptr, len)` مؤشرًا **غير صفري ومحاذًى حتى عندما يكون `len == 0`**، بينما تُمرّر مكتبات C الزوج `(NULL, 0)` لتمثيل مخزن فارغ. افحص `if len == 0 { return Ok(&[]); }` قبل `ptr.is_null()` وقبل `len > isize::MAX as usize` — وهو العقد نفسه المطلوب في تمرين `safe_slice_from_ffi` داخل [`exercises/ex-07-unsafe-ffi/src/lib.rs`](../exercises/ex-07-unsafe-ffi/src/lib.rs).
3. **المقابض المعتمة (`Opaque Handles`) وغلاف `#[repr(transparent)]`:** لتمثيل هيكل C مجهول التخطيط، عرّفه وفق Rustonomicon بـ `#[repr(C)] pub struct Ctx { _data: [u8; 0], _marker: PhantomData<(*mut u8, PhantomPinned)> }` (حجم صفري، `!Send`/`!Sync`/`!Unpin` فيمنع إنشاءه أو نقله بالقيمة)، ثم غلّف مؤشره في نوع جديد `#[repr(transparent)] struct Handle(*mut Ctx)` لضمان تطابق ABI بصفر تكلفة.
4. **ردود النداء القابلة للفراغ عبر `Option<extern "C" fn(...)>`:** يضمن تحسين المؤشر الصفري (**NPO**) أن يكون حجم وABI النوع `Option<extern "C" fn(...)>` مطابقًا تمامًا لمؤشر دالة C قابل للفراغ (`NULL` ↔ `None`)، مما يمنع UB استدعاء مؤشر دالة صفري.
5. **إشارة `c_char` المحمولة عبر المعماريات:** `c_char` يساوي `i8` على `x86_64` Linux لكنه `u8` على `aarch64` Linux؛ كتابة `*const i8` أو `*const u8` في تواقيع FFI يكسر البناء المتقاطع — استخدم **`std::ffi::c_char`** دائمًا وحوّل صراحةً عند الحاجة.

```rust
use std::ffi::{c_char, c_int};
use std::marker::{PhantomData, PhantomPinned};
use std::mem::size_of;
use std::ptr;
use std::slice;

#[repr(i32)]
#[derive(Debug, PartialEq, Eq)]
enum Status { Ok = 0, Denied = 1 }

impl TryFrom<c_int> for Status {
    type Error = c_int;
    fn try_from(v: c_int) -> Result<Self, c_int> {
        match v { 0 => Ok(Self::Ok), 1 => Ok(Self::Denied), other => Err(other) }
    }
}

/// # Safety
/// إذا كان `len > 0`، يجب أن يشير `ptr` إلى `len` بايت مهيأ وصالح للقراءة طوال `'a`.
unsafe fn slice_from_c<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], &'static str> {
    if len == 0 { return Ok(&[]); } // يمنع UB في from_raw_parts(NULL, 0)
    if ptr.is_null() { return Err("null"); }
    if len > isize::MAX as usize { return Err("overflow"); }
    // SAFETY: `len > 0` و`ptr` غير صفري وضمن حد `isize::MAX` ويضمن المستدعي صلاحية الذاكرة.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

#[repr(C)]
struct OpaqueCtx { _data: [u8; 0], _marker: PhantomData<(*mut u8, PhantomPinned)> }

#[repr(transparent)]
struct CtxHandle(*mut OpaqueCtx);

type NullableCb = Option<extern "C" fn(c_int) -> c_int>;
extern "C" fn inc(x: c_int) -> c_int { x + 1 }

fn main() {
    assert_eq!(Status::try_from(0), Ok(Status::Ok));
    assert_eq!(Status::try_from(99), Err(99));
    let flag: bool = 2u8 != 0; // تحويل آمن بدل قبول bool عبر FFI
    // SAFETY: (NULL, 0) يُعاد كشريحة فارغة قبل استدعاء from_raw_parts.
    assert_eq!(unsafe { slice_from_c(ptr::null(), 0) }, Ok(&[][..]));
    let handle = CtxHandle(ptr::null_mut());
    assert!(handle.0.is_null());
    assert_eq!(size_of::<NullableCb>(), size_of::<usize>());
    let cb: NullableCb = Some(inc);
    let _portable_ch: c_char = b'A' as c_char;
    println!("flag={flag}, cb={}", cb.map_or(-1, |f| f(41)));
}
```

## تفكيك التواقيع: `PhantomData` و `#[repr(transparent)]` وفخ `'a` غير المقيدة

ثلاثة تفاصيل في المثال أعلاه تحمي حدود FFI من أخطاء صامتة على مستوى نظام الأنواع:

- **تفكيك `PhantomData<(*mut u8, PhantomPinned)>`:** نوع بحجم `0` بايت لا يغيّر تخطيط الهيكل في الذاكرة، لكنه يُبلغ المترجم بأربع خصائص حاسمة للأنواع المعتمة (`OpaqueCtx`):
  - **التغاير (`Variance`) وفحص الإسقاط (`dropck`):** وجود `*mut u8` يجعل النوع غير متغاير (`Invariant`) ويُبقي فحص الإسقاط محافظًا دون ادّعاء امتلاك قيمة Rust تُسقَط عند `Drop`.
  - **`!Send` و `!Sync`:** المؤشر الخام `*mut u8` يزيل تلقائيًا `Send` و`Sync`، فيمنع نقل أو مشاركة مقبض C مجهول التزامن بين الخيوط دون إثبات يدوي.
  - **`!Unpin`:** وجود `PhantomPinned` يزيل سمة `Unpin`، فيمنع تحريك بنية C ذاتية الإشارة (`self-referential`) في الذاكرة عبر `mem::swap` أو `Pin::get_mut`.
- **قاعدة الحقل الوحيد غير الصفري لـ `#[repr(transparent)]`:** تضمن هذه السمة تطابق التخطيط والـ ABI تمامًا مع الحقل الداخلي (فيُمرَّر `CtxHandle(*mut OpaqueCtx)` إلى C كأنه `*mut OpaqueCtx` بصفر تكلفة). **الشرط الصارم:** يجب أن يحوي الهيكل **حقلًا واحدًا فقط غير صفري الحجم** (مع إمكانية وجود أي عدد من الحقول صفرية الحجم بمحاذاة `1` مثل `PhantomData`). **فخ قريب:** إضافة حقل ثانٍ غير صفري مثل `struct Bad(*mut OpaqueCtx, usize)` مع `#[repr(transparent)]` يرفضه المترجم فورًا بخطأ `E0690`.
- **فخ مدة الصلاحية غير المقيدة `'a` (Unbounded Lifetime) في `slice_from_c<'a>`:** في التوقيع `unsafe fn slice_from_c<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], &'static str>` يظهر `'a` في **الإرجاع فقط** ولا يرتبط بأي مرجع مُدخل؛ لذا يسمح المترجم للمستدعي باختيار **أي** مدة صلاحية بما فيها **`'static`** حتى لو كان `ptr` يشير إلى مخزن محلي مؤقت سيتحرّر فورًا، مُنتجًا **Use-After-Free** صامتًا! **القاعدة:** لا تُعرّض `'a` غير مقيدة إلا في `unsafe fn` مع عقد `# Safety` صريح يُلزم المستدعي بتقييد `'a` بعمر التخصيص الفعلي، أو غلّفها في دالة آمنة تربط `'a` بمرجع مالك مثل `fn as_bytes<'a>(&'a self) -> &'a [u8]`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **ملكية الذاكرة عبر الحدود (Allocator Mismatch):** ما خُصّص في Rust (عبر `Box::into_raw` أو `CString::into_raw`) **يجب أن يُحرّر في Rust** (`Box::from_raw` / `CString::from_raw`)، وما خُصّص بـ `malloc` في C يجب أن يُحرّر بـ `free`؛ الخلط بينهما يتلف الـ Heap فورًا!
- **توليد الروابط آليًا:** في المشاريع الحقيقية لا تكتب تواقيع C يدويًا؛ استخدم **`bindgen`** لتوليد واجهات Rust من ملفات `.h`، و **`cbindgen`** لتوليد ملف `.h` من كود Rust.
- **صيغة Rust 2024 الصريحة:** يشترط إصدار **Rust 2024** كتابة **`#[unsafe(no_mangle)]`** و **`unsafe extern "C"`** صراحةً (متوافقة أيضًا مع Edition 2021 منذ Rust 1.82) لأن تصادم الرموز أو خطأ توقيع ABI يسبّب UB.

## خطأ شائع

> **الخطأ:** كتابة `let ptr = CString::new("hi").unwrap().as_ptr();` ثم تمرير `ptr` لدالة C.
> **التصحيح:** `CString` مؤقت هنا ويُحرّر فور انتهاء السطر (قبل استدعاء دالة C!)، فيصبح `ptr` مؤشرًا معلقًا (Use-After-Free). اربط `CString` بمتغير محلي (`let s = ...;`) يظل حيًا طوال الاستدعاء.

## توقّع النتيجة

لماذا يرجع `CString::new("abc\0def")` قيمة `Err`؟

```rust
use std::ffi::CString;

fn main() {
    println!("{:?}", CString::new("abc\0def").is_err());
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`true`** (`Err(NulError)`).
لأن C تعتبر أول بايت `\0` نهاية النص؛ وجود `\0` في المنتصف يقص النص بصمت ويسبّب ثغرات أمنية (Null-Byte Injection)، فيرفضه `CString::new` فورًا.

</details>

## تحدي

اكتب دالة `pub unsafe extern "C" fn rust_add_checked(a: c_int, b: c_int, out: *mut c_int) -> c_int` مع توثيق `# Safety` تتحقق من أن `out` غير صفري ومن عدم فيضان `a.checked_add(b)`، وتكتب النتيجة في `*out` وتعيد `0` عند النجاح أو `-1` عند الخطأ، ثم اختبرها داخل `unsafe` في `main`.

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

fn main() {
    let mut res: c_int = 0;
    // SAFETY: `&mut res` مؤشر صالح ومحاذًى لمتغير `c_int` حيّ قابل للكتابة.
    assert_eq!(unsafe { rust_add_checked(10, 32, &mut res) }, 0);
    assert_eq!(res, 42);
    // SAFETY: `&mut res` مؤشر صالح ومحاذًى لمتغير `c_int` حيّ قابل للكتابة.
    assert_eq!(unsafe { rust_add_checked(c_int::MAX, 1, &mut res) }, -1);
    println!("res={res}");
}
```

> **لماذا `out.write(sum)` بدل `*out = sum`؟** الإسناد `*out = val` يُشغّل `Drop` على القيمة السابقة في `*out` قبل الكتابة؛ إذا مرّر كود C مؤشر مخرج غير مهيأ (`uninitialized out-pointer`) لنوع غير بدائي يملك `Drop` فسيقع **UB فوريًا**! استخدام `out.write(...)` (المطبَّق أيضًا في `ffi_add_checked` داخل [`src/lib.rs`](../examples/level-07-unsafe-miri/src/lib.rs)) يكتب القيمة مباشرةً دون إسقاط محتوى قديم غير مهيأ.

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `safe_slice_from_ffi` و `FfiInspectResult` و `ffi_inspect_cstr` (`CStr::from_ptr`) و `ffi_guarded_div` (`catch_unwind` و `out.write`) من اختبارات فاشلة بصفر تبعيات ومتوافقة مع Miri في [`ex-07-unsafe-ffi/src/ffi.rs`](../exercises/ex-07-unsafe-ffi/src/ffi.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و `cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

- واجهة FFI السليمة تتطلب: `#[repr(C)]` + `unsafe extern "C"` مع توثيق `# Safety` + `CStr`/`CString` + فحص `null` و`(NULL, 0)` + `TryFrom`/`u8 != 0` + `out.write(...)` + `catch_unwind`.
- مثّل المقابض المعتمة بـ `PhantomData<(*mut u8, PhantomPinned)>` و`#[repr(transparent)]`، واستخدم `Option<extern "C" fn(...)>` لردود النداء القابلة للفراغ و`c_char` لقابلية النقل بين `x86_64` و`aarch64`.
- حرّر كل ذاكرة في نفس الجهة التي خصّصتها، ولا تُنشئ `CString::new(...).as_ptr()` كقيمة مؤقتة، واستخدم `bindgen`/`cbindgen` لتوليد التواقيع آليًا.

**المصادر:** The Rustonomicon (FFI)، The Rust Reference (ABI)، High Assurance Rust | **السابق:** [7.2 الترادف ونموذج Stacked/Tree Borrows](02-aliasing-and-stacked-borrows.md) | **التالي:** [7.4 المخصصات المخصصة والتحقق بـ Miri](04-custom-allocators-and-miri.md)
