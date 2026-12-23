# 7.3 التكامل مع C و ABI (`extern "C"`, `#[repr(C)]`, `CStr`, `catch_unwind`)

للتخاطب الثنائي الآمن مع مكتبات C (أو تصدير دوال Rust إلى C/Python/Go)، يجب توحيد **تخطيط البيانات (`#[repr(C)]`)** و**اتفاقية الاستدعاء (`extern "C"`)** وتحويل النصوص عبر **`CStr`/`CString`**، مع التقاط **`panic!`** بـ **`catch_unwind`** — فمنذ Rust 1.81 يُنهي تفريغ `panic!` من Rust عبر `extern "C"` العملية فورًا (abort)، بينما يبقى التفريغ الأجنبي **UB**.

**خريطة الدرس:** نبدأ بالمثال العملي لحدود `extern "C"`، ثم نقارن تحويل النصوص والأنواع عبر FFI، ونفصّل أنماط السلامة الخمسة (`#[repr(C)]`، `CStr`، `catch_unwind`)، ونختم بتفكيك `PhantomData` و`#[repr(transparent)]` وفخ `'a` غير المقيدة.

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

> **تطبيق عملي قابل للتشغيل (`level-07-unsafe-miri`):**

- **اختبارات Miri لمساعدات سلامة FFI:** تحقّق من `PacketStat` و`ffi_inspect_cstr` و`ffi_add_checked` و`ffi_guarded_div` و`checked_ffi_slice` و`FfiStatus` و`ffi_bool_from_u8` و`ffi_bytes_from_raw` و`OpaqueCContext`/`OpaqueHandle` و`ffi_invoke_callback` في [`src/lib.rs`](../examples/level-07-unsafe-miri/src/lib.rs) عبر `cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --lib`.
- **مثال حدود C FFI المعزول (`libc::abs`):** شغّل [`examples/c_ffi_boundary.rs`](../examples/level-07-unsafe-miri/examples/c_ffi_boundary.rs) عبر `cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example c_ffi_boundary`.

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
| `panic!` | **`catch_unwind`** أو `extern "C-unwind"` | منذ Rust 1.81 تفريغ `panic!` من Rust عبر `extern "C"` يُجهض العملية (abort)، والتفريغ الأجنبي يبقى **UB** — لذا `catch_unwind` لا يزال إلزاميًا (بشرط `panic = "unwind"`) |

> **تحذير إنتاجي حاسم (`panic = "abort"`):** إذا بُنيت المكتبة (`cdylib`/`staticlib`) بالإعداد **`[profile.release] panic = "abort"`** فإن **`catch_unwind` لن يلتقط `panic!`** بل ستُنهي Rust كامل عملية المضيف (`host process`) فورًا! لذلك يجب أن تتجنّب حدود FFI الإنتاجية إطلاق `panic!` من الأساس (استخدم مثلًا **`checked_div`** و **`checked_add`** بدل `/` و`+`، وأعد رمز خطأ صريحًا).

## أنماط السلامة الخمسة عند حدود C/Rust FFI

في الأنظمة الإنتاجية، تتكرر خمس ثغرات **UB** صامتة على حدود FFI رغم صحة `#[repr(C)]`:

1. **فك ترميز التعدادات (`enum`) و`bool` بدل قبولها مباشرةً:** استقبال `enum` أو `bool` مباشرةً عبر `extern "C"` يُحدث **UB فوريًا** عند دخول الدالة إذا مرّر كود C قيمة مميّز (`discriminant`) خارج النطاق أو بايتًا غير `0`/`1`. استقبل دائمًا عددًا خامًا (`c_int` أو `u8`) ثم حوّله بـ **`TryFrom`** للتعدادات وبـ **`raw != 0`** لـ `bool`.
2. **قاعدة الشريحة الفارغة `(NULL, 0)` وعقد `slice::from_raw_parts` الكامل:** تشترط `std::slice::from_raw_parts(ptr, len)` مؤشرًا **غير صفري ومحاذًى حتى عندما يكون `len == 0`**، بينما تُمرّر مكتبات C الزوج `(NULL, 0)` لتمثيل مخزن فارغ. افحص `if len == 0 { return Ok(&[]); }` قبل `ptr.is_null()` وقبل `len > isize::MAX as usize` — وهو العقد نفسه المطلوب في تمرين `safe_slice_from_ffi` داخل [`exercises/ex-07-unsafe-ffi/src/ffi.rs`](../exercises/ex-07-unsafe-ffi/src/ffi.rs).
   - **تعميم العقد على `*const T`:** مع `u8` المحاذاة تساوي `1` وحجم العنصر `1` بايت، أما لأي `*const T` عام فيلزم أيضًا فحص المحاذاة (`ptr.is_aligned()`) وحساب الحجم الكلي بالبايت عبر `len.checked_mul(size_of::<T>())` بحيث لا يتجاوز `isize::MAX as usize`.
3. **المقابض المعتمة (`Opaque Handles`) بغلاف RAII (`NonNull` + `Drop` + `#[repr(transparent)]`):**
   - لتمثيل هيكل C مجهول التخطيط، عرّفه وفق Rustonomicon بـ `#[repr(C)] pub struct OpaqueCtx { _data: [u8; 0], _marker: PhantomData<(*mut u8, PhantomPinned)> }` (حجم صفري مع إلغاء `Send`/`Sync`/`Unpin`).
   - غلّف مؤشره في غلاف ملكية **`#[repr(transparent)] struct CtxHandle(NonNull<OpaqueCtx>)`** مع **`Drop`** لتحرير المورد تلقائيًا؛ وبفضل `NonNull` يمنحك تحسين المؤشر الصفري (**NPO**) حجمًا مطابقًا تمامًا لـ `*mut OpaqueCtx` للنوع **`Option<CtxHandle>`** (`None` ↔ `NULL`).
4. **ردود النداء القابلة للفراغ عبر `Option<extern "C" fn(...)>`:** يضمن تحسين المؤشر الصفري (**NPO**) أن يكون حجم وABI النوع `Option<extern "C" fn(...)>` مطابقًا تمامًا لمؤشر دالة C قابل للفراغ (`NULL` ↔ `None`)، مما يمنع UB استدعاء مؤشر دالة صفري.
5. **إشارة `c_char` المحمولة عبر المعماريات:** `c_char` يساوي `i8` على `x86_64` Linux لكنه `u8` على `aarch64` Linux؛ كتابة `*const i8` أو `*const u8` في تواقيع FFI يكسر البناء المتقاطع — استخدم **`std::ffi::c_char`** دائمًا وحوّل صراحةً عند الحاجة.

```rust
use std::ffi::{c_char, c_int};
use std::marker::{PhantomData, PhantomPinned};
use std::mem::size_of;
use std::ptr::{self, NonNull};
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
/// إذا كان `len > 0`، يجب أن يضمن المستدعي جميع الشروط الآتية:
/// - يشير `ptr` إلى **كائن مخصَّص واحد متصل** (`single allocated object`) يحوي `len` بايت مهيأً وصالحًا للقراءة.
/// - تبقى هذه الذاكرة **غير معدَّلة (ثابتة)** عبر أي مؤشر آخر طوال مدة الصلاحية `'a`.
/// - (لأي نوع عام `*const T`: يجب أيضًا تحقق `ptr.is_aligned()` وأن يكون `len.checked_mul(size_of::<T>()).is_some_and(|bytes| bytes <= isize::MAX as usize)`).
unsafe fn slice_from_c<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], &'static str> {
    if len == 0 { return Ok(&[]); } // يمنع UB في from_raw_parts(NULL, 0)
    if ptr.is_null() { return Err("null"); }
    if len > isize::MAX as usize { return Err("overflow"); }
    // SAFETY: `len > 0` و`ptr` غير صفري وضمن حد `isize::MAX`؛ ويضمن عقد `# Safety` تخصيصًا واحدًا متصلًا ومهيّأً وثابتًا طوال `'a`.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

#[repr(C)]
struct OpaqueCtx { _data: [u8; 0], _marker: PhantomData<(*mut u8, PhantomPinned)> }

// محاكاة دالتي إنشاء وتحرير C لمقبض معتم (في الإنتاج تأتيان عبر `unsafe extern "C"`)
extern "C" fn fake_c_ctx_create() -> *mut OpaqueCtx {
    Box::into_raw(Box::new(0u8)) as *mut OpaqueCtx
}
unsafe extern "C" fn fake_c_ctx_destroy(ptr: *mut OpaqueCtx) {
    if !ptr.is_null() {
        // SAFETY: `ptr` أُنشئ عبر `fake_c_ctx_create` ويُحرّر مرة واحدة فقط.
        unsafe { drop(Box::from_raw(ptr as *mut u8)); }
    }
}

#[repr(transparent)]
struct CtxHandle(NonNull<OpaqueCtx>);

impl CtxHandle {
    /// # Safety
    /// إذا لم يكن `ptr` صفريًا، يجب أن يكون مقبضًا مملوكًا وحصريًا أُنشئ عبر `fake_c_ctx_create`.
    unsafe fn from_raw(ptr: *mut OpaqueCtx) -> Option<Self> {
        NonNull::new(ptr).map(Self)
    }
}

impl Drop for CtxHandle {
    fn drop(&mut self) {
        // SAFETY: `CtxHandle` يملك المقبض حصريًا ويحرّره مرة واحدة عند خروجه من النطاق (RAII).
        unsafe { fake_c_ctx_destroy(self.0.as_ptr()); }
    }
}

type NullableCb = Option<extern "C" fn(c_int) -> c_int>;
extern "C" fn inc(x: c_int) -> c_int { x + 1 }

fn main() {
    assert_eq!(Status::try_from(0), Ok(Status::Ok));
    assert_eq!(Status::try_from(99), Err(99));
    let flag: bool = 2u8 != 0; // تحويل آمن بدل قبول bool عبر FFI
    // SAFETY: (NULL, 0) يُعاد كشريحة فارغة قبل استدعاء from_raw_parts.
    assert_eq!(unsafe { slice_from_c(ptr::null(), 0) }, Ok(&[][..]));

    // تحسين المؤشر الصفري (NPO): Option<CtxHandle> يطابق حجم *mut OpaqueCtx بالضبط
    assert_eq!(size_of::<Option<CtxHandle>>(), size_of::<*mut OpaqueCtx>());
    // SAFETY: تمرير null آمن ويعيد None دون استدعاء Drop.
    assert!(unsafe { CtxHandle::from_raw(ptr::null_mut()) }.is_none());
    // SAFETY: `fake_c_ctx_create` يعيد مقبضًا مملوكًا جديدًا سيُحرَّر تلقائيًا عبر Drop.
    let _handle: CtxHandle = unsafe { CtxHandle::from_raw(fake_c_ctx_create()) }.expect("non-null");

    assert_eq!(size_of::<NullableCb>(), size_of::<usize>());
    let cb: NullableCb = Some(inc);
    let _portable_ch: c_char = b'A' as c_char;
    println!("flag={flag}, cb={}", cb.map_or(-1, |f| f(41)));
}
```

> **تحذير `Option::Ord` عند فحص فيضان الشرائح (`checked_mul`):** لا تقارن ناتج `checked_mul`/`checked_add`/`checked_sub` بـ `<= Some(...)` أو `< Some(...)`! لأن `Option<T>` يشتق `Ord` بترتيب **`None < Some(_)`**، فعند الفيضان (`len = usize::MAX` مع `T = u64`) يعيد `checked_mul` القيمة **`None`** فتتحقق `None <= Some(isize::MAX as usize)` كـ **`true`** ويحدث **UB فوري** في `slice::from_raw_parts`.

- **القاعدة الآمنة:** استخدم دائمًا **`len.checked_mul(size_of::<T>()).is_some_and(|bytes| bytes <= isize::MAX as usize)`** كي يُرفض `None` صراحةً بوصفه `false`.

## تفكيك التواقيع: `PhantomData` و `#[repr(transparent)]` وفخ `'a` غير المقيدة

ثلاثة تفاصيل في المثال أعلاه تحمي حدود FFI من أخطاء صامتة على مستوى نظام الأنواع:

### أ. `PhantomData` و `#[repr(transparent)]` و `ManuallyDrop`

- **تفكيك `PhantomData<(*mut u8, PhantomPinned)>` على `OpaqueCtx` غير العام مقابل `PhantomData<*mut T>` العام:** نوع بحجم `0` بايت لا يغيّر تخطيط الهيكل في الذاكرة، لكن يجب التمييز بدقة بين حالتين:
  - **على نوع غير عام مثل `OpaqueCtx` (إلغاء السمات التلقائية فقط — Auto-Trait Opt-Out):** لأن `OpaqueCtx` لا يحمل أي معامل نوع `T` أو مدة صلاحية `'a`، فلا معنى هنا للتغاير (`Variance`) أو `dropck`؛ كل ما يفعله **`*mut u8`** هو إزالة **`Send` و `Sync`** تلقائيًا (لمنع نقل أو مشاركة مقبض C مجهول التزامن بين الخيوط دون إثبات يدوي)، وكل ما يفعله **`PhantomPinned`** هو إزالة **`Unpin`** (لمنع تحريك بنية C ذاتية الإشارة في الذاكرة عبر `mem::swap` أو `Pin::get_mut`).
  - **على غلاف عام `Wrapper<T>` (التغاير `Variance` و `dropck`):** عندما يكون الهيكل عامًا على `T`، فإن إضافة **`PhantomData<*mut T>`** هي ما تفرض **عدم التغاير (`Invariant`)** على `T` (فتمنع تقليص/توسيع مدد صلاحية داخل مؤشر قابل للكتابة) **دون** ادّعاء ملكية لمدقق الإسقاط (`dropck`)؛ أما لإعلان الملكية الفعلية لـ `dropck` فنستخدم `PhantomData<T>` كما في الدرس [7.4](04-custom-allocators-and-miri.md).
- **قاعدة الحقل الوحيد غير الصفري لـ `#[repr(transparent)]` و NPO و `ManuallyDrop` في `CtxHandle`:**
  - **ضمان ABI و NPO:** تضمن السمة تطابق التخطيط والـ ABI تمامًا مع الحقل الداخلي (فيُمرَّر `CtxHandle(NonNull<OpaqueCtx>)` إلى C كأنه `*mut OpaqueCtx` بصفر تكلفة، بينما يطابق `Option<CtxHandle>` حجم `*mut OpaqueCtx` بفضل NPO ويتكفّل `Drop` بالتحرير الحتمي RAII).
  - **الشرط الصارم وفخ قريب:** يجب أن يحوي الهيكل **حقلًا واحدًا فقط غير صفري الحجم** (مع إمكانية وجود أي عدد من الحقول صفرية الحجم بمحاذاة `1` مثل `PhantomData`)؛ إضافة حقل ثانٍ غير صفري مثل `struct Bad(NonNull<OpaqueCtx>, usize)` مع `#[repr(transparent)]` يرفضه المترجم فورًا بخطأ `E0690`.
  - **نقل الملكية للخارج بـ `ManuallyDrop::new(self)` (`into_raw`):** عندما تحتاج إلى إرجاع المؤشّر الخام `*mut OpaqueCtx` إلى كود C دون تشغيل `Drop::drop` (لمنع التحرير المزدوج)، غلّف `self` داخل **`std::mem::ManuallyDrop::new(self)`** ثم استخرج `this.0.as_ptr()` فيتوقف الإسقاط التلقائي وتنتقل مسؤولية التحرير إلى المستدعي.

### ب. فخ مدة الصلاحية غير المقيدة `'a` (Unbounded Lifetime)

- **سبب الخطر في `slice_from_c<'a>`:** في التوقيع `unsafe fn slice_from_c<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], &'static str>` يظهر `'a` في **الإرجاع فقط** ولا يرتبط بأي مرجع مُدخل؛ لذا يسمح المترجم للمستدعي باختيار **أي** مدة صلاحية بما فيها **`'static`** حتى لو كان `ptr` يشير إلى مخزن محلي مؤقت سيتحرّر فورًا، مُنتجًا **Use-After-Free** صامتًا!
- **القاعدة:** لا تُعرّض `'a` غير مقيدة إلا في `unsafe fn` مع عقد `# Safety` صريح يُلزم المستدعي بتقييد `'a` بعمر التخصيص الفعلي، أو غلّفها في دالة آمنة تربط `'a` بمرجع مالك مثل `fn as_bytes<'a>(&'a self) -> &'a [u8]`.

### مخطط حدود Rust ↔ C FFI وجدار حماية `catch_unwind` و `OpaqueHandle`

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
        *mut OpaqueCtx ──from_raw──> Option<CtxHandle(NonNull)> [NPO = 8B]
                                         ├── Drop::drop  ──> c_ctx_destroy(ptr)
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
// [خارجي: يتطلب bindgen في [build-dependencies] ومكتبة libclang على النظام]
use std::env;
use std::path::PathBuf;

fn main() {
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

> **مختبر بداية عملي (`Starter Lab`) في [`ex-07-unsafe-ffi/src/ffi.rs`](../exercises/ex-07-unsafe-ffi/src/ffi.rs):**

- **التمارين (بصفر تبعيات ومتوافقة مع Miri):** طبّق `safe_slice_from_ffi`، `FfiInspectResult`، `ffi_inspect_cstr` (`CStr::from_ptr`)، `ffi_guarded_div` (`catch_unwind` و`out.write`)، `FfiStatus` (`TryFrom<c_int>`)، و`OpaqueHandle` (`#[repr(transparent)]` حول `NonNull<OpaqueCContext>` مع `Drop` و NPO).
- **أوامر التحقق:** `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و `cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

- واجهة FFI السليمة تتطلب: `#[repr(C)]` + `unsafe extern "C"` مع توثيق `# Safety` + `CStr`/`CString` + فحص `null` و`(NULL, 0)` + `TryFrom`/`u8 != 0` + `out.write(...)` + `catch_unwind`.
- مثّل المقابض المعتمة بـ `PhantomData<(*mut u8, PhantomPinned)>` (لإلغاء `Send`/`Sync`/`Unpin` فقط على النوع غير العام) وغلّفها بـ `#[repr(transparent)] struct CtxHandle(NonNull<OpaqueCtx>)` مع `Drop` (RAII) و`Option<CtxHandle>` (NPO)، واستخدم `Option<extern "C" fn(...)>` لردود النداء القابلة للفراغ و`c_char` لقابلية النقل بين `x86_64` و`aarch64`.
- حرّر كل ذاكرة في نفس الجهة التي خصّصتها، ولا تُنشئ `CString::new(...).as_ptr()` كقيمة مؤقتة، واستخدم `bindgen`/`cbindgen` لتوليد التواقيع آليًا.

**المصادر:** [The Rustonomicon (FFI)](https://doc.rust-lang.org/nomicon/)، [The Rust Reference (ABI)](https://doc.rust-lang.org/reference/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [7.2 الترادف ونموذج Stacked/Tree Borrows](02-aliasing-and-stacked-borrows.md) | **التالي:** [7.4 المخصصات المخصصة والتحقق بـ Miri](04-custom-allocators-and-miri.md) | **الدليل:** [دليل المستوى](./README.md)
