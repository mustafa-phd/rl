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
> - تحقّق من دوال C ABI المصدَّرة (`PacketStat` و `ffi_inspect_cstr` و `ffi_add_checked` و `ffi_guarded_div` و `checked_ffi_slice`) تحت **Miri** في [`src/lib.rs`](../examples/level-07-unsafe-miri/src/lib.rs):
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
            // SAFETY: تحققنا من أن `out` غير صفري ويضمن عقد `# Safety` أنه محاذًى وصالح للكتابة.
            unsafe { *out = sum; }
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

</details>

---

- واجهة FFI السليمة تتطلب: `#[repr(C)]` + `unsafe extern "C"` مع توثيق `# Safety` + `CStr`/`CString` + فحص `null` + `catch_unwind` لمنع إجهاض العملية.
- حرّر كل ذاكرة في نفس الجهة التي خصّصتها، ولا تُنشئ `CString::new(...).as_ptr()` كقيمة مؤقتة.
- استخدم `bindgen` و `cbindgen` لأتمتة التوافق ومنع أخطاء التطابق اليدوي.

**المصادر:** The Rustonomicon (FFI)، The Rust Reference (ABI)، High Assurance Rust | **السابق:** [7.2 الترادف ونموذج Stacked/Tree Borrows](02-aliasing-and-stacked-borrows.md) | **التالي:** [7.4 المخصصات المخصصة والتحقق بـ Miri](04-custom-allocators-and-miri.md)
