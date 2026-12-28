use std::ffi::{CStr, c_char, c_int};
use std::marker::{PhantomData, PhantomPinned};
use std::mem::{self, ManuallyDrop};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::NonNull;
use std::slice;
use std::sync::atomic::{AtomicUsize, Ordering};

/// فحص حدود آمن لشريحة بايتات قبل تمريرها أو قراءتها عند حدود FFI.
///
/// يستخدم `checked_add` لمنع فيضان الحساب (`offset + len`) الذي قد يتجاوز فحص الطول.
///
/// ```
/// let packet = [0x10u8, 0x20, 0x30, 0x40];
/// assert_eq!(level_07_unsafe_miri::checked_ffi_slice(&packet, 1, 2), Some(&[0x20, 0x30][..]));
/// assert_eq!(level_07_unsafe_miri::checked_ffi_slice(&packet, usize::MAX, 1), None);
/// ```
pub fn checked_ffi_slice(buf: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    let end = offset.checked_add(len)?;
    buf.get(offset..end)
}

/// النسخة القابلة للتعديل من [`checked_ffi_slice`] للكتابة الآمنة داخل شريحة فرعية محددة الحدود.
pub fn checked_ffi_slice_mut(buf: &mut [u8], offset: usize, len: usize) -> Option<&mut [u8]> {
    let end = offset.checked_add(len)?;
    buf.get_mut(offset..end)
}

/// رمز نجاح قياسي لدوال واجهة C ABI (مشتق من [`FfiStatus::Ok`]).
pub const FFI_OK: c_int = FfiStatus::Ok.as_c_int();

/// رمز خطأ عند تمرير مؤشر صفري (`null`) عبر حدود FFI (مشتق من [`FfiStatus::ErrNull`]).
pub const FFI_ERR_NULL: c_int = FfiStatus::ErrNull.as_c_int();

/// رمز خطأ عند احتواء `panic!` عبر `catch_unwind` قبل عبور حدود `extern "C"` (مشتق من [`FfiStatus::ErrPanic`]).
pub const FFI_ERR_PANIC: c_int = FfiStatus::ErrPanic.as_c_int();

/// رمز خطأ عند حدوث فيضان عددي في الحساب المفحوص (مشتق من [`FfiStatus::ErrOverflow`]).
pub const FFI_ERR_OVERFLOW: c_int = FfiStatus::ErrOverflow.as_c_int();

/// رمز خطأ عند تمرير مؤشر مخرج غير محاذٍ لحدود محاذاة النوع المطلوب عبر FFI (مشتق من [`FfiStatus::ErrUnaligned`]).
pub const FFI_ERR_UNALIGNED: c_int = FfiStatus::ErrUnaligned.as_c_int();

/// تعداد حالة موحّد بتمثيل `i32` (مصدر الحقيقة الوحيد لرموز [`FFI_OK`] و [`FFI_ERR_NULL`]
/// و [`FFI_ERR_PANIC`] و [`FFI_ERR_OVERFLOW`] و [`FFI_ERR_UNALIGNED`]) لتوضيح فك ترميز القيم
/// الصحيحة القادمة عبر `extern "C"` باستخدام [`TryFrom`] بدل قبول `enum` مباشرةً عبر حدود FFI.
///
/// ```
/// use level_07_unsafe_miri::{
///     FfiStatus, FFI_ERR_NULL, FFI_ERR_OVERFLOW, FFI_ERR_PANIC, FFI_ERR_UNALIGNED, FFI_OK,
/// };
///
/// assert_eq!(FfiStatus::Ok.as_c_int(), FFI_OK);
/// assert_eq!(FfiStatus::ErrNull.as_c_int(), FFI_ERR_NULL);
/// assert_eq!(FfiStatus::ErrPanic.as_c_int(), FFI_ERR_PANIC);
/// assert_eq!(FfiStatus::ErrOverflow.as_c_int(), FFI_ERR_OVERFLOW);
/// assert_eq!(FfiStatus::ErrUnaligned.as_c_int(), FFI_ERR_UNALIGNED);
/// assert_eq!(FfiStatus::try_from(0), Ok(FfiStatus::Ok));
/// assert_eq!(FfiStatus::try_from(2), Ok(FfiStatus::Denied));
/// assert_eq!(FfiStatus::try_from(-1), Ok(FfiStatus::ErrNull));
/// assert_eq!(FfiStatus::try_from(-4), Ok(FfiStatus::ErrUnaligned));
/// assert_eq!(FfiStatus::try_from(99), Err(99));
/// ```
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfiStatus {
    /// نجحت العملية (`0`).
    Ok = 0,
    /// يُنصح بإعادة المحاولة لاحقًا (`1`).
    Retry = 1,
    /// رُفضت العملية لأسباب صلاحية أو سياسة (`2`).
    Denied = 2,
    /// مُرِّر مؤشر صفري (`null`) عبر حدود FFI (`-1`).
    ErrNull = -1,
    /// احتُوي `panic!` عبر `catch_unwind` قبل عبور حدود `extern "C"` (`-2`).
    ErrPanic = -2,
    /// حدث فيضان عددي في الحساب المفحوص (`-3`).
    ErrOverflow = -3,
    /// مُرِّر مؤشر مخرج غير محاذٍ لحدود محاذاة النوع المطلوب (`-4`).
    ErrUnaligned = -4,
}

impl FfiStatus {
    /// تحويل قيمة الحالة إلى رمز `c_int` القياسي المطابق لـ C ABI.
    pub const fn as_c_int(self) -> c_int {
        self as c_int
    }
}

impl TryFrom<c_int> for FfiStatus {
    type Error = c_int;

    fn try_from(raw: c_int) -> Result<Self, Self::Error> {
        match raw {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Retry),
            2 => Ok(Self::Denied),
            -1 => Ok(Self::ErrNull),
            -2 => Ok(Self::ErrPanic),
            -3 => Ok(Self::ErrOverflow),
            -4 => Ok(Self::ErrUnaligned),
            other => Err(other),
        }
    }
}

/// هيكل نتيجة بتخطيط مطابق لـ C (`#[repr(C)]`) لإرجاع رمز الحالة وطول البيانات عبر حدود FFI.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketStat {
    /// رمز الحالة (`FFI_OK` عند النجاح، أو قيمة سالبة عند الخطأ).
    pub code: c_int,
    /// طول النص بالبايتات (دون بايت `NUL` الختامي) عند النجاح، أو `0` عند الخطأ.
    pub len: usize,
}

/// فحص نص C منتهٍ ببايت `NUL` عبر حدود `extern "C"` مع رفض `null` واحتواء أي `panic!`.
///
/// # Safety
/// إذا لم يكن `ptr` صفريًا، يجب أن يشير إلى نص C صالح ومنتهٍ ببايت `NUL` قابل للقراءة
/// دون تعديل متزامن طوال مدة الاستدعاء، وأن تقع كامل بايتاته ضمن تخصيص واحد صالح.
///
/// ```
/// use std::ffi::CString;
/// use level_07_unsafe_miri::{ffi_inspect_cstr, FFI_ERR_NULL, FFI_OK};
///
/// let msg = CString::new("hello-ffi").expect("no interior NUL");
/// // SAFETY: `msg` كائن `CString` حيّ ومنتهٍ ببايت NUL طوال الاستدعاء.
/// let stat = unsafe { ffi_inspect_cstr(msg.as_ptr()) };
/// assert_eq!(stat.code, FFI_OK);
/// assert_eq!(stat.len, 9);
///
/// // SAFETY: تمرير مؤشر صفري مدعوم صراحةً ويعيد `FFI_ERR_NULL`.
/// let null_stat = unsafe { ffi_inspect_cstr(std::ptr::null()) };
/// assert_eq!(null_stat.code, FFI_ERR_NULL);
/// ```
// SAFETY: اسم الرمز `ffi_inspect_cstr` فريد في مساحة الربط ومطابق لـ C ABI دون تعارض مع رموز قياسية.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ffi_inspect_cstr(ptr: *const c_char) -> PacketStat {
    if ptr.is_null() {
        return PacketStat {
            code: FFI_ERR_NULL,
            len: 0,
        };
    }

    let res = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: تحققنا من أن `ptr` غير صفري؛ ويضمن عقد `# Safety` نص C صالحًا منتهيًا ببايت NUL.
        let cstr = unsafe { CStr::from_ptr(ptr) };
        PacketStat {
            code: FFI_OK,
            len: cstr.to_bytes().len(),
        }
    }));

    res.unwrap_or(PacketStat {
        code: FFI_ERR_PANIC,
        len: 0,
    })
}

/// مساعد حدود مشترك يتحقق من أن مؤشر المخرج `out` غير صفري ومحاذٍ لنوع `T`
/// قبل تنفيذ `out.write(...)` عبر حدود `extern "C"`.
#[inline]
fn check_ffi_out_ptr<T>(out: *mut T) -> Result<(), c_int> {
    if out.is_null() {
        return Err(FFI_ERR_NULL);
    }
    if !out.is_aligned() {
        return Err(FFI_ERR_UNALIGNED);
    }
    Ok(())
}

/// جمع عددين صحيحين بفحص الفيضان وكتابة النتيجة عبر مؤشر مخرج `out` مع رفض `null` والمؤشرات غير المحاذاة.
///
/// يعيد [`FFI_OK`] عند النجاح، أو [`FFI_ERR_NULL`] إذا كان `out` صفريًا،
/// أو [`FFI_ERR_UNALIGNED`] إذا لم يكن `out` محاذًى لـ `c_int`،
/// أو [`FFI_ERR_OVERFLOW`] عند الفيضان دون تعديل `*out`.
///
/// # Safety
/// إذا كان `out` غير صفري ومحاذًى لـ `c_int`، يجب أن يشير إلى موقع صالح للكتابة لـ `c_int`
/// وغير مترادف مع أي مرجع آخر طوال مدة الاستدعاء.
///
/// ```
/// use std::ffi::c_int;
/// use level_07_unsafe_miri::{ffi_add_checked, FFI_ERR_OVERFLOW, FFI_OK};
///
/// let mut out: c_int = 0;
/// // SAFETY: `&mut out` مؤشر محاذٍ وصالح للكتابة لمتغير `c_int` حيّ.
/// assert_eq!(unsafe { ffi_add_checked(10, 32, &mut out) }, FFI_OK);
/// assert_eq!(out, 42);
///
/// // SAFETY: `&mut out` لا يزال مؤشرًا محاذًى وصالحًا للكتابة.
/// assert_eq!(unsafe { ffi_add_checked(c_int::MAX, 1, &mut out) }, FFI_ERR_OVERFLOW);
/// assert_eq!(out, 42);
/// ```
// SAFETY: اسم الرمز `ffi_add_checked` فريد في مساحة الربط ومطابق لـ C ABI دون تعارض مع رموز قياسية.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ffi_add_checked(a: c_int, b: c_int, out: *mut c_int) -> c_int {
    if let Err(code) = check_ffi_out_ptr(out) {
        return code;
    }

    let res = catch_unwind(AssertUnwindSafe(|| match a.checked_add(b) {
        Some(sum) => {
            // SAFETY: تحقق `check_ffi_out_ptr` من `!out.is_null()` و`out.is_aligned()`؛
            // ويضمن عقد `# Safety` صلاحية الذاكرة للكتابة وعدم الترادف طوال الاستدعاء.
            unsafe { out.write(sum) };
            FFI_OK
        }
        None => FFI_ERR_OVERFLOW,
    }));

    res.unwrap_or(FFI_ERR_PANIC)
}

/// قسمة عددين داخل حارس `catch_unwind` لتحويل أي `panic!` (مثل القسمة على صفر أو `MIN / -1`)
/// إلى رمز الخطأ [`FFI_ERR_PANIC`] بدل السماح للتفريغ بعبور حدود `extern "C"`، مع رفض `null`
/// والمؤشرات غير المحاذاة عبر [`FFI_ERR_NULL`] و[`FFI_ERR_UNALIGNED`].
///
/// # Safety
/// إذا كان `out` غير صفري ومحاذًى لـ `c_int`، يجب أن يشير إلى موقع صالح للكتابة لـ `c_int`
/// وغير مترادف مع أي مرجع آخر طوال مدة الاستدعاء.
///
/// ```
/// use std::ffi::c_int;
/// use level_07_unsafe_miri::{ffi_guarded_div, FFI_ERR_PANIC, FFI_OK};
///
/// let mut out: c_int = -1;
/// // SAFETY: `&mut out` مؤشر محاذٍ وصالح للكتابة لمتغير `c_int` حيّ.
/// assert_eq!(unsafe { ffi_guarded_div(84, 2, &mut out) }, FFI_OK);
/// assert_eq!(out, 42);
///
/// // SAFETY: `&mut out` لا يزال مؤشرًا محاذًى وصالحًا للكتابة؛ سيُلتقط panic القسمة على صفر.
/// assert_eq!(unsafe { ffi_guarded_div(84, 0, &mut out) }, FFI_ERR_PANIC);
/// assert_eq!(out, 42);
/// ```
// SAFETY: اسم الرمز `ffi_guarded_div` فريد في مساحة الربط ومطابق لـ C ABI دون تعارض مع رموز قياسية.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ffi_guarded_div(
    numerator: c_int,
    denominator: c_int,
    out: *mut c_int,
) -> c_int {
    if let Err(code) = check_ffi_out_ptr(out) {
        return code;
    }

    let res = catch_unwind(AssertUnwindSafe(|| {
        // القسمة المباشرة تُطلق panic! عند denominator == 0 أو (c_int::MIN / -1)،
        // ويلتقطه `catch_unwind` هنا لإثبات احتواء الذعر قبل العودة عبر C ABI.
        let quotient = numerator / denominator;
        // SAFETY: تحقق `check_ffi_out_ptr` من `!out.is_null()` و`out.is_aligned()`؛
        // ويضمن عقد `# Safety` صلاحية الذاكرة للكتابة وعدم الترادف طوال الاستدعاء.
        unsafe { out.write(quotient) };
        FFI_OK
    }));

    res.unwrap_or(FFI_ERR_PANIC)
}

/// تحويل بايت قادم من C (`u8`) إلى `bool` بأمان عبر `raw != 0` بدل قبول `bool` مباشرةً عبر FFI
/// (لأن أي بايت غير `0` أو `1` في `bool` يُعدّ سلوكًا غير معرّف فوريًا).
///
/// ```
/// use level_07_unsafe_miri::ffi_bool_from_u8;
///
/// assert!(!ffi_bool_from_u8(0));
/// assert!(ffi_bool_from_u8(1));
/// assert!(ffi_bool_from_u8(42));
/// ```
pub const fn ffi_bool_from_u8(raw: u8) -> bool {
    raw != 0
}

/// التحقق في وقت الترجمة أو التشغيل من أن طول شريحة FFI لنوع `T` لا يفيض عند ضربه في
/// `size_of::<T>()` ولا يتجاوز حد Rust الأقصى للشرائح (`isize::MAX` بايت).
///
/// للأنواع ذات الحجم الصفري (`ZST` مثل `()`) يعيد `len.checked_mul(0)` دائمًا `Some(0)`
/// فتُقبل أي قيمة لـ `len` وفق عقد [`slice::from_raw_parts`].
///
/// ```
/// use level_07_unsafe_miri::is_valid_ffi_slice_len;
///
/// const VALID_U64: bool = is_valid_ffi_slice_len::<u64>(16);
/// assert!(VALID_U64);
/// assert!(!is_valid_ffi_slice_len::<u64>(usize::MAX));
/// assert!(is_valid_ffi_slice_len::<()>(usize::MAX));
/// ```
pub const fn is_valid_ffi_slice_len<T>(len: usize) -> bool {
    match len.checked_mul(mem::size_of::<T>()) {
        Some(bytes) => bytes <= isize::MAX as usize,
        None => false,
    }
}

/// أخطاء التحقق عند تحويل زوج `(ptr, len)` قادم من C إلى شريحة `&[u8]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FfiSliceError {
    /// المؤشر صفري (`null`) بينما الطول أكبر من صفر.
    NullPointer,
    /// الطول يتجاوز `isize::MAX as usize` (حد Rust الأقصى للشرائح).
    LengthOverflow,
}

/// فحص مؤشر وطول بايتات قادمين من C وتمرير شريحة `&'a [u8]` مقيّدة النطاق إلى الإغلاق `f`
/// مع معالجة قاعدة `(NULL, 0)` والتحقق من الطول عبر [`is_valid_ffi_slice_len`].
///
/// إذا كان `len == 0` يستدعي `f(&[])` فورًا دون استدعاء [`slice::from_raw_parts`]
/// لأن `from_raw_parts(null(), 0)` سلوك غير معرّف فوري في Rust.
/// وبفضل توقيع الرتبة العليا `for<'a> FnOnce(&'a [u8]) -> R` يمنع المترجم تهريب الشريحة
/// خارج الإغلاق أو تزوير مدة صلاحية `'static`.
///
/// # Safety
/// إذا كان `len > 0` ولم يكن `ptr` صفريًا، يجب أن يشير `ptr` إلى `len` بايت مهيأ
/// ومتجاور ضمن تخصيص واحد صالح للقراءة دون تعديل متزامن طوال تنفيذ الإغلاق `f`.
///
/// ```
/// use level_07_unsafe_miri::{with_ffi_bytes, FfiSliceError};
///
/// // SAFETY: زوج `(NULL, 0)` مسموح ويمرّر شريحة فارغة إلى `f` دون استدعاء `from_raw_parts`.
/// assert_eq!(unsafe { with_ffi_bytes(std::ptr::null(), 0, |b| b.len()) }, Ok(0));
/// // SAFETY: المؤشر الصفري مع طول موجب يُرفض قبل أي قراءة.
/// assert_eq!(
///     unsafe { with_ffi_bytes(std::ptr::null(), 4, |b| b.len()) },
///     Err(FfiSliceError::NullPointer)
/// );
/// let data = [1u8, 2, 3];
/// // SAFETY: `data` مصفوفة صالحة ومهيأة بطول 3 طوال تنفيذ الإغلاق.
/// assert_eq!(
///     unsafe { with_ffi_bytes(data.as_ptr(), data.len(), |b| b.iter().sum::<u8>()) },
///     Ok(6)
/// );
/// ```
///
/// يمنع المترجم تهريب الشريحة `&[u8]` خارج إغلاق `with_ffi_bytes`:
///
/// ```compile_fail,E0521
/// use level_07_unsafe_miri::with_ffi_bytes;
///
/// let data = [1u8, 2, 3];
/// let mut escaped: Option<&[u8]> = None;
/// // SAFETY: `data` مصفوفة صالحة طوال الاستدعاء.
/// let _ = unsafe {
///     with_ffi_bytes(data.as_ptr(), data.len(), |bytes| {
///         escaped = Some(bytes);
///     })
/// };
/// let _ = escaped;
/// ```
///
/// كما يمنع ترقية الشريحة إلى `'static`:
///
/// ```compile_fail,E0521
/// use level_07_unsafe_miri::with_ffi_bytes;
///
/// let data = [1u8, 2, 3];
/// let mut escaped: &'static [u8] = &[];
/// // SAFETY: `data` مصفوفة صالحة طوال الاستدعاء.
/// let _ = unsafe {
///     with_ffi_bytes(data.as_ptr(), data.len(), |bytes| {
///         escaped = bytes;
///     })
/// };
/// let _ = escaped;
/// ```
pub unsafe fn with_ffi_bytes<R>(
    ptr: *const u8,
    len: usize,
    f: impl for<'a> FnOnce(&'a [u8]) -> R,
) -> Result<R, FfiSliceError> {
    if len == 0 {
        return Ok(f(&[]));
    }
    if ptr.is_null() {
        return Err(FfiSliceError::NullPointer);
    }
    if !is_valid_ffi_slice_len::<u8>(len) {
        return Err(FfiSliceError::LengthOverflow);
    }
    // SAFETY: تحققنا من `len > 0` و `!ptr.is_null()` و `is_valid_ffi_slice_len::<u8>(len)`؛
    // ومحاذاة `u8` هي 1 دائمًا، ويضمن عقد `# Safety` صلاحية الذاكرة وتهيئتها طوال تنفيذ `f`.
    let slice = unsafe { slice::from_raw_parts(ptr, len) };
    Ok(f(slice))
}

/// نوع C معتم (`Opaque Type`) يتبع توصية Rustonomicon الرسمية:
/// حجمه صفري، غير قابل للنسخ أو النقل بالقيمة، و`!Send` و`!Sync` و`!Unpin`.
#[repr(C)]
pub struct OpaqueCContext {
    _data: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

/// عدّاد رتيب لمرات استدعاء [`ffi_ctx_destroy`] على مؤشر غير صفري للتحقق الحتمي من تحرير RAII.
static FFI_CTX_DESTROY_CALLS: AtomicUsize = AtomicUsize::new(0);

/// محاكاة آمنة تحت Miri لدالة C تنشئ سياقًا معتمًا مملوكًا على الكومة.
///
/// في الإنتاج تُستبدل هذه الدالة باستدعاء `unsafe extern "C"` لمكتبة C الحقيقية؛
/// لكننا نبقيها مكتوبة بـ Rust خالص حتى تعمل جميع اختبارات `OpaqueHandle` بنظافة تحت **Miri**.
// SAFETY: اسم الرمز `ffi_ctx_create` فريد في مساحة الربط ومطابق لـ C ABI دون تعارض مع رموز قياسية.
#[unsafe(no_mangle)]
pub extern "C" fn ffi_ctx_create() -> *mut OpaqueCContext {
    catch_unwind(|| Box::into_raw(Box::new(0u64)).cast::<OpaqueCContext>())
        .unwrap_or(std::ptr::null_mut())
}

/// محاكاة آمنة تحت Miri لدالة C تحرّر سياقًا معتمًا أُنشئ عبر [`ffi_ctx_create`].
///
/// تمرير مؤشر صفري (`null`) آمن ولا يفعل شيئًا (مثل `free(NULL)` في C).
///
/// # Safety
/// إذا لم يكن `raw` صفريًا، يجب أن يكون مؤشرًا مملوكًا وحصريًا أُنشئ عبر [`ffi_ctx_create`]
/// ولم يُحرَّر من قبل.
// SAFETY: اسم الرمز `ffi_ctx_destroy` فريد في مساحة الربط ومطابق لـ C ABI دون تعارض مع رموز قياسية.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ffi_ctx_destroy(raw: *mut OpaqueCContext) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !raw.is_null() {
            FFI_CTX_DESTROY_CALLS.fetch_add(1, Ordering::Relaxed);
            // SAFETY: `raw` أُنشئ عبر `Box::into_raw(Box::new(0u64))` في `ffi_ctx_create`
            // ويُحرّر هنا مرة واحدة فقط وفق عقد `# Safety`.
            unsafe {
                drop(Box::from_raw(raw.cast::<u64>()));
            }
        }
    }));
}

/// إرجاع العدد التراكمي لمرات تحرير سياقات [`OpaqueCContext`] عبر [`ffi_ctx_destroy`].
pub fn ffi_ctx_destroy_count() -> usize {
    FFI_CTX_DESTROY_CALLS.load(Ordering::Relaxed)
}

/// غلاف ملكية صفري التكلفة (**RAII**، `#[repr(transparent)]`) حول [`NonNull<OpaqueCContext>`].
///
/// يطابق تمامًا حجم ومحاذاة وABI المؤشر `*mut OpaqueCContext`، ويمنع النسخ الضمني (لا يطبّق `Copy`
/// ولا `Clone`) لتفادي التحرير المزدوج (`Double-Free`)، كما يوفّر تحسين المؤشر الصفري (**NPO**)
/// بحيث يساوي حجم `Option<OpaqueHandle>` حجم `*mut OpaqueCContext` بالضبط (`None` ↔ `NULL`)،
/// ويحرّر المورد تلقائيًا وحتميًا عند الخروج من النطاق عبر [`Drop`].
///
/// ```
/// use level_07_unsafe_miri::{ffi_ctx_create, OpaqueCContext, OpaqueHandle};
///
/// assert_eq!(
///     std::mem::size_of::<OpaqueHandle>(),
///     std::mem::size_of::<*mut OpaqueCContext>()
/// );
/// assert_eq!(
///     std::mem::size_of::<Option<OpaqueHandle>>(),
///     std::mem::size_of::<*mut OpaqueCContext>()
/// );
/// // SAFETY: تمرير `null` آمن ويعيد `None` دون تشغيل `Drop`.
/// assert!(unsafe { OpaqueHandle::from_raw(std::ptr::null_mut()) }.is_none());
///
/// // SAFETY: `ffi_ctx_create` يعيد مقبضًا مملوكًا وحصريًا سيُحرَّر تلقائيًا عبر `Drop`.
/// let handle = unsafe { OpaqueHandle::from_raw(ffi_ctx_create()) }.expect("non-null");
/// assert!(!handle.as_raw().is_null());
/// ```
#[repr(transparent)]
#[derive(Debug)]
pub struct OpaqueHandle(NonNull<OpaqueCContext>);

impl OpaqueHandle {
    /// تبنّي ملكية مؤشر خام قادم من C داخل غلاف RAII، مع إرجاع `None` إذا كان `raw` صفريًا.
    ///
    /// # Safety
    /// إذا لم يكن `raw` صفريًا، يجب أن يكون مقبضًا مملوكًا وحصريًا أُنشئ عبر [`ffi_ctx_create`]
    /// ولم تُسلَّم ملكيته لأي غلاف آخر.
    pub unsafe fn from_raw(raw: *mut OpaqueCContext) -> Option<Self> {
        NonNull::new(raw).map(Self)
    }

    /// استعارة المؤشر الخام لتمريره إلى دالة C دون التخلي عن الملكية.
    pub const fn as_raw(&self) -> *mut OpaqueCContext {
        self.0.as_ptr()
    }

    /// التخلّي عن الملكية وإرجاع المؤشر الخام دون تشغيل [`Drop`].
    ///
    /// يصبح المستدعي مسؤولًا عن إعادة تغليف المؤشر عبر [`Self::from_raw`] أو تحريره عبر
    /// [`ffi_ctx_destroy`] لمنع تسريب الذاكرة.
    pub fn into_raw(self) -> *mut OpaqueCContext {
        let this = ManuallyDrop::new(self);
        this.0.as_ptr()
    }
}

impl Drop for OpaqueHandle {
    fn drop(&mut self) {
        // SAFETY: `OpaqueHandle` يملك هذا المقبض حصريًا ويحرّره مرة واحدة فقط عند الإسقاط.
        unsafe {
            ffi_ctx_destroy(self.0.as_ptr());
        }
    }
}

/// نوع دالة رد نداء C قابلة للفراغ (`NULL`) وتسمح بالتفريغ (`C-unwind`) بفضل تحسين المؤشر الصفري (`NPO`) لـ `Option<extern "C-unwind" fn(...)>`.
///
/// استخدام `extern "C-unwind"` يسمح لأي `panic!` داخل دالة رد النداء بالتفريغ بأمان حتى يلتقطه
/// [`std::panic::catch_unwind`] داخل [`ffi_invoke_callback`] بدل إجهاض العملية فورًا (`SIGABRT`)
/// كما يحدث مع `extern "C"` ذات سلوك `nounwind` في Rust 2024.
pub type FfiCallback = Option<extern "C-unwind" fn(c_int) -> c_int>;

/// استدعاء دالة رد نداء C قابلة للفراغ مع إرجاع [`FFI_ERR_NULL`] عند `None` و[`FFI_ERR_PANIC`] عند حدوث `panic!`.
///
/// بفضل تحسين المؤشر الصفري (`NPO`) يكون حجم وABI النوع [`FfiCallback`] مطابقًا تمامًا
/// لمؤشر دالة C قابل لأن يكون `NULL`. وتبقى هذه الدالة نفسها بواجهة `extern "C"` حتى
/// يحتوي `catch_unwind` التفريغ القادم من دالة رد النداء (`extern "C-unwind"`) قبل العودة إلى C.
///
/// > ملاحظة: عند البناء بخيار `panic = "abort"` لا يمكن لـ `catch_unwind` اعتراض الإجهاض (`abort`).
///
/// ```
/// use std::ffi::c_int;
/// use level_07_unsafe_miri::{
///     ffi_invoke_callback, FFI_ERR_NULL, FFI_ERR_OVERFLOW, FFI_ERR_PANIC,
/// };
///
/// extern "C-unwind" fn double_val(x: c_int) -> c_int {
///     x.checked_mul(2).unwrap_or(FFI_ERR_OVERFLOW)
/// }
///
/// extern "C-unwind" fn panic_cb(_x: c_int) -> c_int {
///     panic!("callback failure")
/// }
///
/// assert_eq!(ffi_invoke_callback(Some(double_val), 21), 42);
/// assert_eq!(ffi_invoke_callback(Some(double_val), c_int::MAX), FFI_ERR_OVERFLOW);
/// assert_eq!(ffi_invoke_callback(Some(panic_cb), 21), FFI_ERR_PANIC);
/// assert_eq!(ffi_invoke_callback(None, 21), FFI_ERR_NULL);
/// ```
// SAFETY: اسم الرمز `ffi_invoke_callback` فريد في مساحة الربط ومطابق لـ C ABI دون تعارض مع رموز قياسية.
#[unsafe(no_mangle)]
pub extern "C" fn ffi_invoke_callback(cb: FfiCallback, value: c_int) -> c_int {
    let Some(func) = cb else {
        return FFI_ERR_NULL;
    };
    catch_unwind(AssertUnwindSafe(|| func(value))).unwrap_or(FFI_ERR_PANIC)
}

#[cfg(test)]
#[path = "ffi_tests.rs"]
mod tests;
