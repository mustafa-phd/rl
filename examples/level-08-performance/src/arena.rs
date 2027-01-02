//! مخصّص ساحة خطّي سليم (`BumpArena`) لتخصيص كائنات قصيرة العمر بزمن `O(1)` مع تحرير جماعي بـ `reset()`.
//!
//! يطبّق هذا المخصّص خمس ضمانات سلامة أساسية في Rust 2024:
//! 1. **سلامة التسمية المستعارة (`Stacked Borrows` / `Tree Borrows`):** يخزّن مؤشرًا خامًا [`NonNull<u8>`]
//!    إلى كتلة ذاكرة ثابتة السعة مع مؤشر إزاحة [`Cell<usize>`]؛ فلا يُعيد إنشاء مرجع على المخزن الكامل
//!    عند التخصيصات اللاحقة ولا يُبطل مراجع `&mut` المسلَّمة سابقًا.
//! 2. **تخصيصات متزامنة عبر `&self` وتحرير حصري عبر `&mut self`:** يأخذ [`BumpArena::alloc`]
//!    و[`BumpArena::alloc_bytes`] مرجعًا مشتركًا `&self` لإتاحة عدة مراجع `&mut` متزامنة ومنفصلة،
//!    بينما يشترط [`BumpArena::reset`] مرجعًا حصريًا `&mut self` فيمنع `Use-After-Reset` وقت الترجمة (`E0502`).
//! 3. **محاذاة حقيقية للعنوان الفعلي وحماية الفيضان:** يحاذي العنوان الفعلي عبر `align_offset` مع
//!    `checked_add` ويرفض أي محاذاة غير قوة للعدد 2 (مثل `0` أو `3`).
//! 4. **سلامة الأنواع عديمة الحجم (`ZST`):** يعيد مؤشرًا معلّقًا محاذًى دون استهلاك أي بايت من السعة.
//! 5. **منع تسريب الهدّامات (`Drop`):** يقيّد [`BumpArena::alloc`] بـ `T: Copy` لأن `reset()` لا يستدعي `Drop`.

use std::alloc::{Layout, alloc, dealloc};
use std::cell::Cell;
use std::fmt;
use std::mem::{MaybeUninit, align_of, size_of};
use std::ptr::{self, NonNull};
use std::slice;

/// أخطاء إنشاء مخصّص الساحة [`BumpArena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArenaError {
    /// السعة المطلوبة تتجاوز الحد المسموح لتخطيط الذاكرة (`isize::MAX as usize`).
    CapacityOverflow { requested: usize },
    /// فشل مخصّص النظام في حجز الكتلة المطلوبة (`OOM`).
    AllocationFailed { requested: usize },
}

impl fmt::Display for ArenaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapacityOverflow { requested } => {
                write!(
                    f,
                    "BumpArena capacity ({requested} bytes) exceeds isize::MAX"
                )
            }
            Self::AllocationFailed { requested } => {
                write!(f, "BumpArena failed to allocate {requested} bytes")
            }
        }
    }
}

impl std::error::Error for ArenaError {}

/// تخصيص قيمة `T: Copy` داخل شريحة خام آمنة `&mut [MaybeUninit<u8>]` بمحاذاة حقيقية
/// وإرجاع المرجع الحصري `&mut T` مع بقية الشريحة غير المستهلكة لتمكين تخصيصات متزامنة.
///
/// يرفض هذا التصميم تمرير أي مؤشر خام عشوائي (`NonNull<u8>` أو `*mut u8`) من شيفرة آمنة،
/// فلا يمكن استدعاؤها بمؤشر معلّق أو سعة مزوّرة (`E0308`):
///
/// ```compile_fail,E0308
/// use std::ptr::NonNull;
/// use level_08_performance::alloc_from;
/// let _ = alloc_from(NonNull::<u8>::dangling(), 42u64);
/// ```
///
/// كما يرفض المترجم الأنواع التي تنفّذ `Drop` (مثل `String`) لمنع تسريب الهدّامات (`E0277`):
///
/// ```compile_fail,E0277
/// use std::mem::MaybeUninit;
/// use level_08_performance::alloc_from;
/// let mut buf = [MaybeUninit::uninit(); 64];
/// let _ = alloc_from(&mut buf, String::from("cannot leak"));
/// ```
///
/// مثال آمن يخصّص مرجعَين حصريَين متزامنَين من نفس المخزن المكدّسي:
///
/// ```
/// use std::mem::MaybeUninit;
/// use level_08_performance::alloc_from;
///
/// let mut buf = [MaybeUninit::uninit(); 32];
/// let (a, rest) = alloc_from(&mut buf, 42u64).unwrap();
/// let (b, _) = alloc_from(rest, 7u32).unwrap();
/// *a += 1;
/// assert_eq!((*a, *b), (43, 7));
/// ```
#[must_use]
pub fn alloc_from<T: Copy>(
    buf: &mut [MaybeUninit<u8>],
    val: T,
) -> Option<(&mut T, &mut [MaybeUninit<u8>])> {
    if size_of::<T>() == 0 {
        let mut ptr = NonNull::<T>::dangling();
        // SAFETY: لنوع عديم الحجم (`size_of::<T>() == 0`)، `NonNull::dangling()` غير صفري
        // ومحاذًى لـ `align_of::<T>()` وصالح للكتابة والقراءة الصفرية دون أي تداخل بايتات.
        unsafe {
            ptr.as_ptr().write(val);
            return Some((ptr.as_mut(), buf));
        }
    }

    let pad = buf.as_ptr().align_offset(align_of::<T>());
    if pad == usize::MAX {
        return None;
    }
    let end = pad
        .checked_add(size_of::<T>())
        .filter(|&e| e <= buf.len())?;
    let (head, rest) = buf.split_at_mut_checked(end)?;
    let slot = head.get_mut(pad..)?.as_mut_ptr().cast::<MaybeUninit<T>>();
    // SAFETY: `head[pad..]` شريحة حصرية بطول `size_of::<T>()` ومحاذية لـ `align_of::<T>()`
    // ومفصولة تمامًا عن `rest` عبر `split_at_mut`، و`MaybeUninit::write` يهيّئها بـ `val`
    // ويعيد مرجعًا حصريًا `&'a mut T` مرتبطًا بعمر `buf`.
    Some((unsafe { (*slot).write(val) }, rest))
}

/// مخصّص ساحة خطّي (`Bump Arena`) بسعة ثابتة يدعم تخصيصات متزامنة عبر `&self` وتحريرًا جماعيًا عبر `&mut self`.
///
/// يحقق `Send` (يمكن نقل ملكيته بين الخيوط) لكنه `!Sync` (بفضل [`Cell`] و[`NonNull`]) لمنع سباق البيانات
/// عند استدعاء [`BumpArena::alloc`] عبر `&self`.
pub struct BumpArena {
    ptr: NonNull<u8>,
    cap: usize,
    cursor: Cell<usize>,
}

// SAFETY: يملك `BumpArena` كتلة الذاكرة المحجوزة ملكية حصرية ولا يعتمد على حالة محلية للخيط؛
// نقله بالملكية (`Send`) إلى خيط آخر آمن، بينما يبقى `!Sync` فلا يمكن مشاركة `&BumpArena` بين الخيوط.
unsafe impl Send for BumpArena {}

impl BumpArena {
    /// إنشاء ساحة بسعة ثابتة قدرها `cap` بايت دون أي إعادة تخصيص لاحقة ودون ذعر.
    ///
    /// يعيد [`ArenaError::CapacityOverflow`] إذا تجاوزت `cap` الحد `isize::MAX as usize`،
    /// أو [`ArenaError::AllocationFailed`] عند فشل مخصّص النظام في حجز الذاكرة (`OOM`).
    pub fn try_with_capacity(cap: usize) -> Result<Self, ArenaError> {
        if cap == 0 {
            return Ok(Self {
                ptr: NonNull::dangling(),
                cap: 0,
                cursor: Cell::new(0),
            });
        }

        let Ok(layout) = Layout::array::<u8>(cap) else {
            return Err(ArenaError::CapacityOverflow { requested: cap });
        };
        // SAFETY: `cap > 0` وبالتالي `layout.size() > 0` ومحاذاة `1` صالحة لـ `std::alloc::alloc`.
        let raw = unsafe { alloc(layout) };
        let Some(ptr) = NonNull::new(raw) else {
            return Err(ArenaError::AllocationFailed { requested: cap });
        };
        Ok(Self {
            ptr,
            cap,
            cursor: Cell::new(0),
        })
    }

    /// السعة الكلية للساحة بالبايت.
    #[inline]
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.cap
    }

    /// عدد البايتات المستهلكة حاليًا (بما فيها بايتات حشو المحاذاة).
    #[inline]
    #[must_use]
    pub fn used(&self) -> usize {
        self.cursor.get()
    }

    /// عدد البايتات المتبقية قبل بلوغ السعة الكلية.
    #[inline]
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.cap - self.cursor.get()
    }

    /// حجز نطاق خام منفصل بحجم `size` ومحاذاة `align` (يجب أن تكون قوة للعدد 2).
    fn alloc_raw(&self, size: usize, align: usize) -> Option<NonNull<u8>> {
        if !align.is_power_of_two() {
            return None;
        }
        if size == 0 {
            return NonNull::new(ptr::without_provenance_mut(align));
        }
        if self.cap == 0 {
            return None;
        }

        let cur = self.cursor.get();
        // SAFETY: `cur <= self.cap` ثابت بنيوي، لذا يقع `self.ptr.as_ptr().add(cur)` ضمن
        // حدود الكتلة المحجوزة أو عند أول بايت يلي نهايتها مباشرةً.
        let cur_ptr = unsafe { self.ptr.as_ptr().add(cur) };
        let pad = cur_ptr.align_offset(align);
        if pad == usize::MAX {
            return None;
        }
        let start = cur.checked_add(pad)?;
        let end = start.checked_add(size)?;
        if end > self.cap {
            return None;
        }

        self.cursor.set(end);
        // SAFETY: `start < end <= self.cap`؛ المؤشر الناتج محاذًى لـ `align` ومنفصل تمامًا
        // عن كل التخصيصات السابقة لأن `cursor` يتقدم رتيبًا إلى `end` حتى `reset(&mut self)`.
        let slot = unsafe { self.ptr.as_ptr().add(start) };
        NonNull::new(slot)
    }

    /// تخصيص قيمة من نوع `T: Copy` داخل الساحة وإرجاع مرجع حصري `&mut T` مرتبط بعمر `&self`.
    ///
    /// يرفض المترجم الأنواع التي تنفّذ `Drop` (مثل `String`) وقت الترجمة لمنع تسريب الموارد عند `reset()`:
    ///
    /// ```compile_fail,E0277
    /// use level_08_performance::BumpArena;
    /// let arena = BumpArena::try_with_capacity(64).unwrap();
    /// let _ = arena.alloc(String::from("cannot leak"));
    /// ```
    #[must_use]
    #[allow(clippy::mut_from_ref)]
    pub fn alloc<T: Copy>(&self, val: T) -> Option<&mut T> {
        if size_of::<T>() == 0 {
            let mut ptr = NonNull::<T>::dangling();
            // SAFETY: لنوع عديم الحجم (`size_of::<T>() == 0`)، `NonNull::dangling()` غير صفري
            // ومحاذًى لـ `align_of::<T>()` وصالح للكتابة والقراءة الصفرية دون أي تداخل بايتات.
            unsafe {
                ptr.as_ptr().write(val);
                return Some(ptr.as_mut());
            }
        }

        let ptr = self.alloc_raw(size_of::<T>(), align_of::<T>())?.cast::<T>();
        // SAFETY: `alloc_raw` أعاد مؤشرًا محاذًى لـ `align_of::<T>()` يشير إلى `size_of::<T>()`
        // بايت حصرية ومنفصلة داخل الكتلة. نهيّئ الموضع بـ `val` ثم نمنح `&mut T` بعمر `&self`
        // فيمتنع استدعاء `reset(&mut self)` أو `Drop` ما دام المرجع حيًّا.
        unsafe {
            ptr.as_ptr().write(val);
            Some(&mut *ptr.as_ptr())
        }
    }

    /// تخصيص شريحة بايتات محاذاة إلى `align` ونسخ محتوى `data` إليها.
    ///
    /// يعيد `None` إذا لم تكن `align` قوة للعدد 2 أو عند نفاد السعة.
    #[must_use]
    #[allow(clippy::mut_from_ref)]
    pub fn alloc_bytes(&self, data: &[u8], align: usize) -> Option<&mut [u8]> {
        let ptr = self.alloc_raw(data.len(), align)?;
        if !data.is_empty() {
            // SAFETY: `ptr` يشير إلى نطاق حصري بطول `data.len()` داخل الساحة لا يتداخل مع `data`.
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), ptr.as_ptr(), data.len());
            }
        }
        // SAFETY: `ptr` غير صفري ومحاذًى لـ `align` (وبالتالي لـ `u8`) ومهيّأ بالكامل لـ `data.len()`
        // بايت حصرية مرتبطة بعمر `&self`.
        Some(unsafe { slice::from_raw_parts_mut(ptr.as_ptr(), data.len()) })
    }

    /// إعادة مؤشر الساحة إلى `0` بتكلفة `O(1)` لإعادة استخدام الذاكرة للطلب التالي.
    ///
    /// يشترط `&mut self` فيرفض مدقّق الاستعارة استدعاءه ما دام أي مرجع مخصّص من الساحة حيًّا (`E0502`):
    ///
    /// ```compile_fail,E0502
    /// use level_08_performance::BumpArena;
    /// let mut arena = BumpArena::try_with_capacity(64).unwrap();
    /// let slot = arena.alloc(42u64).unwrap();
    /// arena.reset();
    /// assert_eq!(*slot, 42);
    /// ```
    #[inline]
    pub fn reset(&mut self) {
        *self.cursor.get_mut() = 0;
    }
}

impl Drop for BumpArena {
    fn drop(&mut self) {
        if self.cap > 0
            && let Ok(layout) = Layout::array::<u8>(self.cap)
        {
            // SAFETY: `self.ptr` خُصّص في `try_with_capacity` بنفس `layout` بالضبط ولم يُحرّر سابقًا،
            // و`&mut self` في `drop` يضمن انتهاء جميع المراجع المستعارة من الساحة.
            unsafe {
                dealloc(self.ptr.as_ptr(), layout);
            }
        }
    }
}
