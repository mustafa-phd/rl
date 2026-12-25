# 7.1 المؤشرات الخام وثوابت السلامة (`*const T`/`*mut T`، `NonNull<T>`، `MaybeUninit<T>` و Soundness)

كتلة **`unsafe`** لا تُعطّل مدقق الاستعارة؛ هي تفتح **5 قدرات فقط** لا يستطيع المترجم إثبات سلامتها وحده (أهمها تفكيك المؤشرات الخام واستدعاء دوال `unsafe`)، وتنقل مسؤولية إثبات **ثابت السلامة (Safety Invariant)** إلى المبرمج — وأي خرق يعني **سلوكًا غير معرّف (Undefined Behavior — UB)**.

**خريطة الدرس:**
- **ثوابت الصلاحية مقابل السلامة (`Validity` vs. `Safety`) وقدرات `unsafe` الخمس:** تأسيس النموذج الذهني قبل كتابة أي سطر `unsafe`.
- **البناء المتدرّج خطوة بخطوة:** المؤشّر الخام (`*const T`/`*mut T`) ← الحساب المؤشّري (`ptr.add` وحدّ `one-past-the-end`) ← إعادة بناء شريحة (`from_raw_parts_mut`) ← المثال الجامع `split_at_mut_safe`.
- **`NonNull<T>` من المبادئ الأولى:** عدم الفراغ، تحسين النيش (**NPO**)، التغاير (**Variance**) مقابل `*mut T`، دور `PhantomData`، و`NonNull::dangling()`.
- **`MaybeUninit<T>` ونموذج الذاكرة غير المهيّأة:** لماذا ليست الذاكرة غير المهيّأة «بايتات عشوائية» (`undef`/`poison`)، لماذا يُعدّ `&mut [u8]` فوقها UB فوريًا، وأنماط التهيئة الجزئية الآمنة.

## مقارنة: ثوابت الصلاحية (Validity) مقابل ثوابت السلامة (Safety)

قبل لمس أي مؤشّر خام، ميّز بدقة بين ثلاثة مفاهيم تحكم كل كود `unsafe` في Rust:

| المفهوم | المعنى الدقيق | مثال |
| --- | --- | --- |
| **Validity Invariant** (ثابت الصلاحية — على مستوى اللغة) | شرط يجب أن يتحقق **في كل لحظة** للقيمة وإلا يقع **UB فوريًا** حتى لو لم تُستخدم | `bool` يجب أن يكون `0` أو `1` فقط؛ `&T`/`&mut T` غير صفري ومحاذى ويشير لقيمة صالحة؛ `NonNull<T>` غير صفري أبدًا |
| **Safety Invariant** (ثابت السلامة — على مستوى المكتبة) | شرط يفرضه نوع ما على حدود دواله الآمنة ويمكن كسره مؤقتًا داخل الوحدة | `str` يجب أن يكون UTF-8 صالحًا (يُحفظ داخل الوحدة ويُكسر مؤقتًا أثناء البناء ثم يُصلح) |
| **Soundness** (المتانة) | استحالة إحداث **UB** من أي كود آمن يستدعي واجهتك العامة بأي مدخلات | حذف فحص الحدود قبل تقسيم شريحة يجعل الدالة **Unsound** |

- **إنشاء مرجع لقيمة غير صالحة = UB فوري (`Validity Invariant`):** مجرد إنشاء **`&T`** أو **`&mut T`** يشير إلى قيمة تخرق ثابت الصلاحية — مثل `bool` بنمط بتّي `2`، أو قيمة غير مهيأة (`uninitialized`)، أو مؤشّر `null` **حتى لنوع صفري الحجم (`ZST` مثل `&()`)** — يُعدّ **سلوكًا غير معرّف فوريًا** حتى لو لم يُقرأ المرجع أبدًا؛ بخلاف المؤشّر الخام `*const T`/`*mut T` الذي لا يخرق الصلاحية ما لم يُفكّ إشارته.
- **القدرات الخمس لـ `unsafe`:** (1) تفكيك `*const T`/`*mut T`، (2) استدعاء `unsafe fn` (بما فيها دوال `extern` افتراضيًا، ما لم تُعلَن `safe fn` داخل `unsafe extern` في Rust 2024)، (3) الوصول لـ `static mut`، (4) تطبيق `unsafe trait` (مثل `Send`/`Sync`)، (5) قراءة حقول `union`؛ وفي Rust 2024 يُمنع إنشاء مراجع `&`/`&mut` لـ `static mut` افتراضيًا عبر قاعدة `static_mut_refs` (راجع [7.6 قواعد `unsafe` و FFI والمتانة في إصدار Rust 2024](06-rust-2024-edition-features.md)).

## البناء المتدرّج: من المؤشّر الخام إلى تقسيم الشريحة

لن نتسرّع بكتابة دالة تقسيم شريحة كاملة دفعة واحدة؛ سنفهم كل لبنة وحدها بأصغر مثال ممكن ثم نجمعها في المثال العملي.

### الخطوة 1: المؤشّر الخام (`*const T` / `*mut T`) وتعليق `// SAFETY:`

المؤشّر الخام هو مجرد **عنوان عددي في الذاكرة** لا يضمن المترجم أنه غير صفري أو محاذٍ أو حيّ؛ لذلك يسمح Rust **بإنشائه في كود آمن تمامًا**، لكنه يمنع **تفكيكه (`*ptr`)** إلا داخل كتلة `unsafe { ... }` مسبوقة بتعليق هندسي `// SAFETY:` يثبت صلاحية القراءة أو الكتابة.

لإنشاء مؤشّر خام دون المخاطرة بإنشاء مرجع وسيط (`&T` أو `&mut T`) قد يخرق قواعد المحاذاة أو الترادف، يوفّر **Rust 2024** عاملَي **`&raw const`** (يشتق `*const T`) و **`&raw mut`** (يشتق `*mut T`) مباشرةً من المكان في الذاكرة — إلى جانب `slice.as_mut_ptr()` و`&x as *const i32` (وسنفصّل قاعدة `static mut` مع `&raw` في [7.6](06-rust-2024-edition-features.md)):

```rust
let mut value = 42;
let ptr: *mut i32 = &raw mut value; // إنشاء المؤشّر الخام آمن تمامًا

// SAFETY: `value` حيّ على المكدس والمؤشّر محاذٍ ولا يوجد مرجع متداخل نشط.
unsafe { *ptr += 8; }
assert_eq!(value, 50);
```

لاحظ أننا أبقينا كتلة `unsafe` أصغر ما يمكن: سطر واحد فقط يُفكّ فيه المؤشّر بعد إثبات الصلاحية.

### الخطوة 2: الحساب المؤشّري (`ptr.add`) وحدّ `one-past-the-end`

تُزيح **`ptr.add(count)`** (وهي `unsafe fn`) العنوان بمقدار `count * size_of::<T>()` بايتات للأمام، وتقبل **`ptr.offset(count: isize)`** إزاحة موجبة أو سالبة بعناصر `T`، بينما تُزيح **`ptr.byte_add(bytes)`** بعدد خام من البايتات دون الضرب في `size_of::<T>()`.

كل هذه الدوال **لا تشترط تهيئة القيمة المُشار إليها**، بل تشترط بقاء الناتج داخل نفس كائن التخصيص أو عند حدّ **`one-past-the-end`** دون فيضان `isize`. ويمثّل `one-past-the-end` **حدًا عنوانيًا فقط (`address boundary`) وليس بايتًا مخصّصًا** — يجوز تكوينه ومقارنته (مثل `while p < end` أو `mid == len`) لكن **يُحظر تفكيكه (`*end`) مطلقًا** وإلا وقع UB فوريًا.

أما **`ptr.wrapping_add(count)`** فدالة آمنة لا تُحدث UB عند الخروج عن حدود التخصيص وتلتفّ حسابيًا، لكن تفكيك مؤشّر خارج الحدود يظل UB فوريًا:

```rust
let arr = [10i32, 20, 30];
let base: *const i32 = arr.as_ptr();

// SAFETY: الإزاحة `2` تقع داخل نفس التخصيص `[i32; 3]` والعنصر مهيّأ ومحاذٍ.
let third = unsafe { *base.add(2) };
assert_eq!(third, 30);
```

هنا تحرّكنا خطوتين للأمام بعناصر `i32` (`2 * 4 = 8` بايتات تلقائيًا) دون الحاجة لضرب يدوي في حجم العنصر.

### الخطوة 3: إعادة بناء شريحة وخطر مدد الصلاحية غير المقيّدة (`Unbounded Lifetimes`)

تعيد الدالة الخطرة **`std::slice::from_raw_parts_mut<'a, T>(data: *mut T, len: usize) -> &'a mut [T]`** مرجع شريحة من مؤشّر خام وطول. لأن المؤشّر الخام (`*mut T` أو `NonNull<T>`) لا يحمل أي مدة صلاحية، فإن العمر `'a` في ناتجها **حرٌّ وغير مقيّد**.

إذا سرّبتَ هذا العمر الحرّ إلى توقيع دالتك العامة، يستطيع المستدعي اختيار `'a = 'static` صامتًا وتزوير **`&'static mut [T]`** يشير إلى ذاكرة مكدّس مؤقتة، فتقع ثغرة **Use-After-Free** فور خروج المصفوفة من النطاق!

القاعدة الجذرية لمتانة الواجهات (**Soundness**): اربط دائمًا عمر المراجع المُرجَعة بعمر مرجع مُدخل (مثل `slice: &mut [T]`) عبر **حذف المدد (`Lifetime Elision`)**، واحصر اشتقاق المؤشّر الخام `NonNull<T>` والحساب المؤشّري داخل جسم الدالة:

| التوقيع | هل العمر مقيّد؟ | الأثر الهندسي على السلامة |
| --- | --- | --- |
| `pub unsafe fn split_at_mut_bad<'a, T>(ptr: NonNull<T>, len: usize, mid: usize) -> (&'a mut [T], &'a mut [T])` | ❌ **غير مقيّد** | يسمح للمستدعي بترقية `'a` إلى `'static` فوق ذاكرة مكدّس مؤقتة (ثغرة **UAF** صامتة) |
| `pub fn split_at_mut_safe<T>(slice: &mut [T], mid: usize) -> (&mut [T], &mut [T])` | ✅ **مقيّد بـ `slice`** | يربط المترجم الشريحتين بعمر `slice` تلقائيًا، ويرفض أي مرجع معلّق وقت الترجمة مع حفظ `Provenance` داخليًا |

انظر أولًا كيف يربط حذف المدد عمر الشريحة المُرجَعة بعمر المدخل في أصغر دالة ممكنة:

```rust
fn as_mut_view(slice: &mut [i32]) -> &mut [i32] {
    let len = slice.len();
    let ptr = slice.as_mut_ptr();
    // SAFETY: `ptr` مشتق من `slice` الحية، والعناصر `len` مهيّأة ومحاذاة وعمر الناتج مربوط بـ `slice`.
    unsafe { std::slice::from_raw_parts_mut(ptr, len) }
}

let mut nums = [1, 2, 3];
as_mut_view(&mut nums)[1] = 99;
assert_eq!(nums, [1, 99, 3]);
```

الآن وقد أصبحت كل لبنة واضحة وحدها (`as_mut_ptr`، `ptr.add`، ربط العمر في `from_raw_parts_mut`، و`// SAFETY:`)، نجمعها معًا لبناء تجريد آمن متكامل يقسّم شريحة إلى جزأين غير متداخلين.

## مثال عملي

يجمع المثال التالي بين فحص الحدود الصريح (`assert!(mid <= len)`) والمؤشر الخام (`as_mut_ptr`) وتوثيق `// SAFETY:` لبناء دالة تقسيم شريحة آمنة فوق كتلة `unsafe` صغيرة ومعزولة:

```rust
// بناء تجريد آمن (Safe Abstraction) فوق unsafe: تقسيم شريحة إلى جزأين متباعدين قابلين للتعديل
fn split_at_mut_safe(slice: &mut [i32], mid: usize) -> (&mut [i32], &mut [i32]) {
    let len = slice.len();
    assert!(mid <= len, "mid خارج حدود الشريحة"); // فحص حدود إجباري قبل unsafe!

    let ptr: *mut i32 = slice.as_mut_ptr(); // إنشاء مؤشر خام آمن تمامًا (لا يحتاج unsafe)

    // SAFETY:
    // 1. `mid <= len` مُثبت بـ assert أعلاه، لذا المؤشران داخل نفس التخصيص ومحاذَيان.
    // 2. النطاقان `[0..mid)` و `[mid..len)` غير متداخلين تمامًا (لا aliasing).
    // 3. مدة صلاحية الشريحتين مربوطة بمدة `&mut [i32]` المُدخلة.
    unsafe {
        (
            std::slice::from_raw_parts_mut(ptr, mid),
            std::slice::from_raw_parts_mut(ptr.add(mid), len - mid),
        )
    }
}

let mut data = [1, 2, 3, 4, 5];
let (left, right) = split_at_mut_safe(&mut data, 2);
left[0] = 10;
right[0] = 30;
println!("{data:?}");
// [10, 2, 30, 4, 5]
```

> **تطبيق عملي قابل للتشغيل:** جرّب `split_at_mut_raw` و`NonNull<T>` و`MaybeUninit<T>` تحت Miri في [`cell.rs`](../examples/level-07-unsafe-miri/src/cell.rs) و[`raw_box.rs`](../examples/level-07-unsafe-miri/src/raw_box.rs) و[`uninit.rs`](../examples/level-07-unsafe-miri/src/uninit.rs):
> `cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`

### خطأ قريب (Near-Miss)

إنشاء مؤشّر خام `*const i32` من مرجع آمن لا يتطلب `unsafe`، لكن محاولة تفكيكه لقراءة القيمة خارج كتلة `unsafe` تُرفض فورًا وقت الترجمة (`E0133`):

```rust
// ❌ تفكيك مؤشر خام (*const i32) خارج كتلة unsafe
let x = 42;
let p: *const i32 = &x; // إنشاء المؤشر آمن
println!("{}", *p);     // خطأ ترجمة E0133: dereference of raw pointer is unsafe
```

**لماذا يفشل؟** المؤشر الخام قد يكون `null` أو معلقًا أو غير محاذى أو مشيرًا لبيانات غير مهيأة؛ لذلك يجبرك المترجم على حصر التفكيك داخل `unsafe { ... }` وتوثيق تعليق `// SAFETY:` يثبت صلاحيته.

---

## تفكيك `NonNull<T>` من المبادئ الأولى: عدم الفراغ، النيش (NPO)، والتغاير (Variance)

**`std::ptr::NonNull<T>`** هو غلاف **`#[repr(transparent)]`** (سمة تضمن تطابق التخطيط والحجم والمحاذاة تمامًا مع حقله الوحيد كما سنفصّل في [7.3](03-c-ffi-and-abi.md)) حول `*const T` يفرض **ثابت صلاحية واحدًا على مستوى اللغة**: **المؤشّر غير صفري أبدًا (`!= null`)**. وبفضل هذا الثابت وحده يصبح اللبنة القياسية لبناء `Box<T>` و`Vec<T>` و`Arc<T>` و`RawBox<T>` بدل `*mut T`:

| الخاصية | سلوك `NonNull<T>` | مقارنة بـ `*mut T` والأثر الهندسي |
| --- | --- | --- |
| **ثابت الصلاحية (`Validity`)** | غير صفري أبدًا؛ تمرير `null` إلى `NonNull::new_unchecked` = **UB فوري** حتى بلا تفكيك | `*mut T` يقبل `null` دون UB ما لم يُفكّ إشارته |
| **تحسين النيش (`Niche Optimization — NPO`)** | القيمة `0` محجوزة كـ `niche` لتمثيل `None` داخل `Option<NonNull<T>>` | `size_of::<Option<NonNull<T>>>() == size_of::<*mut T>()` بصفر بايت إضافي (بينما `Option<*mut T>` ضعف الحجم!) |
| **التغاير (`Variance`) على `T`** | **متغاير مشترك (`Covariant`)** فوق `T` (لأنه يغلّف `*const T` داخليًا) | `*mut T` **غير متغاير (`Invariant`)** فوق `T`؛ التغاير المشترك ميزة للمالك مثل `Box<T>` وفخ قاتل للكاتب المشترك بلا `PhantomData<*mut T>` |
| **البناء الآمن مقابل غير المفحوص** | `NonNull::new(ptr)` (آمن يعيد `Option`)، `NonNull::from(&x)` / `NonNull::from(&mut x)` (آمن دائمًا)، و`NonNull::new_unchecked(ptr)` (`unsafe fn`) | يجبرك على حسم حالة `null` عند الحدود مرة واحدة بدل فحصها في كل دالة |
| **`NonNull::dangling()`** | يعيد مؤشّرًا غير صفري ومحاذًى لـ `align_of::<T>()` دون أي تخصيص | مثالي للأنواع صفرية الحجم (`ZST`) والشرائح/المتجهات الفارغة (`len == 0`) — لكن **لا يُفكّ إشارته لـ `size_of::<T>() > 0` ولا يُمرَّر لـ `dealloc`** |
| **التزامن (`Send`/`Sync`)** | **`!Send` و `!Sync`** افتراضيًا (مثل `*mut T`) | يمنع مشاركة/نقل غلافك عبر الخيوط حتى تثبت سلامته يدويًا (راجع [7.4](04-custom-allocators-and-miri.md)) |

### لماذا التغاير (`Variance`) مسألة سلامة ذاكرة لا مجرد نظرية أنواع؟

التغاير يجيب عن سؤال واحد: إذا كان `'static` يعيش أطول من `'a` (`'static: 'a`)، فهل يجوز تحويل `Container<&'static str>` تلقائيًا إلى `Container<&'a str>`؟

- **`*const T` و `NonNull<T>` متغايران مشتركًا (`Covariant`):** يجوز تقليص العمر من `NonNull<&'static str>` إلى `NonNull<&'a str>`. هذا ضروري للهياكل المالكة مثل `Vec<&'static str>` لتعمل في دالة تقبل `Vec<&'a str>`.
- **`*mut T` و `&mut T` غير متغايرَين (`Invariant`):** لو سمح المترجم بتقليص `*mut &'static str` إلى `*mut &'local str`، لأمكنك كتابة مرجع محلي قصير العمر `&'local str` داخل الخانة الأصلية التي يظنها المترجم `&'static str` — فتنتج ثغرة **Use-After-Free** فور خروج النص المحلي من النطاق!
- **دور `PhantomData` مع `NonNull<T>`:**
  - إذا كان هيكلك **يملك `T`** (مثل `RawBox<T>` أو `Vec<T>`)، أضف **`_marker: PhantomData<T>`** لإبلاغ مدقّق الإسقاط (**`dropck`**) بأنك تملك `T` وستُسقطه عند التحرير (مع الإبقاء على التغاير المشترك؛ راجع تفاصيل `dropck` في [7.4](04-custom-allocators-and-miri.md)).
  - إذا كان هيكلك يغلّف `NonNull<T>` ويسمح **بالكتابة في `T` عبر واجهة مشتركة أو مقبض قابل للنسخ**، فالتغاير المشترك لـ `NonNull<T>` يصبح ثغرة **Unsound** — يجب عندها فرض عدم التغاير صراحةً بإضافة **`_marker: PhantomData<*mut T>`**.

```rust
use std::mem::size_of;
use std::ptr::{self, NonNull};

// بفضل التغاير المشترك (Covariance) في NonNull<T>، يمكن تقليص &'static str إلى &'a str بأمان
fn shrink_nonnull<'a>(p: NonNull<&'static str>) -> NonNull<&'a str> {
    p
}

// 1) تحسين النيش (NPO): Option<NonNull<u64>> يطابق حجم المؤشّر الخام تمامًا
assert_eq!(size_of::<Option<NonNull<u64>>>(), size_of::<*mut u64>());
assert!(size_of::<Option<*mut u64>>() > size_of::<*mut u64>());

// 2) البناء الآمن: NonNull::new يرفض null، و NonNull::from يبني من مرجع صالح مباشرةً
assert!(NonNull::new(ptr::null_mut::<u64>()).is_none());
let mut num = 42u64;
let mut nn: NonNull<u64> = NonNull::from(&mut num);
// SAFETY: `nn` مشتق من `&mut num` الحيّ والمحاذى ولا يوجد مرجع آخر متداخل معه.
unsafe { *nn.as_mut() += 8 };
assert_eq!(num, 50);

// 3) التغاير المشترك (Covariance) لـ NonNull<&'static str> -> NonNull<&'a str>
let static_ref: &'static str = "principal-rust";
let nn_static: NonNull<&'static str> = NonNull::from(&static_ref);
{
    let local_view: NonNull<&str> = shrink_nonnull(nn_static);
    // SAFETY: `static_ref` حيّ ولا توجد كتابة متداخلة طوال هذه القراءة.
    let s: &str = unsafe { *local_view.as_ref() };
    assert_eq!(s, "principal-rust");
}

// 4) NonNull::dangling() صالح للأنواع ZST والشرائح الفارغة دون أي تخصيص على الكومة
let empty_ptr: NonNull<u32> = NonNull::dangling();
// SAFETY: الطول 0، و `dangling()` غير صفري ومحاذٍ لـ `align_of::<u32>()`.
let empty_slice: &[u32] = unsafe { std::slice::from_raw_parts(empty_ptr.as_ptr(), 0) };
assert!(empty_slice.is_empty());

let zst_ptr: NonNull<()> = NonNull::dangling();
// SAFETY: `()` نوع صفري الحجم (ZST) و `dangling()` محاذٍ وغير صفري، فالقراءة الصفرية صالحة.
let () = unsafe { zst_ptr.as_ptr().read() };
println!("nonnull verified: num={num}, empty_len={}", empty_slice.len());
// nonnull verified: num=50, empty_len=0
```

### خطأ قريب إضافي (Near-Miss): لماذا يرفض المترجم تقليص العمر في `*mut T` (عدم التغاير)؟

يظنّ بعض المبرمجين أن تقليص عمر مرجع داخلي عبر `*mut &'static str` إلى `*mut &'a str` آمن مثل تقليص `&'static str`، لكنّ القابلية للتعديل تجعل ذلك ثغرة تعليق مراجع يرفضها المترجم فورًا:

<!-- verify: uncoded-compile-fail -->
```rust
// ❌ *mut T غير متغاير (Invariant): لا يجوز تقليص *mut &'static str إلى *mut &'a str
fn shrink_raw_mut<'a>(p: *mut &'static str) -> *mut &'a str {
    p // خطأ ترجمة: lifetime may not live long enough
}

let mut s: &'static str = "static";
let _p = shrink_raw_mut(&raw mut s);
```

**لماذا يفشل؟** لو قَبِل المترجم هذه الدالة، لأمكن للمستدعي الكتابة عبر `*p = &local_string` داخل متغيّر `s` الذي يحمل نوع `&'static str`، فيتحول `s` إلى مرجع معلّق فور انتهاء `local_string`. لهذا السبب وحده يُبقي Rust كلًّا من `*mut T` و`&mut T` **غير متغايرَين (`Invariant`)**، بينما يمنح `NonNull<T>` تغايرًا مشتركًا بحذر لتبني به هياكل مالكة كـ `Box`/`Vec`.

---

## تفكيك `MaybeUninit<T>` ونموذج الذاكرة غير المهيّأة في آلة Rust المجرّدة

في C يظنّ كثير من المبرمجين أن الذاكرة غير المهيّأة مجرد «بايتات عشوائية كانت موجودة سابقًا». في **آلة Rust المجرّدة (Abstract Machine)** و **LLVM IR** هذا التصوّر **خاطئ تمامًا ويؤدي إلى UB صامت**:

- **كل بايت غير مهيّأ يحمل حالة `uninit` (`undef` / `poison` في LLVM) وليس قيمةً رقمية محدّدة:** عندما تَعد LLVM بأن قيمة `u8` مهيّأة (`noundef`)، فإن قراءة بايت غير مهيّأ كـ `u8` تخرق **ثابت صلاحية `u8`** فورًا؛ وقد يفترض المحسّن أن القراءة الأولى أعادت `0` والقراءة الثانية لنفس البايت أعادت `1`، أو يحذف فرع `if` كاملًا لاعتباره مستحيل الوصول!
- **إنشاء `&mut [u8]` فوق ذاكرة غير مهيّأة = UB فوري حتى قبل قراءة بايت واحد:** مجرد تحويل `[MaybeUninit<u8>; 64]` إلى `&mut [u8]` لتمريره إلى دالة كتابة يخرق ثابت صلاحية `[u8]` (كل عنصر يجب أن يكون `u8` مهيّأً) ويُطلق **UB فوريًا تحت Miri** حتى لو لم تقرأ منه أبدًا. الحل السليم هو العمل على **`&mut [MaybeUninit<u8>]`** (أو مؤشّر خام `*mut u8`) ثم إرجاع شريحة **`&[u8]` / `&mut [u8]` للجزء المهيّأ فقط**.

| الواجهة في `MaybeUninit<T>` | هل هي `unsafe`؟ | الدلالة الدقيقة ومتى تستخدمها |
| --- | --- | --- |
| **`MaybeUninit::uninit()`** | آمنة | تحجز مساحة محاذاة لـ `T` دون تهيئة؛ لا تشغّل `Drop` تلقائيًا عند خروجها من النطاق |
| **`slot.write(val) -> &mut T`** | آمنة | تكتب `val` مباشرةً (مكافئة لـ `ptr::write` دون إسقاط القديم غير المهيّأ) وتعيد مرجعًا حصريًا `&mut T` للقيمة المهيّأة |
| **`slot.assume_init() -> T`** | **`unsafe fn`** | تستهلك الغلاف وتعيد `T`؛ تشترط أن تكون القيمة مهيّأة بالكامل وتستوفي ثابت صلاحية `T` |
| **`slot.assume_init_ref()` / `assume_init_mut()`** | **`unsafe fn`** | تعيد `&T` أو `&mut T` دون نقل القيمة خارج `MaybeUninit<T>` (مع بقاء مسؤولية الإسقاط عليك) |
| **`slot.assume_init_drop()`** | **`unsafe fn`** | تُسقط القيمة المهيّأة في مكانها (`drop_in_place`)؛ **إجباري** للأنواع ذات `Drop` مثل `String` إذا لم تنقلها بـ `assume_init()` |

> **التكامل مع الدرس 7.4:** إذا كان التهيئة لنوع يطبّق `Drop` قد تطلق `panic!` في منتصف حلقة تهيئة مصفوفة أو مخزن مخصّص، فستحتاج حارس تفكيك (**`InitGuard`**) يستدعي `assume_init_drop()` على الخانات المهيّأة فقط — راجع التفصيل الكامل ومخصّصات `GlobalAlloc` و`RawBox<T>` في [7.4 المخصصات المخصصة والتحقق بـ Miri](04-custom-allocators-and-miri.md).

ولبناء مصفوفة ثابتة من خانات غير مهيّأة دون اشتراط سمة `Copy` على `T`، نستخدم **كتلة ثابتة مضمّنة (`inline const`)** بصيغة `[const { MaybeUninit::uninit() }; 16]`؛ فتُقيَّم القيمة وقت الترجمة وتُنسخ إلى كل خانة بأمان كما في المثال التالي:

```rust
use std::mem::MaybeUninit;

// نمط التهيئة الجزئية الآمن: نكتب في &mut [MaybeUninit<u8>] ونُعيد شريحة للبادئة المهيّأة فقط
fn fill_prefix<'a>(buf: &'a mut [MaybeUninit<u8>], src: &[u8]) -> &'a [u8] {
    let n = buf.len().min(src.len());
    for (slot, &byte) in buf[..n].iter_mut().zip(&src[..n]) {
        slot.write(byte);
    }
    // SAFETY:
    // 1. الخانات `0..n` كُتبت فيها بايتات `u8` مهيّأة بالكامل في الحلقة أعلاه.
    // 2. `MaybeUninit<u8>` يملك نفس التخطيط والحجم والمحاذاة تمامًا مثل `u8` (#[repr(transparent)]).
    // 3. لا نُنشئ أي مرجع يشمل الذيل غير المهيّأ `n..buf.len()`.
    unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) }
}

// 1) تهيئة قيمة مفردة وتعديلها ثم إسقاطها صراحةً دون تسريب (يتحقق منه Miri)
let mut slot: MaybeUninit<String> = MaybeUninit::uninit();
slot.write(String::from("init"));
// SAFETY: `slot` مُهيّأ بـ `String` صالح عبر `write` أعلاه.
unsafe {
    slot.assume_init_mut().push_str("-ok");
    assert_eq!(slot.assume_init_ref(), "init-ok");
    slot.assume_init_drop(); // إسقاط صريح لأن MaybeUninit<T> لا يُشغّل Drop تلقائيًا
}

// 2) تهيئة جزئية آمنة لمخزن مكدس بحجم 16 بايت دون لمس الذيل غير المهيّأ
let mut stack_buf: [MaybeUninit<u8>; 16] = [const { MaybeUninit::uninit() }; 16];
let initialized: &[u8] = fill_prefix(&mut stack_buf, b"rust-uninit");
assert_eq!(initialized, b"rust-uninit");
println!("prefix={}", std::str::from_utf8(initialized).unwrap());
// prefix=rust-uninit
```

### خطأ قريب (Near-Miss — UB فوري يكشفه Miri): بناء `&mut [u8]` فوق ذاكرة غير مهيّأة

يظن البعض أن تحويل مخزن `[MaybeUninit<u8>; 4]` إلى شريحة `&mut [u8]` آمن ما دمنا نكتب فيها قبل القراءة، لكن مجرد تكوين المرجع فوق بايتات غير مهيّأة يُعد سلوكًا غير معرّف فوريًا:

```rust
// [أداة: مثال UB تعليمي للتحقق بـ `cargo +nightly miri run` — لا يصحّ تشغيله ككود سليم]
use std::mem::MaybeUninit;

let mut buf: [MaybeUninit<u8>; 4] = [const { MaybeUninit::uninit() }; 4];
// ❌ UB فوري: مجرد إنشاء `&mut [u8]` فوق بايتات غير مهيّأة يخرق ثابت صلاحية `u8`
// حتى قبل قراءة أي بايت!
let slice: &mut [u8] = unsafe {
    std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), buf.len())
};
slice[0] = 0xAA; // قد يبدو يعمل في التنفيذ العادي لكنه UB مؤكد يرفضه Miri ومحسّن LLVM!
```

**لماذا هو UB رغم أننا لم نقرأ من `slice`؟** لأن نوع `&mut [u8]` يَعِد آلة Rust المجرّدة وLLVM بأن كل عنصر `u8` في الشريحة يستوفي ثابت الصلاحية (بايت مهيّأ، لا `undef`/`poison`). البديل السليم هو تمرير `&mut [MaybeUninit<u8>]` والكتابة عبر `slot.write(0xAA)` كما في `fill_prefix` أعلاه.

### التخطيط الذاكري لـ `NonNull<T>` (NPO) ودورة حياة `MaybeUninit<T>`

يختصر المخطط التالي كيف يضغط تحسين النيش (`NPO`) الحجم إلى مؤشّر واحد، وكيف تنتقل خانة `MaybeUninit<T>` بين الحالات دون تسريب أو سلوك غير معرّف:

```text
1) Niche Pointer Optimization (64-bit):
   Option<*mut T>    : [ tag (8 B) | ptr (8 B) ]  = 16 bytes
   Option<NonNull<T>>: [ 0x0 => None | non-zero => Some(ptr) ] = 8 bytes

2) MaybeUninit<T> Lifecycle:
   [ Uninit (undef/poison) ]
       |-- slot.write(val) -------------> [ Initialized (T) ]
       |-- assume_init() / drop() ------> ❌ UB فوري!
                                              |
                +-----------------------------+-----------------------------+
                v                             v                             v
         assume_init()                assume_init_drop()             خروج بلا إسقاط
      (نقل الملكية للخارج)           (إسقاط في مكانه)              (تسريب ذاكرة لـ Drop)
```

عند دمج `NonNull<T>` و `MaybeUninit<T>` داخل هياكل مخصّصة، يكفل هذا الفصل الصريح سلامة الصلاحية (`Validity`) في كل انتقال من البناء حتى التحرير.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة «حدود الوحدة» (Safety Boundary):** حدود `unsafe` ليست القوسين `{ ... }` فقط، بل **كامل الوحدة (`mod`)** التي ترى الحقول الخاصة. إذا كان حقل خاص داخل `struct` يُستخدم في `unsafe` (مثل `len` أو `NonNull<T>`)، فإن أي دالة عادية داخل نفس الوحدة تعدّل ذلك الحقل تتحمل مسؤولية الحفاظ على ثابته.
- **ممنوع `std::mem::transmute` العشوائي:** استخدم البدائل الآمنة أو الأضيق مثل `u32::from_ne_bytes` و`ptr::cast` و`MaybeUninit::write` لأن `transmute` يُخفي أخطاء التخطيط والصلاحية.
- **متى تتوقف صلاحية `NonNull::dangling()`؟** يصلح فقط عندما يكون حجم الوصول `0` بايت (نوع `ZST` أو شريحة `len == 0`)؛ أي تفكيك لـ `size_of::<T>() > 0` أو تمرير `dangling()` إلى `dealloc` هو **UB فوري**.
- **متى يسرّب `MaybeUninit<T>` أو يُحدث UB؟** إذا هيّأت نوعًا يطبّق `Drop` (كـ `String` أو `Vec`) وتركته يخرج من النطاق دون `assume_init()` أو `assume_init_drop()`، فستُسرَّب ذاكرته (يكشفه Miri)؛ والعكس أسوأ: استدعاء `assume_init_drop()` على خانة لم تُهيّأ بعد = **UB فوري**.

## خطأ شائع

> **الخطأ:** وضع `unsafe` حول دالة آمنة تقبل مدخلات من الخارج دون التحقق منها بحجة «سأستدعيها بشكل صحيح»، أو تحويل مخزن `[MaybeUninit<u8>; N]` إلى `&mut [u8]` بحجة «لن أقرأ منه قبل الكتابة».
> **التصحيح:** إذا كان بإمكان كود آمن إحداث UB عبر دالتك، فدالتك **Unsound** ويجب إما التحقق من الشروط داخلها (مثل `assert!`) أو تعليمها `unsafe fn` مع قسم `# Safety`. وللمخازن غير المهيّأة، أبقِ النوع **`&mut [MaybeUninit<u8>]`** حتى تكتمل الكتابة ثم حوّل البادئة المهيّأة فقط.

## توقّع النتيجة

هل إنشاء مؤشر خام صفري `std::ptr::null::<i32>()` يحتاج إلى `unsafe`؟ وما حجم `Option<NonNull<i32>>` مقارنة بحجم `*mut i32`؟

```rust
use std::mem::size_of;
use std::ptr::{self, NonNull};

let p: *const i32 = ptr::null();
let opt: Option<NonNull<i32>> = NonNull::new(ptr::null_mut());
println!(
    "is_null={} | opt_is_none={} | same_size={}",
    p.is_null(),
    opt.is_none(),
    size_of::<Option<NonNull<i32>>>() == size_of::<*mut i32>()
);
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`is_null=true | opt_is_none=true | same_size=true`** دون أي `unsafe`!
- إنشاء المؤشرات الخام وفحصها (`.is_null()`، `.cast()`) و`NonNull::new(null_mut())` آمنة تمامًا؛ يبدأ الخطر و`unsafe` عند **التفكيك (`*p`)** أو الحساب المؤشّري المقيّد (`.add()`) أو تجاوز الفحص (`NonNull::new_unchecked`).
- بفضل **تحسين النيش (`NPO`)** يستغل المترجم القيمة الصفرية المحظورة في `NonNull<i32>` لتمثيل `None` بصفر بايت إضافي.

</details>

## تحدي

اكتب دالة آمنة `copy_prefix_into_uninit<'a>(dst: &'a mut [MaybeUninit<u8>], src: &[u8]) -> &'a mut [u8]` تكتب أول `min(dst.len(), src.len())` بايت من `src` داخل `dst` دون بناء `&mut [u8]` فوق أي بايت غير مهيّأ، ثم تعيد شريحة قابلة للتعديل للبادئة المهيّأة فقط مع تعليق `// SAFETY:` دقيق، واختبرها بتعديل أول بايت في النتيجة.

<details>
<summary>الحل المقترح</summary>

```rust
use std::mem::MaybeUninit;

fn copy_prefix_into_uninit<'a>(dst: &'a mut [MaybeUninit<u8>], src: &[u8]) -> &'a mut [u8] {
    let n = dst.len().min(src.len());
    for (slot, &b) in dst[..n].iter_mut().zip(&src[..n]) {
        slot.write(b);
    }
    // SAFETY:
    // 1. جميع الخانات `0..n` تمت تهيئتها للتو عبر `slot.write(b)`.
    // 2. `MaybeUninit<u8>` مطابق في الحجم والمحاذاة لـ `u8` (`#[repr(transparent)]`).
    // 3. المرجع الحصري `&'a mut [u8]` يغطي البادئة المهيّأة `0..n` فقط ومربوط بعمر `dst`.
    unsafe { std::slice::from_raw_parts_mut(dst.as_mut_ptr().cast::<u8>(), n) }
}

let mut buf = [const { MaybeUninit::<u8>::uninit() }; 8];
let out = copy_prefix_into_uninit(&mut buf, b"hello");
out[0] = b'H';
assert_eq!(out, b"Hello");
println!("verified: {}", std::str::from_utf8(out).unwrap());
// verified: Hello
```

</details>

> **مختبر بداية عملي (`Starter Lab`) والتحقق بـ Miri:**

- **التمارين:** طبّق `split_at_mut_raw` المقيّدة العمر (`slice: &mut [T]`) في [`ex-07-unsafe-ffi/src/pointers.rs`](../exercises/ex-07-unsafe-ffi/src/pointers.rs) وتمارين `MaybeUninit` و`OwnedBox<T>` (`NonNull<T>` + `PhantomData<T>`) في [`ex-07-unsafe-ffi/src/memory.rs`](../exercises/ex-07-unsafe-ffi/src/memory.rs).
- **أوامر التحقق:** `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و `cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

- `unsafe` يفتح 5 قدرات محددة ولا يُوقف مدقق الاستعارة؛ التوثيق الصارم بتعليق `// SAFETY:` إلزامي هندسيًا، وحدّ `one-past-the-end` هو حدّ عنواني للمقارنة والتكوين فقط لا للتفكيك أبدًا.
- فرّق بين **Validity** (خرقها = UB فوري) و **Safety** (ثابت تحميه حدود الوحدة)، وتأكد أن واجهتك العامة **Sound** لأي مدخلات آمنة.
- استخدم **`NonNull<T>`** للهياكل المالكة للاستفادة من **NPO** والتغاير المشترك و`NonNull::dangling()` للأنواع `ZST`، وأضف `PhantomData<T>` لملكية `dropck` أو `PhantomData<*mut T>` لفرض عدم التغاير عند التعديل.
- تعامل مع الذاكرة غير المهيّأة عبر **`MaybeUninit<T>`** فقط، ولا تُنشئ `&mut [u8]` فوقها قبل تهيئة البايتات فعليًا.

**المصادر:** [The Rustonomicon (Ch. 1–3: Subtyping, Variance & Uninit)](https://doc.rust-lang.org/nomicon/)، [`std::ptr::NonNull` Docs](https://doc.rust-lang.org/std/ptr/struct.NonNull.html)، [`std::mem::MaybeUninit` Docs](https://doc.rust-lang.org/std/mem/union.MaybeUninit.html)، [The Rust Reference (Behavior Considered Undefined)](https://doc.rust-lang.org/reference/behavior-considered-undefined.html) | **السابق:** [6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust](../level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md) | **التالي:** [7.2 الترادف ونموذج Stacked/Tree Borrows](02-aliasing-and-stacked-borrows.md) | **الدليل:** [دليل المستوى](./README.md)
