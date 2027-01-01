# 7.1 المؤشرات الخام وثوابت السلامة (`*const T`/`*mut T`، `NonNull<T>`، `MaybeUninit<T>` و Soundness)

كتلة **`unsafe`** لا تُعطّل مدقّق الاستعارة؛ هي تفتح **5 قدرات محدّدة فقط** لا يستطيع المترجم إثبات سلامتها وحده، وتنقل مسؤولية إثبات **ثابت السلامة (`Safety Invariant`)** إلى المبرمج — وأي خرق يولّد **سلوكًا غير معرّف (`Undefined Behavior — UB`)** فورًا.

**خريطة الدرس:** برنامج عملي قصير يقسّم شريحة بمؤشّر خام ← ثوابت الصلاحية والسلامة والقدرات الخمس ← المؤشّر الخام و`&raw` ← الحساب المؤشّري وحدّ `one-past-the-end` ← ربط العمر في `from_raw_parts_mut` ← الذاكرة غير المهيّأة و`MaybeUninit<T>` ← ملحق التحصين (`NonNull<T>` والتغاير وتحسين الفجوة الصفرية و`dropck`).

## برنامجك الأول: تقسيم شريحة آمن عبر مؤشّر خام

**المشكلة:** يرفض مدقّق الاستعارة إنشاء مرجعين قابلين للتعديل `&mut [i32]` على نصفَي الشريحة نفسها في وقت واحد لأنه لا يثبت وحده عدم تداخلهما.

**التشبيه:** فكّر في `split_pair` كـ **قاسم حدود عقارية يراجع السجل أولًا (`assert!`) ثم يسلّم كل شريك مفتاح نصفه المستقل**: ما دامت الحدود غير متداخلة فالتعديل المتزامن آمن تمامًا، ويتوقف التشبيه هنا لأن حذف فحص الحدود داخل `unsafe` لا يطلق خطأ ترجمة بل يفتح سلوكًا غير معرّف (`UB`) فوريًا.

```rust
use std::slice::from_raw_parts_mut;

fn split_pair(slice: &mut [i32], mid: usize) -> (&mut [i32], &mut [i32]) {
    assert!(mid <= slice.len(), "mid خارج حدود الشريحة");
    let len = slice.len();
    let ptr = slice.as_mut_ptr();
    // SAFETY: `mid <= len` مثبَت، والنطاقان `[0..mid)` و`[mid..len)` غير متداخلين.
    unsafe {
        (
            from_raw_parts_mut(ptr, mid),
            from_raw_parts_mut(ptr.add(mid), len - mid),
        )
    }
}

fn main() {
    let mut nums = [10, 20, 30, 40];
    let (left, right) = split_pair(&mut nums, 2);
    left[0] = 15;
    right[1] = 45;
    println!("left={left:?}, right={right:?}");
    // left=[15, 20], right=[30, 45]
}
```

يُثبت فحص `assert!(mid <= slice.len())` حدود النطاقين قبل دخول كتلة `unsafe` القصيرة؛ فلا تتداخل الشريحتان `[0..mid)` و`[mid..len)` أبدًا، وبذلك يصبح تعديل `left[0]` و`right[1]` متزامنًا وآمنًا تمامًا. الآن نفكّك كل قاعدة من قواعد السلامة بتدرّج.

---

## 1. الصلاحية (`Validity`) مقابل السلامة (`Safety`) وقدرات `unsafe` الخمس

لفهم أي شيفرة `unsafe`، ميّز أولًا بين ثلاثة مصطلحات أساسية:

- **ثابت الصلاحية (`Validity Invariant`):** شرط تفرضه اللغة على تمثيل القيمة في كل لحظة، وخرقه يسبّب **UB فوريًا** حتى بلا قراءة. مثلًا: `bool` لا يقبل إلا `0` أو `1`، والمرجع `&T`/`&mut T` يجب أن يكون غير صفري ومحاذًى ويشير لقيمة مهيّأة وصالحة (حتى لنوع صفري الحجم `ZST` مثل `&()`).
- **ثابت السلامة (`Safety Invariant`):** شرط تحميه وحدة المكتبة على حدود واجهتها العامة ويمكن كسره مؤقتًا داخلها؛ مثل اشتراط أن تكون بايتات `str` ترميز نصوص **`UTF-8`** صالحًا.
- **المتانة (`Soundness`):** استحالة إحداث **UB** من أي كود آمن يستدعي واجهتك العامة بأي مدخلات.

| المفهوم | نطاقه | مثال خرق مباشر |
| --- | --- | --- |
| **Validity Invariant** | على مستوى اللغة في كل لحظة | إنشاء `&bool` لبايت قيمته `2`، أو `&()` لمؤشّر `null` |
| **Safety Invariant** | على حدود الوحدة (`mod`) | السماح ببايتات غير UTF-8 داخل `String` عام |
| **السلامة الكاملة للواجهة (Soundness)** | الواجهة العامة للمكتبة | حذف `assert!(mid <= len)` في دالة تقسيم شريحة آمنة |

تفتح كتلة `unsafe` **خمس قدرات محددة فقط** دون تعطيل باقي فحوصات Rust:
- تفكيك المؤشرات الخام (`*const T` و`*mut T`) وقراءة حقول `union`.
- استدعاء دوال `unsafe fn` (بما فيها دوال `extern` ما لم تُعلَن `safe fn` داخل `unsafe extern` في Rust 2024).
- الوصول إلى `static mut` (ومنع إنشاء مراجع لها عبر قاعدة `static_mut_refs` في Rust 2024؛ راجع [7.6](06-rust-2024-edition-features.md))، أو تطبيق `unsafe trait` مثل `Send` و`Sync`.

---

## 2. المؤشّر الخام (`*const T` / `*mut T`) وعاملا `&raw`

**المشكلة:** كيف نحصل على عنوان متغيّر في الذاكرة دون إنشاء مرجع `&T` أو `&mut T` يفرض قيود المحاذاة وعدم الترادف فورًا؟

**التشبيه:** فكّر في المؤشّر الخام كـ **إحداثيات نظام تحديد المواقع (`GPS`) مكتوبة على ورقة**: كتابة الإحداثيات في جيبك آمنة تمامًا ولا تؤذي أحدًا، لكن الذهاب إلى الموقع وفتح الباب (`*ptr`) يتطلّب أن تتحقق بنفسك أن المبنى ما زال قائمًا (`unsafe` + `// SAFETY:`)؛ ويتوقف التشبيه هنا لأن Rust تمنعك من إنشاء مرجع وسيط فوق عنوان غير محاذٍ.

في **Rust 2024** نستخدم عاملَي **`&raw const`** و **`&raw mut`** لاشتقاق مؤشّر خام مباشرةً من المكان دون إنشاء مرجع وسيط:

```rust
let mut value = 42;
let ptr: *mut i32 = &raw mut value; // إنشاء المؤشّر الخام آمن تمامًا

// SAFETY: `value` حيّ على المكدس والمؤشّر محاذٍ ولا يوجد مرجع متداخل نشط.
unsafe {
    *ptr += 8;
}
assert_eq!(value, 50);
println!("value={value}");
// value=50
```

اشتقاق `*mut i32` عبر `&raw mut value` آمن لأنه لا يُنشئ مرجعًا وسيطًا يفرض شروط الترادف أو المحاذاة؛ بينما ينحصر `unsafe` في لحظة التفكيك (`*ptr += 8`) فقط حيث يوثّق `// SAFETY:` حياة `value` ومحاذاته.

---

## 3. الحساب المؤشّري (`ptr.add`) وحدّ `one-past-the-end`

**المشكلة:** كيف ننتقل من عنصر إلى آخر عبر مؤشّر خام دون حساب الإزاحة بالبايتات يدويًا ودون تجاوز حدود التخصيص؟

**التشبيه:** تخيّل صفّ خزائن مرقّمة `0, 1, 2`: الدالة `ptr.add(2)` تقفز **خزانتين كاملتين** (`2 * size_of::<T>()` بايت) بدل سنتيمترات خام، ويجوز لك الوقوف أمام الجدار مباشرةً بعد آخر خزانة (`one-past-the-end`) للمقارنة فقط لكن **يُحظر فتح الجدار** (`*end` = UB)؛ ويتوقف التشبيه عند `ptr.wrapping_add` التي تسمح بالحساب الدائري لكن تفكيكها خارج الحدود يظل UB فوريًا.

تُزيح **`ptr.add(count)`** العنوان للأمام بعناصر `T`، بينما تقبل **`ptr.offset(isize)`** إزاحة موجبة أو سالبة، وتُزيح **`ptr.byte_add(bytes)`** بعدد خام من البايتات، وكلها تشترط البقاء داخل نفس التخصيص أو عند حدّ `one-past-the-end` دون فيضان `isize`:

```rust
let arr = [10i32, 20, 30];
let base: *const i32 = arr.as_ptr();

// SAFETY: الإزاحة `2` داخل التخصيص `[i32; 3]` والعنصر مهيّأ ومحاذٍ.
let third = unsafe { *base.add(2) };
assert_eq!(third, 30);
println!("third={third}");
// third=30
```

تحسب `base.add(2)` الإزاحة بعناصر `i32` (`2 * 4 = 8` بايتات) تلقائيًا داخل التخصيص نفسه، فتتجنّب أخطاء الضرب اليدوي في `size_of::<i32>()` وتبقى القراءة محصورةً ضمن `[0..3)`.

---

## 4. ربط العمر في `from_raw_parts_mut` وخطر المدد غير المقيّدة

**المشكلة:** المؤشّر الخام `*mut T` لا يحمل عمرًا (`Lifetime`)؛ فإذا أعادت دالة عامة شريحة `&'a mut [T]` بعمر حرّ غير مربوط بمدخل، يستطيع المستدعي ترقيته إلى `'static` وإحداث ثغرة **الاستخدام بعد التحرير (`Use-After-Free — UAF`)**.

**التشبيه:** الأمر يشبه **بطاقة دخول مؤقتة لمبنى**: إذا طبعتَ عليها تاريخ انتهاء مفتوحًا (`'a` حرّ) دون ربطه بتاريخ إيجارك (`slice`)، سيتمكن حاملها من العودة بعد إخلاء المبنى؛ ويتوقف التشبيه لأن مترجم Rust يربط تاريخ الانتهاء تلقائيًا عبر قواعد حذف المدد بمجرد أن تأخذ الدالة مرجعًا مدخلًا.

| التوقيع | ربط العمر | الأثر الهندسي على المتانة |
| --- | --- | --- |
| `unsafe fn bad<'a, T>(p: NonNull<T>, n: usize) -> &'a mut [T]` | ❌ غير مقيّد | يتيح ترقية `'a` إلى `'static` فوق ذاكرة مؤقتة (**UAF**) |
| `fn good<T>(slice: &mut [T]) -> &mut [T]` | ✅ مقيّد بـ `slice` | يربط المترجم عمر الناتج بعمر `slice` عبر حذف المدد |

احصر اشتقاق المؤشّر الخام داخل دالة تأخذ مرجعًا مدخلًا ليربط المترجم عمر الناتج بعمره تلقائيًا:

```rust
fn as_mut_view(slice: &mut [i32]) -> &mut [i32] {
    let len = slice.len();
    let ptr = slice.as_mut_ptr();
    // SAFETY: `ptr` مشتق من `slice` الحية، والعناصر `len` مهيّأة ومحاذاة
    // وعمر الشريحة المُرجَعة مربوط تلقائيًا بعمر `slice`.
    unsafe { std::slice::from_raw_parts_mut(ptr, len) }
}

let mut nums = [1, 2, 3];
as_mut_view(&mut nums)[1] = 99;
assert_eq!(nums, [1, 99, 3]);
println!("nums={nums:?}");
// nums=[1, 99, 3]
```

لأن `as_mut_view` تستقبل مرجعًا مدخلًا `slice: &mut [i32]`، يربط المترجم عمر الشريحة المُرجَعة بعمر `slice` تلقائيًا عبر حذف المدد؛ وبذلك يستحيل تهريب مرجع معلّق يتجاوز عمر `nums`.

---

## 5. الذاكرة غير المهيّأة و`MaybeUninit<T>`

**المشكلة:** كيف نحجز مساحة على المكدّس دون تهيئة مزدوجة، بينما مجرد إنشاء `&mut [u8]` فوق بايتات غير مهيّأة يُحدث **UB فوريًا** حتى بلا قراءة؟

**التشبيه:** في آلة Rust المجرّدة والتمثيل الوسيط لمترجم **`LLVM` (`LLVM IR`)**، البايت غير المهيّأ ليس «رقمًا عشوائيًا» بل **مقعد محجوز عليه لافتة «تحت الصيانة» (`undef`/`poison`)**؛ الجلوس عليه (`&mut [u8]`) ممنوع فورًا، بينما **`MaybeUninit<T>`** هو **سياج أمان** يسمح لك ببناء المقعد (`write`) قبل إزالة اللافتة (`assume_init`)؛ ويتوقف التشبيه هنا لأن `MaybeUninit<T>` لا يُشغّل `Drop` تلقائيًا، فترك `String` مهيّأً داخله يسرّب ذاكرته.

| الواجهة في `MaybeUninit<T>` | هل هي `unsafe`؟ | الدلالة ومتى تستخدمها |
| --- | --- | --- |
| **`MaybeUninit::uninit()`** | آمنة | تحجز مساحة محاذية دون تهيئة ولا تُشغّل `Drop` تلقائيًا |
| **`slot.write(val) -> &mut T`** | آمنة | تكتب `val` دون إسقاط القديم غير المهيّأ وتعيد `&mut T` |
| **`slot.assume_init() -> T`** | **`unsafe fn`** | تنقل القيمة للخارج بعد إثبات اكتمال التهيئة والصلاحية |
| **`assume_init_ref` / `assume_init_mut`** | **`unsafe fn`** | تعيد `&T` أو `&mut T` مع بقاء مسؤولية الإسقاط عليك |
| **`slot.assume_init_drop()`** | **`unsafe fn`** | تُسقط القيمة المهيّأة في مكانها (`drop_in_place`) لمنع التسريب |

### أ. دورة حياة خانة واحدة (`MaybeUninit<String>`) والإسقاط الصريح

**المشكلة:** إذا هيّأنا نوعًا يملك ذاكرة على الكومة (مثل `String`) داخل `MaybeUninit<T>` ولم ننقله للخارج بـ `assume_init()`، كيف نعدّله ثم نسقطه دون تسريب ذاكرة؟

**التشبيه:** الأمر يشبه **صندوق أمانات يدوي القفل**: تضع الأمانة (`write`) وتفحصها أو تعدّلها (`assume_init_mut`)، وعند الانتهاء يجب أن تُخليها بنفسك (`assume_init_drop`) لأن الصندوق لا يُفرغ تلقائيًا؛ ويتوقف التشبيه إذا استدعيت `assume_init_drop` على صندوق فارغ، فهذا يسبّب **UB فوريًا**.

```rust
use std::mem::MaybeUninit;

let mut slot: MaybeUninit<String> = MaybeUninit::uninit();
slot.write(String::from("init"));

// SAFETY: `slot` مُهيّأ بـ `String` صالح عبر `write` أعلاه.
unsafe {
    slot.assume_init_mut().push_str("-ok");
    assert_eq!(slot.assume_init_ref(), "init-ok");
    slot.assume_init_drop(); // إسقاط صريح لأن MaybeUninit لا يُشغّل Drop تلقائيًا
}
println!("single_slot_ok");
// single_slot_ok
```

تكتب `slot.write(...)` فوق الخانة دون محاولة إسقاط محتوى قديم غير مهيّأ، ويصبح استدعاء `slot.assume_init_drop()` إلزاميًا قبل الخروج لأن `MaybeUninit<String>` لا يُشغّل `Drop` تلقائيًا وإغفاله يسرّب ذاكرة الكومة.

## مثال عملي: التهيئة الجزئية الآمنة بـ `MaybeUninit<T>`

**المشكلة:** كيف نملأ بادئة فقط من مصفوفة مكدّس غير مهيّأة `[MaybeUninit<u8>; 16]` ونعيد `&[u8]` للجزء المهيّأ وحده دون لمس الذيل غير المهيّأ؟

**التشبيه:** تخيّل **صفحة نموذج فيها 16 خانة فارغة**: تملأ أول `copy_len` خانات بالقلم (`slot.write(byte)`) ثم تقصّ شريطًا يغطي الخانات `0..copy_len` فقط (`from_raw_parts`) وتترك بقية الصفحة مغطاة؛ ويتوقف التشبيه هنا لأن Rust تفرض `[const { MaybeUninit::uninit() }; 16]` لبناء المصفوفة دون اشتراط `Copy`.

```rust
use std::mem::MaybeUninit;

fn fill_prefix<'a>(buf: &'a mut [MaybeUninit<u8>], src: &[u8]) -> &'a [u8] {
    let copy_len = buf.len().min(src.len());
    for (slot, &byte) in buf[..copy_len].iter_mut().zip(&src[..copy_len]) {
        slot.write(byte);
    }
    // SAFETY: الخانات `0..copy_len` كُتبت فيها بايتات `u8` مهيّأة، و`MaybeUninit<u8>`
    // يطابق تخطيط `u8` (`#[repr(transparent)]`)، ولا نلمس الذيل `copy_len..`.
    unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), copy_len) }
}

let mut stack_buf = [const { MaybeUninit::<u8>::uninit() }; 16];
let initialized = fill_prefix(&mut stack_buf, b"rust-uninit");
println!("prefix={}", std::str::from_utf8(initialized).unwrap());
// prefix=rust-uninit
```

تقتصر `from_raw_parts` على البادئة `0..copy_len` التي كُتبت فيها بايتات مهيّأة عبر `slot.write(byte)` وتترك الذيل `copy_len..` غير ملموس؛ وبفضل `[const { MaybeUninit::uninit() }; 16]` تُبنى المصفوفة على المكدّس دون اشتراط `Copy` ودون أي `UB`.

> **تطبيق عملي قابل للتشغيل:** جرّب `split_at_mut_raw` و`NonNull<T>` و`MaybeUninit<T>` تحت مُفسّر كشف السلوك غير المعرّف **Miri** في [`cell.rs`](../examples/level-07-unsafe-miri/src/cell.rs) و[`raw_box.rs`](../examples/level-07-unsafe-miri/src/raw_box.rs) و[`uninit.rs`](../examples/level-07-unsafe-miri/src/uninit.rs):
> `cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`

### خطأ قريب (Near-Miss): تفكيك مؤشّر خام خارج `unsafe`

إنشاء مؤشّر خام `*const i32` آمن تمامًا، لكن تفكيكه خارج `unsafe { ... }` يُرفض وقت الترجمة بخطأ `E0133`:

```rust
// ❌ تفكيك مؤشر خام (*const i32) خارج كتلة unsafe
let value = 42;
let raw_ptr: *const i32 = &value;
println!("{}", *raw_ptr); // خطأ ترجمة E0133: dereference of raw pointer is unsafe
```

**لماذا يفشل؟** قد يكون المؤشّر الخام `null` أو معلّقًا أو غير محاذٍ؛ لذلك يجبرك المترجم على حصر التفكيك داخل `unsafe` مع تعليق `// SAFETY:` يثبت صلاحيته.

### خطأ قريب (Near-Miss — UB في آلة Rust المجرّدة): `&mut [u8]` فوق ذاكرة غير مهيّأة

تحويل `[MaybeUninit<u8>; 4]` إلى `&mut [u8]` قبل تهيئة البايتات يخرق الشرط المسبق لدالة `slice::from_raw_parts_mut` ويُعدّ **UB في آلة Rust المجرّدة** حتى لو كتبتَ في الشريحة قبل القراءة:

```rust
// [أداة: مثال UB في آلة Rust المجرّدة — لا يصحّ تشغيله]
use std::mem::MaybeUninit;

let mut buf: [MaybeUninit<u8>; 4] = [const { MaybeUninit::uninit() }; 4];
// ❌ UB: يخرق الشرط المسبق لـ from_raw_parts_mut لأن البايتات غير مهيّأة
// SAFETY: (غير متحقق عمدًا لإظهار خرق الشرط المسبق في آلة Rust المجرّدة)
let slice: &mut [u8] = unsafe {
    std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), buf.len())
};
slice[0] = 0xAA;
println!("first={:#X}", slice[0]);
```

**لماذا هو UB رغم صمت Miri الافتراضي؟** لأن `&mut [u8]` يَعِد الآلة المجرّدة بأن كل بايت فيه مهيّأ (`noundef`). **ملاحظة مهمة حول Miri:** لا يتحقّق `cargo +nightly miri run` افتراضيًا من صلاحية البايتات **خلف المراجع** (فالتحقّق العودي من الصلاحية تجريبي)، لذا قد يمرّ السطر `slice[0] = 0xAA` بصمت في Miri الافتراضي ولا ينكشف إلا عند قراءة بايت غير مهيّأ مثل `slice[1]`.

لذلك التزم دائمًا بالنمط السليم: اكتب عبر `&mut [MaybeUninit<u8>]` مع `slot.write(...)` أو `ptr::write` ثم استدعِ `assume_init_mut()` بعد اكتمال التهيئة فقط.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **حدود الوحدة (`Safety Boundary`):** حدود `unsafe` ليست القوسين `{ ... }` فقط، بل كامل الوحدة (`mod`) التي ترى الحقول الخاصة؛ أي دالة عادية داخل الوحدة تعدّل حقلًا خاصًا يعتمد عليه `unsafe` تتحمّل حفظ ثابته.
- **ممنوع `std::mem::transmute` العشوائي:** استبدله ببدائل أضيق مثل `u32::from_ne_bytes` و`ptr::cast` و`MaybeUninit::write` لأن `transmute` يُخفي أخطاء التخطيط والصلاحية.
- **متى يسرّب `MaybeUninit<T>` أو يُحدث UB؟** ترك نوع يطبّق `Drop` (مثل `String`) دون `assume_init()` أو `assume_init_drop()` يسرّب ذاكرته، بينما استدعاء `assume_init_drop()` على خانة غير مهيّأة يُحدث **UB فوريًا**. ولتفادي التسريب عند `panic!` وسط حلقة تهيئة راجع حارس التفكيك في [7.4](04-custom-allocators-and-miri.md).

## خطأ شائع

> **الخطأ:** كتابة دالة عامة آمنة تحتوي `unsafe` دون فحص مدخلاتها بحجة «سأستدعيها بشكل صحيح»، أو تحويل `[MaybeUninit<u8>; N]` إلى `&mut [u8]` قبل التهيئة.
> **التصحيح:** أي دالة آمنة يمكن كسرها بمدخل آمن هي **Unsound**؛ افحص الشروط داخلها (`assert!`) أو علّمها `unsafe fn` مع `# Safety`، وأبقِ المخازن غير المهيّأة بنوع `&mut [MaybeUninit<u8>]`.

## توقّع النتيجة

هل إنشاء مؤشّر خام صفري `std::ptr::null::<i32>()` يحتاج إلى `unsafe`؟ وما حجم `Option<NonNull<i32>>` مقارنة بـ `*mut i32`؟

```rust
use std::mem::size_of;
use std::ptr::{self, NonNull};

let null_ptr: *const i32 = ptr::null();
let opt: Option<NonNull<i32>> = NonNull::new(ptr::null_mut());
println!(
    "is_null={} | opt_is_none={} | same_size={}",
    null_ptr.is_null(),
    opt.is_none(),
    size_of::<Option<NonNull<i32>>>() == size_of::<*mut i32>()
);
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`is_null=true | opt_is_none=true | same_size=true`** دون أي `unsafe`! إنشاء المؤشّرات الخام وفحصها و`NonNull::new(null_mut())` آمنة تمامًا، وبفضل **تحسين الفجوة الصفرية (`NPO` — Null Pointer Optimization)** يطابق `Option<NonNull<i32>>` حجم مؤشّر واحد.
</details>

## تحدي

اكتب دالة آمنة `copy_prefix_into_uninit<'a>(dst: &'a mut [MaybeUninit<u8>], src: &[u8]) -> &'a mut [u8]` تكتب أول `min(dst.len(), src.len())` بايت في `dst` دون بناء `&mut [u8]` فوق أي بايت غير مهيّأ، ثم تعيد شريحة قابلة للتعديل للبادئة فقط مع تعليق `// SAFETY:`.

<details>
<summary>الحل المقترح</summary>

```rust
use std::mem::MaybeUninit;

fn copy_prefix_into_uninit<'a>(
    dst: &'a mut [MaybeUninit<u8>],
    src: &[u8],
) -> &'a mut [u8] {
    let count = dst.len().min(src.len());
    for (slot, &byte) in dst[..count].iter_mut().zip(&src[..count]) {
        slot.write(byte);
    }
    // SAFETY: الخانات `0..count` مهيّأة عبر `slot.write(byte)`، وعمر الناتج مربوط بـ `dst`.
    unsafe { dst[..count].assume_init_mut() }
}

let mut buf = [const { MaybeUninit::<u8>::uninit() }; 8];
let out = copy_prefix_into_uninit(&mut buf, b"hello");
out[0] = b'H';
println!("verified: {}", std::str::from_utf8(out).unwrap());
// verified: Hello
```

إبقاء الكتابة على `dst[..count]` عبر `slot.write(byte)` قبل استدعاء `assume_init_mut()` يمنع نشوء `&mut [u8]` فوق أي بايت غير مهيّأ، ويربط عمر الشريحة القابلة للتعديل بعمر `dst` تلقائيًا.

</details>

> **مختبر بداية عملي (`Starter Lab`) والتحقق بـ Miri:**

- **التمارين:** طبّق `split_at_mut_raw` المقيّدة العمر (`slice: &mut [T]`) في [`ex-07-unsafe-ffi/src/pointers.rs`](../exercises/ex-07-unsafe-ffi/src/pointers.rs) وتمارين `MaybeUninit` و`OwnedBox<T>` (`NonNull<T>` + `PhantomData<T>`) في [`ex-07-unsafe-ffi/src/memory.rs`](../exercises/ex-07-unsafe-ffi/src/memory.rs).
- **أوامر التحقق:** `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و`cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

## ملحق: `NonNull<T>` والتغاير (`Variance`) وتحسين الفجوة الصفرية (`NPO`) و`dropck`

بعد إتقان أساسيات المؤشّرات الخام و`MaybeUninit<T>`، يغطّي هذا الملحق البنية الداخلية لـ **`std::ptr::NonNull<T>`** — اللبنة القياسية لبناء `Box<T>` و`Vec<T>` و`Arc<T>` و[`RawBox<T>`](../examples/level-07-unsafe-miri/src/raw_box.rs).

### 1. خصائص `NonNull<T>` وتحسين الفجوة الصفرية (`NPO`)

**`NonNull<T>`** هو غلاف **`#[repr(transparent)]`** حول `*const T` يفرض ثابت صلاحية واحدًا على مستوى اللغة: **المؤشّر غير صفري أبدًا (`!= null`)**.

| الخاصية | سلوك `NonNull<T>` | الأثر الهندسي مقارنة بـ `*mut T` |
| --- | --- | --- |
| **ثابت الصلاحية** | غير صفري أبدًا؛ تمرير `null` إلى `new_unchecked` = UB فوري | `*mut T` يقبل `null` دون UB ما لم يُفكّ إشارته |
| **تحسين الفجوة الصفرية (`NPO`)** | القيمة `0` محجوزة لـ `None` داخل `Option<NonNull<T>>` | `Option<NonNull<T>>` بحجم مؤشّر واحد (نصف `Option<*mut T>`) |
| **التغاير (`Variance`)** | **متغاير مشترك (`Covariant`)** فوق `T` | `*mut T` **غير متغاير (`Invariant`)** فوق `T` |
| **البناء** | `NonNull::new` (آمن)، `NonNull::from(&mut x)`، `new_unchecked` | يحسم حالة `null` مرة واحدة عند الحدود |
| **`NonNull::dangling()`** | غير صفري ومحاذٍ لـ `align_of::<T>()` بلا تخصيص | صالح لـ `ZST` والشرائح الفارغة؛ تفكيكه لـ `size > 0` أو `dealloc` = UB |
| **التزامن** | **`!Send` و `!Sync`** افتراضيًا | يمنع النقل/المشاركة حتى تثبت شروط التزامن يدويًا ([7.4](04-custom-allocators-and-miri.md)) |

### 2. لماذا التغاير (`Variance`) و`dropck` مسألة سلامة ذاكرة؟

يجيب **التغاير (`Variance`)** عن سؤال: إذا كان `'static: 'a`، فهل يجوز تقليص `Container<&'static str>` إلى `Container<&'a str>`؟

- **`*const T` و`NonNull<T>` متغايران مشتركًا (`Covariant`):** يتيح ذلك للهياكل المالكة مثل `Vec<&'static str>` العمل مكان `Vec<&'a str>`.
- **`*mut T` و`&mut T` غير متغايرَين (`Invariant`):** لو جاز تقليص `*mut &'static str` إلى `*mut &'local str`، لأمكن كتابة مرجع محلي قصير العمر داخل خانة `&'static str` فينشأ **Use-After-Free**.
- **دور `PhantomData` و`dropck`:**
  - إذا كان هيكلك **يملك `T`** وسيُسقطه عند التحرير (مثل [`RawBox<T>`](../examples/level-07-unsafe-miri/src/raw_box.rs))، أضف **`PhantomData<T>`** لإبلاغ مدقّق الإسقاط بذلك مع بقاء التغاير مشتركًا (راجع التفاصيل في [7.4](04-custom-allocators-and-miri.md)).
  - إذا كان هيكلك يغلّف `NonNull<T>` ويسمح بالكتابة عبر مقبض مشترك، أضف **`PhantomData<*mut T>`** لفرض عدم التغاير صراحةً ومنع ثغرة التغاير.

نبدأ بالتحقّق من **تحسين الفجوة الصفرية (`NPO` — *Null Pointer Optimization*)** وتعديل قيمة عبر `NonNull::from`:

```rust
use std::mem::size_of;
use std::ptr::{self, NonNull};

assert_eq!(size_of::<Option<NonNull<u64>>>(), size_of::<*mut u64>());
assert!(size_of::<Option<*mut u64>>() > size_of::<*mut u64>());
assert!(NonNull::new(ptr::null_mut::<u64>()).is_none());

let mut num = 42u64;
let mut nn: NonNull<u64> = NonNull::from(&mut num);
// SAFETY: `nn` مشتق من `&mut num` الحيّ والمحاذى دون تداخل.
unsafe { *nn.as_mut() += 8 };
println!("nonnull_num={num}");
// nonnull_num=50
```

لأن `NonNull<u64>` يستبعد القيمة الصفرية من تمثيله، يستغل المترجم القيمة `0` لتمثيل `None` داخل `Option<NonNull<u64>>` (تحسين `NPO`) فلا يضيف بايت وسم إضافي، بينما يشتق `NonNull::from(&mut num)` مؤشّرًا محاذًى وغير صفري للتعديل الآمن.

ونتحقّق أولًا من التغاير المشترك (`Covariant`) لـ `NonNull<T>` بتقليص عمر `&'static str` إلى عمر محلي `'a`:

```rust
use std::ptr::NonNull;

fn shrink_nonnull<'a>(ptr: NonNull<&'static str>) -> NonNull<&'a str> {
    ptr
}

let static_ref: &'static str = "principal-rust";
let nn_static: NonNull<&'static str> = NonNull::from(&static_ref);
let local_view: NonNull<&str> = shrink_nonnull(nn_static);
// SAFETY: `static_ref` حيّ ولا توجد كتابة متداخلة أثناء القراءة.
let text: &str = unsafe { *local_view.as_ref() };
println!("text={text}");
// text=principal-rust
```

تنجح `shrink_nonnull` دون أي تحويل صريح لأن `NonNull<T>` متغاير مشترك (`Covariant`) فوق `T`؛ وهو ما يسمح بتقليص عمر `&'static str` إلى `'a` مع بقاء القراءة عبر `as_ref()` آمنة ما دام `static_ref` حيًا.

وفي الخطوة التالية نستخدم `NonNull::dangling()` لبناء شريحة فارغة وقراءة نوع صفري الحجم (`ZST`) بلا أي تخصيص على الكومة:

```rust
use std::ptr::NonNull;

let empty_ptr: NonNull<u32> = NonNull::dangling();
// SAFETY: الطول 0، و`dangling()` غير صفري ومحاذٍ لـ `u32`.
let empty: &[u32] = unsafe { std::slice::from_raw_parts(empty_ptr.as_ptr(), 0) };
let zst_ptr: NonNull<()> = NonNull::dangling();
// SAFETY: `()` نوع صفري الحجم `ZST` والقراءة الصفرية صالحة.
let () = unsafe { zst_ptr.as_ptr().read() };
println!("empty={}", empty.len());
// empty=0
```

يُنتج `NonNull::dangling()` مؤشّرًا غير صفري ومحاذًى بلا تخصيص كومة؛ وذلك يكفي لبناء شريحة فارغة بطول `0` ولقراءة نوع صفري الحجم (`()`) لأن أيًّا منهما لا يصل إلى بايت فعلي في الذاكرة.

وعند محاولة تقليص العمر في `*mut T` يرفض المترجم الشيفرة فورًا لكون `*mut T` غير متغاير (`Invariant`):

<!-- verify: uncoded-compile-fail -->
```rust
// ❌ *mut T غير متغاير (Invariant): لا يجوز تقليص *mut &'static str إلى *mut &'a str
fn shrink_raw_mut<'a>(raw_ptr: *mut &'static str) -> *mut &'a str {
    raw_ptr // خطأ ترجمة: lifetime may not live long enough
}

let mut static_text: &'static str = "static";
let _shrunk = shrink_raw_mut(&raw mut static_text);
```

**لماذا يفشل؟** لو سمح المترجم بتقليص `*mut &'static str` إلى `*mut &'a str`، لأمكن الكتابة عبر المؤشّر بمرجع محلي قصير العمر داخل المتغيّر الساكن `static_text`، مما يولّد **استخدامًا بعد التحرير (`UAF`)** فور خروج المرجع المحلي من النطاق.

### 3. المؤشّرات الموسومة بالمنشأ الصارم

عندما يكون النوع `T` محاذًى على حدود مضاعفة (مثل محاذاة `8` بايت)، تبقى البتات الدنيا في عنوان المؤشّر أصفارًا دائمًا (`align_of::<T>() - 1`). يمكن استغلال هذه البتات الدنيا لحفظ وسم صغير دون حقل إضافي.

يشترط ذلك حفظ **منشأ المؤشّر (`Provenance`)** عبر `addr()` و`with_addr()` و`map_addr()` بدل التحويل الرقمي `as usize as *mut T`، ورفض أي مؤشّر غير محاذٍ أو وسم خارج القناع عبر نتيجة قابلة للفشل بدل `panic!`.

> **التطبيق المرجعي (`examples/level-07-unsafe-miri/src/tagged_ptr.rs`):**
> - يبني [`tagged_ptr.rs`](../examples/level-07-unsafe-miri/src/tagged_ptr.rs) المؤشّر `TaggedPtr` بواجهة قابلة للفشل تعيد `Result<..., TaggedPtrError>` عبر `TaggedPtr::tag_mask()` و`TaggedPtr::try_new(ptr, tag)`.
> - يقرأ `tag()` الوسم، وتحدّث `try_with_tag(new_tag)` البتات الدنيا بـ `map_addr`، وتمرّر `with_ref` مرجعًا غير موسوم، ويربط `TaggedRef::try_from_ref(&value, tag)` عمر `'a` بأمان.

### 4. مخطط الفجوة الصفرية (`NPO`) ودورة حياة `MaybeUninit<T>`

يختصر المخطط التالي كيف يضغط تحسين الفجوة الصفرية حجم `Option<NonNull<T>>` إلى مؤشّر واحد، وكيف تنتقل خانة `MaybeUninit<T>` بين الحالات دون تسريب أو UB:

```text
1) Null Pointer Optimization (64-bit):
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

---

- `unsafe` يفتح 5 قدرات محدّدة ولا يوقف مدقّق الاستعارة؛ التوثيق بـ `// SAFETY:` إلزامي، وحدّ `one-past-the-end` عنوان للمقارنة فقط لا للتفكيك أبدًا.
- فرّق بين **Validity** (خرقها = UB فوري) و**Safety** (ثابت تحميه حدود الوحدة)، وتأكد أن واجهتك العامة **سليمة بالكامل (`Sound`)** لأي مدخلات آمنة.
- تعامل مع الذاكرة غير المهيّأة عبر **`MaybeUninit<T>`** فقط، ولا تُنشئ `&mut [u8]` فوقها قبل تهيئة البايتات فعليًا.
- استخدم **`NonNull<T>`** للاستفادة من **NPO** والتغاير المشترك و`NonNull::dangling()` للأنواع `ZST`، مع `PhantomData<T>` لملكية `dropck` أو `PhantomData<*mut T>` لعدم التغاير.

**المصادر:** [The Rustonomicon (Ch. 1–3: Subtyping, Variance & Uninit)](https://doc.rust-lang.org/nomicon/)، [`std::ptr::NonNull` Docs](https://doc.rust-lang.org/std/ptr/struct.NonNull.html)، [`std::mem::MaybeUninit` Docs](https://doc.rust-lang.org/std/mem/union.MaybeUninit.html)، [The Rust Reference (Behavior Considered Undefined)](https://doc.rust-lang.org/reference/behavior-considered-undefined.html) | **السابق:** [6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust](../level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md) | **التالي:** [7.2 الترادف ونموذج Stacked/Tree Borrows](02-aliasing-and-stacked-borrows.md) | **الدليل:** [دليل المستوى](./README.md)
