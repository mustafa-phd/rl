# 7.2 الترادف ونموذج Stacked/Tree Borrows و `UnsafeCell`

يمرّر مترجم Rust لمحسّن البنية الخلفية للمترجم (**LLVM**) عقدًا صارمًا للترادف (**`Aliasing`**): كل مرجع `&mut T` حصري لا يشير إليه مؤشّر نشط آخر، وكل `&T` ثابت لا يتغيّر ما لم يُغلَّف داخل **`UnsafeCell<T>`** — وخرق هذا العقد عبر المؤشّرات الخام يُعدّ **سلوكًا غير معرّفًا (`UB`) فوريًا** حتى في خيط واحد!

**خريطة الدرس:** برنامج عملي قصير يعدّل قيمة عبر `UnsafeCell<T>` ← قواعد `Stacked`/`Tree Borrows` الثلاث ← أصل المؤشّر (`Provenance`) و`Strict Provenance` ← وسم المؤشّرات و`TaggedRef<'a, T>` ← تتبّع مكدّس الاستعارة ومخرج مُفسّر Miri ← ملحق التحصين (`LLVM noalias` و`PhantomPinned` و`UnsafePinned<T>`).

## برنامجك الأول: التعديل الداخلي المشروع عبر `UnsafeCell<T>`

**المشكلة:** يفترض محسّن LLVM أن الذاكرة خلف مرجع مشترك `&T` لا تتغيّر أبدًا؛ فكيف نعدّل قيمةً داخليًا عبر `&T` دون كسر عقد الترادف (`Aliasing`)؟

**التشبيه:** فكّر في `UnsafeCell<T>` كـ **لافتة تحذير رسمية على خزانة مشتركة تخبر المترجم أن محتواها قد يتغيّر من الداخل**: بوجودها يمتنع المترجم عن افتراض الثبات، ويتوقف التشبيه عند التزامن لأن `UnsafeCell` وحده لا يوفّر قفلًا أو ذرّية بين الخيوط.

```rust
use std::cell::UnsafeCell;
fn main() {
    let cell = UnsafeCell::new(10i32);
    let before = {
        // SAFETY: وصول وحيد الخيط ولا يوجد مرجع `&mut i32` متداخل نشط.
        unsafe { *cell.get() }
    };
    // SAFETY: وصول وحيد الخيط وانتهت القراءة السابقة قبل الكتابة.
    unsafe {
        *cell.get() += 5;
    }
    let after = cell.into_inner();
    println!("before={before}, after={after}");
    // before=10, after=15
}
```

يُوقف `UnsafeCell` افتراض ثبات `&T` لدى محسّن LLVM، وتسمح `cell.get()` بالقراءة ثم التعديل في خيط واحد دون تداخل مراجع `&mut`، قبل أن تستعيد `into_inner()` الملكية النهائية (`15`). الآن نفكّك القواعد التي تحكم الترادف وأصل المؤشّر.

---

## 1. نموذج `Stacked Borrows` و`Tree Borrows` في 3 قواعد

**الترادف (`Aliasing`)** يعني وصول مؤشّرين أو مرجعين إلى نفس العنوان في الذاكرة. وتضبط Rust ذلك عبر تتبّع **منشأ المؤشّر (`Provenance`)** وصلاحيات الوصول على كل بايت وفق ثلاث قواعد أساسية:

| القاعدة | ماذا تمنع؟ | البديل السليم |
| --- | --- | --- |
| **1. لا تكتب عبر `&T` (خارج `UnsafeCell`)** | تحويل `&x as *const T as *mut T` والكتابة فيه = **UB فوري** | غلّف القيمة بـ `UnsafeCell<T>` أو استخدم `&mut T` |
| **2. لا تُنشئ `&mut T` متداخلين** | مرجعان `&mut` لنفس الذاكرة = **UB فوري** تحت Stacked Borrows (وUB عند أول كتابة تحت Tree Borrows) | استخدم `*mut T` عند التداخل أو قسّم بـ `split_at_mut` |
| **3. حافظ على `Provenance`** | تحويل مؤشّر إلى `usize` ثم إعادته (`as usize as *const T`) أو تجاوز `&arr[0]` إلى `arr[1]` | اشتق من أصل يملك كامل النطاق (`arr.as_mut_ptr()` أو `&raw`) واستخدم `Strict Provenance` |

---

## 2. اشتقاق المؤشّر بحفظ `Provenance` لكامل المصفوفة

**المشكلة:** لماذا يُعدّ الوصول إلى `arr[1]` عبر مؤشّر مشتق من `&mut arr[0]` سلوكًا غير معرّف تحت Miri، رغم أن العنصرين متجاوران في الذاكرة؟

**التشبيه:** فكّر في **`Provenance` (منشأ المؤشّر)** كـ **بطاقة صلاحية فندق محدّدة الغرف**: بطاقة اشتققتها من `&mut arr[0]` تفتح الغرفة `0` فقط حتى لو كانت الغرفة `1` مجاورة لها، بينما **`arr.as_mut_ptr()`** يمنحك بطاقة **الطابق كاملًا**؛ ويتوقف التشبيه هنا لأن عنوان الذاكرة العددي قد يتطابق حرفيًا لكن المترجم يفرّق بين البطاقتين.

```rust
let mut arr = [10, 20];
let base: *mut i32 = arr.as_mut_ptr(); // Provenance لكامل [i32; 2]
// SAFETY: الإزاحتان `0` و`1` ضمن حدود المصفوفة ولا يوجد مرجع متداخل نشط.
unsafe {
    *base.add(0) += 1;
    *base.add(1) += 2;
}
assert_eq!(arr, [11, 22]);
println!("arr={arr:?}");
// arr=[11, 22]
```

اشتقاق `base` عبر `arr.as_mut_ptr()` يمنحه `Provenance` يغطّي المصفوفة `[i32; 2]` بأكملها، فينجح الوصول إلى الإزاحتين `0` و`1` دون خرق حدود الاستعارة ودون إنشاء مرجعَي `&mut` متداخلَين.

---

## مثال عملي: تغليف `UnsafeCell<T>` في عدّاد آمن وحيد الخيط

**المشكلة:** كيف نبني واجهة آمنة تعدّل عدّادًا عبر `&self` (مرجع مشترك) دون خرق افتراض ثبات `&T` في LLVM؟

**التشبيه:** **`UnsafeCell<T>`** هو **صندوق زجاجي عليه لافتة «قد يتغيّر المحتوى»** يوقف محسّن LLVM عن افتراض الثبات (`readonly`/`noalias`)؛ ونضع فوقه غلافًا آمنًا (`LocalGauge`) لا يسمح بإخراج مرجع داخلي طويل العمر، ويتوقف التشبيه عند تعدّد الخيوط لأن `UnsafeCell` لا يضيف قفلًا ويسلب `Sync` تلقائيًا.

```rust
use std::cell::UnsafeCell;

struct LocalGauge(UnsafeCell<i64>);

impl LocalGauge {
    fn record_delta(&self, delta: i64) -> i64 {
        // SAFETY: `LocalGauge` ليس `Sync` فيصل إليه خيط واحد فقط، ولا نُخرج مرجعًا طويل العمر.
        unsafe {
            let ptr = self.0.get();
            *ptr += delta;
            *ptr
        }
    }
}

let gauge = LocalGauge(UnsafeCell::new(10));
println!("1) {}, 2) {}", gauge.record_delta(5), gauge.record_delta(-3));
// 1) 15, 2) 12
```

إسقاط سمة `Sync` تلقائيًا بسبب `UnsafeCell` يضمن أن `record_delta` لا يُستدعى إلا من خيط واحد، وإرجاع نسخة `i64` بدل مرجع داخلي يمنع أي تداخل استعارة عبر النداءات المتتالية.

> **تطبيق عملي قابل للتشغيل:** جرّب `MiniCell` و`TaggedPtr` و`TaggedRef<'a, T>` تحت Miri في [`cell.rs`](../examples/level-07-unsafe-miri/src/cell.rs) و[`tagged_ptr.rs`](../examples/level-07-unsafe-miri/src/tagged_ptr.rs)، حيث تفرض الدوال القابلة للفشل (`try_new` و`try_from_ref` و`try_with_tag`) إعادة `Result<_, TaggedPtrError>` بلا `panic!` عند تجاوز الوسم أو ضعف المحاذاة وقت التشغيل مع بقاء فحص `align_of::<T>() >= 2` وقت الترجمة:
> `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`

### خطأ قريب (Near-Miss): مشاركة `UnsafeCell` عبر الخيوط (`E0277`)

لأن `UnsafeCell<T>` يفتح التعديل عبر `&T`، يسلب المترجم منه سمة `Sync` تلقائيًا ويرفض مشاركته بين الخيوط دون مزامنة صريحة (`E0277`):

```rust
// ❌ محاولة تمرير UnsafeCell إلى خيط آخر دون مزامنة
use std::cell::UnsafeCell;
use std::thread;

let cell = UnsafeCell::new(0);
let cell_ref = &cell;
thread::scope(|scope| {
    scope.spawn(|| {
        let _ptr = cell_ref.get(); // خطأ ترجمة E0277: `UnsafeCell<i32>` is not `Sync`
    });
});
```

**لماذا يفشل؟** `UnsafeCell<T>` يرفع ثبات `&T` لكنه لا يضيف قفلًا أو ذرّية؛ لذا يمنع المترجم مشاركته بين الخيوط حتى تضع مزامنة وتطبّق `unsafe impl Sync` بمسؤوليتك.

---

## 3. واجهات `Strict Provenance` المستقرة (Rust 1.84+) ووسم المؤشّرات

**المشكلة:** كيف نخزّن بتّات وسم (`Tag`) داخل البتّات الدنيا الصفرية لمؤشّر محاذًى دون إتلاف `Provenance` عبر التحويل العشوائي `as usize as *const T`؟

**التشبيه:** تخيّل **طردًا بريديًا عليه ملصق باركود (`Provenance`)**: إذا نقلت العنوان إلى ورقة فارغة (`as usize`) ثم أعدت كتابته، فقدت الباركود؛ أما **`map_addr`** فتعدّل رقم الشقة على **نفس الطرد** مع بقاء الباركود سليمًا، ويتوقف التشبيه إذا أشار العنوان المعدّل خارج نفس التخصيص عند التفكيك.

| الدالة | الغرض الدقيق | ملاحظة الأمان / Miri |
| --- | --- | --- |
| **`ptr::from_ref` / `ptr::from_mut`** | تحويل `&T`/`&mut T` إلى `*const T`/`*mut T` بحفظ Provenance | بديل صريح وآمن النوع عن `as *const T` |
| **`ptr.addr()`** | استخراج العنوان كـ `usize` دون كشف Provenance | بديل آمن لـ `ptr as usize` عند فحص المحاذاة أو الوسم |
| **`ptr.with_addr(addr)`** | بناء مؤشّر جديد بالعنوان `addr` مع Provenance الأصلي | يجب أن يقع العنوان داخل نفس التخصيص عند التفكيك |
| **`ptr.map_addr(f)`** | تطبيق `f` على العنوان مع الاحتفاظ بـ Provenance | مثالي للمؤشّرات الموسومة (`Tagged Pointers`) |
| **`ptr::without_provenance(addr)`** | إنشاء مؤشّر بلا Provenance (وكذلك `_mut`) | للقيم الحارسة التي **لا يُفكّ إشارتها أبدًا** |
| **`expose_provenance` / `with_exposed_provenance`** | مخرج طوارئ عبر حدود C (`uintptr_t`) | يرفضه `-Zmiri-strict-provenance` — تجنّبه داخل Rust |

تفرض السمة **`#[repr(align(8))]`** محاذاة العنوان على مضاعف `8` فتكون البتّات الثلاث الدنيا صفرية (`TAG_MASK = 0b111`). ندمج الوسم بـ `|`، ونقرؤه بـ `&`، ونمسحه بـ `& !` عبر `map_addr`:

```rust
use std::ptr;

#[repr(align(8))]
struct AlignedNode(u64);

const TAG_MASK: usize = align_of::<AlignedNode>() - 1; // 0b111 (3 بتّات وسم)
let node = AlignedNode(0xCAFE);
let base = ptr::from_ref(&node);
let tagged = base.map_addr(|addr| addr | 0b101);
let untagged = tagged.map_addr(|addr| addr & !TAG_MASK);
// SAFETY: `untagged` يستعيد العنوان المحاذى وProvenance الأصلي لـ `node`.
let val = unsafe { (*untagged).0 };
assert_eq!(tagged.addr() & TAG_MASK, 0b101);
assert_eq!(val, 0xCAFE);
println!("tag={:#b}, value={val:#X}", tagged.addr() & TAG_MASK);
// tag=0b101, value=0xCAFE
```

تضمن السمة `#[repr(align(8))]` أن البتّات الثلاث الدنيا صفرية، ويسمح `map_addr` بدمج الوسم `0b101` ثم مسحه بقناع `!TAG_MASK` دون قطع `Provenance`، فتجتاز القراءة اختبار `-Zmiri-strict-provenance` بلا تحذير.

> **قابلية النقل (`TaggedPtr` في [`ex-07-unsafe-ffi`](../exercises/ex-07-unsafe-ffi/src/pointers.rs) — معمارية المؤشّرات الموثّقة عتاديًا `CHERI 128-bit`):** تكفي `addr()` لقراءة الوسم، أما تعديل العنوان عبر `map_addr`/`with_addr` فهو السبيل المحمول لحفظ وسم القدرة العتادي (`capability tag`) على معماريات مثل CHERI.

---

## 4. لماذا يشترط `TaggedRef<'a, T>` قيد `T: Sync` لكلٍّ من `Send` و`Sync`؟

**المشكلة:** كيف نحوّل مؤشّرًا موسومًا خامًا (`!Send + !Sync`) إلى مرجع موسوم مقيّد العمر آمن عبر الخيوط دون فتح ثغرة سباق بيانات؟

**التشبيه:** **`PhantomData<&'a T>`** حقل صفري الحجم (`0` بايت) يعمل كـ **«تصريح جمركي» للمترجم فقط** يخبره بأن الهيكل يستعير `T` طوال `'a`. وكما أن نقل مفتاح قراءة (`&'a T`) إلى خيط ثانٍ يمنح قراءة مشتركة متزامنة، فإن `TaggedRef<'a, T>` يشترط **`T: Sync`** لكلٍّ من `Send` و`Sync`؛ ويتوقف التشبيه هنا لأن `PhantomData` لا يحجز أي بايت في الذاكرة التشغيلية.

| النوع | مدة الصلاحية والقراءة | شرط `Send` | شرط `Sync` | السبب الهندسي |
| --- | --- | --- | --- | --- |
| **`NonNull<T>` (خام)** | بلا عمر؛ تفكيك داخل `unsafe` فقط | **`!Send`** | **`!Sync`** | لا يضمن عمر الكائن ولا غياب الترادف |
| **`TaggedRef<'a, T>`** | مقيّد بـ `'a` مع قراءة آمنة | **`T: Sync`** | **`T: Sync`** | يطابق `&'a T`: نقله يمنح قراءة مشتركة عبر الخيوط |
| **`&'a T`** | مقيّد بـ `'a` مع قراءة آمنة | **`T: Sync`** | **`T: Sync`** | المعيار المرجعي للسمتين |

```rust
mod view {
    use std::{marker::PhantomData, ptr::NonNull};

    pub struct SharedView<'a, T> {
        ptr: NonNull<T>,
        _marker: PhantomData<&'a T>,
    }

    // SAFETY: لا يُنشأ `SharedView<'a, T>` إلا من `&'a T` عبر `from_ref`،
    // لذا يطابق دلالة `&'a T` ويكون نقله آمنًا عبر الخيوط عند `T: Sync`.
    unsafe impl<T: Sync> Send for SharedView<'_, T> {}
    // SAFETY: المشاركة للقراءة عبر الخيوط آمنة عند `T: Sync` دون تعديل داخلي.
    unsafe impl<T: Sync> Sync for SharedView<'_, T> {}

    impl<'a, T> SharedView<'a, T> {
        pub fn from_ref(value: &'a T) -> Self {
            Self {
                ptr: NonNull::from(value),
                _marker: PhantomData,
            }
        }

        pub fn read(&self) -> T
        where
            T: Copy,
        {
            // SAFETY: الحقول خاصة داخل الوحدة، وكل قيمة `SharedView` مرّت عبر `from_ref(&'a T)`،
            // فتبقى `ptr` صالحة ومحاذاة ومستعارة للقراءة المشتركة طوال `'a`.
            unsafe { *self.ptr.as_ref() }
        }
    }
}

use std::thread;
use view::SharedView;

let value = 42u64;
let view = SharedView::from_ref(&value);
let shared = thread::scope(|scope| scope.spawn(|| view.read()).join().unwrap());
let sent = thread::scope(|scope| scope.spawn(move || view.read()).join().unwrap());
println!("send={sent}, sync={shared}");
// send=42, sync=42
```

**لماذا نغلف `SharedView<'a, T>` داخل وحدة خاصة (`mod view`) بحقول خاصة؟**
حدّ السلامة في Rust هو **الوحدة (`module`)** لا كتلة `unsafe` وحدها. لو تُركت حقول `SharedView` مكشوفة في الوحدة نفسها، لاستطاع أي كود آمن إنشاء نسخة مزوّرة عبر `NonNull::dangling()` دون كتابة `unsafe`، ثم استدعاء `read()` الآمنة لتفكيك مؤشّر معلّق وإحداث سلوك غير معرَّف (`UB`) فورًا.

بإخفاء `ptr` و`_marker` خلف `mod view` وحصر البناء في المُنشئ الآمن `from_ref(&'a T)`، يستحيل على المستدعي الآمن تزوير المؤشّر، فتثبت شروط `SAFETY` داخل `read()` و`unsafe impl Send/Sync` فعليًا. كذلك يطابق قيد `T: Sync` دلالة `&'a T` (فيرفض المترجم مثلًا `Cell<u64>`)، بينما يربط `PhantomData<&'a T>` عمر `SharedView` بعمر القيمة بصفر بايت إضافي.

*(التنفيذ الكامل لـ `TaggedRef<'a, T>` بجميع دواله موجود في الملحق وفي [`tagged_ptr.rs`](../examples/level-07-unsafe-miri/src/tagged_ptr.rs)).*

---

## 5. تتبّع مكدّس الاستعارة (`Borrow Stack`) وحلقة Miri الكاملة

**المشكلة:** كيف يكتشف مفسّر **Miri** أن مؤشّرًا خامًا `*mut i32` ما زال يحمل عنوانًا صحيحًا في الذاكرة لكنه فَقَد صلاحية استخدامه بسبب تعديل سابق عبر المتغيّر الأصلي؟

**التشبيه:** فكّر في **مكدّس الاستعارة (`Borrow Stack`)** كـ **برج بطاقات وصول موضوعة فوق بعضها على باب غرفة واحدة**: كلما اشتققتَ مرجعًا أو مؤشّرًا خامًا وُضِعت بطاقة بوسم جديد (`<519>`) في أعلى البرج؛ وعندما يعود المالك الأصلي في أسفل البرج ليكتب في الغرفة، **تُطرَد جميع البطاقات التي فوقه** ولا يعود استخدامها مشروعًا أبدًا — ويتوقف التشبيه عند القراءة وحدها لأن القراءة لا تطرد بطاقة `SharedReadWrite` بل تُعطّل `Unique` فقط.

في **Stacked Borrows** يحتفظ المحرّك لكل بايت بمكدّس صلاحيات يحمل وسمًا (`Tag`) وإحدى أربع حالات:

| الحالة (`Permission`) | من يحصل عليها؟ | القراءة | الكتابة | متى تُبطَل؟ |
| --- | --- | --- | --- | --- |
| **`Unique`** | `&mut T` أو المالك `x` | مسموحة | مسموحة | أي قراءة أو كتابة عبر وسم أسفل منها تعطّلها/تطردها |
| **`SharedReadWrite`** | `*mut T` من `&raw mut` أو `&mut` أو `UnsafeCell` | مسموحة | مسموحة | **كتابة** عبر وسم أسفل منها تطردها (القراءة لا تطردها) |
| **`SharedReadOnly`** | `&T` (خارج `UnsafeCell`) | مسموحة | **ممنوعة (UB)** | أي كتابة عبر وسم أسفل منها تطردها فورًا |
| **`Disabled`** | صلاحية أُبطلت | **ممنوعة (UB)** | **ممنوعة (UB)** | لا تعود صالحة أبدًا |

> **تصحيح خطأ شائع في نموذج Stacked Borrows:** قراءة `target` وحده (`let _v = target;`) لا تُبطل مؤشّرًا خامًا `raw_ptr: *mut i32` (`SharedReadWrite`) مشتقًا من `target`؛ فهي تعطّل مراجع `Unique` (`&mut T`) فقط. ما يطرد `SharedReadWrite` فعليًا هو **الكتابة عبر `target`** (`target = 20;`) أو إنشاء `&mut target` جديد!

### مثال معطوب يكشفه `cargo +nightly miri run`

تخيّل مكدّس الاستعارة كـ **دفتر تصاريح دخول لمختبر**: اشتقاق `raw_ptr` يضع تصريحًا أعلى الدفتر، لكن الكتابة المباشرة عبر `target = 20;` تلغي كل التصاريح التي تعلوها، فيصبح استخدام `raw_ptr` لاحقًا دخولًا بتصريح ملغى؛ **ويتوقف التشبيه** هنا لأن المترجم لا يرفض هذا التجاوز وقت الترجمة بل يكشفه `Miri` وقت التشغيل.

في البرنامج التالي، الكتابة المباشرة `target = 20;` تطرد وسم المؤشّر الخام `raw_ptr` من مكدّس الاستعارة، فتصبح الكتابة اللاحقة `*raw_ptr = 30;` سلوكًا غير معرّف:

```rust
// [أداة: مثال UB حقيقي للتحقق بـ `cargo +nightly miri run` — لا يصحّ تشغيله]
let mut target: i32 = 10;
let raw_ptr: *mut i32 = &raw mut target; // (1) اشتقاق SharedReadWrite بوسم <519>
target = 20;                             // (2) كتابة عبر target تطرد <519> من المكدّس!
println!("target={target}");
// SAFETY: (غير متحقق عمدًا — <519> طُرد من مكدّس الاستعارة بالسطر السابق)
unsafe {
    *raw_ptr = 30;                       // (3) ❌ UB فوري: <519> لم يعد في المكدّس
}
```

رغم أن العنوان العددي لم يتغيّر وأن `rustc` يترجم الشيفرة بلا تحذير، فإن الكتابة المباشرة `target = 20;` تطرد وسم `<519>` (`SharedReadWrite`) من مكدّس الاستعارة؛ فيتوقّف `cargo +nightly miri run` فورًا عند `*raw_ptr = 30;` بوصفه سلوكًا غير معرّف.

### قراءة تقرير Miri الحقيقي

عند تشغيل `cargo +nightly miri run` على هذا المثال المعطوب، يطبع Miri التقرير التالي حرفيًا (مع أرقام وسوم وتخصيص حقيقية):

```text
error: Undefined Behavior: attempting a write access using <519> at alloc212[0x0],
       but that tag does not exist in the borrow stack for this location
 --> src/main.rs:8:9
  |
8 |         *raw_ptr = 30;
  |         ^^^^^^^^^^^^^ Undefined Behavior occurred here
  |
help: <519> was created by a SharedReadWrite retag at offsets [0x0..0x4]
 --> src/main.rs:3:29
  |
3 |     let raw_ptr: *mut i32 = &raw mut target;
  |                             ^^^^^^^^^^^^^^^
help: <519> was later invalidated at offsets [0x0..0x4] by a write access
 --> src/main.rs:4:5
  |
4 |     target = 20;
  |     ^^^^^^^^^^^
```

**كيف تقرأ هذا التقرير في 3 سطور؟**
- **سطر الخطأ (`attempting a write access using <519> at alloc212[0x0]`):** يحدّد نوع الوصول (كتابة)، ورقم الوسم `<519>`، وموقع التخصيص والإزاحة `0x0`.
- **سطر الإنشاء (`created by a SharedReadWrite retag`):** يشير بدقة إلى السطر الذي وُلد فيه الوسم (`&raw mut target`) ونطاقه (`0x0..0x4`).
- **سطر الإبطال (`later invalidated ... by a write access`):** يكشف الجاني الحقيقي (`target = 20;`) الذي طرد `<519>` من المكدّس قبل استخدامه. *(وفي **Tree Borrows** يبدأ `&mut` بحالة **`Reserved`** كسولًا وينتقل إلى **`Active`** عند أول كتابة، ثم يعطّل المتداخلين إلى **`Disabled`**).*

### الإصلاح السليم والتحقق بصفر أخطاء

بعد أن كشف التقرير أن `target = 20;` هو السطر الذي أبطل الوسم، يصبح الإصلاح واضحًا: إنجاز الكتابة عبر `raw_ptr` قبل لمس `target` يشبه **إنهاء عمل الفني داخل الغرفة قبل تسليم المفتاح الأصلي للمالك**، فتبقى بطاقة `SharedReadWrite` صالحة في أعلى المكدّس؛ **ويتوقف التشبيه** إذا أعدت استخدام `raw_ptr` بعد أي تعديل جديد على `target` دون إعادة اشتقاقه.

لذلك، أنجز جميع الكتابات عبر `raw_ptr` قبل الكتابة المباشرة في `target` (أو أعد اشتقاق `&raw mut target` بعد `target = 20;`). بهذه الصورة يجتاز الكود `cargo +nightly miri run` بصفر أخطاء:

```rust
let mut target: i32 = 10;
let raw_ptr: *mut i32 = &raw mut target;
// SAFETY: لم نكتب عبر `target` بعد اشتقاق `raw_ptr`، والمؤشّر حيّ ومحاذٍ.
unsafe {
    *raw_ptr = 30;
}
println!("target={target}");
// target=30
```

إنجاز الكتابة `*raw_ptr = 30;` قبل أي كتابة أخرى عبر `target` يُبقي وسم `SharedReadWrite` في أعلى المكدّس، فيجتاز البرنامج نموذجي Stacked Borrows وTree Borrows بصفر أخطاء.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يهتم LLVM بـ `noalias`؟** يتيح ذلك إبقاء قيم `&T` في السجلات وإعادة ترتيب القراءات دون إعادة تحميلها من الذاكرة؛ أي كتابة سرّية عبر `&T` خارج `UnsafeCell` تُنتج نتائج خاطئة بصمت في `--release`.
- **الفرق بين Stacked Borrows وTree Borrows:** الافتراضي في Miri هو **Stacked Borrows** (إبطال فوري عند التداخل حتى بلا كتابة)، بينما **Tree Borrows** اختياري تجريبي (`-Zmiri-tree-borrows`) يفعّل `&mut` كسولًا عند أول كتابة. القاعدة الآمنة: **لا تُنشئ `&mut` متداخلين أبدًا**، واختبر تحت النموذجين معًا.

## خطأ شائع

> **الخطأ:** اشتقاق `let raw_ptr: *mut i32 = &raw mut target;` ثم الكتابة في `target = 20;` ثم الكتابة مجددًا عبر `*raw_ptr = 30;`.
> **التصحيح:** الكتابة عبر `target` تطرد وسم `SharedReadWrite` الخاص بـ `raw_ptr` من مكدّس الاستعارة؛ أنجز عمليات `raw_ptr` أولًا أو أعد اشتقاق `&raw mut target` بعد تعديل `target`.

## توقّع النتيجة

لماذا نستخدم `&raw mut` / `&raw const` مع `write_unaligned` و`read_unaligned` بدل `&mut` / `&` داخل هيكل **`#[repr(C, packed)]`** (تخطيط بترتيب C بلا حشو محاذاة، راجع [7.3](03-c-ffi-and-abi.md))؟

```rust
use std::ptr;

#[repr(C, packed)]
struct Header {
    tag: u8,
    len: u32,
}

let mut header = Header { tag: 1, len: 100 };
let len_mut: *mut u32 = &raw mut header.len;
// SAFETY: `len_mut` يشير إلى `header.len` الحيّ؛ و`write_unaligned` لا يشترط محاذاة.
unsafe {
    len_mut.write_unaligned(200);
}
let len_const: *const u32 = &raw const header.len;
// SAFETY: `len_const` يشير إلى `header.len` المهيّأ؛ و`read_unaligned` لا يشترط محاذاة.
let len_val = unsafe { ptr::read_unaligned(len_const) };
let tag = header.tag;
println!("tag={tag}, len={len_val}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`tag=1, len=200`** بأمان تام وتحت Miri! لأن `&raw mut`/`&raw const` يشتقّان مؤشّرًا خامًا دون إنشاء مرجع وسيط غير محاذٍ (الذي يسبّب UB فوريًا)، وتؤدّي `write_unaligned`/`read_unaligned` الوصول دون افتراض محاذاة.
</details>

## تحدي

اكتب هيكلًا `RawPair { a: i32, b: i32 }` ودالة آمنة `swap_fields(&mut self)` تستخدم `&raw mut` مع `std::ptr::swap` لتبديل `a` و`b` دون إنشاء مرجعين `&mut` متداخلين، وتحقّق بـ `assert_eq!`.

<details>
<summary>الحل المقترح</summary>

```rust
struct RawPair {
    a: i32,
    b: i32,
}

impl RawPair {
    fn swap_fields(&mut self) {
        let base: *mut Self = self;
        // SAFETY: `a` و`b` حقلان متباعدان داخل نفس الكائن الصالح والمحاذى `self`.
        unsafe {
            std::ptr::swap(&raw mut (*base).a, &raw mut (*base).b);
        }
    }
}

let mut pair = RawPair { a: 1, b: 9 };
pair.swap_fields();
assert_eq!(pair.a, 9);
assert_eq!(pair.b, 1);
```

اشتقاق مؤشّر خام واحد `base` ثم أخذ عنوانَي الحقلين بـ `&raw mut` يمنع نشوء مرجعَي `&mut` مترادفَين متزامنَين، فتجتاز `std::ptr::swap` فحص `Miri` دون انتهاك الترادف.

</details>

---

> **مختبر بداية عملي (`Starter Lab`) في [`ex-07-unsafe-ffi/src/pointers.rs`](../exercises/ex-07-unsafe-ffi/src/pointers.rs):**

- **تمارين المؤشرات والحزم (بصفر تبعيات):** طبّق `SharedCounter` عبر `UnsafeCell<u64>`، ومساعدَي `write_packed_len` و`read_packed_len` للهيكل `#[repr(packed)]` باستخدام `&raw` ودالتَي `write_unaligned` و`read_unaligned`.
- **تمارين المصدر والتثبيت:** أكمل `TaggedPtr` وفق قواعد المصدر الصارم (**Strict Provenance**)، و`PinnedSelfRef` عبر `PhantomPinned` و`Pin` و`UnsafeCell`.
- **أوامر التحقق:** `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` ثم `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

## ملحق: سمات `LLVM noalias` و`PhantomPinned` و`UnsafePinned<T>`

### 1. كيف يترجم `rustc` المراجع إلى التمثيل الوسيط `LLVM IR` وكيف يفسد المحسّن كود السلوك غير المعرّف (`UB`)؟

عند الترجمة بـ `rustc --emit=llvm-ir -O`، يرفق المترجم بمراجع الدالة التالية سمات عقدية صارمة:

```rust
pub fn update_and_read(target: &mut u64, source: &u64) -> u64 {
    *target = 42;
    *source
}

let mut dst_value = 1;
let src_value = 2;
assert_eq!(update_and_read(&mut dst_value, &src_value), 2);
assert_eq!(dst_value, 42);
```

يضمن مدقّق الاستعارة عدم تداخل `target: &mut u64` مع `source: &u64`، وبناءً على هذا العقد يرفق المترجم سمة `noalias` بهما ليُجيز لمحسّن LLVM إعادة ترتيب القراءة والكتابة بحرّية.

ويولّد لها **التمثيل الوسيط لمحرّك التحسين (`LLVM IR` — *Intermediate Representation*)** التالي حرفيًا:

```llvm
define noundef i64 @update_and_read(
    ptr noalias nofree noundef writeonly align 8 dereferenceable(8) %target,
    ptr noalias nofree noundef readonly  align 8 dereferenceable(8) %source
) {
  store i64 42, ptr %target, align 8
  %_0 = load i64, ptr %source, align 8, !noundef !5
  ret i64 %_0
}
```

| سمة LLVM IR | أصلها في Rust | ما تفترضه تمريرات التحسين |
| --- | --- | --- |
| **`noalias`** | `&mut T` عند `T: Unpin`، و`&T` عند `T: Freeze` | كتابة `*a` يستحيل أن تغيّر `*b`؛ يجوز إعادة الترتيب بحرّية |
| **`dereferenceable(N)`** | المرجع يشير لتخصيص حيّ بحجم `>= size_of::<T>()` | يجوز **تحميل تخميني (`Speculative Load`)** قبل `if` |
| **`align N`** | المرجع محاذٍ لـ `align_of::<T>()` | تعليمات تحميل ومعالجة متجهية (**SIMD**) محاذية صارمة |
| **`noundef`** | القيم والمراجع ليست `undef`/`poison` أبدًا | يفترض تهيئة وصلاحية دائمة |

إذا خرقت `noalias` بإشارة `a` و`b` لنفس العنوان، تُفسد ثلاث تمريرات كودك بصمت: **رفع التحميل (`Load Hoisting`)** فيعيد `*b` القيمة القديمة في `--release`، و**حذف المخزن الميت (`DSE`)** فيحذف كتابات مترادفة، و**رفع الثوابت خارج الحلقة (`LICM`)** فيقرأ `*b` مرة واحدة فقط.

### 2. `PhantomPinned` والأنواع ذاتية الإشارة (`Pin<Rc<Self>>`)

النوع ذو الإشارة الذاتية يحمل مؤشّرًا لحقل داخل نفسه؛ نقله بـ `mem::swap` يترك المؤشّر معلّقًا (**استخدام بعد التحرير — `UAF`**). إضافة **`PhantomPinned`** تُسقط سمة `Unpin` (`!Unpin`)، وإرجاع **`Pin<Rc<Self>>`** يمنع `DerefMut` (`&mut Self`) وإعادة وسم `Unique` الخاصة بـ `Box`:

```rust
use std::{
    cell::{Cell, UnsafeCell},
    marker::PhantomPinned,
    ptr::NonNull,
    rc::Rc,
};

struct PinnedSensorFrame {
    samples: UnsafeCell<[i32; 4]>,
    peak_ptr: Cell<Option<NonNull<i32>>>,
    _pin: PhantomPinned,
}

let frame = Rc::pin(PinnedSensorFrame {
    samples: UnsafeCell::new([12, 47, 31, 19]),
    peak_ptr: Cell::new(None),
    _pin: PhantomPinned,
});
let raw = frame.as_ref().samples.get().cast::<i32>().wrapping_add(1);
frame.as_ref().peak_ptr.set(NonNull::new(raw));
let peak = frame.as_ref().peak_ptr.get().expect("initialized");
// SAFETY: `frame` مثبّت داخل `Pin<Rc<Self>>` بلا `&mut Self` منذ التثبيت.
assert_eq!(unsafe { *peak.as_ptr() }, 47);
```

التثبيت عبر `Rc::pin` مع `_pin: PhantomPinned` يمنع تحريك `PinnedSensorFrame` أو استخراج `&mut Self` بعد اشتقاق `raw` من `samples.get()`، فيظل `peak_ptr` صالحًا طوال عمر الكائن.

*(التنفيذ المرجعي الكامل في [`pinned.rs`](../examples/level-07-unsafe-miri/src/pinned.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`).*

وعند استنساخ `Pin<Rc<Self>>` يبقى العنوان المثبّت على الكومة ثابتًا تمامًا:

```rust
use std::{
    cell::{Cell, UnsafeCell},
    marker::PhantomPinned,
    ptr::NonNull,
    rc::Rc,
};

struct PinnedVal {
    data: UnsafeCell<i32>,
    ptr: Cell<Option<NonNull<i32>>>,
    _pin: PhantomPinned,
}

let pinned = Rc::pin(PinnedVal {
    data: UnsafeCell::new(47),
    ptr: Cell::new(None),
    _pin: PhantomPinned,
});
pinned.as_ref().ptr.set(NonNull::new(pinned.as_ref().data.get()));
let cloned = pinned.clone();
// SAFETY: `cloned` يشير لنفس التخصيص المثبّت في `Rc::pin` بلا نقل.
let value = unsafe { *cloned.as_ref().ptr.get().expect("initialized").as_ptr() };
println!("pinned_value={value}");
// pinned_value=47
```

لا تُحرّك `pinned.clone()` الكائن المثبّت على الكومة بل تزيد عدّاد مراجع `Rc` فقط؛ لذلك يبقى العنوان المخزّن في `ptr` مطابقًا لعنوان `data` وتعود القراءة `47` بأمان.

ومحاولة استدعاء `as_mut()` على `Pin<Rc<SensorFrame>>` تُرفض وقت الترجمة (`E0599`) لأن `Rc<T>` لا يطبّق `DerefMut`:

```rust
// ❌ Rc<T> لا يطبّق DerefMut، فيُرفض Pin<Rc<SensorFrame>>::as_mut() بـ E0599
use std::{cell::UnsafeCell, marker::PhantomPinned, pin::Pin, rc::Rc};

struct SensorFrame {
    _samples: UnsafeCell<[i32; 4]>,
    _pin: PhantomPinned,
}
let mut frame: Pin<Rc<SensorFrame>> = Rc::pin(SensorFrame {
    _samples: UnsafeCell::new([1, 2, 3, 4]),
    _pin: PhantomPinned,
});
let _mut_pin = frame.as_mut(); // خطأ ترجمة E0599: `Rc<SensorFrame>: DerefMut`
```

**لماذا يفشل؟** لأن `Rc<SensorFrame>` يتيح ملكية مشتركة ولا يطبّق `DerefMut`، فيستحيل استخراج `Pin<&mut SensorFrame>` أو `&mut SensorFrame` منه، وبذلك تبقى مؤشّرات الحقول الداخلية في `PinnedSensorFrame` محصّنة ضد النقل وإعادة الوسم (`Unique`).

### 3. فصل `!Unpin` عن تعطيل `noalias` في **`UnsafePinned<T>`** (طلب التعليقات المعياري `RFC 3467`)

قبل رؤية الكود، افهم **`Pin<&mut T>`** من المبادئ الأولى: `Pin` هو **غلاف قفل مكاني** يضمن أن القيمة `T` لن تُنقل إلى عنوان آخر في الذاكرة ما لم تطبّق السمة التلقائية `Unpin`، فيحمي المؤشّرات الداخلية في الأنواع ذاتية الإشارة و`Future`.

حاليًا يعطّل `rustc` سمة `noalias` عن `&mut T` لكل نوع `!Unpin` كحلّ مؤقت لحماية `Future::poll`. أما **`UnsafePinned<T>`** (على `nightly` فقط، RFC 3467) فيفصل تعطيل `noalias` عن `&mut T`/`Pin<&mut T>` صراحةً كما يفصل `UnsafeCell<T>` تعطيل `readonly`/`noalias` عن `&T`:

| الغلاف (`Lang Item`) | المرجع المتأثّر | أثره في `rustc` / LLVM | الاستخدام المعماري |
| --- | --- | --- | --- |
| **`UnsafeCell<T>`** | `&T` | يُسقط `Freeze` ويلغي `readonly`/`noalias` | التعديل الداخلي (`Cell`, `Mutex`, `Atomic*`) |
| **`PhantomPinned`** | `Pin<P>` (وحلّ مؤقت لـ `&mut`) | يُسقط `Unpin` ويعطّل `noalias` مؤقتًا | منع النقل الآمن على Rust المستقر |
| **`UnsafePinned<T>`** *(nightly)* | `&mut T` و`Pin<&mut T>` | يفصل تعطيل `noalias` عن `!Unpin` صراحةً | القوائم المتداخلة (`Intrusive Lists`) و`async` |

```rust
// [ليلي: يتطلب #![feature(unsafe_pinned)] على Rust nightly — RFC 3467]
#![feature(unsafe_pinned)]
use std::pin::{Pin, UnsafePinned};
struct IntrusiveNode {
    // يُلغي noalias عن `&mut` و`Pin<&mut Self>` ويُسقط Unpin تلقائيًا.
    value: UnsafePinned<u64>,
}
impl IntrusiveNode {
    fn get_mut_raw(self: Pin<&mut Self>) -> *mut u64 {
        // SAFETY: لا ننقل `Self`؛ و`get_mut_unchecked` يعيد `*mut u64` بلا `noalias`.
        let this = unsafe { self.get_unchecked_mut() };
        this.value.get_mut_unchecked()
    }
}
```

يُسقط `UnsafePinned<u64>` سمة `Unpin` ويعطّل `noalias` عن `&mut` و`Pin<&mut Self>` صراحةً؛ فتعطي `get_mut_unchecked()` مؤشّرًا خامًا `*mut u64` قابلًا للترادف المشروع في القوائم المتداخلة دون الاعتماد على حلول مؤقتة.

### 4. التنفيذ الكامل لـ `TaggedRef<'a, T>` (`Strict Provenance` الآمن + `T: Sync`)

يجمع هذا الملحق تطبيق `TaggedRef<'a, T>` كاملًا باستخدام واجهة **`NonNull::from(target).map_addr(|a| a | tag)`** الآمنة تمامًا دون أي حاجة إلى `unsafe { NonNull::new_unchecked(...) }`، مع اختبار النقل والمشاركة عبر الخيوط (التنفيذ المرجعي الكامل في [`tagged_ptr.rs`](../examples/level-07-unsafe-miri/src/tagged_ptr.rs)):

نبدأ بدمج الوسم واستعادته عبر واجهات `Strict Provenance` الآمنة (`map_addr` و`addr`):

```rust
use std::{marker::PhantomData, ptr::NonNull};

#[derive(Clone, Copy)]
struct TaggedRef<'a, T> {
    ptr: NonNull<T>,
    _marker: PhantomData<&'a T>,
}

let val = 42u64;
let mask = align_of::<u64>() - 1;
let tag = 0b101usize;
assert!(tag <= mask);
let tagged = TaggedRef {
    ptr: NonNull::from(&val).map_addr(|addr| addr | tag),
    _marker: PhantomData,
};
let recovered_tag = tagged.ptr.as_ptr().addr() & mask;
let clean = tagged.ptr.as_ptr().map_addr(|addr| addr & !mask);
// SAFETY: بُني من `&val` الحيّ واستُعيد العنوان المحاذى مع Provenance.
let target: &u64 = unsafe { &*clean };
assert_eq!(recovered_tag, 5);
assert_eq!(*target, 42);
```

يدمج `map_addr(|a| a | tag)` الوسم في بتّات المحاذاة الدنيا بلا `unsafe`، ثم يمسحه `map_addr(|a| a & !mask)` مع حفظ `Provenance` لاستعادة `&u64` بأمان تام.

*(التنفيذ الكامل في [`tagged_ptr.rs`](../examples/level-07-unsafe-miri/src/tagged_ptr.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`).*

ولإتاحة النقل والمشاركة عبر الخيوط بأمان، نُغلف `SharedTag<'a, T>` داخل وحدة خاصة (`mod tagged`) بحقول خاصة ومُنشئ آمن يفحص حدود الوسم (`tag <= align_of::<T>() - 1`)، تمامًا كما فعلنا مع `SharedView<'a, T>`، ثم نُعيد `Send` و`Sync` بشرط `T: Sync` فقط ونختبره داخل `thread::scope`:

```rust
mod tagged {
    use std::{marker::PhantomData, mem::align_of, ptr::NonNull};

    #[derive(Clone, Copy)]
    pub struct SharedTag<'a, T> {
        ptr: NonNull<T>,
        _marker: PhantomData<&'a T>,
    }

    // SAFETY: لا يُنشأ `SharedTag<'a, T>` إلا من `&'a T` عبر `new` مع وسم داخل بتّات المحاذاة،
    // لذا يطابق دلالة `&'a T` ويكون نقله آمنًا عبر الخيوط عند `T: Sync`.
    unsafe impl<T: Sync> Send for SharedTag<'_, T> {}
    // SAFETY: مشاركة `&SharedTag` لا تمنح إلا قراءة مشتركة `&'a T` ووسمًا ثابتًا بلا تعديل.
    unsafe impl<T: Sync> Sync for SharedTag<'_, T> {}

    impl<'a, T> SharedTag<'a, T> {
        pub fn new(value: &'a T, tag: usize) -> Option<Self> {
            let mask = align_of::<T>() - 1;
            if tag > mask {
                return None;
            }
            let ptr = NonNull::from(value).map_addr(|addr| addr | tag);
            Some(Self {
                ptr,
                _marker: PhantomData,
            })
        }

        pub fn tag(&self) -> usize {
            self.ptr.as_ptr().addr() & (align_of::<T>() - 1)
        }
    }
}

use std::thread;
use tagged::SharedTag;

let value = 42u64;
let tagged = SharedTag::new(&value, 0b101).expect("tag fits in u64 alignment bits");
let (sent_tag, shared_tag) = thread::scope(|scope| {
    let sent = scope.spawn(move || tagged.tag()).join().unwrap();
    let shared = scope.spawn(|| tagged.tag()).join().unwrap();
    (sent, shared)
});
println!("send_tag={sent_tag}, sync_tag={shared_tag}");
// send_tag=5, sync_tag=5
```

عزل `SharedTag<'a, T>` داخل `mod tagged` بحقول خاصة يحفظ حدّ السلامة في Rust: يستحيل على أي شيفرة آمنة خارج الوحدة تزوير مؤشّر معلَّق أو وسم يفسد عنوان المؤشّر، فتبقى التزامات `unsafe impl Send`/`Sync` صحيحةً فعليًا عند `T: Sync`، وتؤكّد `thread::scope` سلامة النقل والمشاركة معًا للوسم `0b101`.

---

- يُصدر `rustc` ضمان **`noalias`** لـ `&mut T` عند `T: Unpin` ولـ `&T` عند `T: Freeze` (خارج `UnsafeCell`)؛ لا تُنشئ `&mut` متداخلين أبدًا واختبر تحت نموذجي الاستعارة المكدّسة (`Stacked Borrows`) وشجرة الاستعارات (`Tree Borrows`).
- **`UnsafeCell<T>`** هو البوابة الوحيدة السليمة للتعديل عبر `&T`، ويسلب `Sync` تلقائيًا لحمايتك من سباقات البيانات.
- حافظ على `Provenance` بواجهات **`Strict Provenance`** (`addr`/`with_addr`/`map_addr`) واستخدم `&raw const`/`&raw mut` ([7.6](06-rust-2024-edition-features.md)) لتجنّب المراجع الوسيطة غير المحاذية.

**المصادر:** [The Rustonomicon (Aliasing)](https://doc.rust-lang.org/nomicon/)، [`std::ptr` Strict Provenance Docs](https://doc.rust-lang.org/std/ptr/index.html#strict-provenance)، [Rust for Rustaceans (Ch. 9)](https://rust-for-rustaceans.com/)، [Stacked Borrows](https://plv.mpi-sws.org/rustbelt/stacked-borrows/) / [Tree Borrows](https://perso.crans.org/vanille/treebor/) | **السابق:** [7.1 المؤشرات الخام وثوابت السلامة](01-raw-pointers-and-soundness.md) | **التالي:** [7.3 التكامل مع C و ABI](03-c-ffi-and-abi.md) | **الدليل:** [دليل المستوى](./README.md)
