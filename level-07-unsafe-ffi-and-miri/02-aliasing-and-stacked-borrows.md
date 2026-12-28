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

**شرح خطوةً بخطوة:**
1. يغلّف `UnsafeCell::new(10i32)` القيمة بعلامة التعديل الداخلي الوحيدة المعترف بها في لغة Rust.
2. تعيد `cell.get()` مؤشّرًا خامًا `*mut i32` من مرجع مشترك `&cell`، فنقرأ القيمة الأولى (`10`) ثم نزيدها بمقدار `5` في خيط واحد بلا تداخل مراجع.
3. تستهلك `cell.into_inner()` الخلية وتعيد القيمة النهائية `15`، والآن نفكّك القواعد التي تحكم الترادف وأصل المؤشّر خطوةً بخطوة.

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

**شرح خطوةً بخطوة:**
1. يشتق `arr.as_mut_ptr()` مؤشّرًا واحدًا يملك صلاحية `Provenance` لكامل `[i32; 2]`.
2. نعدّل العنصرين `0` و`1` عبر `base.add(0)` و`base.add(1)` دون إنشاء مراجع `&mut` متداخلة.
3. بعد انتهاء كتلة `unsafe` تعود القراءة الآمنة وتطبع `arr=[11, 22]`.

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
let g = LocalGauge(UnsafeCell::new(10));
println!("1) {}, 2) {}", g.record_delta(5), g.record_delta(-3));
// 1) 15, 2) 12
```

**شرح خطوةً بخطوة:**
1. نغلّف `i64` داخل `UnsafeCell<i64>` في هيكل `LocalGauge` فتسقط سمة `Sync` تلقائيًا.
2. تستخرج `self.0.get()` مؤشّرًا خامًا `*mut i64` من `&self`، فنعدّل القيمة ونعيد نسخة `i64` فقط دون تسريب مرجع.
3. نستدعي `record_delta(5)` ثم `record_delta(-3)` عبر مرجع مشترك فيطبع `1) 15, 2) 12` بأمان كامل تحت Miri.

> **تطبيق عملي قابل للتشغيل:** جرّب `MiniCell` و`TaggedPtr` و`TaggedRef<'a, T>` تحت Miri في [`cell.rs`](../examples/level-07-unsafe-miri/src/cell.rs) و[`tagged_ptr.rs`](../examples/level-07-unsafe-miri/src/tagged_ptr.rs):
> `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`

### خطأ قريب (Near-Miss): مشاركة `UnsafeCell` عبر الخيوط (`E0277`)

لأن `UnsafeCell<T>` يفتح التعديل عبر `&T`، يسلب المترجم منه سمة `Sync` تلقائيًا ويرفض مشاركته بين الخيوط دون مزامنة صريحة (`E0277`):

```rust
// ❌ محاولة تمرير UnsafeCell إلى خيط آخر دون مزامنة
use std::cell::UnsafeCell;
use std::thread;

let cell = UnsafeCell::new(0);
let r = &cell;
thread::scope(|s| {
    s.spawn(|| {
        let _p = r.get(); // خطأ ترجمة E0277: `UnsafeCell<i32>` is not `Sync`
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
let tagged = base.map_addr(|a| a | 0b101);
let untagged = tagged.map_addr(|a| a & !TAG_MASK);
// SAFETY: `untagged` يستعيد العنوان المحاذى وProvenance الأصلي لـ `node`.
let val = unsafe { (*untagged).0 };
assert_eq!((tagged.addr() & TAG_MASK, val), (0b101, 0xCAFE));
println!("tag={:#b}, value={val:#X}", tagged.addr() & TAG_MASK);
// tag=0b101, value=0xCAFE
```

**شرح خطوةً بخطوة:**
1. نشتق `base` بـ `ptr::from_ref(&node)` مع ضمان أن البتّات الثلاث الدنيا صفرية بفضل `#[repr(align(8))]`.
2. نضيف الوسم `0b101` عبر `base.map_addr(|a| a | 0b101)` ثم نمسحه قبل التفكيك عبر `tagged.map_addr(|a| a & !TAG_MASK)` بحفظ `Provenance`.
3. نفكّ `untagged` داخل `unsafe` لنقرأ `0xCAFE` بأمان حتى تحت `-Zmiri-strict-provenance`.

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
use std::{marker::PhantomData, ptr::NonNull, thread};
struct SharedView<'a, T>(NonNull<T>, PhantomData<&'a T>);
// SAFETY: يطابق `&'a T` فالنقل آمن عبر الخيوط عند `T: Sync`.
unsafe impl<T: Sync> Send for SharedView<'_, T> {}
// SAFETY: المشاركة عبر الخيوط آمنة عند `T: Sync` دون تعديل داخلي.
unsafe impl<T: Sync> Sync for SharedView<'_, T> {}
fn read<T: Copy>(v: &SharedView<'_, T>) -> T {
    // SAFETY: `'a` يضمن حياة القيمة وعدم وجود كتابة متداخلة.
    unsafe { *v.0.as_ref() }
}
let v = SharedView(NonNull::from(&42u64), PhantomData);
let b = thread::scope(|s| s.spawn(|| read(&v)).join().unwrap());
let a = thread::scope(|s| s.spawn(move || read(&v)).join().unwrap());
println!("send={a}, sync={b}");
// send=42, sync=42
```

**شرح خطوةً بخطوة:**
1. يربط `PhantomData<&'a T>` عمر `SharedView<'a, T>` بعمر القيمة `42u64` دون زيادة حجمه فوق حجم مؤشّر واحد.
2. نقيد كلًا من `Send` و`Sync` بشرط `T: Sync`؛ فلو مرّرت `Cell<u64>` لرفضه المترجم فورًا.
3. داخل `thread::scope` نختبر النقل (`move ||` عبر `Send`) والمشاركة (`||` عبر `Sync`) فيطبع `send=42, sync=42`. *(التنفيذ الكامل لـ `TaggedRef<'a, T>` بجميع دواله موجود في الملحق وفي [`tagged_ptr.rs`](../examples/level-07-unsafe-miri/src/tagged_ptr.rs)).*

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

> **تصحيح خطأ شائع في نموذج Stacked Borrows:** قراءة `x` وحده (`let _v = x;`) لا تُبطل مؤشّرًا خامًا `p: *mut i32` (`SharedReadWrite`) مشتقًا من `x`؛ فهي تعطّل مراجع `Unique` (`&mut T`) فقط. ما يطرد `SharedReadWrite` فعليًا هو **الكتابة عبر `x`** (`x = 20;`) أو إنشاء `&mut x` جديد!

### الخطوة 1 — كود معطوب (يكشفه `cargo +nightly miri run`)

**التشبيه:** تخيّل مكدّس الاستعارة كـ **دفتر تصاريح دخول لمختبر**: اشتقاق `p` يضع تصريحًا أعلى الدفتر، لكن الكتابة المباشرة عبر `x = 20;` تلغي كل التصاريح التي تعلوها، فيصبح استخدام `p` لاحقًا دخولًا بتصريح ملغى؛ **ويتوقف التشبيه** هنا لأن المترجم لا يرفض هذا التجاوز وقت الترجمة بل يكشفه `Miri` وقت التشغيل.

في البرنامج التالي، الكتابة المباشرة `x = 20;` تطرد وسم المؤشّر الخام `p` من مكدّس الاستعارة، فتصبح الكتابة اللاحقة `*p = 30;` سلوكًا غير معرّف:

```rust
// [أداة: مثال UB حقيقي للتحقق بـ `cargo +nightly miri run` — لا يصحّ تشغيله]
let mut x: i32 = 10;
let p: *mut i32 = &raw mut x; // (1) اشتقاق SharedReadWrite بوسم <519>
x = 20;                       // (2) كتابة عبر x تطرد <519> من المكدّس!
println!("x={x}");
// SAFETY: (غير متحقق عمدًا — <519> طُرد من مكدّس الاستعارة بالسطر السابق)
unsafe {
    *p = 30;                  // (3) ❌ UB فوري: <519> لم يعد في المكدّس
}
```

**شرح خطوةً بخطوة:**
1. يشتق `&raw mut x` مؤشّرًا خامًا `p` ويضع بطاقة `SharedReadWrite` بوسم `<519>` أعلى مكدّس الاستعارة.
2. تكتب الجملة `x = 20;` عبر المالك الأصلي أسفل المكدّس، فتُطرَد بطاقة `<519>` وتبطل صلاحية `p` نهائيًا رغم بقاء العنوان نفسه.
3. يُترجَم الكود بنجاح كامل دون تحذير من `rustc`، لكن تشغيله تحت `cargo +nightly miri run` يتوقف فورًا عند `*p = 30;` كاشفًا السلوك غير المعرّف.

### الخطوة 2 — تقرير Miri الحقيقي وكيف تقرأه؟

عند تشغيل `cargo +nightly miri run` يطبع Miri التقرير التالي حرفيًا (مع أرقام وسوم وتخصيص حقيقية):

```text
error: Undefined Behavior: attempting a write access using <519> at alloc212[0x0],
       but that tag does not exist in the borrow stack for this location
 --> src/main.rs:8:9
  |
8 |         *p = 30;
  |         ^^^^^^^ Undefined Behavior occurred here
  |
help: <519> was created by a SharedReadWrite retag at offsets [0x0..0x4]
 --> src/main.rs:3:23
  |
3 |     let p: *mut i32 = &raw mut x;
  |                       ^^^^^^^^^^
help: <519> was later invalidated at offsets [0x0..0x4] by a write access
 --> src/main.rs:4:5
  |
4 |     x = 20;
  |     ^^^^^^
```

**كيف تقرأ هذا التقرير في 3 سطور؟**
- **سطر الخطأ (`attempting a write access using <519> at alloc212[0x0]`):** يحدّد نوع الوصول (كتابة)، ورقم الوسم `<519>`، وموقع التخصيص والإزاحة `0x0`.
- **سطر الإنشاء (`created by a SharedReadWrite retag`):** يشير بدقة إلى السطر الذي وُلد فيه الوسم (`&raw mut x`) ونطاقه (`0x0..0x4`).
- **سطر الإبطال (`later invalidated ... by a write access`):** يكشف الجاني الحقيقي (`x = 20;`) الذي طرد `<519>` من المكدّس قبل استخدامه. *(وفي **Tree Borrows** يبدأ `&mut` بحالة **`Reserved`** كسولًا وينتقل إلى **`Active`** عند أول كتابة، ثم يعطّل المتداخلين إلى **`Disabled`**).*

### الخطوة 3 — الإصلاح السليم والتحقق بصفر أخطاء

**التشبيه:** إنجاز الكتابة عبر `p` قبل لمس `x` يشبه **إنهاء عمل الفني داخل الغرفة قبل تسليم المفتاح الأصلي للمالك**، فتبقى بطاقة `SharedReadWrite` صالحة في أعلى المكدّس؛ **ويتوقف التشبيه** إذا أعدت استخدام `p` بعد أي تعديل جديد على `x` دون إعادة اشتقاقه.

لإصلاح الكود، أنجز جميع الكتابات عبر `p` قبل الكتابة المباشرة في `x` (أو أعد اشتقاق `&raw mut x` بعد `x = 20;`). بهذه الصورة يجتاز الكود `cargo +nightly miri run` بصفر أخطاء:

```rust
let mut x: i32 = 10;
let p: *mut i32 = &raw mut x;
// SAFETY: لم نكتب عبر `x` بعد اشتقاق `p`، والمؤشّر حيّ ومحاذٍ.
unsafe {
    *p = 30;
}
println!("x={x}");
// x=30
```

**شرح خطوةً بخطوة:**
1. يشتقّ `&raw mut x` المؤشّر الخام `p` ويضع وسمه `SharedReadWrite` في أعلى مكدّس الاستعارة دون أي كتابة متداخلة عبر `x`.
2. تنجز الكتلة `unsafe` الكتابة `*p = 30;` بينما الوسم ما يزال صالحًا، ثم تقرأ `println!` القيمة المحدَّثة `x=30` بصفر أخطاء تحت Stacked Borrows وTree Borrows.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يهتم LLVM بـ `noalias`؟** يتيح ذلك إبقاء قيم `&T` في السجلات وإعادة ترتيب القراءات دون إعادة تحميلها من الذاكرة؛ أي كتابة سرّية عبر `&T` خارج `UnsafeCell` تُنتج نتائج خاطئة بصمت في `--release`.
- **الفرق بين Stacked Borrows وTree Borrows:** الافتراضي في Miri هو **Stacked Borrows** (إبطال فوري عند التداخل حتى بلا كتابة)، بينما **Tree Borrows** اختياري تجريبي (`-Zmiri-tree-borrows`) يفعّل `&mut` كسولًا عند أول كتابة. القاعدة الآمنة: **لا تُنشئ `&mut` متداخلين أبدًا**، واختبر تحت النموذجين معًا.

## خطأ شائع

> **الخطأ:** اشتقاق `let p: *mut i32 = &raw mut x;` ثم الكتابة في `x = 20;` ثم الكتابة مجددًا عبر `*p = 30;`.
> **التصحيح:** الكتابة عبر `x` تطرد وسم `SharedReadWrite` الخاص بـ `p` من مكدّس الاستعارة؛ أنجز عمليات `p` أولًا أو أعد اشتقاق `&raw mut x` بعد تعديل `x`.

## توقّع النتيجة

لماذا نستخدم `&raw mut` / `&raw const` مع `write_unaligned` و`read_unaligned` بدل `&mut` / `&` داخل هيكل **`#[repr(C, packed)]`** (تخطيط بترتيب C بلا حشو محاذاة، راجع [7.3](03-c-ffi-and-abi.md))؟

```rust
use std::ptr;
#[repr(C, packed)]
struct Header {
    tag: u8,
    len: u32,
}
let mut h = Header { tag: 1, len: 100 };
let p_mut: *mut u32 = &raw mut h.len;
// SAFETY: `p_mut` يشير إلى `h.len` الحيّ؛ و`write_unaligned` لا يشترط محاذاة.
unsafe { p_mut.write_unaligned(200); }
let p_const: *const u32 = &raw const h.len;
// SAFETY: `p_const` يشير إلى `h.len` المهيّأ؛ و`read_unaligned` لا يشترط محاذاة.
let val = unsafe { ptr::read_unaligned(p_const) };
let tag = h.tag;
println!("tag={tag}, len={val}");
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
        unsafe { std::ptr::swap(&raw mut (*base).a, &raw mut (*base).b); }
    }
}
let mut p = RawPair { a: 1, b: 9 };
p.swap_fields();
assert_eq!((p.a, p.b), (9, 1));
```

**شرح خطوةً بخطوة:**
1. تشتق `swap_fields` مؤشّرًا خامًا واحدًا `base: *mut Self` من `self` دون إنشاء مرجعَين مترادفَين (`&mut`) متزامنَين في آن واحد.
2. تستخرج عنوانَي الحقلين المتباعدين عبر `&raw mut (*base).a` و`&raw mut (*base).b` ثم تبدّل قيمتيهما بـ `std::ptr::swap` بما يجتاز `Miri` دون انتهاك الترادف.

</details>

---

> **مختبر بداية عملي (`Starter Lab`) في [`ex-07-unsafe-ffi/src/pointers.rs`](../exercises/ex-07-unsafe-ffi/src/pointers.rs):**

- **التمارين (بصفر تبعيات):** طبّق `SharedCounter` (`UnsafeCell<u64>`)، و`write_packed_len`/`read_packed_len` (`#[repr(packed)]` مع `&raw` و`write_unaligned`/`read_unaligned`)، و`TaggedPtr` (**Strict Provenance**)، و`PinnedSelfRef` (`PhantomPinned`/`Pin`/`UnsafeCell`).
- **أوامر التحقق:** `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` ثم `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

## ملحق: سمات `LLVM noalias` و`PhantomPinned` و`UnsafePinned<T>`

### 1. كيف يترجم `rustc` المراجع إلى التمثيل الوسيط `LLVM IR` وكيف يفسد المحسّن كود الـ UB؟

عند الترجمة بـ `rustc --emit=llvm-ir -O`، يرفق المترجم بمراجع الدالة التالية سمات عقدية صارمة:

```rust
pub fn update_and_read(a: &mut u64, b: &u64) -> u64 {
    *a = 42;
    *b
}

let mut x = 1;
let y = 2;
assert_eq!(update_and_read(&mut x, &y), 2);
assert_eq!(x, 42);
```

**شرح خطوةً بخطوة:**
1. تستقبل `update_and_read` مرجعًا حصريًا `a: &mut u64` ومرجعًا مشتركًا `b: &u64`، فتكتب `42` في `*a` ثم تعيد `*b` مباشرةً.
2. عند استدعائها على `x` و`y` يضمن مدقّق الاستعارة عدم تداخل المرجعين، فيتحقق `assert_eq!` من عودة `2` وتحديث `x` إلى `42`.

ويولّد لها **التمثيل الوسيط لمحرّك التحسين (`LLVM IR` — *Intermediate Representation*)** التالي حرفيًا:

```llvm
define noundef i64 @update_and_read(
    ptr noalias nofree noundef writeonly align 8 dereferenceable(8) %a,
    ptr noalias nofree noundef readonly  align 8 dereferenceable(8) %b
) {
  store i64 42, ptr %a, align 8
  %_0 = load i64, ptr %b, align 8, !noundef !5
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
use std::{cell::{Cell, UnsafeCell}, marker::PhantomPinned, ptr::NonNull, rc::Rc};

struct PinnedSensorFrame {
    samples: UnsafeCell<[i32; 4]>,
    peak_ptr: Cell<Option<NonNull<i32>>>,
    _pin: PhantomPinned,
}
let frame = Rc::pin(PinnedSensorFrame {
    samples: UnsafeCell::new([12, 47, 31, 19]), peak_ptr: Cell::new(None), _pin: PhantomPinned,
});
let raw = frame.as_ref().samples.get().cast::<i32>().wrapping_add(1);
frame.as_ref().peak_ptr.set(NonNull::new(raw));
let p = frame.as_ref().peak_ptr.get().expect("initialized");
// SAFETY: `frame` مثبّت داخل `Pin<Rc<Self>>` بلا `&mut Self` منذ التثبيت.
assert_eq!(unsafe { *p.as_ptr() }, 47);
```

**شرح خطوةً بخطوة:**
1. يجمع `PinnedSensorFrame` العيّنات داخل `UnsafeCell<[i32; 4]>` ومؤشّرًا داخليًا `peak_ptr` وعلامة `_pin: PhantomPinned` لإسقاط `Unpin`.
2. نثبّت الكائن في الكومة عبر `Rc::pin` ثم نشتق المؤشّر الداخلي `raw` من `samples.get()` بعد التثبيت ونقرأ القيمة `47` بأمان (التنفيذ المرجعي الكامل في [`pinned.rs`](../examples/level-07-unsafe-miri/src/pinned.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`).

وعند استنساخ `Pin<Rc<Self>>` يبقى العنوان المثبّت على الكومة ثابتًا تمامًا:

```rust
use std::{cell::{Cell, UnsafeCell}, marker::PhantomPinned, ptr::NonNull, rc::Rc};
struct PinnedVal {
    data: UnsafeCell<i32>,
    ptr: Cell<Option<NonNull<i32>>>,
    _p: PhantomPinned,
}
let frame = Rc::pin(PinnedVal {
    data: UnsafeCell::new(47), ptr: Cell::new(None), _p: PhantomPinned,
});
frame.as_ref().ptr.set(NonNull::new(frame.as_ref().data.get()));
let cloned = frame.clone();
// SAFETY: `cloned` يشير لنفس التخصيص المثبّت في `Rc::pin` بلا نقل.
let val = unsafe { *cloned.as_ref().ptr.get().expect("initialized").as_ptr() };
println!("peak_sample={val}");
// peak_sample=47
```

**شرح خطوةً بخطوة:**
1. نثبّت `PinnedVal` على الكومة بـ `Rc::pin` ونربط `ptr` بعنوان `data.get()` بعد التثبيت مباشرةً.
2. تستنسخ `frame.clone()` عدّاد المراجع فقط دون تحريك الكائن المثبّت، فتقرأ `*cloned.as_ref().ptr.get().expect("initialized").as_ptr()` القيمة `47` بأمان.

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

**شرح خطوةً بخطوة:**
1. يغلّف الهيكل `IntrusiveNode` حقله `value: UnsafePinned<u64>` لإسقاط `Unpin` وتعطيل سمة `noalias` عن `&mut` و`Pin<&mut Self>` صراحةً دون الاعتماد على الحلّ المؤقت.
2. تستخرج الدالة `get_mut_raw` المرجع الداخلي `this` عبر `self.get_unchecked_mut()` دون نقل `Self`، ثم تعيد `this.value.get_mut_unchecked()` مؤشّرًا خامًا `*mut u64` قابلًا للترادف الآمن في القوائم المتداخلة.

### 4. التنفيذ الكامل لـ `TaggedRef<'a, T>` (`Strict Provenance` الآمن + `T: Sync`)

يجمع هذا الملحق تطبيق `TaggedRef<'a, T>` كاملًا باستخدام واجهة **`NonNull::from(target).map_addr(|a| a | tag)`** الآمنة تمامًا دون أي حاجة إلى `unsafe { NonNull::new_unchecked(...) }`، مع اختبار النقل والمشاركة عبر الخيوط (التنفيذ المرجعي الكامل في [`tagged_ptr.rs`](../examples/level-07-unsafe-miri/src/tagged_ptr.rs)):

نبدأ بدمج الوسم واستعادته عبر واجهات `Strict Provenance` الآمنة (`map_addr` و`addr`):

```rust
use std::{marker::PhantomData, ptr::NonNull};

#[derive(Clone, Copy)]
struct TaggedRef<'a, T>(NonNull<T>, PhantomData<&'a T>);

let val = 42u64;
let mask = align_of::<u64>() - 1;
let tag = 0b101usize;
assert!(tag <= mask);
let tr = TaggedRef(NonNull::from(&val).map_addr(|a| a | tag), PhantomData);
let recovered_tag = tr.0.as_ptr().addr() & mask;
let clean = tr.0.as_ptr().map_addr(|a| a & !mask);
// SAFETY: بُني من `&val` الحيّ واستُعيد العنوان المحاذى مع Provenance.
let target: &u64 = unsafe { &*clean };
assert_eq!((recovered_tag, *target), (5, 42));
```

**شرح خطوةً بخطوة:**
1. يربط `TaggedRef<'a, T>` بين `NonNull<T>` و`PhantomData<&'a T>`، ويدمج `map_addr(|a| a | tag)` الوسم في بتّات المحاذاة الدنيا بلا `unsafe`.
2. يستخرج `addr() & mask` الوسم بينما يمسحه `map_addr(|a| a & !mask)` لاستعادة `&u64` مع الحفاظ على مصدر المؤشّر (Provenance؛ التنفيذ الكامل في [`tagged_ptr.rs`](../examples/level-07-unsafe-miri/src/tagged_ptr.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`).

ولإتاحة النقل والمشاركة عبر الخيوط بأمان، نُعيد `Send` و`Sync` بشرط `T: Sync` فقط (تطابقًا مع `&'a T`) ونختبره داخل `thread::scope`:

```rust
use std::{marker::PhantomData, ptr::NonNull, thread};
#[derive(Clone, Copy)]
struct SharedTag<'a, T>(NonNull<T>, PhantomData<&'a T>);
// SAFETY: يطابق `&'a T` (قراءة مشتركة مقيّدة بـ `'a`) فالنقل آمن عند `T: Sync`.
unsafe impl<T: Sync> Send for SharedTag<'_, T> {}
// SAFETY: مشاركة `&SharedTag` لا تمنح إلا قراءة مشتركة `&T` بلا تعديل.
unsafe impl<T: Sync> Sync for SharedTag<'_, T> {}
let bits = |t: SharedTag<'_, u64>| t.0.as_ptr().addr() & 7;
let val = 42u64;
let tag = SharedTag(NonNull::from(&val).map_addr(|a| a | 0b101), PhantomData);
let (t1, t2) = thread::scope(|s| {
    (s.spawn(move || bits(tag)).join().unwrap(), s.spawn(|| bits(tag)).join().unwrap())
});
println!("send_tag={t1}, sync_tag={t2}");
// send_tag=5, sync_tag=5
```

**شرح خطوةً بخطوة:**
1. نقيّد `Send` و`Sync` لـ `SharedTag<'_, T>` بشرط `T: Sync` لأن كلًا من النقل والمشاركة لا يمنح إلا قراءة مشتركة `&'a T` ووسمًا ثابتًا.
2. يُثبت الاختبار داخل `thread::scope` سلامة النقل (`move ||`) والمشاركة (`||`) لـ `val = 42` والوسم `0b101` فيطبع `send_tag=5, sync_tag=5`.

---

- يُصدر `rustc` ضمان **`noalias`** لـ `&mut T` عند `T: Unpin` ولـ `&T` عند `T: Freeze` (خارج `UnsafeCell`)؛ لا تُنشئ `&mut` متداخلين أبدًا واختبر تحت نموذجي الاستعارة المكدّسة (`Stacked Borrows`) وشجرة الاستعارات (`Tree Borrows`).
- **`UnsafeCell<T>`** هو البوابة الوحيدة السليمة للتعديل عبر `&T`، ويسلب `Sync` تلقائيًا لحمايتك من سباقات البيانات.
- حافظ على `Provenance` بواجهات **`Strict Provenance`** (`addr`/`with_addr`/`map_addr`) واستخدم `&raw const`/`&raw mut` ([7.6](06-rust-2024-edition-features.md)) لتجنّب المراجع الوسيطة غير المحاذية.

**المصادر:** [The Rustonomicon (Aliasing)](https://doc.rust-lang.org/nomicon/)، [`std::ptr` Strict Provenance Docs](https://doc.rust-lang.org/std/ptr/index.html#strict-provenance)، [Rust for Rustaceans (Ch. 9)](https://rust-for-rustaceans.com/)، [Stacked Borrows](https://plv.mpi-sws.org/rustbelt/stacked-borrows/) / [Tree Borrows](https://perso.crans.org/vanille/treebor/) | **السابق:** [7.1 المؤشرات الخام وثوابت السلامة](01-raw-pointers-and-soundness.md) | **التالي:** [7.3 التكامل مع C و ABI](03-c-ffi-and-abi.md) | **الدليل:** [دليل المستوى](./README.md)
