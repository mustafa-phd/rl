# 1.8 التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping, Variance & Reborrowing`)

التوريث الفرعي (**Subtyping**) في Rust لا يعتمد على وراثة الفئات كما في اللغات كائنية التوجه، بل ينطبق على **مدد الصلاحية** فقط (`'static <: 'a` أي `'static` نوع فرعي لكل مدة `'a` لأنها تعيش على الأقل بقدرها)؛ ويحدّد **التباين (Variance)** متى يسمح المترجم بتمرير نوع فرعي مكان نوع أعمّ دون فتح ثغرة مؤشّر معلّق (**Dangling Pointer**).

**خريطة الدرس:** نبدأ بالتباين الطردي والعكسي ومؤشرات الدوال `fn(...)`، ثم نبرهن لماذا يظل `&'a mut T` ثابتًا في `T`، ثم نعرض جدول التباين لأنواع المستوى الأول، ثم نطبّق `for<'a>` (HRTB) على مؤشرات الدوال، ونختم بترتيب الإسقاط (`dropck`) وإعادة الاستعارة (`&mut *r`).

## مثال عملي: التباين الطردي (`Covariant`) والعكسي (`Contravariant`)

### 1. التباين الطردي (`Covariant`) في `&'a T`

المرجع للقراءة **`&'a T`** متباين طرديًا مع `'a`: لأن `'static` تعيش على الأقل بقدر أي مدة `'a`، يسمح المترجم بتقصير `&'static str` إلى `&'a str` تلقائيًا دون أي تحويل يدوي:

```rust
fn print_two<'a>(a: &'a str, b: &'a str) {
    println!("{a} | {b}");
    // Rust | Variance
}

let global: &'static str = "Rust";
let local = String::from("Variance");
print_two(global, &local); // تقصير عمر global إلى عمر local بأمان
```

### 2. مؤشّر الدالة `fn(&str)` والتباين العكسي (`Contravariant`)

في Rust يمكنك تمرير دالة عادية كقيمة عبر نوع **مؤشّر الدالة (`fn(...)`)** (بحرف صغير `fn` وحجم مؤشر واحد). معاملات مؤشّر الدالة متباينة **عكسيًا**: إذا كانت لدينا دالة `g` تقبل مرجعًا بعمر محدد `fn(&'a str)`، فيمكن استخدامها في موضع يتوقع `fn(&'static str)` لأن كل `'static` يعيش على الأقل بقدر `'a`:

```rust
fn demonstrate_contravariance<'a>(g: fn(&'a str)) {
    let h: fn(&'static str) = g; // ✅ تباين عكسي صافٍ: تقبل أعمّ وتُستدعى بـ 'static
    h("ثابت عالمي");
}

fn accept_any(s: &str) {
    println!("قبول عام: {s}");
    // قبول عام: ثابت عالمي
}

let g: fn(&str) = accept_any;
demonstrate_contravariance(g);
```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `push_ref` (`&'b mut Vec<&'a str>`) و `reborrow_through_generic` (إعادة الاستعارة الصريحة `&mut *r`) و `measure_transformed_local` (`for<'a>` HRTB) و `split_borrow_add` (تقسيم الاستعارات المتغيرة دون `unsafe`) في [`ex-01-ownership`](../exercises/ex-01-ownership/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`.

### خطأ قريب (Near-Miss): ثبات `&'a mut T` في `T` (`E0597`)

على عكس `&'a T` الطردي، يرفض المترجم تقصير النوع الداخلي `T` خلف مرجع تعديل `&mut T`:

```rust
// ❌ &'a mut T ثابت (Invariant) في T: يمنع تمرير &mut &'static str مكان &mut &'a str!
fn overwrite<'a>(slot: &mut &'a str, val: &'a str) {
    *slot = val;
}

let mut global: &'static str = "خالد";
{
    let temp = String::from("مؤقت");
    overwrite(&mut global, &temp); // E0597: `temp` does not live long enough
}
println!("{global}");
```

**لماذا يفشل؟** لو كان `&mut T` متباينًا طرديًا في `T`، لسمح بكتابة `&temp` المؤقت داخل `global`، وعند خروج `temp` يصبح `global` مرجعًا معلّقًا (**Use-After-Free**)! لذلك جعلت Rust النوع `&'a mut T` **ثابتًا (`Invariant`)** في `T`.

## التوريث الفرعي (`Subtyping`) والتباين من المبادئ الأولى

نكتب **`T <: U`** (تُقرأ: `T` نوع فرعي من `U`) عندما يكون `T` **على الأقل بفائدة `U`**، أي يمكن تمرير `T` بأمان في كل موضع يتوقع `U`. في Rust، إذا كانت **`'long: 'short`** فإن **`'long <: 'short`**، وبالتالي **`'static <: 'a`** لكل مدة `'a`. ويحدّد **التباين** كيف تنتقل هذه العلاقة عبر منشئات الأنواع:

| نوع التباين | القاعدة (بافتراض `T <: U`) | المعنى العملي | المثال الأشهر |
| --- | --- | --- | --- |
| **طردي (`Covariant`)** | `F<T> <: F<U>` (نفس الاتجاه) | يمكنك **تقصير** مدة الصلاحية (`&'static T` ← `&'a T`) | `&'a T`، `Vec<T>`، `fn() -> T` |
| **ثابت (`Invariant`)** | لا علاقة بين `F<T>` و `F<U>` | يجب **تطابق المدّة تمامًا**؛ ممنوع التقصير أو التطويل | `&'a mut T` في **`T`** |
| **عكسي (`Contravariant`)** | `F<U> <: F<T>` (**عكس** الاتجاه) | دالة تقبل مدة أعمّ (`&'a str`) تصلح حيث يُطلب `'static` | `fn(T)` في معامل الدالة **`T`** |

> **تشبيه وحدوده:** تخيّل **Covariant** كـ «متجر يبيع سلعًا صالحة لسنة مكان طلبك لسلعة صالحة ليوم»، و**Contravariant** كـ «طبيب يعالج كل الأعمار مكان طلبك لطبيب يعالج كبار السن فقط»، أما **Invariant** فـ «حساب بنكي مشترك للإيداع والسحب معًا»: أي تخفيف في شروط الإيداع يفسد ضمانات السحب. **أين ينكسر التشبيه؟** التباين في Rust يقتصر على مدد الصلاحية لضمان سلامة الذاكرة وقت الترجمة ولا يتعلق بوراثة الفئات (OOP).

## البرهان الدقيق: لماذا يجب أن يكون `&'a mut T` ثابتًا (`Invariant`) في `T`؟

لنفترض **جدلًا** أن `&'a mut T` كان طرديًا (**Covariant**) في `T`، ولنتتبع الكارثة على `overwrite` أعلاه:
1. نعرّف `let mut global: &'static str = "خالد";` — نوعه المضمون للمترجم هو **`&'static str`**.
2. داخل الكتلة الداخلية نُنشئ `temp: String` بعمر قصير `'short`، فيكون نوع `&temp` هو **`&'short str`**.
3. لو كان `&mut T` طرديًا في `T`، لقبل المترجم تحويل `&mut global` من **`&mut &'static str`** إلى **`&mut &'short str`**.
4. تنفّذ `overwrite` السطر `*slot = &temp;` فتكتب عنوان `temp` المؤقت داخل `global`!
5. عند `}` تُحرَّر ذاكرة `temp` فورًا، ثم يقرأ `println!("{global}")` ذاكرةً محرّرة (**Use-After-Free** في Safe Rust!).

- **وماذا عن `'a` في `&'a mut T`؟** يظل `&'a mut T` **طرديًا (`Covariant`) في `'a`** نفسها؛ لأن تقصير مدة **الاستعارة نفسها** (إرجاع القفل مبكرًا) آمن دائمًا ولا يغيّر نوع القيمة المخزّنة `T`.

## جدول التباين لأنواع المستوى الأول وامتداده للمستويات التالية

| النوع | التباين مع `'a` | التباين مع `T` | السبب الهندسي |
| --- | --- | --- | --- |
| **`&'a T`** | **Covariant** | **Covariant** | وصول قراءة فقط؛ تقصير عمر القراءة آمن دائمًا |
| **`&'a mut T`** | **Covariant** | **Invariant** | تقصير مدة الاستعارة `'a` آمن، لكن الكتابة في `T` تفرض ثبات `T` |
| **`Vec<T>`** | — | **Covariant** | ملكية حصرية كاملة بلا مشاركة متغيرة متزامنة |
| **`fn(T) -> U`** | — | **Contravariant** في `T`، **Covariant** في `U` | المدخلات عكسية (تقبل أعمّ) والمخرجات طردية (تعيد أخصّ) |

> **امتداد للمستوى 2 و 7:** المبدأ نفسه يحكم `Box<T>` و `*const T` (طردية)، وأنواع التعديل الداخلي و `*mut T` (ثابتة في `T`)، وضبط التباين بـ `PhantomData<T>`؛ راجع [2.4](../level-02-domain-and-abstractions/04-smart-pointers-and-interior-mutability.md) و [2.6](../level-02-domain-and-abstractions/06-typestate-and-invariants.md) و [7.1](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md).

## القيود عالية الرتبة (`for<'a>` HRTBs) مع مؤشرات الدوال

عندما تأخذ دالة مؤشر دالة (`fn(&str) -> usize`) وتستدعيه على **متغير محلي تُنشئه بداخلها**، هناك فرق حاسم بين وضع `'a` على الدالة الخارجية وبين استخدام **`for<'a>`** (التكميم الكلي: «لكل مدة صلاحية `'a`»):

| التوقيع | من يختار المدة `'a`؟ | هل يمكن تمرير `&local` مُنشأ داخل الدالة؟ |
| --- | --- | --- |
| **`fn call_fixed<'a>(f: fn(&'a str) -> usize)`** | **المستدعي (Caller)** قبل دخول الدالة | **لا (`E0597`)** — لأن `local` يُحرَّر قبل انتهاء `'a` التي اختارها المستدعي |
| **`fn call_any(f: for<'a> fn(&'a str) -> usize)`** | **جسم الدالة (Callee)** عند كل استدعاء داخلي | **نعم** — لأن `f` مضمون أنه يعمل مع **أي** مدة `'a` مهما قصرت |

```rust
// for<'a> fn(&'a str) تعني: مؤشر دالة يقبل مرجعًا بأي مدة صلاحية 'a تختارها call_on_local
fn call_on_local(f: for<'a> fn(&'a str) -> usize) -> usize {
    let local = String::from("hrtb-local");
    f(&local) // ✅ call_on_local تختار 'a مساوية لعمر local الداخلي
}

fn byte_len(s: &str) -> usize {
    s.len()
}

let n = call_on_local(byte_len);
assert_eq!(n, 10);
println!("hrtb_len={n}");
// hrtb_len=10
```

### خطأ قريب (Near-Miss): `'a` مبكرة على الدالة بدل `for<'a>` (`E0597`)

الفرق بين تكميم مدة الصلاحية على رأس الدالة `fn call_fixed<'a>` وبين تكميمها داخل معامل الدالة `for<'a>` جوهري: في الحالة الأولى يختار **المستدعي الخارجي** مدة `'a`، فيستحيل أن يفي بها متغير محلي يُحرَّر قبل انتهاء الدالة. يوضّح المثال التالي هذا التعارض:

```rust
// ❌ المستدعي يختار 'a من الخارج، فلا يمكن ربطها بمتغير محلي يُحرَّر داخل الدالة
fn call_fixed<'a>(f: fn(&'a str) -> usize) -> usize {
    let local = String::from("temp");
    f(&local) // خطأ ترجمة E0597: `local` does not live long enough
}

fn byte_len(s: &str) -> usize {
    s.len()
}

println!("{}", call_fixed(byte_len));
```

**لماذا يفشل؟** وضع `<'a>` على `call_fixed` يُلزم `local` بأن يعيش بقدر أي `'a` يختارها المستدعي خارج `call_fixed`، وهو مستحيل لمتغير محلي. الحل هو نقل التكميم إلى معامل الدالة: `for<'a> fn(&'a str) -> usize` (ولاستخدام `for<'a>` مع الإغلاقات راجع [2.5 المكرّرات والإغلاقات](../level-02-domain-and-abstractions/05-iterators-and-closures.md)).

## حدس فحص الإسقاط (`Drop Check` / `dropck`) وترتيب `LIFO`

تُسقَط المتغيرات المحلية في Rust بترتيب **عكسي للإعلان (`LIFO`)** كما تعلّمنا في [1.3](03-memory-model-and-ownership.md). لذلك يفرض مدقق الاستعارة و **`dropck`** قاعدة ذهبية: **يجب أن يعيش المصدر المستعار أطول من أي مرجع أو قيمة قد تقرأه أثناء استخدامها أو هدمها**.

```text
ترتيب الإعلان والنطاق (LIFO عند الخروج `}`):
  ❌ غير آمن (E0597):                        ✅ آمن:
  let slot;                                  let data = String::from("secret");
  {                                          let slot = &data;
      let data = String::from("secret");     println!("{slot}");
      slot = &data;                          // يُسقَط slot أولًا ثم data (LIFO) ✅
  } // ◀── يُحرَّر data بينما slot ما زال حيًّا!
```

لاحظ كيف يلتقط المترجم هذا الترتيب الخطير فورًا وقت الترجمة:

```rust
// ❌ data تُحرَّر عند نهاية الكتلة الداخلية قبل استخدام slot!
let slot: &str;
{
    let data = String::from("secret");
    slot = &data; // خطأ ترجمة E0597: `data` does not live long enough
}
println!("{slot}");
```

**لماذا يفشل؟** لأن `data` يُحرَّر عند قوس إغلاق الكتلة الداخلية `}`، فتبقى `slot` مشيرةً لذاكرة محرّرة.

وتمتد هذه القاعدة نفسها عبر **`dropck`** إلى الهياكل التي تعرّف `Drop` مخصّصًا في المستويات اللاحقة؛ وتفاصيل `#[may_dangle]` و `PhantomData<T>` مشروحة في [7.1 المؤشرات الخام](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md) و [7.2 الترادف](../level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md).

## إعادة الاستعارة (`Reborrowing`: `&mut *r`) مقابل نقل `&mut T`

المرجع الحصري `&mut T` **لا يطبّق `Copy`** (لأن نسخه يصنع مرجعين تعديليين لنفس البيانات). إذن كيف نستطيع تمرير `r: &mut String` إلى دالة ثم استخدام `r` مرة أخرى؟

السر هو **إعادة الاستعارة التلقائية (`Implicit Reborrow`)**: عندما يرى المترجم نوعًا مرجعيًا صريحًا في الموضع المستقبِل — مثل معامل دالة `fn f(x: &mut String)` أو إعلان متغير بنوع صريح **`let r2: &mut String = r;`** — يحوّل تمرير `r` تلقائيًا إلى **`&mut *r`** (استعارة فرعية مؤقتة تعود بعدها `r` صالحة). أما عند غياب النوع المرجعي الصريح مثل **`let r2 = r;`**، فينقل المترجم ملكية `r` إلا إذا كتبت **`&mut *r`** صراحةً:

```rust
fn append_tag(buf: &mut String) {
    buf.push_str("-v1");
}

let mut text = String::from("release");
let r: &mut String = &mut text;

// 1) إعلان بنوع مرجعي صريح: إعادة استعارة تلقائية (&mut *r)
let r2: &mut String = r;
r2.push_str("-rc");

// 2) معامل ملموس (&mut String): إعادة استعارة تلقائية، فيبقى r حيًّا
append_tag(r);

// 3) إعادة استعارة صريحة (&mut *r) دون نوع صريح على اليسار
let r3 = &mut *r;
r3.push_str("-ok");
println!("final={r}");
// final=release-rc-v1-ok
```

### خطأ قريب (Near-Miss): نقل `&mut T` عند غياب النوع المرجعي الصريح (`E0382`)

إعادة الاستعارة التلقائية (`Implicit Reborrow`) لا تعمل إلا حين يرى المترجم نوعًا مرجعيًا صريحًا في الجهة المستقبِلة. فإذا أسندت مرجعًا حصريًا `r: &mut String` إلى متغير جديد بلا تصريح بالنوع، يُنقل المرجع نفسه وتفقد القدرة على استخدام `r` لاحقًا كما يظهر هنا:

```rust
// ❌ غياب النوع الصريح (&mut String) في `let moved = r;` ينقل r بدل إعادة استعارته!
let mut text = String::from("data");
let r: &mut String = &mut text;
let moved = r;    // نُقلت ملكية r هنا (Move)
moved.push_str("!");
println!("{r}");  // خطأ ترجمة E0382: borrow of moved value: `r`
```

**لماذا يفشل؟** لأن `let moved = r;` لا تحدّد نوعًا مرجعيًا صريحًا، فيعامل المترجم `r` كأي قيمة غير `Copy` وينقلها إلى `moved` (ويحدث الشيء نفسه عند تمرير `r` إلى دالة عامة `<T>` كما سنرى في [2.2 الأنواع العامة](../level-02-domain-and-abstractions/02-generics-and-trait-bounds.md)). الحل هو كتابة `let moved = &mut *r;` صراحةً.

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما معنى `'long: 'short`؟** تعني «`'long` تعيش على الأقل بقدر `'short`»؛ لذا `'static` نوع فرعي لكل مدة صلاحية.
- **قاعدة سريعة لحفظ التباين:** كل نوع **للقراءة فقط** يكون **Covariant**؛ وكل نوع يتيح **الكتابة/التعديل** على `T` (`&mut T`) يصبح **Invariant** في `T`؛ ومعاملات مؤشرات الدوال `fn(T)` هي الحالة القياسية لـ **Contravariant**.

## خطأ شائع

> **الخطأ:** كتابة `fn push<'a>(buf: &'a mut Vec<&'a str>, s: &'a str)` بمدة واحدة فتُجمّد `buf` طوال عمر `'a` بسبب ثبات `T = Vec<&'a str>` داخل `&'a mut T`!
> **التصحيح:** افصل مدة الاستعارة المتغيرة عن مدة البيانات بمدّتين: `fn push<'a, 'b>(buf: &'b mut Vec<&'a str>, s: &'a str)` (أو دع الاستنتاج التلقائي Elision يفصلها لك عبر `buf: &mut Vec<&'a str>`).

## توقّع النتيجة

هل يترجم الكود التالي بنجاح أم يرفضه مدقق الاستعارة؟ ولماذا؟

```rust
fn push_item<'a>(list: &mut Vec<&'a str>, item: &'a str) {
    list.push(item);
}

let mut items: Vec<&str> = Vec::new();
let label = String::from("ok");
push_item(&mut items, &label);
println!("len={}", items.len());
```

<details>
<summary>تحقق من توقعك</summary>

**ينجح ويطبع `len=1`**؛ لأن المترجم يستنتج تلقائيًا مدة صلاحية مستقلة للاستعارة المتغيرة (`&'b mut`) فتنتهي فور انتهاء `push_item`، وتبقى `items` متاحة للقراءة بعدها مع الحفاظ على ثبات `T = Vec<&'a str>`.

</details>

### تحقق ذاتي سريع

1. لماذا يكون `&'a mut T` طرديًا (`Covariant`) في `'a` لكنه ثابت (`Invariant`) في `T`؟
2. متى ينقل المترجم `r: &mut String` بدلًا من إعادة استعارته تلقائيًا؟

<details>
<summary>تحقق من إجاباتك</summary>

1. تقصير مدة الاستعارة `'a` (إرجاع القفل مبكرًا) آمن دائمًا، أما تقصير `T` فيسمح بالكتابة بمرجع قصير العمر داخل خانة يُفترض أنها `'static` (Use-After-Free).
2. عندما لا يفرض الموضع المستقبِل نوعًا مرجعيًا صريحًا (مثل `let moved = r;` أو معامل عام `T`)، فيتطلب الأمر كتابة `&mut *r` صراحةً.

</details>

## تحدي

اكتب `pick_longer_lived<'a, 'b: 'a>(x: &'b str, y: &'a str) -> &'a str` تعيد `x` إذا كان طولها أكبر من `y` وإلا `y`، واختبرها مع `&'static str` و `String` محلي.

<details>
<summary>الحل المقترح</summary>

```rust
fn pick_longer_lived<'a, 'b: 'a>(x: &'b str, y: &'a str) -> &'a str {
    if x.len() > y.len() { x } else { y }
}

let static_s: &'static str = "principal-rust";
let local_s = String::from("hi");
let chosen = pick_longer_lived(static_s, &local_s);
assert_eq!(chosen, "principal-rust");
println!("{chosen}");
// principal-rust
```

</details>

> **تطبيق عملي:** راجع التعايش بين الاستعارة المتغيرة والعروض المستعارة `'a` عبر المشاريع والمختبرات التالية:

- **المشاريع المرجعية:** [`examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/) ([`session.rs`](../examples/level-01-borrow-lab/src/session.rs)) و [`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/).
- **مختبر البدء:** [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/) (تحديات `push_ref` و `QueryCounter` و `parse_kv_records` و `split_borrow_add` و `reborrow_through_generic` و `measure_transformed_local`).

---

- **`Covariant`** (`&'a T`، `Vec<T>`): يسمح بتمرير مدة أطول (`'static`) مكان مدة أقصر (`'a`) لأن الوصول للقراءة أو الملكية الحصرية.
- **`Invariant`** (`&'a mut T` في `T`): يمنع تغيير عمر `T` لحماية المراجع من التلف عند الكتابة (Use-After-Free).
- **`Contravariant`** (`fn(T)` في `T`): مؤشر دالة يقبل مدة أعمّ (`&'a str`) يصلح حيث يُطلب عمر أطول (`&'static str`).
- استخدم **`for<'a>`** لتمرير مراجع محلية لمؤشر دالة، وتذكّر أن **`dropck`** وترتيب `LIFO` يمنعان بقاء مرجع معلّق، وأن **`&mut *r`** يعيد الاستعارة صراحةً عند غياب النوع المرجعي.

**المصادر:** [The Rustonomicon (Subtyping and Variance)](https://doc.rust-lang.org/nomicon/subtyping.html)، [The Rustonomicon (PhantomData)](https://doc.rust-lang.org/nomicon/phantom-data.html)، [The Rustonomicon (Drop Check & HRTBs)](https://doc.rust-lang.org/nomicon/dropck.html)، [The Rust Reference (Subtyping)](https://doc.rust-lang.org/reference/subtyping.html) | **السابق:** [1.7 أدوات اليوم الأول والتنقيح](07-day-one-tooling-and-debugging.md) | **التالي:** [2.1 الهياكل، التعدادات، والأنواع الجبرية](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md) | **الدليل:** [دليل المستوى](./README.md)
