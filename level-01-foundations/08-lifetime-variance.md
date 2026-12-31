# 1.8 التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping & Variance`)

**في Rust، لا يوجد وراثة فئات كائنية التوجه، لكن توجد علاقة «أكثر فائدةً من» بين مدد الصلاحية (`'static` يعيش أطول من أي `'a`)؛ ويحدّد التباين (`Variance`) متى يسمح المترجم بتقصير مدة صلاحية داخل نوعٍ مركّب دون فتح ثغرة مؤشّر معلّق.**

**خريطة الدرس:** نبدأ بالتباين الطردي (`Covariant`) والعكسي (`Contravariant`) مع مؤشرات الدوال، ثم نبرهن لماذا يظل `&'a mut T` ثابتًا (`Invariant`) في `T`، ثم نتعلّم القيود عالية الرتبة (`for<'a>`) وإعادة الاستعارة الصريحة (`&mut *r`). ونختم بقسم متقدم اختياري حول فحص الإسقاط (`dropck`) وامتداد التباين إلى المستوى 2 و7.

---

## مثال عملي: التباين الطردي (`Covariant`) والعكسي (`Contravariant`)

**المشكلة في جملة:** كيف يحدّد المترجم متى يسمح بتقصير مدة صلاحية `&'static str` إلى `&'a str` في القراءة أو بتعميم مؤشّر الدالة `fn(&str)` دون فتح ثغرة مؤشّر معلّق؟

**تشبيه حسي واضح:**
- **طردي (`Covariant`):** مثل متجر يسلّمك سلعةً صالحةً لسنة (`'static`) حين تطلب سلعةً صالحةً ليوم (`'a`) — دائمًا آمن في القراءة فقط (`&'a T`).
- **عكسي (`Contravariant`):** مثل طبيب يعالج كل الأعمار (`fn(&'a str)`) فيصلح حيث يُطلب طبيب يعالج فئةً أضيق فقط (`fn(&'static str)`).
- **أين ينكسر التشبيه؟** التباين في Rust يقتصر على مدد الصلاحية لضمان سلامة الذاكرة وقت الترجمة فقط.

**كود قصير (التباين الطردي في `&'a T` والعكسي في `fn(&str)`):**

```rust
fn print_two<'a>(first: &'a str, second: &'a str) {
    println!("{first} | {second}");
    // Rust | Variance
}

let local = String::from("Variance");
print_two("Rust", &local); // تقصير &'static str إلى &'a str (طردي)
```

تقبل `print_two` النص الثابت `"Rust"` مع `&local` لأن `&'a T` طردي في `'a` فيُقصَّر `'static` بأمان، ويبقى كلا المرجعين صالحَين للقراءة فقط طوال الاستدعاء دون أي تعديل.

أما مؤشّرات الدوال فتسلك اتجاهًا **عكسيًا (`Contravariant`)** في مدخلاتها: الدالة التي تقبل أي مرجع `&'a str` يمكن تمريرها حيث يُطلَب مرجع `&'static str` فقط:

```rust
fn use_with_static<'a>(general_fn: fn(&'a str)) {
    let static_fn: fn(&'static str) = general_fn; // تباين عكسي: تقبل أعمّ وتُستدعى بـ 'static
    static_fn("ثابت");
}

fn show(text: &str) {
    println!("قبول عام: {text}");
    // قبول عام: ثابت
}

use_with_static(show);
```

تمرّر `use_with_static(show)` الدالة العامة `show` التي تقبل أي `&'a str`، فيُحوَّل `general_fn: fn(&'a str)` عكسيًا إلى `static_fn: fn(&'static str)` وتُستدعى `static_fn("ثابت")` بنجاح.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `push_ref` و`reborrow_and_append` و`measure_transformed_local` في [`ex-01-ownership`](../exercises/ex-01-ownership/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`.

---

## 1. لماذا `&'a mut T` ثابت (`Invariant`) في `T`؟

**المشكلة في جملة:** إذا كان تقصير `&'static str` إلى `&'a str` آمنًا في القراءة، فلماذا يرفض المترجم الشيء نفسه عندما يكون المرجع قابلًا للتعديل (`&mut &'static str`)؟

**تشبيه حسي واضح:** تخيّل خزانةً مكتوبًا عليها «يُحفظ فيها الذهب فقط (`'static`)». إذا سمحتَ لشخص بمعاملتها كخزانة «أي شيء مؤقت (`'a`)»، فسيضع فيها ورقةً مؤقتةً ثم يحرقها، وعندما يعود المالك باحثًا عن الذهب يجد رمادًا! لذلك كل نوع يتيح **الكتابة** على `T` يكون **ثابتًا (`Invariant`)** في `T` (لكن `&'a mut T` يظل طرديًا في `'a` لأن إرجاع القفل مبكرًا آمن).

### خطأ قريب (Near-Miss): ثبات `&'a mut T` في `T` (`E0597`)

يرفض المترجم تقصير النوع الداخلي `T` خلف مرجع تعديل `&mut T` لحماية المراجع طويلة العمر من التلف:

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

**لماذا يفشل؟** يعيش `global` طوال البرنامج (`&'static str`) بينما يعيش `temp` داخل الكتلة الداخلية فقط؛ ولو سمح المترجم بتقصير `&mut &'static str` إلى `&mut &'short str` لكتبت `overwrite` عنوان `temp` داخل `global`، وعند خروج `temp` تصبح `global` مؤشّرًا معلّقًا (**Use-After-Free**)، لذلك يرفضه المترجم فورًا بـ `E0597`.

يُلخّص الجدول التالي قواعد التباين الأربعة التي ستحتاجها عند تصميم المراجع والدوال في Rust:

| النوع | التباين مع `'a` | التباين مع `T` | السبب الهندسي |
| --- | --- | --- | --- |
| **`&'a T`** | **طردي (`Covariant`)** | **طردي (`Covariant`)** | وصول قراءة فقط؛ تقصير عمر القراءة آمن |
| **`&'a mut T`** | **طردي (`Covariant`)** | **ثابت (`Invariant`)** | تقصير مدة الاستعارة `'a` آمن، لكن الكتابة تفرض ثبات `T` |
| **`Vec<T>`** | — | **طردي (`Covariant`)** | ملكية حصرية كاملة بلا مشاركة متغيرة متزامنة |
| **`fn(T) -> U`** | — | **عكسي (`Contravariant`)** في `T`، **طردي (`Covariant`)** في `U` | المدخلات عكسية والمخرجات طردية |

---

## 2. القيود عالية الرتبة (`for<'a>`) مع مؤشرات الدوال

**المشكلة في جملة:** كيف نمرّر مؤشّر دالة إلى دالة ستستدعيه على **متغير محلي تُنشئه بداخلها** عندما يفشل `<'a>` الخارجي لأن المستدعي هو من يختار `'a`؟

**تشبيه حسي واضح:** `fn call_fixed<'a>` مثل عقد يشترط أن تناسب الأداة مقاسًا حدّده العميل من الخارج (فلا تناسب قطعةً صُنعت داخل الورشة). أما **`for<'a> fn(&'a str)`** فتعني «أداة تناسب **أي** مقاس `'a` تختاره الورشة وقت الاستدعاء».

**كود قصير:**

```rust
fn call_on_local(callback: for<'a> fn(&'a str) -> usize) -> usize {
    let local = String::from("hrtb-local");
    callback(&local) // ✅ تختار الدالة 'a مساوية لعمر local الداخلي
}

fn byte_len(text: &str) -> usize {
    text.len()
}

let count = call_on_local(byte_len);
println!("hrtb_len={count}");
// hrtb_len=10
```

يضمن التكميم الكلي `for<'a>` أن `callback` تعمل مع أي مدة صلاحية مهما قصرت، فتستدعي `call_on_local` الدالة `callback` على `&local` بأمان وتُعيد الطول `10`.

### خطأ قريب (Near-Miss): `'a` مبكرة على الدالة بدل `for<'a>` (`E0597`)

عند وضع `<'a>` على الدالة الخارجية يختارها المستدعي من الخارج، فيستحيل ربطها بمتغير محلي يُحرَّر داخل الدالة:

```rust
// ❌ المستدعي يختار 'a من الخارج، فلا يمكن ربطها بمتغير محلي يُحرَّر داخل الدالة
fn call_fixed<'a>(callback: fn(&'a str) -> usize) -> usize {
    let local = String::from("temp");
    callback(&local) // خطأ ترجمة E0597: `local` does not live long enough
}
fn byte_len(text: &str) -> usize {
    text.len()
}
println!("{}", call_fixed(byte_len));
```

**لماذا يفشل؟** المستدعي الخارجي يختار `'a` فتعيش أطول من `local`؛ الحل هو نقل التكميم إلى معامل الدالة: `for<'a> fn(&'a str) -> usize`.

---

## 3. إعادة الاستعارة الصريحة (`&mut *r`) مقابل نقل `&mut T`

**المشكلة في جملة:** المرجع الحصري `&mut T` لا يطبّق `Copy`؛ فإذا أسندت `let r2 = r;` دون تحديد النوع، ينتقل `r` ويُبطَل بدل إعادة استعارته مؤقتًا!

**تشبيه حسي واضح:** عندما تسلّم مفتاح الغرفة لمساعدٍ في موضعٍ يُصرح فيه بنوع المرجع (`fn f(x: &mut String)` أو `let r2: &mut String = r;`)، يفهم المترجم أنك تعيره مؤقتًا (`&mut *r`) وتسترده بعده. أما عند غياب التصريح بالنوع (`let r2 = r;`) فيعدّها المترجم تسليمًا نهائيًا (نقل ملكية) ما لم تكتب `&mut *r` صراحةً.

**كود قصير:**

```rust
fn append_tag(buf: &mut String) {
    buf.push_str("-v1");
}

let mut text = String::from("release");
let text_ref: &mut String = &mut text;

let r2: &mut String = text_ref; // إعادة استعارة تلقائية لوجود نوع مرجعي صريح
r2.push_str("-rc");
append_tag(text_ref);           // إعادة استعارة تلقائية لمعامل ملموس

let r3 = &mut *text_ref;        // إعادة استعارة صريحة عند غياب النوع على اليسار
r3.push_str("-ok");
println!("final={text_ref}");
// final=release-rc-v1-ok
```

في `r2` و`append_tag(text_ref)` يدرج المترجم `&mut *text_ref` تلقائيًا لوجود نوع مرجعي صريح فيبقى `text_ref` صالحًا، أما في `r3` فكتبنا `&mut *text_ref` صراحةً لأن اليسار بلا نوع مرجعي، فبقي `text_ref` متاحًا للطباعة في السطر الأخير.

### خطأ قريب (Near-Miss): نقل `&mut T` عند غياب النوع المرجعي الصريح (`E0382`)

إسناد `text_ref: &mut String` إلى متغير جديد دون تصريح بنوع مرجعي ينقل `text_ref` بدل إعادة استعارته:

```rust
// ❌ غياب النوع الصريح (&mut String) في `let moved = text_ref;` ينقل text_ref بدل إعادة استعارته!
let mut text = String::from("data");
let text_ref: &mut String = &mut text;
let moved = text_ref;    // نُقلت ملكية text_ref هنا (Move)
moved.push_str("!");
println!("{text_ref}");  // خطأ ترجمة E0382: borrow of moved value: `text_ref`
```

**لماذا يفشل؟** لأن `let moved = text_ref;` لا تفرض نوعًا مرجعيًا، فينقل المترجم `text_ref` كأي قيمة غير `Copy`؛ الحل هو `let moved = &mut *text_ref;`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة سريعة لحفظ التباين:** كل نوع **للقراءة فقط** (`&'a T`) يكون **طرديًا (`Covariant`)**؛ وكل نوع يتيح **الكتابة** على `T` (`&'a mut T`) يصبح **ثابتًا (`Invariant`)** في `T`؛ ومعاملات مؤشرات الدوال `fn(T)` هي الحالة القياسية للتباين **العكسي (`Contravariant`)**.
- **متى يمتد هذا المبدأ؟** ينطبق المنطق نفسه على `Box<T>` و`UnsafeCell<T>` و`PhantomData<T>` والمؤشرات الخام في [2.4](../level-02-domain-and-abstractions/04-smart-pointers-and-interior-mutability.md) و[2.6](../level-02-domain-and-abstractions/06-typestate-and-invariants.md) و[7.1](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md).

---

## قسم متقدم يمكن تخطيه: فحص الإسقاط (`Drop Check` / `dropck`) وترتيب آخر داخل أول خارج (`LIFO`)

> يمكنك تخطي هذا القسم في المرور الأول والعودة إليه عند دراسة الهياكل وتخصيص الهدم في المستوى 2 والمستوى 7.

تُسقَط المتغيرات المحلية في Rust بترتيب عكسي — آخر ما دخل يخرج أولًا (**`LIFO`** — *Last-In, First-Out*) — لذلك يفحص المترجم عبر **فحص الإسقاط (`dropck`)** أن كل مرجعٍ مخزَّنٍ داخل قيمةٍ يظل صالحًا حتى لحظة إسقاط تلك القيمة نفسها. إذا أُنشئ وعاءٌ في نطاقٍ خارجي ثم خُزِّن فيه مرجعٌ لقيمةٍ تُسقَط قبله، يرفض المترجم الشيفرة فورًا لمنع بقاء مرجعٍ معلّق:

```rust
// ❌ `local` يُسقَط عند نهاية النطاق الداخلي قبل `holder` بترتيب LIFO!
let mut holder: Vec<&str> = Vec::new();
{
    let local = String::from("secret");
    holder.push(&local); // خطأ ترجمة E0597: `local` does not live long enough
}
println!("count={}", holder.len());
```

**لماذا يفشل؟** عُرّف `holder` قبل `local` وفي نطاقٍ أوسع منه، فتُسقَط `local` أولًا عند نهاية الكتلة الداخلية بينما يظل `holder` حيًا ويحتفظ بمرجعٍ إليها، فيرفضه مدقق الاستعارة وفحص الإسقاط بالخطأ **`E0597`**.

وعندما ننتقل لاحقًا إلى بناء أنواعٍ مخصّصةٍ تنفّذ شيفرة تنظيفٍ عند الإسقاط، يفترض `dropck` أن شيفرة التنظيف قد تقرأ المراجع المخزّنة، فيشترط بقاء المصدر المستعار حيًا طوال عملية الإسقاط (تفاصيل الهياكل والأنواع المخصّصة في المستوى 2، وتفاصيل `#[may_dangle]` و`PhantomData` في [7.1](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md) و[7.2](../level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md)).

---

## خطأ شائع

> **الخطأ:** كتابة `fn push<'a>(buf: &'a mut Vec<&'a str>, s: &'a str)` بمدة واحدة فتُجمّد `buf` طوال عمر `'a` بسبب ثبات `T = Vec<&'a str>` داخل `&'a mut T`!
> **التصحيح:** افصل مدة الاستعارة المتغيرة عن مدة البيانات بمدّتين (`&'b mut Vec<&'a str>`) أو اترك الاستنتاج التلقائي يفصلها عبر `buf: &mut Vec<&'a str>`.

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

**ينجح ويطبع `len=1`**؛ لأن الاستنتاج التلقائي يمنح الاستعارة المتغيرة مدةً مستقلةً `&'b mut` تنتهي فور عودة `push_item`.

</details>

### تحقق ذاتي سريع

1. لماذا يكون `&'a mut T` طرديًا (`Covariant`) في `'a` لكنه ثابت (`Invariant`) في `T`؟
2. متى ينقل المترجم `r: &mut String` بدلًا من إعادة استعارته تلقائيًا؟

<details>
<summary>تحقق من إجاباتك</summary>

1. تقصير مدة الاستعارة `'a` آمن دائمًا، أما تقصير `T` فيسمح بالكتابة بمرجع قصير العمر داخل خانة يُفترض أنها `'static`.
2. عندما لا يفرض الموضع المستقبِل نوعًا مرجعيًا صريحًا (مثل `let moved = r;`)، فيلزم كتابة `&mut *r` صراحةً.

</details>

## تحدي

اكتب `pick_longer_lived<'a, 'b: 'a>(x: &'b str, y: &'a str) -> &'a str` تعيد `x` إذا كان طولها أكبر من `y` وإلا `y`، واختبرها مع `&'static str` و`String` محلي.

<details>
<summary>الحل المقترح</summary>

```rust
fn pick_longer_lived<'a, 'b: 'a>(longer: &'b str, shorter: &'a str) -> &'a str {
    if longer.len() > shorter.len() {
        longer
    } else {
        shorter
    }
}

let static_s: &'static str = "principal-rust";
let local_s = String::from("hi");
let chosen = pick_longer_lived(static_s, &local_s);
println!("{chosen}");
// principal-rust
```

يضمن القيد `'b: 'a` أن مدة `longer` تعيش على الأقل بقدر مدة `shorter`، مما يسمح بتقصير `&'b str` إلى `&'a str` طرديًا (`Covariant`) واختيار `principal-rust` بأمان.

</details>

> **تطبيق عملي:** راجع الأمثلة والمختبرات في [`examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/) ([`session.rs`](../examples/level-01-borrow-lab/src/session.rs) — `AuditSession` و`AuditMetrics`)، و[`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/)، ومختبر البدء [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/).

---

- **`Covariant`** (`&'a T`، `Vec<T>`): يسمح بتمرير مدة أطول (`'static`) مكان مدة أقصر (`'a`).
- **`Invariant`** (`&'a mut T` في `T`): يمنع تغيير عمر `T` لحماية المراجع من الكتابة بقيم مؤقتة (Use-After-Free).
- **`Contravariant`** (`fn(T)` في `T`): مؤشر دالة يقبل مدة أعمّ يصلح حيث يُطلب `'static`.
- استخدم `for<'a>` لتمرير مراجع محلية لمؤشر دالة، و`&mut *r` لإعادة الاستعارة صراحةً عند غياب النوع المرجعي.

**المصادر:** [The Rustonomicon (Subtyping and Variance)](https://doc.rust-lang.org/nomicon/subtyping.html)، [The Rustonomicon (PhantomData)](https://doc.rust-lang.org/nomicon/phantom-data.html)، [The Rustonomicon (Drop Check & HRTBs)](https://doc.rust-lang.org/nomicon/dropck.html)، [The Rust Reference (Subtyping)](https://doc.rust-lang.org/reference/subtyping.html) | **السابق:** [1.7 أدوات اليوم الأول والتنقيح](07-day-one-tooling-and-debugging.md) | **التالي:** [2.1 الهياكل، التعدادات، والأنواع الجبرية](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md) | **الدليل:** [دليل المستوى](./README.md)
