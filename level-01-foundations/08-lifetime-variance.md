# 1.8 التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping, Variance & Reborrowing`)

التوريث الفرعي (**Subtyping**) في Rust لا يعتمد على وراثة الفئات كما في اللغات كائنية التوجه، بل ينطبق على **مدد الصلاحية** فقط (`'static <: 'a` أي `'static` نوع فرعي لكل مدة `'a` لأنها تعيش على الأقل بقدرها)؛ ويحدّد **التباين (Variance)** متى يسمح المترجم بتمرير نوع فرعي مكان نوع أعمّ دون فتح ثغرة مؤشّر معلّق (**Dangling Pointer**).

**خريطة الدرس:** نبدأ بالتمهيد ومثال التباين الطردي والعكسي، ثم نبرهن لماذا يظل `&'a mut T` ثابتًا في `T`، ونعرض جدول التباين الكامل وضبطه عبر `PhantomData<T>`، ونختم بـ `for<'a>` وحدس فحص الإسقاط (`dropck`).

## تمهيد ذاتي: مفاتيح الصياغة اللازمة لفهم التباين و`PhantomData` و`dropck`

يبني هذا الدرس مباشرةً على الملكية و`Drop` من [1.3](03-memory-model-and-ownership.md) والاستعارة من [1.4](04-borrowing-and-slices.md) ومدد الصلاحية و`for<'a>` من [1.5](05-lifetimes.md)؛ ولإتقان كل مثال هنا دون أي اعتماد على مستويات لاحقة، ثبّت هذه المفاتيح الأربعة أولًا:

| الصياغة / النوع | المعنى من المبادئ الأولى | أين يظهر في هذا الدرس؟ |
| --- | --- | --- |
| **مؤشّر الدالة `fn(...)` مقابل سمة الإغلاق `Fn(...)`** | `fn(&str)` (بحرف صغير) نوع ملموس بحجم مؤشر واحد يشير لدالة عادية بلا حالة مُلتقطة؛ بخلاف السمة `Fn(&str)` (من 1.5) التي تشمل الإغلاقات ذات الحالة. | إثبات التباين العكسي (`Contravariant`) و `for<'a> fn(&'a str)` |
| **التعديل الداخلي (`UnsafeCell<T>`، `Cell<T>`، `RefCell<T>`)** | `UnsafeCell<T>` هي اللبنة الوحيدة في Rust التي تسمح بتعديل قيمة خلف مرجع قراءة `&T`، وتُبنى فوقها `Cell<T>` و`RefCell<T>` (تحقق قواعد الاستعارة وقت التشغيل)؛ لذا تفرض جميعها الثبات (`Invariant`) في `T`. | جدول التباين الكامل وقواعد الحماية من Use-After-Free |
| **المؤشرات الخام (`*const T` / `*mut T` / `&raw const`) و `PhantomData<T>`** | المؤشر الخام يحمل عنوان ذاكرة بلا تتبّع تلقائي لعمر المرجع، وتُنشئه `&raw const x` بأمان دون `unsafe` طالما لا نفكّ مرجعيته. أما **`PhantomData<T>`** فنوع صفري الحجم (**`ZST`: 0 بايت**) نضعه كحقل في `struct` عندما لا تخزّن الحقول `T` أو `'a` مباشرةً (إذ يرفض المترجم المعاملات غير المستخدمة)، لنحدّد للمترجم التباين وملكية `Drop`. | وصفات `PhantomData` ومثال `BadIterMut` مقابل `SafeIterMut` |
| **تذكير بـ `impl Drop` (1.3) و `'_` (1.5)** | `impl Drop for Inspector<'_>` تعرّف الشيفرة التي تُنفَّذ تلقائيًا عند خروج القيمة من النطاق (بترتيب `LIFO` للمحليات)، والعمر المجهول `'_` يوضح وجود استعارة دون الحاجة لتسميتها هنا. | قسم فحص الإسقاط (`dropck`) |

## مثال عملي: التباين الطردي (`Covariant`) والعكسي (`Contravariant`)

### 1. التباين الطردي (`Covariant`) في `&'a T`

المرجع للقراءة `&'a T` متباين طرديًا مع `'a`: لأن `'static` تعيش على الأقل بقدر أي مدة `'a`، يسمح المترجم بتقصير `&'static str` إلى `&'a str` تلقائيًا دون أي تحويل يدوي:

```rust
fn print_two<'a>(a: &'a str, b: &'a str) {
    println!("{a} | {b}");
}

fn main() {
    let global: &'static str = "Rust";
    let local = String::from("Variance");
    print_two(global, &local); // تقصير عمر global إلى عمر local بأمان
}
```

### 2. التباين العكسي (`Contravariant`) في معاملات مؤشر الدالة `fn(&'a str)`

معاملات مؤشر الدالة `fn(T)` متباينة **عكسيًا** مع `T`: بوجود `'a` ثابتة من الخارج (ليست `for<'a>`)، فإن دالةً تقبل مرجعًا بعمر قصير `fn(&'a str)` يمكن تمريرها حيث يُطلب `fn(&'static str)` لأنها تقبل أي عمر بما فيه `'static`:

```rust
fn demonstrate_contravariance<'a>(g: fn(&'a str)) {
    let h: fn(&'static str) = g; // ✅ تباين عكسي صافٍ: g ليست for<'a>!
    h("ثابت عالمي");
}

fn accept_any(s: &str) {
    println!("قبول عام: {s}");
}

fn main() {
    let g: fn(&str) = accept_any;
    demonstrate_contravariance(g);
}
```

### تفكيك صياغة Rust من المبادئ الأولى (`fn(&'static str)`، `&mut &'a str`، و `PhantomData<fn(T) -> T>`)

- **`fn demonstrate_contravariance<'a>(g: fn(&'a str))`:** النوع **`fn(...)`** (بأحرف صغيرة) هو **مؤشّر دالة** خالٍ من الحالة (بعكس سمة الإغلاق `Fn(...)`)؛ وهنا `'a` مدة ثابتة يختارها المستدعي (ليست `for<'a>`)، وبما أن `'static <: 'a` ومعاملات الدوال متباينة عكسيًا (`Contravariant`)، يسمح المترجم بتحويل `g: fn(&'a str)` إلى `h: fn(&'static str)` بتباين عكسي صافٍ. *(لو كتبنا `let f: fn(&'static str) = accept_any;` مباشرةً لنجح ذلك عبر تخصيص `for<'a>` لا عبر التباين العكسي وحده).*
- **`fn overwrite<'a>(slot: &mut &'a str, val: &'a str)`:** مرجعان متداخلان: الخارجي `&mut` (متباين طرديًا مع عمر الاستعارة)، والداخلي `&'a str` في موضع `T` داخل `&mut T` — وبما أن `&mut T` **ثابت (`Invariant`)** في `T`، يمنع المترجم تقصير `&mut &'static str` إلى `&mut &'a str`.
- **`&'b mut Vec<&'a str>` (فصل عمر الاستعارة عن عمر العناصر):** وضع عمرين منفصلين `'b` و `'a` يضمن عدم توحيد عمر `Vec` مع عمر العناصر المخزّنة داخله، لأن `&'b mut T` ثابت في `T = Vec<&'a str>`.
- **`_marker: PhantomData<&'a T>` و `PhantomData<fn(T) -> T>`:** نوع صفري الحجم (`0` بايت) لا يستهلك ذاكرة وقت التشغيل؛ يُدرَج كحقل لتلقين المترجم قواعد التباين (طردي لـ `&'a T` وثابت لـ `fn(T) -> T`) و Drop Check للأنواع العامة.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `push_ref` (`&'b mut Vec<&'a str>`) و `reborrow_through_generic` (إعادة الاستعارة الصريحة `&mut *r` في دالة عامة) و `measure_transformed_local` (`for<'a>` HRTB) و `split_borrow_add` (تقسيم الاستعارات المتغيرة دون `unsafe`) في [`ex-01-ownership`](../exercises/ex-01-ownership/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`.

### خطأ قريب (Near-Miss): ثبات `&'a mut T` في `T`

```rust
// ❌ &'a mut T ثابت (Invariant) في T: يمنع تمرير &mut &'static str مكان &mut &'a str!
fn overwrite<'a>(slot: &mut &'a str, val: &'a str) {
    *slot = val;
}

fn main() {
    let mut global: &'static str = "خالد";
    {
        let temp = String::from("مؤقت");
        overwrite(&mut global, &temp); // E0597: `temp` does not live long enough
    }
    println!("{global}");
}
```

**لماذا يفشل؟** لو كان `&mut T` متباينًا طرديًا في `T`، لسمح بكتابة `&temp` المؤقت داخل `global`، وعند خروج `temp` يصبح `global` مرجعًا معلّقًا (**Use-After-Free**)! لذلك جعلت Rust النوع `&'a mut T` **ثابتًا (`Invariant`)** في `T`.

## التوريث الفرعي (`Subtyping`) والتباين من المبادئ الأولى

نكتب **`T <: U`** (تُقرأ: `T` نوع فرعي من `U`) عندما يكون `T` **على الأقل بفائدة `U`**، أي يمكن تمرير `T` بأمان في كل موضع يتوقع `U`. في Rust:
- إذا كانت **`'long: 'short`** (`'long` تعيش على الأقل بقدر `'short`)، فإن **`'long <: 'short`**، وبالتالي **`'static <: 'a`** لكل مدة `'a`.
- **التباين (Variance)** خاصية لمُنشئ النوع `F<T>` تحدّد كيف تنتقل علاقة `T <: U` عبر `F`:

| نوع التباين | القاعدة الرياضية (بافتراض `T <: U`) | المعنى العملي | المثال الأشهر |
| --- | --- | --- | --- |
| **طردي (`Covariant`)** | `F<T> <: F<U>` (نفس الاتجاه) | يمكنك **تقصير** مدة الصلاحية (`&'static T` ← `&'a T`) | `&'a T`، `Box<T>`، `Vec<T>`، `fn() -> T`، `*const T` |
| **ثابت (`Invariant`)** | لا علاقة بين `F<T>` و `F<U>` | يجب **تطابق المدّة تمامًا**؛ ممنوع التقصير وممنوع التطويل | `&'a mut T` في **`T`**، `UnsafeCell<T>`، `Cell<T>`، `RefCell<T>`، `*mut T` |
| **عكسي (`Contravariant`)** | `F<U> <: F<T>` (**عكس** الاتجاه) | دالة تقبل مدة أعمّ/أقصر (`&'a str`) أصلح من دالة تشترط `'static` | `fn(T)` في معامل الدالة **`T`** |

> **تشبيه وحدوده:** تخيّل **Covariant** كـ «متجر يبيع سلعًا صالحة لسنة مكان طلبك لسلعة صالحة ليوم» (المشتري رابح)، و**Contravariant** كـ «طبيب يعالج كل الأعمار مكان طلبك لطبيب يعالج كبار السن فقط» (المستفيد رابح)، أما **Invariant** فـ «حساب بنكي مشترك للإيداع والسحب معًا»: أي تخفيف في شروط الإيداع يفسد ضمانات السحب. **أين ينكسر التشبيه؟** التباين في Rust لا يتعلق بالوراثة السلوكية (OOP)، بل يقتصر على مدد الصلاحية لضمان سلامة الذاكرة وقت الترجمة.

## البرهان الدقيق: لماذا يجب أن يكون `&'a mut T` ثابتًا (`Invariant`) في `T`؟

لنفترض **جدلًا** أن `&'a mut T` كان متباينًا طرديًا (**Covariant**) في `T`، ولنتتبع الكارثة خطوة بخطوة على الكود أعلاه (`overwrite`):

1. نعرّف متغيرًا `let mut global: &'static str = "خالد";` — نوعه المضمون للمترجم هو **`&'static str`** (صالح طوال البرنامج).
2. داخل الكتلة الداخلية نُنشئ `temp: String` بعمر قصير `'short`، فيكون نوع `&temp` هو **`&'short str`**.
3. لو كان `&mut T` طرديًا في `T`، ولأن `'static <: 'short` (إذن `&'static str <: &'short str`)، لقبل المترجم تحويل `&mut global` من **`&mut &'static str`** إلى **`&mut &'short str`**.
4. تستدعي `overwrite` العملية `*slot = &temp;` فتكتب عنوان الذاكرة المؤقتة لـ `temp` داخل `global`!
5. نخرج من الكتلة الداخلية عند `}` ← يُستدعى `drop(temp)` وتُحرّر ذاكرة `"مؤقت"` على الـ Heap فورًا.
6. في السطر التالي `println!("{global}")`، يعتقد المترجم أن `global` ما زال من النوع الآمن **`&'static str`**، فيقرأ ذاكرة محرّرة (**Use-After-Free** في Rust آمنة بلا أي `unsafe`!).

- **النتيجة البرهانية:** لأن `&'a mut T` يتيح **القراءة والكتابة معًا** (إخراج `T` وإدخال `T`)، فلو كان طرديًا لأفسد الكتابة، ولو كان عكسيًا لأفسد القراءة؛ لذا الحل السليم الوحيد هو أن يكون **`Invariant` في `T`**.
- **وماذا عن `'a` في `&'a mut T`؟** `&'a mut T` يظل **طرديًا (`Covariant`) في `'a`** نفسها؛ لأن تقصير مدة **الاستعارة نفسها** (إرجاع القفل مبكرًا) آمن دائمًا ولا يغيّر نوع القيمة المخزّنة `T`.

## جدول التباين الكامل لأنواع Rust الأساسية

| النوع | التباين مع `'a` | التباين مع `T` | السبب الهندسي |
| --- | --- | --- | --- |
| **`&'a T`** | **Covariant** | **Covariant** | وصول قراءة فقط؛ تقصير عمر القراءة آمن دائمًا |
| **`&'a mut T`** | **Covariant** | **Invariant** | تقصير مدة الاستعارة `'a` آمن، لكن الكتابة في `T` تفرض ثبات `T` |
| **`Box<T>` / `Vec<T>`** | — | **Covariant** | ملكية حصرية كاملة بلا مشاركة متغيرة متزامنة |
| **`fn(T) -> U`** | — | **Contravariant** في `T`، **Covariant** في `U` | المدخلات عكسية (تقبل أعمّ) والمخرجات طردية (تعيد أخصّ) |
| **`UnsafeCell<T>`** | — | **Invariant** | الأساس الوحيد للتعديل الداخلي في Rust؛ أي تباين فيه يكسر السلامة |
| **`Cell<T>` / `RefCell<T>`** | — | **Invariant** | مبنيان فوق `UnsafeCell<T>` فيرثان ثباته في `T` |
| **`*const T`** | — | **Covariant** | مؤشر خام للقراءة فقط (كـ `&T` دون ضمان مدة صلاحية) |
| **`*mut T`** | — | **Invariant** | مؤشر خام للقراءة والكتابة (كـ `&mut T` في `T`) |

### مثال عملي على `RefCell<T>` (التعديل الداخلي وفحص الاستعارة وقت التشغيل)

تُبنى **`RefCell<T>`** فوق `UnsafeCell<T>` لتمكين تعديل قيمة داخل هيكل خلف مرجع قراءة `&self` (وهذا سبب ثباتها `Invariant` في `T`). ولأنها تنقل فحص «قراء متعددون أو كاتب واحد» من وقت الترجمة إلى **وقت التشغيل**، احصر كل استعارة `.borrow()` أو `.borrow_mut()` داخل نطاق قصير `{ ... }` أو أسقطها قبل أخذ استعارة متعارضة وإلا أطلقت `panic!` بخطأ `BorrowMutError`:

```rust
use std::cell::RefCell;

struct QueryLog {
    entries: RefCell<Vec<String>>,
}

impl QueryLog {
    fn new() -> Self {
        Self { entries: RefCell::new(Vec::new()) }
    }

    fn record(&self, msg: &str) {
        // تعديل داخلي عبر `&self` مع نطاق استعارة قصير ينتهي فور نهاية الدالة
        self.entries.borrow_mut().push(msg.to_string());
    }

    fn count(&self) -> usize {
        self.entries.borrow().len()
    }
}

fn main() {
    let log = QueryLog::new();
    log.record("SELECT 1");
    {
        // نطاق قصير لـ borrow() ينتهي عند `}` قبل استدعاء record() الذي يطلب borrow_mut()
        let snapshot = log.entries.borrow();
        assert_eq!(snapshot[0], "SELECT 1");
    }
    log.record("SELECT 2");
    assert_eq!(log.count(), 2);
    println!("queries={}", log.count());
}
```

## التحكم في التباين عبر `PhantomData<T>` (وصفات Rustonomicon)

عندما تبني هيكلًا عامًا لا يخزّن `T` أو `'a` مباشرةً في حقوله (مثل مؤشر خام أو معرّف نوعي `TypedId<T>` أو مكرّر صفري النسخ)، يحدّد `PhantomData<...>` التباين (وقواعد `Send`/`Sync` و Drop Check) بحجم **صفر بايت (ZST)**:

| الوصفة (`PhantomData`) | التباين مع `'a` | التباين مع `T` | متى تختارها؟ |
| --- | --- | --- | --- |
| **`PhantomData<T>`** | — | **Covariant** (يمتلك `T` لـ Drop Check) | هيكل يمتلك `T` منطقيًا (مثل `Vec<T>` مخصّص) |
| **`PhantomData<&'a T>`** | **Covariant** | **Covariant** | استعارة قراءة منطقية بعمر `'a` |
| **`PhantomData<&'a mut T>`** | **Covariant** | **Invariant** | استعارة تعديل منطقية بعمر `'a` |
| **`PhantomData<fn(T)>`** | — | **Contravariant** | مستهلِك منطقي لـ `T` دون امتلاكه (`Send + Sync` دائمًا) |
| **`PhantomData<fn() -> T>`** | — | **Covariant** | منتِج/وسم منطقي لـ `T` دون امتلاك Drop Check مع إبقاء الهيكل `Send + Sync` |
| **`PhantomData<fn(T) -> T>`** | — | **Invariant** | ثبات صارم في `T` بلا ملكية Drop Check مع إبقاء الهيكل `Send + Sync` دون `UnsafeCell` |
| **`PhantomData<fn(&'a ()) -> &'a ()>`** أو **`PhantomData<Cell<&'a ()>>`** | **Invariant** | — | تثبيت مدة الصلاحية `'a` وحدها دون ربطها بنوع `T` (مفيد في البصمات النوعية `Generativity` و`GhostCell`) |
| **`PhantomData<Cell<T>>`** | — | **Invariant** | ثبات في `T` مع إلغاء `Sync` تلقائيًا — **انتبه:** لأن `Cell<T>` يمتلك `T`، يُبلّغ هذا النمط `dropck` بوجود ملكية لـ `T` إذا عرّف الهيكل `impl Drop` |
| **`PhantomData<*const T>`** | — | **Covariant** | تباين طردي بلا ملكية Drop Check (لكن يلغي `Send`/`Sync`) |
| **`PhantomData<*mut T>`** | — | **Invariant** | تباين ثابت بلا ملكية Drop Check (ويلغي `Send`/`Sync`) |

- **قاعدة `Unpin` مع `PhantomData<T>` و `PhantomPinned`:** يرث `PhantomData<T>` السمة التلقائية **`Unpin`** من `T`؛ لذا يُلغي كلٌّ من **`PhantomData<PhantomPinned>`** و **`PhantomData<(*mut u8, PhantomPinned)>`** سمة `Unpin` (كما في `OpaqueCtx` في الدرس `7.3`)، بينما يبقى **`PhantomData<*mut T>`** متّسمًا بـ `Unpin` لأن `*mut T: Unpin`. لإخراج هيكل من `Unpin` (للأنواع ذاتية الإشارة و `Pin`)، ضَع **`std::marker::PhantomPinned`** كحقل أو داخل `PhantomData<...>` (حجمهما 0 بايت).

### فخّ `IterMut<'a, T>` عند إغفال `PhantomData<&'a mut T>`

إذا بنيت مكرّرًا تعديليًا فوق مؤشّر طردي مثل `*const T` أو `NonNull<T>` مع `PhantomData<&'a T>` (أو `PhantomData<&'a ()>`) دون **`PhantomData<&'a mut T>`**، فسيرث الهيكل تباينًا **طرديًا (`Covariant`)** خاطئًا في `T` (بخلاف `*mut T` الثابت أصلًا في `T`، والذي يظل محتاجًا لـ `PhantomData<&'a mut T>` لربط `'a` والملكية المنطقية للاستعارة).

يسمح هذا الخطأ بتقصير `IterMut<'a, &'static str>` إلى `IterMut<'a, &'short str>` ثم الكتابة فيها بمرجع قصير العمر عبر `&mut T` (**Use-After-Free**)! لذلك يجب أن يحمل أي مكرّر تعديلي `PhantomData<&'a mut T>` ليفرض **الثبات (`Invariant`)** في `T` ويربط `'a`:

```rust
use std::marker::PhantomData;

// فخّ التباين: تخزين *const T دون PhantomData<&'a mut T> يجعل BadIterMut طرديًا (Covariant) في T!
struct BadIterMut<'a, T> {
    ptr: *const T,
    _lifetime: PhantomData<&'a ()>,
}

// يقبل المترجم تقصير BadIterMut<'a, &'static str> إلى BadIterMut<'a, &'b str> —
// ولو أرجع المكرّر &mut T لفتح ذلك ثغرة Use-After-Free فورية!
fn shrink_bad<'a, 'b>(it: BadIterMut<'a, &'static str>) -> BadIterMut<'a, &'b str> {
    it
}

// الإصلاح السليم: PhantomData<&'a mut T> تفرض Covariant في 'a و Invariant في T
struct SafeIterMut<'a, T> {
    ptr: *mut T,
    len: usize,
    _marker: PhantomData<&'a mut T>,
}

impl<'a, T> SafeIterMut<'a, T> {
    fn from_slice(slice: &'a mut [T]) -> Self {
        Self {
            ptr: slice.as_mut_ptr(),
            len: slice.len(),
            _marker: PhantomData,
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn as_ptr(&self) -> *const T {
        self.ptr
    }
}

fn main() {
    let static_ref: &'static str = "ثابت";
    let bad: BadIterMut<'_, &'static str> = BadIterMut {
        ptr: &raw const static_ref,
        _lifetime: PhantomData,
    };
    let narrowed: BadIterMut<'_, &str> = shrink_bad(bad);
    assert!(!narrowed.ptr.is_null());

    let mut nums = [10, 20, 30];
    let iter = SafeIterMut::from_slice(&mut nums);
    assert_eq!(iter.len(), 3);
    assert!(!iter.as_ptr().is_null());
    println!("SafeIterMut len={}", iter.len());
}
```

> **ملاحظة:** يكفي التمهيد الذاتي أعلاه مع دروس `1.3` و`1.5` لاستيعاب كل شيفرات هذا الدرس بالكامل؛ وللتوسع لاحقًا في أنماط `struct` و`PhantomData` ضمن نمذجة النطاق راجع [2.1 الهياكل، التعدادات، والأنواع الجبرية](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md) و[2.2 نمط الحالة بالأنواع](../level-02-domain-and-abstractions/02-typestate-and-invariants.md).

```rust
use std::marker::PhantomData;

// Covariant في 'a و T: يقبل تقصير &'static str إلى &'a str تلقائيًا
struct ReadHandle<'a, T> {
    id: u64,
    _marker: PhantomData<&'a T>,
}

// Invariant في T مع إبقاء النوع خفيفًا وخاليًا من unsafe
struct InvariantSlot<T> {
    id: u64,
    _marker: PhantomData<fn(T) -> T>,
}

fn accept_short<'a>(h: ReadHandle<'a, u8>) -> u64 {
    h.id
}

fn main() {
    let static_handle: ReadHandle<'static, u8> = ReadHandle {
        id: 7,
        _marker: PhantomData,
    };
    // ✅ Covariance: تقلّص ReadHandle<'static, u8> إلى ReadHandle<'a, u8>
    let id = accept_short(static_handle);

    let slot: InvariantSlot<&'static str> = InvariantSlot {
        id: 42,
        _marker: PhantomData,
    };
    println!("covariant_id={id} | invariant_slot_id={}", slot.id);
}
```

## القيود عالية الرتبة (`for<'a>` HRTBs) مع مؤشرات الدوال

عندما تأخذ دالة مؤشر دالة (`fn(&str)`) وتستدعيه على **متغير محلي تُنشئه بداخلها**، هناك فرق حاسم بين وضع `'a` على الدالة الخارجية وبين استخدام **`for<'a>`** (التكميم الكلي ∀: «لكل مدة صلاحية `'a`»):

| التوقيع | من يختار المدة `'a`؟ | هل يمكن تمرير `&local` مُنشأ داخل الدالة؟ |
| --- | --- | --- |
| **`fn call_fixed<'a>(f: fn(&'a str))`** | **المستدعي (Caller)** قبل دخول الدالة | **لا (`E0597`)** — لأن `local` يُحرَّر قبل انتهاء `'a` التي اختارها المستدعي |
| **`fn call_any(f: for<'a> fn(&'a str))`** | **جسم الدالة (Callee)** عند كل استدعاء داخلي | **نعم** — لأن `f` مضمون أنه يعمل مع **أي** مدة `'a` مهما قصرت |

```rust
// for<'a> fn(&'a str) تعني: مؤشر دالة يقبل مرجعًا بأي مدة صلاحية 'a تختارها call_on_local
fn call_on_local(f: for<'a> fn(&'a str) -> usize) -> usize {
    let local = String::from("hrtb-local");
    f(&local) // ✅ call_on_local تختار 'a مساوية لعمر local الداخلي
}

fn byte_len(s: &str) -> usize {
    s.len()
}

fn main() {
    let n = call_on_local(byte_len);
    assert_eq!(n, 10);
    println!("hrtb_len={n}");
}
```

### خطأ قريب (Near-Miss): `'a` مبكرة على الدالة بدل `for<'a>`

```rust
// ❌ المستدعي يختار 'a من الخارج، فلا يمكن ربطها بمتغير محلي يُحرَّر داخل الدالة
fn call_fixed<'a>(f: fn(&'a str) -> usize) -> usize {
    let local = String::from("temp");
    f(&local) // خطأ ترجمة E0597: `local` does not live long enough
}

fn byte_len(s: &str) -> usize {
    s.len()
}

fn main() {
    println!("{}", call_fixed(byte_len));
}
```

**لماذا يفشل؟** وضع `<'a>` على `call_fixed` يعني أن `local` يجب أن يعيش بقدر أي `'a` يختارها المستدعي خارج `call_fixed`، وهو مستحيل لمتغير محلي. الحل هو نقل التكميم إلى معامل الدالة: `for<'a> fn(&'a str) -> usize`.

## فحص الإسقاط (`Drop Check` / `dropck`) ودور `#[may_dangle]` و `PhantomData<T>`

**القاعدة الذهنية الجوهرية:** تُسقَط المتغيرات المحلية في Rust بترتيب **عكسي للإعلان (`LIFO`)**. وعندما يطبّق حاوٍ مثل `Container<T>` سمة **`Drop`** مخصّصة (`impl Drop`)، يفترض **`dropck`** أن دالة `drop(&mut self)` قد تقرأ البيانات داخل `T`؛ لذا يفرض أن **تعيش كل مدة صلاحية في `T` أطول بشكل صارم** من الحاوي (أي يُعلَن المصدر أولًا فيُسقَط الحاوي قبله).

```text
ترتيب الإعلان (LIFO عند الخروج `}`):

  ❌ غير آمن (يرفضه dropck بـ E0597):         ✅ آمن (يقبله dropck):
  1. let inspector;                           1. let data = String::from("secret");
  2. let data = String::from("secret");       2. let inspector = Inspector(&data);
  3. inspector = Inspector(&data);
  ──── عند نهاية النطاق `}` (LIFO) ────       ──── عند نهاية النطاق `}` (LIFO) ────
  ① drop(data)      ◀── تُحرَّر الذاكرة!      ① drop(inspector) ◀── يقرأ data وهي حيّة ✅
  ② drop(inspector) ◀── يقرأ مرجعًا معلّقًا!  ② drop(data)      ◀── تُحرَّر بعد انتهاء القراءة
```

لاحظ كيف يلتقط المترجم الترتيب الخطير في المثال القريب التالي وقت الترجمة:

```rust
// ❌ لأن Inspector يطبّق Drop، يضمن dropck ألا يُسقَط data قبل inspector
struct Inspector<'a>(&'a str);

impl Drop for Inspector<'_> {
    fn drop(&mut self) {
        println!("dropping: {}", self.0); // يقرأ المرجع أثناء التدمير!
    }
}

fn main() {
    let inspector;
    let data = String::from("secret"); // أُعلن بعد inspector ← يُسقَط قبل inspector!
    inspector = Inspector(&data);      // خطأ ترجمة E0597: `data` does not live long enough
}
```

**لماذا يفشل؟** لو سُمح بهذا الترتيب، لأُسقِط `data` أولًا ثم قرأ `Inspector::drop` مرجعًا محرَّرًا (**Use-After-Free**). ولو لم يطبّق `Inspector` سمة `Drop` المخصّصة، لقبل المترجم الكود لأن الهدم البنيوي الافتراضي لا يفكّ مرجعية `&'a str`.

### كيف تتفاعل `#[may_dangle]` و `PhantomData<T>` مع `dropck`؟

| النمط في الحاوي `MyBox<T>` / `Vec<T>` | ماذا يخبر `dropck`؟ | هل يقبل `data` المعلَنة بعد الحاوي؟ |
| --- | --- | --- |
| **`impl<T> Drop` عادي** (الافتراضي) | دالة `drop` قد تقرأ أي مرجع داخل `T` | **لا** — يجب أن تعيش مدد `T` أطول بصرامة من الحاوي |
| **`unsafe impl<#[may_dangle] T> Drop`** *(خاص بـ `std`/nightly)* | وعد صريح أن `drop` الحاوي نفسه لن يقرأ `T` (يحرّر المخزن فقط) | **نعم** للمراجع البسيطة مثل `Vec<&'a str>` بشرط ألا يقرأها `T::drop` |
| **`#[may_dangle]` + `PhantomData<T>`** *(نمط `Vec<T>` الفعلي)* | الحاوي لا يقرأ `T`، لكنه **يمتلك `T` وسيستدعي `T::drop()`** | **نعم** لـ `Vec<&'a str>`، و**لا** لـ `Vec<Inspector<'a>>` (لأن `Inspector::drop` يقرأ `'a`!) |
| **`PhantomData<fn() -> T>`** أو **`PhantomData<*const T>`** | يضبط التباين فقط **دون** إعلان ملكية إسقاط (`Drop`) لـ `T` | لا يُلزم `dropck` بافتراض استدعاء `T::drop()` |

- **الخلاصة الحاسمة:** بدون `PhantomData<T>` بجانب `#[may_dangle]`، لسمح `Vec<Inspector<'a>>` بسقوط `data` قبل `Vec`، ثم عند تشغيل `Vec::drop` لهدم عناصر `Inspector<'a>` سيقع **Use-After-Free**! لذا يجمع `Vec<T>` في `std` بين **`#[may_dangle]`** (تخفيف القيد على المراجع الخاملة) و **`PhantomData<T>`** (حفظ القيد الصارم عندما يملك `T` نفسه دالة `Drop`).

## إعادة الاستعارة (`Reborrowing`: `&mut *r`) مقابل نقل `&mut T`

المرجع الحصري `&mut T` **لا يطبّق `Copy`** (لأن نسخه سيصنع مرجعين تعديليين لنفس البيانات ويكسر الحصرية!). إذن كيف نستطيع تمرير `r: &mut String` إلى دالة ثم استخدام `r` مرة أخرى في السطر التالي؟

السر هو **إعادة الاستعارة التلقائية (`Implicit Reborrow`)**: عندما يرى المترجم أن الموضع المستقبِل يتطلب نوعًا مرجعيًا صريحًا مثل `&mut String` — سواءً في معامل دالة `fn f(x: &mut String)` أو في إعلان متغير بنوع صريح **`let r2: &mut String = r;`** — يحوّل تلقائيًا تمرير `r` إلى **`&mut *r`** (استعارة فرعية أقصر عمرًا فتعود `r` صالحة بعد آخر استخدام لـ `r2`).

أما عند غياب النوع المرجعي الصريح — مثل **`let r2 = r;`** أو تمرير `r` إلى دالة عامة **`fn consume<T>(x: T)`** — فلا يطبّق المترجم إعادة استعارة تلقائية بل **ينقل ملكية `r` (`Move`)** إلا إذا كتبت `&mut *r` صراحةً:

```rust
fn append_tag(buf: &mut String) {
    buf.push_str("-v1");
}

fn consume_generic<T>(_val: T) {}

fn main() {
    let mut text = String::from("release");
    let r: &mut String = &mut text;

    // 1) إعلان بنوع مرجعي صريح: إعادة استعارة تلقائية (&mut *r)، بخلاف `let r2 = r;` التي تنقل r!
    let r2: &mut String = r;
    r2.push_str("-rc");
    // بعد آخر استخدام لـ r2، تعود r صالحة عبر NLL!

    // 2) معامل ملموس (&mut String): يعيد المترجم الاستعارة تلقائيًا كـ &mut *r
    append_tag(r);
    // ✅ r ما زال حيًّا لأن append_tag استعارته مؤقتًا ولم تنقله
    append_tag(r);

    // 3) دالة عامة <T>: إعادة استعارة صريحة (&mut *r) تمنع نقل r!
    consume_generic(&mut *r);
    println!("final={r}");
}
```

### خطأ قريب (Near-Miss): نقل `&mut T` عند تمريره لدالة عامة

```rust
// ❌ تمرير r: &mut String مباشرةً إلى معامل عام T ينقل r بدل إعادة استعارته!
fn consume_generic<T>(_val: T) {}

fn main() {
    let mut text = String::from("data");
    let r: &mut String = &mut text;
    consume_generic(r); // نُقلت ملكية r هنا (Move) لأن المعامل عام T
    println!("{r}");    // خطأ ترجمة E0382: borrow of moved value: `r`
}
```

**لماذا يفشل؟** لأن `consume_generic<T>` لا تفرض أن المعامل `&mut _`, فلا يُدرج المترجم إعادة استعارة ضمنية ويُعامل `r` كأي قيمة غير `Copy` تُنقل عند التمرير. الحل هو تمرير `&mut *r` صراحةً.

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما معنى `'long: 'short`؟** تعني «`'long` تعيش على الأقل بقدر `'short`»؛ لذا `'static` نوع فرعي لكل مدة صلاحية.
- **قاعدة سريعة لحفظ التباين:** كل نوع **للقراءة فقط** يكون **Covariant**؛ وكل نوع يتيح **الكتابة/التعديل** على `T` (`&mut T`، `Cell<T>`، `*mut T`) يصبح **Invariant** في `T`؛ ومعاملات مؤشرات الدوال `fn(T)` هي الحالة القياسية الوحيدة لـ **Contravariant**.
- **التركيب داخل الهياكل:** إذا احتوى `struct` على حقلين لـ `T` أحدهما `Covariant` والآخر `Invariant`، يصبح الهيكل بالكامل **`Invariant`** في `T` (الأكثر تقييدًا يغلب دائمًا).

## خطأ شائع

> **الخطأ:** كتابة `fn push<'a>(buf: &'a mut Vec<&'a str>, s: &'a str)` بمدة واحدة فتُجمّد `buf` طوال عمر `'a` بسبب ثبات `T = Vec<&'a str>` داخل `&'a mut T`!
> **التصحيح:** افصل مدة الاستعارة المتغيرة عن مدة البيانات بمدّتين: `fn push<'a, 'b>(buf: &'b mut Vec<&'a str>, s: &'a str)` (أو دع الاستنتاج التلقائي Elision يفصلها لك عبر `buf: &mut Vec<&'a str>`).

## توقّع النتيجة

هل يترجم الكود التالي بنجاح أم يرفضه مدقق الاستعارة؟ ولماذا؟

```rust
fn push_item<'a>(list: &mut Vec<&'a str>, item: &'a str) {
    list.push(item);
}

fn main() {
    let mut items: Vec<&str> = Vec::new();
    let label = String::from("ok");
    push_item(&mut items, &label);
    println!("len={}", items.len());
}
```

<details>
<summary>تحقق من توقعك</summary>

**ينجح ويطبع `len=1`**؛ لأن المترجم يستنتج تلقائيًا مدة صلاحية مستقلة للاستعارة المتغيرة (`&'b mut`) فتنتهي فور انتهاء `push_item`، وتبقى `items` متاحة للقراءة بعدها مع الحفاظ على ثبات `T = Vec<&'a str>`.

</details>

### تحقق ذاتي سريع

1. لماذا يكون `&'a mut T` طرديًا (`Covariant`) في `'a` لكنه ثابت (`Invariant`) في `T`؟
2. لماذا تحتاج `Vec<T>` إلى **`PhantomData<T>`** إلى جانب `#[may_dangle]` في `Drop`؟

<details>
<summary>تحقق من إجاباتك</summary>

1. تقصير مدة الاستعارة `'a` (إرجاع القفل مبكرًا) آمن دائمًا، أما تقصير `T` فيسمح بالكتابة بمرجع قصير العمر داخل خانة يُفترض أنها `'static` (Use-After-Free).
2. لتنبيه `dropck` أن `Vec<T>` يمتلك `T` وسيشغّل `T::drop()` عند الهدم، فيمنع سقوط البيانات المستعارة قبل `Vec<Inspector<'a>>` بينما يسمح بها لـ `Vec<&'a str>`.

</details>

## تحدي

اكتب `pick_longer_lived<'a, 'b: 'a>(x: &'b str, y: &'a str) -> &'a str` تعيد `x` إذا كان طولها أكبر من `y` وإلا `y`، واختبرها في `main` مع `&'static str` و `String` محلي.

<details>
<summary>الحل المقترح</summary>

```rust
fn pick_longer_lived<'a, 'b: 'a>(x: &'b str, y: &'a str) -> &'a str {
    if x.len() > y.len() { x } else { y }
}

fn main() {
    let static_s: &'static str = "principal-rust";
    let local_s = String::from("hi");
    let chosen = pick_longer_lived(static_s, &local_s);
    assert_eq!(chosen, "principal-rust");
    println!("{chosen}");
}
```

</details>

> **تطبيق عملي:** راجع التعايش بين `RefCell` (الثابت في `T`) والعروض المستعارة `'a` عبر المشاريع والمختبرات التالية:

- **المشاريع المرجعية:** [`examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/) ([`session.rs`](../examples/level-01-borrow-lab/src/session.rs)) و [`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/).
- **مختبر البدء:** [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/) (تحديات `push_ref` و `QueryCounter` و `parse_kv_records` و `split_borrow_add` و `reborrow_through_generic` و `measure_transformed_local`).

---

- **`Covariant`** (`&'a T`، `Box<T>`، `Vec<T>`): يسمح بتمرير مدة أطول (`'static`) مكان مدة أقصر (`'a`) لأن الوصول للقراءة أو الملكية الحصرية.
- **`Invariant`** (`&'a mut T` في `T`، `UnsafeCell<T>`، `Cell<T>`، `RefCell<T>`، `*mut T`): يمنع تغيير عمر `T` لحماية المراجع من التلف عند الكتابة (Use-After-Free).
- **`Contravariant`** (`fn(T)` في `T`): دالة تقبل أي عمر (`&'a str`) تصلح حيث يُطلب عمر أطول (`&'static str`).
- استخدم **`PhantomData`** لضبط التباين بلا كلفة، و **`for<'a>`** لتمرير مراجع محلية لإغلاق، وتذكّر أن **`dropck`** يمنع `Drop` من رؤية مرجع معلّق، وأن **`&mut *r`** يعيد الاستعارة في الدوال العامة.

**المصادر:** [The Rustonomicon (Subtyping and Variance)](https://doc.rust-lang.org/nomicon/subtyping.html)، [The Rustonomicon (PhantomData)](https://doc.rust-lang.org/nomicon/phantom-data.html)، [The Rustonomicon (Drop Check & HRTBs)](https://doc.rust-lang.org/nomicon/dropck.html)، [The Rust Reference (Subtyping)](https://doc.rust-lang.org/reference/subtyping.html) | **السابق:** [1.7 أدوات اليوم الأول والتنقيح](07-day-one-tooling-and-debugging.md) | **التالي:** [2.1 الهياكل، التعدادات، والأنواع الجبرية](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md) | **الدليل:** [دليل المستوى](./README.md)
