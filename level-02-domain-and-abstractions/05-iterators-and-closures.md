# 2.5 المكررات والدوال المغلقة (`Iterator`, `Fn`/`FnMut`/`FnOnce`)

المكررات (`Iterator`) في Rust **كسولة (`Lazy`)** — لا تُنفّذ أي عمل ولا تخصّص مصفوفات وسيطة حتى يستدعي المستهلك دالة مثل `sum()` أو `collect()`، ويدمجها المترجم مع الدوال المغلقة (التي تُفكّك إلى هياكل مجهولة متخصصة أحاديًا) في حلقة واحدة سريعة تزيل فحوصات الحدود (`Bounds Checks`).

**خريطة الدرس:** نبدأ من الصفر بصياغة الدالة المغلقة (`|x| ...`) وتصنيفها (`Fn`، `FnMut`، `FnOnce`) في مقاطع ذرية قصيرة، ثم نطبّقها مع `const generics` عبر **`std::array::from_fn`** وسلسلة مكرّرات كسولة في **مثال عملي**، وبعدها نفكّك **تحويل الدالة المغلقة إلى `struct` مجهول** واستقلالية `move` والالتقاط المنفصل، ثم نبني **مكرّرًا مخصصًا** ونعيد الدوال المغلقة، ونختم بـ `collect::<Result<Vec<_>, _>>()` و `for<'a>` و `Iterator Fusion`.

## 1. الدوال المغلقة (`|x| ...`) وتصنيفها (`Fn`، `FnMut`، `FnOnce`)

**الدالة المغلقة (`Closure`)** هي دالة مجهولة تُكتب في موضعها بوضع معاملاتها بين خطَّين عموديين **`|x|`** متبوعين بالتعبير، وتستطيع **التقاط المتغيرات من النطاق المحيط بها** تلقائيًا. وتصنّفها Rust تلقائيًا إلى إحدى ثلاث سمات حسب طريقة استخدامها لتلك المتغيرات:

- **`Fn` (قراءة فقط — `&T`):** تقرأ المتغير الملتقط بالاستعارة الثابتة ويمكن استدعاؤها مرارًا دون قيود:

```rust
let threshold = 20u32;
let is_slow = |x: u32| x > threshold; // Fn: يستعير threshold للقراءة فقط
println!("45={} | 12={}", is_slow(45), is_slow(12));
// 45=true | 12=false
```

- **`FnMut` (تعديل — `&mut T`):** تعدّل متغيرًا ملتقطًا، فتتطلب أن يكون متغير الإغلاق نفسه `mut`:

```rust
let mut hits = 0u32;
let mut count_hit = |x: u32| { if x > 20 { hits += 1; } }; // FnMut: يستعير hits بـ &mut
count_hit(45);
count_hit(30);
println!("hits={hits}");
// hits=2
```

- **`FnOnce` (استهلاك الملكية):** إذا استهلك جسم الدالة قيمة ملتقطة (مثل `drop(secret)`)، فلا يمكن استدعاؤها إلا **مرة واحدة فقط**؛ بينما تحدّد **`move`** طريقة دخول المتغيرات للإغلاق (بنقل الملكية بدل الاستعارة).

### خطأ قريب (Near-Miss): استدعاء دالة `FnOnce` مرتين

حين ينقل الإغلاق قيمة مملوكة ويستهلكها داخل جسمه (مثل `drop(secret)`), لا يعود قابلًا للاستدعاء أكثر من مرة، فيمنع المترجم الاستدعاء الثاني:

```rust
// ❌ استدعاء دالة مغلقة من نوع FnOnce (تستهلك متغيرًا) مرتين
let secret = String::from("key");
let consume = move || drop(secret); // نقلت secret وأتلفته → تطبّق FnOnce فقط!

consume();
consume(); // خطأ ترجمة E0382: use of moved value: `consume`
```

**لماذا يفشل؟** بمجرد أن تستهلك الدالة المغلقة متغيرًا ملتقطًا (`drop(secret)`) لا يمكن استدعاؤها مرة ثانية لأن القيمة لم تعد موجودة؛ لذا لا تطبّق إلا `FnOnce` ويرفض المترجم الاستدعاء الثاني بـ **`E0382`**.

## 2. بناء المصفوفات ثابتة الطول بإغلاق: `std::array::from_fn` مع `const generics`

في [الدرس 2.2](02-generics-and-trait-bounds.md) كتبنا حلقة `for` يدوية مع مصفوفة مؤقتة `[0.0; N]` لجمع متجهين من النوع `VecN<const N: usize>`. الآن وبعد أن تعلّمت الدوال المغلقة، تمنحك المكتبة القياسية **`std::array::from_fn(|i| ...)`** التي تستدعي الإغلاق لكل فهرس `0..N` وتبني المصفوفة `[T; N]` مباشرةً دون أي تهيئة مؤقتة (حتى للأنواع التي لا تطبّق `Copy` أو `Default`):

```rust
struct VecN<const N: usize> { vals: [f64; N] }

impl<const N: usize> VecN<N> {
    fn new(vals: [f64; N]) -> Self { Self { vals } }
    fn add(self, rhs: Self) -> Self {
        Self::new(std::array::from_fn(|i| self.vals[i] + rhs.vals[i]))
    }
}

let d = VecN::<2>::new([1.0, 2.0]).add(VecN::new([3.0, 4.0]));
println!("sum={:?}", d.vals);
// sum=[4.0, 6.0]
```

## مثال عملي: سلسلة مكرّرات كسولة صفرية التخصيص مع `Fn` و `FnMut`

الآن نجمع المكرّرات الكسولة (`.iter().copied().filter().map().sum()`) مع إغلاق `FnMut` في خط معالجة واحد لا يخصّص أي `Vec` وسيط:

```rust
let latencies_ms = [12u32, 45, 8, 120, 30, 5];
let threshold = 20;

// سلسلة مكررات صفرية التخصيص: عنصر واحد يمر بكل المراحل دفعة واحدة
let slow_sum: u32 = latencies_ms
    .iter()                         // يستعير &u32
    .copied()                       // ينسخ u32 رخيصًا
    .filter(|&x| x > threshold)     // Closure تستعير threshold (تطبّق Fn)
    .map(|x| x - threshold)         // تحويل كل عنصر
    .sum();                         // المستهلك (Consumer) الذي يشغّل السلسلة

let mut hits = 0u32;
let mut count_hit = |x: u32| { if x > threshold { hits += 1; } };
for &x in &latencies_ms { count_hit(x); }

println!("slow_sum={slow_sum}, hits={hits}");
// slow_sum=135, hits=3
```

---

## تفكيك الدوال المغلقة في المترجم (`Desugaring`) وهرمية `Fn` / `FnMut` / `FnOnce`

### 1. كل دالة مغلقة هي `struct` مجهول يولّده المترجم

لا توجد «كائنات دوال على الـ Heap» في Rust افتراضيًا؛ عندما تكتب `let f = |x| x > threshold;`، يولّد `rustc` **هيكلًا مجهولًا فريدًا** يحمل المتغيرات الملتقطة كحقول، ثم يطبّق عليه أوسع مجموعة ممكنة من سمات الاستدعاء حسب **ما يفعله جسم الدالة بتلك الحقول**:

```text
الكود المصدري:                              ما يولّده المترجم (Desugaring):
let threshold = 20u32;                     struct __AnonClosure<'a> { threshold: &'a u32 }
let f = |x: u32| x > threshold;      ──►   impl<'a> Fn<(u32,)>     for __AnonClosure<'a> { fn call(&self, ...) ... }
                                           impl<'a> FnMut<(u32,)>  for __AnonClosure<'a> { fn call_mut(&mut self, ...) ... }
                                           impl<'a> FnOnce<(u32,)> for __AnonClosure<'a> { fn call_once(self, ...) ... }

هرمية السمات الفائقة (Supertrait Hierarchy):
  Fn : FnMut : FnOnce   (كل Fn هو أيضًا FnMut و FnOnce؛ وكل FnMut هو أيضًا FnOnce)
```

- **الدوال المغلقة غير الملتقطة (`Non-Capturing Closures`):** إذا لم تلتقط الدالة أي متغير من البيئة (مثل `|a, b| a + b`)، فحجم هيكلها **0 بايت (`ZST`)** ويمكن تحويلها ضمنيًا إلى مؤشر دالة عادي `fn(i32, i32) -> i32`.

### 2. استقلالية `move` عن `Fn`: خرافة شائعة يجب كسرها

يظن كثيرون أن كتابة `move || ...` تجعل الدالة `FnOnce` فقط — وهذا **خطأ جوهري**:
- **`move`** يحدد **كيف تدخل المتغيرات إلى الهيكل المجهول** (بنقل الملكية بدل الاستعارة، وهو ضروري عند إرجاع الدالة المغلقة أو إرسالها لخيط آخر).
- **`Fn` / `FnMut` / `FnOnce`** يتحدد **بما يفعله جسم الدالة بالمتغيرات بعد التقاطها**: إذا كان الجسم **يقرأ** الحقل المملوك فقط ولا يُتلفه، تظل الدالة تطبّق **`Fn`** ويمكن استدعاؤها مرارًا وتكرارًا:

```rust
fn call_twice<F: Fn(&str) -> String>(f: F) -> (String, String) { (f("a"), f("b")) }

let prefix = String::from("srv");
let tagger = move |msg: &str| format!("{prefix}:{msg}"); // تملك prefix وتقرؤها فقط -> تظل Fn!
let (first, second) = call_twice(tagger);

let add: fn(i32, i32) -> i32 = |a, b| a + b; // غير ملتقطة -> مؤشر دالة fn
println!("{first} | {second} | sum={}", add(2, 3));
// srv:a | srv:b | sum=5
```

### 3. الالتقاط المنفصل للحقول (`Disjoint Capture` — RFC 2229) وفخ `move` مع أنواع `Copy`

- **الالتقاط المنفصل للحقول (RFC 2229):** إذا استخدمت دالة مغلقة حقلًا واحدًا فقط مثل `cfg.port`، يلتقط المترجم **`&cfg.port` وحده** لا الهيكل `cfg` كاملًا؛ فيظل بإمكانك تعديل `cfg.host` في الوقت نفسه دون خطأ استعارة.
- **فخ `move` مع الأنواع `Copy`:** عند استخدام `move || { count += 1; }` مع متغير `Copy` (مثل `u32`)، تقوم `move` **بنسخ قيمة `count`** إلى داخل الدالة المغلقة؛ فأي تعديل يغيّر النسخة الداخلية فقط ويبقى `count` الأصلي كما هو:

```rust
struct Config { host: String, port: u16 }

let mut cfg = Config { host: "127.0.0.1".into(), port: 8080 };
let read_port = || cfg.port; // يلتقط cfg.port فقط
cfg.host.push_str(":tls");
assert_eq!(read_port(), 8080);

let mut count = 0u32;
let mut inc_copy = move || {
    count += 1;
    count
}; // ينسخ count لأن u32: Copy!
assert_eq!((inc_copy(), count), (1, 0));
println!("host={} port={} | orig_count={count}", cfg.host, read_port());
// host=127.0.0.1:tls port=8080 | orig_count=0
```

---

## بناء مكرّر مخصص (`Iterator`/`FromIterator`) وإرجاع الدوال المغلقة

تحوّل Rust حلقة `for x in coll` إلى `let mut it = IntoIterator::into_iter(coll); while let Some(x) = it.next() { ... }`. لبناء مكرّر مخصص يكفي تعريف `type Item` ودالة `next(&mut self) -> Option<Self::Item>`، أما **`FromIterator`** فيسمح لنوعك باستقبال نتائج `.collect()`:

```rust
struct StepRange { cur: u32, end: u32, step: u32 }
impl Iterator for StepRange {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        if self.cur >= self.end {
            return None;
        }
        let val = self.cur;
        self.cur += self.step;
        Some(val)
    }
}

struct SumStats { count: usize, total: u32 }
impl FromIterator<u32> for SumStats {
    fn from_iter<I: IntoIterator<Item = u32>>(iter: I) -> Self {
        iter.into_iter().fold(Self { count: 0, total: 0 }, |acc, x| Self {
            count: acc.count + 1, total: acc.total + x,
        })
    }
}

let stats: SumStats = StepRange { cur: 1, end: 8, step: 2 }.collect();
println!("count={} total={}", stats.count, stats.total);
// count=4 total=16
```

أما **إرجاع الدوال المغلقة من دالة**، فلكل دالة مغلقة نوع مجهول فريد: إن أرجعت الدالة مسارًا واحدًا فاستخدم **`impl Fn(...) -> ...`** بصفر تكلفة، وإذا أرجعت فروع `if/else` دوال مغلقة مختلفة فأغلفها بـ **`Box<dyn Fn(...) -> ...>`**:

```rust
fn make_scaler(k: u32) -> impl Fn(u32) -> u32 { move |x| x * k }
fn make_op(add_one: bool) -> Box<dyn Fn(u32) -> u32> {
    if add_one { Box::new(|x| x + 1) } else { Box::new(|x| x * 2) }
}

let (scale, op) = (make_scaler(3), make_op(true));
println!("res={}", op(scale(5)));
// res=16
```

---

## التجميع بقصر الدائرة: `collect::<Result<Vec<_>, _>>()`

توفّر المكتبة القياسية تطبيقًا لسمة `FromIterator` على `Result<V, E>`:
```text
impl<A, E, V: FromIterator<A>> FromIterator<Result<A, E>> for Result<V, E>
```
عندما تمرّ سلسلة عناصر من النوع `Result<T, E>` إلى **`.collect::<Result<Vec<_>, _>>()`**:
- يقلب المترجم مكرر النتائج `Iterator<Item = Result<T, E>>` إلى نتيجة واحدة `Result<Vec<T>, E>`.
- **قصر الدائرة (`Short-Circuiting`):** فور ظهور أول `Err(e)`، يتوقف `collect` مباشرةً ويعيد `Err(e)` **دون تقييم بقية العناصر** (وينطبق السلوك نفسه على `Option<Vec<_>>`):

```rust
let raw = ["80", "443", "bad", "8080"];
let mut evaluated = 0usize;

let parsed: Result<Vec<u16>, _> = raw
    .iter()
    .map(|s| {
        evaluated += 1;
        s.parse::<u16>()
    })
    .collect::<Result<Vec<_>, _>>();

assert!(parsed.is_err() && evaluated == 3); // توقف عند "bad" ولم يلمس "8080"!
let ok_ports = ["80", "443"].iter().map(|s| s.parse::<u16>()).collect::<Result<Vec<_>, _>>().unwrap();
println!("evaluated={evaluated} | ok_ports={ok_ports:?}");
// evaluated=3 | ok_ports=[80, 443]
```

---

## القيود عالية الرتبة على الأعمار (`for<'a>` — Higher-Ranked Trait Bounds)

عندما تُنشئ دالةٌ متغيرًا محليًا بداخلها وتمرّر مرجعًا إليه إلى دالة مغلقة، يبرز قيد العمر عالي الرتبة **`for<'a>` (HRTB)** (راجع [1.5](../level-01-foundations/05-lifetimes.md) و[1.8](../level-01-foundations/08-lifetime-variance.md)):

- **لماذا لا يكفي `fn f<'a, F: Fn(&'a str) -> &'a str>`؟** لأن `'a` في رأس الدالة يختاره **المُستدعي** ويمتد إلى ما بعد انتهاء جسم الدالة، فلا يمكن استعارة متغير محلي يُدمَّر قبل العودة.
- **`where F: for<'a> Fn(&'a str) -> &'a str`:** تعني «تعمل `F` **لأي عمر `'a` تختاره الدالة المناداة بنفسها**». يستنتج المترجم `for<'a>` تلقائيًا للصيغ البسيطة `Fn(&str) -> &str`، وتكتبه صراحةً مع السمات المخصصة أو التوقيعات المركّبة:

```rust
fn transform_local<F>(f: F) -> String
where
    F: for<'a> Fn(&'a str) -> &'a str,
{
    let local = String::from("  rust-systems  ");
    f(&local).to_owned()
}

println!("cleaned={}", transform_local(|s| s.trim()));
// cleaned=rust-systems
```

### خطأ قريب: رفع العمر `'a` إلى رأس الدالة بدل `for<'a>`

إذا كُتب العمر `'a` على توقيع الدالة نفسه، يختاره المستدعي فيكون أطول من عمر المتغيرات المحلية داخل الدالة؛ وعند تمرير مرجع لمتغير محلي يرفضه المترجم:

```rust
// ❌ وضع `'a` على الدالة يعني أن المستدعي يختار `'a` (أطول من جسم الدالة!)
fn bad_transform<'a, F>(f: F) -> String
where
    F: Fn(&'a str) -> &'a str,
{
    let local = String::from("  rust  ");
    f(&local).to_owned() // خطأ ترجمة E0597: `local` does not live long enough
}
println!("{}", bad_transform(|s| s.trim()));
```

**لماذا يفشل؟** لأن `'a` في `fn bad_transform<'a, ...>` يختاره **المُستدعي** ويمتد لما بعد انتهاء الدالة؛ بينما `local` يُدمّر عند نهاية الدالة فيرفض المترجم تمرير `&local` بالخطأ **`E0597`**. الحل هو `for<'a>` التي تمنح الدالة نفسها حرية اختيار عمر محلي قصير.

---

## دمج المكررات صفري التكلفة (`Zero-Cost Iterator Fusion`)

عندما تربط عدة محوّلات `.iter().copied().filter(...).map(...)`، لا ينشئ Rust مصفوفات وسيطة على الـ Heap؛ بل يسحب كل عنصر عبر المراحل المتداخلة على المكدس دفعة واحدة:

```text
  معالجة متعجّلة (Eager — تخصيصات Heap وسيطة):
    slice ──► filter() ─► Vec #1 (Heap) ──► map() ─► Vec #2 (Heap) ──► sum()

  خط أنابيب كسول (Lazy Iterator Pipeline — صفر تخصيص وسيط):
    slice ──► [ عنصر واحد x ] ─► filter ─► map ─► sum()   (ندمج الكل في حلقة آلة واحدة)

  النوع المركّب وقت الترجمة (على المكدس):
    Map<Filter<Copied<slice::Iter<'_, u32>>, Closure1>, Closure2>
                              │  Monomorphization + Inlining (LLVM)
                              ▼
    حلقة آلة واحدة متصلة: مؤشر خام يتقدم خطوة بخطوة بلا Bounds Checks + SIMD تلقائي
```

### التكرار الداخلي (`fold`/`try_fold`) مقابل التكرار الخارجي (`next`)

في المكررات المركّبة التي تحتفظ بحالة داخلية متفرّعة — مثل **`Chain`** أو **`FlatMap`** — يفرض التكرار الخارجي عبر `next()` فحصًا شرطيًا في **كل خطوة عنصر واحد**. أما **التكرار الداخلي (`Internal Iteration`)** عبر **`fold` / `try_fold` / `for_each`** فتعيد `Chain` و `FlatMap` تخصيصه بحيث يمرّ على المكرر الأول كاملًا في حلقة متصلة ثم ينتقل للثاني مرة واحدة دون فحص حالة عند كل عنصر.

## مقارنة سمات الدوال المغلقة (`Fn` vs `FnMut` vs `FnOnce`)

| السمة | كيف يستخدم الجسم الحقول الملتقطة؟ | عدد مرات الاستدعاء | العلاقة الهرمية |
| --- | --- | --- | --- |
| **`Fn`** | قراءة فقط (`&self`) — حتى مع `move`! | أي عدد عبر `&self` (وللتوازي بين الخيوط يُشترط `Fn + Sync`) | يحقق `FnMut` و `FnOnce` |
| **`FnMut`** | تعديل الحقول (`&mut self`) | عدة مرات بالتتابع | يحقق `FnOnce` |
| **`FnOnce`** | استهلاك/نقل حقل (`self`) | **مرة واحدة فقط** | الأعمّ (يقبل كل الـ Closures) |

- **تحذير تزامن دقيق:** سمة `Fn` وحدها **لا تضمن التوازي بين الخيوط**؛ فمثلًا دالة مغلقة تلتقط `std::cell::Cell<u32>` تطبّق `Fn` لكنها `!Sync` ويرفض المترجم مشاركتها عبر الخيوط بـ `E0277` ما لم يتحقق `Fn + Sync`.
- **طرق التكرار:** `.iter()` يعطي `&T`، و`.iter_mut()` يعطي `&mut T`، و`.into_iter()` يستهلك المجموعة ويعطي `T`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا المكررات أسرع أحيانًا من `for i in 0..v.len()`؟** الفهرسة اليدوية `v[i]` تفرض فحص حدود (`i < len`) في كل دورة؛ بينما `.iter()` يتقدم بالمؤشر مباشرةً داخل النطاق المضمون مما يسهّل على LLVM دمج السلسلة وتوليد تعليمات **SIMD (Auto-vectorization)**.
- **احذر من التخصيص الخفي:** استدعاء `.collect::<Vec<_>>()` في منتصف سلسلة طويلة يخصص ذاكرة Heap ويكسر الاندماج؛ أبقِ السلسلة كسولة واجمع في النهاية فقط (أو لا تجمع أصلًا واستخدم `.sum()`/`.fold()`/`.for_each()`).

## خطأ شائع

> **الخطأ:** كتابة `data.iter().map(|x| println!("{x}"));` دون مستهلك ثم الاستغراب لماذا لم يُطبع شيء، أو الظن أن إضافة `move` تمنع الدالة المغلقة من تطبيق `Fn`.
> **التصحيح:** `map` محوّل كسول لا يفعل شيئًا وحده (وسيحذّرك المترجم `unused Map that must be used`) — للتأثيرات الجانبية استخدم `for` أو `.for_each(...)`. و`move` يحدد طريقة الالتقاط فقط بينما يحدد جسم الدالة سمة `Fn`/`FnMut`/`FnOnce`.

## توقّع النتيجة

كم مرة ستُطبع كلمة `"check"` في هذا الكود؟

```rust
let first_big = [1, 2, 10, 20, 30]
    .iter()
    .inspect(|x| println!("check {x}"))
    .find(|&&x| x >= 10);
println!("found={first_big:?}");
```

<details>
<summary>تحقق من توقعك</summary>

**3 مرات فقط** (`1`, `2`, `10`) ثم يتوقف فورًا!
لأن المكررات كسولة، `find` توقف السحب فور العثور على أول مطابقة (`10`) ولم تلمس `20` و `30` إطلاقًا.
</details>

## تحدي

ابنِ مكرّرًا مخصصًا `struct Countdown(u32)` يطبّق `Iterator<Item = u32>` ويعيد الأرقام تنازليًا من `n` حتى `1` (ثم `None`)، واكتب دالة `fn make_offset(delta: u32) -> impl Fn(u32) -> u32`، ثم اجمع ناتج `Countdown(3).map(make_offset(10))` في `Vec<u32>` وتحقق أنه يساوي `[13, 12, 11]`.

<details>
<summary>الحل المقترح</summary>

```rust
struct Countdown(u32);

impl Iterator for Countdown {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        if self.0 == 0 {
            return None;
        }
        let current = self.0;
        self.0 -= 1;
        Some(current)
    }
}

fn make_offset(delta: u32) -> impl Fn(u32) -> u32 { move |x| x + delta }

let out: Vec<u32> = Countdown(3).map(make_offset(10)).collect();
assert_eq!(out, vec![13, 12, 11]);
println!("countdown={out:?}");
// countdown=[13, 12, 11]
```
</details>

---

- الدوال المغلقة تُفكّك إلى هياكل مجهولة على المكدس؛ و`move` مستقل عن `Fn`/`FnMut`/`FnOnce` التي يحددها سلوك جسم الدالة، بينما تبني `std::array::from_fn(|i| ...)` مصفوفات `[T; N]` مباشرةً مع `const generics`.
- استخدم `.collect::<Result<Vec<_>, _>>()` لتجميع النتائج بقصر الدائرة، و`for<'a>` (HRTB) عندما تحتاج الدالة المناداة لتمرير مراجع محلية للـ Closure.
- سلاسل `Iterator` كسولة وتندمج عبر `LLVM` في حلقة واحدة بلا تخصيص وسيط ولا فحوصات حدود؛ اطلب دائمًا أضعف قيد ممكن (`FnOnce` ثم `FnMut` ثم `Fn`)، وطبّقها عمليًا في مختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 13)](https://doc.rust-lang.org/book/)، [The Rustonomicon — Higher-Rank Trait Bounds (HRTBs)](https://doc.rust-lang.org/nomicon/hrtb.html)، [The Rust Reference — Closure Types](https://doc.rust-lang.org/reference/types/closure.html)، [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | **السابق:** [2.4 المؤشرات الذكية والتعديل الداخلي](04-smart-pointers-and-interior-mutability.md) | **التالي:** [2.6 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة](06-typestate-and-invariants.md) | **الدليل:** [دليل المستوى](./README.md)
