# 3.4 الماكروز التصريحية (`macro_rules!` وبناء لغات `DSLs`)

الماكرو في Rust ليس استبدال نصوص أعمى كما في `#define` بلغة C؛ هو **توليد شجرة كود (`Token Tree`) وقت الترجمة** يُفحص كاملًا بنظام الأنواع والملكية. يعالج **الماكرو التصريحي (`macro_rules!`)** مطابقة الأنماط وبناء لغات خاصة بالمجال (**DSLs**) بصفر تكلفة وقت تشغيل، بينما نُفرد [الدرس 3.4ب](04b-procedural-macros.md) للماكروز الإجرائية (`Procedural Macros`).

**خريطة الدرس:** نبدأ بنحو التكرار ومحدّدات الأجزاء في `macro_rules!` (بما فيها تغيير `expr` في Edition 2024)، ثم نطبّق النظافة النطاقية (`Hygiene`) وبناء لغة `DSL` مصغّرة، ثم نُحكم نظافة المسارات بـ `$crate::` وقواعد التصدير، ثم ندرس نمط `TT-Muncher` وحدّ العودية، ونختم بالحدود والخطأ الشائع.

## كيف يعمل `macro_rules!`؟ من أول قاعدة إلى التكرار والنظافة النطاقية

يعمل **`macro_rules!`** كمطابق أنماط فوق **شجرة الرموز (`Token Tree`)**: كل قاعدة تأخذ الشكل `(النمط) => { التوسعة }`، ثم يفحص `rustc` الكود المُولَّد كاملًا بنظام الأنواع والملكية.

### 1. أصغر ماكرو تصريحي: التقاط تعبير واحد (`$x:expr`)

يلتقط المتغيّر الوصفي `$x:expr` أي تعبير Rust صالح ويُعيد توسيعه وقت الترجمة داخل كتلة آمنة تربط القيمة مرةً واحدة (`let v = $x;`):

```rust
macro_rules! double {
    ($x:expr) => {{
        let v = $x;
        v + v
    }};
}
assert_eq!(double!(21), 42);
```

## مثال عملي: التكرار (`$(...)*`) والنظافة النطاقية (`Hygiene`) ولغة مصغّرة (`DSL`)

### 1. التكرار والنظافة النطاقية في `str_map!`

عندما نحتاج عددًا متغيّرًا من العناصر (مثل أزواج `مفتاح => قيمة` لبناء `HashMap`) نستخدم مجموعة تكرار `$( ... ),*`. لاحظ أيضًا أن المتغير الداخلي `map` داخل `str_map!` **لا يتصادم** مع المتغير `map` في نطاق المستدعي بفضل النظافة النطاقية:

```rust
macro_rules! str_map {
    ( $( $k:expr => $v:expr ),* $(,)? ) => {{
        let mut map = ::std::collections::HashMap::new();
        $( map.insert($k, $v); )*
        map
    }};
}

let map = "لا يتصادم مع المتغير الداخلي للماكرو!";
let ports = str_map! { "http" => 80u16, "https" => 443u16, };
assert_eq!(ports["https"], 443);
println!("{map} | https={}", ports["https"]);
// لا يتصادم مع المتغير الداخلي للماكرو! | https=443
```

بعد رؤية النمط `$( $k:expr => $v:expr ),* $(,)?` عمليًا، يوضح الجدول التالي دور كل عنصر فيه:

| الرمز / المقطع | الدور النحوي | مثال مطابق أو توضيح |
| --- | --- | --- |
| **`$( ... )`** | مجموعة تكرار (Repetition Group) تلتقط سلسلة متكررة من الرموز | كل زوج `مفتاح => قيمة` يُطابق مرة داخل المجموعة |
| **`$k:expr` و `$v:expr`** | متغيّران وصفيان (Metavariables) يلتقطان أي تعبير Rust صالح (`expr`) أو قيمة حرفية (`literal`) | `"http"` و `80u16` |
| **`=>`** | رمز حرفي فاصل (Literal Token) يشترطه الماكرو كما هو بين المفتاح والقيمة | يفرض كتابة `"http" => 80u16` |
| **`,`** (قبل `*`) | فاصل التكرار (Repetition Separator) بين عنصر وآخر | `"http" => 80u16, "https" => 443u16` |
| **`*`** | مُكمِّم التكرار: **صفر أو أكثر** (مقابل `+` لـ **واحد أو أكثر**، و `?` لـ **صفر أو واحد**) | يسمح باستدعاء `str_map! {}` فارغًا دون خطأ |
| **`$(,)?`** | فاصلة ختامية اختيارية (Optional Trailing Comma) | يسمح بكتابة فاصلة بعد آخر عنصر (`443u16,`) |

- **محدّدات الأجزاء (`Fragment Specifiers`):** `ident` (مُعرّف)، `expr` (تعبير)، `literal` (ثابت نصي/عددي)، `ty` (نوع)، `pat` (نمط)، `stmt` (عبارة)، `block` (كتلة `{}`), `tt` (أي `Token Tree` مرن).
- **تغيير `$x:expr` في Edition 2024 (`expr_2021`):** بدءًا من **Edition 2024**، يطابق `$x:expr` أيضًا كتل `const { ... }` وتعبير `_`؛ إذا كان لديك ماكرو يعتمد على قواعد Edition 2021 (مثل وجود ذراع منفصلة لـ `_` أو `const`) فاستخدم **`$x:expr_2021`** للحفاظ على التوافق.

### 2. لغة خاصة بالمجال (`DSL`) صفرية التكلفة

يمكن تحويل قواعد صلاحيات مقروءة مباشرةً إلى تعبير `match` صفري التكلفة وقت الترجمة:

```rust
macro_rules! policy {
    ( $( allow $role:literal => $action:literal );* $(;)? ) => {
        |role: &str, action: &str| match (role, action) {
            $( ($role, $action) => true, )*
            _ => false,
        }
    };
}

let allow = policy! {
    allow "admin" => "write";
    allow "guest" => "read";
};
assert!(allow("admin", "write") && !allow("guest", "write"));
println!("guest_read={}", allow("guest", "read"));
// guest_read=true
```

---

## 2. نظافة المسارات عبر `$crate::` وقواعد التصدير (`#[macro_export]` مقابل `pub(crate) use`)

النظافة النطاقية في `macro_rules!` تحمي **المتغيرات المحلية** تلقائيًا، لكنها لا تحلّ مسارات الدوال والأنواع النسبية من موضع تعريف الماكرو؛ بل تُحلّ المسارات من **موضع الاستدعاء (`Call Site`)**.

فإذا استدعت حزمة أخرى أو وحدة فرعية ماكرو مكتبتك دون أن تستورد دوالك المساعدة، سيبحث المترجم عن الدالة في نطاق المستدعي ويفشل فورًا.

لذلك أرسِ دائمًا كل دالة داخلية بالبادئة **`$crate::`** (التي تشير إلى جذر الحزمة المُعرِّفة مهما كان موضع الاستدعاء)، وكل نوع قياسي بمسار مطلق مثل **`::std::...`** أو **`::core::...`**:

```rust
pub fn tag_value(v: u32) -> String { format!("v={v}") }

#[macro_export]
macro_rules! tagged {
    ($x:expr) => { $crate::tag_value($x) }; // `$crate::` يشير دائمًا لجذر الحزمة المُعرِّفة
}

mod caller {
    pub fn run() -> String {
        tagged!(42) // يعمل دون استيراد `tag_value` داخل `caller`
    }
}

#[test]
fn tagged_resolves_via_crate_path() {
    assert_eq!(caller::run(), "v=42");
}
```

### خطأ قريب (1): حذف `$crate::` يكسر الاستدعاء من وحدة أخرى

عندما يعتمد الماكرو على مسار نسبي بلا `$crate::`، يفشل حلّ اسم الدالة داخل أي وحدة مستدعية لا تستوردها مباشرةً:

```rust
// ❌ خطأ قريب (غياب `$crate::`): الاعتماد على مسار نسبي يفشل عند الاستدعاء من وحدة لا تستورد الدالة
pub fn tag_value(v: u32) -> String { format!("v={v}") }

macro_rules! broken_tagged {
    ($x:expr) => { tag_value($x) }; // ينقصها `$crate::tag_value($x)`!
}

mod caller {
    pub fn run() -> String {
        broken_tagged!(42) // خطأ ترجمة E0425: cannot find function `tag_value` in this scope
    }
}

let _ = caller::run();
```

### قواعد رؤية الماكرو وإعادة تصديره

- **تصدير داخلي داخل الحزمة فقط:** عرّف الماكرو داخل الوحدة ثم أعد تصديره بـ **`pub(crate) use my_macro;`** لإتاحته تحت مسار منظم مثل `crate::utils::my_macro`.
- **تصدير عام لمستهلكي الحزمة الخارجيين:** السمة **`#[macro_export]`** إلزامية وترفع الماكرو إلى جذر الحزمة؛ وإن أردت عرضه ضمن وحدة فرعية منظّمة فأخفه من الجذر بـ `#[doc(hidden)]` ثم أعد تصديره عبر `pub use crate::my_macro;`.

```rust
// ❌ خطأ قريب (E0364): `pub use` لماكرو بدون `#[macro_export]` مرفوض
mod inner {
    macro_rules! helper {
        () => { 1u32 };
    }
    // خطأ ترجمة E0364: `helper` is only public within the crate
    pub use helper;
}
```

---

## 3. ملتهم الرموز (`TT-Muncher`) وحدّ العودية وتكلفة الترجمة

عندما لا يكفي التكرار المنتظم `$(...)*` — مثل تحليل `DSL` ذات بنود **غير متجانسة** (`flag verbose;` بجانب `set timeout = 30;`) — نستخدم نمط **`TT-Muncher`** (التهام الرموز تدريجيًا عبر قواعد داخلية تبدأ بـ `@munch` وتلتقط الباقي في `$($rest:tt)*`):

```rust
macro_rules! kv_spec {
    ( @munch $out:ident; ) => {}; // 1) حالة الأساس (تسبق القاعدة العامة دائمًا!)
    ( @munch $out:ident; flag $name:ident; $($rest:tt)* ) => {
        $out.push((stringify!($name), String::from("true")));
        kv_spec!(@munch $out; $($rest)*);
    };
    ( @munch $out:ident; set $name:ident = $val:expr; $($rest:tt)* ) => {
        $out.push((stringify!($name), ($val).to_string()));
        kv_spec!(@munch $out; $($rest)*);
    };
    ( $($tokens:tt)* ) => {{
        let mut entries = Vec::new();
        kv_spec!(@munch entries; $($tokens)*);
        entries
    }};
}

let cfg = kv_spec! {
    flag strict_tls;
    set max_conns = 128u16;
    flag audit_log;
};
assert_eq!(cfg.len(), 3);
```

- **حدّ العودية (`#![recursion_limit]`):** الحد الافتراضي في `rustc` هو **`128`** استدعاءً متداخلًا؛ كل خطوة في `TT-Muncher` تستهلك مستوى عودية.
- **تكلفة الترجمة ($O(N^2)$):** لأن `$($rest:tt)*` يعيد تمرير بقية الرموز في كل استدعاء عودي، فإن معالجة $N$ رمزًا تكلّف نسخًا تربيعيًا وقت الترجمة؛ استخدم `$(...)*` متى أمكن، واحجز `TT-Muncher` لقواعد صغيرة غير متجانسة أو انتقل إلى [الماكروز الإجرائية في 3.4ب](04b-procedural-macros.md).

```text
  kv_spec! { flag strict_tls; set max_conns = 128u16; }
       │  (1) نقطة الدخول العامة — يجب أن تأتي *بعد* قواعد `@munch`!
       ▼
  kv_spec!(@munch entries; flag strict_tls; set max_conns = 128u16;)
       │  (2) يلتهم `flag strict_tls;` ويُبقي الباقي في `$($rest:tt)*`
       ▼
  kv_spec!(@munch entries; set max_conns = 128u16;)
       │  (3) يلتهم `set max_conns = 128u16;` (ينتهي بـ `;` المسموح بعد `:expr`)
       ▼
  kv_spec!(@munch entries;)  ──► (4) حالة الأساس: توقّف نظيف
```

- **فخّ ترتيب القواعد والرموز اللاحقة (`Follow-Set`):** وضع القاعدة العامة `($($tokens:tt)*)` قبل قواعد `@munch` يسبّب عودية لا نهائية حتى ضرب حدّ العودية؛ كما لا يجوز أن يتبع `$v:expr` إلا رموز فاصلة محدّدة (مثل `;` أو `,` أو `=>`).

### خطأ قريب (2): محدّد جزء خاطئ (`:expr` بدل `:ident`)

يحدّد كل محدّد جزء السياق النحوي المسموح للمتغيّر الوصفي؛ فالمحدّد `:expr` يمثّل تعبيرًا قيميًا لا معرّفًا اسميًا، ولذلك يرفضه المترجم موضع اسم دالة:

<!-- verify: uncoded-compile-fail -->
```rust
// ❌ استخدام محدد خاطئ: اسم الدالة يجب أن يكون `ident` وليس `expr`!
macro_rules! make_fn {
    ($name:expr) => { fn $name() -> u32 { 1 } }; // error: expected identifier, found metavariable
}
make_fn!(hello);
```

**لماذا يفشل؟** المحدّد `$name:expr` يُعامل كتعبير قيمي لا كمُعرّف اسمي؛ لتوليد اسم دالة أو متغير أو هيكل استخدم **`$name:ident`**.

> **مختبر بداية عملي (`Starter Lab`):** أكمل الماكرو التصريحي `sum_squared!` وملتهم الرموز `header_rules!` في [`ex-03-errors-and-macros/src/lib.rs`](../exercises/ex-03-errors-and-macros/src/lib.rs)، ثم شغّل `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **النظافة النطاقية (`Hygiene`) ولغات `DSL`:** المتغيرات المنشأة داخل `macro_rules!` لا تتصادم مع كود المستدعي، وبما أن الماكرو يتوسّع إلى كود Rust قياسي (`match` مثلًا)، فإنه يمنحك صياغة واضحة بصفر تكلفة وقت تشغيل.
- **متى تتوقف `macro_rules!`؟** عندما تحتاج فحص حقول `struct` أو متغيرات `enum` أو توليد تشخيصات مخصّصة بمواضع دقيقة (`Span`)، انتقل إلى [الدرس 3.4ب: الماكروز الإجرائية](04b-procedural-macros.md). وإذا كانت دالة عامة (`fn f<T: Trait>`) تؤدي الغرض فاخترها دائمًا قبل أي ماكرو.

## خطأ شائع

> **الخطأ:** تكرار استخدام `$x:expr` مرتين داخل توسعة الماكرو (`$x + $x`) فيتضاعف تنفيذ التعبير وآثاره الجانبية.
> **التصحيح:** اربط قيمة التعبير مرةً واحدة في متغير محلي (`{ let v = $x; v + v }`) لضمان تقييمه مرة واحدة فقط.

## توقّع النتيجة

كم مرة تُقيَّم الدالة `inc()` عند تمريرها إلى هذا الماكرو؟

```rust
macro_rules! twice_sum { ($x:expr) => { $x + $x }; }
let mut n = 0;
let mut inc = || {
    n += 1;
    n
};
let res = twice_sum!(inc());
println!("res={res}, n={n}");
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`res=3, n=2`**؛ لأن `$x` يُستبدل بالتعبير `inc()` مرتين (`inc() + inc()` = `1 + 2 = 3`). لتجنب التقييم المزدوج، اربط القيمة أولًا بـ `{ let v = $x; v + v }`.

</details>

## تحدي

اكتب ماكرو تصريحي `sum_all!` يستقبل عددًا متغيرًا من التعبيرات العددية (`u64`) ويحسب مجموعها بحماية من الفيضان (`Option<u64>` عبر `checked_add`) دون تقييم أي تعبير أكثر من مرة (مع دعم حالة عدم وجود معاملات بإرجاع `Some(0u64)`).

<details><summary>الحل المقترح</summary>

```rust
macro_rules! sum_all {
    () => { ::core::option::Option::Some(0u64) };
    ( $( $x:expr ),+ $(,)? ) => {{
        (|| -> ::core::option::Option<u64> {
            let mut total = 0u64;
            $( total = total.checked_add($x)?; )+
            ::core::option::Option::Some(total)
        })()
    }};
}
assert_eq!(sum_all!(), Some(0));
assert_eq!(sum_all!(10, 20, 30,), Some(60));
assert_eq!(sum_all!(u64::MAX, 1), None); // حماية صريحة ضد فيضان الجمع
println!("sum={:?}", sum_all!(1, 2, 3, 4));
// sum=Some(10)
```

</details>

---

- `macro_rules!` يطابق `Token Trees` بنظافة نطاقية (`Hygiene`)؛ أرسِ المسارات دائمًا بـ `$crate::` و `::std::...` لتأمين الاستدعاء من أي وحدة.
- استخدم التكرار المباشر `$(...)*` أولًا، واحجز `TT-Muncher` لقواعد صغيرة غير متجانسة مع وضع قواعد `@munch` قبل القاعدة العامة.
- فضّل الدوال والـ Generics دائمًا قبل الماكروز، وتجنّب التقييم المزدوج لـ `$x:expr`، ثم انتقل إلى [3.4ب](04b-procedural-macros.md) للماكروز الإجرائية.

**المصادر:** [The Little Book of Rust Macros (`tlborm`)](https://lukaswirth.dev/tlborm/)، [The Rust Reference (Macros By Example, Hygiene)](https://doc.rust-lang.org/reference/)، [The Rust Programming Language (Ch. 20.5)](https://doc.rust-lang.org/book/)، [Effective Rust (Item 28)](https://effective-rust.com/) | **السابق:** [3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق](03-testing-and-documentation.md) | **التالي:** [3.4ب الماكروز الإجرائية (`Procedural Macros`)](04b-procedural-macros.md) | **الدليل:** [دليل المستوى](./README.md)
