# 3.4 الماكروز التصريحية والإجرائية (`macro_rules!`، `DSLs`، و Proc Macros)

الماكرو في Rust ليس استبدال نصوص أعمى كما في `#define` بلغة C؛ هو **توليد شجرة كود (Token Tree / AST) وقت الترجمة** يُفحص كاملًا بنظام الأنواع والملكية — ويأتي بصورتين: **ماكرو تصريحي (`macro_rules!`)** لمطابقة الأنماط وبناء **لغات خاصة بالمجال (DSLs)**، و**ماكرو إجرائي (Procedural Macro)** يعالج الكود كدالة Rust كاملة.

## مثال عملي: `macro_rules!` مع التكرار (`$(...)*`)، النظافة النطاقية، ولغة مصغّرة (`DSL`)

```rust
// 1) ماكرو تصريحي يبني HashMap بنظافة نطاقية (Hygiene) تمنع تصادم المتغيرات
macro_rules! str_map {
    ( $( $k:expr => $v:expr ),* $(,)? ) => {{
        let mut map = std::collections::HashMap::new();
        $( map.insert($k, $v); )*
        map
    }};
}

// 2) لغة خاصة بالمجال (DSL) عبر macro_rules!: قواعد صلاحيات تُترجَم إلى match صفري التكلفة
macro_rules! policy {
    ( $( allow $role:literal => $action:literal );* $(;)? ) => {
        |role: &str, action: &str| match (role, action) {
            $( ($role, $action) => true, )*
            _ => false,
        }
    };
}

fn main() {
    let map = "لا يتصادم مع المتغير الداخلي للماكرو!";
    let ports = str_map! { "http" => 80u16, "https" => 443u16, };
    let allow = policy! { allow "admin" => "write"; allow "guest" => "read"; };
    assert!(ports["https"] == 443 && allow("admin", "write") && !allow("guest", "write"));
    println!("{map} | https={} | guest_read={}", ports["https"], allow("guest", "read"));
}
```

### 1. تفكيك نحو التكرار `$( $k:expr => $v:expr ),* $(,)?` من المبادئ الأولى

نمط المطابقة في `str_map!` يبدو كثيف الرموز، لكنه يتألف من 6 عناصر نحوية منتظمة:

| الرمز / المقطع | الدور النحوي | مثال مطابق أو توضيح |
| --- | --- | --- |
| **`$( ... )`** | مجموعة تكرار (Repetition Group) تلتقط سلسلة متكررة من الرموز | كل زوج `مفتاح => قيمة` يُطابق مرة داخل المجموعة |
| **`$k:expr` و `$v:expr`** | متغيّران وصفيان (Metavariables) يلتقطان أي تعبير Rust صالح (`expr`) | `"http"` و `80u16` |
| **`=>`** | رمز حرفي فاصل (Literal Token) يشترطه الماكرو كما هو بين المفتاح والقيمة | يفرض كتابة `"http" => 80u16` |
| **`,`** (قبل `*`) | فاصل التكرار (Repetition Separator) بين عنصر وآخر | `"http" => 80u16, "https" => 443u16` |
| **`*`** | مُكمِّم التكرار: **صفر أو أكثر** (مقابل `+` لـ **واحد أو أكثر**، و`?` لـ **صفر أو واحد**) | يسمح باستدعاء `str_map! {}` فارغًا دون خطأ |
| **`$(,)?`** | فاصلة ختامية اختيارية (Optional Trailing Comma) | يسمح بكتابة فاصلة بعد آخر عنصر (`443u16,`) لتسهيل الفروق في Git |

### 2. نظافة المسارات عبر `$crate::` في الماكروز المُصدَّرة (`#[macro_export]`)

النظافة النطاقية في `macro_rules!` تحمي **المتغيرات المحلية** تلقائيًا، لكنها **لا تحلّ مسارات الدوال والأنواع النسبية** من موضع تعريف الماكرو؛ بل تُحلّ المسارات من **موضع الاستدعاء (Call Site)**. إذا استدعت حزمة أخرى أو وحدة فرعية ماكرو مكتبتك دون أن تستورد دوالك المساعدة، سيفشل الترجمة ما لم تُرسِ المسار بـ **`$crate::`** (الذي يتوسّع دائمًا إلى جذر الحزمة التي عرّفت الماكرو) و**`::std::...`** لأنواع المكتبة القياسية.

```rust
pub fn tag_value(v: u32) -> String {
    format!("v={v}")
}

macro_rules! tagged {
    ($x:expr) => {
        // ✅ `$crate::` يشير دائمًا إلى جذر الحزمة المُعرِّفة مهما كان موضع الاستدعاء
        $crate::tag_value($x)
    };
}

mod caller {
    pub fn run() -> String {
        // لاحظ: لم نستورد `tag_value` داخل وحدة `caller`، ومع ذلك يعمل الماكرو بنظافة تامة!
        tagged!(42)
    }
}

fn main() {
    assert_eq!(caller::run(), "v=42");
}
```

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

fn main() { let _ = caller::run(); }
```

### 3. الماكرو الإجرائي (`#[derive]`) وتفكيك `ast.generics.split_for_impl()`

في الماكرو الإجرائي الحقيقي، إذا كان الهيكل عامًا (`struct Boxed<'a, T: Clone>(&'a T) where T: Send`)، فإن كتابة `impl #name { ... }` مباشرةً ستفشل لأن معاملات الـ Generics وقيود `where` ستضيع! لذلك توفّر `syn` دالة **`ast.generics.split_for_impl()`** (كما في الحزمة المرفقة [`examples/level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs)):

```rust
// [خارجي: يتطلب حزمة مستقلة بـ proc-macro = true مع حزمتي syn و quote]
use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, DeriveInput};

#[proc_macro_derive(TypeName)]
pub fn derive_type_name(input: TokenStream) -> TokenStream {
    let ast = parse_macro_input!(input as DeriveInput);
    let name = &ast.ident;
    let (impl_generics, ty_generics, where_clause) = ast.generics.split_for_impl();

    quote! {
        impl #impl_generics #name #ty_generics #where_clause {
            pub fn type_name() -> &'static str {
                stringify!(#name)
            }
        }
    }
    .into()
}
```

| المكوّن المُعاد من `split_for_impl()` | ما يولّده لمثال `struct Cache<'a, T: Clone> where T: Send` | موضعه في كتلة `impl` |
| --- | --- | --- |
| **`impl_generics`** | `<'a, T: Clone>` (المعاملات مع قيودها المضمّنة) | مباشرةً بعد `impl` |
| **`ty_generics`** | `<'a, T>` (أسماء المعاملات **بدون** قيود وبدون قيم افتراضية) | مباشرةً بعد اسم النوع `#name` |
| **`where_clause`** | `where T: Send` (جملة القيود الإضافية إن وُجدت) | قبل قوس الكتلة `{` |

> **تطبيق عملي قابل للتشغيل:** افحص حزمة `proc-macro = true` الكاملة لماكرو `#[derive(TypeName)]` في [`level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs) واختباراتها في [`derive_type_name.rs`](../examples/level-03-derive/tests/derive_type_name.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-03-derive
> ```

> **مختبر بداية عملي (`Starter Lab`):** طبّق الماكرو التصريحي `sum_squared!` بنظافة نطاقية ومنع التقييم المزدوج في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

### خطأ قريب (Near-Miss)

```rust
macro_rules! make_fn {
    // ❌ استخدام محدد خاطئ: اسم الدالة يجب أن يكون `ident` وليس `expr`!
    ($name:expr) => { fn $name() -> u32 { 1 } }; // error: expected identifier, found metavariable
}
make_fn!(hello);
fn main() {}
```

**لماذا يفشل؟** المحدّد `$name:expr` يُعامل كتعبير قيمي لا كمُعرّف اسمي؛ لتوليد اسم دالة أو متغير أو هيكل استخدم **`$name:ident`**.

## مقارنة أنواع الماكروز في Rust

| النوع | الصيغة | أين يُعرَّف؟ | أبرز استخداماته |
| --- | --- | --- | --- |
| **Declarative (`macro_rules!`)** | `vec![1, 2]` / `policy!{...}` | في أي ملف داخل الحزمة | تقليل التكرار، تنفيذ Trait لعدة أنواع، **بناء DSLs صفرية التكلفة** |
| **Derive Proc Macro** | `#[derive(Serialize, Debug)]` | حزمة `proc-macro = true` مستقلة | توليد تنفيذ تلقائي لـ Traits على `struct`/`enum` |
| **Attribute Proc Macro** | `#[tokio::main]` / `#[get("/")]` | حزمة `proc-macro = true` مستقلة | تحويل أو تغليف دالة/هيكل كامل بسمة مخصصة |
| **Function-like Proc Macro** | `sql!("SELECT ...")` | حزمة `proc-macro = true` مستقلة | تحليل DSL معقّدة والتحقق منها وقت الترجمة |

- **محدّدات الأجزاء (Fragment Specifiers):** `ident` (مُعرّف)، `expr` (تعبير)، `literal` (ثابت نصي/عددي)، `ty` (نوع)، `pat` (نمط)، `stmt` (عبارة)، `block` (كتلة `{}`), `tt` (أي Token Tree مرن).

## لماذا يعمل هكذا ومتى يتوقف؟

- **النظافة النطاقية (Hygiene) ولغات DSL:** المتغيرات المنشأة داخل `macro_rules!` (مثل `map`) لا تتصادم مع كود المستدعي؛ وبما أن الماكرو يتوسّع إلى كود Rust قياسي (`match` مثلًا)، فإن الـ DSL تمنحك صياغة واضحة لقواعد التوجيه أو الصلاحيات أو انتقالات الحالة بـ **صفر تكلفة وقت تشغيل**.
- **متى تتجنب الماكروز؟** إذا كانت دالة عامة (`fn f<T: Trait>`) أو Trait يؤدي الغرض، فاخترها دائمًا؛ الماكروز تصعّب القراءة، تبطّئ الترجمة (خصوصًا Proc Macros مع `syn`)، وتُعقّد رسائل الخطأ.

## خطأ شائع

> **الخطأ:** اللجوء إلى `proc-macro` مع `syn`/`quote` لمهمة بسيطة أو DSL خفيفة يمكن حلها بـ 5 أسطر من `macro_rules!` أو بدالة Generic.
> **التصحيح:** ابدأ بالترتيب: **دالة/Generic أولًا** → **`macro_rules!` ثانيًا** → **Proc Macro أخيرًا** فقط عندما تحتاج تحليل بنية `struct`/`enum` أو قواعد نحوية معقدة وقت الترجمة.

## توقّع النتيجة

كم مرة تُقيَّم الدالة `inc()` عند تمريرها إلى هذا الماكرو؟

```rust
macro_rules! twice_sum { ($x:expr) => { $x + $x }; }
fn main() {
    let mut n = 0;
    let mut inc = || { n += 1; n };
    let res = twice_sum!(inc());
    println!("res={res}, n={n}");
}
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`res=3, n=2`**؛ لأن `$x` يُستبدل بالتعبير `inc()` مرتين (`inc() + inc()` = `1 + 2 = 3`). لتجنب التقييم المزدوج، اربط القيمة أولًا بـ `{ let v = $x; v + v }`.

</details>

## تحدي

اكتب ماكرو تصريحي `sum_all!` يستقبل عددًا متغيرًا من التعبيرات العددية (`u64`) ويحسب مجموعها دون تقييم أي تعبير أكثر من مرة (مع دعم حالة عدم وجود معاملات بإرجاع `0u64`).

<details><summary>الحل المقترح</summary>

```rust
macro_rules! sum_all {
    () => { 0u64 };
    ( $( $x:expr ),+ $(,)? ) => {{
        let mut total = 0u64;
        $( total += $x; )+
        total
    }};
}
fn main() {
    assert_eq!(sum_all!(), 0);
    assert_eq!(sum_all!(10, 20, 30,), 60);
    println!("sum={}", sum_all!(1, 2, 3, 4));
}
```

</details>

---

- `macro_rules!` يطابق Token Trees بنظافة نطاقية (Hygiene)، واستخدم **`$crate::`** لتأمين مسارات الماكروز المُصدَّرة وبناء **DSLs** صفرية التكلفة.
- الماكروز الإجرائية (`Derive`, `Attribute`, `Function-like`) تعيش في حزمة `proc-macro = true` وتستخدم `syn` و `quote` و **`ast.generics.split_for_impl()`** للحفاظ على معاملات الـ Generics وقيود `where`.
- فضّل الدوال والـ Generics دائمًا قبل الماكروز، واحذر من التقييم المزدوج لـ `$x:expr`.

**المصادر:** [The Little Book of Rust Macros (`tlborm`)](https://lukaswirth.dev/tlborm/)، [The Rust Reference (Macros By Example, Hygiene)](https://doc.rust-lang.org/reference/)، [The Rust Programming Language (Ch. 20.5)](https://doc.rust-lang.org/book/)، [Effective Rust (Item 28)](https://effective-rust.com/) | **السابق:** [3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق](03-testing-and-documentation.md) | **التالي:** [3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`](05-cli-streams-files-and-processes.md)
