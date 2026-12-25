# 3.4 الماكروز التصريحية والإجرائية (`macro_rules!`، `DSLs`، و Proc Macros)

الماكرو في Rust ليس استبدال نصوص أعمى كما في `#define` بلغة C؛ هو **توليد شجرة كود (Token Tree / AST) وقت الترجمة** يُفحص كاملًا بنظام الأنواع والملكية — ويأتي بصورتين: **ماكرو تصريحي (`macro_rules!`)** لمطابقة الأنماط وبناء **لغات خاصة بالمجال (DSLs)**، و**ماكرو إجرائي (Procedural Macro)** يعالج الكود كدالة Rust كاملة.

**خريطة الدرس:** نبدأ بنحو التكرار في `macro_rules!` (`$(...)*`) عبر مثالين متدرّجين (النظافة النطاقية ثم `DSL` مصغّرة)، ثم ننتقل إلى `$crate::` و`TT-Muncher` والماكروز الإجرائية (`Derive`، `Attribute`، `Function-like`)، ونختم بحدود الاستخدام والأخطاء الشائعة.

## نحو التكرار في `macro_rules!`: `$( $k:expr => $v:expr ),* $(,)?`

على عكس `#define` في لغة C الذي يلصق النصوص بلا وعي بالنحو، يعمل `macro_rules!` كمطابق أنماط فوق **شجرة الرموز (`Token Tree`)**: كل قاعدة تأخذ الشكل `(النمط) => { التوسعة }`، ثم يفحص `rustc` الكود المُولَّد كاملًا بنظام الأنواع والملكية. قبل قراءة أول ماكرو، ثبّت العناصر النحوية الستة التي يتألف منها أي نمط تكرار:

| الرمز / المقطع | الدور النحوي | مثال مطابق أو توضيح |
| --- | --- | --- |
| **`$( ... )`** | مجموعة تكرار (Repetition Group) تلتقط سلسلة متكررة من الرموز | كل زوج `مفتاح => قيمة` يُطابق مرة داخل المجموعة |
| **`$k:expr` و `$v:expr`** | متغيّران وصفيان (Metavariables) يلتقطان أي تعبير Rust صالح (`expr`) أو قيمة حرفية (`$role:literal`) | `"http"` و `80u16` |
| **`=>`** | رمز حرفي فاصل (Literal Token) يشترطه الماكرو كما هو بين المفتاح والقيمة | يفرض كتابة `"http" => 80u16` |
| **`,`** (قبل `*`) | فاصل التكرار (Repetition Separator) بين عنصر وآخر | `"http" => 80u16, "https" => 443u16` |
| **`*`** | مُكمِّم التكرار: **صفر أو أكثر** (مقابل `+` لـ **واحد أو أكثر**، و`?` لـ **صفر أو واحد**) | يسمح باستدعاء `str_map! {}` فارغًا دون خطأ |
| **`$(,)?`** | فاصلة ختامية اختيارية (Optional Trailing Comma) | يسمح بكتابة فاصلة بعد آخر عنصر (`443u16,`) لتسهيل الفروق في Git |

## مثال عملي: `macro_rules!` بالنظافة النطاقية ولغة مصغّرة (`DSL`)

### 1. بناء `HashMap` مع التكرار والنظافة النطاقية (`Hygiene`)

لاحظ أن المتغير الداخلي `map` داخل `str_map!` **لا يتصادم** مع المتغير `map` في نطاق المستدعي بفضل النظافة النطاقية في Rust:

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

### 2. لغة خاصة بالمجال (`DSL`) صفرية التكلفة عبر `macro_rules!`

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

### نظافة المسارات عبر `$crate::` والفرق بين `#[macro_export]` و `pub(crate) use`

النظافة النطاقية في `macro_rules!` تحمي **المتغيرات المحلية** تلقائيًا، لكنها **لا تحلّ مسارات الدوال والأنواع النسبية** من موضع تعريف الماكرو؛ بل تُحلّ المسارات من **موضع الاستدعاء (`Call Site`)**. فإذا استدعت حزمة أخرى أو وحدة فرعية ماكرو مكتبتك دون أن تستورد دوالك المساعدة، يفشل الترجمة ما لم تُرسِ المسار بـ **`$crate::`** (الذي يتوسّع دائمًا إلى جذر الحزمة المُعرِّفة) و **`::std::...`** لأنواع المكتبة القياسية:

```rust
pub fn tag_value(v: u32) -> String {
    format!("v={v}")
}

#[macro_export]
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

#[test]
fn tagged_resolves_via_crate_path() {
    assert_eq!(caller::run(), "v=42");
}
```

في المقابل، يكشف الخطأ القريب التالي كيف يؤدي حذف `$crate::` إلى فشل حلّ المسار داخل وحدة مستدعية لا تستورد الدالة:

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

أمّا **رؤية الماكرو وإعادة تصديره** فتخضع لقواعد مختلفة عن الدوال العادية لأن `macro_rules!` يكون خاصًا بالحزمة افتراضيًا:

- **تصدير داخلي داخل الحزمة فقط:** عرّف الماكرو داخل الوحدة ثم أعد تصديره بـ **`pub(crate) use my_macro;`** (بعد تعريفه) لإتاحته تحت مسار منظم مثل `crate::utils::my_macro`.
- **تصدير عام لمستهلكي الحزمة الخارجيين:** السمة **`#[macro_export]`** إلزامية وترفع الماكرو إلى جذر الحزمة؛ وإن أردت عرضه ضمن وحدة فرعية منظّمة فأخفه من الجذر بـ `#[doc(hidden)]` ثم أعد تصديره عبر `pub use crate::my_macro;`.
- **رفض `pub use` بلا `#[macro_export]` (`E0364`):** محاولة إعادة تصدير ماكرو غير موسوم بـ `#[macro_export]` عبر `pub use` يرفضها المترجم فورًا كما في الخطأ القريب التالي:

```rust
// ❌ خطأ قريب (E0364): `pub use` لماكرو بدون `#[macro_export]` مرفوض؛ استخدم `pub(crate) use` داخليًا أو `#[macro_export]` خارجيًا
mod inner {
    macro_rules! helper {
        () => { 1u32 };
    }
    pub use helper; // خطأ ترجمة E0364: `helper` is only public within the crate, and cannot be re-exported outside
}
```

### 3. ملتهم الرموز (`TT-Muncher`) في `macro_rules!` وحدّ العودية وتكلفة الترجمة

عندما لا يكفي التكرار المنتظم `$(...)*` — مثل تحليل DSL ذات بنود **غير متجانسة** (`flag verbose;` بجانب `set timeout = 30;`) — نستخدم نمط **TT-Muncher** (التهام الرموز تدريجيًا عبر قواعد داخلية تبدأ بـ `@munch` وتلتقط الباقي في `$($rest:tt)*`):

```rust
macro_rules! kv_spec {
    // 1) حالة الأساس: لم يبقَ أي رموز (قواعد @munch يجب أن تسبق القاعدة العامة $($tokens:tt)*!)
    ( @munch $out:ident; ) => {};

    // 2) راية منطقية `flag <ident>;`
    ( @munch $out:ident; flag $name:ident; $($rest:tt)* ) => {
        $out.push((stringify!($name), String::from("true")));
        kv_spec!(@munch $out; $($rest)*);
    };

    // 3) تعيين قيمة `set <ident> = <expr>;`
    ( @munch $out:ident; set $name:ident = $val:expr; $($rest:tt)* ) => {
        $out.push((stringify!($name), ($val).to_string()));
        kv_spec!(@munch $out; $($rest)*);
    };

    // 4) نقطة الدخول العامة: تُهيئ المتجه وتستدعي القاعدة الداخلية @munch
    ( $($tokens:tt)* ) => {{
        let mut entries: Vec<(&'static str, String)> = Vec::new();
        kv_spec!(@munch entries; $($tokens)*);
        entries
    }};
}

let cfg = kv_spec! {
    flag strict_tls;
    set max_conns = 128u16;
    flag audit_log;
};
assert_eq!(
    cfg,
    vec![
        ("strict_tls", "true".to_string()),
        ("max_conns", "128".to_string()),
        ("audit_log", "true".to_string()),
    ]
);
println!("parsed {} entries", cfg.len());
// parsed 3 entries
```

- **حدّ العودية (`#![recursion_limit]`):** الحد الافتراضي في `rustc` هو **`128`** استدعاءً متداخلًا للماكرو. كل خطوة في TT-Muncher تستهلك مستوى عودية؛ لذا إذا تجاوزت المدخلات 128 بندًا سيتوقف المترجم طالبًا رفع الحد (`#![recursion_limit = "256"]`).
- **تكلفة الترجمة ($O(N^2)$):** لأن `$($rest:tt)*` يعيد تمرير بقية الرموز في كل استدعاء عودي، فإن معالجة $N$ رمزًا قد تكلّف نسخًا تربيعيًا $O(N^2)$ وقت الترجمة. استخدم التكرار المباشر `$(...)*` متى أمكن، واحجز TT-Muncher لقواعد صغيرة غير متجانسة أو انتقل إلى Proc Macro للغات DSL الكبيرة.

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

- **فخّ ترتيب القواعد والرموز اللاحقة (`Follow-Set`):** وضع القاعدة العامة `($($tokens:tt)*)` قبل قواعد `@munch` يجعل الاستدعاء العودي يطابق القاعدة العامة نفسها إلى ما لا نهاية حتى ضرب حدّ العودية؛ كما لا يجوز أن يتبع `$v:expr` إلا رموز فاصلة محدّدة (مثل `;` أو `,` أو `=>`) لضمان عدم التباس التحليل النحوي.

### 4. الماكروز الإجرائية الثلاثة (`Derive`، `Attribute`، `Function-Like`) وتشخيصات `syn::Error::new_spanned`

#### أ) ماكرو الاشتقاق (`#[proc_macro_derive]`) وتفكيك `ast.generics.split_for_impl()`

في الماكرو الإجرائي الحقيقي، إذا كان الهيكل عامًا (`struct Boxed<'a, T: Clone>(&'a T) where T: Send`)، فإن كتابة `impl #name { ... }` مباشرةً ستفشل لأن معاملات الـ Generics وقيود `where` ستضيع! لذلك توفّر `syn` دالة **`ast.generics.split_for_impl()`** (كما في الحزمة المرفقة [`examples/level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs)):

```rust
// [خارجي: يتطلب حزمة مستقلة بـ proc-macro = true مع حزمتي syn و quote]
use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, Data, DeriveInput};

#[proc_macro_derive(TypeName)]
pub fn derive_type_name(input: TokenStream) -> TokenStream {
    let ast = parse_macro_input!(input as DeriveInput);
    if let Data::Union(u) = &ast.data {
        // تشخيص دقيق يشير مباشرةً إلى كلمة `union` في كود المستدعي بدل panic! مبهم
        return syn::Error::new_spanned(u.union_token, "TypeName لا يدعم union")
            .to_compile_error()
            .into();
    }
    let name = &ast.ident;
    // تجريد بادئة المعرّفات الخام `r#` (مثل `struct r#type;`) حتى لا يعود النص `"r#type"`
    let clean_name_owned = name.to_string();
    let clean_name = clean_name_owned.strip_prefix("r#").unwrap_or(&clean_name_owned);
    let (impl_generics, ty_generics, where_clause) = ast.generics.split_for_impl();

    quote! {
        impl #impl_generics #name #ty_generics #where_clause {
            pub fn type_name() -> &'static str {
                #clean_name
            }
        }
    }
    .into()
}
```

- **تنظيف المعرّفات الخام (`r#`):** استخدام `stringify!(#name)` مباشرةً يُبقي البادئة `r#` في أسماء مثل `struct r#type;`؛ تجريدها عبر `strip_prefix("r#")` يعيد الاسم الحقيقي `"type"`.

| المكوّن المُعاد من `split_for_impl()` | ما يولّده لمثال `struct Cache<'a, T: Clone> where T: Send` | موضعه في كتلة `impl` |
| --- | --- | --- |
| **`impl_generics`** | `<'a, T: Clone>` (المعاملات مع قيودها المضمّنة) | مباشرةً بعد `impl` |
| **`ty_generics`** | `<'a, T>` (أسماء المعاملات **بدون** قيود وبدون قيم افتراضية) | مباشرةً بعد اسم النوع `#name` |
| **`where_clause`** | `where T: Send` (جملة القيود الإضافية إن وُجدت) | قبل قوس الكتلة `{` |

#### ب) ماكرو السمة (`#[proc_macro_attribute]`)

يتلقى ماكرو السمة معاملَين: `attr: TokenStream` (مثل `"auth.login"` داخل `#[audit_call("auth.login")]`) و `item: TokenStream` (العنصر المُعلَّم مثل دالة `syn::ItemFn` بميزة `"full"` في `syn`). نبني هذا التحويل عديم الحالة (`Stateless`) على خطوتين واضحتين.

**الخطوة 1 — التحقق الدلالي المبكّر:** نُحلّل الوسم والدالة، ونرفض الوسم الفارغ أو `const fn` فورًا عبر `syn::Error::new_spanned` حتى يظهر خطأ الترجمة تحت الرمز المخالف بدقة:

```rust
// [خارجي: proc-macro = true مع syn = { version = "2", features = ["full"] }]
use proc_macro::TokenStream;
use syn::{parse_macro_input, ItemFn, LitStr};

fn validate_audit_target(tag: &LitStr, func: &ItemFn) -> syn::Result<()> {
    if tag.value().trim().is_empty() {
        return Err(syn::Error::new_spanned(tag, "وسم audit_call لا يجوز أن يكون فارغًا"));
    }
    // رفض const fn صراحةً لأن التسجيل عبر eprintln! يعمل وقت التشغيل فقط
    if let Some(constness) = &func.sig.constness {
        return Err(syn::Error::new_spanned(constness, "audit_call لا يدعم const fn"));
    }
    Ok(())
}
```

**الخطوة 2 — توليد الدالة المرافقة وحقن سطر التدقيق:** نُمرّر سمات `#[cfg(...)]` إلى الدالة المرافقة `<fn_name>_audit_tag()` حتى لا تبقى عناصر يتيمة عند تعطيل ميزة، ونُجرّد بادئة المعرّفات الخام `r#`، ثم نحقن `::std::eprintln!` بمسار مطلق قبل جسم الدالة الأصلي:

```rust
// [خارجي: proc-macro = true مع syn = { version = "2", features = ["full"] } و quote = "1"]
use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::{parse_macro_input, ItemFn, LitStr};

#[proc_macro_attribute]
pub fn audit_call(attr: TokenStream, item: TokenStream) -> TokenStream {
    let tag = parse_macro_input!(attr as LitStr);
    let func = parse_macro_input!(item as ItemFn);
    if let Err(err) = validate_audit_target(&tag, &func) {
        return err.to_compile_error().into();
    }
    let cfg_attrs: Vec<_> = func.attrs.iter().filter(|a| a.path().is_ident("cfg")).collect();
    let (attrs, vis, sig, block) = (&func.attrs, &func.vis, &func.sig, &func.block);
    let raw_name = sig.ident.to_string();
    let clean_name = raw_name.strip_prefix("r#").unwrap_or(&raw_name);
    let tag_fn = format_ident!("{}_audit_tag", clean_name);

    quote! {
        #(#cfg_attrs)*
        #vis const fn #tag_fn() -> &'static str { #tag }

        #(#attrs)*
        #vis #sig {
            ::std::eprintln!("[audit:{}]", #tag);
            #block
        }
    }
    .into()
}
```

- **حدود هندسية حرجة في `#[audit_call]`:**
  - **نطاق الدالة المرافقة ودوال `impl`:** توليد دالة حرة `<fn>_audit_tag()` يعمل مع الدوال الحرة فقط ولا يصلح داخل كتل `impl`؛ لدعم دوال `impl` يُكتفى بالحقن داخل جسم الدالة أو توليد دالة مرتبطة مناسبة.
  - **سلوك `async fn`:** في الدوال غير المتزامنة، يُحقَن `::std::eprintln!` داخل جسم الـ `Future` المُولَّد؛ لذا يُطبع سطر التدقيق عند **أول `poll()`** وليس عند مجرد إنشاء الـ `Future` (فإذا أُسقط الـ `Future` دون `poll` فلن يُطبع شيء).
  - **التوسّع إلى عدّادات مشتركة بين الخيوط:** إذا احتجت لاحقًا إلى عدّاد استدعاءات عالمي آمن عبر عدة خيوط، فستبنيه بالمتغيرات الذرّية التي ندرسها في [4.2 الذرّيات وترتيب الذاكرة](../level-04-concurrency-and-tokio/02-atomics-and-memory-ordering.md).

#### ج) الماكرو الدالّي (`#[proc_macro]` — Function-Like)

يحلّل الماكرو الدالّي لغة DSL مخصصة بالكامل عبر خطوتين مستقلتين: بناء شجرة AST وتنفيذ `syn::parse::Parse` أولًا، ثم التحقق الدلالي وتوليد كود Rust النهائي.

**الخطوة 1 — تحليل قواعد DSL إلى شجرة AST:** يقرأ `RouteEntry` طريقة HTTP ثم المسار النصي ثم الرمز `=>` ثم اسم المعالج، ويجمع `RouteTable` قائمةً مفصولةً بـ `;` عبر `Punctuated::parse_terminated`:

```rust
// [خارجي: proc-macro = true مع syn = { version = "2", features = ["full"] }]
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::{Ident, LitStr, Token};

struct RouteEntry {
    method: Ident,
    path: LitStr,
    handler: Ident,
}

impl Parse for RouteEntry {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let method: Ident = input.parse()?;
        let path: LitStr = input.parse()?;
        input.parse::<Token![=>]>()?;
        let handler: Ident = input.parse()?;
        Ok(Self { method, path, handler })
    }
}

struct RouteTable {
    entries: Punctuated<RouteEntry, Token![;]>,
}

impl Parse for RouteTable {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        Ok(Self { entries: Punctuated::parse_terminated(input)? })
    }
}
```

**الخطوة 2 — التحقق من المسارات وتوليد موجه `match`:** نتحقّق وقت الترجمة من أن طريقة HTTP مسموح بها وأن المسار يبدأ بـ `'/'`، وإلا نُعيد خطأً محدد الموضع عبر `syn::Error::new_spanned`، ثم نُنتج إغلاق التوجيه بـ `quote!` (للمشروع الكامل القابل للتشغيل والتوسيع عبر `cargo expand` راجع [`examples/level-03-derive`](../examples/level-03-derive/src/lib.rs)):

```rust
// [خارجي: proc-macro = true مع syn = { version = "2", features = ["full"] } و quote = "1"]
use proc_macro::TokenStream;
use quote::quote;
use syn::parse_macro_input;

#[proc_macro]
pub fn route_table(input: TokenStream) -> TokenStream {
    let table = parse_macro_input!(input as RouteTable);
    let mut arms = Vec::new();
    for entry in &table.entries {
        let m = entry.method.to_string();
        if !matches!(m.as_str(), "GET" | "POST" | "PUT" | "DELETE") {
            return syn::Error::new_spanned(&entry.method, "طريقة HTTP غير مدعومة")
                .to_compile_error()
                .into();
        }
        if !entry.path.value().starts_with('/') {
            return syn::Error::new_spanned(&entry.path, "مسار التوجيه يجب أن يبدأ بـ '/'")
                .to_compile_error()
                .into();
        }
        let path = &entry.path;
        let handler = &entry.handler;
        arms.push(quote! { (#m, #path) => ::core::option::Option::Some(#handler()), });
    }
    quote! {
        |method: &str, path: &str| match (method, path) {
            #(#arms)*
            _ => ::core::option::Option::None,
        }
    }
    .into()
}
```

#### د) تشخيصات أخطاء دقيقة الموضع (`syn::Error::new_spanned` مقابل `panic!`)

| الأسلوب | أين يضع `rustc` التسطير الأحمر؟ | الأثر على تجربة المطوّر |
| --- | --- | --- |
| **`panic!("bad path")`** | على اسم الماكرو نفسه فقط مع رسالة «proc-macro panicked» | سيئ جدًا؛ يخفي أي حقل أو رمز بالضبط سبب الخطأ |
| **`syn::Error::new_spanned(&node, "...") .to_compile_error()`** | **تحت الرمز المخالف بدقة** (`&entry.path` أو `&tag`) مع رسالة عربية/إنجليزية واضحة | معيار الإنتاج (مثل `serde` و `clap` و `thiserror`)؛ يُولّد `compile_error!(...)` محفوظ الموضع (`Span`) |

### 5. تنقيح الماكروز، اختبارات فشل الترجمة، وبناء `proc-macro` بصفر تبعيات

- **رؤية الكود المُولَّد بـ `cargo expand`:** قبل مطاردة خطأ غامض في ماكرو، ثبّت `cargo-expand` (`cargo install cargo-expand`) وشغّله لعرض كود Rust النهائي بعد توسعة جميع الماكروز:
  ```bash
  cargo expand --manifest-path examples/Cargo.toml -p level-03-derive --test derive_type_name
  ```
- **التحقق من تشخيصات الأخطاء (`trybuild` و `compile_fail`):** للتأكد من أن الماكرو يرفض المدخلات غير الصالحة برسالة خطأ دقيقة، لديك أداتان متكاملتان:
  - **توثيق `compile_fail` المدمج في `rustdoc`:** بصفر تبعيات خارجية، يمكنك وضع مثال غير صالح داخل تعليق توثيق مع وسم `compile_fail` كي يتحقق `cargo test --doc` من أن `compile_error!` يوقف الترجمة فعلًا.
  - **اختبارات UI الذهبية بـ `trybuild`:** عندما تريد تثبيت نص الخطأ وموضعه الدقيق عبر ملفات `.stderr` مرجعية، أضف `trybuild` تحت `[dev-dependencies]` (كما في [`tests/ui_diagnostics.rs`](../examples/level-03-derive/tests/ui_diagnostics.rs)):
  ```rust
  // [خارجي: يتطلب trybuild تحت dev-dependencies وملفات tests/ui/*.rs + *.stderr]
  #[test]
  fn proc_macro_ui_diagnostics() {
      let t = trybuild::TestCases::new();
      t.pass("tests/ui/valid_macros.rs");
      t.compile_fail("tests/ui/union_unsupported.rs");
      t.compile_fail("tests/ui/empty_audit_tag.rs");
      t.compile_fail("tests/ui/const_fn_audit_call.rs");
      t.compile_fail("tests/ui/invalid_method.rs");
      t.compile_fail("tests/ui/missing_leading_slash.rs");
      t.compile_fail("tests/ui/duplicate_route.rs");
  }
  ```
  عند تغيّر تنسيق تشخيصات `rustc` بين إصدارات المترجم، حدّث لقطات `.stderr` المرجعية عبر `TRYBUILD=overwrite cargo test --manifest-path examples/Cargo.toml -p level-03-derive --test ui_diagnostics` ثم راجع الفروق قبل الاعتماد.
- **بناء `proc-macro` بصفر تبعيات خارجية (`proc_macro::TokenStream` و `TokenTree`):** مكتبتا `syn` و`quote` تزيدان زمن الترجمة؛ أما في الماكروز المركّزة فيكفي التكرار على عناصر **`proc_macro::TokenTree`** الأربع (`Ident`، `Punct`، `Literal`، و`Group` مع `Delimiter::Brace`/`Parenthesis`) وإصدار **`::core::compile_error!(...)`** عند أي بنية غير مدعومة (`enum`/`union` أو وسم فارغ).

**مختبر بداية عملي (`Starter Lab` — ابدأ به قبل المرجع):**
- نفّذ الماكروز الإجرائية في [`ex-03-proc-macro/src/lib.rs`](../exercises/ex-03-errors-and-macros/ex-03-proc-macro/src/lib.rs): أكمل **`#[derive(AuditFields)]`** لاستخراج أسماء الحقول وعددها، و **`#[trace_tag]`** للتحقق من الوسم النصي وتوليد الدالة المرافقة.
- أكمل الماكرو التصريحي `sum_squared!` وملتهم الرموز `header_rules!` في [`ex-03-errors-and-macros/src/lib.rs`](../exercises/ex-03-errors-and-macros/src/lib.rs)، ثم شغّل `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

> **مرجع مقارنة بعد الحل:** بعد إتمام مختبر البداية، قارن حلّك بحزمة `proc-macro = true` المبنية بـ `syn`/`quote` و`trybuild` (`#[derive(TypeName)]`، `#[audit_call]`، و `route_table!`) في [`level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs) و[`derive_type_name.rs`](../examples/level-03-derive/tests/derive_type_name.rs) و[`ui_diagnostics.rs`](../examples/level-03-derive/tests/ui_diagnostics.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-03-derive
> ```

### خطأ قريب (Near-Miss)

في `macro_rules!` يحدّد كل محدّد جزء (**Fragment Specifier**) السياق النحوي الذي يصحّ فيه استخدام المتغير الميتا؛ فالمحدّد `:expr` يمثّل تعبيرًا قيميًا لا اسمًا، ولذلك يفشل استخدامه موضع اسم دالة بعد الكلمة المفتاحية `fn` كما يظهر هنا:

<!-- verify: uncoded-compile-fail -->
```rust
macro_rules! make_fn {
    // ❌ استخدام محدد خاطئ: اسم الدالة يجب أن يكون `ident` وليس `expr`!
    ($name:expr) => { fn $name() -> u32 { 1 } }; // error: expected identifier, found metavariable
}
make_fn!(hello);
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
  - **تغيير `$x:expr` في Edition 2024 (`expr_2021`):** بدءًا من **Edition 2024**، يطابق `$x:expr` أيضًا كتل `const { ... }` وتعبير `_`؛ إذا كان لديك ماكرو يعتمد على قواعد Edition 2021 (مثل وجود ذراع منفصلة لـ `_` أو `const`) فاستخدم **`$x:expr_2021`** للحفاظ على التوافق.

## لماذا يعمل هكذا ومتى يتوقف؟

- **النظافة النطاقية (Hygiene) ولغات DSL:** المتغيرات المنشأة داخل `macro_rules!` (مثل `map`) لا تتصادم مع كود المستدعي؛ وبما أن الماكرو يتوسّع إلى كود Rust قياسي (`match` مثلًا)، فإن الـ DSL تمنحك صياغة واضحة لقواعد التوجيه أو الصلاحيات أو انتقالات الحالة بـ **صفر تكلفة وقت تشغيل**.
- **نمط حزمة الواجهة (`Facade Crate Pattern`):** حزمة `proc-macro = true` **لا تستطيع تصدير أنواع أو سمات أو دوال عادية** (تُصدّر فقط دوال الماكرو الإجرائي)؛ لذا تنشر المكتبات الإنتاجية (مثل `serde` + `serde_derive` أو `thiserror` + `thiserror-impl`) حزمة مكتبة عادية تُعرّف السمات والأنواع وتعيد تصدير الماكروز من حزمة `proc-macro` الداخلية.
- **المخاطر الأمنية لتنفيذ `proc-macro` غير المعزول:** تمامًا مثل `build.rs`، تُترجَم حزم `proc-macro` وتُنفَّذ **بصلاحيات المطور كاملة دون عزل (Unsandboxed)** ليس فقط عند `cargo build`، بل حتى أثناء **`cargo check`** و **`cargo clippy`** وفهرسة **`rust-analyzer`** في المحرر! راجع تبعيات `proc-macro` بعناية عبر `cargo-vet` و `cargo-deny`.
- **متى تتجنب الماكروز؟** إذا كانت دالة عامة (`fn f<T: Trait>`) أو Trait يؤدي الغرض، فاخترها دائمًا؛ الماكروز تصعّب القراءة، تبطّئ الترجمة (خصوصًا Proc Macros مع `syn`)، وتُعقّد رسائل الخطأ.

## خطأ شائع

> **الخطأ:** اللجوء إلى `proc-macro` مع `syn`/`quote` لمهمة بسيطة أو DSL خفيفة يمكن حلها بـ 5 أسطر من `macro_rules!` أو بدالة Generic.
> **التصحيح:** ابدأ بالترتيب: **دالة/Generic أولًا** → **`macro_rules!` ثانيًا** → **Proc Macro أخيرًا** فقط عندما تحتاج تحليل بنية `struct`/`enum` أو قواعد نحوية معقدة وقت الترجمة.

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

- `macro_rules!` يطابق Token Trees بنظافة نطاقية (Hygiene)، واستخدم **`$crate::`** لتأمين مسارات الماكروز المُصدَّرة وبناء **DSLs** صفرية التكلفة.
- الماكروز الإجرائية (`Derive`, `Attribute`, `Function-like`) تعيش في حزمة `proc-macro = true` وتستخدم `syn` و `quote` و **`ast.generics.split_for_impl()`** للحفاظ على معاملات الـ Generics وقيود `where`.
- فضّل الدوال والـ Generics دائمًا قبل الماكروز، واحذر من التقييم المزدوج لـ `$x:expr`.

**المصادر:** [The Little Book of Rust Macros (`tlborm`)](https://lukaswirth.dev/tlborm/)، [The Rust Reference (Macros By Example, Hygiene)](https://doc.rust-lang.org/reference/)، [The Rust Programming Language (Ch. 20.5)](https://doc.rust-lang.org/book/)، [Effective Rust (Item 28)](https://effective-rust.com/) | **السابق:** [3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق](03-testing-and-documentation.md) | **التالي:** [3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`](05-cli-streams-files-and-processes.md) | **الدليل:** [دليل المستوى](./README.md)
