# 3.4ب الماكروز الإجرائية (`Procedural Macros`: `Derive`, `Attribute`, `Function-Like`)

عندما يعجز `macro_rules!` عن فحص حقول هيكل (`struct`) أو تحويل دالة كاملة أو تحليل لغة خاصة بالمجال (`DSL`) معقّدة برسائل خطأ دقيقة الموضع، تمنحك Rust **الماكروز الإجرائية (`Procedural Macros`)**: دوال Rust كاملة تُترجَم داخل حزمة مستقلة (`proc-macro = true`) لتستقبل تيار رموز (`TokenStream`) وتُعيد `TokenStream` جديدًا يفحصه المترجم كاملًا.

**خريطة الدرس:** نبدأ بمعمارية حزمة `proc-macro = true` وتجريد المعرّفات الخام، ثم نبني تدريجيًا الأنواع الثلاثة — **الاشتقاق (`Derive`)**، **السمة (`Attribute`)**، و**الدالّي (`Function-Like`)** — ثم ندرس تشخيصات `syn::Error::new_spanned` وأدوات `cargo expand` و `trybuild`، ونختم بملحق مرجعي اختياري.

## 1. معمارية حزمة `proc-macro = true` وتجريد المعرّفات الخام

**المشكلة في جملة:** لماذا تُعزل الماكروز الإجرائية في حزمة مستقلة، وكيف نحمي الأسماء المولَّدة من تسرب بادئة المعرّفات الخام `r#` (مثل `struct r#type;`)؟

**تشبيه حسي واضح:** حزمة الماكرو الإجرائي تشبه **ملحقًا (Plugin) يُشغّله المترجم أثناء البناء** لتوليد كود Rust قبل الترجمة النهائية، بينما يشبه تجريد `r#` نزع غلاف الحماية عن كلمة محجوزة قبل طباعتها كاسم؛ ويتوقف التشبيه الأمني لأن هذا الملحق يعمل **بصلاحيات المطور كاملة دون عزل (`Unsandboxed`)**!

- **حزمة مستقلة ونمط الواجهة (`Facade Crate`):** يجب إعلان `[lib] proc-macro = true` في `Cargo.toml`، ولا تُصدّر الحزمة إلا دوال الماكرو؛ لذلك تنشر المكتبات (مثل `serde` + `serde_derive`) حزمة واجهة عادية تعيد تصدير الماكروز.
- **خيار صفر تبعيات (`proc_macro::TokenTree`):** للماكروز المركّزة يكفي التكرار على `Ident` و `Punct` و `Literal` و `Group` وإصدار `::core::compile_error!(...)` دون كلفة ترجمة `syn` و `quote`.
- **المخاطر الأمنية:** تُنفَّذ حزم `proc-macro` بلا عزل أثناء `cargo build` و `cargo check` وفهرسة `rust-analyzer`؛ دقّق تبعياتها دائمًا عبر `cargo-vet` و `cargo-deny`.

**كود قصير:**

```rust
fn clean_ident(raw: &str) -> &str {
    raw.strip_prefix("r#").unwrap_or(raw)
}

fn main() {
    assert_eq!(clean_ident("r#type"), "type");
    assert_eq!(clean_ident("Policy"), "Policy");
    println!("clean={}", clean_ident("r#type"));
    // clean=type
}
```

**ما يحدث خطوة خطوة:**
1. إذا عرّف المستدعي هيكلًا باسم محجوز مثل `struct r#type;`، يصل اسمه النصي إلى `clean_ident` كقيمة `raw` تساوي `"r#type"`.
2. الدالة `strip_prefix("r#")` تُزيل البادئة عند وجودها وتُعيد الاسم الصافي `"type"` دون تخصيص ذاكرة جديد.

---

## مثال عملي: ماكرو الاشتقاق (`#[proc_macro_derive]`) وتفكيك `split_for_impl()`

### أ) الخطوة 1: تحليل `DeriveInput` ورفض البنى غير المدعومة بموضع دقيق

**المشكلة في جملة:** إذا استدعى مستخدم `#[derive(TypeName)]` فوق `union` غير مدعوم، كيف نوقفه برسالة خطأ تشير إلى كلمة `union` نفسها بدل إسقاط الماكرو بـ `panic!`؟

**تشبيه حسي واضح:** `syn::Error::new_spanned` يشبه **تسطيرًا أحمر تحت الكلمة الخاطئة بالضبط في دفتر الطالب** بدل شطب الصفحة كلها؛ ويتوقف التشبيه لأن الماكرو لا يطبع الخطأ مباشرةً بل يُولّد استدعاء `compile_error!(...)` محفوظ الموضع (`Span`).

**كود قصير:**

```rust
// [خارجي: proc-macro = true مع syn = "2"]
use syn::{Data, DeriveInput};

fn reject_union(ast: &DeriveInput) -> syn::Result<()> {
    if let Data::Union(u) = &ast.data {
        return Err(syn::Error::new_spanned(
            u.union_token,
            "TypeName لا يدعم union",
        ));
    }
    Ok(())
}
```

**ما يحدث خطوة خطوة:**
1. نحلّل تيار الرموز إلى `syn::DeriveInput` الذي يفكك الاسم والـ Generics ونوع البنية (`Struct` أو `Enum` أو `Union`).
2. عند اكتشاف `Data::Union(u)` نُعيد `syn::Error::new_spanned(u.union_token, ...)` ليرسم `rustc` التسطير تحت كلمة `union` تحديدًا.

### ب) الخطوة 2: توليد `impl` للهياكل العامة عبر `split_for_impl()`

**المشكلة في جملة:** توليد `impl #name { ... }` مباشرةً ينجح للهيكل البسيط لكنه يفشل مع أي هيكل عام مثل `struct Boxed<'a, T: Clone>(&'a T) where T: Eq` لأن معاملات الـ Generics وقيود `where` ستضيع.

**تشبيه حسي واضح:** `ast.generics.split_for_impl()` تعمل كـ **فرّاز تلقائي للأجزاء الثلاثة** التي يحتاجها أي `impl`: ما يُكتب بعد `impl` (`impl_generics`)، وما يُكتب بعد اسم النوع (`ty_generics`)، وجملة القيود (`where_clause`)؛ ويتوقف التشبيه إذا احتجت إضافة قيد جديد غير موجود أصلًا على الهيكل، فحينها تعدّل `generics` قبل الاستدعاء.

**كود قصير:**

```rust
// [خارجي: حزمة proc-macro = true مع syn و quote]
use {proc_macro::TokenStream, quote::quote, syn::{parse_macro_input, Data, DeriveInput}};

#[proc_macro_derive(TypeName)]
pub fn derive_type_name(input: TokenStream) -> TokenStream {
    let ast = parse_macro_input!(input as DeriveInput);
    if let Data::Union(u) = &ast.data {
        return syn::Error::new_spanned(u.union_token, "لا يدعم union").to_compile_error().into();
    }
    let (name, raw) = (&ast.ident, ast.ident.to_string());
    let clean = raw.strip_prefix("r#").unwrap_or(&raw);
    let (ig, tg, wc) = ast.generics.split_for_impl();
    quote! { impl #ig #name #tg #wc { pub fn type_name() -> &'static str { #clean } } }.into()
}
```

**ما يحدث خطوة خطوة:**
1. نستدعي `parse_macro_input!(input as DeriveInput)` ثم نفحص مباشرةً عبر `if let Data::Union(u) = &ast.data`، وعند التطابق نُعيد خطأ `syn::Error::new_spanned(u.union_token, ...)` محوَّلًا إلى `TokenStream` بـ `.to_compile_error().into()`.
2. نجرّد البادئة `r#` من اسم الهيكل، ثم نفكك `ast.generics.split_for_impl()` إلى الأجزاء الثلاثة `(ig, tg, wc)`.
3. نُركّب الكتلة المولَّدة داخل `quote! { ... }` (كما في [`examples/level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs)).

### خطأ قريب: إسقاط معاملات الـ Generics عند التوليد

إذا ولّد ماكرو الاشتقاق كتلة `impl Cache` متجاهلًا معامل النوع `<T>` (أي دون استخدام `split_for_impl()`)، يرفض المترجم الكود المولَّد فورًا بالخطأ `E0107`:

```rust
// ❌ خطأ قريب: توليد `impl Cache` بدون معامل النوع `<T>` يُسقط الـ Generics
struct Cache<T>(T);
impl Cache { // خطأ ترجمة E0107: missing generics for struct `Cache`
    fn type_name() -> &'static str {
        "Cache"
    }
}
```

**لماذا يفشل؟** النوع `Cache<T>` يتطلب تمرير معاملاته في `impl<T> Cache<T>`؛ وتوليدها تلقائيًا عبر `ast.generics.split_for_impl()` يضمن عمل الماكرو مع الهياكل البسيطة والعامة معًا.

---

## 3. ماكرو السمة (`#[proc_macro_attribute]`) وتحويل `ItemFn`

### أ) الخطوة 1: التحقق الدلالي المبكّر من الوسم والدالة

**المشكلة في جملة:** ماكرو السمة مثل `#[audit_call("auth.login")]` يتلقى معاملَين (`attr` و `item`)؛ كيف نرفض الوسم الفارغ أو دوال `const fn` (لأن `eprintln!` يعمل وقت التشغيل فقط) قبل توليد أي كود؟

**تشبيه حسي واضح:** هذه المرحلة تشبه **فحص التذاكر على البوابة** قبل دخول القاعة: نتحقق من صلاحية الوسم والدالة مبكرًا بميزة `"full"` في `syn`؛ ويتوقف التشبيه عند الدوال داخل كتل `impl`، فهناك لا يجوز توليد دالة حرة مرافقة.

**كود قصير:**

```rust
// [خارجي: proc-macro = true مع syn = { version = "2", features = ["full"] }]
use syn::{ItemFn, LitStr};

fn validate_audit_target(tag: &LitStr, func: &ItemFn) -> syn::Result<()> {
    if tag.value().trim().is_empty() {
        return Err(syn::Error::new_spanned(tag, "وسم audit_call لا يجوز أن يكون فارغًا"));
    }
    if let Some(constness) = &func.sig.constness {
        return Err(syn::Error::new_spanned(constness, "audit_call لا يدعم const fn"));
    }
    Ok(())
}
```

**ما يحدث خطوة خطوة:**
1. نفحص `tag.value().trim().is_empty()` ونربط الخطأ بموضع `tag` نفسه.
2. نفحص `func.sig.constness`؛ إن كانت الدالة `const fn` نربط الخطأ بكلمة `const` تحديدًا.

### ب) الخطوة 2: توليد الدالة المرافقة وحقن سطر التدقيق

**المشكلة في جملة:** كيف نضيف سطر تدقيق `::std::eprintln!` ودالة مرافقة `<fn>_audit_tag()` مع الحفاظ على سمات `#[cfg(...)]` وتجريد `r#`؟

**تشبيه حسي واضح:** الأمر يشبه **تغليف طرد بملصق تتبع جديد دون إزالة ملصقات الشحن الأصلية** (`#[cfg]` و `#[attrs]`)؛ ويتوقف التشبيه عند دوال كتل `impl` أو عدّادات الخيوط المشتركة التي تُبنى بأدوات [المستوى 4](../level-04-concurrency-and-tokio/02-atomics-and-memory-ordering.md).

**كود قصير:**

```rust
// [خارجي: proc-macro = true مع syn ("full") و quote]
use quote::format_ident;
use syn::ItemFn;

fn build_audit_tag_ident(f: &ItemFn) -> syn::Ident {
    let raw = f.sig.ident.to_string();
    let clean = raw.strip_prefix("r#").unwrap_or(&raw);
    format_ident!("{clean}_audit_tag")
}
```

**شرح خطوةً بخطوة:**
1. يستخرج `build_audit_tag_ident` اسم الدالة ويجرّده من البادئة `r#` قبل تكوين المعرّف الجديد عبر `format_ident!`.
2. نفصل بناء المعرّف عن توليد الشيفرة ليبقى الماكرو الإجرائي قصيرًا وسهل الاختبار.

ثم نولّد الدالة المرافقة ونحقن سجل التدقيق داخل `#[proc_macro_attribute]` بمسار مطلق `::std::eprintln!`:

```rust
// [خارجي: proc-macro = true مع syn ("full") و quote]
use proc_macro::TokenStream as Ts;
use quote::{format_ident, quote};
use syn::{parse_macro_input, ItemFn, LitStr};
#[proc_macro_attribute]
pub fn audit_call(attr: Ts, item: Ts) -> Ts {
    let tag = parse_macro_input!(attr as LitStr);
    let ItemFn { ref attrs, ref vis, ref sig, ref block, .. } = parse_macro_input!(item as ItemFn);
    let cfgs: Vec<_> = attrs.iter().filter(|a| a.path().is_ident("cfg")).collect();
    let t = format_ident!("{}_audit_tag", sig.ident.to_string().trim_start_matches("r#"));
    quote! { #(#cfgs)* #vis const fn #t() -> &'static str { #tag }
        #(#attrs)* #vis #sig { ::std::eprintln!("[audit:{}]", #tag);
            #block }
    }.into()
}
```

**ما يحدث خطوة خطوة:**
1. نُمرّر سمات `#[cfg(...)]` إلى الدالة المرافقة `#t` حتى لا تبقى عناصر يتيمة عند تعطيل ميزة شرطية.
2. نُجرّد `r#` قبل بناء المعرّف الجديد عبر `quote::format_ident!`، ثم نحقن `::std::eprintln!` بمسار مطلق قبل `#block`.

---

## 4. الماكرو الدالّي (`#[proc_macro]`) وتنفيذ `syn::parse::Parse`

### أ) الخطوة 1: تحليل قواعد `DSL` إلى شجرة النحو المجردة (`AST`) عبر `Parse`

**المشكلة في جملة:** نريد تحليل جدول مسارات `GET "/health" => ok;` بصياغة مخصصة ليست كود Rust قياسيًا.

**تشبيه حسي واضح:** السمة **`syn::parse::Parse`** تشبه **قارئ استمارة منظم** يقرأ الحقول بالترتيب (الطريقة، ثم المسار، ثم `=>`، ثم اسم المعالج) ويرفض أي صياغة ناقصة فورًا؛ ويتوقف التشبيه عند التحقق من دلالة القيم (مثل صلاحية اسم الطريقة)، فذلك نؤجله للخطوة الثانية.

**كود قصير:**

```rust
// [خارجي: proc-macro = true مع syn = { version = "2", features = ["full"] }]
use syn::{parse::{Parse, ParseStream}, Ident, LitStr, Token};

struct RouteEntry {
    method: Ident,
    path: LitStr,
    handler: Ident,
}
impl Parse for RouteEntry {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let (method, path) = (input.parse()?, input.parse()?);
        input.parse::<Token![=>]>()?;
        Ok(Self { method, path, handler: input.parse()? })
    }
}
```

**ما يحدث خطوة خطوة:**
1. تقرأ دالة `Parse::parse` الرمز الأول `method` ثم المسار النصي `path` من تيار الرموز `ParseStream` بالترتيب.
2. تتحقق من وجود الفاصل `Token![=>]` ثم تقرأ اسم المعالج `handler` وتعيد `RouteEntry` أو خطأ `syn::Error` محدد الموضع.

ثم نجمع عدة سطور `RouteEntry` مفصولة بفاصلة منقوطة داخل `RouteTable`:

```rust
// [خارجي: يتبع المثال السابق مع syn::punctuated::Punctuated]
use syn::{parse::{Parse, ParseStream}, punctuated::Punctuated, Ident, LitStr, Token};

pub struct RouteEntry(pub Ident, pub LitStr);
impl Parse for RouteEntry {
    fn parse(i: ParseStream<'_>) -> syn::Result<Self> {
        Ok(Self(i.parse()?, i.parse()?))
    }
}
pub struct RouteTable(pub Punctuated<RouteEntry, Token![;]>);
impl Parse for RouteTable {
    fn parse(i: ParseStream<'_>) -> syn::Result<Self> {
        Ok(Self(Punctuated::parse_terminated(i)?))
    }
}
```

**ما يحدث خطوة خطوة:**
1. يستهلك `RouteEntry::parse` الرموز بالتتابع عبر `i.parse()?`: معرّف الطريقة `Ident` ثم نص المسار `LitStr`.
2. يستخدم `RouteTable` الدالة `Punctuated::parse_terminated` لقراءة قائمة من `RouteEntry` مفصولة بـ `Token![;]` مع دعم الفاصلة المنقوطة الختامية.

### ب) الخطوة 2: التحقق الدلالي وتوليد موجّه `match`

**المشكلة في جملة:** التحليل النحوي وحده يقبل `PATCH "items" => ok;`؛ نحتاج فحصًا دلاليًا وقت الترجمة قبل توليد كود التوجيه.

**تشبيه حسي واضح:** فصل التحقق وبناء الذراع في دالة `build_route_arm` يشبه **تفتيش الجودة قبل خط التغليف**: كل مسار غير صالح يُرفض بموضع الخطأ الدقيق قبل أن نُدخل المسارات السليمة إلى `quote!`.

**كود قصير:**

```rust
// [خارجي: proc-macro = true مع syn و quote]
pub struct RouteEntry {
    pub method: syn::Ident,
    pub path: syn::LitStr,
    pub handler: syn::Ident,
}
pub fn build_route_arm(e: &RouteEntry) -> syn::Result<proc_macro2::TokenStream> {
    let (m, p, h) = (e.method.to_string(), &e.path, &e.handler);
    if !matches!(m.as_str(), "GET" | "POST" | "PUT" | "DELETE") {
        return Err(syn::Error::new_spanned(&e.method, "طريقة غير مدعومة"));
    }
    e.path.value().starts_with('/').then_some(())
        .ok_or_else(|| syn::Error::new_spanned(&e.path, "bad /"))?;
    Ok(quote::quote! { (#m, #p) => ::core::option::Option::Some(#h), })
}
```

**ما يحدث خطوة خطوة:**
1. تفحص `build_route_arm` اسم الطريقة (`GET` | `POST` | `PUT` | `DELETE`) وتتحقّق أن المسار يبدأ بـ `'/'`، وإلا تُعيد `syn::Error::new_spanned` مرتبطًا بالرمز المخالف بالضبط.
2. عند نجاح الفحص، تُعيد ذراع `match` جاهزةً داخل `proc_macro2::TokenStream` لدمجها في التوجيه النهائي.

الآن نجمع تحليل البنود وتوليد إغلاق التوجيه في ماكرو دالّي مستقل `route_table!` يترجم بمفرده (وللنسخة الكاملة متعددة الدوال مع التحقق الدلالي راجع [`examples/level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs)):

```rust
// [خارجي: proc-macro = true مع syn ("full") و quote]
use syn::{parse::{Parse, ParseStream}, Ident, LitStr, Token};

struct RouteEntry {
    method: String,
    path: LitStr,
    handler: Ident,
}
impl Parse for RouteEntry {
    fn parse(i: ParseStream<'_>) -> syn::Result<Self> {
        let (method, path) = (i.parse::<Ident>()?.to_string(), i.parse()?);
        i.parse::<Token![=>]>()?;
        Ok(Self { method, path, handler: i.parse()? })
    }
}
```

**ما يحدث خطوة خطوة:**
1. يقرأ `RouteEntry::parse` اسم الطريقة (`Ident`) ثم المسار (`LitStr`) ثم الفاصل `=>` عبر `Token![=>]` وأخيرًا معرّف المعالج `handler`.
2. تُبقي الحقول المسماة (`method`, `path`, `handler`) دلالة كل عنصر واضحة بدل الفهارس الموضعية.

ثم يجمع الماكرو `route_table!` البنود المحلَّلة عبر `Punctuated::parse_terminated` ويولّد إغلاق التوجيه بـ `quote::quote!`:

```rust
// [خارجي: proc-macro = true مع syn ("full") و quote]
use syn::{parse::{ParseStream, Parser}, punctuated::Punctuated, Ident, LitStr, Token};
fn parse_route(i: ParseStream<'_>) -> syn::Result<(String, LitStr, Ident)> {
    let (m, p, _) = (i.parse::<Ident>()?.to_string(), i.parse()?, i.parse::<Token![=>]>()?);
    Ok((m, p, i.parse()?))
}
#[proc_macro]
pub fn route_table(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let f = |i: ParseStream<'_>| Punctuated::<_, Token![;]>::parse_terminated_with(i, parse_route);
    f.parse(input).map(|es| {
        let arms = es.iter().map(|(m, p, h)| quote::quote! { (#m, #p) => Some(#h), });
        quote::quote! { |m: &str, p: &str| match (m, p) { #(#arms)* _ => None } }
    }).unwrap_or_else(syn::Error::into_compile_error).into()
}
```

**ما يحدث خطوة خطوة:**
1. تقرأ الدالة `parse_route` الطريقة والمسار والفاصل `=>` واسم المعالج، ثم يستخدم `route_table` الدالة `Punctuated::parse_terminated_with` مع `Parser::parse` لتحليل قائمة المسارات وإعادة `syn::Error::into_compile_error` فورًا عند أي خطأ نحوي بدل الذعر.
2. يحوّل كل بند `(m, p, h)` عبر `quote::quote!` إلى ذراع مطابقة `(#m, #p) => Some(#h),` جاهزة للإدراج في التوجيه النهائي.
3. يولّد `quote::quote!` إغلاق التوجيه `|m: &str, p: &str| match (m, p) { #(#arms)* _ => None }` ويكرّر جميع الأذرع عبر `#(#arms)*`.

---

## 5. تشخيصات الأخطاء الدقيقة (`syn::Error::new_spanned` مقابل `panic!`)

تحديد موضع الخطأ (`Span`) هو الفارق الحاسم بين ماكرو هاوٍ وماكرو إنتاجي:

| الأسلوب | أين يضع `rustc` التسطير الأحمر؟ | الأثر على تجربة المطوّر |
| --- | --- | --- |
| **`panic!("bad path")`** | على اسم الماكرو نفسه فقط مع رسالة «proc-macro panicked» | سيئ جدًا؛ يخفي أي حقل أو رمز بالضبط سبب الخطأ |
| **`syn::Error::new_spanned(&node, "...").to_compile_error()`** | **تحت الرمز المخالف بدقة** (`&entry.path` أو `&tag`) مع رسالة واضحة | معيار الإنتاج (مثل `serde` و `clap` و `thiserror`)؛ يُولّد `compile_error!(...)` محفوظ الموضع |

---

## 6. تنقيح الماكروز واختبارات فشل الترجمة (`cargo expand` و `trybuild`)

**المشكلة في جملة:** عندما يولّد الماكرو كودًا خاطئًا أو رسالة خطأ غامضة، كيف نرى الكود الموسّع فعليًا ونثبّت نصوص أخطاء الترجمة ضد التراجع مستقبلًا؟

**تشبيه حسي واضح:** أداة **`cargo expand`** تشبه **أشعة إكس تكشف الكود المولَّد بعد التوسعة**، بينما تشبه **`trybuild`** **دفتر لقطات مرجعية** يتحقق تلقائيًا من أن كل حالة فشل لا تزال تنتج رسالة الخطأ والموضع نفسيهما؛ ويتوقف التشبيه عند تغيّر صياغة رسائل `rustc` بين الإصدارات، فحينها تحتاج تحديث اللقطات ومراجعتها.

- **رؤية الكود المُولَّد بـ `cargo expand`:** قبل مطاردة خطأ غامض في ماكرو، ثبّت `cargo-expand` وشغّله لعرض كود Rust النهائي بعد التوسعة:
  ```bash
  cargo expand --manifest-path examples/Cargo.toml -p level-03-derive --test derive_type_name
  ```
- **اختبارات `compile_fail` المدمجة في `rustdoc`:** بصفر تبعيات خارجية، ضع مثالًا غير صالح داخل تعليق توثيق مع وسم `compile_fail` كي يتحقق `cargo test --doc` من أن `compile_error!` يوقف الترجمة فعلًا.
- **اختبارات واجهة التشخيصات (UI) الذهبية بـ `trybuild`:** لتثبيت نص الخطأ وموضعه الدقيق عبر ملفات `.stderr` مرجعية، أضف `trybuild` تحت `[dev-dependencies]` (كما في [`tests/ui_diagnostics.rs`](../examples/level-03-derive/tests/ui_diagnostics.rs)):

**كود قصير:**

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

**ما يحدث خطوة خطوة:**
1. يتحقّق `t.pass(...)` من نجاح ترجمة الحالات السليمة، بينما يؤكّد `t.compile_fail(...)` فشل الحالات المرفوضة بمطابقة ملفات `.stderr` حرفيًا.
2. عند تغيّر تنسيق تشخيصات `rustc` بين إصدارات المترجم، حدّث لقطات `.stderr` عبر `TRYBUILD=overwrite cargo test --manifest-path examples/Cargo.toml -p level-03-derive --test ui_diagnostics` ثم راجع الفروق قبل الاعتماد.

> **مختبر بداية عملي (`Starter Lab`):** نفّذ الماكروز الإجرائية في [`ex-03-proc-macro/src/lib.rs`](../exercises/ex-03-errors-and-macros/ex-03-proc-macro/src/lib.rs): أكمل **`#[derive(AuditFields)]`** لاستخراج أسماء الحقول وعددها، و **`#[trace_tag]`** للتحقق من الوسم النصي وتوليد الدالة المرافقة، ثم شغّل `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

> **مرجع مقارنة بعد الحل:** قارن حلّك بحزمة `proc-macro = true` المبنية بـ `syn`/`quote` و `trybuild` (`#[derive(TypeName)]`، `#[audit_call]`، و `route_table!`) في [`level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs) و [`derive_type_name.rs`](../examples/level-03-derive/tests/derive_type_name.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-03-derive
> ```

---

## قسم متقدم يمكن تخطيه: تفكيك `split_for_impl()` ومقارنة أنواع الماكروز

### أ) أجزاء `ast.generics.split_for_impl()`

يلخّص الجدول التالي المخرجات الثلاثة لدالة `split_for_impl()` وموضع كل منها داخل كتلة `impl`:

| المكوّن المُعاد من `split_for_impl()` | ما يولّده لمثال `struct Cache<'a, T: Clone> where T: Eq` | موضعه في كتلة `impl` |
| --- | --- | --- |
| **`impl_generics`** | `<'a, T: Clone>` (المعاملات مع قيودها المضمّنة) | مباشرةً بعد `impl` |
| **`ty_generics`** | `<'a, T>` (أسماء المعاملات **بدون** قيود وبدون قيم افتراضية) | مباشرةً بعد اسم النوع `#name` |
| **`where_clause`** | `where T: Eq` (جملة القيود الإضافية إن وُجدت) | قبل قوس الكتلة `{` |

### ب) مقارنة أنواع الماكروز في Rust

يجمع الجدول التالي الأنواع الأربعة للماكروز في Rust ومتى نختار كل نوع:

| النوع | الصيغة | أين يُعرَّف؟ | أبرز استخداماته |
| --- | --- | --- | --- |
| **Declarative (`macro_rules!`)** | `vec![1, 2]` / `policy!{...}` | في أي ملف داخل الحزمة | تقليل التكرار، تنفيذ `Trait` لعدة أنواع، بناء `DSLs` خفيفة |
| **Derive Proc Macro** | `#[derive(TypeName, Debug)]` | حزمة `proc-macro = true` | توليد تنفيذ تلقائي لسمات أو دوال على `struct`/`enum` |
| **Attribute Proc Macro** | `#[audit_call("auth")]` / `#[route("/health")]` | حزمة `proc-macro = true` | تحويل أو تغليف دالة أو هيكل كامل بسمة مخصصة |
| **Function-Like Proc Macro** | `route_table! { GET "/health" => ok; }` | حزمة `proc-macro = true` | تحليل `DSL` معقّدة والتحقق منها وقت الترجمة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتطلب `proc-macro` حزمة مستقلة؟** لأن المترجم يبني حزمة الماكرو أولًا كمكتبة ديناميكية لجهاز المضيف ثم يشغّلها أثناء ترجمة الحزمة المستهلكة.
- **متى تتجنب الماكروز الإجرائية؟** إذا كانت دالة عامة (`fn f<T: Trait>`) أو `macro_rules!` تؤدي الغرض، فاخترها دائمًا؛ الماكروز الإجرائية مع `syn` تزيد زمن الترجمة وتُعقّد التتبع.

## خطأ شائع

> **الخطأ:** اللجوء إلى `proc-macro` مع `syn`/`quote` لمهمة بسيطة يمكن حلّها بـ 5 أسطر من `macro_rules!`، أو استخدام `panic!` داخل الماكرو بدل `syn::Error::new_spanned`.
> **التصحيح:** ابدأ بالترتيب: **دالة/Generic أولًا** ← **`macro_rules!` ثانيًا** ← **`Proc Macro` أخيرًا** مع `syn::Error::new_spanned` واختبارات `trybuild`.

## توقّع النتيجة

ما الذي ستُرجعه الدالة `strip_raw_ident` عند تمرير `"r#type"` ثم `"Policy"`؟

```rust
fn strip_raw_ident(raw: &str) -> &str {
    raw.strip_prefix("r#").unwrap_or(raw)
}

println!("1={} | 2={}", strip_raw_ident("r#type"), strip_raw_ident("Policy"));
```

<details><summary>تحقق من توقعك</summary>

ستطبع **`1=type | 2=Policy`**؛ تجريد البادئة `r#` ضروري في ماكروز `Derive` و `Attribute` حتى لا تتسرب بادئة المعرّفات الخام إلى أسماء الأنواع أو الدوال المولَّدة.

</details>

## تحدي

اكتب دالة مساعدة خالصة بـ `std` فقط باسم `validate_route(method: &str, path: &str) -> Result<(), &'static str>` تحاكي التحقق الدلالي الذي ينفّذه الماكرو `route_table!` وقت الترجمة: ترفض أي طريقة غير `"GET" | "POST" | "PUT" | "DELETE"` بخطأ `"unsupported_method"`، وترفض أي مسار لا يبدأ بـ `'/'` بخطأ `"missing_leading_slash"`، ثم اختبر الحالات الصحيحة والخاطئة.

<details><summary>الحل المقترح</summary>

```rust
fn validate_route(method: &str, path: &str) -> Result<(), &'static str> {
    if !matches!(method, "GET" | "POST" | "PUT" | "DELETE") {
        return Err("unsupported_method");
    }
    if !path.starts_with('/') {
        return Err("missing_leading_slash");
    }
    Ok(())
}

assert_eq!(validate_route("GET", "/health"), Ok(()));
assert_eq!(validate_route("PATCH", "/health"), Err("unsupported_method"));
assert_eq!(validate_route("POST", "items"), Err("missing_leading_slash"));
println!("route_validation_ok=true");
// route_validation_ok=true
```

**شرح خطوةً بخطوة:**
1. تتحقق `validate_route` من انتماء طريقة HTTP إلى القائمة المسموحة عبر `matches!` ومن بدء المسار بشرطة مائلة `/`.
2. تؤكد الاختبارات قبول `GET /health` ورفض الطريقة غير المدعومة والمسار الناقص قبل طباعة `route_validation_ok=true`.

</details>

---

- تعيش الماكروز الإجرائية في حزمة `proc-macro = true` (غالبًا خلف `Facade Crate`) وتعمل بلا عزل وقت الترجمة، لذا دقّق تبعياتها أمنيًا.
- استخدم `ast.generics.split_for_impl()` في `Derive`، ومرّر سمات `#[cfg]` وجرّد `r#` في `Attribute`، ونفّذ `syn::parse::Parse` في `Function-Like`.
- استبدل `panic!` دائمًا بـ `syn::Error::new_spanned(...).to_compile_error()`، وتحقق من التوسعة بـ `cargo expand` وتشخيصات الفشل بـ `trybuild` و `compile_fail`.

**المصادر:** [The Little Book of Rust Macros (`tlborm`)](https://lukaswirth.dev/tlborm/)، [The Rust Reference (Procedural Macros)](https://doc.rust-lang.org/reference/)، [The Rust Programming Language (Ch. 20.5)](https://doc.rust-lang.org/book/)، [Effective Rust (Item 28)](https://effective-rust.com/) | **السابق:** [3.4 الماكروز التصريحية (`macro_rules!` وبناء لغات `DSLs`)](04-declarative-macros.md) | **التالي:** [3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`](05-cli-streams-files-and-processes.md) | **الدليل:** [دليل المستوى](./README.md)
