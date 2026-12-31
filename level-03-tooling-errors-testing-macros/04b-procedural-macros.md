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

assert_eq!(clean_ident("r#type"), "type");
assert_eq!(clean_ident("Policy"), "Policy");
println!("clean={}", clean_ident("r#type"));
// clean=type
```

عند تعريف هيكل باسم كلمة محجوزة مثل `struct r#type;` يصل اسمه إلى `clean_ident` مسبوقًا بـ `"r#"`، فتزيل `strip_prefix("r#")` البادئة وتعيد الاسم الصافي `"type"` دون أي تخصيص ذاكرة جديد.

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
    if let Data::Union(union_data) = &ast.data {
        return Err(syn::Error::new_spanned(
            union_data.union_token,
            "TypeName لا يدعم union",
        ));
    }
    Ok(())
}
```

فحص `ast.data` داخل `syn::DeriveInput` يلتقط حالة `Data::Union(union_data)` مبكرًا ويعيد `syn::Error::new_spanned(union_data.union_token, ...)` بدل `panic!`، فيضع المترجم التسطير الأحمر تحت كلمة `union` تحديدًا.

### ب) الخطوة 2: توليد `impl` للهياكل العامة عبر `split_for_impl()`

**المشكلة في جملة:** توليد `impl #name { ... }` مباشرةً ينجح للهيكل البسيط لكنه يفشل مع أي هيكل عام مثل `struct Boxed<'a, T: Clone>(&'a T) where T: Eq` لأن معاملات الـ Generics وقيود `where` ستضيع.

**تشبيه حسي واضح:** `ast.generics.split_for_impl()` تعمل كـ **فرّاز تلقائي للأجزاء الثلاثة** التي يحتاجها أي `impl`: ما يُكتب بعد `impl` (`impl_generics`)، وما يُكتب بعد اسم النوع (`ty_generics`)، وجملة القيود (`where_clause`)؛ ويتوقف التشبيه إذا احتجت إضافة قيد جديد غير موجود أصلًا على الهيكل، فحينها تعدّل `generics` قبل الاستدعاء.

**كود قصير:**

```rust
// [خارجي: حزمة proc-macro = true مع syn و quote]
use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, Data, DeriveInput};

#[proc_macro_derive(TypeName)]
pub fn derive_type_name(input: TokenStream) -> TokenStream {
    let ast = parse_macro_input!(input as DeriveInput);
    if let Data::Union(union_data) = &ast.data {
        return syn::Error::new_spanned(union_data.union_token, "لا يدعم union")
            .to_compile_error()
            .into();
    }
    let name = &ast.ident;
    let raw = ast.ident.to_string();
    let clean = raw.strip_prefix("r#").unwrap_or(&raw);
    let (impl_generics, ty_generics, where_clause) = ast.generics.split_for_impl();
    quote! {
        impl #impl_generics #name #ty_generics #where_clause {
            pub fn type_name() -> &'static str {
                #clean
            }
        }
    }
    .into()
}
```

استدعاء `ast.generics.split_for_impl()` يحفظ معاملات النوع ومدد الصلاحية وجمل `where` تلقائيًا في مواضعها الصحيحة داخل `quote!`، بينما يضمن تحويل خطأ `Data::Union` عبر `.to_compile_error().into()` وتجريد `r#` توليد كود نظيف يعمل للهياكل البسيطة والعامة معًا (كما في [`examples/level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs)).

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

## 2. ماكرو السمة (`#[proc_macro_attribute]`) وتحويل `ItemFn`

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

فصل التحقق المبكّر في `validate_audit_target` يربط كل رفض بالرمز المخالف بدقة: الوسم الفارغ بموضع `tag` نفسه، ووجود `func.sig.constness` بكلمة `const` تحديدًا قبل بدء أي توليد شيفرة.

### ب) الخطوة 2: توليد الدالة المرافقة وحقن سطر التدقيق

**المشكلة في جملة:** كيف نضيف سطر تدقيق `::std::eprintln!` ودالة مرافقة `<fn>_audit_tag()` مع الحفاظ على سمات `#[cfg(...)]` وتجريد `r#`؟

**تشبيه حسي واضح:** الأمر يشبه **تغليف طرد بملصق تتبع جديد دون إزالة ملصقات الشحن الأصلية** (`#[cfg]` و `#[attrs]`)؛ ويتوقف التشبيه عند دوال كتل `impl` أو عدّادات الخيوط المشتركة التي تُبنى بأدوات [المستوى 4](../level-04-concurrency-and-tokio/02-atomics-and-memory-ordering.md).

**كود قصير:**

```rust
// [خارجي: proc-macro = true مع syn ("full") و quote]
use quote::format_ident;
use syn::ItemFn;

fn build_audit_tag_ident(func: &ItemFn) -> syn::Ident {
    let raw = func.sig.ident.to_string();
    let clean = raw.strip_prefix("r#").unwrap_or(&raw);
    format_ident!("{clean}_audit_tag")
}
```

فصل استخراج اسم الدالة وتجريد `r#` داخل `build_audit_tag_ident` يبقي دالة الماكرو نفسها مركّزة ويجعل منطق تسمية المعرّف سهل الاختبار بصورة مستقلة.

ثم نولّد الدالة المرافقة ونحقن سجل التدقيق داخل `#[proc_macro_attribute]` بمسار مطلق `::std::eprintln!`:

```rust
// [خارجي: proc-macro = true مع syn ("full") و quote]
use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::{ItemFn, LitStr};

#[proc_macro_attribute]
pub fn audit_call(attr: TokenStream, item: TokenStream) -> TokenStream {
    let tag = syn::parse_macro_input!(attr as LitStr);
    let ItemFn { attrs, vis, sig, block } = syn::parse_macro_input!(item as ItemFn);
    let cfgs: Vec<_> = attrs.iter().filter(|attr| attr.path().is_ident("cfg")).collect();
    let clean_name = sig.ident.to_string();
    let tag_fn_ident = format_ident!("{}_audit_tag", clean_name.trim_start_matches("r#"));
    quote! {
        #(#cfgs)* #vis const fn #tag_fn_ident() -> &'static str { #tag }
        #(#attrs)* #vis #sig {
            ::std::eprintln!("[audit:{}]", #tag);
            #block
        }
    }
    .into()
}
```

تمرير سمات `#[cfg(...)]` إلى الدالة المرافقة `#tag_fn_ident` يمنع بقاء عناصر يتيمة عند تعطيل ميزة شرطية، كما يضمن المسار المطلق `::std::eprintln!` عدم تأثر الكود المولَّد بأي ماكرو محلّي يحمل الاسم نفسه.

---

## 3. الماكرو الدالّي (`#[proc_macro]`) وتنفيذ `syn::parse::Parse`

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
        let method = input.parse()?;
        let path = input.parse()?;
        input.parse::<Token![=>]>()?;
        Ok(Self { method, path, handler: input.parse()? })
    }
}
```

تنفيذ `Parse::parse` يفرض ترتيب الرموز (`method` ثم `path` ثم الفاصل `Token![=>]` ثم `handler`) على تيار `ParseStream` مباشرةً، فتُرفض أي صياغة ناقصة بخطأ `syn::Error` محدد الموضع تلقائيًا.

ثم نجمع عدة سطور `RouteEntry` مفصولة بفاصلة منقوطة داخل `RouteTable`:

```rust
// [خارجي: يتبع المثال السابق مع syn::punctuated::Punctuated]
use syn::{parse::{Parse, ParseStream}, punctuated::Punctuated, Ident, LitStr, Token};

pub struct RouteEntry {
    pub method: Ident,
    pub path: LitStr,
}
impl Parse for RouteEntry {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        Ok(Self {
            method: input.parse()?,
            path: input.parse()?,
        })
    }
}
pub struct RouteTable(pub Punctuated<RouteEntry, Token![;]>);
impl Parse for RouteTable {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        Ok(Self(Punctuated::parse_terminated(input)?))
    }
}
```

تسمية حقلي `method` و`path` تزيل أي غموض في بنية `RouteEntry`، ويوفّر `Punctuated::parse_terminated` تحليل قائمة مفصولة بـ `Token![;]` مع دعم الفاصلة المنقوطة الختامية دون كتابة حلقة يدوية.

### ب) الخطوة 2: التحقق الدلالي وتوليد موجّه `match`

**المشكلة في جملة:** التحليل النحوي وحده يقبل `PATCH "items" => ok;`، كما أن توليد أذرع `match` تعيد اسم المعالج العاري `#handler` أو `Some`/`None` غير المؤهَّلَين يُسقط الترجمة فور تسجيل مسارين مختلفين (`E0308`) أو تحت `#![no_implicit_prelude]` (`E0425`).

**تشبيه حسي واضح:** فصل التحقق وبناء الذراع في دالة `build_route_arm` يشبه **تفتيش الجودة قبل خط التغليف**: كل مسار غير صالح يُرفض بموضع الخطأ الدقيق قبل أن نُدخل المسارات السليمة إلى `quote!`؛ وحدود التشبيه أن التفتيش هنا يضمن صحة القيم والمسار فقط، بينما يظل توافق أنواع الإرجاع بين المعالجات من مسؤولية `rustc` بعد التوسعة.

**كود قصير:**

```rust
// [خارجي: proc-macro = true مع syn و quote]
pub fn build_route_arm(
    method: &syn::Ident,
    path: &syn::LitStr,
    handler: &syn::Ident,
) -> syn::Result<proc_macro2::TokenStream> {
    let method_name = method.to_string();
    if !matches!(method_name.as_str(), "GET" | "POST" | "PUT" | "DELETE") {
        return Err(syn::Error::new_spanned(method, "طريقة غير مدعومة"));
    }
    if !path.value().starts_with('/') {
        return Err(syn::Error::new_spanned(path, "المسار يجب أن يبدأ بـ /"));
    }
    Ok(quote::quote! { (#method_name, #path) => ::core::option::Option::Some(#handler()), })
}
```

تجمع `build_route_arm` التحقق الدلالي وبناء الذراع في بوابة واحدة: أي طريقة خارج القائمة المسموحة أو مسار لا يبدأ بـ `'/'` يُوقف الترجمة بخطأ مرتبط بالرمز المخالف بالضبط، ولا تُمرّر إلى `quote!` إلا المسارات السليمة بصيغة `::core::option::Option::Some(#handler())`.

الآن نقسّم بناء الماكرو الدالّي `route_table!` إلى خطوتين واضحتين: أولًا دالة التحليل `parse_route` التي تقرأ كل بند بصيغة `METHOD "/path" => handler` مع الحفاظ على `Ident` و`LitStr` لدقة موضع الخطأ (`Span`):

```rust
// [خارجي: proc-macro = true مع syn ("full") و quote]
use syn::{Ident, LitStr, Token, parse::ParseStream};

fn parse_route(input: ParseStream<'_>) -> syn::Result<(Ident, LitStr, Ident)> {
    let method: Ident = input.parse()?;
    let path: LitStr = input.parse()?;
    input.parse::<Token![=>]>()?;
    let handler: Ident = input.parse()?;
    Ok((method, path, handler))
}
```

لماذا نحفظ `Ident` و`LitStr` بدل تحويلهما فورًا إلى `String`؟ لأن الاحتفاظ برموز `syn` يتيح لـ `syn::Error::new_spanned` وضع التسطير الأحمر تحت الرمز المخالف بالضبط عند اكتشاف طريقة غير مدعومة أو مسار مكرّر.

الآن نجمع التحليل مع التحقق الدلالي ومنع تكرار زوج `(method, path)` عبر `HashSet` في `expand_route_table` ثم نقطة دخول الماكرو `#[proc_macro] pub fn route_table` — مطابقًا لثوابت [`examples/level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs):

```rust
// [خارجي: proc-macro = true مع syn ("full") و quote]
use proc_macro::TokenStream;
use std::collections::HashSet;
use syn::{
    Ident, LitStr, Token,
    parse::{ParseStream, Parser},
    punctuated::Punctuated,
};

fn parse_route(input: ParseStream<'_>) -> syn::Result<(Ident, LitStr, Ident)> {
    let method: Ident = input.parse()?;
    let path: LitStr = input.parse()?;
    input.parse::<Token![=>]>()?;
    let handler: Ident = input.parse()?;
    Ok((method, path, handler))
}

fn expand_route_table(input: TokenStream) -> syn::Result<proc_macro2::TokenStream> {
    let parser = |stream: ParseStream<'_>| {
        Punctuated::<_, Token![;]>::parse_terminated_with(stream, parse_route)
    };
    let entries = parser.parse(input)?;
    let mut seen = HashSet::with_capacity(entries.len());
    let mut arms = Vec::with_capacity(entries.len());

    for (method, path, handler) in &entries {
        let method_name = method.to_string();
        if !matches!(method_name.as_str(), "GET" | "POST" | "PUT" | "DELETE") {
            return Err(syn::Error::new_spanned(method, "طريقة غير مدعومة"));
        }
        if !path.value().starts_with('/') {
            return Err(syn::Error::new_spanned(path, "المسار يجب أن يبدأ بـ /"));
        }
        if !seen.insert((method_name.clone(), path.value())) {
            return Err(syn::Error::new_spanned(
                path,
                "مسار مكرّر في جدول التوجيه (نفس الطريقة والمسار)",
            ));
        }
        arms.push(quote::quote! {
            (#method_name, #path) => ::core::option::Option::Some(#handler()),
        });
    }

    Ok(quote::quote! {
        |method: &str, path: &str| match (method, path) {
            #(#arms)*
            _ => ::core::option::Option::None,
        }
    })
}

#[proc_macro]
pub fn route_table(input: TokenStream) -> TokenStream {
    expand_route_table(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}
```

لماذا هذه التفاصيل حاسمة في الماكرو الإجرائي الإنتاجي؟

- **التحقق الدلالي المضمّن ورفض التكرار بـ `HashSet`:** تفحص `expand_route_table` كل بند مباشرةً داخل الحلقة قبل توليد الذراع؛ فتتحقّق من `method_name` ومن `path.value().starts_with('/')`، ثم تمنع تكرار الزوج عبر `seen.insert((method_name.clone(), path.value()))` كي لا يحجب الذراع الأول الذراع الثاني بصمت، مع إبقاء `Ident` و`LitStr` لوضع تسطير `syn::Error::new_spanned` تحت الرمز المخالف بدقة.
- **لماذا نستدعي `#handler()` بدل إرجاع `#handler` عاريًا؟** في Rust لكل دالةٍ `fn` نوعُ عنصر دالة فريد صفري الحجم (`Zero-Sized Function Item Type`) يميّزها عن أي دالة أخرى حتى لو تطابق توقيعاهما؛ فلو أرجعت ذراعٌ `Some(ping_handler)` وأرجعت ذراع ثانية `Some(status_handler)`، اصطدمت أذرع `match` فورًا بخطأ تطابق الأنواع **`E0308`**. استدعاء `#handler()` ينفّذ المعالج ويُوحّد نوع الإرجاع بين جميع المسارات (مثل `Option<&'static str>`).
- **لماذا `::core::option::Option::Some` و`::core::option::Option::None` بدل `Some` و`None`؟** يتوسّع الماكرو الإجرائي في نطاق المستدعي، فإذا فعّل المستدعي `#![no_implicit_prelude]` أو عرّف/استورد متغيّرات محلّية باسم `Some` أو `None`، سيفشل الكود العاري بخطأ **`E0425`** أو يرتبط بنوع خاطئ؛ بينما يُرسِي المسار المطلق `::core::option::Option` الحل دائمًا على `core` بصرف النظر عن بيئة المستدعي.
- **معالجة أخطاء نظيفة بلا `panic!`:** فصل المنطق في `expand_route_table(...) -> syn::Result<...>` مع `unwrap_or_else(syn::Error::into_compile_error)` يحوّل كل خطأ نحوي أو دلالي (طريقة غير مدعومة، مسار بلا `'/'`، أو مسار مكرّر) إلى رسالة ترجمة محددة الموضع دون إسقاط الماكرو بالذعر.

---

## 4. تشخيصات الأخطاء الدقيقة (`syn::Error::new_spanned` مقابل `panic!`)

تحديد موضع الخطأ (`Span`) هو الفارق الحاسم بين ماكرو هاوٍ وماكرو إنتاجي:

| الأسلوب | أين يضع `rustc` التسطير الأحمر؟ | الأثر على تجربة المطوّر |
| --- | --- | --- |
| **`panic!("bad path")`** | على اسم الماكرو نفسه فقط مع رسالة «proc-macro panicked» | سيئ جدًا؛ يخفي أي حقل أو رمز بالضبط سبب الخطأ |
| **`syn::Error::new_spanned(&node, "...").to_compile_error()`** | **تحت الرمز المخالف بدقة** (`&entry.path` أو `&tag`) مع رسالة واضحة | معيار الإنتاج (مثل `serde` و `clap` و `thiserror`)؛ يُولّد `compile_error!(...)` محفوظ الموضع |

---

## 5. تنقيح الماكروز واختبارات فشل الترجمة (`cargo expand` و `trybuild`)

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
    let cases = trybuild::TestCases::new();
    cases.pass("tests/ui/valid_macros.rs");
    cases.compile_fail("tests/ui/union_unsupported.rs");
    cases.compile_fail("tests/ui/empty_audit_tag.rs");
    cases.compile_fail("tests/ui/const_fn_audit_call.rs");
    cases.compile_fail("tests/ui/invalid_method.rs");
    cases.compile_fail("tests/ui/missing_leading_slash.rs");
    cases.compile_fail("tests/ui/duplicate_route.rs");
}
```

يثبّت `cases.pass(...)` نجاح الحالات السليمة بينما يتحقّق `cases.compile_fail(...)` من مطابقة ملفات `.stderr` حرفيًا لتأكيد بقاء رسالة الخطأ وموضعها بلا تراجع؛ وعند تحديث إصدار `rustc` يمكن تجديد اللقطات عبر `TRYBUILD=overwrite cargo test --manifest-path examples/Cargo.toml -p level-03-derive --test ui_diagnostics` ومراجعة الفروق قبل الاعتماد.

> **مختبر بداية عملي (`Starter Lab`):** نفّذ الماكروز الإجرائية في [`ex-03-proc-macro/src/lib.rs`](../exercises/ex-03-errors-and-macros/ex-03-proc-macro/src/lib.rs): أكمل **`#[derive(AuditFields)]`** لاستخراج أسماء الحقول وعددها، و **`#[trace_tag]`** للتحقق من الوسم النصي وتوليد الدالة المرافقة، ثم شغّل `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

> **مرجع مقارنة بعد الحل:** قارن حلّك بحزمة `proc-macro = true` المبنية بـ `syn`/`quote` و `trybuild` (`#[derive(TypeName)]`، `#[audit_call]`، و `route_table!`) في [`examples/level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs) و [`examples/level-03-derive/tests/derive_type_name.rs`](../examples/level-03-derive/tests/derive_type_name.rs):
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
| **الماكروز التصريحية (Declarative — `macro_rules!`)** | `vec![1, 2]` / `policy!{...}` | في أي ملف داخل الحزمة | تقليل التكرار، تنفيذ `Trait` لعدة أنواع، بناء `DSLs` خفيفة |
| **Derive Proc Macro** | `#[derive(TypeName, Debug)]` | حزمة `proc-macro = true` | توليد تنفيذ تلقائي لسمات أو دوال على `struct`/`enum` |
| **Attribute Proc Macro** | `#[audit_call("auth")]` / `#[route("/health")]` | حزمة `proc-macro = true` | تحويل أو تغليف دالة أو هيكل كامل بسمة مخصصة |
| **الماكرو الدالّي (Function-Like Proc Macro)** | `route_table! { GET "/health" => ok; }` | حزمة `proc-macro = true` | تحليل `DSL` معقّدة والتحقق منها وقت الترجمة |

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

تطبّق `validate_route` نفس قواعد الفحص الدلالي التي ينفّذها الماكرو وقت الترجمة عبر `matches!` وفحص البداية بـ `'/'`، فتؤكّد الاختبارات قبول `GET /health` ورفض الطريقة غير المدعومة والمسار الناقص قبل طباعة `route_validation_ok=true`.

</details>

---

- تعيش الماكروز الإجرائية في حزمة `proc-macro = true` (غالبًا خلف `Facade Crate`) وتعمل بلا عزل وقت الترجمة، لذا دقّق تبعياتها أمنيًا.
- استخدم `ast.generics.split_for_impl()` في `Derive`، ومرّر سمات `#[cfg]` وجرّد `r#` في `Attribute`، ونفّذ `syn::parse::Parse` في `Function-Like`.
- استبدل `panic!` دائمًا بـ `syn::Error::new_spanned(...).to_compile_error()`، وتحقق من التوسعة بـ `cargo expand` وتشخيصات الفشل بـ `trybuild` و `compile_fail`.

**المصادر:** [The Little Book of Rust Macros (`tlborm`)](https://lukaswirth.dev/tlborm/)، [The Rust Reference (Procedural Macros)](https://doc.rust-lang.org/reference/)، [The Rust Programming Language (Ch. 20.5)](https://doc.rust-lang.org/book/)، [Effective Rust (Item 28)](https://effective-rust.com/) | **السابق:** [3.4 الماكروز التصريحية (`macro_rules!` وبناء لغات `DSLs`)](04-declarative-macros.md) | **التالي:** [3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`](05-cli-streams-files-and-processes.md) | **الدليل:** [دليل المستوى](./README.md)
