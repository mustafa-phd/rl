# 3.4ب الماكروز الإجرائية (`Procedural Macros`: `Derive`, `Attribute`, `Function-Like`)

عندما يعجز `macro_rules!` عن فحص حقول هيكل (`struct`) أو تحويل دالة كاملة أو تحليل لغة `DSL` معقّدة برسائل خطأ دقيقة الموضع، تمنحك Rust **الماكروز الإجرائية (`Procedural Macros`)**: دوال Rust كاملة تُترجَم داخل حزمة مستقلة (`proc-macro = true`) لتستقبل `TokenStream` وتُعيد `TokenStream` جديدًا يفحصه المترجم كاملًا.

**خريطة الدرس:** نبدأ بمعمارية حزمة `proc-macro = true` ونمط الواجهة (`Facade Crate`)، ثم نفرد قسمًا مستقلًا لكل نوع من الأنواع الثلاثة — **الاشتقاق (`Derive` مع `split_for_impl`)**، **السمة (`Attribute` مع `ItemFn`)**، و**الدالّي (`Function-Like` مع `syn::parse::Parse`)** — ثم ندرس تشخيصات `syn::Error::new_spanned` وأدوات التنقيح والاختبار (`cargo expand` و `trybuild`).

## معمارية حزمة `proc-macro = true` ونمط الواجهة (`Facade Crate`)

تخضع الماكروز الإجرائية لقواعد معمارية وأمنية تختلف عن المكتبات العادية:

- **حزمة مستقلة إلزامية:** يجب إعلان `[lib] proc-macro = true` في `Cargo.toml`؛ ولا تستطيع هذه الحزمة تصدير أنواع أو سمات أو دوال عادية (تُصدّر دوال الماكرو الإجرائي فقط).
- **نمط حزمة الواجهة (`Facade Crate Pattern`):** لذلك تنشر المكتبات الإنتاجية (مثل `serde` + `serde_derive` أو `thiserror` + `thiserror-impl`) حزمة مكتبة عادية تُعرّف السمات والأنواع وتُعيد تصدير الماكروز من حزمة `proc-macro` الداخلية.
- **بناء `proc-macro` بصفر تبعيات خارجية (`proc_macro::TokenTree`):** مكتبتا `syn` و `quote` تزيدان زمن الترجمة؛ أما في الماكروز المركّزة فيكفي التكرار على عناصر `proc_macro::TokenTree` الأربع (`Ident`، `Punct`، `Literal`، و `Group`) وإصدار `::core::compile_error!(...)` عند أي بنية غير مدعومة.
- **المخاطر الأمنية للتنفيذ غير المعزول:** تمامًا مثل `build.rs`، تُترجَم حزم `proc-macro` وتُنفَّذ **بصلاحيات المطور كاملة دون عزل (`Unsandboxed`)** أثناء `cargo build` و `cargo check` و `cargo clippy` وفهرسة `rust-analyzer`؛ راجع تبعياتها بعناية عبر `cargo-vet` و `cargo-deny`.

قبل استدعاء `syn`/`quote`، يعتمد كل ماكرو إجرائي على قاعدة أساسية لتنظيف المعرّفات الخام (`r#type` ← `"type"`) حتى لا تتسرب البادئة `r#` إلى الأسماء المولَّدة:

```rust
fn clean_ident(raw: &str) -> &str {
    raw.strip_prefix("r#").unwrap_or(raw)
}

assert_eq!(clean_ident("r#type"), "type");
assert_eq!(clean_ident("Policy"), "Policy");
println!("clean={}", clean_ident("r#type"));
// clean=type
```

---

## مثال عملي: ماكرو الاشتقاق (`#[proc_macro_derive]`) وتفكيك `split_for_impl()`

يولّد ماكرو الاشتقاق تطبيقات تلقائية للسمات أو الدوال المرتبطة فوق `struct` أو `enum`. إذا كان الهيكل عامًا (`struct Boxed<'a, T: Clone>(&'a T) where T: Eq`)، فإن كتابة `impl #name { ... }` مباشرةً ستفشل لأن معاملات الـ Generics وقيود `where` ستضيع؛ لذلك توفّر `syn` دالة **`ast.generics.split_for_impl()`** (كما في [`examples/level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs)):

| المكوّن المُعاد من `split_for_impl()` | ما يولّده لمثال `struct Cache<'a, T: Clone> where T: Eq` | موضعه في كتلة `impl` |
| --- | --- | --- |
| **`impl_generics`** | `<'a, T: Clone>` (المعاملات مع قيودها المضمّنة) | مباشرةً بعد `impl` |
| **`ty_generics`** | `<'a, T>` (أسماء المعاملات **بدون** قيود وبدون قيم افتراضية) | مباشرةً بعد اسم النوع `#name` |
| **`where_clause`** | `where T: Eq` (جملة القيود الإضافية إن وُجدت) | قبل قوس الكتلة `{` |

```rust
// [خارجي: يتطلب حزمة مستقلة بـ proc-macro = true مع حزمتي syn و quote]
use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, Data, DeriveInput};

#[proc_macro_derive(TypeName)]
pub fn derive_type_name(input: TokenStream) -> TokenStream {
    let ast = parse_macro_input!(input as DeriveInput);
    if let Data::Union(u) = &ast.data {
        return syn::Error::new_spanned(u.union_token, "TypeName لا يدعم union")
            .to_compile_error()
            .into();
    }
    let name = &ast.ident;
    // تجريد بادئة المعرّفات الخام `r#` (مثل `struct r#type;`) حتى يعود النص `"type"`
    let clean_owned = name.to_string();
    let clean_name = clean_owned.strip_prefix("r#").unwrap_or(&clean_owned);
    let (impl_generics, ty_generics, where_clause) = ast.generics.split_for_impl();

    quote! {
        impl #impl_generics #name #ty_generics #where_clause {
            pub fn type_name() -> &'static str { #clean_name }
        }
    }
    .into()
}
```

### خطأ قريب (Near-Miss): إسقاط معاملات الـ Generics عند التوليد

إذا ولّد ماكرو الاشتقاق كتلة `impl Cache` متجاهلًا معاملات النوع `<T>` (أي دون استخدام `split_for_impl()`)، يرفض المترجم الكود المولَّد فورًا بالخطأ `E0107`:

```rust
// ❌ خطأ قريب: توليد `impl Cache` بدون معامل النوع `<T>` يُسقط الـ Generics
struct Cache<T>(T);
impl Cache { // خطأ ترجمة E0107: missing generics for struct `Cache`
    fn type_name() -> &'static str { "Cache" }
}
```

**لماذا يفشل؟** النوع `Cache<T>` يتطلب تمرير معاملاته في `impl<T> Cache<T>`؛ وتوليدها تلقائيًا عبر `ast.generics.split_for_impl()` يضمن عمل الماكرو مع الهياكل البسيطة والعامة معًا.

---

## 2. ماكرو السمة (`#[proc_macro_attribute]`) وتحويل `ItemFn`

يتلقى ماكرو السمة معاملَين: `attr: TokenStream` (مثل `"auth.login"` داخل `#[audit_call("auth.login")]`) و `item: TokenStream` (العنصر المُعلَّم مثل دالة متزامنة `syn::ItemFn` بميزة `"full"` في `syn`). نبني التحويل على خطوتين:

1. **التحقق الدلالي المبكّر:** نرفض الوسم الفارغ أو `const fn` (لأن التسجيل بـ `eprintln!` يعمل وقت التشغيل فقط) عبر `syn::Error::new_spanned`.
2. **توليد الدالة المرافقة وحقن سطر التدقيق:** نُمرّر سمات `#[cfg(...)]` إلى الدالة المرافقة `<fn_name>_audit_tag()` حتى لا تبقى عناصر يتيمة عند تعطيل ميزة، ونُجرّد `r#`، ثم نحقن `::std::eprintln!` بمسار مطلق قبل جسم الدالة المتزامنة:

```rust
// [خارجي: proc-macro = true مع syn = { version = "2", features = ["full"] } و quote = "1"]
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

بعد التحقق من الوسم والدالة، نولّد الدالة المرافقة ونحقن سطر التدقيق في جسم الدالة المتزامنة:

```rust
// [خارجي: proc-macro = true مع syn = { version = "2", features = ["full"] } و quote = "1"]
use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::{parse_macro_input, ItemFn, LitStr};

#[proc_macro_attribute]
pub fn audit_call(attr: TokenStream, item: TokenStream) -> TokenStream {
    let tag = parse_macro_input!(attr as LitStr);
    let func = parse_macro_input!(item as ItemFn);
    if tag.value().trim().is_empty() {
        return syn::Error::new_spanned(&tag, "وسم فارغ").to_compile_error().into();
    }
    let cfg_attrs: Vec<_> = func.attrs.iter().filter(|a| a.path().is_ident("cfg")).collect();
    let (attrs, vis, sig, block) = (&func.attrs, &func.vis, &func.sig, &func.block);
    let raw = sig.ident.to_string();
    let tag_fn = format_ident!("{}_audit_tag", raw.strip_prefix("r#").unwrap_or(&raw));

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

- **حدّ معماري مهم:** توليد دالة حرة `<fn>_audit_tag()` يعمل مع الدوال الحرة فقط ولا يصلح داخل كتل `impl`؛ لدعم دوال `impl` يُكتفى بالحقن داخل جسم الدالة أو توليد دالة مرتبطة مناسبة. وعندما تنتقل لاحقًا إلى بناء عدّادات مشتركة بين الخيوط ستبنيها بأدوات [المستوى 4](../level-04-concurrency-and-tokio/02-atomics-and-memory-ordering.md).

---

## 3. الماكرو الدالّي (`#[proc_macro]`) وتنفيذ `syn::parse::Parse`

يحلّل الماكرو الدالّي لغة `DSL` مخصصة بالكامل عبر خطوتين مستقلتين:

### الخطوة 1: تحليل قواعد `DSL` إلى شجرة `AST` عبر `syn::parse::Parse`

يقرأ `RouteEntry` طريقة الطلب ثم المسار النصي ثم الرمز `=>` ثم اسم المعالج، ويجمع `RouteTable` قائمةً مفصولةً بـ `;` عبر `Punctuated::parse_terminated`:

```rust
// [خارجي: proc-macro = true مع syn = { version = "2", features = ["full"] }]
use syn::parse::{Parse, ParseStream};
use syn::{punctuated::Punctuated, Ident, LitStr, Token};

struct RouteEntry { method: Ident, path: LitStr, handler: Ident }
impl Parse for RouteEntry {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let (method, path) = (input.parse()?, input.parse()?);
        input.parse::<Token![=>]>()?;
        Ok(Self { method, path, handler: input.parse()? })
    }
}
struct RouteTable(Punctuated<RouteEntry, Token![;]>);
impl Parse for RouteTable {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        Ok(Self(Punctuated::parse_terminated(input)?))
    }
}
```

### الخطوة 2: التحقق الدلالي وتوليد موجّه `match`

نتحقّق وقت الترجمة من أن الطريقة مسموح بها وأن المسار يبدأ بـ `'/'`، وإلا نُعيد خطأً محدد الموضع عبر `syn::Error::new_spanned`، ثم نُنتج إغلاق التوجيه بـ `quote!` (للمشروع الكامل راجع [`examples/level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs)):

```rust
// [خارجي: proc-macro = true مع syn و quote؛ يفترض تعريف RouteTable أعلاه]
use proc_macro::TokenStream;
use quote::quote;
use syn::parse_macro_input;

#[proc_macro]
pub fn route_table(input: TokenStream) -> TokenStream {
    let table = parse_macro_input!(input as RouteTable);
    let mut arms = Vec::new();
    for entry in &table.0 {
        let m = entry.method.to_string();
        if !matches!(m.as_str(), "GET" | "POST" | "PUT" | "DELETE") {
            return syn::Error::new_spanned(&entry.method, "طريقة غير مدعومة")
                .to_compile_error()
                .into();
        }
        if !entry.path.value().starts_with('/') {
            return syn::Error::new_spanned(&entry.path, "المسار يجب أن يبدأ بـ '/'")
                .to_compile_error()
                .into();
        }
        let (path, target) = (&entry.path, &entry.handler);
        arms.push(quote! { (#m, #path) => ::core::option::Option::Some(#target), });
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

---

## 4. تشخيصات الأخطاء الدقيقة (`syn::Error::new_spanned` مقابل `panic!`)

تحديد موضع الخطأ (`Span`) هو الفارق الحاسم بين ماكرو هاوٍ وماكرو إنتاجي:

| الأسلوب | أين يضع `rustc` التسطير الأحمر؟ | الأثر على تجربة المطوّر |
| --- | --- | --- |
| **`panic!("bad path")`** | على اسم الماكرو نفسه فقط مع رسالة «proc-macro panicked» | سيئ جدًا؛ يخفي أي حقل أو رمز بالضبط سبب الخطأ |
| **`syn::Error::new_spanned(&node, "...").to_compile_error()`** | **تحت الرمز المخالف بدقة** (`&entry.path` أو `&tag`) مع رسالة واضحة | معيار الإنتاج (مثل `serde` و `clap` و `thiserror`)؛ يُولّد `compile_error!(...)` محفوظ الموضع |

---

## 5. تنقيح الماكروز واختبارات فشل الترجمة (`cargo expand` و `trybuild`)

- **رؤية الكود المُولَّد بـ `cargo expand`:** قبل مطاردة خطأ غامض في ماكرو، ثبّت `cargo-expand` وشغّله لعرض كود Rust النهائي بعد التوسعة:
  ```bash
  cargo expand --manifest-path examples/Cargo.toml -p level-03-derive --test derive_type_name
  ```
- **اختبارات `compile_fail` المدمجة في `rustdoc`:** بصفر تبعيات خارجية، ضع مثالًا غير صالح داخل تعليق توثيق مع وسم `compile_fail` كي يتحقق `cargo test --doc` من أن `compile_error!` يوقف الترجمة فعلًا.
- **اختبارات UI الذهبية بـ `trybuild`:** لتثبيت نص الخطأ وموضعه الدقيق عبر ملفات `.stderr` مرجعية، أضف `trybuild` تحت `[dev-dependencies]` (كما في [`tests/ui_diagnostics.rs`](../examples/level-03-derive/tests/ui_diagnostics.rs)):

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

عند تغيّر تنسيق تشخيصات `rustc` بين إصدارات المترجم، حدّث لقطات `.stderr` عبر `TRYBUILD=overwrite cargo test --manifest-path examples/Cargo.toml -p level-03-derive --test ui_diagnostics` ثم راجع الفروق قبل الاعتماد.

> **مختبر بداية عملي (`Starter Lab`):** نفّذ الماكروز الإجرائية في [`ex-03-proc-macro/src/lib.rs`](../exercises/ex-03-errors-and-macros/ex-03-proc-macro/src/lib.rs): أكمل **`#[derive(AuditFields)]`** لاستخراج أسماء الحقول وعددها، و **`#[trace_tag]`** للتحقق من الوسم النصي وتوليد الدالة المرافقة، ثم شغّل `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

> **مرجع مقارنة بعد الحل:** قارن حلّك بحزمة `proc-macro = true` المبنية بـ `syn`/`quote` و `trybuild` (`#[derive(TypeName)]`، `#[audit_call]`، و `route_table!`) في [`level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs) و [`derive_type_name.rs`](../examples/level-03-derive/tests/derive_type_name.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-03-derive
> ```

## مقارنة أنواع الماكروز في Rust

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

</details>

---

- تعيش الماكروز الإجرائية في حزمة `proc-macro = true` (غالبًا خلف `Facade Crate`) وتعمل بلا عزل وقت الترجمة، لذا دقّق تبعياتها أمنيًا.
- استخدم `ast.generics.split_for_impl()` في `Derive`، ومرّر سمات `#[cfg]` وجرّد `r#` في `Attribute`، ونفّذ `syn::parse::Parse` في `Function-Like`.
- استبدل `panic!` دائمًا بـ `syn::Error::new_spanned(...).to_compile_error()`، وتحقق من التوسعة بـ `cargo expand` وتشخيصات الفشل بـ `trybuild` و `compile_fail`.

**المصادر:** [The Little Book of Rust Macros (`tlborm`)](https://lukaswirth.dev/tlborm/)، [The Rust Reference (Procedural Macros)](https://doc.rust-lang.org/reference/)، [The Rust Programming Language (Ch. 20.5)](https://doc.rust-lang.org/book/)، [Effective Rust (Item 28)](https://effective-rust.com/) | **السابق:** [3.4 الماكروز التصريحية (`macro_rules!` وبناء لغات `DSLs`)](04-declarative-macros.md) | **التالي:** [3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`](05-cli-streams-files-and-processes.md) | **الدليل:** [دليل المستوى](./README.md)
