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

### الماكرو الإجرائي (Procedural Macro) — `#[derive]` و Attribute و Function-Like

```rust
// [خارجي: يتطلب حزمة مستقلة بـ proc-macro = true مع حزمتي syn و quote]
use proc_macro::TokenStream; use quote::quote; use syn::{parse_macro_input, DeriveInput};
#[proc_macro_derive(TypeName)]
pub fn derive_type_name(input: TokenStream) -> TokenStream {
    let name = &parse_macro_input!(input as DeriveInput).ident;
    quote! { impl #name { pub fn type_name() -> &'static str { stringify!(#name) } } }.into()
}
```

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

- `macro_rules!` يطابق Token Trees بنظافة نطاقية (Hygiene)، ويمكّنك من بناء **DSLs** واضحة (توجيه/صلاحيات/حالات) تُترجَم إلى Rust صفري التكلفة.
- الماكروز الإجرائية (`Derive`, `Attribute`, `Function-like`) تعيش في حزمة `proc-macro = true` وتستخدم `syn` و `quote`.
- فضّل الدوال والـ Generics دائمًا قبل الماكروز، واحذر من التقييم المزدوج لـ `$x:expr`.

**المصادر:** The Little Book of Rust Macros (`tlborm`)، The Rust Programming Language (Ch. 20.5)، Effective Rust (Item 28) | **التالي:** [3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`](05-cli-streams-files-and-processes.md)
