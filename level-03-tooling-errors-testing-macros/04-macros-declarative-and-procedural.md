# 3.4 الماكروز التصريحية والإجرائية (`macro_rules!` & Proc Macros)

الماكرو في Rust ليس استبدال نصوص أعمى كما في `#define` بلغة C؛ هو **توليد شجرة كود (Token Tree / AST) وقت الترجمة** يُفحص كاملًا بنظام الأنواع والملكية بعد التوسيع — ويأتي بصورتين: **ماكرو تصريحي (`macro_rules!`)** لمطابقة الأنماط، و**ماكرو إجرائي (Procedural Macro)** يعالج الكود كدالة Rust كاملة.

## مثال عملي: `macro_rules!` مع التكرار (`$(...)*`) والنظافة النطاقية (Hygiene)

```rust
// ماكرو تصريحي يبني HashMap بعدد متغير من الأزواج (مع فاصلة اختيارية في النهاية)
macro_rules! str_map {
    ( $( $k:expr => $v:expr ),* $(,)? ) => {{
        let mut map = std::collections::HashMap::new(); // متغير داخلي نظيف (Hygienic)
        $(
            map.insert($k, $v);
        )*
        map
    }};
}

fn main() {
    let map = "لا يتصادم مع المتغير الداخلي للماكرو!";
    let ports = str_map! {
        "http" => 80u16,
        "https" => 443u16,
    };
    assert_eq!(ports["https"], 443);
    println!("{map} | https={}", ports["https"]);
}
```

### الماكرو الإجرائي (Procedural Macro) — `#[derive]` و Attribute و Function-Like

```rust
// [خارجي: يتطلب حزمة مستقلة بـ proc-macro = true مع حزمتي syn و quote]
// use proc_macro::TokenStream;
// use quote::quote;
// use syn::{parse_macro_input, DeriveInput};
//
// // 1) Derive Macro: #[derive(TypeName)]
// #[proc_macro_derive(TypeName)]
// pub fn derive_type_name(input: TokenStream) -> TokenStream {
//     let ast = parse_macro_input!(input as DeriveInput);
//     let name = &ast.ident;
//     quote! {
//         impl #name {
//             pub fn type_name() -> &'static str { stringify!(#name) }
//         }
//     }.into()
// }
```

> **تطبيق عملي قابل للتشغيل:** افحص حزمة `proc-macro = true` الكاملة لماكرو `#[derive(TypeName)]` في [`level-03-derive/src/lib.rs`](../examples/level-03-derive/src/lib.rs) واختباراتها في [`derive_type_name.rs`](../examples/level-03-derive/tests/derive_type_name.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-03-derive
> ```

### خطأ قريب (Near-Miss)

```rust
macro_rules! make_fn {
    // ❌ استخدام محدد خاطئ: اسم الدالة يجب أن يكون `ident` وليس `expr`!
    ($name:expr) => {
        fn $name() -> u32 { 1 }
    };
}

make_fn!(hello); // خطأ ترجمة: expected identifier, found expression

fn main() {}
```

**لماذا يفشل؟** المحدّد `$name:expr` يُعامل كـ تعبير رياضي/قيمي لا كمُعرّف اسمي؛ لتوليد اسم دالة أو متغير أو هيكل يجب استخدام **`$name:ident`**.

## مقارنة أنواع الماكروز في Rust

| النوع | الصيغة | أين يُعرَّف؟ | أبرز استخداماته |
| --- | --- | --- | --- |
| **Declarative (`macro_rules!`)** | `vec![1, 2]` / `str_map!{...}` | في أي ملف داخل الحزمة | تقليل التكرار، تنفيذ Trait لعدة أنواع عددية، DSL خفيف |
| **Derive Proc Macro** | `#[derive(Serialize, Debug)]` | حزمة `proc-macro = true` مستقلة | توليد تنفيذ تلقائي لـ Traits على `struct`/`enum` |
| **Attribute Proc Macro** | `#[tokio::main]` / `#[get("/")]` | حزمة `proc-macro = true` مستقلة | تحويل أو تغليف دالة/هيكل كامل بسمة مخصصة |
| **Function-like Proc Macro** | `sql!("SELECT ...")` | حزمة `proc-macro = true` مستقلة | تحليل لغة مصغّرة (DSL) والتحقق منها وقت الترجمة |

- **محدّدات الأجزاء (Fragment Specifiers) الأشهر في `macro_rules!`:** `ident` (مُعرّف)، `expr` (تعبير)، `ty` (نوع)، `pat` (نمط)، `stmt` (عبارة)، `block` (كتلة `{}`), `tt` (أي Token Tree مرن).

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما معنى النظافة النطاقية (Hygiene)؟** المتغيرات المحلية المنشأة داخل `macro_rules!` (مثل `let mut map` أعلاه) لا تتصادم مع متغير يحمل نفس الاسم في كود المستدعي — عكس ماكروز C الخطيرة!
- **متى تتجنب الماكروز؟** إذا كانت دالة عامة (`fn f<T: Trait>`) أو Trait يؤدي الغرض، فاخترها دائمًا؛ الماكروز تصعّب القراءة، تبطّئ الترجمة (خصوصًا Proc Macros مع `syn`)، وتُعقّد رسائل الخطأ.

## خطأ شائع

> **الخطأ:** اللجوء إلى `proc-macro` مع `syn`/`quote` لمهمة بسيطة يمكن حلها بـ 5 أسطر من `macro_rules!` أو بدالة Generic.
> **التصحيح:** ابدأ بالترتيب: **دالة/Generic أولًا** → **`macro_rules!` ثانيًا** → **Proc Macro أخيرًا** فقط عندما تحتاج تحليل بنية `struct`/`enum` أو حقولها وقت الترجمة.

## توقّع النتيجة

كم مرة تُقيَّم الدالة `inc()` عند تمريرها إلى هذا الماكرو؟

```rust
macro_rules! twice_sum {
    ($x:expr) => { $x + $x };
}

fn main() {
    let mut n = 0;
    let mut inc = || { n += 1; n };
    let res = twice_sum!(inc());
    println!("res={res}, n={n}");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`res=3, n=2`**؛ لأن `$x` يُستبدل بالتعبير `inc()` مرتين (`inc() + inc()` = `1 + 2 = 3`). لتجنب التقييم المزدوج، اربط القيمة أولًا بـ `{ let v = $x; v + v }`.

</details>

## تحدي

اكتب ماكرو تصريحي `sum_all!` يستقبل عددًا متغيرًا من التعبيرات العددية (`u64`) ويحسب مجموعها دون تقييم أي تعبير أكثر من مرة (مع دعم حالة عدم وجود معاملات بإرجاع `0u64`).

<details>
<summary>الحل المقترح</summary>

```rust
macro_rules! sum_all {
    () => { 0u64 };
    ( $( $x:expr ),+ $(,)? ) => {{
        let mut total = 0u64;
        $(
            total += $x;
        )+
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

- `macro_rules!` يطابق Token Trees بنظافة نطاقية (Hygiene) تمنع تصادم المتغيرات، وتُستخدم المحدّدات (`ident`, `expr`, `ty`, `tt`) بدقة.
- الماكروز الإجرائية (`Derive`, `Attribute`, `Function-like`) تعيش في حزمة `proc-macro = true` وتستخدم `syn` و `quote`.
- فضّل الدوال والـ Generics دائمًا قبل الماكروز، واحذر من التقييم المزدوج لـ `$x:expr`.

**المصادر:** The Little Book of Rust Macros (`tlborm`)، The Rust Programming Language (Ch. 19.5)، Effective Rust (Item 28) | **التالي:** [3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`](05-cli-streams-files-and-processes.md)
