# 2.3 هندسة الأخطاء (`Option`, `Result`, `?`, `Error` trait)

لا تملك Rust قيم `null` ولا استثناءات مخفية (Exceptions)؛ غياب القيمة يُمثَّل بـ **`Option<T>`**، والفشل القابل للتعافي بـ **`Result<T, E>`**، ومعامل **`?`** ينقل الخطأ للأعلى مع تحويل نوعه تلقائيًا عبر سمة `From`.

## مثال عملي

```rust
use std::fmt;
use std::num::ParseIntError;

#[derive(Debug)]
enum ConfigError {
    MissingKey(&'static str),
    InvalidPort(ParseIntError),
}

// 1) عرض واضح للمستخدم
impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKey(k) => write!(f, "المفتاح مفقود: {k}"),
            Self::InvalidPort(e) => write!(f, "رقم منفذ غير صالح: {e}"),
        }
    }
}

// 2) تطبيق سمة Error القياسية مع سلسلة الأسباب (source)
impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPort(e) => Some(e),
            Self::MissingKey(_) => None,
        }
    }
}

// 3) التحويل التلقائي ليعمل معامل `?` بسلاسة
impl From<ParseIntError> for ConfigError {
    fn from(e: ParseIntError) -> Self { Self::InvalidPort(e) }
}

fn parse_port(raw: Option<&str>) -> Result<u16, ConfigError> {
    let text = raw.ok_or(ConfigError::MissingKey("PORT"))?; // تحويل Option إلى Result
    let port: u16 = text.parse()?;                          // يحوّل ParseIntError عبر From
    Ok(port)
}

fn main() {
    println!("صالح: {:?}", parse_port(Some("8080")));
    println!("ناقص: {}", parse_port(None).unwrap_err());
    println!("تالف: {}", parse_port(Some("abc")).unwrap_err());
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ استخدام معامل `?` داخل دالة لا تُرجع Result أو Option
fn read_port(s: &str) -> u16 {
    let p: u16 = s.parse()?; // خطأ ترجمة E0277: لا يمكن استخدام `?` مع نوع إرجاع `u16`
    p
}

fn main() {
    println!("{}", read_port("80"));
}
```

**لماذا يفشل؟** `?` يُرجع `Err(...)` مبكرًا من الدالة المحيطة؛ لذلك يجب أن يكون نوع إرجاع الدالة `Result<_, E>` (مع وجود `From` مناسب للخطأ) أو `Option<_>`.

## مقارنة: متى تختار كل آلية؟

| الحالة | الآلية الصحيحة | القاعدة الهندسية |
| --- | --- | --- |
| غياب قيمة طبيعي (بحث في خريطة/مصفوفة) | **`Option<T>`** | لا تستخدم خطأً لشيء ليس فشلًا |
| فشل متوقع (شبكة، ملف، مدخل مستخدم) | **`Result<T, MyError>`** | **مكتبات:** `enum` مخصص (مثل `thiserror`)؛ **تطبيقات:** سياق مرن (مثل `anyhow`) |
| خرق ثابت برمجي مستحيل حدوثه (Bug) | **`panic!` / `assert!`** | لا تستخدم `.unwrap()` على مدخلات خارجية أبدًا في الإنتاج |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا الأخطاء كقيم (`Result`) أفضل أمنيًا من الاستثناءات؟** الاستثناءات قد تقطع تنفيذ الدالة في أي سطر وتترك الحالة نصف محدّثة؛ في Rust كل نقطة فشل مرئية في التوقيع (`Result`) وفي موضع الاستدعاء (`?`).
- **متى `.expect("سبب")` مقبول؟** فقط عندما يكون الثابت مضمونًا رياضيًا (مثل تحليل ثابت نصي معروف وقت الترجمة)، ومع ذلك يُفضَّل توثيق سبب الأمان في نص `expect`.

## خطأ شائع

> **الخطأ:** إرجاع `Result<T, String>` في المكتبات العامة أو استخدام `.unwrap()` في خوادم الشبكة.
> **التصحيح:** `String` يمنع المستدعي من مطابقة نوع الخطأ برمجيًا (مثل إعادة المحاولة عند Timeout فقط)، و `.unwrap()` على مدخل شبكة يُحوّل حزمة خبيثة واحدة إلى هجوم حجب خدمة (DoS).

## توقّع النتيجة

ماذا تُرجع هذه السلسلة عند تمرير `"10"` مقابل `"x"`؟

```rust
fn double_str(s: &str) -> Result<i32, &'static str> {
    s.parse::<i32>().map(|n| n * 2).map_err(|_| "ليس رقمًا")
}

fn main() {
    println!("{:?} | {:?}", double_str("10"), double_str("x"));
}
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`Ok(20) | Err("ليس رقمًا")`**.
`.map` يحوّل قيمة النجاح فقط، و `.map_err` يحوّل قيمة الخطأ فقط دون الحاجة لكتابة `match` طويل.

</details>

## تحدي

عرّف تعداد خطأ `DivError { Zero, Overflow }` يطبّق `Debug`، واكتب دالة `safe_div(a: i32, b: i32) -> Result<i32, DivError>` تمنع القسمة على صفر وتمنع فيضان `i32::MIN / -1` (باستخدام `checked_div`)، واختبر الحالات الثلاث في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
#[derive(Debug, PartialEq)]
enum DivError { Zero, Overflow }

fn safe_div(a: i32, b: i32) -> Result<i32, DivError> {
    if b == 0 { return Err(DivError::Zero); }
    a.checked_div(b).ok_or(DivError::Overflow)
}

fn main() {
    println!("{:?}", safe_div(10, 2));
    println!("{:?}", safe_div(10, 0));
    println!("{:?}", safe_div(i32::MIN, -1));
}
```

</details>

---

- `Option<T>` لغياب القيمة، `Result<T, E>` للفشل المتوقع، و `panic!` للعيوب البرمجية فقط (لا لمدخلات المستخدم).
- تنفيذ `Display` + `std::error::Error` + `From` يبني سلسلة أخطاء نظيفة تعمل تلقائيًا مع `?`.
- تجنّب `.unwrap()` في الكود الإنتاجي؛ خطأ واحد غير معالج في خادم يعني توقف الخدمة (DoS).

**المصادر:** The Rust Programming Language (Ch. 9)، Effective Rust، Rust API Guidelines | **التالي:** [2.4 الوحدات، الخصوصية، والاختبارات](04-modules-and-testing.md)
