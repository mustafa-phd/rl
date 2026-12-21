# 1.5 مدد الصلاحية (`Lifetimes`: `'a`, Elision, `'static`)

مدة الصلاحية **`'a`** لا تُغيّر عمر أي متغير في الذاكرة؛ هي **عقد رياضي لمدقق الاستعارة** يربط عمر المرجع المُرجَع بعمر المراجع المُدخَلة حتى لا يشير أي مرجع أبدًا إلى ذاكرة محرّرة (Dangling Reference).

## مثال عملي

```rust
// 'a تعني: المرجع المُرجَع صالح طالما كل من a و b صالحان معًا (تقاطع العمرين)
fn longest<'a>(a: &'a str, b: &'a str) -> &'a str {
    if a.len() >= b.len() { a } else { b }
}

// هيكل يحمل مرجعًا يجب أن يصرّح بمدة صلاحية تضمن أن البيانات الأصلية تعيش أطول منه
struct PacketView<'a> {
    header: &'a [u8],
}

fn main() {
    let s1 = String::from("systems");
    let s2 = "rust"; // نوعه &'static str (يعيش طوال عمر البرنامج)
    let res = longest(s1.as_str(), s2);
    println!("الأطول: {res}");

    let raw = [0xDE, 0xAD, 0xBE, 0xEF];
    let view = PacketView { header: &raw[..2] };
    println!("الترويسة: {:X?}", view.header);
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة إرجاع مرجع لمتغير محلي يُحرّر عند نهاية الدالة
fn make_dangling<'a>() -> &'a str {
    let local = String::from("temp");
    &local // خطأ ترجمة E0515: cannot return reference to local variable `local`
}

fn main() {
    println!("{}", make_dangling());
}
```

**لماذا يفشل؟** `local` يُحرّر فور انتهاء `make_dangling`؛ أي مرجع له خارج الدالة سيكون معلقًا. الحل هنا إرجاع قيمة مملوكة (`String`) لا مرجع (`&str`).

## قواعد الاستنتاج التلقائي (Lifetime Elision)

يكتب المترجم مدد الصلاحية نيابةً عنك في 3 حالات واضحة:

| الحالة | القاعدة التلقائية | مثال |
| --- | --- | --- |
| **1. كل معامل مرجعي** | يأخذ مدة صلاحية مستقلة | `fn f(x: &str, y: &str)` → `fn f<'a, 'b>(x: &'a str, y: &'b str)` |
| **2. معامل مرجعي واحد فقط** | مدة الإرجاع = مدة ذلك المعامل | `fn f(x: &str) -> &str` (لا تحتاج `'a` صريحة) |
| **3. دالة داخل `impl` فيها `&self`** | مدة الإرجاع = مدة `&self` | `fn name(&self) -> &str` |

- إذا بقي غموض بعد القواعد الثلاث (مثل معاملَين مرجعيين ومُخرج مرجعي كما في `longest`)، يطلب المترجم `'a` صراحةً.

## لماذا يعمل هكذا ومتى يتوقف؟

- **معنى `T: 'static` الدقيق:** لا تعني "متغير عالمي خالد فقط"، بل تعني **"النوع `T` لا يحتوي على أي مراجع مؤقتة غير `'static`"** — لذلك `String` المملوك بالكامل يحقق `String: 'static` رغم إمكانية تحريره في أي لحظة!
- **متى تتوقف عن تعقيد `'a`؟** إذا وجدت نفسك تكتب 3 مدد صلاحية متشابكة في `struct` لتخزين بيانات التطبيق، فكّر في امتلاك البيانات (`String`/`Arc<T>`) بدل استعارتها.

## خطأ شائع

> **الخطأ:** الاعتقاد بأن إضافة `'a` تجعل القيمة تعيش أطول في الذاكرة.
> **التصحيح:** مدد الصلاحية وصفية بحتة وقت الترجمة ولا تؤثر على وقت التشغيل؛ إذا أردت إطالة عمر قيمة فعليًا، انقل ملكيتها أو غلّفها بـ `Rc`/`Arc`.

## توقّع النتيجة

لماذا ينجح هذا الكود رغم أن `b` تعيش في نطاق داخلي أقصر من `a`؟

```rust
fn first_only<'a>(a: &'a str, _b: &str) -> &'a str {
    a
}

fn main() {
    let outer = String::from("ثابت");
    let result;
    {
        let inner = String::from("مؤقت");
        result = first_only(&outer, &inner);
    }
    println!("{result}");
}
```

<details>
<summary>تحقق من توقعك</summary>

**ينجح ويطبع `ثابت`** لأن توقيع الدالة ربط المخرج بـ `'a` (عمر `outer`) فقط ولم يربطه بعمر `_b` (`inner`)، فحذف `inner` لا يبطل `result`.

</details>

## تحدي

عرّف هيكل `ConfigRef<'a>` يحوي حقلًا `env: &'a str`، وأضف له دالة `fn env_or_default(&self, fallback: &'a str) -> &'a str` تعيد `self.env` إن لم تكن فارغة وإلا تعيد `fallback`، واختبره في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
struct ConfigRef<'a> {
    env: &'a str,
}

impl<'a> ConfigRef<'a> {
    fn env_or_default(&self, fallback: &'a str) -> &'a str {
        if self.env.is_empty() { fallback } else { self.env }
    }
}

fn main() {
    let cfg = ConfigRef { env: "" };
    println!("env={}", cfg.env_or_default("prod"));
}
```

</details>

---

- `'a` تربط عمر المخرج بعمر المدخلات لضمان عدم وجود Dangling References — ولا تطيل عمر أي متغير.
- قواعد Elision تعفيك من كتابة `'a` في معظم الدوال أحادية المرجع ودوال `&self`.
- `T: 'static` تعني عدم وجود مراجع مؤقتة داخل `T`، لذا الأنواع المملوكة مثل `String` تحقق `T: 'static`.

**المصادر:** The Rust Programming Language (Ch. 10.3)، Common Rust Lifetime Misconceptions | **التالي:** [2.1 الهياكل، التعدادات، والأنواع الجبرية](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md)
