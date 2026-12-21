# 2.1 الهياكل، التعدادات، والأنواع الجبرية (ADTs & Pattern Matching)

تجمع Rust بين **الأنواع الجُدائية (Product Types — `struct`)** التي تحمل كل الحقول معًا، و**الأنواع المجموعية (Sum Types — `enum`)** التي تمثّل حالة واحدة بالضبط من عدة احتمالات تحمل بيانات مختلفة، مع **مطابقة شاملة (`match`)** يجبرك المترجم فيها على تغطية كل حالة.

## مثال عملي
```rust
struct Endpoint { host: String, port: u16 }

impl Endpoint {
    fn new(host: &str, port: u16) -> Self { Self { host: host.into(), port } }
    fn describe(&self) -> String { format!("{}:{}", self.host, self.port) } // &self: استعارة للقراءة
    fn into_host(self) -> String { self.host }                              // self: يستهلك الملكية
}

enum AuthEvent {
    Anonymous,
    Token { user_id: u64, scope: &'static str },
    Revoked(u64),
}

fn audit(ev: &AuthEvent) -> String {
    match ev {
        AuthEvent::Anonymous => "زائر".into(),
        AuthEvent::Token { user_id, scope } if *scope == "admin" => format!("مشرف #{user_id}"), // Match Guard
        AuthEvent::Token { user_id, scope } => format!("مستخدم #{user_id} ({scope})"),
        AuthEvent::Revoked(id) => format!("موقوف #{id}"),
    }
}

fn main() {
    let ep = Endpoint::new("127.0.0.1", 443);
    println!("{} -> host={}", ep.describe(), ep.into_host());
    for ev in [AuthEvent::Anonymous, AuthEvent::Token { user_id: 7, scope: "admin" }, AuthEvent::Revoked(9)] {
        println!("{}", audit(&ev));
    }
}
```

### خطأ قريب (Near-Miss)
```rust
enum State { Open, Closed, HalfOpen }
// ❌ نسيان تغطية إحدى حالات enum في match
fn label(s: State) -> &'static str {
    match s {
        State::Open => "مفتوح",
        State::Closed => "مغلق", // خطأ ترجمة E0004: الحالة State::HalfOpen غير مغطاة!
    }
}
fn main() { println!("{}", label(State::HalfOpen)); }
```
**لماذا يفشل؟** `match` في Rust **شامل إجباريًا (Exhaustive)**؛ عند إضافة حالة جديدة إلى `enum` لاحقًا، يكشف لك المترجم فورًا كل مكان في النظام نسيت تحديثه.

## مقارنة: `match` مقابل `if let` مقابل `let...else`
| الأداة | متى تختارها؟ | ميزة رئيسية |
| --- | --- | --- |
| **`match`** | عند معالجة كل حالات `enum` أو قيم متعددة | يفحص الشمولية وقت الترجمة |
| **`if let`** | عندما يهمّك نمط واحد فقط وتتجاهل الباقي | مختصر بدل ذراع `_ => ()` |
| **`let ... else`** | فك نمط إجباري أو خروج مبكر (`return`/`break`) | يبقي الكود مسطحًا دون تداخل |

- **مستقبلات الدوال في `impl`:** `&self` للقراءة، `&mut self` للتعديل، `self` لاستهلاك القيمة وتحويلها (كما في `into_host`).

## لماذا يعمل هكذا ومتى يتوقف؟
- **لماذا ADTs أقوى من الوراثة في نمذجة النطاق؟** بدل وضع حقلين متعارضين `token: Option<String>` و `revoked_reason: Option<String>` داخل `struct` واحد، يفرض `enum` أن تكون القيمة في **حالة واحدة فقط** صالحة في كل لحظة.
- **حجم `enum` في الذاكرة:** يساوي حجم **أكبر حالة** + الوسم (Discriminant). إذا كانت إحدى الحالات ضخمة جدًا، غلّفها بـ `Box<T>` لتقليص حجم الـ `enum` كله.

## خطأ شائع
> **الخطأ:** وضع `_ => ...` كحالة افتراضية في كل `match` على `enum` خاص بمشروعك.
> **التصحيح:** تجنّب `_` على تعدادات نطاقك الداخلي؛ فوجود `_` يُسكت المترجم مستقبلًا عندما تضيف حالة جديدة وتنسى التعامل معها.

## توقّع النتيجة
ماذا يطبع هذا الكود؟
```rust
fn classify(port: u16) -> &'static str {
    match port {
        0 => "غير صالح",
        p if p < 1024 => "محجوز للنظام",
        443 | 8443 => "HTTPS",
        _ => "مخصص",
    }
}
fn main() { println!("{}", classify(443)); }
```
<details>
<summary>تحقق من توقعك</summary>

سيطبع **`محجوز للنظام`** وليس `HTTPS`! لأن `match` يختبر الأذرع **بالترتيب من الأعلى للأسفل**، والرقم `443` يحقق الشرط `p if p < 1024` أولًا. ضع الحالات الأخصّ دائمًا قبل الشروط الأعمّ.
</details>

## تحدي
عرّف تعدادًا `Command { Ping, Set { key: String, value: i32 }, Quit }` واكتب دالة `execute(cmd: &Command) -> String` تستخدم `match` لإرجاع وصف كل أمر، واستخدم `let Command::Set { value, .. } = &cmd else { return; };` في `main` لاستخراج القيمة وطباعتها.
<details>
<summary>الحل المقترح</summary>

```rust
enum Command { Ping, Set { key: String, value: i32 }, Quit }

fn execute(cmd: &Command) -> String {
    match cmd {
        Command::Ping => "PONG".into(),
        Command::Set { key, value } => format!("SET {key}={value}"),
        Command::Quit => "BYE".into(),
    }
}

fn main() {
    let cmd = Command::Set { key: "ttl".into(), value: 60 };
    for c in [&Command::Ping, &cmd, &Command::Quit] { println!("{}", execute(c)); }
    let Command::Set { value, .. } = &cmd else { return; };
    println!("value={value}");
}
```
</details>

---
- `struct` يجمع الحقول معًا (AND)، و `enum` يفرض حالة واحدة حصرية (OR) — معًا يبنيان نموذج نطاق دقيقًا بلا حالات متناقضة.
- شمولية `match` تحوّل نسيان الحالات المستقبلية إلى خطأ ترجمة فوري؛ تجنّب `_` على تعدادات مشروعك.
- استخدم `let...else` للخروج المبكر وتقليل تداخل الشروط.

**المصادر:** [The Rust Programming Language (Ch. 5–6)](https://doc.rust-lang.org/book/)، [Effective Rust](https://effective-rust.com/) | **التالي:** [2.2 نمط الحالة بالأنواع (Typestate) و Newtype](02-typestate-and-invariants.md)
