# 3.2 التعدادات ومطابقة الأنماط (`enum`, `match`, `if let`, `let...else`)

التعداد (`enum`) في Rust ليس مجرد قائمة أرقام؛ كل حالة (Variant) يمكنها **حمل بيانات مختلفة النوع**، وعبارة `match` **شاملة إجباريًا (Exhaustive)** — المترجم يجبرك على معالجة كل الحالات الممكنة.

## مثال عملي

```rust
enum Payment {
    Cash(u32),                          // يحمل مبلغًا فقط
    Card { last4: u16, amount: u32 },   // يحمل حقولًا مسمّاة
    Free,                               // بلا بيانات
}

fn describe(p: &Payment) -> String {
    match p {
        Payment::Cash(amt) => format!("نقدًا: {amt}"),
        Payment::Card { last4, amount } => format!("بطاقة ****{last4}: {amount}"),
        Payment::Free => String::from("مجاني"),
    }
}

fn main() {
    let payments = [
        Payment::Cash(50),
        Payment::Card { last4: 4242, amount: 90 },
        Payment::Free,
    ];
    for p in &payments {
        println!("{}", describe(p));
    }

    // if let: اختصار نظيف عندما تهمّك حالة واحدة فقط
    if let Payment::Card { last4, .. } = &payments[1] {
        println!("آخر 4 أرقام: {last4}");
    }
}
```

### خطأ قريب (Near-Miss)

```rust
enum Light { Red, Yellow, Green }

// ❌ نسيان حالة واحدة في match
fn main() {
    let signal = Light::Red;
    let action = match signal {
        Light::Red => "توقف",
        Light::Green => "انطلق",
        // ❌ خطأ: non-exhaustive patterns: `Light::Yellow` not covered
    };
    println!("{action}");
}
```

**لماذا يفشل؟** `match` تشترط تغطية كل الاحتمالات؛ هذا يمنع نسيان حالة جديدة عند توسيع الـ `enum` مستقبلًا.

## مقارنة: `match` مقابل `if let` مقابل `let...else`

| الأداة | متى تستخدمها؟ | هل تجبرك على تغطية كل الحالات؟ |
| --- | --- | --- |
| **`match`** | عند معالجة عدة حالات أو كل الحالات | **نعم** |
| **`if let`** | عندما تهتم بحالة واحدة وتتجاهل الباقي | لا |
| **`let ... else`** | لاستخراج قيمة من نمط أو الخروج المبكر (`return`/`break`) | تضمن وجود القيمة بعد السطر |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `enum` أقوى من `struct` فيها حقول اختيارية؟** لأنها تجعل **الحالات غير الصالحة مستحيلة التمثيل**؛ لا يمكن أن يكون الدفع `Free` وله `last4` في نفس الوقت.
- **متى تتجنب الذراع الشامل `_ =>` في `match`؟** إذا كنت تريد من المترجم أن ينبّهك تلقائيًا كلما أضفت حالة جديدة للـ `enum` لاحقًا، اكتب الحالات صراحةً بدل `_ =>`.

## خطأ شائع

> **الخطأ:** وضع `_ => ()` في كل `match` كعادة سريعة، مما يُلغي ميزة فحص الشمول عند إضافة حالات جديدة.
> **التصحيح:** اذكر الحالات صراحةً في `match`، واستخدم `if let` فقط عندما تقصد فعلًا تجاهل باقي الحالات.

## توقّع النتيجة

ماذا سيطبع الكود التالي باستخدام `let...else`؟

```rust
enum Status { Ok(u32), Pending }

fn print_code(s: Status) {
    let Status::Ok(code) = s else {
        println!("قيد الانتظار");
        return;
    };
    println!("نجح بالكود: {code}");
}

fn main() {
    print_code(Status::Pending);
    print_code(Status::Ok(200));
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع:
`قيد الانتظار`
`نجح بالكود: 200`
`let...else` تفك النمط مباشرة في النطاق الحالي، وإذا لم يطابق تنفذ كتلة `else` التي يجب أن تخرج (`return` أو `break` أو `panic!`).

</details>

## تحدي

عرّف `enum Command { Add(i32), Sub(i32), Reset }`، واكتب دالة `apply(current: i32, cmd: Command) -> i32` تستخدم `match` لتطبيق الأمر وإرجاع القيمة الجديدة، ثم اختبر الحالات الثلاث في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
enum Command {
    Add(i32),
    Sub(i32),
    Reset,
}

fn apply(current: i32, cmd: Command) -> i32 {
    match cmd {
        Command::Add(x) => current + x,
        Command::Sub(x) => current - x,
        Command::Reset => 0,
    }
}

fn main() {
    let v = apply(10, Command::Add(5));
    let v = apply(v, Command::Sub(3));
    let v = apply(v, Command::Reset);
    println!("القيمة النهائية: {v}");
}
```

</details>

---

- `enum` في Rust تحمل بيانات مختلفة لكل حالة وتمنع تمثيل الحالات غير الصالحة.
- `match` شاملة إجباريًا: تغطية كل الحالات تُفحص وقت الترجمة.
- استخدم `if let` لحالة واحدة، و `let...else` للخروج المبكر النظيف دون تداخل أقواس.

**المصادر:** The Rust Programming Language (Ch. 6)، Rust by Practice | **التالي:** [3.3 بديل null: النوع Option](03-option-and-no-null.md)
