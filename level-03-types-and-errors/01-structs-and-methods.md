# 3.1 الهياكل والدوال المرتبطة (`struct`, `impl`, `&self` vs `self`)

الهيكل (`struct`) يجمع بيانات مترابطة في نوع واحد، وكتلة `impl` تضيف له سلوكًا عبر دوال تتحكم بدقة في الملكية عبر اختيار `&self` أو `&mut self` أو `self`.

## مثال عملي

```rust
#[derive(Debug)] // يسمح بطباعة الهيكل بـ {:?}
struct BankAccount {
    owner: String,
    balance: i64,
}

impl BankAccount {
    // دالة مرتبطة (Associated Function) — مثل المُنشئ، تُستدعى بـ ::
    fn new(owner: &str, balance: i64) -> Self {
        Self { owner: owner.to_string(), balance }
    }

    // &self: قراءة فقط دون أخذ الملكية
    fn balance(&self) -> i64 {
        self.balance
    }

    // &mut self: تعديل البيانات في مكانها
    fn deposit(&mut self, amount: i64) {
        self.balance += amount;
    }

    // self: تستهلك الهيكل وتنقل ملكيته (مفيدة للتحويل أو الإغلاق)
    fn close(self) -> String {
        format!("أُغلق حساب {} برصيد {}", self.owner, self.balance)
    }
}

fn main() {
    let mut acc = BankAccount::new("سارة", 100);
    acc.deposit(50);
    println!("الرصيد: {}", acc.balance());
    println!("{}", acc.close());
}
```

### خطأ قريب (Near-Miss)

```rust
struct Counter { value: u32 }

impl Counter {
    fn into_value(self) -> u32 { self.value } // تستهلك self!
}

// ❌ استخدام الهيكل بعد استدعاء دالة أخذت ملكيته (self)
fn main() {
    let c = Counter { value: 5 };
    let v = c.into_value();
    println!("{v}, {}", c.value); // ❌ خطأ: borrow of moved value: `c`
}
```

**لماذا يفشل؟** لأن `into_value(self)` أخذت **ملكية** `c`، فلم يعد `c` صالحًا بعد استدعائها. لو أردنا إبقاءه صالحًا نستخدم `&self`.

## مقارنة: `&self` مقابل `&mut self` مقابل `self`

| المعامل | ماذا يفعل بالهيكل؟ | متى تختاره؟ |
| --- | --- | --- |
| **`&self`** | يستعير للقراءة فقط | معظم الدوال (الاستعلام، الحساب، الطباعة) |
| **`&mut self`** | يستعير للتعديل | الدوال التي تغيّر حقول الهيكل |
| **`self`** | يستهلك الملكية نهائيًا | تحويل الهيكل لنوع آخر أو إغلاق مورد (مثل `close`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا توجد وراثة كلاسيكية (Inheritance) في Rust؟** Rust تفضّل **التركيب (Composition)** و **السمات (Traits)** لتجنب تسلسلات الوراثة الهشة وجعل شكل الذاكرة واضحًا.
- **متى تحتاج `..other` (Struct Update Syntax)؟** لإنشاء نسخة معدّلة من هيكل موجود، لكن انتبه: الحقول غير الـ `Copy` (مثل `String`) تُنقَل من `other` ولا تُنسخ!

## خطأ شائع

> **الخطأ:** كتابة `self` في كل دالة داخل `impl` فتفاجأ أن الهيكل يختفي بعد أول استدعاء.
> **التصحيح:** ابدأ دائمًا بـ `&self`، ولا تنتقل إلى `&mut self` أو `self` إلا عند الحاجة الفعلية.

## توقّع النتيجة

هل يترجم الكود التالي رغم أن `acc` متغير عادي وليس مؤشرًا؟

```rust
struct BoxSize { w: u32, h: u32 }
impl BoxSize {
    fn area(&self) -> u32 { self.w * self.h }
}

fn main() {
    let b = BoxSize { w: 4, h: 3 };
    println!("{}", b.area()); // بدون (&b).area()
}
```

<details>
<summary>تحقق من توقعك</summary>

**نعم، يترجم ويطبع `12`.**
Rust تطبّق **المرجعية التلقائية (Automatic Referencing)** عند استدعاء الدوال بالنقطة `.` فتضيف `&` أو `&mut` تلقائيًا ليطابق توقيع الدالة.

</details>

## تحدي

أنشئ هيكلًا `Rectangle { width: u32, height: u32 }` مع دالة `new`، ودالة `area(&self) -> u32`، ودالة `scale(&mut self, factor: u32)` تضرب العرض والارتفاع في `factor`، ثم اختبره في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
struct Rectangle {
    width: u32,
    height: u32,
}

impl Rectangle {
    fn new(width: u32, height: u32) -> Self {
        Self { width, height }
    }
    fn area(&self) -> u32 {
        self.width * self.height
    }
    fn scale(&mut self, factor: u32) {
        self.width *= factor;
        self.height *= factor;
    }
}

fn main() {
    let mut r = Rectangle::new(3, 4);
    r.scale(2);
    println!("المساحة بعد التكبير: {}", r.area());
}
```

</details>

---

- افصل البيانات (`struct`) عن السلوك (`impl`)، واختر `&self` افتراضيًا للقراءة.
- استخدم `self` فقط عندما تريد استهلاك القيمة ومنع استخدامها لاحقًا (مثل إغلاق اتصال).
- أضف `#[derive(Debug)]` لتسهيل الطباعة السريعة أثناء التطوير بـ `{:?}`.

**المصادر:** The Rust Programming Language (Ch. 5)، Rust by Example | **التالي:** [3.2 التعدادات ومطابقة الأنماط](02-enums-and-pattern-matching.md)
