# 1.4 الاستعارة (`&T`/`&mut T`) والشرائح والسلاسل

الاستعارة تمنحك وصولًا مؤقتًا لقيمة **دون نقل ملكيتها** وفق قانون واحد يمنع سباقات البيانات وتلف المؤشرات: في أي لحظة يمكنك امتلاك **أي عدد من المراجع للقراءة (`&T`)** أو **مرجع واحد حصري للتعديل (`&mut T`)** — وليس الاثنين معًا.

## مثال عملي

```rust
fn first_word(text: &str) -> &str {      // تقبل &str (شريحة نصية) — تعمل مع String و &str
    for (i, &byte) in text.as_bytes().iter().enumerate() {
        if byte == b' ' {
            return &text[..i];           // شريحة بدون نسخ (Zero-copy)
        }
    }
    text
}

fn push_byte(buf: &mut Vec<u8>, b: u8) { // استعارة حصرية للتعديل
    buf.push(b);
}

fn main() {
    let title = String::from("Rust Systems");
    let r1 = &title;                     // ✅ عدة مراجع قراءة معًا
    let r2 = &title;
    println!("الأولى: {} | الطول: {}", first_word(r1), r2.len());
    // آخر استخدام لـ r1 و r2 انتهى هنا (Non-Lexical Lifetimes - NLL)

    let mut packet = vec![0x01, 0x02];
    push_byte(&mut packet, 0x03);        // ✅ مرجع تعديل وحيد
    let header: &[u8] = &packet[..2];    // شريحة بايتات (Fat Pointer: ptr + len)
    println!("header={header:?}, packet={packet:?}");
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ الجمع بين مرجع قراءة (&) ومرجع تعديل (&mut) في نفس الفترة النشطة
fn main() {
    let mut data = vec![10, 20, 30];
    let first = &data[0];     // استعارة قراءة تشير إلى مخزن الـ Vec
    data.push(40);            // خطأ ترجمة E0502: استعارة &mut قد تعيد تخصيص الـ Vec!
    println!("{first}");      // لو سُمح به لأصبح first مؤشرًا معلقًا (Dangling Pointer)
}
```

**لماذا يفشل؟** `data.push(40)` قد ينقل مخزن `Vec` لمكان جديد في Heap ويحرر القديم، فيصبح `first` مؤشرًا لذاكرة محرّرة (Use-After-Free). قاعدة الاستعارة تمنع ذلك وقت الترجمة.

## مقارنة: `String` مقابل `&str` مقابل `&[u8]`

| النوع | الملكية | البنية الداخلية | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **`String`** | يملك بيانات UTF-8 على Heap | `(ptr, len, cap)` | تخزين نص قابل للتعديل أو مملوك في `struct` |
| **`&str`** | شريحة مستعارة لـ UTF-8 صالح | `(ptr, len)` (Fat Pointer) | **معاملات الدوال** التي تقرأ نصًا دون امتلاكه |
| **`&[u8]`** | شريحة مستعارة لبايتات خام | `(ptr, len)` | البروتوكولات والملفات والبيانات الثنائية |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يُسمح بالفهرسة `s[0]` على `String`؟** لأن نصوص Rust مرمّزة بـ **UTF-8** متغير الطول (الحرف العربي يأخذ بايتين)، فالبايت `0` قد يقطع حرفًا من منتصفه. استخدم `.chars()` للحروف أو `.bytes()` للبايتات.
- **عمر الاستعارة (NLL):** تنتهي الاستعارة عند **آخر استخدام فعلي لها** وليس عند نهاية القوس `}`، لذا يمكنك أخذ `&mut` مباشرةً بعد انتهاء قراءة `&`.

## خطأ شائع

> **الخطأ:** كتابة `fn parse(s: &String)` في توقيع الدوال بدلًا من `fn parse(s: &str)`.
> **التصحيح:** استخدم دائمًا `&str` (و `&[T]` بدل `&Vec<T>`) في معاملات القراءة؛ فهي تقبل `String` تلقائيًا (عبر Deref Coercion) وتقبل النصوص الثابتة والشرائح أيضًا.

## توقّع النتيجة

هل يترجم هذا الكود بنجاح أم يفشل؟ ولماذا؟

```rust
fn main() {
    let mut s = String::from("hi");
    let r1 = &s;
    println!("{r1}");
    let r2 = &mut s;
    r2.push('!');
    println!("{r2}");
}
```

<details>
<summary>تحقق من توقعك</summary>

**يترجم بنجاح** ويطبع `hi` ثم `hi!`.
بفضل **NLL (Non-Lexical Lifetimes)**، انتهى استخدام `r1` عند `println!("{r1}")`، لذا لم يعد هناك تعارض عندما بدأت الاستعارة الحصرية `r2`.

</details>

## تحدي

اكتب دالة `trim_prefix<'a>(s: &'a str, prefix: &str) -> &'a str` تعيد شريحة من `s` دون البادئة إن وُجدت (باستخدام `strip_prefix` مع `unwrap_or(s)`) دون أي تخصيص Heap، واختبرها مع `"Bearer token123"` وبادئة `"Bearer "`.

<details>
<summary>الحل المقترح</summary>

```rust
fn trim_prefix<'a>(s: &'a str, prefix: &str) -> &'a str {
    s.strip_prefix(prefix).unwrap_or(s)
}

fn main() {
    let header = String::from("Bearer token123");
    let token = trim_prefix(&header, "Bearer ");
    println!("token={token}");
}
```

</details>

---

- قاعدة الاستعارة: **قراء متعددون (`&T`) أو كاتب واحد (`&mut T`)** — تمنع Use-After-Free و Data Races وقت الترجمة.
- الشرائح (`&str`, `&[T]`) مراجع خفيفة (مؤشر + طول) بلا نسخ بيانات.
- فضّل `&str` و `&[T]` في معاملات الدوال بدلًا من `&String` و `&Vec<T>`.

**المصادر:** [The Rust Programming Language (Ch. 4.2–4.3)](https://doc.rust-lang.org/book/ch04-02-references-and-borrowing.html)، [Brown University Rust Book](https://rust-book.cs.brown.edu/) | **التالي:** [1.5 مدد الصلاحية (Lifetimes)](05-lifetimes.md)
