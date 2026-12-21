# 1.2 الدوال، التعبيرات، والتحكم في المسار

Rust لغة **مبنية على التعبيرات (Expression-oriented)**؛ كل كتلة `{ ... }` و `if` و `loop` تُنتج قيمة، وإضافة فاصلة منقوطة `;` تحوّل التعبير إلى عبارة (Statement) تُرجع الوحدة الفارغة `()`، بينما التعبيرات التي لا تعود أبدًا تحمل **النوع المتباعد `!` (Never Type)** الذي يتوافق مع أي نوع متوقع.

في هذا الدرس نضبط أربع ركائز في بنية التحكم في المسار: الفرق الدقيق بين التعبير والعبارة (`T` مقابل `()`)، **النوع المتباعد `!`** وتوافقه داخل `if/else`، **إرجاع قيمة من الحلقات المُسمّاة** (`'outer: loop { ... break 'outer val; }`)، و**دلالات الملكية في حلقة `for`** بين النقل والاستعارة (`arr` مقابل `&arr` مقابل `&mut arr`).

## مثال عملي

```rust
fn clamp_port(port: u16) -> u16 {
    if port < 1024 {
        1024        // تعبير بدون `;` → قيمة الإرجاع
    } else {
        port
    }
}

fn main() {
    let chosen = clamp_port(80); // 1024

    // حلقة مُسمّاة (Labeled Loop) تُرجع قيمة مباشرة من داخل حلقة متداخلة عبر `break 'outer val;`
    let matrix = [[10, 20, 30], [40, 55, 60]];
    let mut r = 0;
    let found_pos: (usize, usize) = 'outer: loop {
        for (c, &cell) in matrix[r].iter().enumerate() {
            if cell == 55 {
                break 'outer (r, c); // يخرج من `'outer` فورًا ويعيد (1, 1)
            }
        }
        r += 1;
        if r == matrix.len() {
            break 'outer (usize::MAX, usize::MAX);
        }
    };

    // for آمن ضد تجاوز الحدود ويعمل على النطاقات (1..=3 شامل 3)
    let mut sum = 0;
    for n in 1..=3 {
        sum += n;
    }

    println!("chosen={chosen}, found_pos={found_pos:?}, sum={sum}");
}
```

### تفكيك صياغة Rust من المبادئ الأولى (`-> u16`، `-> !`، `'outer: loop`، و `1..=3`)

- **`fn clamp_port(port: u16) -> u16`:** يحدّد السهم `->` نوع القيمة المرجَعة؛ ولأن `if/else` تعبير، فإن آخر سطر بلا فاصلة منقوطة (`1024` أو `port`) هو قيمة الإرجاع نفسها دون الحاجة لكلمة `return`.
- **`'outer: loop { ... break 'outer (r, c); };`:** الملصق `'outer` (يبدأ بفاصلة عليا `'` متبوعة بنقطتين `:`) يسمّي الحلقة الخارجية، فيتيح لـ `break 'outer val` الخروج من حلقات متداخلة وإرجاع قيمة `val` لتُربط بالمتغير `found_pos` (ولذا تنتهي الكتلة بـ `;` لأن `let ... = ...;` عبارة).
- **`for (c, &cell) in matrix[r].iter().enumerate()`:** يُرجع `.iter().enumerate()` أزواجًا `(usize, &i32)`؛ يفكّ النمط `(c, &cell)` الصفّ وينسخ قيمة `&i32` إلى `cell: i32` مباشرةً.
- **`1..=3` مقابل `1..3` و `-> !`:** النطاق `1..=3` شامل للطرف الأعلى (`1, 2, 3`) بعكس `1..3` (`1, 2`)؛ أما `-> !` في `abort_invalid` فيعلن أن الدالة متباعدة لا تعود للمستدعي أبدًا.

### خطأ قريب (Near-Miss): فاصلة منقوطة زائدة

```rust
// ❌ إضافة فاصلة منقوطة `;` على آخر تعبير في الدالة
fn double(n: i32) -> i32 {
    n * 2; // خطأ ترجمة E0308: الدالة تُرجع `()` بدلًا من `i32`
}

fn main() {
    println!("{}", double(4));
}
```

**لماذا يفشل؟** الفاصلة المنقوطة تلغي قيمة التعبير وتجعله يُرجع `()`، فيصطدم بتوقيع الدالة `-> i32` بخطأ `E0308`. احذف `;` أو اكتب `return n * 2;`.

## النوع المتباعد `!` (Never Type): كيف تتوافق فروع `if/else`؟

تشترط Rust أن تُرجع جميع فروع `if/else` نفس النوع؛ لكن ماذا لو كان أحد الفرعين يوقف التنفيذ أو يقفز خارج الحلقة (`panic!`, `return`, `break`, `continue`, `loop {}`)؟

هذه التعبيرات تحمل **النوع المتباعد `!`** (يعني: "هذا المسار لا يُنتج قيمة أبدًا لأن التحكم ينتقل منه إلى مكان آخر"). ولأنه يستحيل أن يصل التنفيذ بعده لتسليم قيمة، يسمح نظام الأنواع بـ **تطويع `!` ضمنيًا إلى أي نوع `T`** يطلبه الفرع المقابل:

```rust
fn abort_invalid(reason: &str) -> ! {
    panic!("خطأ قاتل: {reason}"); // دالة متباعدة لا تعود أبدًا للمستدعي
}

fn validated_port(port: u16) -> u16 {
    // الفرع الأول نوعه `!` ويتحوّل ضمنيًا إلى `u16` ليطابق الفرع الثاني
    if port == 0 {
        abort_invalid("المنفذ 0 غير مسموح")
    } else {
        port
    }
}

fn main() {
    let raw = [0u16, 443, 8080];
    let mut active_ports = Vec::<u16>::new();

    for p in raw {
        // `continue` نوعه `!` → يتوافق مع `u16` في فرع `else`
        let valid: u16 = if p == 0 { continue } else { validated_port(p) };
        active_ports.push(valid);
    }

    assert_eq!(active_ports, [443, 8080]);
    println!("active_ports={active_ports:?}");
}
```

## الحلقات المُسمّاة وإرجاع القيم (`'outer: loop`)

- **الصيغة:** يسبق الملصق بعلامة اقتباس مفردة ونقطتين (`'outer: loop { ... }`)، ويمكن استخدام `break 'outer value;` لإيقاف الحلقة الخارجية مباشرةً وإرجاع `value` كنتيجة لتعبير `'outer: loop` بالكامل، أو `continue 'outer;` للانتقال مباشرةً للتكرار التالي من الحلقة الخارجية.
- **ملاحظة حاسمة:** إرجاع قيمة مع `break` يعمل مع **`loop` فقط** (لأن المترجم يضمن دخول جسم `loop` حتمًا)، بينما `while` و `for` قد لا ينفذان أي تكرار فيُرجعان `()` فقط.

## دلالات الملكية في حلقة `for`: `arr` مقابل `&arr` مقابل `&mut arr`

تختلف ملكية العناصر داخل `for` حسب طريقة تمرير المجموعة وحسب كون العنصر يطبّق `Copy` أم لا:

| صيغة الحلقة | نوع المتغير `x` | ماذا يحدث للمجموعة بعد الحلقة؟ | متى تستخدمها؟ |
| --- | --- | --- | --- |
| **`for x in items`** | قيمة مملوكة (`T`) | **تُستهلك (`Move`)** للأنواع غير الـ `Copy` مثل `Vec<String>`؛ وتُنسخ لمصفوفة `Copy` مثل `[u8; 3]` | عند استهلاك المجموعة أو نقل عناصرها لمكان آخر |
| **`for x in &items`** | مرجع قراءة (`&T`) | **تبقى مملوكة وصالحة** بعد الحلقة | القراءة والفحص دون نسخ أو نقل (الأكثر شيوعًا) |
| **`for x in &mut items`** | مرجع تعديل (`&mut T`) | **تبقى مملوكة** مع تعديل العناصر في مكانها (`*x`) | تعديل عناصر المجموعة في موقعها دون تخصيص جديد |

```rust
fn main() {
    // 1) مصفوفة من نوع Copy ([u8; 3]): `for x in arr` تنسخ المصفوفة ويبقى `arr` صالحًا
    let arr: [u8; 3] = [1, 2, 3];
    let mut doubled = 0u8;
    for x in arr {
        doubled += x * 2;
    }
    println!("arr ما زالت صالحة (Copy): {arr:?}, doubled={doubled}");

    // 2) مجموعة غير Copy (Vec<String>): استعارة للقراءة `&` ثم للتعديل `&mut`
    let mut tags = vec![String::from("rx"), String::from("tx")];
    for tag in &tags {
        println!("قراءة: {tag}");          // tag نوعه &String
    }
    for tag in &mut tags {
        tag.push_str("-v2");               // tag نوعه &mut String
    }
    println!("بعد التعديل: {tags:?}");     // ✅ tags ما زالت مملوكة هنا
}
```

### خطأ قريب (Near-Miss): استهلاك مجموعة غير `Copy` في `for` ثم استخدامها

```rust
// ❌ `for item in items` ينقل ملكية Vec<String> ويستهلكها بالكامل
fn main() {
    let items = vec![String::from("a"), String::from("b")];
    for item in items {
        println!("{item}");
    }
    println!("العدد: {}", items.len()); // خطأ ترجمة E0382: borrow of moved value: `items`
}
```

**لماذا يفشل؟** `for item in items` استهلكت `items` بنقل ملكيتها (`Move`) إلى المكرّر، فانتهى عمرها بنهاية الحلقة. استخدم `for item in &items` للاحتفاظ بملكية `items`.

## مقارنة أدوات التكرار والتحكم

| الأداة | متى تختارها؟ | هل تُرجع قيمة مباشرة؟ |
| --- | --- | --- |
| **`if / else`** | تفرّع شرطي (شرط `bool` صريح فقط) | نعم (بشرط تطابق نوع الفرعين أو تباعد أحدهما بـ `!`) |
| **`loop`** | تكرار غير محدد أو بحث متداخل بملصق `'outer` | نعم عبر `break value;` أو `break 'outer value;` |
| **`while`** | تكرار طالما شرط منطقي متحقق | لا (`()` فقط) |
| **`for x in iter`** | المرور على نطاقات أو مصفوفات أو مجموعات (بلا فهارس يدوية) | لا (`()` فقط) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا تقبل `if` أرقامًا مثل `if count`؟** منع التحويل الضمني إلى `bool` يزيل فئة كاملة من أخطاء المنطق (`=` مقابل `==` أو قيم الصفر).
- **لماذا `!` مهم في أنظمة الأمان؟** يسمح بكتابة حراس تحقق مبكرة (`if invalid { return ... }` أو `panic!`) داخل تعبيرات الإسناد دون الحاجة لقيم وهمية (`sentinel values`) مثل `-1` أو `null`.

## خطأ شائع

> **الخطأ:** كتابة `if cond { 1 } else { "one" }` ظنًا أن Rust تقبل نوعين مختلفين في نفس `if`، أو كتابة `for x in vec` ثم محاولة طباعة `vec` بعد الحلقة.
> **التصحيح:** كل فروع `if` غير المتباعدة يجب أن تُرجع **نفس النوع بالضبط** (يُستثنى فقط الفرع المتباعد بنوع `!`)؛ واستخدم دائمًا `&vec` في `for` إذا أردت الاحتفاظ بـ `vec` بعد الحلقة.

## توقّع النتيجة

ما الذي ستطبعه هذه الكتلة؟

```rust
fn main() {
    let val = {
        let base = 4;
        base + 6
    };
    let mut idx = 0;
    let picked = 'search: loop {
        for n in [3, 8, 12] {
            idx += 1;
            if n > 5 {
                break 'search n + idx;
            }
        }
    };
    println!("val = {val}, picked = {picked}");
}
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`val = 10, picked = 10`**.
الكتلة `{ ... }` تُرجع `base + 6 = 10` بلا فاصلة منقوطة. داخل `'search: loop`، في العنصر الأول `n = 3` يصبح `idx = 1` ولا يتحقق الشرط؛ في العنصر الثاني `n = 8` يصبح `idx = 2` ويتحقق `8 > 5` فيخرج `break 'search 8 + 2` من الحلقة الخارجية مباشرةً بقيمة `10`.

</details>

## تحدي

اكتب دالة `first_multiple_of_7(start: u32) -> u32` تستخدم `loop` للبحث عن أول عدد أكبر من أو يساوي `start` ويقبل القسمة على `7` وتُرجعه عبر `break`. ثم في `main` أنشئ مصفوفة `let mut nums = [22u32, 30, 41];` وعدّل كل عنصر فيها في مكانه باستخدام `for x in &mut nums` ليستبدل كل قيمة بناتج `first_multiple_of_7(*x)` واطبع المصفوفة الناتجة.

<details>
<summary>الحل المقترح</summary>

```rust
fn first_multiple_of_7(mut n: u32) -> u32 {
    loop {
        if n.is_multiple_of(7) {
            break n;
        }
        n += 1;
    }
}

fn main() {
    let mut nums = [22u32, 30, 41];
    for x in &mut nums {
        *x = first_multiple_of_7(*x);
    }
    assert_eq!(nums, [28, 35, 42]);
    println!("{nums:?}");
}
```

</details>

---

- حذف `;` من آخر سطر في الكتلة أو الدالة يجعله قيمة الإرجاع؛ إضافتها تحوّله إلى `()`.
- التعبيرات المتباعدة (`panic!`, `break`, `continue`, `return`, `loop {}`) تحمل النوع `!` وتتوافق تلقائيًا مع أي نوع في الفرع المقابل لـ `if/else`.
- الحلقات المُسمّاة (`'outer: loop`) تُرجع قيمة مباشرةً من الحلقات المتداخلة عبر `break 'outer value;`.
- `for x in items` تستهلك المجموعات غير الـ `Copy`؛ استخدم `&items` للقراءة و `&mut items` للتعديل في المكان؛ وجرّب تدفق التحكم عمليًا في [`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/) ومختبر البدء [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/).

**المصادر:** [The Rust Programming Language (Ch. 3.3–3.5)](https://doc.rust-lang.org/book/ch03-03-how-functions-work.html)، [The Rust Reference (Expressions & Never Type)](https://doc.rust-lang.org/reference/types/never.html)، [Rust by Example](https://doc.rust-lang.org/rust-by-example/) | **السابق:** [1.1 Cargo، المتغيرات، الثبات، والأنواع الأساسية](01-cargo-variables-and-types.md) | **التالي:** [1.3 نموذج الذاكرة والملكية](03-memory-model-and-ownership.md)
