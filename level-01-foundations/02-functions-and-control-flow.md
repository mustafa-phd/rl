# 1.2 الدوال، التعبيرات، والتحكم في المسار

Rust لغة **مبنية على التعبيرات (Expression-oriented)**؛ كل كتلة `{ ... }` و `if` و `match` و `loop` تُنتج قيمة، وإضافة فاصلة منقوطة `;` تحوّل التعبير إلى عبارة (Statement) تُرجع الوحدة الفارغة `()`، بينما التعبيرات التي لا تعود أبدًا تحمل **النوع المتباعد `!` (Never Type)** الذي يتوافق مع أي نوع متوقع.

**خريطة الدرس:** نبدأ بالعوامل الأساسية وعوامل الإسناد المركّب ثم الدوال والتعبيرات و `if/else` والحلقات خطوةً بخطوة، ثم نفكّك النوع المتباعد `!` والكتل المُسمّاة، ثم نغطّي النوعين القياسيين `Option<T>` و `Result<T, E>` مع `?` ومطابقة الأنماط (`match`/`if let`/`let ... else`/`while let`/`matches!`)، ونختم بصيغ حلقة `for` ومحولات المكرّرات والإغلاقات المختصرة (`.iter().filter().map().sum()`).

## العوامل الأساسية وعوامل الإسناد المركّب

قبل بناء الدوال والحلقات، ثبّت مجموعات العوامل القياسية في Rust:

| الفئة | العوامل | القاعدة الجوهرية |
| --- | --- | --- |
| **الحسابية** | `+`، `-`، `*`، `/`، `%` | تتطلب تطابق النوعين تمامًا (لا تحويل ضمني بين `u8` و `u16`) وتخضع لقواعد الفيضان من [1.1](01-cargo-variables-and-types.md) |
| **المقارنة والمنطق** | `==`، `!=`، `<`، `<=`، `>`، `>=` و `&&`، `||`، `!` | تُرجع `bool`؛ و `&&`/`||` قصيرة الدائرة (لا تقيّم الطرف الأيمن عند حسم النتيجة) |
| **البتّية (`Bitwise`)** | `&`، `|`، `^`، `<<`، `>>` | تعمل على البتّات مباشرةً (الأقنعة، أعلام الحزم، والعمليات التشفيرية ثابتة الزمن) |
| **الإسناد المركّب** | `+=`، `-=`، `*=`، `/=`، `%=` و `&=`، `|=`، `^=`، `<<=`، `>>=` | اختصار مباشر لـ `x = x op y` (تتطلب `let mut`، وتعيد تعبير الوحدة `()` لا القيمة الجديدة) |

## مثال عملي: الدوال والتعبيرات مقابل العبارات

تُعرَّف الدالة بكلمة **`fn`** متبوعةً باسمها ومعاملاتها (كل معامل بنوعه الصريح) ثم سهم الإرجاع **`->`** ونوع القيمة المرجَعة. لأن Rust مبنية على التعبيرات، فإن **آخر سطر في الدالة بلا فاصلة منقوطة `;`** هو قيمة الإرجاع نفسها دون الحاجة لكلمة `return`.

> **أدوات تحقق ستظهر في أمثلة هذا الدرس وما بعده:** ماكرو **`assert!(cond)`** يتحقق أن الشرط المنطقي صحيح، وماكرو **`assert_eq!(a, b)`** يتحقق أن القيمتين متساويتان (`a == b`)؛ وإذا فشل أي منهما يوقف البرنامج فورًا عبر **`panic!`**.

```rust
fn add_offset(port: u16, offset: u16) -> u16 {
    port + offset // تعبير بلا `;` → قيمة الإرجاع مباشرةً
}

fn main() {
    let chosen = add_offset(8000, 80);
    assert_eq!(chosen, 8080);
    println!("chosen = {chosen}");
}
```

### التفرّع الشرطي `if / else` كتعبير

تشترط `if` شرطًا منطقيًا صريحًا من نوع `bool` (لا تقبل أرقامًا). ولأن `if / else` تعبير أيضًا، يمكن أن يُرجع قيمةً مباشرةً من الدالة أو يُسنَد إلى متغير بشرط تطابق نوع الفرعين:

```rust
fn clamp_port(port: u16) -> u16 {
    if port < 1024 {
        1024
    } else {
        port
    }
}

fn main() {
    let chosen = clamp_port(80);
    assert_eq!(chosen, 1024);
    println!("chosen = {chosen}");
}
```

### الحلقات الأساسية (`while` و `for` والنطاقات `1..=3`)

- **`while`:** تكرّر الكتلة طالما الشرط المنطقي متحقق؛ ومع `let mut` نستخدم عوامل الإسناد المركّب مثل `retries -= 1;` (التي تُرجع `()` فلا يمكن تسلسلها مثل `a = b += 1`).
- **`for` والنطاقات:** النطاق **`1..=3`** شامل للطرف الأعلى (`1, 2, 3`) بعكس **`1..3`** (`1, 2`)؛ وتتفادى `for` الفهرسة اليدوية المعرّضة لتجاوز الحدود.

```rust
fn main() {
    let mut retries = 3u8;
    while retries > 0 {
        retries -= 1;
    }

    let mut sum = 0u16;
    for n in 1..=3 {
        sum += n;
    }

    assert_eq!(retries, 0);
    assert_eq!(sum, 6);
    println!("retries={retries}, sum={sum}");
}
```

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

تشترط Rust أن تُرجع جميع فروع `if/else` نفس النوع؛ لكن ماذا لو كان أحد الفرعين يوقف التنفيذ أو يقفز خارج الحلقة (`panic!`, `return`, `break`, `continue`, أو `loop {}` **بشرط ألا تحتوي على أي `break`**)؟

هذه التعبيرات تحمل **النوع المتباعد `!`** (يعني: "هذا المسار لا يُنتج قيمة أبدًا لأن التحكم ينتقل منه إلى مكان آخر"). ولأنه يستحيل أن يصل التنفيذ بعده لتسليم قيمة، يسمح نظام الأنواع بـ **تطويع `!` ضمنيًا إلى أي نوع `T`** يطلبه الفرع المقابل.

- **الاستقرار في Rust الحديث (`rustc 1.100.1+`):** النوع المتباعد `!` مستقر ومتاح مباشرةً في **Edition 2024** (`rustc 1.100.1+`)، بما يشمل استخدامه كمعامل نوعي في المواضع العامة مثل `Result<T, !>`.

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
    let mut active_sum = 0u16;

    for p in raw {
        // `continue` نوعه `!` → يتوافق مع `u16` في فرع `else`
        let valid: u16 = if p == 0 { continue } else { validated_port(p) };
        active_sum += valid;
    }

    assert_eq!(active_sum, 8523);
    println!("active_sum={active_sum}");
}
```

## الحلقات المُسمّاة والكتل المُسمّاة (`'outer: loop` و `'blk: { ... }`)

- **الحلقات المُسمّاة (`'outer: loop`):** يسبق الملصق بعلامة اقتباس مفردة ونقطتين (`'outer: loop { ... }`)، ويمكن استخدام `break 'outer value;` لإيقاف الحلقة الخارجية مباشرةً وإرجاع `value` كنتيجة لتعبير `'outer: loop` بالكامل، أو `continue 'outer;` للانتقال مباشرةً للتكرار التالي من الحلقة الخارجية. وإرجاع قيمة مع `break` يعمل مع **`loop` فقط** (لأن المترجم يضمن دخول جسم `loop` حتمًا)، بينما `while` و `for` قد لا ينفذان أي تكرار فيُرجعان `()` فقط.
- **الكتل المُسمّاة (`'blk: { break 'blk val; }`):** يمكنك تسمية أي كتلة عادية `{ ... }` والخروج منها مبكرًا بقيمة عبر `break 'blk val;` دون الحاجة لحلقة وهمية أو متغيرات مؤقتة (وتنتهي الكتلة بـ `;` لأن `let ... = ...;` عبارة)؛ وهي مثالية للتحقق المتسلسل أو البحث داخل حلقات `for` متداخلة:

```rust
fn main() {
    let matrix = [[10u16, 20, 30], [40, 55, 60]];
    let mut row_idx = 0usize;
    let found_pos: Option<(usize, usize)> = 'outer: {
        for row in matrix {
            let mut col_idx = 0usize;
            for cell in row {
                if cell == 55 {
                    break 'outer Some((row_idx, col_idx)); // يخرج من `'outer` فورًا بقيمة
                }
                col_idx += 1;
            }
            row_idx += 1;
        }
        None
    };

    assert_eq!(found_pos, Some((1, 1)));
    println!("found_pos={found_pos:?}");
}
```

## `Option<T>` و `Result<T, E>` وعامل التمرير `?`

توفّر المكتبة القياسية في Rust نوعين أساسيين لتمثيل الغياب والأخطاء بصراحة وقت الترجمة دون قيم `null` أو استثناءات خفية: **`Option<T>`** (لغياب قيمة اختيارية: `Some(T)` أو `None`) و **`Result<T, E>`** (لأخطاء قابلة للاسترداد تحمل سبب الفشل: `Ok(T)` أو `Err(E)`؛ وستتعلم بناء أنواعك الخاصة بها في [2.1](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md)).

- **متى `Option` ومتى `Result`؟** استخدم `Option<T>` عندما يكون الغياب طبيعيًا بلا سبب خطأ (مثل البحث في جدول)، واستخدم `Result<T, E>` عندما يحتاج المستدعي معرفة **سبب الفشل** (مثل منفذ غير صالح أو خطأ تحليل).
- **لماذا `?` أفضل من `.unwrap()`؟** استدعاء `.unwrap()` يُطلق `panic!` ويُسقط البرنامج فورًا عند الفشل؛ أما عامل **`?`** فيُخرج قيمة `Ok(v)` عند النجاح أو يُعيد `Err(e)` تلقائيًا إلى الدالة المستدعية (ويعمل بالمنطق نفسه مع `Option` لإعادة `None` مبكرًا).
- **تفريع `match` الشامل:** تفكّ عبارة **`match`** القيم بتغطية شاملة لكل الحالات (مع `_` لبقية الحالات) كما نفصّل في القسم التالي مباشرةً.

```rust
fn normalize_level(tag: &str) -> Result<&'static str, &'static str> {
    match tag {
        "INFO" => Ok("info"),
        "WARN" => Ok("warn"),
        "ERROR" => Ok("error"),
        _ => Err("unknown_level"),
    }
}

fn parse_entry(line: &str) -> Result<(&'static str, u16), &'static str> {
    let (tag, port_str) = line.split_once(':').ok_or("missing_delimiter")?;
    let level = normalize_level(tag)?; // يمرّر Err تلقائيًا دون unwrap!
    let port = match port_str.parse::<u16>() {
        Ok(p) => p,
        Err(_) => return Err("invalid_port"),
    };
    Ok((level, port))
}

fn main() {
    assert_eq!(parse_entry("INFO:443"), Ok(("info", 443)));
    assert_eq!(parse_entry("WARN:8080"), Ok(("warn", 8080)));
    assert_eq!(parse_entry("ERROR:22"), Ok(("error", 22)));
    assert_eq!(parse_entry("DEBUG:80"), Err("unknown_level"));
    assert_eq!(parse_entry("INFO:abc"), Err("invalid_port"));
    println!("parsed={:?}", parse_entry("WARN:8080"));
}
```

## مطابقة الأنماط في التحكم بالمسار (`match`, `if let`, `let ... else`, `while let`, `matches!`)

بدلًا من سلاسل `if/else` الطويلة وفحص القيم الفارغة يدويًا، توفر Rust خمس أدوات نمطية متدرجة (سنفصّلها بعمق مع الأنواع المخصّصة في [2.1 الهياكل، التعدادات، والأنواع الجبرية](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md)):

- **`match`:** تفريع شامل (Exhaustive) يُجبرك المترجم فيه على تغطية جميع الحالات الممكنة.
- **`if let`:** اختصار لـ `match` عندما تهتم بنمط واحد فقط (مثل `Some(v)`).
- **`let ... else`:** حارس مبكر يفك النمط أو يتباعد (`return` / `break` / `continue` بنوع `!`)؛ مثالي لإبقاء المسار السعيد بلا تداخل.
- **`while let`:** يكرّر التنفيذ طالما يطابق التعبير النمط المطلوب (مثل سحب العناصر المتتابعة من مكرّر عبر `.next()` حتى يُرجع `None`).
- **`matches!(val, Pattern)`:** ماكرو قياسي يُرجع `bool` يفحص مطابقة قيمة لنمط معيّن دون كتابة `match` كامل.

```rust
fn parse_port_or_default(line: &str) -> u16 {
    // let ... else: إن لم يتطابق النمط يتباعد فورًا بقيمة افتراضية دون تداخل
    let Some(raw) = line.strip_prefix("PORT=") else {
        return 8080;
    };
    raw.parse::<u16>().unwrap_or(8080)
}

fn main() {
    let status = match parse_port_or_default("PORT=443") {
        443 => "HTTPS",
        p if p >= 1024 => "custom",
        _ => "privileged",
    };
    assert_eq!(status, "HTTPS");
    assert!(matches!(parse_port_or_default("INVALID"), 8080));

    // if let لالتقاط حالة واحدة فقط من Option
    if let Some(raw) = "PORT=9000".strip_prefix("PORT=") {
        assert_eq!(raw, "9000");
    }

    // while let يسحب العناصر من المكرّر طالما الناتج Some(v) حتى ينتهي بـ None
    let mut iter = [10u8, 20, 30].into_iter();
    let mut total = 0u8;
    while let Some(v) = iter.next() {
        total += v;
    }
    assert_eq!(total, 60);
    println!("status={status}, total={total}");
}
```

## صيغ التكرار و `IntoIterator` في حلقة `for`

تُترجم Rust كل حلقة `for x in expr` داخليًا إلى استدعاء `IntoIterator::into_iter(expr)`؛ وبناءً على كيفية تمرير المجموعة (بالقيمة أم بالمرجع `&` أم بالمرجع القابل للتعديل `&mut`) يتحدّد نوع `x` وما إذا كان بإمكانك تعديل العناصر في مكانها (وستفصّل أثر ذلك على ملكية مجموعات الـ Heap في [1.3](03-memory-model-and-ownership.md) والاستعارة في [1.4](04-borrowing-and-slices.md)):

| صيغة الحلقة | ما يستدعيه المترجم (`IntoIterator`) | نوع المتغير `x` | متى تستخدمها؟ |
| --- | --- | --- | --- |
| **`for x in items`** | `items.into_iter()` | قيمة (`T`) | للقراءة المباشرة للمصفوفات الصغيرة (وتنقل ملكية مجموعات الـ Heap التي ستتعلمها في `1.3`) |
| **`for x in &items`** | `(&items).into_iter()` (أي `items.iter()`) | مرجع قراءة (`&T`) | القراءة والفحص دون نسخ أو استهلاك المجموعة (الأكثر شيوعًا) |
| **`for x in &mut items`** | `(&mut items).into_iter()` (أي `items.iter_mut()`) | مرجع تعديل (`&mut T`) | تعديل عناصر المجموعة في موقعها عبر `*x` دون تخصيص جديد |

```rust
fn main() {
    // 1) تمرير بالقيمة لمصفوفة أعداد: تُنسخ القيم وتبقى `arr` صالحة
    let arr: [u8; 3] = [1, 2, 3];
    let mut doubled = 0u8;
    for x in arr {
        doubled += x * 2;
    }
    assert_eq!(doubled, 12);

    // 2) القراءة بالمرجع `&` ثم التعديل في المكان بـ `&mut` عبر `*p`
    let mut ports: [u16; 3] = [80, 443, 8080];
    let mut count = 0usize;
    for p in &ports {
        if *p >= 443 {
            count += 1;
        }
    }
    for p in &mut ports {
        *p += 1;
    }
    assert_eq!(count, 2);
    assert_eq!(ports, [81, 444, 8081]);
    println!("arr={arr:?}, doubled={doubled}, ports={ports:?}");
}
```

### محولات المكرّرات الأساسية والإغلاقات المختصرة (`.iter()`, `.filter()`, `.map()`, `.sum()`)

بدل كتابة حلقة `for` يدوية لترشيح البيانات وتحويلها وجمعها، تتيح Rust سلسلة مكرّرات كسولة (تُنفّذ خطوةً بخطوة دون تخصيص مصفوفات وسطية) تُمرَّر لها **إغلاقات (`Closures`)** — وهي دوال مختصرة مجهولة تُكتب بصيغة `|معامل| تعبير` في موضع الاستدعاء (وسنفصّلها في [2.4 المكرّرات والإغلاقات](../level-02-domain-and-abstractions/04-iterators-and-closures.md)):

- **`.iter()`:** ينشئ مكرّرًا يستعير العناصر بالقراءة (`&T`) دون استهلاك المصفوفة الأصلية.
- **`.filter(|&&x| ...)`:** يُبقي فقط العناصر التي يحقق الإغلاق معها `true`.
- **`.map(|&x| ...)`:** يحوّل كل عنصر إلى قيمة جديدة.
- **`.sum()`:** يستهلك السلسلة الكسولة ويجمع نتائجها في النوع المستهدف (`u16`).

```rust
let ports = [22u16, 80, 443, 8080, 9090];
let high_sum: u16 = ports
    .iter()
    .filter(|&&p| p >= 1024)
    .map(|&p| p + 1)
    .sum();
assert_eq!(high_sum, 8081 + 9091);
println!("high_sum={high_sum}");
```

## مقارنة أدوات التكرار والتحكم

| الأداة | متى تختارها؟ | هل تُرجع قيمة مباشرة؟ |
| --- | --- | --- |
| **`if / else`** | تفرّع شرطي (شرط `bool` صريح فقط) | نعم (بشرط تطابق نوع الفرعين أو تباعد أحدهما بـ `!`) |
| **`match` / `if let` / `let ... else`** | مطابقة أنماط شاملة أو فكّ مبكّر لـ `Option`/`Result` | نعم (`match` و `if let`؛ أما `let ... else` فتربط متغيرات أو تتباعد بـ `!`) |
| **`loop` / `'blk: { ... }`** | تكرار غير محدد أو خروج مبكّر بقيمة من كتلة/حلقات متداخلة | نعم عبر `break value;` أو `break 'label value;` |
| **`while` / `while let`** | تكرار طالما شرط منطقي أو نمط متحقق | لا (`()` فقط) |
| **`for x in iter`** | المرور عبر `IntoIterator` على نطاقات أو مصفوفات أو مجموعات (بلا فهارس يدوية) | لا (`()` فقط) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا تقبل `if` أرقامًا مثل `if count`؟** منع التحويل الضمني إلى `bool` يزيل فئة كاملة من أخطاء المنطق (`=` مقابل `==` أو قيم الصفر).
- **لماذا `!` مهم في أنظمة الأمان؟** يسمح بكتابة حراس تحقق مبكرة (`let ... else { return ... }`, `if invalid { return ... }`, `panic!`) داخل تعبيرات الإسناد دون الحاجة لقيم وهمية (`sentinel values`) مثل `-1` أو `usize::MAX`.
- **تحسين استدعاء الذيل (`TCO غير مضمون`):** لا تضمن مواصفات Rust تحويل العودية الذيلية (Tail Call Optimization) إلى حلقة؛ فقد يُبقي المترجم إطارات المكدّس خاصةً في وضع `debug` أو عند وجود قيم تحتاج `Drop`. في الأنظمة الإنتاجية وتحليل المدخلات غير الموثوقة، استخدم حلقات تكرارية صريحة (`loop`/`while`/`for`) بدل العودية العميقة لتفادي فيضان المكدّس (`Stack Overflow`).

## خطأ شائع

> **الخطأ:** كتابة `if cond { 1 } else { "one" }` ظنًا أن Rust تقبل نوعين مختلفين في نفس `if`، أو نسيان `*x` عند تعديل عناصر مصفوفة داخل `for x in &mut items`، أو الاعتماد على العودية العميقة ظنًا أن المترجم يضمن TCO.
> **التصحيح:** كل فروع `if` غير المتباعدة يجب أن تُرجع **نفس النوع بالضبط** (يُستثنى فقط الفرع المتباعد بنوع `!`)؛ استخدم `&items` للقراءة و `&mut items` مع `*x` للتعديل في المكان؛ وفضّل الحلقات الصريحة على العودية العميقة لأن **TCO غير مضمون**.

## توقّع النتيجة

ما الذي ستطبعه هذه الكتلة؟

```rust
fn main() {
    let val = {
        let base = 4;
        base + 6
    };
    let mut idx = 0;
    let picked = 'search: {
        for n in [3, 8, 12] {
            idx += 1;
            if n > 5 {
                break 'search n + idx;
            }
        }
        0
    };
    println!("val = {val}, picked = {picked}");
}
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`val = 10, picked = 10`**.
الكتلة `{ ... }` تُرجع `base + 6 = 10` بلا فاصلة منقوطة. داخل الكتلة المُسمّاة `'search`، في العنصر الأول `n = 3` يصبح `idx = 1` ولا يتحقق الشرط؛ في العنصر الثاني `n = 8` يصبح `idx = 2` ويتحقق `8 > 5` فيخرج `break 'search 8 + 2` من الكتلة الخارجية مباشرةً بقيمة `10`.

</details>

### تحقق ذاتي سريع

1. لماذا يُترجم `let x: u16 = if cond { return; } else { 42 };` دون خطأ رغم اختلاف الفرعين؟
2. متى تستخدم `for x in &mut items` بدلًا من `for x in &items`؟

<details>
<summary>تحقق من إجاباتك</summary>

1. لأن `return` يحمل النوع المتباعد **`!`** الذي يُطوَّع ضمنيًا إلى أي نوع متوقع (`u16`).
2. عندما تريد تعديل عناصر المجموعة في موقعها (`*x = ...`) دون إنشاء مصفوفة جديدة؛ بينما `&items` مخصّصة للقراءة فقط.

</details>

## تحدي

اكتب دالة `first_multiple_of_7(start: u32) -> Option<u32>` تستخدم `loop` للبحث عن أول عدد أكبر من أو يساوي `start` ويقبل القسمة على `7` وتُرجعه عبر `break Some(n)`، مع معالجة حالة الحد الأقصى `u32::MAX` بأمان عبر `checked_add(1)` لإرجاع `None` دون فيضان أو `panic!`.

ثم في `main` أنشئ مصفوفة `let mut nums = [22u32, 30, 41];` وعدّل كل عنصر فيها في مكانه باستخدام `for x in &mut nums` و `if let Some(next)`، وتحقق أيضًا من أن `first_multiple_of_7(u32::MAX)` يُرجع `None`.

> **تلميح قياسي (`rustc 1.100.1+`):** استخدم الدالة القياسية `n.is_multiple_of(7)` (المعتمدة والموصى بها في `clippy`) لفحص قابلية القسمة بوضوح ودون الحاجة لصياغة الباقي اليدوية.

<details>
<summary>الحل المقترح</summary>

```rust
fn first_multiple_of_7(mut n: u32) -> Option<u32> {
    loop {
        if n.is_multiple_of(7) { // الدالة القياسية لفحص قابلية القسمة في rustc 1.100.1+
            break Some(n);
        }
        n = n.checked_add(1)?;    // يمنع panic أو التفافًا عند u32::MAX ويُرجع None بأمان
    }
}

fn main() {
    let mut nums = [22u32, 30, 41];
    for x in &mut nums {
        if let Some(next) = first_multiple_of_7(*x) {
            *x = next;
        }
    }
    assert_eq!(nums, [28, 35, 42]);
    assert_eq!(first_multiple_of_7(u32::MAX), None);
    println!("{nums:?}");
}
```

</details>

---

- حذف `;` من آخر سطر في الكتلة أو الدالة يجعله قيمة الإرجاع؛ إضافتها تحوّله إلى `()`.
- التعبيرات المتباعدة (`panic!`, `break`, `continue`, `return`, و `loop {}` بلا `break`) تحمل النوع `!` المتاح مباشرةً في `rustc 1.100.1+` وتتوافق تلقائيًا مع أي نوع في الفرع المقابل.
- الحلقات والكتل المُسمّاة (`'outer: loop` و `'blk: { break 'blk val; }`) ومطابقة الأنماط (`match`/`if let`/`let ... else`/`while let`) تغنيك عن القيم الوهمية والتداخل المعقّد؛ وتذكّر أن **TCO غير مضمون** ففضّل الحلقات على العودية العميقة.
- `for x in items` تستدعي `IntoIterator::into_iter`؛ استخدم `&items` للقراءة و `&mut items` للتعديل في المكان؛ وجرّب تدفق التحكم عمليًا في [`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/) ومختبر البدء [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/).

**المصادر:** [The Rust Programming Language (Ch. 3.3–3.5)](https://doc.rust-lang.org/book/ch03-03-how-functions-work.html)، [The Rust Reference (Expressions & Never Type)](https://doc.rust-lang.org/reference/types/never.html)، [Rust by Example](https://doc.rust-lang.org/rust-by-example/) | **السابق:** [1.1 المتغيرات، الثبات، والأنواع الأساسية](01-cargo-variables-and-types.md) | **التالي:** [1.3 نموذج الذاكرة والملكية](03-memory-model-and-ownership.md) | **الدليل:** [دليل المستوى](./README.md)
