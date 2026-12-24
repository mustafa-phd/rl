# 1.2 الدوال، التعبيرات، والتحكم في المسار

Rust لغة **مبنية على التعبيرات (Expression-oriented)**؛ كل كتلة `{ ... }` و `if` و `match` و `loop` تُنتج قيمة، وإضافة فاصلة منقوطة `;` تحوّل التعبير إلى عبارة (Statement) تُرجع الوحدة الفارغة `()`، بينما التعبيرات التي لا تعود أبدًا تحمل **النوع المتباعد `!` (Never Type)** الذي يتوافق مع أي نوع متوقع.

**خريطة الدرس:** نبدأ من الصفر بالدوال والتعبيرات وعوامل المقارنة والمنطق، ثم نتدرّج إلى الحلقات والنطاقات (`while`/`for`/`loop`)، ثم النوع المتباعد `!` والحلقات والكتل المُسمّاة، ثم مطابقة الأنماط (`match`/`if let`/`let ... else`/`while let`/`matches!`) قبل التعدادات (`enum`) و `Result<T, E>` وعامل التمرير `?`، ثم دلالات الملكية في `for` والإغلاقات ومحولات المكرّرات، قبل أن نجمع الصورة في **مثال عملي** متكامل.

## الدوال، التعبيرات، وعوامل المقارنة والمنطق

تُعرَّف الدالة بكلمة **`fn`** يليها الاسم والمعاملات بأنواعها، ثم سهم **`->`** يحدّد نوع القيمة المرجَعة. لأن **`if`/`else`** تعبير، فإن آخر سطر بلا فاصلة منقوطة `;` هو قيمة الإرجاع نفسها دون الحاجة إلى `return`. وتقبل `if` شرطًا منطقيًا **`bool` صريحًا فقط** يُبنى بعوامل المقارنة (`==`، `!=`، `<`، `<=`، `>`، `>=`) والعوامل المنطقية قصيرة الدائرة (**`&&`** و، **`||`** أو، **`!`** نفي):

```rust
fn clamp_port(port: u16) -> u16 {
    if port < 1024 {
        1024        // تعبير بدون `;` → قيمة الإرجاع
    } else {
        port
    }
}

fn main() {
    assert_eq!(clamp_port(80), 1024);
    assert_eq!(clamp_port(8080), 8080);
    println!("chosen={}", clamp_port(80));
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

## الحلقات والنطاقات (`while`، `for`، `loop`، و `1..=3`)

توفر Rust ثلاث حلقات لكل منها دور محدّد:
- **`while cond { ... }`:** تكرّر الجسم طالما الشرط المنطقي `true` وتُرجع `()` فقط.
- **`for n in 1..=3 { ... }`:** تمرّ على نطاق أو مجموعة بأمان دون فهارس يدوية؛ النطاق `1..3` حصري (`1, 2`)، بينما **`1..=3`** شامل للطرف الأعلى (`1, 2, 3`).
- **`loop { ... }`:** حلقة غير محدّدة تضمن دخول جسمها، ولذلك هي الحلقة الوحيدة التي يمكنها **إرجاع قيمة مباشرةً** عبر `break value;`.

```rust
fn main() {
    let mut retries = 3u8;
    while retries > 0 {
        retries -= 1; // إسناد مركّب (من 1.1) يطرح 1 في مكانه
    }

    let mut sum = 0u16;
    for n in 1..=3 {
        sum += n;
    }

    let mut attempt = 0u8;
    let ready_at = loop {
        attempt += 1;
        if attempt == 3 {
            break attempt; // يُنهي loop ويُرجع القيمة 3
        }
    };

    assert_eq!((retries, sum, ready_at), (0, 6, 3));
    println!("retries={retries}, sum={sum}, ready_at={ready_at}");
}
```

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

## مطابقة الأنماط في التحكم بالمسار (`match`, `if let`, `let ... else`, `while let`, `matches!`)

بدلًا من سلاسل `if/else` الطويلة وفحص القيم الفارغة يدويًا، توفر Rust خمس أدوات نمطية متدرجة (سنفصّلها بعمق مع التعدادات والهياكل في [2.1 الهياكل، التعدادات، والأنواع الجبرية](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md)):

- **`match`:** تفريع شامل (**Exhaustive**) يفصل فيه كل ذراع بين النمط والنتيجة بالسهم **`=>`**، ويمكن إضافة شرط حارس (`p if p >= 1024`) واستخدام **`_`** كنمط جامع للحالات المتبقية.
- **`if let`:** اختصار لـ `match` عندما تهتم بنمط واحد فقط (مثل `Some(v)`).
- **`let ... else`:** حارس مبكر يفك النمط أو يتباعد (`return` / `break` / `continue` بنوع `!`)؛ مثالي لإبقاء المسار السعيد بلا تداخل.
- **`while let`:** يكرّر التنفيذ طالما يطابق التعبير النمط المطلوب (مثل سحب العناصر من متجه `Vec` مُنشأ بماكرو **`vec![...]`** عبر `queue.pop()`).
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

    // vec![...] ينشئ Vec على Heap، و while let يسحب العناصر حتى يصبح الناتج None
    let mut queue = vec![10u8, 20, 30];
    let mut total = 0u8;
    while let Some(v) = queue.pop() {
        total += v;
    }
    assert_eq!(total, 60);
    println!("status={status}, total={total}");
}
```

## التعدادات (`enum`) و `Result<T, E>` وعامل التمرير `?`

تُمثّل **`enum`** قيمةً واحدةً من مجموعة محدّدة من المتغيّرات (**Variants**)؛ وعليها تُبنى أداتان قياسيتان في Rust هما **`Option<T>`** (لغياب قيمة اختيارية: `Some(T)` أو `None`) و **`Result<T, E>`** (لأخطاء قابلة للاسترداد تحمل سبب الفشل: `Ok(T)` أو `Err(E)`). ولتمكين طباعة التعداد بـ `{:?}` ومقارنته بـ `==` و `assert_eq!`، نضيف فوقه سمة الاشتقاق **`#[derive(Debug, PartialEq)]`** التي تولّد هذه القدرات تلقائيًا وقت الترجمة.

- **متى `Option` ومتى `Result`؟** استخدم `Option<T>` عندما يكون الغياب طبيعيًا بلا سبب خطأ (مثل البحث في جدول)، واستخدم `Result<T, E>` عندما يحتاج المستدعي معرفة **سبب الفشل** (مثل منفذ غير صالح أو خطأ تحليل).
- **لماذا `?` أفضل من `.unwrap()`؟** استدعاء `.unwrap()` يُطلق `panic!` ويُسقط البرنامج فورًا عند الفشل؛ أما عامل **`?`** فيُخرج قيمة `Ok(v)` عند النجاح أو يُعيد `Err(e)` تلقائيًا إلى الدالة المستدعية (مع تحويل نوع الخطأ تلقائيًا عبر سمة `From` كما سنبنيها في [1.6](06-utf8-strings-and-os-paths.md)، ويعمل بالمنطق نفسه مع `Option` لإعادة `None` مبكرًا).

```rust
#[derive(Debug, PartialEq)]
enum Level {
    Info,
    Warn,
    Error,
}

#[derive(Debug, PartialEq)]
enum ParseError {
    MissingSeparator,
    UnknownLevel,
    InvalidPort,
}

fn parse_level(tag: &str) -> Result<Level, ParseError> {
    match tag {
        "INFO" => Ok(Level::Info),
        "WARN" => Ok(Level::Warn),
        "ERROR" => Ok(Level::Error),
        _ => Err(ParseError::UnknownLevel),
    }
}

fn parse_entry(line: &str) -> Result<(Level, u16), ParseError> {
    let (tag, port_str) = line.split_once(':').ok_or(ParseError::MissingSeparator)?;
    let level = parse_level(tag)?; // يمرّر Err تلقائيًا دون unwrap!
    let Ok(port) = port_str.parse::<u16>() else {
        return Err(ParseError::InvalidPort);
    };
    Ok((level, port))
}

fn main() {
    assert_eq!(parse_entry("INFO:443"), Ok((Level::Info, 443)));
    assert_eq!(parse_entry("WARN:8080"), Ok((Level::Warn, 8080)));
    assert_eq!(parse_entry("ERROR:22"), Ok((Level::Error, 22)));
    assert_eq!(parse_entry("DEBUG:80"), Err(ParseError::UnknownLevel));
    assert_eq!(parse_entry("INFO:abc"), Err(ParseError::InvalidPort));
    println!("parsed={:?}", parse_entry("WARN:8080"));
}
```

## دلالات الملكية و `IntoIterator` في حلقة `for`

تُترجم Rust كل حلقة `for x in expr` داخليًا إلى استدعاء السمة القياسية **`IntoIterator::into_iter(expr)`**؛ وبناءً على نوع `expr` (قيمة مملوكة أم مرجع `&` أم مرجع `&mut`) يختار المترجم التطبيق المناسب من `IntoIterator`:

| صيغة الحلقة | ما يستدعيه المترجم (`IntoIterator`) | نوع المتغير `x` | ماذا يحدث للمجموعة بعد الحلقة؟ | متى تستخدمها؟ |
| --- | --- | --- | --- | --- |
| **`for x in items`** | `items.into_iter()` | قيمة مملوكة (`T`) | **تُستهلك (`Move`)** للأنواع غير الـ `Copy` مثل `Vec<String>`؛ وتُنسخ لمصفوفة `Copy` مثل `[u8; 3]` | عند استهلاك المجموعة أو نقل عناصرها لمكان آخر |
| **`for x in &items`** | `(&items).into_iter()` (أي `items.iter()`) | مرجع قراءة (`&T`) | **تبقى مملوكة وصالحة** بعد الحلقة | القراءة والفحص دون نسخ أو نقل (الأكثر شيوعًا) |
| **`for x in &mut items`** | `(&mut items).into_iter()` (أي `items.iter_mut()`) | مرجع تعديل (`&mut T`) | **تبقى مملوكة** مع تعديل العناصر في مكانها عبر فكّ المرجع `*x` | تعديل عناصر المجموعة في موقعها دون تخصيص جديد |

ولقراءة أو تعديل قيمة عددية خلف مرجع `&mut T` (مثل `x: &mut u32`)، نستخدم معامل **فكّ المرجع `*x`** (`Dereference`) للوصول إلى القيمة الأصلية وتحديثها في مكانها (مثل `*x = next;`).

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

**لماذا يفشل؟** `for item in items` استهلكت `items` بنقل ملكيتها (`Move`) إلى `IntoIterator::into_iter`، فانتهى عمرها بنهاية الحلقة. استخدم `for item in &items` للاحتفاظ بملكية `items`.

### الإغلاقات (`|x| ...`) ومحولات المكرّرات الأساسية (`.iter()`, `.filter()`, `.map()`, `.collect()`)

بدل كتابة حلقة `for` مع `Vec` مؤقت لترشيح البيانات وتحويلها، تتيح Rust **الإغلاقات (`Closures`)** — وهي دوال مختصرة مجهولة تُكتب بصيغة **`|معامل| تعبير`** في موضع الاستدعاء — لتمرير منطق التصفية والتحويل إلى سلسلة مكرّرات كسولة (تُنفّذ خطوةً بخطوة دون تخصيص مصفوفات وسطية، وسنفصّلها في [2.4 المكرّرات والإغلاقات](../level-02-domain-and-abstractions/04-iterators-and-closures.md)):

- **`.iter()`:** ينشئ مكرّرًا يستعير العناصر بالقراءة (`&T`) دون نقل ملكية المجموعة الأصلية.
- **`.filter(|&&p| ...)`:** يُبقي فقط العناصر التي يحقق الإغلاق معها `true` (ويفكّ `&&p` طبقتي المرجع مباشرةً).
- **`.map(|&p| ...)`:** يحوّل كل عنصر إلى قيمة جديدة.
- **`.collect::<Vec<_>>()`:** يستهلك السلسلة الكسولة ويجمع نتائجها في بنية مستهدفة (مثل `Vec<u16>`).

```rust
fn main() {
    let ports = [22u16, 80, 443, 8080, 9090];
    let high_ports: Vec<u16> = ports
        .iter()
        .filter(|&&p| p >= 1024)
        .map(|&p| p + 1)
        .collect();
    assert_eq!(high_ports, [8081, 9091]);
    println!("high_ports={high_ports:?}");
}
```

## مثال عملي: مصنّف منافذ متكامل يجمع الدوال والأنماط والحلقات

بعد أن بنينا كل أداة تحكم في المسار على حدة، نجمع الدوال و `enum` و `let ... else` و `match` و `for` في مصنّف منافذ صغير يعالج قائمة سطور خام:

```rust
#[derive(Debug, PartialEq)]
enum Route {
    Secure(u16),
    Custom(u16),
}

fn classify_line(line: &str) -> Option<Route> {
    let Some(raw) = line.strip_prefix("PORT=") else {
        return None;
    };
    let Ok(port) = raw.parse::<u16>() else {
        return None;
    };
    match port {
        443 => Some(Route::Secure(port)),
        p if p >= 1024 => Some(Route::Custom(p)),
        _ => None,
    }
}

fn main() {
    let lines = ["PORT=443", "PORT=8080", "PORT=80", "BAD"];
    let mut accepted = Vec::<Route>::new();
    for line in lines {
        if let Some(route) = classify_line(line) {
            accepted.push(route);
        }
    }
    assert_eq!(accepted, vec![Route::Secure(443), Route::Custom(8080)]);
    println!("accepted={accepted:?}");
}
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

> **الخطأ:** كتابة `if cond { 1 } else { "one" }` ظنًا أن Rust تقبل نوعين مختلفين في نفس `if`، أو كتابة `for x in vec` ثم محاولة طباعة `vec` بعد الحلقة، أو الاعتماد على العودية العميقة ظنًا أن المترجم يضمن TCO.
> **التصحيح:** كل فروع `if` غير المتباعدة يجب أن تُرجع **نفس النوع بالضبط** (يُستثنى فقط الفرع المتباعد بنوع `!`)؛ استخدم `&vec` في `for` للاحتفاظ بالملكية؛ وفضّل الحلقات الصريحة على العودية العميقة لأن **TCO غير مضمون**.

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
2. ما الفرق في الملكية بين `for x in vec_of_strings` و `for x in [1u8, 2, 3]`؟

<details>
<summary>تحقق من إجاباتك</summary>

1. لأن `return` يحمل النوع المتباعد **`!`** الذي يُطوَّع ضمنيًا إلى أي نوع متوقع (`u16`).
2. `Vec<String>` غير `Copy` فتُستهلك بـ `Move` عبر `into_iter()`، بينما `[u8; 3]` تطبّق `Copy` فتُنسخ وتبقى صالحة.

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
- `for x in items` تستدعي `IntoIterator::into_iter` وتستهلك المجموعات غير الـ `Copy`؛ استخدم `&items` للقراءة و `&mut items` للتعديل في المكان؛ وجرّب تدفق التحكم عمليًا في [`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/) ومختبر البدء [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/).

**المصادر:** [The Rust Programming Language (Ch. 3.3–3.5)](https://doc.rust-lang.org/book/ch03-03-how-functions-work.html)، [The Rust Reference (Expressions & Never Type)](https://doc.rust-lang.org/reference/types/never.html)، [Rust by Example](https://doc.rust-lang.org/rust-by-example/) | **السابق:** [1.1 Cargo، المتغيرات، الثبات، والأنواع الأساسية](01-cargo-variables-and-types.md) | **التالي:** [1.3 نموذج الذاكرة والملكية](03-memory-model-and-ownership.md) | **الدليل:** [دليل المستوى](./README.md)
