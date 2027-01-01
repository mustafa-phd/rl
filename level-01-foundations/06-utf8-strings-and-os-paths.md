# 1.6 السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)

**كل `String` و`&str` في Rust مضمونة أن تكون نصًا بترميز `UTF-8` صالحًا (حيث يشغل الحرف بين 1 و4 بايتات)، بينما أسماء الملفات في نظام التشغيل قد تحتوي بايتات خامًا غير صالحة كـ `UTF-8`؛ لذلك تفصل Rust بين النصوص المضمونة (`&str`) وسلاسل النظام (`&OsStr`) والمسارات (`&Path`).**

**خريطة الدرس:** نبدأ بالفرق بين البايتات والحروف وبناء المسارات بـ `Path` و`PathBuf`، ثم نفهم كيف يعمل ترميز `UTF-8` والاقتطاع الآمن عند حدود الحروف، ثم نتعرّف على سلاسل C (`CStr` و`CString`)، ثم نُغلق فخ الأمان في `Path::join` عبر فحص المقاطع بـ `Path::components()`. ونختم بقسم متقدم اختياري حول أنظمة الملفات والترميز الداخلي `WTF-8` وحدود `Path::components()`.

---

## مثال عملي: البايتات مقابل الحروف في `UTF-8` وبناء المسارات

### 1. طول النص بالبايتات (`len`) مقابل الحروف (`chars` و`char_indices`)

**المشكلة في جملة:** عندما تقيس طول نص عربي أو يحتوي على إيموجي، قد يُفاجئك أن `s.len()` أكبر من عدد الحروف المرئية، وأن قطع النص عند فهرس عشوائي قد يُطلق `panic!`.

**تشبيه حسي واضح:** تخيّل قطارًا عرباته مختلفة الطول: الحرف الإنجليزي عربة طولها **1 بايت**، والعربي **2 بايت**، والإيموجي **4 بايتات**. الدالة `.len()` تقيس طول القطار كله بالبايتات، بينما `.char_indices()` تعطيك بداية كل عربة سليمة مع حرفها.

**كود قصير:**

```rust
let sample = "ع🦀";
println!("bytes={} | chars={}", sample.len(), sample.chars().count());
// bytes=6 | chars=2
for (byte_idx, ch) in sample.char_indices() {
    println!("  byte[{byte_idx}] => '{ch}'");
    //   byte[0] => 'ع'
    //   byte[2] => '🦀'
}
```

يشغل `'ع'` بايتين (`0..2`) ويشغل `'🦀'` 4 بايتات (`2..6`) فالمجموع 6 بايتات وحرفان فقط، وتُعيد `char_indices()` الفهرس البايتي لبداية كل حرف سليم (`0` ثم `2`).

### خطأ قريب (Near-Miss): فهرسة `&str` برقم صحيح (`E0277`)

بسبب تغيّر طول الحرف في `UTF-8` من بايت واحد إلى أربعة، ترفض Rust فهرسة `&str` برقم صحيح كما في C أو Python:

```rust
// ❌ محاولة فهرسة &str برقم صحيح كما في C/Python
let word = "مرحبا";
let first = word[0]; // خطأ ترجمة E0277: نوع `str` لا يقبل الفهرسة بـ `{integer}`
println!("{first}");
```

**لماذا يفشل؟** لأن `word[0]` غامض في UTF-8: هل تريد البايت الأول (نصف حرف غير صالح) أم الحرف الأول؟ استخدم `.as_bytes()[0]` للبايت أو `.chars().next()` للحرف.

---

### 2. المسار المستعار (`&Path`) مقابل المملوك (`PathBuf`)

**المشكلة في جملة:** بناء المسارات بدمج النصوص `"dir/" + file` يُدخل فواصل مكرّرة أو غير منظّمة ويفشل مع أسماء الملفات التي ليست `UTF-8` صالحًا على أنظمة Linux.

**تشبيه حسي واضح:** `&Path` و`PathBuf` نظيران لـ `&str` و`String` لكنهما مخصّصان لعناوين الملفات: يختاران الفاصل الصحيح لنظامك، ويعرضان المسار بأمان عبر `.display()` دون افتراض `UTF-8`.

**كود قصير:**

```rust
fn config_path(base: &std::path::Path, name: &str) -> std::path::PathBuf {
    base.join("config").join(name)
}

let root = std::path::Path::new("/etc/app");
let path = config_path(root, "settings.toml");
println!("path={} | absolute={}", path.display(), path.is_absolute());
// path=/etc/app/config/settings.toml | absolute=true
```

نكتب المسار المؤهّل كاملًا `std::path::Path` و`std::path::PathBuf` فتضم `.join(...)` المقاطع بالفاصل القياسي لنظام التشغيل، وتفحص `.is_absolute()` هل المسار مطلق بينما تعرض `.display()` المسار بأمان مع `{}` دون افتراض أنه `UTF-8` صالح.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `safe_utf8_prefix` و`safe_join` في [`ex-01-ownership`](../exercises/ex-01-ownership/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`.

---

## 1. كيف يعمل `UTF-8` ولماذا الاقتطاع الآمن بزمن `O(1)`؟

**المشكلة في جملة:** كيف تتأكد Rust من أن فهرسًا بايتيًا يقع على بداية حرف سليم دون مسح السلسلة من أولها، وكيف تقتطع نصًا دون `panic!`؟

**تشبيه حسي واضح:** في `UTF-8`، كل بايت يحمل «إشارة مرور» في بتّاته العليا: كل بايت تكملة داخل حرف متعدد البايتات يبدأ حتمًا بـ **`10xxxxxx`** (`(b & 0xC0) == 0x80`)، ولا يبدأ أي حرف جديد بـ `10` أبدًا! لذلك يكفي فحص بايت واحد لمعرفة هل أنت في منتصف حرف أم على حدّ سليم (`is_char_boundary`)، أو التراجع 3 بايتات على الأكثر (`floor_char_boundary`).

| طول الحرف | نطاق Unicode | نمط البتّات (البادئة) | مثال |
| --- | --- | --- | --- |
| **1 بايت** | `U+0000..=U+007F` (ترميز المحارف الأساسي `ASCII`) | `0xxxxxxx` | `'A'` (`0x41`) |
| **2 بايت** | `U+0080..=U+07FF` (العربية) | `110xxxxx 10xxxxxx` | `'ع'` (`0xD8 0xB9`) |
| **3 بايتات** | `U+0800..=U+FFFF` | `1110xxxx 10xxxxxx 10xxxxxx` | `'€'` (`0xE2 0x82 0xAC`) |
| **4 بايتات** | `U+10000..=U+10FFFF` (الإيموجي) | `11110xxx 10xxxxxx 10xxxxxx 10xxxxxx` | `'🦀'` (`0xF0 0x9F 0xA6 0x80`) |

قبل تشغيل المقطع التالي، تعرّف إلى محدّدَي التنسيق داخل `println!`: يطبع **`{x:#b}`** العدد بالنظام الثنائي مع البادئة `0b` (مثل `0b110`)، بينما يطبع **`{x:#x}`** العدد بالنظام الستّ عشري مع البادئة `0x` (مثل `0x80`).

ونستخدم أيضًا **`std::str::from_utf8(&bytes)`** لفحص صلاحية شريحة بايتات كنص `UTF-8`، ونختبر فشل التحقّق عبر **`.is_err()`** التي تعيد `true` إذا كانت البايتات غير صالحة و`false` إذا نجح التحقّق (وسندرس نوع النتيجة المفصّل في [2.1](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md)).

**كود قصير (فحص الحدود والاقتطاع الآمن ورفض البايتات الفاسدة):**

```rust
let text = "Aع€🦀"; // 1 + 2 + 3 + 4 = 10 بايتات
let bytes = text.as_bytes();
let lead_ascii = bytes[0] >> 7;
let lead_ar = bytes[1] >> 5;
let cont_mask = bytes[2] & 0xC0;
let on_boundary = text.is_char_boundary(2);
let cut = text.floor_char_boundary(5);
let bad_bytes = vec![0xC0u8, 0xAF];
let bad_overlong = std::str::from_utf8(&bad_bytes).is_err();

println!("bits=({lead_ascii}, {lead_ar:#b}, {cont_mask:#x}), boundary2={on_boundary}");
// bits=(0, 0b110, 0x80), boundary2=false
println!("cut={cut}, prefix='{}', bad_overlong={bad_overlong}", &text[..cut]);
// cut=3, prefix='Aع', bad_overlong=true
```

البايت `2` هو بايت تكملة (`10xxxxxx` أي `0x80`)؛ لذلك تعيد `is_char_boundary(2)` القيمة `false` بزمن `O(1)`. وعند البحث عن أقرب حدّ آمن، تتراجع `floor_char_boundary(5)` إلى الفهرس `3` قبل منتصف `'€'` فيبقى القطع `&text[..3]` سليمًا (`"Aع"`).

وكما رأينا في التشغيل، رفضت `std::str::from_utf8` الترميز الفاسد `[0xC0, 0xAF]` وأعادت `.is_err()` القيمة `true`.

---

## 2. سلاسل C المنتهية بصفر (`CStr` و`CString`)

**المشكلة في جملة:** عند التعامل مع مكتبات C أو استدعاءات نظام التشغيل، تتوقع الواجهة نصًا ينتهي ببايت صفري `\0` ولا يحتوي أي `\0` في منتصفه — بخلاف `&str` في Rust الذي يخزّن طوله صراحةً.

**تشبيه حسي واضح:** تخيّل **`&CStr`** و **`CString`** كرسالة مختومة بعلامة نهاية `\0` في آخرها: يمكنك كتابة نص حرفي جاهز بـ **`c"..."`** بلا أي تخصيص على الكومة (`&'static CStr`)، بينما يفحص **`CString::new(...)`** النص المملوك ويرفض أي بايت صفري داخلي قبل إرساله إلى C.

**كود قصير (`CStr` و`CString`):**

```rust
let literal: &std::ffi::CStr = c"hello-ffi";
let raw = literal.to_bytes_with_nul();
let rejected_nul = std::ffi::CString::new("bad\0nul").is_err();

println!("len_with_nul={}, rejected_nul={rejected_nul}", raw.len());
// len_with_nul=10, rejected_nul=true
```

يُنشئ الحرفي `c"hello-ffi"` مرجعًا `&'static std::ffi::CStr` منتهيًا ببايت صفري `\0` فيصبح طوله `10` بايتات، بينما يفحص `std::ffi::CString::new("bad\0nul")` وجود `\0` في المنتصف ويرفضه (`is_err() == true`). *(وعندما تريد تجنّب تخصيص `String` على المدخلات النصية النظيفة إلا عند التعديل، سندرس `Cow<'a, str>` في [2.4](../level-02-domain-and-abstractions/04-smart-pointers-and-interior-mutability.md).)*

---

## 3. فخ الأمان في `Path::join` وبناء مسارات آمنة عبر `Path::components()`

**المشكلة في جملة:** إذا مرّرتَ مسارًا قادمًا من مستخدم مثل `"/etc/passwd"` أو `"../secret"` إلى `root.join(user_path)`، قد يتسرّب الخادم إلى ملفات خارج المجلد المسموح (**Path Traversal**).

**تشبيه حسي واضح:** `Path::join` تفعل شيئًا مفاجئًا: إذا كان المسار الأيمن مطلقًا (يبدأ بـ `/`)، **ترمي المجلد الأساسي `root` في سلة المهملات** وتستبدله بالمسار الأيمن صامتًا! الحل هو تفتيش كل قطعة في المسار عبر `components()` وقبول المقاطع العادية (`std::path::Component::Normal`) وتجاهل `.` (`CurDir`) ورفض أي جذر أو `..`.

**كود قصير (توضيح فخ `join`):**

```rust
let root = std::path::Path::new("/srv");
let escaped = root.join("/etc/passwd");
println!("joined={}", escaped.display());
// joined=/etc/passwd
```

لأن `"/etc/passwd"` مسار مطلق يبدأ بـ `/`، تستبدل `root.join(...)` المسار الأساسي `/srv` بالكامل بـ `/etc/passwd` صامتًا بدل إنتاج `/srv/etc/passwd`.

**كود قصير (دالة الفحص الآمن `safe_path` بـ `Path::components()`):** يعيد كل تكرار قيمةً تمثّل نوع المقطع الحالي (`Component`)؛ فتطابق `match` الحالة العادية `Component::Normal(seg)` مع استخراج اسم المقطع داخل `seg`، وتتجاهل النقطة الحالية `Component::CurDir`، وترفض أي حالة أخرى عبر `_`:

```rust
fn safe_path(base: &std::path::Path, untrusted: &std::path::Path) -> (bool, std::path::PathBuf) {
    let mut full = std::path::PathBuf::from(base);
    for comp in untrusted.components() {
        match comp {
            std::path::Component::Normal(seg) => full.push(seg),
            std::path::Component::CurDir => {}
            _ => return (false, std::path::PathBuf::new()),
        }
    }
    (true, full)
}
let (ok_good, good_path) = safe_path(std::path::Path::new("/srv"), std::path::Path::new("app.txt"));
let (ok_bad, _) = safe_path(std::path::Path::new("/srv"), std::path::Path::new("../etc/passwd"));
println!("good=({ok_good}, {}), bad={ok_bad}", good_path.display());
// good=(true, /srv/app.txt), bad=false
```

تفحص `safe_path` كل مقطع في `untrusted.components()`: تقبل المقاطع العادية `Normal` وتتجاهل `.` (`CurDir`) وترفض `RootDir` و`Prefix` و`ParentDir` (`..`) بإرجاع `(false, ...)`.

وفي الإنتاج ندمج هذا الفحص مع `Result<PathBuf, std::io::Error>` وعامل التمرير `?` وقراءة الملفات بـ `std::fs::read_to_string` — كما سندرس في [2.1](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md) و[3.2](../level-03-tooling-errors-testing-macros/02-error-engineering.md) و[3.5](../level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار `&s[0..1]` على النص العربي؟** لأن الفهرسة تعمل بالبايتات وتُطلق `panic!` إذا وقع الحد عند بايت تكملة `10xxxxxx`؛ تحقّق عبر `s.is_char_boundary(i)` أو اقتطع بأمان عبر `s.floor_char_boundary(i)`.
- **متى لا تكفي `.chars()`؟** الحرف العربي المشكَّل `"مَ"` يتكون من قيمتَي `char` (`'م'` + `'َ'`)؛ لعدم فصل التشكيل أو أعلام الإيموجي نستخدم **Grapheme Clusters** (حزمة `unicode-segmentation`).

---

## قسم متقدم يمكن تخطيه: أنظمة الملفات والترميز الداخلي `WTF-8` وحدود `Path::components()`

> يمكنك تخطي هذا القسم في المرور الأول والعودة إليه عند بناء خدمات ملفات إنتاجية على Linux.

- **أسماء الملفات غير الصالحة كـ `UTF-8`:** تقبل أنظمة ملفات Linux المتوافقة مع معيار أنظمة يونكس **POSIX** (مثل `ext4` و`xfs`) أي تسلسل بايتات خام عدا `0x00` و`/`، ولذلك تخزّن Rust نوع `OsStr` دون اشتراط `UTF-8` وتفشل `.to_str()` إذا احتوى الاسم بايتات غير صالحة.
- **الترميز الداخلي `WTF-8` (*Wobbly Transformation Format — 8-bit*):** تستخدم مكتبة Rust القياسية تمثيلًا داخليًا مشتقًا من `UTF-8` يُسمّى **`WTF-8`** داخل `OsStr` لتمثيل السلاسل التي قد تحمل قيمًا غير صالحة كـ `UTF-8` دون فقدان بيانات أو كسر ضمان `UTF-8` الصارم في `&str`، مع إخفاء هذا التمثيل خلف واجهة `OsStr` حتى تبقى شيفرتك محمولة وآمنة.
- **متى لا يكفي `Path::components()` وحده؟** فحص المقاطع يمنع `..` والمسار المطلق نصيًا، لكنه لا يغلق ثغرة سباق الفحص ثم الاستخدام (**TOCTOU** — *Time-of-Check to Time-of-Use*) مع الروابط الرمزية؛ والحل الإنتاجي على Linux هو **`openat2` مع `RESOLVE_BENEATH`** أو مكتبة **`cap-std`**.
- **البدائيات المشتركة في المسار:** في الحزم المرجعية [`level-01-borrow-lab`](../examples/level-01-borrow-lab/) و[`level-01-log-scanner`](../examples/level-01-log-scanner/)، تُعزل دوال اقتطاع `UTF-8` وحجب الأسرار (`safe_utf8_prefix` و`redact_secrets`) في حزمة [`redact-primitives`](../examples/redact-primitives/)، بينما تُعزل قراءة السطور المقيدة الحجم (`for_each_bounded_line`) في حزمة [`bounded-io-primitives`](../examples/bounded-io-primitives/).

---

## خطأ شائع

- **الخطأ 1:** تحويل المسار قسرًا إلى `&str` عبر `path.to_str()` مع افتراض نجاحه دائمًا للطباعة أو التمرير.
  - **التصحيح:** استخدم `path.display()` للطباعة و`&Path`/`&OsStr` للتمرير لأن أسماء الملفات قد لا تكون `UTF-8`.
- **الخطأ 2:** تمرير مسار من مستخدم مباشرةً إلى `base_dir.join(user_path)`.
  - **التصحيح:** أي مسار مطلق يستبدل `base_dir` بالكامل؛ افحص دائمًا `Path::components()`.

## توقّع النتيجة

ما ناتج الطباعة في الكود التالي؟

```rust
let word = "مَ";
println!("bytes={} | chars={}", word.len(), word.chars().count());
println!("boundary1={} | boundary2={}", word.is_char_boundary(1), word.is_char_boundary(2));
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع `bytes=4 | chars=2` ثم `boundary1=false | boundary2=true`؛ لأن `'م'` بايتان والفتحة `'َ'` بايتان، فالحد `1` يقع على بايت تكملة في منتصف `'م'` بينما الحد `2` هو بداية الفتحة `'َ'`.

</details>

### تحقق ذاتي سريع

1. لماذا يُعدّ `Path::new("/var/app").join("/etc/passwd")` ثغرة أمنية خطيرة؟
2. لماذا تعمل `is_char_boundary(i)` بزمن ثابت `O(1)` في `UTF-8`؟

<details>
<summary>تحقق من إجاباتك</summary>

1. لأن أي مسار مطلق على اليمين يستبدل المسار الأساسي بالكامل صامتًا.
2. لأن بايتات التكملة في `UTF-8` تبدأ دائمًا بالنمط `10xxxxxx` (`(b & 0xC0) == 0x80`)، فيكفي فحص بايت واحد لمعرفة هل الفهرس على حدّ حرف صالح.

</details>

## تحدي

اكتب دالة `split_at_ceil_boundary(s: &str, min_bytes: usize) -> (&str, &str)` تقسّم `s` عند أقرب حدّ حرف `UTF-8` صالح يساوي أو يتجاوز `min_bytes` دون أي `panic!`، واختبرها على `"سلام"` و`"ع🦀!"` وقارنها بـ `ceil_char_boundary`.

<details>
<summary>الحل المقترح</summary>

```rust
fn split_at_ceil_boundary(text: &str, min_bytes: usize) -> (&str, &str) {
    if min_bytes >= text.len() {
        return (text, "");
    }
    let mut cut = min_bytes;
    while !text.is_char_boundary(cut) {
        cut += 1;
    }
    text.split_at(cut)
}
let ar = split_at_ceil_boundary("سلام", 1);
let pair = split_at_ceil_boundary("ع🦀!", 3);
let std_pair = "ع🦀!".split_at("ع🦀!".ceil_char_boundary(3));
println!("ar={ar:?} | pair={pair:?} | matches_std={}", pair == std_pair);
// ar=("س", "لام") | pair=("ع🦀", "!") | matches_std=true
```

تعيد `split_at_ceil_boundary` الزوج `(text, "")` فورًا إذا بلغ `min_bytes` طول السلسلة أو تجاوزه، وإلا تتقدم بـ `cut` حتى تصادف حدّ حرف `UTF-8` صالحًا عبر `is_char_boundary` وتطابق نتيجة `ceil_char_boundary` القياسية.

</details>

**تطبيق عملي:**
- جرّب `UTF-8` ومدد الصلاحية ومسارات النظام وحجب الأسرار بصياغة المستوى 1 الخالصة في [`examples/level-01-basics/src/bin/lifetimes_and_utf8.rs`](../examples/level-01-basics/src/bin/lifetimes_and_utf8.rs).
- راجع المرجع الموسّع في [`examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/) ([`normalize.rs`](../examples/level-01-borrow-lab/src/normalize.rs) مع `NormalizedEvent` و[`parser.rs`](../examples/level-01-borrow-lab/src/parser.rs)، واختبارات [`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs)).
- راجع تنقيح السجلات في [`examples/level-01-log-scanner/src/lib.rs`](../examples/level-01-log-scanner/src/lib.rs) (`LogRecord::parse_and_redact` و`RedactedPreview` و`ScanSummary` وسقف `DEFAULT_MAX_TRACKED_SERVICES`) وأداة [`main.rs`](../examples/level-01-log-scanner/src/main.rs) مع مختبر [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/).
- تفصل حزمة البدائيات المشتركة تصنيف المفاتيح وقصّ `UTF-8` في [`examples/redact-primitives/src/key_classify.rs`](../examples/redact-primitives/src/key_classify.rs) (`safe_utf8_prefix` و`is_sensitive_key`) عن محرّك الحجب نفسه في [`examples/redact-primitives/src/lib.rs`](../examples/redact-primitives/src/lib.rs) (`redact_secrets`).
- لمواصلة التدريب في المستويات التالية: تجد حجب الأسرار بـ `Cow<'a, str>` في [`exercises/ex-02-typestate/src/redaction.rs`](../exercises/ex-02-typestate/src/redaction.rs) وماسح الملفات من القرص في [`exercises/ex-03-errors-and-macros/src/log_scanner.rs`](../exercises/ex-03-errors-and-macros/src/log_scanner.rs).

---

- فرّق بين **البايتات (`len`)** و**قيم Unicode (`chars`)** و**الأحرف المرئية (Graphemes)**؛ بايتات التكملة `10xxxxxx` تجعل `is_char_boundary` و`floor_char_boundary` تعمل بزمن `O(1)`.
- تعامل مع المسارات عبر `Path`/`OsStr` واستخدم `.display()` للطباعة بدل افتراض نجاح `.to_str()` دائمًا.
- لا تثق أبدًا في `base.join(untrusted)` لأن المسار المطلق يستبدل `base` صامتًا؛ افحص دائمًا عبر `Path::components()`.
- استخدم `c"..."` و`CString::new` لسلاسل C، وتابع إلى `Cow<'a, str>` في [2.4](../level-02-domain-and-abstractions/04-smart-pointers-and-interior-mutability.md) وقراءة الملفات بـ `Result` في [3.5](../level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md).

**المصادر:** [The Rust Programming Language (Ch. 8.2)](https://doc.rust-lang.org/book/ch08-02-strings.html)، [توثيق `std::path::Path::join`](https://doc.rust-lang.org/std/path/struct.Path.html#method.join)، [توثيق `std::ffi::OsStr`](https://doc.rust-lang.org/std/ffi/struct.OsStr.html)، [توثيق `std::error::Error`](https://doc.rust-lang.org/std/error/trait.Error.html)، [مواصفة WTF-8 Encoding](https://simonsapin.github.io/wtf-8/) | **السابق:** [1.5 مدد الصلاحية (`Lifetimes`)](05-lifetimes.md) | **التالي:** [1.7 أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)](07-day-one-tooling-and-debugging.md) | **الدليل:** [دليل المستوى](./README.md)
