# 1.6 السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)

كل `String` و `&str` في Rust مضمونة أن تكون **UTF-8 صالحة** (حيث يأخذ الحرف بين 1 و4 بايتات)، بينما أسماء الملفات ومتغيرات البيئة في نظام التشغيل قد تحوي بايتات غير صالحة كـ UTF-8؛ لذلك تفصل Rust بين **النص المضمون (`String`/`&str`)** و**سلاسل النظام (`OsString`/`&OsStr`)** و**المسارات (`PathBuf`/`&Path`)** لمنع انهيارات التحويل الخفية وثغرات اجتياز المسارات.

**خريطة الدرس:** نبدأ من الصفر بالفرق بين البايتات وحروف `UTF-8` عبر `char_indices()`، ثم نفكّك بنية بتّات `UTF-8` و `is_char_boundary`، ثم ننتقل إلى مسارات نظام التشغيل (`&Path` و `PathBuf` و `.display()`) ونجمعها في **مثال عملي**، وبعدها نقارن `OsStr`/`CString` ونشرح `Cow<'a, str>` وفخ `Path::join`، ونختم ببناء أخطاء مهيكَلة (`Display`/`Error`/`From`).

## البايتات مقابل الحروف في `UTF-8` (`len` مقابل `char_indices`)

في `UTF-8` لا يملك كل حرف الحجم نفسه: فالحرف اللاتيني مثل `'A'` يأخذ **بايتًا واحدًا**، والحرف العربي مثل `'ع'` يأخذ **بايتين**، والإيموجي مثل `'🦀'` يأخذ **4 بايتات**. لذلك يُرجع `s.len()` **عدد البايتات** لا عدد الحروف؛ وللمرور الآمن على حدود الحروف توفر Rust دالة **`s.char_indices()`** التي تُنتج أزواج `(byte_idx, ch)` حيث `byte_idx` إزاحة بداية الحرف بالبايت و `ch` قيمة Unicode بحجم 4 بايتات:

```rust
fn main() {
    let s = "ع🦀"; // 2 + 4 = 6 بايتات، لكنها حرفان فقط
    assert_eq!(s.len(), 6);
    assert_eq!(s.chars().count(), 2);
    for (byte_idx, ch) in s.char_indices() {
        println!("byte[{byte_idx}] => '{ch}'");
    }
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة فهرسة &str برقم صحيح كما في C/Python
fn main() {
    let word = "مرحبا";
    let first = word[0]; // خطأ ترجمة E0277: نوع `str` لا يقبل الفهرسة بـ `{integer}`
    println!("{first}");
}
```

**لماذا يفشل؟** الفهرسة بـ `word[0]` غامضة في UTF-8: هل تريد البايت الأول (`0xD9` غير صالح كحرف)، أم حرفًا عند موضع محدد (حيث يتطلب الوصول إلى حرف عشوائي بالفهرس زمن `O(n)` لعدم ثبات طول الحرف)؟ ترفضها Rust وقت الترجمة وتُجبرك على اختيار `.as_bytes()[0]` للبايت أو `.chars().next()` للحرف الأول.

## مسارات نظام التشغيل (`&Path`، `PathBuf`، و `.display()`)

لأن أسماء الملفات في نظام التشغيل قد تحوي بايتات غير صالحة كـ UTF-8، توفر المكتبة القياسية زوجًا مخصصًا للمسارات:
- **`&Path` مقابل `PathBuf`:** `&Path` شريحة مسار مستعارة (مناظرة لـ `&str`) و `PathBuf` مسار مملوك قابل للتعديل على الـ Heap (مناظر لـ `String`).
- **`base.join(...)`:** تضيف فاصل النظام الصحيح (`/` على Unix و `\` على Windows) دون افتراض UTF-8.
- **`path.display()` و `path.extension()`:** لا يطبّق `Path` سمة `Display` مباشرةً؛ فيُرجع `.display()` غلاف عرض آمنًا يستبدل البايتات غير الصالحة بـ `U+FFFD` دون `panic!`، بينما تُرجع `.extension()` القيمة `Option<&OsStr>` فتُطبع بـ `{:?}`.

## مثال عملي: فحص نص `UTF-8` وبناء مسار إعدادات آمن

الآن نجمع فحص حدود `UTF-8` وبناء مسار النظام في برنامج واحد مختصر:

```rust
use std::path::{Path, PathBuf};

fn config_path(base: &Path, name: &str) -> PathBuf {
    base.join("config").join(name)
}

fn main() {
    let label = "ع🦀";
    println!("bytes={} | chars={}", label.len(), label.chars().count());

    let path = config_path(Path::new("/etc/app"), "settings.toml");
    assert_eq!(path.extension().and_then(|e| e.to_str()), Some("toml"));
    println!("path={} | ext={:?}", path.display(), path.extension());
}
```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `safe_utf8_prefix` (قصّ آمن على حدود `UTF-8` للعربية والإيموجي) و `safe_join` (ضمّ مسار عبر `Path::components()` وإرجاع `Option<PathBuf>` لرفض `RootDir`/`Prefix`/`ParentDir` مع حفظ `OsStr` الخام دون افتراض `UTF-8`) في [`ex-01-ownership`](../exercises/ex-01-ownership/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`.

## بنية بتّات `UTF-8` ولماذا تعمل `is_char_boundary` بزمن `O(1)`؟

صُمّم ترميز **UTF-8** ليكون **ذاتي المزامنة (Self-Synchronizing)**؛ أي أن البتّات العليا لكل بايت تخبرك فورًا هل هذا البايت بداية حرف جديد أم بايت تكملة (**Continuation Byte**) داخل حرف متعدد البايتات:

| طول الحرف | نطاق Unicode | نمط البتّات (البادئة) | بتّات القيمة | مثال |
| --- | --- | --- | --- | --- |
| **1 بايت** | `U+0000..=U+007F` (ASCII) | `0xxxxxxx` | 7 بتّات | `'A'` (`0x41`) |
| **2 بايت** | `U+0080..=U+07FF` (العربية واللاتينية الموسّعة) | `110xxxxx 10xxxxxx` | 11 بتًّا | `'ع'` (`0xD8 0xB9`) |
| **3 بايتات** | `U+0800..=U+FFFF` (معظم لغات العالم والرموز) | `1110xxxx 10xxxxxx 10xxxxxx` | 16 بتًّا | `'€'` (`0xE2 0x82 0xAC`) |
| **4 بايتات** | `U+10000..=U+10FFFF` (الإيموجي والرموز التكميلية) | `11110xxx 10xxxxxx 10xxxxxx 10xxxxxx` | 21 بتًّا | `'🦀'` (`0xF0 0x9F 0xA6 0x80`) |

- **سرّ `O(1)` في `s.is_char_boundary(i)`:** لاحظ أن **كل بايت تكملة يبدأ حتمًا بالبادئة `10xxxxxx`** (`(byte & 0b1100_0000) == 0b1000_0000`، أي `0x80..=0xBF`)، بينما **لا يبدأ أي بايت أول لحرف بـ `10` أبدًا**. لذلك تفحص `is_char_boundary(i)` **بايتًا واحدًا فقط** عند الفهرس `i` (أو تتحقق من `i == s.len()`) دون الحاجة لمسح السلسلة من بدايتها!
- **أمن `UTF-8` غير القانوني (لماذا التحقق بـ `std::str::from_utf8` إلزامي؟):** لا يكفي فحص أنماط البادئات السطحي؛ فمواصفة UTF-8 (RFC 3629) تُحرّم ثلاث فئات خطرة ترفضها `std::str::from_utf8` حتمًا (وإهمالها تاريخيًا فتح ثغرات تجاوز فلاتر المسارات وXSS):
  1. **الترميزات المفرطة الطول (Overlong Encodings):** مثل تمثيل `'/'` (`0x2F`) ببايتين **`0xC0 0xAF`** لتجاوز مرشّحات تبحث عن البايت `0x2F` فقط ثم يفسّره محلّل لاحق كـ `'/'`.
  2. **البدائل غير المقترنة (Unpaired Surrogates):** النطاق **`U+D800..=U+DFFF`** محجوز لـ UTF-16 وممنوع تمامًا داخل UTF-8 القياسي.
  3. **نقاط الترميز خارج النطاق (`> U+10FFFF`):** أي تسلسل يمثّل قيمة تفوق الحد الأقصى لـ Unicode (`U+10FFFF`).
- **الاقتطاع الآمن القياسي (`str::floor_char_boundary`):** تُعدّ الدالة `s.floor_char_boundary(index)` قياسية ومتاحة مباشرةً في **`rustc 1.100.1+`** لإرجاع أقرب حدّ حرف صالح يقلّ عن أو يساوي `index` بزمن `O(1)` (تتراجع 3 بايتات على الأكثر). في المثال أدناه نستخدم البادئة `0b` للتمثيل الثنائي و `0x` للست عشري لفحص بادئات البتّات، ويبقى القطع `&text[..cut_std]` آمنًا بلا `panic!` لأن `cut_std` مضمون كحدّ حرف؛ ونعرض `manual_floor_boundary` لشرح الآلية الداخلية عبر `is_char_boundary`.

في المثال التالي نستخدم عاملي البتّات **`>>`** (إزاحة البتّات لليمين لعزل البادئة العليا) و **`&`** (عملية AND البتّية مع قناع مثل `0xC0` وبادئة `0b` الثنائية) للتحقق من حدود حروف `UTF-8` عمليًا:

```rust
fn manual_floor_boundary(s: &str, max_bytes: usize) -> usize {
    let mut i = max_bytes.min(s.len());
    // نتراجع 3 بايتات على الأكثر حتى نخرج من بايتات التكملة (10xxxxxx)
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn main() {
    let text = "Aع€🦀"; // 1 + 2 + 3 + 4 = 10 بايتات
    // التحقق من البادئة الثنائية: بايت التكملة يبدأ دائمًا بـ 10xxxxxx
    let bytes = text.as_bytes();
    assert_eq!(bytes[0] >> 7, 0);          // 'A' : 0xxxxxxx
    assert_eq!(bytes[1] >> 5, 0b110);      // 'ع' : 110xxxxx (بداية حرف)
    assert_eq!(bytes[2] & 0xC0, 0x80);     // 'ع' : 10xxxxxx (بايت تكملة)
    assert!(!text.is_char_boundary(2));    // O(1): فحص بايت واحد فقط!

    // std::str::from_utf8 ترفض الترميزات المفرطة (Overlong '/') والبدائل (U+D800) والقيم > U+10FFFF
    let invalid_samples: [&[u8]; 3] = [
        &[0xC0, 0xAF],             // Overlong '/'
        &[0xED, 0xA0, 0x80],       // Surrogate U+D800
        &[0xF4, 0x90, 0x80, 0x80], // U+110000 (> U+10FFFF)
    ];
    for sample in invalid_samples {
        assert!(std::str::from_utf8(sample).is_err());
    }

    // floor_char_boundary (مستقرة منذ Rust 1.91) تتطابق مع الحلقة اليدوية
    let cut_std = text.floor_char_boundary(5);
    let cut_manual = manual_floor_boundary(text, 5);
    assert_eq!(cut_std, cut_manual);
    println!("cut={cut_std} | prefix='{}'", &text[..cut_std]);
}
```

## مقارنة: وحدات النص وأنواع سلاسل النظام

| النوع / العرض | ماذا يمثّل؟ | التكلفة | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **`.bytes()` / `&[u8]`** | بايتات خام (`u8`) | `O(1)` للفهرسة | البروتوكولات الثنائية وفحص ASCII (`is_ascii()`) |
| **`.chars()`** | قيم Unicode القياسية (`char` = 4 بايتات) | `O(n)` للوصول بالترتيب | معالجة الأحرف الفردية غير المركّبة |
| **Grapheme Clusters** (حزمة `unicode-segmentation`) | ما يراه الإنسان حرفًا واحدًا (مثل حرف + تشكيل أو علم `🇸🇦`) | `O(n)` | عدّ الأحرف الظاهرة للمستخدم أو اقتطاع النصوص في الواجهات |
| **`OsString` / `&OsStr`** | سلسلة بترميز نظام التشغيل الخام | بدون نسخ عند الاستعارة | وسيطات `std::env::args_os()` ومتغيرات البيئة |
| **`CString` / `&CStr`** | سلسلة C منتهية ببايت صفري (`\0` / `0x00`) وخالية من أي `0x00` داخلي | تحقق `O(n)` عند الإنشاء؛ استعارة بلا نسخ | حدود **C/POSIX FFI** (نداءات `libc` والمكتبات المكتوبة بـ C) |
| **`PathBuf` / `&Path`** | غلاف دلالي فوق `OsString`/`OsStr` للمسارات | Zero-cost wrapper | كل عمليات الملفات (`join`, `parent`, `extension`) |

### `String`/`&str` مقابل `OsString`/`&OsStr` مقابل `CString`/`&CStr`

على عكس `String`/`&str` (UTF-8 صالحة بطول صريح تسمح بوجود `0x00` داخليًا) و `OsString`/`&OsStr` (ترميز النظام الخام)، يمثّل **`CString`** و **`&CStr`** سلاسل C المنتهية بـ `0x00` (`NUL-terminated`) مع حظر أي `0x00` داخلي (`NulError`). ويدعم Rust النصوص الحرفية **`c"..."`** من نوع `&'static CStr` بلا تخصيص Heap:

```rust
use std::ffi::{CStr, CString};

fn main() {
    let literal: &CStr = c"hello-ffi"; // &'static CStr بلا تخصيص Heap
    assert_eq!(literal.to_bytes_with_nul(), b"hello-ffi\0");

    let owned = CString::new("path/to/sock").expect("لا يحتوي على بايت صفري داخلي");
    assert_eq!(owned.as_c_str().to_str(), Ok("path/to/sock"));
    assert!(CString::new("bad\0nul").is_err()); // يرفض أي بايت 0x00 داخلي
    println!("cstr={:?}", owned);
}
```

## النسخ عند الكتابة فقط: `Cow<'a, str>` (`Copy-on-Write`)

عند معالجة السجلات أو تطبيع النصوص (مثل تنظيف المسافات أو إخفاء الأسرار)، غالبية المدخلات لا تحتاج أي تعديل. لو أرجعت دالتك `String` دائمًا، فستخصّص ذاكرة Heap لكل سطر حتى لو لم يتغيّر؛ أما **`std::borrow::Cow<'a, str>`** فتمنحك مسارين في نوع واحد:

- **`Cow::Borrowed(&'a str)`:** المسار السريع صفري النسخ (Zero-Copy) عندما يكون النص صالحًا كما هو.
- **`Cow::Owned(String)`:** يخصّص `String` جديدًا على Heap **فقط** عند الحاجة الفعلية للتعديل أو الاستبدال.
- وللتحقق من المتغيّر المُعاد داخل `assert!` دون كتابة `match` كامل، نستخدم الماكرو القياسي **`matches!(val, Pattern)`** الذي يُعيد `true` إذا طابق `val` النمط المحدّد.

```rust
use std::borrow::Cow;

fn normalize_tabs(line: &str) -> Cow<'_, str> {
    if line.contains('\t') {
        Cow::Owned(line.replace('\t', "  ")) // تخصيص فقط عند وجود Tab
    } else {
        Cow::Borrowed(line)                  // مسار سريع صفري النسخ
    }
}

fn main() {
    let clean = normalize_tabs("status=ok");
    let fixed = normalize_tabs("key\tval");
    assert!(matches!(clean, Cow::Borrowed(_)));
    assert!(matches!(fixed, Cow::Owned(_)));
    assert_eq!(fixed, "key  val");
    println!("clean={clean} | fixed={fixed}");
}
```

## أنظمة الملفات عبر الأنظمة وتمثيل `WTF-8` على Windows

- **Linux / POSIX (`ext4`, `xfs`):** المسار تسلسل بايتات خام (عدا `0x00` و `/`) دون إلزام بـ UTF-8، الفاصل **`/`**، و**حساس لحالة الأحرف** (`App` ≠ `app`).
- **macOS (`HFS+` مقابل `APFS`):** يفرض ترميز UTF-8 صالحًا لأسماء الملفات، الفاصل **`/`**، وغير حساس لحالة الأحرف افتراضيًا. لكن انتبه لاختلاف التطبيع (Unicode Normalization): نظام **`HFS+`** القديم **يُطبّع الأسماء قسرًا إلى صيغة `NFD`** (يفكّ الحروف المركّبة إلى حرف أساسي + علامة تشكيل عند الحفظ)، بينما نظام **`APFS`** الحديث **يحفظ البايتات كما كُتبت تمامًا** دون إعادة كتابتها (مع مطابقة غير حساسة للتطبيع عند البحث).
- **Windows (`NTFS`) وتمثيل `WTF-8`:** واجهات Windows تقبل سلاسل **UTF-16** قد تحوي أزواجًا بديلة غير مقترنة (**Unpaired Surrogates** في النطاق `0xD800..=0xDFFF`، ويُسمّى هذا الترميز **WTF-16**)، وهي غير صالحة في UTF-8 القياسي. لتحقيق كفاءة قصوى دون فقدان أي بايت عند العودة لنداءات النظام، تخزّن Rust النوع **`OsString`/`&OsStr`** داخليًا على Windows بترميز **`WTF-8`** (*Wobbly Transformation Format – 8-bit*):
  - وهو امتداد فائق لـ UTF-8 يُرمّز الـ Unpaired Surrogates بـ 3 بايتات دون المساس بأي نص UTF-8 صالح، فيجعل التحويل بين `OsStr` و `&str` **بلا نسخ (Zero-Copy)** عندما يكون الاسم UTF-8 صالحًا، مع الحفاظ التام على الأسماء الغريبة عند تمريرها مجددًا لـ Windows API.
  - **حدود `WTF-8`:** هو تمثيل **داخلي** للمكتبة القياسية فقط؛ لا ترسله أبدًا عبر الشبكة أو تحفظه في ملف JSON كـ UTF-8 قياسي.
- **الخلاصة:** لا تبنِ مسارات بـ `format!("{dir}/{file}")`؛ اترك `Path::join` يختار الفاصل ويحافظ على الترميز الخام — مع الانتباه لفخّ المسار المطلق أدناه!

## فخّ الأمان في `Path::join`: استبدال المسار الأساسي صامتًا

أحد أخطر أخطاء الأمان (**Path Traversal**) في تطبيقات Rust يقع عند تمرير مُدخَل مستخدم غير موثوق مباشرةً إلى `Path::join`:
- وفق مواصفة `std::path::Path::join`، **إذا كان المسار الأيمن مطلقًا** (يبدأ بـ `/` على Unix أو بادئة قرص مثل `C:\` على Windows)، فإن `join` **تتخلّص بالكامل من المسار الأساسي (`base`) وتستبدله بالمسار الأيمن صامتًا**!
- كذلك يسمح المسار النسبي الذي يحوي `..` (`Component::ParentDir`) بالهروب خارج المجلد المسموح (`uploads/../../etc/passwd`).

> **ملاحظة:** استخدمنا `Result` و `Option` مع `match` هنا (حيث تُعيد `resolve_static_asset` النوع `Result<PathBuf, &'static str>` وتفحص الامتداد عبر `Option`) كما تعرّفنا عليها في [1.2](02-functions-and-control-flow.md) و[1.5](05-lifetimes.md)؛ وللتوسع لاحقًا في تصميم الأنماط الجبرية راجع [2.1 الهياكل، التعدادات، والأنواع الجبرية](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md).

```rust
use std::path::{Component, Path, PathBuf};

/// يبني مسار ملف أصول ثابتة تحت `root`: يقبل المقاطع الطبيعية فقط ويرفض المسارات المطلقة
/// أو بادئات الأقراص أو الصعود بـ `..`، ثم يتحقق من امتداد الملف المسموح.
fn resolve_static_asset(
    root: &Path,
    requested: &Path,
    allowed_ext: &str,
) -> Result<PathBuf, &'static str> {
    let mut resolved = root.to_path_buf();
    for comp in requested.components() {
        match comp {
            Component::Normal(seg) => resolved.push(seg),
            Component::CurDir => {} // تجاهل `.` غير الضار
            Component::RootDir | Component::Prefix(_) => return Err("مسار مطلق مرفوض"),
            Component::ParentDir => return Err("محاولة صعود خارج الجذر مرفوضة"),
        }
    }
    match resolved.extension().and_then(|e| e.to_str()) {
        Some(ext) if ext == allowed_ext => Ok(resolved),
        _ => Err("امتداد غير مسموح"),
    }
}

fn main() {
    let root = Path::new("/srv/static");
    let untrusted_abs = Path::new("/etc/passwd");

    // ⚠️ الفخّ: عند قدوم مسار مطلق من مدخلات التشغيل، تستبدل join المسار الأساسي بالكامل!
    let trapped = root.join(untrusted_abs);
    assert_eq!(trapped, Path::new("/etc/passwd"));

    // ✅ التحقق الآمن يرفض الاستبدال المطلق والصعود بـ `..` والامتدادات غير المسموحة
    assert_eq!(resolve_static_asset(root, untrusted_abs, "png"), Err("مسار مطلق مرفوض"));
    assert_eq!(
        resolve_static_asset(root, Path::new("../secrets.png"), "png"),
        Err("محاولة صعود خارج الجذر مرفوضة")
    );
    assert_eq!(
        resolve_static_asset(root, Path::new("icons/logo.svg"), "png"),
        Err("امتداد غير مسموح")
    );
    assert_eq!(
        resolve_static_asset(root, Path::new("icons/logo.png"), "png"),
        Ok(PathBuf::from("/srv/static/icons/logo.png"))
    );
    println!("trapped={} | static asset resolver verified", trapped.display());
}
```

## أخطاء مهيكَلة لتمرير `?`: `Display` و `std::error::Error` و `From`

عند دمج التحقق من المسار (`resolve_static_asset`) مع قراءة الملفات (`std::fs::read_to_string`)، تواجه نوعَي فشل مختلفَين: خطأ منطقي (`InvalidPath`) وخطأ نظام (`std::io::Error`). لجمعهما في تعداد واحد مع تمرير نظيف بعامل **`?`**، نطبّق ثلاث سمات قياسية (وهي نفسها المستخدمة في `milestone.rs`):

| السمة | التوقيع الجوهري | دورها العملي |
| --- | --- | --- |
| **`std::fmt::Display`** | `fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result` | نص خطأ مقروء للمستخدم عبر `write!(f, ...)` (وسيط `{}`) |
| **`std::error::Error`** | `fn source(&self) -> Option<&(dyn std::error::Error + 'static)>` | يعرّف النوع كخطأ قياسي (يشترط `Debug + Display`) ويربط السبب الجذري المغلَّف (`Some(err)` أو `None`) |
| **`From<io::Error>`** | `fn from(err: io::Error) -> Self` | يستدعيه عامل **`?`** تلقائيًا لتحويل `io::Error` إلى خطئك المخصّص دون `.map_err(...)` |

- **ملاحظة على `#[derive(...)]`:** تكتب عادةً `#[derive(Debug)]` على تعداد الخطأ (لأن `io::Error` لا يطبّق `Clone` ولا `PartialEq`)، بينما تكتب `#[derive(Debug, Clone, PartialEq, Eq)]` على هياكل التقارير النقية (مثل `ScanReport` في [`exercises/ex-01-ownership/src/milestone.rs`](../exercises/ex-01-ownership/src/milestone.rs)) لتمكين الطباعة بـ `{:?}` والنسخ والمقارنة في `assert_eq!`.

```rust
use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf};

#[derive(Debug)]
enum PathLoadError {
    InvalidPath,
    Io(io::Error),
}

impl fmt::Display for PathLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath => write!(f, "مسار غير آمن"),
            Self::Io(_) => write!(f, "فشل I/O أثناء قراءة الملف"),
        }
    }
}

impl std::error::Error for PathLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPath => None,
            Self::Io(err) => Some(err),
        }
    }
}

impl From<io::Error> for PathLoadError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

fn load_safe(base: &Path, untrusted: &Path) -> Result<String, PathLoadError> {
    let mut full = PathBuf::from(base);
    for comp in untrusted.components() {
        match comp {
            Component::Normal(seg) => full.push(seg),
            Component::CurDir => {}
            _ => return Err(PathLoadError::InvalidPath),
        }
    }
    // عامل `?` يستدعي `PathLoadError::from(io_err)` تلقائيًا عند الفشل!
    let content = std::fs::read_to_string(&full)?;
    Ok(content)
}

fn main() {
    let bad = load_safe(Path::new("/tmp"), Path::new("../etc/passwd")).unwrap_err();
    assert_eq!(bad.to_string(), "مسار غير آمن");
    assert!(std::error::Error::source(&bad).is_none());

    let missing = load_safe(Path::new("/tmp"), Path::new("no_such_file_999.log")).unwrap_err();
    assert_eq!(missing.to_string(), "فشل I/O أثناء قراءة الملف");
    assert!(std::error::Error::source(&missing).is_some());
}
```

### خطأ قريب (Near-Miss): استخدام `?` دون تطبيق `From<io::Error>`

```rust
// ❌ غياب From<io::Error> يمنع `?` من تحويل خطأ read_to_string تلقائيًا
use std::io;

#[derive(Debug)]
enum SimpleError {
    Io(io::Error),
}

fn read_cfg(path: &str) -> Result<String, SimpleError> {
    // خطأ ترجمة E0277: `?` couldn't convert the error to `SimpleError`
    let text = std::fs::read_to_string(path)?;
    Ok(text)
}

fn main() {
    let _ = read_cfg("missing.toml");
}
```

**لماذا يفشل؟** يوسّع المترجم عامل `?` إلى استدعاء `From::from(err)` لتحويل خطأ التعبير (`io::Error`) إلى خطأ الدالة (`SimpleError`)؛ وعند غياب `impl From<io::Error> for SimpleError` يتوقف بخطأ `E0277`.

### من `From<T>` إلى `Into<T>` ووسيط الدوال `impl Into<String>`

كل تطبيق لـ `From<T> for U` يمنحك تلقائيًا `Into<U> for T` عبر تطبيق عام في المكتبة القياسية؛ لذلك تكتب الدوال الوسيط **`impl Into<String>`** لقبول `&str` و `String` بمرونة دون إجبار المستدعي على `.to_string()`.

- **متى `From` ومتى `Into`؟** طبّق **`From`** دائمًا على أنواعك، واكتب **`Into`** في قيود وسائط الدوال؛ فاستدعاء `.into()` ينسخ `&str` إلى `String` ويحرّك `String` المملوكة **بلا أي تخصيص إضافي**.
- **صيغة موضع الوسيط (`Argument-Position impl Trait`):** كتابة `fn push(&mut self, label: impl Into<String>)` اختصار مباشر لدالة عامة `fn push<S: Into<String>>(&mut self, label: S)`، وهي الصيغة المستخدمة في `IndexArena::push` داخل مختبر [`exercises/ex-01-ownership/src/lib.rs`](../exercises/ex-01-ownership/src/lib.rs).

```rust
fn push_label(items: &mut Vec<String>, label: impl Into<String>) {
    items.push(label.into()); // يقبل &str (ينسخ) أو String (ينقل بلا نسخ)
}

fn main() {
    let mut labels = Vec::new();
    push_label(&mut labels, "parse");
    push_label(&mut labels, String::from("commit"));
    assert_eq!(labels, vec!["parse", "commit"]);
}
```

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار اقتطاع الشرائح `&s[0..1]` على النص العربي؟** لأن `&s[start..end]` يعمل **بالبايتات** ويستدعي `panic!` وقت التشغيل إذا وقع الحد في منتصف حرف UTF-8 (عند بايت تكملة `10xxxxxx`). استخدم `s.get(0..1)` (تعيد `Option`) أو `s.floor_char_boundary(i)`.
- **متى لا تكفي `.chars()`؟** الحرف العربي المشكَّل مثل `"مَ"` يتكون من قيمتَي `char` (`'م'` + الفتحة `'َ'`)، وإيموجي الأعلام يتكون من قيمتين أيضًا؛ إذا قطعت على `chars()` فقد تفصل التشكيل عن الحرف — هنا نحتاج **Grapheme Clusters**.
- **متى لا يكفي `resolve_static_asset` وحده؟**
  - **ثغرات Windows الخاصة:** فحص `Path::components()` يرفض `/` و`..` وبادئة القرص، لكنه **لا يمنع** أسماء الأجهزة المحجوزة في Windows (**`CON`, `NUL`, `AUX`, `PRN`, `COM1`–`COM9`, `LPT1`–`LPT9`** حتى مع امتداد مثل `CON.txt`)، ولا **تيارات البيانات البديلة في NTFS (`Alternate Data Streams`)** مثل `report.txt:hidden`، ولا **النقاط والمسافات الختامية** (`secret.env.` أو `secret.env `) التي تحذفها واجهة Win32 صامتًا.
  - **ثغرة السباق `TOCTOU` والروابط الرمزية (`Symlinks`):** حتى مع `std::fs::canonicalize()` ثم `resolved.starts_with(&base_canon)` (حيث تقارن **`Path::starts_with` بمقاطع المسار الكاملة** وليس كبادئة نصية خام، لذا `/var/app_evil` لا يطابق `/var/app`)، تبقى **نافذة سباق `TOCTOU` (*Time-of-Check to Time-of-Use*)** بين التحقق والفتح `File::open`: يمكن لمهاجم محلي استبدال مجلد فرعي بـ Symlink في تلك اللحظة لفتح `/etc/shadow`!
  - **الحل الإنتاجي على مستوى النواة:** تجنّب التحقق بالمسار النصي ثم الفتح المنفصل؛ استخدم نداء النظام **`openat2` مع العلم `RESOLVE_BENEATH`** (في Linux 5.6+، حيث تفرض النواة نفسها عدم الهروب خارج مقبض المجلد الأساسي ذرّيًا)، أو اعتمد مكتبة **`cap-std`** (المبنية على مقابض القدرات `Capability-Based Handles`) للفتح الآمن عبر الأنظمة.

## خطأ شائع

- **الخطأ 1:** تحويل المسار إلى `&str` عبر `path.to_str().unwrap()` لتمريره أو طباعته.
  - **التصحيح:** على Linux/Windows قد يحتوي اسم الملف على تسلسل غير صالح كـ UTF-8 (بايتات خام على Linux أو ترميز WTF-16 غير مقترن على Windows) فتنهار `.unwrap()` بـ `panic!`. استخدم `path.display()` للطباعة، و`&Path`/`&OsStr` للتمرير، و`to_string_lossy()` لنص عرض آمن.
- **الخطأ 2:** تمرير اسم ملف قادم من مستخدم مباشرةً إلى `base_dir.join(user_path)` مع افتراض أنه سيبقى داخل `base_dir`.
  - **التصحيح:** إذا أرسل المهاجم `"/etc/passwd"` فإن `join` تستبدل `base_dir` بالكامل! افحص دائمًا `Path::components()` لقبول `Component::Normal` فقط.

## توقّع النتيجة

ما ناتج الطباعة في الكود التالي؟

```rust
fn main() {
    let s = "مَ"; // حرف ميم + فتحة
    println!("bytes={} | chars={}", s.len(), s.chars().count());
    println!("slice={:?}", s.get(0..1));
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع:
`bytes=4 | chars=2`
`slice=None`
لأن `'م'` يأخذ بايتين والفتحة `'َ'` تأخذ بايتين (المجموع 4 بايتات وقيمتا `char`)، والحد `1` يقع على بايت تكملة (`10xxxxxx`) في منتصف حرف `'م'`، لذا أعادت `s.get(0..1)` القيمة **`None`** بأمان بدل `panic!`.

</details>

### تحقق ذاتي سريع

1. لماذا يُعدّ `Path::new("/var/app").join("/etc/passwd")` ثغرة أمنية خطيرة؟
2. ما الذي يفعله المترجم خلف الكواليس عند كتابة `std::fs::read_to_string(&p)?` داخل دالة تُعيد `Result<_, ScanError>`؟

<details>
<summary>تحقق من إجاباتك</summary>

1. لأن أي مسار مطلق على اليمين يستبدل المسار الأساسي بالكامل صامتًا فيُرجع `/etc/passwd` بدل رفضه.
2. يستدعي `From::from(io_err)` تلقائيًا لتحويل `std::io::Error` إلى `ScanError::Io(io_err)` وإعادته مبكرًا كـ `Err(...)`.

</details>

## تحدي

اكتب دالة `split_at_ceil_boundary(s: &str, min_bytes: usize) -> (&str, &str)` تقسّم `s` إلى زوج `(head, tail)` عند أقرب حدّ حرف `UTF-8` صالح يساوي أو يتجاوز `min_bytes` **دون أي `panic!`** (بالتقدّم عبر `is_char_boundary` أو `ceil_char_boundary` ثم `s.split_at(cut)`).

- أعد `("", s)` عند `min_bytes == 0`، وأعد `(s, "")` عند `min_bytes >= s.len()`.
- اختبرها على نص عربي وإيموجي بـ 4 بايتات ونص فارغ، عند إزاحات وسط الحروف والحدود الدقيقة.

<details>
<summary>الحل المقترح</summary>

```rust
fn split_at_ceil_boundary(s: &str, min_bytes: usize) -> (&str, &str) {
    if min_bytes >= s.len() {
        return (s, "");
    }
    let mut cut = min_bytes;
    // نتقدّم 3 بايتات على الأكثر حتى نخرج من بايتات التكملة (10xxxxxx)
    while !s.is_char_boundary(cut) {
        cut += 1;
    }
    s.split_at(cut)
}

fn main() {
    // نص عربي: كل حرف = 2 بايت ("سلام" = 8 بايتات)
    assert_eq!(split_at_ceil_boundary("سلام", 0), ("", "سلام"));
    assert_eq!(split_at_ceil_boundary("سلام", 1), ("س", "لام"));  // وسط 'س' -> يرتفع إلى 2
    assert_eq!(split_at_ceil_boundary("سلام", 3), ("سل", "ام"));  // وسط 'ل' -> يرتفع إلى 4
    assert_eq!(split_at_ceil_boundary("سلام", 4), ("سل", "ام"));  // حدّ دقيق
    assert_eq!(split_at_ceil_boundary("سلام", 8), ("سلام", ""));  // مساوٍ للطول
    assert_eq!(split_at_ceil_boundary("سلام", 10), ("سلام", "")); // يتجاوز الطول

    // إيموجي بـ 4 بايتات: 'ع' (2) + '🦀' (4) + '!' (1) = 7 بايتات
    let emoji = "ع🦀!";
    assert_eq!(split_at_ceil_boundary(emoji, 0), ("", "ع🦀!"));
    assert_eq!(split_at_ceil_boundary(emoji, 2), ("ع", "🦀!"));   // حدّ دقيق
    assert_eq!(split_at_ceil_boundary(emoji, 3), ("ع🦀", "!"));   // وسط الإيموجي -> يرتفع إلى 6
    assert_eq!(split_at_ceil_boundary(emoji, 5), ("ع🦀", "!"));   // آخر بايت تكملة في الإيموجي
    assert_eq!(split_at_ceil_boundary(emoji, 6), ("ع🦀", "!"));   // حدّ دقيق
    assert_eq!(split_at_ceil_boundary(emoji, 7), ("ع🦀!", ""));
    assert_eq!(split_at_ceil_boundary(emoji, 20), ("ع🦀!", ""));

    // سلسلة فارغة
    assert_eq!(split_at_ceil_boundary("", 0), ("", ""));
    assert_eq!(split_at_ceil_boundary("", 5), ("", ""));

    // يطابق ceil_char_boundary القياسية
    let (head, tail) = split_at_ceil_boundary(emoji, 3);
    assert_eq!((head, tail), emoji.split_at(emoji.ceil_char_boundary(3)));
    println!("split_at_ceil_boundary verified: head='{head}' | tail='{tail}'");
}
```

</details>

> **تطبيق عملي:** جرّب فحص `UTF-8` وحجب الأسرار بـ `Cow<'a, str>` في [`examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/) ([`normalize.rs`](../examples/level-01-borrow-lab/src/normalize.rs) و[`parser.rs`](../examples/level-01-borrow-lab/src/parser.rs))، و[`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/)، ومختبر البدء [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/) (`redact_secret_cow`).

---

- فرّق دائمًا بين **البايتات (`len`)** و **قيم Unicode (`chars`)** و **الأحرف المرئية (Graphemes)**؛ فبايتات التكملة `10xxxxxx` هي ما يجعل `is_char_boundary` و `floor_char_boundary` تعمل بزمن `O(1)`.
- على Windows تخزّن Rust النوع `OsStr`/`OsString` بترميز **`WTF-8`** الداخلي لحفظ الـ Unpaired Surrogates بلا فقدان، لذا تعامل مع المسارات عبر `Path`/`OsStr` وتجنب `to_str().unwrap()`.
- لا تثق أبدًا في `base.join(untrusted)` لأن أي مسار مطلق يستبدل `base` صامتًا؛ تحقّق دائمًا عبر `Path::components()`.
- لبناء أخطاء مهيكَلة تعمل مع `?` بلا `unwrap()`، طبّق `Display` للعرض و`std::error::Error` (مع `source()`) للربط المعياري و`From<E>` للتحويل التلقائي.

**المصادر:** [The Rust Programming Language (Ch. 8.2)](https://doc.rust-lang.org/book/ch08-02-strings.html)، [توثيق `std::path::Path::join`](https://doc.rust-lang.org/std/path/struct.Path.html#method.join)، [توثيق `std::ffi::OsStr`](https://doc.rust-lang.org/std/ffi/struct.OsStr.html)، [توثيق `std::error::Error`](https://doc.rust-lang.org/std/error/trait.Error.html)، [مواصفة WTF-8 Encoding](https://simonsapin.github.io/wtf-8/) | **السابق:** [1.5 مدد الصلاحية (`Lifetimes`)](05-lifetimes.md) | **التالي:** [1.7 أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)](07-day-one-tooling-and-debugging.md) | **الدليل:** [دليل المستوى](./README.md)
