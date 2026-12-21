# 1.6 السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)

كل `String` و `&str` في Rust مضمونة أن تكون **UTF-8 صالحة** (حيث يأخذ الحرف بين 1 و4 بايتات)، بينما أسماء الملفات ومتغيرات البيئة في نظام التشغيل قد تحوي بايتات غير صالحة كـ UTF-8؛ لذلك تفصل Rust بين **النص المضمون (`String`/`&str`)** و**سلاسل النظام (`OsString`/`&OsStr`)** و**المسارات (`PathBuf`/`&Path`)** لمنع انهيارات التحويل الخفية.

## مثال عملي

```rust
use std::path::{Path, PathBuf};

fn inspect_text(s: &str) {
    // في UTF-8: الحرف العربي "ع" = 2 بايت، والإيموجي "🦀" = 4 بايتات
    println!("bytes={} | chars={}", s.len(), s.chars().count());
    // تقسيم آمن عند حدود الحروف عبر char_indices بدل الفهرسة العشوائية بالبايت
    for (byte_idx, ch) in s.char_indices() {
        println!("  byte[{byte_idx}] => '{ch}'");
    }
}

fn config_path(base: &Path, name: &str) -> PathBuf {
    // join يضيف فاصل النظام الصحيح (/ على Unix و \ على Windows) دون افتراض UTF-8
    base.join("config").join(name)
}

fn main() {
    inspect_text("ع🦀");
    let path = config_path(Path::new("/etc/app"), "settings.toml");
    // display() آمن للطباعة دائمًا (يستبدل البايتات غير الصالحة بـ U+FFFD دون panic)
    println!("path={} | ext={:?}", path.display(), path.extension());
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

## مقارنة: وحدات النص وأنواع سلاسل النظام

| النوع / العرض | ماذا يمثّل؟ | التكلفة | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **`.bytes()` / `&[u8]`** | بايتات خام (`u8`) | `O(1)` للفهرسة | البروتوكولات الثنائية وفحص ASCII (`is_ascii()`) |
| **`.chars()`** | قيم Unicode القياسية (`char` = 4 بايتات) | `O(n)` للوصول بالترتيب | معالجة الأحرف الفردية غير المركّبة |
| **Grapheme Clusters** (حزمة `unicode-segmentation`) | ما يراه الإنسان حرفًا واحدًا (مثل حرف + تشكيل أو علم `🇸🇦`) | `O(n)` | عدّ الأحرف الظاهرة للمستخدم أو اقتطاع النصوص في الواجهات |
| **`OsString` / `&OsStr`** | سلسلة بترميز نظام التشغيل الخام | بدون نسخ عند الاستعارة | وسيطات `std::env::args_os()` ومتغيرات البيئة |
| **`PathBuf` / `&Path`** | غلاف دلالي فوق `OsString`/`OsStr` للمسارات | Zero-cost wrapper | كل عمليات الملفات (`join`, `parent`, `extension`) |

## نماذج المسارات وأنظمة الملفات عبر الأنظمة

التعامل الساذج مع المسارات عبر `String` مثل `format!("{dir}/{file}")` ينكسر بين الأنظمة لاختلاف الترميز والفاصل وحساسية الأحرف؛ لذلك يوفّر Rust تجريد `Path`/`OsStr`.

| النموذج | الترميز والفاصل | حساسية حالة الأحرف | لماذا ينكسر التلاعب الساذج بـ `String`؟ |
| --- | --- | --- | --- |
| **Linux / POSIX** (`ext4`, `xfs`) | بايتات خام (أي بايت عدا `0x00` و `/`) والفاصل **`/`** | **حساس** (`App` ≠ `app`) | قد يحوي اسم الملف بايتات غير صالحة كـ UTF-8 فتنهار `to_str().unwrap()` |
| **Windows** (`NTFS`) | ترميز **UTF-16** (WTF-16) والفاصل **`\`** مع حرف القرص (`C:\`) | **غير حساس** افتراضيًا (`App` == `app`) | دمج `/` يدويًا أو تجاهل البادئات (`C:\`) وبدائل UTF-16 غير المقترنة يفسد المسار |
| **تجريد Rust (`Path` / `OsStr`)** | يحتفظ ببايتات/ترميز النظام الخام دون نسخ أو تحويل خساري | يلتزم بسلوك نظام التشغيل المضيف | `Path::join` يختار فاصل النظام تلقائيًا ويفحص المكونات دون افتراض UTF-8 |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار اقتطاع الشرائح `&s[0..1]` على النص العربي؟** لأن `&s[start..end]` يعمل **بالبايتات** ويستدعي `panic!` وقت التشغيل إذا وقع الحد في منتصف حرف UTF-8. استخدم `s.get(0..1)` (تعيد `Option`) أو `s.is_char_boundary(i)`.
- **متى لا تكفي `.chars()`؟** الحرف العربي المشكَّل مثل `"مَ"` يتكون من قيمتَي `char` (`'م'` + الفتحة `'َ'`)، وإيموجي الأعلام يتكون من قيمتين أيضًا؛ إذا قطعت على `chars()` فقد تفصل التشكيل عن الحرف — هنا نحتاج **Grapheme Clusters**.

## خطأ شائع

> **الخطأ:** تحويل المسار إلى `&str` عبر `path.to_str().unwrap()` لتمريره أو طباعته.
> **التصحيح:** على Linux/Windows قد يحتوي اسم الملف على تسلسل غير صالح كـ UTF-8 (بايتات خام على Linux أو ترميز WTF-16 غير مقترن على Windows، بينما يفرض APFS/HFS+ على macOS ترميز UTF-8 صالحًا) فتنهار `.unwrap()` بـ `panic!`. استخدم `path.display()` للطباعة، و`&Path`/`&OsStr` للتمرير، و`to_string_lossy()` عند الحاجة لنص عرض آمن.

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
لأن `'م'` يأخذ بايتين والفتحة `'َ'` تأخذ بايتين (المجموع 4 بايتات وقيمتا `char`)، والحد `1` يقع في منتصف حرف `'م'`، لذا أعادت `s.get(0..1)` القيمة **`None`** بأمان بدل `panic!`.

</details>

## تحدي

اكتب دالة `safe_prefix(s: &str, max_bytes: usize) -> &str` تقتطع أطول بادئة من `s` لا يتجاوز طولها بالبايتات `max_bytes` **دون التسبب بأي `panic!`** (باستخدام `floor_char_boundary` أو البحث العكسي بـ `is_char_boundary`)، واختبرها مع `"سلام"` وحدود `3` و `4` و `10`.

<details>
<summary>الحل المقترح</summary>

```rust
fn safe_prefix(s: &str, max_bytes: usize) -> &str {
    if max_bytes >= s.len() {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn main() {
    assert_eq!(safe_prefix("سلام", 3), "س");   // 2 بايت (البايت 3 داخل حرف 'ل')
    assert_eq!(safe_prefix("سلام", 4), "سل");  // 4 بايتات
    assert_eq!(safe_prefix("سلام", 10), "سلام");
    println!("safe_prefix verified: '{}'", safe_prefix("سلام", 3));
}
```

</details>

---

- فرّق دائمًا بين **البايتات (`len`)** و**قيم Unicode (`chars`)** و**الأحرف المرئية (Graphemes)**.
- لا تقتطع `&str` عشوائيًا بـ `&s[..n]`؛ استخدم `.get(..n)` أو تحقق بـ `is_char_boundary(n)`.
- تعامل مع المسارات عبر `Path`/`PathBuf` و `OsStr`/`OsString` وتجنب `path.to_str().unwrap()`.

**المصادر:** [The Rust Programming Language (Ch. 8.2)](https://doc.rust-lang.org/book/ch08-02-strings.html)، توثيق [`std::path`](https://doc.rust-lang.org/std/path/index.html) و [`std::ffi::OsStr`](https://doc.rust-lang.org/std/ffi/struct.OsStr.html) | **التالي:** [1.7 أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)](07-day-one-tooling-and-debugging.md)
