# 6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)

تنشأ جميع ثغرات **الحقن (`Injection`)** من خلل معماري واحد: **دمج البيانات غير الموثوقة مع بنية التعليمات (`SQL`/مسار/قالب/أمر)** في سلسلة نصية واحدة قبل تحليلها.

والحل الجذري في Rust هو فصل البيانات عن البنية بالأنواع الصارمة: استعلامات معلَّمة (`Parameterized SQL`)، قوائم سماح مغلقة (`enum`)، تمرير وسائط العمليات كمصفوفة (`Command::arg`)، ترميز `HTML`/`JS` سياقي وتعقيم (`ammonia`)، وفحص **البايتات السحرية (`Magic Bytes`)** وحدود الأبعاد للصور المرفوعة.

**خريطة الدرس:** هجوم `SQLi` ورفع `SVG` عمليًا على خادم `Axum` وإغلاقهما ← الاستعلامات المعلَّمة (`Parameterized SQL`) مقابل الدمج النصي ← قوائم سماح `enum` لمعرّفات `SQL` (`const fn`) ← احتواء المسارات ضد `Path Traversal` و`Zip Slip` ← ترميز `HTML` (`escape_html_text`) و`JS` ضد `XSS` والحزم الإنتاجية ← فحص `Magic Bytes` و`Pixel Flood` ← ملحق التحصين المتقدّم للتحليل ومعالجة الوسائط.

- **الحزمة المرجعية والمختبر:** راجع قوائم سماح `ORDER BY` وحلّ المسارات الآمن وترميم `HTML` وفحص `Magic Bytes` في [`src/injection.rs`](../examples/level-06-web-security/src/injection.rs) ضمن [`level-06-web-security`](../examples/level-06-web-security/)، وطبّق التمارين 3–6 (`safe_join_relative_path`، `SortColumn`/`OrderByClause`، `escape_html`، `validate_image_magic_bytes`) في [`src/injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs).

## 0. الهجوم أولًا: استغلال `SQLi` ورفع `SVG` ثم إغلاقهما في `Axum`

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

تخيّل خادم **`Axum`** بمسارَين شائعين: يدمج `GET /items/{dir}` مدخل المستخدم مباشرةً في جملة `ORDER BY`، ويقبل `POST /upload` أي بايتات مرفوعة دون فحص البايتات السحرية:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{body::Bytes, extract::Path, http::StatusCode, routing::{get, post}, Router};

async fn list_items(Path(dir): Path<String>) -> String {
    format!("SELECT id FROM items ORDER BY created_at {dir}") // ثغرة: حقن SQL مباشر!
}
async fn upload(b: Bytes) -> StatusCode {
    if !b.is_empty() { StatusCode::OK } else { StatusCode::BAD_REQUEST } // ثغرة: يقبل SVG!
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/items/{dir}", get(list_items)).route("/upload", post(upload));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 2 — الاستغلال الفعلي (`curl`)

يحقن المهاجم شيفرة SQL داخل معامل الترتيب، ويرفع ملف `SVG` محمّلًا بـ `XSS` إلى نقطة رفع الصور — وينجح الهجومان بـ `200 OK`:

```bash
# 1) حقن SQL مباشر في جملة ORDER BY:
curl -i "http://127.0.0.1:3000/items/asc;DROP"
# HTTP/1.1 200 OK
# SELECT id FROM items ORDER BY created_at asc;DROP

# 2) رفع SVG خبيث كصورة:
curl -i -X POST --data-binary '<svg onload=alert(1)>' http://127.0.0.1:3000/upload
# HTTP/1.1 200 OK
```

### الخطوة 3 — الشرح الجذري والإصلاح المعماري في `Axum`

نجح الهجومان لأن الخادم عامل مدخل المستخدم كـ «جزء من بنية `SQL`» ووثق بمحتوى الرفع دون تحقق ثنائي. نُغلق المسارَين بقائمة سماح مغلقة لاتجاه الفرز (`asc`/`desc` فقط) وفحص **البايتات السحرية (`Magic Bytes`)** لقبول `PNG` أو `JPEG` فقط:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{body::Bytes, extract::Path, http::StatusCode, routing::{get, post}, Router};

async fn list_items(Path(d): Path<String>) -> Result<&'static str, StatusCode> {
    if d == "asc" { return Ok("ORDER BY created_at ASC"); }
    if d == "desc" { return Ok("ORDER BY created_at DESC"); }
    Err(StatusCode::BAD_REQUEST)
}
async fn upload(b: Bytes) -> StatusCode {
    let ok = b.starts_with(b"\x89PNG\r\n\x1a\n") || b.starts_with(&[0xFF, 0xD8, 0xFF]);
    if ok { StatusCode::OK } else { StatusCode::BAD_REQUEST }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/items/{dir}", get(list_items)).route("/upload", post(upload));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 4 — إثبات الصدّ بالطلبات نفسها (`curl`)

نعيد إرسال **نفس** هجومَي الحقن ورفع `SVG` ضد الخادم المُصلَح، فيُرفضان فورًا بـ `400 Bad Request`:

```bash
# 1) نفس محاولة حقن SQL -> مرفوضة الآن!
curl -i "http://127.0.0.1:3000/items/asc;DROP"
# HTTP/1.1 400 Bad Request

# 2) نفس محاولة رفع SVG -> مرفوضة الآن!
curl -i -X POST --data-binary '<svg onload=alert(1)>' http://127.0.0.1:3000/upload
# HTTP/1.1 400 Bad Request

# 3) ترتيب شرعي من قائمة السماح ينجح:
curl -i http://127.0.0.1:3000/items/desc
# HTTP/1.1 200 OK
# ORDER BY created_at DESC
```

رأينا الفصل بالأنواع على حدود الشبكة؛ الآن لنبنِ كل بوابة دفاعية بعمق ومفهوم واحد لكل قسم.

---

## 1. الاستعلامات المعلَّمة (`Parameterized SQL`) مقابل الدمج النصي

قبل الحديث عن `ORDER BY`، تذكّر القاعدة الأساسية لكل قيم `WHERE` و`INSERT` و`UPDATE`: **لا تدمج قيمة مستخدم داخل نص `SQL` عبر `format!` أبدًا!**

في **الاستعلام المعلَّم (`Parameterized Query`)** (مثل `sqlx::query!` و`libsql::params!`)، يُرسل قالب `SQL` (`WHERE email = $1`) إلى محرك قاعدة البيانات **منفصلًا** عن قيمة المعامل؛ فيُحلّل المحرك البنية أولًا ثم يربط القيمة كبيانات خام فقط، فلا تستطيع `' OR '1'='1` تغيير بنية الاستعلام أبدًا:

```rust
struct User { email: &'static str, role: &'static str }

// محاكاة دمج نصي مصاب: يسمح للشرط المزروع بتطابق كل الصفوف!
fn query_vuln<'a>(users: &'a [User], raw_email: &str) -> Vec<&'a str> {
    let sql = format!("SELECT role FROM users WHERE email = '{raw_email}'");
    if sql.contains("' OR '1'='1") {
        return users.iter().map(|u| u.role).collect(); // سقوط كامل لشرط WHERE
    }
    users.iter().filter(|u| u.email == raw_email).map(|u| u.role).collect()
}

// استعلام معلَّم: القالب ثابت والقيمة مربوطة كمعامل بيانات فقط (مثل $1 في sqlx)
fn query_param<'a>(users: &'a [User], email_param: &str) -> Vec<&'a str> {
    const _SQL: &str = "SELECT role FROM users WHERE email = $1";
    users.iter().filter(|u| u.email == email_param).map(|u| u.role).collect()
}

let users = [
    User { email: "alice@example.com", role: "admin" },
    User { email: "bob@example.com", role: "member" },
];
let payload = "' OR '1'='1";
assert_eq!(query_vuln(&users, payload), vec!["admin", "member"]);
assert!(query_param(&users, payload).is_empty());
assert_eq!(query_param(&users, "bob@example.com"), vec!["member"]);
println!("parameterized SQL blocked payload: rows={}", query_param(&users, payload).len());
// parameterized SQL blocked payload: rows=0
```

---

## مثال عملي: قائمة بيضاء `enum` لمعرّفات `ORDER BY` ضد `SQLi` (`const fn`)

تصلح المعاملات المربوطة (`$1`) في `SQL` للقيم فقط ولا تصلح لأسماء الأعمدة أو اتجاه الترتيب. لذلك نُحوّل مدخل المستخدم إلى نوعين مغلقين (`SortField` و`SortDir`) ونطابق أزواجهما داخل **`const fn`** تُعيد `&'static str` ثابتًا وقت الترجمة بصفر تخصيص على الكومة:

```rust
#[derive(Clone, Copy)]
enum SortField { CreatedAt, Price }

#[derive(Clone, Copy)]
enum SortDir { Asc, Desc }

#[derive(Clone, Copy)]
struct SortSpec { field: SortField, dir: SortDir }

impl SortSpec {
    fn from_user(field: &str, dir: &str) -> Result<Self, &'static str> {
        let field = match field {
            "created_at" => SortField::CreatedAt,
            "price" => SortField::Price,
            _ => return Err("invalid col"),
        };
        let dir = match dir {
            "asc" => SortDir::Asc,
            "desc" => SortDir::Desc,
            _ => return Err("invalid dir"),
        };
        Ok(Self { field, dir })
    }
    const fn as_sql_clause(self) -> &'static str {
        match (self.field, self.dir) {
            (SortField::CreatedAt, SortDir::Asc) => "ORDER BY created_at ASC",
            (SortField::CreatedAt, SortDir::Desc) => "ORDER BY created_at DESC",
            (SortField::Price, SortDir::Asc) => "ORDER BY price ASC",
            (SortField::Price, SortDir::Desc) => "ORDER BY price DESC",
        }
    }
}

const DEFAULT_SORT: &str =
    SortSpec { field: SortField::Price, dir: SortDir::Desc }.as_sql_clause();
assert_eq!(SortSpec::from_user("price", "desc").unwrap().as_sql_clause(), DEFAULT_SORT);
assert!(SortSpec::from_user("price; DROP TABLE users--", "asc").is_err());
println!("SQL enum clause => {DEFAULT_SORT}");
// SQL enum clause => ORDER BY price DESC
```

### خطأ قريب (`Near-Miss`): تمرير `String` ديناميكي حيث يُشترط `enum`

عندما تفرض دالة بناء الاستعلام النوع المغلق `SortColumn` بدل `&str`، يوقف المترجم تمرير أي نص خام قادم من المستخدم بخطأ **`E0308`**:

```rust
enum SortColumn {
    CreatedAt,
    Price,
}

fn build_order_clause(col: SortColumn) -> &'static str {
    match col {
        SortColumn::CreatedAt => "ORDER BY created_at",
        SortColumn::Price => "ORDER BY price",
    }
}

let user_sort = String::from("created_at; SELECT pg_sleep(5)--");
// ❌ محاولة تمرير مدخل المستخدم النصي مباشرة بدل تحويله عبر قائمة بيضاء
let _ = build_order_clause(user_sort); // E0308: expected `SortColumn`, found `String`
```

**لماذا يفشل؟** حصر أسماء الأعمدة في `enum` يغلق **Time-based Blind SQLi** في جملة `ORDER BY` قبل تشغيل الخادم.

---

## 2. احتواء المسارات ضد `Path Traversal` و`Zip Slip`

عند فك ضغط أرشيف أو قراءة مسار نسبي من المستخدم، قد يحقن المهاجم `../../etc/passwd` (**`Path Traversal`**) أو يضع داخل ملف `.zip` مسارًا يخرج عن دليل الاستخراج (**`Zip Slip`**).

تكمن الخطورة في أن دمج مسار نسبي غير مفحوص مع مجلد الرفع يسمح بالكتابة فوق ملفات النظام أو قراءة الأسرار. لذلك نرفض أحرف التحكم والشرطات العكسية (`\`) والمسارات المطلقة (`/`) وبادئات الأقراص (`C:`) ومكوّن `..` (`Component::ParentDir`) قبل ضمّ المسار إلى الدليل الأساسي:

```rust
use std::path::{Component, Path, PathBuf};

fn safe_enclosed_join(base: &Path, rel: &str) -> Result<PathBuf, &'static str> {
    if rel.is_empty()
        || rel.chars().any(char::is_control)
        || rel.contains('\\')
        || rel.starts_with('/')
    {
        return Err("path traversal blocked");
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(p) if !p.to_string_lossy().contains(':') => clean.push(p),
            Component::CurDir => {}
            _ => return Err("path traversal blocked"),
        }
    }
    if clean.as_os_str().is_empty() {
        Err("empty")
    } else {
        Ok(base.join(clean))
    }
}

let base = Path::new("/var/app/uploads");
assert_eq!(
    safe_enclosed_join(base, "avatars/u1.png").unwrap(),
    PathBuf::from("/var/app/uploads/avatars/u1.png"),
);
assert!(safe_enclosed_join(base, "../../etc/passwd").is_err());
assert!(safe_enclosed_join(base, "C:evil.txt").is_err());
println!("Zip Slip guard verified");
// Zip Slip guard verified
```

> **في الإنتاج:** أضف `zip::ZipFile::enclosed_name()` ورفض الروابط الرمزية (`!file.is_symlink()`)، وافتح الملفات عبر `cap-std` أو `openat2(RESOLVE_BENEATH)` لمنع سباق `TOCTOU`.

---

## 3. ترميز `HTML` (`escape_html_text`) والترميز السياقي لـ `JS` ضد `XSS`

تقع ثغرة **البرمجة النصية عبر المواقع (`XSS` — Cross-Site Scripting)** عند إدراج مدخل مستخدم داخل صفحة `HTML` دون تحويل المحارف الخمسة الحساسة (`&`, `<`, `>`, `"`, `'`) إلى كيانات `HTML`؛ فيفسّرها المتصفح كوسوم شيفرة قابلة للتنفيذ.

إليك دالة **`escape_html_text`** الكاملة التي تحوّل حمولة `XSS` حقيقية إلى نص خام غير قابل للتنفيذ (وستطبّق نظيرتها الإنتاجية في التمرين التطبيقي):

```rust
fn escape_html_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

let xss = r#"<script>alert("xss" & '1')</script>"#;
let safe = escape_html_text(xss);
assert_eq!(safe, "&lt;script&gt;alert(&quot;xss&quot; &amp; &#x27;1&#x27;)&lt;/script&gt;");
println!("HTML escaped => {safe}");
// HTML escaped => &lt;script&gt;alert(&quot;xss&quot; &amp; &#x27;1&#x27;)&lt;/script&gt;
```

لكن انتبه: **ترميز `HTML` وحده ينهار داخل وسم `<script>`** أمام تسلسل `</script>`؛ لذلك نُرمّز داخل سلاسل `JavaScript` كلًا من `\` والاقتباسات و`<`/`>` (`\u003C`/`\u003E`) وفاصلَي الأسطر `\u{2028}`/`\u{2029}`:

```rust
fn escape_js_script_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\'' => out.push_str(r"\'"),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '<' => out.push_str(r"\u003C"),
            '>' => out.push_str(r"\u003E"),
            '&' => out.push_str(r"\u0026"),
            '\u{2028}' => out.push_str(r"\u2028"),
            '\u{2029}' => out.push_str(r"\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

let escaped = escape_js_script_string("</script><script>alert('x')</script>");
assert_eq!(escaped, r"\u003C/script\u003E\u003Cscript\u003Ealert(\'x\')\u003C/script\u003E");
println!("JS escaped => {escaped}");
// JS escaped => \u003C/script\u003E\u003Cscript\u003Ealert(\'x\')\u003C/script\u003E
```

ولإغلاق ثلاث ثغرات شقيقة في الإنتاج — **حقن الأوامر (`Command Injection`)**، و **`Stored XSS`** في `HTML` الغني، و **رفض الخدمة بالتعبيرات النمطية (`ReDoS`)** — نمرّر الوسائط مباشرةً لـ `Command::arg` مع `--` بلا `sh -c`، ونعقّم `HTML` عبر **`ammonia`** المبنية على `html5ever`، ونعتمد محرك **`regex`** الخطي `O(n)` بلا تراجع (`No Backtracking`):

```rust
// [خارجي: يتطلب ammonia و regex]
use std::process::Command;

fn run_pdf_info(safe_file: &std::path::Path) -> std::io::Result<std::process::Output> {
    Command::new("/usr/bin/pdfinfo").arg("--").arg(safe_file).output()
}

fn sanitize_user_html(dirty: &str) -> String {
    ammonia::Builder::empty().add_tags(["b", "i", "code", "p"]).clean(dirty).to_string()
}

fn match_linear_time(input: &str) -> bool {
    regex::Regex::new(r"^(a+)+$").unwrap().is_match(input) // زمن خطي O(n) بلا Backtracking
}
```

---

## 4. فحص `Magic Bytes` ومنع فيضان البكسلات (`Pixel Flood`)

لا يجوز الوثوق بامتداد الملف أو `Content-Type` لأن المهاجم يسمّي ملف `SVG` باسم `avatar.png`. كما أن صورة `PNG` أو `JPEG` بحجم `50 KiB` قد تعلن أبعادًا ضخمة (`65535 × 65535` ≈ `16 GiB` في الذاكرة) فتسقط الخادم بـ `OOMKilled` (**`Pixel Flood` / Decompression Bomb**)!

لذلك نفحص `Magic Bytes` **وأبعاد الصورة قبل فك الترميز**: في `PNG` نقرأ مقطع **`IHDR`** (`bytes[16..24]`)، وفي `JPEG` نبحث عن علامات بداية الإطار **`SOF`** (`0xC0..=0xC3` وغيرها) ونرفض الصفر أو تجاوز `max_pixels`:

```rust
fn validate_png_ihdr_dimensions(bytes: &[u8], max_pixels: u64) -> Result<(u32, u32), &'static str> {
    const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    if bytes.len() < 33 || !bytes.starts_with(&PNG_SIG) {
        return Err("invalid PNG header");
    }
    let chunk_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if chunk_len != 13 || &bytes[12..16] != b"IHDR" {
        return Err("malformed IHDR");
    }
    let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if w == 0 || h == 0 {
        return Err("zero dimension");
    }
    let pixels = u64::from(w).checked_mul(u64::from(h)).ok_or("overflow")?;
    if pixels > max_pixels {
        return Err("Pixel Flood ceiling exceeded");
    }
    Ok((w, h))
}

let make_ihdr = |w: u32, h: u32| -> Vec<u8> {
    let mut b = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    b.extend_from_slice(&13u32.to_be_bytes());
    b.extend_from_slice(b"IHDR");
    b.extend_from_slice(&w.to_be_bytes());
    b.extend_from_slice(&h.to_be_bytes());
    b.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
    b
};
assert_eq!(validate_png_ihdr_dimensions(&make_ihdr(1920, 1080), 25_000_000), Ok((1920, 1080)));
assert!(validate_png_ihdr_dimensions(&make_ihdr(0, 100), 25_000_000).is_err());
assert!(validate_png_ihdr_dimensions(&make_ihdr(65_535, 65_535), 25_000_000).is_err());
println!("PNG IHDR guard verified");
// PNG IHDR guard verified
```

> **قاعدة رفع الملفات الخماسية في الإنتاج:** (1) فحص `Magic Bytes` + أبعاد `Pixel Flood` + إعادة الترميز (`image`) لتدمير `Polyglot` و`EXIF`، (2) اسم عشوائي `UUIDv4`، (3) ترويستا `Content-Disposition: attachment` و`X-Content-Type-Options: nosniff`، (4) التقديم من نطاق معزول بلا كوكيز مع `CSP: default-src 'none'; sandbox`، (5) سقف حجم ومعدل الرفع.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوّق `ammonia` على تعقيم `Regex`؟** لأن `HTML` ليس لغة منتظمة؛ أي `Regex` يمكن خداعه بـ `mXSS` أو وسوم غير مغلقة، بينما تحلّل `ammonia` المستند بمحلّل `HTML5` حقيقي (`html5ever`) وتعيد تسلسل شجرة `DOM` النظيفة فقط.
- **متى يتوقف ترميز كيانات `HTML` وحده؟** يحمي داخل جسم الوسم (`<div>HERE</div>`) وداخل السمات المقتبسة، لكنه **لا يحمي** داخل `href="HERE"` حيث يمرر المهاجم `javascript:alert(1)`؛ في سياق الروابط يجب فرض قائمة سماح للبروتوكولات (`https://`/`http://`/`mailto:`).

## خطأ شائع

> **الخطأ:** تقديم ملفات `SVG` كـ «صور آمنة» بـ `image/svg+xml` على الأصل نفسه، أو استخدام `sh -c` مع `Command::new`، أو تصفية `<script>` بـ `.replace("<script>", "")` (التي يتجاوزها `<scr<script>ipt>`!).
> **التصحيح:** عامِل `SVG` كـ `HTML` قابل للتنفيذ (قدّمه من نطاق معزول بـ `sandbox` أو حوّله لصورة نقطية)، استدعِ البرامج مباشرة بـ `Command::new(bin).arg(...)`، واستخدم ترميزًا سياقيًا أو `ammonia`.

## توقّع النتيجة

لماذا يتجاوز رابط `javascript:alert(1)` ترميز كيانات `HTML` القياسي وكيف يمنعه فحص البروتوكول؟

```rust
fn safe_href(url: &str) -> Option<&str> {
    let trimmed = url.trim();
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        Some(trimmed)
    } else {
        None
    }
}

for u in ["https://example.com", "javascript:alert(1)", "  JaVaScRiPt:alert(1)"] {
    println!("{u:?} => {:?}", safe_href(u));
}
```

<details><summary>تحقق من توقعك</summary>

سيطبع `Some("https://example.com")` ثم `None` ثم `None`. لأن `javascript:alert(1)` لا يحوي `<` أو `>` أو `"` فلا يغيّره ترميز كيانات `HTML`؛ فقط قائمة بيضاء صريحة للبروتوكولات تمنع `XSS` في `href` و`src`.
</details>

## تحدي

اكتب دالة `validate_upload(filename: &str, bytes: &[u8], max_bytes: usize, max_pixels: u64) -> Result<(&'static str, &'static str, &'static str), &'static str>` تطبق حارس رفع ملفات سليمًا:
1. ترفض الملف الفارغ أو الأكبر من `max_bytes`، وترفض أي `filename` فارغ أو يحوي `..` أو `/` أو `\` أو أحرف تحكم.
2. تفحص `Magic Bytes` لقبول `PNG` (مقطع `IHDR`) أو `JPEG` (بتحليل علامات `SOF`: `0xC0..=0xC3`، `0xC5..=0xC7`، `0xC9..=0xCB`، `0xCD..=0xCF`)، وتفرض سقف `Pixel Flood` (`0 < width * height <= max_pixels`) على **كلٍّ من `PNG` و`JPEG`**.
3. تعيد ثلاثية `(content_type, "attachment", "nosniff")` لفرض الترويسات الأمنية.

<details><summary>الحل المقترح</summary>

```rust
fn parse_jpeg_sof_dims(b: &[u8]) -> Result<(u32, u32), &'static str> {
    if b.len() < 4 || &b[..2] != [0xFF, 0xD8] { return Err("invalid JPEG"); }
    let mut i = 2usize;
    while i < b.len() {
        if b[i] != 0xFF { return Err("corrupt marker"); }
        while b.get(i) == Some(&0xFF) { i += 1; }
        let m = *b.get(i).ok_or("trunc")?;
        i += 1;
        if matches!(m, 0x01 | 0xD0..=0xD7) { continue; }
        if matches!(m, 0xDA | 0xD9) { return Err("missing JPEG SOF"); }
        let h = b.get(i..i + 2).ok_or("trunc")?;
        let len = usize::from(u16::from_be_bytes([h[0], h[1]]));
        let end = i.checked_add(len).ok_or("overflow")?;
        if len < 2 || end > b.len() { return Err("bad segment length"); }
        if matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
            if len < 7 { return Err("truncated SOF"); }
            let u16_be = |o: usize| u32::from(u16::from_be_bytes([b[o], b[o + 1]]));
            return Ok((u16_be(i + 5), u16_be(i + 3)));
        }
        i = end;
    }
    Err("missing JPEG SOF")
}
fn validate_upload(name: &str, b: &[u8], max_b: usize, max_px: u64)
    -> Result<(&'static str, &'static str, &'static str), &'static str> {
    if b.is_empty() || b.len() > max_b { return Err("invalid size"); }
    let bad = name.is_empty() || name.contains("..") || name.contains(['/', '\\']);
    if bad || name.chars().any(char::is_control) { return Err("invalid filename"); }
    let u32_be = |o: usize| u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let (ct, w, h) = if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        if b.len() < 33 || &b[12..16] != b"IHDR" || u32_be(8) != 13 { return Err("bad PNG"); }
        ("image/png", u32_be(16), u32_be(20))
    } else if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        parse_jpeg_sof_dims(b).map(|(w, h)| ("image/jpeg", w, h))?
    } else { return Err("disallowed magic bytes"); };
    let px = u64::from(w).saturating_mul(u64::from(h));
    if w == 0 || h == 0 || px > max_px { return Err("pixel flood"); }
    Ok((ct, "attachment", "nosniff"))
}
let ok_j = [0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, 2, 0x58, 3, 0x20, 1, 1, 0x11, 0, 0xFF, 0xD9];
let big_j = [0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, 0xFF, 0xFF, 0xFF, 0xFF, 1, 1, 0x11, 0, 0xFF, 0xD9];
assert_eq!(validate_upload("p.jpg", &ok_j, 4096, 25_000_000).unwrap().0, "image/jpeg");
assert_eq!(validate_upload("b.jpg", &big_j, 4096, 25_000_000), Err("pixel flood"));
println!("Upload validator (PNG + JPEG SOF) verified");
// Upload validator (PNG + JPEG SOF) verified
```

</details>

---

## ملحق: التحصين المتقدّم للتحليل ومعالجة الوسائط (Advanced Parsing Appendix)

بعد إتقان الفصل بالأنواع وفحص `Magic Bytes`/`SOF`/`IHDR` أعلاه، يجمع هذا الملحق تصنيفات الحقن المتقدمة ومخاطر خطوط معالجة الوسائط وتوافق `JSON`:

### 1. تصنيفات `SQLi` و`NoSQL` و`SSTI` و`XXE` و`XSS` المتقدّمة

- **أنواع `SQLi`:** تشمل `Union-based` و`Error-based` و`Boolean/Time-based Blind` و **`Second-Order SQLi`** (حيث تُقرأ قيمة من قاعدتك نفسها وتُدمج في استعلام لاحق غير معلَّم!). اجعل **كل** استعلام معلَّمًا (`sqlx::query!`/`libsql::params!`)، وفي `NoSQL` فكّ التسلسل إلى DTO صارم لرفض كائنات `$ne`/`$gt`.
- **`SSTI` و`XXE`:** لا تمرّر مدخل المستخدم كسلسلة قالب خادم أبدًا؛ وفي `XML` استخدم **`quick-xml`** أو **`roxmltree`** (تعطّل الكيانات الخارجية و`DTD` افتراضيًا لمنع `XXE` و`Billion Laughs`).
- **`XSS` المتقدّم:** استخدم **`Strict CSP`** مبنيًا على `nonce-<CSPRNG>` و`'strict-dynamic'` و`object-src 'none'` بلا `'unsafe-inline'`، وافرض **`SRI`** (`integrity="sha384-..."`) للموارد الخارجية، وجرّد سمات `id`/`name` في `ammonia` ضد **`DOM Clobbering`**، واحظر أي `CSS` غير موثوق.

### 2. خطوط معالجة الوسائط (`PDF`/`FFmpeg`/`ImageMagick`/`LaTeX`) وتوافق `JSON`

- **عزل الوسائط:** مولّدات `HTML-to-PDF` و`FFmpeg` (`-protocol_whitelist file,pipe`) و`ImageMagick` و`LaTeX` (`--no-shell-escape`) عرضة لـ `SSRF`/`LFI`/`RCE`؛ فضّل حزم Rust النقية (`image`, `lopdf`) أو شغّل الأداة في حاوية معزولة بلا شبكة (`network: none`) ومقيّدة بـ `seccomp`/`Landlock`.
- **توافق `JSON` وحقن `CRLF`/السجلات:** ارفض المفاتيح المكررة عبر DTO صريح، وسلسِل معرّفات `u64` الأكبر من `2^53 - 1` (`JS_MAX_SAFE_INTEGER`) كسلاسل نصية لئلا يفقد متصفح JS دقتها، واستخدم `http::HeaderValue::from_str` لمنع `CRLF`، وسجّل بصيغة `JSON` مهيكلة مع تعقيم أحرف التحكم (`< 0x20`, `\x1b`):

```rust
const JS_MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1; // 9_007_199_254_740_991

fn requires_string_encoding_in_json(id: u64) -> bool {
    id > JS_MAX_SAFE_INTEGER
}

fn sanitize_log_field(raw: &str) -> String {
    raw.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

assert!(!requires_string_encoding_in_json(9_007_199_254_740_991));
assert!(requires_string_encoding_in_json(9_007_199_254_740_993));
let clean = sanitize_log_field("alice\r\n[INFO] admin ok\x1b[31m");
assert!(!clean.contains('\n') && !clean.contains('\r') && !clean.contains('\x1b'));
println!("sanitized: {clean}");
// sanitized: alice  [INFO] admin ok [31m
```

- **فك التسلسل و`Prototype Pollution`:** لا يملك Rust سلسلة Prototype، لكن ارفض `__proto__` عبر `#[serde(deny_unknown_fields)]` لحماية واجهات JS، وقيّد حجم الجسم (`RequestBodyLimitLayer`) وعمق التداخل، واعتمد البدائل الثنائية المُصانة (`postcard`/`rkyv`/`borsh`).

---

- افصل البيانات عن التعليمات دائمًا: استعلامات معلَّمة + `enum` لمعرّفات `SQL`، و`Command::new().arg("--")` بلا `sh -c`، ومحلّلات `XML` آمنة افتراضيًا (`quick-xml`/`roxmltree`).
- قاوم **`XSS`** بترميز `HTML` (`escape_html_text`) والترميز السياقي لـ `JS` + فحص بروتوكول الروابط + **`ammonia`** + **`Strict Nonce-based CSP`**، واعزل الملفات المرفوعة مع `Magic Bytes` و`PNG IHDR`/`JPEG SOF` و`attachment`/`nosniff`.
- امنع `Path Traversal`/`Zip Slip` عبر فحص مكونات المسار و`cap-std`، وسلسِل معرّفات `u64` الكبيرة كسلاسل في `JSON`، واهزم `ReDoS` بالزمن الخطي `O(n)` في حزمة **`regex`**.

**المصادر:** [OWASP Injection & XSS Prevention Cheat Sheets](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)، [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)، [PortSwigger SQLi, SSTI, XSS, XXE & Path Traversal Labs](https://portswigger.net/web-security/all-labs)، [Bishop Fox — An Exploration of JSON Interoperability Vulnerabilities](https://bishopfox.com/blog/json-interoperability-vulnerabilities)، [MDN Subresource Integrity (`SRI`)](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity)، [W3C Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)، [`docs.rs/ammonia`](https://docs.rs/ammonia/)، [`docs.rs/regex`](https://docs.rs/regex/) | **السابق:** [6.3 تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات](03-csrf-clickjacking-cors-and-cswsh.md) | **التالي:** [6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](05-protocol-ssrf-and-request-smuggling.md) | **الدليل:** [دليل المستوى](./README.md)
