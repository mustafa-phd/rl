# 6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)

تنشأ جميع ثغرات **الحقن (`Injection`)** من خلل معماري واحد: **دمج البيانات غير الموثوقة مع بنية التعليمات (`SQL` أو مسار ملف أو قالب أو أمر نظام)** في سلسلة نصية واحدة قبل تحليلها.

والحل الجذري في Rust هو فصل البيانات عن البنية بالأنواع الصارمة: استعلامات معلَّمة (`Parameterized SQL`)، وقوائم سماح مغلقة (`enum`)، وتمرير وسائط العمليات كمصفوفة (`Command::arg`)، وترميز سياقي وتعقيم (`ammonia`)، وفحص **البايتات السحرية (`Magic Bytes`)** وحدود الأبعاد للصور المرفوعة.

**خريطة الدرس:** هجوم `SQLi` ورفع `SVG` عمليًا في `Axum` ← الاستعلامات المعلَّمة (`libsql`) ← قوائم سماح `enum` لـ `ORDER BY` ← احتواء المسارات (`Path Traversal` و`Zip Slip`) ← ترميز `HTML` (`XSS`) ← ترميز سلاسل `JavaScript` ← منع حقن الأوامر و`ammonia` و`ReDoS` ← فحص `Magic Bytes` و`PNG IHDR` و`JPEG SOF` ← ملحق التحصين المتقدّم.

- **الحزمة المرجعية والمختبر:** راجع قوائم سماح `ORDER BY` وحلّ المسارات الآمن وترميز `HTML` وفحص `Magic Bytes` في [`src/injection.rs`](../examples/level-06-web-security/src/injection.rs) ضمن [`level-06-web-security`](../examples/level-06-web-security/)، وطبّق التمارين 3–6 (`safe_join_relative_path`، `SortColumn`/`OrderByClause`، `escape_html`، `validate_image_magic_bytes`) في [`src/injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs).

## 0. الهجوم أولًا: استغلال `SQLi` ورفع `SVG` ثم إغلاقهما في `Axum`

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

تخيّل خادم **`Axum`** بمسارَين شائعين: يدمج `GET /items/{dir}` مدخل المستخدم مباشرةً في جملة `ORDER BY`، ويقبل `POST /upload` أي بايتات مرفوعة دون فحص البايتات السحرية:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, body::Bytes, extract::Path, http::StatusCode, routing::{get, post}};
async fn list_items(Path(dir): Path<String>) -> String {
    format!("SELECT id FROM items ORDER BY created_at {dir}") // ثغرة: حقن SQL مباشر!
}
async fn upload(body: Bytes) -> StatusCode {
    if !body.is_empty() { StatusCode::OK } else { StatusCode::BAD_REQUEST } // ثغرة: يقبل SVG!
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/items/{dir}", get(list_items)).route("/upload", post(upload));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 2 — الاستغلال الفعلي (`curl`)

يحقن المهاجم شيفرة `SQL` داخل معامل الترتيب، ويرفع ملف `SVG` محمّلًا بـ **البرمجة النصية عبر المواقع (`XSS` — Cross-Site Scripting)** إلى نقطة رفع الصور — وينجح الهجومان بـ `200 OK`:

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

نجح الهجومان لأن الخادم عامل مدخل المستخدم كجزء من بنية `SQL` ووثق بمحتوى الرفع دون تحقق ثنائي. نُغلق المسارَين بقائمة سماح مغلقة لاتجاه الفرز (`asc`/`desc` فقط) وفحص **البايتات السحرية (`Magic Bytes`)** لقبول `PNG` أو `JPEG` فقط:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{
    Router,
    body::Bytes,
    extract::Path,
    http::StatusCode,
    routing::{get, post},
};
async fn list_items(Path(dir): Path<String>) -> Result<&'static str, StatusCode> {
    match dir.as_str() {
        "asc" => Ok("ORDER BY created_at ASC"),
        "desc" => Ok("ORDER BY created_at DESC"),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}
async fn upload(body: Bytes) -> StatusCode {
    let is_image =
        body.starts_with(b"\x89PNG\r\n\x1a\n") || body.starts_with(&[0xFF, 0xD8, 0xFF]);
    if is_image { StatusCode::OK } else { StatusCode::BAD_REQUEST }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app =
        Router::new().route("/items/{dir}", get(list_items)).route("/upload", post(upload));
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

## مثال عملي: الاستعلامات المعلَّمة (`Parameterized SQL`) عبر `libsql`

تقع ثغرة **حقن قواعد البيانات (`SQLi` — SQL Injection)** عندما ندمج قيمة مستخدم داخل نص `SQL` عبر `format!`. والقاعدة الصارمة لكل قيم `WHERE` و`INSERT` و`UPDATE` هي إرسال قالب الاستعلام منفصلًا عن القيم عبر معاملات مربوطة (`?1` في **`libsql`** و`libsql::params!`).

**التشبيه:** الاستعلام المعلَّم يشبه نموذج طلب ورقي مطبوع مسبقًا وفيه خانة مغلقة للاسم؛ حتى لو كتب الشخص داخل الخانة عبارة «اصرف لي مليون دينار»، يقرؤها الموظف كاسم فقط لا كتعليمة. **حدّ التشبيه:** المعاملات تحمي القيم فقط، ولا تصلح لأسماء الأعمدة أو الجداول (التي تحتاج `enum` في القسم التالي).

إليك مثالًا حقيقيًا باستخدام **`libsql`** يربط حمولة الحقن `' OR '1'='1` كمعامل بيانات خام في `?1` فلا تُعيد أي صفوف:

```rust
// [خارجي: يتطلب libsql = "0.9" و tokio = { version = "1", features = ["full"] }]
use libsql::{Builder, params};
async fn find_role_by_email(
    conn: &libsql::Connection,
    raw_email: &str,
) -> libsql::Result<Option<String>> {
    let mut rows =
        conn.query("SELECT role FROM users WHERE email = ?1", params![raw_email]).await?;
    Ok(match rows.next().await? {
        Some(row) => Some(row.get::<String>(0)?),
        None => None,
    })
}
#[tokio::main]
async fn main() -> libsql::Result<()> {
    let conn = Builder::new_local(":memory:").build().await?.connect()?;
    conn.execute("CREATE TABLE users (email TEXT, role TEXT)", ()).await?;
    conn.execute("INSERT INTO users VALUES (?1, ?2)", params!["bob@example.com", "member"])
        .await?;
    assert_eq!(find_role_by_email(&conn, "' OR '1'='1").await?, None);
    assert_eq!(find_role_by_email(&conn, "bob@example.com").await?, Some("member".into()));
    Ok(())
}
```

**تتبّع السطور:** يترجم محرك `libsql` عبارة `SELECT role FROM users WHERE email = ?1` أولًا، ثم يمرّر `' OR '1'='1` عبر `libsql::params!` كسلسلة نصية حرفية؛ فلا يجد بريدًا بهذا النص ويُعيد `None`.

---

## 2. قائمة سماح `enum` لمعرّفات `ORDER BY` ضد `SQLi` (`const fn`)

تصلح المعاملات المربوطة (`?1`) للقيم فقط ولا تصلح لأسماء الأعمدة أو اتجاه الترتيب. لذلك نُحوّل مدخل المستخدم إلى نوعين مغلقين (`SortField` و`SortDir`) ونطابق أزواجهما داخل **`const fn`** تُعيد `&'static str` ثابتًا وقت الترجمة بصفر تخصيص على الكومة.

**التشبيه:** قائمة السماح `enum` تشبه قائمة أزرار محدودة في آلة بيع؛ لا يمكنك كتابة أمر جديد على الورق، بل تختار من الأزرار المصمَّمة مسبقًا فقط. **حدّ التشبيه:** كل عمود جديد يُضاف إلى الواجهة يتطلب توسيع الـ `enum` وإعادة الترجمة.

أولًا، نعرّف النوع المغلق ودالة `as_sql_clause` الثابتة وقت الترجمة (`const fn`):

```rust
#[derive(Clone, Copy)]
enum SortField {
    CreatedAt,
    Price,
}
#[derive(Clone, Copy)]
enum SortDir {
    Asc,
    Desc,
}
#[derive(Clone, Copy)]
struct SortSpec {
    field: SortField,
    dir: SortDir,
}
impl SortSpec {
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
assert_eq!(
    (
        DEFAULT_SORT,
        SortSpec { field: SortField::CreatedAt, dir: SortDir::Asc }.as_sql_clause()
    ),
    ("ORDER BY price DESC", "ORDER BY created_at ASC")
);
```

**تتبّع السطور:** تُقيَّم `DEFAULT_SORT` أثناء الترجمة نفسها بفضل `const fn` وتُعيد نصًا ثابتًا (`&'static str`) لا يلامس مدخل المستخدم أبدًا.

ثانيًا، نربط مدخل المستخدم النصي بدالة تحويل صارمة ترفض أي قيمة خارج القائمة المغلقة:

```rust
fn parse_order_clause(field: &str, dir: &str) -> Result<&'static str, &'static str> {
    match (field, dir) {
        ("created_at", "asc") => Ok("ORDER BY created_at ASC"),
        ("created_at", "desc") => Ok("ORDER BY created_at DESC"),
        ("price", "asc") => Ok("ORDER BY price ASC"),
        ("price", "desc") => Ok("ORDER BY price DESC"),
        _ => Err("invalid sort column or direction"),
    }
}
assert_eq!(parse_order_clause("price", "desc"), Ok("ORDER BY price DESC"));
assert!(parse_order_clause("price; DROP TABLE users--", "asc").is_err());
```

**تتبّع السطور:** أي محاولة حقن مثل `price; DROP TABLE users--` تسقط في الذراع `_` وتُرفض قبل الوصول إلى قاعدة البيانات.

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

**لماذا يفشل؟** حصر أسماء الأعمدة في `enum` يغلق حقن `SQL` الأعمى بالوقت (**`Time-based Blind SQLi`**) في جملة `ORDER BY` قبل تشغيل الخادم.

---

## 3. احتواء المسارات ضد `Path Traversal` و`Zip Slip`

عند فك ضغط أرشيف أو قراءة مسار نسبي من المستخدم، قد يحقن المهاجم `../../etc/passwd` (**اجتياز المسار `Path Traversal`**) أو يضع داخل ملف `.zip` مسارًا يخرج عن دليل الاستخراج (**انزلاق الأرشيف `Zip Slip`**).

**التشبيه:** حارس المسار يشبه حارس مستودع يفتح كل صندوق قبل إدخاله للتأكد أنه لا يحمل عنوان «ارجع للخلف `..` واذهب إلى خزنة المدير». **حدّ التشبيه:** فحص النص يحمي قبل الفتح، أما ضد الروابط الرمزية وسباق `TOCTOU` فنعتمد في الإنتاج على `cap-std` أو `openat2(RESOLVE_BENEATH)`.

نرفض أحرف التحكم والشرطات العكسية (`\`) والمسارات المطلقة (`/`) وبادئات الأقراص (`C:`) ومكوّن `..` (`Component::ParentDir`) قبل ضمّ المسار:

```rust
use std::path::{Component, Path, PathBuf};
fn safe_enclosed_join(base: &Path, rel: &str) -> Result<PathBuf, &'static str> {
    if rel.is_empty()
        || rel.chars().any(char::is_control)
        || rel.contains('\\')
        || rel.starts_with('/')
    {
        return Err("blocked");
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(p) if !p.to_string_lossy().contains(':') => clean.push(p),
            Component::CurDir => {}
            _ => return Err("path traversal blocked"),
        }
    }
    (!clean.as_os_str().is_empty()).then(|| base.join(clean)).ok_or("empty")
}
assert_eq!(safe_enclosed_join(Path::new("/u"), "a/1.png"), Ok(PathBuf::from("/u/a/1.png")));
assert!(
    safe_enclosed_join(Path::new("/u"), "../../etc/passwd").is_err()
        && safe_enclosed_join(Path::new("/u"), "C:x").is_err()
);
```

**تتبّع السطور:** تقبل الدالة `Component::Normal` فقط (بشرط خلوّه من `:`)، وتتجاهل `.`، وترفض `..` والجذر والبادئات، فتبقى النتيجة محصورة داخل `base`.

> **في الإنتاج:** أضف `zip::ZipFile::enclosed_name()` ورفض الروابط الرمزية (`!file.is_symlink()`)، وافتح الملفات عبر `cap-std` أو `openat2(RESOLVE_BENEATH)`.

---

## 4. ترميز `HTML` (`escape_html_text`) ضد `XSS`

تقع ثغرة **البرمجة النصية عبر المواقع (`XSS`)** عند إدراج مدخل مستخدم داخل صفحة `HTML` دون تحويل المحارف الخمسة الحساسة (`&`, `<`, `>`, `"`, `'`) إلى كيانات `HTML`؛ فيفسّرها المتصفح كوسوم شيفرة قابلة للتنفيذ.

**التشبيه:** ترميز كيانات `HTML` يشبه وضع علامات تنصيص حول كلام شاهد في محضر رسمي؛ فيظهر النص كما هو للقارئ دون أن يُنفَّذ كأمر للمتصفح. **حدّ التشبيه:** يحمي داخل جسم الوسوم والسمات المقتبسة، لكنه لا يحمي داخل `<script>` ولا داخل `href="javascript:..."`.

إليك دالة **`escape_html_text`** التي تحوّل حمولة `XSS` حقيقية إلى نص خام غير قابل للتنفيذ:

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
assert_eq!(
    escape_html_text(r#"<script>alert("x" & '1')</script>"#),
    "&lt;script&gt;alert(&quot;x&quot; &amp; &#x27;1&#x27;)&lt;/script&gt;"
);
```

**تتبّع السطور:** يحوّل `match` كل رمز خطر إلى كيانه الآمن (`&amp;` أولًا قبل `<` و`>` و`"` و`&#x27;`) فتُعرض الشيفرة كنص بريء في الصفحة.

---

## 5. الترميز السياقي لسلاسل `JavaScript` داخل `<script>`

**ترميز `HTML` وحده ينهار داخل وسم `<script>`**؛ لأن محلّل `HTML` يغلق الوسم فور رؤية `</script>` حتى داخل سلسلة نصية في `JavaScript`!

**التشبيه:** لكل لغة «إشارات خروج» مختلفة؛ القفل الذي يمنع فتح باب الغرفة (`HTML`) لا يمنع فتح النافذة (`<script>`). **حدّ التشبيه:** الأفضل دائمًا نقل البيانات عبر سمة `data-*` أو JSON منفصل وتجنّب دمج مدخلات المستخدم داخل `<script>` قدر الإمكان.

نُرمّز داخل سلاسل `JavaScript` كلًا من `\` والاقتباسات و`<`/`>` (`\u003C`/`\u003E`) وفاصلَي الأسطر `\u{2028}`/`\u{2029}`:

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
assert_eq!(
    escape_js_script_string("</script><script>alert('x')"),
    r"\u003C/script\u003E\u003Cscript\u003Ealert(\'x\')"
);
```

**تتبّع السطور:** استبدال `<` و`>` بـ `\u003C` و`\u003E` يمنع محلّل `HTML` من كسر وسم `<script>` بينما يقرؤها محرك `JavaScript` كنص سليم.

---

## 6. منع حقن الأوامر وتعقيم `HTML` الغني وهزيمة `ReDoS`

تتشارك ثلاث ثغرات إنتاجية المبدأ نفسه: **حقن أوامر النظام (`Command Injection`)** عبر تمرير النص إلى صدفة `sh -c`، وثغرة `Stored XSS` في المحررات الغنية، و**رفض الخدمة بالتعبيرات النمطية (`ReDoS` — Regular Expression Denial of Service)** حيث يستهلك التراجع الأسي المعالج.

**التشبيه:** تمرير الوسائط عبر `Command::arg` يشبه تسليم كل قطعة لموظف الأرشيف في مظروف منفصل بدل إملائها شفهيًا على وسيط قد يفسّر الفاصلة كأمر جديد. **حدّ التشبيه:** حتى بدون `sh -c` يجب إضافة `--` قبل اسم الملف لمنع تفسير اسم يبدأ بشرطة مثل `-rf` كخيار للبرنامج.

نمرّر الوسائط مباشرةً لـ `Command::arg` مع `--`، ونعقّم `HTML` الغني بحزمة **`ammonia`** المبنية على `html5ever`، ونعتمد محرك **`regex`** الخطي `O(n)` بلا تراجع (`No Backtracking`):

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

**تتبّع السطور:** تفصل `Command::arg` البرنامج عن وسائطه فلا تُنفَّذ `;` أو `$(...)`، وتسمح `ammonia` بالوسوم الأربعة المصرّح بها فقط، ويضمن محرك `regex` زمنًا خطيًا أمام أي مدخل خبيث.

---

## 7. فحص `Magic Bytes` ومقطع `PNG IHDR` ضد `Pixel Flood`

لا يجوز الوثوق بامتداد الملف أو `Content-Type` لأن المهاجم يسمّي ملف `SVG` باسم `avatar.png`. كما أن صورة `PNG` بحجم `50 KiB` قد تعلن أبعادًا ضخمة (`65535 × 65535` ≈ `16 GiB` في الذاكرة) فتسقط الخادم بـ `OOMKilled` (**فيضان البكسلات `Pixel Flood`**).

**التشبيه:** فحص أبعاد الصورة قبل فك ضغطها يشبه قراءة أبعاد الأثاث على الصندوق قبل فتحه داخل غرفة صغيرة؛ إن تجاوز السقف نرفضه قبل أن يملأ الغرفة. **حدّ التشبيه:** فحص الترويسة يحمي الذاكرة من الانفجار، لكن لا بد بعدها من إعادة ترميز الصورة بحزمة `image` لتدمير ملفات `Polyglot`.

في `PNG` نتحقق من التوقيع الثماني (`\x89PNG\r\n\x1a\n`) ومقطع **`IHDR`** (`bytes[12..16]`) وطوله (`13`) ثم نقرأ العرض والارتفاع (`bytes[16..24]`) بضرب آمن (`checked_mul`):

```rust
fn validate_png_ihdr_dimensions(
    bytes: &[u8],
    max_pixels: u64,
) -> Result<(u32, u32), &'static str> {
    const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let u32_be =
        |o: usize| u32::from_be_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
    if bytes.len() < 33
        || !bytes.starts_with(&PNG_SIG)
        || u32_be(8) != 13
        || &bytes[12..16] != b"IHDR"
    {
        return Err("invalid PNG or IHDR");
    }
    let (w, h) = (u32_be(16), u32_be(20));
    let pixels = u64::from(w).checked_mul(u64::from(h)).ok_or("overflow")?;
    (w > 0 && h > 0 && pixels <= max_pixels)
        .then_some((w, h))
        .ok_or("Pixel Flood ceiling exceeded")
}
let mut png = [0u8; 33];
png[..16].copy_from_slice(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR");
png[16..24].copy_from_slice(&[0, 0, 7, 0x80, 0, 0, 4, 0x38]); // 1920x1080
assert_eq!(validate_png_ihdr_dimensions(&png, 25_000_000), Ok((1920, 1080)));
assert!(validate_png_ihdr_dimensions(&png, 1_000_000).is_err());
```

**تتبّع السطور:** يتحقق الفحص من التوقيع وطول `IHDR` ثم يحسب `w * h` باستخدام `checked_mul` ويرفض الأبعاد الصفرية أو التي تتجاوز `max_pixels`.

---

## 8. قراءة أبعاد `JPEG` من علامات بداية الإطار (`SOF`)

بخلاف `PNG` الذي يضع الأبعاد في موضع ثابت، يتكوّن ملف **`JPEG`** من مقاطع متتالية تبدأ بـ **`SOI`** (`0xFF 0xD8`) وتنتهي بـ **`EOI`** (`0xFF 0xD9`). كل مقطع يبدأ بعلامة `0xFF` يليها بايت نوع العلامة ثم طوله بـ `u16` (Big-Endian)؛ وتُخزَّن الأبعاد داخل علامات **بداية الإطار (`SOF` — Start of Frame)** وهي `0xC0..=0xC3` و`0xC5..=0xC7` و`0xC9..=0xCB` و`0xCD..=0xCF` (حيث الارتفاع عند الإزاحة `i + 3` والعرض عند `i + 5`).

**التشبيه:** تصفّح مقاطع `JPEG` يشبه قراءة فهرس فصول كتاب بالتخطي السريع باستخدام «عدد صفحات الفصل» حتى تصل إلى فصل «الأبعاد (`SOF`)» قبل دخول النص الخام (`SOS` `0xDA`). **حدّ التشبيه:** علامات الاستعادة (`0x01` و`0xD0..=0xD7`) لا تحمل حقل طول، فيجب تخطّيها دون قراءة طول.

```rust
fn parse_jpeg_sof_dims(b: &[u8]) -> Result<(u32, u32), &'static str> {
    if b.len() < 4 || &b[..2] != [0xFF, 0xD8] {
        return Err("invalid JPEG");
    }
    let mut i = 2usize;
    while i < b.len() && b[i] == 0xFF {
        while b.get(i) == Some(&0xFF) {
            i += 1;
        }
        let m = *b.get(i).ok_or("truncated")?;
        i += 1;
        if matches!(m, 0x01 | 0xD0..=0xD7) {
            continue;
        } else if matches!(m, 0xDA | 0xD9) {
            return Err("no SOF");
        }
        let len = usize::from(u16::from_be_bytes([
            *b.get(i).ok_or("t")?,
            *b.get(i + 1).ok_or("t")?,
        ]));
        let end =
            i.checked_add(len).filter(|&e| len >= 2 && e <= b.len()).ok_or("bad segment")?;
        if matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) && len >= 7 {
            return Ok((
                u16::from_be_bytes([b[i + 5], b[i + 6]]) as u32,
                u16::from_be_bytes([b[i + 3], b[i + 4]]) as u32,
            ));
        }
        i = end;
    }
    Err("missing JPEG SOF")
}
assert_eq!(
    parse_jpeg_sof_dims(&[
        0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, 2, 0x58, 3, 0x20, 1, 1, 0x11, 0, 0xFF, 0xD9
    ]),
    Ok((800, 600))
);
```

**تتبّع السطور:** تقفز الحلقة فوق كل مقطع عبر `i = end` حتى تجد أول علامة `SOF` قبل `SOS` (`0xDA`)، فتستخرج `(width, height)` وترفض أي ملف مبتور أو خالٍ من `SOF`.

> **قاعدة رفع الملفات الخماسية في الإنتاج:** (1) فحص `Magic Bytes` + أبعاد `Pixel Flood` + إعادة الترميز (`image`)، (2) اسم عشوائي `UUIDv4`، (3) ترويستا `Content-Disposition: attachment` و`X-Content-Type-Options: nosniff`، (4) التقديم من نطاق معزول بلا كوكيز مع `CSP: default-src 'none'; sandbox`، (5) سقف حجم ومعدل الرفع.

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
for url in ["https://example.com", "javascript:alert(1)", "  JaVaScRiPt:alert(1)"] {
    println!("{url:?} => {:?}", safe_href(url));
}
```

<details><summary>تحقق من توقعك</summary>

سيطبع `Some("https://example.com")` ثم `None` ثم `None`. لأن `javascript:alert(1)` لا يحوي `<` أو `>` أو `"` فلا يغيّره ترميز كيانات `HTML`؛ فقط قائمة بيضاء صريحة للبروتوكولات تمنع `XSS` في `href` و`src`.
</details>

## تحدي

اكتب دالة `validate_upload(filename: &str, bytes: &[u8], max_bytes: usize, max_pixels: u64) -> Result<(&'static str, &'static str, &'static str), &'static str>` تطبق حارس رفع ملفات سليمًا:
1. ترفض الملف الفارغ أو الأكبر من `max_bytes`، وترفض أي `filename` فارغ أو يحوي `..` أو `/` أو `\` أو أحرف تحكم.
2. تفحص `Magic Bytes` لقبول `PNG` (مقطع `IHDR`) أو `JPEG` (بتحليل علامات `SOF` التي تعلّمتها في القسم 8)، وتفرض سقف `Pixel Flood` (`0 < width * height <= max_pixels`) على **كلٍّ من `PNG` و`JPEG`**.
3. تعيد ثلاثية `(content_type, "attachment", "nosniff")` لفرض الترويسات الأمنية.

<details><summary>الحل المقترح</summary>

```rust
fn validate_upload(
    name: &str,
    b: &[u8],
    max_b: usize,
    max_px: u64,
) -> Result<(&'static str, &'static str, &'static str), &'static str> {
    let bad = name.is_empty()
        || name.contains("..")
        || name.contains(['/', '\\'])
        || name.chars().any(char::is_control);
    if b.is_empty() || b.len() > max_b || bad {
        return Err("invalid size or filename");
    }
    let u32_be = |o: usize| u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let (ct, w, h) = if b.starts_with(b"\x89PNG\r\n\x1a\n")
        && b.len() >= 33
        && &b[12..16] == b"IHDR"
        && u32_be(8) == 13
    {
        ("image/png", u32_be(16), u32_be(20))
    } else if b.starts_with(&[0xFF, 0xD8, 0xFF])
        && b.len() >= 11
        && matches!(b[3], 0xC0..=0xC3)
    {
        (
            "image/jpeg",
            u16::from_be_bytes([b[9], b[10]]) as u32,
            u16::from_be_bytes([b[7], b[8]]) as u32,
        )
    } else {
        return Err("disallowed magic bytes");
    };
    (w > 0 && h > 0 && u64::from(w).saturating_mul(u64::from(h)) <= max_px)
        .then_some((ct, "attachment", "nosniff"))
        .ok_or("pixel flood")
}
let jpg = [0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, 2, 0x58, 3, 0x20, 1, 1, 0x11, 0, 0xFF, 0xD9];
assert_eq!(
    validate_upload("p.jpg", &jpg, 4096, 25_000_000),
    Ok(("image/jpeg", "attachment", "nosniff"))
);
assert!(validate_upload("../p.jpg", &jpg, 4096, 25_000_000).is_err());
```

</details>

---

## ملحق: التحصين المتقدّم للتحليل ومعالجة الوسائط (Advanced Parsing Appendix)

بعد إتقان الفصل بالأنواع وفحص `Magic Bytes`/`SOF`/`IHDR` أعلاه، يجمع هذا الملحق تصنيفات الحقن المتقدمة ومخاطر خطوط معالجة الوسائط وتوافق `JSON`:

### 1. تصنيفات `SQLi` و`NoSQL` و`SSTI` و`XXE` و`XSS` المتقدّمة

- **أنواع `SQLi`:** تشمل `Union-based` و`Error-based` و`Boolean/Time-based Blind` و **`Second-Order SQLi`** (حيث تُقرأ قيمة من قاعدتك نفسها وتُدمج في استعلام لاحق غير معلَّم!). اجعل **كل** استعلام معلَّمًا (`sqlx::query!`/`libsql::params!`)، وفي `NoSQL` فكّ التسلسل إلى DTO صارم لرفض كائنات `$ne`/`$gt`.
- **حقن قوالب الخادم (`SSTI` — Server-Side Template Injection) وكيانات XML الخارجية (`XXE`):** لا تمرّر مدخل المستخدم كسلسلة قالب خادم أبدًا؛ وفي `XML` استخدم **`quick-xml`** أو **`roxmltree`** (تعطّل الكيانات الخارجية و`DTD` افتراضيًا لمنع `XXE` و`Billion Laughs`).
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

- افصل البيانات عن التعليمات دائمًا: استعلامات معلَّمة (`libsql::params!`) + `enum` لمعرّفات `SQL`، و`Command::new().arg("--")` بلا `sh -c`، ومحلّلات `XML` آمنة افتراضيًا (`quick-xml`/`roxmltree`).
- قاوم **`XSS`** بترميز `HTML` (`escape_html_text`) والترميز السياقي لـ `JS` + فحص بروتوكول الروابط + **`ammonia`** + **`Strict Nonce-based CSP`**، واعزل الملفات المرفوعة مع `Magic Bytes` و`PNG IHDR`/`JPEG SOF` و`attachment`/`nosniff`.
- امنع `Path Traversal`/`Zip Slip` عبر فحص مكونات المسار و`cap-std`، وسلسِل معرّفات `u64` الكبيرة كسلاسل في `JSON`، واهزم `ReDoS` بالزمن الخطي `O(n)` في حزمة **`regex`**.

**المصادر:** [OWASP Injection & XSS Prevention Cheat Sheets](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)، [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)، [PortSwigger SQLi, SSTI, XSS, XXE & Path Traversal Labs](https://portswigger.net/web-security/all-labs)، [Bishop Fox — An Exploration of JSON Interoperability Vulnerabilities](https://bishopfox.com/blog/json-interoperability-vulnerabilities)، [MDN Subresource Integrity (`SRI`)](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity)، [W3C Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)، [`docs.rs/ammonia`](https://docs.rs/ammonia/)، [`docs.rs/regex`](https://docs.rs/regex/) | **السابق:** [6.3 تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات](03-csrf-clickjacking-cors-and-cswsh.md) | **التالي:** [6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](05-protocol-ssrf-and-request-smuggling.md) | **الدليل:** [دليل المستوى](./README.md)
