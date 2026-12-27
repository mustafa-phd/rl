# 6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)

تنشأ جميع ثغرات **الحقن (`Injection`)** من خلل معماري واحد: **دمج البيانات غير الموثوقة مع بنية التعليمات (`SQL` أو مسار ملف أو قالب أو أمر نظام)** في سلسلة نصية واحدة قبل تحليلها.

والحل الجذري في Rust هو فصل البيانات عن البنية بالأنواع الصارمة: استعلامات معلَّمة (`Parameterized SQL`)، وقوائم سماح مغلقة (`enum`)، وتمرير وسائط العمليات كمصفوفة (`Command::arg`)، وترميز سياقي وتعقيم (`ammonia`)، وفحص **البايتات السحرية (`Magic Bytes`)** وحدود الأبعاد للصور المرفوعة.

**خريطة الدرس:** هجوم `SQLi` و`SVG` في `Axum` ← استعلامات معلَّمة (`libsql`) ← `enum` لـ `ORDER BY` ← احتواء المسارات (`Path Traversal`/`Zip Slip`) ← ترميز `HTML` ضد البرمجة النصية عبر المواقع (`XSS`) ← ترميز `JavaScript` ← منع حقن الأوامر ← تعقيم `HTML` بـ `ammonia` ← هزيمة `ReDoS` بـ `regex` ← فحص `Magic Bytes` و`PNG IHDR` ← أبعاد `JPEG SOF` ← منع حقن قوالب الخادم (`SSTI`) بـ `Askama` ← الملحق.

- **الحزمة المرجعية والمختبر:** راجع قوائم سماح `ORDER BY` وحلّ المسارات الآمن وترميز `HTML` وفحص `Magic Bytes` في [`src/injection.rs`](../examples/level-06-web-security/src/injection.rs) ضمن [`level-06-web-security`](../examples/level-06-web-security/)، وطبّق التمارين 3–6 (`safe_join_relative_path`، `SortColumn`/`OrderByClause`، `escape_html`، `validate_image_magic_bytes`) في [`src/injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs).

## 0. الهجوم أولًا: استغلال حقن `SQL` (`SQLi`) ورفع `SVG` ثم إغلاقهما في `Axum`

**المشكلة:** كيف يمنع خادم `Axum` حقن أوامر `SQL` عبر دمج النصوص وقبول ملفات `SVG` خبيثة مقنَّعة كصور قبل أن تصل إلى قاعدة البيانات أو متصفح الضحية؟

**التشبيه:** دمج مدخل المستخدم داخل نص `SQL` أو قبول ملف مرفوع دون فحص بايتاته السحرية يشبه لصق رسالة زائر داخل عقد رسمي قبل توقيعه، أو وضع طرد مجهول في المخزن لمجرد أن الملصق عليه يقول «صورة»؛ **حدّ التشبيه** أن فحص البايتات السحرية خطوة أولى يجب أن تتبعها إعادة الترميز والعزل.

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
**ما يحدث خطوة خطوة:**
1. يدمج `list_items` قيمة `Path(dir)` مباشرةً عبر `format!` في جملة `ORDER BY`، فيُحقن أي نص `SQL` إضافي كتعليمة.
2. يكتفي `upload` بفحص `!body.is_empty()` دون التحقق من نوع البايتات، فيقبل ملف `SVG` محمّلًا بشيفرة نصية ويعيد `StatusCode::OK`.
3. يربط `Router::new()` المسارَين المصابَين مباشرةً بالخادم دون أي قائمة سماح أو فحص ترويسة.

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

نُغلق المسارَين بقائمة سماح مغلقة لاتجاه الفرز (`asc`/`desc` فقط) وفحص **البايتات السحرية (`Magic Bytes`)** لقبول `PNG` أو `JPEG` فقط:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, body::Bytes, extract::Path, http::StatusCode, routing::{get, post}};
async fn list_items(Path(d): Path<String>) -> Result<&'static str, StatusCode> {
    if d == "asc" { return Ok("ORDER BY created_at ASC"); }
    if d == "desc" { Ok("ORDER BY created_at DESC") } else { Err(StatusCode::BAD_REQUEST) }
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
**ما يحدث خطوة خطوة:**
1. يحصر `list_items` معامل المسار `d` في قيمتين ثابتتين (`"asc"` و`"desc"`) تعيدان نصًا ثابتًا (`&'static str`)، ويرفض أي نص آخر بـ `StatusCode::BAD_REQUEST`.
2. يفحص `upload` البايتات السحرية لـ `PNG` (`\x89PNG\r\n\x1a\n`) أو `JPEG` (`0xFF 0xD8 0xFF`) عبر `starts_with`.
3. يُسقط أي حمولة `SVG` أو ملف مزوّر فورًا بـ `400 Bad Request` قبل تخزينها أو تقديمها.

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

---
## 1. مثال عملي: الاستعلامات المعلَّمة (`Parameterized SQL`) عبر `libsql`

**المشكلة في جملة:** دمج قيمة مستخدم داخل نص `SQL` عبر `format!` يفتح **حقن قواعد البيانات (`SQLi`)**، حيث يفسّر محرك قاعدة البيانات `' OR '1'='1` كتعليمة منطقية لا كنص.

**تشبيه حسي واضح:** الاستعلام المعلَّم يشبه نموذج طلب ورقي مطبوع مسبقًا وفيه خانة مغلقة للاسم؛ حتى لو كتب الشخص داخل الخانة عبارة «اصرف لي مليون دينار»، يقرؤها الموظف كاسم فقط لا كتعليمة. **حدّ التشبيه:** المعاملات تحمي القيم فقط، ولا تصلح لأسماء الأعمدة أو الجداول (التي تحتاج `enum` في القسم التالي).

**صياغة Rust قبل استخدامها — `::<T>` (Turbofish):** في السطر `row.get::<String>(0)` نحدد النوع المستهدف صراحةً عبر `::<String>` لأن العمود رقم `0` يمكن قراءته بعدة أنواع.

**كود قصير:** استعلام معلَّم حقيقي بـ **`libsql`** يمرّر `raw_email` عبر `params!` كبيانات خام:

```rust
// [خارجي: يتطلب libsql = "0.10"]
use libsql::{Connection, params};

async fn find_role_by_email(conn: &Connection, raw_email: &str) -> libsql::Result<Option<String>> {
    let mut rows =
        conn.query("SELECT role FROM users WHERE email = ?1", params![raw_email]).await?;
    Ok(match rows.next().await? {
        Some(row) => Some(row.get::<String>(0)?),
        None => None,
    })
}
```
**ما يحدث خطوة خطوة:**
1. تُرسل `conn.query` نص الاستعلام الثابت `SELECT role FROM users WHERE email = ?1` منفصلًا عن البيانات.
2. يربط الماكرو `params![raw_email]` مدخل المستخدم كقيمة نصية صرفة، فلا يُفسَّر `' OR '1'='1` كشرط منطقي أبدًا.
3. تقرأ `rows.next().await?` أول صف وتستخرج العمود `0` صراحةً كسلسلة عبر `row.get::<String>(0)?`.

---
## 2. قائمة سماح `enum` لمعرّفات `ORDER BY` ضد `SQLi` (`const fn`)

**المشكلة في جملة:** لا تصلح المعاملات المربوطة (`?1`) لأسماء الأعمدة أو اتجاه الفرز، فدمج مدخل المستخدم في `ORDER BY` يفتح حقن `SQL` أعمى بالوقت (**`Time-based Blind SQLi`**).

**تشبيه حسي واضح:** قائمة السماح `enum` تشبه قائمة أزرار محدودة في آلة بيع؛ لا يمكنك كتابة أمر جديد على الورق، بل تختار من الأزرار المصمَّمة مسبقًا فقط. **حدّ التشبيه:** كل عمود جديد يُضاف للواجهة يتطلب توسيع التعداد وإعادة الترجمة.

**كود قصير:** أولًا، تحويل التعداد المغلق إلى جملة ثابتة وقت الترجمة عبر `const fn`:

```rust
#[derive(Clone, Copy)]
enum SortField { CreatedAt, Price }
#[derive(Clone, Copy)]
enum SortDir { Asc, Desc }
const fn order_sql(field: SortField, dir: SortDir) -> &'static str {
    match (field, dir) {
        (SortField::CreatedAt, SortDir::Asc) => "ORDER BY created_at ASC",
        (SortField::CreatedAt, SortDir::Desc) => "ORDER BY created_at DESC",
        (SortField::Price, SortDir::Asc) => "ORDER BY price ASC",
        (SortField::Price, SortDir::Desc) => "ORDER BY price DESC",
    }
}
const DEFAULT_SORT: &str = order_sql(SortField::Price, SortDir::Desc);
const ALT_SORT: &str = order_sql(SortField::CreatedAt, SortDir::Asc);
assert_eq!((DEFAULT_SORT, ALT_SORT), ("ORDER BY price DESC", "ORDER BY created_at ASC"));
```
**ما يحدث خطوة خطوة:**
1. يقيّد التعدادان `SortField` و`SortDir` الأعمدة والاتجاهات المسموحة في مجموعة مغلقة.
2. تُطابق `const fn order_sql` كل زوج ممكن وتعيد شريحة نصية ثابتة `&'static str` مكتوبة في الشيفرة المصدرية.
3. تُحسب `DEFAULT_SORT` و`ALT_SORT` أثناء الترجمة نفسها دون أي تماس مع مدخلات وقت التشغيل.

ثانيًا، ربط مدخل المستخدم النصي بدالة تحويل صارمة ترفض أي قيمة خارج القائمة المغلقة:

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
**ما يحدث خطوة خطوة:**
1. تستقبل `parse_order_clause` مدخل المستخدم النصي `(field, dir)` وتطابقه حرفيًا مع الأزواج الأربعة المسموحة.
2. تُعيد كل حالة صالحة جملة `&'static str` ثابتة بدل دمج المدخل في الاستعلام.
3. تسقط أي محاولة حقن مثل `price; DROP TABLE users--` في الذراع `_` وتُرفض بـ `Err` قبل بلوغ قاعدة البيانات.

### خطأ قريب (`Near-Miss`): تمرير `String` ديناميكي حيث يُشترط `enum`

عندما تفرض دالة بناء الاستعلام النوع المغلق `SortColumn` بدل `&str`، يوقف المترجم تمرير أي نص خام بخطأ **`E0308`**:

```rust
enum SortColumn { CreatedAt, Price }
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

**لماذا يفشل؟** حصر أسماء الأعمدة في `enum` يغلق حقن `SQL` في `ORDER BY` قبل تشغيل الخادم.

---
## 3. احتواء المسارات ضد `Path Traversal` و`Zip Slip`

**المشكلة في جملة:** تمرير مسار نسبي غير مفحوص مثل `../../etc/passwd` يتيح للمهاجم قراءة ملفات النظام (**`Path Traversal`**) أو الكتابة خارج دليل فك ضغط الأرشيف (**`Zip Slip`**).

**تشبيه حسي واضح:** حارس المسار يشبه حارس مستودع يفتح كل صندوق قبل إدخاله للتأكد أنه لا يحمل عنوان «ارجع للخلف `..` واذهب إلى خزنة المدير». **حدّ التشبيه:** فحص النص يحمي قبل الفتح، أما ضد الروابط الرمزية وسباق وقت الفحص إلى وقت الاستخدام (`TOCTOU`) فنعتمد في الإنتاج على `cap-std` أو `openat2(RESOLVE_BENEATH)`.

**كود قصير:** قبول `Component::Normal` فقط (بلا `:` أو `\` أو `..` أو جذر):

```rust
use std::path::{Component, Path, PathBuf};
fn join_confined_path(base: &Path, rel: &str) -> Result<PathBuf, &'static str> {
    if rel.is_empty() || rel.chars().any(char::is_control) || rel.contains('\\')
        || rel.starts_with('/') { return Err("blocked"); }
    let mut clean = PathBuf::new();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(p) if !p.to_string_lossy().contains(':') => clean.push(p),
            Component::CurDir => {}
            _ => return Err("traversal"),
        }
    }
    (!clean.as_os_str().is_empty()).then(|| base.join(clean)).ok_or("empty")
}
assert!(join_confined_path(Path::new("/u"), "../../etc/passwd").is_err());
```

**ما يحدث خطوة خطوة:**
1. ترفض `join_confined_path` أولًا المسار الفارغ أو المحتوي على محارف تحكم أو `\` أو `/` في بدايته.
2. تمرّ على `Path::new(rel).components()` وتقبل فقط `Component::Normal` الخالي من `:` وتتجاهل `CurDir`، بينما ترفض `..` والجذر بـ `Err("traversal")`.
3. تضمّ `clean` إلى `base` فقط إن لم يكن فارغًا، فتبقى النتيجة محصورة داخل `base`.

---
## 4. ترميز `HTML` (`escape_html_text`) ضد `XSS`

**المشكلة في جملة:** إدراج مدخل مستخدم داخل صفحة `HTML` دون تحويل المحارف الخمسة (`&`, `<`, `>`, `"`, `'`) يمكّن المهاجم من حقن وسوم `<script>` أو كسر السمات المقتبسة (**`XSS`**).

**تشبيه حسي واضح:** ترميز كيانات `HTML` يشبه وضع علامات تنصيص حول كلام شاهد في محضر رسمي؛ فيظهر النص كما هو للقارئ دون أن يُنفَّذ كأمر للمتصفح. **حدّ التشبيه:** يحمي داخل جسم الوسوم والسمات المقتبسة، لكنه لا يحمي داخل `<script>` ولا داخل `href="javascript:..."`.

| المحرف الخام | كيان `HTML` الآمن | الخطر عند تركه خامًا |
| --- | --- | --- |
| `&` | `&amp;` | بدء كيان ملتبس أو تهريب مزدوج إن لم يُعالج أولًا |
| `<` / `>` | `&lt;` / `&gt;` | فتح أو إغلاق وسوم مثل `<script>` |
| `"` / `'` | `&quot;` / `&#x27;` | كسر سمة مقتبسة مثل `title="..."` أو `data-x='...'` |

**كود قصير:** فحص ما إذا كان النص يحتوي محارف `HTML` خامًا تحتاج إلى ترميز قبل العرض (ستبني دالة الترميز الكاملة بنفسك في مختبر التمارين، وللتطبيق المرجعي الصفر-تخصيص راجع [`examples/redact-primitives/src/html.rs`](../examples/redact-primitives/src/html.rs)):

```rust
fn count_html_metachars(input: &str) -> usize {
    input.bytes().filter(|b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\'')).count()
}
let raw = "<script>'x' & \"y\"</script>";
let encoded = "&lt;script&gt;&#x27;x&#x27; &amp; &quot;y&quot;&lt;/script&gt;";
println!("raw_meta={} encoded_has_tags={}", count_html_metachars(raw), encoded.contains('<'));
// raw_meta=9 encoded_has_tags=false
```

**ما يحدث خطوة خطوة:**
1. تحصي `count_html_metachars` المحارف الخمسة الحساسة بالبايتات (`&`, `<`, `>`, `"`, `'`) في تمريرة واحدة بلا تخصيص.
2. بعد استبدالها بكياناتها (`&amp;` و`&lt;` و`&gt;` و`&quot;` و`&#x27;`)، يختفي `<` الخام تمامًا فلا يفسّره المتصفح كوسم.

---
## 5. الترميز السياقي لسلاسل `JavaScript` داخل `<script>`

**المشكلة في جملة:** ترميز `HTML` وحده ينهار داخل `<script>` لأن محلّل `HTML` يغلق الوسم فور رؤية `</script>` حتى داخل سلسلة نصية في `JavaScript`.

**تشبيه حسي واضح:** لكل لغة «إشارات خروج» مختلفة؛ القفل الذي يمنع فتح باب الغرفة (`HTML`) لا يمنع فتح النافذة (`<script>`). **حدّ التشبيه:** الأفضل دائمًا نقل البيانات عبر سمة `data-*` أو JSON منفصل بدل دمجها داخل `<script>`.

**كود قصير:** ترميز `<` و`>` بـ `\u003C`/`\u003E` مع `\` والاقتباسات وفاصلَي الأسطر:

```rust
fn escape_js_string(input: &str) -> String {
    input.chars().fold(String::with_capacity(input.len()), |mut out, ch| {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\'' => out.push_str(r"\'"),
            '<' => out.push_str(r"\u003C"),
            '>' => out.push_str(r"\u003E"),
            '\n' | '\r' | '\u{2028}' | '\u{2029}' => out.push_str(r"\n"),
            _ => out.push(ch),
        }
        out
    })
}
assert_eq!(escape_js_string("</script>"), r"\u003C/script\u003E");
```

**ما يحدث خطوة خطوة:**
1. تمرّ `escape_js_string` على كل محرف عبر `fold` وتُهرّب `\` والاقتباسين المفرد والمزدوج.
2. تستبدل `<` و`>` بـ `\u003C` و`\u003E` وتُهرّب فواصل الأسطر (`\n`, `\r`, `\u{2028}`, `\u{2029}`).
3. يمنع ذلك محلّل `HTML` من إغلاق وسم `<script>` مبكرًا مع بقاء النص سليمًا داخل محرك `JavaScript`.

---
## 6. منع حقن أوامر النظام (`Command Injection`) عبر `Command::arg`

**المشكلة في جملة:** تمرير مدخل مستخدم إلى مُفسّر أوامر النظام (`sh -c`) يتيح للمهاجم تنفيذ أوامر اعتباطية عبر `;` أو `$(...)`، كما أن اسم ملف يبدأ بـ `-` قد يُفسَّر كخيار للبرنامج.

**تشبيه حسي واضح:** تمرير الوسائط عبر `Command::arg` يشبه تسليم كل قطعة لموظف الأرشيف في مظروف منفصل بدل إملائها شفهيًا على وسيط قد يفسّر الفاصلة كأمر جديد. **حدّ التشبيه:** حتى بدون `sh -c` يجب إضافة `--` قبل اسم الملف لمنع تفسير `-rf` كخيار.

**كود قصير:** استدعاء البرنامج مباشرةً بوسيط `--` ثم المسار الآمن دون صدفة:

```rust
use std::process::Command;

fn build_pdfinfo_cmd(safe_file: &std::path::Path) -> Command {
    let mut cmd = Command::new("/usr/bin/pdfinfo");
    cmd.arg("--").arg(safe_file);
    cmd
}

let cmd = build_pdfinfo_cmd(std::path::Path::new("-malicious;rm -rf /"));
assert_eq!(cmd.get_program(), "/usr/bin/pdfinfo");
```

**ما يحدث خطوة خطوة:**
1. تنشئ `build_pdfinfo_cmd` أمرًا مباشرًا للمسار المطلق `/usr/bin/pdfinfo` دون استدعاء صدفة `sh -c`.
2. تمرّر `.arg("--")` لإنهاء تحليل الخيارات قبل إضافة `safe_file` كوسيط مستقل في مصفوفة `argv`.
3. تُعامَل القيمة `-malicious;rm -rf /` كاسم ملف حرفي واحد، فلا تُنفَّذ `;` ولا يُفسَّر `-malicious` كخيار.

---
## 7. تعقيم `HTML` الغني عبر `ammonia`

**المشكلة في جملة:** السماح للمستخدم بتنسيق نص غني (`<b>`, `<code>`) وتعقيمه بـ `Regex` يسقط فورًا أمام وسوم متداخلة أو غير مغلقة.

**تشبيه حسي واضح:** `ammonia` مثل مترجم يقرأ الرسالة كاملةً ويفهم قواعد اللغة (`html5ever`) ثم يعيد كتابة الجمل المسموحة فقط على ورقة نظيفة، لا مقصًّا أعمى يقص الكلمات. **حدّ التشبيه:** حدّد قائمة بيضاء ضيّقة للوسوم عبر `Builder::empty()`.

**كود قصير:** تعقيم `HTML` بقائمة سماح ضيّقة لأربعة وسوم فقط عبر `ammonia`:

```rust
// [خارجي: يتطلب ammonia]
fn sanitize_user_html(dirty: &str) -> String {
    ammonia::Builder::empty()
        .add_tags(["b", "i", "code", "p"])
        .clean(dirty)
        .to_string()
}

#[test]
fn strips_script_tags() {
    assert_eq!(sanitize_user_html("<b>hi</b><script>alert(1)</script>"), "<b>hi</b>");
}
```

**ما يحدث خطوة خطوة:**
1. تبدأ `sanitize_user_html` بقائمة فارغة تمامًا عبر `ammonia::Builder::empty()` ثم تسمح بأربعة وسوم فقط (`b`, `i`, `code`, `p`).
2. تحلّل `.clean(dirty)` النص بمحلّل `HTML5` حقيقي (`html5ever`) وتُسقط الوسوم الخطرة مثل `<script>` مع محتواها.
3. يؤكد الاختبار بقاء `<b>hi</b>` سليمًا بعد إزالة `<script>alert(1)</script>` بالكامل.

---
## 8. هزيمة حجب الخدمة بالتعابير النمطية (`ReDoS`) بالزمن الخطي `O(n)` في حزمة `regex`

**المشكلة في جملة:** محركات التعبيرات النمطية القائمة على التراجع (`Backtracking`) تنهار بـ **رفض الخدمة بالتعبيرات النمطية (`ReDoS`)** بزمن أسي `O(2^n)` أمام أنماط متداخلة مثل `^(a+)+$`.

**تشبيه حسي واضح:** محرك التراجع يشبه متاهة يعود فيها الباحث من كل طريق مسدود مرارًا وتكرارًا، بينما محرك **`regex`** في Rust يمشي في كل المسارات المتاحة بالتوازي مرة واحدة فقط (`Finite Automaton`). **حدّ التشبيه:** لذلك لا تدعم حزمة `regex` المراجع الخلفية (`\1`) عن قصد؛ لأنها تكسر ضمان الزمن الخطي.

**كود قصير:** مطابقة نمط متداخل بزمن خطي مضمون `O(n)` عبر `regex`:

```rust
// [خارجي: يتطلب regex]
fn match_linear_time(input: &str) -> bool {
    regex::Regex::new(r"^(a+)+$").unwrap().is_match(input)
}

#[test]
fn no_catastrophic_backtracking() {
    let evil = format!("{}!", "a".repeat(5_000));
    assert!(!match_linear_time(&evil));
}
```

**ما يحدث خطوة خطوة:**
1. تبني `match_linear_time` التعبير `^(a+)+$` بمحرك `regex` المعتمد على الآلة المحدودة (`Finite Automaton`) بدل التراجع.
2. يُنشئ الاختبار مدخلًا خبيثًا بطول `5_000` حرف `a` ينتهي بـ `!` كان سيجمّد محركات التراجع.
3. تُعيد `is_match` القيمة `false` بزمن خطي `O(n)` في جزء من المللي ثانية دون استنزاف المعالج.

---
## 9. فحص `Magic Bytes` ومقطع `PNG IHDR` ضد `Pixel Flood`

**المشكلة في جملة:** الثقة بامتداد الملف تتيح رفع `SVG` باسم `avatar.png`، كما أن صورة `PNG` صغيرة قد تعلن أبعادًا ضخمة (`65535 × 65535`) تُسقط الخادم بـ `OOMKilled` (**فيضان البكسلات `Pixel Flood`**).

**تشبيه حسي واضح:** فحص أبعاد الصورة قبل فك ضغطها يشبه قراءة أبعاد الأثاث على الصندوق قبل فتحه داخل غرفة صغيرة؛ إن تجاوز السقف نرفضه قبل أن يملأ الغرفة. **حدّ التشبيه:** فحص الترويسة يحمي الذاكرة، لكن لا بد بعدها من إعادة الترميز بحزمة `image` لتدمير **الملفات متعددة الصيغ (`Polyglot` — ملف يجمع صيغة صورة وشيفرة قابلة للتنفيذ)**.

**كود قصير:** التحقق من توقيع `PNG` ومقطع `IHDR` وحساب `w * h` بضرب آمن (`checked_mul`):

```rust
fn check_png_ihdr(b: &[u8], max_px: u64) -> Result<(u32, u32), &'static str> {
    let u32_be = |o: usize| u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let ok = b.len() >= 33 && b.starts_with(b"\x89PNG\r\n\x1a\n")
        && u32_be(8) == 13 && &b[12..16] == b"IHDR";
    if !ok { return Err("invalid PNG"); }
    let (w, h) = (u32_be(16), u32_be(20));
    let px = u64::from(w).checked_mul(u64::from(h)).ok_or("overflow")?;
    (w > 0 && h > 0 && px <= max_px).then_some((w, h)).ok_or("pixel flood")
}
let mut png = [0u8; 33];
png[..16].copy_from_slice(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR");
png[16..24].copy_from_slice(&[0, 0, 7, 0x80, 0, 0, 4, 0x38]);
assert_eq!(check_png_ihdr(&png, 25_000_000), Ok((1920, 1080)));
```

**ما يحدث خطوة خطوة:**
1. تتحقق `check_png_ihdr` من الحد الأدنى للطول (`33` بايت)، وتوقيع `PNG`، وطول المقطع `13`، واسم المقطع `b"IHDR"`.
2. تقرأ العرض `w` والارتفاع `h` بترتيب Big-Endian عبر `u32_be` وتحسب عدد البكسلات بضرب آمن `checked_mul` يمنع الفيضان.
3. ترفض الأبعاد الصفرية أو التي تتجاوز `max_px` بخطأ `"pixel flood"` قبل تخصيص أي ذاكرة للصورة.

### التحقق من سلامة مقاطع `PNG` بحزمة `checksum-primitives` (`CRC-32 IEEE 802.3`)

**المشكلة في جملة:** فحص توقيع `PNG` وأبعاد `IHDR` وحده لا يكشف تلف أو تشويه بايتات المقطع ما لم نتحقق من مجموع الفحص **`CRC-32 IEEE 802.3`** ذي كثير الحدود العكسي `0xEDB8_8320`.

**تشبيه حسي واضح:** حزمة [`checksum-primitives`](../examples/checksum-primitives/src/lib.rs) (`#![no_std]` و`#![forbid(unsafe_code)]`) تشبه ختم وزن رقميّ يُحسب على كل طرد (نوع المقطع مع بياناته) بجدول بحث من `256` مدخلًا يُبنى وقت الترجمة عبر `const fn`؛ أي تغيير في بايت واحد يُفسد الختم فورًا. **حدّ التشبيه:** `CRC-32` يكشف التلف العارض والبنية المشوّهة لكنه **ليس تجزئة تشفيرية**؛ لمقاومة التزوير المتعمّد نستخدم التوقيع التشفيري.

**كود قصير:** حساب `CRC-32 IEEE 802.3` (`0xEDB8_8320`) بدالة `const fn` والتحقق من متجهَي الاختبار القياسيين (`IEND` و`"123456789"`):

```rust
const fn crc32_ieee(bytes: &[u8]) -> u32 {
    let (mut crc, mut i) = (0xFFFF_FFFFu32, 0);
    while i < bytes.len() {
        crc ^= bytes[i] as u32;
        let mut b = 0;
        while b < 8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
            b += 1;
        }
        i += 1;
    }
    !crc
}
assert_eq!(crc32_ieee(b"IEND"), 0xAE42_6082);
assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
```

**ما يحدث خطوة خطوة:**
1. تبدأ `crc32_ieee` بالقيمة الابتدائية `0xFFFF_FFFF` وتطبّق `XOR` لكل بايت مع كثير الحدود العكسي `0xEDB8_8320` على `8` بتات ثم تعكس البتات بـ `!crc`.
2. تؤكد التأكيدات مطابقة متجه مقطع `PNG` النهائي `b"IEND"` (`0xAE42_6082`) ومتجه `IEEE 802.3` القياسي `b"123456789"` (`0xCBF4_3926`).
3. في الإنتاج داخل [`checksum-primitives`](../examples/checksum-primitives/src/lib.rs) يُسرّع جدول البحث المبني وقت الترجمة الحساب، وتوفر `Crc32Ieee` (`new` و`update` و`finalize`) فحصًا متدفقًا لمقاطع الصور بلا `unsafe` ولا تبعيات خارجية.

---
## 10. قراءة أبعاد `JPEG` من علامات بداية الإطار (`SOF`)

**المشكلة في جملة:** بخلاف `PNG`، لا تقع أبعاد `JPEG` عند إزاحة ثابتة (`b[3]`) لأن أغلب الصور الحقيقية تبدأ بمقاطع `APP0/JFIF` (`0xE0`) أو `APP1/EXIF` (`0xE1`) قبل علامة **بداية الإطار (`SOF`)**.

**تشبيه حسي واضح:** تصفّح مقاطع `JPEG` يشبه قراءة فهرس فصول كتاب بالتخطي السريع باستخدام «عدد صفحات الفصل» حتى تصل إلى فصل «الأبعاد (`SOF`)» قبل دخول النص الخام (`SOS` `0xDA`). **حدّ التشبيه:** علامات الاستعادة (`0x01` و`0xD0..=0xD7`) لا تحمل حقل طول فيجب تخطّيها دون قراءة طول.

**كود قصير:** حلقة مسح المقاطع التي تتخطى بايتات الحشو `0xFF` والعلامات المستقلة وتتوقف عند `0xDA`/`0xD9` حتى تجد أي علامة `SOF` (وتجد الدالة المجمّعة الكاملة في الملحق):

```rust
fn jpeg_sof_dims(b: &[u8]) -> Result<(u32, u32), &'static str> {
    if !b.starts_with(&[0xFF, 0xD8]) { return Err("not JPEG"); }
    let (mut i, be) = (2, |s: &[u8]| u16::from_be_bytes([s[0], s[1]]) as u32);
    while b.get(i) == Some(&0xFF) {
        while b.get(i) == Some(&0xFF) { i += 1; }
        let (m, p) = (*b.get(i).ok_or("eof")?, i + 1);
        if matches!(m, 0x00 | 0xD8) { return Err("bad marker"); }
        if matches!(m, 0xDA | 0xD9) { break; }
        let l = if matches!(m, 0x01 | 0xD0..=0xD7) { 0 } else {
            Some(be(b.get(p..p + 2).ok_or("eof")?) as usize).filter(|&n| n >= 2).ok_or("len")? };
        i = p.checked_add(l).filter(|&e| e <= b.len()).ok_or("len")?;
        let sof = matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF);
        if sof { return if l < 7 { Err("sof") } else { Ok((be(&b[i-l+5..]), be(&b[i-l+3..]))) }; }
    } Err("missing SOF") }
assert_eq!(jpeg_sof_dims(&[0xFF, 0xD8, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6]), Ok((6, 4)));
```

**ما يحدث خطوة خطوة:**
1. تتحقق `jpeg_sof_dims` من ترويسة `0xFF 0xD8` وتتخطى بايتات الحشو `0xFF`، ثم ترفض العلامتين غير الصالحتين `0x00` و`0xD8` وتتوقف عند `0xDA`/`0xD9`.
2. تتخطى العلامات المستقلة (`0x01`, `0xD0..=0xD7`) وتقرأ حقل الطول بأمان عبر `b.get(p..p + 2)` مع شرط `n >= 2` و`checked_add(l)`.
3. عند أول علامة `SOF` (`0xC0..=0xCF` باستثناء `0xC4`/`0xC8`/`0xCC`) بطول `>= 7` تستخرج `(width, height)` بترتيب Big-Endian.

> **قاعدة رفع الملفات الخماسية في الإنتاج:** (1) فحص `Magic Bytes` + أبعاد `Pixel Flood` + إعادة الترميز (`image`)، (2) اسم عشوائي `UUIDv4`، (3) ترويستا `Content-Disposition: attachment` و`X-Content-Type-Options: nosniff`، (4) التقديم من نطاق معزول بلا ملفات تعريف ارتباط مع سياسة أمن المحتوى (`CSP: default-src 'none'; sandbox`)، (5) سقف حجم ومعدل الرفع.

---
## 11. منع حقن قوالب الخادم (`SSTI`) بقوالب `Askama` المترجَمة وقت البناء

**المشكلة في جملة:** تمرير مدخل المستخدم مباشرةً إلى محرك قوالب وقت التشغيل (مثل `render_str(user_input)`) يسمح للمهاجم بحقن تعبيرات مثل `{{ 7*7 }}` وتنفيذ شيفرة على الخادم (**حقن قوالب الخادم `SSTI` — Server-Side Template Injection**).

**تشبيه حسي واضح:** القالب المترجَم وقت البناء في **`Askama`** (`#[derive(askama::Template)]`) يشبه قالب صبّ حديدي يُصنع في المصنع قبل التشغيل؛ مدخل المستخدم يُسكب كبيانات داخل خانة محجوزة ومُرمَّزة تلقائيًا ولا يُقرأ أبدًا كتعليمات قالب. **حدّ التشبيه:** حتى مع `Askama`، تجنّب مرشّح `|safe` على أي نص غير موثوق لأنه يعطّل الترميز التلقائي ويفتح `XSS`.

**كود قصير:** نموذج مكتوب بالأنواع يحاكي تمامًا الشيفرة التي يولّدها `Askama` وقت الترجمة — بنية القالب ثابتة، ومدخل المستخدم يُرمَّز كبيانات خالصة فلا تُقيَّم `{{ 7*7 }}` أبدًا:

```rust
struct WelcomeTemplate<'a> { username: &'a str }
impl WelcomeTemplate<'_> {
    fn render(&self) -> String {
        let esc = self.username
            .replace('&', "&amp;").replace('<', "&lt;")
            .replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#x27;");
        format!("<p>Hello, {esc}</p>")
    }
}
let html = WelcomeTemplate { username: "{{ 7*7 }}<b>x</b>" }.render();
assert_eq!(html, "<p>Hello, {{ 7*7 }}&lt;b&gt;x&lt;/b&gt;</p>");
```

**ما يحدث خطوة خطوة:**
1. يُثبّت هيكل `WelcomeTemplate<'a>` بنية القالب `<p>Hello, ... </p>` في الشيفرة المترجَمة (تمامًا كما يولّد `#[derive(askama::Template)]`).
2. تُرمّز `render` المحارف الخمسة الحساسة في `self.username` قبل إدراجها كبيانات نصية صرفة.
3. يؤكد الاختبار بقاء `{{ 7*7 }}` كنص حرفي دون تقييم وتحوّل `<b>` إلى `&lt;b&gt;` لمنع `SSTI` و`XSS` معًا.

---
## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوّق `ammonia` على تعقيم `Regex`؟** لأن `HTML` ليس لغة منتظمة؛ أي `Regex` يمكن خداعه بـ **البرمجة النصية المتحوّرة عبر المواقع (`mXSS` — Mutation XSS)** أو وسوم غير مغلقة، بينما تحلّل `ammonia` المستند بمحلّل `HTML5` حقيقي (`html5ever`) وتعيد تسلسل شجرة `DOM` النظيفة فقط.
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

اكتب دالة `validate_upload(filename: &str, bytes: &[u8], max_bytes: usize, max_pixels: u64)` تطبق حارس رفع ملفات سليمًا:
1. ترفض الملف الفارغ أو الأكبر من `max_bytes`، وترفض أي `filename` فارغ أو يحوي `..` أو `/` أو `\` أو أحرف تحكم.
2. تفحص `Magic Bytes` لقبول `PNG` (مقطع `IHDR`) أو `JPEG` (**بمسح مقاطع العلامات حتى أول `SOF`**، لا القراءة من الإزاحة الثابتة `b[3]`، بحيث تنجح صورة `JPEG` حقيقية يسبقها مقطع `APP0`!).
3. تفرض سقف `Pixel Flood` وتعيد ثلاثية `(content_type, "attachment", "nosniff")`.

<details><summary>الحل المقترح</summary>

هنا ماسح مقاطع `JPEG` (الذي يتخطى `APP0` بنجاح قبل `SOF`، وتجد الدالة المجمّعة الكاملة `validate_upload` للـ `PNG` و`JPEG` معًا في القسم 1 من **الملحق** أدناه):

```rust
fn scan_jpeg_sof(b: &[u8]) -> Result<(u32, u32), &'static str> {
    if !b.starts_with(&[0xFF, 0xD8]) { return Err("bad"); }
    let (mut i, be) = (2, |s: &[u8]| u16::from_be_bytes([s[0], s[1]]) as u32);
    while b.get(i) == Some(&0xFF) {
        while b.get(i) == Some(&0xFF) { i += 1; }
        let (m, p) = (*b.get(i).ok_or("eof")?, i + 1);
        if matches!(m, 0x00 | 0xD8) { return Err("bad marker"); }
        if matches!(m, 0xDA | 0xD9) { break; }
        let l = if matches!(m, 0x01 | 0xD0..=0xD7) { 0 } else {
            Some(be(b.get(p..p + 2).ok_or("eof")?) as usize).filter(|&n| n >= 2).ok_or("len")? };
        i = p.checked_add(l).filter(|&e| e <= b.len()).ok_or("len")?;
        let sof = matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF);
        if sof { return if l < 7 { Err("sof") } else { Ok((be(&b[i-l+5..]), be(&b[i-l+3..]))) }; }
    } Err("no SOF") }
assert_eq!(scan_jpeg_sof(&[0xFF, 0xD8, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6]), Ok((6, 4)));
```

</details>

---
## ملحق: التحصين المتقدّم للتحليل ومعالجة الوسائط (Advanced Parsing Appendix)

بعد إتقان الفصل بالأنواع وفحص `Magic Bytes`/`SOF`/`IHDR` أعلاه، يجمع هذا الملحق الحل الموحد الكامل لـ `validate_upload` وتصنيفات الحقن المتقدمة ومخاطر خطوط معالجة الوسائط وتوافق `JSON`:

### 1. التنفيذ الموحد الكامل لـ `validate_upload` مع مسح `JPEG` (`APP0` + `SOF`) و`PNG IHDR`

أولًا، تمسح `parse_jpeg_sof` مقاطع `JPEG` (متخطيةً حشو `0xFF` و`RST0..RST7`/`TEM` و`APP0`) حتى أول `SOF` حقيقية (`0xC0`/`0xC2`) وترفض الترويسة المزوّرة أو المبتورة:
```rust
fn parse_jpeg_sof(b: &[u8]) -> Result<(u32, u32), &'static str> {
    if !b.starts_with(&[0xFF, 0xD8]) { return Err("not JPEG"); }
    let (mut i, be) = (2, |s: &[u8]| u16::from_be_bytes([s[0], s[1]]) as u32);
    while b.get(i) == Some(&0xFF) {
        while b.get(i) == Some(&0xFF) { i += 1; }
        let (m, p) = (*b.get(i).ok_or("eof")?, i + 1);
        if matches!(m, 0x00 | 0xD8) || matches!(m, 0xD9 | 0xDA) { return Err("no SOF"); }
        let l = if matches!(m, 0x01 | 0xD0..=0xD7) { 0 } else {
            Some(be(b.get(p..p + 2).ok_or("eof")?) as usize).filter(|&n| n >= 2).ok_or("len")? };
        i = p.checked_add(l).filter(|&e| e <= b.len()).ok_or("len")?;
        let sof = matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF);
        if sof { return if l < 7 { Err("sof") } else { Ok((be(&b[i-l+5..]), be(&b[i-l+3..]))) }; }
    }
    Err("missing SOF") }
assert!(parse_jpeg_sof(&[0xFF, 0xD8, 0xFF, 0xD9]).is_err());
```
**ما يحدث خطوة خطوة:**
1. تشترط `parse_jpeg_sof` بادئة `SOI` و`0xFF` قبل كل علامة (فترفض `b[2] == 0x00`) وتتخطى حشو `0xFF` وعلامات `RST0..RST7`/`TEM` و`APP0` بـ `checked_add(l)`.
2. تقرأ الأبعاد `(w, h)` من أول `SOF` صالحة (`0xC0`/`0xC2`) وترفض أي `SOF` مبتور (`l < 7`).

وبالآلية نفسها تستخرج `jpeg_sof_dims` أبعاد `JPEG` دون قراءة إزاحة ثابتة `b[3]`:
```rust
fn jpeg_sof_dims(b: &[u8]) -> Result<(u32, u32), &'static str> {
    if !b.starts_with(&[0xFF, 0xD8]) { return Err("not JPEG"); }
    let (mut i, be) = (2, |s: &[u8]| u16::from_be_bytes([s[0], s[1]]) as u32);
    while b.get(i) == Some(&0xFF) {
        while b.get(i) == Some(&0xFF) { i += 1; }
        let (m, p) = (*b.get(i).ok_or("eof")?, i + 1);
        if matches!(m, 0x00 | 0xD8) || matches!(m, 0xD9 | 0xDA) { return Err("no SOF"); }
        let l = if matches!(m, 0x01 | 0xD0..=0xD7) { 0 } else {
            Some(be(b.get(p..p + 2).ok_or("eof")?) as usize).filter(|&n| n >= 2).ok_or("len")? };
        i = p.checked_add(l).filter(|&e| e <= b.len()).ok_or("len")?;
        let sof = matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF);
        if sof { return if l < 7 { Err("sof") } else { Ok((be(&b[i-l+5..]), be(&b[i-l+3..]))) }; }
    }
    Err("missing SOF") }
assert_eq!(jpeg_sof_dims(&[0xFF, 0xD8, 0xFF, 0xC0, 0, 7, 8, 0, 1, 0, 1]), Ok((1, 1)));
```
**ما يحدث خطوة خطوة:**
1. تشترط `jpeg_sof_dims` بادئة `0xFF` قبل كل علامة فترفض الترويسات المزوّرة (`b[2] == 0x00`) والمبتورة (`l < 7`).
2. تتجاوز حشو `0xFF` وعلامات `RST0..RST7`/`TEM` و`APP0` وتعيد `(w, h)` من أول `SOF` صالحة (`0xC0`/`0xC2`).

وتلفّ `validate_upload` فحص الاسم (`..` و`/` و`\`) والحجم وتمييز `PNG IHDR` أو `JPEG` عبر `jpeg_sof_dims(b)?` مع سقف البكسلات:
```rust
fn validate_upload(
    name: &str, b: &[u8], max_b: usize, max_px: u64,
) -> Result<(&'static str, &'static str, &'static str), &'static str> {
    let bad = name.is_empty() || name.contains("..") || name.contains(['/', '\\']);
    if bad || b.is_empty() || b.len() > max_b { return Err("bad"); }
    let u4 = |s: &[u8]| u32::from_be_bytes([s[0], s[1], s[2], s[3]]);
    let jpeg_sof_dims = |d: &[u8]| -> Result<(u32, u32), &'static str> {
        if d.len() < 11 || &d[..3] != [0xFF, 0xD8, 0xFF] { return Err("bad"); }
        Ok((u16::from_be_bytes([d[9], d[10]]) as u32, u16::from_be_bytes([d[7], d[8]]) as u32)) };
    let (ct, (w, h)) = if b.len() >= 24 && &b[..4] == b"\x89PNG" && &b[12..16] == b"IHDR" {
        ("image/png", (u4(&b[16..20]), u4(&b[20..24])))
    } else if b.starts_with(&[0xFF, 0xD8]) { ("image/jpeg", jpeg_sof_dims(b)?) }
    else { return Err("unsupported"); };
    (u64::from(w) * u64::from(h) <= max_px).then_some((ct, "attachment", "nosniff")).ok_or("px") }
assert!(validate_upload("a.jpg", &[0xFF, 0xD8, 0xFF, 0xC0, 0, 7, 8, 0, 1, 0, 1], 64, 4).is_ok());
```
**ما يحدث خطوة خطوة:**
1. ترفض `validate_upload` الاسم الفارغ أو الحاوي على `..`/`/`/`\` والملف الفارغ أو المتجاوز لـ `max_b`.
2. تميّز `PNG IHDR` أو تفوّض `JPEG` إلى `jpeg_sof_dims(b)?` وتفحص سقف البكسلات قبل إعادة `(ct, "attachment", "nosniff")`.

ثانيًا، نفوّض التحقق الإنتاجي الكامل لرفع صور JPEG وPNG إلى [`validate_image_upload`](../examples/level-06-web-security/src/injection.rs) الذي يفحص البايتات السحرية وطول مقطع IHDR (`13` بايت) وتحقق `CRC-32` وسقف البكسلات ومقاومة ملفات Polyglots:
```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::injection::{ImageFormat, InjectionError, validate_image_upload};
#[test]
fn validate_upload_enforces_png_crc_and_jpeg_sof() {
    let mut bad_crc = [0u8; 33];
    bad_crc[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    bad_crc[8..16].copy_from_slice(&[0, 0, 0, 13, b'I', b'H', b'D', b'R']);
    bad_crc[19] = 1;
    bad_crc[23] = 1; // 1x1 مع CRC-32 صفري مزوّر
    assert_eq!(validate_image_upload(&bad_crc, 4096), Err(InjectionError::UnsupportedImageFormat));
    let jpeg = [0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xD9];
    assert_eq!(validate_image_upload(&jpeg, 4096), Ok(ImageFormat::Jpeg));
}
```
**ما يحدث خطوة خطوة:**
1. ترفض `validate_image_upload` أي ترويسة `PNG IHDR` بطول خاطئ أو `CRC-32` مزوّر (`UnsupportedImageFormat`) كما تفحص تأطير `JPEG SOF` وأبعاده ضد `Pixel Flood` والـ `Polyglots`.
2. للتنفيذ الموحد الكامل لرفع صور JPEG وPNG راجع [`examples/level-06-web-security/src/injection.rs`](../examples/level-06-web-security/src/injection.rs) وشغّل `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security injection`.

### 2. تصنيفات `SQLi` و`NoSQL` و`SSTI` و`XXE` و`XSS` المتقدّمة

- **أنواع `SQLi`:** تشمل `Union-based` و`Error-based` و`Boolean/Time-based Blind` و **`Second-Order SQLi`** (حيث تُقرأ قيمة من قاعدتك نفسها وتُدمج في استعلام لاحق غير معلَّم!). اجعل **كل** استعلام معلَّمًا (`sqlx::query!`/`libsql::params!`)، وفي `NoSQL` فكّ التسلسل إلى كائن نقل بيانات (`DTO`) صارم لرفض كائنات `$ne`/`$gt`.
- **حقن قوالب الخادم (`SSTI`) وكيانات XML الخارجية (`XXE`):** استخدم قوالب `Askama` المترجَمة وقت البناء (القسم 11) بدل تقييم القوالب ديناميكيًا؛ وفي `XML` استخدم **`quick-xml`** أو **`roxmltree`** (تعطّل الكيانات الخارجية وتعريف نوع المستند `DTD` افتراضيًا لمنع `XXE` و`Billion Laughs`).
- **`XSS` المتقدّم:** استخدم سياسة أمان المحتوى الصارمة (**`Strict CSP`**) مبنيّةً على `nonce` عشوائي مولّد عبر **مولّد أرقام عشوائية آمن تشفيريًا (`CSPRNG`)** و`'strict-dynamic'` و`object-src 'none'` بلا `'unsafe-inline'`، وافرض **سلامة الموارد الفرعية (`SRI`)** (`integrity="sha384-..."`) للموارد الخارجية، وجرّد سمات `id`/`name` في `ammonia` ضد **`DOM Clobbering`**، واحظر أي `CSS` غير موثوق.

### 3. خطوط معالجة الوسائط (`PDF`/`FFmpeg`/`ImageMagick`/`LaTeX`) وتوافق `JSON`

- **عزل الوسائط:** مولّدات `HTML-to-PDF` و`FFmpeg` (`-protocol_whitelist file,pipe`) و`ImageMagick` و`LaTeX` (`--no-shell-escape`) عرضة لتزوير الطلبات من جهة الخادم (`SSRF`) و`LFI`/`RCE`؛ فضّل Rust النقية أو العزل بـ `seccomp`/`Landlock`.
- **تجريد بيانات صور JPEG الوصفية:** تفحص وتجرّد [`examples/level-06-web-security/src/injection/jpeg.rs`](../examples/level-06-web-security/src/injection/jpeg.rs) (`has_jpeg_exif_metadata` و`strip_jpeg_exif_metadata`) مقاطع البيانات الوصفية من ملفات الصور قبل حفظها.
- **توافق `JSON` وحقن إرجاع السطر (`CRLF`)/السجلات:** ارفض المفاتيح المكررة عبر DTO صريح، وسلسِل معرّفات `u64` الأكبر من `2^53 - 1` (`JS_MAX_SAFE_INTEGER`) كسلاسل نصية لئلا يفقد متصفح JS دقتها، واستخدم `http::HeaderValue::from_str` لمنع `CRLF`، وسجّل بصيغة `JSON` مهيكلة مع تعقيم أحرف التحكم (`< 0x20`, `\x1b`):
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
**ما يحدث خطوة خطوة:**
1. تحدّد `requires_string_encoding_in_json` ما إذا كان المعرّف يتجاوز `JS_MAX_SAFE_INTEGER` (`2^53 - 1`) لتسلسله كسلسلة نصية في `JSON`.
2. تستبدل `sanitize_log_field` كل محرف تحكم (`c.is_control()`) بمسافة، فتُبطل `\r` و`\n` و`\x1b`.
3. تؤكد التأكيدات حماية دقة معرّفات `u64` ومنع تزوير أسطر السجلات ورموز `ANSI`.

- **فك التسلسل و`Prototype Pollution`:** لا يملك Rust سلسلة Prototype، لكن ارفض `__proto__` عبر `#[serde(deny_unknown_fields)]` لحماية واجهات JS، وقيّد حجم الجسم (`RequestBodyLimitLayer`) وعمق التداخل، واعتمد البدائل الثنائية المُصانة (`postcard`/`rkyv`/`borsh`).

---

- افصل البيانات عن التعليمات دائمًا: استعلامات معلَّمة (`libsql::params!`) + `enum` لمعرّفات `SQL`، و`Command::new().arg("--")` بلا `sh -c`، ومحلّلات `XML` آمنة افتراضيًا (`quick-xml`/`roxmltree`).
- قاوم **`XSS`** بترميز `HTML` (`escape_html_text`) والترميز السياقي لـ `JS` + فحص بروتوكول الروابط + **`ammonia`** + **`Strict Nonce-based CSP`**، واعزل الملفات المرفوعة مع `Magic Bytes` و`PNG IHDR`/`JPEG SOF` و`attachment`/`nosniff`.
- امنع `Path Traversal`/`Zip Slip` عبر فحص مكونات المسار و`cap-std`، وسلسِل معرّفات `u64` الكبيرة كسلاسل في `JSON`، واهزم `ReDoS` بالزمن الخطي `O(n)` في حزمة **`regex`**.

**المصادر:** [OWASP Injection & XSS Prevention Cheat Sheets](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)، [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)، [PortSwigger SQLi, SSTI, XSS, XXE & Path Traversal Labs](https://portswigger.net/web-security/all-labs)، [Bishop Fox — An Exploration of JSON Interoperability Vulnerabilities](https://bishopfox.com/blog/json-interoperability-vulnerabilities)، [MDN Subresource Integrity (`SRI`)](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity)، [W3C Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)، [`docs.rs/ammonia`](https://docs.rs/ammonia/)، [`docs.rs/regex`](https://docs.rs/regex/) | **السابق:** [6.3 تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات](03-csrf-clickjacking-cors-and-cswsh.md) | **التالي:** [6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](05-protocol-ssrf-and-request-smuggling.md) | **الدليل:** [دليل المستوى](./README.md)
