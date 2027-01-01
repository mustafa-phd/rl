# 6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)

تنشأ جميع ثغرات **الحقن (`Injection`)** من خلل معماري واحد: **دمج البيانات غير الموثوقة مع بنية التعليمات (`SQL` أو مسار ملف أو قالب أو أمر نظام)** في سلسلة نصية واحدة قبل تحليلها.

والحل الجذري في Rust هو فصل البيانات عن البنية بالأنواع الصارمة: استعلامات معلَّمة (`Parameterized SQL`)، وقوائم سماح مغلقة (`enum`)، وتمرير وسائط العمليات كمصفوفة (`Command::arg`)، وترميز سياقي وتعقيم (`ammonia`)، وفحص **البايتات السحرية (`Magic Bytes`)** وحدود الأبعاد بضرب آمن (`checked_mul`) للصور المرفوعة.

**خريطة الدرس:** هجوم حقن الاستعلامات (`SQLi`) وملفات `SVG` في `Axum` ← استعلامات معلَّمة عبر `libsql` وتعداد لـ `ORDER BY` ← احتواء المسارات (Path Traversal وZip Slip) ← ترميز السياقات ضد البرمجة النصية عبر المواقع (`XSS`) وتعقيم HTML بـ `ammonia` ← هزيمة `ReDoS` بـ `regex` ← فحص البايتات السحرية وأبعاد الصور بضرب آمن (`checked_mul`) ← منع حقن القوالب (`SSTI`) ← الملحق.

- **الحزمة المرجعية والمختبر:** راجع قوائم سماح `ORDER BY` وحلّ المسارات الآمن وترميز `HTML` وفحص `Magic Bytes` في [`src/injection.rs`](../examples/level-06-web-security/src/injection.rs) ضمن [`level-06-web-security`](../examples/level-06-web-security/)، وطبّق التمارين 3–6 (`safe_join_relative_path`، `SortColumn`/`OrderByClause`، `escape_html`، `validate_image_magic_bytes`) في [`src/injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs).

## 0. الهجوم أولًا: استغلال حقن `SQL` (`SQLi`) ورفع `SVG` ثم إغلاقهما في `Axum`

كيف يمنع خادم `Axum` حقن أوامر `SQL` عبر دمج النصوص وقبول ملفات `SVG` خبيثة مقنَّعة كصور قبل أن تصل إلى قاعدة البيانات أو متصفح الضحية؟

دمج مدخل المستخدم داخل نص `SQL` أو قبول ملف مرفوع دون فحص بايتاته السحرية يشبه لصق رسالة زائر داخل عقد رسمي قبل توقيعه، أو وضع طرد مجهول في المخزن لمجرد أن الملصق عليه يقول «صورة». **حدّ التشبيه:** فحص البايتات السحرية خطوة أولى يجب أن تتبعها حدود الأبعاد (`checked_mul`) وإعادة الترميز وعزل نطاق التقديم.

### الخادم المصاب (`Vulnerable Server`)

يقدّم خادم **`Axum`** التالي مسارَين شائعين: يدمج `GET /items/{dir}` مدخل المستخدم مباشرةً في جملة `ORDER BY`، ويحفظ `POST /upload` أي بايتات غير فارغة دون فحص البايتات السحرية ما يسمح بتخزين `SVG` محمّل بـ `XSS`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, body::Bytes, extract::Path, http::StatusCode, routing::{get, post}};
async fn list_items(Path(sort_dir): Path<String>) -> String {
    // ثغرة SQLi: دمج مدخل المستخدم مباشرةً في جملة ORDER BY!
    format!("SELECT id FROM items ORDER BY created_at {sort_dir}")
}
async fn upload_avatar(body: Bytes) -> Result<String, StatusCode> {
    if body.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    // ثغرة رفع ملفات: يقبل أي بايتات غير فارغة بما فيها <svg onload=...> (Stored XSS)!
    Ok(format!("stored {} bytes as public avatar", body.len()))
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new()
        .route("/items/{dir}", get(list_items))
        .route("/upload", post(upload_avatar));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

ترك `sort_dir` نصًا مفتوحًا يحوّل معامل الفرز إلى قناة حقن `SQL`، وغياب فحص التوقيع الثنائي يحوّل مسار الصور إلى منصة استضافة لـ `XSS`.

### الاستغلال الفعلي (`curl`)

يحقن المهاجم شيفرة `SQL` داخل معامل الترتيب، ويرفع ملف `SVG` خبيثًا إلى نقطة رفع الصور — وينجح الهجومان بـ `200 OK`:

```bash
# 1) حقن SQL مباشر في جملة ORDER BY:
curl -i "http://127.0.0.1:3000/items/asc;DROP"
# HTTP/1.1 200 OK -> SELECT id FROM items ORDER BY created_at asc;DROP
# 2) رفع SVG خبيث مقنّع كصورة رمزية (Stored XSS):
curl -i -X POST --data-binary '<svg onload=alert(1)>' http://127.0.0.1:3000/upload
# HTTP/1.1 200 OK -> stored 22 bytes as public avatar
```

### الشرح الجذري والإصلاح المعماري في `Axum`

نُغلق المسارَين بقائمة سماح مغلقة لاتجاه الفرز (`asc`/`desc` فقط تُعيد نصًا ثابتًا `&'static str`) وفحص **البايتات السحرية (`Magic Bytes`)** الكاملة لقبول `PNG` (`8` بايتات) أو `JPEG` فقط:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, body::Bytes, extract::Path, http::StatusCode, routing::{get, post}};
const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const JPEG_SOI_PREFIX: &[u8; 3] = &[0xFF, 0xD8, 0xFF];

async fn list_items(Path(sort_dir): Path<String>) -> Result<&'static str, StatusCode> {
    match sort_dir.as_str() {
        "asc" => Ok("ORDER BY created_at ASC"),
        "desc" => Ok("ORDER BY created_at DESC"),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

async fn upload_avatar(body: Bytes) -> Result<String, StatusCode> {
    if !(body.starts_with(PNG_SIGNATURE) || body.starts_with(JPEG_SOI_PREFIX)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(format!("accepted {} bytes of verified image header", body.len()))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new()
        .route("/items/{dir}", get(list_items))
        .route("/upload", post(upload_avatar));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

فصل القيم الثابتة عن مدخلات المستخدم يضمن استحالة تسرّب أي حرف غير مصرَّح به إلى جملة `SQL`، وفحص التوقيع الثنائي يرفض `SVG` فورًا عند البوابة.

### إثبات الصدّ بالطلبات نفسها (`curl`)

نعيد إرسال **نفس** هجومَي الحقن ورفع `SVG` ضد الخادم المُصلَح، فيُرفضان فورًا بـ `400 Bad Request`:

```bash
# 1) نفس محاولة حقن SQL -> مرفوضة الآن!
curl -i "http://127.0.0.1:3000/items/asc;DROP" # HTTP/1.1 400 Bad Request
# 2) نفس محاولة رفع SVG -> مرفوضة الآن!
curl -i -X POST --data-binary '<svg onload=alert(1)>' http://127.0.0.1:3000/upload # 400 Bad Request
# 3) ترتيب شرعي من قائمة السماح ينجح:
curl -i http://127.0.0.1:3000/items/desc # HTTP/1.1 200 OK -> ORDER BY created_at DESC
```

## 1. مثال عملي: الاستعلامات المعلَّمة (`Parameterized SQL`) عبر `libsql`

دمج قيمة مستخدم داخل نص `SQL` عبر `format!` يفتح **حقن قواعد البيانات (`SQLi`)**، حيث يفسّر محرك قاعدة البيانات `' OR '1'='1` كتعليمة منطقية لا كنص.

الاستعلام المعلَّم يشبه نموذج طلب ورقي مطبوع مسبقًا وفيه خانة مغلقة للاسم؛ حتى لو كتب الشخص داخل الخانة عبارة «اصرف لي مليون دينار»، يقرؤها الموظف كاسم فقط لا كتعليمة. **حدّ التشبيه:** المعاملات تحمي القيم فقط، ولا تصلح لأسماء الأعمدة أو الجداول (التي تحتاج `enum` في القسم التالي).

**صياغة Rust قبل استخدامها — `::<T>` (Turbofish):** في `row.get::<String>(0)` نحدد النوع المستهدف صراحةً عبر `::<String>` لأن العمود رقم `0` يمكن قراءته بعدة أنواع:

```rust
// [خارجي: يتطلب libsql = "0.10" و tokio = { version = "1", features = ["macros", "rt"] }]
use libsql::{Builder, Connection, params};

async fn find_role_by_email(conn: &Connection, email: &str) -> libsql::Result<Option<String>> {
    let mut rows = conn.query("SELECT role FROM users WHERE email = ?1", params![email]).await?;
    match rows.next().await? {
        Some(row) => Ok(Some(row.get::<String>(0)?)),
        None => Ok(None),
    }
}

#[tokio::test]
async fn find_role_by_email_blocks_sqli_in_memory() {
    let db = Builder::new_local(":memory:").build().await.unwrap();
    let conn = db.connect().unwrap();
    conn.execute("CREATE TABLE users (email TEXT, role TEXT)", ()).await.unwrap();
    conn.execute("INSERT INTO users VALUES ('ali@example.com', 'admin')", ()).await.unwrap();
    let found = find_role_by_email(&conn, "ali@example.com").await.unwrap();
    assert_eq!(found.as_deref(), Some("admin"));
    assert_eq!(find_role_by_email(&conn, "' OR '1'='1").await.unwrap(), None);
}
```

إرسال نص الاستعلام الثابت منفصلًا عن `params![email]` يمنع محرك قاعدة البيانات من تفسير أي علامات اقتباس أو شروط داخل `email` كجزء من شجرة تحليل `SQL`.

## 2. قائمة سماح `enum` لمعرّفات `ORDER BY` ضد `SQLi` (`const fn`)

لا تصلح المعاملات المربوطة (`?1`) لأسماء الأعمدة أو اتجاه الفرز، فدمج مدخل المستخدم في `ORDER BY` يفتح حقن `SQL` أعمى بالوقت (**`Time-based Blind SQLi`**).

قائمة السماح `enum` تشبه قائمة أزرار محدودة في آلة بيع؛ لا يمكنك كتابة أمر جديد على الورق، بل تختار من الأزرار المصمَّمة مسبقًا فقط. **حدّ التشبيه:** كل عمود جديد يُضاف للواجهة يتطلب توسيع التعداد وإعادة الترجمة.

نوحّد هنا التعدادات المغلقة ودالة التحويل `parse_order_clause` مع `const fn order_sql` التي تُعيد جملة `&'static str` ثابتة وقت الترجمة:

```rust
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SortField {
    CreatedAt,
    Price,
}
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SortDirection {
    Asc,
    Desc,
}
#[derive(Debug, PartialEq, Eq)]
enum OrderByError {
    InvalidColumnOrDirection,
}

const fn order_sql(field: SortField, direction: SortDirection) -> &'static str {
    const CLAUSES: [[&str; 2]; 2] = [
        ["ORDER BY created_at ASC", "ORDER BY created_at DESC"],
        ["ORDER BY price ASC", "ORDER BY price DESC"],
    ];
    CLAUSES[field as usize][direction as usize]
}

fn parse_order_clause(raw_field: &str, raw_direction: &str) -> Result<&'static str, OrderByError> {
    let field = match raw_field {
        "created_at" => SortField::CreatedAt,
        "price" => SortField::Price,
        _ => return Err(OrderByError::InvalidColumnOrDirection),
    };
    let direction = match raw_direction {
        "asc" => SortDirection::Asc,
        "desc" => SortDirection::Desc,
        _ => return Err(OrderByError::InvalidColumnOrDirection),
    };
    Ok(order_sql(field, direction))
}

assert_eq!(parse_order_clause("price", "desc"), Ok("ORDER BY price DESC"));
assert_eq!(
    parse_order_clause("price; DROP TABLE users--", "asc"),
    Err(OrderByError::InvalidColumnOrDirection)
);
```

لأن المخرَج يُختار حصرًا من مصفوفة الثوابت `CLAUSES`، لا يلامس أي حرف من مدخل المستخدم نصّ الاستعلام أبدًا.

### خطأ قريب (`Near-Miss`): تمرير `String` ديناميكي حيث يُشترط `enum`

عندما تفرض دالة بناء الاستعلام النوع المغلق `SortColumn` بدل `&str`، يوقف المترجم تمرير أي نص خام بخطأ **`E0308`**:

```rust
// ❌ محاولة تمرير مدخل المستخدم النصي مباشرة بدل تحويله عبر قائمة بيضاء
enum SortColumn {
    CreatedAt,
    Price,
}
fn build_order_clause(column: SortColumn) -> &'static str {
    match column {
        SortColumn::CreatedAt => "ORDER BY created_at",
        SortColumn::Price => "ORDER BY price",
    }
}
let user_sort = String::from("created_at; SELECT pg_sleep(5)--");
let _ = build_order_clause(user_sort); // E0308: expected `SortColumn`, found `String`
```

حصر أسماء الأعمدة في `enum` يغلق حقن `SQL` في `ORDER BY` قبل تشغيل الخادم.

## 3. احتواء المسارات ضد `Path Traversal` و`Zip Slip`

تمرير مسار نسبي غير مفحوص مثل `../../etc/passwd` يتيح للمهاجم قراءة ملفات النظام (**`Path Traversal`**) أو الكتابة خارج دليل فك ضغط الأرشيف (**`Zip Slip`**).

حارس المسار يشبه حارس مستودع يفتح كل صندوق قبل إدخاله للتأكد أنه لا يحمل عنوان «ارجع للخلف `..` واذهب إلى خزنة المدير». **حدّ التشبيه:** فحص النص يحمي قبل الفتح، أما ضد الروابط الرمزية وسباق وقت الفحص إلى وقت الاستخدام (`TOCTOU`) فنعتمد في الإنتاج على `cap-std` أو `openat2(RESOLVE_BENEATH)`:

```rust
use std::path::{Component, Path, PathBuf};

#[derive(Debug, PartialEq, Eq)]
enum PathConfineError {
    ForbiddenCharacters,
    TraversalAttempt,
    EmptyRelativePath,
}
fn join_confined_path(base_dir: &Path, relative_path: &str) -> Result<PathBuf, PathConfineError> {
    if relative_path.is_empty() || relative_path.chars().any(char::is_control) {
        return Err(PathConfineError::ForbiddenCharacters);
    }
    if relative_path.contains('\\') || relative_path.starts_with('/') {
        return Err(PathConfineError::ForbiddenCharacters);
    }
    let mut normalized = PathBuf::new();
    for component in Path::new(relative_path).components() {
        match component {
            Component::Normal(seg) if !seg.to_string_lossy().contains(':') => normalized.push(seg),
            Component::CurDir => {}
            _ => return Err(PathConfineError::TraversalAttempt),
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(PathConfineError::EmptyRelativePath);
    }
    Ok(base_dir.join(normalized))
}
assert_eq!(
    join_confined_path(Path::new("/uploads"), "../../etc/passwd"),
    Err(PathConfineError::TraversalAttempt),
);
assert_eq!(
    join_confined_path(Path::new("/uploads"), "reports/q4.pdf"),
    Ok(PathBuf::from("/uploads/reports/q4.pdf")),
);
```

رفض المحارف الخاصة (`\`، `/`، `:`) وقبول `Component::Normal` فقط يضمن بقاء المسار المركَّب داخل `base_dir`.

## 4. الترميز السياقي لـ `HTML` و`JavaScript` ضد `XSS`

القاعدة الذهبية ضد `XSS` هي أن **الترميز يتبع سياق المحلّل الذي سيتلقى النص، لا دالة واحدة عامة**:

- **داخل نص `HTML` والسمات المقتبسة:** تكفي كيانات `HTML` الخمس (`&`، `<`، `>`، `"`، `'`) لمنع فتح وسم جديد.
- **داخل سلسلة `JavaScript` ضمن `<script>`:** ينهار ترميز `HTML` وحده لأن محلّل `HTML` يُغلق الوسم فور رؤية `</script>`، كما تكسر فواصل الأسطر (`\u{2028}`/`\u{2029}`) السلسلة النصية.

**حدّ القاعدة:** الترميز السياقي يخصّ المخرجات النصية داخل عقد `HTML` وسلاسل JS ولا يحمي داخل `href="javascript:..."` حيث يلزم التحقق من البروتوكول (http/https) أولًا؛ وللتطبيق المرجعي الصفر-تخصيص راجع [`examples/redact-primitives/src/html.rs`](../examples/redact-primitives/src/html.rs):

```rust
#[derive(Copy, Clone)]
enum OutputContext {
    HtmlText,
    JsString,
}

fn encode_for_context(context: OutputContext, raw_input: &str) -> String {
    let mut encoded = String::with_capacity(raw_input.len());
    for ch in raw_input.chars() {
        match (context, ch) {
            (OutputContext::HtmlText, '&') => encoded.push_str("&amp;"),
            (OutputContext::HtmlText, '<') => encoded.push_str("&lt;"),
            (OutputContext::HtmlText, '>') => encoded.push_str("&gt;"),
            (OutputContext::HtmlText, '"') => encoded.push_str("&quot;"),
            (OutputContext::HtmlText, '\'') => encoded.push_str("&#x27;"),
            (OutputContext::JsString, '\\') => encoded.push_str(r"\\"),
            (OutputContext::JsString, '"') => encoded.push_str(r#"\""#),
            (OutputContext::JsString, '\'') => encoded.push_str(r"\'"),
            (OutputContext::JsString, '<') => encoded.push_str(r"\u003C"),
            (OutputContext::JsString, '>') => encoded.push_str(r"\u003E"),
            (OutputContext::JsString, '\n') => encoded.push_str(r"\n"),
            (OutputContext::JsString, '\r') => encoded.push_str(r"\r"),
            (OutputContext::JsString, '\u{2028}') => encoded.push_str(r"\u2028"),
            (OutputContext::JsString, '\u{2029}') => encoded.push_str(r"\u2029"),
            (_, safe_ch) => encoded.push(safe_ch),
        }
    }
    encoded
}

fn escape_js_string(raw_input: &str) -> String {
    encode_for_context(OutputContext::JsString, raw_input)
}
let html_out = encode_for_context(OutputContext::HtmlText, "<script>'x' & \"y\"</script>");
assert_eq!(html_out, "&lt;script&gt;&#x27;x&#x27; &amp; &quot;y&quot;&lt;/script&gt;");
assert_eq!(
    escape_js_string("a\r\nb\u{2028}c\u{2029}</script>"),
    r"a\r\nb\u2028c\u2029\u003C/script\u003E"
);
```

ربط الترميز بتعداد صريح (`OutputContext`) يجبر المستدعي على إعلان السياق عند كل نقطة إخراج:

- **سياق النص (`HtmlText`):** يحوّل محارف الوسوم إلى كيانات `HTML` آمنة.
- **سياق السلسلة البرمجية (`JsString` و`escape_js_string`):** يحوّل المحرفين `<` و`>` إلى `\u003C` و`\u003E` لمنع إغلاق `<script>` مبكرًا، ويُهرّب فواصل الأسطر بشفراتها المميّزة (`\n, \r, \u2028, \u2029`) بدل طيّها إلى `\n` حتى لا تفسد البيانات عند قراءتها في `JavaScript`.

## 5. منع حقن أوامر النظام (`Command Injection`) عبر `Command::arg`

تمرير مدخل مستخدم إلى مُفسّر أوامر النظام (`sh -c`) يتيح للمهاجم تنفيذ أوامر اعتباطية عبر `;` أو `$(...)`، كما أن اسم ملف يبدأ بـ `-` قد يُفسَّر كخيار للبرنامج.

تمرير الوسائط عبر `Command::arg` يشبه تسليم كل قطعة لموظف الأرشيف في مظروف منفصل بدل إملائها شفهيًا على وسيط قد يفسّر الفاصلة كأمر جديد. **حدّ التشبيه:** حتى بدون `sh -c` يجب إضافة `--` قبل اسم الملف لمنع تفسير `-rf` كخيار:

```rust
use std::path::Path;
use std::process::Command;

fn build_pdfinfo_command(safe_file: &Path) -> Command {
    let mut command = Command::new("/usr/bin/pdfinfo");
    command.arg("--").arg(safe_file);
    command
}

let command = build_pdfinfo_command(Path::new("-malicious;rm -rf /"));
assert_eq!(command.get_program(), "/usr/bin/pdfinfo");
```

استدعاء المسار المطلق مباشرةً مع `--` يمرّر اسم الملف في مصفوفة `argv` كمعطى حرفي واحد لا تُفسَّر فيه `;` ولا يُعامَل `-malicious` كخيار.

## 6. تعقيم `HTML` الغني عبر `ammonia`

السماح للمستخدم بتنسيق نص غني (`<b>`, `<code>`) وتعقيمه بـ `Regex` يسقط فورًا أمام وسوم متداخلة أو غير مغلقة.

`ammonia` مثل مترجم يقرأ الرسالة كاملةً ويفهم قواعد اللغة (`html5ever`) ثم يعيد كتابة الجمل المسموحة فقط على ورقة نظيفة، لا مقصًّا أعمى يقص الكلمات. **حدّ التشبيه:** ابدأ دائمًا بقائمة بيضاء فارغة (`Builder::empty()`) وأضف الوسوم الضرورية فقط:

```rust
// [خارجي: يتطلب ammonia]
fn sanitize_user_html(dirty_html: &str) -> String {
    ammonia::Builder::empty().add_tags(["b", "i", "code", "p"]).clean(dirty_html).to_string()
}

#[test]
fn strips_script_tags() {
    assert_eq!(sanitize_user_html("<b>hi</b><script>alert(1)</script>"), "<b>hi</b>");
}
```

تحليل `HTML5` الحقيقي وإعادة التسلسل من شجرة `DOM` النظيفة يُسقطان الوسوم والسمات الخطرة دون الوقوع في خدع التداخل.

## 7. هزيمة حجب الخدمة بالتعابير النمطية (`ReDoS`) بالزمن الخطي `O(n)` في حزمة `regex`

محركات التعبيرات النمطية القائمة على التراجع (`Backtracking`) تنهار بـ **رفض الخدمة بالتعبيرات النمطية (`ReDoS`)** بزمن أسي `O(2^n)` أمام أنماط متداخلة مثل `^(a+)+$`.

محرك التراجع يشبه متاهة يعود فيها الباحث من كل طريق مسدود مرارًا وتكرارًا، بينما محرك **`regex`** في Rust يمشي في كل المسارات المتاحة بالتوازي مرة واحدة فقط (`Finite Automaton`). **حدّ التشبيه:** لذلك لا تدعم حزمة `regex` المراجع الخلفية (`\1`) عن قصد؛ لأنها تكسر ضمان الزمن الخطي:

```rust
// [خارجي: يتطلب regex]
use std::sync::LazyLock;
static LINEAR_PATTERN: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^(a+)+$").expect("static regex pattern must be valid")
});
fn match_linear_time(input: &str) -> bool {
    LINEAR_PATTERN.is_match(input)
}
#[test]
fn no_catastrophic_backtracking() {
    let adversarial_input = format!("{}!", "a".repeat(5_000));
    assert!(!match_linear_time(&adversarial_input));
}
```

ينهي المحرك الفحص بزمن خطي `O(n)` في أجزاء من المللي ثانية حتى مع مدخلات مُعدّة خصيصًا لإسقاط محركات التراجع.

## 8. فحص `Magic Bytes` ومقطع ترويسة صورة `PNG` (`IHDR`) ومنع فيضان سقف البكسلات (`checked_mul`)

الثقة بامتداد الملف تتيح رفع `SVG` باسم `avatar.png`، كما أن صورة `PNG` صغيرة قد تعلن أبعادًا ضخمة تُسقط الخادم بـ `OOMKilled` (**فيضان البكسلات `Pixel Flood`**). والأخطر من ذلك: إذا حسب المدقّق `width * height` بحساب `u32` غير محمي (أو بتفريط في الفيضان)، فإن صورةً تُعلن أبعاد **`65_536 × 65_536`** (~4.3 مليار بكسل) تفيض في `u32` لتصبح **`0`**، فتتجاوز سقف الـ `25_000_000` بكسل بالكامل!

فحص أبعاد الصورة قبل فك ضغطها يشبه قراءة أبعاد الأثاث على الصندوق قبل فتحه داخل غرفة صغيرة؛ لكن يجب أن تكون الآلة الحاسبة نفسها محصّنة من الفيضان (`u64::from(width).checked_mul(u64::from(height))`). **حدّ التشبيه:** فحص الترويسة يحمي الذاكرة، لكن لا بد بعدها من إعادة الترميز بحزمة `image` لتدمير **الملفات متعددة الصيغ (`Polyglot`)**.

نبرهن أولًا كيف يتجاوز الفيضان فحصًا ساذجًا، ثم نغلق الثغرة بضرب آمن `u64::from(width).checked_mul(u64::from(height))` قبل المقارنة بسقف `25_000_000` بكسل:

```rust
const MAX_IMAGE_PIXELS: u64 = 25_000_000;
#[derive(Debug, PartialEq, Eq)]
enum PngValidationError {
    InvalidHeader,
    ZeroDimensions,
    PixelCountOverflow,
    PixelLimitExceeded,
}
fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
fn check_png_ihdr(png_bytes: &[u8], max_pixels: u64) -> Result<(u32, u32), PngValidationError> {
    if png_bytes.len() < 33 || !png_bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(PngValidationError::InvalidHeader);
    }
    if read_u32_be(png_bytes, 8) != Some(13) || &png_bytes[12..16] != b"IHDR" {
        return Err(PngValidationError::InvalidHeader);
    }
    let width = read_u32_be(png_bytes, 16).ok_or(PngValidationError::InvalidHeader)?;
    let height = read_u32_be(png_bytes, 20).ok_or(PngValidationError::InvalidHeader)?;
    if width == 0 || height == 0 {
        return Err(PngValidationError::ZeroDimensions);
    }
    let total_pixels = u64::from(width).checked_mul(u64::from(height))
        .ok_or(PngValidationError::PixelCountOverflow)?;
    if total_pixels > max_pixels {
        return Err(PngValidationError::PixelLimitExceeded);
    }
    Ok((width, height))
}
fn build_test_png(width: u32, height: u32) -> [u8; 33] {
    let mut header = [0u8; 33];
    header[..16].copy_from_slice(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR");
    header[16..20].copy_from_slice(&width.to_be_bytes());
    header[20..24].copy_from_slice(&height.to_be_bytes());
    header
}
assert_eq!(check_png_ihdr(&build_test_png(1_920, 1_080), MAX_IMAGE_PIXELS), Ok((1_920, 1_080)));
// هجوم فيضان u32: 65_536 × 65_536 يلتف إلى 0 في u32، لكن u64::checked_mul يكشفه (4.29B > 25M)!
assert_eq!(65_536u32.wrapping_mul(65_536), 0);
assert_eq!(
    check_png_ihdr(&build_test_png(65_536, 65_536), MAX_IMAGE_PIXELS),
    Err(PngValidationError::PixelLimitExceeded)
);
```

الترقية إلى `u64` ثم استخدام `checked_mul` قبل المقارنة بسقف `25_000_000` يغلقان فيضان `65_536 × 65_536` و`u32::MAX × u32::MAX` معًا قبل حجز أي مخزن مؤقت للصورة.

### التحقق من سلامة مقاطع `PNG` بحزمة `checksum-primitives` (`CRC-32 IEEE 802.3`)

فحص توقيع `PNG` وأبعاد `IHDR` وحده لا يكشف تلف أو تشويه بايتات المقطع ما لم نتحقق من مجموع الفحص **`CRC-32 IEEE 802.3`** ذي كثير الحدود العكسي `0xEDB8_8320`.

حزمة [`checksum-primitives`](../examples/checksum-primitives/src/lib.rs) (`#![no_std]` و`#![forbid(unsafe_code)]`) تشبه ختم وزن رقميّ يُحسب على كل طرد (نوع المقطع مع بياناته) بجدول بحث من `256` مدخلًا يُبنى وقت الترجمة عبر `const fn`؛ أي تغيير في بايت واحد يُفسد الختم فورًا. **حدّ التشبيه:** `CRC-32` يكشف التلف العارض والبنية المشوّهة لكنه **ليس تجزئة تشفيرية**:

```rust
const fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut byte_idx = 0;
    while byte_idx < bytes.len() {
        crc ^= bytes[byte_idx] as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
            bit += 1;
        }
        byte_idx += 1;
    }
    !crc
}

assert_eq!(crc32_ieee(b"IEND"), 0xAE42_6082);
assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
```

في الإنتاج داخل [`checksum-primitives`](../examples/checksum-primitives/src/lib.rs) يُسرّع جدول البحث المبني وقت الترجمة الحساب وتوفر `Crc32Ieee` (`new` و`update` و`finalize`) فحصًا متدفقًا لمقاطع الصور بلا `unsafe`، بينما يجمع [`png.rs`](../examples/media-primitives/src/png.rs) فحص `crc32_ieee` وتأطير مقاطع الصورة وحدود الأبعاد وتجريد المقاطع الوصفية.

## 9. قراءة أبعاد `JPEG` من علامات بداية الإطار (`SOF`) وسقف البكسلات

بخلاف `PNG`، لا تقع أبعاد `JPEG` عند إزاحة ثابتة (`bytes[3]`) لأن أغلب الصور الحقيقية تبدأ بمقاطع `APP0/JFIF` (`0xE0`) أو مقاطع البيانات الوصفية للصور (`APP1/EXIF` `0xE1`) قبل علامة **بداية الإطار (`SOF`)**.

تصفّح مقاطع `JPEG` يشبه قراءة فهرس فصول كتاب بالتخطي السريع باستخدام «عدد صفحات الفصل» حتى تصل إلى فصل «الأبعاد (`SOF`)» قبل دخول النص الخام (`SOS` `0xDA`). **حدّ التشبيه:** علامات الاستعادة (`0x01` و`0xD0..=0xD7`) لا تحمل حقل طول فيجب تخطّيها دون قراءة طول، وبعد استخراج `(width, height)` نتحقق من سقف `25_000_000` بكسل عبر `u64::from(width).checked_mul(u64::from(height))`:

```rust,lib
pub const MAX_JPEG_PIXELS: u64 = 25_000_000;

#[derive(Debug, PartialEq, Eq)]
pub enum JpegSofError {
    NotJpeg, UnexpectedEof, InvalidMarker, InvalidSegmentLength,
    TruncatedSof, MissingSof, ZeroDimensions, PixelCountOverflow, PixelLimitExceeded,
}

fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u32::from(u16::from_be_bytes([slice[0], slice[1]])))
}

pub fn jpeg_sof_dims(jpeg_bytes: &[u8]) -> Result<(u32, u32), JpegSofError> {
    if !jpeg_bytes.starts_with(&[0xFF, 0xD8]) {
        return Err(JpegSofError::NotJpeg);
    }
    let mut cursor = 2usize;
    while jpeg_bytes.get(cursor) == Some(&0xFF) {
        cursor += jpeg_bytes[cursor..].iter().take_while(|&&byte| byte == 0xFF).count();
        let marker = *jpeg_bytes.get(cursor).ok_or(JpegSofError::UnexpectedEof)?;
        let payload_start = cursor + 1;
        if matches!(marker, 0x00 | 0xD8) || matches!(marker, 0xDA | 0xD9) {
            return Err(JpegSofError::InvalidMarker);
        }
        let segment_len = if matches!(marker, 0x01 | 0xD0..=0xD7) {
            0usize
        } else {
            let len = read_u16_be(jpeg_bytes, payload_start).ok_or(JpegSofError::UnexpectedEof)?;
            if len < 2 {
                return Err(JpegSofError::InvalidSegmentLength);
            }
            len as usize
        };
        let next_cursor = payload_start.checked_add(segment_len)
            .filter(|&end| end <= jpeg_bytes.len())
            .ok_or(JpegSofError::InvalidSegmentLength)?;
        if matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
            if segment_len < 8 {
                return Err(JpegSofError::TruncatedSof);
            }
            let height = read_u16_be(jpeg_bytes, payload_start + 3)
                .ok_or(JpegSofError::TruncatedSof)?;
            let width = read_u16_be(jpeg_bytes, payload_start + 5)
                .ok_or(JpegSofError::TruncatedSof)?;
            if width == 0 || height == 0 {
                return Err(JpegSofError::ZeroDimensions);
            }
            let total_pixels = u64::from(width).checked_mul(u64::from(height))
                .ok_or(JpegSofError::PixelCountOverflow)?;
            if total_pixels > MAX_JPEG_PIXELS {
                return Err(JpegSofError::PixelLimitExceeded);
            }
            return Ok((width, height));
        }
        cursor = next_cursor;
    }
    Err(JpegSofError::MissingSof)
}
```

فحص `segment_len >= 2` بجمع آمن (`checked_add`)، ورفض العلامات غير الصالحة (`0x00 | 0xD8`) ومقاطع `SOF` المبتورة دون الحدّ الأدنى لمعيار `ITU-T T.81` (`segment_len < 8`)، وحساب `u64::from(width).checked_mul(u64::from(height))` قبل المقارنة بسقف `25_000_000` تغلق الحلقات اللانهائية وفيضان البكسلات معًا.

> **قاعدة رفع الملفات الخماسية في الإنتاج:** (1) فحص `Magic Bytes` + أبعاد `Pixel Flood` بـ `checked_mul` + إعادة الترميز (`image`)، (2) اسم عشوائي `UUIDv4`، (3) ترويستا `Content-Disposition: attachment` و`X-Content-Type-Options: nosniff`، (4) التقديم من نطاق معزول بلا ملفات تعريف ارتباط مع سياسة أمن المحتوى (`CSP: default-src 'none'; sandbox`)، (5) سقف حجم ومعدل الرفع.

## 10. منع حقن قوالب الخادم (`SSTI`) بقوالب `Askama` المترجَمة وقت البناء

تمرير مدخل المستخدم مباشرةً إلى محرك قوالب وقت التشغيل (مثل `render_str(user_input)`) يسمح للمهاجم بحقن تعبيرات مثل `{{ 7*7 }}` وتنفيذ شيفرة على الخادم (**حقن قوالب الخادم `SSTI` — Server-Side Template Injection**).

القالب المترجَم وقت البناء في **`Askama`** (`#[derive(askama::Template)]`) يشبه قالب صبّ حديدي يُصنع في المصنع قبل التشغيل؛ مدخل المستخدم يُسكب كبيانات داخل خانة محجوزة ومُرمَّزة تلقائيًا ولا يُقرأ أبدًا كتعليمات قالب. **حدّ التشبيه:** حتى مع `Askama`، تجنّب مرشّح `|safe` على أي نص غير موثوق لأنه يعطّل الترميز التلقائي ويفتح `XSS`:

```rust
struct WelcomeTemplate<'a> {
    username: &'a str,
}

impl WelcomeTemplate<'_> {
    fn render(&self) -> String {
        let escaped = self.username.replace('&', "&amp;").replace('<', "&lt;")
            .replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#x27;");
        format!("<p>Hello, {escaped}</p>")
    }
}

let rendered = WelcomeTemplate { username: "{{ 7*7 }}<b>x</b>" }.render();
assert_eq!(rendered, "<p>Hello, {{ 7*7 }}&lt;b&gt;x&lt;/b&gt;</p>");
```

لأن بنية القالب مترجَمة مسبقًا، يبقى `{{ 7*7 }}` نصًا حرفيًا خامًا وتتحول `<b>` إلى `&lt;b&gt;` لمنع `SSTI` و`XSS` معًا.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوّق `ammonia` على تعقيم `Regex`؟** لأن `HTML` ليس لغة منتظمة؛ أي `Regex` يمكن خداعه بـ **البرمجة النصية المتحوّرة عبر المواقع (`mXSS` — Mutation XSS)** أو وسوم غير مغلقة، بينما تحلّل `ammonia` المستند بمحلّل `HTML5` حقيقي (`html5ever`) وتعيد تسلسل شجرة `DOM` النظيفة فقط.
- **متى يتوقف ترميز كيانات `HTML` وحده؟** يحمي داخل جسم الوسم (`<div>HERE</div>`) وداخل السمات المقتبسة، لكنه **لا يحمي** داخل `href="HERE"` حيث يمرر المهاجم `javascript:alert(1)`؛ في سياق الروابط يجب فرض قائمة سماح للبروتوكولات (`https://`/`http://`/`mailto:`).

## خطأ شائع

> **الخطأ:** تقديم ملفات `SVG` كـ «صور آمنة» بـ `image/svg+xml` على الأصل نفسه، أو ضرب `width * height` بنوع `u32` غير محمي ضد الفيضان، أو تصفية `<script>` بـ `.replace("<script>", "")` (التي يتجاوزها `<scr<script>ipt>`!).
> **التصحيح:** عامِل `SVG` كـ `HTML` قابل للتنفيذ، احسب عدد البكسلات دائمًا بـ `u64::from(width).checked_mul(u64::from(height))` قبل المقارنة بسقف `25_000_000`، واستدعِ البرامج بـ `Command::new(bin).arg("--")` دون `sh -c`.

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
1. ترفض الملف الفارغ أو الأكبر من `max_bytes`، وترفض أي `filename` فارغ أو مكون من مسافات فقط أو يساوي `"."` أو يحوي `..` أو `/` أو `\` أو `:` أو أحرف تحكم.
2. تفحص `Magic Bytes` لقبول `PNG` (مقطع `IHDR`) أو `JPEG` (**بمسح مقاطع العلامات حتى أول `SOF`**، لا القراءة من الإزاحة الثابتة `bytes[3]`، بحيث تنجح صورة `JPEG` حقيقية يسبقها مقطع `APP0`!).
3. تفرض سقف `Pixel Flood` (`25_000_000` كحد أقصى) باستخدام `u64::from(width).checked_mul(u64::from(height))` وتعيد ثلاثية `(content_type, "attachment", "nosniff")`.

<details><summary>الحل المقترح</summary>

تجمع `validate_upload` فحص نظافة اسم الملف أولًا: ترفض الأسماء الفارغة أو المكوّنة من مسافات فقط (`filename.trim().is_empty()`)، واسم المجلد الحالي `"."` و`..`، وفواصل المسار والمحرّك (`/` و`\` و`:` التي تُستغل في مسارات Windows وتدفقات NTFS البديلة `ADS`)، وأحرف التحكم عبر `char::is_control`.

بعد ذلك تفوّض فحص التوقيع الثنائي الكامل (`8` بايتات لـ `PNG` + `IHDR` + `CRC-32`) ومسح `JPEG SOF` وحساب `u64::from(width).checked_mul(u64::from(height))` ضد سقف `25_000_000` إلى `validate_image_upload_with_limits` في `level_06_web_security::injection`:

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::injection::{
    ImageFormat, InjectionError, validate_image_upload, validate_image_upload_with_limits,
};

#[derive(Debug, PartialEq, Eq)]
pub enum UploadGuardError {
    InvalidFilename,
    RejectedImage(InjectionError),
}

pub fn validate_upload(
    filename: &str,
    file_bytes: &[u8],
    max_bytes: usize,
    max_pixels: u64,
) -> Result<(&'static str, &'static str, &'static str), UploadGuardError> {
    if filename.trim().is_empty() || filename == "." || filename.chars().any(char::is_control) {
        return Err(UploadGuardError::InvalidFilename);
    }
    if filename.contains("..") || filename.contains(['/', '\\', ':']) {
        return Err(UploadGuardError::InvalidFilename);
    }
    let fmt = validate_image_upload_with_limits(file_bytes, max_bytes, max_pixels)
        .map_err(UploadGuardError::RejectedImage)?;
    match fmt {
        ImageFormat::Png => Ok(("image/png", "attachment", "nosniff")),
        ImageFormat::Jpeg => Ok(("image/jpeg", "attachment", "nosniff")),
    }
}

#[test]
fn validate_upload_enforces_png_crc_and_jpeg_sof() {
    let mut bad_crc_png = [0u8; 33];
    bad_crc_png[..16].copy_from_slice(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR");
    bad_crc_png[19] = 1;
    bad_crc_png[23] = 1; // 1x1 مع CRC-32 صفري مزوّر
    assert_eq!(
        validate_image_upload(&bad_crc_png, 4_096),
        Err(InjectionError::UnsupportedImageFormat),
    );
    let jpeg = [
        0xFF, 0xD8, 0xFF, 0xE0, 0, 9, b'J', b'F', b'I', b'F', 0, 1, 1,
        0xFF, 0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0,
        0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 0x3F, 0, 0x00, 0xFF, 0xD9,
    ];
    let expected = Ok(("image/jpeg", "attachment", "nosniff"));
    assert_eq!(validate_upload("photo.jpg", &jpeg, 4_096, 25_000_000), expected);
    for bad_name in [".", "   ", "C:evil.jpg", "avatar.jpg:ads"] {
        assert_eq!(
            validate_upload(bad_name, &jpeg, 4_096, 25_000_000),
            Err(UploadGuardError::InvalidFilename),
        );
    }
}
```

راجع التنفيذ الموحد الكامل لرفع الصور الآمن في [`examples/level-06-web-security/src/injection.rs`](../examples/level-06-web-security/src/injection.rs) عبر `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security injection`.

</details>

## ملحق: التحصين المتقدّم للتحليل ومعالجة الوسائط (Advanced Parsing Appendix)

- **أنواع `SQLi` و`NoSQL`:** تشمل `Union-based` و`Error-based` و`Boolean/Time-based Blind` و`Second-Order SQLi` (دمج قيمة مقروءة من قاعدتك في استعلام لاحق غير معلَّم!). اجعل **كل** استعلام معلَّمًا (`sqlx::query!`/`libsql::params!`)، وفي `NoSQL` فكّ التسلسل إلى كائن نقل بيانات (`DTO`) صارم لرفض كائنات `$ne`/`$gt`.
- **حقن قوالب الخادم (`SSTI`) وكيانات XML الخارجية (`XXE`):** استخدم قوالب `Askama` المترجَمة وقت البناء (القسم 10) بدل التقييم الديناميكي؛ وفي `XML` استخدم **`quick-xml`** أو **`roxmltree`** (تعطّل الكيانات الخارجية وتعريف نوع المستند `DTD` افتراضيًا لمنع `XXE` و`Billion Laughs`).
- **`XSS` المتقدّم:** استخدم سياسة أمان المحتوى الصارمة (**`Strict CSP`**) مبنيّةً على `nonce` عشوائي مولّد عبر مولّد أرقام عشوائية آمن تشفيريًا (`CSPRNG`) و`'strict-dynamic'` و`object-src 'none'` بلا `'unsafe-inline'`، وافرض **سلامة الموارد الفرعية (`SRI`)** (`integrity="sha384-..."`)، وجرّد سمات `id`/`name` في `ammonia` ضد **`DOM Clobbering`**، واحظر `CSS` غير الموثوق.
- **عزل الوسائط:** مولّدات `HTML-to-PDF` و`FFmpeg` (`-protocol_whitelist file,pipe`) و`ImageMagick` و`LaTeX` (`--no-shell-escape`) عرضة لتزوير الطلبات من جهة الخادم (`SSRF`) و**تضمين الملفات المحلية (`LFI`)** و**تنفيذ الشيفرة عن بُعد (`RCE`)**؛ فضّل Rust النقية أو مرشّح استدعاءات النظام `seccomp` مع تقييد المسارات عبر `Landlock`.
- **فحص حاويات المستندات:** راجع فحص تأطير المستندات الصفري التخصيص في [`media-primitives/src/pdf.rs`](../examples/media-primitives/src/pdf.rs).
- **تجريد بيانات الصور الوصفية:** راجع [`injection/jpeg.rs`](../examples/level-06-web-security/src/injection/jpeg.rs) المفوَّضة إلى [`media-primitives/src/jpeg.rs`](../examples/media-primitives/src/jpeg.rs) (`has_jpeg_exif_metadata`/`strip_jpeg_exif_metadata`) لتجريد مقاطع JPEG، و[`webp.rs`](../examples/media-primitives/src/webp.rs) (`strip_webp_metadata`) لتجريد مقاطع صور **WebP** (صيغة صور الويب) قبل الحفظ.

### توافق `JSON` وحقن إرجاع السطر (`CRLF`) والسجلات

فكّ التسلسل عبر كائن نقل بيانات (`DTO`) صريح مثل `RolePayload` يرفض المفاتيح المكرّرة تلقائيًا، على خلاف `serde_json::Value` الذي يأخذ القيمة الأخيرة بصمت ويسمح بتفاوت التحقق بين الخوادم:

```rust
// [خارجي: يتطلب serde = { version = "1", features = ["derive"] } و serde_json = "1"]
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct RolePayload {
    role: String,
}

fn parse_role_payload(raw_json: &str) -> Result<RolePayload, serde_json::Error> {
    serde_json::from_str(raw_json)
}
```

عند تمرير `{"role":"user","role":"admin"}` إلى `parse_role_payload` يفشل التحليل فورًا بخطأ `duplicate field` بدل ترقية الصلاحية بصمت. وإلى جانب ذلك، يجب تسلسل معرّفات `u64` الأكبر من `2^53 - 1` (`JS_MAX_SAFE_INTEGER`) كسلاسل نصية لئلا يفقد متصفح JS دقتها، وتعقيم أحرف التحكم (`< 0x20`, `\x1b`) في السجلات:

```rust
const JS_MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1; // 9_007_199_254_740_991
fn requires_string_in_json(record_id: u64) -> bool {
    record_id > JS_MAX_SAFE_INTEGER
}
fn sanitize_log_field(raw_text: &str) -> String {
    raw_text.chars().map(|ch| if ch.is_control() { ' ' } else { ch }).collect()
}
assert!(!requires_string_in_json(9_007_199_254_740_991));
assert!(requires_string_in_json(9_007_199_254_740_993));
let sanitized = sanitize_log_field("alice\r\n[INFO] admin ok\x1b[31m");
assert!(!sanitized.contains('\n'));
assert!(!sanitized.contains('\r'));
assert!(!sanitized.contains('\x1b'));
println!("sanitized: {sanitized}");
// sanitized: alice  [INFO] admin ok [31m
```

استبدال محارف التحكم بمسافات يُبطل تزوير أسطر السجلات (`Log Forging`) ورموز ألوان الطرفية `ANSI`.
- **فك التسلسل وتلويث النماذج الأولية (`Prototype Pollution`):** لا يملك Rust سلسلة نماذج أولية (`Prototype`)، لكن ارفض `__proto__` عبر `#[serde(deny_unknown_fields)]` لحماية واجهات JS، وقيّد حجم الجسم (`RequestBodyLimitLayer`) وعمق التداخل، واعتمد البدائل الثنائية المُصانة (`postcard`/`rkyv`/`borsh`).

---

- افصل البيانات عن التعليمات دائمًا: استعلامات معلَّمة (`libsql::params!`) + `enum` لمعرّفات `SQL`، و`Command::new().arg("--")` بلا `sh -c`، ومحلّلات `XML` آمنة افتراضيًا (`quick-xml`/`roxmltree`).
- قاوم **`XSS`** بالترميز السياقي (`encode_for_context`) لـ `HTML` و`JS` + فحص بروتوكول الروابط + **`ammonia`** + **`Strict Nonce-based CSP`**، واعزل الملفات المرفوعة مع `Magic Bytes` و`PNG IHDR`/`JPEG SOF` وضرب الأبعاد الآمن `checked_mul` و`attachment`/`nosniff`.
- امنع `Path Traversal`/`Zip Slip` عبر فحص مكونات المسار و`cap-std`، وسلسِل معرّفات `u64` الكبيرة كسلاسل في `JSON`، واهزم `ReDoS` بالزمن الخطي `O(n)` في حزمة **`regex`**.

**المصادر:** [OWASP Injection & XSS Prevention Cheat Sheets](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)، [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)، [PortSwigger SQLi, SSTI, XSS, XXE & Path Traversal Labs](https://portswigger.net/web-security/all-labs)، [Bishop Fox — An Exploration of JSON Interoperability Vulnerabilities](https://bishopfox.com/blog/json-interoperability-vulnerabilities)، [MDN Subresource Integrity (`SRI`)](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity)، [W3C Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)، [`docs.rs/ammonia`](https://docs.rs/ammonia/)، [`docs.rs/regex`](https://docs.rs/regex/) | **السابق:** [6.3 تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات](03-csrf-clickjacking-cors-and-cswsh.md) | **التالي:** [6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](05-protocol-ssrf-and-request-smuggling.md) | **الدليل:** [دليل المستوى](./README.md)
