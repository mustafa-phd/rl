# 5.1 واجهات الويب و `HTTP`: `Axum` و `hyper` و `reqwest`

عندما تفتح موقعًا أو تطبيقًا على هاتفك، يرسل جهازك **طلب HTTP** (مثل «أعطني حالة الخادم» أو «أعطني بيانات المستخدم رقم 7») إلى خادم يستمع على منفذ شبكة، فيعيد الخادم **استجابة HTTP** تحتوي رمز حالة (مثل `200 OK`) وجسمًا نصيًا أو `JSON`.

في لغة Rust، تبني خادم الويب بسهولة وأمان أنواع عبر إطار **`Axum`**، وترسل طلبات HTTP صادرة إلى خدمات أخرى عبر مكتبة **`reqwest`**، بينما يعمل محرّك **`hyper`** السريع تحت كليهما للتعامل مع اتصالات الشبكة وبروتوكول HTTP.

**خريطة الدرس:** نبدأ بتشغيل خادم `Axum` كامل وصغير ورؤية طلبه واستجابته الفعلية، ثم نتدرّج بفكرة واحدة في كل قسم: التوجيه وأفعال HTTP، ثم استخراج المعاملات من المسار والاستعلام، ثم إرسال واستقبال `JSON`، ثم مشاركة الحالة بـ `State<Arc<...>>`، ثم إرسال طلب HTTP فعلي بـ `reqwest`، ثم فهم دور `hyper` تحت الغطاء، ونختم بملحق التحصين المتقدّم للإنتاج.

> **حدود الملكية والترابط المنهجي:** يبني هذا الدرس (**5.1**) خدمات `HTTP` باستخدام `Axum` و `reqwest` و `hyper` فوق أساسيات `async`/`await` في Rust.

- **قراءة تعمّقية اختيارية (وقت التشغيل `Tokio` والمهام غير المتزامنة):** [4.5 أوقات التشغيل غير المتزامنة (`Tokio`)](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md).
- **للتوسّع في خدمات `gRPC` وطبقات الوسيط (`tower`):** راجع [5.1ب خدمات gRPC وطبقات الوسيط](01b-grpc-tonic-and-tower-middleware.md).

## أول خادم ويب يعمل فعليًا بـ `Axum`

قبل أي نظرية، لنشغّل أصغر خادم ويب حقيقي يستجيب لمسارين: `/health` للتحقق من أن الخادم حيّ، و `/hello/{name}` للترحيب بأي اسم يكتبه المتصل في الرابط. السمة `#[tokio::main]` تشغّل وقت التشغيل غير المتزامن `Tokio` كي يتمكن الخادم من خدمة آلاف الاتصالات بالتوازي.

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{extract::Path, routing::get, Router};

async fn health() -> &'static str { "ok" }
async fn hello(Path(name): Path<String>) -> String { format!("Hello, {name}!") }

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/health", get(health)).route("/hello/{name}", get(hello));
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(tcp, app).await
}
```

بعد تشغيل الخادم عبر `cargo run`، افتح طرفية أخرى وأرسل طلبًا حقيقيًا باستخدام أداة `curl` لترى كيف يتحدث المتصل مع الخادم:

```bash
curl -i http://127.0.0.1:3000/health
curl -i http://127.0.0.1:3000/hello/Nadia
```

يردّ خادم `Axum` باستجابة HTTP كاملة تتكون من سطر الحالة (`200 OK`) وترويسات الوصف (`content-type` و `content-length`) ثم جسم الاستجابة:

```http
HTTP/1.1 200 OK
content-type: text/plain; charset=utf-8
content-length: 13

Hello, Nadia!
```

بـ 15 سطرًا فقط، بنيت خادم HTTP غير متزامن يفحص المسار، ويستخرج الاسم `Nadia` تلقائيًا، ويعيد استجابة صالحة. الآن لنفهم كل لبنة خطوةً بخطوة.

## 1. التوجيه وأفعال HTTP (`Routing & HTTP Methods`)

كل طلب HTTP يصل إلى الخادم يحمل معلومتَين أساسيتَين: **الفعل (`Method`)** الذي يصف نية المتصل، و**المسار (`Path`)** الذي يحدد المورد المطلوب. في `Axum`، يمثّل النوع **`Router`** جدول توجيه يربط كل زوج `(مسار، فعل)` بدالة معالجة غير متزامنة (`async fn` تُسمّى **Handler**).

- **`GET`:** لقراءة بيانات دون تعديل حالة الخادم (مثل قراءة قائمة الملاحظات).
- **`POST`:** لإنشاء مورد جديد على الخادم (مثل إضافة ملاحظة جديدة).
- **`PUT` / `PATCH`:** لتحديث مورد قائم كاملًا أو جزئيًا.
- **`DELETE`:** لحذف مورد قائم.

المثال التالي يربط أكثر من فعل على المسار نفسه باستخدام `.route(...)` في `Axum 0.8`:

```rust
// [خارجي: يتطلب axum = "0.8"]
use axum::{http::StatusCode, routing::{delete, get}, Router};

async fn list_notes() -> &'static str {
    "note-1, note-2"
}

async fn create_note() -> (StatusCode, &'static str) {
    (StatusCode::CREATED, "created")
}

async fn remove_note() -> StatusCode {
    StatusCode::NO_CONTENT
}

fn notes_router() -> Router {
    Router::new()
        .route("/notes", get(list_notes).post(create_note))
        .route("/notes/{id}", delete(remove_note))
}
```

لاحظ أن إرجاع `(StatusCode::CREATED, "created")` يضبط رمز الحالة إلى `201 Created` مع نص الاستجابة، بينما إرجاع `StatusCode::NO_CONTENT` يرسل `204 No Content` بلا جسم.

## 2. استخراج البيانات من المسار والاستعلام (`Path` و `Query`)

غالبًا ما يمرّر العميل معطيات داخل عنوان الرابط نفسه، بطريقتين قياسيتين في HTTP:
- **معاملات المسار (`Path Parameters`):** جزء ثابت من بنية الرابط مثل `/users/42`، ونكتبها في `Axum 0.8` بين قوسين معقوفين **`/users/{id}`** (وليس الصيغة القديمة `:id` من `Axum 0.7`).
- **معاملات الاستعلام (`Query Parameters`):** أزواج مفتاح وقيمة تأتي بعد علامة `?` مثل `/users?page=2&limit=10`.

يوفّر `Axum` **مستخرجات مقيّدة بالأنواع (`Extractors`)** مثل `Path<u64>` و `Query<Pagination>` تحلّل النص الوارد وتحوّله تلقائيًا إلى أنواع Rust. إذا أرسل العميل `/users/abc` بدل رقم صحيح، يرفض `Axum` الطلب فورًا برمز `400 Bad Request` قبل أن يصل إلى دالتك أصلًا.

```rust
// [خارجي: يتطلب axum = "0.8" و serde = { version = "1", features = ["derive"] }]
use axum::{extract::{Path, Query}, routing::get, Router};
use serde::Deserialize;

#[derive(Deserialize)]
struct Pagination {
    page: Option<u32>,
    limit: Option<u32>,
}

async fn get_user(Path(id): Path<u64>) -> String {
    format!("user #{id}")
}

async fn list_users(Query(q): Query<Pagination>) -> String {
    let page = q.page.unwrap_or(1);
    let limit = q.limit.unwrap_or(20);
    format!("page={page}, limit={limit}")
}

fn users_router() -> Router {
    Router::new()
        .route("/users/{id}", get(get_user))
        .route("/users", get(list_users))
}
```

عند إرسال `GET /users?page=2&limit=10`، تفكّ سمة `Deserialize` من مكتبة `serde` القيم تلقائيًا داخل `Pagination` ويعيد الخادم النص `page=2, limit=10`.

## 3. استقبال وإرسال `JSON` عبر `serde` و `axum::Json`

تعتمد معظم واجهات الويب الحديثة على صيغة **`JSON`** لتبادل البيانات المهيكلة. في `Axum`، نعرّف هيكلًا للمدخلات يطبّق `Deserialize` وهيكلًا للمخرجات يطبّق `Serialize`، ثم نستخدم الغلاف **`Json<T>`** كمستخرج للطلب وكمخرج للاستجابة في الوقت نفسه.

```rust
// [خارجي: يتطلب axum = "0.8" و serde = { version = "1", features = ["derive"] }]
use axum::{http::StatusCode, routing::post, Json, Router};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct CreateItem {
    title: String,
}

#[derive(Serialize)]
struct ItemReply {
    id: u64,
    title: String,
}

async fn create_item(Json(input): Json<CreateItem>) -> (StatusCode, Json<ItemReply>) {
    let reply = ItemReply { id: 1, title: input.title };
    (StatusCode::CREATED, Json(reply))
}

fn items_router() -> Router {
    Router::new().route("/items", post(create_item))
}
```

لنجرّب إرسال طلب `POST` يحمل جسم `JSON` إلى المسار `/items`:

```bash
curl -i -X POST http://127.0.0.1:3000/items \
  -H "content-type: application/json" \
  -d '{"title":"Learn Axum"}'
```

يحلّل `Axum` الجسم تلقائيًا إلى `CreateItem`، ويضبط ترويسة `content-type: application/json` في الرد، ويعيد الاستجابة التالية:

```http
HTTP/1.1 201 Created
content-type: application/json

{"id":1,"title":"Learn Axum"}
```

## 4. مشاركة الحالة بين الطلبات (`State<Arc<...>>`)

حتى الآن لم يحتفظ خادمنا بأي بيانات مشتركة بين الطلبات (مثل إعدادات التطبيق أو عدّاد طلبات أو اتصال قاعدة بيانات). لأن `Axum` يشغّل المعالجات بالتوازي على عدة خيوط في `Tokio`، نحتاج إلى مؤشّر مشاركة آمن بين الخيوط هو **`Arc<T>`** (عدّاد مراجع ذرّي)، ومع **`RwLock`** أو نوع ذرّي مثل `AtomicU64` إذا أردنا تعديل الحالة بأمان.

نربط الحالة بالموجّه مرة واحدة عبر `.with_state(state)`، ثم نستخرجها داخل أي معالج عبر `State(state): State<Arc<VisitCounter>>`:

```rust
// [خارجي: يتطلب axum = "0.8"]
use axum::{extract::State, routing::get, Router};
use std::sync::{atomic::{AtomicU64, Ordering}, Arc};

struct VisitCounter {
    hits: AtomicU64,
}

async fn count_hit(State(state): State<Arc<VisitCounter>>) -> String {
    let n = state.hits.fetch_add(1, Ordering::Relaxed) + 1;
    format!("visits={n}")
}

fn stateful_router() -> Router {
    let state = Arc::new(VisitCounter { hits: AtomicU64::new(0) });
    Router::new()
        .route("/visits", get(count_hit))
        .with_state(state)
}
```

كل طلب يصل إلى `GET /visits` يقرأ النسخة المشتركة نفسها عبر `Arc::clone` الرخيص (يزيد عدّاد المراجع فقط دون نسخ البيانات)، فيطبع `visits=1` ثم `visits=2` وهكذا.

### خطأ قريب (Near-Miss): استخدام `Rc<T>` بدل `Arc<T>` للحالة المشتركة

قد يظن المبتدئ أن أي مؤشّر مشاركة مرجعي يكفي لتمرير الحالة إلى موجّه `Axum`، لكن `Rc<T>` غير آمن للنقل بين خيوط `Tokio` المتعددة، فيرفضه المترجم فورًا عند فحص قيد `Send + Sync`:

```rust
use std::rc::Rc;

fn require_send_sync<T: Send + Sync>(_: T) {}

// ❌ تمرير Rc<T> كحالة مشتركة لخادم Axum متعدد الخيوط بدل Arc<T>
require_send_sync(Rc::new(String::from("cfg"))); // E0277: `Rc<String>` is not Send/Sync
```

**لماذا يفشل؟** معالجات `Axum` تعمل فوق `tokio` متعدد الخيوط وتشترط `Send + Sync + 'static` للحالة المشتركة؛ استخدم **`Arc<T>`** (ومعه `RwLock`/`Mutex` أو `Atomic*` عند التعديل) بدل `Rc<T>`.

## 5. إرسال طلب HTTP فعلي بـ `reqwest`

الآن نعكس الدور: بدل استقبال الطلبات، نريد لبرنامج Rust أن **يرسل طلب HTTP صادرًا** إلى خادم آخر (مثل خادمنا على المنفذ `3000` أو واجهة خارجية) ويقرأ رمز الحالة وجسم `JSON`. المكتبة القياسية لهذه المهمة هي **`reqwest`**.

الفكرة الأساسية في `reqwest` بسيطة: تنشئ **`reqwest::Client`** مرة واحدة، ثم تستدعي `.get(url).send().await?` لإرسال الطلب، وتقرأ الاستجابة عبر `.status()` أو `.text().await?` أو `.json::<T>().await?`.

```rust
// [خارجي: يتطلب reqwest = { version = "0.12", features = ["json"] } و serde و tokio = "1"]
use serde::Deserialize;
use std::time::Duration;

#[derive(Debug, Deserialize)]
struct ItemReply {
    id: u64,
    title: String,
}

async fn fetch_item(client: &reqwest::Client) -> Result<ItemReply, reqwest::Error> {
    let resp = client.get("http://127.0.0.1:3000/items/1").send().await?;
    println!("status={}", resp.status());
    let item: ItemReply = resp.json().await?;
    Ok(item)
}

#[tokio::main]
async fn main() -> Result<(), reqwest::Error> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()?;
    let item = fetch_item(&client).await?;
    println!("fetched: #{} {}", item.id, item.title);
    Ok(())
}
```

عند استدعاء الدالة أمام خادم يعيد `200 OK` مع جسم `{"id":1,"title":"Learn Axum"}`، تحصل على المخرج الفعلي التالي:

```text
status=200 OK
fetched: #1 Learn Axum
```

**قاعدة ذهبية مع `reqwest`:** لا تستدعِ `reqwest::Client::new()` داخل كل طلب أو داخل حلقة؛ أنشئ عميلًا واحدًا فقط وشاركه (نسخه عبر `.clone()` رخيص لأنه مبني على `Arc` داخليًا) كي يستفيد برنامجك من **إعادة استخدام اتصالات TCP و TLS (`Connection Pooling`)** بدل فتح مصافحة TLS جديدة مع كل طلب.

## 6. ما الذي يعمل تحت الغطاء؟ النموذج الذهني لـ `hyper`

أين موقع **`hyper`** في كل ما سبق؟ **`hyper`** هو محرّك HTTP منخفض المستوى (يدعم `HTTP/1.1` و `HTTP/2`) الذي يقرأ بايتات الشبكة من `TCP` ويحلّل ترويسات HTTP ويضبط تدفّق الأجسام. نادرا ما تكتب تطبيق أعمال كاملًا بـ `hyper` وحده، لكن كلًا من `Axum` و `reqwest` مبنيّان فوقه:

```text
  الطلبات الواردة (Server)                      الطلبات الصادرة (Client)
  TCP Socket                                    تطبيقك (Rust async fn)
      │                                                   │
      ▼                                                   ▼
  hyper (محرّك HTTP/1.1 & HTTP/2)              reqwest (عميل مريح + JSON + Pool)
      │                                                   │
      ▼                                                   ▼
  tower (طبقات الوسيط: مهل، تسجيل، حدود)        hyper (محرّك HTTP/1.1 & HTTP/2)
      │                                                   │
      ▼                                                   ▼
  Axum (Router + Path/Query/Json/State)         TCP / TLS Socket
```

يبسّط الجدول التالي دور كل حزمة ومتى تختارها مباشرةً:

| الحزمة | الدور الأساسي | متى تختارها؟ |
| --- | --- | --- |
| **`Axum`** | إطار بناء خوادم HTTP بموجّه ومستخرجات مقيّدة بالأنواع | بناء واجهات REST وخدمات الويب الإنتاجية بأقل تعقيد |
| **`reqwest`** | عميل HTTP مريح مع `TLS` و `JSON` و `Connection Pooling` | استدعاء أي واجهة HTTP خارجية من داخل برنامج Rust |
| **`hyper`** | محرّك HTTP/1.1 و HTTP/2 منخفض المستوى فائق الأداء | بناء بروكسي مخصص، موازن أحمال، أو بوابة شبكة منخفضة المستوى |

## مثال عملي: نمذجة موجّه HTTP وحالة مشتركة بـ `std` فقط

لترسيخ ما تعلّمناه دون تبعيات خارجية، لنبنِ نموذجًا مصغّرًا قابلًا للتشغيل بـ `std` فقط يحاكي موجّه `Axum` مع حالة مشتركة `Arc<VisitCounter>` (عدّاد زيارات ذرّي) ومساري `/health` و `/hello/{name}`، ويُرجع رمز حالة HTTP مناسبًا (`200` أو `404`):

```rust
use std::sync::{atomic::{AtomicU64, Ordering}, Arc};

struct VisitCounter {
    visits: AtomicU64,
}

fn route(state: &Arc<VisitCounter>, method: &str, path: &str) -> (u16, String) {
    if (method, path) == ("GET", "/health") {
        return (200, "ok".into());
    }
    if method == "GET" {
        if let Some(name) = path.strip_prefix("/hello/") {
            if !name.is_empty() {
                let n = state.visits.fetch_add(1, Ordering::Relaxed) + 1;
                return (200, format!("Hello, {name}! (visit #{n})"));
            }
        }
    }
    (404, "not found".into())
}

let state = Arc::new(VisitCounter { visits: AtomicU64::new(0) });
let (s1, b1) = route(&state, "GET", "/health");
let (s2, b2) = route(&state, "GET", "/hello/Nadia");
let (s3, b3) = route(&state, "POST", "/unknown");

println!("health => {s1} {b1}");
// health => 200 ok
println!("hello  => {s2} {b2}");
// hello  => 200 Hello, Nadia! (visit #1)
println!("miss   => {s3} {b3}");
// miss   => 404 not found
```

> **حزمة عملية:** راجع تطبيق `Axum` الكامل مع الاختبارات في [`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs) ووحدة أنماط REST في [`examples/level-05-web-db/src/rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs).

> **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_user_id` و `admit_request` و `probe_status` و `EnvSecret::from_non_empty` في [`ex-05-web-db::http_probes`](../exercises/ex-05-web-db/src/http_probes.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق نموذج المستخرجات في `Axum`؟** لأنه ينقل التحقق من شكل المسار والـ `JSON` إلى توقيع الدالة وقت الترجمة، فتكتب معالجات قصيرة وصافية لا تكرّر كود التحليل اليدوي في كل مسار.
- **متى تحتاج للنزول إلى `hyper` أو الانتقال لبروتوكول آخر؟** عندما تبني بروكسي مخصصًا يتلاعب بإطارات HTTP/2 الخام (`hyper`)، أو عندما تحتاج عقدًا ثنائيًا عالي الإنتاجية بين خدمات داخلية (راجع `gRPC` في الدرس التالي **5.1ب**).

## خطأ شائع

> **الخطأ:** إنشاء `reqwest::Client::new()` داخل كل طلب HTTP أو استخدام `reqwest::blocking` داخل دالة `async` تعمل على `Tokio`.
> **التصحيح:** أنشئ **`reqwest::Client`** مرة واحدة مع مهلة صريحة (`timeout`) وشاركه عبر `State<Arc<...>>` للاستفادة من `Connection Pooling`، والتزم بـ `.send().await` غير المتزامن داخل `Tokio`.

## توقّع النتيجة

في الدالة التالية التي تحاكي بوابة قبول الطلبات عند بلوغ الحد الأقصى للتزامن `max = 1`، ما رمزا الحالة اللذان سيُطبعان عند وصول طلبين متتاليين بينما الأول ما زال قيد التنفيذ؟

```rust
fn admit(in_flight: usize, max: usize) -> u16 {
    if in_flight >= max { 503 } else { 200 }
}

println!("req1={} | req2={}", admit(0, 1), admit(1, 1));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`req1=200 | req2=503`**؛ الطلب الأول يجد السعة متاحة (`0 < 1`) فيُقبل بـ `200`، بينما الطلب الثاني يصل أثناء امتلاء السعة (`1 >= 1`) فيُرفض فورًا بـ `503 Service Unavailable` لحماية الخادم من تراكم الطوابير.
</details>

## تحدي

اكتب دالة `require_json_content_type(header: Option<&str>) -> Result<(), u16>` تفحص ترويسة `Content-Type`: تقبل `application/json` (بلا حساسية لحالة الأحرف ومع تجاهل معاملات مثل `; charset=utf-8`) وتُرجع `Ok(())`، وإلا تُرجع `Err(415)` (`Unsupported Media Type`).

<details><summary>الحل المقترح</summary>

```rust
fn require_json_content_type(header: Option<&str>) -> Result<(), u16> {
    let media_type = header.and_then(|v| v.split(';').next()).map(str::trim);
    match media_type {
        Some(mt) if mt.eq_ignore_ascii_case("application/json") => Ok(()),
        _ => Err(415),
    }
}

assert_eq!(require_json_content_type(Some("Application/JSON; charset=utf-8")), Ok(()));
assert_eq!(require_json_content_type(Some("text/plain")), Err(415));
assert_eq!(require_json_content_type(None), Err(415));
println!("content-type extractor ok");
// content-type extractor ok
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

بعد إتقان بناء خادم `Axum` وعميل `reqwest`، تحتاج خوادم الإنتاج المعرّضة للإنترنت إلى أربع طبقات تحصين أساسية تمنع استنزاف الذاكرة وتضخم الطوابير وتكرار عمليات الدفع وتسريب الأسرار.

### أ) ترتيب المستخرجات (`FromRequestParts` مقابل `FromRequest`) و `#[axum::debug_handler]`

ينقسم طلب HTTP في `Axum` إلى نصفين: **أجزاء الرأس (`Parts`)** التي يمكن قراءتها مرات متعددة عبر سمة **`FromRequestParts`** (مثل `State` و `Path` و `Query` و `HeaderMap`)، و**جسم الطلب (`Body`)** وهو تدفّق بايتات يُنقل بالملكية (`Move`) مرة واحدة فقط عبر سمة **`FromRequest`** (مثل `Json<T>` و `Bytes` و `String`).

- **القاعدة الذهبية:** ضع مستخرج الجسم (`Json<T>`) **آخر معامل ووحيدًا** في دالة المعالج، وإلا يرفضه المترجم لأن جسم الطلب لا يُستهلك مرتين.
- **تفكيك أخطاء المترجم بـ `#[axum::debug_handler]`:** أضف السمة `#[axum::debug_handler]` (من ميزة `macros` في `axum`) فوق أي معالج معقّد لتشير رسالة المترجم مباشرةً إلى السطر المخالف (مثل حمل قفل غير `Send` عبر `.await` أو وضع `Json` قبل `State`) بصفر كلفة وقت التشغيل.
- **توحيد الاستجابات بـ `Result<Json<T>, AppError>`:** توقيع `-> impl IntoResponse` يتطلب نوعًا ملموسًا واحدًا لجميع فروع `if`/`else`؛ لذا وحّد الأخطاء داخل `enum AppError` يطبّق `IntoResponse` ليصبح المعالج نظيفًا مع معامل `?`.

يوضح الخطأ القريب التالي سبب استحالة استهلاك جسم الطلب مرتين (قيد الملكية `E0382`):

```rust
struct HttpRequest { body: Vec<u8> }
fn extract_body(req: HttpRequest) -> Vec<u8> { req.body }

// ❌ محاولة تمرير مستخرجَين يستهلكان جسم الطلب (مثل Json<T> ثم String)
let req = HttpRequest { body: b"{}".to_vec() };
let _first = extract_body(req);
let _second = extract_body(req); // E0382: use of moved value: `req`
```

### ب) حماية الموارد، عزل مسابير الصحة (`/healthz` و `/readyz`)، والإيقاف السلس

تجمع خوادم الإنتاج أربعة سدود متكاملة من منظومة `Axum` و `tower`:

- **`DefaultBodyLimit::max(64 * 1024)`:** يقلّص الحد الأقصى لحجم الجسم من الافتراضي (`2 MiB`) إلى `64 KiB` لنقاط `JSON` ضد هجمات استنزاف الذاكرة (`OOM DoS`).
- **`LoadShedLayer` فوق `ConcurrencyLimitLayer` و `TimeoutLayer`:** يحدّ `ConcurrencyLimitLayer` عدد الطلبات النشطة ويُسقط `LoadShedLayer` الفائض فورًا بـ `503` بدل تراكم طابور انتظار يدمّر زمن الاستجابة (`p99`)، مع **`HandleErrorLayer`** لتحويل أخطاء `tower` (`BoxError`) إلى `StatusCode` لأن `Router` يتطلب `Error = Infallible`.
- **عزل `/healthz` و `/readyz`:** افصل مسبار الحياة (`/healthz` بلا قفل ولا قاعدة بيانات) ومسبار الجاهزية (`/readyz` بفحص `SELECT 1` بزمن $O(1)$ مع حدود مستقلة) خارج حوض `LoadShedLayer` الخاص بمسارات الأعمال عبر `probes.merge(api)` حتى لا يُعيد Kubernetes تشغيل الحاوية (`CrashLoopBackOff`) تحت ذروة الحمل.
- **الإيقاف السلس (`with_graceful_shutdown`):** عند وصول إشارة `SIGTERM`، يتوقف قبول اتصالات جديدة وتُستكمل الطلبات الجارية بسلام قبل إغلاق العملية.

```rust
// [خارجي: يتطلب axum = "0.8" و tower = "0.5" و tokio = "1"]
use axum::{error_handling::HandleErrorLayer, extract::DefaultBodyLimit, http::StatusCode, routing::get, BoxError, Router};
use std::time::Duration;
use tower::{limit::ConcurrencyLimitLayer, load_shed::LoadShedLayer, timeout::TimeoutLayer, ServiceBuilder};

async fn map_tower_err(err: BoxError) -> StatusCode {
    if err.is::<tower::load_shed::error::Overloaded>() {
        StatusCode::SERVICE_UNAVAILABLE
    } else if err.is::<tower::timeout::error::Elapsed>() {
        StatusCode::REQUEST_TIMEOUT
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

fn build_hardened_router() -> Router {
    let api_limits = ServiceBuilder::new()
        .layer(HandleErrorLayer::new(map_tower_err))
        .layer(LoadShedLayer::new())
        .layer(ConcurrencyLimitLayer::new(256))
        .layer(TimeoutLayer::new(Duration::from_secs(5)));
    let probes = Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/readyz", get(|| async { StatusCode::OK }));
    let api = Router::new()
        .route("/items", get(|| async { "[]" }))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(api_limits);
    probes.merge(api)
}

async fn serve_gracefully(listener: tokio::net::TcpListener, app: Router) -> std::io::Result<()> {
    axum::serve(listener, app)
        .with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; })
        .await
}
```

### ج) أنماط `REST` الإنتاجية (`Idempotency-Key` و `ETag` و `Keyset` و `RFC 9457`)

عند تصميم واجهات `REST` حقيقية (خاصة المالية منها)، لا يكفي إرجاع `JSON`؛ بل تُضاف أربعة ضوابط معيارية وفق **RFC 9110** و **RFC 9457**:

- **`Idempotency-Key` لعمليات الإنشاء والدفع:** ربط كل عملية بزوج `(tenant_id, idempotency_key)` وبصمة `HMAC-SHA256` للحمولة يمنع الخصم المزدوج عند إعادة المحاولة ويرفض الحمولة المختلفة بـ `409 Conflict`.
  - راجع التنفيذ المرجعي في [`examples/level-05-web-db/src/rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs) والمختبر في [`exercises/ex-05-web-db/src/rest_patterns/idempotency.rs`](../exercises/ex-05-web-db/src/rest_patterns/idempotency.rs).
- **الطلبات الشرطية (`ETag` و `If-Match` و `If-None-Match`):** يستخدم `If-None-Match` المقارنة الضعيفة لتوفير النطاق (`304 Not Modified`)، بينما يفرض `If-Match` المقارنة القوية (يرفض `W/"..."` بـ `412 Precondition Failed`) لمنع **الكتابة المفقودة (`Lost Update`)** مع تحليل قوائم الوسوم بوعي علامات الاقتباس (`RFC 9110 §8.8.3`).
- **ترقيم الصفحات بالمؤشر (`Keyset Cursor`) و `OpenAPI`/`utoipa`:** استبدل بـ `OFFSET` البطيء مؤشرًا حتميًا `WHERE (created_at, id) < ($1, $2)` بتعقيد $O(\log N)$، وولّد عقد `OpenAPI` بـ `utoipa` لاكتشاف كسر التوافق في CI. راجع مختبر [`exercises/ex-05-web-db/src/rest_patterns/etag_cursor.rs`](../exercises/ex-05-web-db/src/rest_patterns/etag_cursor.rs).
- **أخطاء `RFC 9457` ومنع `Mass Assignment`:** أرجع الأخطاء بصيغة `application/problem+json` دون تسريب أخطاء SQL، وحصّن هياكل الإدخال (`DTO`) بسمة `#[serde(deny_unknown_fields)]`.

### د) حقن الأسرار بفشل مغلق (`EnvSecret` ومنع `CWE-798`)

لا تكتب أي سر أو مفتاح توقيع داخل الشيفرة، ولا تستخدم قيمة احتياطية صلبة مثل `unwrap_or("dev-secret")`؛ لأن غياب متغير البيئة عندها يُشغّل الإنتاج بسرّ قابل للتخمين (**CWE-798 / Fail-Open**).

احقن الأسرار عبر البيئة أو Secret Manager بـ **فشل مغلق (`Fail-Closed`)** يوقف الإقلاع فورًا إذا كان المتغير مفقودًا أو فارغًا، وغلّفها بأنواع تصفّر الذاكرة عند الإسقاط مثل [`examples/secret-primitives/src/lib.rs`](../examples/secret-primitives/src/lib.rs) (`ZeroizeOnDrop` وحجب `Debug`):

```rust
#[derive(Debug, PartialEq, Eq)]
enum SecretError { Missing(&'static str), Empty(&'static str) }

struct EnvSecret(String);
impl EnvSecret {
    fn parse(var: &'static str, raw: Result<String, std::env::VarError>) -> Result<Self, SecretError> {
        let val = raw.map_err(|_| SecretError::Missing(var))?;
        if val.trim().is_empty() {
            return Err(SecretError::Empty(var));
        }
        Ok(Self(val))
    }
    fn len(&self) -> usize { self.0.len() }
}

assert_eq!(EnvSecret::parse("APP_KEY", Ok("   ".into())).err(), Some(SecretError::Empty("APP_KEY")));
let secret = EnvSecret::parse("APP_KEY", Ok("sk_live_injected_token".into())).unwrap();
println!("env_secret_len={}", secret.len());
// env_secret_len=22
```

---

- ابدأ دائمًا بمسارات واضحة ومستخرجات مقيّدة بالأنواع (`Path`، `Query`، `Json`، و `State<Arc<T>>`) في **`Axum 0.8`** فوق محرّك **`hyper`**.
- أنشئ **`reqwest::Client`** واحدًا بمهلة صريحة وشاركه للاستفادة من **Connection Pooling** بدل إنشائه في كل طلب.
- عند الانتقال للإنتاج، فعّل **`DefaultBodyLimit`** و **`LoadShedLayer`** فوق **`ConcurrencyLimitLayer`** مع عزل `/healthz`/`/readyz`، و **`with_graceful_shutdown`**، وحقن الأسرار بفشل مغلق (**`EnvSecret`**).

**المصادر:** [`docs.rs/axum`](https://docs.rs/axum)، [`hyper.rs`](https://hyper.rs)، [`docs.rs/reqwest`](https://docs.rs/reqwest)، [`docs.rs/tower`](https://docs.rs/tower)، [`docs.rs/tower-http`](https://docs.rs/tower-http)، [RFC 9110 — HTTP Semantics](https://datatracker.ietf.org/doc/html/rfc9110)، [RFC 9457 — Problem Details](https://datatracker.ietf.org/doc/html/rfc9457)، [`docs.rs/utoipa`](https://docs.rs/utoipa) | **السابق:** [4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](../level-04-concurrency-and-tokio/06-distributed-consensus-and-dst.md) | **التالي:** [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **الدليل:** [دليل المستوى](./README.md)
