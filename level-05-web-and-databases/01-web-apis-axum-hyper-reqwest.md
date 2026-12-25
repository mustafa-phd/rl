# 5.1 واجهات الويب و `HTTP`: `Axum` و `hyper` و `reqwest`

في منظومة الويب بـ Rust، يوفّر **`hyper`** محرك HTTP/1.1 و HTTP/2 منخفض المستوى، ويبني **`Axum`** فوقه موجّهًا (Router) ومستخرجات مقيّدة بالأنواع (**`FromRequestParts`** مقابل **`FromRequest`**) واستجابات موحّدة عبر **`impl IntoResponse`** ومشاركة حالة آمنة بـ **`State<Arc<T>>`**.

تتكامل مع `Axum` طبقات **`tower`** للـ **`DefaultBodyLimit`** و **`LoadShedLayer`** و **`ConcurrencyLimitLayer`** و **`with_graceful_shutdown`**، بينما يُعدّ **`reqwest`** العميل القياسي للاتصالات الصادرة مع Connection Pooling.

**خريطة الدرس:** نبدأ ببناء النموذج الذهني لمسار الطلب في `Axum`/`tower` (عزل مسابير الصحة، الضغط العكسي، وترتيب المستخرجات)، ثم نجسّده في المثال العملي، ونفكّك أنماط REST الإنتاجية (`Idempotency-Key`، `ETag`/`If-Match`، `Keyset`، و`RFC 9457`)، ونختم بـ `reqwest` وجاهزية السحابة وفشل الأسرار المغلق (`Fail-Closed`).

> **حدود الملكية والترابط المنهجي:** يبني هذا الدرس (**5.1**) خدمات `HTTP` (`Axum`/`hyper`/`reqwest`) فوق أساسيات وقت التشغيل غير المتزامن.

- **قراءة تعمّقية اختيارية (وقت التشغيل `Tokio` وحجب الخيوط والإيقاف الآمن):** [4.5 أوقات التشغيل غير المتزامنة (`Tokio`)](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md).
- **تشريح `tower::Service` و `poll_ready` وخدمات `gRPC` بـ `tonic`:** راجع [5.1ب خدمات gRPC وطبقات الوسيط](01b-grpc-tonic-and-tower-middleware.md).

## مسار الطلب في `Axum`: عزل مسابير الصحة، الضغط العكسي، وترتيب المستخرجات

قبل كتابة أي موجّه إنتاجي، افهم رحلة الطلب الوارد عبر ثلاث قواعد معمارية متتالية:

1. **عزل مسابير الصحة (`/healthz` و`/readyz`):** يُفصل مسبار الحياة (`/healthz` بلا قفل ولا قاعدة بيانات) ومسبار الجاهزية (`/readyz` بفحص `SELECT 1` بزمن $O(1)$ مع حدّ تزامن ومهلة مستقلّين خاصّين به) خارج حوض `LoadShedLayer` الخاص بمسارات الأعمال حتى لا يُعيد Kubernetes تشغيل الحاوية (`CrashLoopBackOff`) تحت ذروة الحمل، ولا يستنزف طوفان المسابير اتصالات قاعدة البيانات.
2. **الضغط العكسي بـ `RAII` (`Backpressure`):** يُحجز مقعد التزامن قبل المعالجة ويُحرَّر تلقائيًا عند `Drop` حتى لو انهار الطلب أو أُلغي؛ وعند الامتلاء يُرفض الفائض فورًا بـ `503`.
3. **ترتيب المستخرجات (`FromRequestParts` ثم `FromRequest`):** مستخرجات الأجزاء (`State`، `Path`، `HeaderMap`) تستعير الطلب فقط ويمكن تكرارها، بينما مستخرج الجسم (`Json`/`Bytes`) يستهلك الطلب بالملكية فيجب أن يكون **الأخير والوحيد**.

```text
Incoming HTTP Request
  ├─► GET /healthz         ──► Liveness Probe (بلا قفل ولا قاعدة بيانات)
  ├─► GET /readyz          ──► Readiness Probe (SELECT 1 بزمن O(1) + حدّ تزامن ومهلة مستقلّان)
  └─► API Routes ──► TraceLayer (OpenTelemetry Span + traceparent)
                  ──► HandleErrorLayer (BoxError -> 408 / 503 / 500, Error = Infallible)
                  ──► LoadShedLayer (503 فوري عند امتلاء السعة)
                  ──► ConcurrencyLimitLayer (حجز تصريح Semaphore)
                  ──► TimeoutLayer + DefaultBodyLimit (سقف 64 KiB ضد OOM DoS)
                  ──► FromRequestParts (&mut Parts: State, Path, Auth)  [متعدد]
                  ──► FromRequest      (Move Request: Json / Bytes)     [أخير ووحيد]
                  ──► Handler -> Result<Json<T>, AppError> (impl IntoResponse)
```

## لبنة الضغط العكسي بـ `RAII` (`InFlightGuard`)

قبل دمج التوجيه ومسارات الصحة، نبدأ باللبنة الجوهرية للضغط العكسي: حارس `RAII` يُنقص عدّاد الطلبات الجارية تلقائيًا داخل `Drop` عند انتهاء المعالجة أو حتى عند حدوث `panic!`:

```rust
use std::sync::atomic::{AtomicUsize, Ordering};

struct InFlightGuard<'a>(&'a AtomicUsize);
impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) { self.0.fetch_sub(1, Ordering::AcqRel); }
}

let in_flight = AtomicUsize::new(0);
{
    in_flight.fetch_add(1, Ordering::AcqRel);
    let _guard = InFlightGuard(&in_flight);
    assert_eq!(in_flight.load(Ordering::Acquire), 1);
}
assert_eq!(in_flight.load(Ordering::Acquire), 0); // حُرّر تلقائيًا عبر Drop
```

## مثال عملي: نمذجة موجّه `Axum` + حالة مشتركة `Arc` + عزل مسار الصحة

نركّب الآن الحارس `InFlightGuard` مع حالة مشتركة `Arc<RouterState>` وعزل مسبار الصحة `/health` خارج حدّ التزامن (بـ `std` فقط قبل نقله إلى `Axum`):

```rust
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

struct RouterState { in_flight: AtomicUsize, max_concurrent: usize } // نمط State<Arc<RouterState>>

struct InFlightGuard<'a>(&'a AtomicUsize); // حارس RAII يضمن fetch_sub حتى عند حدوث panic!
impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) { self.0.fetch_sub(1, Ordering::AcqRel); }
}

fn handle(state: &Arc<RouterState>, method: &str, path: &str) -> (u16, &'static str) {
    // عزل مسبار الصحة خارج حدّ التزامن لمنع عواصف CrashLoopBackOff تحت التشبع
    if (method, path) == ("GET", "/health") { return (200, "ok"); }
    let prev = state.in_flight.fetch_add(1, Ordering::AcqRel);
    let _guard = InFlightGuard(&state.in_flight);
    if prev >= state.max_concurrent { return (503, "Service Unavailable"); }
    match (method, path) { ("GET", "/items") => (200, "[]"), _ => (404, "not found") }
}

let st = Arc::new(RouterState { in_flight: AtomicUsize::new(0), max_concurrent: 2 });
assert_eq!(handle(&st, "GET", "/health"), (200, "ok"));
assert_eq!(handle(&st, "GET", "/items"), (200, "[]"));
assert_eq!(handle(&st, "POST", "/x").0, 404);
assert_eq!(st.in_flight.load(Ordering::Acquire), 0);

// محاكاة التشبع الكامل: مسارات العمل ترفض بـ 503 بينما يبقى GET /health 200 دون استهلاك مقعد في in_flight
st.in_flight.store(2, Ordering::Release);
assert_eq!(handle(&st, "GET", "/items"), (503, "Service Unavailable"));
assert_eq!(handle(&st, "GET", "/health"), (200, "ok"));
assert_eq!(st.in_flight.load(Ordering::Acquire), 2);
st.in_flight.store(0, Ordering::Release);
println!("router & backpressure verified");
// router & backpressure verified
```

### خادم `Axum` و `hyper` + عميل `reqwest` في مشروع إنتاجي حقيقي

**كيف تنتقل ثوابت نموذج `std` السابق إلى خادم `Axum` إنتاجي؟**
- **إطلاق التصريح بـ `RAII` عند الانهيار (`InFlightGuard`):** في الإنتاج تتولّى `ConcurrencyLimitLayer` و`LoadShedLayer` حجز السعة وإسقاط الفائض بـ `503` فورًا دون تسريب تصاريح حتى عند إلغاء الـ `Future`.
- **عزل مسارات فحص الصحة (`/healthz` و`/readyz`) بفحص $O(1)$ محدود:** دمج مسارات الفحص خارج حوض `LoadShedLayer` الخاص بمسارات الأعمال عبر `probes.merge(api)` يمنع `CrashLoopBackOff` تحت ذروة الحمل، بينما ينفّذ `/readyz` استعلامًا ثابت الزمن (`SELECT 1` عبر `LibsqlStore::ping` لا `SELECT COUNT(*)` الماسح للجدول بزمن $O(N)$) تحت طبقة تزامن ومهلة مستقلة تمنع طوفان المسابير من استنزاف قاعدة البيانات.
- **منع `BOLA` وتعداد المعرّفات في `GET /items/{id}`:** تمرير `AuthenticatedUser` (كمستخرج `FromRequestParts`) ثم دفع شرط الملكية داخل SQL مباشرة (`WHERE id = ?1 AND role = ?2` عبر `get_by_id_for_owner`) مع إرجاع **`404 Not Found`** (وليس `403`) للمعرّف غير الموجود أو المملوك لمستخدم آخر يمنع تسريب وجود المعرّفات المتسلسلة (`i64`).
- **ترتيب المستخرجات (`FromRequestParts` ثم `FromRequest`):** يجب وضع مستخرج الجسم الوحيد مثل `Json<T>` آخر معامل في المعالج، مع فرض سقف `DefaultBodyLimit::max(64 * 1024)` ضد هجمات `OOM DoS`.
- **صياغة معالجات `Axum` وطبقات الخطأ:** تفكّ `State(db): State<Arc<String>>` و `Path(id): Path<u64>` و `Json(payload): Json<String>` أغلفة المستخرجات مباشرةً في توقيع الدالة، وتحوّل السمة `#[axum::debug_handler]` أخطاء السمات المعقّدة إلى رسالة تشخيصية مباشرة، بينما تُحوّل `HandleErrorLayer` أخطاء `tower` (`BoxError`) إلى رمز HTTP (`StatusCode`) لأن `Router` يتطلب خدمة لا تفشل (`Error = Infallible`).

#### أ) معالجات `Axum` ومحوّل أخطاء `tower` (`HandleErrorLayer`)

نبدأ بتعريف المعالجات التي تُظهر ترتيب المستخرجات (`State` و`Path` قبل `Json`)، مع دالة تحويل `BoxError` إلى رمز حالة HTTP:

```rust
// [خارجي: يتطلب axum = "0.8" (مع ميزة macros) و tower و tokio]
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    BoxError, Json,
};
use std::sync::Arc;

#[axum::debug_handler] // يُحوّل أخطاء Handler المعقّدة إلى تشخيص مباشر لسطر المعامل المخالف
async fn get_user(State(db): State<Arc<String>>, Path(id): Path<u64>) -> impl IntoResponse {
    (StatusCode::OK, Json(format!("{db}:{id}")))
}

#[axum::debug_handler]
async fn create_note(
    State(_db): State<Arc<String>>, // FromRequestParts: يستعير الأجزاء فقط
    Json(payload): Json<String>,    // FromRequest: يستهلك جسم الطلب -> يجب أن يكون الأخير!
) -> impl IntoResponse {
    (StatusCode::CREATED, Json(payload))
}

async fn handle_tower_err(err: BoxError) -> StatusCode {
    if err.is::<tower::load_shed::error::Overloaded>() {
        StatusCode::SERVICE_UNAVAILABLE // 503 فوري من LoadShedLayer
    } else if err.is::<tower::timeout::error::Elapsed>() {
        StatusCode::REQUEST_TIMEOUT
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}
```

#### ب) تركيب الموجّه المعزول للمسابير والإيقاف السلس وعميل `reqwest`

الآن نركّب حزمة الضغط العكسي (`LoadShedLayer` فوق `ConcurrencyLimitLayer` و`TimeoutLayer`) على مسارات الأعمال فقط، ونعزل `/healthz` و`/readyz` خارجها عبر `probes.merge(api)`، ثم نربط `with_graceful_shutdown` وعميل `reqwest::Client` المشترك:

```rust
// [خارجي: يتطلب axum = "0.8" و hyper = "1" و tower و reqwest = "0.12" و tokio]
use axum::{error_handling::HandleErrorLayer, extract::DefaultBodyLimit, http::StatusCode, routing::{get, post}, Router};
use hyper::{body::Incoming, Request, Response};
use std::{convert::Infallible, sync::Arc, time::Duration};
use tower::{limit::ConcurrencyLimitLayer, load_shed::LoadShedLayer, timeout::TimeoutLayer, ServiceBuilder};

fn build_router(db: Arc<String>) -> Router {
    let backpressure = ServiceBuilder::new()
        .layer(HandleErrorLayer::new(handle_tower_err))
        .layer(LoadShedLayer::new())               // رفض فوري بـ 503 عند امتلاء السعة
        .layer(ConcurrencyLimitLayer::new(256))    // سقف الطلبات النشطة داخل الخادم
        .layer(TimeoutLayer::new(Duration::from_secs(5)));
    let readyz_limits = ServiceBuilder::new()
        .layer(HandleErrorLayer::new(handle_tower_err))
        .layer(LoadShedLayer::new())
        .layer(ConcurrencyLimitLayer::new(8))
        .layer(TimeoutLayer::new(Duration::from_secs(2)));
    let probes = Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .merge(Router::new().route("/readyz", get(|| async { StatusCode::OK })).layer(readyz_limits));
    let api = Router::new()
        .route("/users/{id}", get(get_user))
        .route("/notes", post(create_note))
        .layer(DefaultBodyLimit::max(64 * 1024))   // سقف 64 KiB للجسم ضد هجمات OOM DoS
        .layer(backpressure)
        .with_state(db);
    probes.merge(api)
}

async fn serve_with_drain(app: Router, listener: tokio::net::TcpListener) -> std::io::Result<()> {
    axum::serve(listener, app)
        .with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; })
        .await
}

async fn hyper_service(_req: Request<Incoming>) -> Result<Response<String>, Infallible> {
    Ok(Response::new("ok".into())) // معالج hyper منخفض المستوى عبر service_fn
}

fn build_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder().timeout(Duration::from_secs(3)).build() // يُنشأ مرة واحدة ويُشارك
}
```

> **تحديثات `Axum 0.8` (`matchit` v0.8 و RPITIT):** تعتمد مسارات **`Axum 0.8`** صيغة الأقواس المعقوفة **`/users/{id}`** وللمسارات الباقية **`/files/{*rest}`** (بدلًا من صيغة `Axum 0.7` القديمة `:id` و `*rest`)، كما أُلغيت الحاجة إلى الماكرو `#[async_trait]` عند تطبيق `FromRequestParts` و `FromRequest` بفضل دعم `async fn` الأصلي في السمات.

> **حزمة عملية:** جرّب موجّه `Axum` وطبقات `tower` عبر `oneshot` في [`examples/level-05-web-db`](../examples/level-05-web-db) (بما فيها وحدة [`src/rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs) لمخزن `Idempotency-Key` و`ETag`/`If-Match` وترقيم المؤشر المعتم `KeysetCursor`).

> **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_user_id` و `admit_request` و `probe_status` و `EnvSecret::from_non_empty` في [`ex-05-web-db::http_probes`](../exercises/ex-05-web-db/src/http_probes.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.

### خطأ قريب (Near-Miss)

يفترض البعض أن أي مؤشّر مشاركة مرجعي يكفي لتمرير الحالة إلى موجّه `Axum`، لكن `Rc<T>` غير آمن للمشاركة عبر خيوط `Tokio` المتعددة، فيرفضه المترجم فورًا عند فحص قيد `Send + Sync`:

```rust
use std::rc::Rc;

fn require_send_sync<T: Send + Sync>(_: T) {}

// ❌ تمرير Rc<T> كحالة مشتركة لخادم Axum متعدد الخيوط بدل Arc<T>
require_send_sync(Rc::new(String::from("cfg"))); // E0277: `Rc<String>` is not Send/Sync
```

**لماذا يفشل؟** معالجات `Axum` تعمل فوق `tokio` متعدد الخيوط وتشترط `Send + Sync + 'static`؛ استخدم **`Arc<T>`** (أو `Arc<RwLock<T>>` عند التعديل) بدل `Rc<T>`.

---

## تشريح التوقيعات في `Axum` من المبادئ الأولى (Rust Signature Anatomy)

أغلب أخطاء المترجم الغامضة في `Axum` تزول فورًا عندما تفهم **التوقيع الفعلي للسمات الثلاث** التي تحكم كل معالج HTTP: مستخرجات الطلب، استجابة الخروج، ومولّد التشخيص `#[axum::debug_handler]`.

### 1. `FromRequestParts<S>` مقابل `FromRequest<S>` (لماذا يجب أن يكون مستخرج الجسم أخيرًا؟)

ينقسم طلب HTTP في `hyper`/`Axum` إلى نصفين غير متماثلين في الملكية:
- **أجزاء الرأس (`http::request::Parts`):** المسار، الترويسات، `Method`، و`Extensions` — يمكن قراءتها مرات متعددة عبر استعارة قابلة للتعديل `&mut Parts` دون إتلاف الطلب.
- **جسم الطلب (`Body`):** تدفّق بايتات أحادي الاستهلاك يُنقل بالملكية (`Move`) مرة واحدة فقط.

لذلك يفرض `Axum` سمتين مختلفتين:

| السمة | التوقيع الجوهري | الملكية على الطلب | الترتيب والعدد في المعالج | أمثلة في `Axum` |
| --- | --- | --- | --- | --- |
| **`FromRequestParts<S>`** | `async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection>` | يستعير `&mut Parts` فقط (لا يستهلك الجسم) | أي عدد وبأي ترتيب **قبل** مستخرج الجسم | `State<T>`, `Path<T>`, `Query<T>`, `HeaderMap`, `Extension<T>` |
| **`FromRequest<S>`** | `async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection>` | **يستهلك `Request` كاملًا بالملكية (`Move`)** | **واحد فقط ويجب أن يكون المعامل الأخير** | `Json<T>`, `String`, `Bytes`, `Form<T>`, `Multipart` |

النموذج التالي بـ `std` يوضّح الآلية الصارمة نفسها وقت الترجمة:

```rust
struct Parts { path: String, auth: Option<String> }
struct HttpRequest { parts: Parts, body: Vec<u8> }

// مستخرج الأجزاء يستعير &mut Parts فقط -> يمكن تكراره بأي عدد
trait FromParts: Sized { fn from_parts(parts: &mut Parts) -> Result<Self, u16>; }
// مستخرج الجسم يستهلك HttpRequest بالملكية (Move) -> مرّة واحدة فقط في النهاية
trait FromReq: Sized { fn from_req(req: HttpRequest) -> Result<Self, u16>; }

struct PathId(u64);
impl FromParts for PathId {
    fn from_parts(parts: &mut Parts) -> Result<Self, u16> {
        let id = parts.path.strip_prefix("/users/").ok_or(404u16)?;
        id.parse::<u64>().map(PathId).map_err(|_| 400)
    }
}

struct BearerToken(String);
impl FromParts for BearerToken {
    fn from_parts(parts: &mut Parts) -> Result<Self, u16> {
        parts.auth.clone().ok_or(401).map(BearerToken)
    }
}

struct JsonBody(String);
impl FromReq for JsonBody {
    fn from_req(req: HttpRequest) -> Result<Self, u16> {
        String::from_utf8(req.body).map(JsonBody).map_err(|_| 400)
    }
}

let mut req = HttpRequest {
    parts: Parts { path: "/users/7".into(), auth: Some("tok_abc".into()) },
    body: br#"{"role":"admin"}"#.to_vec(),
};
// 1) مستخرجات FromRequestParts تُشغَّل أولًا عبر &mut req.parts
let PathId(uid) = PathId::from_parts(&mut req.parts).unwrap();
let BearerToken(tok) = BearerToken::from_parts(&mut req.parts).unwrap();
// 2) مستخرج FromRequest يستهلك req أخيرًا بالملكية
let JsonBody(body) = JsonBody::from_req(req).unwrap();
assert_eq!((uid, tok.as_str(), body.as_str()), (7, "tok_abc", r#"{"role":"admin"}"#));
```

> **ملاحظة بروتوكول (`RFC 9110`):** عند استخراج ترويسة `Authorization` يدويًا، طابِق مخطط المصادقة **`Bearer`** بصورة **غير حساسة لحالة الأحرف** (`bearer` / `Bearer` عبر `eq_ignore_ascii_case("bearer")`) وفق معيار RFC 9110 بدل المطابقة الحرفية `strip_prefix("Bearer ")`.

#### خطأ قريب: استهلاك جسم الطلب مرتين (`FromRequest` قبل مستخرج آخر)

إذا وضعت مستخرجَين يستهلكان جسم الطلب معًا، فإن المستخرج الأول ينقل ملكية `Request` كاملةً ولا يترك للثاني شيئًا يقرؤه، مما يطلق خطأ استخدام قيمة منقولة (`E0382`):

```rust
struct HttpRequest { body: Vec<u8> }
fn extract_body(req: HttpRequest) -> Vec<u8> { req.body }

// ❌ محاولة تمرير مستخرجَين يستهلكان جسم الطلب (مثل Json<T> ثم String)
let req = HttpRequest { body: b"{}".to_vec() };
let _first = extract_body(req);
let _second = extract_body(req); // E0382: use of moved value: `req`
```

**لماذا يفشل؟** أول مستخرج `FromRequest` ينقل ملكية `Request` (`Move`) ويستهلك دفق البايتات، فيستحيل استدعاء أي مستخرج لاحق يقرأ من `req` (`E0382`). إن أردت فحص التوقيع الخام **و** تحليل JSON معًا، اكتب مستخرجًا واحدًا يقرأ `Bytes` ثم يتحقق من HMAC ويفك `serde_json::from_slice`.

### 2. `impl IntoResponse` (التوحيد الساكن للأنواع مقابل فخ تفرّع `if`/`else`)

أي نوع يطبّق سمة `IntoResponse` (`fn into_response(self) -> Response`) يصلح كمخرج لمعالج `Axum`: مثل `StatusCode` أو `(StatusCode, Json<T>)` أو `Result<T, E>` (بشرط أن يطبّق كلاهما `IntoResponse`).

كتابة **`-> impl IntoResponse`** في توقيع المعالج تعني **نوعًا ملموسًا واحدًا مخفيًا (Opaque Return Type)** يُحسَم وقت الترجمة بلا `Box` ولا `vtable`؛ لكنها **ليست** تعدّد أشكال ديناميكيًا (`dyn`)، لذا يجب أن تُرجع جميع فروع `if`/`else` النوع الملموس نفسه.

```rust
#[derive(Debug, PartialEq, Eq)]
struct HttpResp { status: u16, body: String }

trait IntoResp { fn into_resp(self) -> HttpResp; }
impl IntoResp for (u16, &'static str) {
    fn into_resp(self) -> HttpResp { HttpResp { status: self.0, body: self.1.to_string() } }
}
impl IntoResp for HttpResp {
    fn into_resp(self) -> HttpResp { self }
}

// ✅ توحيد الفروع عبر استدعاء into_resp() (أو إرجاع Result<T, AppError>)
fn create_handler(valid: bool) -> impl IntoResp {
    if valid {
        (201, "created").into_resp()
    } else {
        (400, "invalid payload").into_resp()
    }
}

assert_eq!(create_handler(true).into_resp(), HttpResp { status: 201, body: "created".into() });
assert_eq!(create_handler(false).into_resp(), HttpResp { status: 400, body: "invalid payload".into() });
```

#### خطأ قريب: إرجاع نوعين مختلفين تحت `impl IntoResponse`

قد يبدو توقيع `-> impl IntoResponse` وكأنه يسمح لكل فرع بإرجاع نوع مختلف يطبّق السمة، لكنه يفرض نوعًا ملموسًا واحدًا لجميع الفروع وقت الترجمة (`E0308`):

```rust
struct HttpResp(u16);
trait IntoResp { fn into_resp(self) -> HttpResp; }
impl IntoResp for u16 { fn into_resp(self) -> HttpResp { HttpResp(self) } }
impl IntoResp for &'static str { fn into_resp(self) -> HttpResp { HttpResp(200) } }

// ❌ إرجاع &str في فرع و u16 في فرع آخر مع توقيع impl IntoResp
fn bad_handler(ok: bool) -> impl IntoResp {
    if ok { "ok" } else { 500u16 } // E0308: `if` and `else` have incompatible types
}

let _ = bad_handler(true).into_resp();
```

**لماذا يفشل؟** `impl IntoResponse` يتطلّب نوعًا ملموسًا واحدًا لكل مسارات الدالة (`E0308`). الحل الإنتاجي الأنقى هو إرجاع **`Result<Json<T>, AppError>`** مع تطبيق `IntoResponse` لـ `AppError` في مكان واحد، فتتخلص من تكرار `into_response()` وتحصل على `?` نظيف.

### 3. `#[axum::debug_handler]` (تفكيك أخطاء `Handler<T, S>` العملاقة)

في `Axum`، دالة المعالج `async fn` لا تُفحص مباشرةً؛ بل تُمرَّر إلى تطبيق شامل (`Blanket Impl`) لسمة `Handler<T, S>` يربط كل المعاملات (`T1..T16`) ونوع الحالة `S` وقيد `Future: Send` معًا. لذلك عند خطأ بسيط — كحمل `MutexGuard` غير `Send` عبر `.await`، أو عكس ترتيب `Json` قبل `State`، أو اختلاف نوع `State<S>` — يطبع المترجم رسالة `E0277` عامة تقول فقط: `the trait bound fn: Handler<_, _> is not satisfied` دون تحديد السبب!

إضافة الماكرو **`#[axum::debug_handler]`** (من ميزة `macros` في `axum`) تولّد فحوصات ترجمة مخصّصة لكل معامل ولكل قيد `Send` على حدة، فتشير مباشرةً إلى السطر المخالف (مثل: `Json<T> must be the last argument` أو `Future is not Send because MutexGuard is held across await`). استخدمه أثناء التطوير على كل معالج غير تافه، فله **صفر كلفة وقت التشغيل**.

---

## ميكانيكا الموثوقية الإنتاجية (Production Reliability Mechanics)

### 1. سقف حجم الجسم (`DefaultBodyLimit`) ضد هجمات استنزاف الذاكرة (`OOM DoS`)

بدون سقف صارم على جسم الطلب، يستطيع مهاجم إرسال طلب `POST` بحجم 10 GiB إلى نقطة `Json<T>` فيُخزِّن الخادم الحمولة كاملةً في الذاكرة قبل التحليل ويسقط بـ **OOM Killer**.
- يفرض `Axum` افتراضيًا **`DefaultBodyLimit` بقيمة `2 MiB`** على مستخرجات الجسم المخزَّنة (`Json`, `String`, `Bytes`, `Form`).
- لنقاط JSON القياسية، شدّد السقف إلى ما تحتاجه فعليًا مثل **`DefaultBodyLimit::max(64 * 1024)`** (64 KiB).
- لرفع ملفات كبيرة، لا ترفع الحد إلى مئات الميجابايت مع `Bytes`؛ بل عطّل الحد على ذلك المسار فقط عبر **`DefaultBodyLimit::disable()`** واقرأ الجسم **كتدفّق (`BodyStream` / `Multipart`)** مباشرةً إلى القرص أو مخزن الكائنات مع عدّاد بايتات أقصى.

### 2. `LoadShedLayer` (الرفض الفوري `503`) مقابل `ConcurrencyLimitLayer` (الانتظار في الطابور)

> **تشبيه وحدوده:** تخيّل بوابة طوارئ في مستشفى: **`ConcurrencyLimitLayer`** يحدّ عدد المرضى داخل الغرفة بـ 10 ويُبقي البقية في **قاعة انتظار**، بينما **`LoadShedLayer`** يغلق الباب فور امتلاء الـ 10 ويُعيد القادمين فورًا (`503`) لمستشفى آخر. **أين ينكسر التشبيه؟** في الشبكات، قاعة الانتظار المفتوحة تُضاعف الكمون الذّيلي (`p99`) وتستنفد الذاكرة حتى يتخلّى العميل بعد انتهاء مهلته، فيعالج خادمك طلبات **مات أصحابها بالفعل (Goodput Collapse)**.

| الطبقة (`tower`) | السلوك عند الامتلاء | الأثر على الكمون (`p99`) والذاكرة | متى تستخدمها؟ |
| --- | --- | --- | --- |
| **`ConcurrencyLimitLayer`** | يضع الطلبات الزائدة في **انتظار** عبر `Semaphore` حتى يتحرّر تصريح | يحمي التبعيات الخلفية، لكن الطابور غير المقصوص يرفع `p99` والذاكرة | داخل الخدمة لتحديد عدد الطلبات المتزامنة الفعلي (العتبة الداخلية) |
| **`LoadShedLayer`** | يفحص `poll_ready` للطبقة الداخلية؛ إن لم تكن جاهزة فورًا يُرجع **`Overloaded` (`503`)** بلا انتظار | كمون ثابت ومنخفض للمقبولين ورفض رخيص وفوري للفائض (**Fail-Fast**) | **فوق** `ConcurrencyLimitLayer` في بوابات API الحرجة لمنع تضخم الطوابير والانهيار المتسلسل |

### 3. الإيقاف السلس (`with_graceful_shutdown`) وتصريف إشارة `SIGTERM`

عند نشر نسخة جديدة أو تحجيم الحاوية في Kubernetes، يرسل المنسّق إشارة **`SIGTERM`** ثم ينتظر مهلة `terminationGracePeriodSeconds` (افتراضيًا 30 ثانية) قبل القتل القسري بـ `SIGKILL`.
تمر دورة التصريف عبر **`axum::serve(listener, app).with_graceful_shutdown(signal)`** بأربع خطوات حتمية:
1. تتوقف حلقة القبول (`accept`) عن استقبال اتصالات TCP جديدة وتُغلق استماع المنفذ.
2. يتحوّل فحص `/readyz` إلى `503` (مع `preStop` قصير في Kubernetes لتصفير قوائم `kube-proxy`/موازن الأحمال).
3. تُترك الاتصالات والطلبات الجارية (**In-Flight**) لتُكمل معالجتها وإرسال استجاباتها بسلام.
4. ينتهي `serve().await` فور وصول عدّاد الطلبات الجارية إلى `0`، وعندها فقط تُغلق مجمّعات قواعد البيانات وتُفرَّغ السجلات.

النموذج التالي بـ `std` يجمع الميكانيكيات الثلاث (`DefaultBodyLimit` و`LoadShed` مقابل `Queue` و`SIGTERM Drain`) في محاكاة قابلة للتشغيل:

```rust
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const MAX_BODY_BYTES: usize = 64 * 1024; // DefaultBodyLimit::max(64 KiB)

struct ServerGate {
    draining: AtomicBool, // يُقلب إلى true عند وصول SIGTERM
    in_flight: AtomicUsize,
    max_concurrent: usize,
}

impl ServerGate {
    fn new(max_concurrent: usize) -> Self {
        Self { draining: AtomicBool::new(false), in_flight: AtomicUsize::new(0), max_concurrent }
    }

    // LoadShedLayer + DefaultBodyLimit + بوابة SIGTERM: رفض فوري بلا طابور
    fn try_admit(&self, body_len: usize) -> Result<usize, u16> {
        if self.draining.load(Ordering::Acquire) { return Err(503); }
        if body_len > MAX_BODY_BYTES { return Err(413); } // Payload Too Large قبل أي تخصيص ذاكرة
        let prev = self.in_flight.fetch_add(1, Ordering::AcqRel);
        if prev >= self.max_concurrent {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            return Err(503); // LoadShed: رفض فوري بدل تراكم الطابور
        }
        Ok(prev + 1)
    }

    fn finish_one(&self) { self.in_flight.fetch_sub(1, Ordering::AcqRel); }
    fn trigger_sigterm(&self) { self.draining.store(true, Ordering::Release); }
    fn is_drained(&self) -> bool {
        self.draining.load(Ordering::Acquire) && self.in_flight.load(Ordering::Acquire) == 0
    }
}

let gate = ServerGate::new(2);
assert_eq!(gate.try_admit(128 * 1024), Err(413)); // مرفوض بسقف DefaultBodyLimit
assert_eq!((gate.try_admit(1024), gate.try_admit(1024), gate.try_admit(1024)), (Ok(1), Ok(2), Err(503)));

gate.trigger_sigterm(); // وصول SIGTERM: لا طلبات جديدة أثناء تصريف الطلبين الجاريين
assert_eq!(gate.try_admit(512), Err(503));
assert!(!gate.is_drained());
gate.finish_one();
gate.finish_one();
assert!(gate.is_drained()); // اكتمل التصريف -> إغلاق آمن
```

## هندسة واجهات `REST` / `RESTful` الإنتاجية (Architecture, Semantics & Hardening)

بناء واجهة `HTTP` صالحة في الإنتاج لا يعني فقط إرجاع `JSON` عبر `Axum`؛ بل يعني الالتزام بدلالات البروتوكول (**RFC 9110**)، منع الأثر المكرّر في عمليات الدفع، استقرار الترقيم تحت الكتابات المتزامنة، ومنع تباعد العقد بين الخادم والعميل.

### 1. نموذج نضج ريتشاردسون (`Richardson Maturity Model`: المستويات 0–3) ومتى تتفوّق الواقعية؟

| المستوى | الاسم | السمة المميّزة | متى يقف التصميم الإنتاجي عنده؟ |
| --- | --- | --- | --- |
| **Level 0** | The Swamp of POX | نقطة نهاية واحدة (`POST /api`) تنفّذ كل العمليات (شبيه بـ RPC الخام) | لا يُوصى به لواجهات الويب العامة |
| **Level 1** | Resources | مسارات مستقلة للموارد (`/orders/42`) لكنها ما زالت تستخدم `POST` لكل شيء | غير كافٍ لأنه يفقد دلالات التخزين المؤقت والتكافؤ في HTTP |
| **Level 2** | HTTP Verbs & Status Codes | موارد واضحة + أفعال HTTP القياسية (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`) + رموز حالة دقيقة (`201`/`204`/`409`/`412`) | **المعيار الذهبي الواقعي لـ 95% من APIs الإنتاجية** مع عقد **OpenAPI** |
| **Level 3** | Hypermedia (`HATEOAS`) | الاستجابة تضمّن روابط الإجراءات الممكنة (`_links`: `next`, `cancel`, `pay`) | مفيد **عمليًا** لروابط الترقيم والانتقالات الديناميكية لحالة المورد (مثل إظهار رابط `cancel` فقط قبل الشحن)، لكن التشدّد الأعمى يضيف تعقيدًا بلا عائد حين يعتمد العميل على SDK مولَّد من OpenAPI |

### 2. دلالات أفعال `HTTP` وتصميم `Idempotency-Key` الإنتاجي

| الفعل | آمن (`Safe`: بلا أثر جانبي) | متكافئ (`Idempotent`: تكراره يعطي نفس الحالة) | قابل للتخزين المؤقت (`Cacheable`) |
| --- | --- | --- | --- |
| **`GET` / `HEAD`** | نعم | نعم | نعم (بـ `Cache-Control`/`ETag`) |
| **`PUT`** | لا | نعم (استبدال كامل للمورد) | لا |
| **`DELETE`** | لا | نعم (حذف نفس المورد مرتين يتركه محذوفًا) | لا |
| **`POST`** | لا | **لا** (كل استدعاء ينشئ موردًا أو خصمًا جديدًا) | نادرًا |
| **`PATCH`** | لا | **حسب التصميم** (ضبط قيمة ثابتة متكافئ؛ `+1` غير متكافئ) | لا |

**كيف تصمّم `Idempotency-Key` إنتاجيًا لعمليات `POST` الحساسة (كالدفع والطلبات)؟**
1. **عزل المستأجر وربط البصمة (`Tenant Scoping + Request Hash Binding`):** قيّد كل سجل بزوج غير فارغ **`(tenant_id, idempotency_key)`** (وارفض أي `tenant_id` فارغ فورًا)، وضمّن `tenant_id` داخل بصمة `HMAC-SHA256(tenant_id || method || path || body)` حتى لا يرى مستأجر استجابة مستأجر آخر أو خطأ `PayloadMismatch` عند تشابه المفاتيح. إن أعاد نفس المستأجر المفتاح بحمولة مختلفة، ارفضه فورًا بـ **`409 Conflict` / `422 Unprocessable Content`**.
2. **قفل ذرّي وتسييج بالجيل عبر تذكرة ملكية (`Atomic Lock + Opaque Lease Fencing`):**
   - أدرج السجل في قاعدة البيانات بـ `UNIQUE(tenant_id, idempotency_key)` وحالة `IN_FLIGHT` مع رقم جيل متزايد (`generation`) قبل تنفيذ الأثر الجانبي، وأعِد للعامل تذكرة ملكية معتمة وأحادية النقل (**`IdempotencyLease`** بلا `Copy`/`Clone` كما في مختبر [`exercises/ex-05-web-db/src/rest_patterns/idempotency.rs`](../exercises/ex-05-web-db/src/rest_patterns/idempotency.rs)).
   - أي طلب مكرر يصل أثناء التنفيذ يأخذ `409 Conflict` بدل تنفيذ عمليتَي خصم متوازيتين؛ وعند استدعاء `complete` أو `abort` تُستهلك التذكرة ويُتحقَّق من وجود السجل وتطابق `generation` وحالة `InFlight`، وإلا يُرفض العامل المتعثر بعد انتهاء `TTL` بخطأ **`StaleLease`** دون الكتابة فوق استجابة عامل أحدث أو حذفها.
3. **سعة مقيّدة وكومة انتهاء صغرى (`Bounded Capacity + Min-Heap Expiry`):**
   - في المخازن داخل الذاكرة، اضبط حدًا أقصى صارمًا (**`max_entries`**) وقلّم السجلات المنتهية عبر كومة صغرى (**`BinaryHeap<Reverse<_>>`**) مرتّبة بـ `(expires_at_unix, generation)` مع ضغط دوري لحذف الأجيال القديمة، بحيث يُخلى أقرب مفتاح انتهاءً أولًا حتى بعد تراجع ساعة النظام (تعديلات NTP) دون مسح الخريطة كاملة.
   - عند بلوغ `max_entries` بسجلات نشطة غير منتهية، أعد خطأ سعة صريحًا (`503`) **ولا تطرد** سجلات `InFlight` أو `Completed` الحيّة صمتًا لأن ذلك يكسر ضمان التكافؤ؛ وحرّر القفل فقط عند فشل عابر قبل وقوع الأثر الجانبي.

### 3. استراتيجيات إصدار الواجهات (`Versioning`) ومنع انجراف العقد (`OpenAPI` / `utoipa`)

- **إصدار عبر المسار (`/v1/orders`):** واضح في السجلات والـ CDN وأدوات `curl`، وهو الأكثر شيوعًا في REST.
- **إصدار عبر الترويسة أو نوع الوسيط (`Accept: application/vnd.acme.v2+json` أو `API-Version: 2026-01-01`):** يُبقي URI ثابتًا للمورد ويتناسب مع التغييرات التدريجية، لكنه أصعب في الاختبار السريع ويتطلب ترويسة `Vary: Accept` للكاش.
- **منع انجراف المخطط (`Schema Drift`) بـ `OpenAPI` + `utoipa`:** في Rust يمكنك العمل بنمط **Contract-First** (توليد الأنواع من `openapi.yaml`) أو **Code-First مُتحقَّق منه في CI** عبر `utoipa` (`#[derive(ToSchema)]` و`#[utoipa::path]`) مع اختبار CI يُفشل البناء عند أي كسر غير متوافق للخلف (**Breaking Change**).

### 4. ترقيم الصفحات بالمؤشر (`Keyset / Cursor Pagination`) مقابل الإزاحة (`OFFSET`)

ينهار الترقيم بالإزاحة (`OFFSET 100000 LIMIT 20`) في الإنتاج لسببين: يضطر محرّك القاعدة لمسح وتجاهل كل الصفوف السابقة بتعقيد `O(N)`، ويتعرّض لانزلاق الصفوف تحت الكتابات المتزامنة (إدراج صف جديد في المقدّمة يُكرّر آخر صف من الصفحة الأولى في الصفحة الثانية).

الحل الإنتاجي هو **مؤشر مفتاحي معتم (`Keyset Cursor`)** يرتّب بمفتاح حتمي فريد مثل `(created_at DESC, id DESC)` عبر `WHERE (created_at, id) < ($1, $2) LIMIT N + 1` بتعقيد `O(log N)`، ثم يُرجع مراجع مستعارة **`CursorPage<&'a TimelineEvent>`** بدل استنساخ كل صف (`Vec<TimelineEvent>`)، كما في `paginate_keyset` ضمن [`src/rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs):

```rust
struct Event { id: u64, title: String }

fn page_refs<'a>(events: &'a [Event], after_id: Option<u64>, limit: usize) -> Vec<&'a Event> {
    events.iter().filter(|e| after_id.is_none_or(|c| e.id < c)).take(limit).collect()
}

let rows = [Event { id: 3, title: "c".into() }, Event { id: 2, title: "b".into() }, Event { id: 1, title: "a".into() }];
let page = page_refs(&rows, Some(3), 2);
assert!(std::ptr::eq(page[0], &rows[1])); // مرجع مستعار مباشر بلا clone للصف
println!("zero-clone page => {}:{}", page[0].id, page[0].title);
// zero-clone page => 2:b
```

### 5. الطلبات الشرطية والتخزين المؤقت (`ETag`, `If-None-Match`, `If-Match`, `Cache-Control`)

- **`ETag` قوي (`"v42"`) مقابل ضعيف (`W/"v42"`):** الوسم القوي يعني تطابقًا بايت-لبايت، بينما الضعيف يعني تكافؤًا دلاليًا (مثل اختلاف ضغط `gzip`).
- **تحليل قوائم `RFC 9110 §8.8.3` بوعي علامات الاقتباس (`Quote-Aware Parsing`):** لا تقسّم ترويسات `If-None-Match` و`If-Match` بـ `split(',')` الخام؛ فوسم قياسي مثل **`"v1,a", W/"v2,b"`** يحتوي فواصل مشروعة داخل الاقتباس. قسّم على الفواصل **خارج** علامات الاقتباس فقط، وتحقّق من كل بايت داخل الوسم وفق قواعد **`etagc`** (`0x21` و`0x23..=0x7E` و`0x80..=0xFF`) مع رفض علامات الاقتباس الداخلية ومحارف التحكم (`ASCII control bytes`).
- **`If-None-Match` (مقارنة ضعيفة → `304 Not Modified`):** يوفّر عرض النطاق وزمن التسلسل عند القراءة (`GET`)؛ أقرنه بـ `Cache-Control: private, max-age=60, must-revalidate` (أو `no-store` للبيانات المالية/الشخصية الحساسة).
- **`If-Match` (مقارنة قوية → `412 Precondition Failed`):** يمنع مشكلة **الكتابة المفقودة (`Lost Update`)** في التحديثات المتزامنة (`PUT`/`PATCH`) عبر التحكم بالتزامن التفاؤلي (**Optimistic Concurrency Control**): لا يقبل الخادم التحديث إلا إذا طابق `If-Match` الـ `ETag` القوي الحالي.

### 6. التفاوض على المحتوى (`Accept`/`Content-Type`) وأخطاء `RFC 9457` والأمن الأساسي لـ `REST`

- **تفاوض المحتوى و`Problem Details` (`RFC 9457`):** تحقّق من `Content-Type` للطلبات الواردة (ارفض غير `application/json` بـ `415 Unsupported Media Type`) واحترم `Accept` للاستجابة. وحّد أخطاء API بصيغة `application/problem+json` (`type`, `title`, `status`, `detail`, `instance`) دون تسريب تتبع مكدس أو أخطاء SQL.
- **منع `Mass Assignment` بـ DTOs صريحة:** لا تفك تسلسل جسم HTTP مباشرةً إلى نموذج قاعدة البيانات! أنشئ هيكل إدخال منفصل (`CreateOrderDto`) محصَّنًا بـ **`#[serde(deny_unknown_fields)]`** حتى يرفض المترجم/المحلّل حقولًا غير مصرح بها مثل `is_admin` أو `role` أو `balance`.
- **أساسيات الأمن الأخرى:** سقف حجم الجسم (`DefaultBodyLimit`)، تقييد المعدل (`Rate Limiting`) لكل مفتاح/مستأجر، وتحقق صارم من طول السلاسل ونطاق الأرقام قبل بلوغ طبقة التخزين.

نجسّد الآن آليتي التكافؤ و`If-Match` في خطوات مركّزة بـ `std` فقط. أولًا نبني طبقة التأطير المسبوق بالطول (`Length-Prefixed Framing`) مع سمة `PayloadFingerprinter` التي تعزل حساب البصمة التشفيرية عن منطق التخزين:

- **تأطير غير غامض (`Length-Prefixed Framing`):** نكتب طول `tenant` ثم بايتاته، يليه طول `body` ثم بايتاته، حتى لا تتصادم الأزواج الملتصقة مثل `("ab", "c")` و`("a", "bc")`.
- **تفويض البصمة عبر سمة:** في الإنتاج تحسبها `IdempotencyStore` بـ `HMAC-SHA256` و`CtDigest32` داخل [`examples/level-05-web-db/src/rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs).

```rust
fn frame_idempotency_payload(tenant: &str, body: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(16 + tenant.len() + body.len());
    framed.extend_from_slice(&(tenant.len() as u64).to_be_bytes());
    framed.extend_from_slice(tenant.as_bytes());
    framed.extend_from_slice(&(body.len() as u64).to_be_bytes());
    framed.extend_from_slice(body);
    framed
}

trait PayloadFingerprinter {
    type Digest: Eq;
    fn fingerprint(&self, framed_payload: &[u8]) -> Self::Digest;
}

struct CanonicalFrameCheck; // في الإنتاج: HMAC-SHA256 + CtDigest32 (rest_patterns.rs)

impl PayloadFingerprinter for CanonicalFrameCheck {
    type Digest = Vec<u8>;
    fn fingerprint(&self, framed_payload: &[u8]) -> Self::Digest {
        framed_payload.to_vec()
    }
}

let fp = CanonicalFrameCheck;
assert_ne!(
    fp.fingerprint(&frame_idempotency_payload("ab", b"c")),
    fp.fingerprint(&frame_idempotency_payload("a", b"bc")),
);
```

بناءً على هذا التأطير غير الغامض، نبني سجل التكافؤ **`DedupJournal`** المعزول بالمستأجر ومحدود السعة ليتعامل مع ثلاث حالات إنتاجية متميزة:

- **إعادة الطلب المطابق (`Replay`):** إذا تكرّر الزوج `(tenant, key)` بنفس البصمة نعيد الاستجابة المحفوظة دون إعادة تنفيذ العملية المالية.
- **تضارب الحمولة (`ConflictPayloadMismatch`):** إذا أُعيد استخدام المفتاح نفسه بحمولة مختلفة نرفض الطلب فورًا بدل التنفيذ الصامت.
- **سقف السعة (`CapacityExceeded`):** عند بلوغ الحد الأقصى نرفض الإدراج الجديد بفشل مغلق لحماية الذاكرة من استنزاف المفاتيح العشوائية.

```rust
use std::collections::HashMap;

#[derive(Debug, PartialEq, Eq, Clone)]
enum IdemOutcome { Proceed, Replay(u16, &'static str), ConflictPayloadMismatch, CapacityExceeded }

struct DedupJournal {
    max_entries: usize,
    map: HashMap<(&'static str, &'static str), (Vec<u8>, u16, &'static str)>,
}

impl DedupJournal {
    fn check_or_store(&mut self, t: &'static str, k: &'static str, body: &[u8], s: u16, r: &'static str) -> IdemOutcome {
        let mut fp = Vec::with_capacity(16 + t.len() + body.len());
        fp.extend_from_slice(&(t.len() as u64).to_be_bytes());
        fp.extend_from_slice(t.as_bytes());
        fp.extend_from_slice(&(body.len() as u64).to_be_bytes());
        fp.extend_from_slice(body);

        if let Some((saved, st, resp)) = self.map.get(&(t, k)) {
            return if *saved == fp { IdemOutcome::Replay(*st, *resp) } else { IdemOutcome::ConflictPayloadMismatch };
        }
        if self.map.len() >= self.max_entries {
            return IdemOutcome::CapacityExceeded;
        }
        self.map.insert((t, k), (fp, s, r));
        IdemOutcome::Proceed
    }
}

let mut store = DedupJournal { max_entries: 2, map: HashMap::new() };
assert_eq!(store.check_or_store("t1", "k1", br#"{"amt":100}"#, 201, "pay_1"), IdemOutcome::Proceed);
assert_eq!(store.check_or_store("t1", "k1", br#"{"amt":100}"#, 201, "pay_1"), IdemOutcome::Replay(201, "pay_1"));
assert_eq!(store.check_or_store("t1", "k1", br#"{"amt":999}"#, 201, "pay_x"), IdemOutcome::ConflictPayloadMismatch);
assert_eq!(store.check_or_store("t2", "k1", br#"{"amt":50}"#, 201, "pay_2"), IdemOutcome::Proceed);
assert_eq!(store.check_or_store("t2", "k2", br#"{"amt":10}"#, 201, "pay_3"), IdemOutcome::CapacityExceeded);
println!("tenant-scoped & bounded idempotency verified");
// tenant-scoped & bounded idempotency verified
```

الآن نتحقّق من تحليل قائمة `If-Match` بوعي علامات الاقتباس حتى لا تُكسَر الفواصل داخل الوسم (`"v1,a"`)، مع رفض الوسوم الضعيفة (`W/"..."`) برمز `412 Precondition Failed`:

- **فصل آمن على الفواصل:** نتتبّع حالة `in_quotes` فلا نقسّم عند أي فاصلة تقع داخل علامتي اقتباس.
- **مقارنة قوية فقط:** نرفض أي وسم يبدأ بـ `W/` لأن `If-Match` يفرض تطابقًا بايت-لبايت لمنع الكتابة المفقودة (`Lost Update`).

```rust
// تقسيم قائمة ETag مع احترام علامات الاقتباس وفق RFC 9110 §8.8.3
fn split_etag_list(header: &str) -> Vec<&str> {
    let (mut out, mut in_quotes, mut start) = (Vec::new(), false, 0);
    for (i, b) in header.bytes().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                out.push(header[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(header[start..].trim());
    out
}

// مقارنة ETag القوية لـ If-Match (تمنع Lost Update بـ 412 وتحافظ على الفواصل داخل الاقتباس)
fn check_if_match(if_match: &str, current_strong_etag: &str) -> Result<(), u16> {
    let matched = split_etag_list(if_match)
        .into_iter()
        .any(|tag| !tag.starts_with("W/") && tag == current_strong_etag);
    if matched { Ok(()) } else { Err(412) }
}

assert_eq!(check_if_match(r#""v1,a", W/"v2,b""#, r#""v1,a""#), Ok(()));
assert_eq!(check_if_match(r#""v1,a", W/"v2,b""#, r#""v2,b""#), Err(412)); // If-Match يرفض ETag الضعيف!
println!("RFC 9110 quote-aware If-Match verified");
// RFC 9110 quote-aware If-Match verified
```

#### خطأ قريب: السماح لـ `If-Match` بقبول `ETag` ضعيف أو تجاهل اختلاف حمولة `Idempotency-Key`

يُخطئ البعض بتجريد البادئة `W/` قبل المقارنة في `If-Match`، ظنًا أن الوسم الضعيف يكافئ الوسم القوي، وهو ما يكسر التزامن التفاؤلي ويسمح بتحديثات متعارضة بالمرور:

```rust
// ❌ [runtime] قبول W/"v2" في If-Match يكسر التزامن التفاؤلي القوي (RFC 9110 §8.8.3.2)
fn buggy_if_match(header: &str, current: &str) -> bool {
    header.trim_start_matches("W/") == current // خطأ: المقارنة الضعيفة لا تصلح لـ If-Match!
}

assert!(!buggy_if_match("W/\"v2\"", "\"v2\""), "If-Match must reject weak ETags with 412");
```

**لماذا يفشل؟** معيار **RFC 9110** يشترط **المقارنة القوية** لـ `If-Match` (يرفض `W/"..."` بـ `412`) لأن وسمًا ضعيفًا لا يضمن تطابق البايتات، بينما يستخدم **المقارنة الضعيفة** في `If-None-Match` (`304`) فقط.

> **مختبر بداية عملي (`Starter Lab`):** طبّق التمرين 7 (`IdempotencyStore` في [`idempotency.rs`](../exercises/ex-05-web-db/src/rest_patterns/idempotency.rs) و`EntityTag::parse`/`If-None-Match`/`If-Match`/`paginate_keyset` في [`etag_cursor.rs`](../exercises/ex-05-web-db/src/rest_patterns/etag_cursor.rs)) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db rest_patterns`.

---

## مقارنة ركائز HTTP في Rust

| الحزمة | الدور | متى تختارها؟ |
| --- | --- | --- |
| **`hyper`** | محرك HTTP/1.1 و HTTP/2 منخفض المستوى عالي الأداء | بناء بروكسي مخصص، موازن أحمال، أو بوابة API منخفضة المستوى |
| **`Axum`** | إطار ويب مبني على `hyper` + `tower` بمستخرجات مقيّدة بالأنواع | خوادم REST/gRPC الإنتاجية بأقل تعقيد وأعلى أمان أنواع |
| **`reqwest`** | عميل HTTP غير متزامن/متزامن مع TLS و Connection Pool | استدعاء خدمات خارجية (احفظ `Client` واحدًا ولا تنشئه في كل طلب!) |

## الجاهزية السحابية (Cloud Readiness)

الخدمة السحابية الإنتاجية تكون **عديمة الحالة (Stateless)**، وتفصل فحص الحياة (`/healthz`) عن الجاهزية (`/readyz`)، وتحقن الأسرار عبر البيئة/IAM بأقل صلاحية (**Least Privilege**)، وتُنهي الطلبات الجارية بسلاسة عند `SIGTERM`.

- **`/healthz` (Liveness) مقابل `/readyz` (Readiness):** `/healthz` يثبت حياة العملية بلا قفل أو قاعدة بيانات، بينما يفحص `/readyz` جاهزية القاعدة عبر **`SELECT 1`** بزمن $O(1)$ (`LibsqlStore::ping` لا `SELECT COUNT(*)`) مع عزله خارج حوض `LoadShedLayer` للأعمال وفرض حدّ تزامن ومهلة مستقلّين له لمنع **عاصفة `CrashLoop`** واستنزاف الاتصالات.
- **Stateless + IAM وأقل صلاحية وحصر مفاتيح الاختبار (`Fail-Closed`):**
  - **فشل مغلق للأسرار:** لا تحفظ حالة الجلسة محليًا على الحاوية؛ امنح دور **IAM** أضيق صلاحية لازمة فقط، واحقن الأسرار عبر متغيرات البيئة أو Secret Manager مع **فشل مغلق (`Fail-Closed`)** يُوقف بدء التشغيل فورًا إذا كان المتغير مفقودًا أو فارغًا/مسافات فقط.
  - **حظر البدائل الصلبة (CWE-798):** **إياك واستخدام قيمة احتياطية ثابتة** مثل `unwrap_or("dev-secret")`؛ فذلك يفتح ثغرة **Hardcoded Credentials** وتجاوز مصادقة مفتوح الفشل (**Fail-Open Auth Bypass**) في الإنتاج إذا تعذّر حقن السر. أما مفاتيح الحالة التجريبية الثابتة في الذاكرة (مثل `[0x5A; 32]`) فمكانها الحصري داخل دوال مساعدة للاختبار فقط (**`in_memory_for_tests`** / **`#[cfg(test)]`**) وليس في بناء الإنتاج أبدًا.
  - **بدائيات نظافة الأسرار (`secret-primitives`):** توحّد [`examples/secret-primitives`](../examples/secret-primitives/src/lib.rs) أربعة أغلفة تحت `#![forbid(unsafe_code)]`: **`SecretKeyBytes`** و **`SecretBuffer`** و **`SecretString`** و **`CtDigest32`**؛ جميعها تفرض **`ZeroizeOnDrop`** وحجب `Debug` (`[REDACTED]`) و **`ConstantTimeEq`**.
  - **تصفير حالة الخدمة ومخازن التكافؤ:** يطبّق كل من `AppState` (في [`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs)) و`RevocationList` (في [`src/auth/revocation.rs`](../examples/level-05-web-db/src/auth/revocation.rs)) و`IdempotencyStore`/`IdempotencyLease` (في [`src/rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs)) سمة **`ZeroizeOnDrop`** وحجب `fmt::Debug` (`[REDACTED]`) لمسح مفاتيح التوقيع والتعمية وبصمات المفاتيح عند الإسقاط.
- **الإيقاف السلس (`SIGTERM`) والضغط العكسي:** عند وصول `SIGTERM` فعّل `with_graceful_shutdown` لإيقاف قبول طلبات جديدة وإكمال الطلبات الجارية ضمن مهلة، مع `DefaultBodyLimit` و`LoadShedLayer` و`ConcurrencyLimitLayer` و`TimeoutLayer`.

```rust
// ✅ فشل مغلق (Fail-Closed): يرفض بدء التشغيل إذا كان متغير البيئة مفقودًا أو فارغًا/مسافات فقط
#[derive(Debug, PartialEq, Eq)]
enum SecretError { Missing(&'static str), Empty(&'static str) }

struct EnvSecret(String);
impl EnvSecret {
    fn parse(var: &'static str, raw: Result<String, std::env::VarError>) -> Result<Self, SecretError> {
        let val = raw.map_err(|_| SecretError::Missing(var))?;
        if val.trim().is_empty() { return Err(SecretError::Empty(var)); }
        Ok(Self(val))
    }

    fn from_env(var: &'static str) -> Result<Self, SecretError> {
        Self::parse(var, std::env::var(var))
    }

    fn len(&self) -> usize { self.0.len() }
}

assert_eq!(EnvSecret::from_env("UNSET_APP_API_KEY_DEMO").err(), Some(SecretError::Missing("UNSET_APP_API_KEY_DEMO")));
assert_eq!(EnvSecret::parse("APP_API_KEY", Ok("   ".into())).err(), Some(SecretError::Empty("APP_API_KEY")));
let secret = EnvSecret::parse("APP_API_KEY", Ok("sk_live_injected_token".into())).ok().unwrap();
assert_eq!(secret.len(), 22);
```

#### خطأ قريب (Near-Miss): قيمة احتياطية ثابتة (`from_env_or("dev-secret")`) أو تمرير نص خام

عند غياب متغير البيئة، يميل البعض إلى توفير قيمة افتراضية لتسهيل التشغيل المحلي، لكن هذا الفشل المفتوح يُشغّل بيئة الإنتاج بسرّ ثابت قابل للتخمين (`CWE-798`):

```rust
// ❌ [runtime] فشل مفتوح (Fail-Open / CWE-798): غياب المتغير يُشغّل الإنتاج بسر ثابت قابل للتخمين!
fn from_env_or(var: &str, fallback: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| fallback.to_string())
}

let secret = from_env_or("MISSING_PROD_JWT_SECRET", "dev-secret");
assert_ne!(secret, "dev-secret", "CWE-798: missing env var silently fell back to hardcoded secret!");
```

وعلى مستوى وقت الترجمة، يوضح المثال التالي كيف يمنع غلاف النوع الجديد (`EnvSecret`) تمرير سر نصي خام مباشرةً في الشيفرة:

```rust
struct EnvSecret(String);
fn connect(_token: &EnvSecret) {}

// ❌ كتابة سر مباشر في الكود (Hardcoded Secret) بدل حقنه عبر البيئة أو Secret Manager
connect("sk_live_hardcoded_secret"); // E0308: مرفوض وقت الترجمة؛ الأسرار تُحقن عبر البيئة/IAM فقط
```

**لماذا يفشل؟** في المثال الأول (`// ❌ [runtime]`)، يُخفي `unwrap_or_else` غياب متغير البيئة ويُشغّل الإنتاج بسرّ ثابت قابل للتخمين (**CWE-798 / Fail-Open Auth Bypass**) بدل إيقاف الإقلاع فورًا. وفي المثال الثاني (`E0308`)، يفرض نوع الغلاف `EnvSecret` ألا تقبل دالة الاتصال نصًا خامًا `&str` مكتوبًا في الشيفرة، فيُلزم كل مستدعٍ بالمرور عبر `EnvSecret::from_env` ذات الفشل المغلق.

## لماذا يعمل هكذا ومتى يتوقف؟

- **ترتيب المستخرجات في `Axum`:** لأن `FromRequestParts` يستعير `&mut Parts` بينما `FromRequest` يستهلك `Request` بالملكية، فإن أي مستخرج جسم (`Json<T>`, `String`, `Bytes`) يجب أن يكون **الأخير** ووحيدًا؛ وإلا يرفضه المترجم فورًا.
- **حماية الموارد وحدود `ConcurrencyLimitLayer`:** دون `DefaultBodyLimit` و`TimeoutLayer` و`LoadShedLayer` فوق `ConcurrencyLimitLayer`، هجوم Slowloris أو حمولة ضخمة أو طابور انتظار متضخم يستنفد الذاكرة ويسقط الخادم.
- **متى لا يكفي `with_graceful_shutdown` وحده؟** إذا كان هناك اتصال WebSocket أو SSE مفتوح بلا مهلة، قد يبقى `in_flight > 0` حتى يقتل Kubernetes العملية بـ `SIGKILL`؛ لذلك اربط التصريف بـ `CancellationToken` يُنهي البث المفتوح بلطف خلال ثوانٍ.

## خطأ شائع

> **الخطأ:** إنشاء `reqwest::Client::new()` داخل كل طلب HTTP، أو الاعتماد على `ConcurrencyLimitLayer` وحده دون `LoadShedLayer` و`DefaultBodyLimit`، أو ترك `reqwest::blocking` داخل خيط `tokio`.
> **التصحيح:** أنشئ **`reqwest::Client`** مرة واحدة مع `timeout` وشاركه (`clone` رخيص بـ `Arc`)، استخدم `async` دائمًا داخل `tokio`، وركّب `LoadShedLayer` فوق `ConcurrencyLimitLayer` مع `DefaultBodyLimit::max(...)` وإيقاف سلس عبر `with_graceful_shutdown`.

## توقّع النتيجة

ما رمز الحالة HTTP عند وصول طلبين متزامنين والحد الأقصى `max_concurrent = 1`؟

```rust
fn admit(in_flight: usize, max: usize) -> u16 { if in_flight >= max { 503 } else { 200 } }

println!("req1={} | req2={}", admit(0, 1), admit(1, 1));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`req1=200 | req2=503`**؛ رفض الطلب الزائد مبكرًا بـ `503` (نمط `LoadShedLayer`) يحمي الخادم من تراكم الطوابير والانهيار المتسلسل (Cascading Failure).
</details>

## تحدي

اكتب `require_json_content_type(header: Option<&str>) -> Result<(), u16>` تحاكي مستخرج ترويسة في `FromRequestParts`: تقبل `application/json` (مع تجاهل حالة الأحرف ومعاملات مثل `; charset=utf-8`) وتُرجع `Ok(())`، وإلا `Err(415)` (`Unsupported Media Type`)، وتحقّق من الحالات المقبولة والمرفوضة.

<details><summary>الحل المقترح</summary>

```rust
fn require_json_content_type(header: Option<&str>) -> Result<(), u16> {
    let media_type = header.and_then(|v| v.split(';').next()).map(str::trim);
    match media_type {
        Some(mt) if mt.eq_ignore_ascii_case("application/json") => Ok(()),
        _ => Err(415),
    }
}
assert_eq!(
    (
        require_json_content_type(Some("Application/JSON; charset=utf-8")),
        require_json_content_type(Some("text/plain")),
        require_json_content_type(None),
    ),
    (Ok(()), Err(415), Err(415))
);
println!("content-type extractor ok");
// content-type extractor ok
```

</details>

---

- **`FromRequestParts`** يستعير `&mut Parts` ويُكرَّر بأي ترتيب، بينما **`FromRequest`** يستهلك الجسم بالملكية فيأتي أخيرًا؛ واستعن بـ **`#[axum::debug_handler]`** لتفكيك أخطاء `Handler` فورًا.
- **`impl IntoResponse`** يتطلب نوعًا ملموسًا واحدًا لكل فروع المعالج؛ وحّد الاستجابات عبر `Result<T, AppError>`.
- حصّن الإنتاج بأربعة سدود متكاملة: **`DefaultBodyLimit`** (ضد OOM)، **`LoadShedLayer`** فوق **`ConcurrencyLimitLayer`** (رفض فوري `503` بلا تضخم طوابير)، **`TimeoutLayer`**، و **`with_graceful_shutdown`** لتصريف `SIGTERM`.
- شارك **`reqwest::Client`** واحدًا للاستفادة من Connection Pooling، واضبط **Timeouts** لكل اتصال خارجي.

**المصادر:** [`docs.rs/axum`](https://docs.rs/axum)، [`hyper.rs`](https://hyper.rs)، [`docs.rs/reqwest`](https://docs.rs/reqwest)، [`docs.rs/tower`](https://docs.rs/tower)، [`docs.rs/tower-http`](https://docs.rs/tower-http)، [RFC 9110 — HTTP Semantics](https://datatracker.ietf.org/doc/html/rfc9110)، [RFC 9457 — Problem Details](https://datatracker.ietf.org/doc/html/rfc9457)، [`docs.rs/utoipa`](https://docs.rs/utoipa) | **السابق:** [4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](../level-04-concurrency-and-tokio/06-distributed-consensus-and-dst.md) | **التالي:** [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **الدليل:** [دليل المستوى](./README.md)
