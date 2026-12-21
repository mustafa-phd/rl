# 11.1 واجهات الويب و `HTTP`: `Axum` و `hyper` و `reqwest`

في منظومة الويب بـ Rust، يوفّر **`hyper`** محرك HTTP/1.1 و HTTP/2 منخفض المستوى، ويبني **`Axum`** فوقه موجّهًا (Router) ومستخرجات مقيّدة بالأنواع (**Extractors**) ومشاركة حالة آمنة بـ **`State<Arc<T>>`** مع طبقات **`tower`** للـ Timeout والـ Backpressure، بينما يُعدّ **`reqwest`** العميل القياسي للاتصالات الصادرة مع Connection Pooling.

## مثال عملي: نمذجة موجّه `Axum` + حالة مشتركة `Arc` + حدّ تزامن (`Backpressure`)

```rust
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

struct AppState { in_flight: AtomicUsize, max_concurrent: usize } // نمط State<Arc<AppState>>

fn handle(state: &Arc<AppState>, method: &str, path: &str) -> (u16, &'static str) {
    let prev = state.in_flight.fetch_add(1, Ordering::AcqRel);
    let resp = if prev >= state.max_concurrent { (503, "Service Unavailable") }
    else { match (method, path) { ("GET", "/health") => (200, "ok"), ("GET", "/items") => (200, "[]"), _ => (404, "not found") } };
    state.in_flight.fetch_sub(1, Ordering::AcqRel);
    resp
}

fn main() {
    let st = Arc::new(AppState { in_flight: AtomicUsize::new(0), max_concurrent: 2 });
    assert_eq!(handle(&st, "GET", "/health"), (200, "ok"));
    assert_eq!(handle(&st, "POST", "/x").0, 404);
    println!("router & backpressure verified");
}
```

### خادم `Axum` و `hyper` + عميل `reqwest` في مشروع حقيقي

```rust
// [خارجي: يتطلب axum = "0.7" و hyper = "1" و tower و tower-http و reqwest = "0.12" و tokio]
use axum::{extract::{Path, State}, routing::get, Json, Router};
use hyper::{body::Incoming, Request, Response};
use std::{convert::Infallible, sync::Arc, time::Duration};

async fn get_user(State(db): State<Arc<String>>, Path(id): Path<u64>) -> Json<String> {
    Json(format!("{db}:{id}"))
}

fn build_router(db: Arc<String>) -> Router {
    Router::new()
        .route("/users/:id", get(get_user))
        .with_state(db)
        .layer(tower::limit::ConcurrencyLimitLayer::new(256))
        .layer(tower_http::timeout::TimeoutLayer::new(Duration::from_secs(5)))
}

async fn hyper_service(_req: Request<Incoming>) -> Result<Response<String>, Infallible> {
    Ok(Response::new("ok".into())) // معالج hyper منخفض المستوى عبر service_fn
}

fn build_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder().timeout(Duration::from_secs(3)).build() // يُنشأ مرة واحدة ويُشارك
}
```

> **حزمة عملية:** جرّب موجّه `Axum` وطبقات `tower` عبر `oneshot` في [`examples/level-11-web-db`](../examples/level-11-web-db).

### خطأ قريب (Near-Miss)

```rust
use std::rc::Rc;
fn require_send_sync<T: Send + Sync>(_: T) {}
// ❌ تمرير Rc<T> كحالة مشتركة لخادم Axum متعدد الخيوط بدل Arc<T>
fn main() { require_send_sync(Rc::new(String::from("cfg"))); } // E0277: `Rc<String>` is not Send/Sync
```

**لماذا يفشل؟** معالجات `Axum` تعمل فوق `tokio` متعدد الخيوط وتشترط `Send + Sync + 'static`؛ استخدم **`Arc<T>`** (أو `Arc<RwLock<T>>` عند التعديل) بدل `Rc<T>`.

## مقارنة ركائز HTTP في Rust

| الحزمة | الدور | متى تختارها؟ |
| --- | --- | --- |
| **`hyper`** | محرك HTTP/1.1 و HTTP/2 منخفض المستوى عالي الأداء | بناء بروكسي مخصص، موازن أحمال، أو بوابة API منخفضة المستوى |
| **`Axum`** | إطار ويب مبني على `hyper` + `tower` بمستخرجات مقيّدة بالأنواع | خوادم REST/gRPC الإنتاجية بأقل تعقيد وأعلى أمان أنواع |
| **`reqwest`** | عميل HTTP غير متزامن/متزامن مع TLS و Connection Pool | استدعاء خدمات خارجية (احفظ `Client` واحدًا ولا تنشئه في كل طلب!) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ترتيب المستخرجات في `Axum`:** أي مستخرج يستهلك جسم الطلب (`Json<T>`, `String`) يجب أن يكون **الأخير** في معاملات الدالة؛ وإلا يرفضه المترجم فورًا.
- **حماية الموارد:** دون `TimeoutLayer` و `ConcurrencyLimitLayer` عبر `tower`، هجوم Slowloris أو خدمة خلفية بطيئة تستنفد الذاكرة وتُسقط الخادم.

## خطأ شائع

> **الخطأ:** إنشاء `reqwest::Client::new()` داخل كل طلب HTTP أو استدعاء `reqwest::blocking` داخل خيط `tokio`.
> **التصحيح:** أنشئ **`reqwest::Client`** مرة واحدة مع `timeout` وشاركه (`clone` رخيص بـ `Arc`)، واستخدم `async` دائمًا داخل `tokio`.

## توقّع النتيجة

ما رمز الحالة HTTP عند وصول طلبين متزامنين والحد الأقصى `max_concurrent = 1`؟

```rust
fn admit(in_flight: usize, max: usize) -> u16 { if in_flight >= max { 503 } else { 200 } }
fn main() { println!("req1={} | req2={}", admit(0, 1), admit(1, 1)); }
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`req1=200 | req2=503`**؛ رفض الطلب الزائد مبكرًا بـ `503` يحمي الخادم من الانهيار المتسلسل (Cascading Failure).
</details>

## تحدي

اكتب `parse_user_id(path: &str) -> Result<u64, u16>` تحاكي مستخرج `Path<u64>`: تقبل مسارًا يبدأ بـ `"/users/"` وتُرجع `Ok(id)` إن كان رقمًا، وإلا `Err(400)` لرقم فاسد و `Err(404)` لمسار آخر، واختبرها في `main`.

<details><summary>الحل المقترح</summary>

```rust
fn parse_user_id(path: &str) -> Result<u64, u16> {
    let Some(rest) = path.strip_prefix("/users/") else { return Err(404); };
    rest.parse::<u64>().map_err(|_| 400)
}
fn main() {
    assert_eq!((parse_user_id("/users/42"), parse_user_id("/users/x"), parse_user_id("/a")), (Ok(42), Err(400), Err(404)));
    println!("extractor ok");
}
```

</details>

---

- **`Axum`** (فوق **`hyper`** و **`tower`**) يفرض صحة المسارات والمستخرجات والحالة المشتركة (`Arc`) وقت الترجمة.
- شارك **`reqwest::Client`** واحدًا للاستفادة من Connection Pooling، واضبط **Timeouts** لكل اتصال خارجي.
- فعّل **Backpressure** (`ConcurrencyLimit` + `TimeoutLayer`) لحماية الخادم من استنفاد الموارد.

**المصادر:** `docs.rs/axum`, `hyper.rs`, `docs.rs/reqwest`, `tower` Docs | **السابق:** [10.5 أمن سلسلة التوريد المتقدم والمراقبة الموزَّعة](../level-10-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md) | **التالي:** [11.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md)
