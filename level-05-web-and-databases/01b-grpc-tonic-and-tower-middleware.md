# 5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower::Service` و `Layer`)

لبناء خدمات مصغّرة عالية الإنتاجية بعقود ثنائية صارمة (**Protobuf** فوق **HTTP/2**)، يوفّر **`tonic`** خادم وعميل **gRPC** مبنيّين فوق **`hyper`** و **`tower`**؛ حيث توحّد سمة **`tower::Service`** و **`Layer`** إضافة طبقات **تحديد المعدل (Rate Limiting)**، **المهل الزمنية (Timeout)**، **إعادة المحاولة (Retry)**، و**التتبع (Tracing)** بنفس الأسلوب لكل من `Axum` و `tonic`.

## مثال عملي: نمذجة `tower::Service` + طبقات `Layer` (Rate Limit, Timeout, Retry, Tracing)
```rust
#[derive(Clone)]
struct GrpcReq { method: &'static str, budget_ms: u64 }
#[derive(Debug, PartialEq, Eq)]
enum GrpcStatus { Ok(&'static str), ResourceExhausted, DeadlineExceeded, Unavailable }

trait Service { fn call(&mut self, req: GrpcReq) -> GrpcStatus; }
struct UserRpc { fail_first: bool }
impl Service for UserRpc {
    fn call(&mut self, r: GrpcReq) -> GrpcStatus {
        if self.fail_first { self.fail_first = false; return GrpcStatus::Unavailable; }
        if r.budget_ms < 50 { GrpcStatus::DeadlineExceeded } else { GrpcStatus::Ok(r.method) }
    }
}
struct Middleware<S> { inner: S, tokens: usize, max_retries: usize, traces: Vec<&'static str> } // نمط tower::Layer
impl<S: Service> Service for Middleware<S> {
    fn call(&mut self, req: GrpcReq) -> GrpcStatus {
        if self.tokens == 0 { return GrpcStatus::ResourceExhausted; } // Rate Limiting
        self.tokens -= 1;
        for _ in 0..=self.max_retries {
            self.traces.push(req.method); // Tracing
            let res = self.inner.call(req.clone());
            if res != GrpcStatus::Unavailable { return res; } // Retry للأخطاء المؤقتة فقط
        }
        GrpcStatus::Unavailable
    }
}
fn main() {
    let mut svc = Middleware { inner: UserRpc { fail_first: true }, tokens: 2, max_retries: 1, traces: vec![] };
    assert_eq!(svc.call(GrpcReq { method: "users.Get", budget_ms: 100 }), GrpcStatus::Ok("users.Get"));
    assert_eq!(svc.call(GrpcReq { method: "users.Get", budget_ms: 10 }), GrpcStatus::DeadlineExceeded);
    assert_eq!(svc.call(GrpcReq { method: "users.Get", budget_ms: 100 }), GrpcStatus::ResourceExhausted);
    println!("traces={} | grpc+tower ok", svc.traces.len());
}
```

### خادم `tonic` مع `tower::ServiceBuilder` في مشروع حقيقي
```rust
// [خارجي: يتطلب tonic = "0.12" و tower = "0.5" و tower-http و prost]
use std::{net::SocketAddr, time::Duration};
use tonic::transport::{Channel, Error, Server};
use tower::{retry::{Retry, RetryLayer}, ServiceBuilder};
use tower_http::trace::TraceLayer;

async fn serve_grpc(addr: SocketAddr, svc: UsersServer<MyUsersSvc>) -> Result<(), Error> {
    let layers = ServiceBuilder::new()
        .layer(TraceLayer::new_for_grpc())        // Tracing (أولًا لرصد الرفض والكمون)
        .timeout(Duration::from_secs(3))          // Timeout
        .rate_limit(100, Duration::from_secs(1)); // Rate Limiting

    Server::builder()
        .layer(layers)
        .add_service(svc)
        .serve(addr)
        .await
}

fn build_retry_client<P: Clone>(channel: Channel, policy: P) -> Retry<P, Channel> {
    ServiceBuilder::new()
        .layer(RetryLayer::new(policy)) // للطلبات المتكافئة (Idempotent) فقط
        .service(channel)
}
```

> **حزمة عملية:** جرّب اختبارات طبقات وسيط `tower` (`TimeoutLayer` و `ConcurrencyLimitLayer`) في [`examples/level-05-web-db`](../examples/level-05-web-db).

> **مختبر بداية عملي (`Starter Lab`):** طبّق `backoff_ms` و `retry_idempotent` في [`ex-05-web-db`](../exercises/ex-05-web-db/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.

### خطأ قريب (Near-Miss)
```rust
struct NonCloneReq(String); // ❌ طلب بدون Clone لا يمكن إعادة محاولته في RetryLayer!
fn retry_once<R: Clone, F: Fn(R) -> bool>(req: R, f: F) -> bool { f(req.clone()) || f(req) }
fn main() { let _ = retry_once(NonCloneReq("pay".into()), |_| false); } // E0277: `NonCloneReq: Clone`
```
**لماذا يفشل؟** طبقة **`tower::retry::RetryLayer`** تحتاج `Clone` لإعادة إرسال الطلب عند فشل مؤقت؛ وهندسيًا لا تُعِد محاولة عمليات **غير متكافئة** كالدفع دون **Idempotency Key**.

## مقارنة أدوار `tonic` و `tower::Layer`
| المكوّن | الوظيفة | متى تستخدمه؟ |
| --- | --- | --- |
| **`tonic` (gRPC)** | خادم/عميل من `.proto` عبر HTTP/2 + Streaming ثنائي الاتجاه | خدمات داخلية بعقد صارم وكفاءة ثنائية أعلى من JSON |
| **`RateLimitLayer`** | تقييد عدد الطلبات في الثانية (`permits / duration`) | حماية الخدمة من الطفرات المرورية (`RESOURCE_EXHAUSTED`) |
| **`TimeoutLayer`** | قطع الطلب بعد مهلة محددة (`DEADLINE_EXCEEDED`) | منع تعليق المهام والاتصالات عند بطء خدمة خلفية |
| **`RetryLayer`** | إعادة المحاولة وفق `Policy` للأخطاء المؤقتة (`UNAVAILABLE`) | استدعاءات **متكافئة (Idempotent)** مع **Backoff + Jitter** |
| **`TraceLayer`** | إنشاء `tracing::Span` لكل طلب gRPC/HTTP مع زمن التنفيذ | تتبع الأعطال والكمون عبر الخدمات الموزَّعة (`OpenTelemetry`) |

## لماذا يعمل هكذا ومتى يتوقف؟
- **ترتيب `ServiceBuilder`:** الطبقات تُنفّذ **من الأعلى للأسفل**؛ ضع **`TraceLayer`** أولًا ليرصد الرفض من `RateLimit`/`Timeout`، وضع **`Timeout`** حول `Retry` لفرض سقف زمني كلي.
- **توحيد المنظومة:** لأن **`Axum`** و **`tonic`** و **`hyper`** تتشارك `tower::Service`، يُعاد استخدام نفس `Layer` الأمني في REST و gRPC معًا.

## خطأ شائع
> **الخطأ:** تفعيل **`RetryLayer`** على كل RPCs (كـ `CreateOrder`/`ChargeCard`) بلا **Backoff** ولا **Idempotency Key**.
> **التصحيح:** أعد المحاولة لـ `Unavailable` والعمليات المتكافئة فقط مع **Exponential Backoff + Jitter** وسقف للمحاولات لمنع **Retry Storm**.

## توقّع النتيجة
كم مرة يُستدعى المعالج الداخلي `inner` عند تنفيذ الطلب الأول مع `max_retries = 2` وفشل أول محاولة فقط؟
```rust
fn run_retries(max_retries: usize, fail_count: usize) -> usize {
    let mut calls = 0;
    for _ in 0..=max_retries { calls += 1; if calls > fail_count { break; } }
    calls
}
fn main() { println!("calls={}", run_retries(2, 1)); }
```
<details><summary>تحقق من توقعك</summary>

سيطبع **`calls=2`**؛ المحاولة الأولى تفشل (`Unavailable`) ثم تنجح الإعادة الأولى فورًا دون استهلاك الإعادة الثانية.
</details>

## تحدي
اكتب `backoff_ms(attempt: u32, base_ms: u64, cap_ms: u64) -> u64` تحسب **Exponential Backoff** (`base_ms * 2^attempt`) مقصوصًا بسقف `cap_ms` دون فيضان، واختبرها في `main`.
<details><summary>الحل المقترح</summary>

```rust
fn backoff_ms(attempt: u32, base_ms: u64, cap_ms: u64) -> u64 {
    let factor = 1u64.checked_shl(attempt).unwrap_or(u64::MAX);
    base_ms.saturating_mul(factor).min(cap_ms)
}
fn main() {
    assert_eq!((backoff_ms(0, 50, 500), backoff_ms(3, 50, 500), backoff_ms(10, 50, 500)), (50, 400, 500));
    println!("backoff ok");
}
```
</details>

---

- اختر **`tonic`** لخدمات **gRPC** عالية الأداء بعقود **Protobuf** فوق HTTP/2، و**`Axum`** لواجهات HTTP/REST العامة.
- ركّب طبقات **`tower::ServiceBuilder`** بالترتيب الواعي: **`Tracing -> Timeout -> RateLimit -> Retry`**.
- لا تُعِد محاولة أي طلب غير متكافئ (Non-Idempotent)، وقيّد الإعادات بـ **Exponential Backoff** وسقف زمني.

**المصادر:** `docs.rs/tonic`, `docs.rs/tower`, `docs.rs/tower-http`, gRPC Status Codes Docs | **السابق:** [5.1 واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](01-web-apis-axum-hyper-reqwest.md) | **التالي:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md)
