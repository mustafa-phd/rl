# 5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower::Service` و `Layer`)

لبناء خدمات مصغّرة عالية الإنتاجية بعقود ثنائية صارمة (**Protobuf** فوق **HTTP/2**)، يوفّر **`tonic`** خادم وعميل **gRPC** مبنيّين فوق **`hyper`** و **`tower`**.

ترتكز منظومة الوسيط بأكملها على سمة **`tower::Service<Request>`** بثلاثة أنواع مرتبطة (**`Response`**, **`Error`**, **`Future`**)، وعقد الضغط العكسي ثنائي الطور **`poll_ready(&mut self, cx: &mut Context<'_>)`**، ومحو الأنواع عبر **`BoxError`** و **`BoxFuture`** (`Pin<Box<dyn Future + Send>>`)، وتكييف الأخطاء لـ `Axum` عبر **`HandleErrorLayer`**.

> **حدود الملكية والترابط المنهجي:** يبني هذا الدرس (**5.1ب**) خدمات **`gRPC`** (`tonic`) وطبقات **`tower::Service`** ويكمّل توجيه `HTTP` ومستخرجات `Axum` وعميل `reqwest` في [5.1 واجهات الويب و HTTP](01-web-apis-axum-hyper-reqwest.md) (قراءة تعمّقية اختيارية لأساسيات وقت التشغيل: [4.5 أوقات التشغيل غير المتزامنة (`Tokio`)](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md)).

**خريطة الدرس:** نبدأ بالفكرة الجوهرية لتغليف الخدمات عبر `tower::Service` و`Layer`، ثم نبني عليها المثال العملي (حدّ المعدّل، المهلة، إعادة المحاولة، والتتبع) وخادم `tonic`، ثم نشرح تشريح `tower::Service` من المبادئ الأولى والصيغة السلكية لـ `Protobuf` وأنماط `gRPC` الأربعة.

## الفكرة الجوهرية: كيف تغلّف طبقات `tower::Layer` خدمة `tower::Service`؟

في منظومة `tower` و`tonic`، أي خدمة شبكة هي ببساطة نوع يطبّق سمة **`Service`** (يستقبل طلبًا ويعيد استجابةً)، وأي طبقة وسيط (**`Layer`**) هي **بنية غلاف عامّة `Wrapper<S>`** تمتلك الخدمة الداخلية `inner: S` وتطبّق سمة `Service` نفسها؛ فتعترض الطلب قبل تمريره إلى `self.inner.call(req)` (للتتبّع أو التحديد أو المهلة) ثم تفحص الاستجابة بعد عودتها (لإعادة المحاولة عند الأخطاء المؤقتة فقط):

```rust
trait Service { fn call(&mut self, req: &'static str) -> &'static str; }
struct Echo;
impl Service for Echo { fn call(&mut self, req: &'static str) -> &'static str { req } }

struct PrefixLayer<S> { inner: S }
impl<S: Service> Service for PrefixLayer<S> {
    fn call(&mut self, req: &'static str) -> &'static str { self.inner.call(req) }
}

let mut svc = PrefixLayer { inner: Echo };
assert_eq!(svc.call("users.Get"), "users.Get");
```

## مثال عملي: نمذجة `tower::Service` + طبقات `Layer` (Rate Limit, Timeout, Retry, Tracing)

نوسّع الغلاف السابق الآن ليشمل أربع وظائف إنتاجية متكاملة (حدّ المعدّل `tokens`، التتبع `traces`، إعادة المحاولة للأخطاء المؤقتة `Unavailable` فقط، وفحص مهلة الميزانية `budget_ms`):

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
    // traces=3 | grpc+tower ok
}
```

### خادم `tonic` مع `tower::ServiceBuilder` و `HandleErrorLayer` في مشروع حقيقي

يُطبّق `ServiceBuilder` الطبقات **من الأعلى إلى الأسفل** على الطلب الوارد، ويجب مراعاة ثلاثة قواعد عند تركيبها:

- **الرصد والإسقاط المبكّر:** نضع `TraceLayer` أولًا لرصد كل طلب مرفوض، ثم `LoadShedLayer` لإسقاط الفائض فورًا قبل استهلاك الموارد، ثم `.timeout(...)` لتحديد المهلة.
- **تغليف `RateLimit` بـ `.buffer(1024)`:** لأن `RateLimit` لا يطبّق `Clone`، نضع `.buffer(1024)` قبله ليغلّفه خلف مقبض قناة قابل للنسخ يقبله خادم `tonic`.
- **تحويل الأخطاء في `Axum` بـ `HandleErrorLayer`:** عند ربط الطبقات القابلة للفشل (`TimeoutLayer`/`LoadShedLayer`) بـ `Axum` نغلفها بـ `HandleErrorLayer` لتحويل `BoxError` إلى `StatusCode`.

```rust
// [خارجي: يتطلب tonic = "0.12" و tower = "0.5" (بميزات buffer و limit و load-shed و retry و timeout) و tower-http و http و axum = "0.8" و prost]
use std::{net::SocketAddr, time::Duration};
use tonic::transport::{Channel, Error, Server};
use tower::{
    limit::ConcurrencyLimitLayer,
    load_shed::LoadShedLayer,
    retry::RetryLayer,
    timeout::TimeoutLayer,
    BoxError, ServiceBuilder,
};
use tower_http::trace::TraceLayer;
// يُولَّد UsersServer<T> عبر tonic-build من ملف users.proto، ويطبّق MyUsersSvc سمة Users
use crate::pb::users_server::{Users, UsersServer};

async fn serve_grpc<T: Users>(addr: SocketAddr, svc: UsersServer<T>) -> Result<(), Error> {
    let layers = ServiceBuilder::new()
        .layer(TraceLayer::new_for_grpc())        // 1) Tracing أولًا لرصد الرفض والكمون
        .layer(LoadShedLayer::new())              // 2) رفض فوري عند امتلاء السعة
        .timeout(Duration::from_secs(3))          // 3) Timeout
        .buffer(1024)                             // 4) تغليف RateLimit (!Clone) بمقبض قناة Clone
        .rate_limit(100, Duration::from_secs(1)); // 5) Rate Limiting

    Server::builder()
        .layer(layers)
        .add_service(svc.max_decoding_message_size(64 * 1024)) // نظير DefaultBodyLimit في tonic (الافتراضي 4 MiB)
        .serve(addr)
        .await
}

fn build_retry_client<P>(
    channel: Channel,
    policy: P,
) -> impl tower::Service<http::Request<tonic::body::BoxBody>>
where
    P: tower::retry::Policy<
            http::Request<tonic::body::BoxBody>,
            http::Response<tonic::body::BoxBody>,
            BoxError,
        > + Clone,
{
    ServiceBuilder::new()
        .layer(TimeoutLayer::new(Duration::from_secs(5))) // ميزانية المهلة الكلية للطلب (خارج Retry)
        .layer(RetryLayer::new(policy))                   // للطلبات المتكافئة (Idempotent) فقط
        .layer(TimeoutLayer::new(Duration::from_secs(1))) // مهلة المحاولة الواحدة (داخل Retry)
        .service(channel)
}

// في Axum: الطبقات القابلة للفشل (TimeoutLayer/LoadShedLayer) تحتاج HandleErrorLayer لتحويل BoxError -> StatusCode
fn attach_to_axum(router: axum::Router) -> axum::Router {
    async fn map_err(err: BoxError) -> axum::http::StatusCode {
        if err.is::<tower::timeout::error::Elapsed>() {
            axum::http::StatusCode::REQUEST_TIMEOUT
        } else {
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        }
    }
    let mw = ServiceBuilder::new()
        .layer(axum::error_handling::HandleErrorLayer::new(map_err))
        .layer(TimeoutLayer::new(Duration::from_secs(5)))
        .layer(ConcurrencyLimitLayer::new(64));
    router.layer(mw)
}
```

> **لماذا `.buffer(1024)` قبل `.rate_limit(...)` في `serve_grpc`؟** `RateLimit<T>` لا يطبّق `Clone` (يمتلك مؤقت `Pin<Box<Sleep>>`)، بينما يشترط `tonic::transport::Router::serve` أن يكون `L::Service: Clone`؛ لذا يفشل تركيب `.rate_limit(...)` مباشرةً بخطأ `E0277`.

- **كيف يحل `.buffer(1024)` المشكلة:** يغلّف `Buffer` الخدمة الداخلية خلف مقبض قناة `Clone` يرسل الطلبات إلى مهمة `Tokio` خلفية (`tokio::spawn`)، ولذلك يجب بناء الطبقة أو تطبيقها داخل سياق وقت تشغيل `Tokio`.
- **لماذا يبقى `LoadShedLayer` خارج `.buffer(1024)`:** وضعه خارجًا يرفض الطلبات الزائدة فور امتلاء سعة المخزن المؤقت؛ أما وضعه داخله فيؤخر الرفض إلى ما بعد دخول الطلبات إلى طابور `Buffer`.
- **بديل بلا `Buffer`:** إذا أردت سقفًا لعدد الطلبات المتزامنة لا معدل الطلبات في الثانية، فإن `ConcurrencyLimitLayer` يطبّق `Clone` مباشرةً ولا يحتاج `.buffer(...)`.

> **حزمة عملية:** جرّب خادم وعميل `gRPC` بـ Rust نقي (`tonic` + `prost` + `ProstCodec` دون `protoc`) في [`examples/level-05-web-db`](../examples/level-05-web-db): `HandleErrorLayer` ([`src/web.rs`](../examples/level-05-web-db/src/web.rs))، `GrpcStatusErrorLayer` ([`src/grpc.rs`](../examples/level-05-web-db/src/grpc.rs))، وتأطير `gRPC-Web`/`CORS` ([`src/grpc_web.rs`](../examples/level-05-web-db/src/grpc_web.rs)).

> **مختبر بداية عملي (`Starter Lab`):** طبّق `backoff_ms` و `retry_idempotent` في [`ex-05-web-db::retry`](../exercises/ex-05-web-db/src/retry.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.

### خطأ قريب (Near-Miss)

```rust
struct NonCloneReq(String); // ❌ طلب بدون Clone لا يمكن إعادة محاولته في RetryLayer!
fn retry_once<R: Clone, F: Fn(R) -> bool>(req: R, f: F) -> bool { f(req.clone()) || f(req) }

let _ = retry_once(NonCloneReq("pay".into()), |_| false); // E0277: `NonCloneReq: Clone`
```

**لماذا يفشل؟** طبقة **`tower::retry::RetryLayer`** تحتاج `Clone` لإعادة إرسال الطلب عند فشل مؤقت؛ وهندسيًا لا تُعِد محاولة عمليات **غير متكافئة** كالدفع دون **Idempotency Key**.

---

## تشريح سمة `tower::Service` من المبادئ الأولى (Rust Signature Anatomy)

التوقيع الحقيقي لسمة **`tower::Service`** غير متزامن ويفرض عقد ضغط عكسي صارمًا قبل كل استدعاء:

```rust
// [خارجي: توقيع tower::Service الحقيقي]
pub trait Service<Request> {
    type Response;
    type Error;
    type Future: std::future::Future<Output = Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>>;
    fn call(&mut self, req: Request) -> Self::Future;
}
```

### 1. لماذا `Response` و `Error` و `Future` أنواع مرتبطة (`Associated Types`) لا معاملات عامة؟

- **`Request` معامل عام (`Service<Request>`):** يسمح للخدمة الواحدة أن تقبل أكثر من نوع طلب إن أرادت.
- **`Response` و `Error` و `Future` أنواع مرتبطة:** لكل زوج `(Service, Request)` يوجد نوع استجابة واحد ونوع خطأ واحد ونوع `Future` واحد فقط. لو كانت معاملات عامة (`Service<Req, Res, Err, Fut>`) لاضطر كل `Layer` في السلسلة لتمرير أربعة معاملات عامة متداخلة، ولعجز المترجم عن استنتاج الأنواع تلقائيًا في `ServiceBuilder`.

### 2. عقد الضغط العكسي ثنائي الطور: `poll_ready(&mut self, cx: &mut Context<'_>)` ثم `call`

> **تشبيه وحدوده:** `poll_ready` مثل **حجز تذكرة مقعد قبل الصعود للطائرة**، و`call` هو **تسليم الحقيبة والجلوس**. لا يجوز استدعاء `call(req)` قبل أن تعيد `poll_ready(cx)` القيمة `Poll::Ready(Ok(()))`! **أين ينكسر التشبيه؟** إذا حجزت السعة بـ `poll_ready` ثم أسقطت الـ `Service` دون استدعاء `call`، يجب أن يعيد `Drop` التصريح المحجوز وإلا تتسرب السعة (**Permit Leak**).

- **عندما تكون الخدمة مشغولة** (نفدت تصاريح `ConcurrencyLimit` أو رموز `RateLimit` أو اتصالات الـ `Pool`): تُسجّل `poll_ready` المنبّه `cx.waker()` وتُرجع **`Poll::Pending`**؛ فلا تُنشئ `Future` ولا تحجز ذاكرة للطلب أصلًا.
- **عندما تتوفّر السعة:** تحجز `poll_ready` التصريح وتُرجع **`Poll::Ready(Ok(()))`**، وعندها فقط يستدعي المتصل `call(req)` (أو يختصر الخطوتين بـ `svc.ready().await?.call(req).await` من `tower::ServiceExt`).
- **مخالفة العقد** (استدعاء `call` مباشرةً دون `poll_ready`) قد تسبّب **`panic!`** في طبقات مثل `ConcurrencyLimit` و`RateLimit` و`Buffer` لأن التصريح لم يُحجَز بعد.

### 3. `BoxError` ومحو أنواع الأخطاء المتباينة

تُنتج كل طبقة في `ServiceBuilder` نوع خطأ مختلفًا: `TimeoutLayer` يُنتج `Elapsed`، و`LoadShedLayer` يُنتج `Overloaded`، والخدمة الداخلية قد تُنتج `io::Error` أو `Infallible`. لتوحيد خطأ السلسلة دون تعريف `enum` عملاق لكل تركيبة طبقات، يعرّف `tower` الاسم المستعار:

```rust
// [خارجي: تعريف tower::BoxError الحقيقي]
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;
```

يسمح **`BoxError`** لكل طبقة بتحويل خطئها عبر `.into()`، ثم فحص النوع الأصلي لاحقًا عبر **`err.is::<Elapsed>()`** أو **`err.downcast_ref::<T>()`** في طبقة المعالجة العليا.

### 4. `BoxFuture` (`Pin<Box<dyn Future<Output = ...> + Send>>`)

لماذا نرى **`Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>>`** في معظم تطبيقات `tower::Service` المخصّصة؟
1. **نوع مسمّى لـ `type Future`:** سمة `tower::Service` تتطلب اسمًا ملموسًا للنوع المرتبط `Future`؛ وكتل `async move { ... }` تُنتج نوعًا مجهولًا فريدًا لا يمكنك تسميته في `type Future = ...` إلا بتغليفه داخل كائن سمة `dyn Future` (أو كتابة آلة حالة يدوية بـ `pin-project`).
2. **لماذا `Pin<Box<...>>`؟** آلة الحالة المولَّدة من `async` قد تحتوي مؤشرات ذاتية (`Self-Referential`) تشير لمتغيرات محلية عبر `.await`؛ تغليفها بـ **`Box::pin(...)`** يثبّتها في عنوان ثابت على الكومة ويمنع نقلها (`!Unpin`) قبل اكتمالها.
3. **لماذا `+ Send`؟** منفّذ `tokio` متعدد الخيوط (`Work-Stealing`) قد ينقل المهمة بين خيط وآخر عند كل `.await`؛ غياب `+ Send` يمنع تشغيل الخدمة على خادم `Axum`/`tonic` متعدد الخيوط.

### 5. `HandleErrorLayer` وشرط `Error = Infallible` في `Axum`

موجّه **`axum::Router`** يشترط أن تكون الخدمة النهائية **معصومة من الأخطاء (`Error = std::convert::Infallible`)** لأن HTTP يجب أن يُرجع دائمًا استجابة صالحة (مثل `408` أو `503` أو `500`) لا أن يُسقط اتصال TCP بخطأ غير مُعالَج.
- طبقات مثل `TimeoutLayer` و`LoadShedLayer` و`RateLimitLayer` تحوّل خطأ الخدمة إلى **`BoxError`** (خدمة **Fallible**).
- لذلك لا يقبل `Router::layer(...)` تركيبها مباشرةً!
- هنا يأتي دور **`axum::error_handling::HandleErrorLayer`** (في [`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs)): يقف فوق الطبقات القابلة للفشل، يلتقط `BoxError`، يحوّله إلى `StatusCode` مناسب (`408`/`503`/`500`)، ويُعيد نوع الخطأ إلى **`Infallible`** حتى يرضى المترجم.
  - **نظيرها في `gRPC`:** ينفّذ [`examples/level-05-web-db/src/grpc.rs`](../examples/level-05-web-db/src/grpc.rs) طبقة **`GrpcStatusErrorLayer`** لتحويل `BoxError` إلى **`tonic::Status`** (`DEADLINE_EXCEEDED`/`RESOURCE_EXHAUSTED`/`INTERNAL`) مع إعادة `Error = Infallible`.
- **لماذا يجب تخزين خطأ `poll_ready` واختصار `call`؟** إذا أعادت الخدمة الداخلية `Poll::Ready(Err(err))` في `poll_ready` (مثل `Overloaded` من `LoadShedLayer`)، فلا يجوز أبدًا تحويلها إلى `Poll::Ready(Ok(()))` ثم استدعاء `self.inner.call(req)` لأن ذلك يخرق عقد الضغط العكسي ثنائي الطور؛ بل يجب **حفظ الخطأ مؤقتًا (`pending_err`)** في `poll_ready`، ثم **اختصار `call`** وإرجاع رمز الخطأ المحوَّل مباشرةً دون لمس `self.inner.call`.
- **منع تسريب الأخطاء الداخلية (`Internal Error Leakage`):** يجب ألا تُرجع معالجات `gRPC` ولا محوّلات الأخطاء (مثل `get_item` و`map_box_error_to_status`) أبدًا **`Status::internal(err.to_string())`** للعملاء الخارجيين — لأن ذلك يسرّب أخطاء قاعدة البيانات أو أسماء الجداول أو مسارات الملفات! سجّل التفاصيل داخليًا عبر **`tracing::error!`** (مع معرّف التتبع) وأرجع للعميل رسالة عامة فقط: **`Status::internal("internal error")`**.
- **سقف حجم الرسائل المفكوكة (`max_decoding_message_size`):** يُعدّ **`max_decoding_message_size`** نظير `DefaultBodyLimit` في `tonic` (قيمته الافتراضية `4 MiB`)؛ شدّده على كل خدمة وفق حجم الحمولة المتوقع (مثل `64 KiB`) لمنع هجمات استنزاف الذاكرة (`OOM DoS`).

نبني هذا العقد على خطوتين بـ `std` فقط: أولًا عقد `AsyncService` للضغط العكسي ثنائي الطور (`poll_ready` ← `call`)، ثم طبقة `HandleError` التي تطوي `BoxError` إلى `Infallible` وتختصر `call` عند فشل الجاهزية.

#### أ) عقد `AsyncService` والضغط العكسي في `poll_ready`

```rust
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

type BoxError = Box<dyn Error + Send + Sync + 'static>;
type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

#[derive(Debug)]
struct Overloaded;
impl fmt::Display for Overloaded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("service overloaded") }
}
impl Error for Overloaded {}

trait AsyncService<Request> {
    type Response;
    type Error;
    type Future: Future<Output = Result<Self::Response, Self::Error>>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>>;
    fn call(&mut self, req: Request) -> Self::Future;
}

struct Backend { permits: usize, fail_ready: bool }

impl AsyncService<&'static str> for Backend {
    type Response = u16;
    type Error = BoxError;
    type Future = BoxFuture<Result<u16, BoxError>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        if self.fail_ready { return Poll::Ready(Err(Box::new(Overloaded) as BoxError)); }
        if self.permits == 0 { Poll::Pending } else { self.permits -= 1; Poll::Ready(Ok(())) }
    }

    fn call(&mut self, _req: &'static str) -> Self::Future { Box::pin(async { Ok(200) }) }
}

struct NoopWake;
impl Wake for NoopWake { fn wake(self: Arc<Self>) {} }

fn main() {
    let waker: Waker = Arc::new(NoopWake).into();
    let mut cx = Context::from_waker(&waker);
    let mut svc = Backend { permits: 1, fail_ready: false };
    assert!(matches!(svc.poll_ready(&mut cx), Poll::Ready(Ok(()))));
    let mut f = svc.call("/ok");
    assert_eq!(matches!(f.as_mut().poll(&mut cx), Poll::Ready(Ok(200))), true);
    assert!(matches!(svc.poll_ready(&mut cx), Poll::Pending)); // ضغط عكسي عند نفاد السعة
}
```

#### ب) طبقة `HandleError` (`Error = Infallible` واختصار `call` عبر `pending_err`)

**نقطة فحص ذهنية على عقد `AsyncService` قبل تغليفه بـ `HandleError`:**
- **انضباط الطورين (`poll_ready` ← `call`):** `Backend` لا ينفّذ الطلب قبل أن يحجز تصريحًا عبر `poll_ready`؛ وعند نفاد التصاريح (`permits == 0`) يعيد `Poll::Pending` كإشارة ضغط عكسي للطبقات الأعلى.
- **لماذا نختصر `call` عند فشل الجاهزية؟** إذا أعادت الخدمة الداخلية `Poll::Ready(Err(Overloaded))`، فإن استدعاء `inner.call` لاحقًا يخرق عقد `tower::Service`؛ لذا نحفظ الخطأ في `pending_err` ونرجع `503` مباشرةً.
- **المرجع التنفيذي الكامل:** تنفّذ الحزمة [`examples/level-05-web-db/src/grpc.rs`](../examples/level-05-web-db/src/grpc.rs) هذا النمط في `GrpcStatusErrorLayer` مع تحويل `BoxError` إلى `tonic::Status`.

الآن نُغلّف خدمة قابلة للفشل بطبقة `HandleError<S, F>` لإثبات أن `calls == 0` عند فشل الجاهزية، وأن أخطاء التنفيذ مثل `Elapsed` تُطوى إلى `408`:

```rust
use std::{convert::Infallible, error::Error, fmt, future::Future, pin::Pin, sync::Arc, task::{Context, Poll, Wake, Waker}};

type BoxError = Box<dyn Error + Send + Sync + 'static>;
type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

#[derive(Debug)] struct Elapsed;
impl fmt::Display for Elapsed { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("timeout") } }
impl Error for Elapsed {}

#[derive(Debug)] struct Overloaded;
impl fmt::Display for Overloaded { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("overloaded") } }
impl Error for Overloaded {}

trait AsyncService<Request> {
    type Response;
    type Error;
    type Future: Future<Output = Result<Self::Response, Self::Error>>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>>;
    fn call(&mut self, req: Request) -> Self::Future;
}

struct Backend { permits: usize, fail_ready: bool, calls: usize }

impl AsyncService<&'static str> for Backend {
    type Response = u16;
    type Error = BoxError;
    type Future = BoxFuture<Result<u16, BoxError>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        if self.fail_ready { return Poll::Ready(Err(Box::new(Overloaded) as BoxError)); }
        if self.permits == 0 { Poll::Pending } else { self.permits -= 1; Poll::Ready(Ok(())) }
    }
    fn call(&mut self, req: &'static str) -> Self::Future {
        self.calls += 1;
        Box::pin(async move { if req == "/slow" { Err(Box::new(Elapsed) as BoxError) } else { Ok(200) } })
    }
}

struct HandleError<S, F> { inner: S, on_err: F, pending_err: Option<BoxError> }

impl<R, S, F> AsyncService<R> for HandleError<S, F>
where
    S: AsyncService<R, Response = u16, Error = BoxError>,
    S::Future: Send + 'static,
    F: Fn(BoxError) -> u16 + Copy + Send + 'static,
{
    type Response = u16;
    type Error = Infallible;
    type Future = BoxFuture<Result<u16, Infallible>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        if self.pending_err.is_some() { return Poll::Ready(Ok(())); }
        match self.inner.poll_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => { self.pending_err = Some(err); Poll::Ready(Ok(())) }
        }
    }
    fn call(&mut self, req: R) -> Self::Future {
        let on_err = self.on_err;
        if let Some(err) = self.pending_err.take() {
            return Box::pin(async move { Ok(on_err(err)) }); // اختصار المسار دون لمس inner.call
        }
        let fut = self.inner.call(req);
        Box::pin(async move { Ok(fut.await.unwrap_or_else(on_err)) })
    }
}

struct NoopWake;
impl Wake for NoopWake { fn wake(self: Arc<Self>) {} }

fn block_once<F: Future + ?Sized>(mut fut: Pin<&mut F>) -> F::Output {
    let waker: Waker = Arc::new(NoopWake).into();
    match fut.as_mut().poll(&mut Context::from_waker(&waker)) { Poll::Ready(v) => v, Poll::Pending => panic!("expected ready") }
}
fn map_box_err(err: BoxError) -> u16 {
    if err.is::<Elapsed>() { 408 } else if err.is::<Overloaded>() { 503 } else { 500 }
}

fn main() {
    let waker: Waker = Arc::new(NoopWake).into();
    let mut cx = Context::from_waker(&waker);
    let mut svc = HandleError { inner: Backend { permits: 2, fail_ready: false, calls: 0 }, on_err: map_box_err, pending_err: None };
    assert!(matches!(svc.poll_ready(&mut cx), Poll::Ready(Ok(()))));
    assert_eq!(block_once(svc.call("/ok").as_mut()), Ok(200));
    assert!(matches!(svc.poll_ready(&mut cx), Poll::Ready(Ok(()))));
    assert_eq!(block_once(svc.call("/slow").as_mut()), Ok(408));
    assert_eq!(svc.inner.calls, 2);
    assert!(matches!(svc.poll_ready(&mut cx), Poll::Pending));

    let mut failing = HandleError { inner: Backend { permits: 1, fail_ready: true, calls: 0 }, on_err: map_box_err, pending_err: None };
    assert!(matches!(failing.poll_ready(&mut cx), Poll::Ready(Ok(()))));
    assert_eq!(block_once(failing.call("/never").as_mut()), Ok(503));
    assert_eq!(failing.inner.calls, 0); // إثبات أن inner.call لم يُستدعَ إطلاقًا!
}
```

#### خطأ قريب 1: التقاط `&mut self` داخل `BoxFuture` بعمر `'static` في `Service::call`

**ما الذي أثبته النموذج السابق وما أكثر خطأين يقع فيهما مهندسو `Tower`/`Axum`؟**
- **أثبت `HandleError` شرطين متكاملين:** طيّ نوع الخطأ إلى `Infallible` لقبوله على `Router`، واختصار `call` عبر `pending_err.take()` (`failing.inner.calls == 0`) عند فشل `poll_ready`.
- **أخطاء الترجمة الشائعة:** يواجه مطورو الطبقات نوعين متكررين من رفض المترجم: التقاط `&mut self` داخل `BoxFuture` يشترط `'static` في `Service::call`، أو تركيب طبقة قابلة للفشل على `Router` دون `HandleErrorLayer`.
- **توقّع الخطأ الأول:** انظر إلى التقاط `self` (الذي هو `&mut Self` بعمر استدعاء `call` فقط) داخل `Box::pin(async move { ... })` — أي قيد عمر سينكسر وقت الترجمة؟

<!-- verify: uncoded-compile-fail -->
```rust
use std::{future::Future, pin::Pin};
type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

struct RateLimitSvc { remaining: usize }

impl RateLimitSvc {
    // ❌ التقاط &mut self داخل كتلة async تُرجع كـ BoxFuture (+ 'static) في Service::call
    fn call(&mut self, req: &'static str) -> BoxFuture<usize> {
        Box::pin(async move { // error: lifetime may not live long enough
            self.remaining += req.len();
            self.remaining
        })
    }
}

let mut svc = RateLimitSvc { remaining: 0 };
let _ = svc.call("/grpc");
```

**لماذا يفشل؟** يشترط `BoxFuture<T>` عمر `'static` كي يعيش الـ `Future` مستقلًا بعد عودة `Service::call(&mut self, req)`؛ أمّا `async move` فتلتقط المرجع `&mut self` ذي العمر المؤقت `'1`، فيرفضه المترجم برسالة `error: lifetime may not live long enough` (`'1` must outlive `'static`).

- **البديل الآمن:** استنسخ الخدمة الداخلية (`let mut inner = self.inner.clone();`) مع `mem::replace` قبل `Box::pin(async move { ... })` أو انقل الحالة المملوكة (`Arc`/عداد ذرّي) داخل الـ `Future` بدلًا من استعارة `&mut self`.
- **الخطأ القريب الثاني:** ماذا يحدث عندما يعيش الـ `Future` بعمر `'static` بالفعل لكن `Service::Error` لا يساوي `Infallible` عند تركيبه على `Router`؟

#### خطأ قريب 2: تركيب طبقة قابلة للفشل على `Router` دون `HandleErrorLayer`

```rust
use std::convert::Infallible;
trait Svc { type Error; }
struct TimeoutSvc;
impl Svc for TimeoutSvc { type Error = &'static str; } // خطأ محتمل (مثل BoxError)

fn mount_on_router<S: Svc<Error = Infallible>>(_svc: S) {}

// ❌ تركيب TimeoutLayer/LoadShedLayer على Router دون تحويل الخطأ بـ HandleErrorLayer
mount_on_router(TimeoutSvc); // E0271: type mismatch resolving `<TimeoutSvc as Svc>::Error == Infallible`
```

**لماذا يفشل؟** يشترط `Router` أن يكون `Service::Error = Infallible`؛ أي طبقة `tower` تُنتج `BoxError` يجب تغليفها بـ **`HandleErrorLayer`** في مستوى أعلى داخل `ServiceBuilder` لتحويل الخطأ إلى استجابة HTTP.

---

## الصيغة السلكية لـ `Protobuf` وتطور المخطط وأنماط `gRPC` الأربعة و`gRPC-Web`

### 1. الصيغة السلكية الثنائية لـ `Protobuf` وقواعد التطور الصارمة (`Schema Evolution`)

لا يرسل `Protobuf` أسماء الحقول على الشبكة إطلاقًا؛ بل يرسل **وسم الحقل (`Tag`)** يتبعه التمثيل الثنائي:
- **حساب الوسم:** `tag = (field_number << 3) | wire_type` (حيث `wire_type = 0` للأعداد بترميز **`Varint`** مثل `int32`/`int64`/`bool`، و`wire_type = 2` للحقول مسبوقة الطول **`Length-Delimited`** مثل `string`/`bytes`/الرسائل المتداخلة، و`1`/`5` لـ `fixed64`/`fixed32`).
- **ترميز `Varint` (Base-128):** كل بايت يحمل 7 بتات بيانات والبت الأعلى (`0x80`) يعني "يوجد بايت لاحق"، بترتيب Little-Endian لمجموعات الـ 7 بت؛ الأرقام الصغيرة تستهلك بايتًا واحدًا فقط (مع `ZigZag` للأعداد السالبة `sint32`/`sint64`).

**قواعد التطور للخلف وللأمام (`Backward & Forward Compatibility`) غير القابلة للتفاوض:**
1. **لا تُعِد استخدام رقم حقل محذوف أبدًا:** أضِف `reserved 4, 9 to 11;` و`reserved "legacy_email";` حتى لا يفسّر عميل قديم بايتات الحقل الجديد كنوع قديم مختلف ويفسد البيانات بصمت.
2. **لا تغيّر `wire_type` لحقل قائم** (مثل تحويل `int32` إلى `string`).
3. **`optional` مقابل `oneof`:** في `proto3` استخدم `optional` عندما تحتاج التمييز الصريح بين "غير مُرسَل" و"القيمة الصفرية" (`Option<T>` في `prost`)، واستخدم `oneof` للاتحادات المتنافية (تولّد `enum` في Rust) — وتذكّر أن نقل حقل قائم داخل `oneof` جديد قد يكسر التوافق الدلالي مع العملاء القدامى.

### 2. أنماط `gRPC` الأربعة وتمرير المهل والبيانات الوصفية (`Deadlines`, `Metadata`, `Interceptors`)

| النمط | توقيع `.proto` | التدفق | الاستخدام الأمثل |
| --- | --- | --- | --- |
| **Unary** | `rpc GetItem(Req) returns (Res)` | طلب واحد ← استجابة واحدة | أغلب نداءات CRUD والاستعلامات |
| **Server Streaming** | `rpc Watch(Req) returns (stream Event)` | طلب واحد ← تدفق استجابات | تغذيات الأسعار، السجلات الحية، التصدير |
| **Client Streaming** | `rpc Upload(stream Chunk) returns (Summary)` | تدفق طلبات ← استجابة واحدة | رفع ملفات/قياسات IoT مجمّعة |
| **Bidirectional Streaming** | `rpc Chat(stream Msg) returns (stream Msg)` | تدفقان مستقلان متزامنان فوق تيار HTTP/2 واحد | محادثة، مزامنة حالة فورية، بروكسي ثنائي الاتجاه |

- **نشر المهل والإلغاء (`grpc-timeout` Deadline Propagation):** يترجم `tonic` مهلة العميل (`request.set_timeout(...)`) إلى ترويسة `grpc-timeout`؛ عند انتهاء المهلة في الخدمة A يجب تمرير **المهلة المتبقية** للخدمة الخلفية B وإلغاء الـ `Future` فورًا لمنع العمل اليتيم (**Orphaned Work**).
- **`Metadata` و`Interceptors`:** تُمرَّر رموز المصادقة ومعرّفات التتبع (`traceparent`) في `tonic::metadata::MetadataMap` (ترويسات ASCII أو ثنائية تنتهي بـ `-bin`)، ويُنفَّذ فحص المصادقة لكل RPC عبر `tonic::service::Interceptor` (للتحقق السريع المتزامن) أو عبر طبقة `tower::Layer` (للتحقق غير المتزامن كاستعلام `JWKS`).

### 3. بروتوكول `gRPC-Web` بالتفصيل (جسر المتصفحات)

**لماذا تعجز المتصفحات عن التحدث بـ `gRPC` الخام مباشرةً؟**
يعتمد `gRPC` الخام على **إطارات تذييل HTTP/2 (`HTTP/2 Trailers`)** لإرسال `grpc-status` و`grpc-message` **بعد** انتهاء جسم الاستجابة، مع تحكم منخفض المستوى في إطارات HTTP/2 — بينما واجهات المتصفح (`Fetch API` و`XMLHttpRequest`) لا تكشف تذييلات HTTP/2 لـ JavaScript ولا تسمح بفرض HTTP/2 خام عبر كل الوكلاء والشبكات.

**كيف يحل `gRPC-Web` و`tonic-web` (`GrpcWebLayer`) هذه الفجوة؟**

```text
gRPC-Web Response Body (HTTP/1.1 or HTTP/2):
+------------+----------------------+----------------------------------+
| Flag (1 B) | Length (4 B, BigEnd) | Payload (Length bytes)           |
+------------+----------------------+----------------------------------+
|   0x00     |  0x00 0x00 0x00 0x03 | [Protobuf Data Message #1]       |
|   0x00     |  0x00 0x00 0x00 0x08 | [Protobuf Data Message #2]       |
|   0x80     |  0x00 0x00 0x00 0x10 | "grpc-status: 0\r\n"  [ختامي فقط]|
+------------+----------------------+----------------------------------+
  قواعد الإغلاق: 0..N إطار (0x00) يليها 0..1 إطار تذييلات (0x80) فقط؛
  أي إطار بعد 0x80 أو تكرار 0x80 أو CR/LF داخل القيمة يُرفض فورًا.
```

#### أ) تأطير البيانات والتذييلات (`Length-Prefixed Framing`)

بدل إرسال التذييلات كإطار HTTP/2 منفصل، يُرسل `gRPC-Web` كل الرسائل والتذييلات داخل الجسم نفسه بترويسة موحّدة من **5 بايتات**: `[1-byte flag][4-byte big-endian length][payload]`:

- **`0x00` (إطار بيانات Data Frame):** يحمل بايتات رسالة Protobuf غير مضغوطة (و`0x01` للمضغوطة).
- **`0x80` (إطار تذييلات ختامي Trailer Frame):** يحمل التذييلات النصية بصيغة HTTP/1 (`grpc-status: 0\r\ngrpc-message: ok\r\n`) في **نهاية الجسم فقط**، فيقرؤها عميل المتصفح فوق **HTTP/1.1 أو HTTP/2** بسلاسة.
- **قاعدة الإغلاق الصارمة وحدود فك الترميز:** يُسمح بصفر أو أكثر من إطارات `0x00` يتبعها **إطار `0x80` واحد على الأكثر**؛ أي إطار بعد `0x80` أو تكرار `0x80` يُرفض فورًا. كما يجب فرض 3 حدود صريحة (`max_frame_bytes` و`max_frames` و`max_total_bytes`) لمنع استنزاف الذاكرة أو المعالج بإغراق الإطارات الصغيرة.
- **الدفاع ضد حقن التذييلات (`Trailer CRLF Injection`):** لأن التذييلات تُفصل بـ `\r\n`، يجب التحقق قبل الترميز من أن كل مفتاح يتكون من محارف رمز HTTP صالحة فقط (رفض `:` والمسافات و`\r` و`\n` ومحارف التحكم)، وأن القيم خالية من `\r` و`\n` و`NUL` حتى لا يهرّب المهاجم سطر `grpc-status: 0` مزيفًا — وعند فك الترميز يُرفض أي `\r` أو `\n` منفرد أو مفتاح غير صالح.

#### ب) نوعا المحتوى (`Content-Type`) وسياسة `CORS` الإلزامية

- **`application/grpc-web+proto`:** نقل ثنائي مباشر (أصغر حجمًا وأسرع؛ مناسب لـ Unary وServer Streaming في المتصفحات الحديثة).
- **`application/grpc-web-text`:** ترميز **Base64 القياسي المبطَّن (RFC 4648)** باستخدام `+` و`/` وحشو `=` فوق الإطارات (أكبر بـ ~33% لكنه يمر عبر الوكلاء النصيين ويدعم قراءة تدفقات Server Streaming جزئيًا في `XHR`)، ويجب على المفكّك قبول كتل Base64 مبطَّنة متلاصقة — **تنبيه:** لا تستخدم `base64url` غير المبطَّن (`-`/`_`) المخصص لتوكنات `JWT`/`PKCE` لأنه يكسر التوافق السلكي مع عملاء المتصفح و **Envoy**.
- *حدّ البروتوكول:* `gRPC-Web` يدعم **Unary** و **Server Streaming** فقط؛ أما Client/Bidirectional Streaming فتتطلب WebSockets أو WebTransport.
- **سياسة `CORS` الإلزامية (`Preflight` و`Expose-Headers`):** لأن `Content-Type: application/grpc-web+proto` ليس نوعًا بسيطًا، يُطلق المتصفح طلب `OPTIONS` مسبقًا (**CORS Preflight**). اضبط في `tower_http::cors::CorsLayer` (مع `tonic_web::GrpcWebLayer` أو **Envoy**) الثلاثية كاملةً:
  - **`Access-Control-Allow-Origin` عبر [`authority-primitives`](../examples/authority-primitives/):** تحقّق من الأصل عبر `CorsAllowOrigin` و`ValidatedAuthority` (`HttpOrigin`) وفق تعداد **`CorsCredentialsMode`** لمنع البدل `*` مع `CorsCredentialsMode::AllowCredentials` (وقصره على `CorsCredentialsMode::DisallowCredentials` فقط) ورفض السلاسل الفارغة و`"null"` و`javascript:` وحقن CRLF والمسارات والقوائم متعددة الأصول (بدل مقارنة نصية خام بـ `"*"` فقط).
  - **`Access-Control-Allow-Methods: POST`** (كل نداءات `gRPC-Web` تُرسل بـ `POST`).
  - **`Access-Control-Allow-Headers: x-grpc-web, content-type, x-user-agent, grpc-timeout`** (مع منع البدل `*` في `Allow-Origin` أو `Allow-Headers` عند تفعيل `Access-Control-Allow-Credentials: true`).
  - **`Access-Control-Expose-Headers: grpc-status, grpc-message, grpc-status-details-bin`** وإلا سيحجب المتصفح قراءة حالة الخطأ حتى لو نجح الاتصال!

### 4. تحصين `gRPC` الإنتاجي (`Hardening`)

- **التشفير والمصادقة المتبادلة (`mTLS`):** في شبكات الخدمات الداخلية (Service-to-Service)، فعّل `ServerTlsConfig::new().client_ca_root(...)` للتحقق من شهادة العميل X.509 على مستوى طبقة النقل.
- **مصادقة لكل RPC (`Per-RPC Auth`):** اربط `MetadataMap` بمستخرج `Authorization: Bearer ...` داخل `tower::Layer` أو `Interceptor` مع فحص الصلاحيات لكل طريقة (لا تكتفِ بأمان الشبكة فقط).
- **سقف حجم الرسائل:** اضبط `.max_decoding_message_size(...)` (مثل `64 KiB`–`1 MiB`) بدل ترك الافتراضي `4 MiB` مكشوفًا لهجمات OOM.
- **تعطيل انعكاس الخادم (`Server Reflection`) في الإنتاج:** خدمة `tonic-reflection` مفيدة في التطوير مع `grpcurl`، لكنها في الإنتاج تكشف كامل المخطط وأسماء الطرق الداخلية للمهاجمين — احصرها في بيئة التطوير فقط.

```rust
// ترميز Protobuf Varint + تأطير gRPC-Web السلكي (0x00 للبيانات، 0x80 للتذييلات) بـ std فقط
fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 { byte |= 0x80; }
        out.push(byte);
        if v == 0 { break; }
    }
}

fn encode_grpc_web_frame(flag: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(flag);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn main() {
    // حقل Protobuf رقم 1 (wire_type=0 varint) بقيمة 150 -> tag=(1<<3)|0 = 0x08, varint(150) = [0x96, 0x01]
    let mut proto_msg = vec![(1 << 3) | 0];
    encode_varint(150, &mut proto_msg);
    assert_eq!(proto_msg, [0x08, 0x96, 0x01]);

    // تغليف الرسالة (0x00) وتذييلات gRPC-Web (0x80)
    let mut wire = encode_grpc_web_frame(0x00, &proto_msg);
    wire.extend_from_slice(&encode_grpc_web_frame(0x80, b"grpc-status: 0\r\n"));
    assert_eq!(wire[0], 0x00);
    assert_eq!(wire[5 + proto_msg.len()], 0x80);
    println!("protobuf varint & gRPC-Web framing ok ({} bytes)", wire.len());
    // protobuf varint & gRPC-Web framing ok (29 bytes)
}
```

#### خطأ قريب 3: نسيان كشف `grpc-status` في `Access-Control-Expose-Headers` لـ `gRPC-Web`

```rust
// ❌ [runtime] المتصفح يحجب قراءة grpc-status إن لم تكن مُعلَنة في Access-Control-Expose-Headers
fn cors_exposes_grpc_status(exposed_headers: &[&str]) -> bool {
    exposed_headers.iter().any(|h| h.eq_ignore_ascii_case("grpc-status"))
}

let misconfigured = ["content-type", "x-request-id"];
assert!(cors_exposes_grpc_status(&misconfigured), "browser cannot read grpc-status without CORS expose");
```

**لماذا يفشل؟** حتى لو أرجع خادم `tonic-web` ترويسة `grpc-status: 7` (`PERMISSION_DENIED`)، سيُخفيها المتصفح عن عميل JavaScript ما لم يدرجها الخادم في `Access-Control-Expose-Headers`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق التمرين 8 (`encode_grpc_web_frames` و`decode_grpc_web_frames` مع حدود فك الترميز `GrpcWebDecodeLimits` وفحص `tchar` ومنع حقن التذييلات و`validate_grpc_web_cors`) في [`ex-05-web-db::grpc_web`](../exercises/ex-05-web-db/src/grpc_web.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db grpc_web`.

---

## مقارنة أدوار `tonic` و `tower::Layer`

| المكوّن | الوظيفة | متى تستخدمه؟ |
| --- | --- | --- |
| **`tonic` (gRPC)** | خادم/عميل من `.proto` عبر HTTP/2 + Streaming ثنائي الاتجاه | خدمات داخلية بعقد صارم وكفاءة ثنائية أعلى من JSON |
| **`HandleErrorLayer`** | تحويل `BoxError` من طبقات `tower` إلى `StatusCode` و`Error = Infallible` | إلزامي فوق `TimeoutLayer`/`LoadShedLayer`/`RateLimitLayer` عند التركيب على `Axum` |
| **`LoadShedLayer`** | رفض فوري (`Overloaded` / `503`) عندما تُرجع `poll_ready` القيمة `Pending` | حماية البوابات من تضخم الطوابير وانهيار الكمون الذّيلي |
| **`RateLimitLayer`** | تقييد عدد الطلبات في الثانية (`permits / duration`) | حماية الخدمة من الطفرات المرورية (`RESOURCE_EXHAUSTED`) |
| **`TimeoutLayer`** | قطع الطلب بعد مهلة محددة (`DEADLINE_EXCEEDED` / `408`) | منع تعليق المهام والاتصالات عند بطء خدمة خلفية |
| **`RetryLayer`** | إعادة المحاولة وفق `Policy` للأخطاء المؤقتة (`UNAVAILABLE`) | استدعاءات **متكافئة (Idempotent)** مع **Backoff + Jitter** |
| **`TraceLayer`** | إنشاء `tracing::Span` لكل طلب gRPC/HTTP مع زمن التنفيذ | تتبع الأعطال والكمون عبر الخدمات الموزَّعة (`OpenTelemetry`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ترتيب `ServiceBuilder` وفصل مهلة الميزانية الكلية عن مهلة المحاولة:**
  - تُنفّذ الطبقات **من الأعلى للأسفل**؛ ضع **`TraceLayer`** أولًا ليرصد الرفض من `LoadShed`/`RateLimit`/`Timeout`، وضع **`HandleErrorLayer`** فوق الطبقات القابلة للفشل في `Axum`.
  - مع `Retry`، ميّز بين **مهلة الميزانية الكلية (`Total Request Budget Timeout`)** بوضع `TimeoutLayer` **خارج** `Retry`، و **مهلة المحاولة الواحدة (`Per-Attempt Timeout`)** بوضع `TimeoutLayer` ثانٍ **داخل** `Retry` حتى لا تبتلع محاولة بطيئة واحدة الميزانية الكلية.
- **مطب `Service::clone` مع `poll_ready`:** عند استدعاء `let mut ready = svc.clone();` داخل معالج، لا تستنسخ خدمةً بعد أن نجحت `poll_ready` على النسخة الأصلية ثم تستدعي `call` على النسخة المستنسخة؛ النسخة المستنسخة لم تحجز تصريحًا! النمط الصحيح هو `std::mem::replace` بعد `poll_ready` (أو استخدام `tower::ServiceExt::oneshot`).
- **توحيد المنظومة:** لأن **`Axum`** و **`tonic`** و **`hyper`** تتشارك `tower::Service`، يُعاد استخدام نفس `Layer` الأمني في REST و gRPC معًا.

## خطأ شائع

- **الخطأ:** تفعيل **`RetryLayer`** على كل RPCs (كـ `CreateOrder`/`ChargeCard`) بلا **Backoff** ولا **Idempotency Key**، أو استدعاء `Service::call` مباشرةً دون `poll_ready`، أو نسيان `HandleErrorLayer` فوق `TimeoutLayer` في `Axum`، أو إرجاع **`Status::internal(err.to_string())`** للعملاء.
- **التصحيح:** أعد المحاولة لـ `Unavailable` والعمليات المتكافئة فقط مع **Exponential Backoff + Jitter** ومهلة لكل محاولة داخل `Retry` وميزانية كلية خارجه، التزم بعقد `ready().await?.call(req)`، غلّف الطبقات القابلة للفشل بـ `HandleErrorLayer`، وسجّل الأخطاء الداخلية بـ `tracing::error!` مع إرجاع `Status::internal("internal error")` فقط.

## توقّع النتيجة

كم مرة يُستدعى المعالج الداخلي `inner` عند تنفيذ الطلب الأول مع `max_retries = 2` وفشل أول محاولة فقط؟

```rust
fn run_retries(max_retries: usize, fail_count: usize) -> usize {
    let mut calls = 0;
    for _ in 0..=max_retries { calls += 1; if calls > fail_count { break; } }
    calls
}

println!("calls={}", run_retries(2, 1));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`calls=2`**؛ المحاولة الأولى تفشل (`Unavailable`) ثم تنجح الإعادة الأولى فورًا دون استهلاك الإعادة الثانية.
</details>

## تحدي

اكتب `remaining_attempt_budget_ms(total_budget_ms: u64, elapsed_ms: u64, per_attempt_cap_ms: u64) -> Option<u64>` تحسب مهلة المحاولة التالية داخل `Retry`: تُرجع `None` عند استنفاد الميزانية الكلية (`elapsed_ms >= total_budget_ms`)، وإلا المتبقي مقصوصًا بسقف `per_attempt_cap_ms`، واختبرها في `main`.

<details><summary>الحل المقترح</summary>

```rust
fn remaining_attempt_budget_ms(
    total_budget_ms: u64,
    elapsed_ms: u64,
    per_attempt_cap_ms: u64,
) -> Option<u64> {
    let remaining = total_budget_ms.checked_sub(elapsed_ms)?;
    (remaining > 0).then(|| remaining.min(per_attempt_cap_ms))
}
assert_eq!(
    (
        remaining_attempt_budget_ms(500, 120, 200),
        remaining_attempt_budget_ms(500, 450, 200),
        remaining_attempt_budget_ms(500, 500, 200),
    ),
    (Some(200), Some(50), None)
);
println!("budget ok");
// budget ok
```
</details>

---

- **`tower::Service<Request>`** يثبّت `Response`/`Error`/`Future` كأنواع مرتبطة ويفرض عقد **`poll_ready` ثم `call`** للضغط العكسي الحقيقي.
- وحّد أخطاء الطبقات بـ **`BoxError`**، وغلّف `Future` المجهول بـ **`BoxFuture`** (`Pin<Box<dyn Future + Send>>`)، وطوِ الخطأ في `Axum` إلى `Infallible` عبر **`HandleErrorLayer`**.
- ركّب طبقات **`tower::ServiceBuilder`** بالترتيب الواعي: **`Tracing -> HandleError -> LoadShed -> Timeout -> RateLimit/ConcurrencyLimit -> Retry`**.
- لا تُعِد محاولة أي طلب غير متكافئ (Non-Idempotent)، وقيّد الإعادات بـ **Exponential Backoff** وسقف زمني.

**المصادر:** [`docs.rs/tonic`](https://docs.rs/tonic)، [`docs.rs/tonic-web`](https://docs.rs/tonic-web)، [`docs.rs/tower`](https://docs.rs/tower)، [`docs.rs/tower-http`](https://docs.rs/tower-http)، [`docs.rs/axum`](https://docs.rs/axum)، [Protobuf Encoding Spec](https://protobuf.dev/programming-guides/encoding/)، [gRPC-Web Protocol Spec](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md)، [gRPC Status Codes (`tonic::Code`)](https://docs.rs/tonic/latest/tonic/enum.Code.html) | **السابق:** [5.1 واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](01-web-apis-axum-hyper-reqwest.md) | **التالي:** [5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)](01c-graphql-in-rust-and-security.md) | **الدليل:** [دليل المستوى](./README.md)
