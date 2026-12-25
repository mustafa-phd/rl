# 5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower::Service` و `Layer`)

عندما تتواصل خدمتان داخليتان آلاف المرات في الثانية، يصبح إرسال نصوص `JSON` متكررة عبر HTTP/1.1 مكلفًا في الحجم والزمن وعرضة لاختلاف أسماء الحقول. يحلّ **`gRPC`** هذه المشكلة بكتابة عقد واحد صارم في ملف **`.proto`** يُرمَّز ثنائيًا بصيغة **Protobuf** فوق **HTTP/2**، وتوفّر حزمة **`tonic`** خادم وعميل gRPC في Rust، بينما توفّر حزمة **`tower`** طبقات الوسيط المشتركة (المهل، التتبّع، وحدود التزامن) التي تعمل على كل من `tonic` و `Axum`.

**خريطة الدرس:** نبدأ بعقد `.proto` كامل وتوليد شيفرة Rust بـ `tonic-build` وتشغيل خادم وعميل `tonic` فعليَين، ثم نتدرّج بفكرة واحدة في كل قسم: أنماط gRPC الأربعة، ثم التعريف الحقيقي لسمتَي `tower::Service` و `tower::Layer`، ثم بناء طبقة `PrefixLayer` حقيقية تعدّل الطلب فعليًا، ثم تركيب الطبقات بـ `ServiceBuilder`، ثم الفرق الحرج بين حدّ التزامن لكل مسار مقابل الخادم كاملًا في `Axum`، ونختم بملحق التحصين المتقدّم للإنتاج.

> **حدود الملكية والترابط المنهجي:** يكمّل هذا الدرس (**5.1ب**) أساسيات `HTTP` و `Axum` في [5.1 واجهات الويب و HTTP](01-web-apis-axum-hyper-reqwest.md) ببناء خدمات `gRPC` وطبقات `tower`، ويعتمد فقط على أساسيات `async`/`await` في Rust (قراءة اختيارية: [4.5 أوقات التشغيل غير المتزامنة (`Tokio`)](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md)).

## 1. عقد الخدمة في ملف `.proto` وتوليد الأنواع بـ `tonic-build`

في `gRPC` تبدأ دائمًا بملف عقد اسمه `.proto` يصف **الخدمة (`service`)** والدوال البعيدة (**`rpc`**) وشكل رسائل الطلب والاستجابة (**`message`**). لكل حقل رقم فريد (`1`، `2`...) يُرسَل على الشبكة بدل اسم الحقل لتقليل الحجم.

أنشئ ملفًا باسم `proto/greeter.proto` يحتوي خدمة ترحيب بسيطة:

```protobuf
syntax = "proto3";
package greeter;

service Greeter {
  rpc SayHello (HelloRequest) returns (HelloReply);
}

message HelloRequest {
  string name = 1;
}

message HelloReply {
  string message = 1;
}
```

الآن كيف تتحوّل هذه الرسائل إلى هياكل وسمات Rust؟ تُضيف حزمة **`tonic-build`** في `[build-dependencies]` وتكتب ملف **`build.rs`** قصيرًا في جذر مشروعك؛ فيقوم `Cargo` تلقائيًا قبل كل بناء بتشغيل `build.rs` لتوليد هياكل `HelloRequest` و `HelloReply` وسمة `Greeter` وخادم `GreeterServer` وعميل `GreeterClient`:

```rust
// [خارجي: ملف build.rs يتطلب tonic-build = "0.12" في build-dependencies]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    tonic_build::compile_protos("proto/greeter.proto")?;
    Ok(())
}
```

## 2. أول خادم وعميل `gRPC` يعملان فعليًا بـ `tonic`

بعد أن يولّد `tonic-build` الشيفرة، نستوردها بماكرو `tonic::include_proto!("greeter")`، ثم نطبّق سمة `Greeter` المولَّدة على هيكل خادمنا `MyGreeter` ونشغّله على المنفذ `50051`:

```rust
// [خارجي: يتطلب tonic = "0.12" و prost = "0.13" و tokio = { version = "1", features = ["full"] }]
use tonic::{transport::Server, Request, Response, Status};

pub mod pb {
    tonic::include_proto!("greeter");
}
use pb::{greeter_server::{Greeter, GreeterServer}, HelloReply, HelloRequest};

#[derive(Default)]
struct MyGreeter;

#[tonic::async_trait]
impl Greeter for MyGreeter {
    async fn say_hello(&self, req: Request<HelloRequest>) -> Result<Response<HelloReply>, Status> {
        let name = req.into_inner().name;
        Ok(Response::new(HelloReply { message: format!("Hello, {name}!") }))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = "127.0.0.1:50051".parse()?;
    Server::builder().add_service(GreeterServer::new(MyGreeter)).serve(addr).await?;
    Ok(())
}
```

الآن نكتب عميلًا قصيرًا يتصل بالخادم نفسه ويرسل رسالة `HelloRequest { name: "Nadia".into() }` ويطبع الرد الفعلي:

```rust
// [خارجي: يتطلب tonic = "0.12" و prost = "0.13" و tokio = { version = "1", features = ["full"] }]
pub mod pb {
    tonic::include_proto!("greeter");
}
use pb::{greeter_client::GreeterClient, HelloRequest};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut client = GreeterClient::connect("http://127.0.0.1:50051").await?;
    let request = tonic::Request::new(HelloRequest { name: "Nadia".into() });
    let response = client.say_hello(request).await?;
    println!("reply={:?}", response.into_inner());
    Ok(())
}
```

عند تشغيل الخادم ثم العميل، يُرسل الطلب الثنائي فوق HTTP/2 ويعيد الخادم الاستجابة الفعلية التالية:

```text
Request  => HelloRequest { name: "Nadia" }
Response => HelloReply { message: "Hello, Nadia!" }
```

## 3. أنماط `gRPC` الأربعة وقواعد تطور `.proto`

لا يقتصر `gRPC` على «طلب واحد ← استجابة واحدة»؛ بل يستغل تعدد التدفقات في **HTTP/2** لدعم أربعة أنماط اتصال، كلٌ منها يُعرَّف بوضوح داخل `.proto`:

| النمط | توقيع `.proto` | التدفق | الاستخدام العملي |
| --- | --- | --- | --- |
| **Unary** | `rpc GetItem(Req) returns (Res)` | طلب واحد ← استجابة واحدة | أغلب نداءات الاستعلام والتحديث |
| **Server Streaming** | `rpc Watch(Req) returns (stream Event)` | طلب واحد ← تدفق استجابات | بث الأسعار، السجلات الحية، التصدير |
| **Client Streaming** | `rpc Upload(stream Chunk) returns (Summary)` | تدفق طلبات ← استجابة واحدة | رفع ملفات أو قياسات مجمّعة |
| **Bidirectional** | `rpc Chat(stream Msg) returns (stream Msg)` | تدفقان مستقلان متزامنان | المحادثة ومزامنة الحالة اللحظية |

**قاعدة ذهبية لتطور ملف `.proto`:** لا تُعِد استخدام رقم حقل محذوف أبدًا ولا تغيّر نوع حقل قائم؛ احجز الأرقام المحذوفة بـ `reserved 4, 9 to 11;` حتى لا يقرأ عميل قديم بايتات حقل جديد بنوع خاطئ بصمت.

## 4. ما هي سمة `tower::Service` و `tower::Layer`؟

تعمل كل من `Axum` و `tonic` فوق مكتبة **`tower`** لتشغيل طبقات الوسيط (**Middleware**) مثل التتبّع والمهل وتحديد التزامن. تقوم `tower` بأكملها على سمتين فقط:

- **`tower::Service<Request>`:** تمثّل أي خدمة شبكة تستقبل طلبًا وتعيد `Future` ينتج استجابة أو خطأ (مع دالة `poll_ready` لفحص الجاهزية قبل الاستدعاء، وسنفصّلها في الملحق).
- **`tower::Layer<S>`:** مصنع بسيط يأخذ خدمة داخلية `inner: S` ويغلّفها داخل خدمة خارجية جديدة `Self::Service` تضيف سلوكًا قبل أو بعد استدعاء الخدمة الداخلية.

إليك التعريف الحقيقي الدقيق للسمتين في حزمة `tower`:

```rust
// [خارجي: التعريفان الحقيقيان لسمتي tower::Service و tower::Layer]
pub trait Service<Request> {
    type Response;
    type Error;
    type Future: std::future::Future<Output = Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>>;

    fn call(&mut self, req: Request) -> Self::Future;
}

pub trait Layer<S> {
    type Service;

    fn layer(&self, inner: S) -> Self::Service;
}
```

لأن `Layer<S>` منفصلة عن `Axum` و `tonic`، فإن أي طبقة تكتبها مرة واحدة (مثل طبقة تسجيل أو مصادقة أو مهلة) تعمل على خادم `Axum` وعلى خادم `tonic` دون تغيير سطر واحد فيها.

## 5. بناء طبقة وسيط حقيقية: `PrefixLayer` تُعدّل الطلب فعليًا

لفهم العلاقة بين `Layer` و `Service` عمليًا دون تعقيد غير متزامن بعد، لنبنِ خدمة بسيطة `Echo` تعيد النص كما هو، ثم نكتب طبقة **`PrefixLayer`** تُنشئ خدمة غلاف **`PrefixService<S>`** تضيف سابقة فعلية (مثل `"/v1/"`) إلى كل طلب قبل تمريره إلى الخدمة الداخلية `self.inner.call(...)`:

```rust
trait SimpleService {
    fn call(&mut self, req: String) -> String;
}

trait SimpleLayer<S> {
    type Service;
    fn layer(&self, inner: S) -> Self::Service;
}

struct Echo;
impl SimpleService for Echo {
    fn call(&mut self, req: String) -> String { req }
}

struct PrefixLayer {
    prefix: &'static str,
}

struct PrefixService<S> {
    inner: S,
    prefix: &'static str,
}

impl<S> SimpleLayer<S> for PrefixLayer {
    type Service = PrefixService<S>;
    fn layer(&self, inner: S) -> Self::Service {
        PrefixService { inner, prefix: self.prefix }
    }
}

impl<S: SimpleService> SimpleService for PrefixService<S> {
    fn call(&mut self, req: String) -> String {
        let prefixed = format!("{}{}", self.prefix, req);
        self.inner.call(prefixed)
    }
}

let layer = PrefixLayer { prefix: "/v1/" };
let mut svc = layer.layer(Echo);
let reply = svc.call("users.Get".into());
assert_eq!(reply, "/v1/users.Get");
println!("prefixed={reply}");
// prefixed=/v1/users.Get
```

لاحظ الفصل الواضح في المسؤوليات: `PrefixLayer` تحمل الإعدادات فقط (`prefix`) وتنتج الخدمة عبر `.layer(inner)`، بينما `PrefixService<S>` هي التي تعترض الطلب فعليًا وتضيف `"/v1/"` ثم تستدعي `self.inner.call(prefixed)`.

## 6. تركيب الطبقات بـ `tower::ServiceBuilder`

عندما تملك عدة طبقات (تتبّع + مهلة + حدّ تزامن)، يجمعها **`tower::ServiceBuilder`** في أنبوب واحد يُنفَّذ على الطلب الوارد **من الأعلى إلى الأسفل**:

```rust
// [خارجي: يتطلب tonic = "0.12" و tower = "0.5" و tower-http]
use std::{net::SocketAddr, time::Duration};
use tonic::transport::{Error, Server};
use tower::{limit::ConcurrencyLimitLayer, ServiceBuilder};
use tower_http::trace::TraceLayer;
use crate::pb::greeter_server::{Greeter, GreeterServer};

async fn serve_with_layers<T: Greeter>(addr: SocketAddr, svc: GreeterServer<T>) -> Result<(), Error> {
    let middleware = ServiceBuilder::new()
        .layer(TraceLayer::new_for_grpc())     // 1) يسجّل كل طلب وزمن تنفيذه أولًا
        .layer(ConcurrencyLimitLayer::new(64)) // 2) يحدّ الطلبات المتزامنة بـ 64
        .timeout(Duration::from_secs(3));      // 3) يقطع الطلب بعد 3 ثوانٍ

    Server::builder()
        .layer(middleware)
        .add_service(svc)
        .serve(addr)
        .await
}
```

ضع `TraceLayer` دائمًا في الأعلى ليرصد حتى الطلبات التي ترفضها الطبقات السفلية أو تنتهي مهلتها.

## 7. فخ حرج في `Axum`: حدّ التزامن لكل مسار مقابل الخادم كاملًا

عند استخدام `ConcurrencyLimitLayer::new(1)` مع `axum::Router`، يقع كثير من المطوّرين في فخّ خفيّ ومكلف في الإنتاج:

- **السلوك الخادع (`router.layer(...)` — لكل مسار على حدة!):** عندما تستدعي `Router::new().route("/a", ...).route("/b", ...).layer(ConcurrencyLimitLayer::new(1))`، يطبّق `Axum` الطبقة على **كل مسار داخل جدول التوجيه بصورة مستقلة** (يُنشئ غلافًا بسعة `1` للمسار `/a` وغلافًا منفصلًا بسعة `1` للمسار `/b`). النتيجة: إذا وصل طلبان في اللحظة نفسها — واحد إلى `/a` وواحد إلى `/b` — **يمرّ الاثنان معًا بالتوازي** رغم أنك كتبت الحد `1`!
- **السلوك الصحيح (على مستوى الخادم كاملًا — Server-Wide):** لفرض حدّ تزامن حقيقي يشمل **جميع مسارات الخادم معًا**، لا تُلصق الطبقة داخل `Router::layer(...)`؛ بل غلّف **`Router` كاملًا كخدمة `tower::Service` واحدة** من الخارج عبر `ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(1)).service(router)`!

المثال التالي يوضّح التركيب الصحيح في `Axum 0.8` الذي يغلّف الموجّه كاملًا كخدمة واحدة:

```rust
// [خارجي: يتطلب axum = "0.8" و tower = "0.5" و tokio = "1"]
use axum::{routing::get, Router, ServiceExt};
use tower::{limit::ConcurrencyLimitLayer, ServiceBuilder};

async fn route_a() -> &'static str { "a" }
async fn route_b() -> &'static str { "b" }

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let router = Router::new()
        .route("/a", get(route_a))
        .route("/b", get(route_b));

    // ✅ تغليف الـ Router كاملًا من الخارج: حدّ التزامن = 1 يشمل /a و /b معًا!
    let app = ServiceBuilder::new()
        .layer(ConcurrencyLimitLayer::new(1))
        .service(router);

    let tcp = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(tcp, app.into_make_service()).await
}
```

يُثبت النموذج المصغّر التالي بـ `std` الفرق الرياضي بين الحالتين عند إرسال طلب متزامن على `/a` وآخر على `/b` والحد الأقصى `1`:

```rust
struct Gate { active: usize, max: usize }
impl Gate {
    fn try_enter(&mut self) -> bool {
        if self.active >= self.max { return false; }
        self.active += 1;
        true
    }
}

// 1) لكل مسار على حدة (Router::layer): بوابتان مستقلتان -> يمرّ الطلبان معًا (2 > 1)!
let (mut gate_a, mut gate_b) = (Gate { active: 0, max: 1 }, Gate { active: 0, max: 1 });
let per_route_admitted = usize::from(gate_a.try_enter()) + usize::from(gate_b.try_enter());

// 2) على مستوى الخادم كاملًا (تغليف Router من الخارج): بوابة واحدة مشتركة -> يمرّ 1 فقط!
let mut server_gate = Gate { active: 0, max: 1 };
let server_wide_admitted = usize::from(server_gate.try_enter()) + usize::from(server_gate.try_enter());

println!("per_route={per_route_admitted} | server_wide={server_wide_admitted}");
// per_route=2 | server_wide=1
```

## مثال عملي: طبقة وسيط تجمع تحديد المعدّل والتتبّع وإعادة المحاولة

لنجمع ما تعلّمناه عن `tower::Service` في نموذج قابل للتشغيل بـ `std` فقط: خدمة `UserRpc` تفشل مؤقتًا في أول محاولة (`Unavailable`) وتفشل بانتهاء المهلة إذا كانت الميزانية أقل من `50ms`، وطبقة وسيط `Middleware<S>` تغلّفها لإضافة تحديد المعدّل والتتبّع وإعادة المحاولة للأخطاء المؤقتة فقط:

```rust
#[derive(Clone)]
struct GrpcReq { method: &'static str, budget_ms: u64 }

#[derive(Debug, PartialEq, Eq)]
enum GrpcStatus { Ok(&'static str), ResourceExhausted, DeadlineExceeded, Unavailable }

trait RpcService { fn call(&mut self, req: GrpcReq) -> GrpcStatus; }

struct UserRpc(bool);
impl RpcService for UserRpc {
    fn call(&mut self, r: GrpcReq) -> GrpcStatus {
        if self.0 {
            self.0 = false;
            return GrpcStatus::Unavailable;
        }
        if r.budget_ms < 50 { GrpcStatus::DeadlineExceeded } else { GrpcStatus::Ok(r.method) }
    }
}

struct Middleware<S> { inner: S, tokens: usize, max_retries: usize, traces: Vec<&'static str> }
impl<S: RpcService> RpcService for Middleware<S> {
    fn call(&mut self, req: GrpcReq) -> GrpcStatus {
        if self.tokens == 0 { return GrpcStatus::ResourceExhausted; }
        self.tokens -= 1;
        for _ in 0..=self.max_retries {
            self.traces.push(req.method);
            let res = self.inner.call(req.clone());
            if res != GrpcStatus::Unavailable { return res; }
        }
        GrpcStatus::Unavailable
    }
}

let mut svc = Middleware { inner: UserRpc(true), tokens: 2, max_retries: 1, traces: vec![] };
assert_eq!(svc.call(GrpcReq { method: "users.Get", budget_ms: 100 }), GrpcStatus::Ok("users.Get"));
assert_eq!(svc.call(GrpcReq { method: "users.Get", budget_ms: 10 }), GrpcStatus::DeadlineExceeded);
assert_eq!(svc.call(GrpcReq { method: "users.Get", budget_ms: 100 }), GrpcStatus::ResourceExhausted);
println!("traces={} | grpc+tower ok", svc.traces.len());
// traces=3 | grpc+tower ok
```

> **حزمة عملية:** راجع التنفيذ الإنتاجي الكامل لـ `tonic` و `tower` و `gRPC-Web` في [`examples/level-05-web-db/src/grpc.rs`](../examples/level-05-web-db/src/grpc.rs) و[`examples/level-05-web-db/src/grpc_web.rs`](../examples/level-05-web-db/src/grpc_web.rs) و[`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs).

> **مختبر بداية عملي (`Starter Lab`):** طبّق `backoff_ms` و `retry_idempotent` في [`ex-05-web-db::retry`](../exercises/ex-05-web-db/src/retry.rs) وتأطير `gRPC-Web` في [`ex-05-web-db::grpc_web`](../exercises/ex-05-web-db/src/grpc_web.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.

### خطأ قريب (Near-Miss): تمرير طلب غير قابل للنسخ (`!Clone`) إلى طبقة إعادة المحاولة

تحتاج طبقة إعادة المحاولة (`RetryLayer`) إلى الاحتفاظ بنسخة من الطلب لإعادة إرساله عند فشل مؤقت؛ فإذا مرّرت طلبًا لا يطبّق `Clone` يرفضه المترجم فورًا:

```rust
struct NonCloneReq(String); // ❌ طلب بدون Clone لا يمكن إعادة محاولته في RetryLayer
fn retry_once<R: Clone, F: Fn(R) -> bool>(req: R, f: F) -> bool {
    f(req.clone()) || f(req)
}

let _ = retry_once(NonCloneReq("pay".into()), |_| false); // E0277: `NonCloneReq: Clone`
```

**لماذا يفشل؟** إعادة الإرسال تتطلب `Clone` لنسخ الطلب، والأهم هندسيًا: لا تُعِد محاولة عمليات **غير متكافئة** (مثل الدفع) دون مفتاح تكافؤ (`Idempotency-Key`).

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوّق منظومة `tonic` + `tower` بين الخدمات الداخلية؟** لأن عقد `.proto` يمنع اختلاف الحقول وقت الترجمة، وترميز Protobuf أصغر وأسرع من JSON، وتوحيد `tower::Service` يسمح بمشاركة طبقات الوسيط نفسها بين `Axum` و `tonic`.
- **متى لا يكون `gRPC` الخام كافيًا؟** عندما يتصل **متصفح الويب** مباشرةً بالخدمة؛ لأن واجهات المتصفح لا تكشف تذييلات HTTP/2، فتحتاج إما إلى واجهة `REST`/`GraphQL` أو إلى جسر **`gRPC-Web`** المشروح في الملحق أدناه.

## خطأ شائع

> **الخطأ:** وضع `Router::layer(ConcurrencyLimitLayer::new(N))` في `Axum` مع الاعتقاد أنه يحدّ الخادم كاملًا، أو إعادة محاولة طلبات غير متكافئة (`POST /charge`) عند أي خطأ.
> **التصحيح:** غلّف **`Router` كاملًا من الخارج** عبر `ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(N)).service(router)` لفرض حدّ على مستوى الخادم، واقصر `RetryLayer` على الأخطاء المؤقتة (`Unavailable`) للطلبات المتكافئة فقط.

## توقّع النتيجة

كم مرة يُستدعى المعالج الداخلي عند تنفيذ طلب بحدّ `max_retries = 2` إذا فشلت المحاولة الأولى فقط ونجحت الثانية؟

```rust
fn run_retries(max_retries: usize, fail_count: usize) -> usize {
    let mut calls = 0;
    for _ in 0..=max_retries {
        calls += 1;
        if calls > fail_count {
            break;
        }
    }
    calls
}

println!("calls={}", run_retries(2, 1));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`calls=2`**؛ المحاولة الأولى تفشل (`calls = 1 <= 1`) فتُعاد المحاولة مرة واحدة وتنجح (`calls = 2 > 1`) وتخرج الحلقة فورًا دون استهلاك الإعادة الثانية.
</details>

## تحدي

اكتب دالة `remaining_attempt_budget_ms(total_budget_ms: u64, elapsed_ms: u64, per_attempt_cap_ms: u64) -> Option<u64>` تحسب مهلة المحاولة التالية داخل طبقة إعادة المحاولة: تُرجع `None` عند استنفاد الميزانية الكلية (`elapsed_ms >= total_budget_ms`)، وإلا تُرجع الوقت المتبقي مقصوصًا بسقف `per_attempt_cap_ms`.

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

assert_eq!(remaining_attempt_budget_ms(500, 120, 200), Some(200));
assert_eq!(remaining_attempt_budget_ms(500, 450, 200), Some(50));
assert_eq!(remaining_attempt_budget_ms(500, 500, 200), None);
println!("budget ok");
// budget ok
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

بعد إتقان `tonic` و `tower::Service` و `Layer`، يغطي هذا الملحق التفاصيل الداخلية لكتابة طبقات `tower` غير متزامنة، وتشغيل `gRPC-Web` للمتصفحات، وتوحيد المصادقة وعزل الملكية (`BOLA`).

### أ) الضغط العكسي (`poll_ready`)، `BoxFuture` (`Pin<Box<dyn Future>>`)، و `HandleErrorLayer`

تفرض سمة `tower::Service` عقدًا ثنائي الطور: يجب استدعاء **`poll_ready(&mut self, cx)`** أولًا وانتظار `Poll::Ready(Ok(()))` قبل استدعاء **`call(req)`**؛ فإذا كانت الخدمة مشغولة تُرجع `Poll::Pending` دون تخصيص ذاكرة للطلب أصلًا. عند كتابة `Service` مخصّص ستصادف ثلاثة مفاهيم:

- **`BoxFuture<T>` (`Pin<Box<dyn Future<Output = T> + Send + 'static>>`):** لأن `type Future` يحتاج نوعًا مسمّى بينما كتلة `async move` نوع مجهول، نغلّفها بـ `Box::pin(...)` لتثبيتها في الذاكرة (`Pin`) وإتاحة نقلها بين خيوط `Tokio` (`+ Send`). ولا تلتقط `&mut self` داخل `async move` بل استنسخ الخدمة الداخلية قبل `Box::pin`.
- **`BoxError` (`Box<dyn Error + Send + Sync + 'static>`):** يوحّد أخطاء الطبقات المتباينة (`Elapsed`، `Overloaded`) داخل `ServiceBuilder` ليُفحص لاحقًا عبر `err.is::<T>()`.
- **`HandleErrorLayer` وشرط `Error = Infallible`:** يشترط `axum::Router` خدمة لا تفشل (`Error = Infallible`)؛ لذا غلّف الطبقات القابلة للفشل (`TimeoutLayer`، `LoadShedLayer`) بـ `HandleErrorLayer` لتحويل `BoxError` إلى `StatusCode`.
  - نظيرها في `tonic` هو `GrpcStatusErrorLayer` في [`examples/level-05-web-db/src/grpc.rs`](../examples/level-05-web-db/src/grpc.rs)، وتذكّر تغليف `.rate_limit(...)` بـ `.buffer(1024)` في `tonic` لأن طبقة تحديد المعدّل لا تطبّق `Clone`.

يُظهر الخطأ القريب التالي رفض تركيب خدمة قابلة للفشل على موجّه يشترط `Error = Infallible` (`E0271`):

```rust
use std::convert::Infallible;
trait Svc { type Error; }
struct TimeoutSvc;
impl Svc for TimeoutSvc { type Error = &'static str; }

fn mount_on_router<S: Svc<Error = Infallible>>(_svc: S) {}

// ❌ تركيب TimeoutLayer/LoadShedLayer على Router دون تحويل الخطأ بـ HandleErrorLayer
mount_on_router(TimeoutSvc); // E0271: type mismatch resolving `<TimeoutSvc as Svc>::Error == Infallible`
```

### ب) الصيغة السلكية لـ `Protobuf` وبروتوكول `gRPC-Web` وسياسة `CORS`

لا يرسل `Protobuf` أسماء الحقول بل وسمًا (`tag = (field_number << 3) | wire_type`) يتبعه ترميز **`Varint`** للأعداد (7 بتات بيانات لكل بايت والبت الأعلى `0x80` للاستمرار) أو طول مسبوق للنصوص. ولأن المتصفحات لا تكشف تذييلات HTTP/2 (`grpc-status`) لـ JavaScript، يضع **`gRPC-Web`** (`tonic-web`) الرسائل والتذييلات داخل الجسم نفسه بترويسة 5 بايتات `[1-byte flag][4-byte big-endian length][payload]`:

- **`0x00` لإطارات البيانات** (صفر أو أكثر) يليها **`0x80` لإطار التذييلات الختامي** (واحد على الأكثر في النهاية فقط، مع رفض أي `\r` أو `\n` داخل القيم ضد حقن التذييلات وفرض حدود `max_frame_bytes` و `max_frames` و `max_total_bytes`).
- **سياسة `CORS` الإلزامية:** اسمح بطريقة `POST` والترويسات `x-grpc-web, content-type, grpc-timeout`، واكشف `Access-Control-Expose-Headers: grpc-status, grpc-message` وإلا سيحجب المتصفح قراءة أخطاء gRPC.
  - للتحقق الصارم من أصول `CORS` وتأطير `gRPC-Web` راجع [`examples/authority-primitives/`](../examples/authority-primitives/) و[`examples/level-05-web-db/src/grpc_web.rs`](../examples/level-05-web-db/src/grpc_web.rs) والمختبر في [`exercises/ex-05-web-db/src/grpc_web.rs`](../exercises/ex-05-web-db/src/grpc_web.rs).

```rust
fn encode_grpc_web_frame(flag: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(flag);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

let mut wire = encode_grpc_web_frame(0x00, &[0x08, 0x96, 0x01]);
wire.extend_from_slice(&encode_grpc_web_frame(0x80, b"grpc-status: 0\r\n"));
assert_eq!((wire[0], wire[8]), (0x00, 0x80));
println!("grpc-web frame bytes={}", wire.len());
// grpc-web frame bytes=29
```

### ج) مصادقة `MetadataMap` وتكافؤ عزل الملكية (`BOLA`) وضوابط الخادم

عندما تشترك واجهة `Axum` وخدمة `tonic` في قاعدة البيانات نفسها، شارك محقّق `BearerAuthenticator` واحدًا ([`examples/level-05-web-db/src/bearer_auth.rs`](../examples/level-05-web-db/src/bearer_auth.rs)) يستخرج ترويسة `"authorization"` من `tonic::metadata::MetadataMap` ويتحقق من التوقيع وقائمة إلغاء `jti` قبل أي استعلام SQL:

- **منع تعداد المعرّفات (`BOLA`):** أرجع **`Code::Unauthenticated`** عند فشل المصادقة، وأرجع **`Code::NotFound`** الموحّدة لكل من السجل غير الموجود والسجل المملوك لمستخدم آخر (لا تُرجع `Code::PermissionDenied` لأنه يكشف وجود المعرّف للمهاجم).
- **ضوابط الخادم الإنتاجي:** شدّد `.max_decoding_message_size(64 * 1024)` (بدل الافتراضي `4 MiB`)، فعّل `mTLS` بين الخدمات الداخلية، عطّل `Server Reflection` في الإنتاج، ولا تُرجع `Status::internal(err.to_string())` للعميل أبدًا بل سجّل الخطأ داخليًا بـ `tracing::error!` وأعد `Status::internal("internal error")`.

---

- ابدأ دائمًا بعقد **`.proto`** واضح يولّد أنواع Rust عبر **`tonic-build`**، واحجز أرقام الحقول المحذوفة بـ `reserved`.
- توحّد سمتا **`tower::Service`** و **`tower::Layer<S>`** طبقات الوسيط بين `Axum` و `tonic`؛ وتذكّر تغليف **`Router` كاملًا من الخارج** لفرض `ConcurrencyLimitLayer` على مستوى الخادم لا لكل مسار على حدة.
- عند الانتقال للإنتاج، التزم بعقد **`poll_ready` ثم `call`**، واستخدم **`HandleErrorLayer`** و `max_decoding_message_size`، ووحّد مصادقة `MetadataMap` وعزل `BOLA` (`Code::NotFound` الموحّدة) مع كشف `grpc-status` في `CORS` لـ `gRPC-Web`.

**المصادر:** [`docs.rs/tonic`](https://docs.rs/tonic)، [`docs.rs/tonic-web`](https://docs.rs/tonic-web)، [`docs.rs/tower`](https://docs.rs/tower)، [`docs.rs/tower-http`](https://docs.rs/tower-http)، [`docs.rs/axum`](https://docs.rs/axum)، [Protobuf Encoding Spec](https://protobuf.dev/programming-guides/encoding/)، [gRPC-Web Protocol Spec](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md)، [gRPC Status Codes (`tonic::Code`)](https://docs.rs/tonic/latest/tonic/enum.Code.html) | **السابق:** [5.1 واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](01-web-apis-axum-hyper-reqwest.md) | **التالي:** [5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)](01c-graphql-in-rust-and-security.md) | **الدليل:** [دليل المستوى](./README.md)
