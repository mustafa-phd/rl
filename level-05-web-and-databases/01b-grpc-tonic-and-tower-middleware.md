# 5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower::Service` و `Layer`)

تخيّل أن نظامك كبر وأصبح يضمّ خدمتين داخليتين تتحدثان مع بعضهما عشرة آلاف مرة في الثانية: **خدمة الطلبات (`Orders`)** تسأل **خدمة المستخدمين (`Users`)** باستمرار عن بيانات العميل. إذا تواصلتا بنصوص `JSON` فوق `HTTP/1.1`، ستجد نفسك ترسل أسماء الحقول الطويلة مثل `"user_id"` و `"full_name"` عشرات الآلاف من المرات كل ثانية، وتدفع كلفة تحليل النصوص في كل مرة، وتخاطر بتعطّل النظام بصمت إذا غيّر فريق اسم حقل دون إخبار الفريق الآخر.

لحلّ هذه المشكلة وُلدت فكرة **استدعاء الإجراء البعيد (`RPC` — Remote Procedure Call)**: بدل بناء روابط `HTTP` وتفكيك `JSON` يدويًا، تستدعي دالة على خادم آخر كما لو كنت تستدعي دالة عادية داخل برنامجك!

يعتمد **بروتوكول استدعاء الإجراء البعيد الثنائي (`gRPC`)** على ركيزتين تجعلانه مثاليًا للتواصل الداخلي السريع:
- **عقد ثنائي صارم (`Protobuf` / `.proto`):** تكتب ملف عقد واحد يحدّد أسماء الدوال وأنواع مدخلاتها ومخرجاتها، فتُرمَّز الرسائل كبايتات مضغوطة بدل النصوص الطويلة، ويمنع المترجم اختلاف الحقول قبل تشغيل البرنامج أصلًا.
- **النقل فوق `HTTP/2`:** يتيح إرسال مئات الطلبات والتدفقات المتزامنة فوق اتصال واحد من بروتوكول التحكم في النقل (`TCP`) دون انتظار انتهاء كل طلب قبل بدء التالي.

في لغة Rust، توفّر حزمة **`tonic`** بناء خوادم وعملاء `gRPC` غير متزامنين فوق `Tokio`، بينما توفّر **`tower`** نظام **طبقات الوسيط (`Middleware`)** المشترك (التسجيل، المهل، حدود التزامن) لـ `tonic` و `Axum` معًا.

**خريطة الدرس:** نبدأ بعقد `.proto` وأول طلب واستجابة `tonic` موجزة، ثم توليد الأنواع بـ `tonic-build`/`prost` وأنماط البث الأربعة؛ وفي النصف الثاني نشرح `tower::Service` و `Layer` (مع مثال الربط اليدوي فوق `HTTP/2`)، وطبقة `PrefixLayer` و `ServiceBuilder`، وفخّ حدّ التزامن لكل مسار مقابل الخادم كاملًا.

> **حدود الملكية:** يكمّل **5.1ب** درس [5.1 واجهات الويب و HTTP](01-web-apis-axum-hyper-reqwest.md) (قراءة اختيارية: [4.5 `Tokio`](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md))؛ وللمقارنة البروتوكولية مع استدعاء الإجراء البعيد عبر `XML` (`XML-RPC`) وبروتوكول النشر والاشتراك الخفيف (`MQTT`) راجع [20.7 بروتوكولات النداء البعيد](../level-20-network-edge-and-protocols/07-rpc-grpc-xmlrpc-and-mqtt.md).

## أول عقد `.proto` وطلب واستجابة `tonic` موجزة

عندما تتخاطب خدمتان داخليتان عبر الشبكة، يبدو بناء روابط `HTTP` وتحليل نصوص `JSON` يدويًا عبئًا زائدًا إذا كان بإمكانهما استدعاء دوال مقيّدة بالأنواع وتبادل رسائل ثنائية مضغوطة مباشرةً.

يشبه الاتصال عبر `gRPC` خط هاتف داخليًا مباشرًا بين مكتبين في الشركة نفسها: ترفع السماعة وتنطق اسم الدالة ومعاملها مباشرةً بدل كتابة رسالة بريدية طويلة. غير أن `gRPC` يذهب أبعد من الخط الهاتفي الواحد، إذ يحمل مئات المكالمات المتزامنة فوق اتصال `HTTP/2` واحد وبعقد ثنائي صارم (`Protobuf`).

قبل أي تفاصيل نقل، يبدأ كل مشروع `gRPC` بملف عقد مشترك **`.proto`** يحدّد الخدمة (`service`) والدالة (`rpc`) وشكل الرسائل (`message`) مع **أرقام الحقول (`= 1`, `= 2`...)** التي تُرسل بدل الأسماء النصية:

```protobuf
syntax = "proto3";
package greeter;
service Greeter {
  rpc SayHello (HelloRequest) returns (HelloReply);
}
message HelloRequest { string name = 1; }
message HelloReply { string message = 1; }
```

الآن لنشغّل أول طلب واستجابة `tonic` موجزة تطابق هذا العقد بثلاث لبنات فقط: **`prost::Message`** للتمثيل الثنائي، و **`Request<T>`/`Response<T>`** لتغليف الرسالة وترويساتها (`Metadata`)، و **`Status`** لرموز الخطأ القياسية:

```rust
// [خارجي: يتطلب tonic = "0.12" و prost = "0.13" و tokio = "1"]
use prost::Message;
use tonic::{Request, Response, Status};
#[derive(Clone, PartialEq, prost::Message)]
struct HelloRequest {
    #[prost(string, tag = "1")]
    name: String,
}
#[derive(Clone, PartialEq, prost::Message)]
struct HelloReply {
    #[prost(string, tag = "1")]
    message: String,
}
async fn say_hello(request: Request<HelloRequest>) -> Result<Response<HelloReply>, Status> {
    let name = request.into_inner().name;
    if name.trim().is_empty() {
        return Err(Status::invalid_argument("name must not be empty"));
    }
    Ok(Response::new(HelloReply { message: format!("Hello, {name}!") }))
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let wire_bytes = HelloRequest { name: "Nadia".into() }.encode_to_vec();
    let decoded = HelloRequest::decode(wire_bytes.as_slice())?;
    let reply = say_hello(Request::new(decoded)).await?.into_inner();
    println!("wire_bytes={} | reply={}", wire_bytes.len(), reply.message);
    // wire_bytes=7 | reply=Hello, Nadia!
    assert!(say_hello(Request::new(HelloRequest { name: String::new() })).await.is_err());
    Ok(())
}
```

لماذا يصمد هذا التبادل دون أي تحليل يدوي لـ `JSON`؟ لأن `HelloRequest` يُرمَّز في `7` بايتات فقط عبر `tag = "1"` ثم يُفكّ بالأنواع نفسها، بينما يرفض المعالج `say_hello` الاسم الفارغ برمز `Status::invalid_argument` قبل بناء `Response<HelloReply>`. أما تفاصيل تشغيل الخادم والعميل فوق `HTTP/2` عبر `tower::Service` فنؤجّلها إلى القسم 3 بعد أن تفهم `tower::Service` نفسها.

## 1. كيف يولّد `tonic-build` و `prost` الأنواع من `.proto`؟

عند تواصل خدمتين مكتوبتين بلغات مختلفة عبر `JSON` الحرّ، يؤدي أي اختلاف بسيط في اسم حقل أو نوعه إلى أعطال صامتة وقت التشغيل لا يكتشفها المترجم.

لهذا يؤدي ملف `.proto` الذي رأيناه للتو دور مخطط هندسي مشترك يتسلّمه مصنعان في بلدين مختلفين لصنع قطعتين تتعشقان بدقة مليمترية (**`Contract-First`**): يصف الدوال والرسائل مرة واحدة فيتولّد منه كود متطابق لـ Rust أو Go أو Python دون اختلاف في أسماء الحقول.

ولتحويل ملف `.proto` إلى شيفرة Rust عند كل `cargo build`، توجد طريقتان بحسب إصدار `tonic` ومتطلبات بيئة البناء:

- **في مساحة عمل هذه الدورة (`tonic = "0.12"` و `prost = "0.13"` في `examples/Cargo.toml`):** نبني الرسائل مباشرةً عبر `#[derive(prost::Message)]` في Rust نقي دون الحاجة إلى تثبيت `protoc` (كما في [`examples/level-05-web-db/src/grpc.rs`](../examples/level-05-web-db/src/grpc.rs)).
- **توليد الشيفرة من `.proto`:** على `tonic 0.12` تُستخدم `tonic-build = "0.12"` مع `tonic::include_proto!("greeter")`، أما بدءًا من **`tonic 0.13+` / `0.14`** فقد فُصل توليد `prost` إلى حزمة مستقلة هي **`tonic-prost-build`**.

```rust
// [خارجي: يتطلب prost = "0.13" — مطابقة لإصدار examples/Cargo.toml دون protoc]
use prost::Message;
#[derive(Clone, PartialEq, prost::Message)]
pub struct HelloRequest {
    #[prost(string, tag = "1")]
    pub name: String,
}
pub fn roundtrip_hello() -> Result<(usize, String), prost::DecodeError> {
    let encoded = HelloRequest { name: "Nadia".into() }.encode_to_vec();
    let decoded = HelloRequest::decode(encoded.as_slice())?;
    assert_eq!(encoded.len(), 7);
    assert_eq!(decoded.name, "Nadia");
    Ok((encoded.len(), decoded.name))
}
```

يحافظ اشتقاق `#[derive(prost::Message)]` على ثبات التمثيل السلكي: تُرمَّز `HelloRequest` في `7` بايتات فقط (الوسم + الطول + `"Nadia"`) دون الحاجة إلى `protoc`، وتثبت `roundtrip_hello` أن فكّ الترميز يسترجع القيمة بدقة. وعند مشاركة ملفات `.proto` بين لغات متعددة، شغّل `tonic-build` (`0.12`) أو `tonic-prost-build` (`0.13+`) داخل `build.rs`.

لكن قوّة `gRPC` لا تتوقف عند طلب واحد ورد واحد؛ فبفضل `HTTP/2` يدعم البث المتواصل في الاتجاهين بسلاسة. لنرَ كيف.

## 2. أنماط `gRPC` الأربعة وقواعد تطور `.proto`

تحتاج كثير من الخدمات إلى إرسال تحديثات حية مستمرة أو استقبال ملف ضخم على دفعات دون فتح عشرات اتصالات `HTTP/1.1` متعاقبة، مع الحفاظ على توافق العملاء القدامى عند تحديث الرسائل.

في `HTTP/1.1` التقليدي، يشبه الاتصال طريقًا ذا مسار واحد: ترسل طلبًا وتنتظر الرد كاملًا قبل إرسال التالي. أما **`HTTP/2`** فيدعم **تعدد التدفقات (`Multiplexing`)** فوق اتصال `TCP` واحد، مما يتيح للعميل أو الخادم إرسال سيل مستمر من الرسائل دون فتح اتصالات جديدة.

بفضل هذه الميزة، يقدّم `gRPC` أربعة أنماط اتصال تُعرَّف ببساطة بإضافة كلمة **`stream`** في ملف `.proto`:

| النمط | توقيع `.proto` | التدفق | الاستخدام العملي |
| --- | --- | --- | --- |
| **أحادي الاتجاه (Unary)** | `rpc GetItem(Req) returns (Res)` | طلب واحد ← استجابة واحدة | أغلب نداءات الاستعلام والتحديث |
| **Server Streaming** | `rpc Watch(Req) returns (stream Event)` | طلب واحد ← تدفق استجابات | بث الأسعار، السجلات الحية، التصدير |
| **Client Streaming** | `rpc Upload(stream Chunk) returns (Summary)` | تدفق طلبات ← استجابة واحدة | رفع ملفات أو قياسات مجمّعة |
| **ثنائي الاتجاه (Bidirectional)** | `rpc Chat(stream Msg) returns (stream Msg)` | تدفقان مستقلان متزامنان | المحادثة ومزامنة الحالة اللحظية |

**قاعدة ذهبية لتطور ملف `.proto` بمرور الزمن:** تذكّر أن `Protobuf` يعتمد على **أرقام الحقول** لا أسمائها. لذلك، إذا حذفت حقلًا قديمًا رقمه `4`، لا تُعِد استخدام الرقم `4` لحقل جديد أبدًا ولا تغيّر نوع حقل قائم؛ بل احجز الأرقام المحذوفة بسطر `reserved 4, 9 to 11;` حتى لا يقرأ عميل قديم بايتات الحقل الجديد بنوع خاطئ بصمت.

الآن نصل إلى النصف الثاني والأهم من هذا الدرس: سواء بنيت خادم `Axum` (الدرس 5.1) أو خادم `tonic` (هذا الدرس)، كيف تضيف وظائف مشتركة حول جميع الطلبات — مثل تسجيل زمن الاستجابة، أو فرض مهلة زمنية، أو تحديد عدد الطلبات المتزامنة — دون تكرار الشيفرة داخل كل دالة؟ الجواب في منظومة Rust هو مكتبة **`tower`**.

## 3. ما هي سمة `tower::Service` و `tower::Layer`؟

تكرار منطق المهل الزمنية والتسجيل وحدود التزامن داخل كل معالج `Axum` و`tonic` يضاعف الشيفرة ويجعل السياسات الأمنية متفرقة وسهلة النسيان.

لفهم حلّ `tower` من المبادئ الأولى، تخيّل **طبقات البصلة المتداخلة (`Concentric Layers`)**: في المركز تمامًا تقع دالتك الأساسية التي تعالج الطلب (مثل `SayHello` أو مسار `Axum`)، وحول هذا المركز تلفّ طبقات حماية ومراقبة واحدة فوق الأخرى:
- عندما **يدخل الطلب**، يمرّ عبر الطبقة الخارجية أولًا (مثل طبقة التسجيل)، ثم الطبقة التي تليها (مثل طبقة حدّ التزامن)، ثم طبقة المهلة، حتى يصل إلى المركز.
- وعندما **تخرج الاستجابة** من المركز، تعود بالاتجاه المعاكس عبر الطبقات نفسها لتسجيل وقت التنفيذ أو تحويل الأخطاء.

*(حدود التشبيه: على عكس البصلة الساكنة، تملك كل طبقة في `tower` قرار «القطع المبكر»؛ فإذا اكتشفت طبقة حدّ التزامن أن الخادم ممتلئ، ترفض الطلب فورًا وتعيد الرد للخارج دون أن يلمس الطلبُ المركزَ أصلًا).*

تقوم مكتبة `tower` بأكملها على سمتين فقط. أولًا **`tower::Service<Request>` (العامل النشط)**: أي خدمة تقبل طلبًا وتتحقق من جاهزيتها بـ `poll_ready` قبل استدعاء `call`:

```rust
// [خارجي: التعريف الحقيقي لسمة tower::Service]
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
```

يجعل فصل `poll_ready` عن `call` الضغط العكسي جزءًا من العقد نفسه: لا يُسمح بتسليم طلب جديد قبل أن تُقرّ الخدمة بجاهزيتها، وبذلك تتوحّد الواجهة بين `HTTP` و`gRPC` عبر الأنواع المرتبطة `Response` و`Error` و`Future`.

ثانيًا **`tower::Layer<S>` (المصنع / القالب)**: هيكل يحمل الإعدادات فقط (مثل المهلة أو البادئة) ويلفّ خدمة داخلية `S` داخل خدمة غلاف جديدة:

```rust
// [خارجي: التعريف الحقيقي لسمة tower::Layer]
pub trait Layer<S> {
    type Service;

    fn layer(&self, inner: S) -> Self::Service;
}
```

تفصل `Layer<S>` إعدادات الطبقة عن بروتوكول النقل تمامًا؛ إذ تكتفي `layer(&self, inner: S)` بتغليف أي خدمة داخلية `S` دون ذكر `Axum` أو `tonic`، فتعمل طبقة الوسيط نفسها على الاثنين فورًا.

الآن وقد فهمت `tower::Service`، يمكنك رؤية كيف يربط `tonic` خادم `HTTP/2` وعميله داخليًا عبر `UnaryService` و`NamedService` و`Service<http::Request<BoxBody>>` (وهي الشيفرة نفسها التي يولّدها `tonic-build` تلقائيًا في المشاريع الحقيقية):

<details><summary>مثال كامل: ربط خادم وعميل tonic فوق HTTP/2 يدويًا عبر tower::Service</summary>

```rust
// [خارجي: يتطلب tonic = "0.12" و prost = "0.13" و tower = "0.5" و tokio = "1"]
use std::{
    convert::Infallible, future::Future, pin::Pin,
    task::{Context, Poll},
};
use tonic::{
    Request, Response, Status, body::BoxBody, client::Grpc as ClientGrpc,
    codec::ProstCodec, codegen::http::{self, uri::PathAndQuery},
    server::{Grpc as ServerGrpc, NamedService, UnaryService},
};
use tower::Service;

const SAY_HELLO_PATH: &str = "/greeter.Greeter/SayHello";
type BoxUnaryFuture = Pin<Box<dyn Future<Output = Result<Response<HelloMsg>, Status>> + Send>>;
type BoxHttpFuture =
    Pin<Box<dyn Future<Output = Result<http::Response<BoxBody>, Infallible>> + Send>>;

#[derive(Clone, prost::Message)]
struct HelloMsg {
    #[prost(string, tag = "1")]
    text: String,
}
#[derive(Clone)]
struct GreeterUnary;
impl UnaryService<HelloMsg> for GreeterUnary {
    type Response = HelloMsg;
    type Future = BoxUnaryFuture;
    fn call(&mut self, request: Request<HelloMsg>) -> Self::Future {
        let name = request.into_inner().text;
        Box::pin(async move { Ok(Response::new(HelloMsg { text: format!("Hello, {name}!") })) })
    }
}
#[derive(Clone)]
struct GreeterServer;
impl NamedService for GreeterServer {
    const NAME: &'static str = "greeter.Greeter";
}
impl Service<http::Request<BoxBody>> for GreeterServer {
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = BoxHttpFuture;
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, request: http::Request<BoxBody>) -> Self::Future {
        Box::pin(async move {
            if request.uri().path() != SAY_HELLO_PATH {
                return Ok(Status::unimplemented("unknown gRPC method").into_http());
            }
            let codec = ProstCodec::<HelloMsg, HelloMsg>::default();
            Ok(ServerGrpc::new(codec).unary(GreeterUnary, request).await)
        })
    }
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut client = ClientGrpc::new(GreeterServer);
    client.ready().await?;
    let path = PathAndQuery::from_static(SAY_HELLO_PATH);
    let reply = client
        .unary(
            Request::new(HelloMsg { text: "Nadia".into() }),
            path,
            ProstCodec::<HelloMsg, HelloMsg>::default(),
        )
        .await?
        .into_inner();
    println!("reply={}", reply.text);
    // reply=Hello, Nadia!
    Ok(())
}
```

يرفض الخادم أي مسار غير `SAY_HELLO_PATH` برمز `Status::unimplemented` قبل استدعاء `GreeterUnary`، بينما يتحقق العميل من جاهزية القناة عبر `client.ready().await?` (التي تستدعي `poll_ready` داخليًا) قبل إرسال الإطار الثنائي فوق `HTTP/2`.

</details>

## 4. بناء طبقة وسيط إنتاجية: `PrefixLayer` بالتحقق المسبق والفشل المغلق

إذا أضافت طبقة وسيط بادئة مسار دون التحقق من محارف التحكم أو مقاطع `..` أو صحة المسار الوارد، فقد تفتح ثغرة اجتياز مسار أو تُمرّر طلبًا معطوبًا إلى الخدمة الداخلية.

تشبه الطبقة الآمنة هنا مفتّش تذاكر عند بوابة المطار يفحص صلاحية رقم البوابة قبل فتح الصالة، ثم يرفض أي تذكرة معطوبة عند الباب دون إفساد سجل المسافرين. بالمثل، عندما تضيف طبقة **`PrefixLayer`** بادئة مثل `"/api/v1"` أمام كل مسار وارد (`"/hello?lang=rust"` ← `"/api/v1/hello?lang=rust"`), نبنيها على خطوتين واضحتين: **التحقق المسبق عند الإقلاع** أولًا، ثم **إعادة كتابة المسار بفشل مغلق**.

### 4.1 التحقق من البادئة وتطبيعها عند الإقلاع (`PrefixLayer::try_new`)

فحص البادئة وتطبيعها عند الإقلاع يشبه مراجعة لافتة البوابة وتثبيتها قبل فتح المطار للركاب، فتُرفض أي لافتة مشوّهة أو تحوي `..` قبل دخول أول طلب؛ على أن هذا الفحص يحمي إعدادات الخادم الثابتة وحدها ولا يغني عن فحص مسار كل طلب وارد لاحقًا.

قبل استقبال أي طلب من الشبكة، نطبّق **التحقق المسبق عند الإقلاع (`Startup Validation`)**: نرفض أي بايت تحكم أو مسافة أو `?` أو `#` أو `\`، ونرفض أي مقطع **`..`** يمنع ثغرة **اجتياز المسار (`Path Traversal`)**:

```rust,lib
#[derive(Debug, PartialEq, Eq)]
pub enum PrefixError {
    InvalidByte,
    ParentDirSegment,
}
pub fn validate_raw_prefix(raw: &str) -> Result<(), PrefixError> {
    let bad = |byte: u8| byte.is_ascii_control() || matches!(byte, b' ' | b'?' | b'#' | b'\\');
    if raw.bytes().any(bad) {
        return Err(PrefixError::InvalidByte);
    }
    if raw.split('/').any(|seg| seg == "..") {
        return Err(PrefixError::ParentDirSegment);
    }
    Ok(())
}
```

رفض محارف التحكم و`?` و`#` و`\` ومقطع `..` داخل `validate_raw_prefix` يضمن ألا تتسرب بادئة معطوبة أو محاولة اجتياز مجلد أب إلى المسارات بعد إقلاع الخادم أصلًا.

بعد اجتياز الفحص، نطبّع البادئة داخل **`PrefixLayer::try_new(prefix: impl AsRef<str>)`**: قبول **`impl AsRef<str>`** بدل تضييق التوقيع إلى `&str` يتيح للمستدعي تمرير `&'static str` أو `String` أو `Arc<str>` بسلاسة دون إجباره على استعارة يدوية أو تخصيص إضافي، بينما يعيد `PrefixError` المهيكل سبب الرفض بدقة بين `InvalidByte` و`ParentDirSegment` قبل توحيد الشرطات:

```rust
#[derive(Debug, PartialEq, Eq)]
enum PrefixError {
    InvalidByte,
    ParentDirSegment,
}
struct PrefixLayer(String);
impl PrefixLayer {
    fn try_new(prefix: impl AsRef<str>) -> Result<Self, PrefixError> {
        let raw = prefix.as_ref();
        let bad = |byte: u8| byte.is_ascii_control() || matches!(byte, b' ' | b'?' | b'#' | b'\\');
        if raw.bytes().any(bad) {
            return Err(PrefixError::InvalidByte);
        }
        if raw.split('/').any(|segment| segment == "..") {
            return Err(PrefixError::ParentDirSegment);
        }
        let trimmed = raw.trim_end_matches('/');
        let normalized = if trimmed.is_empty() || trimmed.starts_with('/') {
            trimmed.to_string()
        } else {
            format!("/{trimmed}")
        };
        Ok(Self(normalized))
    }
}
assert_eq!(PrefixLayer::try_new("/api/v1/").unwrap().0, "/api/v1");
assert_eq!(PrefixLayer::try_new(String::from("api/v1/")).unwrap().0, "/api/v1");
assert_eq!(PrefixLayer::try_new("/api/../admin").err(), Some(PrefixError::ParentDirSegment));
assert_eq!(PrefixLayer::try_new("/api/v1?x=1").err(), Some(PrefixError::InvalidByte));
```

يثبّت الباني `PrefixLayer::try_new` ثلاثة ثوابت معًا عند الإقلاع: قبول أي سلسلة عبر `impl AsRef<str>`، ورفض بايتات التحكم أو `?`/`#`/`\` أو مقطع `..` بخطأ مهيكل `PrefixError`، وتوحيد النهاية بـ `trim_end_matches('/')` بحيث لا تتضاعف الشرطات (`//`) عند دمج المسارات لاحقًا.

### 4.2 إعادة كتابة المسار بفشل مغلق (`Fail-Closed`) دون إفساد الطلب

تعمل إعادة الكتابة بفشل مغلق كتجهيز تذكرة بديلة كاملة والتأكد من صحتها قبل تمزيق التذكرة الأصلية؛ فإذا ظهر عيب في المسار نرفض الطلب فورًا دون ترك الطلب الأصلي مشوّهًا، مع ملاحظة أن الحجز المسبق (`with_capacity`) يكلّف تخصيصًا واحدًا للمسارات الصالحة فقط.

لنفترض الآن أن البادئة صالحة (`"/api/v1"`)، لكن وصل طلب بمسار لا يبدأ بـ `/` (مثل نفق `CONNECT` يحمل `"example.com:443"`). بدل **الفشل المفتوح** الذي يمسح الطلب الأصلي مبكرًا بـ `std::mem::take` ويمرّر طلبًا معطوبًا، نطبّق **الفشل المغلق (`Fail-Closed`)**: نبني المسار الجديد ونتحقّق منه أولًا دون لمس الطلب الأصلي:

```rust
fn rewrite_path(prefix: &str, uri: &str) -> Option<String> {
    if !uri.starts_with('/') {
        return None;
    }
    let mut next = String::with_capacity(prefix.len() + uri.len());
    next.push_str(prefix);
    next.push_str(uri);
    Some(next)
}

println!("valid={:?}", rewrite_path("/api/v1", "/hello?lang=rust"));
// valid=Some("/api/v1/hello?lang=rust")
println!("bad={:?}", rewrite_path("/api/v1", "example.com:443"));
// bad=None
```

إعادة `None` عند غياب `/` البادئة تضمن فشلًا مغلقًا دون تعديل الطلب الأصلي أو تخصيص أي ذاكرة؛ ولا تُحجز السعة `String::with_capacity` إلا للمسار الصالح مع حفظ جزء الاستعلام (`?lang=rust`) كما هو.

وعند نقل هذا التحقق من الدالة المساعدة `rewrite_path` (التي تُعيد `Option<String>` مع `None` للمسار الفاسد) إلى خدمة الغلاف `PrefixService::handle`، تُعيد الخدمة نوعًا صريحًا `Result<String, u16>` فترفض الطلب الفاسد فورًا بـ `Err(400)` (رمز `400 Bad Request`) دون استدعاء الخدمة الداخلية إطلاقًا:

```rust
struct PrefixService {
    prefix: &'static str,
    call_count: usize,
}
impl PrefixService {
    fn handle(&mut self, uri: &str) -> Result<String, u16> {
        if !uri.starts_with('/') {
            return Err(400);
        }
        self.call_count += 1;
        Ok(format!("{}{uri}", self.prefix))
    }
}
let mut svc = PrefixService { prefix: "/api/v1", call_count: 0 };
println!("valid={:?}", svc.handle("/hello?lang=rust"));
// valid=Ok("/api/v1/hello?lang=rust")
println!("bad={:?} calls={}", svc.handle("example.com:443"), svc.call_count);
// bad=Err(400) calls=1
```

فحص `uri.starts_with('/')` قبل زيادة العدّاد `self.call_count` يضمن أن الطلبات الفاسدة مثل `"example.com:443"` تُرفض عند الحدّ برمز `Err(400)` دون الوصول إلى الخدمة الداخلية إطلاقًا (`calls=1`).

### 4.3 كيف يعمل `PrefixLayer` فعليًا مع `Axum` و `tower`؟

في التطبيق الإنتاجي داخل [`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs)، تحقّق `PrefixLayer::try_new("/api/v1")?` البادئة وتخزّنها في `Arc<str>` واحدة مشتركة. ويفحص `PrefixService` طول المسار الجديد عبر `checked_add` وسقف **`MAX_REWRITTEN_URI_LEN`** (`8 KiB`) قبل الحجز القابل للفشل بـ `Vec::try_reserve_exact` والتحويل إلى `Bytes` دون `Box::pin`، فيردّ بـ `400 Bad Request` بصفر تخصيص عند تجاوز السقف.

الآن بعد أن بنينا طبقة وسيط حقيقية، ماذا لو أردنا لفّ الخدمة بثلاث أو أربع طبقات معًا بترتيب مقروء؟ هنا يأتي دور `ServiceBuilder`.

## 5. تركيب الطبقات بـ `tower::ServiceBuilder` وترتيب المهلة مع حدّ التزامن

لفّ طبقات الوسيط يدويًا يعكس الترتيب البصري عن مسار الطلب؛ والأخطر أن وضع `TimeoutLayer` مباشرةً خارج `ConcurrencyLimitLayer` بلا مخزن صف لا يوقف انتظار الطابور، لأن `Timeout::poll_ready` لا يشغّل أي مؤقّت!

**الآلية من المبادئ الأولى (`poll_ready` مقابل `call`):** تمرّ كل خدمة في `tower` بمرحلتين منفصلتين تمامًا — مرحلة التحقق من الجاهزية وحجز الموارد، ثم مرحلة التنفيذ الفعلية:

- **حجز التزامن داخل `poll_ready`:** تحجز `ConcurrencyLimitLayer` تصريح `Semaphore` أثناء فحص الجاهزية قبل بدء المعالجة.
- **بدء المهلة داخل `call` فقط:** يفوّض `Timeout::poll_ready` الفحص إلى الخدمة الداخلية دون أي مؤقّت، ولا يبدأ `tokio::time::sleep` إلا داخل `Timeout::call` بعد نجاح الجاهزية وإرجاع `Future`.

**دور `BufferLayer` والنمطان الإنتاجيان المعتمدان:** تضع **`tower::buffer::BufferLayer`** صفًّا محدود السعة أمام مهمة خلفية فتُعيد `poll_ready` جاهزًا فور توفّر خانة في الصف، وتنقل انتظار تصريح `ConcurrencyLimitLayer` إلى داخل المستقبل العائد من `call`. وفق [`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs)، نختار أحد نمطَين:
- **انتظار محدود بمهلة (`TimeoutLayer -> BufferLayer -> ConcurrencyLimitLayer`):** يحسب `TimeoutLayer` زمن الانتظار في الصف وزمن التنفيذ معًا لأن `BufferLayer` نقلت انتظار التصريح إلى `call`.
- **إسقاط فوري للحمل (`LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer`):** تُسقط `LoadShedLayer` الفائض فورًا برمز `503` عند امتلاء التصاريح بلا طابور، بينما تحدّ `TimeoutLayer` الداخلية زمن تنفيذ الطلبات المقبولة فقط.

```rust
// [خارجي: يتطلب tonic = "0.12" و tower = "0.5" و tower-http]
use std::{convert::Infallible, time::Duration};
use tonic::{body::BoxBody, codegen::http, server::NamedService};
use tower::{
    BoxError, Service, ServiceBuilder, buffer::BufferLayer,
    limit::ConcurrencyLimitLayer, timeout::TimeoutLayer,
};

fn build_grpc_stack<S>(
    svc: S,
) -> impl Service<http::Request<BoxBody>, Error = BoxError> + Clone
where
    S: NamedService
        + Clone
        + Send
        + 'static
        + Service<http::Request<BoxBody>, Response = http::Response<BoxBody>, Error = Infallible>,
    S::Future: Send + 'static,
{
    ServiceBuilder::new()
        .layer(tower_http::trace::TraceLayer::new_for_grpc())
        .layer(TimeoutLayer::new(Duration::from_secs(3)))
        .layer(BufferLayer::new(128))
        .layer(ConcurrencyLimitLayer::new(64))
        .service(svc)
}
```

يرى `TraceLayer` كل طلب حتى المنتهية مهلتها، وتفصل `BufferLayer::new(128)` بين `TimeoutLayer` و`ConcurrencyLimitLayer(64)` فيُحتسب زمن الصف ضمن مهلة `3` ثوانٍ؛ وللإسقاط الفوري بلا صف استبدلها بـ `LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer`. ولتجنّب التغليف المزدوج (`Double-Boxing`) عند كتابة طبقات `tower::Service` مخصّصة، راجع [دليل التحصين المتقدّم (5.5)](advanced-hardening.md).

الآن وقد فهمنا كيف تلفّ الطبقاتُ الخدماتِ، هناك فخّ معماري شهير في `Axum` يقع فيه حتى المبرمجون ذوو الخبرة عند استخدام `ConcurrencyLimitLayer` — ولن تنساه أبدًا بمجرد أن ترى الرسمة التالية.

## 6. فخ حرج في `Axum`: حدّ التزامن لكل مسار مقابل الخادم كاملًا

استدعاء `router.layer(ConcurrencyLimitLayer::new(1))` في `Axum` يطبّق الحدّ على كل مسار على حدة، فيسمح بمرور طلبين متزامنين على `/a` و`/b` معًا متجاوزًا سقف الخادم الكلي!

تخيّل متحفًا له قاعتان (`/a` و `/b`) وتريد السماح لزائر واحد فقط بدخول المتحف بأكمله في اللحظة نفسها: وضع حارس بسعة `1` على باب كل قاعة (`Router::layer`) يسمح بدخول زائرين معًا، بينما وضع حارس واحد على البوابة الرئيسية (`ServiceBuilder::service`) يقيّد المبنى كاملًا. وفي `tower` يجري هذا التقييد غير المتزامن عبر تصاريح `Semaphore` دون حجب خيوط نظام التشغيل.

هذا بالضبط ما يحدث في `Axum`: الدالة `Router::layer(...)` لا تلفّ الموجّه (`Router`) من الخارج، بل تنزل وتطبّق الطبقة على **كل مسار على حدة**:

```text
  1) Router::layer(Limit=1) — لكل مسار على حدة!       2) ServiceBuilder::service(router) — للخادم كاملًا!
           [ Router ]                                      [ ConcurrencyLimit = 1 ]  (بوابة واحدة مشتركة)
          /          \                                                │
   [Limit=1]        [Limit=1]                                     [ Router ]
       │                │                                        /          \
   Route /a         Route /b                                Route /a     Route /b
  ==> طلب على /a وطلب على /b يمرّان معًا (2 > 1)!          ==> يمرّ طلب واحد فقط (1) مهما كان المسار!
```

- **في الحالة الأولى (`router.layer(...)`):** يحصل `/a` على بوابة بسعة `1` و`/b` على بوابة منفصلة بسعة `1`، فيمرّ طلبان بالتوازي (`2 > 1`).
- **في الحالة الثانية (على مستوى الخادم كاملًا):** تلفّ **`Router` كاملًا من الخارج** عبر `ServiceBuilder::new().layer(TimeoutLayer::new(...)).layer(BufferLayer::new(...)).layer(ConcurrencyLimitLayer::new(1)).service(router)` لتقييد المسارين معًا بمهلة تشمل الصف، أو عبر `LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer` للإسقاط الفوري برمز `503`:

```rust
// [خارجي: يتطلب axum = "0.8" و tower = "0.5"]
use {axum::{extract::Request, routing::get, Router}, std::time::Duration};
use tower::{
    buffer::BufferLayer, limit::ConcurrencyLimitLayer, timeout::TimeoutLayer, ServiceBuilder,
};
async fn route_a() -> &'static str {
    "a"
}
async fn route_b() -> &'static str {
    "b"
}
fn build_server_wide_app() -> impl tower::Service<Request> {
    let router = Router::new().route("/a", get(route_a)).route("/b", get(route_b));
    ServiceBuilder::new()
        .layer(TimeoutLayer::new(Duration::from_secs(5)))
        .layer(BufferLayer::new(128))
        .layer(ConcurrencyLimitLayer::new(1))
        .service(router)
}
```

تغليف `router` من الخارج عبر `ServiceBuilder::service(router)` يفرض حدّ `ConcurrencyLimitLayer::new(1)` واحدًا على `/a` و`/b` معًا، وتضمن `BufferLayer::new(128)` أن يحسب `TimeoutLayer` زمن الانتظار في الصف والتنفيذ معًا.

ويثبت النموذج المصغّر التالي بـ `std` فقط هذا الفرق بالأرقام عند وصول طلب على `/a` وآخر على `/b` والحد الأقصى `1`:

```rust
#[derive(Clone, Copy)]
struct Gate {
    active: usize,
    max: usize,
}
impl Gate {
    fn enter(&mut self) -> usize {
        if self.active < self.max {
            self.active += 1;
            1
        } else {
            0
        }
    }
}
let mut route_a_gate = Gate { active: 0, max: 1 };
let mut route_b_gate = Gate { active: 0, max: 1 };
let mut server_gate = Gate { active: 0, max: 1 };
let per_route = route_a_gate.enter() + route_b_gate.enter();
let server_wide = server_gate.enter() + server_gate.enter();
println!("per_route={per_route} | server_wide={server_wide}");
// per_route=2 | server_wide=1
```

لأن `route_a_gate` و`route_b_gate` مستقلتان، يسمح كل مسار بطلب متزامن فيتجاوز الخادم سقفه (`per_route=2`)؛ أما `server_gate` المشتركة فتفرض السقف الفعلي (`server_wide=1`) وترفض الطلب الثاني فورًا.

## مثال عملي: طبقة وسيط تجمع تحديد المعدّل والتتبّع وإعادة المحاولة

بدون تنسيق واضح بين تحديد المعدّل والمهل الزمنية وإعادة المحاولة، قد تستهلك الخدمة رصيدها على طلبات منتهية المهلة أو تُعيد محاولة أخطاء دائمة بلا جدوى.

تعمل طبقة الوسيط المجمّعة كموظّف بدّالة ذكي يتحقق أولًا من توفر خط شاغر وميزانية زمنية كافية، ثم يعيد الاتصال تلقائيًا مرة واحدة فقط إذا سمع إشارة «الخط مشغول مؤقتًا». غير أن إعادة المحاولة في الأنظمة الموزّعة يجب أن تُقصر على العمليات المتكافئة (`Idempotent`) مع تراجع أسيّ (`Backoff`). لنطبّق ذلك بـ `std` فقط على شريحتين مستقلتين.

أولًا، **بوابة تحديد المعدّل وفحص المهلة الزمنية** قبل تنفيذ النداء:

```rust
#[derive(Debug, PartialEq, Eq)]
enum GrpcStatus {
    Ok(&'static str),
    ResourceExhausted,
    DeadlineExceeded,
}
fn admit_rpc(tokens: &mut usize, method: &'static str, budget_ms: u64) -> GrpcStatus {
    if *tokens == 0 {
        return GrpcStatus::ResourceExhausted;
    }
    *tokens -= 1;
    if budget_ms < 50 {
        return GrpcStatus::DeadlineExceeded;
    }
    GrpcStatus::Ok(method)
}
let mut tokens = 2;
assert_eq!(admit_rpc(&mut tokens, "/pay", 80), GrpcStatus::Ok("/pay"));
```

فحص رصيد `tokens` قبل الميزانية الزمنية `budget_ms` يمنع إغراق الخدمة عند النفاد (`ResourceExhausted`)، بينما يوقف شرط `budget_ms < 50` أي نداء لن ينتهي قبل انتهاء مهلته (`DeadlineExceeded`).

ثانيًا، **إعادة المحاولة للأخطاء المؤقتة (`Unavailable`) فقط** مع تسجيل أثر كل محاولة في `traces`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum CallRes {
    Ok,
    Unavailable,
}
fn call_with_retry(fail_once: &mut bool, max_retries: usize) -> (CallRes, usize) {
    for traces in 1..=max_retries + 1 {
        if !*fail_once {
            return (CallRes::Ok, traces);
        }
        *fail_once = false;
    }
    (CallRes::Unavailable, max_retries + 1)
}
assert_eq!(call_with_retry(&mut true, 2), (CallRes::Ok, 2));
```

تقييد الحلقة بـ `1..=max_retries + 1` يضمن سقفًا حتميًا لعدد المحاولات حتى لا تتحول الإخفاقات العابرة إلى عاصفة إعادة محاولة؛ وهنا تتعافى المحاولة الثانية وتعيد `(CallRes::Ok, 2)` دون استهلاك الإعادة المتبقية.

> **حزمة عملية:** راجع التنفيذ الإنتاجي الكامل لـ `tonic` و `tower` و `gRPC-Web` في [`examples/level-05-web-db/src/grpc.rs`](../examples/level-05-web-db/src/grpc.rs) و[`examples/level-05-web-db/src/grpc_web.rs`](../examples/level-05-web-db/src/grpc_web.rs) و[`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs).

> **مختبر بداية عملي (`Starter Lab`):** طبّق `backoff_ms` و `retry_idempotent` في [`ex-05-web-db::retry`](../exercises/ex-05-web-db/src/retry.rs) وتأطير `gRPC-Web` في [`ex-05-web-db::grpc_web`](../exercises/ex-05-web-db/src/grpc_web.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.

### خطأ قريب (Near-Miss): تمرير طلب غير قابل للنسخ (`!Clone`) إلى طبقة إعادة المحاولة

لإعادة إرسال طلب فشل مؤقتًا، يجب أن تحتفظ طبقة إعادة المحاولة (`RetryLayer`) بنسخة منه قبل تسليمه للخدمة الداخلية (التي تستهلكه بالملكية). لذلك إذا مرّرت نوع طلب لا يطبّق `Clone`، يوقفك المترجم فورًا:

```rust
// ❌ طلب بدون Clone لا يمكن إعادة محاولته في RetryLayer
struct NonCloneReq(String);
fn retry_once<R: Clone, F: Fn(R) -> bool>(req: R, f: F) -> bool {
    f(req.clone()) || f(req)
}

let _ = retry_once(NonCloneReq("pay".into()), |_| false); // E0277: `NonCloneReq: Clone`
```

**لماذا يفشل؟** لأن إعادة الإرسال تتطلب `Clone`، والأهم من ذلك هندسيًا: لا تُعِد محاولة عمليات **غير متكافئة** (مثل الدفع أو الخصم المالي) دون مفتاح تكافؤ (`Idempotency-Key`).

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوّق منظومة `tonic` + `tower` بين الخدمات الداخلية؟** لأن عقد `.proto` يمنع اختلاف الحقول وقت الترجمة، وترميز `Protobuf` أصغر وأسرع من `JSON`، وتوحيد `tower::Service` يسمح بكتابة طبقة وسيط واحدة وتشغيلها على `Axum` و `tonic` معًا.
- **متى لا يكون `gRPC` الخام كافيًا؟** عندما يتصل **متصفح الويب** مباشرةً بالخدمة؛ لأن واجهات `fetch` في المتصفح لا تكشف تذييلات `HTTP/2` (`grpc-status`)، فتحتاج إما إلى واجهات **نقل الحالة التمثيلية (`REST`)** أو **واجهات الاستعلام (`GraphQL`)**، أو إلى جسر **`gRPC-Web`** المشروح في الملحق أدناه.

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

تمنع `checked_sub(elapsed_ms)?` أي التفاف عددي عند تجاوز الميزانية وتعيد `None` فور نفاد الوقت، ثم يضمن `remaining.min(per_attempt_cap_ms)` ألا تتجاوز مهلة المحاولة الواحدة سقفها المسموح.

</details>

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

نُقلت تفاصيل التحصين العميقة لخدمات `tonic` وطبقات `tower` إلى الدليل الموحّد: [**ملحق التحصين المتقدّم للإنتاج للمستوى 5**](./advanced-hardening.md).

يغطي ذلك القسم ثلاث ركائز إنتاجية متكاملة:
- **الضغط العكسي (`poll_ready`) وتفادي التغليف المزدوج (`Double-Boxing`):** تعريف التغليف المزدوج من المبادئ الأولى (تغليف `Future` بـ `Box::pin` مرتين عبر الطبقة الخارجية والداخلية)، وكيفية استبداله بمستقبلات `enum` ملموسة بصفر تخصيص، مع تحويل أخطاء `BoxError` عبر `HandleErrorLayer`.
- **تأطير `gRPC-Web` وسياسة مشاركة الموارد عبر الأصول (`CORS`):** ترويسة الإطار الخماسية (`0x00` للبيانات و`0x80` للتذييلات) وكشف `Access-Control-Expose-Headers: grpc-status, grpc-message`.
- **حدّ المصادقة وقت الترجمة ومنع كسر التفويض على مستوى الكائن (BOLA — Broken Object Level Authorization):** تمرير `AuthenticatedUser` ذي الحقل الخاص وتوحيد `Code::NotFound` لمنع تعداد المعرّفات؛ راجع `ItemsServer` في [`examples/level-05-web-db/src/grpc.rs`](../examples/level-05-web-db/src/grpc.rs).

### تغليف حدود فك ترميز `gRPC-Web` (`GrpcWebDecodeLimits`)

عندما تترك حقول `GrpcWebDecodeLimits` عامة (`pub`)، يمكن لأي مستدعٍ تجاوز التحقق وتمرير حدود صفرية أو `usize::MAX` عبر قالب الهيكل المباشر، مما يعرّض مفكّك الإطارات لهجوم حجب الخدمة عبر نفاد الذاكرة (`OOM DoS` — Out-of-Memory Denial of Service).

تعمل الحقول الخاصة مع الباني المحقَّق مثل **بوابة فحص أوزان الحقائب في المطار** التي ترفض أي حقيبة بوزن صفري أو لا نهائي قبل صعودها للحزام؛ ويتوقف التشبيه عند التعديلات اللاحقة لأن القيم في Rust تبقى ثابتة للقراءة فقط بعد اجتياز الباني. لاحظ كيف يفرض الباني الثابت `new` هذه الحدود قبل السماح ببناء أي سياسة فك ترميز:

```rust
mod grpc_limits {
    #[derive(Debug, PartialEq, Eq)]
    pub enum DecodeLimitError {
        OutOfBounds,
    }
    pub struct GrpcWebDecodeLimits {
        max_frame: usize,
        max_total: usize,
    }
    pub const fn new(
        max_frame: usize, max_total: usize,
    ) -> Result<GrpcWebDecodeLimits, DecodeLimitError> {
        if max_frame == 0 || max_total == 0 {
            return Err(DecodeLimitError::OutOfBounds);
        }
        if max_frame > 64 << 20 || max_total > 256 << 20 {
            return Err(DecodeLimitError::OutOfBounds);
        }
        Ok(GrpcWebDecodeLimits { max_frame, max_total })
    }
    pub const fn limits(policy: &GrpcWebDecodeLimits) -> (usize, usize) {
        (policy.max_frame, policy.max_total)
    }
}
assert_eq!(grpc_limits::limits(&grpc_limits::new(1024, 4096).unwrap()), (1024, 4096));
assert_eq!(grpc_limits::new(0, 4096).err(), Some(grpc_limits::DecodeLimitError::OutOfBounds));
```

إخفاء الحقلين `max_frame` و`max_total` داخل `mod grpc_limits` يجعل تجاوز التحقق عبر قالب هيكل مباشر خطأ ترجمة (`E0451`)، بينما يرفض `grpc_limits::new` القيم الصفرية أو المتجاوزة للسقف (`64 << 20` و`256 << 20`) دون أي ذعر، وتقرأ `grpc_limits::limits` القيم المحقَّقة بأمان.

راجع التنفيذ المرجعي (`GrpcWebCorsPolicy` وثوابت `GRPC_WEB_DATA_FLAG` و`GRPC_WEB_TRAILER_FLAG` و`MAX_ALLOWED_FRAMES` و`MAX_ALLOWED_FRAME_BYTES` و`MAX_ALLOWED_TOTAL_BYTES`) في [`examples/level-05-web-db/src/grpc_web.rs`](../examples/level-05-web-db/src/grpc_web.rs).

### حدّ المصادقة المغلق (`mod auth`) قبل تمرير الطلب إلى `dispatch`

حتى لا تتمكّن أي شيفرة خارجية من إنشاء `AuthenticatedUser` مزوَّر وتجاوز فحص الترويسة، نُبقي حقله خاصًا داخل وحدة `mod auth` فلا يُبنى إلا عبر `verify_bearer`، ثم نمرّره إلى `dispatch` قبل لمس الخدمة:

```rust
#[derive(Debug, PartialEq, Eq)]
enum DispatchError {
    UnimplementedMethod,
    Unauthenticated,
}
mod auth {
    pub struct AuthenticatedUser(String);
    impl AuthenticatedUser {
        pub fn subject(&self) -> Option<&str> {
            if self.0.is_empty() {
                None
            } else {
                Some(self.0.as_str())
            }
        }
    }
    pub fn verify_bearer(auth_header: Option<&str>) -> Option<AuthenticatedUser> {
        let token = auth_header?.strip_prefix("Bearer ")?;
        (token == "valid-jwt").then(|| AuthenticatedUser("alice".into()))
    }
}
fn dispatch(path: &str, auth_header: Option<&str>, item_id: i64) -> Result<String, DispatchError> {
    if path != "/level05.Items/GetItem" {
        return Err(DispatchError::UnimplementedMethod);
    }
    let user = auth::verify_bearer(auth_header).ok_or(DispatchError::Unauthenticated)?;
    let subject = user.subject().ok_or(DispatchError::Unauthenticated)?;
    Ok(format!("owner={subject} item={item_id}"))
}

assert_eq!(dispatch("/evil/Probe", None, 1), Err(DispatchError::UnimplementedMethod));
assert_eq!(dispatch("/level05.Items/GetItem", None, 1), Err(DispatchError::Unauthenticated));
let response = dispatch("/level05.Items/GetItem", Some("Bearer valid-jwt"), 7).unwrap();
println!("{response}");
// owner=alice item=7
```

دمج حدود الوحدة `mod auth` مع دالة التوجيه `dispatch` يثبت ثابتَين متكاملَين في تدفق واحد: لا يمكن تزوير `AuthenticatedUser` خارج `verify_bearer`، وترفض `dispatch` المسارات المجهولة ثم الطلبات غير المصادَقة قبل تنفيذ الخدمة.

- **خادم `gRPC` المرجعي:** راجع [`examples/level-05-web-db/src/grpc.rs`](../examples/level-05-web-db/src/grpc.rs) (`ItemsServer` و`ItemsClient` و`ItemsService` و`LibsqlItemsService` و`GetItemRequest` و`GetItemResponse` و`GET_ITEM_PATH` و`GrpcStatusErrorLayer` و`ItemsServerFuture` و`ReadyStatusFuture`).
- **مصادقة الرمز الحامل (Bearer) الموحَّدة:** يوحّد [`examples/level-05-web-db/src/bearer_auth.rs`](../examples/level-05-web-db/src/bearer_auth.rs) (`extract_bearer_token` و`AuthenticatedUser` و`BearerAuthError` و`BearerAuthenticator` وثابت `DEFAULT_AUTH_NOW_UNIX`) التحقق بين `Axum` و`tonic`.
- **تأطير gRPC-Web:** ينفّذ [`grpc_web/codec.rs`](../examples/level-05-web-db/src/grpc_web/codec.rs) (`GrpcWebFrame` و`GrpcWebFrameRef` و`GrpcWebFrameIter` و`GrpcWebTrailersRef` و`GrpcWebContentType` و`encode_grpc_web_frames`) التأطير الثنائي، ويتولى [`grpc_web_text.rs`](../examples/level-05-web-db/src/grpc_web_text.rs) (`encode_grpc_web_text_demo` و`decode_grpc_web_text_into`) وضع النص.
---
- ابدأ دائمًا بعقد **`.proto`** واضح أو هياكل **`prost::Message`** متوافقة مع إصدار `tonic` في مشروعك، واحجز أرقام الحقول المحذوفة بـ `reserved`.
- توحّد سمتا **`tower::Service`** و **`tower::Layer<S>`** طبقات الوسيط بين `Axum` و`tonic`؛ اختر **`TimeoutLayer -> BufferLayer -> ConcurrencyLimitLayer`** لتحديد مهلة الصف أو **`LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer`** للإسقاط الفوري برمز `503`، مع تغليف **`Router` كاملًا من الخارج**.
- راجع [دليل التحصين المتقدّم للمستوى 5](./advanced-hardening.md) لتفادي التغليف المزدوج وتأطير `gRPC-Web` وفرض حدّ المصادقة في `ItemsServer` ([`examples/level-05-web-db/src/grpc.rs`](../examples/level-05-web-db/src/grpc.rs)).

**المصادر:** [`docs.rs/tonic`](https://docs.rs/tonic)، [`docs.rs/tonic-web`](https://docs.rs/tonic-web)، [`docs.rs/tower`](https://docs.rs/tower)، [`docs.rs/tower-http`](https://docs.rs/tower-http)، [`docs.rs/axum`](https://docs.rs/axum)، [Protobuf Encoding Spec](https://protobuf.dev/programming-guides/encoding/)، [gRPC-Web Protocol Spec](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md)، [gRPC Status Codes (`tonic::Code`)](https://docs.rs/tonic/latest/tonic/enum.Code.html) | **السابق:** [5.1 واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](01-web-apis-axum-hyper-reqwest.md) | **التالي:** [5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)](01c-graphql-in-rust-and-security.md) | **الدليل:** [دليل المستوى](./README.md)
