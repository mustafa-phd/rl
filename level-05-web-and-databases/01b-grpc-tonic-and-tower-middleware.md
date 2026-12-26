# 5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower::Service` و `Layer`)

تخيّل أن نظامك كبر وأصبح يضمّ خدمتين داخليتين تتحدثان مع بعضهما عشرة آلاف مرة في الثانية: **خدمة الطلبات (`Orders`)** تسأل **خدمة المستخدمين (`Users`)** باستمرار عن بيانات العميل. إذا تواصلتا بنصوص `JSON` فوق `HTTP/1.1`، ستجد نفسك ترسل أسماء الحقول الطويلة مثل `"user_id"` و `"full_name"` عشرات الآلاف من المرات كل ثانية، وتدفع كلفة تحليل النصوص في كل مرة، وتخاطر بتعطّل النظام بصمت إذا غيّر فريق اسم حقل دون إخبار الفريق الآخر.

لحلّ هذه المشكلة وُلدت فكرة **استدعاء الإجراء البعيد (`RPC` — Remote Procedure Call)**: بدل بناء روابط `HTTP` وتفكيك `JSON` يدويًا، تستدعي دالة على خادم آخر كما لو كنت تستدعي دالة عادية داخل برنامجك!

يعتمد بروتوكول **`gRPC`** على ركيزتين تجعلانه مثاليًا للتواصل الداخلي السريع:
- **عقد ثنائي صارم (`Protobuf` / `.proto`):** تكتب ملف عقد واحد يحدّد أسماء الدوال وأنواع مدخلاتها ومخرجاتها، فتُرمَّز الرسائل كبايتات مضغوطة بدل النصوص الطويلة، ويمنع المترجم اختلاف الحقول قبل تشغيل البرنامج أصلًا.
- **النقل فوق `HTTP/2`:** يتيح إرسال مئات الطلبات والتدفقات المتزامنة فوق اتصال `TCP` واحد دون انتظار انتهاء كل طلب قبل بدء التالي.

في لغة Rust، توفّر حزمة **`tonic`** بناء خوادم وعملاء `gRPC` بأسلوب غير متزامن فوق `Tokio`، بينما توفّر حزمة **`tower`** نظام **طبقات الوسيط (`Middleware`)** المشترك (مثل التسجيل، والمهل الزمنية، وحدود التزامن) الذي يعمل بسلاسة على كلٍ من `tonic` و `Axum`.

**خريطة الدرس:** نبدأ فورًا بتشغيل أول خادم وعميل `tonic` حقيقيَين ورؤية الطلب والاستجابة الثنائية، ثم نفكّك كيف يولّد ملف `.proto` و `build.rs` تلك الأنواع تلقائيًا ونتعرّف على أنماط البث الأربعة.

وفي النصف الثاني نبني فهمنا لـ `tower::Service` و `tower::Layer` من المبادئ الأولى عبر طبقة `PrefixLayer` و `ServiceBuilder`، ثم نكشف فخًّا حرجًا بين حدّ التزامن لكل مسار مقابل الخادم كاملًا، ونختم بملحق التحصين المتقدّم للإنتاج.

> **حدود الملكية والترابط المنهجي:** يكمّل هذا الدرس (**5.1ب**) أساسيات `HTTP` و `Axum` في [5.1 واجهات الويب و HTTP](01-web-apis-axum-hyper-reqwest.md) ببناء خدمات `gRPC` وطبقات `tower`، ويعتمد فقط على أساسيات `async`/`await` في Rust (قراءة اختيارية: [4.5 أوقات التشغيل غير المتزامنة (`Tokio`)](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md)).

## أول خادم وعميل `gRPC` يعملان فعليًا بـ `tonic`

**المشكلة:** كيف تتخاطب خدمتان داخليتان عبر الشبكة بدوال مقيّدة بالأنواع ورسائل ثنائية مضغوطة دون بناء روابط `HTTP` أو تحليل نصوص `JSON` يدويًا؟

**التشبيه:** الاتصال عبر `gRPC` يشبه **خط هاتف داخلي مباشر** بين مكتبين في الشركة نفسها: ترفع السماعة وتنطق اسم الدالة ومعاملها مباشرةً بدل كتابة رسالة بريدية طويلة؛ ويتوقف التشبيه لأن `gRPC` يحمل مئات المكالمات المتزامنة فوق اتصال `HTTP/2` واحد وبعقد ثنائي صارم (`Protobuf`). قبل تفصيل ملف العقد `.proto`، لنرَ أولًا كيف يبدو خادم وعميل `tonic` يعملان فعليًا على المنفذ `50051`.

قبل قراءة الشيفرة، تعرّف على القطع الثلاث البسيطة فيها:
- **`prost::Message` (`HelloRequest` و `HelloReply`) وسمة `Greeter`:** في المشروع الحقيقي يولّدها `tonic-build` وتستوردها بـ `tonic::include_proto!("greeter")`؛ ونعرّف هنا شكلها المولَّد مباشرةً ليكون المقتطف مكتفيًا بذاته.
- **`Request<T>` و `Response<T>`:** يغلّفان الرسالة مع ترويساتها (`Metadata`)، وتستخرج القيمة الخام عبر `.into_inner()`.
- **`Status`:** نوع الخطأ القياسي في `gRPC` لحمل رموز الحالة مثل `NotFound` أو `Unavailable`.

```rust
// [خارجي: يتطلب tonic = "0.12" و prost = "0.13" و tokio = { version = "1", features = ["full"] }]
use tonic::{Request, Response, Status};
#[derive(Clone, prost::Message)] struct HelloRequest { #[prost(string, tag = "1")] name: String }
#[derive(Clone, prost::Message)] struct HelloReply { #[prost(string, tag = "1")] message: String }
#[tonic::async_trait]
trait Greeter {
    async fn say_hello(&self, r: Request<HelloRequest>) -> Result<Response<HelloReply>, Status>;
}
struct MyGreeter;
#[tonic::async_trait]
impl Greeter for MyGreeter {
    async fn say_hello(&self, r: Request<HelloRequest>) -> Result<Response<HelloReply>, Status> {
        Ok(Response::new(HelloReply { message: format!("Hello, {}!", r.into_inner().name) }))
    }
}
```

وفي جهة العميل، لا تبني روابط ولا تفكّ `JSON`؛ بل ترسل `HelloRequest` عبر قناة `HTTP/2` وتستقبل `HelloReply` مقيّدًا بالأنواع (وهو ما يولّده غلاف `GreeterClient` داخليًا):

```rust
// [خارجي: يتطلب tonic = "0.12" و prost = "0.13" و tokio = { version = "1", features = ["full"] }]
use tonic::{client::Grpc, codec::ProstCodec, transport::Endpoint, Request};
#[derive(Clone, prost::Message)] struct HelloRequest { #[prost(string, tag = "1")] name: String }
#[derive(Clone, prost::Message)] struct HelloReply { #[prost(string, tag = "1")] message: String }

async fn call_greeter(name: &str) -> Result<HelloReply, Box<dyn std::error::Error>> {
    let channel = Endpoint::from_static("http://127.0.0.1:50051").connect().await?;
    let mut grpc = Grpc::new(channel);
    grpc.ready().await?;
    let path = tonic::codegen::http::uri::PathAndQuery::from_static("/greeter.Greeter/SayHello");
    let req = Request::new(HelloRequest { name: name.into() });
    let resp = grpc.unary(req, path, ProstCodec::<HelloRequest, HelloReply>::default()).await?;
    Ok(resp.into_inner())
}
```

عند تشغيل الخادم ثم استدعاء `call_greeter("Nadia").await?`، يُرمَّز الطلب بـ `Protobuf` فوق `HTTP/2` ويردّ الخادم فورًا:

```text
Request  => HelloRequest { name: "Nadia" }
Response => HelloReply { message: "Hello, Nadia!" }
```

**ما يحدث خطوة خطوة:**
1. يطبّق `MyGreeter` سمة `Greeter` المولَّدة، فيستخرج `name` عبر `r.into_inner().name` ويعيد `HelloReply` داخل `Response::new`.
2. يفتح العميل قناة `HTTP/2` نحو المنفذ `50051` عبر `Endpoint::from_static(...).connect().await?`، ثم يبني منها مقبض `Grpc::new(channel)` ويتأكد من جاهزيته بـ `grpc.ready().await?`.
3. يرسل `grpc.unary` الطلب `HelloRequest` إلى المسار `"/greeter.Greeter/SayHello"` بترميز `ProstCodec`، ويعيد `HelloReply` مقيّدًا بالأنواع بعد فك تغليفه بـ `resp.into_inner()`.

لكن من أين جاءت هياكل `HelloRequest` و `HelloReply` وسمة `Greeter`؟ هنا نفتح الستار عن ملف العقد `.proto` وسكربت البناء `build.rs`.

## 1. عقد الخدمة في ملف `.proto` وتوليد الأنواع بـ `tonic-build`

**المشكلة:** عند تواصل خدمتين مكتوبتين بلغات مختلفة عبر `JSON` الحرّ، يؤدي أي اختلاف بسيط في اسم حقل أو نوعه إلى أعطال صامتة وقت التشغيل لا يكتشفها المترجم.

**التشبيه:** تخيّل **مخططًا هندسيًا مشتركًا** يتسلّمه مصنعان في بلدين مختلفين لصنع قطعتين تتعشقان بدقة مليمترية. في `gRPC`، ملف **`.proto`** هو هذا المخطط المشترك (**`Contract-First`**): يصف الدوال والرسائل مرة واحدة فيتولّد منه كود متطابق لـ Rust أو Go أو Python دون اختلاف في أسماء الحقول.

يتكوّن ملف `.proto` من ثلاث لبنات بسيطة:
- **`service` و `rpc`:** تعرّف اسم الخدمة (`Greeter`) والدوال البعيدة (`SayHello`).
- **`message`:** تعرّف شكل رسالة الطلب (`HelloRequest`) والاستجابة (`HelloReply`).
- **أرقام الحقول (`= 1`, `= 2`...):** لا يرسل `Protobuf` اسم الحقل `"name"` على الشبكة؛ بل يرسل الرقم الصغير `1` متبوعًا بالبايتات، مما يقلّص الحجم ويسرّع التحليل.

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

ولتحويل هذا الملف إلى شيفرة Rust تلقائيًا عند كل `cargo build`، نضع حزمة **`tonic-build`** تحت `[build-dependencies]` ونستدعيها داخل ملف **`build.rs`** في جذر المشروع:

```rust
// [خارجي: ملف build.rs يتطلب tonic-build = "0.12" في build-dependencies]
fn compile_protos() -> Result<(), Box<dyn std::error::Error>> {
    tonic_build::compile_protos("proto/greeter.proto")?;
    Ok(())
}
```

**ما يحدث خطوة خطوة:**
1. يشغّل `Cargo` ملف `build.rs` قبل ترجمة مشروعك، فيقرأ `tonic-build` ملف `proto/greeter.proto`.
2. يولّد في مجلد البناء المؤقت هياكل `HelloRequest`/`HelloReply` وسمة `Greeter` وعميل `GreeterClient`.
3. أي تعديل في حقل داخل `.proto` يوقف الترجمة فورًا إذا لم تحدّث الخادم والعميل معًا.

لكن قوّة `gRPC` لا تتوقف عند طلب واحد ورد واحد؛ فبفضل `HTTP/2` يدعم البث المتواصل في الاتجاهين بسلاسة. لنرَ كيف.

## 2. أنماط `gRPC` الأربعة وقواعد تطور `.proto`

**المشكلة:** كيف ترسل الخدمة تحديثات حية مستمرة أو يستقبل الخادم ملفًا ضخمًا على دفعات دون فتح عشرات اتصالات `HTTP/1.1` متعاقبة أو كسر العملاء القدامى عند تحديث الرسائل؟

**التشبيه:** في `HTTP/1.1` التقليدي، يشبه الاتصال طريقًا ذا مسار واحد: ترسل طلبًا وتنتظر الرد كاملًا قبل إرسال التالي. أما **`HTTP/2`** فيدعم **تعدد التدفقات (`Multiplexing`)** فوق اتصال `TCP` واحد، مما يتيح للعميل أو الخادم إرسال سيل مستمر من الرسائل دون فتح اتصالات جديدة.

بفضل هذه الميزة، يقدّم `gRPC` أربعة أنماط اتصال تُعرَّف ببساطة بإضافة كلمة **`stream`** في ملف `.proto`:

| النمط | توقيع `.proto` | التدفق | الاستخدام العملي |
| --- | --- | --- | --- |
| **Unary** | `rpc GetItem(Req) returns (Res)` | طلب واحد ← استجابة واحدة | أغلب نداءات الاستعلام والتحديث |
| **Server Streaming** | `rpc Watch(Req) returns (stream Event)` | طلب واحد ← تدفق استجابات | بث الأسعار، السجلات الحية، التصدير |
| **Client Streaming** | `rpc Upload(stream Chunk) returns (Summary)` | تدفق طلبات ← استجابة واحدة | رفع ملفات أو قياسات مجمّعة |
| **Bidirectional** | `rpc Chat(stream Msg) returns (stream Msg)` | تدفقان مستقلان متزامنان | المحادثة ومزامنة الحالة اللحظية |

**قاعدة ذهبية لتطور ملف `.proto` بمرور الزمن:** تذكّر أن `Protobuf` يعتمد على **أرقام الحقول** لا أسمائها. لذلك، إذا حذفت حقلًا قديمًا رقمه `4`، لا تُعِد استخدام الرقم `4` لحقل جديد أبدًا ولا تغيّر نوع حقل قائم؛ بل احجز الأرقام المحذوفة بسطر `reserved 4, 9 to 11;` حتى لا يقرأ عميل قديم بايتات الحقل الجديد بنوع خاطئ بصمت.

الآن نصل إلى النصف الثاني والأهم من هذا الدرس: سواء بنيت خادم `Axum` (الدرس 5.1) أو خادم `tonic` (هذا الدرس)، كيف تضيف وظائف مشتركة حول جميع الطلبات — مثل تسجيل زمن الاستجابة، أو فرض مهلة زمنية، أو تحديد عدد الطلبات المتزامنة — دون تكرار الشيفرة داخل كل دالة؟ الجواب في منظومة Rust هو مكتبة **`tower`**.

## 3. ما هي سمة `tower::Service` و `tower::Layer`؟

**المشكلة:** تكرار منطق المهل الزمنية والتسجيل وحدود التزامن داخل كل معالج `Axum` و`tonic` يضاعف الشيفرة ويجعل السياسات الأمنية متفرقة وسهلة النسيان.

**التشبيه:** لفهم `tower` من المبادئ الأولى، تخيّل **طبقات البصلة المتداخلة (`Concentric Layers`)**: في المركز تمامًا تقع دالتك الأساسية التي تعالج الطلب (مثل `SayHello` أو مسار `Axum`). وحول هذا المركز تلفّ طبقات حماية ومراقبة واحدة فوق الأخرى:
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

ثانيًا **`tower::Layer<S>` (المصنع / القالب)**: هيكل يحمل الإعدادات فقط (مثل المهلة أو البادئة) ويلفّ خدمة داخلية `S` داخل خدمة غلاف جديدة:

```rust
// [خارجي: التعريف الحقيقي لسمة tower::Layer]
pub trait Layer<S> {
    type Service;

    fn layer(&self, inner: S) -> Self::Service;
}
```

**ما يحدث خطوة خطوة:**
1. لا يذكر أي من `Service` أو `Layer` اسم `Axum` ولا `tonic`؛ فالتجريد يعمل على أي طلب واستجابة.
2. تستدعي البنية التحتية `poll_ready` أولًا لضمان وجود سعة (الضغط العكسي)، ثم تمرّر الطلب إلى `call`.
3. تتيح `Layer::layer(inner)` كتابة طبقة وسيط واحدة وتشغيلها فورًا على `Axum` و `tonic` معًا.

## 4. بناء طبقة وسيط إنتاجية: `PrefixLayer` بالتحقق المسبق والفشل المغلق

**المشكلة:** إذا أضافت طبقة وسيط بادئة مسار دون التحقق من محارف التحكم أو مقاطع `..` أو صحة المسار الوارد، فقد تفتح ثغرة اجتياز مسار أو تُمرّر طلبًا معطوبًا إلى الخدمة الداخلية.

**التشبيه:** تخيّل **مفتّش تذاكر عند بوابة المطار** يفحص صلاحية رقم البوابة قبل فتح الصالة، ثم يرفض أي تذكرة معطوبة عند الباب دون إفساد سجل المسافرين. بالمثل، عندما تضيف طبقة **`PrefixLayer`** بادئة مثل `"/api/v1"` أمام كل مسار وارد (`"/hello?lang=rust"` ← `"/api/v1/hello?lang=rust"`), نبنيها على خطوتين واضحتين: **التحقق المسبق عند الإقلاع** أولًا، ثم **إعادة كتابة المسار بفشل مغلق**.

### 4.1 التحقق من البادئة وتطبيعها عند الإقلاع (`PrefixLayer::try_new`)

قبل استقبال أي طلب من الشبكة، نطبّق **التحقق المسبق عند الإقلاع (`Startup Validation`)**: نرفض أي بايت تحكم أو مسافة أو `?` أو `#` أو `\`، ونرفض أي مقطع **`..`** يمنع ثغرة **اجتياز المسار (`Path Traversal`)**:

```rust
#[derive(Debug, PartialEq, Eq)]
enum PrefixError { InvalidByte, ParentDirSegment }

fn validate_raw_prefix(raw: &str) -> Result<(), PrefixError> {
    let bad = |b: u8| b.is_ascii_control() || matches!(b, b' ' | b'?' | b'#' | b'\\');
    if raw.bytes().any(bad) { return Err(PrefixError::InvalidByte); }
    if raw.split('/').any(|seg| seg == "..") { return Err(PrefixError::ParentDirSegment); }
    Ok(())
}

println!("traversal={:?}", validate_raw_prefix("/api/../admin"));
// traversal=Err(ParentDirSegment)
println!("query={:?}", validate_raw_prefix("/api?debug=1"));
// query=Err(InvalidByte)
```

بعد اجتياز الفحص، نطبّع البادئة داخل **`PrefixLayer::try_new`** بإزالة الشرطات الزائدة في النهاية وضمان البداية بـ `/`:

```rust
#[derive(Debug, PartialEq, Eq)]
struct PrefixLayer { prefix: String }

impl PrefixLayer {
    fn try_new(raw: &str) -> Result<Self, &'static str> {
        if raw.split('/').any(|s| s == "..") { return Err("traversal"); }
        let trimmed = raw.trim_end_matches('/');
        let prefix = if trimmed.is_empty() { String::new() }
            else if trimmed.starts_with('/') { trimmed.into() }
            else { format!("/{trimmed}") };
        Ok(Self { prefix })
    }
}
println!("ok={:?}", PrefixLayer::try_new("/api/v1/").map(|l| l.prefix));
// ok=Ok("/api/v1")
```

**ما يحدث خطوة خطوة:**
1. تفحص `validate_raw_prefix` كل بايت عبر `is_ascii_control()` و`matches!` لرفض محارف التحكم و`?` و`#` و`\` بخطأ `PrefixError::InvalidByte`.
2. تقطّع `raw.split('/')` المسار للتحقق من غياب مقطع `..` وإلا تُعيد `PrefixError::ParentDirSegment` قبل إقلاع الخادم أصلًا.
3. تُزيل `PrefixLayer::try_new` الشرطات الطرفية عبر `trim_end_matches('/')` وتضمن البداية بـ `/` لتوحيد `"/api/v1/"` إلى `"/api/v1"` بلا تكرار `//`.

### 4.2 إعادة كتابة المسار بفشل مغلق (`Fail-Closed`) دون إفساد الطلب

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

وعند نقل هذا التحقق من الدالة المساعدة `rewrite_path` (التي تُعيد `Option<String>` مع `None` للمسار الفاسد) إلى خدمة الغلاف `PrefixService::handle`، تُعيد الخدمة نوعًا صريحًا `Result<String, u16>` فترفض الطلب الفاسد فورًا بـ `Err(400)` (رمز `400 Bad Request`) دون استدعاء الخدمة الداخلية إطلاقًا:

```rust
struct PrefixService { prefix: &'static str, inner_calls: usize }

impl PrefixService {
    fn handle(&mut self, uri: &str) -> Result<String, u16> {
        if !uri.starts_with('/') { return Err(400); }
        self.inner_calls += 1;
        Ok(format!("{}{uri}", self.prefix))
    }
}

let mut svc = PrefixService { prefix: "/api/v1", inner_calls: 0 };
println!("valid={:?}", svc.handle("/hello?lang=rust"));
// valid=Ok("/api/v1/hello?lang=rust")
println!("bad={:?} calls={}", svc.handle("example.com:443"), svc.inner_calls);
// bad=Err(400) calls=1
```

**ما يحدث خطوة خطوة:**
1. ترفض `rewrite_path` أي مسار لا يبدأ بـ `/` عبر `starts_with('/')` فتعيد `None` فورًا لطلب مثل `"example.com:443"`.
2. للمسار الصالح، تحجز `String::with_capacity(prefix.len() + uri.len())` سعة واحدة وتدمج البادئة مع إبقاء الاستعلام `?lang=rust`.
3. في `PrefixService::handle`، يُرفَض الطلب غير الصالح بـ `Err(400)` قبل زيادة `self.inner_calls`، فيبقى `calls=1` ولا تُستدعى الخدمة الداخلية للطلب الفاسد.

### 4.3 كيف يعمل `PrefixLayer` فعليًا مع `Axum` و `tower`؟

في التطبيق الإنتاجي داخل [`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs)، تحقّق `PrefixLayer::try_new("/api/v1")?` البادئة وتخزّنها في `Arc<str>` واحدة مشتركة. ويفحص `PrefixService` طول المسار الجديد عبر `checked_add` وسقف **`MAX_REWRITTEN_URI_LEN`** (`8 KiB`) قبل الحجز القابل للفشل بـ `Vec::try_reserve_exact` والتحويل إلى `Bytes` دون `Box::pin`، فيردّ بـ `400 Bad Request` بصفر تخصيص عند تجاوز السقف.

الآن بعد أن بنينا طبقة وسيط حقيقية، ماذا لو أردنا لفّ الخدمة بثلاث أو أربع طبقات معًا بترتيب مقروء؟ هنا يأتي دور `ServiceBuilder`.

## 5. تركيب الطبقات بـ `tower::ServiceBuilder`

**المشكلة:** إذا لففت ثلاث طبقات وسيط يدويًا (`LayerA.layer(LayerB.layer(LayerC.layer(svc)))`) انعكس الترتيب البصري عن مسار الطلب وصعب تتبّع أي طبقة تنفّذ أولًا؛ لذلك توفّر `tower` أداة **`ServiceBuilder`** لكتابة الطبقات **من الأعلى إلى الأسفل** بترتيب مرور الطلب نفسه.

**التشبيه:** فكّر في `ServiceBuilder` كـ **نقاط التفتيش المتتابعة في المطار**: يمرّ المسافر بالتسجيل أولًا، ثم بوابة العدد الأقصى، ثم الفحص الموقّت. *(حدود التشبيه: على عكس نقاط التفتيش أحادية الاتجاه، تعود الاستجابة عبر الطبقات نفسها بالاتجاه المعاكس لتسجيل زمن التنفيذ أو تحويل الأخطاء).*

```rust
// [خارجي: يتطلب tonic = "0.12" و tower = "0.5" و tower-http]
use std::{convert::Infallible, net::SocketAddr, time::Duration};
use tonic::{body::BoxBody, codegen::http, server::NamedService, transport::{Error, Server}};
use tower::{limit::ConcurrencyLimitLayer, Service, ServiceBuilder};
async fn serve_grpc<S>(addr: SocketAddr, svc: S) -> Result<(), Error> where
    S: NamedService + Clone + Send + 'static
        + Service<http::Request<BoxBody>, Response = http::Response<BoxBody>, Error = Infallible>,
    S::Future: Send + 'static,
{
    let layers = ServiceBuilder::new()
        .layer(tower_http::trace::TraceLayer::new_for_grpc())
        .layer(ConcurrencyLimitLayer::new(64));
    Server::builder().timeout(Duration::from_secs(3))
        .layer(layers).add_service(svc).serve(addr).await
}
```

**ما يحدث خطوة خطوة:**
1. يرى `TraceLayer` كل طلب أولًا وآخر من يرى الرد، فيسجّل حتى الطلبات المرفوضة أو المنتهية مهلتها.
2. يفرض `ConcurrencyLimitLayer::new(64)` سقفًا للتزامن قبل أن يبدأ مؤقّت `timeout` البالغ `3` ثوانٍ.
3. يمرّر `Server::builder().layer(layers)` الطبقة الموحّدة حول خدمة `gRPC` كاملة.

الآن وقد فهمنا كيف تلفّ الطبقاتُ الخدماتِ، هناك فخّ معماري شهير في `Axum` يقع فيه حتى المبرمجون ذوو الخبرة عند استخدام `ConcurrencyLimitLayer` — ولن تنساه أبدًا بمجرد أن ترى الرسمة التالية.

## 6. فخ حرج في `Axum`: حدّ التزامن لكل مسار مقابل الخادم كاملًا

**المشكلة:** استدعاء `router.layer(ConcurrencyLimitLayer::new(1))` في `Axum` يطبّق الحدّ على كل مسار على حدة، فيسمح بمرور طلبين متزامنين على `/a` و`/b` معًا متجاوزًا سقف الخادم!

**التشبيه:** تخيّل **متحفًا له قاعتان (`/a` و `/b`)** وتريد السماح لزائر واحد فقط بدخول المتحف بأكمله في اللحظة نفسها: وضع حارس بسعة `1` على باب كل قاعة (`Router::layer`) يسمح بدخول زائرين معًا، بينما وضع حارس واحد على البوابة الرئيسية (`ServiceBuilder::service`) يقيّد المبنى كاملًا؛ ويتوقف التشبيه لأن `tower` يعالج الطلبات غير المتزامنة عبر تصاريح `Semaphore` دون حجب خيوط نظام التشغيل.

هذا بالضبط ما يحدث في `Axum`: الدالة `Router::layer(...)` لا تلفّ الـ `Router` من الخارج، بل تنزل وتطبّق الطبقة على **كل مسار على حدة**:

```text
  1) Router::layer(Limit=1) — لكل مسار على حدة!       2) ServiceBuilder::service(router) — للخادم كاملًا!
           [ Router ]                                      [ ConcurrencyLimit = 1 ]  (بوابة واحدة مشتركة)
          /          \                                                │
   [Limit=1]        [Limit=1]                                     [ Router ]
       │                │                                        /          \
   Route /a         Route /b                                Route /a     Route /b
  ==> طلب على /a وطلب على /b يمرّان معًا (2 > 1)!          ==> يمرّ طلب واحد فقط (1) مهما كان المسار!
```

- **في الحالة الأولى (`router.layer(...)`):** يحصل `/a` على بوابة بسعة `1` و `/b` على بوابة منفصلة بسعة `1`، فيمرّ طلبان بالتوازي (`2 > 1`).
- **في الحالة الثانية (على مستوى الخادم كاملًا):** تلفّ **`Router` كاملًا من الخارج** عبر `ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(1)).service(router)` وتمرّره إلى `axum::serve` عبر `ServiceExt::<Request>::into_make_service(app)`:

```rust
// [خارجي: يتطلب axum = "0.8" و tower = "0.5"]
use axum::{extract::Request, routing::get, Router};
use tower::{limit::ConcurrencyLimitLayer, ServiceBuilder};

async fn route_a() -> &'static str { "a" }
async fn route_b() -> &'static str { "b" }

fn build_server_wide_app() -> impl tower::Service<Request> {
    let router = Router::new().route("/a", get(route_a)).route("/b", get(route_b));
    // ✅ تغليف الـ Router كاملًا من الخارج: حدّ التزامن = 1 يشمل /a و /b معًا!
    ServiceBuilder::new()
        .layer(ConcurrencyLimitLayer::new(1))
        .service(router)
}
```

ويثبت النموذج المصغّر التالي بـ `std` فقط هذا الفرق بالأرقام عند وصول طلب على `/a` وآخر على `/b` والحد الأقصى `1`:

```rust
struct Gate { active: usize, max: usize }
impl Gate {
    fn try_enter(&mut self) -> bool {
        if self.active >= self.max { return false; }
        self.active += 1;
        true
    }
}

let (mut ga, mut gb) = (Gate { active: 0, max: 1 }, Gate { active: 0, max: 1 });
let per_route = usize::from(ga.try_enter()) + usize::from(gb.try_enter());
let mut server = Gate { active: 0, max: 1 };
let server_wide = usize::from(server.try_enter()) + usize::from(server.try_enter());
println!("per_route={per_route} | server_wide={server_wide}");
// per_route=2 | server_wide=1
```

**ما يحدث خطوة خطوة:**
1. تلفّ `build_server_wide_app` كامل `router` من الخارج عبر `ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(1)).service(router)` ليخضع `/a` و`/b` لبوابة واحدة.
2. في محاكاة `Gate::try_enter`، تنجح البوابتان المنفصلتان `ga` و`gb` معًا فيسجّل `per_route=2` رغم أن `max=1`.
3. أما البوابة المشتركة `server` فتسمح بدخول الطلب الأول وترفض الثاني فورًا (`server_wide=1`).

## مثال عملي: طبقة وسيط تجمع تحديد المعدّل والتتبّع وإعادة المحاولة

**المشكلة:** بدون تنسيق واضح بين تحديد المعدّل والمهل الزمنية وإعادة المحاولة، قد تستهلك الخدمة رصيدها على طلبات منتهية المهلة أو تُعيد محاولة أخطاء دائمة بلا جدوى.

**التشبيه:** طبقة الوسيط المجمّعة تشبه **موظّف بدّالة ذكي** يتحقق أولًا من توفر خط شاغر وميزانية زمنية كافية، ثم يعيد الاتصال تلقائيًا مرة واحدة فقط إذا سمع إشارة «الخط مشغول مؤقتًا»؛ ويتوقف التشبيه لأن إعادة المحاولة في الأنظمة الموزّعة يجب أن تُقصر على العمليات المتكافئة (`Idempotent`) مع تراجع أسيّ (`Backoff`). لنطبّق ذلك بـ `std` فقط على شريحتين مستقلتين.

أولًا، **بوابة تحديد المعدّل وفحص المهلة الزمنية** قبل تنفيذ النداء:

```rust
#[derive(Debug, PartialEq, Eq)]
enum GrpcStatus { Ok(&'static str), ResourceExhausted, DeadlineExceeded }
fn admit_rpc(tokens: &mut usize, method: &'static str, budget_ms: u64) -> GrpcStatus {
    if *tokens == 0 { return GrpcStatus::ResourceExhausted; }
    *tokens -= 1;
    if budget_ms < 50 { GrpcStatus::DeadlineExceeded } else { GrpcStatus::Ok(method) }
}
let mut tokens = 2;
assert_eq!(admit_rpc(&mut tokens, "users.Get", 100), GrpcStatus::Ok("users.Get"));
println!("low_budget={:?}", admit_rpc(&mut tokens, "users.Get", 10));
// low_budget=DeadlineExceeded
println!("exhausted={:?}", admit_rpc(&mut tokens, "users.Get", 100));
// exhausted=ResourceExhausted
```

ثانيًا، **إعادة المحاولة للأخطاء المؤقتة (`Unavailable`) فقط** مع تسجيل أثر كل محاولة في `traces`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum CallRes { Ok, Unavailable }
fn call_with_retry(fail_once: &mut bool, max_retries: usize) -> (CallRes, usize) {
    let mut traces = 0;
    for _ in 0..=max_retries {
        traces += 1;
        if !*fail_once { return (CallRes::Ok, traces); }
        *fail_once = false;
    }
    (CallRes::Unavailable, traces)
}
let mut transient = true;
println!("retry={:?}", call_with_retry(&mut transient, 1));
// retry=(Ok, 2)
```

**ما يحدث خطوة خطوة:**
1. تفحص `admit_rpc` رصيد `tokens` أولًا فتعيد `GrpcStatus::ResourceExhausted` عند النفاد، وإلا تخصم رصيدًا واحدًا وتتحقق أن `budget_ms >= 50` وإلا تعيد `GrpcStatus::DeadlineExceeded`.
2. في الشريحة الثانية، تكرّر `call_with_retry` المحاولة حتى `max_retries` وتزيد عدّاد التتبّع `traces` في كل مرة.
3. تفشل المحاولة الأولى لأن `*fail_once` صائبة فتقلبها إلى `false`، ثم تنجح المحاولة الثانية وتُعيد `(CallRes::Ok, 2)`.

> **حزمة عملية:** راجع التنفيذ الإنتاجي الكامل لـ `tonic` و `tower` و `gRPC-Web` في [`examples/level-05-web-db/src/grpc.rs`](../examples/level-05-web-db/src/grpc.rs) و[`examples/level-05-web-db/src/grpc_web.rs`](../examples/level-05-web-db/src/grpc_web.rs) و[`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs).

> **مختبر بداية عملي (`Starter Lab`):** طبّق `backoff_ms` و `retry_idempotent` في [`ex-05-web-db::retry`](../exercises/ex-05-web-db/src/retry.rs) وتأطير `gRPC-Web` في [`ex-05-web-db::grpc_web`](../exercises/ex-05-web-db/src/grpc_web.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.

### خطأ قريب (Near-Miss): تمرير طلب غير قابل للنسخ (`!Clone`) إلى طبقة إعادة المحاولة

لإعادة إرسال طلب فشل مؤقتًا، يجب أن تحتفظ طبقة إعادة المحاولة (`RetryLayer`) بنسخة منه قبل تسليمه للخدمة الداخلية (التي تستهلكه بالملكية). لذلك إذا مرّرت نوع طلب لا يطبّق `Clone`، يوقفك المترجم فورًا:

```rust
struct NonCloneReq(String); // ❌ طلب بدون Clone لا يمكن إعادة محاولته في RetryLayer
fn retry_once<R: Clone, F: Fn(R) -> bool>(req: R, f: F) -> bool {
    f(req.clone()) || f(req)
}

let _ = retry_once(NonCloneReq("pay".into()), |_| false); // E0277: `NonCloneReq: Clone`
```

**لماذا يفشل؟** لأن إعادة الإرسال تتطلب `Clone`، والأهم من ذلك هندسيًا: لا تُعِد محاولة عمليات **غير متكافئة** (مثل الدفع أو الخصم المالي) دون مفتاح تكافؤ (`Idempotency-Key`).

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوّق منظومة `tonic` + `tower` بين الخدمات الداخلية؟** لأن عقد `.proto` يمنع اختلاف الحقول وقت الترجمة، وترميز `Protobuf` أصغر وأسرع من `JSON`، وتوحيد `tower::Service` يسمح بكتابة طبقة وسيط واحدة وتشغيلها على `Axum` و `tonic` معًا.
- **متى لا يكون `gRPC` الخام كافيًا؟** عندما يتصل **متصفح الويب** مباشرةً بالخدمة؛ لأن واجهات `fetch` في المتصفح لا تكشف تذييلات `HTTP/2` (`grpc-status`)، فتحتاج إما إلى واجهات **نقل الحالة التمثيلية (`REST`)** أو **`GraphQL`**، أو إلى جسر **`gRPC-Web`** المشروح في الملحق أدناه.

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

بعد أن أتقنت بناء خدمات `tonic` وطبقات `tower`، يتناول هذا الملحق التفاصيل العميقة التي ستحتاجها عند كتابة طبقة `tower` غير متزامنة مخصّصة، أو ربط خادم `gRPC` بمتصفح ويب عبر `gRPC-Web`، أو توحيد المصادقة ومنع **ثغرة تفويض الكائنات المكسور (`BOLA` — Broken Object Level Authorization)** في الإنتاج.

### أ) الضغط العكسي (`poll_ready`)، تفادي التغليف المزدوج (`Double-Boxing`)، و `HandleErrorLayer`

لماذا تفصل `tower::Service` بين `poll_ready` و `call`؟ تخيّل خدمة تتصل بقاعدة بيانات ممتلئة: بدل أن تستقبل الطلب وتحجز له ذاكرة ثم ترميه في طابور طويل، تقول `poll_ready` للمتصل أولًا: «انتظر (`Poll::Pending`)، لستُ جاهزة بعد». هذا هو **الضغط العكسي (`Backpressure`)** الذي يمنع اختناق الذاكرة.

عند كتابة خادم `tower::Service` يدويًا فوق `tonic`، يقع كثير من المطورين في فخّين مكلفين في الأداء والأمان:
- **التغليف المزدوج (`Double-Boxing`):** إذا غلّفت `ItemsServer::call` الاستدعاء بـ `Box::pin(...)` ثم غلّفت الخدمة الأحادية الداخلية (`GetItemUnarySvc::call`) النداء بـ `Box::pin(...)` ثانيةً مع استنساخ ثانٍ لـ `Arc`، فأنت تدفع تخصيصين على الكومة وزيادتين ذريّتين لعدّاد المراجع في كل طلب أحادي دون فائدة.
- **عكس المسار غير الموثوق (`Untrusted Path Reflection`):** إذا رفضت المسار المجهول بـ `format!("unknown gRPC path: {path}")` داخل `Box::pin`، فأي مهاجم يرسل مسارات عشوائية طويلة يجبر الخادم على تخصيص `String` وصندوق `Box` لكل طلب مرفوض ويعكس مدخلاته في رسالة الخطأ.

**الحل الجذري في [`examples/level-05-web-db/src/grpc.rs`](../examples/level-05-web-db/src/grpc.rs) و[`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs):** نستبدل المستقبل المعبّأ عشوائيًا (`Pin<Box<dyn Future>>`) بمستقبلات ملموسة خالية من `Box::pin` ومُدقَّقة بميزانية تخصيص عبر `rl-alloc-counter` في [`tests/allocation_budgets.rs`](../examples/level-05-web-db/tests/allocation_budgets.rs):
- **`ItemsServerFuture`:** مسار `Ready` بصفر تخصيص لرفض المسارات المجهولة والمصادقة الفاشلة برسائل ساكنة، ومسار `Unary` بصندوق واحد فقط دون تغليف مزدوج.
- **`GrpcStatusErrorFuture<F>`:** يستبدل `Pin<Box<dyn Future>>` في `GrpcStatusError::call` بمستقبل ملموس يطوي أخطاء `poll_ready` وأخطاء الخدمة الداخلية إلى `tonic::Status` بصفر تخصيص على الكومة (`AllocDelta::ZERO`) مع الحفاظ على `#![forbid(unsafe_code)]`.
- **الحجز المحدود القابل للفشل في `PrefixService::call`:** يحسب طول `PathAndQuery` عبر `checked_add` ويتحقّق من سقف **`MAX_REWRITTEN_URI_LEN`** (`8 KiB`) قبل حجز مخزن واحد عبر `Vec::try_reserve_exact` وتحويله بـ `PathAndQuery::from_maybe_shared` (`<= 1` تخصيص للمسار الصالح)، ويردّ بـ `PrefixFuture` الملموس (`400 Bad Request`) بصفر تخصيص عند الفشل أو تجاوز السقف.

أما عند تركيب الطبقات القابلة للفشل (`TimeoutLayer` و `LoadShedLayer`)، فتوحّد `tower` أخطاءها في **`BoxError`** (`Box<dyn Error + Send + Sync + 'static>`) كي تفحصها بـ `err.is::<T>()`، ثم تحوّلها إلى استجابات لا تفشل (`Error = Infallible`) عبر `HandleErrorLayer` في `Axum` أو `GrpcStatusErrorLayer` في `tonic` (مع تغليف `.rate_limit(...)` بـ `.buffer(1024)` لأن محدّد المعدّل لا يطبّق `Clone`).

يُظهر الخطأ القريب التالي لماذا يرفض المترجم تركيب خدمة قابلة للفشل على موجّه يشترط `Error = Infallible` (`E0271`):

```rust
use std::convert::Infallible;
trait Svc { type Error; }
struct TimeoutSvc;
impl Svc for TimeoutSvc { type Error = &'static str; }

fn mount_on_router<S: Svc<Error = Infallible>>(_svc: S) {}

// ❌ تركيب TimeoutLayer/LoadShedLayer على Router دون تحويل الخطأ بـ HandleErrorLayer
mount_on_router(TimeoutSvc); // E0271: `<TimeoutSvc as Svc>::Error` != `Infallible`
```

**شرح خطوةً بخطوة:**
1. يطبّق `TimeoutSvc` سمة `Svc` بنوع خطأ قابل للوقوع (`type Error = &'static str`).
2. تشترط `mount_on_router` القيد `S: Svc<Error = Infallible>` لضمان أن أي خطأ قد تحوّل مسبقًا إلى استجابة صالحة.
3. يرفض المترجم تمرير `TimeoutSvc` مباشرةً بخطأ عدم تطابق النوع المرتبط `E0271`، وهو ما تعالجه `HandleErrorLayer` أو `GrpcStatusErrorLayer`.

### ب) صيغة النقل لـ `Protobuf` وبروتوكول `gRPC-Web` وسياسة `CORS`

على المستوى السلكي، لا يرسل `Protobuf` أسماء الحقول بل وسمًا مضغوطًا (`tag = (field_number << 3) | wire_type`) يتبعه ترميز **`Varint`** للأعداد (يخزّن الأرقام الصغيرة في بايت واحد: 7 بتات للبيانات والبت الأعلى `0x80` كإشارة للاستمرار).

ولأن متصفحات الويب لا تكشف تذييلات `HTTP/2` (`grpc-status`) لـ JavaScript، يضع **`gRPC-Web`** (`tonic-web`) الرسائل والتذييلات داخل جسم الرد نفسه بترويسة من 5 بايتات `[1-byte flag][4-byte big-endian length][payload]`:

- **`0x00` لإطارات البيانات** (صفر أو أكثر) يليها **`0x80` لإطار التذييلات الختامي** (واحد على الأكثر في النهاية فقط، مع رفض أي `\r` أو `\n` داخل القيم ضد حقن التذييلات، وفرض حدود `max_frame_bytes` و `max_frames` و `max_total_bytes`).
- **سياسة مشاركة الموارد عبر الأصول (`CORS` — Cross-Origin Resource Sharing) الإلزامية:** اسمح بطريقة `POST` والترويسات `x-grpc-web, content-type, grpc-timeout`، واكشف `Access-Control-Expose-Headers: grpc-status, grpc-message` وإلا سيحجب المتصفح قراءة رموز أخطاء `gRPC`.
  - للتحقق الصارم من أصول `CORS` وتأطير `gRPC-Web` راجع [`examples/authority-primitives/`](../examples/authority-primitives/) و [`examples/level-05-web-db/src/grpc_web.rs`](../examples/level-05-web-db/src/grpc_web.rs) (حيث يقبل `GrpcWebCorsPolicy::try_new` تعداد `CorsCredentialsMode` الصريح مع شرائح مستعارة `&[&str]` لرفض السياسة غير الآمنة قبل أي حجز ذاكرة) والمختبر في [`exercises/ex-05-web-db/src/grpc_web.rs`](../exercises/ex-05-web-db/src/grpc_web.rs).
- **أخطاء ما قبل المصادقة بصفر تخصيص والترميز ثنائي المرور (`encode_grpc_web_frames`):** يطبّق [`GrpcWebError`](../examples/level-05-web-db/src/grpc_web.rs) سمة `Copy` ويخزّن الملصقات في **`InlineLabel`** على المكدس لمنع **حجب الخدمة (DoS — Denial of Service)** عبر تضخيم الذاكرة. وتتحقّق `encode_grpc_web_frames` أولًا من ترتيب التذييلات وصحتها وسقف `u32` عبر `checked_add` قبل `Vec::try_reserve_exact`، فترفض الفاسد بصفر تخصيص وتُبقي الترميز الصالح عند تخصيص واحد.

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

**شرح خطوةً بخطوة:**
1. تكتب `encode_grpc_web_frame` بايت العلم (`0x00` للبيانات أو `0x80` للتذييلات) متبوعًا بطول الحمولة بأربعة بايتات `big-endian` ثم البايتات الخام.
2. يُدمج إطار البيانات (8 بايتات) مع إطار التذييل الختامي (21 بايتًا) في دفق واحد بطول `29` بايتًا.
3. يتحقق `assert_eq!` من موقعي العلمين عند الفهرسين `0` و`8` قبل الطباعة.

### ج) حدّ المصادقة وقت الترجمة في `ItemsServer` وتكافؤ عزل الملكية (`BOLA`)

عندما تشترك واجهة `Axum` وخدمة `tonic` في قاعدة البيانات نفسها، لا يكفي أن يستدعي كل معالج `gRPC` محقّق `BearerAuthenticator` يدويًا «بالاتفاق العُرفي»؛ لأن أي تنفيذ جديد لسمة الخدمة (أو خدمة اختبارية) قد ينسى فحص الرمز فينجح الترجمة وتنفتح ثغرة تجاوز مصادقة أو `BOLA` بصمت.

قارن بين النهجين:
- **المصادقة العُرفية داخل الخدمة:** تقبل `ItemsService::get_item` طلبًا خامًا فقط؛ فيبقى التحقق مسؤولية كل مطوّر يضيف تنفيذًا جديدًا، ويتكرر حقل `BearerAuthenticator` داخل طبقة البيانات (`LibsqlItemsService`).
- **حدّ المصادقة المملوك للخادم (`ItemsServer`):** يشترط `ItemsServer::new(inner, auth)` محقّق `Arc<BearerAuthenticator>` صراحةً، ويتحقق من ترويسة `"authorization"` داخل `ItemsServer::call` **قبل** فك ترميز الرسالة أو استدعاء منطق الخدمة، ثم يمرّر **`user: AuthenticatedUser`** إلى `ItemsService::get_item(&self, user, request)`.
  - **حماية وقت الترجمة:** لأن الحقل الداخلي لـ `AuthenticatedUser` خاص داخل [`bearer_auth.rs`](../examples/level-05-web-db/src/bearer_auth.rs)، يستحيل تزويره أو تشغيل معالج `gRPC` غير مصادق عليه — تمامًا كمستخرج `FromRequestParts` في `Axum`.

يوضّح النموذج التالي كيف يفرض حدّ الخادم توثيق الهوية ورفض المسار المجهول برسالة ساكنة قبل لمس الخدمة الداخلية:

أولًا، نُنشئ وحدة `auth_boundary` التي تُبقي حقل `AuthenticatedUser` خاصًا فلا يبنيه إلا محقّق `verify_bearer`:

```rust
mod auth_boundary {
    pub struct AuthenticatedUser(String);
    impl AuthenticatedUser {
        pub fn subject(&self) -> &str {
            &self.0
        }
    }
    pub fn verify_bearer(hdr: Option<&str>) -> Option<AuthenticatedUser> {
        let token = hdr?.strip_prefix("Bearer ")?;
        (token == "valid-jwt").then(|| AuthenticatedUser("alice".into()))
    }
}

assert!(auth_boundary::verify_bearer(None).is_none());
assert_eq!(auth_boundary::verify_bearer(Some("Bearer valid-jwt")).unwrap().subject(), "alice");
```

**شرح خطوةً بخطوة:**
1. يمنع الحقل الخاص داخل `AuthenticatedUser(String)` أي شيفرة خارج الوحدة من تزوير هوية مستخدم دون المرور بـ `verify_bearer`.
2. تتحقق `verify_bearer` من بادئة `"Bearer "` ومطابقة الرمز قبل إصدار قيمة الهوية الموثَّقة.
3. يثبت الاختباران رفض الترويسة الغائبة وقبول الرمز الصالح لصالح `"alice"`.

ثانيًا، نربط حدّ المصادقة بعقد الخدمة `ItemsSvc` بحيث تفحص `dispatch` المسار والمصادقة قبل لمس الخدمة الداخلية:

```rust
struct AuthenticatedUser(&'static str);

trait ItemsSvc {
    fn get_item(&self, user: AuthenticatedUser, id: i64) -> String;
}
struct StaticItems;
impl ItemsSvc for StaticItems {
    fn get_item(&self, user: AuthenticatedUser, id: i64) -> String {
        format!("owner={} item={id}", user.0)
    }
}

fn dispatch<T: ItemsSvc>(
    svc: &T, path: &str, auth: Option<&str>, id: i64,
) -> Result<String, &'static str> {
    if path != "/level05.Items/GetItem" { return Err("unimplemented gRPC method"); }
    let user = (auth == Some("Bearer valid-jwt"))
        .then_some(AuthenticatedUser("alice"))
        .ok_or("unauthenticated")?;
    Ok(svc.get_item(user, id))
}

assert_eq!(dispatch(&StaticItems, "/evil/Probe", None, 1), Err("unimplemented gRPC method"));
assert_eq!(dispatch(&StaticItems, "/level05.Items/GetItem", None, 1), Err("unauthenticated"));
let ok = dispatch(&StaticItems, "/level05.Items/GetItem", Some("Bearer valid-jwt"), 7).unwrap();
println!("{ok}");
// owner=alice item=7
```

**شرح خطوةً بخطوة:**
1. تفحص `dispatch` اسم المسار أولًا فترفض أي مسار مجهول برسالة ساكنة (`"unimplemented gRPC method"`) دون تخصيص.
2. لا تُستدعى `svc.get_item` إلا بعد بناء `AuthenticatedUser` عبر فحص المصادقة، وإلا يُرفَض الطلب بـ `"unauthenticated"`.
3. تثبت الاختبارات رفض المسار المجهول والطلب غير المصادَق وطباعة `owner=alice item=7` للطلب الصالح.

مع تثبيت هذا الحدّ، استكمل ضوابط الإنتاج التالية:
- **منع تعداد المعرّفات (`BOLA`):** أرجع **`Code::Unauthenticated`** برسالة ساكنة `"unauthenticated"` عند فشل المصادقة، وأرجع **`Code::NotFound`** الموحّدة لكلٍ من السجل غير الموجود والسجل المملوك لمستخدم آخر (إرجاع `Code::PermissionDenied` يكشف للمهاجم أن المعرّف موجود فعلًا لعميل آخر).
- **ضوابط الخادم الإنتاجي:** شدّد `.max_decoding_message_size(64 * 1024)` (بدل الافتراضي `4 MiB`)، فعّل **أمان طبقة النقل المتبادل (`mTLS` — Mutual TLS)** بين الخدمات الداخلية، عطّل `Server Reflection` في الإنتاج، ولا تُرجع `Status::internal(err.to_string())` للعميل أبدًا بل سجّل الخطأ داخليًا بـ `tracing::error!` وأعد `Status::internal("internal error")`.

---

- ابدأ دائمًا بعقد **`.proto`** واضح يولّد أنواع Rust عبر **`tonic-build`**، واحجز أرقام الحقول المحذوفة بـ `reserved`.
- توحّد سمتا **`tower::Service`** و **`tower::Layer<S>`** طبقات الوسيط بين `Axum` و `tonic`؛ وتذكّر تغليف **`Router` كاملًا من الخارج** لفرض `ConcurrencyLimitLayer` على مستوى الخادم لا لكل مسار على حدة.
- في الإنتاج، انقل `BearerAuthenticator` إلى حدّ **`ItemsServer`** وافرض **`AuthenticatedUser`** في توقيع الخدمة، واستبدل التغليف المزدوج بمستقبل `enum` ملموس يرفض المسارات المجهولة والمصادقة الفاشلة برسائل ساكنة وبصفر تخصيص مع `Code::NotFound` الموحّدة لعزل `BOLA`.

**المصادر:** [`docs.rs/tonic`](https://docs.rs/tonic)، [`docs.rs/tonic-web`](https://docs.rs/tonic-web)، [`docs.rs/tower`](https://docs.rs/tower)، [`docs.rs/tower-http`](https://docs.rs/tower-http)، [`docs.rs/axum`](https://docs.rs/axum)، [Protobuf Encoding Spec](https://protobuf.dev/programming-guides/encoding/)، [gRPC-Web Protocol Spec](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md)، [gRPC Status Codes (`tonic::Code`)](https://docs.rs/tonic/latest/tonic/enum.Code.html) | **السابق:** [5.1 واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](01-web-apis-axum-hyper-reqwest.md) | **التالي:** [5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)](01c-graphql-in-rust-and-security.md) | **الدليل:** [دليل المستوى](./README.md)
