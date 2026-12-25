# 5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower::Service` و `Layer`)

تخيّل أن نظامك كبر وأصبح يضمّ خدمتين داخليتين تتحدثان مع بعضهما عشرة آلاف مرة في الثانية: **خدمة الطلبات (`Orders`)** تسأل **خدمة المستخدمين (`Users`)** باستمرار عن بيانات العميل. إذا تواصلتا بنصوص `JSON` فوق `HTTP/1.1`، ستجد نفسك ترسل أسماء الحقول الطويلة مثل `"user_id"` و `"full_name"` عشرات الآلاف من المرات كل ثانية، وتدفع كلفة تحليل النصوص في كل مرة، وتخاطر بتعطّل النظام بصمت إذا غيّر فريق اسم حقل دون إخبار الفريق الآخر.

لحلّ هذه المشكلة وُلدت فكرة **استدعاء الإجراء البعيد (`RPC` — Remote Procedure Call)**: بدل بناء روابط `HTTP` وتفكيك `JSON` يدويًا، تستدعي دالة على خادم آخر كما لو كنت تستدعي دالة عادية داخل برنامجك!

يعتمد بروتوكول **`gRPC`** على ركيزتين تجعلانه مثاليًا للتواصل الداخلي السريع:
- **عقد ثنائي صارم (`Protobuf` / `.proto`):** تكتب ملف عقد واحد يحدّد أسماء الدوال وأنواع مدخلاتها ومخرجاتها، فتُرمَّز الرسائل كبايتات مضغوطة بدل النصوص الطويلة، ويمنع المترجم اختلاف الحقول قبل تشغيل البرنامج أصلًا.
- **النقل فوق `HTTP/2`:** يتيح إرسال مئات الطلبات والتدفقات المتزامنة فوق اتصال `TCP` واحد دون انتظار انتهاء كل طلب قبل بدء التالي.

في لغة Rust، توفّر حزمة **`tonic`** بناء خوادم وعملاء `gRPC` بأسلوب غير متزامن فوق `Tokio`، بينما توفّر حزمة **`tower`** نظام **طبقات الوسيط (`Middleware`)** المشترك (مثل التسجيل، والمهل الزمنية، وحدود التزامن) الذي يعمل بسلاسة على كلٍ من `tonic` و `Axum`.

**خريطة الدرس:** في النصف الأول نكتب عقد `.proto` ونفهم كيف يولّد `tonic-build` شيفرة Rust تلقائيًا، ثم نشغّل أول خادم وعميل `tonic` حقيقيَين ونتعرّف على أنماط البث الأربعة.

وفي النصف الثاني نبني فهمنا لـ `tower::Service` و `tower::Layer` من المبادئ الأولى عبر طبقة `PrefixLayer` و `ServiceBuilder`، ثم نكشف فخًّا حرجًا بين حدّ التزامن لكل مسار مقابل الخادم كاملًا، ونختم بملحق التحصين المتقدّم للإنتاج.

> **حدود الملكية والترابط المنهجي:** يكمّل هذا الدرس (**5.1ب**) أساسيات `HTTP` و `Axum` في [5.1 واجهات الويب و HTTP](01-web-apis-axum-hyper-reqwest.md) ببناء خدمات `gRPC` وطبقات `tower`، ويعتمد فقط على أساسيات `async`/`await` في Rust (قراءة اختيارية: [4.5 أوقات التشغيل غير المتزامنة (`Tokio`)](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md)).

## 1. عقد الخدمة في ملف `.proto` وتوليد الأنواع بـ `tonic-build`

في واجهات `REST` تبدأ عادةً بكتابة شيفرة الخادم ثم توثّقها لاحقًا؛ أما في `gRPC` فتبدأ دائمًا بملف **العقد أولًا (`Contract-First`)** بامتداد `.proto`. هذا الملف الصغير هو «لغة التفاهم المشتركة» التي يستطيع فريق Rust وفريق Go وفريق Python استخدامها معًا لتوليد شيفرة متطابقة 100%.

يتكوّن ملف `.proto` من ثلاث لبنات بسيطة:
- **`service` و `rpc`:** تعرّف اسم الخدمة (مثل `Greeter`) والدوال البعيدة التي تقبلها (مثل `SayHello`).
- **`message`:** تعرّف شكل رسالة الطلب (`HelloRequest`) وشكل رسالة الاستجابة (`HelloReply`).
- **أرقام الحقول (`= 1`, `= 2`...):** لماذا نضع رقمًا لكل حقل؟ لأن `Protobuf` لا يرسل كلمة `"name"` على الشبكة أصلًا؛ بل يرسل الرقم الصغير `1` متبوعًا بقيمة النص، مما يجعل حجم الرسالة أصغر بكثير وفكّها أسرع.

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

الآن قد تسأل: كيف يتحوّل ملف نصي مكتوب بلغة `proto3` إلى هياكل وسمات Rust حقيقية؟ هنا يأتي دور **سكربت البناء (`build.rs`)** في `Cargo`.

عندما تضع ملفًا باسم `build.rs` في جذر مشروعك وتضيف حزمة **`tonic-build`** تحت `[build-dependencies]` في `Cargo.toml`، يقوم `Cargo` تلقائيًا في كل مرة تشغّل فيها `cargo build` بترجمة وتشغيل `build.rs` **قبل** ترجمة مشروعك. يقرأ `tonic-build` ملف `proto/greeter.proto` ويولّد لك في مجلد البناء المؤقت كل ما تحتاجه: هيكلي `HelloRequest` و `HelloReply`، وسمة الخادم `Greeter`، وغلاف `GreeterServer`، وعميل `GreeterClient`:

```rust
// [خارجي: ملف build.rs يتطلب tonic-build = "0.12" في build-dependencies]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    tonic_build::compile_protos("proto/greeter.proto")?;
    Ok(())
}
```

بهذه الأسطر الأربعة فقط، أصبح العقد `.proto` جزءًا حيًّا من عملية الترجمة: أي تعديل في اسم حقل أو نوعه ينعكس فورًا على شيفرة Rust، وإذا نسيت تحديث الخادم أو العميل فسيوقفك المترجم قبل أن يصل الخطأ إلى الإنتاج!

## 2. أول خادم وعميل `gRPC` يعملان فعليًا بـ `tonic`

بعد أن ولّد `tonic-build` الشيفرة، نحتاج إلى خطوتين واضحتين لبناء الخادم:
1. استيراد الشيفرة المولَّدة داخل وحدة `pub mod pb` عبر ماكرو **`tonic::include_proto!("greeter")`** (الاسم `"greeter"` يطابق `package greeter;` في ملف `.proto`).
2. تنفيذ سمة `Greeter` المولَّدة على هيكل خادمنا `MyGreeter` (مع السمة `#[tonic::async_trait]` التي تتيح كتابة دوال `async fn` داخل السمات المتوافقة مع `tonic`).

لاحظ أن `tonic` يغلّف الرسالة الواردة داخل **`Request<HelloRequest>`** والرد داخل **`Response<HelloReply>`** كي تحمل كل رسالة ترويساتها (`Metadata`) بجانب بياناتها، ثم تستخرج البيانات الخام بـ `.into_inner()`. أما الأخطاء فتُعاد عبر النوع **`Status`** الذي يحمل رمز خطأ قياسيًا في `gRPC`:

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

الآن لنرَ جمال **توليد الشيفرة (`Code Generation`)** في جهة العميل! بدل كتابة عناوين روابط أو تجهيز `JSON`، نستخدم `GreeterClient` الذي ولّده `tonic-build` تلقائيًا، فنتصل بالخادم ونستدعي `client.say_hello(request).await?` وكأننا نستدعي دالة محلية تمامًا:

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

عند تشغيل الخادم ثم العميل، يُرمَّز `HelloRequest` إلى بايتات `Protobuf` مضغوطة تُرسَل فوق `HTTP/2`، ويردّ الخادم بالرسالة الثنائية التي يفكّها العميل تلقائيًا إلى `HelloReply`:

```text
Request  => HelloRequest { name: "Nadia" }
Response => HelloReply { message: "Hello, Nadia!" }
```

لكن قوّة `gRPC` لا تتوقف عند طلب واحد ورد واحد؛ فبفضل `HTTP/2` يدعم البث المتواصل في الاتجاهين بسلاسة. لنرَ كيف.

## 3. أنماط `gRPC` الأربعة وقواعد تطور `.proto`

في `HTTP/1.1` التقليدي، يشبه الاتصال طريقًا ذا مسار واحد: ترسل طلبًا وتنتظر الرد كاملًا قبل إرسال التالي. أما **`HTTP/2`** فيدعم **تعدد التدفقات (`Multiplexing`)** فوق اتصال `TCP` واحد، مما يتيح للعميل أو الخادم إرسال سيل مستمر من الرسائل دون فتح اتصالات جديدة.

بفضل هذه الميزة، يقدّم `gRPC` أربعة أنماط اتصال تُعرَّف ببساطة بإضافة كلمة **`stream`** في ملف `.proto`:

| النمط | توقيع `.proto` | التدفق | الاستخدام العملي |
| --- | --- | --- | --- |
| **Unary** | `rpc GetItem(Req) returns (Res)` | طلب واحد ← استجابة واحدة | أغلب نداءات الاستعلام والتحديث |
| **Server Streaming** | `rpc Watch(Req) returns (stream Event)` | طلب واحد ← تدفق استجابات | بث الأسعار، السجلات الحية، التصدير |
| **Client Streaming** | `rpc Upload(stream Chunk) returns (Summary)` | تدفق طلبات ← استجابة واحدة | رفع ملفات أو قياسات مجمّعة |
| **Bidirectional** | `rpc Chat(stream Msg) returns (stream Msg)` | تدفقان مستقلان متزامنان | المحادثة ومزامنة الحالة اللحظية |

**قاعدة ذهبية لتطور ملف `.proto` بمرور الزمن:** تذكّر أن `Protobuf` يعتمد على **أرقام الحقول** لا أسمائها. لذلك، إذا حذفت حقلًا قديمًا رقمه `4`، لا تُعِد استخدام الرقم `4` لحقل جديد أبدًا ولا تغيّر نوع حقل قائم؛ بل احجز الأرقام المحذوفة بسطر `reserved 4, 9 to 11;` حتى لا يقرأ عميل قديم بايتات الحقل الجديد بنوع خاطئ بصمت.

الآن نصل إلى النصف الثاني والأهم من هذا الدرس: سواء بنيت خادم `Axum` (الدرس 5.1) أو خادم `tonic` (هذا الدرس)، كيف تضيف وظائف مشتركة حول جميع الطلبات — مثل تسجيل زمن الاستجابة، أو فرض مهلة زمنية، أو تحديد عدد الطلبات المتزامنة — دون تكرار الشيفرة داخل كل دالة؟ الجواب في منظومة Rust هو مكتبة **`tower`**.

## 4. ما هي سمة `tower::Service` و `tower::Layer`؟

لفهم `tower` من المبادئ الأولى، تخيّل **طبقات البصلة المتداخلة (`Concentric Layers`)**: في المركز تمامًا تقع دالتك الأساسية التي تعالج الطلب (مثل `SayHello` أو مسار `Axum`). وحول هذا المركز تلفّ طبقات حماية ومراقبة واحدة فوق الأخرى:
- عندما **يدخل الطلب**، يمرّ عبر الطبقة الخارجية أولًا (مثل طبقة التسجيل)، ثم الطبقة التي تليها (مثل طبقة حدّ التزامن)، ثم طبقة المهلة، حتى يصل إلى المركز.
- وعندما **تخرج الاستجابة** من المركز، تعود بالاتجاه المعاكس عبر الطبقات نفسها لتسجيل وقت التنفيذ أو تحويل الأخطاء.

*(حدود التشبيه: على عكس البصلة الساكنة، تملك كل طبقة في `tower` قرار «القطع المبكر»؛ فإذا اكتشفت طبقة حدّ التزامن أن الخادم ممتلئ، ترفض الطلب فورًا وتعيد الرد للخارج دون أن يلمس الطلبُ المركزَ أصلًا).*

تقوم مكتبة `tower` بأكملها على سمتين فقط، ومن المهم جدًا التمييز بين دور كل واحدة منهما:
- **`tower::Service<Request>` (العامل النشط):** يمثّل أي خدمة قادرة على استقبال طلب وإرجاع `Future` ينتج استجابة أو خطأ. قبل استدعاء `call(req)`، توفر السمة دالة `poll_ready` لسؤال الخدمة: «هل لديكِ سعة الآن لاستقبال طلب جديد؟» (وسنفصّل هذه الآلية في الملحق).
- **`tower::Layer<S>` (المصنع / القالب):** هيكل صغير يحمل الإعدادات فقط (مثل «المهلة = 3 ثوانٍ» أو «السابقة = `/v1/`»)، ويملك دالة واحدة هي `.layer(inner)` تأخذ خدمة داخلية `inner: S` وتلفّها داخل خدمة غلاف جديدة تضيف سلوكها قبل أو بعد استدعاء `inner`.

إليك التعريف الحقيقي الدقيق للسمتين كما هما في حزمة `tower`:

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

انظر إلى جمال هذا التجريد: لأن `Service` و `Layer` لا يذكران `Axum` ولا `tonic` في تعريفهما، فإن أي طبقة وسيط تكتبها مرة واحدة (تتبّع، مصادقة، مهلة، ضغط) تعمل فورًا على خادم `Axum` وعلى خادم `tonic` دون تعديل حرف واحد فيها!

## 5. بناء طبقة وسيط إنتاجية: `PrefixLayer` بالتحقق المسبق والفشل المغلق

تخيّل أن خادمك يستقبل طلبًا على المسار `"/hello?lang=rust"`، وتريد طبقة وسيط تُدعى
**`PrefixLayer`** أن تُسبق كل مسار وارد بالبادئة `"/api/v1"` ليصل إلى الخدمة الداخلية
بصيغة `"/api/v1/hello?lang=rust"`. قد يبدو دمج النصّين بـ `format!` فكرة مغرية وسريعة،
لكن في الإنتاج يفتح هذا الاختصار ثغرتين خطيرتين: قبول بادئات مسمومة عند تشغيل الخادم،
وتمرير طلبات معطوبة إلى الخدمة الداخلية بدل رفضها.

لذلك سنبني `PrefixLayer` بالنمط الإنتاجي نفسه الموجود في حزمة التطبيق العملية، على
خطوتين واضحتين (فكرة واحدة في كل فقرة): **التحقق المسبق عند الإقلاع** أولًا، ثم
**إعادة كتابة المسار بفشل مغلق** دون إفساد الطلب الأصلي.

### 5.1 التحقق من البادئة وتطبيعها عند الإقلاع (`PrefixLayer::try_new`)

قبل استقبال أي طلب من الشبكة، نطبّق مبدأ **التحقق المسبق عند الإقلاع
(`Startup Validation`)**: نتحقّق من البادئة مرة واحدة داخل دالة بانٍ قابلة للفشل
(`try_new`) بدل فحصها مع كل طلب. كما نطبّق **تطبيع المسار (`Path Normalization`)**
لإزالة الشرطات الزائدة في النهاية وضمان بداية موحّدة بـ `/` (أو نص فارغ للبادئة `"/"`).

ما الذي يجب رفضه فورًا عند الإقلاع؟ أي مسافة أو علامة استعلام `?` أو مجزّئ `#` أو
بايت تحكم غير مرئي (`ASCII Control Byte`)، وكذلك أي مقطع **`..`** الذي يسبّب ثغرة
**اجتياز المسار (`Path Traversal`)** للخروج من المسار المقصود:

```rust
#[derive(Debug, PartialEq, Eq)]
enum PrefixError {
    InvalidByte,
    ParentDirSegment,
}

#[derive(Debug, PartialEq, Eq)]
struct PrefixLayer {
    prefix: String,
}

impl PrefixLayer {
    fn try_new(raw: &str) -> Result<Self, PrefixError> {
        let invalid = |b: u8| b.is_ascii_control() || matches!(b, b' ' | b'?' | b'#' | b'\\');
        if raw.bytes().any(invalid) {
            return Err(PrefixError::InvalidByte);
        }
        if raw.split('/').any(|seg| seg == "..") {
            return Err(PrefixError::ParentDirSegment);
        }
        let trimmed = raw.trim_end_matches('/');
        let prefix = if trimmed.is_empty() {
            String::new()
        } else if trimmed.starts_with('/') {
            trimmed.to_string()
        } else {
            format!("/{trimmed}")
        };
        Ok(Self { prefix })
    }
}

println!("ok={:?}", PrefixLayer::try_new("/api/v1/").map(|l| l.prefix));
// ok=Ok("/api/v1")
println!("traversal={:?}", PrefixLayer::try_new("/api/../admin"));
// traversal=Err(ParentDirSegment)
println!("query={:?}", PrefixLayer::try_new("/api?debug=1"));
// query=Err(InvalidByte)
```

بهذا العقد الصارم، يستحيل أن يبدأ الخادم ببادئة فاسدة؛ فإن وُجد خطأ في إعدادات
البادئة، يكتشفه المبرمج في لحظة التشغيل الأولى لا بعد وصول حركة المرور الحقيقية.

### 5.2 إعادة كتابة المسار بفشل مغلق (`Fail-Closed`) دون إفساد الطلب

الآن لنفترض أن البادئة صالحة (`"/api/v1"`)، لكن وصل طلب بمسار لا يصلح لإضافة بادئة
(مثل طلب نفق `CONNECT` يحمل مضيفًا فقط `"example.com:443"` دون مسار). هنا يظهر الفرق
الحاسم بين تصميمين:

- **الفشل المفتوح (`Fail-Open`) مع إفساد الطلب (`URI Clobbering`):** يمسح الطلب الأصلي
  مبكرًا بـ `std::mem::take` (فيستبدله بـ `"/"`) قبل التأكد من نجاح بناء المسار الجديد،
  ثم يمرّر الطلب المعطوب إلى الخدمة الداخلية كأن شيئًا لم يحدث!
- **الفشل المغلق (`Fail-Closed`):** يبني المسار الجديد ويتحقّق من صلاحيته **أولًا**
  دون لمس الطلب الأصلي؛ فإن فشل البناء، يرفض الطلب فورًا برمز **`400 Bad Request`**
  دون استدعاء الخدمة الداخلية أصلًا.

تتبّع هذا السلوك في النموذج المختصر التالي (حيث نعدّ استدعاءات الخدمة الداخلية
للتحقق من أنها تبقى `0` عند الرفض):

```rust
#[derive(Debug, PartialEq, Eq)]
enum Resp {
    Ok(String),
    BadRequest,
}

trait HttpSvc {
    fn call(&mut self, uri: String) -> Resp;
}

struct Echo(usize);
impl HttpSvc for Echo {
    fn call(&mut self, uri: String) -> Resp {
        self.0 += 1;
        Resp::Ok(uri)
    }
}

struct PrefixService<S> {
    inner: S,
    prefix: String,
}
impl<S: HttpSvc> HttpSvc for PrefixService<S> {
    fn call(&mut self, mut uri: String) -> Resp {
        if !uri.starts_with('/') {
            return Resp::BadRequest;
        }
        let mut next = String::with_capacity(self.prefix.len() + uri.len());
        next.push_str(&self.prefix);
        next.push_str(&uri);
        uri = next;
        self.inner.call(uri)
    }
}

let mut svc = PrefixService { inner: Echo(0), prefix: "/api/v1".into() };
println!("valid={:?}", svc.call("/hello?lang=rust".into()));
// valid=Ok("/api/v1/hello?lang=rust")
println!("bad={:?} calls={}", svc.call("example.com:443".into()), svc.inner.0);
// bad=BadRequest calls=1
```

انظر إلى النتيجة: الطلب الصالح وصل إلى `Echo` بعد دمج البادئة مع الحفاظ على
`?lang=rust`، بينما رُفض الطلب غير الصالح فورًا بـ `BadRequest` وبقي عدّاد
`svc.inner.0` مساويًا `1` (لم تُستدعَ الخدمة الداخلية للطلب الفاسد إطلاقًا).

### 5.3 كيف يعمل `PrefixLayer` فعليًا مع `Axum` و `tower`؟

في التطبيق الإنتاجي داخل [`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs)،
تحقّق `PrefixLayer::try_new("/api/v1")?` البادئة وتخزّنها في `Arc<str>` واحدة مشتركة،
ويبني `PrefixService` المسار الجديد داخل مخزن `BytesMut` واحد قبل تعديل `req.uri_mut()`،
ويُرجع مستقبلًا ملموسًا `PrefixFuture` يرفض الطلب الفاسد فورًا بـ `400 Bad Request`
دون `Box::pin` (وستجد تفاصيل تدقيق ميزانية التخصيصات في الملحق الختامي).

الآن بعد أن بنينا طبقة وسيط حقيقية، ماذا لو أردنا لفّ الخدمة بثلاث أو أربع طبقات
معًا بترتيب مقروء؟ هنا يأتي دور `ServiceBuilder`.

## 6. تركيب الطبقات بـ `tower::ServiceBuilder`

لو لففت ثلاث طبقات يدويًا (`LayerA.layer(LayerB.layer(LayerC.layer(svc)))`)، لأصبح الترتيب معكوسًا وصعب القراءة؛ لأن الطبقة الأعمق تُكتب في الداخل. لهذا توفّر `tower` أداة **`ServiceBuilder`** التي تتيح لك كتابة الطبقات بترتيب طبيعي **من الأعلى إلى الأسفل** — تمامًا كما يمرّ بها الطلب الوارد:

```rust
// [خارجي: يتطلب tonic = "0.12" و tower = "0.5" و tower-http]
use std::{net::SocketAddr, time::Duration};
use tonic::transport::{Error, Server};
use tower::{limit::ConcurrencyLimitLayer, ServiceBuilder};
use tower_http::trace::TraceLayer;
use crate::pb::greeter_server::{Greeter, GreeterServer};

async fn serve_with_layers<T: Greeter>(
    addr: SocketAddr,
    svc: GreeterServer<T>,
) -> Result<(), Error> {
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

فكّر في سبب هذا الترتيب: وضع `TraceLayer` في القمة يعني أنه أول من يرى الطلب وآخر من يرى الرد، فيسجّل في السجلات حتى الطلبات التي رفضها حدّ التزامن أو قُطعت بسبب انتهاء المهلة! لو وضعت `TraceLayer` في الأسفل، لاختفت تلك الأخطاء من سجلاتك دون أن تدري.

الآن وقد فهمنا كيف تلفّ الطبقاتُ الخدماتِ، هناك فخّ معماري شهير في `Axum` يقع فيه حتى المبرمجون ذوو الخبرة عند استخدام `ConcurrencyLimitLayer` — ولن تنساه أبدًا بمجرد أن ترى الرسمة التالية.

## 7. فخ حرج في `Axum`: حدّ التزامن لكل مسار مقابل الخادم كاملًا

لنفترض أن لديك خادم `Axum` يضمّ مسارين `/a` و `/b`، وتريد فرض سقف تزامن صارم يساوي **`1`** على الخادم بأكمله (أي لا يُنفَّذ إلا طلب واحد في اللحظة الواحدة). أول ما يخطر ببال المبرمج هو كتابة `router.layer(ConcurrencyLimitLayer::new(1))` — **وهنا يقع الفخ!**

لماذا؟ لأن الدالة `Router::layer(...)` في `Axum` لا تلفّ الـ `Router` من الخارج؛ بل تنزل إلى داخل جدول التوجيه وتطبّق الطبقة على **كل مسار على حدة**. قارن بين المعماريتين بالعين المجردة:

```text
  1) Router::layer(Limit=1) — لكل مسار على حدة!       2) ServiceBuilder::service(router) — للخادم كاملًا!
           [ Router ]                                      [ ConcurrencyLimit = 1 ]  (بوابة واحدة مشتركة)
          /          \                                                │
   [Limit=1]        [Limit=1]                                     [ Router ]
       │                │                                        /          \
   Route /a         Route /b                                Route /a     Route /b
  ==> طلب على /a وطلب على /b يمرّان معًا (2 > 1)!          ==> يمرّ طلب واحد فقط (1) مهما كان المسار!
```

- **في الحالة الأولى (`router.layer(...)`):** يحصل المسار `/a` على بوابة بسعة `1`، ويحصل `/b` على بوابة منفصلة تمامًا بسعة `1`. إذا وصل طلبان في اللحظة نفسها — واحد لـ `/a` وآخر لـ `/b` — **يمرّ الاثنان بالتوازي** رغم أنك ظننت أن السقف `1`!
- **في الحالة الثانية (على مستوى الخادم كاملًا):** تترك `Router` نظيفًا، ثم تلفّ **`Router` كاملًا كخدمة `tower::Service` واحدة من الخارج** عبر `ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(1)).service(router)`، فتجلس بوابة واحدة مشتركة أمام جميع المسارات معًا.

إليك التركيب الصحيح في `Axum 0.8` لفرض حدّ التزامن على مستوى الخادم كاملًا (لاحظ تحديد نوع الطلب `Request` صراحةً عبر `ServiceExt::<Request>::into_make_service(app)` لأن تغليف `Router` بـ `ServiceBuilder` يُحوّله إلى `tower::Service` عام يحتاج توضيح نوع الطلب وقت الترجمة):

```rust
// [خارجي: يتطلب axum = "0.8" و tower = "0.5" و tokio = "1"]
use axum::{extract::Request, routing::get, Router, ServiceExt};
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
    axum::serve(tcp, ServiceExt::<Request>::into_make_service(app)).await
}
```

ويثبت النموذج المصغّر التالي بـ `std` فقط هذا الفرق بالأرقام عند وصول طلب متزامن على `/a` وآخر على `/b` والحد الأقصى `1`:

```rust
struct Gate { active: usize, max: usize }
impl Gate {
    fn try_enter(&mut self) -> bool {
        if self.active >= self.max {
            return false;
        }
        self.active += 1;
        true
    }
}

// 1) لكل مسار على حدة (Router::layer): بوابتان مستقلتان -> يمرّ الطلبان معًا (2 > 1)!
let (mut gate_a, mut gate_b) = (Gate { active: 0, max: 1 }, Gate { active: 0, max: 1 });
let per_route_admitted = usize::from(gate_a.try_enter()) + usize::from(gate_b.try_enter());

// 2) على مستوى الخادم كاملًا (تغليف Router من الخارج): بوابة واحدة مشتركة -> يمرّ 1 فقط!
let mut server_gate = Gate { active: 0, max: 1 };
let server_wide_admitted =
    usize::from(server_gate.try_enter()) + usize::from(server_gate.try_enter());

println!("per_route={per_route_admitted} | server_wide={server_wide_admitted}");
// per_route=2 | server_wide=1
```

## مثال عملي: طبقة وسيط تجمع تحديد المعدّل والتتبّع وإعادة المحاولة

لنجمع الآن ما تعلّمناه عن `gRPC` و `tower::Service` في نموذج قابل للتشغيل بـ `std` فقط: خدمة `UserRpc` تحاكي عطلًا مؤقتًا في أول محاولة (`Unavailable`) وتفشل بانتهاء المهلة (`DeadlineExceeded`) إذا كانت الميزانية الزمنية أقل من `50ms`، وتلفّها طبقة وسيط `Middleware<S>` تضيف تحديد المعدّل والتتبّع وإعادة المحاولة للأخطاء المؤقتة فقط:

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
        if self.tokens == 0 {
            return GrpcStatus::ResourceExhausted;
        }
        self.tokens -= 1;
        for _ in 0..=self.max_retries {
            self.traces.push(req.method);
            let res = self.inner.call(req.clone());
            if res != GrpcStatus::Unavailable {
                return res;
            }
        }
        GrpcStatus::Unavailable
    }
}

let mut svc = Middleware { inner: UserRpc(true), tokens: 2, max_retries: 1, traces: vec![] };
let req_ok = GrpcReq { method: "users.Get", budget_ms: 100 };
assert_eq!(svc.call(req_ok.clone()), GrpcStatus::Ok("users.Get"));
assert_eq!(svc.call(GrpcReq { method: "users.Get", budget_ms: 10 }), GrpcStatus::DeadlineExceeded);
assert_eq!(svc.call(req_ok), GrpcStatus::ResourceExhausted);
println!("traces={} | grpc+tower ok", svc.traces.len());
// traces=3 | grpc+tower ok
```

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
- **متى لا يكون `gRPC` الخام كافيًا؟** عندما يتصل **متصفح الويب** مباشرةً بالخدمة؛ لأن واجهات `fetch` في المتصفح لا تكشف تذييلات `HTTP/2` (`grpc-status`)، فتحتاج إما إلى `REST`/`GraphQL` أو إلى جسر **`gRPC-Web`** المشروح في الملحق أدناه.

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

بعد أن أتقنت بناء خدمات `tonic` وطبقات `tower`، يتناول هذا الملحق التفاصيل العميقة التي ستحتاجها عند كتابة طبقة `tower` غير متزامنة مخصّصة، أو ربط خادم `gRPC` بمتصفح ويب عبر `gRPC-Web`، أو توحيد المصادقة وعزل الملكية (`BOLA`) في الإنتاج.

### أ) الضغط العكسي (`poll_ready`)، تفادي التغليف المزدوج (`Double-Boxing`)، و `HandleErrorLayer`

لماذا تفصل `tower::Service` بين `poll_ready` و `call`؟ تخيّل خدمة تتصل بقاعدة بيانات ممتلئة: بدل أن تستقبل الطلب وتحجز له ذاكرة ثم ترميه في طابور طويل، تقول `poll_ready` للمتصل أولًا: «انتظر (`Poll::Pending`)، لستُ جاهزة بعد». هذا هو **الضغط العكسي (`Backpressure`)** الذي يمنع اختناق الذاكرة.

عند كتابة خادم `tower::Service` يدويًا فوق `tonic`، يقع كثير من المطورين في فخّين مكلفين في الأداء والأمان:
- **التغليف المزدوج (`Double-Boxing`):** إذا غلّفت `ItemsServer::call` الاستدعاء بـ `Box::pin(...)` ثم غلّفت الخدمة الأحادية الداخلية (`GetItemUnarySvc::call`) النداء بـ `Box::pin(...)` ثانيةً مع استنساخ ثانٍ لـ `Arc`، فأنت تدفع تخصيصين على الكومة وزيادتين ذريّتين لعدّاد المراجع في كل طلب أحادي دون فائدة.
- **عكس المسار غير الموثوق (`Untrusted Path Reflection`):** إذا رفضت المسار المجهول بـ `format!("unknown gRPC path: {path}")` داخل `Box::pin`، فأي مهاجم يرسل مسارات عشوائية طويلة يجبر الخادم على تخصيص `String` وصندوق `Box` لكل طلب مرفوض ويعكس مدخلاته في رسالة الخطأ.

**الحل الجذري في [`examples/level-05-web-db/src/grpc.rs`](../examples/level-05-web-db/src/grpc.rs) و[`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs):** نستبدل المستقبل المعبّأ عشوائيًا (`Pin<Box<dyn Future>>`) بمستقبلات ملموسة خالية من `Box::pin` ومُدقَّقة بميزانية تخصيص عبر `rl-alloc-counter` في [`tests/allocation_budgets.rs`](../examples/level-05-web-db/tests/allocation_budgets.rs):
- **`ItemsServerFuture`:** مسار `Ready` بصفر تخصيص لرفض المسارات المجهولة والمصادقة الفاشلة برسائل ساكنة، ومسار `Unary` بصندوق واحد فقط دون تغليف مزدوج.
- **`GrpcStatusErrorFuture<F>`:** يستبدل `Pin<Box<dyn Future>>` في `GrpcStatusError::call` بمستقبل ملموس يطوي أخطاء `poll_ready` وأخطاء الخدمة الداخلية إلى `tonic::Status` بصفر تخصيص على الكومة (`AllocDelta::ZERO`) مع الحفاظ على `#![forbid(unsafe_code)]`.
- **المخزن الواحد في `PrefixService::call`:** يجمع `PathAndQuery` داخل `BytesMut` واحد محسوب السعة ثم يحوّله بـ `PathAndQuery::from_maybe_shared(buf.freeze())` (`<= 1` تخصيص وصفر إعادة تخصيص)، ويردّ بـ `PrefixFuture` الملموس (`400 Bad Request`) دون مساس بـ `req.uri_mut()` عند فشل `Uri::from_parts`.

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

### ب) الصيغة السلكية لـ `Protobuf` وبروتوكول `gRPC-Web` وسياسة `CORS`

تحت الغطاء، لا يرسل `Protobuf` أسماء الحقول بل وسمًا مضغوطًا (`tag = (field_number << 3) | wire_type`) يتبعه ترميز **`Varint`** للأعداد (يخزّن الأرقام الصغيرة في بايت واحد فقط: 7 بتات للبيانات والبت الأعلى `0x80` كإشارة للاستمرار). ولأن متصفحات الويب لا تكشف تذييلات `HTTP/2` (`grpc-status`) لـ JavaScript، يضع **`gRPC-Web`** (`tonic-web`) الرسائل والتذييلات داخل جسم الرد نفسه بترويسة من 5 بايتات `[1-byte flag][4-byte big-endian length][payload]`:

- **`0x00` لإطارات البيانات** (صفر أو أكثر) يليها **`0x80` لإطار التذييلات الختامي** (واحد على الأكثر في النهاية فقط، مع رفض أي `\r` أو `\n` داخل القيم ضد حقن التذييلات، وفرض حدود `max_frame_bytes` و `max_frames` و `max_total_bytes`).
- **سياسة `CORS` الإلزامية:** اسمح بطريقة `POST` والترويسات `x-grpc-web, content-type, grpc-timeout`، واكشف `Access-Control-Expose-Headers: grpc-status, grpc-message` وإلا سيحجب المتصفح قراءة رموز أخطاء `gRPC`.
  - للتحقق الصارم من أصول `CORS` وتأطير `gRPC-Web` راجع [`examples/authority-primitives/`](../examples/authority-primitives/) و [`examples/level-05-web-db/src/grpc_web.rs`](../examples/level-05-web-db/src/grpc_web.rs) (حيث يقبل `GrpcWebCorsPolicy::try_new` تعداد `CorsCredentialsMode` الصريح مع شرائح مستعارة `&[&str]` لرفض السياسة غير الآمنة قبل أي حجز ذاكرة) والمختبر في [`exercises/ex-05-web-db/src/grpc_web.rs`](../exercises/ex-05-web-db/src/grpc_web.rs).
- **أخطاء ما قبل المصادقة بصفر تخصيص (`GrpcWebError` و `InlineLabel`):** لو حمل خطأ الرفض نص `String` على الكومة عند رفض ترويسة أو تذييل أو أصل مزوّر، لأجبر مهاجم غير مصادَق الخادمَ على تخصيص الكومة مع كل طلب فاشل (**تضخيم الذاكرة / DoS**). لذلك يطبّق [`GrpcWebError`](../examples/level-05-web-db/src/grpc_web.rs) سمة `Copy` ويخزّن الملصق في **`InlineLabel`** من [`stack-buf-primitives`](../examples/stack-buf-primitives/src/inline_label.rs) (48 بايتًا على المكدس ببتر UTF-8 آمن).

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

### ج) حدّ المصادقة وقت الترجمة في `ItemsServer` وتكافؤ عزل الملكية (`BOLA`)

عندما تشترك واجهة `Axum` وخدمة `tonic` في قاعدة البيانات نفسها، لا يكفي أن يستدعي كل معالج `gRPC` محقّق `BearerAuthenticator` يدويًا «بالاتفاق العُرفي»؛ لأن أي تنفيذ جديد لسمة الخدمة (أو خدمة اختبارية) قد ينسى فحص الرمز فينجح الترجمة وتنفتح ثغرة تجاوز مصادقة أو `BOLA` بصمت.

قارن بين النهجين:
- **المصادقة العُرفية داخل الخدمة:** تقبل `ItemsService::get_item` طلبًا خامًا فقط؛ فيبقى التحقق مسؤولية كل مطوّر يضيف تنفيذًا جديدًا، ويتكرر حقل `BearerAuthenticator` داخل طبقة البيانات (`LibsqlItemsService`).
- **حدّ المصادقة المملوك للخادم (`ItemsServer`):** يشترط `ItemsServer::new(inner, auth)` محقّق `Arc<BearerAuthenticator>` صراحةً، ويتحقق من ترويسة `"authorization"` داخل `ItemsServer::call` **قبل** فك ترميز الرسالة أو استدعاء منطق الخدمة، ثم يمرّر **`user: AuthenticatedUser`** إلى `ItemsService::get_item(&self, user, request)`.
  - **حماية وقت الترجمة:** لأن الحقل الداخلي لـ `AuthenticatedUser` خاص داخل [`bearer_auth.rs`](../examples/level-05-web-db/src/bearer_auth.rs)، يستحيل تزويره أو تشغيل معالج `gRPC` غير مصادق عليه — تمامًا كمستخرج `FromRequestParts` في `Axum`.

يوضّح النموذج التالي كيف يفرض حدّ الخادم توثيق الهوية ورفض المسار المجهول برسالة ساكنة قبل لمس الخدمة الداخلية:

```rust
mod auth_boundary {
    pub struct AuthenticatedUser(String);
    impl AuthenticatedUser {
        pub fn subject(&self) -> &str { &self.0 }
    }
    pub fn verify_bearer(hdr: Option<&str>) -> Option<AuthenticatedUser> {
        let token = hdr?.strip_prefix("Bearer ")?;
        (token == "valid-jwt").then(|| AuthenticatedUser("alice".into()))
    }
}

use auth_boundary::{AuthenticatedUser, verify_bearer};

trait ItemsSvc {
    fn get_item(&self, user: AuthenticatedUser, id: i64) -> String;
}

struct StaticItems;
impl ItemsSvc for StaticItems {
    fn get_item(&self, user: AuthenticatedUser, id: i64) -> String {
        format!("owner={} item={id}", user.subject())
    }
}

fn dispatch<T: ItemsSvc>(
    svc: &T,
    path: &str,
    auth: Option<&str>,
    id: i64,
) -> Result<String, &'static str> {
    if path != "/level05.Items/GetItem" {
        return Err("unimplemented gRPC method");
    }
    let user = verify_bearer(auth).ok_or("unauthenticated")?;
    Ok(svc.get_item(user, id))
}

assert_eq!(dispatch(&StaticItems, "/evil/Probe", None, 1), Err("unimplemented gRPC method"));
assert_eq!(dispatch(&StaticItems, "/level05.Items/GetItem", None, 1), Err("unauthenticated"));
let reply = dispatch(&StaticItems, "/level05.Items/GetItem", Some("Bearer valid-jwt"), 7).unwrap();
println!("{reply}");
// owner=alice item=7
```

مع تثبيت هذا الحدّ، استكمل ضوابط الإنتاج التالية:
- **منع تعداد المعرّفات (`BOLA`):** أرجع **`Code::Unauthenticated`** برسالة ساكنة `"unauthenticated"` عند فشل المصادقة، وأرجع **`Code::NotFound`** الموحّدة لكلٍ من السجل غير الموجود والسجل المملوك لمستخدم آخر (إرجاع `Code::PermissionDenied` يكشف للمهاجم أن المعرّف موجود فعلًا لعميل آخر).
- **ضوابط الخادم الإنتاجي:** شدّد `.max_decoding_message_size(64 * 1024)` (بدل الافتراضي `4 MiB`)، فعّل `mTLS` بين الخدمات الداخلية، عطّل `Server Reflection` في الإنتاج، ولا تُرجع `Status::internal(err.to_string())` للعميل أبدًا بل سجّل الخطأ داخليًا بـ `tracing::error!` وأعد `Status::internal("internal error")`.

---

- ابدأ دائمًا بعقد **`.proto`** واضح يولّد أنواع Rust عبر **`tonic-build`**، واحجز أرقام الحقول المحذوفة بـ `reserved`.
- توحّد سمتا **`tower::Service`** و **`tower::Layer<S>`** طبقات الوسيط بين `Axum` و `tonic`؛ وتذكّر تغليف **`Router` كاملًا من الخارج** لفرض `ConcurrencyLimitLayer` على مستوى الخادم لا لكل مسار على حدة.
- في الإنتاج، انقل `BearerAuthenticator` إلى حدّ **`ItemsServer`** وافرض **`AuthenticatedUser`** في توقيع الخدمة، واستبدل التغليف المزدوج بمستقبل `enum` ملموس يرفض المسارات المجهولة والمصادقة الفاشلة برسائل ساكنة وبصفر تخصيص مع `Code::NotFound` الموحّدة لعزل `BOLA`.

**المصادر:** [`docs.rs/tonic`](https://docs.rs/tonic)، [`docs.rs/tonic-web`](https://docs.rs/tonic-web)، [`docs.rs/tower`](https://docs.rs/tower)، [`docs.rs/tower-http`](https://docs.rs/tower-http)، [`docs.rs/axum`](https://docs.rs/axum)، [Protobuf Encoding Spec](https://protobuf.dev/programming-guides/encoding/)، [gRPC-Web Protocol Spec](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md)، [gRPC Status Codes (`tonic::Code`)](https://docs.rs/tonic/latest/tonic/enum.Code.html) | **السابق:** [5.1 واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](01-web-apis-axum-hyper-reqwest.md) | **التالي:** [5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)](01c-graphql-in-rust-and-security.md) | **الدليل:** [دليل المستوى](./README.md)
