# 5.1 واجهات الويب و `HTTP`: `Axum` و `hyper` و `reqwest`

عندما تفتح موقعًا في متصفّحك أو تطلب بيانات حسابك من تطبيق على هاتفك، يدور حوار بسيط جدًا عبر الشبكة بين طرفين: **العميل (`Client`)** الذي يرسل رسالة يطلب فيها شيئًا، و**الخادم (`Server`)** وهو برنامج يعمل باستمرار وينتظر هذه الرسائل ليردّ عليها.

تُنَظَّم هذه المحادثة وفق لغة قياسية متفق عليها تُسمّى **بروتوكول `HTTP`**. يتكوّن كل **طلب `HTTP` (`Request`)** من ثلاثة أجزاء بسيطة: سطر البداية الذي يحدّد «ماذا تريد؟» و«أين؟» (مثل `GET /hello/Nadia`)، و**الترويسات (`Headers`)** وهي بطاقات وصف صغيرة (مثل نوع البيانات المرسلة)، وأخيرًا **الجسم (`Body`)** وهو البيانات نفسها عند إرسال نموذج أو ملف.

يردّ الخادم برسالة مماثلة تُسمّى **استجابة `HTTP` (`Response`)** تبدأ بـ **رمز حالة (`Status Code`)** يخبر العميل بنتيجة الطلب فورًا (مثل `200 OK` للنجاح أو `404 Not Found` لعدم وجود الصفحة)، تتبعها ترويسات الوصف ثم جسم الرد (نص عادي أو `JSON` أو صفحة ويب).

لتصوّر الأدوار الثلاثة التي سنستخدمها في لغة Rust، تخيّل مكتب بريد منظمًا:
- **`Axum`** هو موظّف الاستقبال المنظّم في خادمك: يستقبل الرسائل الواردة، يقرأ العنوان المطلوب، يفرز البيانات بأمان، ويسلّم كل رسالة للدالة المناسبة لتوليد الرد.
- **`reqwest`** هو ساعي البريد الصادر من برنامجك: عندما يحتاج برنامجك هو نفسه إلى سؤال خادم آخر عبر الشبكة، يتولى `reqwest` إرسال الطلب واستلام الرد بسهولة.
- **`hyper`** هو شبكة الشاحنات السريعة تحت الاثنين: محرّك منخفض المستوى يقرأ بايتات الشبكة الخام ويفكّ شفرة `HTTP` بسرعة فائقة دون أن تضطر للتعامل معه يدويًا في أغلب مشاريعك.

*(حدود التشبيه: على عكس مكتب البريد الحقيقي الذي يعالج زبونًا تلو الآخر، يعمل خادم `Axum` بشكل غير متزامن فوق `Tokio` ليخدم آلاف الطلبات المتزامنة معًا دون أن يجمّد أحدها الآخر).*

**خريطة الدرس:** سنشغّل أولًا أصغر خادم ويب حقيقي بـ `Axum` ونرى طلبه واستجابته بالعين المجردة، ثم نبني فهمنا فكرةً واحدةً في كل قسم: كيف يعمل التوجيه وأفعال `HTTP`، ثم كيف تستخرج المعاملات من الرابط عبر المستخرجات، ثم كيف تتبادل `JSON` بـ `serde`، ثم كيف تشارك الحالة بأمان بين الطلبات بـ `State<Arc<...>>`، ثم كيف ترسل طلبًا صادرًا بـ `reqwest`، ثم نرى كيف يجمع `hyper` كل ذلك تحت الغطاء، ونختم بملحق التحصين المتقدّم للإنتاج.

> **حدود الملكية والترابط المنهجي:** يبني هذا الدرس (**5.1**) أساسيات خدمات `HTTP` باستخدام `Axum` و `reqwest` و `hyper` فوق أساسيات `async`/`await` في Rust.

- **قراءة تعمّقية اختيارية (وقت التشغيل `Tokio` والمهام غير المتزامنة):** [4.5 أوقات التشغيل غير المتزامنة (`Tokio`)](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md).
- **للتوسّع في خدمات `gRPC` وطبقات الوسيط (`tower`):** راجع [5.1ب خدمات gRPC وطبقات الوسيط](01b-grpc-tonic-and-tower-middleware.md).

## أول خادم ويب يعمل فعليًا بـ `Axum`

قبل الغوص في التفاصيل، أفضل طريقة لفهم خوادم الويب هي تشغيل خادم صغير حقيقي ورؤيته يردّ على طلب فعلي. سيبني برنامجنا التالي خادمًا يستجيب لعنوانين فقط: `/health` للرد بكلمة `"ok"` (للتأكد من أن الخادم حيّ)، و `/hello/{name}` للترحيب بأي اسم يكتبه المتصل داخل الرابط.

قبل قراءة الشيفرة، تعرّف بسرعة على القطع الأربع التي سنراها فيها:
- **`Router`:** جدول التوجيه الذي يخبر `Axum` أي دالة تُنفَّذ عند زيارة كل مسار.
- **`async fn` (المعالج / `Handler`):** دالة غير متزامنة تستقبل الطلب وتعيد الرد دون تعطيل بقية الطلبات.
- **`TcpListener::bind(...)`:** فتح «باب شبكة» على جهازك المحلي `127.0.0.1` وعلى المنفذ `3000` لاستقبال الاتصالات.
- **`#[tokio::main]`:** سمة تشغّل محرّك المهام غير المتزامنة `Tokio` تلقائيًا حول `main` لتنفيذ `.await`.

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

عندما تشغّل هذا البرنامج بـ `cargo run`، يبدأ الخادم بالاستماع على المنفذ `3000` وينتظر بصمت. الآن افتح طرفية ثانية وأرسل له طلبين حقيقيين بأداة `curl` (الخيار `-i` يطلب عرض ترويسات الاستجابة أيضًا، وليس النص فقط):

```bash
curl -i http://127.0.0.1:3000/health
curl -i http://127.0.0.1:3000/hello/Nadia
```

عند وصول الطلب الثاني، يطابق `Router` المسار `/hello/{name}`، ويقتطع الكلمة `"Nadia"` تلقائيًا ويمرّرها إلى دالة `hello`، ثم يبني `Axum` استجابة `HTTP` كاملة بالسطر الأول وترويسات الوصف وجسم الرد:

```http
HTTP/1.1 200 OK
content-type: text/plain; charset=utf-8
content-length: 13

Hello, Nadia!
```

لاحظ كم أمرًا أنجزه `Axum` بالنيابة عنك دون أن تكتبه: ضبط رمز الحالة إلى `200 OK`، وحسب طول النص (`13` بايتًا)، وأضاف ترويسة `content-type: text/plain; charset=utf-8` تلقائيًا لأن الدالة أعادت `String`.

الآن بعد أن رأينا الصورة الكاملة تعمل أمامنا، لنفكّك كل لبنة بهدوء ونتقنها واحدةً تلو الأخرى، بدءًا من كيفية فهم الخادم لنية كل طلب عبر التوجيه وأفعال `HTTP`.

## 1. التوجيه وأفعال `HTTP` (`Routing & HTTP Methods`)

لماذا لا نكتفي بمسار الرابط وحده مثل `/notes`؟ لأن المسار نفسه قد تقصد به قراءة قائمة الملاحظات، أو إضافة ملاحظة جديدة، أو حذف ملاحظة قديمة. لو اخترع كل مطوّر مسارات نصية مثل `/getAllNotes` و `/createNewNote` لصارت الواجهة فوضوية يصعب توقّعها.

لهذا السبب يفصل بروتوكول `HTTP` بين **المورد (`Path`)** الذي تمثّله بالاسم (مثل `/notes`)، وبين **الفعل (`Method`)** الذي يصف نيتك تجاه ذلك المورد، تمامًا كما تذهب إلى شباك واحد في المكتبة وتقول للموظّف: «أريد **استعارة** هذا الكتاب» أو «أريد **إرجاع** هذا الكتاب»:

- **`GET`:** لطلب قراءة البيانات فقط دون إحداث أي تغيير على الخادم (يجب أن يبقى آمنًا عند تكراره).
- **`POST`:** لإرسال بيانات جديدة بغرض إنشاء مورد جديد على الخادم (مثل إنشاء ملاحظة).
- **`PUT` / `PATCH`:** لتحديث مورد موجود مسبقًا (تبديله كاملًا بـ `PUT` أو تعديل بعض حقوله بـ `PATCH`).
- **`DELETE`:** لحذف مورد قائم من الخادم.

في `Axum`، يمثّل النوع **`Router`** جدول توجيه يربط كل زوج `(مسار، فعل)` بدالة معالجة (`Handler`). كما يمكنك أن تعيد من المعالج رمز حالة صريحًا عبر زوج `(StatusCode, "created")` لإخبار العميل بنتيجة أدق من مجرد `200 OK` (مثل `201 Created` عند الإنشاء، أو `204 No Content` عند الحذف بلا جسم للرد):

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

انظر إلى السطر `.route("/notes", get(list_notes).post(create_note))`: المسار نفسه `/notes` يُوجَّه إلى `list_notes` إذا وصل بفعل `GET`، وإلى `create_note` إذا وصل بفعل `POST`. وإذا أرسل العميل فعلًا غير مسجّل مثل `PUT /notes`، يردّ `Axum` تلقائيًا برمز `405 Method Not Allowed`.

جميل! الآن يستطيع خادمنا التمييز بين المسارات والأفعال. لكن في تطبيقات الواقع، نحتاج إلى قراءة قيم متغيّرة يضعها العميل داخل الرابط نفسه مثل رقم المستخدم `42` أو رقم الصفحة `?page=2`. كيف نستخرجها بأمان دون تقطيع نصوص يدوي معرّض للأخطاء؟ هنا يأتي دور **المستخرجات (`Extractors`)**.

## 2. استخراج البيانات من المسار والاستعلام (`Path` و `Query`)

لو كتبت خادم ويب يدويًا، لاضطررت في بداية كل دالة إلى تقطيع نص الرابط عند علامة `/` ثم تحويل النص إلى `u64` ثم فحص الخطأ وإرجاع `400 Bad Request` إذا كتب المستخدم حروفًا بدل الأرقام. تكرار هذه الشيفرة في عشرات المسارات مُرهق ومصدر شائع للأخطاء.

يحلّ `Axum` هذه المشكلة بمفهوم أنيق يُسمّى **المستخرِج (`Extractor`)**: وهو نوع غلاف (مثل `Path<u64>` أو `Query<Pagination>`) تضعه مباشرةً كمعامل في توقيع دالة المعالج. قبل أن يستدعي `Axum` دالتك أصلًا، يشغّل المستخرج لقراءة الجزء المطلوب من الطلب وتحويله إلى نوع Rust المحدّد.

إذا نجح التحويل، تصل القيمة النظيفة جاهزة داخل دالتك؛ وإذا فشل (مثلًا أرسل العميل `/users/abc` بدل رقم)، يتوقف `Axum` فورًا ويردّ على العميل بـ `400 Bad Request` دون أن تُنفَّذ دالتك قط!

يسمح `HTTP` بتمرير المعطيات داخل الرابط بطريقتين قياسيتين:
- **معاملات المسار (`Path Parameters`):** جزء أساسي يحدّد هوية المورد مثل `/users/42`. في `Axum 0.8` نكتب المتغيّر بين قوسين معقوفين **`/users/{id}`** (بدل الصيغة القديمة `:id` من الإصدار `0.7`).
- **معاملات الاستعلام (`Query Parameters`):** خيارات إضافية للترتيب أو التصفية تأتي بعد علامة `?` مثل `/users?page=2&limit=10`. ولأن العميل قد يرسلها أو يغفلها، نعرّف حقولها كـ `Option<u32>` مع سمة `#[derive(Deserialize)]` من مكتبة `serde` كي تفكّها تلقائيًا.

لاحظ أيضًا صياغة التفكيك `Path(id): Path<u64>` في المثال التالي: لأن `Path` هو هيكل صفّي (`Tuple Struct`) يغلّف القيمة بداخله، فإن كتابة `Path(id)` تفكّ الغلاف مباشرةً في التوقيع فتستخدم المتغيّر `id` كـ `u64` صافٍ داخل جسم الدالة:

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

عند زيارة `GET /users?page=2&limit=10`، يحلّل `Query<Pagination>` الاستعلام ويملأ `q.page = Some(2)` و `q.limit = Some(10)`. أما عند زيارة `GET /users` دون أي معاملات، فيُرجع `unwrap_or` القيم الافتراضية الآمنة `page=1, limit=20` دون أي فشل.

العناوين والاستعلامات مثالية للأرقام والمرشّحات القصيرة، لكن ماذا لو أراد العميل إنشاء عنصر جديد يحمل عنوانًا ووصفًا وعشرات الحقول؟ لا نضع بيانات كبيرة أو حساسة داخل الرابط؛ بل نرسلها في **جسم الطلب** بصيغة **`JSON`**.

## 3. استقبال وإرسال `JSON` عبر `serde` و `axum::Json`

صيغة **`JSON`** هي اللغة النصية المشتركة التي تتفاهم بها معظم تطبيقات الويب والجوال مع الخوادم (مثل `{"title": "Learn Axum"}`). للتعامل معها في Rust بأمان كامل للأنواع، نعتمد على مكتبة **`serde`** عبر عمليتين متعاكستين:
- **فكّ التسلسل (`Deserialize`):** تحويل نص `JSON` الوارد من الشبكة إلى هيكل Rust مقيّد بالأنواع (مثل `CreateItem`).
- **التسلسل (`Serialize`):** تحويل هيكل Rust (مثل `ItemReply`) إلى نص `JSON` صالح لإرساله في الاستجابة.

المميّز في غلاف **`axum::Json<T>`** أنه يؤدي الدورين معًا بأناقة لافتة:
- عندما تضعه **كمعامل للدالة** (`Json(input): Json<CreateItem>`)، يعمل كمستخرج يقرأ جسم الطلب، يتحقق من وجود ترويسة `application/json`، ويفكّ النص إلى `CreateItem` (أو يرفض الطلب تلقائيًا بـ `400`/`422` إذا كان النص تالفًا أو ناقص الحقول).
- وعندما تضعه **كقيمة مُرجَعة** (`-> (StatusCode, Json<ItemReply>)`)، يحوّل الهيكل إلى `JSON` ويضبط ترويسة `content-type: application/json` تلقائيًا في الرد.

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

لنجرّب إرسال طلب `POST` حقيقي يحمل جسم `JSON` إلى المسار `/items` مع ترويسة `content-type`:

```bash
curl -i -X POST http://127.0.0.1:3000/items \
  -H "content-type: application/json" \
  -d '{"title":"Learn Axum"}'
```

يعيد الخادم رمز `201 Created` مع جسم `JSON` مطابق تمامًا لهيكل `ItemReply`:

```http
HTTP/1.1 201 Created
content-type: application/json

{"id":1,"title":"Learn Axum"}
```

حتى هذه اللحظة، يعمل كل معالج في خادمنا بمعزلٍ تام عن الآخر: تنتهي المتغيّرات المحلية بمجرد إرسال الاستجابة، ولا يتذكر الخادم شيئًا من الطلب السابق. لكن التطبيقات الحقيقية تحتاج إلى **حالة مشتركة** تعيش طوال عمر الخادم (مثل عدّاد زيارات، أو إعدادات التطبيق، أو حوض اتصالات قاعدة البيانات). كيف نشاركها بأمان بين آلاف الطلبات المتزامنة؟

## 4. مشاركة الحالة بين الطلبات (`State<Arc<...>>`)

تخيّل أن لدينا عدّاد زيارات نريد زيادته مع كل طلب يصل إلى `/visits`. في خادم `Axum` الذي يعمل فوق `Tokio`، قد يصل عشرون طلبًا في اللحظة نفسها وتُنفَّذ على عدة خيوط معالجة بالتوازي. هنا يقف نظام الملكية في Rust حارسًا يمنع سباقات البيانات (`Data Races`) منذ وقت الترجمة.

لحلّ هذه المعادلة نجمع لبنتين مألوفتين من المكتبة القياسية:
1. **`Arc<T>` (عدّاد مراجع ذرّي):** يسمح لجميع الطلبات بمشاركة ملكية **النسخة نفسها في الذاكرة** عبر خيوط متعددة. عندما ينسخ `Axum` الحالة لكل طلب عبر `Arc::clone`، فإنه يزيد عدّاد المراجع فقط بتكلفة شبه معدومة (`O(1)`) دون نسخ البيانات نفسها.
2. **التعديل الداخلي الآمن (`AtomicU64` أو `RwLock`/`Mutex`):** لأن `Arc<T>` يمنح قراءة مشتركة (`&T`) فقط، نستخدم نوعًا ذرّيًا مثل `AtomicU64` (للأرقام والعدّادات) أو `RwLock` (للهياكل الأكبر) كي نعدّل القيمة بأمان من عدة خيوط معًا.

نربط الحالة بالموجّه مرة واحدة عند بنائه عبر `.with_state(state)`، ثم نستلمها داخل أي معالج عبر المستخرج `State(state): State<Arc<VisitCounter>>`:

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

عند كل زيارة إلى `GET /visits`، تزيد العملية الذرّية `fetch_add(1, ...)` العدّاد المشترك خطوةً واحدةً دون أن تضيع أي زيادة حتى لو وصل مئة طلب في الميكروثانية نفسها، فيطبع الخادم `visits=1` ثم `visits=2` وهكذا.

### خطأ قريب (Near-Miss): استخدام `Rc<T>` بدل `Arc<T>` للحالة المشتركة

قد يتساءل المبتدئ: «أليس `Rc<T>` أيضًا مؤشّر مشاركة مرجعي؟ لماذا لا أستخدمه بدل `Arc<T>`؟» السبب أن `Rc<T>` يعدّل عدّاد مراجعه بعمليات عادية غير ذرّية، فلو تشاركه خيطان معًا لتلف العدّاد فورًا! لذلك يشترط `Axum` أن تكون الحالة المشتركة `Send + Sync`، ويرفض المترجم `Rc<T>` قبل أن يشتغل الخادم أصلًا:

```rust
use std::rc::Rc;

fn require_send_sync<T: Send + Sync>(_: T) {}

// ❌ تمرير Rc<T> كحالة مشتركة لخادم Axum متعدد الخيوط بدل Arc<T>
require_send_sync(Rc::new(String::from("cfg"))); // E0277: `Rc<String>` is not Send/Sync
```

**لماذا يفشل؟** لأن `Tokio` قد ينقل مهمة الطلب بين خيوط متعددة، وهو ما يتطلب قيد `Send + Sync + 'static`؛ لذا استخدم **`Arc<T>`** دائمًا لحالة خوادم الويب.

إلى هنا أتقنّا بناء خادم **يستقبل** طلبات `HTTP` ويردّ عليها. الآن لنعكس الاتجاه: ماذا لو احتاج برنامجك في Rust هو نفسه إلى **إرسال طلب `HTTP`** إلى خادم آخر (مثل بوابة دفع أو خدمة طقس أو خادمنا على المنفذ `3000`)؟ هنا ننتقل إلى **`reqwest`**.

## 5. إرسال طلب `HTTP` فعلي بـ `reqwest`

عندما يتصل برنامجك بخادم خارجي عبر الإنترنت، هناك كلفة خفية في كل اتصال جديد: فتح اتصال `TCP` وإجراء مصافحة تشفير `TLS` قد يستغرق عشرات المللي ثوانٍ. إذا أنشأت عميلًا جديدًا مع كل طلب، فستدفع هذه الكلفة مرارًا وتكرارًا وتستنزف منافذ جهازك.

لذلك صُمّمت مكتبة **`reqwest`** حول كائن واحد محوري هو **`reqwest::Client`** يحتفظ داخليًا بـ **حوض اتصالات جاهزة (`Connection Pool`)** يُعيد استخدام الاتصالات المفتوحة تلقائيًا. أنشئه مرة واحدة في بداية برنامجك (ونسخه عبر `.clone()` رخيص جدًا لأنه مبني على `Arc` داخليًا)، واضبط له دائمًا **مهلة زمنية صريحة (`timeout`)** حتى لا يعلّق برنامجك إلى الأبد إذا توقّف الخادم البعيد عن الرد.

لاحظ أن قراءة الاستجابة في `reqwest` تمرّ بمرحلتَي `.await` واضحتين:
1. **`.send().await?`:** يرسل الطلب عبر الشبكة وينتظر وصول سطر الحالة وترويسات الرد فقط (يمكنك هنا فحص `resp.status()` فورًا).
2. **`.json::<ItemReply>().await?`:** يقرأ جسم الاستجابة القادم من الشبكة ويفكّ تسلسله عبر `serde` مباشرةً إلى هيكل `ItemReply`.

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

عند تشغيل هذا العميل أمام خادم يردّ برمز `200 OK` وجسم `{"id":1,"title":"Learn Axum"}`، يطبع البرنامج المخرج الفعلي التالي:

```text
status=200 OK
fetched: #1 Learn Axum
```

**قاعدة ذهبية مع `reqwest`:** لا تضع `reqwest::Client::new()` داخل معالج طلب أو داخل حلقة تكرار؛ أنشئ عميلًا واحدًا بمهلة واضحة وشاركه عبر `State<Arc<...>>` لتستفيد من `Connection Pooling` وتحافظ على سرعة خادمك.

الآن رأينا `Axum` للخوادم و `reqwest` للعملاء، لكن بقي سؤال مهم يربط الصورة كلها: أين يقع **`hyper`** بينهما، ولماذا تفصل منظومة Rust بين هذه الحزم الثلاث بدل جمعها في إطار واحد ضخم؟

## 6. ما الذي يعمل تحت الغطاء؟ النموذج الذهني لـ `hyper`

تعتمد منظومة الويب في Rust على مبدأ **الفصل الطبقي**: بدل أن يعيد كل إطار ويب كتابة محلّل بروتوكول `HTTP/1.1` و `HTTP/2` من الصفر (وهو عمل معقّد وحساس أمنيًا)، تتشارك المنظومة محرّكًا واحدًا فائق السرعة هو **`hyper`**.

يعمل **`hyper`** مباشرةً فوق مقابس `TCP` ليقرأ البايتات الخام ويحوّلها إلى طلبات واستجابات `HTTP` مهيكلة. فوقه تجلس **`tower`** لإضافة طبقات الوسيط المشتركة (المهل، التتبّع، حدود التزامن)، ثم يجلس **`Axum`** في جهة الخادم ليمنحك `Router` والمستخرجات، ويجلس **`reqwest`** في جهة العميل ليمنحك واجهة مريحة مع `TLS` وحوض الاتصالات:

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

هذا الفصل يفسّر لماذا نادرًا ما تكتب تطبيقات الأعمال اليومية بـ `hyper` مباشرةً، ومع ذلك تستفيد من سرعته وأمانه في كل سطر تكتبه بـ `Axum` أو `reqwest`:

| الحزمة | الدور الأساسي | متى تختارها؟ |
| --- | --- | --- |
| **`Axum`** | إطار بناء خوادم `HTTP` بموجّه ومستخرجات مقيّدة بالأنواع | بناء واجهات `REST` وخدمات الويب الإنتاجية بأقل تعقيد |
| **`reqwest`** | عميل `HTTP` مريح مع `TLS` و `JSON` و `Connection Pooling` | استدعاء أي واجهة `HTTP` خارجية من داخل برنامج Rust |
| **`hyper`** | محرّك `HTTP/1.1` و `HTTP/2` منخفض المستوى فائق الأداء | بناء بروكسي مخصص، موازن أحمال، أو بوابة شبكة منخفضة المستوى |

## مثال عملي: نمذجة موجّه `HTTP` وحالة مشتركة بـ `std` فقط

لترسيخ كل ما تعلّمناه (التوجيه حسب الفعل والمسار، استخراج معامل المسار، ومشاركة الحالة عبر `Arc<VisitCounter>`) دون أي حزم خارجية، لنشغّل هذا النموذج المصغّر بـ `std` فقط الذي يحاكي بالضبط ما يفعله موجّه `Axum` عند وصول ثلاثة طلبات مختلفة:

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

> **حزمة عملية:** راجع تطبيق `Axum` الكامل مع الاختبارات في [`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs) ووحدة أنماط `REST` في [`examples/level-05-web-db/src/rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs).

> **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_user_id` و `admit_request` و `probe_status` و `EnvSecret::from_non_empty` في [`ex-05-web-db::http_probes`](../exercises/ex-05-web-db/src/http_probes.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق نموذج المستخرجات في `Axum`؟** لأنه ينقل التحقق من شكل المسار والاستعلام وجسم `JSON` إلى توقيع الدالة وقت الترجمة، فتبقى دوال المعالجة قصيرة ومقروءة وخالية من كود التقطيع والتحليل المتكرر.
- **متى تحتاج للنزول إلى `hyper` أو الانتقال لبروتوكول آخر؟** عندما تبني بروكسي مخصصًا يتلاعب بإطارات `HTTP/2` الخام (`hyper`)، أو عندما تحتاج عقدًا ثنائيًا عالي الإنتاجية بين خدمات داخلية (راجع `gRPC` في الدرس التالي **5.1ب**).

## خطأ شائع

> **الخطأ:** إنشاء `reqwest::Client::new()` داخل كل طلب `HTTP` أو استخدام `reqwest::blocking` داخل دالة `async` تعمل على `Tokio`.
> **التصحيح:** أنشئ **`reqwest::Client`** مرة واحدة بمهلة صريحة (`timeout`) وشاركه عبر `State<Arc<...>>` للاستفادة من `Connection Pooling`، والتزم بـ `.send().await` غير المتزامن داخل `Tokio`.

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

بعد أن أتقنت بناء خادم `Axum` وعميل `reqwest`، يحين وقت السؤال الحقيقي قبل نشر خدمتك على الإنترنت: ماذا يحدث عندما يرسل مهاجم جسم `JSON` بحجم 500 ميغابايت، أو تنهمر عشرة آلاف طلبة فجأة، أو تتكرر عملية دفع بسبب انقطاع الشبكة؟ يغطي هذا الملحق أربع طبقات تحصين أساسية تحوّل خادمك التعليمي إلى خدمة إنتاجية صلبة.

### أ) ترتيب المستخرجات (`FromRequestParts` مقابل `FromRequest`) و `#[axum::debug_handler]`

ينقسم طلب `HTTP` داخل `Axum` إلى نصفين مختلفين في طريقة قراءتهما: **أجزاء الرأس (`Parts`)** مثل المسار والاستعلام والترويسات والحالة المشتركة، ويمكن قراءتها مرات متعددة لأنها بيانات صغيرة ثابتة في الذاكرة عبر سمة **`FromRequestParts`**؛ أما **جسم الطلب (`Body`)** فهو تدفّق بايتات يأتي من مقبس الشبكة ويُستهلك بالملكية (`Move`) مرة واحدة فقط عبر سمة **`FromRequest`** (مثل `Json<T>` أو `String` أو `Bytes`).

- **القاعدة الذهبية:** ضع مستخرج الجسم (`Json<T>`) **آخر معامل ووحيدًا** في دالة المعالج، لأن قراءته تستهلك جسم الطلب بالكامل فلا يبقى ما يقرؤه مستخرج ثانٍ بعده.
- **تفكيك أخطاء المترجم بـ `#[axum::debug_handler]`:** عندما تخطئ في ترتيب المستخرجات أو تحمل قفلًا غير `Send` عبر `.await`، قد تبدو رسالة المترجم طويلة؛ أضف `#[axum::debug_handler]` (من ميزة `macros` في `axum`) فوق الدالة لتشير فورًا إلى السطر المخالف بصفر كلفة وقت التشغيل.
- **توحيد الاستجابات بـ `Result<Json<T>, AppError>`:** لأن توقيع `-> impl IntoResponse` يشترط نوعًا ملموسًا واحدًا لجميع فروع `if`/`else`، عرّف `enum AppError` يطبّق `IntoResponse` ليصبح المعالج نظيفًا مع معامل `?`.

يوضح الخطأ القريب التالي لماذا يستحيل استهلاك جسم الطلب مرتين وفق قواعد الملكية في Rust (`E0382`):

```rust
struct HttpRequest { body: Vec<u8> }
fn extract_body(req: HttpRequest) -> Vec<u8> { req.body }

// ❌ محاولة تمرير مستخرجَين يستهلكان جسم الطلب (مثل Json<T> ثم String)
let req = HttpRequest { body: b"{}".to_vec() };
let _first = extract_body(req);
let _second = extract_body(req); // E0382: use of moved value: `req`
```

### ب) حماية الموارد، عزل مسابير الصحة (`/healthz` و `/readyz`)، والإيقاف السلس

تخيّل أن خادمك يواجه موجة طلبات مفاجئة تتجاوز قدرته: إذا سمحت لجميع الطلبات بالاصطفاف في طابور لا نهائي، ستنفد الذاكرة ويتأخر الرد للجميع (حتى الطلبات البسيطة)، ثم يظنّ نظام التشغيل أو `Kubernetes` أن الخادم مات فيقتله ويعيد تشغيله في حلقة لا تنتهي (`CrashLoopBackOff`)!

لمنع هذا الانهيار، تجمع خوادم الإنتاج أربعة سدود متكاملة من منظومة `Axum` و `tower`:

- **`DefaultBodyLimit::max(64 * 1024)`:** يقلّص الحد الأقصى لحجم جسم الطلب من الافتراضي (`2 MiB`) إلى `64 KiB` لنقاط `JSON` لحماية الذاكرة من هجمات استنزافها (`OOM DoS`).
- **`LoadShedLayer` فوق `ConcurrencyLimitLayer` و `TimeoutLayer`:** يحدّ `ConcurrencyLimitLayer` عدد الطلبات النشطة معًا، ويُسقط `LoadShedLayer` الفائض فورًا برمز `503` بدل تراكم الطوابير، بينما يحوّل **`HandleErrorLayer`** أخطاء `tower` (`BoxError`) إلى `StatusCode` لأن `Router` يشترط `Error = Infallible`.
- **عزل `/healthz` و `/readyz`:** افصل مسبار الحياة (`/healthz` بلا قفل ولا قاعدة بيانات) ومسبار الجاهزية (`/readyz` بفحص `SELECT 1` بزمن $O(1)$) خارج حوض `LoadShedLayer` الخاص بمسارات الأعمال عبر `probes.merge(api)` حتى يبقى المسبار مستجيبًا تحت ذروة الحمل.
- **الإيقاف السلس (`with_graceful_shutdown`):** عند وصول إشارة الإغلاق (`SIGTERM`) أثناء التحديث، يتوقف الخادم عن قبول اتصالات جديدة لكنه يمنح الطلبات الجارية مهلةً لإتمام عملها بسلام بدل قطعها في منتصف عملية دفع أو كتابة.

```rust
// [خارجي: يتطلب axum = "0.8" و tower = "0.5" و tokio = "1"]
use axum::{
    error_handling::HandleErrorLayer, extract::DefaultBodyLimit, http::StatusCode,
    routing::get, BoxError, Router,
};
use std::time::Duration;
use tower::{
    limit::ConcurrencyLimitLayer, load_shed::LoadShedLayer,
    timeout::TimeoutLayer, ServiceBuilder,
};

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

عند تصميم واجهات `REST` حقيقية (خاصة المالية منها)، لا يكفي إرجاع `JSON`؛ بل تحلّ أربعة أنماط معيارية (وفق **RFC 9110** و **RFC 9457**) أعقد مشكلات الشبكات غير الموثوقة:

- **`Idempotency-Key` لمنع الخصم المزدوج:** إذا انقطع الإنترنت بعد وصول طلب الدفع إلى الخادم وقبل وصول الرد للهاتف، سيعيد الهاتف المحاولة. ربط كل عملية بزوج `(tenant_id, idempotency_key)` وبصمة `HMAC-SHA256` للحمولة يعيد النتيجة الأولى نفسها دون خصمٍ ثانٍ، ويرفض أي حمولة مختلفة للمفتاح نفسه بـ `409 Conflict`.
  - راجع التنفيذ المرجعي في [`examples/level-05-web-db/src/rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs) والمختبر في [`exercises/ex-05-web-db/src/rest_patterns/idempotency.rs`](../exercises/ex-05-web-db/src/rest_patterns/idempotency.rs).
- **الطلبات الشرطية (`ETag` و `If-Match` و `If-None-Match`):** يستخدم `If-None-Match` المقارنة الضعيفة لتوفير البيانات (`304 Not Modified`)، بينما يفرض `If-Match` المقارنة القوية (يرفض `W/"..."` بـ `412 Precondition Failed`) لمنع **الكتابة المفقودة (`Lost Update`)** (`RFC 9110 §8.8.3`). وفي `rest_patterns.rs` يعتمد `EntityTag::try_new` تعداد **`EntityTagStrength::{Strong, Weak}`** الصريح بدل `bool` خام لمنع خلط الوسوم الضعيفة بالقوية.
- **ترقيم الصفحات بالمؤشر (`Keyset Cursor`) و `OpenAPI`/`utoipa`:** استبدل بـ `OFFSET` البطيء (الذي يمسح كل الصفوف السابقة) مؤشرًا حتميًا `WHERE (created_at, id) < ($1, $2)` بتعقيد $O(\log N)$، وولّد عقد `OpenAPI` بـ `utoipa` لاكتشاف كسر التوافق تلقائيًا في CI. راجع مختبر [`exercises/ex-05-web-db/src/rest_patterns/etag_cursor.rs`](../exercises/ex-05-web-db/src/rest_patterns/etag_cursor.rs).
- **أخطاء `RFC 9457` ومنع `Mass Assignment`:** أرجع الأخطاء بصيغة `application/problem+json` دون تسريب أخطاء SQL الداخلية، وحصّن هياكل الإدخال (`DTO`) بسمة `#[serde(deny_unknown_fields)]` لرفض أي حقل دخيل يحاول المهاجم حقنه.

### د) حقن الأسرار بفشل مغلق (`EnvSecret` ومنع `CWE-798`)

من أخطر أخطاء النشر كتابة قيمة احتياطية صلبة داخل الشيفرة مثل `unwrap_or("dev-secret")`؛ لأن نسيان ضبط متغير البيئة على خادم الإنتاج يعني أن الخادم سيعمل بصمت بسرّ مكشوف قابل للتخمين (**CWE-798 / Fail-Open**).

القاعدة الصارمة هي **الفشل المغلق (`Fail-Closed`)**: إذا كان متغير السر مفقودًا أو فارغًا، يرفض الخادم الإقلاع فورًا برسالة واضحة بدل العمل بحماية وهمية، مع تغليف الأسرار بأنواع تصفّر الذاكرة عند الإسقاط وتحجب الطباعة في `Debug` كما في [`examples/secret-primitives/src/lib.rs`](../examples/secret-primitives/src/lib.rs):

```rust
#[derive(Debug, PartialEq, Eq)]
enum SecretError { Missing(&'static str), Empty(&'static str) }

struct EnvSecret(String);
impl EnvSecret {
    fn parse(
        var: &'static str,
        raw: Result<String, std::env::VarError>,
    ) -> Result<Self, SecretError> {
        let val = raw.map_err(|_| SecretError::Missing(var))?;
        if val.trim().is_empty() {
            return Err(SecretError::Empty(var));
        }
        Ok(Self(val))
    }
    fn len(&self) -> usize { self.0.len() }
}

let blank = EnvSecret::parse("APP_KEY", Ok("   ".into())).err();
assert_eq!(blank, Some(SecretError::Empty("APP_KEY")));
let secret = EnvSecret::parse("APP_KEY", Ok("sk_live_injected_token".into())).unwrap();
println!("env_secret_len={}", secret.len());
// env_secret_len=22
```

---

- ابدأ دائمًا بمسارات واضحة ومستخرجات مقيّدة بالأنواع (`Path`، `Query`، `Json`، و `State<Arc<T>>`) في **`Axum 0.8`** فوق محرّك **`hyper`**.
- أنشئ **`reqwest::Client`** واحدًا بمهلة صريحة وشاركه للاستفادة من **Connection Pooling** بدل إنشائه في كل طلب.
- عند الانتقال للإنتاج، فعّل **`DefaultBodyLimit`** و **`LoadShedLayer`** فوق **`ConcurrencyLimitLayer`** مع عزل `/healthz`/`/readyz`، و **`with_graceful_shutdown`**، وحقن الأسرار بفشل مغلق (**`EnvSecret`**).

**المصادر:** [`docs.rs/axum`](https://docs.rs/axum)، [`hyper.rs`](https://hyper.rs)، [`docs.rs/reqwest`](https://docs.rs/reqwest)، [`docs.rs/tower`](https://docs.rs/tower)، [`docs.rs/tower-http`](https://docs.rs/tower-http)، [RFC 9110 — HTTP Semantics](https://datatracker.ietf.org/doc/html/rfc9110)، [RFC 9457 — Problem Details](https://datatracker.ietf.org/doc/html/rfc9457)، [`docs.rs/utoipa`](https://docs.rs/utoipa) | **السابق:** [4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](../level-04-concurrency-and-tokio/06-distributed-consensus-and-dst.md) | **التالي:** [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **الدليل:** [دليل المستوى](./README.md)
