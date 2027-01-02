# 5.1 واجهات الويب و `HTTP`: `Axum` و `hyper` و `reqwest`

عندما تفتح موقعًا في متصفّحك أو تطلب بيانات حسابك من تطبيق على هاتفك، يدور حوار بسيط جدًا عبر الشبكة بين طرفين: **العميل (`Client`)** الذي يرسل رسالة يطلب فيها شيئًا، و**الخادم (`Server`)** وهو برنامج يعمل باستمرار وينتظر هذه الرسائل ليردّ عليها.

تُنَظَّم هذه المحادثة وفق لغة قياسية متفق عليها تُسمّى **بروتوكول نقل النص التشعّبي (`HTTP` — Hypertext Transfer Protocol)**.

يتكوّن كل **طلب `HTTP` (`Request`)** من ثلاثة أجزاء بسيطة: سطر البداية الذي يحدّد «ماذا تريد؟» و«أين؟» (مثل `GET /hello/Nadia`)، و**الترويسات (`Headers`)** وهي بطاقات وصف صغيرة (مثل نوع البيانات)، وأخيرًا **الجسم (`Body`)** وهو البيانات نفسها عند إرسال نموذج أو ملف.

يردّ الخادم برسالة مماثلة تُسمّى **استجابة `HTTP` (`Response`)** تبدأ بـ **رمز حالة (`Status Code`)** يخبر العميل بنتيجة الطلب فورًا (مثل `200 OK` للنجاح أو `404 Not Found` لعدم وجود الصفحة)، تتبعها ترويسات الوصف ثم جسم الرد (نص عادي أو `JSON` أو صفحة ويب).

لتصوّر الأدوار الثلاثة التي سنستخدمها في لغة Rust، تخيّل مكتب بريد منظمًا:
- **`Axum`** هو موظّف الاستقبال المنظّم في خادمك: يستقبل الرسائل الواردة، يقرأ العنوان المطلوب، يفرز البيانات بأمان، ويسلّم كل رسالة للدالة المناسبة لتوليد الرد.
- **`reqwest`** هو ساعي البريد الصادر من برنامجك: عندما يحتاج برنامجك هو نفسه إلى سؤال خادم آخر عبر الشبكة، يتولى `reqwest` إرسال الطلب واستلام الرد بسهولة.
- **`hyper`** هو شبكة الشاحنات السريعة تحت الاثنين: محرّك منخفض المستوى يقرأ بايتات الشبكة الخام ويفكّ شفرة `HTTP` بسرعة فائقة دون أن تضطر للتعامل معه يدويًا في أغلب مشاريعك.

*(حدود التشبيه: على عكس مكتب البريد الحقيقي الذي يعالج زبونًا تلو الآخر، يعمل خادم `Axum` بشكل غير متزامن فوق `Tokio` ليخدم آلاف الطلبات المتزامنة معًا دون أن يجمّد أحدها الآخر).*

**خريطة الدرس:** تشغيل أصغر خادم `Axum` ورؤية استجابته ← التوجيه وأفعال `HTTP` ← استخراج معاملات `Path` و`Query` ← تبادل `JSON` عبر `serde` ← مشاركة الحالة بـ `State<Arc<...>>` ← إرسال طلبات بـ `reqwest` ودور `hyper` في الطبقة السفلى ← أنماط واجهات الويب التمثيلية (`REST`: `Idempotency-Key` و`ETag` والترقيم المفتاحي) ← ملحق التحصين الإنتاجي.

> **حدود الملكية والترابط المنهجي:** يبني هذا الدرس (**5.1**) أساسيات خدمات `HTTP` باستخدام `Axum` و `reqwest` و `hyper` فوق أساسيات `async`/`await` في Rust.

- **قراءة تعمّقية اختيارية (وقت التشغيل `Tokio` والمهام غير المتزامنة):** [4.5 أوقات التشغيل غير المتزامنة (`Tokio`)](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md).
- **للتوسّع في خدمات `gRPC` (بروتوكول استدعاء الإجراءات البعيدة الثنائي) وطبقات الوسيط (`tower`):** راجع [5.1ب خدمات gRPC وطبقات الوسيط](01b-grpc-tonic-and-tower-middleware.md).

## أول خادم ويب يعمل فعليًا بـ `Axum`

عندما تريد بناء خادم ويب حقيقي يستقبل طلبات `HTTP` على مسارات مختلفة ويردّ عليها، لا أحد يرغب في كتابة محلّل بروتوكول شبكي من الصفر.

يعمل خادم `Axum` كبدّالة هاتفية آلية تستقبل المكالمات عبر خط مفتوح (`TcpListener`) وتوجّه كل مسار عبر جدول تحويل (`Router`) إلى الدالة المختصة؛ غير أن `Axum` يتجاوز البدّالة التقليدية بقدرته على خدمة آلاف الطلبات بالتزامن فوق `Tokio` دون حجز خط مستقل لكل متصل.

قبل قراءة الشيفرة، تعرّف بسرعة على القطع الأربع التي سنراها فيها:
- **`Router`:** جدول التوجيه الذي يخبر `Axum` أي دالة تُنفَّذ عند زيارة كل مسار.
- **`async fn` (المعالج / `Handler`):** دالة غير متزامنة تستقبل الطلب وتعيد الرد دون تعطيل بقية الطلبات.
- **`TcpListener::bind(...)`:** فتح «باب شبكة» على جهازك المحلي `127.0.0.1` وعلى المنفذ `3000` لاستقبال الاتصالات.
- **`#[tokio::main]`:** سمة تشغّل محرّك المهام غير المتزامنة `Tokio` تلقائيًا حول `main` لتنفيذ `.await`.

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{extract::Path, routing::get, Router};

async fn health() -> &'static str {
    "ok"
}

async fn hello(Path(name): Path<String>) -> String {
    format!("Hello, {name}!")
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new()
        .route("/health", get(health))
        .route("/hello/{name}", get(hello));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await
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

يفصل هذا الهيكل بين قبول الاتصالات (`TcpListener::bind` + `axum::serve`) وبين منطق المسارات داخل `Router`؛ وبمجرد أن تعيد `hello` قيمة `String`، يتولّى `Axum` تلقائيًا ضبط `200 OK` و`content-type: text/plain; charset=utf-8` وحساب `content-length` دون أي تلاعب يدوي بالترويسات.

الآن بعد أن رأينا الصورة الكاملة تعمل أمامنا، لنفكّك كل لبنة بهدوء ونتقنها واحدةً تلو الأخرى، بدءًا من كيفية فهم الخادم لنية كل طلب عبر التوجيه وأفعال `HTTP`.

## 1. التوجيه وأفعال `HTTP` (`Routing & HTTP Methods`)

قد يحمل المسار نفسه — مثل `/notes` — معاني مختلفة تمامًا بين قراءة الملاحظات أو إنشاء ملاحظة جديدة أو حذفها؛ واختراع مسارات نصية متفرقة مثل `/getAllNotes` و `/createNewNote` يجعل الواجهة فوضوية ويصعب توقّعها.

لهذا يفصل `HTTP` بين **المورد (`Path`)** و**الفعل (`Method`)** كما لو كنت تقف أمام شباك واحد في المكتبة فتقول للموظف: «أريد استعارة هذا الكتاب» أو «أريد إرجاعه» بدل فتح مبنى مستقل لكل عملية. والفارق المهم عن شباك المكتبة أن البروتوكول يفرض دلالات قياسية للأمان والتكرار، فـ `GET` لا يغيّر حالة الخادم، بينما `POST` ينشئ موردًا جديدًا:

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
    Router::new().route("/notes", get(list_notes).post(create_note))
        .route("/notes/{id}", delete(remove_note))
}
```

تجميع `get(list_notes).post(create_note)` على المسار نفسه يربط دلالة الفعل بمسار المورد دون تكرار؛ وإرجاع `(StatusCode::CREATED, "created")` أو `StatusCode::NO_CONTENT` يضبط رمز الحالة بدقة، بينما يردّ `Axum` تلقائيًا بـ `405 Method Not Allowed` لأي فعل غير مسجّل مثل `PUT /notes`.

جميل! الآن يستطيع خادمنا التمييز بين المسارات والأفعال. لكن في تطبيقات الواقع، نحتاج إلى قراءة قيم متغيّرة يضعها العميل داخل الرابط نفسه مثل رقم المستخدم `42` أو رقم الصفحة `?page=2`. كيف نستخرجها بأمان دون تقطيع نصوص يدوي معرّض للأخطاء؟ هنا يأتي دور **المستخرجات (`Extractors`)**.

## 2. استخراج البيانات من المسار والاستعلام (`Path` و `Query`)

تقطيع نص الرابط يدويًا عند كل `/` وتحويله إلى `u64` ثم إرجاع `400 Bad Request` عند الخطأ في بداية كل معالج عملٌ مُرهق ومصدر شائع للثغرات والأخطاء.

يمكن النظر إلى طلب `HTTP` كمظروف بريدي يُكتب عليه رقم الشقة في العنوان الخارجي لتحديد المستلم بدقة، وتُضاف بجانبه خانات اختيارية مثل «مستعجل». يؤدي **مسار الرابط (`Path`)** دور رقم الشقة، وتؤدي **معاملات الاستعلام (`Query`)** دور الخانات الاختيارية بعد علامة `?`؛ وبخلاف البريد الورقي، يتدخل `Axum` تلقائيًا فيرفض الطلب فورًا بـ `400 Bad Request` قبل تشغيل دالتك إذا فشل تحويل النص إلى النوع المطلوب.

يحلّ `Axum` مشكلة التقطيع اليدوي بمفهوم **المستخرِج (`Extractor`)**: نوع غلاف (مثل `Path<u64>` أو `Query<Pagination>`) تضعه كمعامل في توقيع دالة المعالج، فيفكّه `Axum` تلقائيًا قبل استدعاء دالتك.

أولًا، نستخدم **`Path<u64>`** مع صياغة الأقواس المعقوفة الجديدة في `Axum 0.8` (`/users/{id}` بدل `:id` القديمة)، ونفكّ الغلاف مباشرةً في التوقيع عبر `Path(id): Path<u64>`:

```rust
// [خارجي: يتطلب axum = "0.8"]
use axum::{extract::Path, routing::get, Router};

async fn get_user(Path(id): Path<u64>) -> String {
    format!("user #{id}")
}

fn user_by_id_router() -> Router {
    Router::new().route("/users/{id}", get(get_user))
}
```

ينقل المستخرج `Path<u64>` تحويل المقطع النصي والتحقق من صلاحيته إلى ما قبل استدعاء `get_user`؛ فالمسار `/users/abc` يُرفض تلقائيًا بـ `400 Bad Request` قبل أن تعمل دالتك أصلًا.

ثانيًا، لاستخراج معاملات الاستعلام الاختيارية بعد `?` (مثل `/users?page=2&limit=10`)، نعرّف هيكلًا بحقول `Option<u32>` مع `#[derive(Deserialize)]` ونستلمه عبر **`Query<Pagination>`**:

```rust
// [خارجي: يتطلب axum = "0.8" و serde = { version = "1", features = ["derive"] }]
use axum::{extract::Query, routing::get, Router};
use serde::Deserialize;

#[derive(Deserialize)]
struct Pagination {
    page: Option<u32>,
    limit: Option<u32>,
}

async fn list_users(Query(pagination): Query<Pagination>) -> String {
    let page = pagination.page.unwrap_or(1);
    let limit = pagination.limit.unwrap_or(20);
    format!("page={page}, limit={limit}")
}

fn users_query_router() -> Router {
    Router::new().route("/users", get(list_users))
}
```

لأن حقلَي `Pagination` اختياريان (`Option<u32>`)، ينجح طلب `GET /users` بالقيم الافتراضية (`1` و`20`) بينما يرفض `Axum` تلقائيًا أي قيمة غير رقمية مثل `?page=abc` برمز `400 Bad Request` قبل دخول `list_users`.

العناوين والاستعلامات مثالية للأرقام والمرشّحات القصيرة، لكن ماذا لو أراد العميل إنشاء عنصر جديد يحمل عنوانًا ووصفًا وعشرات الحقول؟ لا نضع بيانات كبيرة أو حساسة داخل الرابط؛ بل نرسلها في **جسم الطلب** بصيغة **`JSON`**.

## 3. استقبال وإرسال `JSON` عبر `serde` و `axum::Json`

تمرير بيانات كبيرة أو متشعبة داخل نص الرابط أمرٌ غير عملي وغير آمن، كما أن تحليل نصوص `JSON` يدويًا معرّض لأخطاء الأنواع والحقول الناقصة.

تعمل مكتبة **`serde`** مع **`JSON`** كاستمارة شحن جمركية موحّدة: عند الاستلام تقرأ حقول الاستمارة وتحوّلها إلى سجل منظّم في برنامجك، وعند الإرسال تطبع استمارة مطابقة يقرؤها الطرف الآخر بلا لبس. وبفضل نظام الأنواع في Rust تفحص `serde` تطابق الحقول وقت الترجمة وتُغلق الطلب تلقائيًا بـ `400`/`422` عند أي انحراف:
- **فكّ التسلسل (`Deserialize`):** تحويل نص `JSON` الوارد من الشبكة إلى هيكل Rust مقيّد بالأنواع (مثل `CreateItem`).
- **التسلسل (`Serialize`):** تحويل هيكل Rust (مثل `ItemReply`) إلى نص `JSON` صالح لإرساله في الاستجابة.

المميّز في غلاف **`axum::Json<T>`** أنه يؤدي الدورين معًا بأناقة لافتة:
- عندما تضعه **كمعامل للدالة** (`Json(input): Json<CreateItem>`)، يعمل كمستخرج يقرأ جسم الطلب، يتحقق من ترويسة `application/json`، ويفكّ النص إلى `CreateItem` (أو يرفض الطلب تلقائيًا بـ `400`/`422`).
- وعندما تضعه **كقيمة مُرجَعة** (`-> (StatusCode, Json<ItemReply>)`)، يحوّل الهيكل إلى `JSON` ويضبط ترويسة `content-type: application/json` تلقائيًا في الرد.

```rust
// [خارجي: يتطلب axum = "0.8" و serde = { version = "1", features = ["derive"] }]
use axum::{http::StatusCode, Json};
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
```

يضمن غلاف `Json` تناظر العقد على الطرفين: يرفض الأجسام غير الصالحة قبل دخول `create_item`، ويضبط `content-type: application/json` مع رمز `201 Created` تلقائيًا عند الإرجاع.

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

حتى هذه اللحظة، يعمل كل معالج في خادمنا بمعزلٍ تام عن الآخر: تنتهي المتغيّرات المحلية بمجرد إرسال الاستجابة، ولا يتذكر الخادم شيئًا من الطلب السابق.

لكن التطبيقات الحقيقية تحتاج إلى **حالة مشتركة** تعيش طوال عمر الخادم (مثل عدّاد زيارات، أو إعدادات التطبيق، أو حوض اتصالات قاعدة البيانات). كيف نشاركها بأمان بين آلاف الطلبات المتزامنة؟

## 4. مشاركة الحالة بين الطلبات (`State<Arc<...>>`)

عندما تتزامن عشرات المعالجات على خيوط `Tokio` متعددة، فإن الوصول غير المحمي إلى بيانات مشتركة يفتح باب سباقات البيانات (`Data Races`) أو يصطدم بقواعد الملكية وقت الترجمة.

تشبه الحالة المشتركة داخل `Arc<AtomicU64>` لوحة أرقام إلكترونية واحدة معلّقة على جدار بنك، يضغط عليها عشرات الموظفين في اللحظة نفسها لزيادة رقم العميل التالي دون أن يضيع أي رقم. أما عندما تحتاج إلى تحديث عدة حقول مترابطة معًا داخل هيكل مركّب، فلا تكفي الذرّيات المفردة بل ننتقل إلى `RwLock` أو `Mutex`.

لحماية هذه الحالة المشتركة نجمع لبنتين من المكتبة القياسية:
1. **`Arc<T>` (عدّاد مراجع ذرّي):** يسمح لجميع الطلبات بمشاركة ملكية **النسخة نفسها في الذاكرة** عبر خيوط متعددة؛ وعند نسخ الحالة لكل طلب عبر `Arc::clone` يزيد العدّاد فقط بتكلفة `O(1)`.
2. **التعديل الداخلي الآمن (`AtomicU64` أو `RwLock`/`Mutex`):** لأن `Arc<T>` يمنح قراءة مشتركة (`&T`) فقط، نستخدم `AtomicU64` للعدّادات أو `RwLock` للهياكل الأكبر.

نربط الحالة بالموجّه مرة واحدة عبر `.with_state(state)`، ثم نستلمها داخل أي معالج عبر `State(state): State<Arc<VisitCounter>>`:

```rust
// [خارجي: يتطلب axum = "0.8"]
use axum::{extract::State, routing::get, Router};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

struct VisitCounter {
    hits: AtomicU64,
}

async fn count_hit(State(state): State<Arc<VisitCounter>>) -> String {
    let visits = state.hits.fetch_add(1, Ordering::Relaxed) + 1;
    format!("visits={visits}")
}

fn stateful_router() -> Router {
    let state = Arc::new(VisitCounter { hits: AtomicU64::new(0) });
    Router::new().route("/visits", get(count_hit)).with_state(state)
}
```

يستنسخ `Axum` مؤشّر `Arc` فقط لكل طلب دون نسخ البيانات، فتزيد `fetch_add` العدّاد المشترك ذرّيًا عبر كل خيوط `Tokio` دون حاجة إلى قفل `Mutex` ودون ضياع أي زيارة.

### خطأ قريب (Near-Miss): استخدام `Rc<T>` بدل `Arc<T>` للحالة المشتركة

قد يتساءل المبتدئ: «أليس `Rc<T>` أيضًا مؤشّر مشاركة مرجعي؟ لماذا لا أستخدمه بدل `Arc<T>`؟» السبب أن `Rc<T>` يعدّل عدّاد مراجعه بعمليات عادية غير ذرّية، فلو تشاركه خيطان معًا لتلف العدّاد فورًا! لذلك يشترط `Axum` أن تكون الحالة المشتركة `Send + Sync`، ويرفض المترجم `Rc<T>` قبل أن يشتغل الخادم أصلًا:

```rust
// ❌ تمرير Rc<T> كحالة مشتركة لخادم Axum متعدد الخيوط بدل Arc<T>
use std::rc::Rc;

fn require_send_sync<T: Send + Sync>(val: T) {
    drop(val);
}

require_send_sync(Rc::new(String::from("cfg"))); // E0277: `Rc<String>` is not Send/Sync
```

**لماذا يفشل؟** لأن `Tokio` قد ينقل مهمة الطلب بين خيوط متعددة، وهو ما يتطلب قيد `Send + Sync + 'static`؛ لذا استخدم **`Arc<T>`** دائمًا لحالة خوادم الويب.

إلى هنا أتقنّا بناء خادم **يستقبل** طلبات `HTTP` ويردّ عليها. الآن لنعكس الاتجاه: ماذا لو احتاج برنامجك في Rust هو نفسه إلى **إرسال طلب `HTTP`** إلى خادم آخر (مثل بوابة دفع أو خدمة طقس أو خادمنا على المنفذ `3000`)؟ هنا ننتقل إلى **`reqwest`**.

## 5. إرسال طلب `HTTP` فعلي بـ `reqwest`

فتح اتصال جديد عبر **بروتوكول التحكم في النقل (`TCP`)** وإجراء مصافحة **أمان طبقة النقل (`TLS` — Transport Layer Security)** من الصفر لكل طلب صادر يستهلك عشرات المللي ثوانٍ ويستنزف منافذ جهازك بسرعة.

الفرق بين إنشاء عميل جديد لكل طلب وإعادة استخدام **`reqwest::Client`** هو الفرق بين شركة تشتري شاحنة جديدة لكل طرد، وشركة تحتفظ بأسطول شاحنات جاهز يعيد استخدام الرحلات المفتوحة. غير أن الشاحنة الشبكية قد تعلّق إلى الأبد إذا توقّف الخادم البعيد عن الرد، ولذلك لا بد من تحديد مهلة زمنية صريحة `timeout` على العميل.

لذلك صُمّمت مكتبة **`reqwest`** حول **`reqwest::Client`** الذي يحتفظ داخليًا بـ **حوض اتصالات (`Connection Pool`)** (ونسخه بـ `.clone()` رخيص لأنه مبني على `Arc`). نُنشئه مرة واحدة عند الإقلاع بمهلة صريحة:

```rust
// [خارجي: يتطلب reqwest = { version = "0.12", features = ["json"] }]
use std::time::Duration;

fn build_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
}
```

تمنع مهلة `Duration::from_secs(3)` تعليق المهام إلى الأبد عند صمت الخادم البعيد، بينما يتيح بناء `reqwest::Client` مرةً واحدةً ومشاركته عبر `State<Arc<...>>` إعادة استخدام حوض الاتصالات المفتوحة.

بعد ذلك تمرّ قراءة الاستجابة بمرحلتَي `.await` واضحتين: `.send().await?` لإرسال الطلب واستلام الترويسات، ثم `.json::<ItemReply>().await?` لفكّ جسم الرد عبر `serde`:

```rust
// [خارجي: يتطلب reqwest = { version = "0.12", features = ["json"] } و serde]
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct ItemReply {
    id: u64,
    title: String,
}

async fn fetch_item(client: &reqwest::Client) -> Result<ItemReply, reqwest::Error> {
    let response = client.get("http://127.0.0.1:3000/items/1").send().await?;
    println!("status={}", response.status());
    // status=200 OK
    response.json::<ItemReply>().await
}
```

يفصل `reqwest` بين استلام الترويسات (`.send().await?`) وقراءة الجسم وفكّه (`.json::<ItemReply>().await`) حتى يمكنك فحص `response.status()` أولًا قبل استهلاك جسم الرد.

عند استدعاء `fetch_item(&client).await?` أمام خادم يردّ بـ `{"id":1,"title":"Learn Axum"}`، تطبع الدالة سطر الحالة فقط وتُعيد الهيكل `ItemReply { id: 1, title: "Learn Axum" }` كقيمة إرجاع:

```text
status=200 OK
```

**قاعدة ذهبية مع `reqwest`:** لا تضع `reqwest::Client::new()` داخل معالج طلب أو داخل حلقة تكرار؛ أنشئ عميلًا واحدًا بمهلة واضحة وشاركه عبر `State<Arc<...>>` لتستفيد من `Connection Pooling` وتحافظ على سرعة خادمك.

الآن رأينا `Axum` للخوادم و `reqwest` للعملاء، لكن بقي سؤال مهم يربط الصورة كلها: أين يقع **`hyper`** بينهما، ولماذا تفصل منظومة Rust بين هذه الحزم الثلاث بدل جمعها في إطار واحد ضخم؟

## 6. كيف يعمل `hyper` في الطبقة السفلى؟ النموذج الذهني لمكدّس الويب

إعادة كتابة محلّل بروتوكول `HTTP/1.1` و `HTTP/2` في كل إطار ويب ومكتبة عميل تضاعف الجهد الهندسي وتفتح ثغرات أمنية دقيقة في تحليل الإطارات.

لذلك تعتمد منظومة الويب في Rust فصلًا طبقيًا يشبه هيكل سيارة موحّدًا ومحرّكًا قياسيًا (`hyper`) تبني فوقه شركات مختلفة مقصورات متخصصة (خادم `Axum` أو عميل `reqwest`) مع أنظمة أمان مشتركة (`tower`). ولا تحتاج إلى النزول إلى `hyper` مباشرةً إلا في حالات متخصصة مثل بناء وكيل وسيط (`Proxy`) أو موازن أحمال مخصّص.

يعمل **`hyper`** مباشرةً فوق مقابس `TCP` ليقرأ البايتات الخام ويحوّلها إلى طلبات واستجابات `HTTP` مهيكلة. فوقه تجلس **`tower`** لإضافة طبقات الوسيط المشتركة (المهل، التتبّع، حدود التزامن)، ثم يجلس **`Axum`** في جهة الخادم ليمنحك `Router` والمستخرجات، ويجلس **`reqwest`** في جهة العميل مع `TLS` وحوض الاتصالات:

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
| **`Axum`** | إطار بناء خوادم `HTTP` بموجّه ومستخرجات مقيّدة بالأنواع | بناء واجهات **نقل الحالة التمثيلية (`REST`)** وخدمات الويب الإنتاجية بأقل تعقيد |
| **`reqwest`** | عميل `HTTP` مريح مع `TLS` و `JSON` و `Connection Pooling` | استدعاء أي واجهة `HTTP` خارجية من داخل برنامج Rust |
| **`hyper`** | محرّك `HTTP/1.1` و `HTTP/2` منخفض المستوى فائق الأداء | بناء وكيل وسيط (`Proxy`) مخصّص، موازن أحمال، أو بوابة شبكة منخفضة المستوى |

## 7. أنماط `REST` الإنتاجية بأمثلة قابلة للتشغيل (`Idempotency-Key` و `ETag` و `Keyset`)

في الشبكات الحقيقية قد ينقطع الاتصال بعد وصول طلب دفع وقبل عودة الرد فيعيد العميل الإرسال، وقد يقرأ العميل المورد نفسه مرارًا دون تغيّر، وقد تتضخم الجداول فينهار الترقيم التقليدي بـ `OFFSET`.

تواجه أنظمة الإنتاج هذه التحديات بثلاث آليات مألوفة: إيصال مرقّم لكل عملية تحويل (`Idempotency-Key`) يمنع الخصم مرتين، ورقم إصدار مطبوع على غلاف الملف (`ETag`) يختصر النقل عند عدم التغيّر، وعلامة مرجعية في كتاب (`Keyset Cursor`) تفتح الصفحة التالية فورًا بدل العدّ من الصفحة الأولى. وفي التطبيق الإنتاجي الفعلي نضيف فوق ذلك فصل حالة الطلبات الجارية عن المكتملة، ومقارنة بصمة الحمولة بزمن ثابت، وتحرير الحجز تلقائيًا عند الفشل.

أولًا، يضمن **`Idempotency-Key`** عدم تكرار تنفيذ عملية غير متكافئة (مثل الدفع) عند إعادة الإرسال، ويرفض إعادة استخدام المفتاح بحمولة مختلفة برمز `409 Conflict`:

```rust
use std::collections::HashMap;

type IdempotencyStore = HashMap<&'static str, (&'static str, &'static str)>;

fn charge(
    store: &mut IdempotencyStore,
    idempotency_key: &'static str,
    body: &'static str,
) -> (u16, &'static str) {
    if let Some(&(saved_body, saved_reply)) = store.get(idempotency_key) {
        return if saved_body == body {
            (200, saved_reply)
        } else {
            (409, "payload mismatch")
        };
    }
    store.insert(idempotency_key, (body, "ok:$20"));
    (201, "ok:$20")
}

let mut store = IdempotencyStore::new();
let first = charge(&mut store, "key-1", "20");
let replay = charge(&mut store, "key-1", "20");
let conflict = charge(&mut store, "key-1", "99");
println!("{first:?} | {replay:?} | {conflict:?}");
// (201, "ok:$20") | (200, "ok:$20") | (409, "payload mismatch")
```

ربط `idempotency_key` ببصمة الحمولة (`saved_body`) يحمي من خطأين متعاكسين: إعادة الإرسال الشرعية بالحمولة نفسها تعيد النتيجة المحفوظة برمز `200` دون خصم مزدوج، بينما يُرفض إعادة استخدام المفتاح لحمولة مختلفة فورًا برمز `409`.

في الإنتاج لا يكفي `HashMap` غير محدود السعة؛ لأن طلبًا جاريًا يجب ألّا يُطرَد بسبب الردود القديمة، وأي فشل عابر أو عودة مبكرة بـ `?` يجب أن يحرّر الحجز تلقائيًا بنمط تخصيص الموارد المرتبط بعمر الكائن (`RAII`).

> **حراس `Drop`:** راجع [`IdempotencyStore`](../examples/idempotency-primitives/src/lib.rs) و[`FingerprintedIdempotencyStore`](../examples/idempotency-primitives/src/fingerprinted.rs) و[`IdempotencyLease`](../examples/idempotency-primitives/src/lease.rs)، مع [`rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs) و[`PoolGuard`](../exercises/ex-05-web-db/src/sql_pool.rs) و[`LockGuard`](../exercises/ex-05-web-db/src/db_tx.rs).

في التنفيذ الإنتاجي لحزمة `examples/idempotency-primitives` تُجمع أربع ضمانات متكاملة تمنع سباقات التكرار وإفساد العلامة المائية وإسقاط الأقفال عن طريق الخطأ:

- **فصل `inflight` عن `completed` والالتزام المرحلي للعلامة المائية:** يُضبَط `inflight` فوق `BoundedTtlStore` بسياسة `OverflowPolicy::RejectOnFull` و`completed` بسياسة `OverflowPolicy::EvictSoonest`. وتُجهِّز `reserve_at` و[`IdempotencyLease::complete_at`](../examples/idempotency-primitives/src/lease.rs) الساعة عبر `MonotonicWatermark::stage` (`PendingWatermarkGuard`) قبل `commit()`، فلا يقدّم أي طلب مرفوض العلامة المائية.
- **حجز التذكرة وإلغاؤها التلقائي:** تعيد `reserve_at` و`FingerprintedIdempotencyStore::reserve_fingerprinted_at` تذكرةً غير قابلة للنسخ (`!Copy` و`!Clone`) مرتبطة بالجيل، فيحرّرها `Drop` تلقائيًا عند الفشل أو الخروج المبكر عبر `?`.
- **تسوية التذكرة وتعافي `StoreMismatch`:** تعيد `IdempotencyStore::complete_at` و`complete` و`abort` النتيجة `Result<(), LeaseSettlementError<'a, D, V>>`؛ فإذا وقع `StoreMismatch` بقي قفل `inflight` حيًا لتستعيد التذكرة عبر [`LeaseSettlementError::into_lease`](../examples/idempotency-primitives/src/lease.rs).
- **تعمية المفتاح وبصمة الحمولة أحادية الملكية:** يُعمّى المفتاح خارج القفل عبر `KeyBlinder`، وتحسب `FingerprintedIdempotencyStore` بصمة `CtDigest32` (`!Clone` مع `ZeroizeOnDrop` وحجب `Debug`) وتنقلها من `inflight` إلى `completed` عند `complete_at` دون استنساخ.
- **تهيئة مغلقة عند الإقلاع (`Fail-Closed`):** تعيد `new_rest_idempotency_store` النتيجة `Result<RestIdempotencyStore, RestPatternError>` عبر `IdempotencyConfig::try_new(max_entries, ttl_secs)?` لرفض `max_entries == 0` أو `ttl_secs == 0` صراحةً بدل `.max(1)` أو `.unwrap_or_default()`.

لماذا نضع هذه الضمانات في حزمة بدائيات مشتركة (`idempotency-primitives`) بدل نسخها في كل خدمة أو تمرين؟ لأن نسخ منطق القفل والتقليم والجيل بين الخدمات يفتح باب «انحراف الأمان» (`Security Drift`): حين تُكتشف ثغرة دقيقة — كتراجع ساعة النظام أو تسريب قفل عند الذعر — قد يُصلَح موضع ويُنسى آخر.

أما توحيد [`IdempotencyStore`](../examples/idempotency-primitives/src/lib.rs) و[`IdempotencyLease`](../examples/idempotency-primitives/src/lease.rs) في حزمة قانونية واحدة وإعادة تركيبهما في التمارين والمشاريع الختامية فيضمن أن أي إصلاح لثابت أمني ينعكس فورًا على المنظومة كلها.

ثانيًا، توفّر الطلبات الشرطية عبر **`ETag`** و **`If-None-Match`** نقل البيانات برمز `304 Not Modified` عند عدم تغيّر المورد، بينما يفرض **`If-Match`** التطابق القوي (رافضًا الوسم الضعيف `W/"..."` برمز `412 Precondition Failed`) لمنع الكتابة المفقودة (`Lost Update`):

```rust
fn conditional_get(current_etag: &str, if_none_match: Option<&str>) -> u16 {
    if if_none_match == Some(current_etag) {
        304
    } else {
        200
    }
}

fn conditional_put(current_etag: &str, if_match: Option<&str>) -> u16 {
    match if_match {
        Some(tag) if !tag.starts_with("W/") && tag == current_etag => 200,
        _ => 412,
    }
}

let get_status = conditional_get("v3", Some("v3"));
let weak_put = conditional_put("v3", Some("W/v3"));
let strong_put = conditional_put("v3", Some("v3"));
println!("get={get_status} weak={weak_put} strong={strong_put}");
// get=304 weak=412 strong=200
```

تختصر `conditional_get` نقل الجسم برمز `304` عند تطابق `If-None-Match`، بينما تشترط `conditional_put` وسمًا قويًا غير مبدوء بـ `"W/"` لتمنع الكتابة فوق تعديل متزامن بـ `412 Precondition Failed`.

ثالثًا، يستبدل ترقيم المؤشر (**`Keyset Cursor`**) بترقيم الإزاحة البطيء **البحث الثنائي (`Binary Search`)** عبر `partition_point` على شريحة مرتّبة تنازليًا بـ `(created_at_unix, id)` لتحديد نقطة البداية بتعقيد $O(\log N)$، ثم يحجز السعة الدقيقة عبر `Vec::with_capacity` لبناء الصفحة بصفر إعادة تخصيص (`reallocs: 0`):

```rust
fn keyset_page(
    desc_rows: &[(u64, u64)],
    after: Option<(u64, u64)>,
    limit: usize,
) -> Vec<(u64, u64)> {
    let start = after.map_or(0, |cursor| desc_rows.partition_point(|&row| row >= cursor));
    let remaining = &desc_rows[start..];
    let take = remaining.len().min(limit);
    let mut page = Vec::with_capacity(take);
    page.extend_from_slice(&remaining[..take]);
    page
}

let rows = [(50, 5), (40, 4), (30, 3), (20, 2), (10, 1)];
let page1 = keyset_page(&rows, None, 2);
let page2 = keyset_page(&rows, page1.last().copied(), 2);
println!("page1={page1:?} | page2={page2:?}");
// page1=[(50, 5), (40, 4)] | page2=[(30, 3), (20, 2)]
```

تقفز `partition_point` مباشرةً إلى ما بعد آخر عنصر شوهد بتعقيد $O(\log N)$ دون مسح الصفحات السابقة، ويضمن `Vec::with_capacity(take)` بناء الصفحة في تخصيص واحد فقط.

## مثال عملي: نمذجة موجّه `HTTP` وحالة مشتركة بـ `std` فقط

لاختبار منطق التوجيه وعدّاد الزيارات المتزامن بسرعة، يمكننا نمذجتهما بالمكتبة القياسية `std` وحدها دون تشغيل خادم شبكة كامل.

يعمل هذا النموذج المصغّر كمحوّل مكالمات هاتفية يستمع إلى الرقم المطلوب ثم يحوّلك إما إلى الاستعلامات أو إلى خط الترحيب مع تسجيل رقم الاتصال؛ مع إدراك أن الموجّه الحقيقي في `Axum` يتفوّق بدعم أنماط مسارات متداخلة وشجرة بحث سريعة. لنشغّل هذا النموذج بـ `std` فقط على خطوتين واضحتين.

أولًا، ننمذج **التوجيه واستخراج معامل المسار** عبر `strip_prefix` لإرجاع رمز الحالة والنص المناسب:

```rust
fn route_path(method: &str, path: &str) -> (u16, String) {
    match (method, path) {
        ("GET", "/health") => (200, "ok".into()),
        ("GET", other_path) => other_path
            .strip_prefix("/hello/")
            .filter(|name| !name.is_empty())
            .map_or((404, "not found".into()), |name| (200, format!("Hello, {name}!"))),
        _ => (404, "not found".into()),
    }
}

println!("{:?} | {:?}", route_path("GET", "/health"), route_path("GET", "/hello/Nadia"));
// (200, "ok") | (200, "Hello, Nadia!")
```

تجمع `route_path` بين المطابقة الصارمة للفعل والمسار ورفض الأسماء الفارغة عبر `.filter(|name| !name.is_empty())`، فتسقط أي حالة غير مسجّلة تلقائيًا إلى `404` بفشل مغلق.

ثانيًا، نضيف **الحالة المشتركة عبر `Arc<AtomicU64>`** لحساب الزيارات بأمان عبر الطلبات المتزامنة:

```rust
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

fn record_visit(counter: &Arc<AtomicU64>, name: &str) -> String {
    let visit_number = counter.fetch_add(1, Ordering::Relaxed) + 1;
    format!("Hello, {name}! (visit #{visit_number})")
}

let hits = Arc::new(AtomicU64::new(0));
println!("{}", record_visit(&hits, "Nadia"));
// Hello, Nadia! (visit #1)
println!("{}", record_visit(&hits, "Tariq"));
// Hello, Tariq! (visit #2)
```

تعطي `fetch_add(1, Ordering::Relaxed) + 1` كل زيارة رقمًا فريدًا ذرّيًا دون قفل `Mutex`، وهو بالضبط ما يفعله `State<Arc<VisitCounter>>` داخل `Axum` تحت التزامن.

> **حزمة عملية:** راجع تطبيق `Axum` الكامل مع الاختبارات في [`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs) ووحدة أنماط `REST` في [`examples/level-05-web-db/src/rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs).

> **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_user_id` و `admit_request` و `probe_status` و `EnvSecret::from_non_empty` في [`ex-05-web-db::http_probes`](../exercises/ex-05-web-db/src/http_probes.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق نموذج المستخرجات في `Axum`؟** لأنه ينقل التحقق من شكل المسار والاستعلام وجسم `JSON` إلى توقيع الدالة وقت الترجمة، فتبقى دوال المعالجة قصيرة ومقروءة وخالية من كود التقطيع والتحليل المتكرر.
- **متى تحتاج للنزول إلى `hyper` أو الانتقال لبروتوكول آخر؟** عندما تبني وكيلًا وسيطًا مخصّصًا يتلاعب بإطارات `HTTP/2` الخام (`hyper`)، أو عندما تحتاج عقدًا ثنائيًا عالي الإنتاجية بين خدمات داخلية (راجع `gRPC` في الدرس التالي **5.1ب**).

## خطأ شائع

> **الخطأ:** إنشاء `reqwest::Client::new()` داخل كل طلب `HTTP` أو استخدام `reqwest::blocking` داخل دالة `async` تعمل على `Tokio`.
> **التصحيح:** أنشئ **`reqwest::Client`** مرة واحدة بمهلة صريحة (`timeout`) وشاركه عبر `State<Arc<...>>` للاستفادة من `Connection Pooling`، والتزم بـ `.send().await` غير المتزامن داخل `Tokio`.

## توقّع النتيجة

في الدالة التالية التي تحاكي بوابة قبول الطلبات عند بلوغ الحد الأقصى للتزامن `max = 1`، ما رمزا الحالة اللذان سيُطبعان عند وصول طلبين متتاليين بينما الأول ما زال قيد التنفيذ؟

```rust
fn admit(in_flight: usize, max: usize) -> u16 {
    if in_flight >= max {
        503
    } else {
        200
    }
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
    let media_type = header.and_then(|raw| raw.split(';').next()).map(str::trim);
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

تقتطع `split(';').next()` نوع الوسائط الأساسي قبل معاملات مثل `charset=utf-8` ثم تقارنه بـ `eq_ignore_ascii_case("application/json")`؛ فلا يرفض التباين المشروع في حالة الأحرف أو الترميز، بينما يغلق أي نوع آخر بـ `Err(415)`.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

لتقليل الحمل المعرفي وإبقاء هذا الدرس مركّزًا على بناء خدمات `Axum` وأنماط `REST` العملية، جُمعت تفاصيل التحصين الإنتاجي العميقة في الدليل المتقدّم المستقل: [**ملحق التحصين المتقدّم للإنتاج للمستوى 5**](./advanced-hardening.md).

يغطي ذلك القسم أربع ركائز إنتاجية مع شيفرات قابلة للتشغيل:
- **ترتيب المستخرجات (`FromRequestParts` مقابل `FromRequest`):** لماذا يستهلك مستخرج الجسم (`Json<T>`) الطلب بالملكية مرة واحدة، وكيف يفكّ `#[axum::debug_handler]` أخطاء المترجم.
- **حماية الموارد وترتيب طبقات `tower`:** لأن `Timeout::poll_ready` لا يشغّل مؤقّتًا بل يبدأ `tokio::time::sleep` داخل `Timeout::call` فقط، اختر `TimeoutLayer -> BufferLayer -> ConcurrencyLimitLayer` لتحديد مهلة الانتظار في الصف والتنفيذ معًا، أو `LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer` للإسقاط الفوري برمز `503`، مع عزل `/healthz` و`/readyz` وتفعيل `with_graceful_shutdown`.
- **أخطاء `RFC 9457` ومنع `Mass Assignment`:** إرجاع `application/problem+json` دون تسريب تفاصيل `SQL` وحماية هياكل نقل البيانات (`DTO`) بـ `#[serde(deny_unknown_fields)]`.
- **حقن الأسرار بفشل مغلق (منع `CWE-798`):** رفض الإقلاع عند غياب متغير البيئة بدل العمل بسرّ افتراضي مكشوف (راجع تمرين [`http_probes.rs`](../exercises/ex-05-web-db/src/http_probes.rs)).
- **بوابة الحزمة وبادئة المسار:** تجمع [`examples/level-05-web-db/src/lib.rs`](../examples/level-05-web-db/src/lib.rs) طبقة البادئة [`web/prefix.rs`](../examples/level-05-web-db/src/web/prefix.rs) (`PrefixLayer` و`PrefixService` و`PrefixError`).
- **الترقيم المؤشَّري (`pagination.rs`):** ينفّذ [`rest_patterns/pagination.rs`](../examples/level-05-web-db/src/rest_patterns/pagination.rs) الترقيم الآمن عبر `KeysetCursor` و`CursorPage` و`TimelineEvent` و`paginate_keyset` بسقف `MAX_KEYSET_CURSOR_TOKEN_BYTES`.
- **التكافؤ ووسوم الكيان ومشاركة الموارد عبر الأصول (`CORS`):** تصدّر [`rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs) (`RestIdempotencyStore` و`CachedResponse` و`EntityTag` و`EntityTagRef` و`EntityTagStrength` و`EtagListIter`) فوق `FingerprintedIdempotencyStore`، وتفوّض أصول `CORS` إلى [`authority-primitives`](../examples/authority-primitives/src/lib.rs).

---

- ابدأ دائمًا بمسارات واضحة ومستخرجات مقيّدة بالأنواع (`Path`، `Query`، `Json`، و `State<Arc<T>>`) في **`Axum 0.8`** فوق محرّك **`hyper`**، وطبّق أنماط `Idempotency-Key` و `ETag` و `Keyset` في واجهات `REST`.
- أنشئ **`reqwest::Client`** واحدًا بمهلة صريحة وشاركه للاستفادة من **Connection Pooling** بدل إنشائه في كل طلب.
- عند الانتقال للإنتاج، اختر **`TimeoutLayer -> BufferLayer -> ConcurrencyLimitLayer`** لتحديد مهلة الصف أو **`LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer`** للإسقاط الفوري برمز `503`، واعزل `/healthz`/`/readyz` كما في [دليل التحصين المتقدّم](./advanced-hardening.md).

**المصادر:** [`docs.rs/axum`](https://docs.rs/axum)، [`hyper.rs`](https://hyper.rs)، [`docs.rs/reqwest`](https://docs.rs/reqwest)، [`docs.rs/tower`](https://docs.rs/tower)، [`docs.rs/tower-http`](https://docs.rs/tower-http)، [RFC 9110 — HTTP Semantics](https://datatracker.ietf.org/doc/html/rfc9110)، [RFC 9457 — Problem Details](https://datatracker.ietf.org/doc/html/rfc9457)، [`docs.rs/utoipa`](https://docs.rs/utoipa) | **السابق:** [4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](../level-04-concurrency-and-tokio/06-distributed-consensus-and-dst.md) | **التالي:** [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **الدليل:** [دليل المستوى](./README.md)
