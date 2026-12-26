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

**خريطة الدرس:** تشغيل أصغر خادم `Axum` ورؤية استجابته ← التوجيه وأفعال `HTTP` ← استخراج معاملات `Path` و `Query` ← تبادل `JSON` بـ `serde` ← مشاركة الحالة عبر `State<Arc<...>>` ← إرسال طلبات بـ `reqwest` ← دور `hyper` في الطبقة السفلى ← ملحق التحصين الإنتاجي.

> **حدود الملكية والترابط المنهجي:** يبني هذا الدرس (**5.1**) أساسيات خدمات `HTTP` باستخدام `Axum` و `reqwest` و `hyper` فوق أساسيات `async`/`await` في Rust.

- **قراءة تعمّقية اختيارية (وقت التشغيل `Tokio` والمهام غير المتزامنة):** [4.5 أوقات التشغيل غير المتزامنة (`Tokio`)](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md).
- **للتوسّع في خدمات `gRPC` (بروتوكول استدعاء الإجراءات البعيدة الثنائي) وطبقات الوسيط (`tower`):** راجع [5.1ب خدمات gRPC وطبقات الوسيط](01b-grpc-tonic-and-tower-middleware.md).

## أول خادم ويب يعمل فعليًا بـ `Axum`

**المشكلة:** كيف نبني خادم ويب حقيقيًا يستقبل طلبات `HTTP` على مسارات مختلفة ويردّ عليها دون كتابة محلّل بروتوكول يدوي؟

**التشبيه:** خادم `Axum` يشبه **بدّالة هاتفية آلية**: تفتح خطًا للاستقبال (`TcpListener`) وتضبط جدول تحويل (`Router`) يوجّه كل مسار إلى الدالة المختصة؛ ويتوقف التشبيه لأن `Axum` يخدم آلاف الطلبات بالتزامن فوق `Tokio` دون حجز خط مستقل لكل متصل.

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

**ما يحدث خطوة خطوة:**
1. يفتح `TcpListener::bind("127.0.0.1:3000")` منفذ الاستماع المحلي، ويبدأ `axum::serve(tcp, app)` استقبال الطلبات غير المتزامنة.
2. يطابق `Router` المسار `/hello/{name}` ويستخرج `"Nadia"` تلقائيًا عبر `Path<String>`.
3. يضبط `Axum` رمز الحالة `200 OK`، ويحسب طول النص (`13` بايتًا)، ويضيف ترويسة `content-type: text/plain; charset=utf-8` تلقائيًا لأن الدالة أعادت `String`.

الآن بعد أن رأينا الصورة الكاملة تعمل أمامنا، لنفكّك كل لبنة بهدوء ونتقنها واحدةً تلو الأخرى، بدءًا من كيفية فهم الخادم لنية كل طلب عبر التوجيه وأفعال `HTTP`.

## 1. التوجيه وأفعال `HTTP` (`Routing & HTTP Methods`)

**المشكلة:** المسار نفسه مثل `/notes` قد يُقصد به قراءة الملاحظات أو إنشاء ملاحظة جديدة أو حذفها؛ واختراع مسارات نصية مثل `/getAllNotes` و `/createNewNote` يجعل الواجهة فوضوية يصعب توقّعها.

**التشبيه:** فصل **المورد (`Path`)** عن **الفعل (`Method`)** يشبه **شباكًا واحدًا في المكتبة** تقول عنده للموظّف: «أريد **استعارة** هذا الكتاب» أو «أريد **إرجاع** هذا الكتاب» بدل فتح مبنى مستقل لكل عملية؛ ويتوقف التشبيه لأن `HTTP` يفرض دلالات قياسية للأمان والتكرار (فـ `GET` لا يغيّر حالة الخادم، بينما `POST` ينشئ موردًا جديدًا):

- **`GET`:** لطلب قراءة البيانات فقط دون إحداث أي تغيير على الخادم (يجب أن يبقى آمنًا عند تكراره).
- **`POST`:** لإرسال بيانات جديدة بغرض إنشاء مورد جديد على الخادم (مثل إنشاء ملاحظة).
- **`PUT` / `PATCH`:** لتحديث مورد موجود مسبقًا (تبديله كاملًا بـ `PUT` أو تعديل بعض حقوله بـ `PATCH`).
- **`DELETE`:** لحذف مورد قائم من الخادم.

في `Axum`، يمثّل النوع **`Router`** جدول توجيه يربط كل زوج `(مسار، فعل)` بدالة معالجة (`Handler`). كما يمكنك أن تعيد من المعالج رمز حالة صريحًا عبر زوج `(StatusCode, "created")` لإخبار العميل بنتيجة أدق من مجرد `200 OK` (مثل `201 Created` عند الإنشاء، أو `204 No Content` عند الحذف بلا جسم للرد):

```rust
// [خارجي: يتطلب axum = "0.8"]
use axum::{http::StatusCode, routing::{delete, get}, Router};

async fn list_notes() -> &'static str { "note-1, note-2" }
async fn create_note() -> (StatusCode, &'static str) { (StatusCode::CREATED, "created") }
async fn remove_note() -> StatusCode { StatusCode::NO_CONTENT }

fn notes_router() -> Router {
    Router::new()
        .route("/notes", get(list_notes).post(create_note))
        .route("/notes/{id}", delete(remove_note))
}
```

**ما يحدث خطوة خطوة:**
1. يربط `.route("/notes", get(list_notes).post(create_note))` المسار نفسه بدالتين مختلفتين حسب فعل الطلب (`GET` أو `POST`).
2. تعيد `create_note` الزوج `(StatusCode::CREATED, "created")` ليحمل الرد رمز `201 Created` مع النص.
3. تعيد `remove_note` رمز `204 No Content` فقط دون جسم رد، وإذا أرسل العميل فعلًا غير مسجّل مثل `PUT /notes` يردّ `Axum` تلقائيًا بـ `405 Method Not Allowed`.

جميل! الآن يستطيع خادمنا التمييز بين المسارات والأفعال. لكن في تطبيقات الواقع، نحتاج إلى قراءة قيم متغيّرة يضعها العميل داخل الرابط نفسه مثل رقم المستخدم `42` أو رقم الصفحة `?page=2`. كيف نستخرجها بأمان دون تقطيع نصوص يدوي معرّض للأخطاء؟ هنا يأتي دور **المستخرجات (`Extractors`)**.

## 2. استخراج البيانات من المسار والاستعلام (`Path` و `Query`)

**المشكلة:** تقطيع نص الرابط يدويًا عند `/` وتحويله إلى `u64` ثم إرجاع `400 Bad Request` عند الخطأ في بداية كل دالة أمرٌ مُرهق ومصدر شائع للأخطاء.

**التشبيه:** تخيّل **مظروفًا بريديًا** يُكتب عليه رقم الشقة في العنوان الخارجي (ثابت وضروري لتحديد المستلم)، وتُوضع بجانبه خانات اختيارية مثل «مستعجل». في `HTTP` يؤدي **مسار الرابط (`Path`)** دور رقم الشقة، وتؤدي **معاملات الاستعلام (`Query`)** دور الخانات الاختيارية بعد علامة `?`؛ ويتوقف التشبيه لأن `Axum` يرفض الطلب فورًا بـ `400 Bad Request` قبل تشغيل دالتك إذا فشل تحويل النص إلى النوع المطلوب.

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

**ما يحدث خطوة خطوة:**
1. يربط `user_by_id_router` المسار `/users/{id}` بمعالج `get_user` عبر صياغة الأقواس المعقوفة في `Axum 0.8`.
2. يقتطع المستخرج `Path<u64>` المقطع `"42"` ويحوّله إلى عدد `u64` قبل استدعاء `get_user`، أو يردّ فورًا بـ `400 Bad Request` لمسار مثل `/users/abc`.
3. تُنسّق `get_user` القيمة `id` داخل `format!("user #{id}")` وتُعيدها كاستجابة `200 OK` بنوع `text/plain`.

ثانيًا، لاستخراج معاملات الاستعلام الاختيارية بعد `?` (مثل `/users?page=2&limit=10`)، نعرّف هيكلًا بحقول `Option<u32>` مع `#[derive(Deserialize)]` ونستلمه عبر **`Query<Pagination>`**:

```rust
// [خارجي: يتطلب axum = "0.8" و serde = { version = "1", features = ["derive"] }]
use axum::{extract::Query, routing::get, Router};
use serde::Deserialize;

#[derive(Deserialize)]
struct Pagination { page: Option<u32>, limit: Option<u32> }

async fn list_users(Query(q): Query<Pagination>) -> String {
    format!("page={}, limit={}", q.page.unwrap_or(1), q.limit.unwrap_or(20))
}

fn users_query_router() -> Router {
    Router::new().route("/users", get(list_users))
}
```

**ما يحدث خطوة خطوة:**
1. يفكّ المستخرج `Query<Pagination>` معاملات الرابط بعد `?` عبر `#[derive(Deserialize)]` ويملأ حقلَي `q.page` و`q.limit` كـ `Option<u32>`.
2. عند غياب أي معامل (مثل `GET /users`)، تُعيد `unwrap_or(1)` و`unwrap_or(20)` القيم الافتراضية الآمنة دون خطأ.
3. يربط `users_query_router` المسار `/users` بمعالج `list_users`؛ وإذا أرسل العميل قيمة غير رقمية مثل `?page=abc` يرفض `Axum` الطلب تلقائيًا بـ `400 Bad Request`.

العناوين والاستعلامات مثالية للأرقام والمرشّحات القصيرة، لكن ماذا لو أراد العميل إنشاء عنصر جديد يحمل عنوانًا ووصفًا وعشرات الحقول؟ لا نضع بيانات كبيرة أو حساسة داخل الرابط؛ بل نرسلها في **جسم الطلب** بصيغة **`JSON`**.

## 3. استقبال وإرسال `JSON` عبر `serde` و `axum::Json`

**المشكلة:** وضع بيانات كبيرة أو متشعبة داخل الرابط غير عملي وغير آمن، وتحليل نصوص `JSON` يدويًا معرّض لأخطاء الأنواع والحقول الناقصة.

**التشبيه:** مكتبة **`serde`** مع **`JSON`** تشبه **استمارة شحن جمركية موحّدة**: عند الاستلام تقرأ حقول الاستمارة وتحوّلها إلى سجل منظّم في حاسوبك، وعند الإرسال تطبع استمارة مطابقة يقرؤها الطرف الآخر دون لبس؛ ويتوقف التشبيه لأن `serde` تفحص تطابق الأنواع وقت الترجمة وتُغلق الطلب تلقائيًا بـ `400`/`422` عند أي انحراف:
- **فكّ التسلسل (`Deserialize`):** تحويل نص `JSON` الوارد من الشبكة إلى هيكل Rust مقيّد بالأنواع (مثل `CreateItem`).
- **التسلسل (`Serialize`):** تحويل هيكل Rust (مثل `ItemReply`) إلى نص `JSON` صالح لإرساله في الاستجابة.

المميّز في غلاف **`axum::Json<T>`** أنه يؤدي الدورين معًا بأناقة لافتة:
- عندما تضعه **كمعامل للدالة** (`Json(input): Json<CreateItem>`)، يعمل كمستخرج يقرأ جسم الطلب، يتحقق من ترويسة `application/json`، ويفكّ النص إلى `CreateItem` (أو يرفض الطلب تلقائيًا بـ `400`/`422`).
- وعندما تضعه **كقيمة مُرجَعة** (`-> (StatusCode, Json<ItemReply>)`)، يحوّل الهيكل إلى `JSON` ويضبط ترويسة `content-type: application/json` تلقائيًا في الرد.

```rust
// [خارجي: يتطلب axum = "0.8" و serde = { version = "1", features = ["derive"] }]
use axum::{http::StatusCode, routing::post, Json, Router};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct CreateItem { title: String }
#[derive(Serialize)]
struct ItemReply { id: u64, title: String }

async fn create_item(Json(input): Json<CreateItem>) -> (StatusCode, Json<ItemReply>) {
    (StatusCode::CREATED, Json(ItemReply { id: 1, title: input.title }))
}

fn items_router() -> Router { Router::new().route("/items", post(create_item)) }
```

**ما يحدث خطوة خطوة:**
1. يقرأ `Json(input)` جسم الطلب الوارد ويفكّه عبر `serde` إلى `CreateItem` قبل دخول جسم `create_item`.
2. تبني الدالة `ItemReply { id: 1, title: input.title }` وتعيده مع `StatusCode::CREATED` (`201`).
3. يحوّل `Axum` الهيكل إلى نص `JSON` ويضيف ترويسة `content-type: application/json` تلقائيًا.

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

**المشكلة:** عند تشغيل عشرات المعالجات بالتوازي على خيوط `Tokio` متعددة، يؤدي الوصول غير المحمي لبيانات مشتركة إلى سباقات بيانات (`Data Races`) أو تعارض ملكية وقت الترجمة.

**التشبيه:** الحالة المشتركة داخل `Arc<AtomicU64>` تشبه **لوحة أرقام إلكترونية واحدة** معلّقة على جدار بنك، يضغط عليها عشرات الموظفين في اللحظة نفسها لزيادة رقم العميل التالي دون أن يضيع أي رقم؛ ويتوقف التشبيه للهياكل المركّبة التي تتطلب تحديث عدة حقول معًا، حيث نستخدم `RwLock` أو `Mutex` بدل الذرّيات المفردة.

لحماية هذه الحالة المشتركة نجمع لبنتين من المكتبة القياسية:
1. **`Arc<T>` (عدّاد مراجع ذرّي):** يسمح لجميع الطلبات بمشاركة ملكية **النسخة نفسها في الذاكرة** عبر خيوط متعددة؛ وعند نسخ الحالة لكل طلب عبر `Arc::clone` يزيد العدّاد فقط بتكلفة `O(1)`.
2. **التعديل الداخلي الآمن (`AtomicU64` أو `RwLock`/`Mutex`):** لأن `Arc<T>` يمنح قراءة مشتركة (`&T`) فقط، نستخدم `AtomicU64` للعدّادات أو `RwLock` للهياكل الأكبر.

نربط الحالة بالموجّه مرة واحدة عبر `.with_state(state)`، ثم نستلمها داخل أي معالج عبر `State(state): State<Arc<VisitCounter>>`:

```rust
// [خارجي: يتطلب axum = "0.8"]
use axum::{extract::State, routing::get, Router};
use std::sync::{atomic::{AtomicU64, Ordering}, Arc};

struct VisitCounter { hits: AtomicU64 }

async fn count_hit(State(state): State<Arc<VisitCounter>>) -> String {
    let n = state.hits.fetch_add(1, Ordering::Relaxed) + 1;
    format!("visits={n}")
}

fn stateful_router() -> Router {
    let state = Arc::new(VisitCounter { hits: AtomicU64::new(0) });
    Router::new().route("/visits", get(count_hit)).with_state(state)
}
```

**ما يحدث خطوة خطوة:**
1. يُنشئ `stateful_router` نسخة واحدة فقط من `VisitCounter` داخل `Arc` ويثبّتها في الموجّه عبر `.with_state(state)`.
2. مع كل طلب `GET /visits`، يستنسخ `Axum` المؤشّر `Arc` (لا البيانات) ويمرّره إلى `count_hit`.
3. تزيد `fetch_add(1, Ordering::Relaxed)` العدّاد المشترك ذرّيًا دون ضياع أي زيارة مهما بلغ التزامن، فتعيد `visits=1` ثم `visits=2`.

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

**المشكلة:** فتح اتصال `TCP` ومصافحة **أمان طبقة النقل (`TLS` — Transport Layer Security)** من الصفر لكل طلب صادر يستهلك عشرات المللي ثوانٍ ويستنزف منافذ جهازك بسرعة.

**التشبيه:** إعادة استخدام **`reqwest::Client`** تشبه الفرق بين شركة تشتري شاحنة جديدة لكل طرد، وشركة تحتفظ **بأسطول شاحنات جاهز** يعيد استخدام الرحلات المفتوحة؛ ويتوقف التشبيه لأن طلب الشبكة قد يعلّق إلى الأبد إذا توقّف الخادم البعيد عن الرد، لذا لا بد من تحديد مهلة زمنية صريحة `timeout` على العميل.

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

بعد ذلك تمرّ قراءة الاستجابة بمرحلتَي `.await` واضحتين: `.send().await?` لإرسال الطلب واستلام الترويسات، ثم `.json::<ItemReply>().await?` لفكّ جسم الرد عبر `serde`:

```rust
// [خارجي: يتطلب reqwest = { version = "0.12", features = ["json"] } و serde]
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct ItemReply { id: u64, title: String }

async fn fetch_item(client: &reqwest::Client) -> Result<ItemReply, reqwest::Error> {
    let resp = client.get("http://127.0.0.1:3000/items/1").send().await?;
    println!("status={}", resp.status());
    // status=200 OK
    resp.json::<ItemReply>().await
}
```

**ما يحدث خطوة خطوة:**
1. يبني `build_http_client()` عميلًا واحدًا بمهلة `3` ثوانٍ ويُشارَك عبر `State<Arc<...>>` طوال عمر التطبيق.
2. تستعير `fetch_item` العميل الجاهز، فترسل طلب `GET` وتستلم رمز الحالة وتطبع `status=200 OK` بعد أول `.await`.
3. تفكّ `.json::<ItemReply>().await` جسم `JSON` وتُرجِع قيمة `ItemReply { id: 1, title: "Learn Axum" }` إلى المستدعي (دون طباعة سطر ثانٍ داخل الدالة).

عند استدعاء `fetch_item(&client).await?` أمام خادم يردّ بـ `{"id":1,"title":"Learn Axum"}`، تطبع الدالة سطر الحالة فقط وتُعيد الهيكل `ItemReply { id: 1, title: "Learn Axum" }` كقيمة إرجاع:

```text
status=200 OK
```

**قاعدة ذهبية مع `reqwest`:** لا تضع `reqwest::Client::new()` داخل معالج طلب أو داخل حلقة تكرار؛ أنشئ عميلًا واحدًا بمهلة واضحة وشاركه عبر `State<Arc<...>>` لتستفيد من `Connection Pooling` وتحافظ على سرعة خادمك.

الآن رأينا `Axum` للخوادم و `reqwest` للعملاء، لكن بقي سؤال مهم يربط الصورة كلها: أين يقع **`hyper`** بينهما، ولماذا تفصل منظومة Rust بين هذه الحزم الثلاث بدل جمعها في إطار واحد ضخم؟

## 6. كيف يعمل `hyper` في الطبقة السفلى؟ النموذج الذهني لمكدّس الويب

**المشكلة:** إعادة كتابة محلّل بروتوكول `HTTP/1.1` و `HTTP/2` في كل إطار ويب ومكتبة عميل يضاعف الجهد ويفتح ثغرات أمنية دقيقة في تحليل الإطارات.

**التشبيه:** الفصل الطبقي بين `hyper` و `tower` و `Axum`/`reqwest` يشبه **هيكل سيارة موحّد ومحرّك قياسي (`hyper`)** تبني فوقه شركات مختلفة مقصورات متخصصة (خادم `Axum` أو عميل `reqwest`) مع أنظمة أمان مشتركة (`tower`)؛ ويتوقف التشبيه لأنك قد تنزل إلى `hyper` مباشرةً فقط عند بناء بروكسي أو موازن أحمال مخصّص.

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
| **`hyper`** | محرّك `HTTP/1.1` و `HTTP/2` منخفض المستوى فائق الأداء | بناء بروكسي مخصص، موازن أحمال، أو بوابة شبكة منخفضة المستوى |

## مثال عملي: نمذجة موجّه `HTTP` وحالة مشتركة بـ `std` فقط

**المشكلة:** كيف نختبر منطق التوجيه وعدّاد الزيارات المتزامن بمجرّد المكتبة القياسية `std` دون تشغيل خادم شبكة كامل؟

**التشبيه:** نموذج الموجّه والعدّاد يشبه **محوّل مكالمات هاتفية** يستمع إلى الرقم المطلوب ثم يحوّلك إما إلى الاستعلامات أو إلى خط الترحيب مع تسجيل رقم الاتصال؛ ويتوقف التشبيه لأن الموجّه الحقيقي في `Axum` يدعم أنماط مسارات متداخلة وشجرة بحث سريعة. لنشغّل هذا النموذج المصغّر بـ `std` فقط على خطوتين واضحتين.

أولًا، ننمذج **التوجيه واستخراج معامل المسار** عبر `strip_prefix` لإرجاع رمز الحالة والنص المناسب:

```rust
fn route_path(method: &str, path: &str) -> (u16, String) {
    match (method, path) {
        ("GET", "/health") => (200, "ok".into()),
        ("GET", p) => match p.strip_prefix("/hello/").filter(|s| !s.is_empty()) {
            Some(name) => (200, format!("Hello, {name}!")),
            None => (404, "not found".into()),
        },
        _ => (404, "not found".into()),
    }
}
println!("health => {:?}", route_path("GET", "/health"));
// health => (200, "ok")
println!("hello  => {:?}", route_path("GET", "/hello/Nadia"));
// hello  => (200, "Hello, Nadia!")
```

ثانيًا، نضيف **الحالة المشتركة عبر `Arc<AtomicU64>`** لحساب الزيارات بأمان عبر الطلبات المتزامنة:

```rust
use std::sync::{atomic::{AtomicU64, Ordering}, Arc};

fn record_visit(counter: &Arc<AtomicU64>, name: &str) -> String {
    let n = counter.fetch_add(1, Ordering::Relaxed) + 1;
    format!("Hello, {name}! (visit #{n})")
}

let hits = Arc::new(AtomicU64::new(0));
println!("{}", record_visit(&hits, "Nadia"));
// Hello, Nadia! (visit #1)
println!("{}", record_visit(&hits, "Tariq"));
// Hello, Tariq! (visit #2)
```

**ما يحدث خطوة خطوة:**
1. تطابق `route_path` الزوج `(method, path)`: فتعيد `(200, "ok")` للمسار `/health`، وتستخرج الاسم بعد `/hello/` عبر `strip_prefix` مع رفض الاسم الفارغ بـ `filter(|s| !s.is_empty())`.
2. أي مسار أو فعل غير مسجّل يسقط في الذراع `_` ويُعيد `(404, "not found")`.
3. في الشريحة الثانية، تزيد `record_visit` العدّاد المشترك `hits` داخل `Arc<AtomicU64>` ذرّيًا عبر `fetch_add(1, Ordering::Relaxed)`، مما يحاكي `State<Arc<VisitCounter>>` في `Axum`.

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

ينقسم طلب `HTTP` داخل `Axum` إلى نصفين مختلفين في طريقة قراءتهما: **أجزاء الرأس (`Parts`)** مثل المسار والاستعلام والترويسات والحالة المشتركة، ويمكن قراءتها مرات متعددة عبر سمة **`FromRequestParts`**.

أما **جسم الطلب (`Body`)** فهو تدفّق بايتات يأتي من مقبس الشبكة ويُستهلك بالملكية (`Move`) مرة واحدة فقط عبر سمة **`FromRequest`** (مثل `Json<T>` أو `String` أو `Bytes`).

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

**شرح خطوةً بخطوة:**
1. تستقبل `extract_body(req: HttpRequest)` الطلب بالملكية الكاملة (`Move`) وتستخرج حقله `req.body` من نوع `Vec<u8>`.
2. ينقل الاستدعاء الأول `extract_body(req)` ملكية `req` بالكامل إلى `_first`، فيُغلَق استخدام `req` بعد ذلك.
3. يرفض المترجم الاستدعاء الثاني `extract_body(req)` بخطأ `E0382` لأن القيمة نُقلت مسبقًا — وهو بالضبط ما يحدث عند وضع مستخرجَين لجسم الطلب في معالج `Axum` واحد.

### ب) حماية الموارد، عزل مسابير الصحة (`/healthz` و `/readyz`)، والإيقاف السلس

تخيّل أن خادمك يواجه موجة طلبات مفاجئة تتجاوز قدرته: إذا سمحت لجميع الطلبات بالاصطفاف في طابور لا نهائي، ستنفد الذاكرة ويتأخر الرد للجميع (حتى الطلبات البسيطة)، ثم يظنّ نظام التشغيل أو `Kubernetes` أن الخادم مات فيقتله ويعيد تشغيله في حلقة لا تنتهي (`CrashLoopBackOff`)!

لمنع هذا الانهيار، تجمع خوادم الإنتاج أربعة سدود متكاملة من منظومة `Axum` و `tower`:

- **`DefaultBodyLimit::max(64 * 1024)`:** يقلّص الحد الأقصى لحجم جسم الطلب من الافتراضي (`2 MiB`) إلى `64 KiB` لنقاط `JSON` لحماية الذاكرة من هجمات استنزافها (**`OOM DoS`** — *Out-of-Memory Denial of Service*).
- **`LoadShedLayer` فوق `ConcurrencyLimitLayer` و `TimeoutLayer`:** يحدّ `ConcurrencyLimitLayer` عدد الطلبات النشطة معًا، ويُسقط `LoadShedLayer` الفائض فورًا برمز `503` بدل تراكم الطوابير، بينما يحوّل **`HandleErrorLayer`** أخطاء `tower` (`BoxError`) إلى `StatusCode` لأن `Router` يشترط `Error = Infallible`.
- **عزل `/healthz` و `/readyz`:** افصل مسبار الحياة (`/healthz` بلا قفل ولا قاعدة بيانات) ومسبار الجاهزية (`/readyz` بفحص `SELECT 1` بزمن $O(1)$) خارج حوض `LoadShedLayer` الخاص بمسارات الأعمال عبر `probes.merge(api)` حتى يبقى المسبار مستجيبًا تحت ذروة الحمل.
- **الإيقاف السلس (`with_graceful_shutdown`):** عند وصول إشارة الإغلاق (`SIGTERM`) أثناء التحديث، يتوقف الخادم عن قبول اتصالات جديدة لكنه يمنح الطلبات الجارية مهلةً لإتمام عملها بسلام بدل قطعها في منتصف عملية دفع أو كتابة.

أولًا، نبني طبقة حدود الـ API التي تحوّل أخطاء `tower` القابلة للفشل (`Overloaded` و `Elapsed`) إلى رموز `HTTP` صريحة وتفرض سقف الجسم والتزامن والمهلة:

```rust
// [خارجي: يتطلب axum = "0.8" و tower = "0.5"]
use axum::{
    error_handling::HandleErrorLayer, extract::DefaultBodyLimit, http::StatusCode,
    routing::get, BoxError, Router,
};
use std::time::Duration;
use tower::{
    limit::ConcurrencyLimitLayer, load_shed::LoadShedLayer, timeout::TimeoutLayer, ServiceBuilder,
};

async fn map_tower_err(err: BoxError) -> StatusCode {
    if err.is::<tower::load_shed::error::Overloaded>() { StatusCode::SERVICE_UNAVAILABLE }
    else if err.is::<tower::timeout::error::Elapsed>() { StatusCode::REQUEST_TIMEOUT }
    else { StatusCode::INTERNAL_SERVER_ERROR }
}

fn build_api_router() -> Router {
    let limits = ServiceBuilder::new()
        .layer(HandleErrorLayer::new(map_tower_err))
        .layer(LoadShedLayer::new())
        .layer(ConcurrencyLimitLayer::new(256))
        .layer(TimeoutLayer::new(Duration::from_secs(5)));
    Router::new()
        .route("/items", get(|| async { "[]" }))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(limits)
}
```

**شرح خطوةً بخطوة:**
1. تحوّل `map_tower_err` خطأَي `Overloaded` و `Elapsed` إلى `503` و `408` حتى يقبل `Router` سلسلة طبقات `tower` بشرط `Error = Infallible`.
2. يحدّ `ConcurrencyLimitLayer(256)` الطلبات النشطة معًا، ويُسقط `LoadShedLayer` الفائض فورًا بدل تراكم الطوابير.
3. يقلّص `DefaultBodyLimit::max(64 * 1024)` سقف جسم الطلب لحماية الذاكرة من هجمات استنزافها (`OOM DoS`).

ثانيًا، ندمج مسابير الصحة (`/healthz` و `/readyz`) خارج حوض الضغط العكسي ونشغّل الخادم بالإيقاف السلس:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = "1"]
use axum::{http::StatusCode, routing::get, Router};

fn merge_with_probes(api: Router) -> Router {
    let probes = Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/readyz", get(|| async { StatusCode::OK }));
    probes.merge(api)
}

async fn serve_gracefully(
    listener: tokio::net::TcpListener,
    app: Router,
) -> std::io::Result<()> {
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
}
```

**شرح خطوةً بخطوة:**
1. تضع `merge_with_probes` مسارَي `/healthz` و `/readyz` في موجّه مستقل قبل دمجه مع `api` عبر `probes.merge(api)`.
2. بفضل هذا العزل، تبقى مسابير الصحة مستجيبة حتى عند امتلاء حوض `LoadShedLayer` تحت ذروة الحمل.
3. تمنح `with_graceful_shutdown` الطلبات الجارية مهلةً للإتمام عند وصول إشارة الإيقاف قبل إغلاق الخادم.

### ج) أنماط `REST` الإنتاجية (`Idempotency-Key` و `ETag` و `Keyset` و `RFC 9457`)

عند تصميم واجهات `REST` حقيقية (خاصة المالية منها)، لا يكفي إرجاع `JSON`؛ بل تحلّ أربعة أنماط معيارية (وفق **RFC 9110** و **RFC 9457**) أعقد مشكلات الشبكات غير الموثوقة:

- **`Idempotency-Key` لمنع الخصم المزدوج:** إذا انقطع الإنترنت بعد وصول طلب الدفع إلى الخادم وقبل وصول الرد للهاتف، سيعيد الهاتف المحاولة. ربط كل عملية بزوج `(tenant_id, idempotency_key)` وبصمة **وسم المصادقة التشفيري (`HMAC-SHA256`)** للحمولة يعيد النتيجة الأولى نفسها دون خصمٍ ثانٍ، ويرفض أي حمولة مختلفة للمفتاح نفسه بـ `409 Conflict`.
  - راجع التنفيذ المرجعي في [`examples/level-05-web-db/src/rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs) والمختبر في [`exercises/ex-05-web-db/src/rest_patterns/idempotency.rs`](../exercises/ex-05-web-db/src/rest_patterns/idempotency.rs).
- **الطلبات الشرطية (`ETag` و `If-Match` و `If-None-Match`):** يستخدم `If-None-Match` المقارنة الضعيفة لتوفير البيانات (`304 Not Modified`)، بينما يفرض `If-Match` المقارنة القوية (يرفض `W/"..."` بـ `412 Precondition Failed`) لمنع **الكتابة المفقودة (`Lost Update`)** (`RFC 9110 §8.8.3`). وفي `rest_patterns.rs` يعتمد `EntityTag::try_new` تعداد **`EntityTagStrength::{Strong, Weak}`** الصريح بدل `bool` خام لمنع خلط الوسوم الضعيفة بالقوية.
- **ترقيم الصفحات بالمؤشر (`Keyset Cursor`) و `OpenAPI`/`utoipa`:** استبدل بـ `OFFSET` البطيء (الذي يمسح كل الصفوف السابقة) مؤشرًا حتميًا `WHERE (created_at, id) < ($1, $2)` بتعقيد $O(\log N)$، وولّد عقد `OpenAPI` بـ `utoipa` لاكتشاف كسر التوافق تلقائيًا في CI. راجع مختبر [`exercises/ex-05-web-db/src/rest_patterns/etag_cursor.rs`](../exercises/ex-05-web-db/src/rest_patterns/etag_cursor.rs).
- **أخطاء `RFC 9457` ومنع `Mass Assignment`:** أرجع الأخطاء بصيغة `application/problem+json` دون تسريب أخطاء SQL الداخلية، وحصّن هياكل نقل البيانات (**`DTO`** — *Data Transfer Object*) بسمة `#[serde(deny_unknown_fields)]` لرفض أي حقل دخيل يحاول المهاجم حقنه.

### د) حقن الأسرار بفشل مغلق (`EnvSecret` ومنع `CWE-798`)

من أخطر أخطاء النشر كتابة قيمة احتياطية صلبة داخل الشيفرة مثل `unwrap_or("dev-secret")`؛ لأن نسيان ضبط متغير البيئة على خادم الإنتاج يعني أن الخادم سيعمل بصمت بسرّ مكشوف قابل للتخمين (وهي ثغرة **قائمة نقاط الضعف الشائعة `CWE-798` — Common Weakness Enumeration** بنمط الفشل المفتوح `Fail-Open`).

القاعدة الصارمة هي **الفشل المغلق (`Fail-Closed`)**: إذا كان متغير السر مفقودًا أو فارغًا، يرفض الخادم الإقلاع فورًا برسالة واضحة بدل العمل بحماية وهمية، مع تغليف الأسرار بأنواع تصفّر الذاكرة عند الإسقاط وتحجب الطباعة في `Debug` كما في [`examples/secret-primitives/src/lib.rs`](../examples/secret-primitives/src/lib.rs):

```rust
#[derive(Debug, PartialEq, Eq)]
enum SecretError { Missing(&'static str), Empty(&'static str) }

struct EnvSecret(String);
impl EnvSecret {
    fn parse(
        var: &'static str, raw: Result<String, std::env::VarError>,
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

**شرح خطوةً بخطوة:**
1. تحوّل `EnvSecret::parse` غياب متغير البيئة إلى `SecretError::Missing` وترفض القيم الفارغة أو المملوءة بالمسافات بـ `SecretError::Empty` وفق مبدأ الفشل المغلق (`Fail-Closed`).
2. لا يُبنى `EnvSecret` إلا بعد اجتياز التحقق، فيستحيل تشغيل الخادم بقيمة افتراضية مكشوفة (`CWE-798`).
3. يُثبت الاختبار رفض القيمة الفارغة وقبول المفتاح المحقون بطول `22` بايتًا.

---

- ابدأ دائمًا بمسارات واضحة ومستخرجات مقيّدة بالأنواع (`Path`، `Query`، `Json`، و `State<Arc<T>>`) في **`Axum 0.8`** فوق محرّك **`hyper`**.
- أنشئ **`reqwest::Client`** واحدًا بمهلة صريحة وشاركه للاستفادة من **Connection Pooling** بدل إنشائه في كل طلب.
- عند الانتقال للإنتاج، فعّل **`DefaultBodyLimit`** و **`LoadShedLayer`** فوق **`ConcurrencyLimitLayer`** مع عزل `/healthz`/`/readyz`، و **`with_graceful_shutdown`**، وحقن الأسرار بفشل مغلق (**`EnvSecret`**).

**المصادر:** [`docs.rs/axum`](https://docs.rs/axum)، [`hyper.rs`](https://hyper.rs)، [`docs.rs/reqwest`](https://docs.rs/reqwest)، [`docs.rs/tower`](https://docs.rs/tower)، [`docs.rs/tower-http`](https://docs.rs/tower-http)، [RFC 9110 — HTTP Semantics](https://datatracker.ietf.org/doc/html/rfc9110)، [RFC 9457 — Problem Details](https://datatracker.ietf.org/doc/html/rfc9457)، [`docs.rs/utoipa`](https://docs.rs/utoipa) | **السابق:** [4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](../level-04-concurrency-and-tokio/06-distributed-consensus-and-dst.md) | **التالي:** [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **الدليل:** [دليل المستوى](./README.md)
