# 5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)

تخيّل أنك تبني شاشة رئيسية لتطبيق هاتف تحتاج فقط إلى عرض **اسم المستخدم** و**عناوين آخر 3 منشورات له**. مع واجهات **نقل الحالة التمثيلية (`REST` — Representational State Transfer)** التقليدية، كثيرًا ما تصطدم بمشكلتَين متعاكستين:
- **الجلب الزائد (`Over-fetching`):** تستدعي `GET /users/1` فيعيد لك الخادم 25 حقلًا (العنوان، تاريخ التسجيل، الإعدادات...) رغم أنك لا تحتاج إلا الاسم فقط، فتُهدر بيانات الهاتف.
- **الجلب الناقص (`Under-fetching`):** لا يحتوي رد `/users/1` على المنشورات، فتضطر لإرسال طلب شبكة ثانٍ إلى `/users/1/posts` ثم طلب ثالث للتعليقات، فتبطؤ الشاشة بسبب تعدد رحلات الشبكة.

تعكس **لغة واجهات الاستعلام (`GraphQL`)** هذه المعادلة تمامًا. تخيّل الفرق بين مطعم يبيع وجبات جاهزة ثابتة من شبابيك منفصلة (`REST`)، وبين مطعم يضع أمامك قائمة طعام دقيقة ومكتوبة بالأنواع (**المخطط / `Schema`**) عند شباك واحد (`POST /graphql`).

تكتب في ورقة واحدة (**الاستعلام / `Query`**) الأصناف الدقيقة التي تريدها فقط، فتصلك في صينية `JSON` واحدة بالضبط كما طلبت.

*(حدود التشبيه: لأن الزبون يستطيع كتابة أي تركيبة معقّدة في ورقة الطلب، يحتاج خادم `GraphQL` في الإنتاج إلى حدود صريحة للعمق والتعقيد حتى لا يُغرق استعلام واحد خبيث المطبخ بالكامل — وهو ما سنغطّيه في ملحق التحصين).*

في لغة Rust، نبني خادم `GraphQL` مباشرةً من هياكلنا ودوالنا غير المتزامنة عبر مكتبة **`async-graphql`**، حيث تمثّل كل دالة تجلب قيمة حقل معيّن ما يُسمّى **المحلّل (`Resolver`)**.

**خريطة الدرس:** تشغيل أصغر خادم `async-graphql` فوق `Axum` ← مقارنة `GraphQL` بـ `REST` وبروتوكول استدعاء الإجراء البعيد (`gRPC`) ← المخطط والمحلّلات الكسولة ← التعديلات والمتغيرات (`Mutations` و `Variables`) ← المقاطع وكشف الدورات بـ **البحث في العمق (`DFS` — Depth-First Search)** ← حل مشكلة `N+1` عبر `DataLoader` ← ملحق التحصين الإنتاجي.

> **حدود الملكية والترابط المنهجي:** يمتلك هذا الدرس (**5.1ج**) **معمارية خادم `GraphQL` في Rust (`async-graphql`)، تصميم المخطط والأنواع، وحل `N+1` عبر `DataLoader`**، ويكمّل [5.1 REST/HTTP](01-web-apis-axum-hyper-reqwest.md) و[5.1ب gRPC/Protobuf](01b-grpc-tonic-and-tower-middleware.md).

- **التشريح الهجومي لـ `GraphQL` (`Fragment Bombs`، إساءة العمق والتعقيد والأسماء المستعارة، وتفويض الحقول المغلق):** يمتلكه [6.5ج هجمات التوجيه وإشعارات الويب وأمن `GraphQL`](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).
- **الحزمة العملية المرافقة:** راجع [`examples/level-05-web-db/src/graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs) (`DataLoaderCache` و`NoCache` وسقف `DEFAULT_MAX_CACHE_ENTRIES`) وحزمة [`examples/graphql-guard-primitives/`](../examples/graphql-guard-primitives/).
- **محمّل الدفعات المجمَّع:** راجع [`examples/level-05-web-db/src/graphql_guard/batch_loader.rs`](../examples/level-05-web-db/src/graphql_guard/batch_loader.rs) (`RequestBatchLoader`).

## أول خادم `GraphQL` يعمل فعليًا بـ `async-graphql` و `Axum`

لبناء خادم `GraphQL` مقيّد بالأنواع في Rust يتيح للعميل تحديد الحقول التي يريدها فقط دون كتابة شيفرة تحليل يدوية، نعتمد على تعريف مخطط واضح يفحص الطلبات قبل تنفيذها.

يشبه بناء `Schema` في `async-graphql` تجهيز شباك خدمة واحد بقائمة أصناف واضحة (`SimpleObject`) وطهاة متخصصين (`#[Object]`)؛ مع فارق جوهري هو أن المحرّك يتحقق من صحة الطلب آليًا قبل وصوله إلى أي محلّل.

قبل قراءة الشيفرة، تعرّف على القطع الثلاث البسيطة التي سنستخدمها:
- **`#[Object]` على `QueryRoot`:** يعلن أن الدوال غير المتزامنة بالداخل هي نقاط البداية (**المحلّلات / `Resolvers`**) التي يمكن للعميل استدعاؤها في استعلامه.
- **`Schema::new(QueryRoot, EmptyMutation, EmptySubscription)`:** يجمع المخطط الكامل (بدون تعديلات أو اشتراكات حاليًا) ويُمرَّر كحالة مشتركة `State` لمسار واحد `/graphql` في `Axum`.
- **`axum::Json` مع `schema.execute(req).await`:** يستقبل طلب `GraphQL` بصيغة `JSON`، ينفّذه عبر المحرّك، ويعيد الاستجابة مباشرةً عبر المنفذ `4000`.

```rust
// [خارجي: يتطلب async-graphql = "7" و axum = "0.8" و tokio = "1"]
use async_graphql::{EmptyMutation, EmptySubscription, Object, Request, Response, Schema};
use axum::{Json, Router, extract::State, routing::post};

struct QueryRoot;

#[Object]
impl QueryRoot {
    async fn ok(&self) -> bool {
        true
    }
}

type AppSchema = Schema<QueryRoot, EmptyMutation, EmptySubscription>;

async fn graphql_handler(
    State(schema): State<AppSchema>,
    Json(req): Json<Request>,
) -> Json<Response> {
    Json(schema.execute(req).await)
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let schema = Schema::new(QueryRoot, EmptyMutation, EmptySubscription);
    let router = Router::new()
        .route("/graphql", post(graphql_handler))
        .with_state(schema);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:4000").await?;
    axum::serve(listener, router).await
}
```

يُثبّت `Schema::new` عقد الاستعلامات كاملًا وقت البناء، ويربطه `Router::new().route("/graphql", post(graphql_handler))` بمسار واحد `/graphql`؛ فلا يمرّ أي استعلام إلى `ok` قبل أن يتحقّق المحرّك من مطابقته للمخطط.

ولإرجاع كائنات مركّبة بدل قيمة بدائية واحدة، نضيف السمة **`#[derive(SimpleObject)]`** على هيكل Rust عادي مثل `User` فيتحوّل تلقائيًا إلى نوع قابل لاختيار حقوله في `GraphQL`:

```rust
// [خارجي: يتطلب async-graphql = "7"]
use async_graphql::{Object, SimpleObject};

#[derive(SimpleObject)]
struct User {
    id: String,
    name: String,
}
struct QueryRoot;
#[Object]
impl QueryRoot {
    async fn user(&self, id: String) -> User {
        User { id, name: "Nadia".into() }
    }
}
```

يولّد `#[derive(SimpleObject)]` حقول `User` تلقائيًا في المخطط دون كتابة محلّلات يدوية لـ `id` و`name`، بينما يُسجّل `#[Object]` دالة `user(&self, id)` كمحلّل جذري يربط الاستعلام بكائن `User`.

بعد تشغيل الخادم على المنفذ `4000`، يرسل العميل استعلام `GraphQL` نصيًا يحدّد فيه بالضبط الحقلين اللذين يريدهما (`id` و `name`) من المستخدم رقم `"1"`:

```graphql
query {
  user(id: "1") {
    id
    name
  }
}
```

يتحقق `async-graphql` أولًا من أن الاستعلام يطابق المخطط (أي أن `user` يقبل `id: String` ويملك حقلَي `id` و `name`)، ثم يشغّل المحلّل `user(&self, id)` ويعيد رد `JSON` يطابق شكل السؤال تمامًا:

```json
{
  "data": {
    "user": {
      "id": "1",
      "name": "Nadia"
    }
  }
}
```

جرّب تخيّل لو حذف العميل السطر `id` وأرسل `{ user(id: "1") { name } }` فقط: دون أن تغيّر حرفًا واحدًا في شيفرة خادم Rust، سيعيد الخادم `{"data":{"user":{"name":"Nadia"}}}` فقط!

يتحقّق المحرّك من أسماء الحقول وأنواعها مقابل المخطط قبل تشغيل أي محلّل، ثم يُسقِط من استجابة `JSON` كل ما لم يطلبه العميل تحت `data`؛ وبذلك ينتفي الجلب الزائد دون تعديل الخادم.

الآن بعد أن رأينا كيف يتحدث العميل مع خادم `GraphQL`، لنضع `GraphQL` بجانب `REST` و `gRPC` كي نعرف متى نختار كل أداة بوعي هندسي.

## 1. النموذج الذهني: `GraphQL` مقابل `REST` مقابل `gRPC`

اختيار `GraphQL` لكل مشروع تلقائيًا دون تقييم قد يعقّد التخزين المؤقت أو يبطئ التواصل الداخلي بين الخدمات.

الأقرب إلى الواقع تشبيه اختيار الواجهة باختيار وسيلة النقل المناسبة: `REST` كالحافلات العامة السهلة التخزين على **شبكات توصيل المحتوى (`CDN` — Content Delivery Network)**، و`gRPC` كقطار الشحن السريع بين المصانع، بينما `GraphQL` كسيارة أجرة تطلب منها مسارًا مخصصًا لعدة محطات مترابطة. وغالبًا لا تختار التطبيقات الكبيرة وسيلة واحدة فقط، بل تجمع بين `GraphQL` للعملاء و`gRPC` داخليًا.

يُلخّص الجدول التالي الفروق الهندسية بين الأنماط الثلاثة (و **`SaaS`** هي البرمجيات كخدمة — *Software as a Service*):

| البُعد الهندسي | `REST` (HTTP/JSON) | `gRPC` (Protobuf/HTTP/2) | `GraphQL` (Typed Graph) |
| --- | --- | --- | --- |
| **شكل الواجهة** | موارد بمسارات مستقلة (`/users/1`) | عقود إجراءات ثنائية (`rpc GetUser`) | رسم بياني واحد فوق `POST /graphql` |
| **التحكم في الحقول** | يحدّده الخادم (قد يجلب حقولًا زائدة) | يحدّده ملف `.proto` بدقة | يحدّده العميل في كل استعلام |
| **التخزين المؤقت (`CDN`)** | ممتاز أصليًا (`GET` + `ETag`) | غير مخصص لذاكرة التخزين المؤقت بالمتصفح | يحتاج `Persisted Queries` فوق `GET` |
| **الأنسب لـ** | APIs عامة ومنصات البرمجيات كخدمة (SaaS) | اتصال داخلي سريع بين خدمات مصغّرة | تطبيقات ويب/جوال غنية بالعلاقات المترابطة |

## 2. المخطط والأنواع (`Schema` & Types) في `async-graphql`

كتابة ملف مخطط `.graphql` منفصل عن شيفرة الخادم يسبّب انحرافًا بين التوثيق والتنفيذ الفعلي مع مرور الوقت.

يتفادى نهج **الشيفرة أولًا (`Code-First`)** في **`async-graphql`** هذا الانحراف؛ فهو يعمل كقالب صبّ واحد يخرج منه المبنى ومخططه الهندسي معًا لأن هياكل Rust العادية التي تكتبها هي نفسها المخطط. وإذا كان فريقك يشارك ملف `.graphql` مع فرق خارجية قبل كتابة الشيفرة، فيمكنك تصدير المخطط من `Schema::sdl()` تلقائيًا في الاختبارات.

تغطي أربع سمات فقط تقريبًا كل ما ستحتاجه لبناء مخطط كامل:
- **`#[derive(SimpleObject)]`:** لكائنات البيانات المباشرة التي تُكشف حقولها كما هي دون منطق حسابي خاص (مثل `Post { id, title }`).
- **`#[derive(InputObject)]`:** لهياكل المدخلات التي يرسلها العميل كمعاملات للاستعلامات والتعديلات (لا يمكن خلطها بكائنات الإخراج).
- **`#[Object]`:** تُوضع على كتلة `impl` لتحويل دوال `async fn` إلى **محلّلات (`Resolvers`)** محسوبة أو متصلة بقاعدة البيانات.
- **`#[Subscription]`:** لتدفقات التحديثات اللحظية المستمرة فوق `WebSocket` أو **الأحداث المرسَلة من الخادم (`SSE` — Server-Sent Events)**.

الآن لنفهم الآلية الذكية التي تجعل `GraphQL` يتفادى العمل غير الضروري: **كيف ينفّذ الخادم شجرة الاستعلام عبر المحلّلات المتداخلة؟**

## 3. الاستعلامات والمحلّلات (`Queries` & `Resolvers`)

إذا جلب الخادم كل العلاقات الفرعية (مثل المنشورات والتعليقات) لكل مستخدم حتى عندما لا يطلبها العميل، فسيضيع وقت قاعدة البيانات والشبكة هباءً.

يتبع محرّك `GraphQL` مبدأ **التنفيذ الكسول (`Lazy Execution`)**، مثل مطبخ مطعم منظّم لا يبدأ بطهي أي طبق إلا إذا وضع الزبون علامة ✓ أمامه في ورقة الطلب: فإذا طلب العميل `{ id name }` فقط فلا يُستدعى محلّل `posts()` أصلًا. أما عند الاستعلامات التي تطلب حقولًا متداخلة بكثرة، فتظهر حاجة إضافية إلى `DataLoader` لمنع تكرار الاستعلامات:

```rust
// [خارجي: يتطلب async-graphql = "7"]
use async_graphql::{Object, SimpleObject};

#[derive(SimpleObject)]
struct Post {
    id: u64,
    title: String,
}

struct UserNode {
    id: String,
    name: String,
}

#[Object]
impl UserNode {
    async fn id(&self) -> &str {
        &self.id
    }

    async fn name(&self) -> &str {
        &self.name
    }

    async fn posts(&self) -> Vec<Post> {
        vec![Post {
            id: 1,
            title: format!("Welcome, {}", self.name),
        }]
    }
}
```

لأن `#[Object]` يفصل كل حقل في `UserNode` إلى محلّل مستقل، لا يستدعي المحرّك `posts(&self)` أصلًا ما لم يظهر `posts { ... }` في استعلام العميل؛ هذا التنفيذ الكسول يوفّر استعلامات قاعدة البيانات للحقول غير المطلوبة.

لكننا حتى الآن نقرأ البيانات فقط (`Query`). ماذا عندما يريد العميل **إنشاء أو تعديل أو حذف** بيانات على الخادم؟ هنا ننتقل إلى **`Mutations`** و **`Variables`**.

## 4. التعديلات والمتغيرات (`Mutations` & `Variables`)

دمج قيم المستخدم مباشرةً داخل نص الاستعلام يفتح باب الحقن ويُضعف إعادة استخدام خطط التحليل، كما أن تشغيل تعديلات متعددة بالتوازي قد يسبّب تسابقًا في الحالة.

توفّر **`InputObject`** و**المتغيرات (`Variables`)** بديلًا منضبطًا يشبه استمارة طلب مختومة بخانات محدّدة النوع بدل ورقة بيضاء يكتب فيها العميل ما يشاء؛ كما يفصل `GraphQL` بين `Query` (قراءة قابلة للتوازي) و`Mutation` (تعديل يُنفّذ بالتتابع الصارم منعًا للتسابق):

```rust
// [خارجي: يتطلب async-graphql = "7"]
use async_graphql::{InputObject, Object, SimpleObject};

#[derive(InputObject)]
struct CreateUserInput {
    name: String,
}

#[derive(SimpleObject)]
struct CreatedUser {
    id: String,
    name: String,
}

struct MutationRoot;

#[Object]
impl MutationRoot {
    async fn create_user(&self, input: CreateUserInput) -> CreatedUser {
        CreatedUser {
            id: "42".into(),
            name: input.name,
        }
    }
}
```

يفصل `#[derive(InputObject)]` عقد المدخلات (`CreateUserInput`) عن شكل المخرجات (`CreatedUser`) حتى لا يتسلّل حقل إخراج إلى طلب التعديل، وتفكّ `async-graphql` المتغير `$input` من كائن `JSON` منفصل وتحوّل `create_user` إلى `createUser` تلقائيًا قبل التنفيذ.

يرسل العميل نص التعديل (لاحظ أن `async-graphql` يحوّل `create_user` في Rust تلقائيًا إلى `createUser` وفق عرف `camelCase` في GraphQL):

```graphql
mutation Create($input: CreateUserInput!) {
  createUser(input: $input) {
    id
    name
  }
}
```

ومع كائن المتغيرات `{"input": {"name": "Tariq"}}`، ينفّذ الخادم التعديل ويعيد الاستجابة الفعلية التالية:

```json
{
  "data": {
    "createUser": {
      "id": "42",
      "name": "Tariq"
    }
  }
}
```

الآن تخيّل أن استعلامك يكبر وتحتاج إلى طلب الحقول الخمسة نفسها لـ `User` في عدة مواضع داخل الاستعلام نفسه (مثل مؤلّف المقال ومحرّر المقال). بدل نسخ الحقول ولصقها، يقدّم `GraphQL` أداة **المقاطع (`Fragments`)** — ومعها خطرٌ شهير يجب أن يفهمه كل من يبني خادم `GraphQL`.

## 5. المقاطع (`Fragments`) والمقاطع الدائرية (`Circular Fragments`)

تكرار الحقول نفسها في عدة مواضع داخل استعلام واحد يجعل الاستعلام طويلًا وعرضة للأخطاء، لكن السماح بالمقاطع يفتح باب **المقاطع الدائرية (`Circular Fragments`)** التي توقع الخادم في تعاود لا نهائي (`Stack Overflow`).

يعمل **المقطع المسمّى (`Named Fragment`)** كقالب حقول قابل لإعادة الاستخدام تنشره عبر `...UserFields`؛ أما كشف الدورات عبر **البحث في العمق ثلاثي الألوان (`3-Color DFS`)** فيشبه قارئًا يتتبّع إحالات قاموس بعلامة صفراء (`Visiting`) على الصفحات المفتوحة وخضراء (`Visited`) على المكتملة، فيكتشف أي دورة فور مصادفة علامة صفراء. غير أن هذا الكشف وحده لا يمنع قنابل المقاطع الماسية غير الدائرية، وهي ما تعالجه حدود العقد في الدرس 6.5ج.

إليك مثالًا سليمًا لاستخدام مقطع `UserFields` في موضعين مختلفين:

```graphql
fragment UserFields on User {
  id
  name
}

query {
  author: user(id: "1") { ...UserFields }
  editor: user(id: "2") { ...UserFields }
}
```

**أين يكمن الخطر؟ (المقاطع الدائرية — `Circular Fragments`):**
ماذا يحدث لو أرسل عميل مُخطئ — أو مهاجم متعمّد — مقطعين يشير كلٌ منهما إلى الآخر في حلقة مغلقة؟

```graphql
fragment A on User {
  id
  ...B
}

fragment B on User {
  name
  ...A
}
```

لو حاول خادم ساذج توسيع `...A` → `...B` → `...A` → `...B` دون فحص مسبق، فسيدخل في **تعاود لا نهائي (`Infinite Recursion`)** يستهلك مكدّس الخيط (`Stack Overflow`) أو يُجمّد المعالج! لذلك يفرض معيار `GraphQL` فحص رسم المقاطع **قبل التنفيذ** عبر `3-Color DFS` لكشف أي دورة ورفض الاستعلام فورًا:

```rust
use std::collections::{HashMap, HashSet};

type FragmentGraph<'a> = HashMap<&'a str, &'a [&'a str]>;
type FragmentSet<'a> = HashSet<&'a str>;

fn has_cycle<'a>(
    node: &'a str,
    graph: &FragmentGraph<'a>,
    visiting: &mut FragmentSet<'a>,
    visited: &mut FragmentSet<'a>,
) -> bool {
    if !visiting.insert(node) {
        return true;
    }
    let found_cycle = graph
        .get(node)
        .copied()
        .unwrap_or(&[])
        .iter()
        .any(|&next| !visited.contains(next) && has_cycle(next, graph, visiting, visited));
    visiting.remove(node);
    visited.insert(node);
    found_cycle
}

let graph: FragmentGraph = HashMap::from([("A", &["B"][..]), ("B", &["A"][..])]);
println!(
    "cyclic={}",
    has_cycle("A", &graph, &mut HashSet::new(), &mut HashSet::new())
);
// cyclic=true
```

يضمن التمييز بين `visiting` (العقد المفتوحة في المسار الحالي) و`visited` (العقد التي اكتمل فحصها بسلام) دقّة كشف الدورات: فإعادة ملامسة عقدة داخل `visiting` تعني حلقةً مغلقةً حتمًا، بينما تمنع `visited` إعادة فحص الفروع السليمة المشتركة.

توقف دالة `has_cycle` الدورات الصريحة عند مستوى التحليل الأساسي؛ أما قنابل المقاطع الماسية المتوسّعة أسيًا (`Acyclic Fragment Bombs`) وحارس المكدس الصريح المقيّد بعدد العقد (`max_expanded_nodes`) فتجد تشريحها الهجومي الكامل في [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).

الآن بقي لدينا أشهر تحدٍّ أدائي في عالم `GraphQL` (والذي ينجح في كسر معظم الخوادم المبتدئة تحت الحمل): **مشكلة `N+1`** وكيف يحلّها **`DataLoader`** بأناقة مدهشة.

## مثال عملي: حل مشكلة `N+1` عبر `DataLoader` (التجميع الدفعي + التخزين المؤقت للطلب)

عند جلب قائمة من `N` منشورات واستدعاء محلّل المؤلّف لكل منشور على حدة، يُطلق الخادم **`N + 1` استعلامًا** على قاعدة البيانات بدل استعلامين فقط، ما يُسقط الأداء تحت الحمل.

يحلّ **`DataLoader`** هذا الهدر كما لو جمعت طلبات `5` أشخاص من البقالة في رحلة واحدة بورقة مجمّعة بلا تكرار بدل قيادة السيارة `5` رحلات منفصلة؛ مع شرط أمني صارم هو إتلاف ورقة الطلبات فور انتهاء كل طلب شبكة (**`Per-Request Cache`**) حتى لا تتسرّب بيانات مستأجر إلى آخر.

أولًا، **التجميع الدفعي وإزالة التكرار (`Batching & Deduplication`)** قبل إرسال استعلام واحد `WHERE id IN (...)`:

```rust
use std::collections::HashSet;

fn collect_missing(keys: &[u64], cached: &HashSet<u64>) -> Vec<u64> {
    let mut seen = HashSet::new();
    keys.iter()
        .copied()
        .filter(|k| !cached.contains(k) && seen.insert(*k))
        .collect()
}

let cached = HashSet::from([2u64]);
println!("missing={:?}", collect_missing(&[1, 2, 1, 3, 2], &cached));
// missing=[1, 3]
```

تمنع مجموعة `seen` إرسال المفتاح نفسه مرتين داخل عبارة `WHERE id IN (...)`، بينما تستبعد `cached` ما جُلب مسبقًا في الطلب نفسه؛ لذلك ينكمش `[1, 2, 1, 3, 2]` إلى `[1, 3]` فقط.

ثانيًا، **ذاكرة التخزين المؤقت لعمر الطلب (`Per-Request Cache`)** التي تهبط بالاستعلامات المتكررة إلى استعلام واحد فقط:

```rust
use std::collections::HashMap;

type UserStore = HashMap<u64, &'static str>;

fn load_batch(
    db: &UserStore,
    cache: &mut UserStore,
    keys: &[u64],
    query_count: &mut usize,
) {
    let missing: Vec<u64> = keys
        .iter()
        .copied()
        .filter(|id| !cache.contains_key(id))
        .collect();
    if !missing.is_empty() {
        *query_count += 1;
    }
    for id in missing {
        if let Some(&name) = db.get(&id) {
            cache.insert(id, name);
        }
    }
}

let db = UserStore::from([(1, "Nadia"), (2, "Tariq")]);
let mut cache = UserStore::new();
let mut query_count = 0;
load_batch(&db, &mut cache, &[1, 2, 1], &mut query_count);
load_batch(&db, &mut cache, &[1, 2], &mut query_count);
println!("queries={query_count}, cached={}", cache.len());
// queries=1, cached=2
```

لأن `load_batch` لا تزيد `query_count` إلا عند وجود معرّفات غائبة في `missing` وتنسخ النتائج إلى `cache`، فإن الدفعة الثانية للمعرّفين `[1, 2]` تُخدَم بالكامل من ذاكرة الطلب دون إطلاق استعلام ثانٍ.

في خادم `async-graphql` الحقيقي فوق `Axum`، انتبه إلى أربعة تفاصيل حاسمة يقع فيها كثير من المطورين:
1. **`DataLoader::with_cache` مقابل `DataLoader::new`:** تستخدم `DataLoader::new(loader, spawner)` سياسة **`NoCache`** افتراضيًا (كما في [`graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs))؛ فتُزيل التكرار داخل الدفعة الواحدة فقط، وتُعيد الاستعلام عند تكرار المفتاح لاحقًا. أما لتفعيل **التخزين المؤقت للطلب (`Per-Request Cache`)** فاستخدم **`DataLoader::with_cache(AuthorLoader, tokio::spawn, HashMapCache::default())`**.
2. **العزل على نطاق الطلب:** أنشئ مثيل `DataLoader` جديدًا داخل معالج كل طلب ومرّره في سياق الطلب (`request.into_inner().data(loader)`) ولا تضعه في حالة التطبيق المشتركة `Arc<AppState>` (كما في [`web.rs`](../examples/level-05-web-db/src/web.rs)) أبدًا، حتى يُسقط التخزين المؤقت فور إرسال الاستجابة فلا تتسرّب بيانات مستأجر إلى آخر ولا تتضخم الذاكرة.
3. **إدراج بفحص تجزئة واحد دون استنساخ مسبق:** في [`graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs) تعيد `DataLoaderCache::insert_and_get_ref` مرجع `Option<&V>` مباشرةً عبر فحص `HashMap::entry` واحد (`HashMapCache`) بدل الإدراج ثم إعادة تجزئة المفتاح بـ `get_ref`؛ فتمرّر `load_one_ref` المفتاح المستعار دون استنساخ مسبق وتملأ `load_many_into` الخانات فورًا بلا تمريرة بحث ثانية.
4. **سقف سعة التخزين المؤقت للطلب (`max_cache_entries`):** حتى مع عزل `DataLoader` لكل طلب، قد يضخّم استعلام عريض خريطة الذاكرة المؤقتة؛ لذا يفحص المحمّل `cache.len() + new_unique.len() > max_cache_entries` **قبل** استدعاء الدفعة، ويرفض التجاوز مغلقًا دون تعديل ما خُزّن مسبقًا (كما في `RequestBatchLoader` في [`exercises/ex-05-web-db/src/graphql_guard.rs`](../exercises/ex-05-web-db/src/graphql_guard.rs)):

```rust
// [خارجي: يتطلب async-graphql = "7" و axum = "0.8" و level-05-web-db]
use async_graphql::{EmptyMutation, EmptySubscription, Object, Request, Response, Schema};
use axum::{Json, extract::State};
use level_05_web_db::graphql_guard::{DataLoader, HashMapCache};
use std::collections::HashMap;

struct QueryRoot;

#[Object]
impl QueryRoot {
    async fn ping(&self) -> bool {
        true
    }
}

type AppSchema = Schema<QueryRoot, EmptyMutation, EmptySubscription>;

fn load_authors(ids: &[u64]) -> HashMap<u64, String> {
    ids.iter().map(|&id| (id, format!("author-{id}"))).collect()
}

async fn graphql_dataloader_handler(
    State(schema): State<AppSchema>,
    Json(request): Json<Request>,
) -> Json<Response> {
    let loader = DataLoader::with_cache(load_authors, HashMapCache::<u64, String>::default());
    Json(schema.execute(request.data(loader)).await)
}
```

يبقى `AppSchema` مشتركًا عبر `State(schema)` لأنه ثابت للقراءة فقط، بينما يُنشأ `DataLoader::with_cache(load_authors, HashMapCache::default())` داخل `graphql_dataloader_handler` لكل طلب على حدة ويُحقَن في سياق ذلك الطلب وحده عبر `request.data(loader)`؛ فيُسقط التخزين المؤقت تلقائيًا فور انتهاء الاستجابة دون أي تسرّب بين المستأجرين.

### خطأ قريب (Near-Miss): مشاركة ذاكرة التخزين المؤقت لـ `DataLoader` عبر جميع الطلبات (تسريب بين المستأجرين!)

ماذا يحدث لو وضعت `DataLoader` داخل حالة التطبيق المشتركة `Arc<AppState>` (خلافًا لعزل [`web.rs`](../examples/level-05-web-db/src/web.rs)) ظنًّا منك أن ذلك «يسرّع التخزين المؤقت»؟ بمجرد أن يقرأ المستأجر `tenant-a` المستند رقم `10`، يُحفظ المستند في المخزن المشترك، وعندما يطلب المستأجر `tenant-b` الرقم نفسه `10`، يعيده التخزين المؤقت فورًا **دون فحص الصلاحية** فيتسرّب سرّ `tenant-a`!

```rust
// ❌ [runtime] مشاركة التخزين المؤقت لـ DataLoader على مستوى التطبيق تُسرّب بيانات مستأجر لآخر!
use std::collections::HashMap;

fn fetch_cached(cache: &mut HashMap<u64, &'static str>, tenant: &str, id: u64) -> &'static str {
    if let Some(&hit) = cache.get(&id) {
        return hit; // خطأ أمني قاتل: يعيد مستند tenant-a إلى tenant-b!
    }
    let val = if tenant == "tenant-a" { "secret-a" } else { "denied" };
    cache.insert(id, val);
    val
}

let mut shared = HashMap::new();
let _ = fetch_cached(&mut shared, "tenant-a", 10);
assert_eq!(fetch_cached(&mut shared, "tenant-b", 10), "denied", "cross-tenant cache leak!");
```

**لماذا يفشل؟** لأن التخزين المؤقت في `DataLoader` مصمّم لعمر طلب واحد فقط؛ مشاركته عبر الطلبات يحوّله فورًا إلى ثغرة **تسرّب البيانات عبر المستأجرين (Cross-Tenant Data Leak)** وتسريب ذاكرة متنامٍ.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق `GraphQL` في تطبيقات الويب والجوال المتشعبة؟** لأنه يجمع عدة موارد مترابطة في رحلة شبكة واحدة بلا حقول زائدة، ويفرض مخططًا مقيّدًا بالأنواع يضمن توافق العميل والخادم.
- **أين يتوقف `GraphQL` ويصبح عبئًا؟** في رفع الملفات الثنائية الضخمة، وفي الاتصال الداخلي فائق الأداء بين الخدمات (حيث يتفوّق `gRPC`), وفي واجهات القراءة العامة المعتمدة على التخزين المؤقت في `CDN` (حيث يتفوّق `REST GET` + `ETag`).

## خطأ شائع

> **الخطأ:** الاكتفاء بفحص المصادقة عند بوابة `POST /graphql` وترك المحلّلات بلا تفويض حقلي، أو مشاركة `DataLoader` واحد عبر الطلبات، أو تشغيل `GraphQL` في الإنتاج دون كشف المقاطع الدائرية وسقوف العمق والتعقيد.
> **التصحيح:** أنشئ **`DataLoader` جديدًا لكل طلب**، وافحص المقاطع الدائرية وحدود العمق والتعقيد قبل التنفيذ، وافرض التفويض على مستوى الحقل داخل المحلّلات الحساسة.

## توقّع النتيجة

في استعلام يجلب `10` طلبات (`orders`)، ولكل طلب يوجد حقل `customer` يُجلب عبر محلّل منفصل (لـ 4 عملاء فريدين)؛ كم استعلام قاعدة بيانات يُنفَّذ **بدون `DataLoader`** مقابل **مع `DataLoader`**؟

```rust
let orders = 10usize;
let without_dataloader = 1 + orders;
let with_dataloader = 1 + 1;
println!("without={without_dataloader} | with={with_dataloader}");
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`without=11 | with=2`**؛ بدون `DataLoader` تقع في مشكلة **`N+1`** (`1` للطلبات + `10` لكل عميل = `11` استعلامًا)، بينما يجمع `DataLoader` معرّفات العملاء الأربعة الفريدين في **استعلام دفعي واحد** (`WHERE id IN (...)`، أي `1 + 1 = 2` استعلام فقط).

</details>

## تحدي

إذا جمع محلّل `GraphQL` معرّفات غير محدودة في استعلام `WHERE id IN (...)` واحد دون إزالة التكرار أو فرض سقف، يستطيع المهاجم تمرير آلاف المعرّفات لاستنزاف قاعدة البيانات.

يعمل التجميع الدفعي المقيَّد كصندوق شحن بسعة قصوى ثابتة: تضع كل عنصر جديد مرةً واحدة بترتيب وصوله، وترفض الشحنة فور تجاوز عدد العناصر الفريدة سعة الصندوق، بينما يضيف `DataLoader` الفعلي خطوة توزيع النتائج بالترتيب نفسه على كل حقل طالب.

اكتب دالة `plan_batch_fetch(keys: &[u64], max_batch: usize) -> Result<Vec<u64>, BatchPlanError>` تمثّل مرحلة التجميع الدفعي قبل استعلام `WHERE id IN (...)`: تُرجع المفاتيح الفريدة بترتيب ظهورها الأول، وترفض الدفعة بـ `Err(BatchPlanError::LimitExceeded)` فور تجاوز عدد المفاتيح الفريدة السقف `max_batch`.

<details><summary>الحل المقترح</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum BatchPlanError {
    LimitExceeded,
}

fn plan_batch_fetch(keys: &[u64], max_batch: usize) -> Result<Vec<u64>, BatchPlanError> {
    let mut seen = std::collections::HashSet::new();
    let mut unique = Vec::new();
    for &id in keys {
        if seen.insert(id) {
            if unique.len() >= max_batch {
                return Err(BatchPlanError::LimitExceeded);
            }
            unique.push(id);
        }
    }
    Ok(unique)
}
assert_eq!(plan_batch_fetch(&[3, 1, 3, 2, 1], 4), Ok(vec![3, 1, 2]));
assert_eq!(plan_batch_fetch(&[1, 2, 3, 4], 3), Err(BatchPlanError::LimitExceeded));
```

يفحص `plan_batch_fetch` السقف `unique.len() >= max_batch` قبل إضافة كل مفتاح جديد فقط (بعد تمريره عبر `seen.insert(id)`)؛ فلا تُحسب المفاتيح المكرّرة ضد السقف، وتُرفض الدفعة فور محاولة تجاوز `max_batch` بـ `Err(BatchPlanError::LimitExceeded)`.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

نُقلت تفاصيل التحصين العميقة لخوادم `GraphQL` (سقوف ما قبل التحليل، مخازن `DocumentArena` الصفرية التخصيص، تهيئة `Schema::build` و `Persisted Queries`، وتحويلات `From<T>` وحدود `FnMut`) إلى الدليل الموحّد: [**ملحق التحصين المتقدّم للإنتاج للمستوى 5**](./advanced-hardening.md).

- **التفويض على مستوى الحقل بسقف قواعد محصور ([`authz.rs`](../examples/graphql-guard-primitives/src/authz.rs)):** يطبّق `FieldAuthzPolicy` قاعدة الرفض الافتراضي (**Fail-Closed**) لكل حقل غير مسجّل، ويقيّد جدول القواعد نفسه بسقف `DEFAULT_MAX_AUTHZ_RULES` افتراضيًا (أو بسقف مخصّص عبر **`with_max_rules`**) مع تسجيل قابل للفشل عبر **`try_register`** يرفض تجاوز السعة بدل تضخّم جدول الصلاحيات بلا حدّ.
- **محرّكات الفحص الكاملة والمختبر (التمرين 9):** راجع [`examples/graphql-guard-primitives/`](../examples/graphql-guard-primitives/) وطبّق تمرين `graphql_guard` في [`exercises/ex-05-web-db/src/graphql_guard.rs`](../exercises/ex-05-web-db/src/graphql_guard.rs).
- **التشريح الهجومي الكامل:** راجع [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md) لقنابل المقاطع الماسية وتكديس الأسماء المستعارة وتفويض الحقول المغلق.

---

- اختر **`GraphQL`** بـ **`async-graphql`** عندما تتشابك العلاقات وتتعدد شاشات العملاء، ومرّر المدخلات دائمًا عبر **متغيرات الاستعلام (`Variables`)** مقيّدة بالنوع.
- اكشف **المقاطع الدائرية (`Circular Fragments`)** قبل التنفيذ ببحث DFS ثلاثي الحالات، وأنشئ **`DataLoader::with_cache(..., HashMapCache::default())`** جديدًا **لكل طلب** (لأن `DataLoader::new` يستخدم `NoCache` افتراضيًا كما في [`graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs)) للقضاء على **`N+1`** دون تسريب بين المستأجرين.
- راجع [دليل التحصين المتقدّم للمستوى 5](./advanced-hardening.md) لسقوف ما قبل التحليل وحدود `Schema::build` و **`Persisted Queries`**.

**المصادر:** [GraphQL Specification](https://spec.graphql.org/)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql)، [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [Apollo Persisted Queries](https://www.apollographql.com/docs/apollo-server/performance/apq/) | **السابق:** [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **التالي:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **الدليل:** [دليل المستوى](./README.md)
