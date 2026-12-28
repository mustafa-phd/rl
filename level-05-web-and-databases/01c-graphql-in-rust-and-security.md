# 5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)

تخيّل أنك تبني شاشة رئيسية لتطبيق هاتف تحتاج فقط إلى عرض **اسم المستخدم** و**عناوين آخر 3 منشورات له**. مع واجهات **نقل الحالة التمثيلية (`REST` — Representational State Transfer)** التقليدية، كثيرًا ما تصطدم بمشكلتَين متعاكستين:
- **الجلب الزائد (`Over-fetching`):** تستدعي `GET /users/1` فيعيد لك الخادم 25 حقلًا (العنوان، تاريخ التسجيل، الإعدادات...) رغم أنك لا تحتاج إلا الاسم فقط، فتُهدر بيانات الهاتف.
- **الجلب الناقص (`Under-fetching`):** لا يحتوي رد `/users/1` على المنشورات، فتضطر لإرسال طلب شبكة ثانٍ إلى `/users/1/posts` ثم طلب ثالث للتعليقات، فتبطؤ الشاشة بسبب تعدد رحلات الشبكة.

تعكس لغة واجهات الاستعلام **`GraphQL`** هذه المعادلة تمامًا. تخيّل الفرق بين مطعم يبيع وجبات جاهزة ثابتة من شبابيك منفصلة (`REST`)، وبين مطعم يضع أمامك قائمة طعام دقيقة ومكتوبة بالأنواع (**المخطط / `Schema`**) عند شباك واحد (`POST /graphql`).

تكتب في ورقة واحدة (**الاستعلام / `Query`**) الأصناف الدقيقة التي تريدها فقط، فتصلك في صينية `JSON` واحدة بالضبط كما طلبت.

*(حدود التشبيه: لأن الزبون يستطيع كتابة أي تركيبة معقّدة في ورقة الطلب، يحتاج خادم `GraphQL` في الإنتاج إلى حدود صريحة للعمق والتعقيد حتى لا يُغرق استعلام واحد خبيث المطبخ بالكامل — وهو ما سنغطّيه في ملحق التحصين).*

في لغة Rust، نبني خادم `GraphQL` مباشرةً من هياكلنا ودوالنا غير المتزامنة عبر مكتبة **`async-graphql`**، حيث تمثّل كل دالة تجلب قيمة حقل معيّن ما يُسمّى **المحلّل (`Resolver`)**.

**خريطة الدرس:** تشغيل أصغر خادم `async-graphql` فوق `Axum` ← مقارنة `GraphQL` بـ `REST` وبروتوكول استدعاء الإجراء البعيد `gRPC` ← المخطط والمحلّلات الكسولة ← التعديلات والمتغيرات (`Mutations` و `Variables`) ← المقاطع وكشف الدورات بـ **البحث في العمق (`DFS` — Depth-First Search)** ← حل مشكلة `N+1` عبر `DataLoader` ← ملحق التحصين الإنتاجي.

> **حدود الملكية والترابط المنهجي:** يمتلك هذا الدرس (**5.1ج**) **معمارية خادم `GraphQL` في Rust (`async-graphql`)، تصميم المخطط والأنواع، وحل `N+1` عبر `DataLoader`**، ويكمّل [5.1 REST/HTTP](01-web-apis-axum-hyper-reqwest.md) و[5.1ب gRPC/Protobuf](01b-grpc-tonic-and-tower-middleware.md).

- **التشريح الهجومي لـ `GraphQL` (`Fragment Bombs`، إساءة العمق والتعقيد والأسماء المستعارة، وتفويض الحقول المغلق):** يمتلكه [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).
- **الحزمة العملية المرافقة:** راجع [`examples/level-05-web-db/src/graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs) وحزمة [`examples/graphql-guard-primitives/`](../examples/graphql-guard-primitives/).

## أول خادم `GraphQL` يعمل فعليًا بـ `async-graphql` و `Axum`

**المشكلة:** كيف نبني خادم `GraphQL` مقيّدًا بالأنواع في Rust يتيح للعميل تحديد الحقول التي يريدها فقط دون كتابة شيفرة تحليل يدوية؟

**التشبيه:** بناء `Schema` في `async-graphql` يشبه **تجهيز شباك خدمة واحد بقائمة أصناف واضحة (`SimpleObject`) وطهاة متخصصين (`#[Object]`)**؛ ويتوقف التشبيه لأن التحقق من صحة الطلب يتم آليًا قبل وصوله لأي محلّل.

قبل قراءة الشيفرة، تعرّف على القطع الثلاث البسيطة التي سنستخدمها:
- **`#[Object]` على `QueryRoot`:** يعلن أن الدوال غير المتزامنة بالداخل هي نقاط البداية (**المحلّلات / `Resolvers`**) التي يمكن للعميل استدعاؤها في استعلامه.
- **`Schema::new(QueryRoot, EmptyMutation, EmptySubscription)`:** يجمع المخطط الكامل (بدون تعديلات أو اشتراكات حاليًا) ويربطه بمسار واحد `/graphql` في `Axum`.
- **`async_graphql_axum::GraphQL::new(...)`:** يغلّف المخطط كخدمة `HTTP` جاهزة للاستقبال على المنفذ `4000`.

```rust
// [خارجي: يتطلب async-graphql = "7" و async-graphql-axum = "7" و axum = "0.8" و tokio = "1"]
use async_graphql::{EmptyMutation as EM, EmptySubscription as ES, Object, Schema};
struct QueryRoot;
#[Object]
impl QueryRoot {
    async fn ok(&self) -> bool {
        true
    }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let gql = async_graphql_axum::GraphQL::new(Schema::new(QueryRoot, EM, ES));
    let app = axum::Router::new().route("/graphql", axum::routing::post_service(gql));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:4000").await?, app).await
}
```

**ما يحدث خطوة خطوة:**
1. يُسجّل `#[Object]` دالة `ok(&self) -> bool` كمحلّل جذري جاهز للاستعلام.
2. يربط `main` المخطط بخدمة `GraphQL::new` على المسار `/graphql` ويبدأ الاستماع على المنفذ `4000`.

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

**ما يحدث خطوة خطوة:**
1. يحوّل `#[derive(SimpleObject)]` هيكل `User` تلقائيًا إلى كائن `GraphQL` بحقلَي `id` و `name`.
2. يُسجّل `#[Object]` دالة `user(&self, id)` كمحلّل جذري يعيد كائن `User` لكل استعلام صالح.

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

**ما يحدث خطوة خطوة:**
1. يستقبل الخادم الاستعلام على المسار `/graphql` ويتحقّق من صحة أسماء الحقول وأنواعها مقابل المخطط قبل التنفيذ.
2. يُعيد الخادم استجابة `JSON` تحتوي تحت مفتاح `data` على حقلَي `id` و `name` المطلوبين فقط دون أي حقول زائدة.

الآن بعد أن رأينا كيف يتحدث العميل مع خادم `GraphQL`، لنضع `GraphQL` بجانب `REST` و `gRPC` كي نعرف متى نختار كل أداة بوعي هندسي.

## 1. النموذج الذهني: `GraphQL` مقابل `REST` مقابل `gRPC`

**المشكلة:** اختيار `GraphQL` لكل مشروع تلقائيًا دون تقييم قد يعقّد التخزين المؤقت أو يبطئ التواصل الداخلي بين الخدمات.

**التشبيه:** اختيار الواجهة يشبه **اختيار وسيلة النقل المناسبة**: `REST` يشبه الحافلات العامة السهلة التخزين على **شبكات توصيل المحتوى (`CDN` — Content Delivery Network)**، و `gRPC` يشبه قطار الشحن السريع بين المصانع، بينما `GraphQL` يشبه سيارة أجرة تطلب منها مسارًا مخصصًا لعدة محطات مترابطة؛ ويتوقف التشبيه لأن التطبيقات الكبيرة كثيرًا ما تجمع بين `GraphQL` للعملاء و `gRPC` داخليًا.

يُلخّص الجدول التالي الفروق الهندسية بين الأنماط الثلاثة (و **`SaaS`** هي البرمجيات كخدمة — *Software as a Service*):

| البُعد الهندسي | `REST` (HTTP/JSON) | `gRPC` (Protobuf/HTTP/2) | `GraphQL` (Typed Graph) |
| --- | --- | --- | --- |
| **شكل الواجهة** | موارد بمسارات مستقلة (`/users/1`) | عقود إجراءات ثنائية (`rpc GetUser`) | رسم بياني واحد فوق `POST /graphql` |
| **التحكم في الحقول** | يحدّده الخادم (قد يجلب حقولًا زائدة) | يحدّده ملف `.proto` بدقة | يحدّده العميل في كل استعلام |
| **التخزين المؤقت (`CDN`)** | ممتاز أصليًا (`GET` + `ETag`) | غير مخصص لذاكرة التخزين المؤقت بالمتصفح | يحتاج `Persisted Queries` فوق `GET` |
| **الأنسب لـ** | APIs عامة ومنصات البرمجيات كخدمة (SaaS) | اتصال داخلي سريع بين خدمات مصغّرة | تطبيقات ويب/جوال غنية بالعلاقات المترابطة |

## 2. المخطط والأنواع (`Schema` & Types) في `async-graphql`

**المشكلة:** كتابة ملف مخطط `.graphql` منفصل عن شيفرة الخادم يسبّب انحرافًا بين التوثيق والتنفيذ الفعلي مع مرور الوقت.

**التشبيه:** نهج **الشيفرة أولًا (`Code-First`)** في **`async-graphql`** يشبه **قالب صبّ واحد يخرج منه المبنى ومخططه الهندسي معًا**: هياكل Rust العادية التي تكتبها هي نفسها المخطط؛ ويتوقف التشبيه إذا كان فريقك يشارك ملف `.graphql` مع فرق خارجية قبل كتابة الشيفرة، حيث يمكنك تصدير المخطط من `Schema::sdl()` تلقائيًا في الاختبارات.

تغطي أربع سمات فقط تقريبًا كل ما ستحتاجه لبناء مخطط كامل:
- **`#[derive(SimpleObject)]`:** لكائنات البيانات المباشرة التي تُكشف حقولها كما هي دون منطق حسابي خاص (مثل `Post { id, title }`).
- **`#[derive(InputObject)]`:** لهياكل المدخلات التي يرسلها العميل كمعاملات للاستعلامات والتعديلات (لا يمكن خلطها بكائنات الإخراج).
- **`#[Object]`:** تُوضع على كتلة `impl` لتحويل دوال `async fn` إلى **محلّلات (`Resolvers`)** محسوبة أو متصلة بقاعدة البيانات.
- **`#[Subscription]`:** لتدفقات التحديثات اللحظية المستمرة فوق `WebSocket` أو **الأحداث المرسَلة من الخادم (`SSE` — Server-Sent Events)**.

الآن لنفهم الآلية الذكية التي تجعل `GraphQL` يتفادى العمل غير الضروري: **كيف ينفّذ الخادم شجرة الاستعلام عبر المحلّلات المتداخلة؟**

## 3. الاستعلامات والمحلّلات (`Queries` & `Resolvers`)

**المشكلة:** إذا جلب الخادم كل العلاقات الفرعية (مثل المنشورات والتعليقات) لكل مستخدم حتى عندما لا يطلبها العميل، فسيضيع وقت قاعدة البيانات والشبكة هباءً.

**التشبيه:** محرّك `GraphQL` يعمل مثل **مطبخ مطعم منظّم لا يبدأ بطهي أي طبق إلا إذا وضع الزبون علامة ✓ أمامه في ورقة الطلب** (**التنفيذ الكسول `Lazy Execution`**): إذا طلب العميل `{ id name }` فقط فلا يُستدعى محلّل `posts()` أصلًا؛ ويتوقف التشبيه عند الاستعلامات التي تطلب حقولًا متداخلة بكثرة، وهناك نحتاج `DataLoader` لمنع تكرار الاستعلامات:

```rust
// [خارجي: يتطلب async-graphql = "7"]
use async_graphql::SimpleObject;

#[derive(SimpleObject)]
struct Post {
    id: u64,
    title: String,
}
struct UserNode {
    id: String,
    name: String,
}
```

**ما يحدث خطوة خطوة:**
1. يعرّف `#[derive(SimpleObject)]` هيكل `Post` كنوع مخرج مباشر بحقلَي `id` و `title`.
2. يحتفظ هيكل `UserNode` بالبيانات الأساسية (`id` و `name`) لربطها لاحقًا بمحلّلات `#[Object]`.

ثم نطبّق `#[Object]` على `UserNode` لعرض حقوله وحقله المتداخل `posts`:

```rust
// [خارجي: يتطلب async-graphql = "7"]
#[derive(async_graphql::SimpleObject)]
struct Post {
    title: String,
}
struct UserNode(String);
#[async_graphql::Object]
impl UserNode {
    async fn name(&self) -> &str {
        &self.0
    }
    async fn posts(&self) -> Vec<Post> {
        vec![Post { title: format!("Welcome, {}", self.0) }]
    }
}
```

**ما يحدث خطوة خطوة:**
1. يحوّل `#[derive(SimpleObject)]` هيكل `Post` إلى كائن `GraphQL` جاهز للعرض بحقل `title`.
2. يُعرّف `#[Object]` دالتَي `UserNode` كمحلّلين مستقلين (`name` و `posts`).
3. لا ينفّذ المحرّك `posts(&self)` إلا إذا ظهر الحقل `posts { ... }` صراحةً في استعلام العميل.

لكننا حتى الآن نقرأ البيانات فقط (`Query`). ماذا عندما يريد العميل **إنشاء أو تعديل أو حذف** بيانات على الخادم؟ هنا ننتقل إلى **`Mutations`** و **`Variables`**.

## 4. التعديلات والمتغيرات (`Mutations` & `Variables`)

**المشكلة:** دمج قيم المستخدم مباشرةً داخل نص الاستعلام يفتح باب الحقن ويُضعف إعادة استخدام خطط التحليل، كما أن تشغيل تعديلات متعددة بالتوازي قد يسبّب تسابقًا في الحالة.

**التشبيه:** **`InputObject`** و**المتغيرات (`Variables`)** تشبه **استمارة طلب مختومة بخانات محدّدة النوع** بدل ورقة بيضاء يكتب فيها العميل ما يشاء؛ ويتوقف التشبيه لأن `GraphQL` يفصل أيضًا بين `Query` (قراءة قابلة للتوازي) و `Mutation` (تعديل يُنفّذ بالتتابع الصارم منعًا للتسابق):

```rust
// [خارجي: يتطلب async-graphql = "7"]
use async_graphql::{InputObject, SimpleObject};

#[derive(InputObject)]
struct CreateUserInput {
    name: String,
}
#[derive(SimpleObject)]
struct CreatedUser {
    id: String,
    name: String,
}
```

**ما يحدث خطوة خطوة:**
1. يحصر `#[derive(InputObject)]` مدخلات العميل في هيكل `CreateUserInput` بالنوع المحدّد `name: String`.
2. يعرّف `#[derive(SimpleObject)]` شكل المخرج `CreatedUser` الذي يعيده الخادم بعد الإنشاء.

ونربطهما بدالة التعديل داخل `MutationRoot` بحيث تعيد `CreatedUser` المطابق لحقول `{ id name }`:

```rust
// [خارجي: يتطلب async-graphql = "7"]
#[derive(async_graphql::InputObject)]
struct CreateUserInput { name: String }
#[derive(async_graphql::SimpleObject)]
struct CreatedUser {
    id: String,
    name: String,
}
struct MutationRoot;
#[async_graphql::Object]
impl MutationRoot {
    async fn create_user(&self, input: CreateUserInput) -> CreatedUser {
        CreatedUser { id: "42".into(), name: input.name }
    }
}
```

**ما يحدث خطوة خطوة:**
1. تستقبل دالة `create_user` المدخل المقيّد `CreateUserInput` وتُعيد الهيكل الكائني `CreatedUser { id: "42".into(), name: input.name }` ليتطابق مع حقول الاستعلام `{ id name }`.
2. تحوّل `async-graphql` اسم الدالة `create_user` تلقائيًا إلى `createUser` وفق عرف `camelCase`.
3. يستقبل الخادم المتغير `$input` في كائن `JSON` منفصل ويفكّه إلى `CreateUserInput` قبل التنفيذ.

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

**المشكلة:** تكرار الحقول نفسها في عدة مواضع داخل استعلام واحد يجعل الاستعلام طويلًا وعرضة للأخطاء، لكن السماح بالمقاطع يفتح باب **المقاطع الدائرية (`Circular Fragments`)** التي توقع الخادم في تعاود لا نهائي (`Stack Overflow`).

**التشبيه:** **المقطع المسمّى (`Named Fragment`)** يشبه **قالب حقول قابلًا لإعادة الاستخدام** تنشره عبر `...UserFields`؛ أما كشف الدورات (**البحث في العمق ثلاثي الألوان `3-Color DFS`**) فيشبه **قارئًا يتتبّع إحالات قاموس** يضع علامة صفراء (`Visiting`) على الصفحات المفتوحة وخضراء (`Visited`) على المكتملة، فإذا صادف علامة صفراء اكتشف دورة فورًا؛ ويتوقف التشبيه عند قنابل المقاطع الماسية غير الدائرية التي تعالجها حدود العقد في الدرس 6.5ج.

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
type Graph<'a> = HashMap<&'a str, &'a [&'a str]>;
type Set<'a> = HashSet<&'a str>;
fn has_cycle<'a>(n: &'a str, g: &Graph<'a>, act: &mut Set<'a>, done: &mut Set<'a>) -> bool {
    if !act.insert(n) {
        return true;
    }
    let cyc = g.get(n).copied().unwrap_or(&[]).iter()
        .any(|&next| !done.contains(next) && has_cycle(next, g, act, done));
    act.remove(n);
    done.insert(n);
    cyc
}
let g: Graph = HashMap::from([("A", &["B"][..]), ("B", &["A"][..])]);
println!("cyclic={}", has_cycle("A", &g, &mut HashSet::new(), &mut HashSet::new())); // cyclic=true
```

**ما يحدث خطوة خطوة:**
1. تُضيف `act.insert(n)` المقطع إلى المسار النشط؛ فإن كان موجودًا بالفعل فهذه دورة وتعيد الدالة `true` فورًا.
2. تستكشف الحلقة كل مقطع فرعي غير مكتمل (`!done.contains(next)`) بالتعاود.
3. بعد فحص كل الفروع بسلام، يُنقَل المقطع من `act` إلى `done` حتى لا يُعاد فحصه لاحقًا.

توقف دالة `has_cycle` الدورات الصريحة عند مستوى التحليل الأساسي؛ أما قنابل المقاطع الماسية المتوسّعة أسيًا (`Acyclic Fragment Bombs`) وحارس المكدس الصريح المقيّد بعدد العقد (`max_expanded_nodes`) فتجد تشريحها الهجومي الكامل في [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).

الآن بقي لدينا أشهر تحدٍّ أدائي في عالم `GraphQL` (والذي ينجح في كسر معظم الخوادم المبتدئة تحت الحمل): **مشكلة `N+1`** وكيف يحلّها **`DataLoader`** بأناقة مدهشة.

## مثال عملي: حل مشكلة `N+1` عبر `DataLoader` (التجميع الدفعي + التخزين المؤقت للطلب)

**المشكلة:** عند جلب قائمة من `N` منشورات واستدعاء محلّل المؤلّف لكل منشور على حدة، يُطلق الخادم **`N + 1` استعلامًا** على قاعدة البيانات بدل استعلامين فقط، ما يُسقط الأداء تحت الحمل.

**التشبيه:** **`DataLoader`** يشبه **شراء طلبات `5` أشخاص من البقالة في رحلة واحدة بورقة مجمّعة بلا تكرار** بدل قيادة السيارة `5` رحلات منفصلة؛ ويتوقف التشبيه لأن ورقة الطلبات هنا يجب أن تُتلف فور انتهاء كل طلب شبكة (**`Per-Request Cache`**) حتى لا تتسرّب بيانات مستأجر إلى آخر.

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

**شرح خطوةً بخطوة:**
1. تستخدم `collect_missing` مجموعة `seen` لتجاوز المعرّفات المخزّنة مسبقًا في `cached` ومنع تكرار أي مفتاح داخل الدفعة نفسها.
2. عند تمرير `[1, 2, 1, 3, 2]` مع وجود `2` في `cached` تعيد الدالة `[1, 3]` فقط لاستعلام واحد.

ثانيًا، **ذاكرة التخزين المؤقت لعمر الطلب (`Per-Request Cache`)** التي تهبط بالاستعلامات المتكررة إلى استعلام واحد فقط:

```rust
use std::collections::HashMap;
type Store = HashMap<u64, &'static str>;
fn load_batch(db: &Store, cache: &mut Store, keys: &[u64], queries: &mut usize) {
    let miss: Vec<u64> = keys.iter().copied().filter(|k| !cache.contains_key(k)).collect();
    if !miss.is_empty() {
        *queries += 1;
    }
    for k in miss {
        cache.extend(db.get(&k).map(|&v| (k, v)));
    }
}
let db = Store::from([(1, "Nadia"), (2, "Tariq")]);
let mut cache = Store::new();
let mut q = 0;
load_batch(&db, &mut cache, &[1, 2, 1], &mut q);
```

**ما يحدث خطوة خطوة:**
1. تحسب `load_batch` المعرّفات الغائبة في `miss` عبر ترشيح `keys` باستبعاد ما هو موجود بالفعل في `cache`، ولا تزيد `queries` إلا إذا كانت `miss` غير فارغة.
2. تنسخ الحلقة القيم المطلوبة من `db` إلى `cache` عبر `cache.extend(...)`، فيخدم أي نداء لاحق للمفتاح `1` مباشرةً من `cache` دون زيادة `q`.

في خادم `async-graphql` الحقيقي فوق `Axum`، انتبه إلى تفصيلين حاسمين يقع فيهما كثير من المطورين:
1. **`DataLoader::with_cache` مقابل `DataLoader::new`:** تستخدم `DataLoader::new(loader, spawner)` سياسة **`NoCache`** افتراضيًا؛ فتُزيل التكرار داخل الدفعة الواحدة وتُعيد النتائج دون تخزين مؤقت عبر النداءات ودون استنساخ مهدر، لكن تكرار المفتاح لاحقًا يُعيد الاستعلام. أما لتفعيل **التخزين المؤقت للطلب (`Per-Request Cache`)** بقراءات مستعارة (`get_ref`) في تمريرة واحدة فاستخدم **`DataLoader::with_cache(AuthorLoader, tokio::spawn, HashMapCache::default())`**.
2. **العزل على نطاق الطلب:** أنشئ مثيل `DataLoader` جديدًا داخل معالج كل طلب ومرّره في سياق الطلب (`req.data(loader)`) ولا تضعه في `Arc<AppState>` أبدًا، حتى يُسقط التخزين المؤقت فور إرسال الاستجابة فلا تتسرّب بيانات مستأجر إلى آخر ولا تتضخم الذاكرة:

```rust
// [خارجي: يتطلب async-graphql = "7"]
use async_graphql::{EmptyMutation as EM, EmptySubscription as ES, Object, Schema};

struct QueryRoot;
#[Object]
impl QueryRoot {
    async fn ping(&self) -> bool {
        true
    }
}
type AppSchema = Schema<QueryRoot, EM, ES>;
```

**شرح خطوةً بخطوة:**
1. يعرّف `#[Object]` جذر الاستعلام `QueryRoot` بدالة `ping` غير متزامنة تعيد `true`.
2. يربط الاسم المستعار `AppSchema` المخطط بجذر الاستعلام مع `EmptyMutation` و`EmptySubscription`.

ثم ننشئ `DataLoader` جديدًا لكل طلب داخل معالج Axum حتى لا تتسرب البيانات بين المستخدمين:

```rust
// [خارجي: يتطلب async-graphql = "7" و async-graphql-axum = "7" و axum = "0.8" و tokio = "1"]
use async_graphql::{dataloader as dl, EmptyMutation as EM, EmptySubscription as ES, Object, Schema};
use async_graphql_axum::{GraphQLRequest as Req, GraphQLResponse as Res};
struct QueryRoot;
#[Object]
impl QueryRoot {
    async fn ping(&self) -> bool {
        true
    }
}
type AppSchema = Schema<QueryRoot, EM, ES>;
async fn graphql_handler(s: axum::extract::State<AppSchema>, req: Req) -> Res {
    let loader = dl::DataLoader::with_cache((), tokio::spawn, dl::HashMapCache::default());
    s.0.execute(req.into_inner().data(loader)).await.into()
}
```

**ما يحدث خطوة خطوة:**
1. يستخرج `graphql_handler` المخطط المشترك عبر `s: axum::extract::State<AppSchema>` ويستقبل طلب العميل في `req`.
2. يُنشئ المعالج مثيلًا جديدًا بـ `dl::DataLoader::with_cache((), tokio::spawn, dl::HashMapCache::default())` لتفعيل التخزين المؤقت على نطاق هذا الطلب وحده.
3. يحقن المثيل في سياق التنفيذ عبر `req.into_inner().data(loader)` ثم ينفّذ `s.0.execute(...).await` فيُسقط التخزين المؤقت تلقائيًا فور إرجاع الاستجابة.

### خطأ قريب (Near-Miss): مشاركة ذاكرة التخزين المؤقت لـ `DataLoader` عبر جميع الطلبات (تسريب بين المستأجرين!)

ماذا يحدث لو وضعت `DataLoader` داخل حالة التطبيق المشتركة `Arc<AppState>` ظنًّا منك أن ذلك «يسرّع التخزين المؤقت»؟ بمجرد أن يقرأ المستأجر `tenant-a` المستند رقم `10`، يُحفظ المستند في المخزن المشترك، وعندما يطلب المستأجر `tenant-b` الرقم نفسه `10`، يعيده التخزين المؤقت فورًا **دون فحص الصلاحية** فيتسرّب سرّ `tenant-a`!

```rust
use std::collections::HashMap;

// ❌ [runtime] مشاركة التخزين المؤقت لـ DataLoader على مستوى التطبيق تُسرّب بيانات مستأجر لآخر!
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

**المشكلة:** إذا جمع محلّل `GraphQL` معرّفات غير محدودة في استعلام `WHERE id IN (...)` واحد دون إزالة التكرار أو فرض سقف، يستطيع المهاجم تمرير آلاف المعرّفات لاستنزاف قاعدة البيانات.

**التشبيه:** التجميع الدفعي المقيَّد يشبه **صندوق شحن بسعة قصوى ثابتة**: تضع كل عنصر جديد مرةً واحدة بترتيب وصوله، وترفض الشحنة فور تجاوز عدد العناصر الفريدة سعة الصندوق؛ وحدود التشبيه أن `DataLoader` الفعلي يوزّع النتائج أيضًا بالترتيب نفسه على كل حقل طالب.

اكتب دالة `plan_batch_fetch(keys: &[u64], max_batch: usize) -> Result<Vec<u64>, &'static str>` تمثّل مرحلة التجميع الدفعي قبل استعلام `WHERE id IN (...)`: تُرجع المفاتيح الفريدة بترتيب ظهورها الأول، وترفض الدفعة بـ `Err("batch size limit exceeded")` فور تجاوز عدد المفاتيح الفريدة السقف `max_batch`.

<details><summary>الحل المقترح</summary>

```rust
fn plan_batch_fetch(keys: &[u64], max_batch: usize) -> Result<Vec<u64>, &'static str> {
    let mut seen = std::collections::HashSet::new();
    let mut unique = Vec::new();
    for &id in keys {
        if seen.insert(id) {
            if unique.len() >= max_batch {
                return Err("batch size limit exceeded");
            }
            unique.push(id);
        }
    }
    Ok(unique)
}
assert_eq!(plan_batch_fetch(&[3, 1, 3, 2, 1], 4), Ok(vec![3, 1, 2]));
assert_eq!(plan_batch_fetch(&[1, 2, 3, 4], 3), Err("batch size limit exceeded"));
```

**شرح خطوةً بخطوة:**
1. تتتبع `plan_batch_fetch` المفاتيح الفريدة عبر `seen.insert(id)` وتفحص السقف `unique.len() >= max_batch` قبل إضافة كل عنصر جديد إلى `unique`.
2. يؤكد الاختبار الأول إزالة التكرار مع الحفاظ على ترتيب الظهور الأول (`[3, 1, 2]`)، ويؤكد الاختبار الثاني رفض الدفعة المتجاوزة للسقف (`4` مفاتيح فريدة مع سقف `3`) بخطأ `Err("batch size limit exceeded")`.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

نُقلت تفاصيل التحصين العميقة لخوادم `GraphQL` (سقوف ما قبل التحليل، مخازن `DocumentArena` الصفرية التخصيص، تهيئة `Schema::build` و `Persisted Queries`، وتحويلات `From<T>` وحدود `FnMut`) إلى الدليل الموحّد: [**ملحق التحصين المتقدّم للإنتاج للمستوى 5**](./advanced-hardening.md).

- **محرّكات الفحص الكاملة والمختبر (التمرين 9):** راجع [`examples/graphql-guard-primitives/`](../examples/graphql-guard-primitives/) وطبّق تمرين `graphql_guard` في [`exercises/ex-05-web-db/src/graphql_guard.rs`](../exercises/ex-05-web-db/src/graphql_guard.rs).
- **التشريح الهجومي الكامل:** راجع [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md) لقنابل المقاطع الماسية وتكديس الأسماء المستعارة وتفويض الحقول المغلق.

---

- اختر **`GraphQL`** بـ **`async-graphql`** عندما تتشابك العلاقات وتتعدد شاشات العملاء، ومرّر المدخلات دائمًا عبر **متغيرات الاستعلام (`Variables`)** مقيّدة بالنوع.
- اكشف **المقاطع الدائرية (`Circular Fragments`)** قبل التنفيذ ببحث DFS ثلاثي الحالات، وأنشئ **`DataLoader::with_cache(..., HashMapCache::default())`** جديدًا **لكل طلب** (لأن `DataLoader::new` يستخدم `NoCache` افتراضيًا) للقضاء على **`N+1`** دون تسريب بين المستأجرين.
- راجع [دليل التحصين المتقدّم للمستوى 5](./advanced-hardening.md) لسقوف ما قبل التحليل وحدود `Schema::build` و **`Persisted Queries`**.

**المصادر:** [GraphQL Specification](https://spec.graphql.org/)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql)، [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [Apollo Persisted Queries](https://www.apollographql.com/docs/apollo-server/performance/apq/) | **السابق:** [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **التالي:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **الدليل:** [دليل المستوى](./README.md)
