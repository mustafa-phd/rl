# 5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)

تخيّل أنك تبني شاشة رئيسية لتطبيق هاتف تحتاج فقط إلى عرض **اسم المستخدم** و**عناوين آخر 3 منشورات له**. مع واجهات **نقل الحالة التمثيلية (`REST` — Representational State Transfer)** التقليدية، كثيرًا ما تصطدم بمشكلتَين متعاكستين:
- **الجلب الزائد (`Over-fetching`):** تستدعي `GET /users/1` فيعيد لك الخادم 25 حقلًا (العنوان، تاريخ التسجيل، الإعدادات...) رغم أنك لا تحتاج إلا الاسم فقط، فتُهدر بيانات الهاتف.
- **الجلب الناقص (`Under-fetching`):** لا يحتوي رد `/users/1` على المنشورات، فتضطر لإرسال طلب شبكة ثانٍ إلى `/users/1/posts` ثم طلب ثالث للتعليقات، فتبطؤ الشاشة بسبب تعدد رحلات الشبكة.

تعكس لغة **`GraphQL`** هذه المعادلة تمامًا. تخيّل الفرق بين مطعم يبيع وجبات جاهزة ثابتة من شبابيك منفصلة (`REST`)، وبين مطعم يضع أمامك قائمة طعام دقيقة ومكتوبة بالأنواع (**المخطط / `Schema`**) عند شباك واحد (`POST /graphql`).

تكتب في ورقة واحدة (**الاستعلام / `Query`**) الأصناف الدقيقة التي تريدها فقط، فتصلك في صينية `JSON` واحدة بالضبط كما طلبت.

*(حدود التشبيه: لأن الزبون يستطيع كتابة أي تركيبة معقّدة في ورقة الطلب، يحتاج خادم `GraphQL` في الإنتاج إلى حدود صريحة للعمق والتعقيد حتى لا يُغرق استعلام واحد خبيث المطبخ بالكامل — وهو ما سنغطّيه في ملحق التحصين).*

في لغة Rust، نبني خادم `GraphQL` مباشرةً من هياكلنا ودوالنا غير المتزامنة عبر مكتبة **`async-graphql`**، حيث تمثّل كل دالة تجلب قيمة حقل معيّن ما يُسمّى **المحلّل (`Resolver`)**.

**خريطة الدرس:** تشغيل أصغر خادم `async-graphql` فوق `Axum` ← مقارنة `GraphQL` بـ `REST` و `gRPC` ← المخطط والمحلّلات الكسولة ← التعديلات والمتغيرات (`Mutations` و `Variables`) ← المقاطع وكشف الدورات بـ **البحث في العمق (`DFS` — Depth-First Search)** ← حل مشكلة `N+1` عبر `DataLoader` ← ملحق التحصين الإنتاجي.

> **حدود الملكية والترابط المنهجي:** يمتلك هذا الدرس (**5.1ج**) **معمارية خادم `GraphQL` في Rust (`async-graphql`)، تصميم المخطط والأنواع، وحل `N+1` عبر `DataLoader`**، ويكمّل [5.1 REST/HTTP](01-web-apis-axum-hyper-reqwest.md) و[5.1ب gRPC/Protobuf](01b-grpc-tonic-and-tower-middleware.md).

- **التشريح الهجومي لـ `GraphQL` (`Fragment Bombs`، إساءة العمق والتعقيد والأسماء المستعارة، وتفويض الحقول المغلق):** يمتلكه [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).
- **الحزمة العملية المرافقة:** راجع [`examples/level-05-web-db/src/graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs) وحزمة [`examples/graphql-guard-primitives/`](../examples/graphql-guard-primitives/).

## أول خادم `GraphQL` يعمل فعليًا بـ `async-graphql` و `Axum`

**المشكلة:** كيف نبني خادم `GraphQL` مقيّدًا بالأنواع في Rust يتيح للعميل تحديد الحقول التي يريدها فقط دون كتابة شيفرة تحليل يدوية؟

**التشبيه:** بناء `Schema` في `async-graphql` يشبه **تجهيز شباك خدمة واحد بقائمة أصناف واضحة (`SimpleObject`) وطهاة متخصصين (`#[Object]`)**؛ ويتوقف التشبيه لأن التحقق من صحة الطلب يتم آليًا قبل وصوله لأي محلّل.

قبل قراءة الشيفرة، تعرّف على القطع الثلاث البسيطة التي سنستخدمها:
- **`#[derive(SimpleObject)]`:** يحوّل هيكل Rust عادي (`User`) إلى كائن قابل للاستعلام في `GraphQL`.
- **`#[Object]` على `QueryRoot`:** يعلن أن الدوال غير المتزامنة بالداخل (مثل `async fn user`) هي نقاط البداية (**المحلّلات / `Resolvers`**) التي يمكن للعميل استدعاؤها في استعلامه.
- **`Schema::new(QueryRoot, EmptyMutation, EmptySubscription)`:** يجمع المخطط الكامل (بدون تعديلات أو اشتراكات حاليًا) ويربطه بمسار واحد `/graphql` في `Axum`.

```rust
// [خارجي: يتطلب async-graphql = "7" و async-graphql-axum = "7" و axum = "0.8" و tokio = "1"]
use async_graphql::{EmptyMutation as EM, EmptySubscription as ES, Object, Schema, SimpleObject};
#[derive(SimpleObject)]
struct User { id: String, name: String }
struct QueryRoot;
#[Object]
impl QueryRoot {
    async fn user(&self, id: String) -> User { User { id, name: "Nadia".into() } }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let gql = async_graphql_axum::GraphQL::new(Schema::new(QueryRoot, EM, ES));
    let app = axum::Router::new().route("/graphql", axum::routing::post_service(gql));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:4000").await?, app).await
}
```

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
1. يحوّل `#[derive(SimpleObject)]` هيكل `User` إلى نوع كائن قابل للاستعلام في المخطط.
2. يُسجّل `#[Object]` دالة `user(&self, id)` كمحلّل جذري، ثم يجمع `Schema::new` المخطط ويربطه بمسار `/graphql` في `Axum`.
3. عند وصول الاستعلام، يتحقّق `async-graphql` من أنواعه ثم يعيد حقول `id` و `name` فقط بصيغة `JSON`.

الآن بعد أن رأينا كيف يتحدث العميل مع خادم `GraphQL`، لنضع `GraphQL` بجانب `REST` و `gRPC` كي نعرف متى نختار كل أداة بوعي هندسي.

## 1. النموذج الذهني: `GraphQL` مقابل `REST` مقابل `gRPC`

**المشكلة:** اختيار `GraphQL` لكل مشروع تلقائيًا دون تقييم قد يعقّد التخزين المؤقت أو يبطئ التواصل الداخلي بين الخدمات.

**التشبيه:** اختيار الواجهة يشبه **اختيار وسيلة النقل المناسبة**: `REST` يشبه الحافلات العامة السهلة التخزين على **شبكات توصيل المحتوى (`CDN` — Content Delivery Network)**، و `gRPC` يشبه قطار الشحن السريع بين المصانع، بينما `GraphQL` يشبه سيارة أجرة تطلب منها مسارًا مخصصًا لعدة محطات مترابطة؛ ويتوقف التشبيه لأن التطبيقات الكبيرة كثيرًا ما تجمع بين `GraphQL` للعملاء و `gRPC` داخليًا.

يُلخّص الجدول التالي الفروق الهندسية بين الأنماط الثلاثة (و **`SaaS`** هي البرمجيات كخدمة — *Software as a Service*):

| البُعد الهندسي | `REST` (HTTP/JSON) | `gRPC` (Protobuf/HTTP/2) | `GraphQL` (Typed Graph) |
| --- | --- | --- | --- |
| **شكل الواجهة** | موارد بمسارات مستقلة (`/users/1`) | عقود إجراءات ثنائية (`rpc GetUser`) | رسم بياني واحد فوق `POST /graphql` |
| **التحكم في الحقول** | يحدّده الخادم (قد يجلب حقولًا زائدة) | يحدّده ملف `.proto` بدقة | يحدّده العميل في كل استعلام |
| **التخزين المؤقت (`CDN`)** | ممتاز أصليًا (`GET` + `ETag`) | غير مخصص لكاش المتصفح | يحتاج `Persisted Queries` فوق `GET` |
| **الأنسب لـ** | APIs عامة ومنصات SaaS | اتصال داخلي سريع بين خدمات مصغّرة | تطبيقات ويب/جوال غنية بالعلاقات المترابطة |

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
use async_graphql::{Object, SimpleObject};

#[derive(SimpleObject)]
struct Post { id: u64, title: String }
struct UserNode { id: String, name: String }

#[Object]
impl UserNode {
    async fn id(&self) -> &str { &self.id }
    async fn name(&self) -> &str { &self.name }
    async fn posts(&self) -> Vec<Post> {
        vec![Post { id: 10, title: format!("Welcome, {}", self.name) }]
    }
}
```

**ما يحدث خطوة خطوة:**
1. يحوّل `#[derive(SimpleObject)]` هيكل `Post` إلى كائن `GraphQL` جاهز للعرض.
2. يُعرّف `#[Object]` دوال `UserNode` كمحلّلات مستقلة (`id` و `name` و `posts`).
3. لا ينفّذ المحرّك `posts(&self)` إلا إذا ظهر الحقل `posts { ... }` صراحةً في استعلام العميل.

لكننا حتى الآن نقرأ البيانات فقط (`Query`). ماذا عندما يريد العميل **إنشاء أو تعديل أو حذف** بيانات على الخادم؟ هنا ننتقل إلى **`Mutations`** و **`Variables`**.

## 4. التعديلات والمتغيرات (`Mutations` & `Variables`)

**المشكلة:** دمج قيم المستخدم مباشرةً داخل نص الاستعلام يفتح باب الحقن ويُضعف إعادة استخدام خطط التحليل، كما أن تشغيل تعديلات متعددة بالتوازي قد يسبّب تسابقًا في الحالة.

**التشبيه:** **`InputObject`** و**المتغيرات (`Variables`)** تشبه **استمارة طلب مختومة بخانات محدّدة النوع** بدل ورقة بيضاء يكتب فيها العميل ما يشاء؛ ويتوقف التشبيه لأن `GraphQL` يفصل أيضًا بين `Query` (قراءة قابلة للتوازي) و `Mutation` (تعديل يُنفّذ بالتتابع الصارم منعًا للتسابق):

```rust
// [خارجي: يتطلب async-graphql = "7"]
use async_graphql::{InputObject, Object, SimpleObject};

#[derive(InputObject)]
struct CreateUserInput { name: String }
#[derive(SimpleObject)]
struct CreatedUser { id: String, name: String }
struct MutationRoot;

#[Object]
impl MutationRoot {
    async fn create_user(&self, input: CreateUserInput) -> CreatedUser {
        CreatedUser { id: "42".into(), name: input.name }
    }
}
```

**ما يحدث خطوة خطوة:**
1. يقيّد `#[derive(InputObject)]` مدخلات التعديل في هيكل مستقل لا يختلط بكائنات الإخراج.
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
    if !act.insert(n) { return true; }
    for &next in g.get(n).copied().unwrap_or(&[]) {
        if !done.contains(next) && has_cycle(next, g, act, done) { return true; }
    }
    act.remove(n);
    done.insert(n);
    false
}
let g: Graph = HashMap::from([("A", &["B"][..]), ("B", &["A"][..])]);
println!("cyclic={}", has_cycle("A", &g, &mut HashSet::new(), &mut HashSet::new()));
// cyclic=true
```

**ما يحدث خطوة خطوة:**
1. تُضيف `act.insert(n)` المقطع إلى المسار النشط؛ فإن كان موجودًا بالفعل فهذه دورة وتعيد الدالة `true` فورًا.
2. تستكشف الحلقة كل مقطع فرعي غير مكتمل (`!done.contains(next)`) بالتعاود.
3. بعد فحص كل الفروع بسلام، يُنقَل المقطع من `act` إلى `done` حتى لا يُعاد فحصه لاحقًا.

توقف دالة `has_cycle` الدورات الصريحة عند مستوى التحليل الأساسي؛ أما قنابل المقاطع الماسية المتوسّعة أسيًا (`Acyclic Fragment Bombs`) وحارس المكدس الصريح المقيّد بعدد العقد (`max_expanded_nodes`) فتجد تشريحها الهجومي الكامل في [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).

الآن بقي لدينا أشهر تحدٍّ أدائي في عالم `GraphQL` (والذي ينجح في كسر معظم الخوادم المبتدئة تحت الحمل): **مشكلة `N+1`** وكيف يحلّها **`DataLoader`** بأناقة مدهشة.

## مثال عملي: حل مشكلة `N+1` عبر `DataLoader` (التجميع الدفعي + كاش الطلب)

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

ثانيًا، **الكاش المؤقت لعمر الطلب (`Per-Request Cache`)** الذي يهبط بالاستعلامات المتكررة إلى استعلام واحد فقط:

```rust
use std::collections::HashMap;
type Store = HashMap<u64, &'static str>;
fn load_batch(db: &Store, cache: &mut Store, keys: &[u64], queries: &mut usize) {
    let miss: Vec<u64> = keys.iter().copied().filter(|k| !cache.contains_key(k)).collect();
    if !miss.is_empty() { *queries += 1; }
    for k in miss {
        if let Some(&v) = db.get(&k) { cache.insert(k, v); }
    }
}
let db = Store::from([(1, "Nadia"), (2, "Tariq")]);
let (mut cache, mut queries) = (Store::new(), 0);
load_batch(&db, &mut cache, &[1, 2, 1], &mut queries);
load_batch(&db, &mut cache, &[1], &mut queries);
println!("dataloader_db_queries={queries}");
// dataloader_db_queries=1
```

**ما يحدث خطوة خطوة:**
1. ترشّح `collect_missing` مصفوفة `keys` وتستبعد المعرّفات الموجودة في `cached` والمكرّرة عبر `seen.insert(*k)` لتكوين دفعة `WHERE id IN (1, 3)` واحدة.
2. في الشريحة الثانية، تحسب `load_batch` المعرّفات الغائبة في `miss` ولا تزيد `queries` إلا إذا كانت `miss` غير فارغة، ثم تنسخ القيم من `db` إلى `cache`.
3. يخدم النداء الثاني المفتاح `1` مباشرةً من `cache` فيبقى `dataloader_db_queries=1`.

في خادم `async-graphql` الحقيقي فوق `Axum`، انتبه إلى قاعدة أمنية ومعمارية حاسمة: **أنشئ مثيل `DataLoader` جديدًا داخل معالج كل طلب** ومرّره في سياق الطلب (`req.data(loader)`) ولا تضعه في `Arc<AppState>` أبدًا.

بهذه الطريقة يعيش كاش `DataLoader` طوال تنفيذ استعلام واحد فقط، ثم يُسقط تلقائيًا فور إرسال الاستجابة إلى العميل.

هذا العزل الصارم يحقق فائدتَين معًا: يمنع تسرّب بيانات مستأجر إلى آخر عبر الكاش، ويمنع تضخم الذاكرة بلا حدود بمرور الوقت:

```rust
// [خارجي: يتطلب async-graphql = "7" و async-graphql-axum = "7" و axum = "0.8" و tokio = "1"]
use async_graphql::{
    dataloader::DataLoader, EmptyMutation as EM, EmptySubscription as ES, Object, Schema,
};
use async_graphql_axum::{GraphQLRequest, GraphQLResponse};
use axum::extract::State;
struct QueryRoot;
#[Object] impl QueryRoot { async fn ping(&self) -> bool { true } }
struct AuthorLoader;
type AppSchema = Schema<QueryRoot, EM, ES>;
async fn graphql_handler(State(schema): State<AppSchema>, req: GraphQLRequest) -> GraphQLResponse {
    let loader = DataLoader::new(AuthorLoader, tokio::spawn); // معزول لهذا الطلب فقط
    schema.execute(req.into_inner().data(loader)).await.into()
}
```

**ما يحدث خطوة خطوة:**
1. يستخرج `graphql_handler` المخطط المشترك عبر `State(schema): State<AppSchema>` ويستقبل طلب العميل في `GraphQLRequest`.
2. يُنشئ المعالج مثيلًا جديدًا `DataLoader::new(AuthorLoader, tokio::spawn)` معزولًا لعمر هذا الطلب وحده بدل مشاركته في `AppState`.
3. يحقن المثيل في سياق التنفيذ عبر `req.into_inner().data(loader)` ثم ينفّذ `schema.execute(...).await` فيُسقط الكاش تلقائيًا فور إرجاع `GraphQLResponse`.

### خطأ قريب (Near-Miss): مشاركة كاش `DataLoader` واحد عبر جميع الطلبات (تسريب بين المستأجرين!)

ماذا يحدث لو وضعت `DataLoader` داخل حالة التطبيق المشتركة `Arc<AppState>` ظنًّا منك أن ذلك «يسرّع الكاش»؟ بمجرد أن يقرأ المستأجر `tenant-a` المستند رقم `10`، يُحفظ المستند في الكاش العام، وعندما يطلب المستأجر `tenant-b` الرقم نفسه `10`، يعيده الكاش فورًا **دون فحص الصلاحية** فيتسرّب سرّ `tenant-a`!

```rust
use std::collections::HashMap;

// ❌ [runtime] مشاركة كاش DataLoader على مستوى التطبيق يُسرّب بيانات مستأجر لآخر!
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

**لماذا يفشل؟** لأن كاش `DataLoader` مصمّم لعمر طلب واحد فقط؛ مشاركته عبر الطلبات يحوّله فورًا إلى ثغرة **Cross-Tenant Data Leak** وتسريب ذاكرة متنامٍ.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق `GraphQL` في تطبيقات الويب والجوال المتشعبة؟** لأنه يجمع عدة موارد مترابطة في رحلة شبكة واحدة بلا حقول زائدة، ويفرض مخططًا مقيّدًا بالأنواع يضمن توافق العميل والخادم.
- **أين يتوقف `GraphQL` ويصبح عبئًا؟** في رفع الملفات الثنائية الضخمة، وفي الاتصال الداخلي فائق الأداء بين الخدمات (حيث يتفوّق `gRPC`), وفي واجهات القراءة العامة المعتمدة على كاش `CDN` (حيث يتفوّق `REST GET` + `ETag`).

## خطأ شائع

> **الخطأ:** الاكتفاء بفحص المصادقة عند بوابة `POST /graphql` وترك المحلّلات بلا تفويض حقلي، أو مشاركة `DataLoader` واحد عبر الطلبات، أو تشغيل `GraphQL` في الإنتاج دون كشف المقاطع الدائرية وسقوف العمق والتعقيد.
> **التصحيح:** أنشئ **`DataLoader` جديدًا لكل طلب**، وافحص المقاطع الدائرية وحدود العمق والتعقيد قبل التنفيذ، وافرض التفويض على مستوى الحقل داخل المحلّلات الحساسة.

## توقّع النتيجة

في استعلام يجلب `10` طلبات (`orders`)، ولكل طلب يوجد حقل `customer` يُجلب عبر محلّل منفصل (لـ 4 عملاء فريدين)؛ كم استعلام قاعدة بيانات يُنفَّذ **بدون `DataLoader`** مقابل **مع `DataLoader`**؟

```rust
let orders = 10usize;
let without_dataloader = 1 + orders; // 1 للطلبات + N لكل عميل
let with_dataloader = 1 + 1;         // 1 للطلبات + 1 دفعي WHERE id IN (...)
println!("without={without_dataloader} | with={with_dataloader}");
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`without=11 | with=2`**؛ بدون `DataLoader` تقع في مشكلة **`N+1`** (`1 + 10 = 11` استعلامًا)، بينما يجمع `DataLoader` معرّفات العملاء الأربعة الفريدين في **استعلام دفعي واحد** (`1 + 1 = 2` استعلام فقط).
</details>

## تحدي

اكتب دالة `plan_batch_fetch(keys: &[u64], max_batch: usize) -> Result<Vec<u64>, &'static str>` تمثّل مرحلة التجميع الدفعي قبل استعلام `WHERE id IN (...)`: تُرجع المفاتيح الفريدة بترتيب ظهورها الأول، وترفض الدفعة بـ `Err("batch size limit exceeded")` فور تجاوز عدد المفاتيح الفريدة السقف `max_batch`.

<details><summary>الحل المقترح</summary>

```rust
use std::collections::HashSet;
fn plan_batch_fetch(keys: &[u64], max_batch: usize) -> Result<Vec<u64>, &'static str> {
    let (mut seen, mut unique) = (HashSet::new(), Vec::new());
    for &id in keys {
        if seen.insert(id) {
            if unique.len() >= max_batch { return Err("batch size limit exceeded"); }
            unique.push(id);
        }
    }
    Ok(unique)
}
assert_eq!(plan_batch_fetch(&[3, 1, 3, 2, 1], 4), Ok(vec![3, 1, 2]));
assert_eq!(plan_batch_fetch(&[1, 2, 3, 4], 3), Err("batch size limit exceeded"));
println!("batch planner verified");
// batch planner verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

لأن `GraphQL` يمنح العميل مرونة واسعة في تشكيل الاستعلام، لا يكفي التحقق من العمق والتكلفة *بعد* بناء شجرة الاستعلام كاملة؛ فمهاجم يرسل استعلامًا بعمق `1` يضم `100,000` حقل أو `50,000` قوس متداخل سيستنزف الذاكرة والمعالج قبل وصوله إلى فحص التكلفة أصلًا.

يجمع هذا الملحق تهيئة `Schema::build` مع طبقات الحماية الصفرية التخصيص في [`examples/graphql-guard-primitives/`](../examples/graphql-guard-primitives/) وتمهيد مختبر المستوى 5.

### أ) سقوف ما قبل التحليل (`Pre-Budget Caps`) ومخازن الذاكرة الخطية المتجاورة (`Flat Arenas`)

تفرض البنية المعيارية المقسَّمة في [`examples/graphql-guard-primitives/src/document/`](../examples/graphql-guard-primitives/src/document/) (`lexer.rs`، `arena.rs`، `parser.rs`، `eval.rs`، `mod.rs`) أربع ركائز إنتاجية متكاملة قبل تمرير أي استعلام إلى `async-graphql`:

1. **خمسة سقوف ما قبل التحليل في `GraphQlGuardPolicy`:**
   - **`max_query_bytes` (افتراضي `32 KiB`):** يُرفَض النص المتضخم بـ `QueryTooLarge` قبل مسح بايت واحد.
   - **`max_tokens` (افتراضي `4,096`) و`max_paren_depth` (افتراضي `16`):** يُوقفان استعلامات الحقول المتراصّة والأقواس المتداخلة داخل `scan_and_tokenize` فورًا بـ `TokenLimitExceeded` أو `ParenDepthExceeded` قبل أي تخصيص كومة.
   - **`max_operations` (افتراضي `8`) و`max_fragments` (افتراضي `128`) والتكلفة الجارية `max_cost`:** تُفرَض أثناء التحليل في `parser.rs` حتى ينقطع المستند الضخم مبكّرًا بدل انتظار التلخيص النهائي.
2. **مخازن الذاكرة المتجاورة على المكدس (`DocumentArena` + `ArenaSlice`):** بدل تخصيص `Vec` منفصل داخل كل `SelectionSummary` لحدود التكلفة المتغيّرة (`var_cost_terms`) وانتشارات المقاطع (`spreads`)، تُخزَّن جميعها في مخازن `CopyHybridVec` متجاورة ويحتفظ كل ملخص بشريحة مضغوطة `(start: u32, len: u32)` فقط؛ مما يحقق **صفر تخصيصات كومة** للاستعلامات الاعتيادية حتى مع مضاعفات متغيّرات وانتشارات متعددة.
3. **تقييم خطي لطوبولوجيا المقاطع (`O(V + E)` مرّة واحدة):** تحلّل `eval.rs` الدورات والعمق والأسماء المستعارة والتكلفة الساكنة لكل المقاطع **مرّة واحدة فقط للوثيقة كاملة** دون إعادة تصفير per-operation (`O(M * (V + E))`)، ثم تقيّم فقط المقاطع المعتمدة على المتغيرات لكل عملية عبر وسم جيل (`op_gen`).
4. **خرائط متغيرات مستعارة بلا نسخ (`K: Borrow<str> + Eq + Hash, S: BuildHasher`):** تقبل `validate_graphql_document_with_variables` مباشرةً `&HashMap<&str, usize>` مع أي `BuildHasher` مخصّص دون إجبار المستدعي على تخصيص مفاتيح `String` مملوكة.

المقتطف التالي بـ `std` فقط يوضّح البوابة الأولى لسقوف ما قبل التحليل (الحجم + عدد الرموز + عمق الأقواس) قبل تشغيل المحلّل، مع قبول خريطة متغيرات مستعارة عبر `Borrow<str>`:

أولًا، نطبّق بوابة سقوف ما قبل التحليل (`precheck_query`) التي تفحص الحجم وعدد الرموز وعمق الأقواس في مرور واحد بلا تخصيص كومة:

```rust
fn precheck_query(
    query: &str, max_bytes: usize, max_tokens: usize, max_paren: usize,
) -> Result<(), &'static str> {
    if query.len() > max_bytes { return Err("QueryTooLarge"); }
    let (mut tokens, mut pdepth) = (0usize, 0usize);
    for b in query.bytes() {
        if b == b'(' {
            pdepth += 1;
            if pdepth > max_paren { return Err("ParenDepthExceeded"); }
        } else if b == b')' {
            pdepth = pdepth.checked_sub(1).ok_or("Malformed")?;
        }
        if !b.is_ascii_whitespace() {
            tokens += 1;
            if tokens > max_tokens { return Err("TokenLimitExceeded"); }
        }
    }
    Ok(())
}

assert_eq!(precheck_query("query { a(n: 1) }", 64, 32, 4), Ok(()));
assert_eq!(precheck_query("query { a((((1)))) }", 64, 64, 3), Err("ParenDepthExceeded"));
```

**شرح خطوةً بخطوة:**
1. ترفض `precheck_query` النص المتضخم بـ `QueryTooLarge` قبل مسح أي بايت.
2. تتعقب عمق الأقواس المتداخلة وتستخدم `checked_sub(1)` لرفض الأقواس المغلقة الزائدة بـ `Malformed` بدل الفيضان السفلي.
3. تقطع التنفيذ فور تجاوز سقف الرموز `max_tokens` دون تخصيص أي كائن على الكومة.

ثانيًا، نقبل خريطة متغيرات مستعارة عبر `K: Borrow<str> + Eq + Hash` و `S: BuildHasher` للاستعلام بالمرجع `&str` دون تخصيص `String`:

```rust
use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash};

fn lookup_limit<K: Borrow<str> + Eq + Hash, S: BuildHasher>(
    vars: &HashMap<K, usize, S>,
    name: &str,
) -> Option<usize> {
    vars.get(name).copied()
}

let vars: HashMap<&str, usize> = HashMap::from([("first", 10)]);
assert_eq!(lookup_limit(&vars, "first"), Some(10));
println!("pre_budget_and_borrowed_vars_ok");
// pre_budget_and_borrowed_vars_ok
```

**شرح خطوةً بخطوة:**
1. يسمح القيد `K: Borrow<str>` بتمرير `HashMap<&str, usize>` أو `HashMap<String, usize>` والبحث بـ `&str` دون استنساخ.
2. يتيح القيد `S: BuildHasher` قبول أي مولّد تجزئة مخصّص دون تقييد المستدعي بالمجزّئ الافتراضي.
3. يُثبت الاختبار استرجاع قيمة `"first"` (`Some(10)`) وطباعة `pre_budget_and_borrowed_vars_ok`.

### ب) تهيئة حدود `Schema::build` والاستعلامات المثبَّتة (`Persisted Queries`)

عند بناء `Schema` في `async-graphql`، اضبط حدود الخادم الافتراضية مبكرًا قبل استقبال أي حركة مرور، وفعّل **`Persisted Queries` (`Allowlisted Documents`)** للواجهات الحساسة أو القابلة للتخزين المؤقت فوق `GET`/`CDN` بحيث يقبل الخادم بصمات التجزئة التشفيرية **`SHA-256`** (*Secure Hash Algorithm 256-bit*) لاستعلامات مسجّلة مسبقًا بدل نصوص استعلام عشوائية:

```rust
// [خارجي: يتطلب async-graphql = "7"]
use async_graphql::{EmptyMutation, EmptySubscription, Object, Schema};
struct QueryRoot;
#[Object] impl QueryRoot { async fn ping(&self) -> bool { true } }
type AppSchema = Schema<QueryRoot, EmptyMutation, EmptySubscription>;
fn build_hardened_schema() -> AppSchema {
    Schema::build(QueryRoot, EmptyMutation, EmptySubscription)
        .limit_depth(6)
        .limit_complexity(250)
        .limit_recursive_depth(2)
        .disable_introspection()
        .finish()
}
```

**شرح خطوةً بخطوة:**
1. تضبط `Schema::build` حدود العمق (`6`) والتعقيد (`250`) والعمق التعاودي (`2`) على مستوى المخطط كاملًا قبل قبول أي طلب.
2. يعطّل `.disable_introspection()` استعلامات الفحص الذاتي في الإنتاج لمنع كشف بنية المخطط الداخلي.
3. ينهي `.finish()` بناء مخطط `AppSchema` جاهزًا للربط الآمن مع `Axum`.

> **جسر أمني إلى المستوى 6:** تحمي الحدود أعلاه الخادم كخط أساس معماري (مع إبقاء `__typename` لعملاء Apollo/Relay). أمّا التشريح الهجومي الكامل لسقوف ما قبل التحليل وقنابل المقاطع الماسية وتكديس الأسماء المستعارة والتكلفة الضربية وتفويض الحقول المغلق فمرجعه [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).

- **محرّكات الفحص الكاملة والمختبر (التمرين 9):** راجع [`examples/graphql-guard-primitives/`](../examples/graphql-guard-primitives/) (`document/`، `policy.rs`، `fragment_graph.rs`، `tree.rs`، `authz.rs`) وطبّق تمرين `graphql_guard` في [`exercises/ex-05-web-db/src/graphql_guard.rs`](../exercises/ex-05-web-db/src/graphql_guard.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db graphql_guard`.

### ج) تمهيد ذاتي للمختبر: تحويلات `From<T>` وحدود الإغلاقات (`FnOnce` و `FnMut` و `Fn`)

تستخدم تمارين المستوى 5 (`RequestBatchLoader` في [`graphql_guard.rs`](../exercises/ex-05-web-db/src/graphql_guard.rs)، و `retry_idempotent` في [`retry.rs`](../exercises/ex-05-web-db/src/retry.rs)، و `JwksCache` في [`auth_tokens.rs`](../exercises/ex-05-web-db/src/auth_tokens.rs)، و `OidcAudience` في [`pkce_oidc.rs`](../exercises/ex-05-web-db/src/pkce_oidc.rs)) آليتَين قياسيتَين في Rust:
- **`From<T>` مع معامل `?`:** تنفيذ `impl From<InnerErr> for OuterErr` يتيح لـ `?` تحويل الخطأ الداخلي تلقائيًا إلى خطأ الواجهة الموحّد دون تكرار `map_err`.
- **`FnOnce` مقابل `FnMut` مقابل `Fn`:** اختر `FnOnce` لدالة تُستدعى مرة واحدة وتستهلك بيئتها، و `FnMut` لدالة تُستدعى في حلقة وتعدّل حالتها (مثل إعادة المحاولة ومحمّل الدفعات)، و `Fn` للقراءة المشتركة فقط.

أولًا، نربط الخطأ الداخلي `StoreErr` بخطأ الواجهة `ApiErr` عبر `From<StoreErr>` ليتولى معامل `?` التحويل تلقائيًا:

```rust
#[derive(Debug, PartialEq, Eq)]
enum StoreErr { Busy }

#[derive(Debug, PartialEq, Eq)]
enum ApiErr { Store(StoreErr) }

impl From<StoreErr> for ApiErr {
    fn from(e: StoreErr) -> Self { Self::Store(e) }
}

fn fetch() -> Result<&'static str, ApiErr> {
    let raw: Result<&'static str, StoreErr> = Err(StoreErr::Busy);
    Ok(raw?)
}

assert_eq!(fetch(), Err(ApiErr::Store(StoreErr::Busy)));
```

**شرح خطوةً بخطوة:**
1. ينفّذ `impl From<StoreErr> for ApiErr` جسر التحويل القياسي بين خطأ طبقة التخزين وخطأ الواجهة.
2. عند تطبيق `?` على `raw` داخل `fetch`، يستدعي المترجم `ApiErr::from` تلقائيًا دون كتابة `map_err`.
3. يتحقق `assert_eq!` من وصول الخطأ المغلَّف `ApiErr::Store(StoreErr::Busy)` كما هو متوقع.

ثانيًا، نستخدم القيد `F: FnMut()` مع دالة إعادة المحاولة حتى يستطيع الإغلاق تحديث حالته بين المحاولات:

```rust
fn retry_twice<F>(mut op: F) -> Result<&'static str, &'static str>
where
    F: FnMut() -> Result<&'static str, &'static str>,
{
    for _ in 0..2 {
        if let Ok(val) = op() {
            return Ok(val);
        }
    }
    op()
}

let mut tries = 0usize;
let out = retry_twice(|| {
    tries += 1;
    if tries < 2 { Err("busy") } else { Ok("ok") }
});
assert_eq!(out, Ok("ok"));
println!("from_and_fnmut={out:?}");
// from_and_fnmut=Ok("ok")
```

**شرح خطوةً بخطوة:**
1. يسمح القيد `F: FnMut()` باستدعاء الإغلاق أكثر من مرة مع تعديل العدّاد المحلي `tries` في كل محاولة.
2. تفشل المحاولة الأولى بـ `Err("busy")` ثم تنجح الثانية وتعود مبكرًا بـ `Ok("ok")`.
3. يطبع السطر الأخير `from_and_fnmut=Ok("ok")` بعد التحقق من النتيجة.

---

- اختر **`GraphQL`** بـ **`async-graphql`** عندما تتشابك العلاقات وتتعدد شاشات العملاء، ومرّر المدخلات دائمًا عبر **Variables** مقيّدة بالنوع.
- اكشف **المقاطع الدائرية (`Circular Fragments`)** قبل التنفيذ ببحث DFS ثلاثي الحالات، وأنشئ **`DataLoader`** جديدًا **لكل طلب** للقضاء على **`N+1`** دون تسريب بيانات بين المستأجرين.
- اضبط حدود `Schema::build` الأساسية (`limit_depth`/`limit_complexity`/`disable_introspection`) وفضّل **`Persisted Queries`** في الإنتاج، وارجع إلى [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md) للتشريح الهجومي الكامل وتفويض الحقول المغلق.

**المصادر:** [GraphQL Specification](https://spec.graphql.org/)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql)، [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [Apollo Persisted Queries](https://www.apollographql.com/docs/apollo-server/performance/apq/) | **السابق:** [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **التالي:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **الدليل:** [دليل المستوى](./README.md)
