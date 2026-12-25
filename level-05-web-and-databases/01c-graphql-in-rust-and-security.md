# 5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)

تخيّل أنك تبني شاشة رئيسية لتطبيق هاتف تحتاج فقط إلى عرض **اسم المستخدم** و**عناوين آخر 3 منشورات له**. مع واجهات `REST` التقليدية، كثيرًا ما تصطدم بمشكلتَين متعاكستين:
- **الجلب الزائد (`Over-fetching`):** تستدعي `GET /users/1` فيعيد لك الخادم 25 حقلًا (العنوان، تاريخ التسجيل، الإعدادات...) رغم أنك لا تحتاج إلا الاسم فقط، فتُهدر بيانات الهاتف.
- **الجلب الناقص (`Under-fetching`):** لا يحتوي رد `/users/1` على المنشورات، فتضطر لإرسال طلب شبكة ثانٍ إلى `/users/1/posts` ثم طلب ثالث للتعليقات، فتبطؤ الشاشة بسبب تعدد رحلات الشبكة.

تعكس لغة **`GraphQL`** هذه المعادلة تمامًا. تخيّل الفرق بين مطعم يبيع وجبات جاهزة ثابتة من شبابيك منفصلة (`REST`)، وبين مطعم يضع أمامك قائمة طعام دقيقة ومكتوبة بالأنواع (**المخطط / `Schema`**) عند شباك واحد (`POST /graphql`) فتكتب في ورقة واحدة (**الاستعلام / `Query`**) الأصناف الدقيقة التي تريدها فقط، فتصلك في صينية `JSON` واحدة بالضبط كما طلبت.

*(حدود التشبيه: لأن الزبون يستطيع كتابة أي تركيبة معقّدة في ورقة الطلب، يحتاج خادم `GraphQL` في الإنتاج إلى حدود صريحة للعمق والتعقيد حتى لا يُغرق استعلام واحد خبيث المطبخ بالكامل — وهو ما سنغطّيه في ملحق التحصين).*

في لغة Rust، نبني خادم `GraphQL` مباشرةً من هياكلنا ودوالنا غير المتزامنة عبر مكتبة **`async-graphql`**، حيث تمثّل كل دالة تجلب قيمة حقل معيّن ما يُسمّى **المحلّل (`Resolver`)**.

**خريطة الدرس:** سنشغّل أولًا أصغر خادم `async-graphql` حقيقي فوق `Axum` ونرى استعلام `GraphQL` ورده الفعلي بصيغة `JSON`، ثم نقارن `GraphQL` بـ `REST` و `gRPC` ونبني المخطط والأنواع ونفهم كيف تعمل شجرة المحلّلات بكسل.

بعدها ننتقل إلى التعديلات والمتغيرات (`Mutations` & `Variables`)، ثم المقاطع (`Fragments`) وكشف المقاطع الدائرية بخوارزمية DFS ثلاثية الألوان، ثم القضاء على `N+1` عبر `DataLoader`، ونختم بملحق التحصين المتقدّم للإنتاج.

> **حدود الملكية والترابط المنهجي:** يمتلك هذا الدرس (**5.1ج**) **معمارية خادم `GraphQL` في Rust (`async-graphql`)، تصميم المخطط والأنواع، وحل `N+1` عبر `DataLoader`**، ويكمّل [5.1 REST/HTTP](01-web-apis-axum-hyper-reqwest.md) و[5.1ب gRPC/Protobuf](01b-grpc-tonic-and-tower-middleware.md).

- **التشريح الهجومي لـ `GraphQL` (`Fragment Bombs`، إساءة العمق والتعقيد والأسماء المستعارة، وتفويض الحقول المغلق):** يمتلكه [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).
- **الحزمة العملية المرافقة:** راجع [`examples/level-05-web-db/src/graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs) وحزمة [`examples/graphql-guard-primitives/`](../examples/graphql-guard-primitives/).

## أول خادم `GraphQL` يعمل فعليًا بـ `async-graphql` و `Axum`

لنشغّل فورًا أصغر خادم `GraphQL` حقيقي يجيب عن سؤال واحد: «أعطني بيانات المستخدم رقم `id`». قبل قراءة الشيفرة، تعرّف على القطع الثلاث البسيطة التي سنستخدمها:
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

الآن بعد أن رأينا كيف يتحدث العميل مع خادم `GraphQL`، لنضع `GraphQL` بجانب `REST` و `gRPC` كي نعرف متى نختار كل أداة بوعي هندسي.

## 1. النموذج الذهني: `GraphQL` مقابل `REST` مقابل `gRPC`

ليس `GraphQL` بديلًا سحريًا يلغي `REST` و `gRPC`؛ بل لكل أداة ساحة تتفوّق فيها. إذا كانت واجهتك عامة وتعتمد على تخزين `CDN` المؤقت لروابط `GET` فـ `REST` أسهل وأسرع؛ وإذا كانت خدمتان داخليتان تتبادلان آلاف الرسائل الثنائية فـ `gRPC` هو الملك؛ أما إذا كان لديك تطبيق ويب أو هاتف متعدد الشاشات وبياناته مترابطة كشبكة (مستخدم ← منشورات ← تعليقات ← مؤلفون)، فهنا يتألق `GraphQL`:

| البُعد الهندسي | `REST` (HTTP/JSON) | `gRPC` (Protobuf/HTTP/2) | `GraphQL` (Typed Graph) |
| --- | --- | --- | --- |
| **شكل الواجهة** | موارد بمسارات مستقلة (`/users/1`) | عقود إجراءات ثنائية (`rpc GetUser`) | رسم بياني واحد فوق `POST /graphql` |
| **التحكم في الحقول** | يحدّده الخادم (قد يجلب حقولًا زائدة) | يحدّده ملف `.proto` بدقة | يحدّده العميل في كل استعلام |
| **التخزين المؤقت (`CDN`)** | ممتاز أصليًا (`GET` + `ETag`) | غير مخصص لكاش المتصفح | يحتاج `Persisted Queries` فوق `GET` |
| **الأنسب لـ** | APIs عامة ومنصات SaaS | اتصال داخلي سريع بين خدمات مصغّرة | تطبيقات ويب/جوال غنية بالعلاقات المترابطة |

## 2. المخطط والأنواع (`Schema` & Types) في `async-graphql`

في بعض اللغات تكتب ملف مخطط `.graphql` منفصلًا ثم تحاول مطابقته يدويًا مع شيفرة الخادم، مما قد يسبّب تباعدًا بين التوثيق والتنفيذ. تتّبع مكتبة **`async-graphql`** نهج **الشيفرة أولًا (`Code-First`)**: هياكل Rust العادية التي تكتبها **هي نفسها** المخطط، ويتحقق المترجم من تطابق جميع الأنواع وقت الترجمة.

تغطي أربع سمات فقط تقريبًا كل ما ستحتاجه لبناء مخطط كامل:
- **`#[derive(SimpleObject)]`:** لكائنات البيانات المباشرة التي تُكشف حقولها كما هي دون منطق حسابي خاص (مثل `Post { id, title }`).
- **`#[derive(InputObject)]`:** لهياكل المدخلات التي يرسلها العميل كمعاملات للاستعلامات والتعديلات (لا يمكن خلطها بكائنات الإخراج).
- **`#[Object]`:** تُوضع على كتلة `impl` لتحويل دوال `async fn` إلى **محلّلات (`Resolvers`)** محسوبة أو متصلة بقاعدة البيانات.
- **`#[Subscription]`:** لتدفقات التحديثات اللحظية المستمرة فوق `WebSocket` أو `SSE`.

الآن لنفهم الآلية الذكية التي تجعل `GraphQL` يتفادى العمل غير الضروري: **كيف ينفّذ الخادم شجرة الاستعلام عبر المحلّلات المتداخلة؟**

## 3. الاستعلامات والمحلّلات (`Queries` & `Resolvers`)

فكّر في استعلام `GraphQL` على أنه **شجرة يُنفّذها الخادم من الأعلى إلى الأسفل بكسل (`Lazy Execution`)**. يبدأ المحرّك من الجذر (`QueryRoot::user`) فيحصل على كائن `UserNode`، ثم ينظر إلى الحقول الفرعية التي طلبها العميل داخل الأقواس `{ ... }`:
- إذا طلب العميل `{ id name }` فقط، ينفّذ الخادم دالتي `id()` و `name()` ويتوقف — **ولن يُستدعى محلّل `posts()` أصلًا** ولا يُرسل أي استعلام لقاعدة البيانات!
- أما إذا طلب العميل `{ id name posts { title } }`، فحينها فقط يستدعي المحرّك المحلّل الفرعي `posts(&self)` لجلب منشورات ذلك المستخدم.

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
    async fn id(&self) -> &str { &self.id }
    async fn name(&self) -> &str { &self.name }

    // لا يُستدعى هذا المحلّل إلا إذا طلب العميل حقل posts في الاستعلام!
    async fn posts(&self) -> Vec<Post> {
        vec![Post { id: 10, title: format!("Welcome, {}", self.name) }]
    }
}
```

هذا التنفيذ الكسول هو السر الهندسي الذي يمنح كل شاشة البيانات التي تحتاجها فقط دون إجبار الخادم على حساب علاقات لم يطلبها العميل.

لكننا حتى الآن نقرأ البيانات فقط (`Query`). ماذا عندما يريد العميل **إنشاء أو تعديل أو حذف** بيانات على الخادم؟ هنا ننتقل إلى **`Mutations`** و **`Variables`**.

## 4. التعديلات والمتغيرات (`Mutations` & `Variables`)

لماذا يفصل `GraphQL` بين **`Query`** للقراءة و **`Mutation`** للتعديل؟ لسببين عمليين مهمين:
1. **ترتيب التنفيذ:** يجوز لمحرّك `GraphQL` تنفيذ حقول `Query` بالتوازي لأنها قراءة فقط، بينما يفرض المعيار تنفيذ حقول `Mutation` العلوية **بالتتابع الصارم** واحدًا تلو الآخر حتى لا تتسابق عمليتا تعديل على السجل نفسه.
2. **وضوح النية والأمان:** يسهل فرض سياسات الحماية والتدقيق على عمليات الكتابة بمعزل عن القراءة.

والقاعدة الذهبية الثانية هنا هي **المتغيرات (`Variables`)**: تمامًا كما لا ندمج مدخلات المستخدم كنص خام داخل جمل `SQL`، لا ندمجها داخل نص استعلام `GraphQL`؛ بل نعرّف متغيرًا مقيّدًا بالنوع (`$input: CreateUserInput!`) ونمرّر قيمته في كائن `JSON` منفصل، مما يمنع حقن الاستعلامات ويتيح للخادم إعادة استخدام خطة التحليل:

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
        CreatedUser { id: "42".into(), name: input.name }
    }
}
```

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

**المقطع المسمّى (`Named Fragment`)** يشبه «مجموعة حقول قابلة لإعادة الاستخدام»: تعرّف مرة واحدة أن `UserFields` على النوع `User` تعني الحقلين `id` و `name`، ثم تنشرها في أي مكان باستخدام عامل النشر **`...UserFields`**:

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

لو حاول خادم ساذج توسيع `...A` → `...B` → `...A` → `...B` دون فحص مسبق، فسيدخل في **تعاود لا نهائي (`Infinite Recursion`)** يستهلك مكدّس الخيط (`Stack Overflow`) أو يُجمّد المعالج! لذلك يفرض معيار `GraphQL` فحص رسم المقاطع **قبل التنفيذ** لكشف أي دورة ورفض الاستعلام فورًا.

كيف نكتشف الدورات بدقة؟ باستخدام **البحث في العمق ثلاثي الألوان (`3-Color DFS`)** الذي يميّز بين ثلاث حالات واضحة لكل مقطع:
- **`Unvisited` (لم يُزَر بعد):** لم نستكشف هذا المقطع بعد.
- **`Visiting` (قيد التوسيع حاليًا على المسار النشط):** ما زلنا داخل استدعاء توسيع هذا المقطع. إذا صادفناه مرة أخرى الآن، فهذا يعني أننا عدنا إلى سلفٍ نشط — **دورة مؤكّدة (`Cycle`)!**
- **`Visited` (مكتمل وآمن):** انتهينا من فحصه وفحص كل أبنائه وتأكدنا من خلوّه من الدورات. إذا صادفناه لاحقًا من فرع آخر، فهو مشاركة آمنة وليست دورة!

النموذج التالي بـ `std` فقط يطبّق كاشف الدورات هذا بوضوح كامل (وهو المفهوم نفسه الذي ستطبّقه في تمرين `ex-05-web-db::graphql_guard`):

```rust
use std::collections::{HashMap, HashSet};

fn has_cycle<'a>(
    node: &'a str,
    graph: &HashMap<&'a str, Vec<&'a str>>,
    visiting: &mut HashSet<&'a str>,
    visited: &mut HashSet<&'a str>,
) -> Option<&'a str> {
    if !visiting.insert(node) {
        return Some(node); // عاد المسار إلى مقطع نشط -> دورة مؤكّدة!
    }
    if let Some(children) = graph.get(node) {
        for &next in children {
            if !visited.contains(next) {
                if let Some(cyc) = has_cycle(next, graph, visiting, visited) {
                    return Some(cyc);
                }
            }
        }
    }
    visiting.remove(node);
    visited.insert(node);
    None
}

let cyclic = HashMap::from([("A", vec!["B"]), ("B", vec!["A"])]);
let (mut visiting, mut visited) = (HashSet::new(), HashSet::new());
let found = has_cycle("A", &cyclic, &mut visiting, &mut visited);
assert_eq!(found, Some("A"));
println!("cyclic_fragment={found:?}");
// cyclic_fragment=Some("A")
```

توقف دالة `has_cycle` الدورات الصريحة عند مستوى التحليل الأساسي؛ أما قنابل المقاطع الماسية المتوسّعة أسيًا (`Acyclic Fragment Bombs`) وحارس المكدس الصريح المقيّد بعدد العقد (`max_expanded_nodes`) فتجد تشريحها الهجومي الكامل في [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).

الآن بقي لدينا أشهر تحدٍّ أدائي في عالم `GraphQL` (والذي ينجح في كسر معظم الخوادم المبتدئة تحت الحمل): **مشكلة `N+1`** وكيف يحلّها **`DataLoader`** بأناقة مدهشة.

## مثال عملي: حل مشكلة `N+1` عبر `DataLoader` (التجميع الدفعي + كاش الطلب)

تخيّل استعلامًا بريئًا يطلب `5` منشورات ومع كل منشور يطلب اسم المؤلف (`author { name }`). لأن المحلّلات تعمل بصورة مستقلة لكل عنصر، ما الذي يحدث في قاعدة البيانات؟
- الاستعلام رقم `1`: يجلب المنشورات الخمسة (`SELECT * FROM posts LIMIT 5`).
- ثم يستدعي الخادم محلّل `author` **خمس مرات منفصلة** (`SELECT * FROM authors WHERE id = 1`، ثم `id = 2`، ثم `id = 1` مجددًا...).

النتيجة: **`1 + 5 = 6` استعلامات** لصفحة صغيرة، وإذا طلبت `100` منشور فستُطلق **`101` استعلام** على قاعدة البيانات في طلب HTTP واحد! هذه هي **مشكلة `N+1`**.

يحلّ **`DataLoader`** هذه المشكلة بخطوتين ذكيتين:
1. **التجميع الدفعي (`Batching`):** بدل إرسال استعلام فوري لكل مؤلّف، يجمع كل المعرّفات المطلوبة في الدفعة الحالية، ويزيل التكرار بـ `HashSet`، ثم يرسل **استعلامًا واحدًا فقط** (`WHERE id IN (1, 2, 3)`).
2. **الكاش المؤقت لعمر الطلب (`Per-Request Cache`):** يخزّن النتائج في `HashMap` طوال عمر الاستعلام الحالي فقط، فإذا تكرّر المؤلّف نفسه لاحقًا في الاستعلام نفسه، يُعاد من الذاكرة بصفر استعلامات إضافية.

شغّل هذا النموذج المصغّر بـ `std` لترى كيف تهبط `5` استدعاءات للمؤلفين (مع تكرار المعرّفين `1` و `2`) إلى **استعلام قاعدة بيانات واحد فقط**:

```rust
use std::collections::{HashMap, HashSet};

struct MiniDataLoader {
    db: HashMap<u64, &'static str>,
    cache: HashMap<u64, Option<&'static str>>,
    db_queries: usize,
}

impl MiniDataLoader {
    fn new(db: HashMap<u64, &'static str>) -> Self {
        Self { db, cache: HashMap::new(), db_queries: 0 }
    }

    fn load_many(&mut self, keys: &[u64]) -> Vec<Option<&'static str>> {
        let mut missing = Vec::new();
        let mut seen = HashSet::new();
        for &k in keys {
            if !self.cache.contains_key(&k) && seen.insert(k) {
                missing.push(k);
            }
        }
        if !missing.is_empty() {
            self.db_queries += 1; // استعلام واحد: SELECT id, name FROM authors WHERE id IN (...)
            for k in missing {
                self.cache.insert(k, self.db.get(&k).copied());
            }
        }
        keys.iter().map(|k| self.cache.get(k).copied().flatten()).collect()
    }
}

let db = HashMap::from([(1, "Nadia"), (2, "Tariq"), (3, "Salma")]);
let mut loader = MiniDataLoader::new(db);
let authors = loader.load_many(&[1, 2, 1, 3, 2]);
assert_eq!(
    authors,
    vec![Some("Nadia"), Some("Tariq"), Some("Nadia"), Some("Salma"), Some("Tariq")]
);
assert_eq!(loader.db_queries, 1);

// طلب لاحق داخل نفس الاستعلام يُخدَم من الكاش بصفر استعلامات إضافية
assert_eq!(loader.load_many(&[1, 3]), vec![Some("Nadia"), Some("Salma")]);
println!("dataloader_db_queries={}", loader.db_queries);
// dataloader_db_queries=1
```

في خادم `async-graphql` الحقيقي فوق `Axum`، انتبه إلى قاعدة أمنية ومعمارية حاسمة: **أنشئ مثيل `DataLoader` جديدًا داخل معالج كل طلب** ومرّره في سياق الطلب (`req.data(loader)`) ولا تضعه في `Arc<AppState>` أبدًا.

بهذه الطريقة يعيش كاش `DataLoader` طوال تنفيذ استعلام واحد فقط، ثم يُسقط تلقائيًا فور إرسال الاستجابة إلى العميل.

هذا العزل الصارم يحقق فائدتَين معًا: يمنع تسرّب بيانات مستأجر إلى آخر عبر الكاش، ويمنع تضخم الذاكرة بلا حدود بمرور الوقت:

```rust
// [خارجي: يتطلب async-graphql = "7" و async-graphql-axum = "7" و axum = "0.8" و tokio = "1"]
use async_graphql::dataloader::DataLoader;
use async_graphql_axum::{GraphQLRequest, GraphQLResponse};
use axum::extract::State;

async fn graphql_handler(
    State(schema): State<AppSchema>,
    req: GraphQLRequest,
) -> GraphQLResponse {
    let loader = DataLoader::new(AuthorLoader, tokio::spawn); // معزول لهذا الطلب فقط
    schema.execute(req.into_inner().data(loader)).await.into()
}
```

### خطأ قريب (Near-Miss): مشاركة كاش `DataLoader` واحد عبر جميع الطلبات (تسريب بين المستأجرين!)

ماذا يحدث لو وضعت `DataLoader` داخل حالة التطبيق المشتركة `Arc<AppState>` ظنًّا منك أن ذلك «يسرّع الكاش»؟ بمجرد أن يقرأ المستأجر `tenant-a` المستند رقم `10`، يُحفظ المستند في الكاش العام، وعندما يطلب المستأجر `tenant-b` الرقم نفسه `10`، يعيده الكاش فورًا **دون فحص الصلاحية** فيتسرّب سرّ `tenant-a`!

```rust
use std::collections::HashMap;

// ❌ [runtime] مشاركة كاش DataLoader على مستوى التطبيق بدل إنشائه لكل طلب يُسرّب بيانات مستأجر لآخر!
struct GlobalUnsafeCache { map: HashMap<u64, &'static str> }

fn fetch_for_user(cache: &mut GlobalUnsafeCache, tenant: &str, doc_id: u64) -> &'static str {
    if let Some(&cached) = cache.map.get(&doc_id) {
        return cached; // خطأ أمني قاتل: يعيد مستند tenant-a إلى tenant-b!
    }
    let val = if tenant == "tenant-a" { "secret-a" } else { "denied" };
    cache.map.insert(doc_id, val);
    val
}

let mut shared = GlobalUnsafeCache { map: HashMap::new() };
let _ = fetch_for_user(&mut shared, "tenant-a", 10);
assert_eq!(fetch_for_user(&mut shared, "tenant-b", 10), "denied", "cross-tenant cache leak!");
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
    let mut seen = HashSet::new();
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
println!("batch planner verified");
// batch planner verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

لأن `GraphQL` يمنح العميل مرونة واسعة في تشكيل الاستعلام، لا يكفي التحقق من العمق والتكلفة *بعد* بناء شجرة الاستعلام كاملة؛ فمهاجم يرسل استعلامًا مسطّحًا بعمق `1` يضم `100,000` حقل أو `50,000` قوس متداخل سيستنزف الذاكرة والمعالج قبل أن يصل إلى فحص التكلفة أصلًا. يجمع هذا الملحق تهيئة `Schema::build` مع طبقات الحماية الصفرية التخصيص في [`examples/graphql-guard-primitives/`](../examples/graphql-guard-primitives/) وتمهيد مختبر المستوى 5.

### أ) سقوف ما قبل التحليل (`Pre-Budget Caps`) والساحات المسطّحة (`Flat Arenas`)

تفرض البنية المعيارية المقسَّمة في [`examples/graphql-guard-primitives/src/document/`](../examples/graphql-guard-primitives/src/document/) (`lexer.rs`، `arena.rs`، `parser.rs`، `eval.rs`، `mod.rs`) أربع ركائز إنتاجية متكاملة قبل تمرير أي استعلام إلى `async-graphql`:

1. **خمسة سقوف ما قبل التحليل في `GraphQlGuardPolicy`:**
   - **`max_query_bytes` (افتراضي `32 KiB`):** يُرفَض النص المتضخم بـ `QueryTooLarge` قبل مسح بايت واحد.
   - **`max_tokens` (افتراضي `4,096`) و`max_paren_depth` (افتراضي `16`):** يُوقفان استعلامات الحقول المسطّحة والأقواس المتداخلة داخل `scan_and_tokenize` فورًا بـ `TokenLimitExceeded` أو `ParenDepthExceeded` قبل أي تخصيص كومة.
   - **`max_operations` (افتراضي `8`) و`max_fragments` (افتراضي `128`) والتكلفة الجارية `max_cost`:** تُفرَض أثناء التحليل في `parser.rs` حتى ينقطع المستند الضخم مبكّرًا بدل انتظار التلخيص النهائي.
2. **الساحات المسطّحة على المكدس (`DocumentArena` + `ArenaSlice`):** بدل تخصيص `Vec` منفصل داخل كل `SelectionSummary` لحدود التكلفة المتغيّرة (`var_cost_terms`) وانتشارات المقاطع (`spreads`)، تُخزَّن جميعها في ساحات `CopyHybridVec` متجاورة ويحتفظ كل ملخص بشريحة مضغوطة `(start: u32, len: u32)` فقط؛ مما يحقق **صفر تخصيصات كومة** للاستعلامات الاعتيادية حتى مع مضاعفات متغيّرات وانتشارات متعددة.
3. **تقييم خطي لطوبولوجيا المقاطع (`O(V + E)` مرّة واحدة):** تحلّل `eval.rs` الدورات والعمق والأسماء المستعارة والتكلفة الساكنة لكل المقاطع **مرّة واحدة فقط للوثيقة كاملة** دون إعادة تصفير per-operation (`O(M * (V + E))`)، ثم تقيّم فقط المقاطع المعتمدة على المتغيرات لكل عملية عبر وسم جيل (`op_gen`).
4. **خرائط متغيرات مستعارة بلا نسخ (`K: Borrow<str> + Eq + Hash, S: BuildHasher`):** تقبل `validate_graphql_document_with_variables` مباشرةً `&HashMap<&str, usize>` مع أي `BuildHasher` مخصّص دون إجبار المستدعي على تخصيص مفاتيح `String` مملوكة.

المقتطف التالي بـ `std` فقط يوضّح البوابة الأولى لسقوف ما قبل التحليل (الحجم + عدد الرموز + عمق الأقواس) قبل تشغيل المحلّل، مع قبول خريطة متغيرات مستعارة عبر `Borrow<str>`:

```rust
use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash};

fn precheck_query(
    query: &str, max_bytes: usize, max_tokens: usize, max_paren: usize,
) -> Result<(), &'static str> {
    if query.len() > max_bytes {
        return Err("QueryTooLarge");
    }
    let (mut tokens, mut pdepth) = (0usize, 0usize);
    for b in query.bytes() {
        if b == b'(' {
            pdepth += 1;
            if pdepth > max_paren {
                return Err("ParenDepthExceeded");
            }
        } else if b == b')' {
            pdepth = pdepth.checked_sub(1).ok_or("Malformed")?;
        }
        if !b.is_ascii_whitespace() {
            tokens += 1;
            if tokens > max_tokens {
                return Err("TokenLimitExceeded");
            }
        }
    }
    Ok(())
}

fn lookup_limit<K: Borrow<str> + Eq + Hash, S: BuildHasher>(
    vars: &HashMap<K, usize, S>, name: &str,
) -> Option<usize> {
    vars.get(name).copied()
}

let vars: HashMap<&str, usize> = HashMap::from([("first", 10)]);
assert_eq!(precheck_query("query { a(n: 1) }", 64, 32, 4), Ok(()));
assert_eq!(precheck_query("query { a((((1)))) }", 64, 64, 3), Err("ParenDepthExceeded"));
assert_eq!(lookup_limit(&vars, "first"), Some(10));
println!("pre_budget_and_borrowed_vars_ok");
// pre_budget_and_borrowed_vars_ok
```

### ب) تهيئة حدود `Schema::build` والاستعلامات المثبَّتة (`Persisted Queries`)

عند بناء `Schema` في `async-graphql`، اضبط حدود الخادم الافتراضية مبكرًا قبل استقبال أي حركة مرور، وفعّل **`Persisted Queries` (`Allowlisted Documents`)** للواجهات الحساسة أو القابلة للتخزين المؤقت فوق `GET`/`CDN` بحيث يقبل الخادم بصمات `SHA-256` لاستعلامات مسجّلة مسبقًا بدل نصوص استعلام عشوائية:

```rust
// [خارجي: يتطلب async-graphql = "7"]
fn build_hardened_schema() -> AppSchema {
    async_graphql::Schema::build(QueryRoot, EmptyMutation, EmptySubscription)
        .limit_depth(6)
        .limit_complexity(250)
        .limit_recursive_depth(2)
        .disable_introspection()
        .finish()
}
```

> **جسر أمني إلى المستوى 6:** تحمي الحدود أعلاه الخادم كخط أساس معماري (مع إبقاء `__typename` لعملاء Apollo/Relay). أمّا التشريح الهجومي الكامل لسقوف ما قبل التحليل وقنابل المقاطع الماسية وتكديس الأسماء المستعارة والتكلفة الضربية وتفويض الحقول المغلق فمرجعه [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).

- **محرّكات الفحص الكاملة والمختبر (التمرين 9):** راجع [`examples/graphql-guard-primitives/`](../examples/graphql-guard-primitives/) (`document/`، `policy.rs`، `fragment_graph.rs`، `tree.rs`، `authz.rs`) وطبّق تمرين `graphql_guard` في [`exercises/ex-05-web-db/src/graphql_guard.rs`](../exercises/ex-05-web-db/src/graphql_guard.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db graphql_guard`.

### ج) تمهيد ذاتي للمختبر: تحويلات `From<T>` وحدود الإغلاقات (`FnOnce` و `FnMut` و `Fn`)

تستخدم تمارين المستوى 5 (`RequestBatchLoader`، `retry_idempotent`، `JwksCache`، و `OidcAudience` في [`exercises/ex-05-web-db/src/pkce_oidc.rs`](../exercises/ex-05-web-db/src/pkce_oidc.rs)) آليتَين قياسيتَين في Rust:
- **`From<T>` مع معامل `?`:** تنفيذ `impl From<InnerErr> for OuterErr` يتيح لـ `?` تحويل الخطأ الداخلي تلقائيًا إلى خطأ الواجهة الموحّد دون تكرار `map_err`.
- **`FnOnce` مقابل `FnMut` مقابل `Fn`:** اختر `FnOnce` لدالة تُستدعى مرة واحدة وتستهلك بيئتها، و `FnMut` لدالة تُستدعى في حلقة وتعدّل حالتها (مثل إعادة المحاولة ومحمّل الدفعات)، و `Fn` للقراءة المشتركة فقط.

```rust
#[derive(Debug, PartialEq, Eq)]
enum StoreErr { Busy }
#[derive(Debug, PartialEq, Eq)]
enum ApiErr { Store(StoreErr) }
impl From<StoreErr> for ApiErr {
    fn from(e: StoreErr) -> Self { Self::Store(e) }
}

fn retry_twice<F>(mut op: F) -> Result<&'static str, ApiErr>
where
    F: FnMut() -> Result<&'static str, StoreErr>,
{
    for _ in 0..2 {
        if let Ok(val) = op() {
            return Ok(val);
        }
    }
    Ok(op()?) // معامل ? يستدعي From<StoreErr> for ApiErr تلقائيًا
}

let mut tries = 0usize;
let out = retry_twice(|| {
    tries += 1;
    if tries < 2 { Err(StoreErr::Busy) } else { Ok("ok") }
});
assert_eq!(out, Ok("ok"));
println!("from_and_fnmut={out:?}");
// from_and_fnmut=Ok("ok")
```

---

- اختر **`GraphQL`** بـ **`async-graphql`** عندما تتشابك العلاقات وتتعدد شاشات العملاء، ومرّر المدخلات دائمًا عبر **Variables** مقيّدة بالنوع.
- اكشف **المقاطع الدائرية (`Circular Fragments`)** قبل التنفيذ ببحث DFS ثلاثي الحالات، وأنشئ **`DataLoader`** جديدًا **لكل طلب** للقضاء على **`N+1`** دون تسريب بيانات بين المستأجرين.
- اضبط حدود `Schema::build` الأساسية (`limit_depth`/`limit_complexity`/`disable_introspection`) وفضّل **`Persisted Queries`** في الإنتاج، وارجع إلى [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md) للتشريح الهجومي الكامل وتفويض الحقول المغلق.

**المصادر:** [GraphQL Specification](https://spec.graphql.org/)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql)، [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [Apollo Persisted Queries](https://www.apollographql.com/docs/apollo-server/performance/apq/) | **السابق:** [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **التالي:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **الدليل:** [دليل المستوى](./README.md)
