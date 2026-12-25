# 5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)

في واجهات `REST` التقليدية، يحدّد الخادم شكل الرد سلفًا؛ فيضطر تطبيق الجوال أحيانًا لاستقبال عشرات الحقول غير المطلوبة أو إرسال ثلاث رحلات شبكة لجمع بيانات مترابطة. يعكس **`GraphQL`** هذه المعادلة عبر نقطة نهاية واحدة (`POST /graphql`) يصف فيها العميل **الحقول الدقيقة التي يحتاجها فقط** وفق مخطط مقيّد بالأنواع، وفي Rust نبني هذا الخادم مباشرةً من هياكلنا ودوالنا غير المتزامنة عبر مكتبة **`async-graphql`**.

**خريطة الدرس:** نبدأ بتشغيل خادم `async-graphql` فوق `Axum` ورؤية استعلام GraphQL حقيقي ورده الفعلي بصيغة `JSON`، ثم نتدرّج بفكرة واحدة في كل قسم: مقارنة `GraphQL` بـ `REST` و `gRPC`، ثم المخطط والأنواع، ثم الاستعلامات والمحلّلات (`Resolvers`)، ثم التعديلات والمتغيرات (`Mutations` & `Variables`)، ثم المقاطع (`Fragments`) والمقاطع الدائرية وكشف الدورات، ثم حل مشكلة `N+1` عبر `DataLoader`، ونختم بملحق التحصين المتقدّم للإنتاج.

> **حدود الملكية والترابط المنهجي:** يركّز هذا الدرس (**5.1ج**) على بناء خوادم `GraphQL` في Rust وحل `N+1` وتحصين الاستعلامات، ويكمّل [5.1 REST/HTTP](01-web-apis-axum-hyper-reqwest.md) و[5.1ب gRPC/Protobuf](01b-grpc-tonic-and-tower-middleware.md).

- **التشريح الهجومي المتقدّم (`Batching`/`Fragment Bombs`):** راجع [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).
- **الحزمة العملية المرافقة:** راجع [`examples/level-05-web-db/src/graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs) وحزمة [`examples/graphql-guard-primitives/`](../examples/graphql-guard-primitives/).

## أول خادم `GraphQL` يعمل فعليًا بـ `async-graphql` و `Axum`

لنشغّل فورًا أصغر خادم `GraphQL` حقيقي يستقبل استعلامًا عن مستخدم برقمه (`id`) ويعيد حقليه `id` و `name`. نعرّف الكائن `User` بسمة `#[derive(SimpleObject)]`، ثم نعرّف نقطة الاستعلام `QueryRoot` مع دالة محلّل (**Resolver**) داخل `#[Object]` ونربط المخطط بمسار `/graphql` في `Axum`:

```rust
// [خارجي: يتطلب async-graphql = "7" و async-graphql-axum = "7" و axum = "0.8" و tokio = "1"]
use async_graphql::{EmptyMutation, EmptySubscription, Object, Schema, SimpleObject};
#[derive(SimpleObject)]
struct User { id: String, name: String }
struct QueryRoot;
#[Object]
impl QueryRoot {
    async fn user(&self, id: String) -> User { User { id, name: "Nadia".into() } }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let gql = async_graphql_axum::GraphQL::new(Schema::new(QueryRoot, EmptyMutation, EmptySubscription));
    let app = axum::Router::new().route("/graphql", axum::routing::post_service(gql));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:4000").await?, app).await
}
```

بعد تشغيل الخادم، يرسل العميل استعلام `GraphQL` يطلب فيه حقلي `id` و `name` فقط من المستخدم رقم `"1"`:

```graphql
query {
  user(id: "1") {
    id
    name
  }
}
```

ينفّذ `async-graphql` دالة المحلّل `user(&self, id)` ويعيد استجابة `JSON` تطابق تمامًا شكل الحقول التي طلبها العميل:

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

لو طلب العميل `{ user(id: "1") { name } }` فقط، فسيُعيد الخادم `name` دون `id`. الآن لنبنِ الفهم خطوةً بخطوة.

## 1. النموذج الذهني: `GraphQL` مقابل `REST` مقابل `gRPC`

قبل كتابة مخطط كبير، قارن بين النماذج الثلاثة لتعرف أين يتفوّق كل واحد منها:

| البُعد الهندسي | `REST` (HTTP/JSON) | `gRPC` (Protobuf/HTTP/2) | `GraphQL` (Typed Graph) |
| --- | --- | --- | --- |
| **شكل الواجهة** | موارد بمسارات مستقلة (`/users/1`) | عقود إجراءات ثنائية (`rpc GetUser`) | رسم بياني واحد فوق `POST /graphql` |
| **التحكم في الحقول** | يحدّده الخادم (قد يجلب حقولًا زائدة) | يحدّده ملف `.proto` بدقة | يحدّده العميل في كل استعلام |
| **التخزين المؤقت (`CDN`)** | ممتاز أصليًا (`GET` + `ETag`) | غير مخصص لكاش المتصفح | يحتاج `Persisted Queries` فوق `GET` |
| **الأنسب لـ** | APIs عامة ومنصات SaaS | اتصال داخلي سريع بين خدمات مصغّرة | تطبيقات ويب/جوال غنية بالعلاقات المترابطة |

## 2. المخطط والأنواع (`Schema` & Types) في `async-graphql`

تعتمد مكتبة `async-graphql` نهج **الشيفرة أولًا (`Code-First`)**: تكتب هياكل Rust العادية بسمات بسيطة، ويولّد المترجم مخطط `GraphQL` تلقائيًا مع ضمان تطابق الأنواع وقت الترجمة.

- **`#[derive(SimpleObject)]`:** لكائنات البيانات المباشرة التي تُكشف حقولها كما هي دون منطق حسابي خاص.
- **`#[derive(InputObject)]`:** لهياكل المدخلات الممرَّرة إلى الاستعلامات والتعديلات.
- **`#[Object]`:** لتحويل دوال `async fn` إلى حقول محسوبة أو استعلامات أو تعديلات (تُسمّى **Resolvers**).
- **`#[Subscription]`:** للتدفقات اللحظية المستمرة فوق `WebSocket` أو `SSE`.

## 3. الاستعلامات والمحلّلات (`Queries` & `Resolvers`)

**المحلّل (`Resolver`)** هو ببساطة دالة `async fn` مسؤولة عن جلب قيمة حقل واحد داخل `#[Object]`. الميزة القوية في `GraphQL` أن المحلّلات تتداخل: يمكن لمحلّل `user` أن يعيد هيكل `User` يملك بدوره محلّلًا فرعيًا `posts` لا يُنفَّذ أصلًا إلا إذا طلب العميل حقل `posts` في استعلامه!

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

هذا التصميم الكسول (تنفيذ المحلّلات المطلوبة فقط) هو السبب في اختفاء جلب البيانات غير الضرورية (`Over-fetching`).

## 4. التعديلات والمتغيرات (`Mutations` & `Variables`)

بينما تُستخدم **`Query`** لقراءة البيانات، تُستخدم **`Mutation`** لإنشاء أو تعديل أو حذف البيانات على الخادم. وكما في SQL، لا تدمج مدخلات المستخدم كنص خام داخل سلسلة استعلام GraphQL؛ بل مرّرها دائمًا عبر **متغيرات (`Variables`)** مقيّدة بالنوع (`$input: CreateUserInput!`).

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

يرسل العميل نص التعديل مع كائن `variables` منفصل بصيغة `JSON`:

```graphql
mutation Create($input: CreateUserInput!) {
  createUser(input: $input) {
    id
    name
  }
}
```

مع المتغير `{"input": {"name": "Tariq"}}`، يعيد الخادم الاستجابة الفعلية التالية:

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

## 5. المقاطع (`Fragments`) والمقاطع الدائرية (`Circular Fragments`)

عندما تطلب نفس مجموعة الحقول (`id` و `name`) في أكثر من مكان داخل الاستعلام (مثل مؤلّف المنشور ومحرّره)، يتيح لك `GraphQL` تعريف **مقطع مسمّى (`Named Fragment`)** وإعادة استخدامه عبر عامل النشر **`...UserFields`**:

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
ماذا لو أرسل عميل مُخطئ أو مهاجم مقطعين ينشر كلّ منهما الآخر في حلقة لا نهائية؟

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

إذا حاول الخادم توسيع `...A` → `...B` → `...A` → `...B` بلا فحص مسبق، سيدخل في **تعاود لا نهائي (`Infinite Recursion`)** يُغرق مكدّس الخيط (`Stack Overflow`) أو يُجمّد المعالج! لذلك يفرض معيار GraphQL على كل خادم **كشف الدورات في رسم المقاطع قبل التنفيذ** باستخدام البحث في العمق ثلاثي الحالات (`Unvisited` / `Visiting` / `Visited`): إذا وصلت أثناء التوسيع إلى مقطع ما زال في حالة `Visiting` على المسار النشط، فقد اكتشفت دورةً وترفض الاستعلام فورًا.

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

## مثال عملي: حل مشكلة `N+1` عبر `DataLoader` (التجميع الدفعي + كاش الطلب)

تخيّل استعلامًا يجلب `5` منشورات، ولكل منشور يطلب حقل `author { name }`. إذا نفّذ محلّل `author` استعلام SQL منفصلًا لكل منشور، فستنفّذ قاعدة البيانات **استعلامًا واحدًا للمنشورات + 5 استعلامات للمؤلفين = 6 استعلامات** (وتُعرف بـ **مشكلة `N+1`**).

يحلّ **`DataLoader`** هذه المشكلة بخطوتين بسيطتين: يجمع كل معرّفات المؤلفين المطلوبة في نفس الدفعة بعد إزالة التكرار بـ `HashSet` وينفّذ **استعلامًا واحدًا فقط** (`WHERE id IN (1, 2, 3)`)، ثم يخزّن النتائج في كاش `HashMap` **للمدة القصيرة للطلب الحالي فقط**:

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
            self.db_queries += 1; // استعلام واحد فقط: SELECT id, name FROM authors WHERE id IN (...)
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
assert_eq!(authors, vec![Some("Nadia"), Some("Tariq"), Some("Nadia"), Some("Salma"), Some("Tariq")]);
assert_eq!(loader.db_queries, 1);

// طلب لاحق داخل نفس الاستعلام يُخدَم من الكاش بصفر استعلامات إضافية
assert_eq!(loader.load_many(&[1, 3]), vec![Some("Nadia"), Some("Salma")]);
println!("dataloader_db_queries={}", loader.db_queries);
// dataloader_db_queries=1
```

في خادم `async-graphql` الحقيقي فوق `Axum`، **تُنشئ مثيل `DataLoader` جديدًا داخل معالج كل طلب** وتمرّره في سياق الطلب (`req.data(...)`) ولا تضعه في `Arc<AppState>` أبدًا.

بهذه الطريقة يعيش كاش `DataLoader` طوال تنفيذ استعلام واحد فقط، ثم يُسقط تلقائيًا فور إرسال الاستجابة إلى العميل.

هذا العزل يمنع تسرّب بيانات مستأجر إلى آخر ويمنع نمو الذاكرة بلا حدود مع مرور الوقت:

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

إذا وضعت `DataLoader` داخل `Arc<AppState>` المشترك بدل إنشائه لكل طلب، فإن نتيجة جلب مستند للمستأجر `tenant-a` تُعاد مباشرةً من الكاش إلى `tenant-b`!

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

**لماذا يفشل؟** كاش `DataLoader` مصمّم لعمر طلب واحد فقط؛ مشاركته عبر الطلبات يحوّله فورًا إلى ثغرة **Cross-Tenant Data Leak** وتسريب ذاكرة متنامٍ.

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

لأن العميل في `GraphQL` يكتب شكل الاستعلام بنفسه، يستطيع طلب HTTP واحد خبيث استنزاف المعالج وقاعدة البيانات. يجمع هذا الملحق ضوابط التحصين الإنتاجي وروابط المختبر العملي.

### أ) سقوف العمق والتعقيد والأسماء المستعارة وتعطيل `Introspection`

قبل أن يلمس الاستعلام أي محلّل أو قاعدة بيانات، اضبط أربعة حدود إلزامية على `Schema::build`:

- **سقف العمق (`limit_depth(6)`) وسقف التكرار (`limit_recursive_depth(2)`):** يمنعان الاستعلامات المتداخلة بعمق مفرط والمقاطع الماسية المتوسّعة أسيًا (`Acyclic Fragment Bombs`).
- **ميزانية التعقيد الموزونة (`limit_complexity(250)`) ومضاعف القوائم:** يجب احتساب تكلفة قوائم القيم البدائية (`tags(first: 1000)`) بضرب `cost * list_multiplier` (وليس ضرب `children_cost` وحده لأنه يساوي `0` للعقد الورقية).
- **حدّ الأسماء المستعارة (`Alias Limit`):** يحدّ تكرار الحقل نفسه بأسماء مستعارة (`a1: login`, `a2: login`...) في طلب واحد لمنع تجاوز `Rate Limiting`.
- **تعطيل `Introspection` و `GraphiQL` (مع إبقاء `__typename`):** فعّل `.disable_introspection()` لإغلاق `__schema` و `__type` في الإنتاج، مع إبقاء **`__typename`** مسموحًا وفق **GraphQL Spec §4.1** لعمل عملاء Apollo/Relay، واستبدل بالأعلام المنطقية الخام تعدادات صريحة (`IntrospectionPolicy` و `FieldSuggestionPolicy`) لمنع أخطاء القيم المنطقية المعكوسة.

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

### ب) الاستعلامات المثبَّتة (`Persisted Queries`) وتفويض الحقل (`Guard`)

- **الاستعلامات المثبَّتة (`Persisted Queries` / `Allowlisted Documents`):** في الأنظمة عالية الحساسية أو لتفعيل كاش `GET`/CDN، يقبل الخادم فقط بصمات `SHA-256` لاستعلامات مسجّلة مسبقًا أثناء بناء العميل، مما يُغلق سطح الهجوم على الاستعلامات العشوائية بالكامل.
- **التفويض على مستوى الحقل (`Field-Level Guard`):** لأن كل الطلبات تمر عبر `POST /graphql`، افرض الصلاحيات الدقيقة (`User.ssn` أو `Order.internalNotes`) داخل `async_graphql::Guard` على الحقل نفسه بفشل مغلق (`Fail-Closed`):

```rust
// [خارجي: يتطلب async-graphql = "7"]
struct ScopeGuard(&'static str);

impl async_graphql::Guard for ScopeGuard {
    async fn check(&self, ctx: &async_graphql::Context<'_>) -> async_graphql::Result<()> {
        let scopes = ctx.data_opt::<CallerScopes>().ok_or("unauthorized")?;
        if scopes.0.iter().any(|s| s == self.0) {
            Ok(())
        } else {
            Err("forbidden".into())
        }
    }
}
```

- **محرّكات الفحص الكاملة:** راجع `validate_fragment_graph` في [`examples/graphql-guard-primitives/src/fragment_graph.rs`](../examples/graphql-guard-primitives/src/fragment_graph.rs)، و `validate_selection_tree` في [`examples/graphql-guard-primitives/src/tree.rs`](../examples/graphql-guard-primitives/src/tree.rs)، و `FieldAuthzPolicy` في [`examples/graphql-guard-primitives/src/authz.rs`](../examples/graphql-guard-primitives/src/authz.rs).
- **المختبر العملي (التمرين 9):** طبّق حارس الاستعلام والمقاطع الدائرية في [`exercises/ex-05-web-db/src/graphql_guard.rs`](../exercises/ex-05-web-db/src/graphql_guard.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db graphql_guard`.

### ج) تمهيد ذاتي للمختبر: تحويلات `From<T>` وحدود الإغلاقات (`FnOnce` و `FnMut` و `Fn`)

تستخدم تمارين المستوى 5 (`RequestBatchLoader`، `retry_idempotent`، `JwksCache`، و `OidcAudience` في [`exercises/ex-05-web-db/src/pkce_oidc.rs`](../exercises/ex-05-web-db/src/pkce_oidc.rs)) آليتَين قياسيتَين في Rust:
- **`From<T>` مع معامل `?`:** تنفيذ `impl From<InnerErr> for OuterErr` يتيح لـ `?` تحويل الخطأ الداخلي تلقائيًا إلى خطأ الواجهة الموحّد دون تكرار `map_err`.
- **`FnOnce` مقابل `FnMut` مقابل `Fn`:** اختر `FnOnce` لدالة تُستدعى مرة واحدة وتستهلك بيئتها، و `FnMut` لدالة تُستدعى في حلقة وتعدّل حالتها (مثل إعادة المحاولة ومحمّل الدفعات)، و `Fn` للقراءة المشتركة فقط.

```rust
#[derive(Debug, PartialEq, Eq)]
enum StoreErr { Busy }
#[derive(Debug, PartialEq, Eq)]
enum ApiErr { Store(StoreErr) }
impl From<StoreErr> for ApiErr { fn from(e: StoreErr) -> Self { Self::Store(e) } }

fn retry_twice<F: FnMut() -> Result<&'static str, StoreErr>>(mut op: F) -> Result<&'static str, ApiErr> {
    for _ in 0..2 {
        if let Ok(val) = op() { return Ok(val); }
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
- حصّن خادم الإنتاج بستة ضوابط: **سقف العمق، ميزانية التعقيد، حدّ الأسماء المستعارة، تعطيل `Introspection`/`GraphiQL`، التفويض على مستوى الحقل (`Guard`)، وتفضيل `Persisted Queries`**.

**المصادر:** [GraphQL Specification](https://spec.graphql.org/)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql)، [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [Apollo Persisted Queries](https://www.apollographql.com/docs/apollo-server/performance/apq/) | **السابق:** [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **التالي:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **الدليل:** [دليل المستوى](./README.md)
