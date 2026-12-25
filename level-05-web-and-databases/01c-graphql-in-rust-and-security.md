# 5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)

يقدّم **`GraphQL`** نموذج **رسم بياني واحد مقيّد بالأنواع (Single Typed Graph)** فوق نقطة نهاية `HTTP` واحدة حيث يحدّد العميل الحقول المطلوبة بالضبط؛ وفي Rust يُبنى الإنتاجي منه عادةً بنهج **Code-First** عبر **`async-graphql`** فوق **`Axum`** مع **`DataLoader`** على نطاق الطلب للقضاء على مشكلة **`N+1`**.

يتطلب الإنتاج مصفوفة تحصين إلزامية ضد هجمات طبقة الاستعلام: **حدود العمق والتعقيد والأسماء المستعارة والمقاطع الدائرية، الاستعلامات المثبَّتة `Persisted Queries`، التفويض على مستوى الحقل داخل الـ Resolver، وتعطيل `Introspection` و `GraphiQL` في الإنتاج**.

> **حدود الملكية والترابط المنهجي:** يركّز هذا الدرس (**5.1ج**) على **تصميم وبناء وتحصين** خوادم `GraphQL` في Rust ومقارنتها مع [5.1 REST/HTTP](01-web-apis-axum-hyper-reqwest.md) و[5.1ب gRPC/Protobuf](01b-grpc-tonic-and-tower-middleware.md).

- **الاستغلال الهجومي المتقدم (Batching/Introspection Recon/Fragment Bombs/Race):** راجع [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).
- **الحزمة العملية المرافقة:** يعيد [`src/graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs) تصدير [`graphql-guard-primitives`](../examples/graphql-guard-primitives/) (`GraphQlGuardPolicy` بتعدادَي `IntrospectionPolicy` و `FieldSuggestionPolicy`، و `SelectionNode<'a>`، و `validate_selection_tree`، و `AuthIssuer`/`ActorContext`) و `RequestBatchLoader` عبر `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db`.

**خريطة الدرس:** نبدأ بمقارنة النموذج الذهني بين `GraphQL` و`REST` و`gRPC`، ثم نقارن `Schema-First` بـ `Code-First` في `async-graphql`، ونحلّ مشكلة `N+1` عبر `DataLoader` مع حارس العمق والتعقيد، ونختم بمصفوفة التحصين الإنتاجي.

## النموذج الذهني: `GraphQL` مقابل `REST` مقابل `gRPC`

| البُعد الهندسي | `REST` (HTTP/JSON) | `gRPC` (Protobuf/HTTP/2) | `GraphQL` (Typed Graph) |
| --- | --- | --- | --- |
| **نموذج البيانات** | موارد بمسارات مستقلة (`/orders/42`) | عقود إجراءات ثنائية (`rpc GetOrder`) | رسم بياني موحّد (`Query`/`Mutation`/`Subscription`) |
| **Over-fetching / Under-fetching** | شائع في الواجهات المتنوعة (يُخفَّف بـ BFF) | منخفض بتصميم رسائل مخصّصة لكل RPC | **مُلغى تقريبًا:** العميل يطلب الحقول الدقيقة فقط |
| **التخزين المؤقت (`HTTP Caching`)** | ممتاز أصليًا (`GET` + `ETag` + CDN) | غير مخصص لكاش CDN | صعب فوق `POST /graphql` (يتطلب **APQ عبر GET** أو كاش تطبيقات/Normalized Cache) |
| **النقل والأداء** | نصي مرن، سهل التصحيح | الأعلى كفاءة (ثنائي + Streaming ثنائي الاتجاه) | عبء تحليل الاستعلام وتقييم التعقيد على الخادم |
| **متى تختاره؟** | APIs عامة ومنصات SaaS وكاش CDN | اتصال داخلي بين خدمات مصغّرة (M2M) | تطبيقات ويب/جوال غنية بالعلاقات المترابطة وتنوع الشاشات |

## `Schema-First` مقابل `Code-First` في Rust (`async-graphql`)

في منظومة Rust، يتفوّق نهج **Code-First** مع **`async-graphql`** لأن المترجم يفرض تطابق أنواع Rust مع مخطط GraphQL وقت الترجمة ويولّد ملف `SDL` تلقائيًا لفحص التوافق في CI:
- **`#[derive(SimpleObject)]`:** لكائنات البيانات البسيطة التي تُكشف حقولها مباشرةً دون منطق Resolver مخصّص.
- **`#[Object]`:** لتعريف دوال `async fn` (`Query` و`Mutation` والحقول المحسوبة أو المحمية بتفويض).
- **`#[derive(InputObject)]`:** لهياكل الإدخال الصارمة (بديل آمن عن حقول حرة، مع تحققات طول ونطاق).
- **`#[Subscription]`:** للتدفقات اللحظية فوق **WebSocket (`graphql-transport-ws`)** أو **Server-Sent Events (`SSE`)**.

## 1) سياسة الحارس بتعدادات صريحة وميزانية الاستعلام قبل التنفيذ

قبل فحص شجرة الاستعلام، كيف نضبط خيارات الأمان الحساسة مثل تعطيل `Introspection` أو حجب تلميحات الحقول (`Did you mean ...`)؟ تمرير قيمة منطقية خام مثل `sanitize_error(msg, false)` يفتح باب **أخطاء القيم المنطقية المعكوسة (Inverted-Boolean Bugs)**؛ لأن القارئ والمترجم لا يعرفان إن كانت `false` تعني «احجب التلميحات» أم «عطّل الحجب».

عندما نستبدل بالعلم المنطقي تعدادًا صريحًا (`enum`) يطبّق `Copy` — مثل `IntrospectionPolicy` و `FieldSuggestionPolicy` في حزمة `graphql-guard-primitives` — يصبح كل موقع استدعاء واضح المعنى، ويرفض المترجم الخلط بين سياستين مختلفتين وقت الترجمة:

```rust
#[derive(Clone, Copy, PartialEq, Eq)]
enum IntrospectionPolicy { Disabled, Enabled }
#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldSuggestionPolicy { Redact, Allow }

let (intro, suggest) = (IntrospectionPolicy::Disabled, FieldSuggestionPolicy::Redact);
println!("intro_off={} redact={}", intro != IntrospectionPolicy::Enabled, suggest != FieldSuggestionPolicy::Allow);
// intro_off=true redact=true
```

بجانب السياسة الصريحة، يتحكّم العميل في شكل استعلام `GraphQL` وقد يرسل شجرة متداخلة بعمق مفرط أو عشرات الأسماء المستعارة (`Aliases`) لاستنزاف المعالج. لذلك نرفض الاستعلام مبكرًا بمجرد تجاوزه سقوف العمق أو الأسماء المستعارة أو التعقيد الكلي:

```rust
fn check_query_budget(depth: usize, aliases: usize, complexity: usize) -> Result<(), &'static str> {
    if depth > 6 { return Err("depth limit exceeded"); }
    if aliases > 10 { return Err("alias limit exceeded"); }
    if complexity > 250 { return Err("complexity budget exceeded"); }
    Ok(())
}

assert_eq!(check_query_budget(4, 2, 40), Ok(()));
assert_eq!(check_query_budget(9, 1, 40), Err("depth limit exceeded"));
```

## مثال عملي: حل مشكلة `N+1` عبر `DataLoader` (تجميع دفعي + كاش على نطاق الطلب)

عندما يعيد الاستعلام 5 منشورات تشير إلى مؤلفين مكررين، يستدعي الـ Resolver البسيط قاعدة البيانات 5 مرات منفصلة (**مشكلة `N+1`**). يجمع **`DataLoader`** المفاتيح المفقودة بعد إزالة تكرارها بـ `HashSet` وينفّذ استعلامًا دفعيًا واحدًا (`WHERE id IN (...)`)، ثم يخدم أي طلب لاحق داخل **نفس الطلب فقط** من كاش `HashMap`:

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
            self.db_queries += 1; // استعلام SQL واحد فقط: SELECT id, name FROM authors WHERE id IN (...)
            for k in missing {
                let val = self.db.get(&k).copied();
                self.cache.insert(k, val);
            }
        }
        keys.iter().map(|k| self.cache.get(k).copied().flatten()).collect()
    }
}

let db = HashMap::from([(1, "Nadia"), (2, "Tariq"), (3, "Salma")]);
let mut loader = MiniDataLoader::new(db);

// 5 منشورات تشير إلى مؤلفين مكررين: بدون DataLoader = 5 استعلامات (N+1)؛ معه = استعلام واحد!
let res = loader.load_many(&[1, 2, 1, 3, 2]);
assert_eq!(res, vec![Some("Nadia"), Some("Tariq"), Some("Nadia"), Some("Salma"), Some("Tariq")]);
assert_eq!(loader.db_queries, 1);

// جلب لاحق داخل نفس الطلب يُخدَم من الكاش بصفر استعلامات إضافية
assert_eq!(loader.load_many(&[1, 3]), vec![Some("Nadia"), Some("Salma")]);
assert_eq!(loader.db_queries, 1);
println!("GraphQL DataLoader verified (db_queries={})", loader.db_queries);
// GraphQL DataLoader verified (db_queries=1)
```

### تصميم مخطط `async-graphql` المحصَّن وعزل `DataLoader` لكل طلب

قبل الانتقال من نموذج `MiniDataLoader` التعليمي إلى بناء خادم `async-graphql` فوق `Axum`، ثبّت هذه القواعد المعمارية الثلاث:

- **مصدر حقيقة واحد (`Code-First`):** تعريف هياكل Rust بسمات `async-graphql` يولّد مخطط `SDL` تلقائيًا ويمنع انجراف الأنواع.
- **حدود المخطط قبل التنفيذ:** فرض سقف العمق والتعقيد وتعطيل الاستكشاف على `Schema::build` يصدّ الاستعلامات المكلفة مبكرًا.
- **عزل السياق لكل طلب:** إنشاء `DataLoader` داخل معالج الطلب وحراسة كل حقل حساس بـ `Guard` يمنع تسريب البيانات بين المستأجرين.

#### 1) تعريف أنواع المخطط والمحلّلات (`SimpleObject` و`InputObject` و`Object`)

نستخدم `#[derive(SimpleObject)]` لتمثيل المخرجات البسيطة و`#[derive(InputObject)]` لتقييد المدخلات، ثم نُلحق تكلفة صريحة (`complexity`) وحارس تفويض (`guard`) مباشرةً بالمحلّلات الحساسة:

```rust
// [خارجي: يتطلب async-graphql = "7"]
#[derive(async_graphql::SimpleObject)]
struct OrderDto { id: u64, total_cents: u64 }

#[derive(async_graphql::InputObject)]
struct CreateOrderInput { sku: String, qty: u32 }
```

#### 2) ضبط حدود المخطط على البوابة (`Schema::build`)

قبل أن يلمس أي استعلام قاعدة البيانات، نضبط الحدود المعمارية الثابتة على `Schema::build` لرفض الاستعلامات العميقة أو المكلفة أو محاولات استكشاف المخطط (`Introspection`) في الإنتاج:

```rust
// [خارجي: يتطلب async-graphql = "7"]
fn build_hardened_schema() -> AppSchema {
    async_graphql::Schema::build(QueryRoot, EmptyMutation, EmptySubscription)
        .limit_depth(6)           // سقف التداخل الأقصى للاستعلام
        .limit_complexity(250)    // ميزانية التكلفة الموزونة
        .limit_recursive_depth(2) // تقييد تكرار المقاطع المتداخلة
        .disable_introspection()  // تعطيل __schema و__type مع إبقاء __typename
        .finish()
}
```

#### 3) عزل `DataLoader` لكل طلب في `Axum` وتفويض الحقل (`Guard`)

لأن كل طلبات `GraphQL` تصل عبر نقطة `POST /graphql` واحدة، فإن بوابة `HTTP` لا تميّز بين حقل عام وحقل مالي حساس، كما أن مشاركة `DataLoader` واحد داخل `Arc<AppState>` تُسرّب بيانات مستأجر إلى آخر. لذلك نُنشئ **`DataLoader` جديدًا داخل معالج كل طلب** ونمرّره مع صلاحيات المستدعي عبر `req.data(...)`:

```rust
// [خارجي: يتطلب async-graphql = "7" و async-graphql-axum = "7" و axum = "0.8" و tokio]
async fn graphql_handler(State(schema): State<AppSchema>, scopes: CallerScopes, req: GraphQLRequest) -> GraphQLResponse {
    let req = req
        .into_inner()
        .data(DataLoader::new(AuthorLoader, tokio::spawn)) // كاش معزول لهذا الطلب فقط
        .data(scopes);                                     // صلاحيات مستخرَجة من JWT/جلسة موثَّقة
    schema.execute(req).await.into()
}
```

وعلى مستوى الحقل نفسه، ننفّذ سمة `Guard` لرفض أي مستدعٍ يفتقر إلى النطاق المطلوب (`Fail-Closed`) قبل استدعاء الـ Resolver:

```rust
// [خارجي: يتطلب async-graphql = "7"]
struct ScopeGuard(&'static str);
impl async_graphql::Guard for ScopeGuard {
    async fn check(&self, ctx: &async_graphql::Context<'_>) -> async_graphql::Result<()> {
        let scopes = ctx.data_opt::<CallerScopes>().ok_or("unauthorized")?;
        if scopes.0.iter().any(|s| s == self.0) { Ok(()) } else { Err("forbidden".into()) }
    }
}
```

> **أين تعيش محرّكات الحماية الهجومية الكاملة؟** لتجنّب تضخيم درس المعمارية بمحرّكات تحليل طويلة، فُصلت محرّكات الفحص الهجومي وتفويض الحقول في حزمة مساحة العمل المشتركة والدرس 6.5ج:

- **الحزمة المشتركة (`graphql-guard-primitives` و `level-05-web-db`):**
  - **مخطط المقاطع وشجرة الاختيار:** راجع `validate_fragment_graph` في [`examples/graphql-guard-primitives/src/fragment_graph.rs`](../examples/graphql-guard-primitives/src/fragment_graph.rs) و `validate_selection_tree` في [`examples/graphql-guard-primitives/src/tree.rs`](../examples/graphql-guard-primitives/src/tree.rs).
  - **تفويض الحقول والتجميع الدفعي:** راجع `FieldAuthzPolicy` و`ActorContext` في [`examples/graphql-guard-primitives/src/authz.rs`](../examples/graphql-guard-primitives/src/authz.rs)، و`RequestBatchLoader` (بحدّ السعة `DEFAULT_MAX_CACHE_ENTRIES` و`with_max_cache_entries` وخطأ `BatchLoaderError::CacheCapacityExceeded`) في [`examples/level-05-web-db/src/graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs).
- **التشريح الهجومي العميق:** لقنابل المقاطع الماسية وهجمات الأسماء المستعارة وتفويض كل محلّل، راجع المرجع الموحّد في [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).

### خطأ قريب (Near-Miss): مشاركة كاش `DataLoader` واحد عبر مستخدمين مختلفين (تسريب بيانات عبر الجلسات!)

يُحاكي المقطع التالي خطأ مشاركة كاش واحد على مستوى التطبيق بدل إنشائه لكل طلب؛ فعندما يجلب `tenant-a` المستند أولًا، يحصل `tenant-b` على القيمة المخزّنة نفسها بدل الرفض:

```rust
use std::collections::HashMap;

// ❌ [runtime] مشاركة كاش DataLoader على مستوى التطبيق بدل إنشائه لكل طلب يُسرّب بيانات مستخدم لمستخدم آخر!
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

**لماذا يفشل؟** يجب إنشاء مثيل **`DataLoader` جديد لكل طلب HTTP/GraphQL** داخل معالج `Axum` (وإدراجه في `req.data(DataLoader::new(...))`) وليس في `Arc<AppState>`، مع سقف سعة صريح للكاش يرفض الامتلاء بخطأ سعة فوري بدل التخصيص المفتوح، وإلا تحوّل الكاش إلى ثغرة **Cross-Tenant Data Leak** أو استنزاف ذاكرة (`OOM`)!

---

## مصفوفة تحصين `GraphQL` الإنتاجية (Defense-in-Depth)

لأن العميل يكتب شكل الاستعلام بنفسه، يفشل تقييد المعدل التقليدي (عدد الطلبات في الثانية) وحده في حماية `GraphQL`؛ فطلب واحد خبيث قد يكافئ 10,000 استعلام SQL. يمرّ الاستعلام الإنتاجي بأربع بوابات متسلسلة قبل لمس قاعدة البيانات:

```text
POST /graphql (DefaultBodyLimit)
  ├─► 1. Static AST & Fragment Guard (مكدس عمل تكراري O(V+E) على الكومة):
  │      [Introspection Off (عدا __typename)] + [Depth <= 6] + [Aliases <= 10]
  │      + [Weighted Complexity <= 250] + [No Cycles / No Diamond Bombs]
  ├─► 2. Per-Request Context: DataLoader::new(...) جديد لكل طلب (لا Arc<AppState>!)
  ├─► 3. Field-Level Resolver Guard: #[graphql(guard = "ScopeGuard(...)")]
  └─► 4. Batched SQL Query: SELECT ... WHERE id IN ($1, $2, ...)  [1+1 بدل N+1]
```

طبّق الضوابط المعمارية الستة معًا:

1. **حدّ العمق (`limit_depth`) ومضاعف التعقيد (`limit_complexity`):** اضبط عمقًا أقصى (مثل `6`) وميزانية تكلفة تراعي مضاعفات القوائم (`orders(first: 100) { items(first: 50) }` = `100 × 50`).
2. **حدّ الأسماء المستعارة (`Alias Limit`) وتعطيل `HTTP Array Batching` غير المقيد:** افرض سقفًا صارمًا للأسماء المستعارة (مثل `≤ 10`) لمنع تجاوز `Rate Limiting` عبر طلب HTTP واحد.
3. **حراسة رسم المقاطع (`Fragments`) وحجم الاستعلام الخام:** امنع الدورات وتوسّع المقاطع الأسي، وقيّد عدد التوجيهات وحجم جسم الطلب عبر `DefaultBodyLimit`.
4. **الاستعلامات المثبَّتة (`Persisted Queries` / `APQ` و`Allowlisted Documents`):** في الأنظمة عالية الحساسية أو لتفعيل كاش `GET`/CDN، اقبل فقط بصمات `SHA-256` مسجّلة مسبقًا أثناء بناء العميل (**Trusted Documents**).
5. **التفويض على مستوى الحقل (`Field-Level Authorization`):** بوابة HTTP تتحقق من المصادقة (`401`) فقط؛ أما التفويض الدقيق (مثل `User.ssn` أو `Order.internalNotes`) فيُفرَض عبر **Guards داخل الـ Resolvers**.
6. **تعطيل `Introspection` و`GraphiQL` في الإنتاج:** فعّل `.disable_introspection()` ولا تركّب `GraphiQL` إلا خلف بوابة تطوير صريحة (`#[cfg(debug_assertions)]`)، مع إخفاء أخطاء قاعدة البيانات الداخلية.

### نقطتان دقيقتان في الحارس الساكن (وما يفوَّض إلى الدرس 6.5ج)

حجب كل حقل يبدأ بـ `__` أو إهمال قوائم القيم البدائية يترك أعطالًا وثغرات خفية في تصميم المخطط:

| القاعدة المعمارية | ما يُسمح به أو يُحسَب | ما يُرفض (ولماذا؟) |
| --- | --- | --- |
| **`__typename` مقابل `Introspection`** | يبقى **`__typename`** مسموحًا حتى عند تعطيل `Introspection` وفق **GraphQL Spec §4.1** لأن عملاء Apollo/Relay/urql يعتمدون عليه لتمييز أنواع `Union`/`Interface` وتطبيع الكاش. | يُرفض **`__schema`** و **`__type`** وسائر الحقول المحجوزة التي تبدأ بـ `__` لأنها تكشف المخطط الكامل للاستطلاع الهجومي. |
| **مضاعف قوائم القيم البدائية (`Leaf Scalar Lists`)** | للعقد الورقية بلا أبناء (مثل `tags(first: 1000)`) تُحتسَب التكلفة كـ **`cost × list_multiplier`**، بينما تحتفظ قوائم الكائنات المتداخلة بـ **`cost + children_cost × list_multiplier`**. | ضرب `children_cost` وحده يُنتج `0` عند غياب الأبناء، فيسمح للمهاجم بطلب قوائم نصية/رقمية ضخمة دون استهلاك ميزانية التعقيد. |

> **حدود الملكية الهجومية (`GraphQL DoS` وقنابل المقاطع):** للتشريح الهجومي الكامل لـ **`Acyclic Fragment Bombs`** (المخططات الماسية وتضخّمها الأسي)، واختبار سلاسل المقاطع الخطية بعمق مكدس `O(1)` على الكومة، وحجب تلميحات `Field Suggestions`، وهجمات `Batching`/`Aliasing`، راجع المرجع القياسي في [الدرس 6.5ج: هجمات التوجيه والخطافات وأمن `GraphQL`](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).

> **مختبر بداية عملي (`Starter Lab`):** طبّق التمرين 9 (`validate_selection_tree` و`validate_fragment_graph` و`detect_cyclic_fragments` و`require_field_scope` فوق `ActorContext`/`AuthIssuer` المختوم و`RequestBatchLoader`) في [`ex-05-web-db::graphql_guard`](../exercises/ex-05-web-db/src/graphql_guard.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db graphql_guard`.

---

## تمهيد ذاتي: تحويلات `From` وحدود الإغلاقات `FnMut` و `FnOnce`

تعتمد واجهات المستوى 5 ومختبره (`RequestBatchLoader`، `retry_idempotent`، `JwksCache`، `OidcAudience`، وبوابة `HardenedGateway`) على آليتَين قياسيتَين في Rust: سمة التحويل **`From<T>`** لتوحيد الأخطاء والأنواع تلقائيًا عبر معامل **`?`**، وحدود الإغلاقات (**`FnOnce`** مقابل **`FnMut`** مقابل **`Fn`**) للتحكم في عدد مرات استدعاء الدالة الممرَّرة وما إذا كانت تعدّل حالتها.

| السمة | كيف تستعير البيئة؟ | عدد مرات الاستدعاء | متى تختارها في المستوى 5؟ |
| --- | --- | --- | --- |
| **`FnOnce`** | تستهلك القيم الملتقطة بالملكية (`self`) | **مرة واحدة فقط** | دالة التحديث الأحادي `refresh` في `JwksCache::resolve_and_pin_alg` (مختبر `exercises/ex-05-web-db`) لأنها لا تُستدعى إلا مرة واحدة عند غياب `kid`. |
| **`FnMut`** | تستعير البيئة استعارةً حصريةً قابلةً للتعديل (`&mut self`) | **مرة أو أكثر** | `retry_idempotent` و `RequestBatchLoader` (مختبر `exercises/ex-05-web-db`) لأن الاستدعاء قد يتكرر مع تعديل عدّاد المحاولات أو حالة الاختبار. |
| **`Fn`** | تستعير البيئة استعارةً مشتركةً للقراءة فقط (`&self`) | **مرات متزامنة بلا تعديل** | دوال تصفية أو فحص نقية تُشارَك بين عدة خيوط دون تعديل حالة داخلية. |

- **قاعدة التسلسل الهرمي (`Fn: FnMut: FnOnce`):** كل إغلاق يطبّق `Fn` يطبّق تلقائيًا `FnMut` و `FnOnce`، وكل `FnMut` يطبّق `FnOnce`. لذلك اكتب **أضيق قيد يحتاجه المُستدعي** (`FnOnce` إذا كنت تستدعيه مرة واحدة، و `FnMut` إذا كنت تستدعيه في حلقة).
- **دور `From<T>` مع معامل `?`:** عند تنفيذ `impl From<InnerErr> for OuterErr` يولّد المترجم `Into<OuterErr>` تلقائيًا؛ فيحوّل معامل `?` الخطأ الداخلي إلى خطأ البوابة الموحّد دون كتابة `map_err` متكرر، كما يتيح بناء قيم متعددة الأشكال (مثل `OidcAudience::from("client-1")` في مختبر [`exercises/ex-05-web-db/src/pkce_oidc.rs`](../exercises/ex-05-web-db/src/pkce_oidc.rs) أو `Vec<String>`).

يُوضّح المثال القابل للتشغيل أدناه الفرق العملي بين `FnOnce` و `FnMut` ودمج `From` مع معامل `?`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum StoreErr { Busy }
#[derive(Debug, PartialEq, Eq)]
enum ApiErr { Store(StoreErr) }

impl From<StoreErr> for ApiErr {
    fn from(err: StoreErr) -> Self { Self::Store(err) }
}

// FnMut: تُستدعى في حلقة ويمكن للإغلاق تعديل عدّاد محلي
fn run_with_retry<F: FnMut() -> Result<&'static str, StoreErr>>(mut op: F) -> Result<&'static str, ApiErr> {
    for _ in 0..2 {
        match op() {
            Ok(val) => return Ok(val),
            Err(StoreErr::Busy) => continue,
        }
    }
    Ok(op()?) // معامل `?` يستدعي From<StoreErr> for ApiErr تلقائيًا
}

// FnOnce: تُستهلك مرة واحدة فقط (تسمح بنقل String مملوك إلى داخل الإغلاق)
fn run_once<F: FnOnce() -> String>(job: F) -> String { job() }

let mut attempts = 0usize;
let res = run_with_retry(|| {
    attempts += 1;
    if attempts < 2 { Err(StoreErr::Busy) } else { Ok("done") }
});
assert_eq!(res, Ok("done"));

let owned = String::from("fresh-jwks");
assert_eq!(run_once(move || owned), "fresh-jwks");
```

- اختر `FnOnce` للاستدعاء الأحادي (مثل `run_once` أعلاه، و`refresh` في `JwksCache` داخل مختبر `exercises/ex-05-web-db`) و `FnMut` للتكرار أو التجميع (مثل `run_with_retry` أعلاه، و`retry_idempotent` و`RequestBatchLoader` في المختبر).
- نفّذ `From<E>` بدل `Into<E>` لأن المكتبة القياسية توفر `Into` تلقائيًا، واستفد من `?` لتحويل أخطاء الطبقات بوضوح.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق `GraphQL` على `REST` في واجهات العملاء المتنوعة؟** لأنه يجمع عدة موارد مترابطة في رحلة شبكة واحدة بلا Over-fetching ويوفر مخططًا مقيّدًا بالأنواع لتوليد عملاء TypeScript/Swift/Kotlin بدقة.
- **أين يتوقف `GraphQL` ويصبح عبئًا؟** في نقل الملفات الثنائية الضخمة، وفي الخدمات الداخلية عالية الإنتاجية (حيث يتفوّق `gRPC`/Protobuf)، وفي APIs العامة القابلة للتخزين المؤقت الثقيل على حافة CDN (حيث يتفوّق `REST GET` + `ETag`).

## خطأ شائع

> **الخطأ:** الاكتفاء بفحص المصادقة في Middleware عند `/graphql` وترك الـ Resolvers بلا تفويض حقلي، أو ترك `Introspection` مفتوحًا بلا حدود عمق/تعقيد/أسماء مستعارة، أو مشاركة `DataLoader` واحد عبر جميع الطلبات.
> **التصحيح:** فعّل `.limit_depth(...)` و`.limit_complexity(...)` وحدّ الأسماء المستعارة و`.disable_introspection()`، أنشئ **`DataLoader` جديدًا لكل طلب**، وافرض التفويض داخل **كل Resolver حساس** (أو عبر `Guard` موحّد).

## توقّع النتيجة

في استعلام يجلب `10` طلبات (`orders`)، ولكل طلب يوجد حقل `customer` يُحلّ عبر Resolver منفصل؛ كم استعلام قاعدة بيانات يُنفَّذ **بدون `DataLoader`** مقابل **مع `DataLoader`** (بافتراض وجود 4 عملاء فريدين)؟

```rust
let orders = 10usize;
let without_dataloader = 1 + orders; // 1 لجلب الطلبات + N لجلب العميل لكل طلب
let with_dataloader = 1 + 1;         // 1 لجلب الطلبات + 1 استعلام دفعي WHERE id IN (...)
println!("without={without_dataloader} | with={with_dataloader}");
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`without=11 | with=2`**؛ بدون `DataLoader` تقع في مشكلة **`N+1`** (`1 + 10 = 11` استعلامًا)، بينما يجمع `DataLoader` معرّفات العملاء الأربعة الفريدين في **استعلام دفعي واحد** (`1 + 1 = 2` استعلام فقط).
</details>

## تحدي

اكتب دالة `plan_batch_fetch(keys: &[u64], max_batch: usize) -> Result<Vec<u64>, &'static str>` تمثّل مرحلة التجميع الدفعي قبل استعلام `WHERE id IN (...)` في `DataLoader`:

- **إزالة التكرار مع حفظ الترتيب:** أرجع المفاتيح الفريدة بترتيب ظهورها الأول دون تكرار أي معرّف.
- **سقف الدفعة (`max_batch`):** ارفض الدفعة فور تجاوز عدد المفاتيح الفريدة السقف المسموح (لحماية قاعدة البيانات من استعلام `IN (...)` ضخم)، وللتحليل الهجومي لقنابل المقاطع وتفويض الحقول راجع [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).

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
println!("DataLoader batch planner verified");
// DataLoader batch planner verified
```

</details>

---

- اختر **`GraphQL`** عندما تتعدد شاشات العملاء وتتشابك العلاقات، واحتفظ بـ **`REST`** للكاش العام و **`gRPC`** للتواصل الداخلي عالي الإنتاجية.
- أنشئ **`DataLoader`** جديدًا **لكل طلب** للقضاء على `N+1` دون تسريب بيانات بين المستأجرين.
- حصّن كل خادم `GraphQL` إنتاجي بستة ضوابط إلزامية: **سقف العمق، ميزانية التعقيد، حدّ الأسماء المستعارة، كشف المقاطع الدائرية، تفويض الحقول داخل الـ Resolvers، وتعطيل `Introspection`/`GraphiQL`** (مع تفضيل **Persisted/Allowlisted Queries** للأنظمة الحساسة).

**المصادر:** [GraphQL Specification](https://spec.graphql.org/)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql)، [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [Apollo Persisted Queries](https://www.apollographql.com/docs/apollo-server/performance/apq/) | **السابق:** [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **التالي:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **الدليل:** [دليل المستوى](./README.md)
