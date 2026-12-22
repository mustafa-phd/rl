# 5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)

يقدّم **`GraphQL`** نموذج **رسم بياني واحد مقيّد بالأنواع (Single Typed Graph)** فوق نقطة نهاية `HTTP` واحدة حيث يحدّد العميل الحقول المطلوبة بالضبط؛ وفي Rust يُبنى الإنتاجي منه عادةً بنهج **Code-First** عبر **`async-graphql`** فوق **`Axum`** مع **`DataLoader`** على نطاق الطلب للقضاء على مشكلة **`N+1`**، ومصفوفة تحصين إلزامية ضد هجمات طبقة الاستعلام (**حدود العمق والتعقيد والأسماء المستعارة والمقاطع الدائرية، الاستعلامات المثبَّتة `Persisted Queries`، التفويض على مستوى الحقل داخل الـ Resolver، وتعطيل `Introspection` و`GraphiQL` في الإنتاج**).

> **حدود الملكية والترابط المنهجي:** يركّز هذا الدرس (**5.1ج**) على **تصميم وبناء وتحصين** خوادم `GraphQL` في Rust ومقارنتها مع [5.1 REST/HTTP](01-web-apis-axum-hyper-reqwest.md) و[5.1ب gRPC/Protobuf](01b-grpc-tonic-and-tower-middleware.md). أما الاستغلال الهجومي المتقدم (Batching/Introspection Recon/SSRF/Race) من منظور الفريق الأحمر فمرجعه الأساسي في [6.5 هجمات البروتوكولات والذاكرة المخبأة والتزامن و`GraphQL`](../level-06-web-and-application-security/05-protocol-ssrf-cache-race-and-graphql.md).
>
> **الحزمة العملية المرافقة:** راجع وحدة [`src/graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs) ضمن [`examples/level-05-web-db`](../examples/level-05-web-db) (`validate_selection_tree` و`validate_fragment_graph` و`detect_cyclic_fragments` و`require_field_scope` و`RequestBatchLoader`) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db`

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

## مثال عملي: حل مشكلة `N+1` عبر `DataLoader` (تجميع دفعي + كاش على نطاق الطلب) مع حارس تعقيد وعمق

المثال التالي يعمل بـ `std` فقط ليُثبت آلية **`DataLoader`** (تحويل 5 استدعاءات مؤلفين مكررين إلى **استعلام دفعي واحد فقط**) مع فحص سقف العمق والأسماء المستعارة قبل التنفيذ:

```rust
use std::collections::{HashMap, HashSet};

// محاكاة DataLoader على نطاق طلب واحد (Request-Scoped): يجمع المفاتيح المفقودة ويُخزّنها مؤقتًا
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

fn check_query_budget(depth: usize, aliases: usize, complexity: usize) -> Result<(), &'static str> {
    if depth > 6 { return Err("depth limit exceeded"); }
    if aliases > 10 { return Err("alias limit exceeded"); }
    if complexity > 250 { return Err("complexity budget exceeded"); }
    Ok(())
}

fn main() {
    let db = HashMap::from([(1, "Nadia"), (2, "Tariq"), (3, "Salma")]);
    let mut loader = MiniDataLoader::new(db);

    // 5 منشورات تشير إلى مؤلفين مكررين: بدون DataLoader = 5 استعلامات (N+1)؛ معه = استعلام واحد!
    let res = loader.load_many(&[1, 2, 1, 3, 2]);
    assert_eq!(res, vec![Some("Nadia"), Some("Tariq"), Some("Nadia"), Some("Salma"), Some("Tariq")]);
    assert_eq!(loader.db_queries, 1);

    // جلب لاحق داخل نفس الطلب يُخدَم من الكاش بصفر استعلامات إضافية
    assert_eq!(loader.load_many(&[1, 3]), vec![Some("Nadia"), Some("Salma")]);
    assert_eq!(loader.db_queries, 1);

    assert_eq!(check_query_budget(4, 2, 40), Ok(()));
    assert_eq!(check_query_budget(9, 1, 40), Err("depth limit exceeded"));
    println!("GraphQL DataLoader & guard verified (db_queries={})", loader.db_queries);
}
```

### خادم `async-graphql` محصَّن فوق `Axum` في مشروع إنتاجي حقيقي

يعمل امتداد `AliasLimitExtension::parse_query` **قبل** مرحلة التحقق في `async-graphql`، لذا يعتمد على **التخزين المؤقت (`memoization`)** و**رفض الدورات صراحةً** و**ميزانية العقد الموسَّعة (`max_expanded_nodes`)** لاحتساب الأسماء المستعارة بدقة وإيقاف قنابل المقاطع بزمن خطي `O(V + E)`.

```rust
// [خارجي: يتطلب async-graphql = "7" (مع ميزة dataloader) و async-graphql-axum = "7" و async-trait و axum = "0.8" و tokio]
use async_graphql::{
    dataloader::{DataLoader, Loader},
    extensions::{Extension, ExtensionContext, ExtensionFactory, NextParseQuery},
    parser::types::{ExecutableDocument, Selection, SelectionSet},
    Context, EmptyMutation, EmptySubscription, Guard, InputObject, Object, Result, Schema,
    ServerError, ServerResult, SimpleObject, Variables,
};
use async_graphql_axum::{GraphQLRequest, GraphQLResponse};
use axum::{extract::State, http::HeaderMap, routing::post, Router};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

const MAX_ALIASES: usize = 10;
const MAX_EXPANDED_NODES: usize = 1_000;

// امتداد async-graphql لفرض حدّ الأسماء المستعارة وميزانية توسّع المقاطع بزمن خطي O(V + E) قبل التنفيذ
struct AliasLimit {
    max_aliases: usize,
    max_expanded_nodes: usize,
}

impl AliasLimit {
    fn new(max_aliases: usize, max_expanded_nodes: usize) -> Self {
        Self {
            max_aliases,
            max_expanded_nodes,
        }
    }
}

impl ExtensionFactory for AliasLimit {
    fn create(&self) -> Arc<dyn Extension> {
        Arc::new(AliasLimitExtension {
            max_aliases: self.max_aliases,
            max_expanded_nodes: self.max_expanded_nodes,
        })
    }
}

struct AliasLimitExtension {
    max_aliases: usize,
    max_expanded_nodes: usize,
}

#[derive(Clone, Copy, Default)]
struct SelectionStats {
    aliases: usize,
    expanded_nodes: usize,
}

fn check_limits(
    stats: SelectionStats,
    max_aliases: usize,
    max_expanded_nodes: usize,
) -> ServerResult<()> {
    if stats.expanded_nodes > max_expanded_nodes {
        return Err(ServerError::new(
            format!(
                "expanded selection count ({}) exceeds maximum allowed ({max_expanded_nodes})",
                stats.expanded_nodes
            ),
            None,
        ));
    }
    if stats.aliases > max_aliases {
        return Err(ServerError::new(
            format!(
                "alias count ({}) exceeds maximum allowed ({max_aliases})",
                stats.aliases
            ),
            None,
        ));
    }
    Ok(())
}

fn count_fragment<'a>(
    name: &'a str,
    doc: &'a ExecutableDocument,
    visiting: &mut HashSet<&'a str>,
    memo: &mut HashMap<&'a str, SelectionStats>,
    max_aliases: usize,
    max_expanded_nodes: usize,
) -> ServerResult<SelectionStats> {
    if let Some(&cached) = memo.get(name) {
        return Ok(cached);
    }
    if !visiting.insert(name) {
        return Err(ServerError::new(
            format!("cyclic fragment spread detected involving '{name}'"),
            None,
        ));
    }

    let mut stats = if let Some(frag) = doc.fragments.get(name) {
        count_selection_set(
            &frag.node.selection_set.node,
            doc,
            visiting,
            memo,
            max_aliases,
            max_expanded_nodes,
        )?
    } else {
        SelectionStats::default()
    };
    visiting.remove(name);

    stats.expanded_nodes = stats.expanded_nodes.saturating_add(1);
    check_limits(stats, max_aliases, max_expanded_nodes)?;
    memo.insert(name, stats);
    Ok(stats)
}

fn count_selection_set<'a>(
    selection_set: &'a SelectionSet,
    doc: &'a ExecutableDocument,
    visiting: &mut HashSet<&'a str>,
    memo: &mut HashMap<&'a str, SelectionStats>,
    max_aliases: usize,
    max_expanded_nodes: usize,
) -> ServerResult<SelectionStats> {
    let mut total = SelectionStats::default();
    for item in &selection_set.items {
        let item_stats = match &item.node {
            Selection::Field(field) => {
                let sub = count_selection_set(
                    &field.node.selection_set.node,
                    doc,
                    visiting,
                    memo,
                    max_aliases,
                    max_expanded_nodes,
                )?;
                SelectionStats {
                    aliases: sub
                        .aliases
                        .saturating_add(usize::from(field.node.alias.is_some())),
                    expanded_nodes: sub.expanded_nodes.saturating_add(1),
                }
            }
            Selection::InlineFragment(inline) => {
                let sub = count_selection_set(
                    &inline.node.selection_set.node,
                    doc,
                    visiting,
                    memo,
                    max_aliases,
                    max_expanded_nodes,
                )?;
                SelectionStats {
                    aliases: sub.aliases,
                    expanded_nodes: sub.expanded_nodes.saturating_add(1),
                }
            }
            Selection::FragmentSpread(spread) => count_fragment(
                spread.node.fragment_name.node.as_str(),
                doc,
                visiting,
                memo,
                max_aliases,
                max_expanded_nodes,
            )?,
        };
        total.aliases = total.aliases.saturating_add(item_stats.aliases);
        total.expanded_nodes = total.expanded_nodes.saturating_add(item_stats.expanded_nodes);
        check_limits(total, max_aliases, max_expanded_nodes)?;
    }
    Ok(total)
}

#[async_trait::async_trait]
impl Extension for AliasLimitExtension {
    async fn parse_query(
        &self,
        ctx: &ExtensionContext<'_>,
        query: &str,
        variables: &Variables,
        next: NextParseQuery<'_>,
    ) -> ServerResult<ExecutableDocument> {
        let doc = next.run(ctx, query, variables).await?;
        let mut total = SelectionStats::default();
        let mut visiting = HashSet::new();
        let mut memo = HashMap::new();
        for (_, op) in doc.operations.iter() {
            let op_stats = count_selection_set(
                &op.node.selection_set.node,
                &doc,
                &mut visiting,
                &mut memo,
                self.max_aliases,
                self.max_expanded_nodes,
            )?;
            total.aliases = total.aliases.saturating_add(op_stats.aliases);
            total.expanded_nodes = total.expanded_nodes.saturating_add(op_stats.expanded_nodes);
            check_limits(total, self.max_aliases, self.max_expanded_nodes)?;
        }
        for (name, _) in &doc.fragments {
            count_fragment(
                name.as_str(),
                &doc,
                &mut visiting,
                &mut memo,
                self.max_aliases,
                self.max_expanded_nodes,
            )?;
        }
        Ok(doc)
    }
}

#[derive(SimpleObject)]
struct OrderDto { id: u64, total_cents: u64 }

#[derive(InputObject)]
struct CreateOrderInput { sku: String, qty: u32 }

struct CallerScopes(Vec<String>);

// حارس تفويض على مستوى الحقل داخل الـ Resolver (لا نكتفي ببوابة HTTP!)
struct ScopeGuard(&'static str);
impl Guard for ScopeGuard {
    async fn check(&self, ctx: &Context<'_>) -> Result<()> {
        let scopes = ctx.data_opt::<CallerScopes>().ok_or("unauthorized")?;
        if scopes.0.iter().any(|s| s == self.0) { Ok(()) } else { Err("forbidden".into()) }
    }
}

struct AuthorLoader;
impl Loader<u64> for AuthorLoader {
    type Value = String;
    type Error = Arc<String>;
    async fn load(&self, keys: &[u64]) -> std::result::Result<HashMap<u64, Self::Value>, Self::Error> {
        Ok(keys.iter().map(|&id| (id, format!("author-{id}"))).collect())
    }
}

struct QueryRoot;
#[Object]
impl QueryRoot {
    #[graphql(guard = "ScopeGuard(\"billing:read\")", complexity = 5)]
    async fn order(&self, ctx: &Context<'_>, id: u64) -> Result<Option<OrderDto>> {
        let _loader = ctx.data::<DataLoader<AuthorLoader>>()?;
        Ok(Some(OrderDto { id, total_cents: 4200 }))
    }
}

type AppSchema = Schema<QueryRoot, EmptyMutation, EmptySubscription>;

fn build_hardened_schema() -> AppSchema {
    Schema::build(QueryRoot, EmptyMutation, EmptySubscription)
        .limit_depth(6)                         // منع الاستعلامات المتداخلة العميقة
        .limit_complexity(250)                  // ميزانية تكلفة قصوى لكل استعلام
        .limit_recursive_depth(2)               // تقييد الاستدعاءات المتكررة للمقاطع
        .extension(AliasLimit::new(MAX_ALIASES, MAX_EXPANDED_NODES)) // فرض سقف الأسماء المستعارة وميزانية توسّع المقاطع بزمن O(V + E)
        .disable_introspection()                // تعطيل __schema/__type في الإنتاج مع إبقاء __typename متاحًا
        .finish()
}

// معالج Axum يُنشئ DataLoader جديدًا وصلاحيات المستدعي لكل طلب على حدة (لا مشاركة عبر Arc<AppState>!)
async fn graphql_handler(
    State(schema): State<AppSchema>,
    headers: HeaderMap,
    req: GraphQLRequest,
) -> GraphQLResponse {
    // في الإنتاج تُستخرَج الصلاحيات من JWT/جلسة موثَّقة عبر مستخرج FromRequestParts
    let scopes = headers
        .get("x-verified-scopes")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(String::from).collect())
        .unwrap_or_default();

    let req = req
        .into_inner()
        .data(DataLoader::new(AuthorLoader, tokio::spawn)) // يطابق ctx.data::<DataLoader<AuthorLoader>>()?
        .data(CallerScopes(scopes));                       // يطابق ctx.data_opt::<CallerScopes>()

    schema.execute(req).await.into()
}

fn graphql_router(schema: AppSchema) -> Router {
    Router::new()
        .route("/graphql", post(graphql_handler))
        .with_state(schema)
}
```

**لماذا تنتمي هذه الضوابط الثلاثة إلى `parse_query`؟**
- **التخزين المؤقت (`HashMap<&str, SelectionStats>`):** اجتياز المقاطع بالتراجع دون تخزين مؤقت يسمح لمخطط ماسي بلا أسماء مستعارة (`F1 -> [F2, F2]` حتى `F30`) بإطلاق `2^N` استدعاءً متداخلًا قبل وصول الطلب إلى حدود العمق والتعقيد؛ التخزين المؤقت يقيّم كل مقطع مرةً واحدةً فقط بزمن خطي `O(V + E)`.
- **رفض الدورات صراحةً (`visiting`):** عند اكتشاف حلقة (`A -> B -> A`) يُرجع الامتداد `ServerError` فورًا بدل تخطي الانتشار بصمت.
- **ميزانية العقد الموسَّعة (`max_expanded_nodes`) والجمع المُشبَع (`saturating_add`):** توقف التضخم الأسي في الاستعلامات الماسية ذات صفر أسماء مستعارة، وتمنع تجاوز سعة `usize` على المخططات العميقة، بمطابقة منطق `validate_fragment_graph` في `graphql_guard.rs`.

### خطأ قريب (Near-Miss): مشاركة كاش `DataLoader` واحد عبر مستخدمين مختلفين (تسريب بيانات عبر الجلسات!)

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
fn main() {
    let mut shared = GlobalUnsafeCache { map: HashMap::new() };
    let _ = fetch_for_user(&mut shared, "tenant-a", 10);
    assert_eq!(fetch_for_user(&mut shared, "tenant-b", 10), "denied", "cross-tenant cache leak!");
}
```

**لماذا يفشل؟** يجب إنشاء مثيل **`DataLoader` جديد لكل طلب HTTP/GraphQL** داخل معالج `Axum` (وإدراجه في `req.data(DataLoader::new(...))`) وليس في حالة التطبيق المشتركة `Arc<AppState>`، وإلا تحوّل كاش التجميع إلى ثغرة **Cross-Tenant Data Leak** وتسريب ذاكرة غير محدود!

---

## مصفوفة تحصين `GraphQL` الإنتاجية (Defense-in-Depth)

لأن العميل يكتب شكل الاستعلام بنفسه، يفشل تقييد المعدل التقليدي (عدد الطلبات في الثانية) وحده في حماية `GraphQL`؛ فطلب واحد خبيث قد يكافئ 10,000 استعلام SQL. طبّق الطبقات الست معًا:

1. **حدّ العمق (`limit_depth`) ومضاعف التعقيد (`limit_complexity`):** اضبط عمقًا أقصى (مثل `6`) وميزانية تكلفة تراعي مضاعفات القوائم (`orders(first: 100) { items(first: 50) }` = `100 × 50`).
2. **حدّ الأسماء المستعارة (`Alias Limit`) ومنع هجوم الدفعات (`Aliasing / Batching DoS`):** المهاجم قد يرسل 500 استدعاء `a1: login(...) a2: login(...)` في طلب HTTP واحد لتجاوز Rate Limiting؛ فرض سقف صارم للأسماء المستعارة (مثل `≤ 10`) وتعطيل `HTTP Array Batching` غير المقيد يغلق هذه الثغرة.
3. **منع المقاطع الدائرية (`Cyclic Fragments`) وتكرار التوجيهات (`Directive Overloading`):** تحقّق من خلو رسم انتشار المقاطع (`...FragA → ...FragB → ...FragA`) من الدورات، وقيّد عدد التوجيهات وحجم الاستعلام الخام عبر `DefaultBodyLimit`.
4. **الاستعلامات المثبَّتة (`Persisted Queries` / `APQ` و`Allowlisted Documents`):** في الأنظمة عالية الحساسية أو لتفعيل كاش `GET`/CDN، لا تقبل استعلامات نصية حرة في الإنتاج؛ بل اسمح فقط بمعرّفات بصمات `SHA-256` مسجّلة مسبقًا أثناء بناء العميل (**Trusted Documents / Allowlist**).
5. **التفويض على مستوى الحقل (`Field-Level Authorization`):** بوابة HTTP تتحقق من المصادقة (`401`) فقط؛ أما التفويض الدقيق (مثل حقل `User.ssn` أو `Order.internalNotes`) فيجب فرضه عبر **Guards داخل الـ Resolvers** لأن العميل قد يصل للكائن نفسه من عدة مسارات مختلفة في الرسم البياني!
6. **تعطيل `Introspection` و`GraphiQL` في الإنتاج:** فعّل `.disable_introspection()` ولا تركّب مسار واجهة `GraphiQL` إلا خلف بوابة بيئة التطوير (`#[cfg(debug_assertions)]` أو علم بيئة صريح)، مع إخفاء رسائل أخطاء قاعدة البيانات الداخلية.

### ثلاث ثغرات دقيقة في الحارس الساكن (وما يغلقها في `graphql_guard.rs`)

حجب كل حقل يبدأ بـ `__` أو الاعتماد على كشف الدورات وحده يترك أعطالًا وثغرات DoS خفية؛ القاعدة العملية تفصل بين كل حالة بوضوح:

| القاعدة | ما يُسمح به أو يُحسَب | ما يُرفض (ولماذا؟) |
| --- | --- | --- |
| **`__typename` مقابل `Introspection`** | يبقى **`__typename`** مسموحًا حتى عند تعطيل `Introspection` وفق **GraphQL Spec §4.1** لأن عملاء Apollo/Relay/urql يعتمدون عليه لتمييز أنواع `Union`/`Interface` وتطبيع الكاش. | يُرفض **`__schema`** و **`__type`** وسائر الحقول المحجوزة التي تبدأ بـ `__` لأنها تكشف المخطط الكامل للاستطلاع الهجومي. |
| **مضاعف قوائم القيم البدائية (`Leaf Scalar Lists`)** | للعقد الورقية بلا أبناء (مثل `tags(first: 1000)`) تُحتسَب التكلفة كـ **`cost × list_multiplier`**، بينما تحتفظ قوائم الكائنات المتداخلة بـ **`cost + children_cost × list_multiplier`**. | ضرب `children_cost` وحده يُنتج `0` عند غياب الأبناء، فيسمح للمهاجم بطلب قوائم نصية/رقمية ضخمة دون استهلاك ميزانية التعقيد. |
| **قنابل المقاطع الماسية اللا دائرية (`Acyclic Fragment Bombs`)** | فحص الدورات (`CyclicFragment`) يوقف الحلقات (`A -> B -> A`)، بينما يوقف **`validate_fragment_graph`** التوسع الأسي بحساب عدد العقد الموسَّعة عبر **التخزين المؤقت (`memoization`) والجمع المُشبَع (`saturating_add`)** بزمن خطي `O(V + E)`. | فحص الدورات وحده يمرّر مخططًا ماسيًا بلا دورات (`F1 -> [F2, F2]` حتى `F20 -> [F21, F21]`) يتضخم إلى **`2^21 - 1` عقدة** ويستنزف المعالج والذاكرة قبل التنفيذ. |

> **مختبر بداية عملي (`Starter Lab`):** طبّق التمرين 9 (`validate_selection_tree` و`detect_cyclic_fragments` و`require_field_scope` و`RequestBatchLoader`) في [`ex-05-web-db::graphql_guard`](../exercises/ex-05-web-db/src/graphql_guard.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db graphql_guard`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق `GraphQL` على `REST` في واجهات العملاء المتنوعة؟** لأنه يجمع عدة موارد مترابطة في رحلة شبكة واحدة بلا Over-fetching ويوفر مخططًا مقيّدًا بالأنواع لتوليد عملاء TypeScript/Swift/Kotlin بدقة.
- **أين يتوقف `GraphQL` ويصبح عبئًا؟** في نقل الملفات الثنائية الضخمة، وفي الخدمات الداخلية عالية الإنتاجية (حيث يتفوّق `gRPC`/Protobuf)، وفي APIs العامة القابلة للتخزين المؤقت الثقيل على حافة CDN (حيث يتفوّق `REST GET` + `ETag`).

## خطأ شائع

> **الخطأ:** الاكتفاء بفحص المصادقة في Middleware عند `/graphql` وترك الـ Resolvers بلا تفويض حقلي، أو ترك `Introspection` مفتوحًا بلا حدود عمق/تعقيد/أسماء مستعارة، أو مشاركة `DataLoader` واحد عبر جميع الطلبات.
> **التصحيح:** فعّل `.limit_depth(...)` و`.limit_complexity(...)` وحدّ الأسماء المستعارة و`.disable_introspection()`، أنشئ **`DataLoader` جديدًا لكل طلب**، وافرض التفويض داخل **كل Resolver حساس** (أو عبر `Guard` موحّد).

## توقّع النتيجة

في استعلام يجلب `10` طلبات (`orders`)، ولكل طلب يوجد حقل `customer` يُحلّ عبر Resolver منفصل؛ كم استعلام قاعدة بيانات يُنفَّذ **بدون `DataLoader`** مقابل **مع `DataLoader`** (بافتراض وجود 4 عملاء فريدين)؟

```rust
fn main() {
    let orders = 10usize;
    let without_dataloader = 1 + orders; // 1 لجلب الطلبات + N لجلب العميل لكل طلب
    let with_dataloader = 1 + 1;         // 1 لجلب الطلبات + 1 استعلام دفعي WHERE id IN (...)
    println!("without={without_dataloader} | with={with_dataloader}");
}
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`without=11 | with=2`**؛ بدون `DataLoader` تقع في مشكلة **`N+1`** (`1 + 10 = 11` استعلامًا)، بينما يجمع `DataLoader` معرّفات العملاء الأربعة الفريدين في **استعلام دفعي واحد** (`1 + 1 = 2` استعلام فقط).
</details>

## تحدي

اكتب دالة `has_fragment_cycle(edges: &[(&str, &str)]) -> bool` تفحص مخطط انتشار مقاطع GraphQL (`FragA -> FragB`) وتُرجع `true` إذا وُجدت دورة (مثل `A -> B -> A`) و`false` إن كان المخطط لا دائريًا، واختبر الحالتين في `main`.

<details><summary>الحل المقترح</summary>

```rust
use std::collections::{HashMap, HashSet};

fn has_fragment_cycle(edges: &[(&str, &str)]) -> bool {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for &(from, to) in edges {
        adj.entry(from).or_default().push(to);
        adj.entry(to).or_default();
    }
    let (mut visiting, mut visited) = (HashSet::new(), HashSet::new());

    fn dfs<'a>(
        u: &'a str,
        adj: &HashMap<&'a str, Vec<&'a str>>,
        visiting: &mut HashSet<&'a str>,
        visited: &mut HashSet<&'a str>,
    ) -> bool {
        if visited.contains(u) { return false; }
        if !visiting.insert(u) { return true; }
        if let Some(nexts) = adj.get(u) {
            for &v in nexts {
                if dfs(v, adj, visiting, visited) { return true; }
            }
        }
        visiting.remove(u);
        visited.insert(u);
        false
    }

    adj.keys().any(|&k| dfs(k, &adj, &mut visiting, &mut visited))
}

fn main() {
    assert!(has_fragment_cycle(&[("FragA", "FragB"), ("FragB", "FragA")]));
    assert!(!has_fragment_cycle(&[("UserFields", "AuditFields")]));
    println!("fragment cycle guard ok");
}
```

</details>

---

- اختر **`GraphQL`** عندما تتعدد شاشات العملاء وتتشابك العلاقات، واحتفظ بـ **`REST`** للكاش العام و **`gRPC`** للتواصل الداخلي عالي الإنتاجية.
- أنشئ **`DataLoader`** جديدًا **لكل طلب** للقضاء على `N+1` دون تسريب بيانات بين المستأجرين.
- حصّن كل خادم `GraphQL` إنتاجي بستة ضوابط إلزامية: **سقف العمق، ميزانية التعقيد، حدّ الأسماء المستعارة، كشف المقاطع الدائرية، تفويض الحقول داخل الـ Resolvers، وتعطيل `Introspection`/`GraphiQL`** (مع تفضيل **Persisted/Allowlisted Queries** للأنظمة الحساسة).

**المصادر:** [GraphQL Specification](https://spec.graphql.org/), [`docs.rs/async-graphql`](https://docs.rs/async-graphql), [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html), [Apollo Persisted Queries](https://www.apollographql.com/docs/apollo-server/performance/apq/) | **السابق:** [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **التالي:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md)
