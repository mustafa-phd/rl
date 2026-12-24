# 5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)

يقدّم **`GraphQL`** نموذج **رسم بياني واحد مقيّد بالأنواع (Single Typed Graph)** فوق نقطة نهاية `HTTP` واحدة حيث يحدّد العميل الحقول المطلوبة بالضبط؛ وفي Rust يُبنى الإنتاجي منه عادةً بنهج **Code-First** عبر **`async-graphql`** فوق **`Axum`** مع **`DataLoader`** على نطاق الطلب للقضاء على مشكلة **`N+1`**.

يتطلب الإنتاج مصفوفة تحصين إلزامية ضد هجمات طبقة الاستعلام: **حدود العمق والتعقيد والأسماء المستعارة والمقاطع الدائرية، الاستعلامات المثبَّتة `Persisted Queries`، التفويض على مستوى الحقل داخل الـ Resolver، وتعطيل `Introspection` و `GraphiQL` في الإنتاج**.

> **حدود الملكية والترابط المنهجي:** يركّز هذا الدرس (**5.1ج**) على **تصميم وبناء وتحصين** خوادم `GraphQL` في Rust ومقارنتها مع [5.1 REST/HTTP](01-web-apis-axum-hyper-reqwest.md) و[5.1ب gRPC/Protobuf](01b-grpc-tonic-and-tower-middleware.md).

- **الاستغلال الهجومي المتقدم (Batching/Introspection Recon/Fragment Bombs/Race):** راجع [6.5ج هجمات التوجيه والخطافات وأمن `GraphQL`](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).
- **الحزمة العملية المرافقة:** يعيد [`src/graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs) تصدير [`graphql-guard-primitives`](../examples/graphql-guard-primitives/) (`SelectionNode<'a>` بـ `Cow<'a, str>`، و`validate_selection_tree`، و`validate_fragment_graph`، و`AuthIssuer`/`ActorContext` المختوم مع `require_field_scope`) و`RequestBatchLoader` عبر `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db`.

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

## 1) حارس ميزانية الاستعلام (`check_query_budget`) قبل التنفيذ

لأن العميل يتحكّم في شكل استعلام `GraphQL`، قد يرسل شجرة متداخلة بعمق مفرط أو عشرات الأسماء المستعارة (`Aliases`) لاستنزاف المعالج. لذلك نرفض الاستعلام مبكرًا بمجرد تجاوزه سقوف العمق أو الأسماء المستعارة أو التعقيد الكلي:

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

### خادم `async-graphql` محصَّن فوق `Axum` في مشروع إنتاجي حقيقي

**نقطة فحص ذهنية قبل الانتقال إلى امتداد `async-graphql`:**
- **لماذا `DataLoader` على نطاق الطلب فقط؟** التخزين المؤقت داخل `MiniDataLoader` يمنع `N+1`، لكن مشاركته عبر الطلبات تفتح تسريب بيانات بين المستأجرين لأن الكاش يحتفظ بقيم غير مرتبطة بهوية المستخدم الجديد.
- **لماذا يُمنع الاستدعاء العودي داخل `parse_query`؟** يعمل `AliasLimitExtension::parse_query` **قبل** `.limit_depth(6)` في `async-graphql`؛ لذا فإن استعلامًا خطيًا عميقًا قد يستنزف مكدس خيط `Tokio` (`2 MiB` افتراضيًا) ويُسقط الخادم بهجوم **Stack-Overflow DoS** قبل وصوله لقواعد التحقق.
- **البديل الجذري (`O(V + E)` على الكومة):** اجتياز تكراري على مكدس عمل صريح (`Vec<EvalFrame>`) يفرض `max_depth` و`max_aliases` ورفض الدورات (`visiting`) و`max_expanded_nodes` مع `memoization` — وتجد النسخة الكاملة المختبرة في [`examples/level-05-web-db/src/graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs).

#### 1) مصنع الامتداد `AliasLimit` وإطارات التقييم التكراري على الكومة (`EvalFrame`)

```rust
// [خارجي: يتطلب async-graphql = "7" و async-trait]
use async_graphql::{
    extensions::{Extension, ExtensionFactory},
    parser::types::{Selection, SelectionSet},
    ServerError, ServerResult,
};
use std::sync::Arc;

const MAX_DEPTH: usize = 6;
const MAX_ALIASES: usize = 10;
const MAX_EXPANDED_NODES: usize = 1_000;

#[derive(Clone, Copy)]
struct QueryLimits { max_depth: usize, max_aliases: usize, max_expanded_nodes: usize }

// امتداد async-graphql لفرض حدود العمق والأسماء المستعارة وتوسّع المقاطع تكراريًا على الكومة بزمن O(V + E)
struct AliasLimit { limits: QueryLimits }
impl AliasLimit {
    fn new(max_depth: usize, max_aliases: usize, max_expanded_nodes: usize) -> Self {
        Self { limits: QueryLimits { max_depth, max_aliases, max_expanded_nodes } }
    }
}
impl ExtensionFactory for AliasLimit {
    fn create(&self) -> Arc<dyn Extension> { Arc::new(AliasLimitExtension { limits: self.limits }) }
}

struct AliasLimitExtension { limits: QueryLimits }

#[derive(Clone, Copy, Default)]
struct SelectionStats { aliases: usize, expanded_nodes: usize, max_depth: usize }

enum EvalFrame<'a> {
    EnterSelectionSet { set: &'a SelectionSet, depth: usize, add_alias: bool, add_node: bool, is_field: bool },
    ExitSelectionSet { item_count: usize, add_alias: bool, add_node: bool, is_field: bool },
    EnterFragment { name: &'a str, caller_depth: usize },
    ExitFragment { name: &'a str, caller_depth: usize, has_body: bool },
}

fn depth_error(depth: usize, max_depth: usize) -> ServerError {
    ServerError::new(format!("query depth ({depth}) exceeds maximum allowed ({max_depth})"), None)
}

fn check_limits(stats: SelectionStats, limits: QueryLimits) -> ServerResult<()> {
    if stats.max_depth > limits.max_depth {
        return Err(depth_error(stats.max_depth, limits.max_depth));
    }
    if stats.expanded_nodes > limits.max_expanded_nodes {
        return Err(ServerError::new(
            format!("expanded selection count ({}) exceeds maximum allowed ({})", stats.expanded_nodes, limits.max_expanded_nodes),
            None,
        ));
    }
    if stats.aliases > limits.max_aliases {
        return Err(ServerError::new(
            format!("alias count ({}) exceeds maximum allowed ({})", stats.aliases, limits.max_aliases),
            None,
        ));
    }
    Ok(())
}
```

#### 2) اجتياز AST والمقاطع تكراريًا بالتخزين المؤقت (`O(V + E)` بلا استدعاء عودي)

**كيف يترجم `EvalFrame` شجرة الاختيارات دون مكدس الخيط؟**
- **فصل الدخول والخروج (`Enter*` / `Exit*`):** يدفع `EnterSelectionSet` إطار `ExitSelectionSet` أولًا ثم يدفع الأبناء بعكس الترتيب (`iter().rev()`) كي يجمع `ExitSelectionSet` إحصاءات الأبناء من مكدس `results` بنفس ترتيبها الأصلي.
- **الجمع المشبَع (`saturating_add`) وفحص مبكر:** يُفحص `check_limits` بعد دمج كل ابن، فتُرفض قنابل الأسماء المستعارة أو العقد الموسَّعة قبل إكمال بقية الشجرة ودون خطر فيضان `usize`.
- **نطاق الاستيراد المشترك:** تشارك المقاطع (1) و(2) و(3) أنواع `Selection` و`SelectionSet` و`ExecutableDocument`، ويطابق هذا المحرك الدالة `validate_fragment_graph` في [`examples/level-05-web-db/src/graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs).

```rust
// [خارجي: يتطلب async-graphql = "7"]
// اجتياز تكراري خالص على مكدس عمل في الكومة (صفر استدعاءات عودية -> عمق مكدس خيط ثابت O(1))
fn evaluate_iterative<'a>(
    root: EvalFrame<'a>,
    doc: &'a ExecutableDocument,
    visiting: &mut HashSet<&'a str>,
    memo: &mut HashMap<&'a str, SelectionStats>,
    limits: QueryLimits,
) -> ServerResult<SelectionStats> {
    let (mut stack, mut results) = (vec![root], Vec::<SelectionStats>::new());

    while let Some(frame) = stack.pop() {
        match frame {
            EvalFrame::EnterSelectionSet { set, depth, add_alias, add_node, is_field } => {
                if depth > limits.max_depth { return Err(depth_error(depth, limits.max_depth)); }
                stack.push(EvalFrame::ExitSelectionSet { item_count: set.items.len(), add_alias, add_node, is_field });
                for item in set.items.iter().rev() {
                    match &item.node {
                        Selection::Field(field) => {
                            let next_depth = depth.saturating_add(1);
                            if next_depth > limits.max_depth { return Err(depth_error(next_depth, limits.max_depth)); }
                            stack.push(EvalFrame::EnterSelectionSet {
                                set: &field.node.selection_set.node, depth: next_depth,
                                add_alias: field.node.alias.is_some(), add_node: true, is_field: true,
                            });
                        }
                        Selection::InlineFragment(inline) => stack.push(EvalFrame::EnterSelectionSet {
                            set: &inline.node.selection_set.node, depth, add_alias: false, add_node: true, is_field: false,
                        }),
                        Selection::FragmentSpread(spread) => stack.push(EvalFrame::EnterFragment {
                            name: spread.node.fragment_name.node.as_str(), caller_depth: depth,
                        }),
                    }
                }
            }
            EvalFrame::ExitSelectionSet { item_count, add_alias, add_node, is_field } => {
                let mut stats = SelectionStats::default();
                for _ in 0..item_count {
                    let child = results.pop().unwrap_or_default();
                    stats.aliases = stats.aliases.saturating_add(child.aliases);
                    stats.expanded_nodes = stats.expanded_nodes.saturating_add(child.expanded_nodes);
                    stats.max_depth = stats.max_depth.max(child.max_depth);
                    check_limits(stats, limits)?;
                }
                if add_alias { stats.aliases = stats.aliases.saturating_add(1); }
                if add_node { stats.expanded_nodes = stats.expanded_nodes.saturating_add(1); }
                if is_field { stats.max_depth = stats.max_depth.saturating_add(1); }
                check_limits(stats, limits)?;
                results.push(stats);
            }
            EvalFrame::EnterFragment { name, caller_depth } => {
                if let Some(&cached) = memo.get(name) {
                    let total_depth = caller_depth.saturating_add(cached.max_depth);
                    if total_depth > limits.max_depth { return Err(depth_error(total_depth, limits.max_depth)); }
                    results.push(cached);
                    continue;
                }
                if !visiting.insert(name) {
                    return Err(ServerError::new(format!("cyclic fragment spread detected involving '{name}'"), None));
                }
                if let Some(frag) = doc.fragments.get(name) {
                    stack.push(EvalFrame::ExitFragment { name, caller_depth, has_body: true });
                    stack.push(EvalFrame::EnterSelectionSet {
                        set: &frag.node.selection_set.node, depth: caller_depth,
                        add_alias: false, add_node: false, is_field: false,
                    });
                } else {
                    stack.push(EvalFrame::ExitFragment { name, caller_depth, has_body: false });
                }
            }
            EvalFrame::ExitFragment { name, caller_depth, has_body } => {
                visiting.remove(name);
                let mut stats = if has_body { results.pop().unwrap_or_default() } else { SelectionStats::default() };
                stats.expanded_nodes = stats.expanded_nodes.saturating_add(1);
                check_limits(stats, limits)?;
                let total_depth = caller_depth.saturating_add(stats.max_depth);
                if total_depth > limits.max_depth { return Err(depth_error(total_depth, limits.max_depth)); }
                memo.insert(name, stats);
                results.push(stats);
            }
        }
    }
    Ok(results.pop().unwrap_or_default())
}
```

#### 3) ربط `parse_query` وتجميع `DataLoader` على نطاق الطلب

**ثوابت السلامة في `evaluate_iterative` قبل ربطها بـ `Extension`:**
- **كشف الدورات (`visiting`):** إدراج اسم المقطع عند `EnterFragment` وإزالته عند `ExitFragment` يكشف أي حلقة (`A -> B -> A`) فورًا ويعيد `ServerError`.
- **كبح القنبلة الماسية (`memo`):** حفظ `SelectionStats` لكل مقطع يحوّل التوسع الأسي `2^N` إلى زمن خطي `O(V + E)`، مع ضرورة إعادة فحص `caller_depth + cached.max_depth <= max_depth` عند كل استدعاء مخبّأ.
- **ربط التنفيذ بالطلب:** الخطوة التالية تربط هذا المحقّق بكل عملية ومقطع داخل `parse_query` وتعرّف `AuthorLoader` لتجميع مفاتيح المؤلفين في استعلام دفعي واحد.

```rust
// [خارجي: يتطلب async-graphql = "7" (مع ميزة dataloader) و async-trait]
use async_graphql::{
    dataloader::Loader,
    extensions::{Extension, ExtensionContext, NextParseQuery},
    parser::types::ExecutableDocument,
    ServerResult, Variables,
};
use std::{collections::{HashMap, HashSet}, sync::Arc};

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
        let (mut total, mut visiting, mut memo) = (SelectionStats::default(), HashSet::new(), HashMap::new());
        for (_, op) in doc.operations.iter() {
            let op_stats = evaluate_iterative(
                EvalFrame::EnterSelectionSet {
                    set: &op.node.selection_set.node, depth: 0,
                    add_alias: false, add_node: false, is_field: false,
                },
                &doc, &mut visiting, &mut memo, self.limits,
            )?;
            total.aliases = total.aliases.saturating_add(op_stats.aliases);
            total.expanded_nodes = total.expanded_nodes.saturating_add(op_stats.expanded_nodes);
            total.max_depth = total.max_depth.max(op_stats.max_depth);
            check_limits(total, self.limits)?;
        }
        for (name, _) in &doc.fragments {
            evaluate_iterative(
                EvalFrame::EnterFragment { name: name.as_str(), caller_depth: 0 },
                &doc, &mut visiting, &mut memo, self.limits,
            )?;
        }
        Ok(doc)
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
```

#### 4) حارس التفويض الحقلي (`Guard`) وبناء المخطط وموجّه `Axum`

**لماذا لا يكفي فحص `parse_query` وحده لحماية المخطط؟**
- **فحص المقاطع غير المستدعاة:** حلقة `for (name, _) in &doc.fragments` تفحص حتى المقاطع المعرَّفة غير المرتبطة بالعملية الحالية، لمنع تمرير حلقات دائرية خامدة تتجاوز التحقق.
- **التفويض داخل الـ `Resolver` (`ScopeGuard`):** لأن كل استعلامات `GraphQL` تصل عبر نقطة `POST /graphql` واحدة، لا تستطيع بوابة HTTP التمييز بين حقل عام وحقل `order` الحساس؛ لذا يجب وضع `#[graphql(guard = "...")]` مباشرةً على الحقل.
- **عزل `DataLoader` لكل طلب:** إنشاء `DataLoader::new(AuthorLoader, tokio::spawn)` داخل `graphql_handler` يمنع مشاركة الكاش عبر `Arc<AppState>` بين مستأجرين مختلفين.

```rust
// [خارجي: يتطلب async-graphql = "7" و async-graphql-axum = "7" و axum = "0.8" و tokio]
use async_graphql::{
    dataloader::DataLoader, Context, EmptyMutation, EmptySubscription, Guard,
    InputObject, Object, Result, Schema, SimpleObject,
};
use async_graphql_axum::{GraphQLRequest, GraphQLResponse};
use axum::{extract::State, http::HeaderMap, routing::post, Router};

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
        .limit_depth(MAX_DEPTH)                 // منع الاستعلامات المتداخلة العميقة
        .limit_complexity(250)                  // ميزانية تكلفة قصوى لكل استعلام
        .limit_recursive_depth(2)               // تقييد الاستدعاءات المتكررة للمقاطع
        .extension(AliasLimit::new(MAX_DEPTH, MAX_ALIASES, MAX_EXPANDED_NODES))
        .disable_introspection()                // تعطيل __schema/__type مع إبقاء __typename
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
    Router::new().route("/graphql", post(graphql_handler)).with_state(schema)
}
```

**لماذا تتجنّب محقّقات AST والمخططات غير الموثوقة الاستدعاء العودي داخل `parse_query`؟**
- **مكدس عمل صريح في الكومة (`Vec<EvalFrame>`) بدل مكدس الخيط (`Call Stack`):** لأن `parse_query` يعمل **قبل** `.limit_depth(6)`، فإن أي دالة عودية فوق إدخال غير موثوق تحوّل استعلامًا متداخلًا أو سلسلة مقاطع خطية (`F1 -> F2 -> ... -> F20000`) إلى **تجاوز مكدس فوري (Stack-Overflow DoS)** يُسقط الخادم؛ الاجتياز التكراري يُبقي استهلاك مكدس الخيط ثابتًا `O(1)` مهما طال المسار.
- **سقف العمق المبكر (`max_depth`) قبل التوسّع:** التحقق من `next_depth > limits.max_depth` عند دخول كل حقل—وحفظ العمق النسبي `max_depth` داخل الكاش لجمع `caller_depth + cached.max_depth`—يرفض الاستعلامات العميقة فورًا قبل وصولها إلى مرحلة التحقق.
- **التخزين المؤقت (`HashMap<&str, SelectionStats>`):** اجتياز المقاطع دون تخزين مؤقت يسمح لمخطط ماسي بلا أسماء مستعارة (`F1 -> [F2, F2]` حتى `F30`) بإطلاق `2^N` زيارة قبل وصول الطلب إلى حدود التعقيد؛ التخزين المؤقت يقيّم كل مقطع مرةً واحدةً فقط بزمن خطي `O(V + E)`.
- **رفض الدورات (`visiting`) وميزانية العقد الموسَّعة (`max_expanded_nodes`) والجمع المُشبَع (`saturating_add`):** يوقف الامتداد الحلقات (`A -> B -> A`) فورًا بخطأ `ServerError`، ويوقف التضخم الأسي في المخططات الماسية دون تجاوز سعة `usize`، بمطابقة منطق `validate_fragment_graph` التكراري في مختبر [`exercises/ex-05-web-db/src/graphql_guard.rs`](../exercises/ex-05-web-db/src/graphql_guard.rs).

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

let mut shared = GlobalUnsafeCache { map: HashMap::new() };
let _ = fetch_for_user(&mut shared, "tenant-a", 10);
assert_eq!(fetch_for_user(&mut shared, "tenant-b", 10), "denied", "cross-tenant cache leak!");
```

**لماذا يفشل؟** يجب إنشاء مثيل **`DataLoader` جديد لكل طلب HTTP/GraphQL** داخل معالج `Axum` (وإدراجه في `req.data(DataLoader::new(...))`) وليس في حالة التطبيق المشتركة `Arc<AppState>`، وإلا تحوّل كاش التجميع إلى ثغرة **Cross-Tenant Data Leak** وتسريب ذاكرة غير محدود!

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
- **دور `From<T>` مع معامل `?`:** عند تنفيذ `impl From<InnerErr> for OuterErr` يولّد المترجم `Into<OuterErr>` تلقائيًا؛ فيحوّل معامل `?` الخطأ الداخلي إلى خطأ البوابة الموحّد دون كتابة `map_err` متكرر، كما يتيح بناء قيم متعددة الأشكال (مثل `OidcAudience::from("client-1")` في مختبر [`exercises/ex-05-web-db/src/lib.rs`](../exercises/ex-05-web-db/src/lib.rs) أو `Vec<String>`).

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

fn main() {
    let mut attempts = 0usize;
    let res = run_with_retry(|| {
        attempts += 1;
        if attempts < 2 { Err(StoreErr::Busy) } else { Ok("done") }
    });
    assert_eq!(res, Ok("done"));

    let owned = String::from("fresh-jwks");
    assert_eq!(run_once(move || owned), "fresh-jwks");
}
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

اكتب دالة `check_complexity_budget(nodes: &[QueryNode], max_budget: u64) -> Result<u64, &'static str>` لحساب تكلفة شجرة استعلام `GraphQL` بحساب مشبَع (`saturating_mul` / `saturating_add`):

- **العقدة الورقية (`children.is_empty()`):** التكلفة هي `base_cost * list_multiplier` (لمنع تجاوز الميزانية بقوائم بدائية مثل `tags(first: 1000)`).
- **العقدة المتداخلة:** التكلفة هي `base_cost + children_cost * list_multiplier`.
- **التحقق والمرجعية:** اختبر قبول استعلام متوازن ورفض قائمة بدائية ضخمة في `main`، ولتحليل الدورات وقنابل المقاطع الماسية راجع [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md).

<details><summary>الحل المقترح</summary>

```rust
struct QueryNode {
    base_cost: u64,
    list_multiplier: u64,
    children: Vec<QueryNode>,
}

fn node_cost(node: &QueryNode) -> u64 {
    let mult = node.list_multiplier.max(1);
    if node.children.is_empty() {
        node.base_cost.saturating_mul(mult)
    } else {
        let children_cost = node
            .children
            .iter()
            .fold(0u64, |acc, child| acc.saturating_add(node_cost(child)));
        node.base_cost
            .saturating_add(children_cost.saturating_mul(mult))
    }
}

fn check_complexity_budget(nodes: &[QueryNode], max_budget: u64) -> Result<u64, &'static str> {
    let total = nodes
        .iter()
        .fold(0u64, |acc, n| acc.saturating_add(node_cost(n)));
    if total > max_budget {
        Err("complexity budget exceeded")
    } else {
        Ok(total)
    }
}

fn main() {
    let normal = vec![QueryNode {
        base_cost: 2,
        list_multiplier: 10,
        children: vec![QueryNode { base_cost: 1, list_multiplier: 1, children: vec![] }],
    }];
    assert_eq!(check_complexity_budget(&normal, 250), Ok(12));

    // قائمة قيم بدائية (Leaf Scalar List): tags(first: 1000) بلا أبناء يجب أن تُحسَب بتكلفة 1000 لا 1!
    let leaf_list_abuse = vec![QueryNode {
        base_cost: 1,
        list_multiplier: 1_000,
        children: vec![],
    }];
    assert_eq!(
        check_complexity_budget(&leaf_list_abuse, 250),
        Err("complexity budget exceeded")
    );
    println!("GraphQL complexity budget guard verified");
}
// GraphQL complexity budget guard verified
```

</details>

---

- اختر **`GraphQL`** عندما تتعدد شاشات العملاء وتتشابك العلاقات، واحتفظ بـ **`REST`** للكاش العام و **`gRPC`** للتواصل الداخلي عالي الإنتاجية.
- أنشئ **`DataLoader`** جديدًا **لكل طلب** للقضاء على `N+1` دون تسريب بيانات بين المستأجرين.
- حصّن كل خادم `GraphQL` إنتاجي بستة ضوابط إلزامية: **سقف العمق، ميزانية التعقيد، حدّ الأسماء المستعارة، كشف المقاطع الدائرية، تفويض الحقول داخل الـ Resolvers، وتعطيل `Introspection`/`GraphiQL`** (مع تفضيل **Persisted/Allowlisted Queries** للأنظمة الحساسة).

**المصادر:** [GraphQL Specification](https://spec.graphql.org/)، [`docs.rs/async-graphql`](https://docs.rs/async-graphql)، [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)، [Apollo Persisted Queries](https://www.apollographql.com/docs/apollo-server/performance/apq/) | **السابق:** [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **التالي:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **الدليل:** [دليل المستوى](./README.md)
