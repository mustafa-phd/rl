# المستوى 5: واجهات الويب، `gRPC`، `GraphQL`، وقواعد البيانات (كورس مستقل بذاته)

**يؤهّلك هذا الكورس المستقل لبناء خدمات خلفية إنتاجية عالية الموثوقية بلغة Rust عبر `Axum` و `tonic` (`gRPC`/`gRPC-Web`) و `async-graphql` (`DataLoader`)، مع طبقات `tower` للضغط العكسي، وقواعد بيانات موثوقة (`sqlx`، `libsql`/Turso، `Diesel`، `redb`)، ومصادقة حديثة (`OAuth 2.0`/`PKCE`/`OIDC`/`JWT`/`PASETO`/مفاتيح API).**

> **كورس مستقل بذاته:** يمكنك البدء مباشرةً من هذا المستوى إذا كنت مهندس Backend تتقن أساسيات `Rust` و `Tokio` وتريد بناء واجهات `REST`/`gRPC`/`GraphQL` وقواعد بيانات ومصادقة إنتاجية بمعايير سحابية صارمة.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- بناء خدمات `HTTP`/`REST` إنتاجية بـ `Axum` و `hyper` و `reqwest` مع مستخرجات (`FromRequestParts`)، `Idempotency-Key`، `ETag`/`If-Match`، ترقيم المؤشر (`Keyset`)، `RFC 9457`، وفحوصات `/healthz`/`/readyz`.
- تصميم خدمات `gRPC` بـ `tonic` و `Protobuf` فوق `HTTP/2`، ودعم تأطير `gRPC-Web` و `CORS`، وتركيب طبقات وسيط `tower` (`Timeout`، `ConcurrencyLimit`، `LoadShed`).
- بناء واجهات `GraphQL` محصَّنة بـ `async-graphql` تحلّ مشكلة `N+1` عبر `DataLoader` على نطاق الطلب وتفرض سقوف العمق والتعقيد والأسماء المستعارة و `Persisted Queries`.
- المفاضلة والتنفيذ العملي بين `sqlx` (فحص SQL وقت الترجمة)، `libsql`/Turso (`WAL` و `BEGIN IMMEDIATE`)، `Diesel`، والتخزين المدمج `redb` (ACID بلغة Rust نقية) مع منع حقن SQL هيكليًا.
- تنفيذ تدفقات `OAuth 2.0` + `PKCE (S256)` و `OIDC` (`JWKS` مع `kid` و `state`/`nonce`)، والمفاضلة بين `JWT` و `PASETO v4` ومعمارية مفاتيح API والتدوير بلا توقف.

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي الخوادم والخدمات المصغرة الذين يعرفون أساسيات `Rust` و `async`/`await` (`Tokio`) ويبحثون عن مرجع عملي متكامل للويب وقواعد البيانات والمصادقة.
- **المتطلبات المسبقة:** إلمام بـ `async`/`Tokio` وإدارة الأخطاء و `serde` (مراجعة اختيارية: [المستوى 3](../level-03-tooling-errors-testing-macros/README.md) و [المستوى 4](../level-04-concurrency-and-tokio/README.md)).
- **كيف تدرسه مستقلًا؟** ادرس الدروس الـ 6 بالتسلسل (REST → gRPC/tower → GraphQL → قواعد البيانات → المصادقة والرموز → مفاتيح API وأساليب الوصول)، ثم طبّق تمارين `ex-05-web-db` واختبر كل وحدة إنتاجية داخل `level-05-web-db`.

---

## المنهج المرتّب (6 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 5.1 | [واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](./01-web-apis-axum-hyper-reqwest.md) | التوجيه غير المتزامن، المستخرجات، `Idempotency-Key`، `ETag`/`If-Match`، ترقيم `Keyset`، و `RFC 9457`. |
| 5.1ب | [خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower::Service` و `Layer`)](./01b-grpc-tonic-and-tower-middleware.md) | صيغة `Protobuf` السلكية، أنماط `gRPC` الأربعة، تأطير `gRPC-Web` و `CORS`، وتركيب طبقات `tower`. |
| 5.1ج | [`GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)](./01c-graphql-in-rust-and-security.md) | `async-graphql`، حل `N+1` بـ `DataLoader`، وسقوف العمق/التعقيد/المقاطع الدائرية و `Persisted Queries`. |
| 5.2 | [قواعد البيانات و `ORM` والتخزين المدمج: `sqlx`, `libsql`, `Diesel`, `redb`](./02-databases-sqlx-libsql-diesel.md) | الاستعلامات المعلَّمة، مجمّعات الاتصالات، `Migrations`، معاملات `libsql`/Turso (`WAL`)، وتخزين `redb` ACID. |
| 5.3 | [المصادقة والتفويض في الويب: `OAuth 2.0` و `PKCE` و `OIDC` و `JWT` مقابل `PASETO`](./03-auth-oauth2-oidc-jwt-paseto.md) | تدفقات `PKCE S256` و `OIDC`/`JWKS`، مقارنة `JWT` و `PASETO v4`، ومستخرجات `Axum`/`Tower`. |
| 5.3ب | [معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](./03b-api-keys-and-modern-access-methods.md) | البنية الثلاثية وبصمة `HMAC`/`PAE`، تحقق `MAC-First` والتدوير بلا توقف، ومصفوفة الأساليب السبعة. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples`)

- خدمة الويب وقواعد البيانات المتكاملة (`web.rs`، `rest_patterns.rs`، `grpc.rs`، `grpc_web.rs`، `graphql_guard.rs`، `auth.rs`، `api_keys.rs`، `libsql_store.rs`، و `redb`): [`../examples/level-05-web-db/`](../examples/level-05-web-db/)

```bash
cargo test --manifest-path examples/Cargo.toml -p level-05-web-db
```

### مختبر البداية العملي (`exercises` — 44 تمرينًا فاشلًا عمدًا)

- الحزمة: [`../exercises/ex-05-web-db/`](../exercises/ex-05-web-db/) — تشمل التمارين 1–6 (مستخرجات الويب، الضغط العكسي، إعادة المحاولة المتكافئة، الاستعلامات المعلَّمة، مجمّع الاتصالات، `PKCE`/`OIDC`/`JWT`/`JWKS` و `AuthToken<State>`) بالإضافة إلى التمارين 7–11 المستقلة:
  - **التمرين 7 (`rest_patterns`):** [`../exercises/ex-05-web-db/src/rest_patterns.rs`](../exercises/ex-05-web-db/src/rest_patterns.rs) — `IdempotencyStore`، `ETag` (`etagc` وتقسيم واعٍ للاقتباس)، وترقيم `KeysetCursor`.
  - **التمرين 8 (`grpc_web`):** [`../exercises/ex-05-web-db/src/grpc_web.rs`](../exercises/ex-05-web-db/src/grpc_web.rs) — تأطير `gRPC-Web` الطرفي وفحص `tchar`/حقن التذييلات وسياسة `CORS` الكاملة.
  - **التمرين 9 (`graphql_guard`):** [`../exercises/ex-05-web-db/src/graphql_guard.rs`](../exercises/ex-05-web-db/src/graphql_guard.rs) — حارس العمق والأسماء المستعارة والتعقيد الموزون والمقاطع الدائرية و`RequestBatchLoader`.
  - **التمرين 10 (`api_keys`):** [`../exercises/ex-05-web-db/src/api_keys.rs`](../exercises/ex-05-web-db/src/api_keys.rs) — بصمة `PAE`، والتحقق **MAC-first** بزمن ثابت (`InvalidKey`)، وتدوير `rotate_with_grace`.
  - **التمرين 11 (`db_tx`):** [`../exercises/ex-05-web-db/src/db_tx.rs`](../exercises/ex-05-web-db/src/db_tx.rs) — ربط معاملات `libsql` الموضعية (`?1`/`?2`)، ترتيب `PRAGMA busy_timeout` قبل `WAL`، `BEGIN IMMEDIATE` مقابل `BEGIN DEFERRED`، وسجل `ACID` في الذاكرة بالتراجع التلقائي.

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db
# أو تشغيل وحدة واحدة من التمارين 7–11:
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db rest_patterns
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db grpc_web
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db graphql_guard
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db api_keys
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db db_tx
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** وسّع [`../examples/level-05-web-db/`](../examples/level-05-web-db/) بنقطتَي `/healthz` و `/readyz`، ومسار `/me` محمي بمستخرج `Bearer` (`FromRequestParts`)، وطبقة `tower` تجمع `Timeout + ConcurrencyLimit + LoadShed`، مع مسار CRUD معلَّم عبر `libsql` (`WAL` + `BEGIN IMMEDIATE`) أو `redb` وميزانية استعلام `GraphQL`.
- **أمر معيار الإنجاز:**

```bash
cargo test --manifest-path examples/Cargo.toml -p level-05-web-db \
  && cargo clippy --manifest-path examples/Cargo.toml -p level-05-web-db --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع اختبارات `ex-05-web-db` و `level-05-web-db` دون أي استعلام SQL مبني بدمج نصي (`format!`).
- [ ] تشرح متى تختار `REST` مقابل `gRPC` مقابل `GraphQL`، وكيف تمنع `N+1` وهجمات استنزاف الاستعلامات.
- [ ] تطبّق تحقق `PKCE S256` بزمن ثابت، وترفض ترويسات `JWT` غير المثبّتة (`alg: none` أو خلط الخوارزميات).
- [ ] تفرض حدود التزامن والمهل عبر طبقات `tower` قبل وصول الطلب إلى المعالج.

---

## التنقّل

- **المستوى السابق:** [المستوى 4: التزامن النظمي، الذرّيات، Async مع Tokio، والإجماع الموزَّع](../level-04-concurrency-and-tokio/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 6: أمن الويب وثغرات التطبيقات و OWASP بلغة Rust](../level-06-web-and-application-security/README.md)
