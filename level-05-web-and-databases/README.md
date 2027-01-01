# المستوى 5: واجهات الويب، `gRPC`، `GraphQL`، وقواعد البيانات (كورس مستقل بذاته)

**يؤهّلك هذا الكورس المستقل لبناء خدمات خلفية إنتاجية عالية الموثوقية بلغة Rust عبر `Axum` و `tonic` (بروتوكول الاستدعاء البعيد `gRPC`/`gRPC-Web`) و `async-graphql` (واجهات الاستعلام `GraphQL` مع `DataLoader`)، مع طبقات `tower` للضغط العكسي، وقواعد بيانات موثوقة (`sqlx`، `libsql`/Turso، `Diesel`، `redb`)، ومصادقة حديثة (بروتوكول التفويض `OAuth 2.0` وإثبات تبادل الرمز `PKCE` والهوية `OIDC` ورموز الويب `JWT` والرموز الأمنية `PASETO` ومفاتيح API).**

> **كورس مستقل بذاته:** صُمّم هذا المستوى ليبدأ من المبادئ الأولى ببرنامج عملي قصير في كل درس (مع طلبات واستجابات حقيقية)، ثم يشرح *لماذا* و *كيف* يعمل كل مفهوم بلغة عربية واضحة وبفكرة واحدة في كل قسم، قبل الانتقال إلى ملحق التحصين الإنتاجي المتقدّم في نهاية الدرس.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- بناء خدمات `HTTP`/`REST` إنتاجية بـ `Axum` و `hyper` و `reqwest` مع مستخرجات (`FromRequestParts`)، `Idempotency-Key`، `ETag`/`If-Match`، ترقيم المؤشر (`Keyset`)، `RFC 9457`، وفحوصات `/healthz`/`/readyz`.
- تصميم خدمات `gRPC` بـ `tonic` و `Protobuf` فوق `HTTP/2`، ودعم تأطير `gRPC-Web` ومشاركة الموارد عبر الأصول (`CORS`)، وتركيب طبقات وسيط `tower` (`Timeout`، `ConcurrencyLimit`، `LoadShed`).
- بناء واجهات `GraphQL` محصَّنة بـ `async-graphql` تحلّ مشكلة `N+1` عبر `DataLoader` على نطاق الطلب وتفرض سقوف العمق والتعقيد والأسماء المستعارة و `Persisted Queries`.
- إتقان أساسيات قواعد البيانات (`PRIMARY`/`FOREIGN KEY`، إثبات حقن SQL، `INNER`/`LEFT JOIN`، فهارس `B-Tree` و `EXPLAIN QUERY PLAN`، وضمانات المعاملات `ACID` وسجل الكتابة المسبقة `WAL` و `BEGIN IMMEDIATE`) وتطبيقها عبر `sqlx` و `libsql`/Turso و `Diesel` و `redb`.
- بناء مصادقة وتفويض يقلّصان فئات الثغرات الشائعة معماريًا بـ `Typestate` المختوم والساعة الحقيقية، وإتقان `JWT` المثبَّت و `PASETO v4` و `OAuth 2.0 + PKCE (S256)` و `OIDC` ومفاتيح API والتدوير بلا توقف.

---

## المرجعية التعليمية وتدرّج التعلّم

بُنيت دروس هذا المستوى بمعايير جامعية وصناعية واضحة بحيث يفهمها المتعلّم لأول مرة دون طلاسم، مع إبقاء تفاصيل التحصين المتقدّم في ملاحق الإنتاج:

| المعيار المرجعي | كيف ينعكس في دروس المستوى 5 | الدروس المقابلة |
| --- | --- | --- |
| **CS50 (Harvard)** | البدء بأصغر برنامج يعمل فعليًا مع طلب واستجابة حقيقيين، وتبسيط المفاهيم خطوة بخطوة بلا مصطلحات غير معرَّفة | 5.1، 5.2، 5.3 |
| ***Zero To Production in Rust*** | بناء خدمات `Axum`/`tower` حقيقية، مسابير الصحة، `Idempotency`، مجمّعات الاتصالات، والمصادقة الإنتاجية | 5.1، 5.1ب، 5.2، 5.3، 5.3ب |
| **CMU 15-445 (Database Systems)** | الجداول والمفاتيح، `INNER`/`LEFT JOIN`، فهارس `B-Tree`، وضمانات `ACID` وعزل تعدد النسخ `MVCC` وسجل `WAL` | 5.2 |

### الدخول المستقل والتمهيد الذاتي

- **لمن هذا الكورس؟** لمهندسي الخوادم والمتعلّمين الذين يريدون مرجعًا عمليًا متدرّجًا للويب وقواعد البيانات والمصادقة بلغة Rust دون الحاجة لإتمام مستويات سابقة أولًا.
- **الاكتفاء الذاتي (قراءة تعمّقية اختيارية فقط):**
  - يشرح كل درس المصطلحات اللازمة قبل استخدامها مباشرةً، بما في ذلك التراجع التلقائي عبر `Drop` (`5.2`)، وتحويلات `From` وحدود الإغلاقات (`5.1ج`)، وحالة النوع المختومة `mod sealed` و `PhantomData<fn() -> State>` (`5.3`).
  - للتوسّع الاختياري لاحقًا راجع [المستوى 2](../level-02-domain-and-abstractions/README.md) أو [المستوى 3](../level-03-tooling-errors-testing-macros/README.md) أو [المستوى 4](../level-04-concurrency-and-tokio/README.md) أو [المستوى 9](../level-09-networking-crypto-and-pqc/README.md).
- **مسار الدراسة المقترح:** ادرس الدروس الـ 8 بالتسلسل (REST ← gRPC/tower ← GraphQL ← قواعد البيانات ← المصادقة والرموز ← مفاتيح API ← القوالب والملفات والجلسات ← دليل التحصين المتقدّم)، ثم طبّق تمارين `ex-05-web-db` واختبر المرجع داخل `level-05-web-db`.

---

## المنهج المرتّب (8 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 5.1 | [واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](./01-web-apis-axum-hyper-reqwest.md) | التوجيه غير المتزامن، المستخرجات، `Idempotency-Key`، `ETag`/`If-Match`، ترقيم `Keyset`، و `RFC 9457`. |
| 5.1ب | [خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower::Service` و `Layer`)](./01b-grpc-tonic-and-tower-middleware.md) | صيغة نقل `Protobuf`، أنماط `gRPC` الأربعة، تأطير `gRPC-Web` و `CORS`، وتركيب طبقات `tower`. |
| 5.1ج | [`GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)](./01c-graphql-in-rust-and-security.md) | `async-graphql`، حل `N+1` بـ `DataLoader`، وسقوف العمق/التعقيد/المقاطع الدائرية و `Persisted Queries`. |
| 5.2 | [قواعد البيانات والتخزين الموثوق: `sqlx`, `libsql` (Turso), `Diesel`, `redb`](./02-databases-sqlx-libsql-diesel.md) | الجداول والمفاتيح، إثبات حقن SQL، `JOIN`، فهارس `B-Tree`، معاملات وعزل `ACID`/`WAL`، ومنظومة `sqlx`/`libsql`/`Diesel`/`redb`. |
| 5.3 | [المصادقة والتفويض في الويب: `OAuth 2.0` و `PKCE` و `OIDC` و `JWT` و `PASETO`](./03-auth-oauth2-oidc-jwt-paseto.md) | خادم `Axum` محمي بساعة النظام، `Typestate`، `JWT` المثبَّت، `PASETO v4`، `PKCE S256`، ومجموعة المفاتيح العامة `JWKS`. |
| 5.3ب | [معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](./03b-api-keys-and-modern-access-methods.md) | البنية الثلاثية ووسم مصادقة الرسالة `HMAC` فوق ترميز ما قبل المصادقة (`PAE`)، تحقق `MAC-First` والتدوير بلا توقف، ومصفوفة الأساليب السبعة. |
| 5.4 | [القوالب ورفع الملفات والجلسات في الويب](./04-templates-uploads-and-sessions.md) | القوالب والترميز التلقائي و`ammonia`، رفع الملفات الآمن بالبايتات السحرية، والجلسات الخادمية وتدويرها عند الدخول. |
| 5.5 | [دليل التحصين المتقدّم للإنتاج في المستوى 5](./advanced-hardening.md) | `Double-Boxing`، ترتيب طبقات `tower`، `gRPC-Web`/`GraphQL`، `redb` وقيود السمات العليا `HRTB`، و`PAE`/`KeyedTtlStore`. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### مختبر البداية العملي (`exercises` — 69 اختبارًا فاشلًا عمدًا + 20 اختبار توثيق `compile_fail`، الإجمالي 89 اختبارًا)

الحزمة: [`../exercises/ex-05-web-db/`](../exercises/ex-05-web-db/) — تبدأ فاشلة عمدًا تحت `#![forbid(unsafe_code)]` مع `secret-primitives` و`ttl-store` و`zeroize` وتضم **69 اختبار بداية فاشلًا عمدًا** (`59` تمرينًا + `drills_compile_and_pass` + `6` `milestone` + `2` `web_forms_structural` + `1` `allocation_budgets`) + **20 اختبار توثيق `compile_fail`** تنجح وقت الترجمة (بإجمالي **89 اختبارًا** عبر `cargo test`):

#### التمارين الأساسية (1–12)

قُسِّمت التمارين إلى وحدات مركّزة تحت `src/` (مع إعادة تصدير الواجهات العامة من [`src/lib.rs`](../exercises/ex-05-web-db/src/lib.rs)) لتقرأ كل مفهوم وتختبره بمعزل دون تشويش:

- **التمارين 1–5 (الويب وإعادة المحاولة وقواعد البيانات):** [`http_probes.rs`](../exercises/ex-05-web-db/src/http_probes.rs) (المستخرجات، الضغط العكسي، `/healthz`/`/readyz`، و`EnvSecret`)، [`retry.rs`](../exercises/ex-05-web-db/src/retry.rs) (التراجع الأسي)، و[`sql_pool.rs`](../exercises/ex-05-web-db/src/sql_pool.rs) (`PreparedQuery` و`Pool` مع حارس `PoolGuard` لتخصيص الموارد المرتبط بعمر الكائن (RAII) عبر `Drop`).
- **التمرين 6 (المصادقة والرموز):** [`pkce_oidc.rs`](../exercises/ex-05-web-db/src/pkce_oidc.rs) (`PKCE S256` و `OIDC`)، و[`auth_tokens.rs`](../exercises/ex-05-web-db/src/auth_tokens.rs) (`RefreshTokenStore` و`JtiRevocationStore` بمفاتيح مُعمّاة وسقف سعة وتصفير تلقائي وفحص فيض الساعة و`AuthToken<State>`)، و[`auth_tokens_jwks.rs`](../exercises/ex-05-web-db/src/auth_tokens_jwks.rs) (حارس `JWT` و`JWKS`).
- **التمرين 7 (`rest_patterns`):** فُصلت أخطاء REST في [`rest_patterns.rs`](../exercises/ex-05-web-db/src/rest_patterns.rs) (`RestPatternError`) عن وحدتَي [`idempotency.rs`](../exercises/ex-05-web-db/src/rest_patterns/idempotency.rs) (`IdempotencyStore` وتذكرة `IdempotencyLease` بنمط RAII التي تتراجع تلقائيًا عن القيد الجاري عبر `Drop` عند العودة المبكرة بـ `?` أو الذعر) و[`etag_cursor.rs`](../exercises/ex-05-web-db/src/rest_patterns/etag_cursor.rs) (`EntityTag` و`KeysetCursor`).

وتغطّي الوحدات الخمس التالية البروتوكولات وواجهات البيانات والنماذج:

- **التمرين 8 (`grpc_web`):** [`../exercises/ex-05-web-db/src/grpc_web.rs`](../exercises/ex-05-web-db/src/grpc_web.rs) — تأطير `gRPC-Web` الطرفي وفحص `tchar`/حقن التذييلات وسياسة `CORS` الكاملة.
- **التمرين 9 (`graphql_guard`):** [`../exercises/ex-05-web-db/src/graphql_guard.rs`](../exercises/ex-05-web-db/src/graphql_guard.rs) — حارس العمق والأسماء المستعارة والتعقيد الموزون والمقاطع الدائرية و `RequestBatchLoader`.
- **التمرين 10 (`api_keys`):** [`../exercises/ex-05-web-db/src/api_keys.rs`](../exercises/ex-05-web-db/src/api_keys.rs) ووحدة البدائيات التشفيرية المساعدة [`../exercises/ex-05-web-db/src/api_keys/crypto.rs`](../exercises/ex-05-web-db/src/api_keys/crypto.rs) (`EnvPrefix`، وبصمة `PAE` عبر `educational_keyed_digest`، والمقارنة ثابتة الزمن `ct_digest_eq`) — للتحقق **MAC-first** بزمن ثابت (`InvalidKey`) وتدوير `rotate_with_grace`.
- **التمرين 11 (`db_tx`):** [`../exercises/ex-05-web-db/src/db_tx.rs`](../exercises/ex-05-web-db/src/db_tx.rs) — ربط معاملات `libsql` الموضعية (`?1`/`?2`)، ترتيب `PRAGMA busy_timeout` قبل `WAL`، تنسيق `BEGIN IMMEDIATE` مقابل `BEGIN DEFERRED` عبر `LockCoordinator` وحارس القفل `LockGuard` الذي يحرّر الأقفال ويرقّي طابور `FIFO` تلقائيًا عبر `Drop`، وسجل `ACID` في الذاكرة بالتراجع التلقائي.
- **التمرين 12 (`web_forms` — درس 5.4):** [`../exercises/ex-05-web-db/src/web_forms.rs`](../exercises/ex-05-web-db/src/web_forms.rs) — تهريب قوالب HTML التلقائي (`escape_html_text` و`HtmlSafeText`)، فحص رفع الملفات بالبايتات السحرية والسقف (`MagicMime` و`UploadGuardPolicy`)، والجلسات الخادمية المحصَّنة (`SessionCookiePolicy` و`ServerSessionStore` بمفاتيح مُعمّاة وسقف سعة وتصفير تلقائي وفحص فيض الساعة).

#### التدريبات التشخيصية ومشروع المرحلة

- **تدريبات إصلاح أخطاء المترجم (`drills/` — 4 ملفات):** [`../exercises/ex-05-web-db/drills/`](../exercises/ex-05-web-db/drills/) — أربعة ملفات تفشل عند الترجمة عمدًا (`E0308` لـ `AuthToken<State>`، `E0277` لـ `Send + Sync + 'static`، `E0382` لعقد `IdempotencyLease` الأحادي مع التراجع التلقائي عبر `Drop`، و `E0597` لـ `HRTB for<'r>`) يتحقق منها الاختبار `drills_compile_and_pass`.
- **مشروع المرحلة الابتدائي (`milestone` — 6 اختبارات):** [`../exercises/ex-05-web-db/src/milestone.rs`](../exercises/ex-05-web-db/src/milestone.rs) — تحدي `HardenedGateway` الذي يدمج حارس الضغط العكسي ومسابير `/healthz`/`/readyz`، و `ApiKeyStore` (`MAC-First`)، و `IdempotencyStore`/`IdempotencyLease`، و `LockCoordinator`/`LockGuard`، ومعاملات `AcidKvLog` الذرّية.

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db
# أو تشغيل وحدة محددة:
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db rest_patterns
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db grpc_web
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db graphql_guard
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db api_keys
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db db_tx
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db web_forms
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db drills_compile_and_pass
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db milestone
```

### الحزمة المرجعية المحلولة (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** حزمة [`../examples/level-05-web-db/`](../examples/level-05-web-db/) هي **مرجع محلول للمقارنة بعد الحل فقط** بـ 13 وحدة عامة (`web`، `rest_patterns`، `bearer_auth`، `grpc`، `grpc_web`، `graphql_guard`، `auth`، `api_keys`، `libsql_store`، `kv_store`، `templates`، `uploads`، و`sessions`). أكمِل `ex-05-web-db` أولًا قبل الاطلاع عليها.

- **حزم التخزين والجلسات والتكافؤ:** تعتمد `level-05-web-db` على [`ttl-store`](../examples/ttl-store/) (`KeyedTtlStore`) و[`idempotency-primitives`](../examples/idempotency-primitives/) (`IdempotencyStore`) و[`session-primitives`](../examples/session-primitives/) (`BlindedSessionRegistry`).
- **حزم الأمان والبروتوكولات:** تعتمد كذلك على [`authority-primitives`](../examples/authority-primitives/) (أصول `CORS`) و[`graphql-guard-primitives`](../examples/graphql-guard-primitives/) و[`secret-primitives`](../examples/secret-primitives/) و[`token-primitives`](../examples/token-primitives/) (`JWT`/`PASETO`/`PKCE`).
- **حزم الوسائط والتنقيح والاختبار:** تستخدم أيضًا [`media-primitives`](../examples/media-primitives/) (فحص حاويات الصور وتجريد البيانات الوصفية ومنع `Polyglot`) و[`redact-primitives`](../examples/redact-primitives/) (تنقيح الأسرار في السجلات)، ومساعدات اختبار `Axum` الاختيارية في `examples/rl-test-utils/src/axum_helpers.rs` (`oneshot_get` و`oneshot_json` و`response_text`).
- **مثال خادم قابل للتشغيل:** يطبّق [`hello_server.rs`](../examples/level-05-web-db/examples/hello_server.rs) خادم `Axum` كاملًا على `127.0.0.1:0` مع طبقة `PrefixLayer` وإرسال طلب `HTTP` حقيقي وإغلاق آمن.

```bash
cargo test --manifest-path examples/Cargo.toml -p level-05-web-db
cargo run --locked --manifest-path examples/Cargo.toml -p level-05-web-db --example hello_server
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** أكمِل البوابة المحصّنة `HardenedGateway` داخل [`../exercises/ex-05-web-db/src/milestone.rs`](../exercises/ex-05-web-db/src/milestone.rs) مع جميع اختبارات `ex-05-web-db` الـ 89 (69 اختبار بداية: التمارين 1–12 + تدريبات `drills/` الـ 4 + اختبارات `milestone` الـ 6 + فحصَي `web_forms_structural` وفحص `allocation_budgets` + 20 اختبار توثيق `compile_fail`)، ثم قارن تصميمك بالمرجع الإنتاجي في [`../examples/level-05-web-db/`](../examples/level-05-web-db/).
- **أمر معيار الإنجاز:**

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-05-web-db --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع اختبارات `ex-05-web-db` و `level-05-web-db` دون أي استعلام SQL مبني بدمج نصي (`format!`).
- [ ] تشرح الفرق بين `INNER JOIN` و `LEFT JOIN`، وتفسّر مخرجات `EXPLAIN QUERY PLAN` (`SCAN` مقابل `SEARCH USING INDEX`)، وتختار مستوى العزل المناسب.
- [ ] تطبّق تحقق `PKCE S256` بزمن ثابت، وترفض ترويسات `JWT` غير المثبّتة (`alg: none` أو خلط الخوارزميات)، وتستخدم `Typestate` مع الساعة الحقيقية.
- [ ] تفرض حدود التزامن والمهل عبر طبقات `tower` قبل وصول الطلب إلى المعالج.

---

## التنقّل

- **المستوى السابق:** [المستوى 4: التزامن النظمي، الذرّيات، Async مع Tokio، والإجماع الموزَّع](../level-04-concurrency-and-tokio/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 6: أمن الويب وثغرات التطبيقات ومعايير أمان تطبيقات الويب (`OWASP`) بلغة Rust](../level-06-web-and-application-security/README.md)
- **مشروع الجسر بعد المستويين 5 و 6:** [مشروع `mini-cms` التطبيقي](../capstones/mini-cms/README.md) (دمج الويب وقواعد البيانات مع دفاعات المستوى 6)
