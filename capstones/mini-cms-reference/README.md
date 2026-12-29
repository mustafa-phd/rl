# الحل المرجعي الكامل — مشروع نظام إدارة المحتوى المصغّر (`mini-cms-reference`)

هذا المجلد يحتوي على **التنفيذ المرجعي الكامل والمحصّن** لمشروع نظام إدارة المحتوى المصغّر (`mini-cms`)، وهو مخصّص للمقارنة بعد أن تحاول بناء المراحل الخمس بنفسك داخل [`capstones/mini-cms/`](../mini-cms/README.md).

## ما يميّز هذا الحل المرجعي

### الأمان والتحكّم بالوصول

- **حالة تطبيق أحادية الـ `Arc` (`CmsAppState`):** تُغلَّف جميع مكونات الحالة المشتركة داخل `Arc<CmsAppStateInner>` واحد بحيث يستهلك استنساخ `State<CmsAppState>` لكل طلب HTTP زيادة مرجعية ذرّية واحدة وصفر تخصيصات على الكومة.
- **تكرارية ذرّية (`IdempotencyStore`) بلا فجوة زمن الفحص مقابل زمن الاستخدام (`TOCTOU`):** يفوّض المخزن إلى `idempotency_primitives::IdempotencyStore` لفرض آلة حالة ذرّية (`reserve_or_get`) تمنح عقد إيجار مؤقتًا (`InFlight`) محميًا بحارس تراجع تلقائي عند الإسقاط (`Drop`)، وتتحقّق من بصمة `SHA-256` لجسم الطلب بزمن ثابت عبر `CtDigest32` (مع إرجاع `409 Conflict` عند التضارب أو التكرار المتزامن)، وتعيد ترويسة `ETag` من `HeaderValue` مُتحقَّق منه مسبقًا بصفر تخصيصات كومة.
- **سياسة تخزين مؤقت آمنة مع أرقام سياسة أمان المحتوى (`CSP nonce`):** تفرض مسارات `HTML` العامة الحاملة لرقم عشوائي وحيد الاستخدام (`/posts` و`/posts/{slug}`) الترويسة `Cache-Control: no-store` لمنع تخزين وإعادة بث الـ `nonce` عبر الوكلاء المشتركين، بينما تحتفظ مسارات `JSON` العامة بـ `Cache-Control: public, max-age=60` والوسائط المعزولة بـ `Cache-Control: public, max-age=31536000, immutable`.
- **مكتبات الأمان المشتركة**: يعتمد على `secret-primitives` (`DomainHmacVerifier` + `SecretString`) و`token-primitives` (`base64url_encode`/`base64url_decode`) و`ttl-store` (`BoundedTtlStore` + `KeyBlinder` خارج قفل `Mutex` مع `OverflowPolicy`) و`idempotency-primitives` (`IdempotencyStore`) للجلسات ومحدّدي المعدّل المعزولين (`login_rate_limiter` عبر `ConnectInfo<SocketAddr>` و`rate_limiter` بحصص رفع لكل مستخدم) ومخزن التكرارية.
- **مستخلصات الحالة النوعية وإسقاط الصلاحيات في Axum:** يفرض التحقّق من الحماية ضد تزوير الطلبات عبر المواقع (`CsrfActor`) والصلاحيات (`AuthorizedActor<C>` و`CsrfAuthorizedActor<C>`) وقت الترجمة مع دعم ترويسات `Cookie` المقسّمة في HTTP/2، ويُسقِط `Capability::Projection` نطاق التعديل (`EditScope::Any` أو `EditScope::OwnOnly`) مباشرةً لـ `CanEditPost` دون فروع `Role::Viewer` غير قابلة للوصول.

### عزل التزامن وأقل صلاحية للبيانات

- **عزل خوارزمية تجزئة كلمات المرور مكثّفة الذاكرة (`Argon2id`) والوسائط بـ `BoundedBlockingExecutor`:** تُغلَّف `Arc<Semaphore>` (بسعة 4) داخل `BoundedBlockingExecutor` دون كشف `Semaphore` خام للمسارات. ينقل `run_blocking` تصريحًا مملوكًا (`OwnedSemaphorePermit`) عبر `acquire_owned().await` إلى داخل `spawn_blocking` ليبقى محجوزًا حتى انتهاء العمل ولو انقطع العميل، مع تجزئة وهمية ثابتة لرفض المستخدم غير الموجود.
- **فصل بيانات الاعتماد وإسقاطات القراءة الضيقة:** يُفصل المستخدم بين `UserIdentity` الخالي من `password_hash` (`find_user_identity_by_id` للمستخلص `AuthenticatedActor`) و`UserAuthRecord` المحصور بـ `find_user_for_login`. وتجلب `/posts` عمودَي `c.slug` و`r.title` فقط عبر `list_published_post_summaries` بلا `body_md`، بينما تجلب `/posts/{slug}` المقال واسم المؤلف باستعلام `LEFT JOIN users` واحد مع `"unknown"` عند الغياب.

### الوسائط والتزامن والأداء

- **تغليف النطاق وإزالة البيانات الوصفية:** يحمي `Slug` و`MediaPolicy` و`PreparedMedia` و`ContentRecord` عبر مُنشئات مُتحقَّق منها، ويفكّك `Slug` مباشرةً عند حدود طلبات JSON عبر `ValidatedJson` (مع إرجاع `400 Bad Request` للمدخلات غير الصالحة وتمرير `Slug` إلى `CmsStore`)، ويزيل البيانات الوصفية في الصور (`PNG`/`WebP`) بلغة Rust الخالصة دون كود غير آمن (`#![forbid(unsafe_code)]`).
- **حراسة الملفات وقراءة الوسائط المحدودة**: يحمي الملفات المؤقتة والملتزمة بحراس تخصيص الموارد المرتبط بعمر الكائن (`RAII`) عند الإلغاء أو فشل قاعدة البيانات، ويفرض حدّ المعدّل وقراءة قرص محدودة (`MediaStorage::read_bounded`).
- **تزامن قاعدة البيانات والذاكرة وميزانيات التخصيص**: يجمع بين كاتب تسلسلي ومسبح قراء سجل الكتابة المسبقة (`WAL`) محدود لـ `libsql`، وحدّ تزامن على مستوى الخادم (`ConcurrencyLimitLayer`) خارج `Router` عبر `build_service` مع `into_make_service_with_connect_info::<SocketAddr>()`، واختبارات ميزانية تخصيص (`tests/allocation_budgets.rs`) عبر `rl-alloc-counter`.

## تشغيل التحقّق على الحل المرجعي

```bash
# من جذر المستودع (أو من داخل capstones/mini-cms-reference/ بحذف --manifest-path):
cargo fmt --manifest-path capstones/mini-cms-reference/Cargo.toml --check
cargo clippy --locked --manifest-path capstones/mini-cms-reference/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path capstones/mini-cms-reference/Cargo.toml
```

يجب أن تنجح جميع اختبارات المراحل الخمس (`stage_01` حتى `stage_05`) واختبارات التحصين وميزانيات التخصيص (`allocation_budgets`) بالكامل دون أي تحذيرات.
