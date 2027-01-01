# الحل المرجعي الكامل — مشروع نظام إدارة المحتوى المصغّر (`mini-cms-reference`)

هذا المجلد يحتوي على **التنفيذ المرجعي الكامل والمحصّن** لمشروع نظام إدارة المحتوى المصغّر (`mini-cms`)، وهو مخصّص للمقارنة بعد أن تحاول بناء المراحل الخمس بنفسك داخل [`capstones/mini-cms/`](../mini-cms/README.md).

## ما يميّز هذا الحل المرجعي

### الأمان والتحكّم بالوصول

- **حالة تطبيق أحادية الـ `Arc` (`CmsAppState`):** تُغلَّف جميع مكونات الحالة المشتركة داخل `Arc<CmsAppStateInner>` واحد بحيث يستهلك استنساخ `State<CmsAppState>` لكل طلب HTTP زيادة مرجعية ذرّية واحدة وصفر تخصيصات على الكومة.
- **تكرارية ذرّية (`CmsIdempotencyStore`):** اسم مستعار مباشر فوق `idempotency_primitives::IdempotencyStore` عبر `reserve_cms_idempotency` يمنح عقد `InFlight` محميًا بـ `Drop`، ويقارن بصمة `SHA-256` بزمن ثابت (`CtDigest32`) مع تمرير `IdempotencyError` نوعيًا إلى `CmsError::Idempotency` وإعادة `ETag` بصفر تخصيصات.
- **تخزين مؤقت آمن مع رقم سياسة أمان المحتوى (`CSP nonce`):** تفرض مسارات `HTML` العامة (`/posts` و`/posts/{slug}`) ترويسة `Cache-Control: no-store` لمنع إعادة بث الـ `nonce`، بينما تستخدم مسارات `JSON` العامة `max-age=60` والوسائط `max-age=31536000, immutable`.
- **مكتبات الأمان المشتركة:** يعتمد المشروع مباشرةً على `secret-primitives` و`token-primitives` و`ttl-store` و`session-primitives` (`BlindedSessionRegistry`) و`media-primitives` (`MediaPolicy` و`MediaFormat`) و`idempotency-primitives` مع تمرير أخطائها نوعيًا إلى `CmsError::{Media, Idempotency, Session}`.
- **عقود التوجيه والمستخلصات وتشغيل الخادم من `mini-cms-core`:** يُعرَّف `LoginResponse` و`request_id_from_headers` وجدول المسارات الموحّد (`CmsRouteHandlers` / `define_cms_router!`) وأغلفة المستخلصات النوعية (`CsrfActor` و`AuthorizedActor<C>` و`CsrfAuthorizedActor<C>` و`ValidatedJson<T>`) وإقلاع الخادم (`run_cms_server`) مرةً واحدة داخل `capstones/mini-cms-core`، بينما تحصر الحزمة المرجعية وحزمة البداية شيفرتهما في تنفيذ المراحل الخمس دون تكرار سباكة التوجيه.
- **مستخلصات الحالة النوعية وإسقاط الصلاحيات في Axum:** يفرض التحقّق من الحماية ضد تزوير الطلبات عبر المواقع (`CsrfActor`) والصلاحيات (`AuthorizedActor<C>` و`CsrfAuthorizedActor<C>`) وقت الترجمة مع دعم ترويسات `Cookie` المقسّمة في HTTP/2، ويُسقِط `Capability::Projection` نطاق التعديل (`EditScope::Any` أو `EditScope::OwnOnly`) مباشرةً لـ `CanEditPost` دون فروع `Role::Viewer` غير قابلة للوصول.

### عزل التزامن وأقل صلاحية للبيانات

- **عزل خوارزمية تجزئة كلمات المرور مكثّفة الذاكرة (`Argon2id`) والوسائط بـ `BoundedBlockingExecutor`:** تُغلَّف `Arc<Semaphore>` (بسعة 4) داخل `BoundedBlockingExecutor` دون كشف `Semaphore` خام للمسارات. ينقل `run_blocking` تصريحًا مملوكًا (`OwnedSemaphorePermit`) عبر `acquire_owned().await` إلى داخل `spawn_blocking` ليبقى محجوزًا حتى انتهاء العمل ولو انقطع العميل، مع تجزئة وهمية ثابتة لرفض المستخدم غير الموجود.
- **فصل بيانات الاعتماد وإسقاطات القراءة الضيقة:** يُفصل المستخدم بين `UserIdentity` الخالي من `password_hash` (`find_user_identity_by_id` للمستخلص `AuthenticatedActor`) و`UserAuthRecord` المحصور بـ `find_user_for_login`. وتجلب `/posts` عمودَي `c.slug` و`r.title` فقط عبر `list_published_post_summaries` بلا `body_md`، بينما تجلب `/posts/{slug}` المقال واسم المؤلف باستعلام `LEFT JOIN users` واحد مع `"unknown"` عند الغياب.

### الوسائط والتزامن والأداء

- **تغليف النطاق وإزالة البيانات الوصفية:** يحمي `Slug` و`MediaPolicy` و`PreparedMedia` و`ContentRecord` عبر مُنشئات مُتحقَّق منها، ويفكّك `Slug` مباشرةً عند حدود طلبات JSON عبر `ValidatedJson` (مع إرجاع `400 Bad Request` للمدخلات غير الصالحة وتمرير `Slug` إلى `CmsStore`)، ويزيل البيانات الوصفية في الصور (`JPEG`/`PNG`/`WebP`) بلغة Rust الخالصة دون كود غير آمن (`#![forbid(unsafe_code)]`).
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
