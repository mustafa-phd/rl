# مشروع الجسر التطبيقي: `mini-cms` (بعد المستويين 5 و 6)

**حزمة بداية قابلة للتشغيل والاختبار ومخطط معماري عملي يربط بين [المستوى 5: الويب وقواعد البيانات](../../level-05-web-and-databases/README.md) و[المستوى 6: أمن الويب والتطبيقات](../../level-06-web-and-application-security/README.md) لبناء نظام إدارة محتوى مصغَّر وآمن بلغة Rust (`Rust 2024` / `rustc 1.100.1+`) تحت `#![forbid(unsafe_code)]`.**

> **لماذا هذا الجسر؟** تعلّم `Axum` وقواعد البيانات في المستوى 5، وتعلّم دفاعات مشروع أمان تطبيقات الويب المفتوح (`OWASP`) في المستوى 6، خطوتان أساسيتان؛ لكن الفرق بين حل تمارين منفصلة وبناء خدمة حقيقية يظهر عندما تجتمع **نمذجة النطاق، التفويض الدقيق، رفع الوسائط، القوالب، وواجهات API** داخل تطبيق واحد مترابط.

## حدود مساحة العمل الثلاثية: لماذا نفصل `mini-cms-core` قبل كتابة أي أمر Cargo؟

في المشاريع التعليمية التي تجمع بين **حزمة بداية للمتعلّم** و**حل مرجعي كامل**، يظهر خطأ معماري شائع عند نسخ البنية التحتية المشتركة بين الحزمتين: إذا كُرّر تعريف الأخطاء (`CmsError`) ونماذج النطاق وتجميع الموجّه في مكانين، فإن أي إصلاح أمني أو تحديث في المخطط يضطرّك لتكرار التعديل يدويًا ويزيد خطر الانحراف الصامت بين النسختين. وفي المقابل، لو دُمِجت الشيفرة كلها في حزمة واحدة، لانكشف الحل المرجعي أمام المتعلّم قبل أن يحاول.

لهذا صُمِّمت مساحة العمل [`capstones/Cargo.toml`](../Cargo.toml) على ثلاث حزم متكاملة ذات حدود واضحة:

1. **النواة المشتركة (`capstones/mini-cms-core/`):** تملك البنية التحتية غير المرحلية المشتركة بين الحزمتين بصفتها مصدر الحقيقة الوحيد:
   - الأخطاء والنماذج: تعداد [`CmsError`](../mini-cms-core/src/error.rs) ونماذج النطاق المُتحقَّق منها ([`Slug`](../mini-cms-core/src/models.rs)، `ContentRecord`، `PublicPostView`، `UserAuthRecord`، `UserIdentity`).
   - عقود الويب والمستخلصات: استجابة [`LoginResponse`](../mini-cms-core/src/routes.rs) المحجوبة ودالة `request_id_from_headers` وجدول المسارات الموحّد (`CmsRouteHandlers` و`build_cms_router` و`define_cms_router!`)، مع أغلفة المستخلصات النوعية وعلامات القدرات المغلقة في [`extractors.rs`](../mini-cms-core/src/extractors.rs) ومساعدات اختبار `Axum` المشتركة في `examples/rl-test-utils/src/axum_helpers.rs`.
   - نقاط التوسيع والحالة وتشغيل الخادم: السمة [`ContentHook`](../mini-cms-core/src/hooks.rs)، حاوية [`SharedAppState`](../mini-cms-core/src/state.rs)، وإعدادات تشغيل الخادم والإيقاف السلس المشتركة (`ServerConfig` و`run_cms_server` في [`server.rs`](../mini-cms-core/src/server.rs)).
2. **حزمة البداية التعليمية (`capstones/mini-cms/`):** هذا المجلد نفسه؛ تعيد تصدير الأنواع المشتركة من `mini-cms-core` عبر المسارات العامة نفسها حتى تُترجَم جميع ملفات اختبارات التكامل السبعة في [`capstones/mini-cms-tests/`](../mini-cms-tests/) دون تعديل، بينما تبقى تطبيقات المراحل الخمس محصورة بدقة داخل دوال `todo!("Stage N: ...")` دون أي تسريب للحل المرجعي.
3. **الحل المرجعي الكامل (`capstones/mini-cms-reference/`):** [`capstones/mini-cms-reference/README.md`](../mini-cms-reference/README.md) يعتمد على النواة المشتركة `mini-cms-core` نفسها، ويضم التنفيذ الكامل والمحصّن لجميع المراحل الخمس بحيث تجتاز جميع الاختبارات السبعة للمقارنة والمراجعة بعد المحاولة.

هذا الفصل يضمن نتيجتين معًا: **مصدر حقيقة واحد** للأنواع والأخطاء وعقود الأمان المشتركة داخل `mini-cms-core`، و**عزل تعليمي صارم** يحمي المتعلّم من رؤية الحلول أثناء بناء المراحل داخل `mini-cms`.

| المسار | النطاق / المرحلة | المسؤولية الأساسية |
| --- | --- | --- |
| [`../Cargo.toml`](../Cargo.toml) + [`../mini-cms-core/Cargo.toml`](../mini-cms-core/Cargo.toml) | النواة المشتركة | مساحة عمل Rust 2024 موحّدة (`[workspace.dependencies]` و`[workspace.lints]` تحت `unsafe_code = "forbid"`)، ونواة `mini-cms-core` التي تحتوي `CmsError` ونماذج النطاق و`ContentHook` و`SharedAppState` ومساعدات الموجّه والخادم |
| [`migrations/0001_initial_schema.sql`](migrations/0001_initial_schema.sql)، [`migrations/0002_users_media_audit.sql`](migrations/0002_users_media_audit.sql) | 1 | مخطط الجداول والفهارس (`contents`، `content_revisions`، `slug_redirects`، `taxonomies`، `users`، `media_assets`، `audit_logs`) |
| [`src/db/mod.rs`](src/db/mod.rs)، [`src/db/models.rs`](src/db/models.rs)، [`src/db/content.rs`](src/db/content.rs)، [`src/db/users_media.rs`](src/db/users_media.rs) | 1 | مخزن `libsql` غير المتزامن (كاتب تسلسلي + مسبح قراء سجل الكتابة المسبقة (`WAL`) محدود)، إعادة تصدير نماذج النواة (`Slug`، `UserIdentity`، `UserAuthRecord`، `PublicPostView`)، إسقاطات القراءة الضيقة (`list_published_post_summaries` و`lookup_public_post_view_by_slug`)، المراجعات الإضافية، والقفل التفاؤلي (`version`/`ETag`) |
| [`src/auth.rs`](src/auth.rs) | 2 | تجزئة كلمات المرور بـ **`Argon2id`**، جلسات خادمية موقَّعة فوق `BlindedSessionRegistry` (`DomainHmacVerifier` + تعمية الرموز على المكدس + `SecretString` + تمرير `SessionRegistryError` نوعيًا)، سياسة التحكّم بالوصول المعتمد على الأدوار (`RBAC`) والسمات (`ABAC`) في `can_perform`، ومستخرج `AuthenticatedActor` مع دعم ترويسات `Cookie` المقسّمة في HTTP/2 |
| [`src/templates.rs`](src/templates.rs) + [`templates/`](templates/) | 3 | قوالب `Askama` المصرَّفة وقت الترجمة، مسار `Markdown -> ammonia` الآمن ضد البرمجة النصية عبر المواقع (`XSS`)، وتوليد ترويسة سياسة أمان المحتوى (`CSP`) برقم عشوائي وحيد الاستخدام (`nonce`) لكل طلب عبر `token-primitives` |
| [`src/media.rs`](src/media.rs) | 4 | إعادة تصدير مباشرة لـ `MediaPolicy::try_images` و`MediaFormat` و`MediaValidationError` من `media-primitives` (بتمرير أخطاء نوعي إلى `CmsError::Media`) مع `PreparedMedia`، فحص البايتات السحرية (`Magic Bytes`)، منع اجتياز المسار (`Path Traversal`)، تجريد البيانات الوصفية المضمَّنة في الصور (`EXIF`) ومقاطع `XMP`/`ICCP`/`iCCP` من `JPEG`/`PNG`/`WebP` عبر `ValidatedMedia::strip_metadata()`، والتخزين المعزول بحارس `FileCleanupGuard` |
| [`src/blocking.rs`](src/blocking.rs)، [`src/security.rs`](src/security.rs)، [`src/hooks.rs`](src/hooks.rs)، [`src/routes/`](src/routes/mod.rs) | 5 | منفّذ `BoundedBlockingExecutor` الآمن ضد الإلغاء بنقل `OwnedSemaphorePermit` إلى `spawn_blocking`، حماية تزوير الطلبات عبر المواقع (`CSRF`) عبر `DomainHmacVerifier`، محدّدَي المعدّل ومخزن التكرارية (`CmsIdempotencyStore` فوق `idempotency_primitives::IdempotencyStore`)، سجل نقاط التوسيع `HookRegistry` فوق `mini_cms_core::hooks::ContentHook`، ومستخلصات الحالة النوعية (`CsrfActor` و`AuthorizedActor<C>` و`CsrfAuthorizedActor<C>`) |
| [`src/main.rs`](src/main.rs) | 5 | نقطة تشغيل الخادم القابل للتنفيذ (`CMS_BIND_ADDR`، `CMS_DB_PATH`، `CMS_MEDIA_DIR`) بالاعتماد على `mini_cms_core::server` وإيقاف سلس يحمي الخادم عند فشل تسجيل `SIGINT` |
| [`../mini-cms-tests/stage_01_db_migrations.rs`](../mini-cms-tests/stage_01_db_migrations.rs) ← [`../mini-cms-tests/stage_05_routes_security_hooks.rs`](../mini-cms-tests/stage_05_routes_security_hooks.rs)، [`../mini-cms-tests/stage_05_hardening.rs`](../mini-cms-tests/stage_05_hardening.rs)، [`../mini-cms-tests/allocation_budgets.rs`](../mini-cms-tests/allocation_budgets.rs) | 1–5 | اختبارات تكامل مرحلية، واختبارات التحصين الإنتاجي، واختبارات ميزانيات التخصيص الصفري على المسارات الساخنة |

---

## 1. نموذج البيانات وحدود النطاق (`Data Model & Domain Boundaries`)

يفصل التصميم السليم بين **الهوية الثابتة للمحتوى** (المقال أو الصفحة) و**نسخ التعديل غير القابلة للتغيير** (`Revisions`) حتى لا تضيع المراجعات ولا تختلط المسودات بالنسخة المنشورة.

ولأن هذه النماذج تمثّل العقد المشترك بين قاعدة البيانات وواجهات HTTP واختبارات التكامل، فإن تعريفاتها الصارمة (`Slug` و`ContentRecord` و`PublicPostView` و`UserIdentity` و`UserAuthRecord`) تعيش مرةً واحدة في `mini-cms-core/src/models.rs` وتُعاد تصديرها في `mini-cms` و`mini-cms-reference`.

- **المحتوى (`contents`):** يوحّد المقالات (`post`) والصفحات (`page`) تحت حقل `kind`، ويحتفظ بالمسار الحالي `slug` وحالة النشر (`draft` / `published` / `archived`) ومعرّف النسخة المنشورة حاليًا `published_revision_id`.
- **المراجعات (`content_revisions`):** سجل إضافي فقط (`append-only`) يخزّن عنوان النسخة ومحتوى `Markdown` الخام والكاتب ووقت الإنشاء؛ أي تعديل يُنشئ سطرًا جديدًا مما يتيح التراجع (`rollback`) والتدقيق بسهولة.
- **تاريخ المسارات (`slug_redirects`):** عند تغيير `slug` لمقال منشور، يُسجَّل المسار القديم مع تحويل `301` للمسار الجديد مع قيد `UNIQUE` لمنع التعارض.
- **التصنيفات (`taxonomies` و `content_taxonomies`):** جدول للتصنيفات والوسوم (`category` / `tag`) مع جدول ربط متعدد-إلى-متعدد (`M:N`) وفهارس على `(taxonomy_id, content_id)`.

```sql
CREATE TABLE contents (
    id                    TEXT PRIMARY KEY,
    kind                  TEXT NOT NULL CHECK (kind IN ('post', 'page')),
    slug                  TEXT NOT NULL UNIQUE,
    author_id             TEXT NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('draft', 'published', 'archived')),
    published_revision_id TEXT,
    version               INTEGER NOT NULL DEFAULT 1,
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL
);

CREATE TABLE content_revisions (
    id          TEXT PRIMARY KEY,
    content_id  TEXT NOT NULL REFERENCES contents(id) ON DELETE CASCADE,
    title       TEXT NOT NULL,
    body_md     TEXT NOT NULL,
    editor_id   TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);

CREATE TABLE slug_redirects (
    old_slug    TEXT PRIMARY KEY,
    content_id  TEXT NOT NULL REFERENCES contents(id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL
);
```

لاحظ عمود `version` في جدول `contents`: يُستخدم مع ترويسة `ETag` / `If-Match` لفرض القفل التفاؤلي (`Optimistic Locking`) ومنع محرّرين من مسح تعديلات بعضهما بصمت.

---

## 2. المستخدمون والأدوار والصلاحيات الدقيقة (حسب الدور `RBAC` وحسب سمات المورد `ABAC`)

الخطأ الشائع في أنظمة CMS المبتدئة هو فحص اسم الدور كنص حر (`if user.role == "editor"`). التصميم الإنتاجي يفصل بين **الدور (`Role`)** و**القدرة (`Capability`)** ثم يضيف **فحص ملكية المورد (`ABAC`)** عند حدود الاستعلام.

| الدور (`Role`) | القدرات الممنوحة (`Capabilities`) | شرط المورد (`ABAC`) |
| --- | --- | --- |
| **`Viewer`** | قراءة المحتوى المنشور فقط | لا وصول للمسودات أو لوحة الإدارة |
| **`Author`** | `post:create`، `post:edit:own`، `media:upload` | يعدّل ويحذف مسوداته فقط (`author_id == actor.id`) |
| **`Editor`** | قدرات `Author` + `post:edit:any`، `post:publish`، `taxonomy:manage` | يدير كل المحتوى دون صلاحية إدارة المستخدمين |
| **`Admin`** | كل القدرات + `user:manage`، `audit:read`، `settings:update` | تسجيل إلزامي لكل إجراء حساس في سجل التدقيق |

لتحويل هذا التفويض إلى ضمان وقت الترجمة، نقسّم السياسة إلى ثلاث وحدات صغيرة ونقية قبل أي استعلام قاعدة بيانات:

#### أولًا: تمثيل الأدوار بتعداد مغلق (`Role`)

بدلًا من تمرير سلاسل نصية فضفاضة قد تتسلل إليها أخطاء إملائية، نعرّف تعدادًا مغلقًا يفرض قائمة الأدوار الأربعة وقت الترجمة:

```rust,lib
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Viewer,
    Author,
    Editor,
    Admin,
}
```

يشتق `Role` السمات `Clone` و`Copy` و`PartialEq` و`Eq` لأنه قيمة صغيرة بلا تخصيص كومة، ما يجعل تمريره وفحصه في المسار الساخن مجانيًا، مع تدرّج واضح للصلاحيات من `Viewer` حتى `Admin`.

#### ثانيًا: نمذجة الأفعال وسمات المورد (`Action<'a>`)

القدرة وحدها لا تكفي عند تعديل المسودات أو حذفها؛ لذلك يحمل الفعلان `EditPost` و`DeletePost` معرّف المؤلف `author_id` كمرجع مستعار (`&'a str`) لتطبيق شرط الملكية (`ABAC`) دون نسخ سلاسل نصية:

```rust,lib
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action<'a> {
    ReadPublished,
    CreatePost,
    EditPost { author_id: &'a str },
    DeletePost { author_id: &'a str },
    PublishPost,
    UploadMedia,
    ManageTaxonomy,
    ManageUsers,
    ReadAuditLogs,
}
```

يربط العمر `'a` الحقل `author_id` بمرجع نصي مستعار من سجل قاعدة البيانات دون تخصيص `String` على الكومة، بينما تجمع قائمة الأفعال عمليات المحتوى والوسائط والإدارة في تعداد واحد يفرض فحصها عبر تعبير `match` شامل.

#### ثالثًا: عقد دالة السياسة النقية (`can_perform`)

في [`src/auth.rs`](src/auth.rs) ستبني دالة السياسة النقية ذات التوقيع التالي (مُعلَّمة بـ `todo!` في حزمة البداية لتنفّذها في المرحلة 2):

```rust,ignore
pub fn can_perform(actor_id: &str, role: Role, action: Action<'_>) -> bool
```

تعتمد الدالة على قاعدة **الإغلاق عند الفشل (`Fail-Closed`)**: أي زوج `(role, action)` غير مصرَّح به صراحةً يجب أن يُعيد `false`، وبلا أي تخصيصات على الكومة (`zero heap allocations`):

| الدور (`Role`) | الأفعال المسموح بها (`true`) | الأفعال الممنوعة (`false`) |
| --- | --- | --- |
| **`Viewer`** | `Action::ReadPublished` فقط | كل الأفعال الإدارية والكتابية والرفع والتدقيق |
| **`Author`** | `Action::ReadPublished`، `Action::CreatePost`، `Action::UploadMedia`، و`Action::EditPost` / `Action::DeletePost` **فقط عندما** يتطابق `actor_id == author_id` | تعديل أو حذف مسودة كاتب آخر (`actor_id != author_id`)، النشر (`PublishPost`)، إدارة التصنيفات (`ManageTaxonomy`)، إدارة المستخدمين (`ManageUsers`)، قراءة سجل التدقيق (`ReadAuditLogs`) |
| **`Editor`** | `Action::ReadPublished` وجميع عمليات المحتوى والوسائط والتصنيفات (`CreatePost`، `EditPost` لأي مؤلف، `DeletePost` لأي مؤلف، `PublishPost`، `UploadMedia`، `ManageTaxonomy`) | `Action::ManageUsers` و`Action::ReadAuditLogs` |
| **`Admin`** | جميع أفعال `Action` دون استثناء | لا شيء (مع التزام المسارات بتسجيل العمليات الحساسة في `audit_logs`) |

> **تلميح التحقّق:** بعد كتابة التنفيذ داخل `src/auth.rs`، شغّل `cargo test --manifest-path capstones/Cargo.toml -p mini-cms --test stage_02_auth_rbac` للتحقّق من مصفوفة الصلاحيات ومنع المرجع المباشر غير الآمن للكائنات (`IDOR`)، ثم شغّل `cargo test --manifest-path capstones/Cargo.toml -p mini-cms --test allocation_budgets` للتأكد من صفر تخصيصات في `can_perform`.

### لماذا نبني فوق المكتبات الأمنية المشتركة ومستخلصات الحالة النوعية؟

تكرار كتابة دوال رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`) والترميز ومخازن انتهاء الصلاحية يدويًا داخل كل خدمة يفتح باب أخطاء المقارنة غير ثابتة الزمن، وتسريب الأسرار في `Debug`، ونمو الذاكرة بلا سقف تحت الضغط. وبالمثل، الاعتماد على استدعاء يدوي لفحص `CSRF` و`RBAC` داخل كل معالج مسار يجعل نسيان سطر واحد ثغرة صامتة يصعب اكتشافها بالمراجعة العابرة.

لذلك يعتمد التصميم على ثلاث طبقات متساندة:

- **المكتبات الأمنية المشتركة وتمرير الأخطاء النوعي:** يربط `mini-cms-core` والمشروع حزم [`secret-primitives`](../../examples/secret-primitives/Cargo.toml) و[`token-primitives`](../../examples/token-primitives/Cargo.toml) و[`ttl-store`](../../examples/ttl-store/Cargo.toml) و`session-primitives` و`media-primitives` و[`idempotency-primitives`](../../examples/idempotency-primitives/Cargo.toml) بتمرير نوعي عبر `CmsError::{Media, Idempotency, Session}`.
- **الإنفاذ وقت الترجمة عبر الحالة النوعية (`Typestate Extractors`):** تعيش علامات القدرات المغلقة (`Capability` و`CanCreatePost` و`CanEditPost` و`CanPublishPost` و`CanUploadMedia` و`CanReadAuditLogs` و`EditScope`) في `mini-cms-core/src/extractors.rs`.
  - تبني [`src/routes/extractors.rs`](src/routes/extractors.rs) فوقها المستخلصات `CsrfActor` و`AuthorizedActor<C>` و`CsrfAuthorizedActor<C>` و`ValidatedJson<T>`؛ فلا يقبل أي معالج إدارة `AuthenticatedActor` عاريًا، ويُسقِط `CanEditPost` نطاق التحرير (`EditScope`) فيلغي فروع `Role::Viewer` الميتة وقت الترجمة، بينما يفرض `ValidatedJson` تفكيك `Slug` عند حدود HTTP JSON.
- **عزل التزامن وأقل صلاحية للبيانات:** يغلّف `build_service` الموجّه بـ `ConcurrencyLimitLayer` خارج `Router` عبر `mini_cms_core::routes::wrap_with_concurrency_limit`، وينقل `BoundedBlockingExecutor` تصريح `OwnedSemaphorePermit` إلى `spawn_blocking` لحماية السعة عند الإلغاء.
  - تفصل قاعدة البيانات `UserIdentity` عن `UserAuthRecord` (بحصر `password_hash` في `find_user_for_login`) مع إسقاطات SQL ضيقة (`list_published_post_summaries` و`lookup_public_post_view_by_slug`).

- **دفاع المرجع المباشر غير الآمن للكائنات (`IDOR`) وكسر التفويض على مستوى الكائن (`BOLA`):** عند تنفيذ تعديل كاتب (`Author`)، أدرِج الشرط داخل جملة SQL نفسها (`WHERE id = ?1 AND author_id = ?2`) وأعد `404 Not Found` عند عدم التطابق حتى لا تكشف وجود مسودات الآخرين.
- **مراجعة الدرس المقابل:** [6.2 التفويض والتحكم بالوصول وتسريب البيانات](../../level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md).

---

## 3. خط أنابيب رفع الوسائط وتقديمها بأمان (`Media Upload & Safe Serving`)

رفع الملفات من أخطر الأسطح الهجومية في أي CMS لأنه يجمع بين البرمجة النصية عبر المواقع (`XSS`) و`Path Traversal` واستنزاف الموارد (`DoS`). لا تثق أبدًا بامتداد الملف ولا بترويسة `Content-Type` القادمة من المتصفح.

1. **تحديد الحجم قبل التجميع:** افرض سقفًا صارمًا على حجم جسم الطلب في طبقة `tower` (مثلًا `5 MiB` للصور) قبل قراءته في الذاكرة.
2. **فحص البايتات السحرية (`Magic Bytes`):** تحقق من توقيع الملف الفعلي (`PNG`، `JPEG`، `WebP`) وارفض أي صيغة غير مدرجة في قائمة السماح الصريحة.
3. **التعامل الحذر مع `SVG`:** ملفات الرسوميات المتجهية القابلة للتوسّع (`SVG`) هي مستندات `XML` قادرة على تنفيذ `JavaScript` (البرمجة النصية المخزَّنة عبر المواقع `Stored XSS`)؛ إما ارفضها في المرحلة الأولى أو قدّمها فقط كتحميل (`Content-Disposition: attachment`) من نطاق منفصل.
4. **تجريد بيانات `EXIF` وإعادة الترميز:** أعد ترميز الصورة أو جرّد بيانات `EXIF` لإزالة الإحداثيات الجغرافية والبيانات الوصفية الحساسة.
5. **عزل التخزين والتسمية:** احفظ الملف بمفتاح تخزين عشوائي من **32 محرفًا ست عشريًا صغيرًا** (`16` بايت من مولّد النظام العشوائي المشفَّر `getrandom`) متبوعًا بالامتداد القانوني (مثل `<32-hex>.png`) خارج مجلد الكود والقوالب دون استخدام اسم الملف الأصلي في مسار القرص، وبحماية `FileCleanupGuard` لتنظيف الملفات المؤقتة عند الإلغاء أو الفشل.
6. **ترويسات التقديم الآمن:** قدّم الوسائط بترويسة `X-Content-Type-Options: nosniff` و`Content-Security-Policy: default-src 'none'; sandbox` ويفضّل من نطاق فرعي معزول (`media.example.com`) لا يشارك ملفات تعريف ارتباط الجلسة.

- **مراجعة الدرس المقابل:** [6.4 الحقن ورفع الملفات](../../level-06-web-and-application-security/04-injection-xss-file-upload-and-parsing.md).

---

## 4. القوالب من جهة الخادم والعرض الآمن ضد `XSS`

يجمع الـ CMS بين قوالب HTML ثابتة ومحتوى يحرّره المستخدمون بصيغة `Markdown`، وهنا يقع كثير من المطوّرين في فخ تعطيل التهريب التلقائي (`|safe`) دون تعقيم مسبق.

- **القوالب المصرفة وقت الترجمة (`Askama`):** استخدم `Askama` ليُفحص القالب وقت الترجمة ويُطبَّق التهريب التلقائي (`auto-escaping`) لكل متغير نصي، مع حظر بناء قوالب من مدخلات المستخدم لمنع حقن القوالب من جهة الخادم (`SSTI`).
- **مسار `Markdown → HTML` الآمن:** حوّل `Markdown` إلى `HTML` (مثلًا بـ `pulldown-cmark`) ثم مرّر الناتج إلزاميًا عبر معقّم قائمة سماح (`ammonia`) يحذف `<script>` وسمات `on*` وروابط `javascript:` قبل تخزين النسخة المعقَّمة أو عرضها.
- **سياسة أمان المحتوى (`CSP`):** أرسل ترويسة `Content-Security-Policy` صارمة تعتمد على رقم عشوائي وحيد الاستخدام (`nonce`) لكل طلب وتمنع `unsafe-inline` و`object-src 'none'` وتغلق `frame-ancestors 'none'` ضد اختطاف النقرات (`Clickjacking`).

---

## 5. واجهتا `REST` و `Admin API` وحدود الحماية

افصل صراحةً بين مسارات القراءة العامة (`/api/v1/...` والصفحات العامة) ومسارات الإدارة (`/admin/api/v1/...`) بحيث تحمل كل واجهة سياسة مصادقة وتخزين مؤقت مختلفة.

| السطح | المصادقة والتفويض | التخزين المؤقت والحدود | الحماية الإلزامية |
| --- | --- | --- | --- |
| **صفحات `HTML` العامة الحاملة لـ `CSP nonce` (`GET /posts`، `GET /posts/{slug}`)** | غير مطلوبة (محتوى منشور فقط) | **`Cache-Control: no-store`** إلزاميًا (لمنع أي وسيط أو متصفح من تخزين وإعادة بث `nonce` الخاص بالطلب) + `ETag` اختياري على المقال المفرد دون تفعيل التخزين المشترك + `LIMIT 50` في القوائم | منع تسريب المسودات + `CSP` برقم عشوائي فريد (128 بت) لكل طلب + حد معدل محصور حسب المسار (`RateLimiter`) |
| **واجهة `JSON` العامة والوسائط (`GET /api/v1/...`، `GET /media/{id}`)** | غير مطلوبة (محتوى منشور فقط) | `ETag` + `Cache-Control: public, max-age=60` لمسارات `JSON` (`LIMIT 50`)، و`Cache-Control: public, max-age=31536000, immutable` للوسائط المحصَّنة | منع تسريب المسودات + `nosniff` و`CSP sandbox` للوسائط + حد معدل محصور حسب المسار (`RateLimiter`) |
| **لوحة الإدارة (متصفح)** | ملف تعريف ارتباط للجلسة (`HttpOnly; Secure; SameSite=Lax`) + `RBAC`/`ABAC` | `Cache-Control: no-store` + حد معدل معزول لتسجيل الدخول وحصة رفع لكل مستخدم (`actor.user_id`) | رمز تزوير الطلبات عبر المواقع (`CSRF`) مربوط بالجلسة + قفل تفاؤلي (`If-Match`) |
| **التكامل الآلي بين الآلات (`M2M`)** | مفتاح واجهة برمجة (`API`) محدود الصلاحية (تحقق من رمز مصادقة الرسالة أولًا `MAC-First` بزمن ثابت) | `Idempotency-Key` على عمليات النشر والرفع | حد معدل لكل مفتاح + تدوير بلا توقف |

- **سجل التدقيق (`audit_logs`):** كل عملية حساسة (نشر مقال، تغيير دور مستخدم، حذف وسائط، فشل مصادقة متكرر) تُكتب في جدول إضافي فقط يتضمّن `actor_id` و`action` و`target_id` و`request_id` و`created_at` دون تسجيل الأسرار أو رموز الجلسات.
- **الحدود الوقائية (`Axum` + `tower`):** تُجمَع طبقات `TimeoutLayer` و`ConcurrencyLimitLayer` و`DefaultBodyLimit` مركزيًا عبر `mini_cms_core::routes::assemble_cms_router` و`wrap_with_concurrency_limit` قبل المعالجات حتى لا يُسقط طلب بطيء أو جسم ضخم الخدمة بأكملها.

---

## 6. خارطة التنفيذ المرحلية وتشغيل الاختبارات داخل مساحة العمل

نفّذ المشروع وتحقّق منه تدريجيًا في 5 مراحل مستقلة الاختبار؛ كل مرحلة مربوطة بملف اختبار تكامل حقيقي داخل [`../mini-cms-tests/`](../mini-cms-tests/):

| المرحلة | نطاق التنفيذ ومعيار القبول | أمر تشغيل اختبارات المرحلة (من جذر المستودع) |
| --- | --- | --- |
| **المرحلة 1 (النواة والترحيلات)** | ترحيلات `libsql` المتكافئة، `PRAGMA foreign_keys = ON`، المراجعات الإضافية، القفل التفاؤلي (`ETag`/`version`)، `slug_redirects`، ومقاومة حقن `SQL` | `cargo test --manifest-path capstones/Cargo.toml -p mini-cms --test stage_01_db_migrations` |
| **المرحلة 2 (الهوية و`RBAC`/`ABAC`)** | تجزئة **`Argon2id`**، جلسات `__Host-session` الموقَّعة وتدويرها وإلغاؤها، مصفوفة الصلاحيات، ومنع `IDOR` (`404` لمسودة مستخدم آخر) | `cargo test --manifest-path capstones/Cargo.toml -p mini-cms --test stage_02_auth_rbac` |
| **المرحلة 3 (القوالب و`XSS`)** | قوالب `Askama` + مسار `pulldown-cmark -> ammonia` لتجريد `<script>` و`onerror` و`javascript:` مع ترويسة `CSP` بـ `nonce` | `cargo test --manifest-path capstones/Cargo.toml -p mini-cms --test stage_03_templates_xss` |
| **المرحلة 4 (الوسائط و`EXIF`)** | سقف الحجم، فحص `Magic Bytes`، رفض `HTML`/`SVG` المقنَّعة بـ `.png`، منع اجتياز المسار، تجريد `EXIF`/`tEXt`، والتخزين المعزول | `cargo test --manifest-path capstones/Cargo.toml -p mini-cms --test stage_04_media_uploads` |
| **المرحلة 5 (المسارات والتحصين ونقاط التوسيع)** | فصل المسارات العامة عن `/admin/api/v1`، `CSRF`، `Idempotency-Key`، `RateLimiter` (`429`)، `audit_logs`، `/healthz` و`/readyz`، ومُعترِض دورة النشر الأصيل `ContentHook` | `cargo test --manifest-path capstones/Cargo.toml -p mini-cms --test stage_05_routes_security_hooks` |
| **التحصين الإنتاجي (`Hardening`)** | عزل محدّد معدل تسجيل الدخول، حصص الرفع لكل مستخدم، ترويسات `Cookie` المقسّمة في HTTP/2، عقود `IdempotencyLease` الذرّية، ترحيل `Argon2id` دون تجويع `/healthz`، القراءة المحدودة، وتنظيف الملفات عند فشل قاعدة البيانات | `cargo test --manifest-path capstones/Cargo.toml -p mini-cms --test stage_05_hardening` |
| **ميزانيات التخصيص (`Allocation Budgets`)** | التحقّق عبر `rl-alloc-counter` من صفر تخصيصات على الكومة في `CmsAppState::clone` و`RateLimiter::check`/`check_parts` و`parse_if_match_version` وإعادة تشغيل `reserve_cms_idempotency` و`can_perform` | `cargo test --manifest-path capstones/Cargo.toml -p mini-cms --test allocation_budgets` |

- **حدّ التوسعة الأصيل (`Native Trait Boundary`):** تعرّف [`mini-cms-core/src/hooks.rs`](../mini-cms-core/src/hooks.rs) السمة `ContentHook: Send + Sync` (`on_before_publish` / `on_after_publish`) كـ **نقطة توسيع** ومُعترِض لدورة النشر آمن بالأنواع في Rust دون تحميل شيفرات ديناميكية غير موثوقة، بينما تبني [`src/hooks.rs`](src/hooks.rs) سجلّ `HookRegistry` الذي يدير هذه المعترِضات ويشغّلها بالترتيب.
- **التحقق الشامل على مستوى مساحة العمل (`capstones/Cargo.toml`):**
  على نسخة نظيفة من حزمة البداية `capstones/mini-cms/` قبل كتابة أي شيفرة، يجب أن ينجح التنسيق (`fmt`) وفحص `clippy` واختبارات النواة المشتركة `mini-cms-core` وترجمة اختبارات البداية (`--no-run`) **دون أي تحذيرات**، بينما يُبلّغ تشغيل اختبارات حزمة البداية عن فشل المراحل حتى تبدأ بتنفيذ المرحلة 1 تدريجيًا:

```bash
# من جذر المستودع عبر مساحة العمل capstones/Cargo.toml:
cargo fmt --manifest-path capstones/Cargo.toml --all -- --check
cargo clippy --locked --manifest-path capstones/Cargo.toml --workspace --all-targets -- -D warnings
cargo test --locked --manifest-path capstones/Cargo.toml -p mini-cms-core
cargo test --locked --manifest-path capstones/Cargo.toml -p mini-cms --no-run
cargo test --locked --manifest-path capstones/Cargo.toml -p mini-cms --test stage_01_db_migrations
```

ولمراجعة الحل المرجعي الكامل والتحقق من اجتياز جميع المراحل الخمس (بما فيها اختبارات التحصين وميزانيات التخصيص وعزل `ConnectInfo` بين عناوين `IP` مستقلة):

```bash
# من جذر المستودع:
cargo test --locked --manifest-path capstones/Cargo.toml -p mini-cms-reference
```

---

## 7. حدود النطاق الصادقة: الفجوة بين `mini-cms` التعليمي ومنصّات النشر المؤسسية

بناء `mini-cms` ناجح بلغة Rust إنجاز هندسي ممتاز يُثبت إتقانك للويب وقواعد البيانات والأمن التطبيقي، لكنه **مشروع جسر تعليمي مركّز وليس بديلًا كاملًا عن منصّات إدارة المحتوى المؤسسية الكبرى**. الفجوة بين مشروع تخرّج نظيف ومنظومة إنتاجية ناضجة هي فجوة نظام بيئي وتشغيل، وليست مجرد كود:

| البُعد | ما يغطّيه مشروع `mini-cms` | ما تتطلبه منصّة نشر مؤسسية شاملة |
| --- | --- | --- |
| **منظومة الإضافات والقوالب** | ميزات مدمجة ومحددة مسبقًا مع نقاط توسيع ثابتة وقت الترجمة | آلاف الإضافات الخارجية، استقرار واجهات نقاط التوسيع و`API`، وعزل الإضافات غير الموثوقة |
| **التوافق العكسي طويل الأمد** | مخطط حديث بلا ديون تاريخية | الحفاظ على عمل مواقع وإضافات كُتبت قبل 10–15 سنة دون كسرها مع التحديثات |
| **تعدد المستأجرين والاستضافة** | نشر واحد لفريق أو مؤسسة واحدة | عزل عشرات الآلاف من المواقع المتعددة (`Multisite`) وتحديثات تلقائية آمنة على استضافات مشتركة |
| **تجربة التحرير والتدويل** | محرر `Markdown` نظيف وواجهات أساسية | محرر كتل بصري معقّد (`Block Editor`)، دعم عشرات اللغات والتدويل (`i18n`)، ومعايير إتاحة الوصول (`a11y`) |
| **التشغيل المستمر (`Ops`)** | تشغيل محلي أو خادم واحد مع `/healthz` | ترحيلات بلا توقف، إبطال ذاكرة التخزين المؤقت على شبكة توصيل المحتوى (`CDN`) عالمية، نسخ احتياطي واستعادة، واستجابة لحوادث الإنتاج |

---

## التنقّل

- **المستوى 5:** [واجهات الويب، بروتوكول الاستدعاء البعيد `gRPC`، `GraphQL`، وقواعد البيانات](../../level-05-web-and-databases/README.md)
- **المستوى 6:** [أمن الويب وثغرات التطبيقات و OWASP بلغة Rust](../../level-06-web-and-application-security/README.md)
- **تمارين الحكم الهندسي:** [مختبر حكم Principal (`principal-judgment/`)](../../principal-judgment/README.md)
- **الصفحة الرئيسية للمرجع:** [دليل المستودع الرئيسي](../../README.md)
