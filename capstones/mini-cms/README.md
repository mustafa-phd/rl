# مشروع الجسر التطبيقي: `mini-cms` (بعد المستويين 5 و 6)

**مخطط معماري عملي يربط بين [المستوى 5: الويب وقواعد البيانات](../../level-05-web-and-databases/README.md) و[المستوى 6: أمن الويب والتطبيقات](../../level-06-web-and-application-security/README.md) لبناء نظام إدارة محتوى مصغَّر وآمن بلغة Rust (`Rust 2024` / `rustc 1.100.1+`).**

> **لماذا هذا الجسر؟** تعلّم `Axum` وقواعد البيانات في المستوى 5، وتعلّم دفاعات `OWASP` في المستوى 6، خطوتان أساسيتان؛ لكن الفرق بين حل تمارين منفصلة وبناء خدمة حقيقية يظهر عندما تجتمع **نمذجة النطاق، التفويض الدقيق، رفع الوسائط، القوالب، وواجهات API** داخل تطبيق واحد مترابط.

---

## 1. نموذج البيانات وحدود النطاق (`Data Model & Domain Boundaries`)

يفصل التصميم السليم بين **الهوية الثابتة للمحتوى** (المقال أو الصفحة) و**نسخ التعديل غير القابلة للتغيير** (`Revisions`) حتى لا تضيع المراجعات ولا تختلط المسودات بالنسخة المنشورة.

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

## 2. المستخدمون والأدوار والصلاحيات الدقيقة (`RBAC` + `ABAC`)

الخطأ الشائع في أنظمة CMS المبتدئة هو فحص اسم الدور فقط (`if user.role == "editor"`). التصميم الإنتاجي يفصل بين **الدور (`Role`)** و**القدرة (`Capability`)** ثم يضيف **فحص ملكية المورد (`ABAC`)** عند حدود الاستعلام.

| الدور (`Role`) | القدرات الممنوحة (`Capabilities`) | شرط المورد (`ABAC`) |
| --- | --- | --- |
| **`Viewer`** | قراءة المحتوى المنشور فقط | لا وصول للمسودات أو لوحة الإدارة |
| **`Author`** | `post:create`، `post:edit:own`، `media:upload` | يعدّل ويحذف مسوداته فقط (`author_id == actor.id`) |
| **`Editor`** | قدرات `Author` + `post:edit:any`، `post:publish`، `taxonomy:manage` | يدير كل المحتوى دون صلاحية إدارة المستخدمين |
| **`Admin`** | كل القدرات + `user:manage`، `audit:read`، `settings:update` | تسجيل إلزامي لكل إجراء حساس في سجل التدقيق |

لتحويل هذا التفويض إلى ضمان وقت الترجمة، نغلّف الفحص في دالة سياسة نقية قبل أي استعلام قاعدة بيانات، ولا نكتفي بفحص الواجهة الأمامية:

```rust,lib
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role { Viewer, Author, Editor, Admin }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action { EditPost { author_id: u64 }, PublishPost, ManageUsers }

pub fn can_perform(actor_id: u64, role: Role, action: Action) -> bool {
    match (role, action) {
        (Role::Admin, _) => true,
        (Role::Editor, Action::EditPost { .. } | Action::PublishPost) => true,
        (Role::Author, Action::EditPost { author_id }) => actor_id == author_id,
        _ => false,
    }
}
```

- **دفاع `IDOR`/`BOLA`:** عند تنفيذ تعديل كاتب (`Author`)، أدرِج الشرط داخل جملة SQL نفسها (`WHERE id = ?1 AND author_id = ?2`) وأعد `404 Not Found` عند عدم التطابق حتى لا تكشف وجود مسودات الآخرين.
- **مراجعة الدرس المقابل:** [6.2 التفويض والتحكم بالوصول وتسريب البيانات](../../level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md).

---

## 3. خط أنابيب رفع الوسائط وتقديمها بأمان (`Media Upload & Safe Serving`)

رفع الملفات من أخطر الأسطح الهجومية في أي CMS لأنه يجمع بين `XSS` و`Path Traversal` واستنزاف الموارد (`DoS`). لا تثق أبدًا بامتداد الملف ولا بترويسة `Content-Type` القادمة من المتصفح.

1. **تحديد الحجم قبل التجميع:** افرض سقفًا صارمًا على حجم جسم الطلب في طبقة `tower` (مثلًا `5 MiB` للصور) قبل قراءته في الذاكرة.
2. **فحص البايتات السحرية (`Magic Bytes`):** تحقق من توقيع الملف الفعلي (`PNG`، `JPEG`، `WebP`) وارفض أي صيغة غير مدرجة في قائمة السماح الصريحة.
3. **التعامل الحذر مع `SVG`:** ملفات `SVG` هي مستندات `XML` قادرة على تنفيذ `JavaScript` (`Stored XSS`)؛ إما ارفضها في المرحلة الأولى أو قدّمها فقط كتحميل (`Content-Disposition: attachment`) من نطاق منفصل.
4. **تجريد بيانات `EXIF` وإعادة الترميز:** أعد ترميز الصورة أو جرّد بيانات `EXIF` لإزالة الإحداثيات الجغرافية والبيانات الوصفية الحساسة.
5. **عزل التخزين والتسمية:** احفظ الملف باسم مولَّد عشوائيًا (`UUID v4`) خارج مجلد الكود والقوالب (أو في دلو تخزين كائنات معزول) دون استخدام اسم الملف الأصلي في مسار القرص.
6. **ترويسات التقديم الآمن:** قدّم الوسائط بترويسة `X-Content-Type-Options: nosniff` و`Content-Security-Policy: default-src 'none'; sandbox` ويفضّل من نطاق فرعي معزول (`media.example.com`) لا يشارك ملفات تعريف ارتباط الجلسة.

- **مراجعة الدرس المقابل:** [6.4 الحقن ورفع الملفات](../../level-06-web-and-application-security/04-injection-xss-file-upload-and-parsing.md).

---

## 4. القوالب من جهة الخادم والعرض الآمن ضد `XSS`

يجمع الـ CMS بين قوالب HTML ثابتة ومحتوى يحرّره المستخدمون بصيغة `Markdown`، وهنا يقع كثير من المطوّرين في فخ تعطيل التهريب التلقائي (`|safe`) دون تعقيم مسبق.

- **القوالب المصرفة وقت الترجمة (`Askama`):** استخدم `Askama` ليُفحص القالب وقت الترجمة ويُطبَّق التهريب التلقائي (`auto-escaping`) لكل متغير نصي، مع حظر بناء قوالب من مدخلات المستخدم لمنع `SSTI`.
- **مسار `Markdown → HTML` الآمن:** حوّل `Markdown` إلى `HTML` (مثلًا بـ `pulldown-cmark`) ثم مرّر الناتج إلزاميًا عبر معقّم قائمة سماح (`ammonia`) يحذف `<script>` وسمات `on*` وروابط `javascript:` قبل تخزين النسخة المعقَّمة أو عرضها.
- **سياسة أمان المحتوى (`CSP`):** أرسل ترويسة `Content-Security-Policy` صارمة تعتمد على `nonce` لكل طلب وتمنع `unsafe-inline` و`object-src 'none'` وتغلق `frame-ancestors 'none'` ضد `Clickjacking`.

---

## 5. واجهتا `REST` و `Admin API` وحدود الحماية

افصل صراحةً بين مسارات القراءة العامة (`/api/v1/...` والصفحات العامة) ومسارات الإدارة (`/admin/api/v1/...`) بحيث تحمل كل واجهة سياسة مصادقة وتخزين مؤقت مختلفة.

| السطح | المصادقة والتفويض | التخزين المؤقت والحدود | الحماية الإلزامية |
| --- | --- | --- | --- |
| **الواجهة العامة (`GET`)** | غير مطلوبة (محتوى منشور فقط) | `ETag` + `Cache-Control: public` + `Keyset Pagination` | منع تسريب المسودات + حد معدل لكل IP |
| **لوحة الإدارة (متصفح)** | ملف تعريف ارتباط للجلسة (`HttpOnly; Secure; SameSite=Lax`) + `RBAC`/`ABAC` | `Cache-Control: no-store` | رمز `CSRF` مربوط بالجلسة + `Fetch Metadata` |
| **التكامل الآلي (`M2M`)** | مفتاح API محدود الصلاحية (تحقق `MAC-First` ثابت الزمن) | `Idempotency-Key` على عمليات النشر والرفع | حد معدل لكل مفتاح + تدوير بلا توقف |

- **سجل التدقيق (`audit_logs`):** كل عملية حساسة (نشر مقال، تغيير دور مستخدم، حذف وسائط، فشل مصادقة متكرر) تُكتب في جدول إضافي فقط يتضمّن `actor_id` و`action` و`target_id` و`request_id` و`created_at` دون تسجيل الأسرار أو رموز الجلسات.
- **الحدود الوقائية (`tower`):** ركّب `TimeoutLayer` و`ConcurrencyLimitLayer` و`RequestBodyLimitLayer` قبل المعالجات حتى لا يُسقط طلب بطيء واحد الخدمة بأكملها.

---

## 6. خارطة التنفيذ المرحلية ومعايير القبول

نفّذ المشروع تدريجيًا في 5 مراحل قابلة للاختبار بدل محاولة بناء كل شيء دفعة واحدة:

1. **المرحلة 1 (النواة والتخزين):** مخطط SQL، ترحيلات (`migrations`)، عمليات CRUD للمحتوى والمراجعات، واختبارات تكامل تتحقق من `ETag` و`slug_redirects`.
2. **المرحلة 2 (الهوية والتفويض):** تسجيل الدخول باستخدام خوارزمية تجزئة كلمات المرور مكثّفة الذاكرة **`Argon2id`**، وملفات تعريف ارتباط آمنة للجلسة، وحارس `RBAC`/`ABAC`، مع اختبارات تؤكد منع `IDOR` (إرجاع `404` لمسودة مستخدم آخر).
3. **المرحلة 3 (العرض والقوالب):** قوالب `Askama` + مسار `Markdown → ammonia`، مع اختبار يؤكد تجريد `<script>alert(1)</script>` و`javascript:alert(1)`.
4. **المرحلة 4 (الوسائط):** نقطة رفع تتحقق من الحجم والـ `Magic Bytes` وتجريد `EXIF`، واختبار يرفض ملف `HTML` مقنَّع بامتداد `.png`.
5. **المرحلة 5 (التحصين والتدقيق):** `CSRF`، `Rate Limiting`، `Idempotency-Key`، سجل `audit_logs`، وفحص `/healthz` و`/readyz`.

---

## 7. حدود النطاق الصادقة: الفجوة بين `mini-cms` التعليمي ومنصّات النشر المؤسسية

بناء `mini-cms` ناجح بلغة Rust إنجاز هندسي ممتاز يُثبت إتقانك للويب وقواعد البيانات والأمن التطبيقي، لكنه **مشروع جسر تعليمي مركّز وليس بديلًا كاملًا عن منصّات إدارة المحتوى المؤسسية الكبرى**. الفجوة بين مشروع تخرّج نظيف ومنظومة إنتاجية ناضجة هي فجوة نظام بيئي وتشغيل، وليست مجرد كود:

| البُعد | ما يغطّيه مشروع `mini-cms` | ما تتطلبه منصّة نشر مؤسسية شاملة |
| --- | --- | --- |
| **منظومة الإضافات والقوالب** | ميزات مدمجة ومحددة مسبقًا في كود واحد | آلاف الإضافات الخارجية، استقرار واجهات `Hooks`/`API`، وعزل الإضافات غير الموثوقة |
| **التوافق العكسي طويل الأمد** | مخطط حديث بلا ديون تاريخية | الحفاظ على عمل مواقع وإضافات كُتبت قبل 10–15 سنة دون كسرها مع التحديثات |
| **تعدد المستأجرين والاستضافة** | نشر واحد لفريق أو مؤسسة واحدة | عزل عشرات الآلاف من المواقع (`Multisite`) وتحديثات تلقائية آمنة على استضافات مشتركة |
| **تجربة التحرير والتدويل** | محرر `Markdown` نظيف وواجهات أساسية | محرر كتل بصري معقّد (`Block Editor`)، دعم عشرات اللغات (`i18n`)، ومعايير إتاحة (`a11y`) |
| **التشغيل المستمر (`Ops`)** | تشغيل محلي أو خادم واحد مع `/healthz` | ترحيلات بلا توقف، إبطال ذاكرة التخزين المؤقت على `CDN` عالمي، نسخ احتياطي واستعادة، واستجابة لحوادث الإنتاج |

---

## التنقّل

- **المستوى 5:** [واجهات الويب، gRPC، GraphQL، وقواعد البيانات](../../level-05-web-and-databases/README.md)
- **المستوى 6:** [أمن الويب وثغرات التطبيقات و OWASP بلغة Rust](../../level-06-web-and-application-security/README.md)
- **تمارين الحكم الهندسي:** [مختبر حكم Principal (`principal-judgment/`)](../../principal-judgment/README.md)
- **الصفحة الرئيسية للمرجع:** [دليل المستودع الرئيسي](../../README.md)
