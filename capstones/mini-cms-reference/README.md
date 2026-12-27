# الحل المرجعي الكامل — مشروع نظام إدارة المحتوى المصغّر (`mini-cms-reference`)

هذا المجلد يحتوي على **التنفيذ المرجعي الكامل والمحصّن** لمشروع نظام إدارة المحتوى المصغّر (`mini-cms`)، وهو مخصّص للمقارنة بعد أن تحاول بناء المراحل الخمس بنفسك داخل [`capstones/mini-cms/`](../mini-cms/README.md).

## ما يميّز هذا الحل المرجعي

- **حالة تطبيق أحادية الـ `Arc` (`CmsAppState`):** تُغلَّف جميع مكونات الحالة المشتركة داخل `Arc<CmsAppStateInner>` واحد بحيث يستهلك استنساخ `State<CmsAppState>` لكل طلب HTTP زيادة مرجعية ذرّية واحدة وصفر تخصيصات على الكومة.
- **عزل خوارزمية تجزئة كلمات المرور مكثّفة الذاكرة (`Argon2id`) عن خيوط Tokio:** تُرحَّل عمليات التحقّق من كلمات المرور (`verify_password`) إلى مسبح الخيوط الحاجزة عبر `tokio::task::spawn_blocking` تحت حراسة `tokio::sync::Semaphore` محدود السعة، مع تجزئة وهمية ثابتة محسوبة مسبقًا لرفض أسماء المستخدمين غير الموجودة بزمن ثابت دون حجب خيوط التنفيذ غير المتزامن.
- **تكرارية ذرّية (`IdempotencyStore`) بلا فجوة زمن الفحص مقابل زمن الاستخدام (`TOCTOU`):** يستبدل المخزن الفحص المنفصل بآلة حالة ذرّية (`reserve_or_get`) تمنح عقد إيجار مؤقتًا (`InFlight`) محميًا بحارس تراجع تلقائي عند الإسقاط (`Drop`)، وتتحقّق من بصمة `SHA-256` لجسم الطلب (مع إرجاع `409 Conflict` عند التضارب أو التكرار المتزامن)، وتعيد ترويسة `ETag` من `HeaderValue` مُتحقَّق منه مسبقًا بصفر تخصيصات كومة.
- **مكتبات الأمان المشتركة في المسار**: يعتمد على `secret-primitives` (`DomainHmacVerifier` + `SecretString`) و `token-primitives` (`base64url_encode` / `base64url_decode`) و `ttl-store` (`BoundedTtlStore` و `KeyedTtlStore` مع `OverflowPolicy`).
- **مستخلصات الحالة النوعية في Axum**: يفرض التحقّق من الحماية ضد تزوير الطلبات (`CsrfActor`) والصلاحيات (`AuthorizedActor<C>` و `CsrfAuthorizedActor<C>`) عند وقت الترجمة.
- **تغليف النطاق وقراءة الوسائط المحدودة وإزالة بيانات `WebP`**: يحمي `Slug` و `MediaPolicy` و `PreparedMedia` و `ContentRecord` عبر مُنشئات مُتحقَّق منها، ويزيل البيانات الوصفية المضمَّنة في الصور (`EXIF`) ومقاطع `XMP ` و`ICCP` من ملفات `WebP` بلغة Rust الخالصة دون كود غير آمن (`#![forbid(unsafe_code)]`)، ويفرض حدّ المعدّل وقراءة قرص محدودة (`MediaStorage::read_bounded` عبر فحص حجم الملف و`AsyncReadExt::take(max_bytes + 1)`) على تقديم الوسائط.
- **تزامن قاعدة البيانات والذاكرة وميزانيات التخصيص**: يجمع بين كاتب تسلسلي ومسبح قراء سجل الكتابة المسبقة (`WAL`) محدود لـ `libsql`، وحدّ تزامن على مستوى الخادم (`ConcurrencyLimitLayer`) خارج `Router` عبر `build_service`، واختبارات ميزانية تخصيص (`tests/allocation_budgets.rs`) عبر `rl-alloc-counter`.

## تشغيل التحقّق على الحل المرجعي

```bash
cd capstones/mini-cms-reference
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

يجب أن تنجح جميع اختبارات المراحل الخمس (`stage_01` حتى `stage_05`) واختبارات التحصين وميزانيات التخصيص (`allocation_budgets`) بالكامل دون أي تحذيرات.
