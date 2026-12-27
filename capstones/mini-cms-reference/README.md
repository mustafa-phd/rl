# الحل المرجعي الكامل — مشروع نظام إدارة المحتوى المصغّر (`mini-cms-reference`)

هذا المجلد يحتوي على **التنفيذ المرجعي الكامل والمحصّن** لمشروع نظام إدارة المحتوى المصغّر (`mini-cms`)، وهو مخصّص للمقارنة بعد أن تحاول بناء المراحل الخمس بنفسك داخل [`capstones/mini-cms/`](../mini-cms/README.md).

## ما يميّز هذا الحل المرجعي

- **مكتبات الأمان المشتركة في المسار**: يعتمد على `secret-primitives` (`DomainHmacVerifier` + `SecretString`) و `token-primitives` (`base64url_encode` / `base64url_decode`) و `ttl-store` (`BoundedTtlStore` و `KeyedTtlStore` مع `OverflowPolicy`).
- **مستخلصات الحالة النوعية في Axum**: يفرض التحقّق من الحماية ضد تزوير الطلبات (`CsrfActor`) والصلاحيات (`AuthorizedActor<C>` و `CsrfAuthorizedActor<C>`) عند وقت الترجمة.
- **تغليف النطاق وإزالة بيانات WebP**: يحمي `Slug` و `MediaPolicy` و `PreparedMedia` و `ContentRecord` عبر مُنشئات مُتحقَّق منها، ويزيل البيانات الوصفية المضمَّنة في الصور (`EXIF`) ومقاطع `XMP ` و`ICCP` من ملفات `WebP` بلغة Rust الخالصة دون كود غير آمن (`#![forbid(unsafe_code)]`).
- **تزامن قاعدة البيانات والذاكرة**: يجمع بين كاتب تسلسلي ومسبح قراء سجل الكتابة المسبقة (`WAL`) محدود لـ `libsql`، وأقفال `std::sync` قصيرة المدة بدون استنساخات زائدة، وحدّ تزامن على مستوى الخادم (`ConcurrencyLimitLayer`) خارج `Router` عبر `build_service`.

## تشغيل التحقّق على الحل المرجعي

```bash
cd capstones/mini-cms-reference
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

يجب أن تنجح جميع اختبارات المراحل الخمس (`stage_01` حتى `stage_05`) بالكامل دون أي تحذيرات.
