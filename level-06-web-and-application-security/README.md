# المستوى 6: أمن الويب وثغرات التطبيقات و`OWASP` بلغة Rust

**دليل هندسي مستقل لأمن تطبيقات الويب (`AppSec`) يحوّل فئات الهجوم السبعين (70 فئة) في مصفوفة مشروع أمان تطبيقات الويب المفتوح (`OWASP` — `2020–2026`) إلى دفاعات معمارية قابلة للتحقق تحت `#![forbid(unsafe_code)]`.**

> **كورس مستقل بذاته:** يمكنك دراسة هذا المستوى مباشرةً دون إتمام المستويات السابقة؛ جميع بدائيات Rust الأمنية المطلوبة (`Typestate` و`PhantomData` و`mod sealed` و`Redacted<T>` والأعمار `'a` والمقارنة والتبديل الذرّي (`CAS`) و`impl Trait`) مشروحة في موضعها. للتعمّق راجع [المستوى 2](../level-02-domain-and-abstractions/README.md) و[المستوى 5](../level-05-web-and-databases/README.md).

## الكفاءات الهندسية المكتسبة بعد الإتمام

- تصميم مصادقة واسترداد حسابات مقاومَين للاستيلاء على الحسابات (`ATO`) والتصيّد عبر معيار مصادقة الويب المقاوم للتصيّد (`WebAuthn`)/`Passkeys`، وخوارزمية تجزئة كلمات المرور مكثّفة الذاكرة (`Argon2id`) مع `Pepper` وتحييد توقيت الدخول، و`ActionTicket<K>` و`Typestate`، واتصالات بروتوكول أمان طبقة النقل المتبادل (`mTLS`) وإثبات حيازة المفتاح (`DPoP`).
- فرض عزل المستأجرين والتفويض وقت الترجمة عبر `TenantScoped<T>` والرفض الافتراضي ونماذج التحكّم بالوصول المعتمد على الأدوار (`RBAC`) والسمات (`ABAC`) والعلاقات (`ReBAC`) ومحرّكات السياسات (`Cedar`/`OPA`) ومحاذاة الأمان على مستوى الصف (`PostgreSQL RLS`)، وحماية الأسرار بـ `Secret<T>` و`Redacted<T>`.
- بناء دفاعات متعددة الطبقات ضد تزوير الطلبات عبر المواقع (`CSRF`) ومشاركة الموارد عبر الأصول (`CORS`) واختطاف اتصال `WebSocket` عبر المواقع (`CSWSH`)، وإغلاق الحقن (`SQLi` والبرمجة النصية عبر المواقع `XSS` وحقن القوالب `SSTI` و`XXE`) ورفع الملفات (`Zip Slip` وفحص حاويات `PNG`/`JPEG`) وهجمات التعبيرات النمطية (`ReDoS`).
- صدّ هجمات البروتوكولات والشبكة: تزوير الطلبات من جهة الخادم (`SSRF`) وإعادة ربط `DNS` (`PinnedPublicEndpoint`)، وتهريب `HTTP/1.1`/`HTTP/2`/`HTTP/3`، وتسميم الذاكرة المخبأة وفجوة زمن الفحص مقابل زمن الاستخدام (`TOCTOU`)/`CAS`، وتوقيع `Webhooks` الداخلي وحراس واجهات الاستعلام (`GraphQL`).
- ربط فئات الهجوم السبعين (70 فئة) في مصفوفة `OWASP (2020–2026)` (الويب، `API 2023`، خطوط التكامل والنشر المستمر `CI/CD`، `Kubernetes`، النماذج اللغوية الكبيرة (`LLM`)، والوكلاء `Agentic 2026`) ببراهين معمارية قابلة للاختبار تحت `#![forbid(unsafe_code)]`.

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي أمن التطبيقات (`AppSec`) ومطوّري الخوادم في Rust الراغبين في تحويل ثغرات `OWASP` إلى دفاعات مبرهنة بالأنواع واختبارات هجومية-دفاعية دون اشتراط إتمام المستويات السابقة أولًا.
- **المتطلبات المسبقة:** إلمام عملي بأساسيات `HTTP` وملكية Rust والتعدادات (`Result`/`Option`)؛ وتُشرح بدائيات `Typestate` و`PhantomData` و`mod sealed` و`CAS` في موضعها (مراجعة اختيارية: [المستوى 2](../level-02-domain-and-abstractions/README.md) و[المستوى 5](../level-05-web-and-databases/README.md)).

### كيف تدرس هذا المستوى

1. ادرس الدروس الاثني عشر (12 درسًا) بالتسلسل من المصادقة والتفويض (`6.1`–`6.2ب`) إلى الحقن والبروتوكولات والذاكرة المخبأة وإشعارات الويب (`6.3`–`6.5ج`) ثم البنية التحتية ومصفوفة `OWASP` (`6.6`–`6.7`).
2. طبّق التمارين الثلاثين (30 تمرينًا) وتدريبات التشخيص الأربعة (4 تدريبات) ومشروع المرحلة في [`../exercises/ex-06-web-security/`](../exercises/ex-06-web-security/) قبل مقارنة حلّك بالحزمة المرجعية [`../examples/level-06-web-security/`](../examples/level-06-web-security/).
3. تحقّق من الإنجاز عبر `cargo test` و`cargo clippy --all-targets -- -D warnings` وتأكد من اجتياز اختبارات ميزانية التخصيص بصفر `unsafe`.

---

## المنهج المرتّب (12 درسًا)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 6.1 | [ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass` و`ATO`)](./01-authentication-identity-and-ato.md) | ثغرات رموز الويب (`JWT`) ولغة ترميز تأكيد الأمان (`SAML`) وبروتوكول التفويض المفتوح (`OAuth`)، الاستيلاء الاستباقي (`Pre-Hijacking`)، تثبيت الجلسة، وتحصين المصادقة متعددة العوامل (`MFA`) بـ `Typestate`. |
| 6.1ب | [المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA` (`WebAuthn`, `Argon2id` & `MFA Pitfalls`)](./01b-passkeys-argon2id-and-mfa-hardening.md) | معيار مصادقة الويب المقاوم للتصيّد (`WebAuthn`)/`Passkeys`، خوارزمية تجزئة كلمات المرور مكثّفة الذاكرة (`Argon2id`)+`Pepper`+فحص كلمات المرور المسرّبة (`HIBP`)، منع تعداد المستخدمين، ومزالق `MFA`/`RFC 8628`. |
| 6.1ج | [استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `M2M`)](./01c-account-recovery-and-enterprise-identity.md) | استرداد الحساب، الروابط السحرية (`POST`)، `ActionTicket<K>`، `Remember-Me`، واتصالات خدمة-لخدمة (`M2M`) ببروتوكول أمان طبقة النقل المتبادل (`mTLS`) وإثبات حيازة المفتاح (`DPoP`). |
| 6.2 | [التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)](./02-authorization-idor-and-data-exposure.md) | عزل `tenant_id` (`TenantScoped<T>`)، صدّ كسر التحكم بالوصول (`BAC`) ومرجع الكائن المباشر (`IDOR`)/كسر تفويض الكائن (`BOLA`) وكسر تفويض الوظيفة (`BFLA`) والإسناد الجماعي، وحماية الأسرار (`Secret<T>`). |
| 6.2ب | [نماذج التفويض المتقدّمة ومحرّكات السياسات (`RBAC`، `ABAC`، `ReBAC` & `Policy Engines`)](./02b-rbac-abac-rebac-and-policy-engines.md) | الرفض الافتراضي، فصل الأدوار عن القدرات (`RBAC`)، السياسات السياقية بالسمات (`ABAC`)، اجتياز العلاقات المقيَّد (`ReBAC`)، ومحرّكات `Cedar`/`OPA` ومحاذاة الأمان على مستوى الصف (`PostgreSQL RLS`). |
| 6.3 | [تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات (`CSRF`, `Clickjacking`, `CORS` & `CSWSH`)](./03-csrf-clickjacking-cors-and-cswsh.md) | رموز مصادقة الرسالة المعتمدة على التجزئة (`HMAC`) المربوطة بالجلسة، `SameSite`، `Fetch Metadata`، مشاركة الموارد عبر الأصول (`CORS`)، واختطاف `WebSocket` عبر المواقع (`CSWSH`) و`frame-ancestors 'none'`. |
| 6.4 | [الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)](./04-injection-xss-file-upload-and-parsing.md) | صدّ حقن قواعد البيانات (`SQLi`) بالاستعلامات المعلَّمة، حقن القوالب (`SSTI`)، البرمجة النصية عبر المواقع (`XSS`)، كيانات `XML` الخارجية (`XXE`)، `Zip Slip`، فحص `Magic Bytes`، وهجوم التعبيرات النمطية (`ReDoS`). |
| 6.5 | [هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](./05-protocol-ssrf-and-request-smuggling.md) | صدّ تزوير الطلبات من جهة الخادم (`SSRF`) وإعادة ربط نظام أسماء النطاقات (`DNS Rebinding`) وخدمة بيانات المثيل (`IMDSv2`)، وتهريب بروتوكول نقل النص الفائق (`HTTP` — `RFC 9112/9113/9114`) ومحلّل `chunked`. |
| 6.5ب | [هجمات الذاكرة المخبأة وشروط السباق والتكافؤ ومنطق الأعمال (`Web Cache Poisoning`, `Race Conditions` & `Business Logic`)](./05b-cache-poisoning-and-race-conditions.md) | تسميم وخداع التخزين المؤقت، تطبيع ترميز النصوص (`UTF-8`)/العربية، سباقات `Single-Packet` وفجوة زمن الفحص مقابل زمن الاستخدام (`TOCTOU`) بـ `CAS`، `Idempotency`، ومنطق الأعمال. |
| 6.5ج | [هجمات التوجيه وإشعارات الويب وأمن `GraphQL` (`Host Injection`, `Open Redirect`, `Webhooks` & `GraphQL`)](./05c-routing-webhooks-and-graphql-security.md) | حقن `Host`، `Open Redirect` (`/%5cevil.com`)، تلوّث معاملات الطلب (`HPP`/`SSPP`)، توقيع `Webhooks` الداخلي، وحراس لغة استعلام واجهات البيانات (`GraphQL`) وتفويض الحقول. |
| 6.6 | [أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](./06-infrastructure-dos-and-patch-bypass.md) | الاستيلاء على النطاقات الفرعية وسجل تفويض سلطة الشهادات (`DNS CAA` — `RFC 8659`)، منع حجب الخدمة (`DoS` و`HashDoS` و`Zip Bombs` و`Slowloris`)، وهزيمة تجاوز الترقيعات (`Patch Bypass`). |
| 6.7 | [مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust](./07-owasp-2020-2026-matrix-and-rust-defenses.md) | ربط 70 ثغرة عبر 7 إصدارات (الويب، واجهات برمجة التطبيقات `API 2023`، التكامل والنشر المستمر `CI/CD`، `Kubernetes`، النماذج اللغوية الكبيرة `LLM`، والوكلاء `Agentic 2026`) ببراهين Rust. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية من جذر المستودع. ابدأ بمختبر البداية `ex-06-web-security` ومشروع المرحلة قبل مراجعة الحزمة المرجعية `examples/level-06-web-security`.

### مختبر البداية العملي ومشروع المرحلة (`exercises` — 36 اختبارًا فاشلًا عمدًا + 31 اختبار توثيق `compile_fail`، الإجمالي 67 اختبارًا)

تضم الحزمة [`../exercises/ex-06-web-security/`](../exercises/ex-06-web-security/) (تحت `#![forbid(unsafe_code)]`) **36 اختبار بداية فاشلًا عمدًا** (**34 وحدة**: 30 تمرينًا و[`src/milestone.rs`](../exercises/ex-06-web-security/src/milestone.rs)، مع `tests/drills.rs` و`tests/allocation_budgets.rs`) + **31 اختبار توثيق `compile_fail`** تنجح وقت الترجمة (بإجمالي **67 اختبارًا** عبر `cargo test`):

- [`src/lib.rs`](../exercises/ex-06-web-security/src/lib.rs): جذر الحزمة وإعادة تصدير الوحدات الخمس.
- [`auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs) و[`policy.rs`](../exercises/ex-06-web-security/src/policy.rs) و[`modern_auth.rs`](../exercises/ex-06-web-security/src/modern_auth.rs): عزل المستأجرين، سياسات التفويض (`RBAC`/`ABAC`/`ReBAC`)، `MFA`، `WebAuthn`، و`OAuth`.
- [`injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs) و[`protocol_dos.rs`](../exercises/ex-06-web-security/src/protocol_dos.rs): الحقن، `CSRF`، `SSRF`، التخزين المؤقت، `GraphQL`، وتوافر الخدمة.

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security
# معيار الإنجاز الكامل بعد إتمام الحل:
cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-06-web-security --all-targets -- -D warnings
```

### الحزمة المرجعية للمقارنة بعد الحل (`examples`)

- **بوابة دفاعات المستوى 6:** [`../examples/level-06-web-security/`](../examples/level-06-web-security/) (تغطي `auth`، `modern_auth`، `access`، [`policy.rs`](../examples/level-06-web-security/src/policy.rs)، `csrf`، `injection`، و`protocol`).
- **حزم البدائيات المشتركة:**
  - **التفويض والهوية والجلسات:** [`authority-primitives`](../examples/authority-primitives/)، [`session-primitives`](../examples/session-primitives/)، [`idempotency-primitives`](../examples/idempotency-primitives/)، و[`token-primitives`](../examples/token-primitives/).
  - **الحراسة والأسرار والتخزين المؤقت:** [`graphql-guard-primitives`](../examples/graphql-guard-primitives/)، [`ttl-store`](../examples/ttl-store/)، [`secret-primitives`](../examples/secret-primitives/)، و[`checksum-primitives`](../examples/checksum-primitives/) (لاختبارات التطوير).
- **حزم الوسائط والتنقيح:** [`media-primitives`](../examples/media-primitives/) (فحص حاويات الصور وتجريد البيانات الوصفية المضمَّنة في الصور `EXIF` ومقاطع صور الويب ومنع `Polyglot`) و[`redact-primitives`](../examples/redact-primitives/) (تنقيح الأسرار في السجلات).

```bash
cargo test --manifest-path examples/Cargo.toml -p level-06-web-security
cargo run --locked --manifest-path examples/Cargo.toml -p level-06-web-security --example web_security_demo
```

---

## قائمة التحقق من الإتقان

- [ ] تجتاز جميع الاختبارات (67 اختبارًا) في `ex-06-web-security` (36 اختبار بداية بما فيها `drills_compile_and_pass` و`milestone.rs` و`allocation_budgets.rs` + 31 اختبار توثيق `compile_fail`) بصفر `unsafe` وصفر `unwrap()` على مدخلات غير موثوقة.
- [ ] تصمّم مصادقة `MFA` بـ `Typestate` وعزل بيانات بـ `TenantScoped<T>` يمنعان التجاوز وقت الترجمة.
- [ ] تغلق `SSRF` و`DNS Rebinding` بـ `PinnedPublicEndpoint`، وتهريب الطلبات بمحلّل `chunked` صارم، و`Patch Bypass` بالتطبيع قبل تصنيف المسار.
- [ ] تربط كل فئة ثغرة في `OWASP Top 10:2025` و`API 2023` بدفاع معماري محدد في Rust.

---

## التنقّل

- **المستوى السابق:** [المستوى 5: واجهات الويب، بروتوكول استدعاء الإجراء البعيد الثنائي (`gRPC`)، `GraphQL`، وقواعد البيانات](../level-05-web-and-databases/README.md)
- **مشروع الجسر بعد المستويين 5 و6:** [مشروع `mini-cms` التطبيقي](../capstones/mini-cms/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 7: البرمجة منخفضة المستوى، `unsafe`، واجهة استدعاء الدوال الأجنبية (`FFI`)، ومُفسّر Rust الرسمي لكشف السلوك غير المعرّف (`Miri`) وفاحصات الذاكرة والخيوط](../level-07-unsafe-ffi-and-miri/README.md)
