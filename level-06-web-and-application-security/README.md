# المستوى 6: أمن الويب وثغرات التطبيقات و `OWASP` بلغة Rust (كورس مستقل بذاته)

**دليل هندسي مستقل لأمن الويب وتطبيقات Rust (`AppSec`) يبني دفاعات معمارية قابلة للتحقق ضد فئات الهجوم الـ 70 في مصفوفة `OWASP (2020–2026)`.**

يغطّي المسار الاستيلاء على الحسابات (`ATO`)، كسر التفويض (`IDOR`/`BOLA`)، تزوير الطلبات عبر المواقع واختطاف `WebSocket` (`CSRF`/`CSWSH`)، الحقن والبرمجة النصية عبر المواقع (`XSS`/`XXE`/`ReDoS`)، وهجمات البروتوكولات وتزوير الطلبات من جهة الخادم (`SSRF`/`Smuggling`/التخزين المؤقت/السباقات/`GraphQL`) وتوافر الخدمة.

> **كورس مستقل بذاته:** يمكنك دخول هذا المستوى مباشرةً كدورة متخصصة ومكتفية بذاتها في أمن الويب والتطبيقات وتطبيق الدفاعات المعمارية بـ `#![forbid(unsafe_code)]` دون الحاجة لدراسة المستويات الأخرى أولًا.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- سدّ ثغرات المصادقة والاستيلاء على الحسابات (`ATO`، `Pre-Hijacking`، تثبيت الجلسة، تجاوز المصادقة متعددة العوامل `MFA`) معماريًا عبر `Typestate` ومعيار مصادقة الويب `WebAuthn`/`Passkeys` وخوارزمية تجزئة كلمات المرور `Argon2id` + `Pepper` + `HIBP k-Anonymity`.
- فرض عزل المستأجرين (`TenantScoped<T>`) ومنع `IDOR`/`BOLA` وكسر تفويض الوظيفة (`BFLA`) و `Mass Assignment` (`#[serde(deny_unknown_fields)]`) وتسريب الأسرار (`Secret<T>`) وحقن `CSV`.
- بناء دفاع متعدد الطبقات ضد `CSRF`/`Clickjacking` ومشاركة الموارد عبر الأصول (`CORS`) و`CSWSH` باستخدام رموز وسم مصادقة الرسالة `HMAC` المربوطة بالجلسة و `SameSite` و `Fetch Metadata` و `frame-ancestors 'none'`.
- سدّ ثغرات الحقن (`SQLi`، حقن القوالب `SSTI` بـ `Askama`، `Command Injection`، `XSS`، `XXE`، `Zip Slip`، و `ReDoS` عبر `regex` الخطي) والتحقق من الملفات المرفوعة بـ `Magic Bytes`.
- صدّ هجمات البروتوكولات والتزامن والبنية التحتية: `SSRF` (`IMDSv2` وتثبيت `SocketAddr` ضد `DNS Rebinding`)، `HTTP Request Smuggling`، `Single-Packet Race Conditions`، `Zip Bombs`، `Subdomain Takeover`، ومنع `Patch Bypass`.

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي أمن التطبيقات (`AppSec`) ومختبري الاختراق ومطوّري الويب الذين يريدون تحويل ثغرات `OWASP` إلى ضمانات معمارية في Rust.
- **المتطلبات المسبقة:** فهم عملي لـ `HTTP` وواجهات الويب وأساسيات Rust فقط؛ جميع بدائيات Rust الأمنية المطلوبة مشروحة مستقلًّا داخل دروس هذا المستوى قبل استخدامها: `Typestate` و`PhantomData` و`mod sealed` وحجب `Redacted<T>` في **6.1**، و`Arc<Mutex<T>>` وتحديد النوع بـ `::<T>` عند الحاجة منذ الدروس المبكرة، والأعمار `'a` في **6.1ج** (ومعزّزة في **6.2**)، و`Arc`/`Barrier`/المقارنة والتبديل الذرّي `AtomicU64` `CAS` في **6.5ب**، و`impl Trait` في **6.5ج**.
- **قراءة إضافية اختيارية للتعمّق (ليست متطلبًا مسبقًا):** [المستوى 2: تصميم النطاق و`Typestate`](../level-02-domain-and-abstractions/README.md) و[المستوى 5: الويب وقواعد البيانات](../level-05-web-and-databases/README.md).
- **كيف تدرسه مستقلًا؟** ادرس الدروس 6.1–6.6 (بما فيها 6.1ب/6.1ج و6.5ب/6.5ج) حسب فئات الهجوم، ثم راجع الخريطة الجامعة في الدرس 6.7 (`OWASP 2020–2026`)، وطبّق وحدات مختبر `ex-06-web-security` الأربع ومثال `web_security_demo`.

---

## المنهج المرتّب (11 درسًا)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 6.1 | [ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](./01-authentication-identity-and-ato.md) | ثغرات رموز الويب `JWT` وتأكيدات `SAML` وتفويض `OAuth`، `Pre-Hijacking`، تثبيت الجلسة، وتحصين `MFA` بـ `Typestate`. |
| 6.1ب | [المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA` (`WebAuthn`, `Argon2id` & `MFA Pitfalls`)](./01b-passkeys-argon2id-and-mfa-hardening.md) | `WebAuthn`/`Passkeys`، `Argon2id`+`Pepper`+`HIBP`، منع `User Enumeration`/`Password Spraying`، ومزالق `MFA`/`RFC 8628`. |
| 6.1ج | [استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)](./01c-account-recovery-and-enterprise-identity.md) | استرداد الحساب، الروابط السحرية (`POST`)، `ActionTicket<K>`، `Remember-Me`، والتوثيق المتبادل `mTLS` وإثبات الحيازة `DPoP`. |
| 6.2 | [التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)](./02-authorization-idor-and-data-exposure.md) | عزل `tenant_id`، منع `IDOR`/`BOLA`/`BFLA` و `Mass Assignment`، حماية الأسرار (`Secret<T>`)، وتجريد البيانات الوصفية `EXIF`. |
| 6.3 | [تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات (`Deep CSRF`, `Clickjacking`, `CORS` & `CSWSH`)](./03-csrf-clickjacking-cors-and-cswsh.md) | رموز `HMAC` المربوطة بالجلسة، `SameSite`، `Fetch Metadata`، سياسات `CORS` الصارمة، و `frame-ancestors 'none'`. |
| 6.4 | [الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)](./04-injection-xss-file-upload-and-parsing.md) | الاستعلامات المعلَّمة، قوالب `Askama`، صدّ `XSS`/`XXE`/`Zip Slip`، فحص `Magic Bytes`، و `regex` الخطي ضد `ReDoS`. |
| 6.5 | [هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](./05-protocol-ssrf-and-request-smuggling.md) | صدّ `SSRF` و`DNS Rebinding` بـ `PinnedPublicEndpoint` و`IMDSv2`، وتهريب طلبات `HTTP` (`RFC 9112/9113/9114`). |
| 6.5ب | [هجمات الذاكرة المخبأة وشروط السباق والتكافؤ ومنطق الأعمال (`Web Cache Poisoning`, `Race Conditions` & `Business Logic`)](./05b-cache-poisoning-and-race-conditions.md) | تسميم وخداع التخزين المؤقت، سباقات الحزمة الواحدة وفجوة زمن الفحص والاستخدام `TOCTOU`، حرس `Idempotency` و`CAS`، ومنطق الأعمال. |
| 6.5ج | [هجمات التوجيه والخطافات وأمن `GraphQL` (`Host Injection`, `Open Redirect`, `Webhooks` & `GraphQL`)](./05c-routing-webhooks-and-graphql-security.md) | حقن `Host`، `Open Redirect` (`/%5cevil.com`)، تلوّث معاملات `HTTP` (`HPP`/`SSPP`)، توقيع `Webhooks`، وأمن `GraphQL` (المقاطع وتفويض الحقول). |
| 6.6 | [أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](./06-infrastructure-dos-and-patch-bypass.md) | `Subdomain Takeover` و`DNS CAA` (`RFC 8659`)، منع `panic!`/هجمات تصادم التجزئة (`HashDoS`)/`Zip Bombs`/`Slowloris`، وهندسة الدفاع الجذري ضد `Patch Bypass`. |
| 6.7 | [مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust](./07-owasp-2020-2026-matrix-and-rust-defenses.md) | ربط 70 ثغرة عبر 7 إصدارات (`Web 2021`/`2025`، `API 2023`، `CI/CD`، `Kubernetes`، `LLM`، و`Agentic 2026 ASI01–ASI10`) بدفاعات Rust المعمارية. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** الحزمة التالية **حزمة مرجعية للمقارنة بعد الحل، لا بديلًا عن التنفيذ**؛ ابدأ دائمًا بتنفيذ مختبر البداية `ex-06-web-security` ومشروع المرحلة `src/milestone.rs` بنفسك قبل مراجعتها.

- **بوابة دفاعات أمن الويب و `OWASP`:** [`../examples/level-06-web-security/`](../examples/level-06-web-security/) (مرجع مقارنة تحت `#![forbid(unsafe_code)]` يغطي `auth`، `modern_auth`، `access`، `csrf`، `injection`، و`protocol`).
  - **حزم مساحة العمل المشتركة:** [`authority-primitives`](../examples/authority-primitives/)، [`checksum-primitives`](../examples/checksum-primitives/) (`#![no_std]`؛ توفّر `crc32_ieee` للتحقّق من سلامة ملفات `PNG`/`ZIP` في `examples/level-06-web-security`)، [`graphql-guard-primitives`](../examples/graphql-guard-primitives/)، [`ttl-store`](../examples/ttl-store/)، [`secret-primitives`](../examples/secret-primitives/)، و[`token-primitives`](../examples/token-primitives/).

```bash
cargo test --manifest-path examples/Cargo.toml -p level-06-web-security
cargo run --locked --manifest-path examples/Cargo.toml -p level-06-web-security --example web_security_demo
```

### مختبر البداية العملي ومشروع المرحلة (`exercises` — 33 اختبارًا فاشلًا عمدًا)

- الحزمة: [`../exercises/ex-06-web-security/`](../exercises/ex-06-web-security/) (تحت `#![forbid(unsafe_code)]` مع حزمة [`secret-primitives`](../examples/secret-primitives/) المحلية لتغليف أسرار مدقّقات كلمة المرور وكلمات المرور لمرة واحدة (`OTP`) بـ `SecretString` وتصفيرها التلقائي عند الإسقاط `ZeroizeOnDrop`، ومع `ex-guard-kit` في `[dev-dependencies]`) وتضم **33 `#[test]`** مقسّمةً حسب طبقة التهديد حتى تختبر كل دفاع بمعزل:
  - **جذر الحزمة وإعادة التصدير:** تجمع [`src/lib.rs`](../exercises/ex-06-web-security/src/lib.rs) الوحدات الأربع وتُعيد تصدير واجهاتها العامة لنقطة دخول موحّدة.
  - **المصادقة والوصول (`auth_access` و`modern_auth`):** تفصل [`auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs) عزل المستأجرين و`MFA`، وتفصل [`modern_auth.rs`](../exercises/ex-06-web-security/src/modern_auth.rs) (`ModernAuthError` و`lab_hash_validator` و`lab_ct_eq` مع `modern_auth/`) التحقّق الحديث (`WebAuthn`/`OAuth`/`JWT`).
  - **الحقن والبروتوكول (`injection_csrf` و`protocol_dos`):** تعزل [`injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs) دفاعات الحقن و`CSRF`، بينما تفصل [`protocol_dos.rs`](../exercises/ex-06-web-security/src/protocol_dos.rs) (مع `protocol_dos/`) حدود `SSRF` و`GraphQL` ومنع استنزاف البروتوكول (27 تمرينًا إجمالًا).
  - **4 تدريبات تشخيص** في `drills/` (`drills_compile_and_pass`)، و**4 اختبارات لمشروع المرحلة** في [`src/milestone.rs`](../exercises/ex-06-web-security/src/milestone.rs)، و**اختبار واحد** لميزانية التخصيص في `tests/allocation_budgets.rs`.

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security
# أو تشغيل وحدة محددة:
cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security auth_access
cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security modern_auth
cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security injection_csrf
cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security protocol_dos
cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security drills_compile_and_pass
cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security milestone
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** نفّذ بوابة قبول الطلبات وسياسة التخزين المؤقت غير المحلولة في `exercises/ex-06-web-security/src/milestone.rs` (`evaluate_gateway`: مصادقة `MFA`، عزل المستأجرين مع إخفاء `404`، `CSRF`/`CORS`، منع تجاوز الترقيعات، `Path Traversal`، `ORDER BY`، `SSRF`، `Open Redirect`، ومفتاح وترويسات التخزين المؤقت) دون `unsafe` أو `unwrap()`.
- **التمارين والتشخيص والمقارنة:** أكمل التمارين الـ 27، وأصلح **4 ملفات تشخيص لأخطاء المترجم** في `exercises/ex-06-web-security/drills/` — ثم قارن حلّك بالحزمة المرجعية [`../examples/level-06-web-security/`](../examples/level-06-web-security/).
- **أمر معيار الإنجاز (يفشل على المستودع النظيف حتى تُكمل الحل بالكامل):**

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-06-web-security --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع الاختبارات الـ 33 في `ex-06-web-security` (27 تمرينًا + `drills_compile_and_pass` + 4 اختبارات في `milestone.rs` + 1 اختبار في `tests/allocation_budgets.rs`) بلا تعديل على تأكيدات الاختبار وصفر `unsafe` وصفر `unwrap()` على مدخلات غير موثوقة.
- [ ] تصلح جميع ملفات تشخيص أخطاء المترجم الـ 4 في `exercises/ex-06-web-security/drills/` وتفهم سبب كل خطأ (`E0423`/`E0308`/`E0515`/`E0106`/`E0004`).
- [ ] تصمّم مصادقة `MFA` بـ `Typestate` وعزل بيانات بـ `TenantScoped<T>` يمنعان التجاوز وقت الترجمة.
- [ ] تفسّر لماذا لا تكفي قائمة حظر نطاقات ضد `SSRF` وكيف يغلق تثبيت `SocketAddr` ثغرة `DNS Rebinding`.
- [ ] تربط كل فئة ثغرة في `OWASP Top 10:2025` و `API 2023` بدفاع معماري محدد في Rust.

---

## التنقّل

- **المستوى السابق:** [المستوى 5: واجهات الويب، بروتوكول الاستدعاء البعيد `gRPC`، `GraphQL`، وقواعد البيانات](../level-05-web-and-databases/README.md)
- **مشروع الجسر بعد المستويين 5 و 6:** [مشروع `mini-cms` التطبيقي](../capstones/mini-cms/README.md) (تطبيق دفاعات المستوى 6 على معمارية CMS واقعية)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 7: البرمجة منخفضة المستوى، `unsafe`، واجهة الدوال الأجنبية `FFI`، ومفسّر `Miri` والمعقّمات](../level-07-unsafe-ffi-and-miri/README.md)
