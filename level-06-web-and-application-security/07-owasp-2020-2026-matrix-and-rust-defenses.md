# 6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 60 ثغرة وربطها بالدفاع المعماري في Rust

تحويل قوائم **`OWASP`** من تقارير نظرية إلى **حواجز هندسية ملموسة في الشيفرة (`Security-by-Construction`)** هو ما يميّز مهندس الأمن الرئيسي (`Principal AppSec Engineer`)؛ تغطي هذه المصفوفة المرجعية **60 خطرًا أمنيًا** عبر ستة إصدارات رسمية متتابعة من **2020 حتى 2026** (الويب 2021، سلسلة `CI/CD`، `Kubernetes`، واجهات `API 2023`، تطبيقات `LLM/GenAI`، وإصدار الويب الأحدث **`OWASP Top 10:2025`**)، مع ربط كل خطر بآلية فشله ودفاعه المعماري المباشر في Rust.

**خريطة الدرس:** نبدأ بنموذج Rust قابل للتشغيل لبوابة تحقق معماري (`SecurityPolicyGate`) تفحص ضوابط OWASP الستة قبل نشر الخدمة، ثم نستعرض **الجداول الستة الكاملة (60 ثغرة — 10 لكل إصدار)**، ونختم بأخطاء التطبيق الشائعة وسؤال توقّع وتحدٍ عملي.

## مثال عملي: بوابة سياسة أمنية (`SecurityPolicyGate`) تربط مخاطر `OWASP` بفحص حتمي

```rust
#[derive(Debug, PartialEq, Eq)]
enum OwaspViolation {
    MissingTenantIsolation,      // Web A01 / API1
    UnboundedExternalFetch,      // Web A10 / API7
    MissingSupplyChainLock,      // Web:2025 A03 / CICD-SEC-3
    RootContainerExecution,      // K01 / K05
    UncheckedExceptionalPanic,   // Web:2025 A10 (Mishandling of Exceptional Conditions)
    UnsanitizedLlmToolCall,      // LLM06 (Excessive Agency)
}

struct ServiceSecurityManifest {
    enforces_tenant_scoping: bool,
    pins_outbound_dns: bool,
    cargo_lock_and_audit_enforced: bool,
    runs_as_non_root_readonly_fs: bool,
    forbids_unwrap_in_handlers: bool,
    llm_tools_require_allowlist: bool,
}

fn evaluate_release_gate(m: &ServiceSecurityManifest) -> Result<(), Vec<OwaspViolation>> {
    let mut violations = Vec::new();
    if !m.enforces_tenant_scoping { violations.push(OwaspViolation::MissingTenantIsolation); }
    if !m.pins_outbound_dns { violations.push(OwaspViolation::UnboundedExternalFetch); }
    if !m.cargo_lock_and_audit_enforced { violations.push(OwaspViolation::MissingSupplyChainLock); }
    if !m.runs_as_non_root_readonly_fs { violations.push(OwaspViolation::RootContainerExecution); }
    if !m.forbids_unwrap_in_handlers { violations.push(OwaspViolation::UncheckedExceptionalPanic); }
    if !m.llm_tools_require_allowlist { violations.push(OwaspViolation::UnsanitizedLlmToolCall); }
    if violations.is_empty() { Ok(()) } else { Err(violations) }
}

fn main() {
    let hardened = ServiceSecurityManifest {
        enforces_tenant_scoping: true,
        pins_outbound_dns: true,
        cargo_lock_and_audit_enforced: true,
        runs_as_non_root_readonly_fs: true,
        forbids_unwrap_in_handlers: true,
        llm_tools_require_allowlist: true,
    };
    assert_eq!(evaluate_release_gate(&hardened), Ok(()));

    let risky = ServiceSecurityManifest { runs_as_non_root_readonly_fs: false, forbids_unwrap_in_handlers: false, ..hardened };
    assert_eq!(
        evaluate_release_gate(&risky),
        Err(vec![OwaspViolation::RootContainerExecution, OwaspViolation::UncheckedExceptionalPanic])
    );
    println!("OWASP 2020-2026 release gate verified");
}
```

### خطأ قريب (Near-Miss): نسيان معالجة فئة خطر جديدة عند استخدام `match` شامل

```rust
enum RiskDomain { Web2021, CiCd, Kubernetes, Api2023, LlmGenAi, Web2025 }

fn primary_rust_control(d: RiskDomain) -> &'static str {
    // ❌ تجاهل RiskDomain::Web2025 يوقف الترجمة بفضل Exhaustive Pattern Matching في Rust!
    match d {
        RiskDomain::Web2021 => "Typestate + Parameterized SQL",
        RiskDomain::CiCd => "Cargo.lock --locked + cargo-deny + SLSA",
        RiskDomain::Kubernetes => "Distroless non-root + seccomp/Landlock",
        RiskDomain::Api2023 => "TenantScoped BOLA + PageLimit + Pinned SSRF",
        RiskDomain::LlmGenAi => "Typed Tool Allowlist + Output Validation",
        // E0004: non-exhaustive patterns: `RiskDomain::Web2025` not covered
    }
}

fn main() { let _ = primary_rust_control(RiskDomain::Web2025); }
```

**لماذا يفشل؟** مطابقة الأنماط الشاملة (`Exhaustive match`) تمنع إسقاط أي فئة تهديد أو حالة خطأ بصمت — وهو بالضبط ما يعالج ثغرة **إساءة التعامل مع الحالات الاستثنائية (`OWASP 2025: A10`)** وقت الترجمة!

---

## المصفوفة المرجعية الكاملة: 60 ثغرة `OWASP` (2020–2026) ودفاعها في Rust

### 1. الفترة 2020–2021: `OWASP Top 10:2021` (أمن تطبيقات الويب — `A01–A10`)

| الرمز | الثغرة (`OWASP 2021`) | آلية الفشل الجذرية | الدفاع المعماري في Rust |
| --- | --- | --- | --- |
| **A01** | **Broken Access Control** | غياب فحص الملكية/المستأجر (`IDOR`/`BOLA`) أو تجاوز المسارات | `TenantScoped<T>` + مستخرجات `Axum` + PostgreSQL `RLS` + Deny-by-Default |
| **A02** | **Cryptographic Failures** | خوارزميات ضعيفة (`MD5`/`SHA1`)، غياب `TLS`، أو تسريب أسرار | `rustls` (TLS 1.3)، `argon2` لكلمات المرور، `AES-GCM`/`ChaCha20-Poly1305`، `Secret<T>` + `zeroize` |
| **A03** | **Injection** | دمج البيانات غير الموثوقة مع SQL/Shell/Template/HTML | `sqlx::query!`، `enum` لمعرّفات SQL، `Command::new().arg()`، `Askama`، `ammonia` |
| **A04** | **Insecure Design** | غياب حدود منطق العمل، غياب `Typestate` للخطوات، أو غياب `Idempotency` | نمذجة النطاق بالأنواع (`NonZeroU64`, `Typestate`)، تهديدات مسبقة (`Threat Modeling`) |
| **A05** | **Security Misconfiguration** | لوحات افتراضية، `CORS` مفتوح، أخطاء تفصيلية، أو `.env`/`.git` مكشوف | فشل مغلق عند الإقلاع (`Fail-Closed`)، `CorsLayer` حرفي، فصل `public/` عن جذر المشروع |
| **A06** | **Vulnerable & Outdated Components** | تبعيات مصابة بـ CVEs أو إصدارات غير مقفلة | `Cargo.lock` + `--locked`، `cargo-audit`، `cargo-deny`، و`Dependabot`/RustSec |
| **A07** | **Identification & Authentication Failures** | تجاوز `JWT`/`SAML`/`MFA`، تخمين `OTP`، وتثبيت الجلسة | `AuthSession<MfaVerified>`، تدوير الجلسة، `subtle::ConstantTimeEq`، و`Validation::new(Algorithm::EdDSA)` |
| **A08** | **Software & Data Integrity Failures** | تحديثات غير موقّعة أو فك تسلسل غير آمن | `serde` بحدود حجم (`bincode::with_limit`)، توقيع البناء (`Sigstore`/`SLSA`) |
| **A09** | **Security Logging & Monitoring Failures** | غياب سجلات التدقيق أو تسريب الأسرار/حقن الأسطر في السجلات | `tracing` المهيكَل (JSON) مع حجب `Secret<T>` وتصدير `OTLP` وتنبيهات فشل الدخول |
| **A10** | **Server-Side Request Forgery (`SSRF`)** | توجيه الخادم لـ `169.254.169.254` أو خدمات داخلية عبر DNS/Redirect | `Resolve-Once` + فحص `IpAddr` (`to_ipv4_mapped`) + تثبيت `SocketAddr` + `Policy::none()` + `IMDSv2` |

### 2. الفترة 2021–2022: `OWASP Top 10 CI/CD Security Risks` (`CICD-SEC-1` إلى `CICD-SEC-10`)

| الرمز | الخطر (`CI/CD`) | آلية الفشل الجذرية | الدفاع المعماري في Rust |
| --- | --- | --- | --- |
| **CICD-SEC-1** | **Insufficient Flow Control Mechanisms** | دمج أو نشر شيفرة دون مراجعة أو فحوصات إلزامية | حماية الفروع + فحوصات CI إلزامية (`cargo test`, `clippy -D warnings`, `verify`) |
| **CICD-SEC-2** | **Inadequate Identity & Access Management** | رموز CI دائمة بصلاحيات إدارية واسعة | `OIDC` قصير العمر (بلا مفاتيح طويلة الأمد) ومبدأ أقل صلاحية لكل مهمة |
| **CICD-SEC-3** | **Dependency Chain Abuse** | هجمات `Typosquatting` أو `Dependency Confusion` في السجلات | `cargo build --locked`، مراجعة التبعيات بـ `cargo-vet`، وتثبيت مصادر السجل في `.cargo/config.toml` |
| **CICD-SEC-4** | **Poisoned Pipeline Execution (`PPE`)** | تشغيل `build.rs` أو proc-macro خبيث من PR غير موثوق داخل بيئة تحوي أسرارًا | عزل تشغيل الـ PRs في حاويات بلا أسرار (`pull_request` لا `pull_request_target`) ومراجعة `build.rs` |
| **CICD-SEC-5** | **Insufficient PBAC (Pipeline-Based Access Controls)** | عامل بناء واحد يصل لمفاتيح الإنتاج ومخازن أخرى | عزل عمّال البناء (`Ephemeral Runners`) وفصل أسرار بيئة الاختبار عن الإنتاج |
| **CICD-SEC-6** | **Insufficient Credential Hygiene** | طباعة أسرار النشر في سجلات CI أو تخزينها في المتودع | ماسح أسرار قبل الدفع (`gitleaks`)، `Secret<T>`، وحجب التوكنات في السجلات |
| **CICD-SEC-7** | **Insecure System Configuration** | عمّال CI ذاتيي الاستضافة بلا تحديثات أو عزل | حاويات قصيرة العمر غير جذرية مع قيود شبكة صارمة (`egress allowlist`) |
| **CICD-SEC-8** | **Ungoverned Usage of 3rd Party Services** | تثبيت `GitHub Actions` بوسم متحرك (`@v4`) قابل للاختطاف | تثبيت كل Action بـ **تجزئة SHA الكاملة** (`uses: actions/checkout@<40-char-sha>`) |
| **CICD-SEC-9** | **Improper Artifact Integrity Validation** | نشر ثنائيات غير موقّعة أو بلا إثبات مصدر (`Provenance`) | بناء قابل للتكرار + `cargo-auditable` + إثبات مصدر `SLSA` وتوقيع `Cosign/Sigstore` |
| **CICD-SEC-10** | **Insufficient Logging & Visibility** | غياب سجل تدقيق لمن غيّر خط الأنابيب أو نشر النسخة | سجلات غير قابلة للتعديل (`Immutable Audit Logs`) وتصدير `SBOM` (`CycloneDX`/`SPDX`) لكل إصدار |

### 3. الفترة 2022–2023: `OWASP Kubernetes Top 10` (`K01–K10`)

| الرمز | الخطر (`Kubernetes`) | آلية الفشل الجذرية | الدفاع المعماري في Rust |
| --- | --- | --- | --- |
| **K01** | **Insecure Workload Configurations** | تشغيل الحاوية كـ `root` أو `privileged: true` ونظام ملفات قابل للكتابة | ثنائي Rust ساكن (`musl`) داخل صورة `distroless/scratch` مع `runAsNonRoot: true` و`readOnlyRootFilesystem: true` |
| **K02** | **Supply Chain Vulnerabilities** | صور حاويات غير موقّعة أو تحوي مكتبات C مصابة | ثنائي Rust نقي بلا `apt`/`sh`، وتضمين `cargo-auditable` وفحص التوقيع قبل القبول (`Admission Controller`) |
| **K03** | **Overly Permissive RBAC** | ربط `ServiceAccount` بـ `cluster-admin` أو صلاحية قراءة جميع `Secrets` | تعطيل `automountServiceAccountToken: false` لخدمات Rust التي لا تتحدث مع K8s API |
| **K04** | **Lack of Centralized Policy Enforcement** | غياب منع تلقائي للإعدادات الخطرة عند النشر | فرض سياسات `Pod Security Standards (Restricted)` و`OPA/Kyverno` |
| **K05** | **Inadequate Logging & Monitoring** | غياب رصد استدعاءات النظام الشاذة داخل الـ Pod | مراقبة `eBPF` (`aya`) وتصدير تتبعات `tracing` + `OpenTelemetry` |
| **K06** | **Broken Authentication Mechanisms** | استخدام توكنات طويلة العمر أو غياب `mTLS` بين الخدمات | تفعيل `mTLS` (`rustls`/Service Mesh) وتوكنات `Projected ServiceAccount` قصيرة العمر |
| **K07** | **Missing Network Segmentation** | وصول أي Pod مخترَق إلى قاعدة البيانات و`IMDS` مباشرة | `NetworkPolicy` افتراضي المنع (`Default-Deny`) يقيد الدخول والخروج إلى الخدمات المصرّح بها فقط |
| **K08** | **Secrets Management Failures** | وضع الأسرار في `ConfigMap` أو متغيرات بيئة ظاهرة في `describe` | استخدام مدير أسرار خارجي (`CSI Secrets Store`/`Vault`) + تحميلها إلى `Secret<T>` + `zeroize` |
| **K09** | **Misconfigured Cluster Components** | كشف لوحة التحكم أو `kubelet` أو `etcd` بلا تشفير/مصادقة | عزل مستوى التحكم، تشفير `etcd` أثناء السكون، وتقييد الوصول عبر `TLS` |
| **K10** | **Outdated & Vulnerable Kubernetes Components** | تأخير ترقية العنقود أو ترك `seccomp` معطّلًا | تفعيل `RuntimeDefault` أو ملف `seccomp-bpf` مخصص (`seccompiler`) + `Landlock` داخل خدمة Rust |

### 4. الفترة 2023–2024: `OWASP API Security Top 10:2023` (`API1–API10`)

| الرمز | الخطر (`API 2023`) | آلية الفشل الجذرية | الدفاع المعماري في Rust |
| --- | --- | --- | --- |
| **API1** | **Broken Object Level Authorization (`BOLA`)** | وصول مستخدم لمعرّف كائن يخص غيره (`IDOR`) | فرض `(id, tenant_id, owner_id)` في كل استعلام عبر نوع `TenantScoped<T>` |
| **API2** | **Broken Authentication** | `JWT` ضعيف، `OTP` بلا قفل، أو تسريب توكنات | `AuthSession<MfaVerified>`، خوارزمية JWT ثابتة، قفل `OtpGuard` لكل حساب |
| **API3** | **Broken Object Property Level Authorization (`BOPLA`)** | دمج **Excessive Data Exposure** و**Mass Assignment** | فصل `RequestDto` (`#[serde(deny_unknown_fields)]`) عن `ResponseDto` المصغّر وعن نموذج القاعدة |
| **API4** | **Unrestricted Resource Consumption** | غياب حدود الحجم/الترقيم/التزامن/GraphQL (`DoS`) | `RequestBodyLimitLayer`، `TimeoutLayer`، `ConcurrencyLimitLayer`، `PageLimit`، وحدود `async-graphql` |
| **API5** | **Broken Function Level Authorization (`BFLA`)** | استدعاء وظائف إدارية أو تبديل `GET` بـ `DELETE` من حساب عادي | مستخرج `AdminPrincipal` + تجميع مسارات الإدارة تحت طبقة تفويض إلزامية |
| **API6** | **Unrestricted Access to Sensitive Business Flows** | أتمتة شراء التذاكر/الكوبونات أو استغلال سباقات الدفع | تحديثات ذرّية في DB + `Idempotency Keys` + حدود معدل حسب السلوك/الحساب |
| **API7** | **Server-Side Request Forgery (`SSRF`)** | جلب روابط Webhooks أو صور من الشبكة الداخلية | `PinnedPublicEndpoint` (`Resolve-Once` + فحص `IpAddr` + `Policy::none()`) |
| **API8** | **Security Misconfiguration** | `CORS` خاطئ، طرق HTTP غير ضرورية، غياب ترويسات الأمن | `CorsLayer` صارم، تعطيل `Introspection`، ترويسات `CSP`/`nosniff`/`HSTS` |
| **API9** | **Improper Inventory Management** | ترك نسخ `/api/v1/` مهجورة (`Shadow/Zombie APIs`) بلا ترقيع | جرد آلي عبر `OpenAPI` (`utoipa`) وإزالة المسارات المهجورة مع اختبارات تراجع شاملة |
| **API10** | **Unsafe Consumption of APIs** | الوثوق الأعمى بردود API خارجية (حجم، نوع، إعادة توجيه) | معاملة كل رد خارجي كمدخل غير موثوق: مهلة صارمة، سقف حجم، وفك تسلسل عبر DTO مقيد |

### 5. الفترة 2024–2025: `OWASP Top 10 for LLM & GenAI Applications` (`LLM01–LLM10`)

| الرمز | الخطر (`LLM / GenAI`) | آلية الفشل الجذرية | الدفاع المعماري في Rust |
| --- | --- | --- | --- |
| **LLM01** | **Prompt Injection** (مباشر وغير مباشر) | تعليمات خبيثة داخل مستند/صفحة ويب توجّه النموذج لتجاوز سياساته | فصل صارم بين تعليمات النظام والبيانات غير الموثوقة، وعدم منح النص المولَّد سلطة تنفيذ مباشرة |
| **LLM02** | **Sensitive Information Disclosure** | تسريب `PII` أو أسرار أو بيانات مستأجر آخر في مخرجات النموذج | حجب الأسرار قبل الإرسال (`Secret<T>` / PII redactor) وعزل فهارس RAG بـ `TenantId` |
| **LLM03** | **Supply Chain (Models & Datasets)** | تحميل أوزان نماذج (`pickle`) خبيثة أو تبعيات مسمّمة | استخدام صيغة **`safetensors`** (مكتوبة بـ Rust وبلا تنفيذ شيفرة!) والتحقق من تجزئة `SHA-256` |
| **LLM04** | **Data & Model Poisoning** | تسميم بيانات التدريب أو مستندات `RAG` لإنتاج إجابات خبيثة | توقيع والتحقق من مصادر المعرفة (`Provenance`) وعزل بيانات كل مستأجر |
| **LLM05** | **Improper Output Handling** | تمرير مخرج النموذج مباشرة إلى HTML (`XSS`) أو SQL (`SQLi`) أو Shell | معاملة مخرج LLM كـ **مدخل مستخدم غير موثوق تمامًا**: `sqlx::query!` + `escape_html`/`ammonia` |
| **LLM06** | **Excessive Agency** | منح وكيل الذكاء الاصطناعي أدوات حذف/دفع/استعلام غير مقيّدة | حصر الأدوات في **`enum AllowedTool`** بأقل صلاحية، وموافقة بشرية للأفعال الحساسة (`Human-in-the-Loop`) |
| **LLM07** | **System Prompt Leakage** | كشف تعليمات النظام التي تحتوي مفاتيح أو قواعد سرية | **لا تضع أي أسرار أو منطق تفويض داخل System Prompt**؛ طبّق التفويض في كود Rust خارج النموذج |
| **LLM08** | **Vector & Embedding Weaknesses** | اختلاط متجهات مستأجرين مختلفين في قاعدة المتجهات (`Cross-Tenant RAG Leak`) | فرض مرشّح `tenant_id` الإلزامي داخل استعلام البحث المتجهي والتحقق من صلاحية كل مستند مُرجَع |
| **LLM09** | **Misinformation** | هلوسات النموذج (مثل اقتراح حزم غير موجودة — `Slopsquatting`) | التحقق الحتمي من المخرجات ضد مصادر موثوقة و`cargo-vet` قبل اعتماد أي تبعية |
| **LLM10** | **Unbounded Consumption** | استنزاف التوكنات والموارد (`Denial of Wallet`) عبر مطالبات ضخمة أو متكررة | سقف صارم لطول الإدخال/التوكنات، ميزانية لكل مستأجر، و`ConcurrencyLimitLayer` + `TimeoutLayer` |

### 6. الفترة 2025–2026: `OWASP Top 10:2025` (أحدث إصدار لأمن تطبيقات الويب — `A01–A10`)

> **أبرز تحديثات إصدار 2025–2026:** دمج `SSRF` داخل `A01` لتوسيع نطاق التحكم بالوصول، ترقية **فشل سلسلة التوريد البرمجية (`A03: Software Supply Chain Failures`)** كفئة مستقلة موسّعة، وإضافة فئة جديدة محورية هي **`A10: Mishandling of Exceptional Conditions`** التي تتطابق مباشرةً مع فلسفة `Result<T, E>` وغياب الاستثناءات الخفية في Rust!

| الرمز | الثغرة (`OWASP 2025`) | ما الجديد / آلية الفشل؟ | الدفاع المعماري في Rust |
| --- | --- | --- | --- |
| **A01** | **Broken Access Control** (يشمل `SSRF`) | تجاوز التفويض (`IDOR`/`BOLA`) وطلبات الخادم الداخلية غير المقيّدة | `TenantScoped<T>` + `RLS` + `PinnedPublicEndpoint` ضد `SSRF` و`DNS Rebinding` |
| **A02** | **Security Misconfiguration** | صعود الترتيب بسبب تعقيد السحابة والخدمات المصغّرة وترويسات `CORS`/`CSP` | إعدادات مكتوبة بالأنواع (`Fail-Closed`)، `CorsLayer` حرفي، ترويسات أمنية افتراضية |
| **A03** | **Software Supply Chain Failures** *(مُوسَّعة في 2025)* | اختراق التبعيات، خطوط CI/CD، وبرامج البناء (`build.rs`) | `Cargo.lock --locked`، `cargo-audit`/`cargo-deny`/`cargo-vet`، `SBOM`، وتوقيع `SLSA` |
| **A04** | **Cryptographic Failures** | خوارزميات متقادمة، تسريب مفاتيح، وغياب الجاهزية ما بعد الكمّية | `rustls`، `argon2`، `subtle`، `zeroize`، والانتقال الهجين لـ `ML-KEM`/`ML-DSA` (المستوى 9) |
| **A05** | **Injection** | `SQLi`، `XSS`، `SSTI`، و`Command Injection` | استعلامات معلَّمة (`sqlx`)، `Askama`، `ammonia`، و`Command::new().arg()` |
| **A06** | **Insecure Design** | عيوب التصميم ومنطق العمل قبل كتابة الشيفرة | `Typestate` (`PhantomData`)، `Newtypes`، واختبارات خصائصية (`proptest`) |
| **A07** | **Authentication Failures** | تجاوز `JWT`/`SAML`/`MFA`، `Pre-Hijacking`، وتثبيت الجلسة | `AuthSession<MfaVerified>`، `CanonicalEmail`، تدوير الجلسة، و`PKCE` |
| **A08** | **Software or Data Integrity Failures** | غياب التحقق من سلامة البيانات والـ Webhooks والرموز | `HMAC` بطول مسبوق، `serde` محدود، والتحقق من التواقيع الرقمية قبل المعالجة |
| **A09** | **Logging & Alerting Failures** | غياب التنبيهات الفعّالة على الهجمات أو تسريب الأسرار في السجلات | `tracing` المهيكَل + `Secret<T>` + تنبيهات `OTLP`/SIEM فورية |
| **A10** | **Mishandling of Exceptional Conditions** *(جديد 2025)* | الفشل المفتوح (`Fail-Open`) عند الأخطاء، `panic!` على مدخلات غير موثوقة، أو ابتلاع الأخطاء بصمت | **`Result<T, E>` الإلزامي**، مطابقة `match` الشاملة، منع `unwrap()` في المعالجات، و`Fail-Closed` عند كل خطأ أمني |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوّق Rust طبيعيًا في `OWASP 2025: A10` (إساءة التعامل مع الحالات الاستثنائية)؟** في لغات الاستثناءات الخفية (`Exceptions`) قد يقفز استثناء غير متوقَّع فوق فحص تفويض أو يترك حالة نصف معدَّلة (`Fail-Open`). في Rust، الأخطاء قيم صريحة في نوع الإرجاع **`Result<T, E>`** مع `#[must_use]`، كما يضمن **RAII (`Drop`)** تحرير الأقفال وتراجع المعاملات (`sqlx::Transaction` يتراجع تلقائيًا عند `Drop` إن لم يُستدعَ `commit()`)!
- **أين تتوقف مزايا Rust اللغوية وحدها؟** أمان الذاكرة في Rust **لا يمنع** `BOLA/IDOR` ولا `CSRF` ولا `XSS` ولا `SSRF` ولا `Prompt Injection` تلقائيًا! الميزة الحقيقية لـ Rust هي أنه يمكنك **ترميز قواعد الأمن نفسها داخل نظام الأنواع** (`Typestate`, `Newtype`, `Secret<T>`, `PinnedPublicEndpoint`) بحيث يحرسها المترجم باستمرار.

## خطأ شائع

> **الخطأ:** الاعتقاد بأن «كتابة الخدمة بلغة Rust» وحدها تحمي من `OWASP Top 10`، أو التعامل مع قائمة 2021 فقط وتجاهل مخاطر `CI/CD` و`Kubernetes` و`API` و`LLM` وتحديثات `2025` (`A03` و`A10`).
> **التصحيح:** أمان الذاكرة يحسم ثغرات تلف الذاكرة، أما أمن التطبيقات فيتطلب **دفاعًا معماريًا مقصودًا** يغطي كامل المصفوفة من المصادقة والتفويض حتى سلسلة التوريد والحاويات والـ LLM ومعالجة الأخطاء المغلقة (`Fail-Closed`).

## توقّع النتيجة

لماذا يمنع هذا النمط ثغرة **`OWASP 2025: A10` (Fail-Open عند خطأ التحقق)**؟

```rust
#[derive(Debug, PartialEq, Eq)]
enum AuthDecision { Allow, Deny }

fn check_policy(db_lookup: Result<bool, &'static str>) -> AuthDecision {
    // Fail-Closed: أي خطأ في قاعدة البيانات أو مهلة شبكة يعيد Deny دائمًا!
    match db_lookup {
        Ok(true) => AuthDecision::Allow,
        Ok(false) | Err(_) => AuthDecision::Deny,
    }
}

fn main() {
    println!("{:?} {:?} {:?}", check_policy(Ok(true)), check_policy(Ok(false)), check_policy(Err("db timeout")));
}
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Allow Deny Deny`**؛ عند انقطاع قاعدة البيانات (`Err("db timeout")`) يغلق النظام الباب (`Deny` — **Fail-Closed**) بدل السماح بالمرور عن طريق الخطأ (`Fail-Open`) أو انهيار الخادم بـ `unwrap()`.
</details>

## تحدي

اكتب `enum LlmToolCall` مغلقًا (`SearchDocs { query: String }` و `GetOrderStatus { order_id: u64 }`) يمثّل الدفاع ضد **`LLM06: Excessive Agency`** ودالة `dispatch_llm_tool(raw_name: &str, tenant_id: u64) -> Result<String, &'static str>` ترفض أي أداة خارج القائمة البيضاء (مثل `"drop_table"` أو `"run_shell"`) وتربط التنفيذ بـ `tenant_id` لمنع **`LLM08` / `API1`**. اختبر الحالات المسموحة والمرفوضة في `main`.

<details><summary>الحل المقترح</summary>

```rust
enum AllowedTool {
    SearchDocs,
    GetOrderStatus,
}

impl AllowedTool {
    fn parse(raw: &str) -> Result<Self, &'static str> {
        match raw {
            "search_docs" => Ok(Self::SearchDocs),
            "get_order_status" => Ok(Self::GetOrderStatus),
            _ => Err("LLM06 blocked: tool not in allowlist"),
        }
    }
}

fn dispatch_llm_tool(raw_name: &str, tenant_id: u64) -> Result<String, &'static str> {
    if tenant_id == 0 {
        return Err("API1/LLM08 blocked: missing tenant_id");
    }
    match AllowedTool::parse(raw_name)? {
        AllowedTool::SearchDocs => Ok(format!("scoped_docs_search(tenant={tenant_id})")),
        AllowedTool::GetOrderStatus => Ok(format!("scoped_order_lookup(tenant={tenant_id})")),
    }
}

fn main() {
    assert_eq!(dispatch_llm_tool("search_docs", 7), Ok("scoped_docs_search(tenant=7)".into()));
    assert!(dispatch_llm_tool("run_shell", 7).is_err());
    assert!(dispatch_llm_tool("search_docs", 0).is_err());
    println!("LLM06 & LLM08 typed tool gate verified");
}
```

</details>

---

- تغطي المصفوفة **60 خطرًا عبر 2020–2026** (`Web 2021`, `CI/CD`, `Kubernetes`, `API 2023`, `LLM/GenAI`, `Web 2025`)؛ والقاعدة الموحّدة هي تحويل كل ضابط أمني من «اتفاق شفهي» إلى **عقد نوعي أو بوابة CI حتمية**.
- يبرز إصدار **`OWASP Top 10:2025`** أولويتين متطابقتين مع هندسة Rust: تحصين سلسلة التوريد (**`A03`** عبر `--locked`/`cargo-deny`/`cargo-vet`/`SLSA`) ومنع الفشل المفتوح والانهيارات (**`A10`** عبر `Result<T, E>` و`Fail-Closed` و`RAII`).
- أمان الذاكرة في Rust شرط ضروري لكنه غير كافٍ: اجمعه مع `TenantScoped<T>`، `Secret<T>`، `PinnedPublicEndpoint`، `AllowedTool`، و`distroless` غير جذرية لبناء خدمات بمستوى **Principal Security Engineer**.

**المصادر:** [OWASP Top 10:2021](https://owasp.org/Top10/), [OWASP Top 10:2025](https://owasp.org/Top10/2025/), [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/), [OWASP Kubernetes Top 10](https://owasp.org/www-project-kubernetes-top-ten/), [OWASP API Security Top 10:2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) | **السابق:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات](06-infrastructure-dos-and-patch-bypass.md) | **التالي:** [7.1 تخطيط الذاكرة، محلية الكاش، التشارك الزائف، و `SoA` مقابل `AoS`](../level-07-performance-profiling-simd/01-memory-layout-and-cache-locality.md)
