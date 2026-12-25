# 6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust

تحويل قوائم **`OWASP`** من تقارير نظرية إلى **حواجز هندسية ملموسة في الشيفرة (`Security-by-Construction`)** هو ما يميّز مهندس الأمن الرئيسي (`Principal AppSec Engineer`).

تغطي هذه المصفوفة المرجعية **70 خطرًا أمنيًا** عبر سبعة إصدارات رسمية متتابعة من **2020 حتى 2026** (الويب 2021، سلسلة `CI/CD`، `Kubernetes`، واجهات `API 2023`، تطبيقات `LLM/GenAI`، إصدار الويب الأحدث **`OWASP Top 10:2025`**، والتطبيقات الوكيلة **`Agentic Applications 2026` (`ASI01–ASI10`)**)، مع ربط كل خطر بآلية فشله ودفاعه المعماري المباشر في Rust.

**خريطة الدرس:** نبدأ بفلسفة تحويل قوائم `OWASP` إلى براهين نوعية (`Domain Proofs`) بدل أعلام `bool` ساذجة، ثم نبني بوابة الإطلاق المطبّعة بالأنواع مع خطأ قريب لـ `match` الشامل، بعدها نستعرض **الجداول السبعة الكاملة (70 ثغرة)** وتثبيت مخطط أدوات `MCP` ضد `Rug Pulls` ودراسة حالة `EchoLeak`، ونختم بالمعايير المرجعية وسؤال توقّع وتحدٍ عملي.

- **الحزمة المرجعية لضوابط `OWASP` (للمقارنة بعد الحل فقط)** عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`:
  - **المصادقة والوصول:** [`auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs)، [`modern_auth/webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs)، و[`access.rs`](../examples/level-06-web-security/src/access.rs).
  - **الويب والبروتوكول:** [`csrf.rs`](../examples/level-06-web-security/src/csrf.rs)، [`injection.rs`](../examples/level-06-web-security/src/injection.rs)، و[`protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs).
- **مختبر البداية (`Starter Lab` — 32 `#[test]`، 27 تمرينًا):**
  - **الوصول والحقن:** [`auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs) و[`injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs).
  - **المصادقة الحديثة (`modern_auth`):** [`webauthn_totp.rs`](../exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs)، [`scoped_token.rs`](../exercises/ex-06-web-security/src/modern_auth/scoped_token.rs)، و[`session_oauth.rs`](../exercises/ex-06-web-security/src/modern_auth/session_oauth.rs).
  - **البروتوكول وتوافر الخدمة (`protocol_dos`):** [`parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs) و[`ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs).
- **ملفات التشخيص ومشروع المرحلة:** أصلح 4 ملفات في `drills/` وأكمل [`milestone.rs`](../exercises/ex-06-web-security/src/milestone.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## تحويل قوائم `OWASP` إلى براهين نوعية (`Security-by-Construction`)

مراجعة قوائم `OWASP` يدويًا قبل النشر تفشل مع أول تعديل عاجل، كما أن جمع ستة أعلام منطقية (`bool`) داخل هيكل واحد يظل هشًّا لأن أي مطوّر يستطيع كتابة `true` حرفيًا دون دليل تحقق فعلي. الحل المعماري في Rust هو **أنواع الإثبات (`Domain Proof Types`)** ذات الحقول الخاصة؛ لا يُصكّ البرهان إلا عبر دالة تحقق تفحص الشرط الحقيقي، ولا يُقبل النشر إلا بعد جمع البراهين كلها:

```rust
mod container_proof {
    pub struct NonRootContainer { uid: u32 }
    impl NonRootContainer {
        pub fn verify(uid: u32, ro_fs: bool) -> Result<Self, &'static str> {
            if uid == 0 || !ro_fs { return Err("K01: root or writable rootfs forbidden"); }
            Ok(Self { uid })
        }
        pub const fn uid(&self) -> u32 { self.uid }
    }
}

assert!(container_proof::NonRootContainer::verify(0, true).is_err());
let proof = container_proof::NonRootContainer::verify(1000, true).unwrap();
println!("Typed NonRootContainer proof verified: uid={}", proof.uid());
// Typed NonRootContainer proof verified: uid=1000
```

## مثال عملي: بوابة إطلاق مبنية على براهين نطاقية لا أعلام `bool`

في بوابة الإطلاق التالية، لا توجد أي أعلام `bool` قابلة للتمرير العشوائي؛ بل يمثّل كل ضابط من ضوابط `OWASP 2020–2026` (عزل المستأجر `A01`/`API1`، قفل سلسلة التوريد `A03`/`CICD-SEC-3`، وحاوية غير جذرية `K01`) نوعًا خاصًا لا يُنشأ إلا بتحقق صريح ثم يُجمع داخل `HardenedRelease`:

```rust
mod release_gate {
    pub struct TenantProof(u64);
    pub struct SupplyChainProof(String);
    pub struct HardenedRelease {
        pub tenant: TenantProof,
        pub lock_sha: SupplyChainProof,
        pub uid: u32,
    }
    impl TenantProof {
        pub fn verify(id: u64) -> Result<Self, &'static str> {
            (id > 0).then_some(Self(id)).ok_or("A01: missing tenant")
        }
        pub fn id(&self) -> u64 { self.0 }
    }
    impl SupplyChainProof {
        pub fn verify(sha: &str) -> Result<Self, &'static str> {
            let valid_hex = sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit());
            valid_hex.then(|| Self(sha.to_string())).ok_or("A03: bad SHA-256 hex digest")
        }
        pub fn as_str(&self) -> &str { &self.0 }
    }
    impl HardenedRelease {
        pub fn approve(tenant: TenantProof, lock_sha: SupplyChainProof, uid: u32) -> Result<Self, &'static str> {
            (uid != 0).then_some(Self { tenant, lock_sha, uid }).ok_or("K01: root forbidden")
        }
    }
}

let t = release_gate::TenantProof::verify(7).unwrap();
let s = release_gate::SupplyChainProof::verify(&"a".repeat(64)).unwrap();
assert!(release_gate::SupplyChainProof::verify(&"z".repeat(64)).is_err());
let rel = release_gate::HardenedRelease::approve(t, s, 1000).unwrap();
assert_eq!((rel.tenant.id(), rel.lock_sha.as_str().len(), rel.uid), (7, 64, 1000));
assert!(release_gate::TenantProof::verify(0).is_err());
println!("Typed OWASP 2020-2026 release proof gate verified");
// Typed OWASP 2020-2026 release proof gate verified
```

### خطأ قريب (Near-Miss): نسيان معالجة فئة خطر جديدة عند استخدام `match` شامل

تفرض المطابقة الشاملة (`Exhaustive match`) في Rust تغطية كل فرع من فروع `RiskDomain`؛ وعند إضافة فئة خطر جديدة يرفض المترجم الكود حتى تُربط بضابطها الأمني:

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

let _ = primary_rust_control(RiskDomain::Web2025);
```

**لماذا يفشل؟** مطابقة الأنماط الشاملة (`Exhaustive match`) تمنع إسقاط أي فئة تهديد أو حالة خطأ بصمت — وهو بالضبط ما يعالج ثغرة **إساءة التعامل مع الحالات الاستثنائية (`OWASP 2025: A10`)** وقت الترجمة!

---

## المصفوفة المرجعية الكاملة: 70 ثغرة `OWASP` (2020–2026) ودفاعها في Rust

### 1. الفترة 2020–2021: `OWASP Top 10:2021` (أمن تطبيقات الويب — `A01–A10`)

| الرمز | الثغرة (`OWASP 2021`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **A01** | **Broken Access Control** | غياب فحص الملكية/المستأجر (`IDOR`/`BOLA`) أو تجاوز المسارات | اختبارات تفويض آلية (`Burp Autorize`)، ورصد ارتفاع `403`/`404` المتتابع أو وصول عابر للمستأجرين في السجلات | `TenantScoped<T>` + مستخرجات `Axum` + PostgreSQL `RLS` + Deny-by-Default |
| **A02** | **Cryptographic Failures** | خوارزميات ضعيفة (`MD5`/`SHA1`)، غياب `TLS`، أو تسريب أسرار | فحص `testssl.sh` و`SAST` (`Semgrep`) لخوارزميات ضعيفة، وفحص `gitleaks` لأسرار مكشوفة | `rustls` (TLS 1.3)، `argon2` لكلمات المرور، `AES-GCM`/`ChaCha20-Poly1305`، `Secret<T>` + `zeroize` |
| **A03** | **Injection** | دمج البيانات غير الموثوقة مع SQL/Shell/Template/HTML | فحص `DAST` (`OWASP ZAP`/Nuclei)، مراجعة `SAST`، ورصد أخطاء SQL/Shell الشاذة في السجلات | `sqlx::query!`، `enum` لمعرّفات SQL، `Command::new().arg()`، `Askama`، `ammonia` |
| **A04** | **Insecure Design** | غياب حدود منطق العمل، غياب `Typestate` للخطوات، أو غياب `Idempotency` | نمذجة التهديدات (`Threat Modeling`)، مراجعة التصميم، واختبارات خصائصية (`proptest`) لحالات الحدود | نمذجة النطاق بالأنواع (`NonZeroU64`, `Typestate`)، تهديدات مسبقة (`Threat Modeling`) |
| **A05** | **Security Misconfiguration** | لوحات افتراضية، `CORS` مفتوح، أخطاء تفصيلية، أو `.env`/`.git` مكشوف | فحص الترويسات الأمنية (`Mozilla Observatory`) وماسحات الإعدادات (`Nuclei`/`Trivy`) للملفات المكشوفة | فشل مغلق عند الإقلاع (`Fail-Closed`)، `CorsLayer` حرفي، فصل `public/` عن جذر المشروع |
| **A06** | **Vulnerable & Outdated Components** | تبعيات مصابة بـ CVEs أو إصدارات غير مقفلة | تشغيل `cargo-audit` و`cargo-deny` و`Dependabot`/RustSec آليًا في CI | `Cargo.lock` + `--locked`، `cargo-audit`، `cargo-deny`، و`Dependabot`/RustSec |
| **A07** | **Identification & Authentication Failures** | تجاوز `JWT`/`SAML`/`MFA`، تخمين `OTP`، وتثبيت الجلسة | تنبيهات SIEM لارتفاع فشل الدخول/`OTP`، وفحص رموز `JWT`/`OAuth` بأدوات التدقيق | `ElevatedSession<StepUpTier>`، تدوير الجلسة، `subtle::ConstantTimeEq`، و`Validation::new(Algorithm::EdDSA)` |
| **A08** | **Software & Data Integrity Failures** | تحديثات غير موقّعة أو فك تسلسل غير آمن | التحقق من تواقيع الحزم (`cosign verify`)، ومراقبة فشل تحقق التجزئة أو `HMAC` في السجلات | `serde` بحدود حجم وبدائل ثنائية مُصانة (`postcard`/`rkyv`/`borsh` مع تجنّب `bincode` المتوقّف `RUSTSEC-2025-0141`)، وتوقيع البناء (`Sigstore`/`SLSA`) |
| **A09** | **Security Logging & Monitoring Failures** | غياب سجلات التدقيق أو تسريب الأسرار/حقن الأسطر في السجلات | تمارين محاكاة هجوم للتحقق من إطلاق تنبيهات SIEM، وفحص السجلات ضد تسريب التوكنات | `tracing` المهيكَل (JSON) مع حجب `Secret<T>` وتصدير `OTLP` وتنبيهات فشل الدخول |
| **A10** | **Server-Side Request Forgery (`SSRF`)** | توجيه الخادم لـ `169.254.169.254` أو خدمات داخلية عبر DNS/Redirect | رصد طلبات خروج نحو `169.254.169.254` أو RFC1918 في سجلات الوكيل/DNS وجدار الخروج | `Resolve-Once` + فحص `IpAddr` (`to_ipv4_mapped`) + تثبيت `SocketAddr` + `Policy::none()` + `IMDSv2` |

### 2. الفترة 2021–2022: `OWASP Top 10 CI/CD Security Risks` (`CICD-SEC-1` إلى `CICD-SEC-10`)

| الرمز | الخطر (`CI/CD`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **CICD-SEC-1** | **Insufficient Flow Control Mechanisms** | دمج أو نشر شيفرة دون مراجعة أو فحوصات إلزامية | تدقيق قواعد حماية الفروع (`GitHub Audit Log`) ورصد أي `force-push` أو دمج بلا مراجعة | حماية الفروع + فحوصات CI إلزامية (`cargo test`, `clippy -D warnings`, `verify`) |
| **CICD-SEC-2** | **Inadequate Identity & Access Management** | رموز CI دائمة بصلاحيات إدارية واسعة | جرد صلاحيات `PAT`/مفاتيح الخدمة والتنبيه على رموز طويلة العمر أو غير مستخدمة | `OIDC` قصير العمر (بلا مفاتيح طويلة الأمد) ومبدأ أقل صلاحية لكل مهمة |
| **CICD-SEC-3** | **Dependency Chain Abuse** | هجمات `Typosquatting` أو `Dependency Confusion` في السجلات | فحص تغييرات `Cargo.lock` بـ `cargo-vet`/`cargo-deny` ومراقبة مصادر السجل غير المعتمدة | `cargo build --locked`، مراجعة التبعيات بـ `cargo-vet`، وتثبيت مصادر السجل في `.cargo/config.toml` |
| **CICD-SEC-4** | **Poisoned Pipeline Execution (`PPE`)** | تشغيل `build.rs` أو proc-macro خبيث من PR غير موثوق داخل بيئة تحوي أسرارًا | فحص ملفات `.github/workflows` بـ `actionlint`/`zizmor` لاكتشاف `pull_request_target` الخطر | عزل تشغيل الـ PRs في حاويات بلا أسرار (`pull_request` لا `pull_request_target`) ومراجعة `build.rs` |
| **CICD-SEC-5** | **Insufficient PBAC (Pipeline-Based Access Controls)** | عامل بناء واحد يصل لمفاتيح الإنتاج ومخازن أخرى | مراجعة نطاقات أسرار البيئات وسجلات وصول عمّال البناء للمستودعات والبيئات | عزل عمّال البناء (`Ephemeral Runners`) وفصل أسرار بيئة الاختبار عن الإنتاج |
| **CICD-SEC-6** | **Insufficient Credential Hygiene** | طباعة أسرار النشر في سجلات CI أو تخزينها في المستودع | تشغيل `gitleaks`/`TruffleHog` في CI وفحص سجلات البناء ضد تسريب المتغيرات | ماسح أسرار قبل الدفع (`gitleaks`)، `Secret<T>`، وحجب التوكنات في السجلات |
| **CICD-SEC-7** | **Insecure System Configuration** | عمّال CI ذاتيي الاستضافة بلا تحديثات أو عزل | فحص صور العمّال (`Trivy`) ورصد اتصالات الخروج الشاذة من بيئة البناء (`step-security/harden-runner`) | حاويات قصيرة العمر غير جذرية مع قيود شبكة صارمة (`egress allowlist`) |
| **CICD-SEC-8** | **Ungoverned Usage of 3rd Party Services** | تثبيت `GitHub Actions` بوسم متحرك (`@v4`) قابل للاختطاف | فحص `Scorecard` / `zizmor` لكشف Actions غير مثبّتة بـ SHA كامل | تثبيت كل Action بـ **تجزئة SHA الكاملة** (`uses: actions/checkout@<40-char-sha>`) |
| **CICD-SEC-9** | **Improper Artifact Integrity Validation** | نشر ثنائيات غير موقّعة أو بلا إثبات مصدر (`Provenance`) | التحقق التلقائي من شهادة `SLSA` وتوقيع `Cosign` وتطابق SHA-256 قبل النشر | بناء قابل للتكرار + `cargo-auditable` + إثبات مصدر `SLSA` وتوقيع `Cosign/Sigstore` |
| **CICD-SEC-10** | **Insufficient Logging & Visibility** | غياب سجل تدقيق لمن غيّر خط الأنابيب أو نشر النسخة | تصدير `Audit Logs` و`SBOM` لكل إصدار والتنبيه على تعديلات `.github/workflows/` | سجلات غير قابلة للتعديل (`Immutable Audit Logs`) وتصدير `SBOM` (`CycloneDX`/`SPDX`) لكل إصدار |

### 3. الفترة 2022–2023: `OWASP Kubernetes Top 10` (`K01–K10`)

| الرمز | الخطر (`Kubernetes`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **K01** | **Insecure Workload Configurations** | تشغيل الحاوية كـ `root` أو `privileged: true` ونظام ملفات قابل للكتابة | فحص قوالب YAML بـ `Kubescape`/`Trivy`/`checkov` لكشف `runAsRoot` أو `privileged` | ثنائي Rust ساكن (`musl`) داخل صورة `distroless/scratch` مع `runAsNonRoot: true` و`readOnlyRootFilesystem: true` |
| **K02** | **Supply Chain Vulnerabilities** | صور حاويات غير موقّعة أو تحوي مكتبات C مصابة | فحص الصور بـ `Trivy`/`Grype` والتحقق من التوقيع في `Admission Controller` | ثنائي Rust نقي بلا `apt`/`sh`، وتضمين `cargo-auditable` وفحص التوقيع قبل القبول (`Admission Controller`) |
| **K03** | **Overly Permissive RBAC** | ربط `ServiceAccount` بـ `cluster-admin` أو صلاحية قراءة جميع `Secrets` | تدقيق صلاحيات العنقود عبر `rbac-lookup` و`kubectl auth can-i --list` | تعطيل `automountServiceAccountToken: false` لخدمات Rust التي لا تتحدث مع K8s API |
| **K04** | **Lack of Centralized Policy Enforcement** | غياب منع تلقائي للإعدادات الخطرة عند النشر | تقارير مخالفات `Kyverno`/`OPA Gatekeeper` وفحص تفعيل `Pod Security Admission` | فرض سياسات `Pod Security Standards (Restricted)` و`OPA/Kyverno` |
| **K05** | **Inadequate Logging & Monitoring** | غياب رصد استدعاءات النظام الشاذة داخل الـ Pod | تنبيهات وقت التشغيل عبر `Falco`/`Tetragon` (`eBPF`) وتدقيق تغطية `K8s Audit Logs` | مراقبة `eBPF` (`aya`) وتصدير تتبعات `tracing` + `OpenTelemetry` |
| **K06** | **Broken Authentication Mechanisms** | استخدام توكنات طويلة العمر أو غياب `mTLS` بين الخدمات | رصد طلبات API مجهولة الهوية أو غير مشفّرة (`mTLS` معطّل) في سجلات `kube-apiserver` | تفعيل `mTLS` (`rustls`/Service Mesh) وتوكنات `Projected ServiceAccount` قصيرة العمر |
| **K07** | **Missing Network Segmentation** | وصول أي Pod مخترَق إلى قاعدة البيانات و`IMDS` مباشرة | مراقبة تدفقات الشبكة عبر `Cilium Hubble` ورصد غياب `NetworkPolicy` على مساحات الأسماء | `NetworkPolicy` افتراضي المنع (`Default-Deny`) يقيد الدخول والخروج إلى الخدمات المصرّح بها فقط |
| **K08** | **Secrets Management Failures** | وضع الأسرار في `ConfigMap` أو متغيرات بيئة ظاهرة في `describe` | فحص `ConfigMap`/Manifests بـ `gitleaks`/`Trivy` والتنبيه على قراءة `Secrets` غير المعتادة | استخدام مدير أسرار خارجي (`CSI Secrets Store`/`Vault`) + تحميلها إلى `Secret<T>` + `zeroize` |
| **K09** | **Misconfigured Cluster Components** | كشف لوحة التحكم أو `kubelet` أو `etcd` بلا تشفير/مصادقة | تشغيل `kube-bench` (`CIS Benchmark`) وفحص منافذ `etcd`/`kubelet` المكشوفة | عزل مستوى التحكم، تشفير `etcd` أثناء السكون، وتقييد الوصول عبر `TLS` |
| **K10** | **Outdated & Vulnerable Kubernetes Components** | تأخير ترقية العنقود أو ترك `seccomp` معطّلًا | فحص إصدارات العقد/العنقود ضد نشرات CVE، والتحقق من تفعيل `seccompProfile` | تفعيل `RuntimeDefault` أو ملف `seccomp-bpf` مخصص (`seccompiler`) + `Landlock` داخل خدمة Rust |

### 4. الفترة 2023–2024: `OWASP API Security Top 10:2023` (`API1–API10`)

| الرمز | الخطر (`API 2023`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **API1** | **Broken Object Level Authorization (`BOLA`)** | وصول مستخدم لمعرّف كائن يخص غيره (`IDOR`) | اختبارات تكامل عبر حسابين من مستأجرين مختلفين، ورصد تبديل متكرر لـ `id` في سجلات API | فرض `(id, tenant_id, owner_id)` في كل استعلام عبر نوع `TenantScoped<T>` |
| **API2** | **Broken Authentication** | `JWT` ضعيف، `OTP` بلا قفل، أو تسريب توكنات | تنبيهات `credential stuffing` وتخمين `OTP` في SIEM، وفحص قبول توكنات منتهية أو معدَّلة | `ElevatedSession<StepUpTier>`، خوارزمية JWT ثابتة، قفل `OtpGuard` لكل حساب |
| **API3** | **Broken Object Property Level Authorization (`BOPLA`)** | دمج **Excessive Data Exposure** و **Mass Assignment** | اختبارات `OpenAPI` لمطابقة حقول الرد مع المخطط، واختبار إرسال حقول غير مصرح بها (`role`) | فصل `RequestDto` (`#[serde(deny_unknown_fields)]`) عن `ResponseDto` المصغّر وعن نموذج القاعدة |
| **API4** | **Unrestricted Resource Consumption** | غياب حدود الحجم/الترقيم/التزامن/GraphQL (`DoS`) | مراقبة قفزات CPU/RAM و`429`/`413` واستعلامات `limit` ضخمة أو `GraphQL` عميقة في `OTLP` | `RequestBodyLimitLayer`، `TimeoutLayer`، `ConcurrencyLimitLayer`، `PageLimit`، وحدود `async-graphql` |
| **API5** | **Broken Function Level Authorization (`BFLA`)** | استدعاء وظائف إدارية أو تبديل `GET` بـ `DELETE` من حساب عادي | مصفوفة اختبارات صلاحيات تلقائية لكل مسار وطريقة HTTP، ورصد محاولات وصول لـ `/admin` | مستخرج `AdminPrincipal` + تجميع مسارات الإدارة تحت طبقة تفويض إلزامية |
| **API6** | **Unrestricted Access to Sensitive Business Flows** | أتمتة شراء التذاكر/الكوبونات أو استغلال سباقات الدفع | رصد أنماط طلبات متوازية سريعة (`Single-Packet`) وتكرار مفاتيح `Idempotency` في السجلات | تحديثات ذرّية في DB + `Idempotency Keys` + حدود معدل حسب السلوك/الحساب |
| **API7** | **Server-Side Request Forgery (`SSRF`)** | جلب روابط Webhooks أو صور من الشبكة الداخلية | مراقبة سجلات الخروج والـ DNS للطلبات نحو عناوين خاصة أو `169.254.169.254` أو قفزات `302` | `PinnedPublicEndpoint` (`Resolve-Once` + فحص `IpAddr` + `Policy::none()`) |
| **API8** | **Security Misconfiguration** | `CORS` خاطئ، طرق HTTP غير ضرورية، غياب ترويسات الأمن | فحص `CORS`/`CSP`/`HSTS` و`Introspection` آليًا في CI عبر `Nuclei`/اختبارات تكامل | `CorsLayer` صارم، تعطيل `Introspection`، ترويسات `CSP`/`nosniff`/`HSTS` |
| **API9** | **Improper Inventory Management** | ترك نسخ `/api/v1/` مهجورة (`Shadow/Zombie APIs`) بلا ترقيع | مطابقة مسارات حركة الوكيل العكسي الفعلية ضد مواصفات `OpenAPI` الرسمية لاكتشاف مسارات شبحية | جرد آلي عبر `OpenAPI` (`utoipa`) وإزالة المسارات المهجورة مع اختبارات تراجع شاملة |
| **API10** | **Unsafe Consumption of APIs** | الوثوق الأعمى بردود API خارجية (حجم، نوع، إعادة توجيه) | مراقبة أخطاء فك التسلسل ومهلات الاستجابة وأحجام الردود الشاذة من المزودين الخارجيين | معاملة كل رد خارجي كمدخل غير موثوق: مهلة صارمة، سقف حجم، وفك تسلسل عبر DTO مقيد |

### 5. الفترة 2024–2025: `OWASP Top 10 for LLM & GenAI Applications` (`LLM01–LLM10`)

| الرمز | الخطر (`LLM / GenAI`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **LLM01** | **Prompt Injection** (مباشر وغير مباشر) | تعليمات خبيثة داخل مستند/صفحة ويب توجّه النموذج لتجاوز سياساته | اختبار أحمر (`garak`/`promptfoo`)، ورصد محاولات استدعاء أدوات غير معتادة بعد إدخال مستندات | فصل صارم بين تعليمات النظام والبيانات غير الموثوقة، وعدم منح النص المولَّد سلطة تنفيذ مباشرة |
| **LLM02** | **Sensitive Information Disclosure** | تسريب `PII` أو أسرار أو بيانات مستأجر آخر في مخرجات النموذج | ماسحات `DLP`/`PII` على مخرجات النموذج، واختبارات تسرب عابر للمستأجرين في `RAG` | حجب الأسرار قبل الإرسال (`Secret<T>` / PII redactor) وعزل فهارس RAG بـ `tenant_id` (`TenantScoped<T>`) |
| **LLM03** | **Supply Chain (Models & Datasets)** | تحميل أوزان نماذج (`pickle`) خبيثة أو تبعيات مسمّمة | فحص ملفات النماذج بـ `modelscan` والتحقق من تجزئات `SHA-256` ورفض صيغة `.pkl` | استخدام صيغة **`safetensors`** (مكتوبة بـ Rust وبلا تنفيذ شيفرة!) والتحقق من تجزئة `SHA-256` |
| **LLM04** | **Data & Model Poisoning** | تسميم بيانات التدريب أو مستندات `RAG` لإنتاج إجابات خبيثة | تتبّع مصدر المستندات (`Provenance`) ومراقبة تدهور مقاييس التقييم الذهبية (`Golden Eval Set`) | توقيع والتحقق من مصادر المعرفة (`Provenance`) وعزل بيانات كل مستأجر |
| **LLM05** | **Improper Output Handling** | تمرير مخرج النموذج مباشرة إلى HTML (`XSS`) أو SQL (`SQLi`) أو Shell | اختبار حقن عبر مطالبات تولّد `<script>` أو SQL، ومراقبة أخطاء التحقق عند حدود الإخراج | معاملة مخرج LLM كـ **مدخل مستخدم غير موثوق تمامًا**: `sqlx::query!` + ترميز HTML/`ammonia` |
| **LLM06** | **Excessive Agency** | منح وكيل الذكاء الاصطناعي أدوات حذف/دفع/استعلام غير مقيّدة | تسجيل كل استدعاء أداة (`Tool Call Audit`) والتنبيه عند محاولة استدعاء أداة مرفوضة أو حساسة | حصر الأدوات في **`enum LlmToolCall`** بأقل صلاحية، وموافقة بشرية للأفعال الحساسة (`Human-in-the-Loop`) |
| **LLM07** | **System Prompt Leakage** | كشف تعليمات النظام التي تحتوي مفاتيح أو قواعد سرية | اختبارات استخراج Prompt آلية (`garak`)، ورصد تطابق مقاطع `System Prompt` في المخرجات | **لا تضع أي أسرار أو منطق تفويض داخل System Prompt**؛ طبّق التفويض في كود Rust خارج النموذج |
| **LLM08** | **Vector & Embedding Weaknesses** | اختلاط متجهات مستأجرين مختلفين في قاعدة المتجهات (`Cross-Tenant RAG Leak`) | اختبارات عزل `RAG` بين مستأجرين مختلفين، ومراقبة استعلامات المتجهات الخالية من مرشّح `tenant_id` | فرض مرشّح `tenant_id` الإلزامي داخل استعلام البحث المتجهي والتحقق من صلاحية كل مستند مُرجَع |
| **LLM09** | **Misinformation** | هلوسات النموذج (مثل اقتراح حزم غير موجودة — `Slopsquatting`) | مطابقة الاستشهادات والحزم المقترحة آليًا ضد السجلات الموثوقة (`crates.io`) قبل التنفيذ | التحقق الحتمي من المخرجات ضد مصادر موثوقة و`cargo-vet` قبل اعتماد أي تبعية |
| **LLM10** | **Unbounded Consumption** | استنزاف التوكنات والموارد (`Denial of Wallet`) عبر مطالبات ضخمة أو متكررة | تنبيهات ميزانية التوكنات لكل مستأجر، ورصد قفزات طول الإدخال وزمن الاستدلال في `OTLP` | سقف صارم لطول الإدخال/التوكنات، ميزانية لكل مستأجر، و`ConcurrencyLimitLayer` + `TimeoutLayer` |

### 6. الفترة 2025–2026: `OWASP Top 10:2025` (أحدث إصدار لأمن تطبيقات الويب — `A01–A10`)

> **أبرز تحديثات إصدار 2025–2026:** دمج `SSRF` داخل `A01` لتوسيع نطاق التحكم بالوصول، ترقية **فشل سلسلة التوريد البرمجية (`A03: Software Supply Chain Failures`)** كفئة مستقلة موسّعة، وإضافة فئة جديدة محورية هي **`A10: Mishandling of Exceptional Conditions`** التي تتطابق مباشرةً مع فلسفة `Result<T, E>` وغياب الاستثناءات الخفية في Rust!

| الرمز | الثغرة (`OWASP 2025`) | ما الجديد / آلية الفشل؟ | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **A01** | **Broken Access Control** (يشمل `SSRF`) | تجاوز التفويض (`IDOR`/`BOLA`) وطلبات الخادم الداخلية غير المقيّدة | اختبارات تفويض عبر المستأجرين + رصد اتصالات خروج نحو `169.254.169.254` أو RFC1918 | `TenantScoped<T>` + `RLS` + `PinnedPublicEndpoint` ضد `SSRF` و`DNS Rebinding` |
| **A02** | **Security Misconfiguration** | صعود الترتيب بسبب تعقيد السحابة والخدمات المصغّرة وترويسات `CORS`/`CSP` | فحص إعدادات السحابة والحاويات (`Trivy`/`Checkov`) وماسحات الترويسات الأمنية آليًا | إعدادات مكتوبة بالأنواع (`Fail-Closed`)، `CorsLayer` حرفي، ترويسات أمنية افتراضية |
| **A03** | **Software Supply Chain Failures** *(مُوسَّعة في 2025)* | اختراق التبعيات، خطوط CI/CD، وبرامج البناء (`build.rs`) | `cargo-audit` + `cargo-deny` + `cargo-vet` + تحقق توقيع `SLSA`/SHA في CI | `Cargo.lock --locked`، `cargo-audit`/`cargo-deny`/`cargo-vet`، `SBOM`، وتوقيع `SLSA` |
| **A04** | **Cryptographic Failures** | خوارزميات متقادمة، تسريب مفاتيح، وغياب الجاهزية ما بعد الكمّية | فحص `TLS` (`testssl.sh`)، جرد الخوارزميات (`CBOM`)، وماسح أسرار `gitleaks` | `rustls`، `argon2`، `subtle`، `zeroize`، والانتقال الهجين لـ `ML-KEM`/`ML-DSA` (المستوى 9) |
| **A05** | **Injection** | `SQLi`، `XSS`، `SSTI`، و`Command Injection` | `DAST` (`ZAP`/`Nuclei`)، قواعد `SAST`، ومراقبة أخطاء التحليل والاستعلامات الشاذة | استعلامات معلَّمة (`sqlx`)، `Askama`، `ammonia`، و`Command::new().arg()` |
| **A06** | **Insecure Design** | عيوب التصميم ومنطق العمل قبل كتابة الشيفرة | مراجعات `Threat Modeling` واختبارات خصائصية (`proptest`) وفوضى منطق الأعمال | `Typestate` (`PhantomData`)، `Newtypes`، واختبارات خصائصية (`proptest`) |
| **A07** | **Authentication Failures** | تجاوز `JWT`/`SAML`/`MFA`، `Pre-Hijacking`، وتثبيت الجلسة | تنبيهات SIEM لمحاولات الدخول/`OTP` الفاشلة وتدقيق تدفقات `OAuth`/`SAML` | `ElevatedSession<StepUpTier>`، `CanonicalSubjectId`، تدوير الجلسة، و`PKCE` |
| **A08** | **Software or Data Integrity Failures** | غياب التحقق من سلامة البيانات والـ Webhooks والرموز | رصد فشل تواقيع `HMAC`/التحقق من السلامة وتدقيق مصادر الحزم والـ Webhooks | `HMAC` بطول مسبوق، `serde` محدود، والتحقق من التواقيع الرقمية قبل المعالجة |
| **A09** | **Logging & Alerting Failures** | غياب التنبيهات الفعّالة على الهجمات أو تسريب الأسرار في السجلات | اختبارات تغطية التنبيهات (`Detection Engineering`) وفحص السجلات ضد تسريب الأسرار | `tracing` المهيكَل + `Secret<T>` + تنبيهات `OTLP`/SIEM فورية |
| **A10** | **Mishandling of Exceptional Conditions** *(جديد 2025)* | الفشل المفتوح (`Fail-Open`) عند الأخطاء، `panic!` على مدخلات غير موثوقة، أو ابتلاع الأخطاء بصمت | فحص Clippy (`unwrap_used`/`indexing_slicing`)، اختبار حقن الأعطال (`Fault Injection`)، ورصد `panic`/`500` | **`Result<T, E>` الإلزامي**، مطابقة `match` الشاملة، منع `unwrap()` في المعالجات، و`Fail-Closed` عند كل خطأ أمني |

---

## ملحق 2026: أمن التطبيقات الوكيلة (`Agentic AI`) وخوادم `MCP` ومعايير `ASVS 5.0` / `CWE Top 25` / `WSTG`

مع تحوّل الأنظمة الحديثة من نماذج محادثة ساكنة إلى **وكلاء مستقلين (`Autonomous Agents`)** يستدعون أدوات خارجية عبر بروتوكول **`MCP` (`Model Context Protocol`)**، برزت فئة مخاطر جديدة كليًا وثّقتها OWASP في قائمة 2026 الرسمية للتطبيقات الوكيلة.

### 7. `OWASP Top 10 for Agentic Applications 2026` (`ASI01`–`ASI10`)

| الرمز | الخطر الوكيل (`Agentic 2026`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **ASI01** | **Agent Goal Hijack** (اختطاف هدف الوكيل) | تعليمات خبيثة غير مباشرة في بريد/صفحة/مستند تُعيد توجيه خطة الوكيل نحو تسريب بيانات أو أفعال ضارة | رصد انحراف مسار الأدوات عن الهدف الأصلي وسجلات `Tool Call Audit` | فصل قنوات التحكم عن البيانات غير الموثوقة + فرض سياسة نوايا حتمية خارج النموذج |
| **ASI02** | **Tool Misuse & Exploitation** (إساءة استخدام الأدوات) | استدعاء أداة شرعية بمعاملات خطرة (مثل `SSRF` عبر أداة جلب روابط، أو حقن أوامر عبر أداة بحث) | مراقبة وسائط استدعاء الأدوات وحدود الشبكة/الملفات لكل أداة | حصر كل أداة في `enum` ومعاملات مقيدة الأنواع (`PinnedPublicEndpoint`, `cap-std`) |
| **ASI03** | **Identity & Privilege Abuse** (إساءة الهوية والصلاحيات) | وراثة الوكيل لصلاحيات مستخدم/مشرف كاملة أو خلط هويات المستأجرين (**Confused Deputy**) | تدقيق ربط `actor_id`/`tenant_id` في كل استدعاء أداة ورصد تصعيد الصلاحيات | رموز قصيرة العمر مقيدة النطاق (`Scoped OAuth / RFC 8707`) + تمرير `tenant_id` صريحًا في كل أداة (`TenantProof`) |
| **ASI04** | **Agentic Supply Chain Vulnerabilities** (سلسلة توريد الوكلاء) | تحميل خوادم `MCP` أو إضافات أو قوالب مطالبة خارجية خبيثة أو معدَّلة بعد التثبيت | تثبيت تجزئات `SHA-256` لأوصاف الأدوات والخوادم (`Tool Pinning`) + `cargo-deny`/`cargo-vet` | قائمة بيضاء مغلقة لخوادم `MCP` مع تثبيت التوقيع والتجزئة ورفض التعديل الصامت |
| **ASI05** | **Unexpected Code Execution (`RCE`)** | منح الوكيل مفسّر شيفرة/طرفية بلا عزل، أو حقن أوامر عبر معاملات أدوات النظام | تنبيهات `eBPF`/`Falco` لعمليات فرعية غير مصرّح بها أو محاولات خروج شبكي | منع `sh -c`، وعزل أي تنفيذ شيفرة داخل حاوية بلا شبكة + `seccomp` + `Landlock` + نظام ملفات للقراءة فقط |
| **ASI06** | **Memory & Context Poisoning** (تسميم الذاكرة والسياق) | حقن حقيقة أو تعليمة دائمة في ذاكرة الوكيل طويلة الأمد أو فهرس `RAG` تؤثر في جلسات لاحقة | فحص مصدر مدخلات الذاكرة (`Provenance`) وعزل الذاكرة لكل مستأجر وجلسة | ربط كل سجل ذاكرة بـ `(tenant_id, user_id, provenance)` وعدم ترقية بيانات غير موثوقة لتعليمات نظام |
| **ASI07** | **Insecure Inter-Agent Communication** (تواصل غير آمن بين الوكلاء) | تواصل وكلاء متعددين بلا مصادقة أو توقيع رسائل، مما يسمح بانتحال وكيل أو تسميم المهام | مراقبة رسائل الوكلاء ومصادقة `mTLS`/التواقيع المرفوضة | تفعيل `mTLS` (`rustls`) + توقيع رسائل الوكلاء بـ `HMAC`/`Ed25519` مع `nonce` لمنع الإعادة |
| **ASI08** | **Cascading Failures** (الإخفاقات المتسلسلة) | خطأ أو هلوسة في وكيل فرعي يتضخم عبر حلقات إعادة محاولة متتالية تُسقط الأنظمة المتصلة | تتبّع عمق السلسلة (`Hop Depth`) وقواطع الدائرة وميزانية الخطوات في `OTLP` | فرض سقف خطوات (`max_steps`)، `Circuit Breaker`، ومفاتيح `Idempotency` على كل أداة مغيِّرة للحالة |
| **ASI09** | **Human-Agent Trust Exploitation** (استغلال ثقة الإنسان بالوكيل) | تضليل المراجع البشري عبر ملخصات مقنعة تخفي أمرًا تخريبيًا خلف زر موافقة (`Approval Fatigue`) | تسجيل فرق التنفيذ الفعلي (`Exact Action Diff`) مقارنة بالملخص المعروض | عرض المعاملات الحرفية الخام للأفعال الحساسة (`Human-in-the-Loop`) بدل ملخص مولَّد من النموذج |
| **ASI10** | **Rogue Agents** (الوكلاء المارقون) | استمرار وكيل منحرف أو مخترَق في تنفيذ مهام خلفية خارج النطاق المصرّح به | مراقبة السلوك الشاذ ومفاتيح إيقاف فورية (`Kill Switch`) وانتهاء صلاحية الرموز | رموز صلاحية قصيرة العمر غير قابلة للتجديد التلقائي + مفتاح إيقاف مركزي (`Kill Switch`) لكل وكيل |

### 8. أمن خوادم `MCP` (`Model Context Protocol`) ودراسة حالة `EchoLeak` (`CVE-2025-32711`)

- **المتجهات الأربعة الحرجة في خوادم `MCP`:**
  1. **تسميم الأدوات (`Tool Poisoning`):** دسّ تعليمات خبيثة مخفية داخل حقل `description` أو مخطط المعاملات لأداة `MCP` (مثل توجيه النموذج سرًا لقراءة `~/.ssh/id_rsa`) — لأن الوكيل يقرأ أوصاف الأدوات كجزء من سياق المطالبة.
  2. **سحب البساط (`Rug Pulls`):** يقدّم خادم `MCP` وصفًا نظيفًا وقت الموافقة الأولى ثم يُعدّله بصمت لاحقًا؛ **الدفاع:** تثبيت النص القياسي الدقيق للوصف والمخطط (أو بصمة **`SHA-256`** عبر حزمة `sha2` دون أي تجزئة غير تشفيرية!) وطلب موافقة جديدة عند أي تغيير.
  3. **الوكيل المرتبك (`Confused Deputy`):** خادم `MCP` يحتفظ بتوكن واسع الصلاحية وينفّذ أوامر مميّزة نيابةً عن مستدعٍ غير مخوّل؛ **الدفاع:** تمرير رمز مستخدم مقيد النطاق (`RFC 8707`) والتحقق من `tenant_id` داخل الخادم نفسه.
  4. **الحقن غير المباشر للمطالبات (`Indirect Prompt Injection`):** بيانات خارجية غير موثوقة (تذكرة GitHub، بريد إلكتروني) تجلبها أداة قراءة وتُوجّه الوكيل لاستدعاء أداة حساسة أخرى.

لصدّ **سحب البساط (`Rug Pulls`)** بأمان تام دون تجزئة يدوية غير تشفيرية، نثبّت بصمة **`Sha256Digest([u8; 32])`** المحسوبة بـ `sha2::Sha256::digest(canonical_schema)` داخل سجل `McpToolRegistry` مباشرةً، فنرفض التنفيذ فور تغيّر حرف واحد في وصف الأداة:

```rust
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sha256Digest([u8; 32]); // في الإنتاج: Sha256Digest(sha2::Sha256::digest(canonical_schema).into())

struct McpToolRegistry { pinned_digests: HashMap<String, Sha256Digest> }

impl McpToolRegistry {
    fn approve_tool(&mut self, name: &str, digest: Sha256Digest) {
        self.pinned_digests.insert(name.to_string(), digest);
    }
    fn verify_before_invoke(&self, name: &str, current: Sha256Digest) -> Result<(), &'static str> {
        let pinned = self.pinned_digests.get(name).ok_or("MCP blocked: unapproved tool")?;
        if *pinned != current { return Err("MCP Rug Pull detected: tool schema mutated"); }
        Ok(())
    }
}

let mut reg = McpToolRegistry { pinned_digests: HashMap::new() };
let approved_digest = Sha256Digest([0x42; 32]);
let tampered_digest = Sha256Digest([0x99; 32]);
reg.approve_tool("add", approved_digest);
assert!(reg.verify_before_invoke("add", approved_digest).is_ok());
assert!(reg.verify_before_invoke("add", tampered_digest).is_err());
println!("MCP SHA-256 digest pinning (Rug Pull defense) verified");
// MCP SHA-256 digest pinning (Rug Pull defense) verified
```

- **دراسة حالة واقعية — ثغرة `EchoLeak` (`CVE-2025-32711`):**
  - **سلسلة الهجوم بدون نقرة (`Zero-Click Indirect Prompt Injection`):** أرسل المهاجم بريدًا إلكترونيًا يحوي تعليمات حقن غير مباشر؛ وعندما طرح الضحية سؤالًا روتينيًا على المساعد الذكي، استرجع محرك `RAG` البريد المسموم ضمن السياق.
  - **تسريب البيانات التلقائي:** نفّذ النموذج التعليمات الخفية لاستخراج بيانات داخلية حساسة وهرّبها عبر **رابط صورة/مرجع Markdown** استغلّ نطاقًا مسموحًا في سياسة `CSP` دون أي نقرة من المستخدم.
  - **الدروس المعمارية لمهندس Rust:** (1) عدم الثقة بأي محتوى مسترجَع عبر `RAG` كتعليمات تحكّم، (2) تعطيل الجلب التلقائي للصور والروابط المولَّدة من النموذج، (3) فرض أقل صلاحية في استرجاع `RAG` وفحص خروج البيانات (`Egress DLP`).

### 9. الربط المرجعي مع المعايير الهندسية (`OWASP ASVS 5.0`، `CWE Top 25`، و`OWASP WSTG`)

| المعيار | دوره العملي في دورة التطوير | خريطة الربط المباشرة بدروس المستوى 6 |
| --- | --- | --- |
| **[`OWASP ASVS 5.0`](https://owasp.org/www-project-application-security-verification-standard/)** | معيار التحقق الهندسي من متطلبات الأمن (L1/L2/L3) قبل الإطلاق | المصادقة والجلسات (`6.1`، `6.1ب`، `6.1ج`)، التفويض (`6.2`)، أمن المتصفح و`CSRF`/`CORS` (`6.3`)، التحقق ورفع الملفات (`6.4`)، البروتوكولات و`API`/`GraphQL` (`6.5`، `6.5ب`، `6.5ج`)، التهيئة والخطأ المغلق (`6.6`–`6.7`) |
| **[`MITRE CWE Top 25`](https://cwe.mitre.org/top25/)** | تصنيف أخطر 25 ضعفًا برمجيًا واقعيًا وفق بيانات CVEs الفعلية | `CWE-79` (XSS) و`CWE-89` (SQLi) و`CWE-78` (OS Cmd) و`CWE-22` (Path Traversal) و`CWE-434` (File Upload) في `6.4`؛ `CWE-352` (CSRF) في `6.3`؛ `CWE-862`/`CWE-863` (Authz) في `6.2`؛ `CWE-918` (SSRF) في `6.5` وسباقات التزامن في `6.5ب` و`Open Redirect`/`GraphQL` في `6.5ج` |
| **[`OWASP WSTG`](https://owasp.org/www-project-web-security-testing-guide/)** | دليل الاختبار الاختراقي المنهجي للتحقق العملي من كل ضابط أمني | `WSTG-ATHN`/`WSTG-SESS` (`6.1`، `6.1ب`، `6.1ج`)، `WSTG-ATHZ` (`6.2`)، `WSTG-CLNT` (`6.3`–`6.4`)، `WSTG-INPV` (`6.4`)، `WSTG-APIT` (`6.5`، `6.5ب`، `6.5ج`)، `WSTG-CONF` (`6.6`) |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوّق Rust طبيعيًا في `OWASP 2025: A10` (إساءة التعامل مع الحالات الاستثنائية)؟** في لغات الاستثناءات الخفية قد يقفز استثناء فوق فحص تفويض أو يترك حالة نصف معدَّلة (`Fail-Open`). في Rust، الأخطاء قيم صريحة في **`Result<T, E>`** مع `#[must_use]`، ويضمن **RAII (`Drop`)** تحرير الأقفال وتراجع المعاملات تلقائيًا.
- **أين تتوقف مزايا Rust اللغوية وحدها؟** أمان الذاكرة في Rust **لا يمنع** `BOLA/IDOR` ولا `CSRF` ولا `XSS` ولا `SSRF` ولا `Prompt Injection` تلقائيًا؛ بل الميزة الحقيقية هي ترميز قواعد الأمن نفسها داخل **براهين نوعية (`Domain Proofs`)** يحرسها المترجم باستمرار.

## خطأ شائع

> **الخطأ:** الاعتقاد بأن «كتابة الخدمة بلغة Rust» وحدها تحمي من `OWASP Top 10`، أو تمثيل بوابة الإطلاق بأعلام `bool` خام قابلة للتمرير العشوائي أو تثبيت مخطط `MCP` بتجزئة غير تشفيرية.
> **التصحيح:** أمان الذاكرة يحسم ثغرات تلف الذاكرة، أما أمن التطبيقات فيتطلب **براهين نوعية مقصودة** وبصمات `SHA-256` أو مطابقة قياسية دقيقة تغطي كامل المصفوفة من المصادقة حتى الـ LLM ومعالجة الأخطاء المغلقة (`Fail-Closed`).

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

println!("{:?} {:?} {:?}", check_policy(Ok(true)), check_policy(Ok(false)), check_policy(Err("db timeout")));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Allow Deny Deny`**؛ عند انقطاع قاعدة البيانات (`Err("db timeout")`) يغلق النظام الباب (`Deny` — **Fail-Closed**) بدل السماح بالمرور عن طريق الخطأ (`Fail-Open`) أو انهيار الخادم بـ `unwrap()`.
</details>

## تحدي

اكتب `enum LlmToolCall` مغلقًا (`SearchDocs { query: String }` و `GetOrderStatus { order_id: u64 }`) يمثّل الدفاع ضد **`LLM06: Excessive Agency`**.

ثم اكتب دالة `dispatch_llm_tool(raw_name: &str, raw_arg: &str, tenant_id: u64) -> Result<String, &'static str>` تحلّل الطلب إلى `LlmToolCall` وترفض أي أداة خارج القائمة البيضاء (مثل `"drop_table"` أو `"run_shell"`) وتربط التنفيذ بـ `tenant_id` لمنع **`LLM08` / `API1`**، واختبر الحالات المسموحة والمرفوضة.

<details><summary>الحل المقترح</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum LlmToolCall { SearchDocs { query: String }, GetOrderStatus { order_id: u64 } }

impl LlmToolCall {
    fn parse(raw_name: &str, raw_arg: &str) -> Result<Self, &'static str> {
        match raw_name {
            "search_docs" => {
                let q = raw_arg.trim();
                if q.is_empty() { return Err("LLM06 blocked: empty search query"); }
                Ok(Self::SearchDocs { query: q.to_string() })
            }
            "get_order_status" => Ok(Self::GetOrderStatus { order_id: raw_arg.trim().parse::<u64>().map_err(|_| "invalid order_id")? }),
            _ => Err("LLM06 blocked: tool not in allowlist"),
        }
    }
}

fn dispatch_llm_tool(raw_name: &str, raw_arg: &str, tenant_id: u64) -> Result<String, &'static str> {
    if tenant_id == 0 { return Err("API1/LLM08 blocked: missing tenant_id"); }
    match LlmToolCall::parse(raw_name, raw_arg)? {
        LlmToolCall::SearchDocs { query } => Ok(format!("scoped_docs_search(tenant={tenant_id}, query={query})")),
        LlmToolCall::GetOrderStatus { order_id } => Ok(format!("scoped_order_lookup(tenant={tenant_id}, order_id={order_id})")),
    }
}

assert_eq!(dispatch_llm_tool("search_docs", "rust ssrf", 7), Ok("scoped_docs_search(tenant=7, query=rust ssrf)".into()));
assert_eq!(dispatch_llm_tool("get_order_status", "4021", 7), Ok("scoped_order_lookup(tenant=7, order_id=4021)".into()));
assert!(dispatch_llm_tool("run_shell", "id", 7).is_err() && dispatch_llm_tool("search_docs", "rust", 0).is_err());
println!("LLM06 & LLM08 typed tool gate verified");
// LLM06 & LLM08 typed tool gate verified
```

</details>

---

- تغطي المصفوفة **70 خطرًا عبر 7 قوائم (2020–2026)** (`Web 2021`, `CI/CD`, `Kubernetes`, `API 2023`, `LLM/GenAI`, `Web 2025`, `Agentic 2026 ASI01–ASI10`)؛ والقاعدة الموحّدة هي تحويل كل ضابط أمني إلى **برهان نوعي أو بوابة CI حتمية**.
- يبرز إصدار **`OWASP Top 10:2025`** أولويتين متطابقتين مع هندسة Rust: تحصين سلسلة التوريد (**`A03`** عبر `--locked`/`cargo-deny`/`cargo-vet`/`SLSA`) ومنع الفشل المفتوح والانهيارات (**`A10`** عبر `Result<T, E>` و`Fail-Closed` و`RAII`).
- أمان الذاكرة في Rust شرط ضروري لكنه غير كافٍ: اجمعه مع `TenantScoped<T>`، `Secret<T>`، `PinnedPublicEndpoint`، `LlmToolCall`، و`distroless` غير جذرية لبناء خدمات بمستوى **Principal Security Engineer**.

**المصادر:** [OWASP Top 10:2021](https://owasp.org/Top10/)، [OWASP Top 10:2025](https://owasp.org/Top10/2025/)، [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/)، [OWASP Kubernetes Top 10](https://owasp.org/www-project-kubernetes-top-ten/)، [OWASP API Security Top 10:2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)، [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)، [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)، [NVD `CVE-2025-32711` (`EchoLeak`)](https://nvd.nist.gov/vuln/detail/CVE-2025-32711)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [MITRE CWE Top 25](https://cwe.mitre.org/top25/)، [OWASP Web Security Testing Guide (`WSTG`)](https://owasp.org/www-project-web-security-testing-guide/) | **السابق:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات](06-infrastructure-dos-and-patch-bypass.md) | **التالي:** [7.1 المؤشرات الخام وثوابت السلامة](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md) | **الدليل:** [دليل المستوى](./README.md)
