# 6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)

المصادقة الآمنة ليست «فحص كلمة مرور» فحسب، بل هي **آلة حالة حتمية (Deterministic State Machine)** تثبت هوية الكيان عبر حدود الثقة (`JWT`، `SAML`، `OAuth/OIDC`، `MFA`، وتطبيع البريد الإلكتروني)؛ وأي ثغرة تسمح بتجاوز انتقال حالة واحد — مثل قبول `alg: none` في JWT أو تخطّي خطوة MFA أو خلط البريد الإلكتروني عند إعادة التسجيل — تفتح باب **الاستيلاء الكامل على الحساب (`Account Takeover / ATO`)**.

**خريطة الدرس:** نبدأ بثوابت تطبيع الهوية الموحَّدة ولماذا تفشل المقارنة الساذجة للنصوص، ثم نطبّق ذلك في المثال العملي عبر `CanonicalSubjectId` وخط أنابيب `Typestate` يمنع تخطّي `MFA` وقت الترجمة، ثم نفكّك الهجوم والكشف والدفاع لكل فئة: تجاوز التسجيل، ثغرات `JWT` و`SAML`/`Okta`، `Pre-Hijacking`، تسريب `OAuth/OIDC`، التخمين، وتثبيت الجلسة.

> **حدود الملكية المعمارية في الدورة:** يركّز هذا الدرس على **ثغرات المصادقة والهوية والاستيلاء على الحسابات (`OWASP`/`ATO`)** (`CanonicalSubjectId`، حارس `Typestate` لـ `MFA`، فحص ترويسات `JWT` ضد `alg: none` و`kid` و`jku`/`x5u`، وتقييد التخمين).

- **الدروس المكمِّلة في المصادقة الحديثة والهوية:** [الدرس 6.1ب: `WebAuthn` و`Argon2id` ومزالق `MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) (`Passkeys`، `HIBP`، `Password Spraying`، `RFC 8628`) و[الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](01c-account-recovery-and-enterprise-identity.md) (الروابط السحرية، `M2M`، `DPoP`/`mTLS`/`SCIM`).
- **بناء الوسطاء والبدائيات السلكية:** وسطاء `Axum`/`Tower` و`OIDC` في [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)، ومفاتيح API في [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)، والبنية السلكية لـ `JWS`/`JWE`/`PAE`/`PASETO v4`/`PKCE S256` في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
- **الحزمة المرجعية:** راجع [`src/auth/jwt.rs`](../examples/level-06-web-security/src/auth/jwt.rs) و[`src/auth/email.rs`](../examples/level-06-web-security/src/auth/email.rs) في [`level-06-web-security`](../examples/level-06-web-security/)؛ تفوّض الأولى `SafeJwtHeader` و`Hs256Key` إلى [`token-primitives`](../examples/token-primitives/) و`HttpsUrl` إلى [`authority-primitives`](../examples/authority-primitives/)، بينما تفوّض `CanonicalEmail` فحص DNS إلى `is_valid_dns_name` بتخصيص كومة واحد فقط.
- **مختبر البداية (`Starter Lab`):** طبّق التمارين 1–3 (`constant_time_eq`، `CanonicalEmail`، `AuthSession<State>`) في [`src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## لماذا تفشل المقارنة الساذجة لمعرّفات الهوية؟ (ثوابت التطبيع قبل البناء)

قبل كتابة نوع التحقق الكامل، افهم قاعدتين تمنعان خلط الهويات وثغرات **`Pre-Hijacking`** في أنظمة `OIDC`/`SAML`:

- **رفض `Unicode` الخفي وأحرف التحكم قبل المطابقة:** تمرير `\u{200B}` (مسافة بعرض صفر) أو `\r\n` أو مسافات داخلية يخلق تباينًا بين ما يراه مزوّد الهوية وما تخزّنه قاعدة البيانات؛ لذلك نفرض `is_ascii()` ونرفض `is_ascii_control()` و`is_ascii_whitespace()`.
- **مفتاح مركّب `issuer#subject` (`OIDC Core §5.7`):** معرّف `sub` وحده غير فريد عالميًا وقد يتكرر بين مزوّدَين؛ لذلك ندمجه مع `issuer` بعد توحيد `issuer` إلى أحرف صغيرة (بحد `128` بايتًا ورفض `..`) بينما يبقى `subject` **حساسًا لحالة الأحرف** (بحد `192` بايتًا).

فيما يلي نواة الفحص في 6 أسطر قبل تغليفها داخل `CanonicalSubjectId`:

```rust
fn split_subject(raw: &str) -> Result<(String, &str), &'static str> {
    let s = raw.trim();
    if !s.is_ascii() || s.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err("invalid chars");
    }
    let (iss, sub) = s.split_once('#').ok_or("missing #")?;
    Ok((iss.trim_end_matches('/').to_ascii_lowercase(), sub))
}

assert_eq!(split_subject(" IdP.Example/#Usr_1 "), Ok(("idp.example".into(), "Usr_1")));
assert!(split_subject("idp.example#usr\u{200B}1").is_err());
```

## مثال عملي: تطبيع معرّف الهوية الموحَّد وخط أنابيب مصادقة `MFA` بـ `Typestate`

نفصل الدفاعين الأساسيين إلى خطوتين متدرجتين: أولًا بناء **`CanonicalSubjectId`** الكامل بجميع حدود الطول وصلاحية المحارف، ثم آلة حالة الجلسة المختومة (**`ElevatedSession<Tier>`**) لمنع تجاوز `MFA` وتثبيت الجلسة (`Session Fixation`).

### 1) تطبيع معرّف الموضوع الموحَّد (`CanonicalSubjectId` بصيغة `issuer#subject`) ضد خلط الهويات و`Pre-Hijacking`

```rust
#[derive(Debug, PartialEq, Eq)]
struct CanonicalSubjectId {
    issuer: String,
    subject: String,
    composite: String, // مفتاح هوية موحَّد `issuer#subject` لمنع تصادم معرّفات `sub` عبر المزوّدين
}

impl CanonicalSubjectId {
    fn parse(raw: &str) -> Result<Self, &'static str> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 321 {
            return Err("invalid subject id");
        }
        if !trimmed.is_ascii()
            || trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err("control or non-ascii character");
        }
        let (raw_issuer, subject) = trimmed.split_once('#').ok_or("missing # separator")?;
        if subject.contains('#') || raw_issuer.is_empty() || raw_issuer.len() > 128 {
            return Err("invalid issuer");
        }
        if subject.is_empty() || subject.len() > 192 || subject.contains('/') {
            return Err("invalid subject");
        }
        let issuer = raw_issuer.trim_end_matches('/').to_ascii_lowercase();
        if issuer.is_empty()
            || issuer.contains("..")
            || !issuer.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            || !issuer.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':')
            })
        {
            return Err("malformed issuer");
        }
        if !subject.bytes().all(|b| b.is_ascii_graphic() && b != b'#' && b != b'/') {
            return Err("malformed subject");
        }
        let composite = format!("{issuer}#{subject}");
        Ok(Self { issuer, subject: subject.to_string(), composite })
    }
}

fn main() {
    let id = CanonicalSubjectId::parse("  IdP.Corp.Example/#usr_9A2f-41  ").unwrap();
    assert_eq!(id.issuer, "idp.corp.example");
    assert_eq!(id.subject, "usr_9A2f-41"); // `sub` حساس لحالة الأحرف وفق OIDC Core §5.7
    assert_eq!(id.composite, "idp.corp.example#usr_9A2f-41");
    assert!(CanonicalSubjectId::parse("idp.corp.example#usr\u{200B}1").is_err()); // Unicode خفي
    assert!(CanonicalSubjectId::parse("idp.corp.example#usr\r\n1").is_err());     // أحرف تحكم CRLF
    assert!(CanonicalSubjectId::parse("idp.corp.example#usr 1").is_err());        // مسافة داخلية
    assert!(CanonicalSubjectId::parse("idp.corp.example#a#b").is_err());          // تعدد الفاصل #
    assert!(CanonicalSubjectId::parse("idp..corp.example#usr1").is_err());        // اجتياز .. في issuer
    assert!(CanonicalSubjectId::parse(&format!("{}#sub", "a".repeat(129))).is_err()); // issuer > 128
    assert!(CanonicalSubjectId::parse(&format!("idp.corp#{}", "x".repeat(193))).is_err()); // sub > 192
    println!("CanonicalSubjectId verified: {}", id.composite);
    // CanonicalSubjectId verified: idp.corp.example#usr_9A2f-41
}
```

### 2) آلة حالة الجلسة ثلاثية المراحل (`GuestTier` ← `PrimaryTier` ← `StepUpTier`)

بدل قبول قيمة `bool` خام أو البدء بحالة مصادَق عليها مسبقًا، تبدأ الجلسة دائمًا في `ElevatedSession<GuestTier>`، ثم تُرقّى إلى `PrimaryTier` فقط عبر `pass_primary(self, secret, &impl PrimaryFactorVerifier)`، ثم إلى `StepUpTier` فقط عبر `elevate(self, code, &impl StepUpVerifier)` مع استهلاك `self` بالقيمة وتدوير `token` لمنع `Session Fixation`:

```text
  step_up::ElevatedSession::start(token)
         |
         v
  [ElevatedSession<GuestTier>]
         |  pass_primary(self, secret, &impl PrimaryFactorVerifier)  (Move)
         v
  [ElevatedSession<PrimaryTier>]  --X-->  rotate_signing_key(&ElevatedSession<StepUpTier>, ...)
         |                                ^ Compile Error E0308 (MFA bypass impossible)
         |  elevate(self, code, &impl StepUpVerifier)  (Move + rotate token -> defeats Fixation)
         v
  [ElevatedSession<StepUpTier>]   ----->  rotate_signing_key(&ElevatedSession<StepUpTier>, ...)  [OK]
```

### لبنات صياغة Rust الأمنية (`mod sealed`، `PhantomData`، و `ct_eq`)

يبني نظام أنواع Rust حواجز المصادقة وحماية الأسرار بأربع بدائيات معيارية خالصة (`0` بايت إضافية في الذاكرة) تغنيك عن مراجعة أي مستوى آخر لفهم الكود التالي ومختبر `ex-06-web-security`:

| التركيب في Rust | الدور الأمني المباشر | لماذا يفشل البديل الساذج؟ |
| --- | --- | --- |
| `mod sealed { pub trait Sealed {} }` | يختم `TrustTier` و`PrimaryFactorVerifier` و`StepUpVerifier` داخل وحدة `step_up` فقط | بلا وحدة خاصة، يمكن لشيفرة خارجية تزوير حالة `FakeStepUp` أو مدقّق وهمي يُعيد `true` دائمًا لتجاوز `MFA` |
| `pub struct StepUpTier(());` | علامة حالة بحجم `0` بايت بحقل خاص `()` يمنع إنشاءها خارج الوحدة | كتابة `pub struct StepUpTier;` تسمح لأي مستدعٍ ببناء القيمة مباشرةً وتخطّي البوابة |
| `PhantomData<fn() -> Tier>` | يربط النوع `ElevatedSession<Tier>` بالحالة دون امتلاك قيمة من `Tier` | `PhantomData<Tier>` يزعم ملكية `Tier` وقد يورّث قيود `Drop` و`Send`/`Sync` بلا داعٍ |
| `ct_eq` + `std::hint::black_box` | مقارنة ثابتة الزمن تمنع المترجم من الخروج المبكر (`short-circuit`) وتسريب طول البادئة المطابقة بالتوقيت | مقارنة `==` العادية تتوقف عند أول بايت مختلف وتفتح ثغرة `Timing Side-Channel` (في الإنتاج استخدم `subtle::ConstantTimeEq`) |

يُجسّد الكود التالي آلة الحالة ثلاثية المراحل نفسها عبر بوابات سمات تدقيق (`PrimaryFactorVerifier` و `StepUpVerifier`) ووحدة مغلقة `mod sealed`:

```rust
mod step_up {
    use std::marker::PhantomData;

    mod sealed { pub trait Sealed {} }
    pub trait TrustTier: sealed::Sealed {}

    pub struct GuestTier(());
    pub struct PrimaryTier(());
    pub struct StepUpTier(());
    impl sealed::Sealed for GuestTier {}
    impl sealed::Sealed for PrimaryTier {}
    impl sealed::Sealed for StepUpTier {}
    impl TrustTier for GuestTier {}
    impl TrustTier for PrimaryTier {}
    impl TrustTier for StepUpTier {}

    pub trait PrimaryFactorVerifier: sealed::Sealed { fn verify_primary(&self, secret: &str) -> bool; }
    pub trait StepUpVerifier: sealed::Sealed { fn verify_step_up(&self, code: &str) -> bool; }

    // مقارنة تعليمية ثابتة الزمن بـ std فقط — في الإنتاج استخدم `subtle::ConstantTimeEq` (راجع الدرس 9.2)
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() { return false; }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) { diff |= std::hint::black_box(x ^ y); }
        std::hint::black_box(diff) == 0
    }

    pub struct DemoVerifier(&'static str);
    impl DemoVerifier {
        pub const fn new(expected: &'static str) -> Self { Self(expected) }
    }
    impl sealed::Sealed for DemoVerifier {}
    impl PrimaryFactorVerifier for DemoVerifier {
        fn verify_primary(&self, secret: &str) -> bool { ct_eq(self.0.as_bytes(), secret.as_bytes()) }
    }
    impl StepUpVerifier for DemoVerifier {
        fn verify_step_up(&self, code: &str) -> bool { ct_eq(self.0.as_bytes(), code.as_bytes()) }
    }

    pub struct ElevatedSession<Tier: TrustTier> {
        token: String, // يُدوَّر عند الترقية لمنع Session Fixation
        _tier: PhantomData<fn() -> Tier>,
    }

    impl ElevatedSession<GuestTier> {
        pub fn start(token: impl Into<String>) -> Self {
            Self { token: token.into(), _tier: PhantomData }
        }
        pub fn pass_primary(
            self,
            secret: &str,
            verifier: &impl PrimaryFactorVerifier,
        ) -> Result<ElevatedSession<PrimaryTier>, &'static str> {
            if !verifier.verify_primary(secret) { return Err("invalid primary credentials"); }
            Ok(ElevatedSession { token: self.token, _tier: PhantomData })
        }
    }

    impl ElevatedSession<PrimaryTier> {
        pub fn elevate(
            self,
            code: &str,
            verifier: &impl StepUpVerifier,
        ) -> Result<ElevatedSession<StepUpTier>, &'static str> {
            if !verifier.verify_step_up(code) { return Err("invalid step-up code"); }
            Ok(ElevatedSession { token: format!("rot-{}", self.token), _tier: PhantomData })
        }
    }

    impl ElevatedSession<StepUpTier> {
        pub fn token(&self) -> &str { &self.token }
    }
}

fn rotate_signing_key(session: &step_up::ElevatedSession<step_up::StepUpTier>, key_id: &str) -> String {
    format!("{}:{key_id}", session.token())
}

fn main() {
    let pw = step_up::DemoVerifier::new("correct-horse-battery");
    let otp = step_up::DemoVerifier::new("482910");
    let guest = step_up::ElevatedSession::start("sess-42");
    let primary = guest.pass_primary("correct-horse-battery", &pw).unwrap();
    let elevated = primary.elevate("482910", &otp).unwrap();
    assert_eq!(rotate_signing_key(&elevated, "kms-2026"), "rot-sess-42:kms-2026");
    println!("three-state verifier-gated typestate verified: {}", elevated.token());
    // three-state verifier-gated typestate verified: rot-sess-42
}
```

### حجب الأسرار في السجلات عبر `Redacted<T>` (`fmt::Debug` و `fmt::Display`)

لأن `#[derive(Debug)]` يسرّب مفاتيح API وكلمات المرور تلقائيًا إلى `tracing` و `panic!`، نغلف كل سرّ داخل هيكل `Redacted<T>` يطبع `"[REDACTED]"` دائمًا في `fmt::Debug` و `fmt::Display`:

- **استهلاك `self` بالقيمة وبوابات السمات (`PrimaryFactorVerifier` و `StepUpVerifier`):** الانتقال من `ElevatedSession<GuestTier>` عبر `pass_primary(self, secret, &impl PrimaryFactorVerifier)` ثم `elevate(self, code, &impl StepUpVerifier)` يمنع تزوير الترقية بقيمة `bool` خام ويدمّر الجلسة السابقة فورًا مع تدوير `token` (`rot-*`)؛ وهو العلاج الجذري لثغرة **Session Fixation**.
- **متى ينكشف السرّ في `Redacted<T>`؟** عبر دالة صريحة واحدة فقط مثل `reveal(&self) -> &T` (بعد تغليفه بـ `Redacted::wrap`) تُراجَع بسهولة في التدقيق الأمني، بينما يحجب التنفيذ اليدوي لسمتَي `fmt::Debug` و`fmt::Display` أي طباعة عرضية عبر `f.write_str("[REDACTED]")`.
- **مثال مستقل على حجب `Redacted<T>` في `Debug` و`Display`:**

```rust
use std::fmt;

struct Redacted<T>(T);

impl<T> Redacted<T> {
    fn wrap(val: T) -> Self { Self(val) }
    fn reveal(&self) -> &T { &self.0 }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

let tok = Redacted::wrap("sk_live_secret_token");
assert_eq!(format!("{tok:?}"), "[REDACTED]");
assert_eq!(format!("{tok}"), "[REDACTED]");
assert_eq!(*tok.reveal(), "sk_live_secret_token");
```

- **مقارنة `OTP` الإنتاجية بـ `subtle` وثوابت فك تشفير `JWT` الصارم:**
  - استخدم `subtle::ConstantTimeEq` للمقارنات السرية (`verify_otp_ct` أدناه) بدل المقارنات المعتادة التي تتوقّف مبكرًا عند أول بايت مختلف.
  - يفرض مُحقِّق `jsonwebtoken` الكامل خوارزمية مثبتة (`Validation::new(...)`)، وتطبيع `header.typ` (`at+jwt`)، و **`iat: u64` إلزاميًا** مع `"iat"` في `set_required_spec_claims` و`leeway <= 30` و`nbf < exp` و`iat < exp` وسقف عمر `3_600` ثانية (وللتعمّق الاختياري في تفاصيل `Axum`/`JWKS` راجع [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) و [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)).

مثال مقارنة `OTP` الإنتاجية بزمن ثابت عبر `subtle::ConstantTimeEq`:

```rust,ignore
// [خارجي: يتطلب subtle = "2"]
use subtle::ConstantTimeEq;

fn verify_otp_ct(expected: &[u8], provided: &[u8]) -> bool {
    expected.len() == provided.len() && bool::from(expected.ct_eq(provided))
}
```

**نقطة فحص قبل الخطأ القريب:**
- **إغلاق تسلسل المصادقة بـ `Typestate` ومنع تثبيت الجلسة:** ختم `TrustTier: sealed::Sealed` داخل `mod step_up` واستهلاك `self` بالقيمة في `elevate(self, ...)` يمنعان القفز إلى `StepUpTier` أو إعادة استخدام `token` قبل الترقية (`rot-*`)؛ وعند إضافة تحقق `JWT` الكامل كما في الدرسين 5.3 و9.2ب تُفرض كذلك شروط `nbf < exp` و`iat < exp` و`iat <= now.saturating_add(30)` وسقف العمر عبر `exp.saturating_sub(iat) > 3_600` و`now.saturating_sub(iat) > 3_600`.
- **عزل مقارنة `OTP` بزمن ثابت:** استخدام `ConstantTimeEq` في `verify_otp_ct` يمنع تسريب البايتات المطابقة عبر قناة التوقيت الجانبية.
- **توقّع الخطأ القريب:** عند تمرير `&ElevatedSession<PrimaryTier>` إلى دالة تتطلب `&ElevatedSession<StepUpTier>`، في أي مرحلة يُرفَض الخطأ؟

### خطأ قريب (Near-Miss): تمرير جلسة قبل إتمام `MFA` إلى مسار حساس

```rust
mod step_up {
    use std::marker::PhantomData;

    mod sealed { pub trait Sealed {} }
    pub trait TrustTier: sealed::Sealed {}

    pub struct GuestTier(());
    pub struct PrimaryTier(());
    pub struct StepUpTier(());
    impl sealed::Sealed for GuestTier {}
    impl sealed::Sealed for PrimaryTier {}
    impl sealed::Sealed for StepUpTier {}
    impl TrustTier for GuestTier {}
    impl TrustTier for PrimaryTier {}
    impl TrustTier for StepUpTier {}

    pub trait PrimaryFactorVerifier: sealed::Sealed { fn verify_primary(&self, secret: &str) -> bool; }
    pub trait StepUpVerifier: sealed::Sealed { fn verify_step_up(&self, code: &str) -> bool; }

    pub struct FixedPrimaryVerifier(());
    impl FixedPrimaryVerifier {
        pub const fn new() -> Self { Self(()) }
    }
    impl sealed::Sealed for FixedPrimaryVerifier {}
    impl PrimaryFactorVerifier for FixedPrimaryVerifier {
        fn verify_primary(&self, secret: &str) -> bool { secret == "s3cr3t!" }
    }

    pub struct ElevatedSession<Tier: TrustTier> {
        token: String,
        _tier: PhantomData<fn() -> Tier>,
    }

    impl ElevatedSession<GuestTier> {
        pub fn start(token: impl Into<String>) -> Self {
            Self { token: token.into(), _tier: PhantomData }
        }
        pub fn pass_primary(
            self,
            secret: &str,
            verifier: &impl PrimaryFactorVerifier,
        ) -> Result<ElevatedSession<PrimaryTier>, &'static str> {
            if !verifier.verify_primary(secret) { return Err("invalid credentials"); }
            Ok(ElevatedSession { token: self.token, _tier: PhantomData })
        }
    }
}

use step_up::{ElevatedSession, FixedPrimaryVerifier, StepUpTier};

fn perform_privileged_action(_session: &ElevatedSession<StepUpTier>) {}

fn main() {
    let step1 = ElevatedSession::start("sess-42").pass_primary("s3cr3t!", &FixedPrimaryVerifier::new()).unwrap();
    // ❌ محاولة تخطّي خطوة MFA وتمرير جلسة PrimaryTier مباشرة للعملية الحساسة
    perform_privileged_action(&step1); // E0308: expected `&ElevatedSession<StepUpTier>`, found `&ElevatedSession<PrimaryTier>`
}
```

**لماذا يفشل؟** المترجم يرفض الكود بـ `E0308`؛ في التطبيقات التي تخزّن حالة `mfa_passed: bool` داخل الجلسة أو تعتمد على التوجيه التسلسلي في الواجهة الأمامية، يكفي إرسال طلب مباشر إلى نقطة النهاية النهائية لتجاوز `MFA` بالكامل!

---

## تشريح ثغرات المصادقة والهوية (الهجوم، الكشف، والدفاع المعماري في Rust)

### 1. تجاوز نموذج التسجيل والتلاعب بالاستجابة (`Registration Bypass & Response Manipulation`)

- **تجاوز التسجيل (`Registration Form Auth Bypass`):** عند السماح بالتسجيل ببريد موجود أو تمرير حقول إضافية مثل `is_verified: true` أو `role: "admin"`، أو عند دمج الحسابات تلقائيًا دون التحقق من ملكية البريد الأصلي، يحصل المهاجم على جلسة صالحة لحساب آخر.
- **التلاعب باستجابة التسجيل/الدخول (`Registration Response Manipulation`):** عندما يعتمد العميل (SPA/Mobile) على حقل JSON في الاستجابة مثل `{"authenticated": false, "mfa_required": true}` ليقرر السماح بالدخول، يعدّل المهاجم الاستجابة عبر وكيل اعتراض (`Burp Suite`) إلى `{"authenticated": true, "mfa_required": false}` لفتح الواجهة!
- **منع تسجيل الدخول (`Login Denial`):** هجوم حجب وصول يستهدف قفل حساب الضحية ومنعه من الدخول عبر استغلال سياسات قفل الحساب الدائم بعد عدد محدود من المحاولات الفاشلة، أو عبر تجميد تدفق التسجيل/التحقق؛ يُعالَج بتدرّج التأخير الأسي (`Exponential Backoff`) وقفل مؤقت قصير مع إشعار المالك وقناة استرداد آمنة بدل القفل الدائم بلا مهلة.
- **الدفاع المعماري:** قرار التفويض وبناء الجلسة يحدث **حصرًا على الخادم**؛ لا تصدر الجلسة الفعّالة (`Set-Cookie` أو `JWT`) إلا بعد اكتمال التحقق على الخادم، وتُرفض أي حقول زائدة في جسم التسجيل عبر `#[serde(deny_unknown_fields)]`.

### 2. تجاوز المصادقة في `JWT` (المصفوفة القياسية للهجمات والدفاع في `token-primitives`)

> **توزيع المرجعيات:** يمتلك هذا القسم المصفوفة القياسية لهجمات `JWT` (`SAML`/`OAuth`/`ATO`)؛ بينما يمتلك [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) تكامل `Axum`/`Tower` وتدوير `JWKS` وإلغاء `jti`، ويمتلك [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md) البنية السلكية لـ `JWS`/`JWE`/`PAE` وجدول المقارنة القياسي `JWT` مقابل `PASETO v4` وربط `DPoP`/`mTLS`.

| هجوم `JWT` | كيف يحدث الاستغلال؟ | الكشف في التدقيق | الدفاع الصارم في Rust (`token-primitives`) |
| --- | --- | --- | --- |
| **`alg: none`** | يغيّر المهاجم الرأس إلى `{"alg":"none"}` ويحذف التوقيع (`header.payload.`)، فتقبل المكتبة الرمز بلا توقيع | إرسال رمز بـ `alg: none` أو `None` وتوقيع فارغ | تمرير خوارزمية واحدة ثابتة في `Validation::new(Algorithm::EdDSA)` أو `JwtHeaderPolicy`، وفي `HS256` التحقق بأولوية المصادقة (`MAC-First`) عبر `verify_jwt_hs256` قبل فك ترميز الترويسة على المكدس بـ `decode_jwt_header_into` (`JwtHeaderRef`)، مع إصدار الرموز عبر `SafeJwtHeader` داخل `SecretString` |
| **خلط `RS256 → HS256`** | يغيّر المهاجم `alg` إلى `HS256` ويوقّع الرمز باستخدام **المفتاح العام (Public Key)** كسرّ HMAC؛ الخادم يمرّر المفتاح العام نفسه لدالة التحقق فينجح التوقيع! | استخراج `JWKS` العام وتوقيع رمز `HS256` به | فصل أنواع المفاتيح (`DecodingKey::from_rsa_pem` فقط مع `Algorithm::RS256`)؛ عدم خلط خوارزميات متماثلة وغير متماثلة في نفس نقطة التحقق |
| **حقن `jku` / `x5u`** | توجيه `jku` أو `x5u` نحو خادم المهاجم لجلب مفاتيح توقيع خبيثة | فحص قبول `jku`/`x5u` خارجي أو `IPv6` بلا أقواس أو منفذ صفري | رفض `jku`/`x5u` والحقول المجهولة افتراضيًا (`#[serde(deny_unknown_fields)]`)؛ وعند السماح بها يُفرَض `https://` مع قائمة مضيفين (`IPv6` داخل `[...]`) ومنافذ غير صفرية عبر `is_allowed_https_url_with_ports` في `level-06-web-security` ([`src/auth/jwt.rs`](../examples/level-06-web-security/src/auth/jwt.rs)) |
| **حقن `kid`** | حقن `kid: "."` أو `kid: "../../dev/null"` أو حقن SQL مثل `' UNION SELECT 'secret'` لاختيار مفتاح خاضع للمهاجم | فحص قبول `kid == "."` أو رموز مسار/SQL في `kid` | رفض `kid == "."` وأي رموز مسار أو SQL، والبحث عن `kid` حصريًا داخل خريطة مفاتيح محلية ثابتة (`HashMap`) دون استعلامات ملفات أو SQL |
| **تجاهل `crit` أو خلط `typ`** | حقن `crit: null` أو `crit: []` أو امتداد غير مدعوم لتجاوز قيد أمني (RFC 7515 §4.1.11)، أو تمرير `ID Token` مكان `Access Token` | إرسال `crit: null` / `crit: []` أو `typ: "id_token"` نحو API يتوقع `at+jwt` | رفض `crit: null` و`crit: []` وأي `crit` غير مدعوم بفشل مغلق (`deserialize_non_null_crit`)، ومقارنة `typ` دون حساسية لحالة الأحرف (`AT+JWT` يطابق `at+jwt` وفق RFC 9068) |
| **الادعاءات الزمنية (`exp`/`nbf`/`iat`)** | إعادة رمز منتهٍ أو من خدمة أخرى، أو نافذة معكوسة `nbf >= exp` تحت `2 * leeway`، أو `iat` مستقبلي أو عمر مفرط | إرسال رمز بلا `exp` أو بـ `nbf >= exp` أو `iat >= exp` أو `iat > now + 30s` | يوحّد `validate_jwt_temporal_claims` فحص `leeway <= 30s` (`DEFAULT_JWT_MAX_LEEWAY_SECS`)، `nbf < exp`، `iat < exp`، `iat <= now + leeway`، وسقف العمر (`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`) عبر `saturating_sub` وتدوير `Refresh Token` |
| **حقن `null` في `nbf` أو `iat`** | تمرير `"nbf": null` أو `"iat": null` صراحةً لتجاوز تحقق الحقل الاختياري في محلّلات JSON المتساهلة | إرسال رمز يحوي `"nbf": null` أو `"iat": null` وفحص قبوله | رفض `null` صراحةً عبر `deserialize_non_null_u64` مع `skip_serializing_if = "Option::is_none"` لمنع تفريغ الادعاءات الزمنية |

### 3. ثغرات `SAML → ATO` ومعرّف تطبيق `Okta` المشترك (`Shared Okta App ID`)

- **تغليف توقيع XML (`XML Signature Wrapping — XSW`):** التوقيع الرقمي في `SAML` يوقّع عنصر `<Assertion>` محدّدًا بـ `ID`. يضيف المهاجم عنصر `<Assertion>` مزوَّرًا ببريد الضحية، ويُبقي العنصر الموقَّع الأصلي في موضع آخر من شجرة XML؛ يتحقق مدقّق التوقيع من العنصر الموقَّع، بينما يقرأ منطق التطبيق العنصر الأول غير الموقَّع (`XSW1–XSW8`)!
- **حقن التعليقات (`XML Comment Injection`):** إرسال `victim@corp.com<!---->evil.com`؛ يتحقق التوقيع من النص الكامل، لكن محلّل XML يقتطع النص قبل التعليق فيسجّل المهاجم دخولًا كـ `victim@corp.com`.
- **إعادة الإرسال (`Assertion Replay`):** إعادة إرسال نفس `SAMLResponse` الصالح مرارًا لفتح جلسات جديدة.
- **ثغرة `Shared Okta App ID` وعزل `IdP` متعدد المستأجرين:** في أنظمة SaaS متعددة المستأجرين، إذا شاركت مؤسسات متعددة نفس تطبيق Okta دون ربط صارم بين `IdP EntityID` (و`Issuer` وشهادة `X.509` الخاصة بالمستأجر) وبين نطاق البريد (`@tenant-a.com`)، يستطيع مدير في `Tenant B` إنشاء مستخدم باسم `ceo@tenant-a.com` في Okta الخاص به والدخول إلى حساب `Tenant A`!
- **الدفاع المعماري:**
  1. التحقق من التوقيع **على نفس العقدة المستخرَجة بالضبط** (استخراج النص من العنصر الموقَّع بعد التحقق عبر `ID` فريد، مع رفض أي تعدد لعناصر `<Assertion>` أو تعليقات XML داخل `NameID`).
  2. تخزين `AssertionID` في كاش موزع (`Redis`/`redb`) حتى انتهاء `NotOnOrAfter` لمنع الإعادة.
  3. ربط كل مستأجر بسجل مستقل `{ tenant_id, idp_entity_id, x509_cert_fingerprint, allowed_domains }` والتحقق من تطابق النطاق والبصمة معًا.

### 4. الاستيلاء على الحساب عبر إعادة التسجيل (`Pre-Hijacking` وتطبيع `@company.com`)

- **السيناريو 1 (`Pre-Hijacking`):** يُنشئ المهاجم حسابًا مسبقًا بكلمة مرور يتحكم بها باستخدام بريد الضحية `victim@company.com` (قبل انضمام الضحية). لاحقًا، يسجّل الضحية الدخول عبر `Sign in with Google/Okta`؛ إذا دمج التطبيق الحسابين تلقائيًا دون إبطال كلمة المرور القديمة والجلسات النشطة، يبقى المهاجم داخل حساب الضحية!
- **السيناريو 2 (تباين التطبيع / Email Canonicalization):** اختلاف قواعد التطبيع بين البريد والتطبيق: `victim@company.com` مقابل `VICTIM@company.com` أو `victim+alias@company.com` أو أحرف Unicode مشابهة (`NFKC` مثل `K` الكلفن مقابل `K`).
- **الدفاع المعماري:** توحيد معرّفات الهوية (مثل `CanonicalSubjectId` لمزوّدي `OIDC/SAML` وتطبيع البريد الصارم عند التسجيل المحلي) قبل أي بحث أو إدراج في قاعدة البيانات (مع فهرس فريد `UNIQUE` غير حساس لحالة الأحرف `CITEXT` أو `LOWER(email)` للبريد)، عدم دمج حساب محلي غير مُفعَّل مع دخول `OIDC/SAML` تلقائيًا، وإبطال كافة الجلسات وكلمات المرور غير الموثَّقة عند ربط مزوّد هوية موثوق.

### 5. تسريب رموز `OAuth 2.0 / OIDC` (`Token Leak`)

- **تجاوز `redirect_uri`:** استخدام مطابقة جزئية (`starts_with` أو Regex رخو) يسمح بـ `https://app.example.com.evil.com/cb` أو `https://app.example.com/cb/../../open-redirect` لتسريب `code` أو `access_token` لخادم المهاجم.
- **غياب `state` و`PKCE`:** غياب `state` يفتح **Login CSRF** (إجبار الضحية على ربط حسابه بحساب المهاجم)، وغياب `PKCE` (`S256` فقط، ليس `plain`) يسمح باعتراض `authorization code` واستبداله.
- **تسريب عبر `Referer` و`URL Fragment`:** استخدام `Implicit Flow` (`response_type=token`) يضع الرمز في العنوان فيتسرب في سجل المتصفح ووكلاء الشبكة وعبر ترويسة `Referer` للروابط الخارجية.
- **الدفاع المعماري:** استخدام **Authorization Code Flow + PKCE (`S256`)** حصرًا، مقارنة حرفية تامة (`==`) لـ `redirect_uri` ضد قائمة مسجّلة مسبقًا، ربط `state` عشوائي (256-bit) بالجلسة في `HttpOnly` Cookie، وتعيين `Referrer-Policy: no-referrer`.

### 6. التخمين (`Brute Force`)، بيانات الدخول الافتراضية، تثبيت الجلسة، وتجاوز `MFA`

- **تخمين رموز التحقق (`OTP` / إعادة تعيين كلمة المرور):** رمز مكوّن من 4–6 أرقام يملك 10,000–1,000,000 احتمال فقط؛ بلا حدّ معدل لكل حساب ولكل IP وبلا إبطال الرمز بعد 5 محاولات خاطئة، يُكسر خلال ثوانٍ (ولا سيما عند غياب تقييد التزامن — راجع هجمات السباق في الدرس 6.5ب).
- **بيانات الدخول الافتراضية (`Default Credentials`):** ترك `admin/admin` أو مفاتيح تهيئة ثابتة في صور الحاويات؛ الحل في Rust هو إلزام قراءة سرّ التهيئة من متغيّر بيئة غير فارغ عند الإقلاع مع رفض القيم الافتراضية والفشل الصريح (`Fail-Closed`).
- **تثبيت الجلسة (`Session Fixation`):** إبقاء نفس معرّف الجلسة قبل وبعد تسجيل الدخول؛ الحل الإلزامي هو **تدوير معرّف الجلسة (`Session Regeneration`)** عند كل تغيير في مستوى الامتياز (تسجيل الدخول، `MFA`، تغيير كلمة المرور).
- **دورة حياة الجلسة (الإنتروبيا، المهلات، والإبطال الخادمي):**
  - ولّد معرّفات الجلسة عبر `CSPRNG` (`OsRng`) بإنتروبيا لا تقل عن **128 بت** (ويُفضَّل **256 بت** / 32 بايت)، وافرض **مهلة خمول (`Idle Timeout`)** (مثل 15–30 دقيقة للجلسات الحساسة) مع **مهلة مطلقة (`Absolute Timeout`)** (مثل 8–24 ساعة بغض النظر عن النشاط).
  - طبّق **الإبطال الخادمي الفوري (`Server-Side Revocation`)** عند تسجيل الخروج أو تغيير كلمة المرور أو الاشتباه بالاختراق (بحذف السجل من مخزن الجلسات مثل `Redis`/`redb` أو تدوير `session_version`).
- **تجاوز `MFA`:**
  1. **تخطّي الخطوة (`Step Skipping`):** معالجة بنمط `Typestate` كما في المثال العملي.
  2. **التلاعب بالاستجابة (`Response Tampering`):** لا تمنح الجلسة النهائية إلا بعد التحقق على الخادم.
  3. **إعادة استخدام الرمز (`OTP Reuse`) أو ربط الرمز بمستخدم آخر:** إتلاف `OTP` فور أول استخدام ناجح وربطه بمعرّف المستخدم ومعرّف تحدّي الجلسة (`(user_id, challenge_id)`).
- **مسارات `ATO` عبر ثغرات أخرى:** قد يقع الاستيلاء على الحساب أيضًا عبر تفويض معطوب (`IDOR → ATO` — راجع [6.2 التفويض والتحكم بالوصول](02-authorization-idor-and-data-exposure.md)) أو عبر تزوير الطلبات (`CSRF → ATO` — راجع [6.3 تزوير الطلبات عبر المواقع](03-csrf-clickjacking-cors-and-cswsh.md)).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق `Typestate` على حقل `mfa_verified: bool`؟** لأن `bool` يُفحص وقت التشغيل فقط ويسهل نسيانه في مسار API جديد، بينما `ElevatedSession<StepUpTier>` يجبر المترجم على فحص اكتمال `MFA` في **كل نقطة استدعاء** على مستوى المشروع بأكمله بصفر كلفة تشغيلية.
- **أين يتوقف `Typestate`؟** عند حدود الشبكة (استقبال HTTP Request من العميل): يجب أن يبني مستخرج الـ Middleware (`FromRequestParts` في Axum) النوع `ElevatedSession<StepUpTier>` **حصرًا** بعد التحقق من توقيع الجلسة/الـ JWT وحالتها في مخزن الجلسات الخادمي؛ إذا أمكن لأي دالة عامة إنشاء `ElevatedSession<StepUpTier>` دون المرور بالمستخرج، انهار الضمان. لذلك نُبقي حقول `ElevatedSession` خاصة (`private`) داخل وحدة `step_up`.

## خطأ شائع

- **الخطأ:** الاكتفاء بتقييد معدل المحاولات (`Rate Limiting`) بناءً على IP فقط (أو ترويسة `X-Forwarded-For` القابلة للتزوير) لحماية رموز `OTP`، أو إبقاء معرّف الجلسة بعد تسجيل الدخول دون تدوير (`Session Regeneration`) أو إبطال خادمي عند تغيير كلمة المرور. (لأخطاء `header.alg` و`JWT` راجع [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)).
- **التصحيح:** طبّق تقييد معدل مزدوجًا (**لكل حساب مستهدَف** بسقف صارم يُبطل الرمز بعد 5 أخطاء + **لكل IP حقيقي موثوق** من الوكيل العكسي فقط)، ودوّر معرّف الجلسة فور كل رفع امتياز مع رفع `session_version` وإبطال الجلسات النشطة خادميًا عند تغيير كلمة المرور أو الاشتباه بالاختراق.

## توقّع النتيجة

ماذا يطبع الكود التالي عند فحص `redirect_uri` بمطابقة بادئة (`starts_with`) مقابل المطابقة التامة (`==`)؟

```rust
fn is_safe_naive(uri: &str) -> bool {
    uri.starts_with("https://app.example.com/callback")
}

fn is_safe_strict(uri: &str, allowlist: &[&str]) -> bool {
    allowlist.contains(&uri)
}

let evil = "https://app.example.com/callback.evil.com/steal";
let allow = ["https://app.example.com/callback"];
println!("naive={} strict={}", is_safe_naive(evil), is_safe_strict(evil, &allow));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`naive=true strict=false`**؛ لأن `starts_with` يقبل مقطع مسار إضافيًا على نفس المضيف (`/callback.evil.com/steal`) أو اجتياز مسار (`/callback/../open-redirect`) — كما يسمح بنطاق فرعي خبيث مثل `https://app.example.com.evil.com` إذا أُهمل المسار — مما قد يُسرّب رمز `OAuth` للمهاجم. المطابقة الحرفية التامة ضد قائمة مسجّلة مسبقًا هي القاعدة الإلزامية في RFC 6749 / OAuth 2.1.
</details>

## تحدي

اكتب هيكل `OtpGuard` في Rust يفرض سياسة قفل صارمة ضد التخمين (`Brute Force`): يقبل رمز OTP صحيحًا بمقارنة ثابتة الزمن (`ct_eq`)، يُبطل الرمز فورًا بعد أول نجاح (منع إعادة الاستخدام)، ويُقفل التحدّي نهائيًا بعد `3` محاولات فاشلة حتى لو أُدخل الرمز الصحيح في المحاولة الرابعة. أثبت السلوكين في `main` باستخدام `assert_eq!`.

<details><summary>الحل المقترح</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum VerifyResult { Accepted, Invalid, LockedOrConsumed }

struct OtpGuard {
    secret: [u8; 6],
    failed_attempts: u8,
    max_attempts: u8,
    consumed: bool,
}

impl OtpGuard {
    fn new(secret: [u8; 6], max_attempts: u8) -> Self {
        Self { secret, failed_attempts: 0, max_attempts, consumed: false }
    }

    fn verify(&mut self, candidate: &[u8]) -> VerifyResult {
        if self.consumed || self.failed_attempts >= self.max_attempts {
            return VerifyResult::LockedOrConsumed;
        }
        // مقارنة تعليمية ثابتة الزمن بـ std فقط — في الإنتاج استخدم `subtle::ConstantTimeEq` (راجع الدرس 9.2)
        // لأن `black_box` تلميح قياس أداء ولا يقدّم ضمانًا تشفيريًا رسميًا ضد تحسينات LLVM.
        let same_len = self.secret.len() == candidate.len();
        let mut diff = 0u8;
        for (&a, &b) in self.secret.iter().zip(candidate.iter()) {
            diff |= std::hint::black_box(a ^ b);
        }
        if same_len && std::hint::black_box(diff) == 0 {
            self.consumed = true; // منع إعادة استخدام الرمز
            VerifyResult::Accepted
        } else {
            self.failed_attempts += 1;
            VerifyResult::Invalid
        }
    }
}

fn main() {
    let mut g1 = OtpGuard::new(*b"930174", 3);
    assert_eq!(g1.verify(b"930174"), VerifyResult::Accepted);
    assert_eq!(g1.verify(b"930174"), VerifyResult::LockedOrConsumed);

    let mut g2 = OtpGuard::new(*b"930174", 3);
    for _ in 0..3 {
        assert_eq!(g2.verify(b"000000"), VerifyResult::Invalid);
    }
    assert_eq!(g2.verify(b"930174"), VerifyResult::LockedOrConsumed);

    // منع تجاوز اقتطاع الطول إلى u8: طول 262 بايت (6 ^ 262 == 256 -> 0 كـ u8) يبدأ بالرمز الصحيح يجب أن يُرفض!
    let mut long_candidate = vec![b'0'; 262];
    long_candidate[..6].copy_from_slice(b"930174");
    let mut g3 = OtpGuard::new(*b"930174", 3);
    assert_eq!(g3.verify(&long_candidate), VerifyResult::Invalid);
    println!("OtpGuard verified");
    // OtpGuard verified
}
```

</details>

---

- اجعل خطوات المصادقة وترقية `MFA` **أنواعًا منفصلة بـ `Typestate` مختوم (`mod sealed` + `PhantomData<fn() -> State>`)** واستهلك الجلسة القديمة بالقيمة (`self`) لتدوير معرّف الجلسة ومنع **Session Fixation** وتخطّي الخطوات وقت الترجمة.
- في `JWT` و`SAML` و`OAuth/OIDC`: ثبّت الخوارزمية والمفاتيح على الخادم، اربط `IdP` بنطاق المستأجر وبصمة شهادته، تحقّق من التوقيع على العقدة المستخرَجة نفسها، وافرض **PKCE (`S256`)** ومطابقة `redirect_uri` حرفيًا.
- طبّع معرّفات الهوية عبر نوع مغلَّف مثل `CanonicalSubjectId` (مع تطبيع البريد الصارم عند التسجيل المحلي) قبل أي عملية هوية لمنع **Pre-Hijacking** وخلط المزوّدين، واحمِ رموز `OTP` بمقارنة ثابتة الزمن وقفل صارم لكل حساب وإبطال فوري بعد أول استخدام.

**المصادر:** [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)، [PortSwigger Authentication & JWT/OAuth Labs](https://portswigger.net/web-security/authentication)، [RFC 8725 — JWT Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/subtle`](https://docs.rs/subtle/) | **السابق:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) | **التالي:** [6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) | **الدليل:** [دليل المستوى](./README.md)
