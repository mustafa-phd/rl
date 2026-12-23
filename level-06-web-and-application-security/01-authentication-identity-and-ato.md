# 6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)

المصادقة الآمنة ليست «فحص كلمة مرور» فحسب، بل هي **آلة حالة حتمية (Deterministic State Machine)** تثبت هوية الكيان عبر حدود الثقة (`JWT`، `SAML`، `OAuth/OIDC`، `MFA`، وتطبيع البريد الإلكتروني)؛ وأي ثغرة تسمح بتجاوز انتقال حالة واحد — مثل قبول `alg: none` في JWT أو تخطّي خطوة MFA أو خلط البريد الإلكتروني عند إعادة التسجيل — تفتح باب **الاستيلاء الكامل على الحساب (`Account Takeover / ATO`)**.

**خريطة الدرس:** نبدأ بتطبيع البريد `CanonicalEmail` ثم خط أنابيب مصادقة بـ **`Typestate`** يمنع تخطّي `MFA` وقت الترجمة، ثم نفكّك الهجوم والكشف والدفاع لكل فئة: تجاوز التسجيل، ثغرات `JWT` و`SAML`/`Okta`، `Pre-Hijacking`، تسريب `OAuth/OIDC`، التخمين، وتثبيت الجلسة.

> **حدود الملكية المعمارية في الدورة:** يركّز هذا الدرس على **ثغرات المصادقة والهوية والاستيلاء على الحسابات (`OWASP`/`ATO`)** (`CanonicalEmail`، حارس `Typestate` لـ `MFA`، فحص ترويسات `JWT` ضد `alg: none` و`kid` و`jku`/`x5u`، وتقييد التخمين). ويُكمِّله [الدرس 6.1ب: `WebAuthn` و`Argon2id` ومزالق `MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) و[الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](01c-account-recovery-and-enterprise-identity.md) بتغطية `WebAuthn`/`Passkeys`، `Argon2id`+`HIBP`، `Password Spraying`، مزالق `MFA` و`RFC 8628`، استرداد الحسابات والروابط السحرية، وهوية `M2M`/المؤسسات (`DPoP`/`mTLS`/`SCIM`). أما بناء وسطاء ومستخرجات `Axum`/`Tower` وتدفقات `OIDC` فيغطّيه [الدرس 5.3: المصادقة والتفويض في الويب](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) ومعمارية مفاتيح API ومصفوفة أساليب الوصول السبعة في [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)، بينما يغطّي البنية السلكية التشفيرية المرجعية (`JWS`/`JWE`، تأطير `PAE`، `PASETO v4`، و`PKCE S256`) [الدرس 9.2ب: أمن الرموز التشفيرية](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
>
> **الحزمة العملية والمختبر المرافق:** راجع التنفيذ المرجعي في [`src/auth.rs`](../examples/level-06-web-security/src/auth.rs) ضمن [`level-06-web-security`](../examples/level-06-web-security/) (تفوّض بدائيات `HMAC-SHA256` و`Base64url` إلى [`token-primitives`](../examples/token-primitives/) المُعاد تصديرها من `level-09-crypto-pqc`) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق التمارين 1–3 (`constant_time_eq`، `CanonicalEmail`، و`AuthSession<State>`) في [`src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs) ضمن `ex-06-web-security` عبر:
> `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`

## مثال عملي: تطبيع البريد الصارم وخط أنابيب مصادقة `MFA` بـ `Typestate`

نفصل الدفاعين الأساسيين إلى خطوتين متدرجتين: أولًا تطبيع البريد الإلكتروني (`CanonicalEmail`) لمنع ثغرات `Pre-Hijacking`، ثم آلة حالة الجلسة المختومة (`AuthSession<State>`) لمنع تجاوز `MFA` وتثبيت الجلسة (`Session Fixation`).

### 1) تطبيع البريد الإلكتروني الصارم (`CanonicalEmail`) ضد `Pre-Hijacking`

```rust
#[derive(Debug, PartialEq, Eq)]
struct CanonicalEmail(String);

impl CanonicalEmail {
    fn parse(raw: &str) -> Result<Self, &'static str> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 254 {
            return Err("invalid email");
        }
        if !trimmed.is_ascii()
            || trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err("invalid email");
        }
        let mut parts = trimmed.split('@');
        let (local, domain) = (parts.next().ok_or("invalid email")?, parts.next().ok_or("invalid email")?);
        if parts.next().is_some() || local.is_empty() || local.len() > 64 || domain.is_empty() || domain.len() > 253 {
            return Err("invalid email");
        }
        if local.starts_with('.') || local.ends_with('.') || local.contains("..")
            || !local.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-' | b'%'))
        {
            return Err("invalid email");
        }
        if !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') || domain.contains("..")
            || !domain.split('.').all(|label| {
                !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
                    && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("invalid email");
        }
        Ok(Self(format!("{}@{}", local.to_ascii_lowercase(), domain.to_ascii_lowercase())))
    }
}

fn main() {
    let email = CanonicalEmail::parse("  Admin@Company.COM ").unwrap();
    assert_eq!(email, CanonicalEmail("admin@company.com".into()));
    assert!(CanonicalEmail::parse("alice\u{200B}@company.com").is_err()); // Unicode خفي
    assert!(CanonicalEmail::parse("alice\r\n@company.com").is_err());    // أحرف تحكم CRLF
    assert!(CanonicalEmail::parse("al ice@company.com").is_err());       // مسافة داخلية
    assert!(CanonicalEmail::parse(&format!("a@{}.com", "x".repeat(64))).is_err()); // مقطع DNS > 63
    assert!(CanonicalEmail::parse(&format!("{}@example.com", "a".repeat(245))).is_err()); // > 254 بايت
    println!("CanonicalEmail verified: {}", email.0);
}
```

### 2) آلة حالة الجلسة المختومة (`AuthSession<PasswordVerified>` ← `AuthSession<MfaVerified>`)

**ثوابت تطبيع الهوية قبل بناء آلة حالة الجلسة:**
- **لماذا نرفض `Unicode` الخفي وأحرف التحكم قبل المطابقة؟** تمرير `\u{200B}` أو `\r\n` أو مسافات داخلية يخلق تباينًا بين مزوّد الهوية وقاعدة البيانات ويفتح ثغرة `Pre-Hijacking`.
- **حدود `RFC 5321/1035`:** حصر الطول الكلي بـ `254` بايت، والجزء المحلي بـ `64`، وكل مقطع DNS بـ `63` بايت مع توحيد الأحرف الصغيرة يضمن مفتاح هوية حتمي.
- **الانتقال لترقية الجلسة (`Typestate`):** بعد تطبيع الهوية، نفرض عبر `mod sealed` و`PhantomData<fn() -> State>` أن أي عملية حساسة لا تقبل إلا `AuthSession<MfaVerified>`، مع استهلاك `self` بالقيمة وإصدار رمز جلسة جديد لمنع `Session Fixation`:

```rust
mod auth {
    use std::marker::PhantomData;

    mod sealed { pub trait Sealed {} }
    pub trait AuthState: sealed::Sealed {}

    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    impl sealed::Sealed for PasswordVerified {}
    impl sealed::Sealed for MfaVerified {}
    impl AuthState for PasswordVerified {}
    impl AuthState for MfaVerified {}

    pub struct AuthSession<State: AuthState> {
        user_id: u64,
        tenant_id: u64,
        session_token: String, // يُعاد توليده عند الترقية لمنع Session Fixation
        _state: PhantomData<fn() -> State>,
    }

    // مقارنة تعليمية ثابتة الزمن بـ std فقط — في الإنتاج استخدم `subtle::ConstantTimeEq` (راجع الدرس 9.2)
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() { return false; }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) { diff |= std::hint::black_box(x ^ y); }
        std::hint::black_box(diff) == 0
    }

    impl AuthSession<PasswordVerified> {
        pub fn from_password(user_id: u64, tenant_id: u64) -> Self {
            Self { user_id, tenant_id, session_token: format!("pre-mfa-{user_id}"), _state: PhantomData }
        }

        pub fn verify_mfa(self, expected_otp: &[u8], provided_otp: &[u8]) -> Result<AuthSession<MfaVerified>, &'static str> {
            if !ct_eq(expected_otp, provided_otp) { return Err("invalid OTP"); }
            Ok(AuthSession {
                user_id: self.user_id,
                tenant_id: self.tenant_id,
                session_token: format!("rot-{}-{}", self.tenant_id, self.user_id),
                _state: PhantomData,
            })
        }
    }

    impl AuthSession<MfaVerified> {
        pub fn user_id(&self) -> u64 { self.user_id }
        pub fn tenant_id(&self) -> u64 { self.tenant_id }
        pub fn session_token(&self) -> &str { &self.session_token }
    }
}

use auth::{AuthSession, MfaVerified};

fn change_primary_email(session: &AuthSession<MfaVerified>, new_email: &str) -> String {
    format!("tenant={} user={} token={} -> {new_email}", session.tenant_id(), session.user_id(), session.session_token())
}

fn main() {
    let step1 = AuthSession::from_password(42, 7);
    let step2 = step1.verify_mfa(b"482910", b"482910").unwrap();
    let audit = change_primary_email(&step2, "admin@company.com");
    assert!(audit.contains("rot-7-42"));
    println!("{audit}");
}
```

### تفكيك صياغة Rust الأمنية من المبادئ الأولى

- **`AuthSession<State>` المحصّنة بـ `Typestate` (`PhantomData<fn() -> State>` + `mod sealed` داخل `mod auth`):** بحصر حقول الجلسة داخل `mod auth` وختم `AuthState: sealed::Sealed`، يستحيل تزوير حالة مصادقة خارجية أو بناء `AuthSession<MfaVerified>` دون المرور ببوابة `verify_mfa` (لتفاصيل `PhantomData<fn() -> S>` والتباين وآليات الإغلاق الأربع راجع [2.2](../level-02-domain-and-abstractions/02-typestate-and-invariants.md) و [2.2ب](../level-02-domain-and-abstractions/02b-typestate-hardening-and-type-level-programming.md)).
- **استهلاك `self` بالقيمة في `verify_mfa(self, ...)`:** نقل الملكية (`Move`) يضمن تدمير `AuthSession<PasswordVerified>` ومنع إعادة استخدام الرمز القديم (`pre-mfa-*`) بعد الترقية؛ وهو العلاج الجذري لثغرة **Session Fixation**.
- **توليد التحقق الصارم في `jsonwebtoken` و`subtle`:** في الإنتاج، نستخدم `subtle::ConstantTimeEq` للمقارنات السرية و`jsonwebtoken::Validation` بقائمة خوارزميات ثابتة لا تقرأ `alg` من رأس الرمز غير الموثوق:

```rust,ignore
// [خارجي: يتطلب jsonwebtoken و subtle و serde (ميزة derive)]
use std::time::{SystemTime, UNIX_EPOCH};
use jsonwebtoken::{decode, decode_header, errors::ErrorKind, Algorithm, DecodingKey, Validation};
use subtle::ConstantTimeEq;

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(serde::Deserialize)]
struct Claims {
    sub: String,
    iss: String,
    aud: Audience,
    exp: u64,
    nbf: u64,
    #[serde(default)] // في الإنتاج: ارفض "iat": null صراحةً عبر token_primitives::deserialize_non_null_u64
    iat: Option<u64>,
    tenant_id: String,
}

fn verify_jwt_strict(token: &str, rsa_pub_pem: &[u8]) -> Result<Claims, jsonwebtoken::errors::Error> {
    // ✅ تطبيع header.typ (إزالة بادئة application/ اختياريًا) ومقارنة غير حساسة لحالة الأحرف (RFC 9068)
    let header = decode_header(token)?;
    let normalized_typ = header.typ.as_deref().and_then(|t| match t.split_once('/') {
        Some((prefix, sub))
            if prefix.eq_ignore_ascii_case("application")
                && !sub.is_empty()
                && !sub.contains('/') =>
        {
            Some(sub)
        }
        Some(_) => None,
        None if !t.is_empty() => Some(t),
        None => None,
    });
    if !normalized_typ.is_some_and(|t| t.eq_ignore_ascii_case("at+jwt")) {
        return Err(jsonwebtoken::errors::Error::from(ErrorKind::InvalidToken));
    }

    // ✅ تثبيت الخوارزمية صراحةً (RS256) يمنع هجوم alg:none وخلط RS256->HS256
    let mut validation = Validation::new(Algorithm::RS256);
    validation.leeway = 30; // ضبط صريح ≤ 30s (افتراضي jsonwebtoken هو 60s)
    validation.set_issuer(&["https://auth.example.com"]);
    validation.set_audience(&["api.example.com"]);
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.set_required_spec_claims(&["exp", "nbf", "iss", "aud", "sub"]);

    let key = DecodingKey::from_rsa_pem(rsa_pub_pem)?;
    let data = decode::<Claims>(token, &key, &validation)?;
    if data.claims.nbf >= data.claims.exp {
        return Err(jsonwebtoken::errors::Error::from(ErrorKind::InvalidToken));
    }
    const MAX_TOKEN_AGE_SECS: u64 = 3_600;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| jsonwebtoken::errors::Error::from(ErrorKind::InvalidToken))?
        .as_secs();
    if let Some(iat) = data.claims.iat {
        if iat >= data.claims.exp
            || iat > now.saturating_add(validation.leeway)
            || data.claims.exp.saturating_sub(iat) > MAX_TOKEN_AGE_SECS
            || now.saturating_sub(iat) > MAX_TOKEN_AGE_SECS
        {
            return Err(jsonwebtoken::errors::Error::from(ErrorKind::InvalidToken));
        }
    } else if data.claims.exp.saturating_sub(now) > MAX_TOKEN_AGE_SECS {
        return Err(jsonwebtoken::errors::Error::from(ErrorKind::InvalidToken));
    }
    Ok(data.claims)
}

fn verify_otp_ct(expected: &[u8], provided: &[u8]) -> bool {
    expected.len() == provided.len() && bool::from(expected.ct_eq(provided))
}
```

**نقطة فحص قبل الخطأ القريب:**
- **إغلاق النوافذ الزمنية وسقف العمر (`nbf < exp` و`iat` و`MAX_TOKEN_AGE_SECS`):** فحص `nbf >= exp` يمنع نافذة `[nbf, exp)` فارغة أو معكوسة تحت `2 * leeway`، ويرفض `iat >= exp` و`iat > now.saturating_add(30)` الرموز المستقبلية، بينما يمنع سقف `3_600` ثانية (`DEFAULT_JWT_MAX_TOKEN_AGE_SECS` عبر `saturating_sub`) الرموز مفرطة الطول سواء بوجود `iat` أو غيابه.
- **عزل مقارنة `OTP` بزمن ثابت:** استخدام `ConstantTimeEq` في `verify_otp_ct` يمنع تسريب البايتات المطابقة عبر قناة التوقيت الجانبية.
- **توقّع الخطأ القريب:** عند تمرير `&AuthSession<PasswordVerified>` إلى دالة تتطلب `&AuthSession<MfaVerified>`، في أي مرحلة يُرفَض الخطأ؟

### خطأ قريب (Near-Miss): تمرير جلسة قبل إتمام `MFA` إلى مسار حساس

```rust
mod auth {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }
    pub trait AuthState: sealed::Sealed {}

    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    impl sealed::Sealed for PasswordVerified {}
    impl sealed::Sealed for MfaVerified {}
    impl AuthState for PasswordVerified {}
    impl AuthState for MfaVerified {}

    pub struct AuthSession<State: AuthState> {
        _uid: u64,
        _state: PhantomData<fn() -> State>,
    }

    impl AuthSession<PasswordVerified> {
        pub fn from_password(uid: u64) -> Self {
            Self { _uid: uid, _state: PhantomData }
        }
    }
}

use auth::{AuthSession, MfaVerified};

fn change_primary_email(_session: &AuthSession<MfaVerified>) {}

fn main() {
    let step1 = AuthSession::from_password(42);
    // ❌ محاولة تخطّي خطوة MFA وتمرير جلسة PasswordVerified مباشرة للعملية الحساسة
    change_primary_email(&step1); // E0308: expected `&AuthSession<MfaVerified>`, found `&AuthSession<PasswordVerified>`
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

> **توزيع المرجعيات:** يمتلك هذا القسم المصفوفة القياسية لهجمات `JWT`؛ بينما يغطي [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) المقارنة القياسية بين `JWT` و`PASETO v4` وتدوير `JWKS`، ويغطي [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md) البنية السلكية لـ `JWS`/`JWE`/`PAE` وربط `DPoP`/`mTLS`.

| هجوم `JWT` | كيف يحدث الاستغلال؟ | الكشف في التدقيق | الدفاع الصارم في Rust (`token-primitives`) |
| --- | --- | --- | --- |
| **`alg: none`** | يغيّر المهاجم الرأس إلى `{"alg":"none"}` ويحذف التوقيع (`header.payload.`)، فتقبل المكتبة الرمز بلا توقيع | إرسال رمز بـ `alg: none` أو `None` وتوقيع فارغ | تمرير خوارزمية واحدة ثابتة في `Validation::new(Algorithm::EdDSA)` أو `JwtHeaderPolicy` وعدم الوثوق برأس الرمز أبدًا |
| **خلط `RS256 → HS256`** | يغيّر المهاجم `alg` إلى `HS256` ويوقّع الرمز باستخدام **المفتاح العام (Public Key)** كسرّ HMAC؛ الخادم يمرّر المفتاح العام نفسه لدالة التحقق فينجح التوقيع! | استخراج `JWKS` العام وتوقيع رمز `HS256` به | فصل أنواع المفاتيح (`DecodingKey::from_rsa_pem` فقط مع `Algorithm::RS256`)؛ عدم خلط خوارزميات متماثلة وغير متماثلة في نفس نقطة التحقق |
| **حقن `kid` / `jku` / `x5u`** | حقن `kid: "."` أو `kid: "../../dev/null"` أو حقن SQL في `kid`، أو توجيه `jku`/`x5u` لخادم المهاجم لجلب مفاتيحه | فحص قبول `jku`/`x5u` خارجي أو `IPv6` بلا أقواس أو `kid == "."` أو رموز مسار/SQL في `kid` | رفض `jku`/`x5u` والحقول المجهولة افتراضيًا (`#[serde(deny_unknown_fields)]`)، والتحقق الصارم عبر `is_allowed_https_url_with_ports` ورفض `kid == "."` مقابل خريطة مفاتيح محلية ثابتة |
| **تجاهل `crit` أو خلط `typ`** | حقن `crit: null` أو `crit: []` أو امتداد غير مدعوم لتجاوز قيد أمني (RFC 7515 §4.1.11)، أو تمرير `ID Token` مكان `Access Token` | إرسال `crit: null` / `crit: []` أو `typ: "id_token"` نحو API يتوقع `at+jwt` | رفض `crit: null` و`crit: []` وأي `crit` غير مدعوم بفشل مغلق (`deserialize_non_null_crit`)، ومقارنة `typ` دون حساسية لحالة الأحرف (`AT+JWT` يطابق `at+jwt` وفق RFC 9068) |
| **غياب `exp`/`iss`/`aud` أو `nbf >= exp` أو `iat`/`null`** | إعادة رمز منتهٍ أو من خدمة أخرى (`Cross-Service Replay`)، أو نافذة معكوسة `nbf >= exp` تحت `2 * leeway`، أو `iat` مستقبلي، أو `"nbf"`/`"iat": null` | إرسال رمز بلا `exp` أو بـ `nbf >= exp` أو `iat >= exp` أو `iat > now + 30s` أو عمر مفرط أو `null` | إلزام `exp`/`nbf`/`iss`/`aud`/`sub` عبر `validate_jwt_temporal_claims` (`leeway <= 30s`، `max_token_age_secs <= 3_600`) ورفض `null` بـ `deserialize_non_null_u64` وتدوير `Refresh Token` |

**تفاصيل التحصين الدقيقة في `token-primitives`:**
- **ضوابط `jku`/`x5u` و `kid`:** تُرفض `jku`/`x5u` افتراضيًا؛ وعند السماح بها عبر `is_allowed_https_url_with_ports` يُفرَض `https://` مع التحقق المعياري من قائمة المضيفين المسموحة (بما فيها عناوين `IPv6` المحصورة بأقواس `[...]`) والمنافذ غير الصفرية، كما يُرفض `kid == "."` أو أي رموز مسار/SQL (`../../dev/null`، `' UNION SELECT 'secret'`) بفحص `kid` ضد خريطة مفاتيح محلية ثابتة.
- **ضوابط الادعاءات الزمنية و `null`:** يوحّد `token_primitives::validate_jwt_temporal_claims` التحقق من `leeway <= 30s` (`DEFAULT_JWT_MAX_LEEWAY_SECS`)، و`nbf < exp`، و`iat < exp`، و`iat <= now + leeway`، وسقف عمر الرمز `max_token_age_secs` (`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600` عبر `saturating_sub` على `exp - iat` و`now - iat` أو `exp - now` عند غياب `iat`) بحسابات مشبعة، بينما يمنع `deserialize_non_null_u64` مع `skip_serializing_if = "Option::is_none"` تمرير `"nbf": null` أو `"iat": null` صراحةً.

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
- **الدفاع المعماري:** توحيد البريد عبر `CanonicalEmail` قبل أي بحث أو إدراج في قاعدة البيانات (مع فهرس فريد `UNIQUE` غير حساس لحالة الأحرف `CITEXT` أو `LOWER(email)`), عدم دمج حساب محلي غير مُفعَّل مع دخول `OIDC/SAML` تلقائيًا، وإبطال كافة الجلسات وكلمات المرور غير الموثَّقة عند ربط مزوّد هوية موثوق.

### 5. تسريب رموز `OAuth 2.0 / OIDC` (`Token Leak`)

- **تجاوز `redirect_uri`:** استخدام مطابقة جزئية (`starts_with` أو Regex رخو) يسمح بـ `https://app.example.com.evil.com/cb` أو `https://app.example.com/cb/../../open-redirect` لتسريب `code` أو `access_token` لخادم المهاجم.
- **غياب `state` و`PKCE`:** غياب `state` يفتح **Login CSRF** (إجبار الضحية على ربط حسابه بحساب المهاجم)، وغياب `PKCE` (`S256` فقط، ليس `plain`) يسمح باعتراض `authorization code` واستبداله.
- **تسريب عبر `Referer` و`URL Fragment`:** استخدام `Implicit Flow` (`response_type=token`) يضع الرمز في العنوان فيتسرب في سجل المتصفح ووكلاء الشبكة وعبر ترويسة `Referer` للروابط الخارجية.
- **الدفاع المعماري:** استخدام **Authorization Code Flow + PKCE (`S256`)** حصرًا، مقارنة حرفية تامة (`==`) لـ `redirect_uri` ضد قائمة مسجّلة مسبقًا، ربط `state` عشوائي (256-bit) بالجلسة في `HttpOnly` Cookie، وتعيين `Referrer-Policy: no-referrer`.

### 6. التخمين (`Brute Force`)، بيانات الدخول الافتراضية، تثبيت الجلسة، وتجاوز `MFA`

- **تخمين رموز التحقق (`OTP` / إعادة تعيين كلمة المرور):** رمز مكوّن من 4–6 أرقام يملك 10,000–1,000,000 احتمال فقط؛ بلا حدّ معدل لكل حساب ولكل IP وبلا إبطال الرمز بعد 5 محاولات خاطئة، يُكسر خلال ثوانٍ (ولا سيما عند غياب تقييد التزامن — راجع هجمات السباق في الدرس 6.5ب).
- **بيانات الدخول الافتراضية (`Default Credentials`):** ترك `admin/admin` أو مفاتيح تهيئة ثابتة في صور الحاويات؛ الحل في Rust هو إلزام قراءة سرّ التهيئة من متغيّر بيئة غير فارغ عند الإقلاع مع رفض القيم الافتراضية والفشل الصريح (`Fail-Closed`).
- **تثبيت الجلسة (`Session Fixation`):** إبقاء نفس معرّف الجلسة قبل وبعد تسجيل الدخول؛ الحل الإلزامي هو **تدوير معرّف الجلسة (`Session Regeneration`)** عند كل تغيير في مستوى الامتياز (تسجيل الدخول، `MFA`، تغيير كلمة المرور).
- **دورة حياة الجلسة (الإنتروبيا، المهلات، والإبطال الخادمي):** ولّد معرّفات الجلسة عبر `CSPRNG` (`OsRng`) بإنتروبيا لا تقل عن **128 بت** (ويُفضَّل **256 بت** / 32 بايت)، وافرض **مهلة خمول (`Idle Timeout`)** (مثل 15–30 دقيقة للجلسات الحساسة) مع **مهلة مطلقة (`Absolute Timeout`)** (مثل 8–24 ساعة بغض النظر عن النشاط)، إلى جانب **الإبطال الخادمي الفوري (`Server-Side Revocation`)** عند تسجيل الخروج أو تغيير كلمة المرور أو الاشتباه بالاختراق (بحذف السجل من مخزن الجلسات مثل `Redis`/`redb` أو تدوير `session_version`).
- **تجاوز `MFA`:**
  1. **تخطّي الخطوة (`Step Skipping`):** معالجة بنمط `Typestate` كما في المثال العملي.
  2. **التلاعب بالاستجابة (`Response Tampering`):** لا تمنح الجلسة النهائية إلا بعد التحقق على الخادم.
  3. **إعادة استخدام الرمز (`OTP Reuse`) أو ربط الرمز بمستخدم آخر:** إتلاف `OTP` فور أول استخدام ناجح وربطه بمعرّف المستخدم ومعرّف تحدّي الجلسة (`(user_id, challenge_id)`).
- **مسارات `ATO` عبر ثغرات أخرى:** قد يقع الاستيلاء على الحساب أيضًا عبر تفويض معطوب (`IDOR → ATO` — راجع [6.2 التفويض والتحكم بالوصول](02-authorization-idor-and-data-exposure.md)) أو عبر تزوير الطلبات (`CSRF → ATO` — راجع [6.3 تزوير الطلبات عبر المواقع](03-csrf-clickjacking-cors-and-cswsh.md)).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق `Typestate` على حقل `mfa_verified: bool`؟** لأن `bool` يُفحص وقت التشغيل فقط ويسهل نسيانه في مسار API جديد، بينما `AuthSession<MfaVerified>` يجبر المترجم على فحص اكتمال `MFA` في **كل نقطة استدعاء** على مستوى المشروع بأكمله بصفر كلفة تشغيلية.
- **أين يتوقف `Typestate`؟** عند حدود الشبكة (استقبال HTTP Request من العميل): يجب أن يبني مستخرج الـ Middleware (`FromRequestParts` في Axum) النوع `AuthSession<MfaVerified>` **حصرًا** بعد التحقق من توقيع الجلسة/الـ JWT وحالتها في مخزن الجلسات الخادمي؛ إذا أمكن لأي دالة عامة إنشاء `AuthSession<MfaVerified>` دون المرور بالمستخرج، انهار الضمان. لذلك نُبقي حقول `AuthSession` خاصة (`private`) داخل وحدة `auth`.

## خطأ شائع

> **الخطأ:** الاكتفاء بتقييد معدل المحاولات (`Rate Limiting`) بناءً على عنوان IP فقط (أو ترويسة `X-Forwarded-For` القابلة للتزوير) لحماية رموز `OTP`، أو إبقاء نفس معرّف الجلسة بعد تسجيل الدخول دون تدوير (`Session Regeneration`) أو إبطال خادمي عند تغيير كلمة المرور. (لأخطاء تثبيت `header.alg` ورموز `JWT` راجع [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)).
> **التصحيح:** طبّق تقييد معدل مزدوجًا (**لكل حساب مستهدَف** مع سقف محاولات صارم يُبطل الرمز بعد 5 أخطاء + **لكل IP حقيقي موثوق** من الوكيل العكسي فقط)، ودوّر معرّف الجلسة فور كل رفع امتياز مع رفع `session_version` وإبطال الجلسات النشطة خادميًا عند تغيير كلمة المرور أو الاشتباه بالاختراق.

## توقّع النتيجة

ماذا يطبع الكود التالي عند فحص `redirect_uri` بمطابقة بادئة (`starts_with`) مقابل المطابقة التامة (`==`)؟

```rust
fn is_safe_naive(uri: &str) -> bool {
    uri.starts_with("https://app.example.com/callback")
}

fn is_safe_strict(uri: &str, allowlist: &[&str]) -> bool {
    allowlist.contains(&uri)
}

fn main() {
    let evil = "https://app.example.com/callback.evil.com/steal";
    let allow = ["https://app.example.com/callback"];
    println!("naive={} strict={}", is_safe_naive(evil), is_safe_strict(evil, &allow));
}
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
}
```

</details>

---

- اجعل خطوات المصادقة وترقية `MFA` **أنواعًا منفصلة بـ `Typestate` مختوم (`mod sealed` + `PhantomData<fn() -> State>`)** واستهلك الجلسة القديمة بالقيمة (`self`) لتدوير معرّف الجلسة ومنع **Session Fixation** وتخطّي الخطوات وقت الترجمة.
- في `JWT` و`SAML` و`OAuth/OIDC`: ثبّت الخوارزمية والمفاتيح على الخادم، اربط `IdP` بنطاق المستأجر وبصمة شهادته، تحقّق من التوقيع على العقدة المستخرَجة نفسها، وافرض **PKCE (`S256`)** ومطابقة `redirect_uri` حرفيًا.
- طبّع البريد الإلكتروني بنوع `CanonicalEmail` قبل أي عملية هوية لمنع **Pre-Hijacking**، واحمِ رموز `OTP` بمقارنة ثابتة الزمن وقفل صارم لكل حساب وإبطال فوري بعد أول استخدام.

**المصادر:** [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)، [PortSwigger Authentication & JWT/OAuth Labs](https://portswigger.net/web-security/authentication)، [RFC 8725 — JWT Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/subtle`](https://docs.rs/subtle/) | **السابق:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) | **التالي:** [6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA`](01b-passkeys-argon2id-and-mfa-hardening.md)
