# 6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)

المصادقة الآمنة ليست مجرّد مقارنة لكلمة مرور، بل **آلة حالة حتمية (`Deterministic State Machine`)** تثبت هوية المستخدم عبر حدود الثقة. أي ثغرة تسمح بتجاوز خطوة واحدة — مثل قبول توقيع فارغ في **`JWT` (`JSON Web Token`)** أو تخطّي **المصادقة متعددة العوامل (`MFA` — Multi-Factor Authentication)** أو خلط الهويات — تفتح باب **الاستيلاء الكامل على الحساب (`ATO` — Account Takeover)**.

**خريطة الدرس:** خادم `Axum` عامل لحماية مسار حساس بالجلسة ← تطبيع الهوية (`CanonicalSubjectId`) ← المقارنة ثابتة الزمن (`ct_eq`) ← حجب الأسرار في السجلات (`Redacted<T>`) ← آلة حالة `Typestate` لـ `MFA` والتدوير المزدوج (`OWASP ASVS V3.2.1`) ← مصفوفة هجمات `JWT` القياسية ← ثغرات التسجيل و`OAuth/OIDC` وتخمين `OTP` ← ملحق التحصين المتقدّم للإنتاج.

- **الدروس المرتبطة:** [الدرس 6.1ب: `WebAuthn` و`Argon2id` ومزالق `MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) و[الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](01c-account-recovery-and-enterprise-identity.md).
- **التكامل مع المستويات الأخرى:** وسطاء `Axum`/`OIDC` في [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)، ومفاتيح API في [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)، والبنية السلكية للرموز في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
- **الحزمة المرجعية والمختبر:** راجع [`src/auth/jwt.rs`](../examples/level-06-web-security/src/auth/jwt.rs) و[`src/auth/email.rs`](../examples/level-06-web-security/src/auth/email.rs) و[`src/auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs) في [`level-06-web-security`](../examples/level-06-web-security/)، وطبّق تمارين البداية (`constant_time_eq`، `CanonicalEmail`، `AuthSession<State>`) في [`src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs).

## خادمك الأول المحمي ضد تجاوز `MFA` في `Axum`

قبل تفكيك البدائيات، لنشغّل خادم **`Axum`** حقيقيًا يوضّح الفرق عند حدود **`HTTP`** بين ثلاث حالات: طلب غير مصادَق (`401 Unauthorized`)، جلسة اجتازت كلمة المرور فقط دون `MFA` (`403 Forbidden`)، وجلسة مكتملة الترقية (`200 OK`). نستخدم `Router` لتوجيه المسار `/admin/keys` و`HeaderMap` لقراءة ترويسة `x-session`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{HeaderMap, StatusCode}, routing::get, Router};

async fn rotate_keys(h: HeaderMap) -> Result<&'static str, StatusCode> {
    match h.get("x-session").and_then(|v| v.to_str().ok()) {
        Some("stepup-9f2a") => Ok("signing key rotated"),
        Some("primary-4c1b") => Err(StatusCode::FORBIDDEN),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/admin/keys", get(rotate_keys));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

إليك الطلبات والاستجابات الفعلية عند اختبار الخادم عبر `curl`:

```bash
# 1) جلسة مكتملة الترقية (اجتازت كلمة المرور + MFA):
curl -i -H "x-session: stepup-9f2a" http://127.0.0.1:3000/admin/keys
# HTTP/1.1 200 OK
# signing key rotated

# 2) جلسة أولية فقط (محاولة تخطّي MFA):
curl -i -H "x-session: primary-4c1b" http://127.0.0.1:3000/admin/keys
# HTTP/1.1 403 Forbidden

# 3) طلب بلا جلسة أو برمز مزوّر:
curl -i http://127.0.0.1:3000/admin/keys
# HTTP/1.1 401 Unauthorized
```

رأينا كيف يحمي الخادم المسار عند حدود الشبكة. لكن في تطبيق حقيقي يضم مئات المسارات، كيف نمنع خلط هويات المستخدمين، وكيف نضمن وقت الترجمة استحالة نسيان فحص `MFA` في أي مسار جديد؟ لنبنِ الدفاع خطوةً بخطوة.

---

## 1. تطبيع معرّفات الهوية (`CanonicalSubjectId`) ضد `Pre-Hijacking`

عندما يعتمد التطبيق على مزوّد هوية خارجي مثل **`OIDC` (`OpenID Connect`)** أو **`SAML` (`Security Assertion Markup Language`)**، تقع ثغرتان شائعتان إذا قارن الخادم النصوص كما هي:

- **المحارف الخفية وأحرف التحكم (`Unicode`):** إدراج مسافة بعرض صفر (`\u{200B}`) أو محارف تحكم (`\r\n`) يخلق تباينًا بين ما يراه مزوّد الهوية وما تخزّنه قاعدة البيانات، ما يفتح ثغرة **الاستيلاء المسبق (`Pre-Hijacking`)**.
- **غياب المفتاح المركّب `issuer#subject`:** وفق **`OIDC Core §5.7`**، معرّف المستخدم (`sub`) ليس فريدًا عالميًا وقد يتكرر بين مزوّدَين مختلفين؛ لذلك ندمجه مع `issuer` (المُصدِر) بعد توحيد `issuer` إلى أحرف صغيرة مع إبقاء `subject` حساسًا لحالة الأحرف.

نغلف هذه القواعد داخل هيكل **`CanonicalSubjectId`** بحيث لا يولد معرّف صالح في البرنامج إلا بعد رفض أحرف التحكم ومسارات `..` وتجاوز حدود الطول (`1..=128` لـ `issuer` و`1..=192` لـ `subject`):

```rust
#[derive(Debug, PartialEq, Eq)]
struct CanonicalSubjectId {
    composite: String,
}

impl CanonicalSubjectId {
    fn parse(raw: &str) -> Result<Self, &'static str> {
        let s = raw.trim();
        let bad_char = |b: u8| b.is_ascii_control() || b.is_ascii_whitespace();
        if s.is_empty() || !s.is_ascii() || s.bytes().any(bad_char) {
            return Err("invalid chars");
        }
        let (iss, sub) = s.split_once('#').ok_or("missing #")?;
        let iss = iss.trim_end_matches('/').to_ascii_lowercase();
        let ok_iss = (1..=128).contains(&iss.len())
            && !iss.contains("..")
            && iss.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':')
            });
        let ok_sub = (1..=192).contains(&sub.len())
            && sub.bytes().all(|b| b.is_ascii_graphic() && b != b'#' && b != b'/');
        if !ok_iss || !ok_sub {
            return Err("malformed issuer or subject");
        }
        Ok(Self { composite: format!("{iss}#{sub}") })
    }
}

let id = CanonicalSubjectId::parse("  IdP.Corp.Example/#usr_9A2f-41  ").unwrap();
assert_eq!(id.composite, "idp.corp.example#usr_9A2f-41");
assert!(CanonicalSubjectId::parse("idp.example#usr\u{200B}1").is_err());
assert!(CanonicalSubjectId::parse("idp..corp.example#usr1").is_err());
println!("CanonicalSubjectId verified: {}", id.composite);
// CanonicalSubjectId verified: idp.corp.example#usr_9A2f-41
```

بعد أن ضمنا سلامة معرّف الهوية، ننتقل إلى مقارنة الأسرار ورموز التحقق دون تسريب معلومات عبر زمن التنفيذ.

---

## 2. المقارنة ثابتة الزمن (`Constant-Time`) لرموز التحقق

المقارنة العادية (`==`) تتوقف فور العثور على أول بايت مختلف. هذا التوقف المبكر يفتح **قناة توقيت جانبية (`Timing Side-Channel`)** تسمح لمهاجم يقيس زمن الاستجابة بتخمين رمز تحقق لمرة واحدة (**`OTP` — One-Time Password**) أو وسم مصادقة بايتًا بعد بايت.

الحل هو فحص جميع البايتات دائمًا بتراكم عملية `XOR` (`^`) داخل **`std::hint::black_box`** (دالة تخبر المترجم بألا يختصر العملية أو يحذفها أثناء التحسين):

```rust
fn ct_eq_tag(expected: &[u8], provided: &[u8]) -> bool {
    if expected.len() != provided.len() {
        return false;
    }
    let acc = expected
        .iter()
        .zip(provided)
        .fold(0u8, |d, (&e, &p)| d | std::hint::black_box(e ^ p));
    std::hint::black_box(acc) == 0
}

let (good, bad) = (b"otp-930174", b"otp-930175");
assert!(ct_eq_tag(good, good) && !ct_eq_tag(good, bad));
println!("constant-time check => ok={} bad={}", ct_eq_tag(good, good), ct_eq_tag(good, bad));
// constant-time check => ok=true bad=false
```

وفي شيفرة الإنتاج، نعتمد على حزمة **`subtle`** وسمة **`ConstantTimeEq`** المختبرة ضد تحسينات المترجم بدل الحلقة اليدوية:

```rust,ignore
// [خارجي: يتطلب subtle = "2"]
use subtle::ConstantTimeEq;

fn verify_otp_ct(expected: &[u8], provided: &[u8]) -> bool {
    expected.len() == provided.len() && bool::from(expected.ct_eq(provided))
}
```

الآن وقد أحكمنا المقارنة نفسها، كيف نحمي معرّفات الجلسة والأسرار من التسرّب العرضي إلى السجلات (`Logs`)؟

---

## 3. حجب الأسرار ومعرّفات الجلسة عبر `Redacted<T>`

اشتقاق السمة التلقائي **`#[derive(Debug)]`** يطبع كل حقول الهيكل بنص صريح، ما يسرّب معرّفات الجلسة ومفاتيح API مباشرة إلى سجلات `tracing` ورسائل `panic!`. كما أن قبول سلسلة فارغة (`""` أو `"   "`) كمعرّف جلسة يفتح باب قبول أسرار فارغة بصمت.

الحل المزدوج هو تغليف السر داخل هيكل **`Redacted<T>`** يطبّق **`fmt::Debug`** و **`fmt::Display`** يدويًا لطباعة `"[REDACTED]"` دائمًا، مع قصر كشف القيمة على دالة صريحة واحدة (`reveal`) يسهل تدقيقها، وعدم طباعة القيمة الخام أبدًا في أي سجل:

```rust
use std::fmt;

struct Redacted<T>(T);

impl<T> Redacted<T> {
    fn wrap(val: T) -> Self {
        Self(val)
    }
    fn reveal(&self) -> &T {
        &self.0
    }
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
println!("logged token={tok}");
// logged token=[REDACTED]
```

> **ملاحظة إنتاجية:** في [`src/auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs) نُقرن حجب `Debug` بسمة **`ZeroizeOnDrop`** لمسح بايتات السرّ من الذاكرة تلقائيًا عند تحرير المتغيّر، وبنوعين يرفضان القيم الفارغة عند البناء (`SessionId` و`NonEmptySecret`).

---

## مثال عملي: منع تخطّي `MFA` وتثبيت الجلسة عبر `Typestate` والتدوير المزدوج

في التطبيقات التقليدية، تُخزَّن حالة `MFA` في حقل منطقي مثل `mfa_passed: bool`. إذا نسي مطوّر فحص هذا الحقل في مسار جديد، يستطيع المهاجم استدعاء المسار مباشرةً وتجاوز `MFA`. وهناك خطر ثانٍ هو **تثبيت الجلسة (`Session Fixation`)**: إذا زرع مهاجم معرّف جلسة قبل الدخول ولم يدوّره الخادم فور نجاح كلمة المرور **ومرةً ثانية** فور نجاح `MFA`، يمتلك المهاجم جلسة مصادَقة جزئيًا.

لإغلاق الثغرتين معًا، يفرض معيار **`OWASP ASVS V3.2.1`** تدوير معرّف الجلسة عند **كل** انتقال امتياز، ونفرض ذلك في Rust بنمط **`Typestate`** عبر ثلاث لبنات متكاملة:

1. **ختم الحالات (`mod sealed` + `Guest(())`):** وحدة داخلية خاصة تمنع أي شيفرة خارجية من اختراع حالة مزوّرة، وحقل `()` الخاص يمنع بناء نوع الحالة من الخارج مع بقاء حجمه `0` بايت.
2. **`PhantomData<fn() -> Tier>`:** علامة صفرية الحجم تحمل نوع الحالة `Tier` وقت الترجمة دون امتلاك قيمة حقيقية أو توريث قيود `Drop`.
3. **استهلاك `self` بالقيمة وتدوير المعرّف:** كل من `pass_primary(self, ...)` و`elevate(self, ...)` تستهلك الجلسة السابقة بالملكية (`Move`) فلا يمكن إعادة استخدامها، وتولّد معرّفًا جديدًا مستقلًا.

في الإنتاج (`src/auth/session.rs`)، يولّد الخادم كل معرّف جلسة بـ `256` بت من **مولّد النظام التشفيري (`CSPRNG` — Cryptographically Secure Pseudorandom Number Generator)** عبر `getrandom::fill` داخل مخزن `Zeroizing<[u8; 32]>`.

أما في المثال التالي المستقل بـ `std` فقط، فنمرّر دالة `rotate` اختبارية غير تشفيرية (للشرح فقط، **لا تُستخدم أبدًا في الإنتاج**) لنثبت أن الانتقالين يُنتجان ثلاثة معرّفات متمايزة دون طباعة أي سرّ خام:

```rust
mod step_up {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait TrustTier: sealed::Sealed {}
    macro_rules! tier {
        ($($t:ident),*) => { $(
            pub struct $t(());
            impl sealed::Sealed for $t {}
            impl TrustTier for $t {}
        )* };
    }
    tier!(Guest, Primary, StepUp);
    pub struct Session<T: TrustTier> { token: String, _tier: PhantomData<fn() -> T> }
    impl Session<Guest> {
        pub fn start(tok: &str) -> Result<Self, &'static str> {
            if tok.trim().is_empty() { return Err("empty session id"); }
            Ok(Self { token: tok.into(), _tier: PhantomData })
        }
        pub fn pass_primary(self, ok: bool, rot: impl FnOnce() -> String)
            -> Result<Session<Primary>, &'static str> {
            if !ok { return Err("bad primary"); }
            Ok(Session { token: rot(), _tier: PhantomData })
        }
    }
    impl Session<Primary> {
        pub fn elevate(self, ok: bool, rot: impl FnOnce() -> String)
            -> Result<Session<StepUp>, &'static str> {
            if !ok { return Err("bad mfa"); }
            Ok(Session { token: rot(), _tier: PhantomData })
        }
    }
    impl<T: TrustTier> Session<T> {
        pub fn token_len(&self) -> usize { self.token.len() }
        pub fn differs_from(&self, other: &str) -> bool { self.token != other }
    }
}
let initial = "sess-pre-auth-01";
// مولّد تجريبي للعرض فقط؛ الإنتاج يستخدم getrandom::fill (256-bit CSPRNG)
let p = step_up::Session::start(initial).unwrap().pass_primary(true, || "s-pri-02".into()).unwrap();
let su = p.elevate(true, || "s-stepup-03".into()).unwrap();
assert!(su.differs_from(initial) && su.differs_from("s-pri-02"));
assert_eq!(size_of::<step_up::StepUp>(), 0);
println!("dual rotation enforced (len={}, zst=true)", su.token_len());
// dual rotation enforced (len=11, zst=true)
```

لاحظ أننا لم نطبع قيمة المعرّف الخام في `println!` التزامًا بقاعدة حجب الأسرار، وأن أنواع الحالات الثلاثة تستهلك `0` بايت من الذاكرة.

### خطأ قريب (`Near-Miss`): تمرير جلسة `Primary` إلى مسار يشترط `StepUp`

ماذا يحدث لو حاول مطوّر استدعاء عملية إدارية حساسة بجلسة لم تجتز `MFA` بعد؟ يرفض مترجم Rust الشيفرة فورًا بخطأ **`E0308`** قبل تشغيل الخادم أصلًا:

```rust
use std::marker::PhantomData;

struct Primary;
struct StepUp;
struct ElevatedSession<Tier> {
    _tier: PhantomData<fn() -> Tier>,
}

fn perform_privileged_action(_session: &ElevatedSession<StepUp>) {}

let step1: ElevatedSession<Primary> = ElevatedSession { _tier: PhantomData };
// ❌ محاولة تخطّي خطوة MFA وتمرير جلسة Primary مباشرة للعملية الحساسة
perform_privileged_action(&step1); // E0308: expected `&ElevatedSession<StepUp>`
```

**لماذا يفشل؟** لأن `ElevatedSession<Primary>` و`ElevatedSession<StepUp>` نوعان مختلفان كليًا وقت الترجمة، فيتحوّل نسيان فحص `MFA` من ثغرة أمنية خطيرة إلى خطأ ترجمة مستحيل المرور.

---

## 5. المصفوفة القياسية لهجمات `JWT` والدفاع في `token-primitives`

> **توزيع المرجعيات:** يمتلك هذا القسم المصفوفة القياسية لهجمات `JWT`؛ بينما يمتلك [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) تكامل `Axum`/`Tower` وتدوير `JWKS` وإلغاء `jti`، ويمتلك [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md) البنية السلكية لـ `JWS`/`JWE`/`PAE` ومقارنة `JWT` مقابل `PASETO v4`.

قبل قراءة الجدول، تذكّر أن ترويسة `JWT` (`Header`) قادمة من العميل وغير موثوقة قبل التحقق من التوقيع؛ وتحتوي حقولًا مثل `alg` (الخوارزمية)، و`kid` (معرّف المفتاح)، و`jku`/`x5u` (روابط جلب المفاتيح)، و`typ` (نوع الرمز)، و`crit` (الامتدادات الحرجة)، بينما تحمل الحمولة ادعاءات زمنية مثل `exp` (الانتهاء) و`nbf` (ليس قبل) و`iat` (وقت الإصدار):

| هجوم `JWT` | كيف يحدث الاستغلال؟ | الكشف في التدقيق | الدفاع الصارم في Rust (`token-primitives`) |
| --- | --- | --- | --- |
| **`alg: none`** | يغيّر المهاجم الترويسة إلى `{"alg":"none"}` ويحذف التوقيع، فتقبل المكتبة الرمز بلا تحقق | إرسال رمز بـ `alg: none` وتوقيع فارغ | تثبيت خوارزمية واحدة في `Validation::new(Algorithm::EdDSA)` أو `JwtHeaderPolicy`، وفي `HS256` التحقق بأولوية المصادقة (`MAC-First`) عبر `verify_jwt_hs256` |
| **خلط `RS256 → HS256`** | يغيّر المهاجم `alg` إلى `HS256` ويوقّع الرمز بالمفتاح **العام** كسرّ `HMAC` | استخراج `JWKS` العام وتوقيع رمز `HS256` به | فصل أنواع المفاتيح (`DecodingKey::from_rsa_pem` مع `Algorithm::RS256` فقط) ومنع خلط المتماثل وغير المتماثل |
| **حقن `jku` / `x5u`** | توجيه `jku` أو `x5u` نحو خادم المهاجم لجلب مفاتيح توقيع خبيثة | فحص قبول `jku`/`x5u` خارجي أو منفذ صفري | رفض `jku`/`x5u` والحقول المجهولة عبر `#[serde(deny_unknown_fields)]`، أو فرض قائمة مضيفين عبر `is_allowed_https_url_with_ports` |
| **حقن `kid`** | حقن `kid: "."` أو `../../dev/null` أو حقن SQL لاختيار مفتاح يتحكم به المهاجم | فحص قبول `kid == "."` أو رموز مسار/SQL | رفض `kid == "."` ورموز المسار/SQL والبحث عن `kid` حصرًا داخل `HashMap` محلية ثابتة |
| **تجاهل `crit` أو خلط `typ`** | حقن `crit: null` أو `crit: []` لتجاوز قيد أمني، أو تمرير `ID Token` مكان `Access Token` | إرسال `crit: []` أو `typ: "id_token"` نحو API | رفض `crit: null`/`[]` وأي `crit` غير مدعوم بفشل مغلق، ومقارنة `typ` دون حساسية لحالة الأحرف (`at+jwt`) |
| **الادعاءات الزمنية (`exp`/`nbf`/`iat`)** | إعادة رمز منتهٍ أو نافذة معكوسة `nbf >= exp` أو `iat` مستقبلي أو عمر مفرط | إرسال رمز بـ `nbf >= exp` أو `iat > now + 30s` | فرض `leeway <= 30s` (`DEFAULT_JWT_MAX_LEEWAY_SECS`) و`nbf < exp` و`iat < exp` وسقف عمر `3_600s` (`DEFAULT_JWT_MAX_TOKEN_AGE_SECS`) |
| **حقن `null` في `nbf`/`iat`** | تمرير `"nbf": null` أو `"iat": null` لتجاوز فحص الحقل الاختياري في محلّلات متساهلة | إرسال رمز يحوي `"nbf": null` وفحص قبوله | رفض `null` صراحةً عبر `deserialize_non_null_u64` لمنع تفريغ الادعاءات الزمنية |

---

## 6. ثغرات التسجيل وتسريب `OAuth/OIDC` وتخمين `OTP`

بعيدًا عن `JWT`، تتركّز أغلب حوادث الاستيلاء على الحسابات العملية في ثلاثة مسارات متكررة:

- **تجاوز التسجيل والتلاعب بالاستجابة (`Registration Bypass`):** إذا سمح التطبيق بتمرير حقول زائدة مثل `role: "admin"` أو اعتمد على حقل JSON في استجابة العميل (`{"mfa_required": true}`)، يعدّل المهاجم الطلب أو الاستجابة لفتح الحساب. **الدفاع:** قرار الجلسة يحدث حصرًا على الخادم، وترفض الحقول الزائدة عبر `#[serde(deny_unknown_fields)]`.
- **تسريب رموز `OAuth 2.0 / OIDC`:** مطابقة `redirect_uri` الجزئية (`starts_with`) تسمح بتسريب رمز التفويض إلى نطاق خبيث (`app.example.com.evil.com`). **الدفاع:** فرض **`Authorization Code + PKCE (S256)`** (إثبات حيازة رمز التحدّي)، ومطابقة حرفية تامة (`==`) لـ `redirect_uri` ضد قائمة مسجّلة، مع `state` عشوائي (`256-bit`) في `HttpOnly` Cookie وترويسة `Referrer-Policy: no-referrer`.
- **تخمين رموز `OTP` ومنع تسجيل الدخول (`Brute Force` & `Login Denial`):** رمز من 6 أرقام يُكسر خلال ثوانٍ بلا حدّ معدل لكل حساب وإبطال بعد 5 محاولات خاطئة. بالمقابل، القفل الدائم بلا مهلة يتيح للمهاجم شلّ حساب الضحية (`Login Denial`)؛ لذا نعتمد تأخيرًا أسيًا (`Exponential Backoff`) وقفلًا مؤقتًا قصيرًا.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق `Typestate` على حقل `mfa_verified: bool`؟** لأن `bool` يُفحص وقت التشغيل فقط ويسهل نسيانه في مسار جديد، بينما `Session<StepUp>` يجبر المترجم على التحقق من اكتمال `MFA` في كل نقطة استدعاء بصفر كلفة تشغيلية.
- **أين يتوقف `Typestate`؟** عند حدود الشبكة (`HTTP`): يجب أن يبني مستخرج `Axum` (`FromRequestParts`) النوع `Session<StepUp>` **حصرًا** بعد التحقق من الجلسة في المخزن الخادمي، مع إبقاء حقول الهيكل خاصة (`private`).

## خطأ شائع

- **الخطأ:** الاكتفاء بتقييد معدل المحاولات بناءً على عنوان `IP` فقط (أو ترويسة `X-Forwarded-For` القابلة للتزوير) لحماية `OTP`، أو ترك معرّف الجلسة كما هو بعد تسجيل الدخول دون تدوير.
- **التصحيح:** طبّق تقييد معدل مزدوجًا (**لكل حساب مستهدَف** يُبطل الرمز بعد 5 أخطاء + **لكل IP حقيقي موثوق** من الوكيل العكسي)، ودوّر معرّف الجلسة بـ `256-bit CSPRNG` عند كل انتقال امتياز مع إبطال الجلسات خادميًا عند تغيير كلمة المرور.

## توقّع النتيجة

ماذا يطبع الكود التالي عند فحص `redirect_uri` بمطابقة بادئة (`starts_with`) مقابل المطابقة الحرفية التامة (`==`)؟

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

سيطبع **`naive=true strict=false`**؛ لأن `starts_with` يقبل مسارًا إضافيًا خبيثًا أو اجتياز مسار (`/callback/../open-redirect`) ما يسرّب رمز `OAuth` للمهاجم. المطابقة الحرفية التامة ضد قائمة مسجّلة مسبقًا إلزامية في `RFC 6749`.
</details>

## تحدي

اكتب هيكل `OtpGuard` في Rust يفرض سياسة قفل صارمة ضد التخمين: يقبل رمز `OTP` صحيحًا بمقارنة ثابتة الزمن، يُبطل الرمز فورًا بعد أول نجاح (منع إعادة الاستخدام)، ويُقفل التحدّي نهائيًا بعد `3` محاولات فاشلة حتى لو أُدخل الرمز الصحيح في المحاولة الرابعة. أثبت السلوكين باستخدام `assert_eq!`.

<details><summary>الحل المقترح</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum VerifyResult { Accepted, Invalid, LockedOrConsumed }

struct OtpGuard { secret: [u8; 6], failed: u8, max_attempts: u8, consumed: bool }

impl OtpGuard {
    fn new(secret: [u8; 6], max_attempts: u8) -> Self {
        Self { secret, failed: 0, max_attempts, consumed: false }
    }
    fn verify(&mut self, cand: &[u8]) -> VerifyResult {
        if self.consumed || self.failed >= self.max_attempts {
            return VerifyResult::LockedOrConsumed;
        }
        let diff = self
            .secret
            .iter()
            .zip(cand)
            .fold(0u8, |d, (&a, &b)| d | std::hint::black_box(a ^ b));
        if self.secret.len() == cand.len() && std::hint::black_box(diff) == 0 {
            self.consumed = true;
            VerifyResult::Accepted
        } else {
            self.failed += 1;
            VerifyResult::Invalid
        }
    }
}

let mut g = OtpGuard::new(*b"930174", 3);
assert_eq!(g.verify(b"930174"), VerifyResult::Accepted);
assert_eq!(g.verify(b"930174"), VerifyResult::LockedOrConsumed);
let mut locked = OtpGuard::new(*b"930174", 3);
for _ in 0..3 { assert_eq!(locked.verify(b"000000"), VerifyResult::Invalid); }
assert_eq!(locked.verify(b"930174"), VerifyResult::LockedOrConsumed);
println!("OtpGuard verified");
// OtpGuard verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

بعد إتقان آلة حالة المصادقة وتطبيع الهوية ومصفوفة `JWT` أعلاه، يجمع هذا الملحق ضوابط الإنتاج لـ `SAML` ودورة حياة الجلسات وتدقيق `JWT` الزمني:

### 1. ثغرات `SAML → ATO` ومعرّف `Okta` المشترك (`Shared Okta App ID`)

- **تغليف توقيع XML (`XML Signature Wrapping — XSW`):** يوقّع `SAML` عنصر `<Assertion>` محدّدًا بـ `ID`؛ فيضيف المهاجم عنصر `<Assertion>` مزوّرًا ببريد الضحية ويبقي الموقّع في موضع آخر، فيتحقق المدقّق من الثاني ويقرأ التطبيق الأول! **الدفاع:** استخرج الهوية من العقدة الموقَّعة نفسها وارفض تعدد `<Assertion>`.
- **حقن التعليقات وإعادة الإرسال:** ارفض تعليقات XML داخل `NameID` (مثل `victim@corp.com<!---->evil.com`) وخزّن `AssertionID` في كاش موزع (`Redis`/`redb`) حتى `NotOnOrAfter` لمنع الإعادة.
- **عزل `IdP` متعدد المستأجرين (`Shared Okta App ID`):** اربط كل مستأجر بسجل `{ tenant_id, idp_entity_id, x509_cert_fingerprint, allowed_domains }` حتى لا ينتحل مدير في مستأجر آخر بريد `@tenant-a.com`.

### 2. دورة حياة الجلسة: الإنتروبيا والمهلات والإبطال الخادمي

- **التوليد بـ `CSPRNG`:** ولّد معرّفات الجلسة عبر `getrandom::fill` داخل `Zeroizing<[u8; 32]>` (`256` بت / `64` محرفًا سداسيًا) عند كل انتقال امتياز.
- **المهلات (`Idle` و`Absolute`) و`FutureDeadline`:** افرض مهلة خمول (`15–30` دقيقة للجلسات الحساسة) ومهلة مطلقة (`8–24` ساعة). في المخازن المحدودة (`ttl-store`) احسب المهلة عبر `FutureDeadline::after(now_unix, ttl_secs)` لرفض فيضان `u64::MAX`.
- **الإبطال الخادمي الفوري:** احذف الجلسة من المخزن (أو ارفع `session_version`) فور تسجيل الخروج أو تغيير كلمة المرور أو الاشتباه بالاختراق.

### 3. حدود `jsonwebtoken::Validation::new` الافتراضية

يثبّت `Validation::new(alg)` الخوارزمية ويفحص `exp` فقط (بمهلة `leeway = 60s`)، لكنه **لا يُلزم** `iat` أو `nbf` ولا يفحص `nbf < exp` أو سقف العمر. لذلك تفرض سياسة الإنتاج في [`src/auth/jwt.rs`](../examples/level-06-web-security/src/auth/jwt.rs) (المفوَّضة إلى `token-primitives`) فحص `leeway <= 30s` و`nbf < exp` و`iat < exp` وسقف عمر `3_600s` وتطبيع `typ` (`at+jwt`).

---

- اجعل مراحل المصادقة وترقية `MFA` **أنواعًا مختومة بـ `Typestate`** (`mod sealed` + `PhantomData<fn() -> Tier>`)، ودوّر معرّف الجلسة بـ `256-bit CSPRNG` عند كل انتقال (`OWASP ASVS V3.2.1`) دون طباعة أي سرّ خام في السجلات.
- ثبّت خوارزمية ومفاتيح `JWT` على الخادم، واربط `SAML IdP` بنطاق المستأجر وشهادته، وافرض `PKCE (S256)` والمطابقة الحرفية التامة لـ `redirect_uri`.
- طبّع معرّفات الهوية بـ `CanonicalSubjectId` لمنع `Pre-Hijacking`، واحمِ رموز `OTP` بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`) وقفل صارم لكل حساب وإبطال فوري بعد أول استخدام.

**المصادر:** [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)، [PortSwigger Authentication & JWT/OAuth Labs](https://portswigger.net/web-security/authentication)، [RFC 8725 — JWT Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/subtle`](https://docs.rs/subtle/) | **السابق:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) | **التالي:** [6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) | **الدليل:** [دليل المستوى](./README.md)
