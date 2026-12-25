# 6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)

المصادقة الآمنة ليست «فحص كلمة مرور» فحسب، بل هي **آلة حالة حتمية (Deterministic State Machine)** تثبت هوية الكيان عبر حدود الثقة (`JWT`، `SAML`، `OAuth/OIDC`، `MFA`، وتطبيع البريد الإلكتروني)؛ وأي ثغرة تسمح بتجاوز انتقال حالة واحد — مثل قبول `alg: none` في JWT أو تخطّي خطوة MFA أو خلط البريد الإلكتروني عند إعادة التسجيل — تفتح باب **الاستيلاء الكامل على الحساب (`Account Takeover / ATO`)**.

**خريطة الدرس:** نبدأ بثوابت تطبيع الهوية الموحَّدة ولماذا تفشل المقارنة الساذجة للنصوص، ثم نطبّق ذلك في المثال العملي عبر `CanonicalSubjectId` وخط أنابيب `Typestate` يمنع تخطّي `MFA` وقت الترجمة، ثم نفكّك الهجوم والكشف والدفاع لكل فئة: تجاوز التسجيل، ثغرات `JWT` و`SAML`/`Okta`، `Pre-Hijacking`، تسريب `OAuth/OIDC`، التخمين، وتثبيت الجلسة.

> **حدود الملكية المعمارية في الدورة:** يركّز هذا الدرس على **ثغرات المصادقة والهوية والاستيلاء على الحسابات (`OWASP`/`ATO`)** (`CanonicalSubjectId`، حارس `Typestate` لـ `MFA`، فحص ترويسات `JWT` ضد `alg: none` و`kid` و`jku`/`x5u`، وتقييد التخمين).

- **الدروس المكمِّلة في المصادقة الحديثة والهوية:** [الدرس 6.1ب: `WebAuthn` و`Argon2id` ومزالق `MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) (`Passkeys`، `HIBP`، `Password Spraying`، `RFC 8628`) و[الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](01c-account-recovery-and-enterprise-identity.md) (الروابط السحرية، `M2M`، `DPoP`/`mTLS`/`SCIM`).
- **بناء الوسطاء والبدائيات السلكية:** وسطاء `Axum`/`Tower` و`OIDC` في [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)، ومفاتيح API في [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)، والبنية السلكية لـ `JWS`/`JWE`/`PAE`/`PASETO v4`/`PKCE S256` في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
- **الحزمة المرجعية:** راجع [`src/auth/jwt.rs`](../examples/level-06-web-security/src/auth/jwt.rs) و[`src/auth/email.rs`](../examples/level-06-web-security/src/auth/email.rs) و[`src/auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs) في [`level-06-web-security`](../examples/level-06-web-security/) (مع [`token-primitives`](../examples/token-primitives/) و[`authority-primitives`](../examples/authority-primitives/)).
- **مختبر البداية (`Starter Lab`):** طبّق التمارين 1–3 (`constant_time_eq`، `CanonicalEmail`، `AuthSession<State>`) في [`src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## لماذا تفشل المقارنة الساذجة لمعرّفات الهوية؟ (`CanonicalSubjectId`)

قبل كتابة أي تحقق للهوية، افهم قاعدتين تمنعان خلط الهويات وثغرات **`Pre-Hijacking`** في أنظمة `OIDC`/`SAML`:

- **رفض `Unicode` الخفي وأحرف التحكم قبل المطابقة:** تمرير `\u{200B}` (مسافة بعرض صفر) أو `\r\n` أو مسافات داخلية يخلق تباينًا بين ما يراه مزوّد الهوية وما تخزّنه قاعدة البيانات؛ لذلك نفرض `is_ascii()` ونرفض `is_ascii_control()` و`is_ascii_whitespace()`.
- **مفتاح مركّب `issuer#subject` (`OIDC Core §5.7`):** معرّف `sub` وحده غير فريد عالميًا وقد يتكرر بين مزوّدَين؛ لذلك ندمجه مع `issuer` بعد توحيد `issuer` إلى أحرف صغيرة بينما يبقى `subject` **حساسًا لحالة الأحرف**.

### 1) فصل `issuer#subject` ورفض المحارف الخفية

نبدأ بالخطوة الأولى: قصّ الفراغات الطرفية، رفض أي محرف غير `ASCII` أو محرف تحكم/مسافة داخلية، ثم فصل `issuer` عن `subject` عند الرمز `#`:

```rust
fn split_subject(raw: &str) -> Result<(String, &str), &'static str> {
    let s = raw.trim();
    if !s.is_ascii() || s.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err("invalid chars");
    }
    let (iss, sub) = s.split_once('#').ok_or("missing #")?;
    Ok((iss.trim_end_matches('/').to_ascii_lowercase(), sub))
}

let pair = split_subject(" IdP.Example/#Usr_1 ").unwrap();
assert_eq!(pair, ("idp.example".into(), "Usr_1"));
assert!(split_subject("idp.example#usr\u{200B}1").is_err());
println!("split_subject => {}#{}", pair.0, pair.1);
// split_subject => idp.example#Usr_1
```

### 2) تغليف الهوية في `CanonicalSubjectId` بحدود طول وصلاحية صارمة

لماذا لا نكتفي بـ `split_subject`؟ لأن مهاجمًا قد يمرر `issuer` يحتوي اجتياز مسار (`..`) أو يتجاوز 128 بايتًا، أو يمرر `subject` فيه فاصل `#` ثانٍ أو `/` أو يتجاوز 192 بايتًا. لذلك نُغلّف التحقق داخل **`CanonicalSubjectId`** بحيث لا يوجد معرّف صالح في البرنامج إلا بعد اجتياز هذه الحدود:

```rust
#[derive(Debug, PartialEq, Eq)]
struct CanonicalSubjectId { composite: String }

impl CanonicalSubjectId {
    fn parse(raw: &str) -> Result<Self, &'static str> {
        let s = raw.trim();
        if s.is_empty() || !s.is_ascii() || s.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
            return Err("invalid chars");
        }
        let (iss, sub) = s.split_once('#').ok_or("missing #")?;
        let iss = iss.trim_end_matches('/').to_ascii_lowercase();
        let ok_iss = (1..=128).contains(&iss.len())
            && !iss.contains("..")
            && iss
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':'));
        let ok_sub = (1..=192).contains(&sub.len()) && sub.bytes().all(|b| b.is_ascii_graphic() && b != b'#' && b != b'/');
        if !ok_iss || !ok_sub { return Err("malformed issuer or subject"); }
        Ok(Self { composite: format!("{iss}#{sub}") })
    }
}

let id = CanonicalSubjectId::parse("  IdP.Corp.Example/#usr_9A2f-41  ").unwrap();
assert_eq!(id.composite, "idp.corp.example#usr_9A2f-41");
assert!(CanonicalSubjectId::parse("idp..corp.example#usr1").is_err());
assert!(CanonicalSubjectId::parse("idp.corp.example#a#b").is_err());
println!("CanonicalSubjectId verified: {}", id.composite);
// CanonicalSubjectId verified: idp.corp.example#usr_9A2f-41
```

## مثال عملي

في التطبيقات التقليدية، تُخزَّن حالة `MFA` في حقل منطقي مثل `mfa_passed: bool` داخل الجلسة؛ وإذا نسي مطوّر فحص هذا الحقل في مسار API جديد، يكفي إرسال طلب مباشر لذلك المسار لتجاوز `MFA` بالكامل. بدل ذلك، نفصل مراحل الجلسة إلى ثلاثة أنواع مستقلة (`Typestate`):

```text
  ElevatedSession::start(token) -> Result<..., Err>   (rejects empty/whitespace token)
         |
         v
  [ElevatedSession<GuestTier>]
         |  pass_primary(self, secret, verifier)      (Move + rotate token #1 -> ASVS V3.2.1)
         v
  [ElevatedSession<PrimaryTier>]  --X-->  rotate_signing_key(&ElevatedSession<StepUpTier>)
         |                                ^ Compile Error E0308 (MFA bypass impossible)
         |  elevate(self, code, verifier)             (Move + rotate token #2 -> independent ID)
         v
  [ElevatedSession<StepUpTier>]   ----->  rotate_signing_key(&ElevatedSession<StepUpTier>)  [OK]
```

قبل رؤية الكود، افهم خمس لبنات معيارية في Rust تصنع هذا الحاجز بصفر كلفة تشغيلية إضافية على الحالات:

| التركيب في Rust | الدور الأمني المباشر | لماذا يفشل البديل الساذج؟ |
| --- | --- | --- |
| `SessionId` / `NonEmptySecret` | نوعان جديدان متحققان يرفضان القيم الفارغة أو المسافات عند البناء (`Result`) مع حجب `Debug` | بانٍ غير قابل للفشل يقبل `""` بصمت فيُنشئ مدقّقًا يطابق سرًّا فارغًا أو جلسة بلا معرّف |
| `mod sealed { pub trait Sealed {} }` | يختم `TrustTier` داخل الوحدة فلا يمكن لشيفرة خارجية تعريف مستوى ثقة مزوّر | بلا وحدة خاصة، يمكن لأي وحدة خارجية تزوير `FakeStepUp` وتجاوز `MFA` |
| `pub struct StepUpTier(());` | علامة حالة بحجم `0` بايت بحقل خاص `()` يمنع إنشاءها خارج الوحدة | كتابة `pub struct StepUpTier;` تسمح لأي مستدعٍ ببناء القيمة مباشرةً |
| `PhantomData<fn() -> Tier>` | يربط `ElevatedSession<Tier>` بالحالة دون امتلاك قيمة من `Tier` | `PhantomData<Tier>` يزعم ملكية `Tier` وقد يورّث قيود `Drop` و`Send`/`Sync` بلا داعٍ |
| `ct_eq` + `std::hint::black_box` | مقارنة ثابتة الزمن تمنع الخروج المبكر وتسريب البادئة المطابقة بالتوقيت | مقارنة `==` العادية تتوقف عند أول بايت مختلف وتفتح قناة توقيت جانبية |

### 1) مقارنة ثابتة الزمن (`ct_eq`) للأسرار ورموز التحقق

تبدأ الحماية من المقارنة نفسها: نقارن كل البايتات بعملية `XOR` تراكمية (`diff |= x ^ y`) مع `std::hint::black_box` لمنع التوقف المبكر (وفي الإنتاج نستبدلها بحزمة `subtle::ConstantTimeEq`):

```rust
// مقارنة تعليمية ثابتة الزمن لوسم التحقق — في الإنتاج استخدم `subtle::ConstantTimeEq`
fn ct_eq_tag(expected: &[u8], provided: &[u8]) -> bool {
    if expected.len() != provided.len() { return false; }
    let acc = expected.iter().zip(provided).fold(0u8, |d, (&e, &p)| d | std::hint::black_box(e ^ p));
    std::hint::black_box(acc) == 0
}

let (good, bad) = (b"otp-930174", b"otp-930175");
assert!(ct_eq_tag(good, good) && !ct_eq_tag(good, bad));
println!("constant-time tag check => ok={} bad={}", ct_eq_tag(good, good), ct_eq_tag(good, bad));
// constant-time tag check => ok=true bad=false
```

### 2) تغليف الأسرار ومعرّفات الجلسة غير الفارغة وختم مستويات الثقة

تبدأ السلامة قبل أول طلب مصادقة؛ لو قَبِل باني الجلسة أو مدقّق كلمة المرور سلسلة خامًا دون فحص (`fn new(s: &str) -> Self`)، فإن متغيّر بيئة مفقودًا (`""`) أو ملف تعريف ارتباط فارغًا (`"   "`) سيُنشئ كائنًا حيًّا يعمل بصمت ويسمح بقبول أسرار فارغة.

لذلك نبدأ بتغليف معرّف الجلسة داخل نوع جديد **`SessionToken`** بحقل خاص وبانٍ قابل للفشل يرفض القيم الفارغة أو المكوَّنة من مسافات فقط (`trim().is_empty()`)، ويحجب القيمة دائمًا في `Debug` (مع `SecretString` و`ZeroizeOnDrop` في الإنتاج داخل `src/auth/session.rs`):

```rust
use std::fmt;

struct SessionToken(String);

impl SessionToken {
    fn new(raw: &str) -> Result<Self, &'static str> {
        if raw.trim().is_empty() { return Err("empty session id"); }
        Ok(Self(raw.to_string()))
    }
    fn as_str(&self) -> &str { &self.0 }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

assert!(SessionToken::new("").is_err() && SessionToken::new("   ").is_err());
let tok = SessionToken::new("sess-42").unwrap();
assert_eq!(format!("{tok:?}"), "[REDACTED]");
println!("session token ready: {}", tok.as_str());
// session token ready: sess-42
```

بعد تحصين المعرّف نفسه، نختم مستويات الثقة الثلاثة (`GuestTier`، `PrimaryTier`، `StepUpTier`) داخل وحدة مغلقة `mod step_up` بسمة `sealed::Sealed` خاصة و`PhantomData<fn() -> Tier>` وحجم صفري (`0` بايت)، فلا تستطيع أي شيفرة خارجية تزوير مستوى ثقة أو تمرير معرّف فارغ:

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

    pub struct ElevatedSession<Tier: TrustTier> {
        token: String,
        _tier: PhantomData<fn() -> Tier>,
    }
    impl ElevatedSession<GuestTier> {
        pub fn start(tok: &str) -> Result<Self, &'static str> {
            if tok.trim().is_empty() { return Err("empty session id"); }
            Ok(Self { token: tok.into(), _tier: PhantomData })
        }
    }
    impl<Tier: TrustTier> ElevatedSession<Tier> {
        pub fn token(&self) -> &str { &self.token }
    }
}

let guest = step_up::ElevatedSession::start("sess-42").unwrap();
assert_eq!(
    (size_of::<step_up::GuestTier>(), size_of::<step_up::PrimaryTier>(), size_of::<step_up::StepUpTier>()),
    (0, 0, 0),
);
println!("sealed guest tier ready: {}", guest.token());
// sealed guest tier ready: sess-42
```

### 3) الترقية باستهلاك `self` بالقيمة والتدوير المزدوج ضد تثبيت الجلسة (`OWASP ASVS V3.2.1`)

تخيّل مهاجمًا زرع ملف تعريف ارتباط مسبقًا (`sess-42`) في متصفح الضحية قبل تسجيل الدخول؛ إذا أجّل الخادم تدوير معرّف الجلسة حتى انتهاء `MFA` وأبقى `sess-42` كما هو بعد اجتياز كلمة المرور (`Guest -> Primary`)، يصبح المهاجم مالكًا لجلسة **مصادَقة جزئيًا** (`Partial-Auth Session Fixation`)!

عندها يستطيع المهاجم استغلال نافذة ما بين الخطوتين لمحاولة تخمين رموز `MFA` أو إرسال طلبات `Push` متكررة أو الوصول لأي نقطة نهاية تكتفي بكلمة المرور.

لذلك ينصّ معيار **`OWASP ASVS V3.2.1`** على قاعدة صارمة: **تدوير معرّف الجلسة عند كل انتقال امتياز دون استثناء** — أي في `verify_password` **و** في `verify_mfa` على حدٍّ سواء — مع استهلاك الجلسة الأضعف بالقيمة (`self`) حتى يستحيل إعادة استخدامها.

في الإنتاج (`src/auth/session.rs`) تستدعي الدالتان دالة مشتركة `rotate_session_id()` تملأ مخزن `Zeroizing<[u8; 32]>` من مولّد النظام التشفيري (`getrandom::fill`) وتُرمّزه إلى `64` محرفًا سداسيًا صغيرًا؛ وهنا نوضّح أولًا مولّد تدوير مستقل باستخدام `std` فقط يضمن معرّفًا فريدًا عند كل استدعاء:

```rust
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

fn rotate_token() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut h = RandomState::new().build_hasher();
    h.write_u64(n);
    format!("{:016x}-{n:04x}", h.finish())
}

let (t1, t2) = (rotate_token(), rotate_token());
assert_ne!(t1, t2);
println!("distinct rotated tokens generated: {}", t1 != t2);
// distinct rotated tokens generated: true
```

والآن نمرّر دالة التدوير إلى آلة الحالة المختومة `Session<T: Tier>` التي تستهلك `self` بالقيمة في كلّ من `pass_primary` و`elevate`، فينتج عن الانتقالين ثلاثة معرّفات جلسة متمايزة بالكامل:

```rust
mod auth_flow {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait Tier: sealed::Sealed {}

    pub struct Guest(());
    pub struct Primary(());
    pub struct StepUp(());
    impl sealed::Sealed for Guest {}
    impl sealed::Sealed for Primary {}
    impl sealed::Sealed for StepUp {}
    impl Tier for Guest {}
    impl Tier for Primary {}
    impl Tier for StepUp {}

    pub struct Session<T: Tier> { token: String, _tier: PhantomData<fn() -> T> }
    impl Session<Guest> {
        pub fn start(tok: &str) -> Result<Self, &'static str> {
            if tok.trim().is_empty() { return Err("empty session id"); }
            Ok(Self { token: tok.into(), _tier: PhantomData })
        }
        pub fn pass_primary(self, ok: bool, rotate: impl FnOnce() -> String) -> Result<Session<Primary>, &'static str> {
            if !ok { return Err("bad primary"); }
            Ok(Session { token: rotate(), _tier: PhantomData })
        }
    }
    impl Session<Primary> {
        pub fn elevate(self, ok: bool, rotate: impl FnOnce() -> String) -> Result<Session<StepUp>, &'static str> {
            if !ok { return Err("bad mfa"); }
            Ok(Session { token: rotate(), _tier: PhantomData })
        }
    }
    impl<T: Tier> Session<T> { pub fn token(&self) -> &str { &self.token } }
}

let initial = "sess-42";
let primary = auth_flow::Session::start(initial).unwrap().pass_primary(true, || "sess-primary-9a".into()).unwrap();
let primary_tok = primary.token().to_string();
let step_up = primary.elevate(true, || "sess-stepup-f3".into()).unwrap();
assert_ne!(primary_tok, initial);
assert_ne!(step_up.token(), initial);
assert_ne!(step_up.token(), primary_tok);
println!("dual rotation enforced: 3 distinct session IDs");
// dual rotation enforced: 3 distinct session IDs
```

## حجب الأسرار في السجلات عبر `Redacted<T>` (`Debug` و`Display`)

لأن `#[derive(Debug)]` يسرّب مفاتيح API وكلمات المرور تلقائيًا إلى سجلات `tracing` ورسائل `panic!`، نُغلّف كل سرّ داخل هيكل **`Redacted<T>`** يطبّق `fmt::Debug` و`fmt::Display` يدويًا لإخراج `"[REDACTED]"` دائمًا، ولا ينكشف السرّ إلا عبر دالة صريحة واحدة (`reveal(&self) -> &T`) يسهل رصدها في التدقيق الأمني.

وفي حارسات الإنتاج (مثل محدّد المحاولات وسجلّ الجلسات المعمّاة) نقرن حجب `Debug` بسمة **`ZeroizeOnDrop`** لمسح المفاتيح المعمّاة وبيانات التتبع من الذاكرة تلقائيًا فور الإسقاط:

```rust
use std::fmt;

struct Redacted<T>(T);
impl<T> Redacted<T> {
    fn wrap(val: T) -> Self { Self(val) }
    fn reveal(&self) -> &T { &self.0 }
}
impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("[REDACTED]") }
}
impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("[REDACTED]") }
}

let tok = Redacted::wrap("sk_live_secret_token");
assert_eq!(format!("{tok:?}"), "[REDACTED]");
assert_eq!(format!("{tok}"), "[REDACTED]");
assert_eq!(*tok.reveal(), "sk_live_secret_token");
println!("logged token={tok}");
// logged token=[REDACTED]
```

### التحقق ثابت الزمن لرموز `OTP` (إنتاج)

في شيفرة الإنتاج، لا نعتمد على المقارنة النصية العادية أو حلقة يدوية قد يختصرها المترجم؛ بل نستخدم سمة **`subtle::ConstantTimeEq`** لمقارنة رمز التحقق (`OTP`) أو أي سرّ قصير بزمن ثابت يمنع تسريب أي بايت عبر التوقيت:

```rust,ignore
// [خارجي: يتطلب subtle = "2"]
use subtle::ConstantTimeEq;

fn verify_otp_ct(expected: &[u8], provided: &[u8]) -> bool {
    expected.len() == provided.len() && bool::from(expected.ct_eq(provided))
}
```

### التحقق الصارم من `JWT` (`Validation::new` مقابل الفحوصات الصريحة)

يخلط كثيرون بين ما يفرضه **`jsonwebtoken::Validation::new(alg)`** افتراضيًا وبين سياسة الإنتاج الكاملة. افتراضيًا، يثبّت `Validation::new` الخوارزمية المصرّح بها ويفحص `exp` فقط (بمهلة انحراف افتراضية `leeway = 60` ثانية)، لكنه **لا يُلزم** حضور `iat` أو `nbf` ولا يفحص `nbf < exp` أو `iat < exp` أو سقف عمر الرمز.

لذلك تفرض سياسة الإنتاج في [`src/auth/jwt.rs`](../examples/level-06-web-security/src/auth/jwt.rs) (المفوَّضة إلى `token-primitives`) فحوصات صريحة إضافية فوق تثبيت الخوارزمية: تطبيع `header.typ` دون حساسية لحالة الأحرف (`at+jwt`)، وإلزام `iat: u64`، وضبط `leeway <= 30`.

كما تتحقق من `nbf < exp` و`iat < exp` وسقف عمر `3_600` ثانية؛ راجع [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) و[الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md) للتفاصيل الكاملة.

**توقّع الخطأ القريب:** عند تمرير `&Session<Primary>` (قبل إتمام `MFA`) إلى دالة حساسة تشترط `&Session<StepUp>`، في أي مرحلة يُرفَض الخطأ؟

### خطأ قريب (Near-Miss): تمرير جلسة قبل إتمام `MFA` إلى مسار حساس

لأن المسار الحساس يشترط `&ElevatedSession<StepUp>`، فإن تمرير جلسة لم تتجاوز بعد طبقة `Primary` يُوقَف وقت الترجمة مباشرةً:

```rust
use std::marker::PhantomData;

struct Primary;
struct StepUp;
struct ElevatedSession<Tier> { _tier: PhantomData<fn() -> Tier> }

fn perform_privileged_action(_session: &ElevatedSession<StepUp>) {}

let step1: ElevatedSession<Primary> = ElevatedSession { _tier: PhantomData };
// ❌ محاولة تخطّي خطوة MFA وتمرير جلسة Primary مباشرة للعملية الحساسة
perform_privileged_action(&step1); // E0308: expected `&ElevatedSession<StepUp>`, found `&ElevatedSession<Primary>`
```

**لماذا يفشل؟** المترجم يرفض الكود بـ `E0308` قبل تشغيل الخادم أصلًا؛ في التطبيقات التي تخزّن حالة `mfa_passed: bool` داخل الجلسة أو تعتمد على التوجيه التسلسلي في الواجهة الأمامية، يكفي إرسال طلب مباشر إلى نقطة النهاية النهائية لتجاوز `MFA` بالكامل!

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
- **بيانات الدخول الافتراضية والأسرار الفارغة:** غلّف الأسرار ومعرّفات الجلسة بأنواع غير فارغة (`NonEmptySecret` و`SessionId` مع `ZeroizeOnDrop`) ترفض `""` وتفشل صراحةً (`Fail-Closed`) عند البناء.
- **تثبيت الجلسة (`Session Fixation — OWASP ASVS V3.2.1`):** دوّر معرّف الجلسة بـ `256-bit OS CSPRNG` (`getrandom::fill` + `Zeroizing<[u8; 32]>`) عند **كل** انتقال امتياز: `verify_password` ثم `verify_mfa` وتغيير كلمة المرور.
- **دورة حياة الجلسة (الإنتروبيا، المهلات، والإبطال الخادمي):**
  - ولّد معرّفات الجلسة عبر `CSPRNG` (`OsRng`) بإنتروبيا لا تقل عن **128 بت** (ويُفضَّل **256 بت** / 32 بايت)، وافرض **مهلة خمول (`Idle Timeout`)** (مثل 15–30 دقيقة للجلسات الحساسة) مع **مهلة مطلقة (`Absolute Timeout`)** (مثل 8–24 ساعة بغض النظر عن النشاط). وفي مخازن الذاكرة المحدودة (`ttl-store`) نعتمد حساب المهلة المفحوص **`FutureDeadline::after(now_unix, ttl_secs)`** مع فحص مسبار واحد في `entry_live` لرفض فيضان `u64::MAX` ومنع إدراج جلسات منتهية الصلاحية أو إخلاء جلسات حيّة.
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

اكتب هيكل `OtpGuard` في Rust يفرض سياسة قفل صارمة ضد التخمين (`Brute Force`): يقبل رمز OTP صحيحًا بمقارنة ثابتة الزمن (`ct_eq`)، يُبطل الرمز فورًا بعد أول نجاح (منع إعادة الاستخدام)، ويُقفل التحدّي نهائيًا بعد `3` محاولات فاشلة حتى لو أُدخل الرمز الصحيح في المحاولة الرابعة. أثبت السلوكين باستخدام `assert_eq!`.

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
        if self.consumed || self.failed >= self.max_attempts { return VerifyResult::LockedOrConsumed; }
        let diff = self.secret.iter().zip(cand).fold(0u8, |d, (&a, &b)| d | std::hint::black_box(a ^ b));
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

- اجعل خطوات المصادقة وترقية `MFA` **أنواعًا منفصلة بـ `Typestate` مختوم (`mod sealed` + `PhantomData<fn() -> State>`)**، وغلّف الأسرار ومعرّفات الجلسة بأنواع غير فارغة (`NonEmptySecret` / `SessionId`)، ودوّر معرّف الجلسة بـ `256-bit CSPRNG` عند **كل** انتقال (`verify_password` و`verify_mfa`) وفق `OWASP ASVS V3.2.1`.
- في `JWT` و`SAML` و`OAuth/OIDC`: ثبّت الخوارزمية والمفاتيح على الخادم، اربط `IdP` بنطاق المستأجر وبصمة شهادته، تحقّق من التوقيع على العقدة المستخرَجة نفسها، وافرض **PKCE (`S256`)** ومطابقة `redirect_uri` حرفيًا.
- طبّع معرّفات الهوية عبر نوع مغلَّف مثل `CanonicalSubjectId` (مع تطبيع البريد الصارم عند التسجيل المحلي) قبل أي عملية هوية لمنع **Pre-Hijacking** وخلط المزوّدين، واحمِ رموز `OTP` بمقارنة ثابتة الزمن وقفل صارم لكل حساب وإبطال فوري بعد أول استخدام.

**المصادر:** [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)، [PortSwigger Authentication & JWT/OAuth Labs](https://portswigger.net/web-security/authentication)، [RFC 8725 — JWT Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/subtle`](https://docs.rs/subtle/) | **السابق:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) | **التالي:** [6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) | **الدليل:** [دليل المستوى](./README.md)
