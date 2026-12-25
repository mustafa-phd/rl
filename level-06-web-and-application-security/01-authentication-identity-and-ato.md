# 6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)

المصادقة الآمنة ليست مجرّد مقارنة لكلمة مرور، بل **آلة حالة حتمية (`Deterministic State Machine`)** تثبت هوية المستخدم عبر حدود الثقة. أي ثغرة تسمح بتجاوز خطوة واحدة — مثل قبول توقيع فارغ في **`JWT` (`JSON Web Token`)** أو تخطّي **المصادقة متعددة العوامل (`MFA` — Multi-Factor Authentication)** أو خلط الهويات — تفتح باب **الاستيلاء الكامل على الحساب (`ATO` — Account Takeover)**.

**خريطة الدرس:** هجوم تجاوز `MFA` عمليًا على خادم `Axum` وإغلاقه ← تطبيع الهوية (`CanonicalSubjectId`) ← المقارنة ثابتة الزمن (`ct_eq`) ← حجب الأسرار (`Redacted<T>`) ← فهم الوحدات المختومة (`mod sealed`) وآلة حالة `Typestate` لـ `MFA` بمدقّقات مختومة ← مصفوفة هجمات `JWT` القياسية ← ثغرات التسجيل و`OAuth/OIDC` وتخمين `OTP` ← ملحق التحصين المتقدّم للإنتاج.

- **الدروس المرتبطة:** [الدرس 6.1ب: `WebAuthn` و`Argon2id` ومزالق `MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) و[الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](01c-account-recovery-and-enterprise-identity.md).
- **حدود الملكية (`6.1`):** يمتلك هذا الدرس **هجمات الاستيلاء على الحسابات (`ATO`)** ومصفوفة هجمات `JWT`/`SAML`/`OAuth`/`MFA`.
- **التكامل مع المستويات الأخرى:** تدفقات الويب (`OAuth2`/`OIDC`/`Axum`) في [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) ومفاتيح API في [5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)، والتشفير السلكي وتأطير `PAE` في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
- **الحزمة المرجعية والمختبر:** راجع [`src/auth/jwt.rs`](../examples/level-06-web-security/src/auth/jwt.rs) و[`src/auth/email.rs`](../examples/level-06-web-security/src/auth/email.rs) و[`src/auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs) في [`level-06-web-security`](../examples/level-06-web-security/)، وطبّق تمارين البداية (`constant_time_eq`، `CanonicalEmail`، `AuthSession<State>`) في [`src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs).

## 0. الهجوم أولًا: تجاوز `MFA` عمليًا ثم إغلاقه في `Axum`

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

تخيّل خادم **`Axum`** يحمي المسار الحساس `GET /admin/keys` بترويسة `x-session`. المطوّر اكتفى بفحص وجود أي جلسة تبدأ بـ `primary-` أو `stepup-` ونسي اشتراط إتمام **`MFA`** قبل تدوير مفاتيح التوقيع:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};

async fn rotate_keys(headers: HeaderMap) -> Result<&'static str, StatusCode> {
    let token = headers.get("x-session").and_then(|v| v.to_str().ok()).unwrap_or("");
    if token.starts_with("primary-") || token.starts_with("stepup-") {
        return Ok("signing key rotated"); // ثغرة: يقبل جلسة بلا MFA!
    }
    Err(StatusCode::UNAUTHORIZED)
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/admin/keys", get(rotate_keys));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 2 — الاستغلال الفعلي (`curl`)

يمتلك مهاجم جلسة أولية مسروقة `primary-4c1b` (اجتازت كلمة المرور فقط ولم تجتز `MFA`). يرسل الطلب التالي فيستجيب الخادم المصاب بـ `200 OK` ويُدوّر المفاتيح:

```bash
curl -i -H "x-session: primary-4c1b" http://127.0.0.1:3000/admin/keys
# HTTP/1.1 200 OK
# signing key rotated
```

### الخطوة 3 — لماذا نجح الهجوم وكيف نغلقه معماريًا؟

نجح الهجوم لأن الخادم عامل «الجلسة الأولية» و«الجلسة المرقّاة بـ `MFA`» كحالة واحدة. الإصلاح الصارم على حدود **`HTTP`** يفصل بين ثلاث حالات متمايزة: جلسة مكتملة `MFA` (`200 OK`)، وجلسة أولية ناقصة (`403 Forbidden`)، وطلب بلا جلسة صالحة (`401 Unauthorized`):

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{
    Router,
    http::{HeaderMap, StatusCode},
    routing::get,
};

async fn rotate_keys(headers: HeaderMap) -> Result<&'static str, StatusCode> {
    match headers.get("x-session").and_then(|v| v.to_str().ok()) {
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

### الخطوة 4 — إثبات الصدّ بالطلب نفسه (`curl`)

نعيد إرسال **نفس** طلب الاستغلال السابق تمامًا ضد الخادم المُصلَح، فنرى رفضه فورًا بـ `403 Forbidden`، ولا ينجح المسار إلا بجلسة `stepup-9f2a`:

```bash
# نفس الهجوم السابق (جلسة أولية بلا MFA) -> مرفوض الآن!
curl -i -H "x-session: primary-4c1b" http://127.0.0.1:3000/admin/keys
# HTTP/1.1 403 Forbidden

# الجلسة المرقّاة بـ MFA وحدها تنجح:
curl -i -H "x-session: stepup-9f2a" http://127.0.0.1:3000/admin/keys
# HTTP/1.1 200 OK
# signing key rotated
```

رأينا أثر الثغرة وإغلاقها على حدود الشبكة. الآن لنبنِ الدفاعات الجذرية داخل Rust خطوةً بخطوة بحيث تصبح أخطاء المصادقة مستحيلة وقت الترجمة.

---

## 1. تطبيع معرّفات الهوية (`CanonicalSubjectId`) ضد `Pre-Hijacking`

عندما يعتمد التطبيق على مزوّد هوية خارجي مثل **`OIDC` (`OpenID Connect`)** أو **`SAML` (`Security Assertion Markup Language`)**، تقع ثغرتان شائعتان إذا قارن الخادم النصوص كما هي:

- **المحارف الخفية وأحرف التحكم (`Unicode`):** إدراج مسافة بعرض صفر (`\u{200B}`) أو محارف تحكم (`\r\n`) يخلق تباينًا بين ما يراه مزوّد الهوية وما تخزّنه قاعدة البيانات، ما يفتح ثغرة **الاستيلاء المسبق (`Pre-Hijacking`)**.
- **غياب المفتاح المركّب `issuer#subject`:** وفق **`OIDC Core §5.7`**، معرّف المستخدم (`sub`) ليس فريدًا عالميًا وقد يتكرر بين مزوّدَين مختلفين؛ لذلك ندمجه مع `issuer` (المُصدِر) بعد توحيد `issuer` إلى أحرف صغيرة مع إبقاء `subject` حساسًا لحالة الأحرف.

**التشبيه:** تخيّل جواز سفر دولي: رقم الجواز وحده لا يكفي للتمييز لأن دولتين قد تصدران الرقم نفسه؛ لذلك ندمج «رمز الدولة (المُصدِر) + رقم الجواز (الموضوع)» مع رفض أي حبر خفي أو مسافات وهمية. **حدّ التشبيه:** هنا لا نعتمد على ثقة بصرية بل نفحص كل بايت رقميًا قبل قبول المعرّف.

الخطوة الأولى هي رفض المحارف غير القياسية (`ASCII` أو التحكم أو المسافات الخفية) وتقسيم النص عند `#` وتوحيد حالة المُصدِر فقط:

```rust
fn split_canonical_identity(raw: &str) -> Result<(String, String), &'static str> {
    let trimmed = raw.trim();
    let has_bad = |byte: u8| byte.is_ascii_control() || byte.is_ascii_whitespace();
    if trimmed.is_empty() || !trimmed.is_ascii() || trimmed.bytes().any(has_bad) {
        return Err("invalid chars");
    }
    let (raw_issuer, subject) = trimmed.split_once('#').ok_or("missing #")?;
    let issuer = raw_issuer.trim_end_matches('/').to_ascii_lowercase();
    Ok((issuer, subject.to_string()))
}
let (issuer, subject) = split_canonical_identity("  IdP.Corp.Example/#usr_9A2f  ").unwrap();
assert_eq!((issuer.as_str(), subject.as_str()), ("idp.corp.example", "usr_9A2f"));
assert!(split_canonical_identity("idp.example#usr\u{200B}1").is_err());
```

**تتبّع السطور:** نزيل المسافات الطرفية بـ `trim()`، ثم نرفض أي محرف غير `ASCII` (مثل `\u{200B}`) أو حرف تحكم، ثم نقسم عند `#` ونحوّل `issuer` وحده إلى أحرف صغيرة مع إبقاء `subject` حساسًا لحالة الأحرف.

الخطوة الثانية هي فرض حدود الطول (`1..=128` للمُصدِر و`1..=192` للموضوع) ورفض `..` داخل المُصدِر وتغليف النتيجة في هيكل **`CanonicalSubjectId`**:

```rust
struct CanonicalSubjectId {
    composite: String,
}
impl CanonicalSubjectId {
    fn from_parts(issuer: &str, subject: &str) -> Result<Self, &'static str> {
        let valid_issuer = (1..=128).contains(&issuer.len())
            && !issuer.contains("..")
            && issuer.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':')
            });
        let valid_subject = (1..=192).contains(&subject.len())
            && subject.bytes().all(|b| b.is_ascii_graphic() && b != b'#' && b != b'/');
        if !valid_issuer || !valid_subject {
            return Err("malformed issuer or subject");
        }
        Ok(Self { composite: format!("{issuer}#{subject}") })
    }
}
let subject_id = CanonicalSubjectId::from_parts("idp.corp.example", "usr_9A2f-41").unwrap();
assert!(CanonicalSubjectId::from_parts("idp..corp.example", "usr1").is_err());
println!("CanonicalSubjectId verified: {}", subject_id.composite);
// CanonicalSubjectId verified: idp.corp.example#usr_9A2f-41
```

**تتبّع السطور:** تمنع دالة `from_parts` تسلسل `..` في المُصدِر وتقصر محارف الموضوع على محارف `ASCII` المرئية دون `#` أو `/`، فلا يخرج `CanonicalSubjectId` إلا بصيغة موثّقة واحدة.

بعد أن ضمنا سلامة معرّف الهوية، ننتقل إلى مقارنة الأسرار ورموز التحقق دون تسريب معلومات عبر زمن التنفيذ.

---

## 2. المقارنة ثابتة الزمن (`Constant-Time`) لرموز التحقق

المقارنة العادية (`==`) تتوقف فور العثور على أول بايت مختلف. هذا التوقف المبكر يفتح **قناة توقيت جانبية (`Timing Side-Channel`)** تسمح لمهاجم يقيس زمن الاستجابة بتخمين رمز تحقق لمرة واحدة (**`OTP` — One-Time Password**) أو وسم مصادقة بايتًا بعد بايت.

**التشبيه:** قارن بين خبير أقفال يسمع «طقطقة» كل مسمار على حدة فيعرف الرقم الصحيح فورًا، وبين قفل رقمي لا يفتح ولا يصدر صوتًا إلا بعد إدخال جميع الأرقام الستة معًا. **حدّ التشبيه:** في المعالجات الحديثة قد يعيد المترجم تحسين الحلقات، لذا نستخدم `black_box` أو مكتبة `subtle` لمنع الاختصار.

الحل هو فحص جميع البايتات دائمًا بتراكم عملية `XOR` (`^`) داخل **`std::hint::black_box`** (دالة تخبر المترجم بألا يختصر العملية أو يحذفها أثناء التحسين):

```rust
fn ct_eq_tag(expected: &[u8], provided: &[u8]) -> bool {
    if expected.len() != provided.len() {
        return false;
    }
    let diff = expected.iter().zip(provided).fold(0u8, |acc, (&exp_byte, &got_byte)| {
        acc | std::hint::black_box(exp_byte ^ got_byte)
    });
    std::hint::black_box(diff) == 0
}

let (valid_otp, wrong_otp) = (b"otp-930174", b"otp-930175");
assert!(ct_eq_tag(valid_otp, valid_otp) && !ct_eq_tag(valid_otp, wrong_otp));
println!(
    "constant-time check => ok={} bad={}",
    ct_eq_tag(valid_otp, valid_otp),
    ct_eq_tag(valid_otp, wrong_otp)
);
// constant-time check => ok=true bad=false
```

**تتبّع السطور:** بعد التحقق من تساوي الطول، يمرّ `fold` على كل زوج بايتات دون توقف مبكر ويجمع الاختلافات بـ `OR` (`|`)؛ إذا تطابقت جميع البايتات يظل `diff == 0`.

وفي شيفرة الإنتاج، نعتمد على حزمة **`subtle`** وسمة **`ConstantTimeEq`** المختبرة ضد تحسينات المترجم بدل الحلقة اليدوية:

```rust
// [خارجي: يتطلب subtle = "2"]
use subtle::ConstantTimeEq;

fn verify_otp_ct(expected: &[u8], provided: &[u8]) -> bool {
    expected.len() == provided.len() && bool::from(expected.ct_eq(provided))
}

#[test]
fn verify_otp_ct_checks_equality_in_constant_time() {
    assert!(verify_otp_ct(b"482910", b"482910"));
    assert!(!verify_otp_ct(b"482910", b"482911"));
}
```

الآن وقد أحكمنا المقارنة نفسها، كيف نحمي معرّفات الجلسة والأسرار من التسرّب العرضي إلى السجلات (`Logs`)؟

---

## 3. حجب الأسرار ومعرّفات الجلسة عبر `Redacted<T>`

اشتقاق السمة التلقائي **`#[derive(Debug)]`** يطبع كل حقول الهيكل بنص صريح، ما يسرّب معرّفات الجلسة ومفاتيح API مباشرة إلى سجلات `tracing` ورسائل `panic!`. كما أن قبول سلسلة فارغة (`""` أو `"   "`) كمعرّف جلسة يفتح باب قبول أسرار فارغة بصمت.

**التشبيه:** `Redacted<T>` مثل ظرف ورقي معتم يحمل ملصق `[REDACTED]` من الخارج؛ يمكنك تمريره بين الأقسام وتسجيله في الدفاتر دون أن يرى أحد ما بداخله، ولا يُفتح إلا بمقص صريح واحد (`reveal`) عند نقطة الاستخدام فقط. **حدّ التشبيه:** إخفاء النص في السجلات لا يمسح الذاكرة وحده؛ لذا نضيف `ZeroizeOnDrop` في الإنتاج.

أولًا، نعرّف غلاف **`Redacted<T>`** ببوابة بناء (`wrap`) وبوابة قراءة صريحة (`reveal`) فقط:

```rust
struct Redacted<T>(T);

impl<T> Redacted<T> {
    fn wrap(secret: T) -> Self {
        Self(secret)
    }
    fn reveal(&self) -> &T {
        &self.0
    }
}

let api_token = Redacted::wrap("sk_live_secret_token");
assert_eq!(*api_token.reveal(), "sk_live_secret_token");
```

**تتبّع السطور:** الحقل الداخلي `0` خاص داخل الوحدة؛ فلا تصل الشيفرة الخارجية إلى السر إلا باستدعاء `reveal()` الواضح في مراجعة الكود.

ثانيًا، نطبّق سمتي **`fmt::Debug`** و **`fmt::Display`** يدويًا لطباعة `"[REDACTED]"` دائمًا بدل القيمة الخام:

```rust
use std::fmt;
struct Redacted<T>(T);
impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}
impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}
let api_token = Redacted("sk_live_secret_token");
assert_eq!(
    (format!("{api_token:?}"), format!("{api_token}")),
    ("[REDACTED]".into(), "[REDACTED]".into())
);
println!("logged token={api_token}");
// logged token=[REDACTED]
```

**تتبّع السطور:** سواء استُخدمت صيغة `{:?}` في سجلات التشخيص أو `{}` في الرسائل النصية، يُطبع `"[REDACTED]"` فقط ولا تتسرب القيمة الحقيقية.

> **ملاحظة إنتاجية:** في [`src/auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs) نُقرن حجب `Debug` بسمة **`ZeroizeOnDrop`** لمسح بايتات السرّ من الذاكرة تلقائيًا عند تحرير المتغيّر، وبنوعين يرفضان القيم الفارغة عند البناء (`SessionId` و`NonEmptySecret`).

---

## 4. نمط السمة المختومة (`mod sealed`) والمدقّقات المختومة

قبل بناء آلة حالة `MFA`، نحتاج أداة صغيرة وحاسمة في Rust تُسمّى **السمة المختومة (`Sealed Trait`)**، وهي سمة عامة يراها الجميع لكن لا يستطيع أحد خارج وحدتها تنفيذها.

**التشبيه:** السمة المختومة تشبه ختم جوازات رسمي: كل موظف حدود يستطيع فحص الختم وقراءته، لكن لا يستطيع أحد خارج وزارة الداخلية طباعة ختم جديد. **حدّ التشبيه:** الختم يمنع التنفيذ الخارجي وقت الترجمة، أما حماية البيانات القادمة من الشبكة فتظل مسؤولية نقطة التحقق على حدود `HTTP`.

لإغلاق باب التزوير وقت الترجمة، نضع سمة فارغة `pub trait Sealed {}` داخل وحدة خاصة `mod sealed`، ونجعل كل حالة وحدة ذات حقل خاص `Guest(())` و`Primary(())` و`StepUp(())` حتى لا ينشئها أحد من الخارج:

```rust
mod tiers {
    mod sealed {
        pub trait Sealed {}
    }
    pub trait TrustTier: sealed::Sealed {}
    pub struct Guest(());
    pub struct Primary(());
    pub struct StepUp(());
    impl sealed::Sealed for Guest {}
    impl sealed::Sealed for Primary {}
    impl sealed::Sealed for StepUp {}
    impl TrustTier for Guest {}
    impl TrustTier for Primary {}
    impl TrustTier for StepUp {}
}
fn require_tier<T: tiers::TrustTier>() {}
require_tier::<tiers::Guest>();
require_tier::<tiers::Primary>();
require_tier::<tiers::StepUp>();
```

**تتبّع السطور:** الحقل `()` داخل `Guest(())` خاص (دون `pub`) فيمنع بناء القيمة من خارج `mod tiers`، كما أن وراثة `TrustTier: sealed::Sealed` تمنع أي وحدة خارجية من اختراع مستوى ثقة جديد.

بالمثل، نختم مدقّق كلمة المرور (**`PrimaryVerifier`**) ومدقّق العامل الثاني (**`StepUpVerifier`**) بحيث تُسترجع المدقّقات بحقول خاصة (`PwdCheck` و`OtpCheck`) من مخزن داخلي (`lookup_verifiers`) فقط، دون قبول `bool` خام:

```rust
mod verifiers {
    mod sealed {
        pub trait Sealed {}
    }
    pub trait PrimaryVerifier: sealed::Sealed {
        fn verify(&self, input: &str) -> bool;
    }
    pub trait StepUpVerifier: sealed::Sealed {
        fn verify(&self, input: &str) -> bool;
    }
    pub struct PwdCheck(&'static str);
    pub struct OtpCheck(&'static str);
    impl sealed::Sealed for PwdCheck {}
    impl sealed::Sealed for OtpCheck {}
    impl PrimaryVerifier for PwdCheck {
        fn verify(&self, input: &str) -> bool {
            self.0 == input
        }
    }
    impl StepUpVerifier for OtpCheck {
        fn verify(&self, input: &str) -> bool {
            self.0 == input
        }
    }
    pub fn lookup_verifiers(user: &str) -> Option<(PwdCheck, OtpCheck)> {
        (user == "alice").then_some((PwdCheck("pw-9f"), OtpCheck("482910")))
    }
}
let (pwd_check, otp_check) = verifiers::lookup_verifiers("alice").unwrap();
assert!(
    verifiers::PrimaryVerifier::verify(&pwd_check, "pw-9f")
        && verifiers::StepUpVerifier::verify(&otp_check, "482910")
);
```

**تتبّع السطور:** لا يستطيع مستدعٍ خارجي كتابة `PwdCheck("...")` أو تنفيذ `StepUpVerifier` لمدقّق وهمي يعيد `true`؛ وفي الإنتاج تجري دالة `verify` مقارنة ثابتة الزمن كما في القسم 2.

---

## مثال عملي: آلة حالة `Typestate` لـ `MFA` والتدوير المزدوج للجلسة

في التطبيقات التقليدية، تُخزَّن حالة `MFA` في علم منطقي `mfa_passed: bool`، بل وتقع أخطاء أخطر حين تسمح الواجهة بترقية الجلسة عبر معامل منطقي خام مثل `elevate(true)`. وهناك خطر ثانٍ هو **تثبيت الجلسة (`Session Fixation`)**: وفق **`OWASP ASVS V3.2.1`** يجب تدوير معرّف الجلسة عند **كل** انتقال امتياز.

**التشبيه:** فكّر في بطاقة دخول فندق تُبطَل قديمتها وتُطبع بطاقة جديدة برقم مختلف فور ترقيتك إلى جناح خاص؛ فلا تنفع البطاقة القديمة إذا كانت منسوخة سابقًا. **حدّ التشبيه:** في Rust يُفرض هذا الإبطال بالملكية (`self` بالقيمة) فلا يمكن الاحتفاظ بنسخة من الحالة السابقة.

هنا نجمع **`PhantomData<fn() -> Tier>`** (علامة صفرية الحجم تحمل نوع الحالة وقت الترجمة) مع استهلاك `self` بالقيمة وتدوير معرّف الجلسة بصرامة (`next != old`):

```rust
mod sess {
    use std::marker::PhantomData;
    mod sealed {
        pub trait Tier {}
    }
    pub trait Tier: sealed::Tier {}
    pub struct Primary(());
    pub struct StepUp(());
    impl sealed::Tier for Primary {}
    impl sealed::Tier for StepUp {}
    impl Tier for Primary {}
    impl Tier for StepUp {}
    pub struct Session<T: Tier> {
        token: String,
        _tier: PhantomData<fn() -> T>,
    }
    impl<T: Tier> Session<T> {
        pub fn token(&self) -> &str {
            &self.token
        }
    }
    pub fn rotate<T: Tier>(old: &str, next: String) -> Option<Session<T>> {
        (!next.trim().is_empty() && next != old)
            .then(|| Session { token: next, _tier: PhantomData })
    }
    impl Session<Primary> {
        pub fn verify_step_up(
            self,
            expected: &str,
            code: &str,
            next: String,
        ) -> Option<Session<StepUp>> {
            (expected == code).then(|| rotate(&self.token, next)).flatten()
        }
    }
}
let s1: sess::Session<sess::Primary> = sess::rotate("", "sess-1".into()).unwrap();
assert!(s1.verify_step_up("482910", "482910", "sess-1".into()).is_none());
let s2 = sess::rotate::<sess::Primary>("", "sess-1".into())
    .unwrap()
    .verify_step_up("482910", "482910", "sess-2".into())
    .unwrap();
assert_eq!(s2.token(), "sess-2");
```

**تتبّع السطور:** استدعاء `verify_step_up(self, ...)` يستهلك جلسة `Primary` فلا تعود قابلة لإعادة الاستخدام، وترفض `rotate` إعادة استخدام المعرّف `"sess-1"` (`next != old`) وتصدر `Session<StepUp>` بمعرّف جديد فقط (وفي الإنتاج يولَّد عبر `256-bit CSPRNG` في `src/auth/session.rs`، دون طباعة المعرّف الخام أبدًا).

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
  - في [`rate_limit.rs`](../examples/level-06-web-security/src/auth/rate_limit.rs) يستقبل `LoginRateLimiter` تعداد **`AccountPresence::{Existing, NonExistent}`** الصريح بدل `bool` لمنع لبس الاستدعاء وتفادي كشف وجود الحسابات.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوّق المدقّقات المختومة + `Typestate` على حقل `mfa_verified: bool`؟** لأن `bool` يُفحص وقت التشغيل فقط ويسهل تمرير `true` خطأً، بينما `Session<StepUp>` مع `StepUpVerifier: sealed::Sealed` يجبر المترجم على التحقق الفعلي من `MFA` في كل نقطة استدعاء بصفر كلفة تشغيلية.
- **أين يتوقف `Typestate`؟** عند حدود الشبكة (`HTTP`): يجب أن يبني مستخرج `Axum` (`FromRequestParts`) النوع `Session<StepUp>` **حصرًا** بعد التحقق من الجلسة في المخزن الخادمي، مع إبقاء حقول الهيكل خاصة (`private`).

## خطأ شائع

- **الخطأ:** الاكتفاء بتقييد معدل المحاولات بناءً على عنوان `IP` فقط (أو ترويسة `X-Forwarded-For` القابلة للتزوير) لحماية `OTP`، أو كشف دالة ترقية تقبل `bool` خامًا (`elevate(true)`).
- **التصحيح:** طبّق تقييد معدل مزدوجًا (**لكل حساب مستهدَف** يُبطل الرمز بعد 5 أخطاء + **لكل IP حقيقي موثوق**)، واجعل كل ترقية جلسة تمرّ بمدقّق مختوم وتدوير معرّف بـ `256-bit CSPRNG`.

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
enum VerifyResult {
    Accepted,
    Invalid,
    LockedOrConsumed,
}
struct OtpGuard {
    secret: [u8; 6],
    failed: u8,
    consumed: bool,
}
impl OtpGuard {
    fn verify(&mut self, cand: &[u8]) -> VerifyResult {
        if self.consumed || self.failed >= 3 {
            return VerifyResult::LockedOrConsumed;
        }
        let diff = self
            .secret
            .iter()
            .zip(cand)
            .fold(0u8, |acc, (&exp, &got)| acc | std::hint::black_box(exp ^ got));
        if self.secret.len() == cand.len() && std::hint::black_box(diff) == 0 {
            self.consumed = true;
            VerifyResult::Accepted
        } else {
            self.failed += 1;
            VerifyResult::Invalid
        }
    }
}
let mut guard = OtpGuard { secret: *b"930174", failed: 0, consumed: false };
assert_eq!(guard.verify(b"930174"), VerifyResult::Accepted);
assert_eq!(guard.verify(b"930174"), VerifyResult::LockedOrConsumed);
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

### 4. أنماط الفشل الإنتاجية في `OAuth/OIDC` وإبطال الجلسات الموزّعة

| نمط الفشل في الإنتاج | سبب الكسر الأمني | الثابت الهندسي المطلوب في Rust |
| --- | --- | --- |
| **خلط مُصدِر `OAuth` (`Mix-Up Attack`)** | تطبيق يدعم أكثر من `IdP` يعيد استخدام مسار `callback` واحد دون التحقق من `iss` (`RFC 9207`) فيرسل `code` إلى المُصدِر الخاطئ | ربط `state` المولّد بـ `CSPRNG` بـ `{ idp_id, pkce_verifier, nonce, redirect_uri }` داخل الجلسة ومطابقة `iss` حرفيًا قبل تبديل `code` |
| **سباق إبطال الجلسة الموزّعة (`Split-Brain Revocation`)** | تغيير كلمة المرور يحذف الجلسة من قاعدة البيانات، لكن عقدة خلفية أو `JWT` قصير العمر يواصل قبول الهوية لعدة دقائق | تخزين `session_version` في كاش مركزي سريع مع `TTL` قصير، وفرض إعادة تحقق على المسارات الحساسة (`re-auth` قبل تغيير البريد أو `MFA`) |
| **إعادة تشغيل رمز التحديث (`Refresh Token Replay`)** | سرقة `Refresh Token` من متصفح أو سجل واستخدامه بعد تدويره دون كشف العائلة المخترقة | تتبّع `family_id`؛ عند وصول `Refresh Token` مستهلَك سابقًا يُبطَل **كامل العائلة** فورًا ويُسجَّل تنبيه `ATO` |
| **كشف وجود الحساب عبر زمن الخطأ (`Account Enumeration`)** | ردّ `404` سريع للبريد غير الموجود مقابل حساب تجزئة بطيء للموجود يكشف قائمة العملاء | توحيد رسالة ورمز الخطأ وزمن الاستجابة عبر `Dummy Hash` (كما في [6.1ب](01b-passkeys-argon2id-and-mfa-hardening.md)) وتأخير متوازن على مسارات التسجيل والاسترداد |

---

- اجعل مراحل المصادقة وترقية `MFA` **أنواعًا مختومة بـ `Typestate`** مع مدقّقات مختومة (`mod sealed`) وتدوير معرّف الجلسة بـ `256-bit CSPRNG` عند كل انتقال (`OWASP ASVS V3.2.1`) دون طباعة أي سرّ خام.
- ثبّت خوارزمية ومفاتيح `JWT` على الخادم، واربط `SAML IdP` بنطاق المستأجر وشهادته، وافرض `PKCE (S256)` والمطابقة الحرفية التامة لـ `redirect_uri`.
- طبّع معرّفات الهوية بـ `CanonicalSubjectId` لمنع `Pre-Hijacking`، واحمِ رموز `OTP` بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`) وقفل صارم لكل حساب وإبطال فوري بعد أول استخدام.

**المصادر:** [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)، [PortSwigger Authentication & JWT/OAuth Labs](https://portswigger.net/web-security/authentication)، [RFC 8725 — JWT Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/subtle`](https://docs.rs/subtle/) | **السابق:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) | **التالي:** [6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) | **الدليل:** [دليل المستوى](./README.md)
