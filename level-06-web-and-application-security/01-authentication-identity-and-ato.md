# 6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)

المصادقة الآمنة ليست مجرّد مقارنة لكلمة مرور، بل **آلة حالة حتمية (`Deterministic State Machine`)** تثبت هوية المستخدم عبر حدود الثقة. أي ثغرة تسمح بتجاوز خطوة واحدة — مثل قبول توقيع فارغ في **`JWT` (رمز مصادقة موقّع — `JSON Web Token`)** أو تخطّي **المصادقة متعددة العوامل (`MFA` — Multi-Factor Authentication)** أو خلط الهويات — تفتح باب **الاستيلاء الكامل على الحساب (`ATO` — Account Takeover)**.

**خريطة الدرس:** هجوم تجاوز `MFA` على `Axum` وإغلاقه ← تطبيع الهوية ومطابقة المُصدِر الحرفية (`CanonicalSubjectId`) ← المقارنة ثابتة الزمن (`constant_time_eq_demo` و`subtle::ConstantTimeEq`) ← حجب الأسرار (`Redacted<T>`) ← السمة المختومة (`mod sealed`) ← آلة `Typestate` مع `Session<Primary>` و`Session<StepUp>` ← تجاوز التسجيل ← تسريب `OAuth/OIDC` ← تخمين رمز لمرة واحدة (`OTP`) ← ملحق التحصين الإنتاجي ومصفوفة `JWT`.

- **الدروس المرتبطة:** [الدرس 6.1ب: `WebAuthn` (مصادقة الويب بالمفاتيح المشفّرة) و`Argon2id` (خوارزمية تجزئة كلمات المرور المقاومة للذاكرة) ومزالق `MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) و[الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](01c-account-recovery-and-enterprise-identity.md).
- **حدود الملكية (`6.1`):** يمتلك هذا الدرس **هجمات الاستيلاء على الحسابات (`ATO`)** ومصفوفة هجمات `JWT` و`SAML` (لغة تأكيد ترميز الأمن) و`OAuth` (بروتوكول التفويض المفتوح) و`MFA`.
- **التكامل مع المستويات الأخرى:** تدفقات الويب (`OAuth2`/`OIDC` — بروتوكول الهوية المفتوح — و`Axum`) في [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) ومفاتيح API في [5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)، والتشفير السلكي وتأطير ما قبل المصادقة (**`PAE`** — تغليف الحقول بأطوالها قبل التوقيع لمنع تصادم الحقول) في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
- **الحزمة المرجعية والمختبر:** راجع [`src/auth.rs`](../examples/level-06-web-security/src/auth.rs) و[`src/auth/email.rs`](../examples/level-06-web-security/src/auth/email.rs) و[`src/auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs) في [`level-06-web-security`](../examples/level-06-web-security/)، وطبّق تمارين البداية (`constant_time_eq`، `CanonicalEmail`، `AuthSession<State>`) في [`src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs).

## 0. الهجوم أولًا: تجاوز `MFA` عمليًا لتدوير مفاتيح التوقيع ثم إغلاقه في `Axum`

كيف يمنع خادم `Axum` مهاجمًا سرق جلسة دخول أولية (كلمة مرور فقط) من القفز مباشرةً إلى مسار إداري حساس يغيّر مفاتيح التوقيع قبل إتمام العامل الثاني (`MFA`)؟

تخيّل **خزنة بنك ذات بابين متتاليين**: باب أول يُفتح ببطاقة الموظف (`Primary`) وباب داخلي لا يُفتح إلا ببصمته (`StepUp`). معاملة الجلستين كحالة واحدة تمنح حامل بطاقة الاستقبال صلاحية فتح الخزنة مباشرةً؛ ويتوقف التشبيه لأن خادم الويب يجب أن يعيد التحقق من حالة الجلسة في المخزن الخادمي مع كل طلب `HTTP` مستقل.

### الخادم المصاب (`Vulnerable Server`)

يدير خادم **`Axum`** التالي إصدار مفتاح التوقيع النشط في الذاكرة المشتركة عبر المسار `POST /admin/keys/rotate`. اكتفى المطوّر بفحص وجود جلسة تبدأ بـ `primary-` أو `stepup-` ونسي اشتراط إتمام **`MFA`** قبل تعديل حالة الخادم:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::State, http::{HeaderMap, StatusCode}, routing::post};
use std::sync::{Arc, Mutex};
async fn rotate_signing_key(
    State(key_version): State<Arc<Mutex<u32>>>,
    headers: HeaderMap,
) -> Result<String, StatusCode> {
    let token = headers.get("x-session").and_then(|val| val.to_str().ok()).unwrap_or("");
    if token.starts_with("primary-") || token.starts_with("stepup-") {
        let mut version = key_version.lock().unwrap_or_else(|err| err.into_inner());
        *version += 1;
        return Ok(format!("rotated signing key to v{}", *version)); // ثغرة: يقبل جلسة بلا MFA!
    }
    Err(StatusCode::UNAUTHORIZED)
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new()
        .route("/admin/keys/rotate", post(rotate_signing_key))
        .with_state(Arc::new(Mutex::new(1u32)));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

الخلل هنا معماري لا صياغي: جمع البادئتين `primary-` و`stepup-` في شرط قبول واحد يمحو الفارق بين مستويَي الثقة، فيغيّر الخادم حالة مفتاح التوقيع فعليًا لمجرد وجود جلسة اجتازت كلمة المرور فقط.

### الاستغلال الفعلي (`curl`)

يمتلك مهاجم جلسة أولية مسروقة `primary-4c1b` (لم تجتز `MFA`). يرسل طلب `POST` واحدًا فينجح في تدوير مفتاح التوقيع الحيّ من `v1` إلى `v2` وإخراج بقية الجلسات أو فرض مفتاحه:

```bash
curl -i -X POST -H "x-session: primary-4c1b" http://127.0.0.1:3000/admin/keys/rotate
# HTTP/1.1 200 OK
# rotated signing key to v2
```

### لماذا نجح الهجوم وكيف نغلقه معماريًا؟

نجح الهجوم لأن المسار الحساس لم يميّز بين «مصادَق أوليًا» و«مُرقّى بـ `MFA`». الإصلاح على حدود **`HTTP`** يفصل بين ثلاث حالات متمايزة لا تتداخل: جلسة مكتملة `MFA` وحدها تعدّل الحالة (`200 OK`)، وجلسة أولية ناقصة تُرفض بـ `403 Forbidden` دون لمس `key_version`، وأي طلب بلا جلسة معروفة يُرفض بـ `401 Unauthorized`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::State, http::{HeaderMap, StatusCode}, routing::post};
use std::sync::{Arc, Mutex};

async fn rotate_signing_key(
    State(key_version): State<Arc<Mutex<u32>>>,
    headers: HeaderMap,
) -> Result<String, StatusCode> {
    match headers.get("x-session").and_then(|value| value.to_str().ok()) {
        Some("stepup-9f2a") => {
            let mut version = key_version.lock().unwrap_or_else(|err| err.into_inner());
            let next_version = version.checked_add(1).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            *version = next_version;
            Ok(format!("rotated signing key to v{next_version}"))
        }
        Some("primary-4c1b") => Err(StatusCode::FORBIDDEN),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new()
        .route("/admin/keys/rotate", post(rotate_signing_key))
        .with_state(Arc::new(Mutex::new(1u32)));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

فصل الحالات عبر `match` يضمن ثابتًا أمنيًا واضحًا: لا تتغيّر حالة الخادم أبدًا إلا بعد إثبات ترقية `MFA`، وتبقى رموز الخطأ دقيقة (`403` لقصور مستوى الثقة مقابل `401` لغياب المصادقة). في التطبيق الإنتاجي تُستبدل القيم الثابتة بالتحقق من الجلسة في مخزن خادمي موثوق.

### إثبات الصدّ بالطلب نفسه (`curl`)

نعيد إرسال **نفس** طلب الاستغلال السابق ضد الخادم المُصلَح، فيُرفض فورًا بـ `403 Forbidden` دون تعديل `key_version`، ولا ينجح التدوير إلا بجلسة `stepup-9f2a`:

```bash
# نفس الهجوم السابق (جلسة أولية بلا MFA) -> مرفوض الآن دون تعديل المفتاح!
curl -i -X POST -H "x-session: primary-4c1b" http://127.0.0.1:3000/admin/keys/rotate
# HTTP/1.1 403 Forbidden

# الجلسة المرقّاة بـ MFA وحدها تدوّر المفتاح:
curl -i -X POST -H "x-session: stepup-9f2a" http://127.0.0.1:3000/admin/keys/rotate
# HTTP/1.1 200 OK
# rotated signing key to v2
```

رأينا أثر الثغرة وإغلاقها على حدود الشبكة. الآن نبني الدفاعات الجذرية داخل Rust بحيث تصبح أخطاء المصادقة مستحيلة وقت الترجمة.

## 1. تطبيع معرّفات الهوية ومطابقة المُصدِر الحرفية (`CanonicalSubjectId`)

مقارنة معرّفات المستخدمين القادمة من **`OIDC` (`OpenID Connect`)** أو **`SAML`** كنصوص خام تفتح ثغرتَين: إدراج محارف `Unicode` خفية (مثل `\u{200B}`) للتحايل على فحص الهوية، أو تصادم معرّف `sub` بين مزوّدَين مختلفين (**`Pre-Hijacking`**).

فكّر في جواز سفر دولي: رقم الجواز وحده لا يكفي لأن دولتين قد تصدران الرقم نفسه؛ لذلك ندمج «المُصدِر (`issuer`) + الموضوع (`subject`)» مع رفض أي حبر خفي أو مسافات وهمية. **حدّ التشبيه:** وفق مواصفة `OIDC Core §2` و`RFC 9207`، يجب مطابقة المُصدِر **`issuer` حرفيًا وبحساسية كاملة لحالة الأحرف (`==`)** دون تحويله إلى أحرف صغيرة (`to_ascii_lowercase`)؛ لأن تغيير حالة الأحرف قد يخلط بين مُصدِرين متميزين أو يخالف قائمة السماح الصارمة.

نوحّد هنا التحقق من البايتات، وحدود الطول (`1..=128` للمُصدِر و`1..=192` للموضوع)، ومنع `..`، والإبقاء على **حساسية حالة الأحرف لكلٍّ من `issuer` و`subject`** داخل باني واحد لـ **`CanonicalSubjectId`**:

```rust
#[derive(Debug, PartialEq, Eq)]
enum SubjectIdError {
    InvalidCharacters,
    MissingSeparator,
    InvalidIssuer,
    InvalidSubject,
}

#[derive(Debug, PartialEq, Eq)]
struct CanonicalSubjectId(String);

impl CanonicalSubjectId {
    fn parse(raw_identity: &str) -> Result<Self, SubjectIdError> {
        let trimmed = raw_identity.trim();
        let bad = |byte: u8| byte.is_ascii_control() || byte.is_ascii_whitespace();
        if trimmed.is_empty() || !trimmed.is_ascii() || trimmed.bytes().any(bad) {
            return Err(SubjectIdError::InvalidCharacters);
        }
        let (issuer, subject) = trimmed.split_once('#').ok_or(SubjectIdError::MissingSeparator)?;
        if !(1..=128).contains(&issuer.len()) || issuer.contains("..") || issuer.ends_with('/') {
            return Err(SubjectIdError::InvalidIssuer);
        }
        if !issuer.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".-_/:".contains(&byte)) {
            return Err(SubjectIdError::InvalidIssuer);
        }
        let valid_subject = (1..=192).contains(&subject.len())
            && subject.bytes().all(|byte| byte.is_ascii_graphic() && byte != b'#' && byte != b'/');
        if !valid_subject {
            return Err(SubjectIdError::InvalidSubject);
        }
        // نبقي كلاً من issuer وsubject بحالتهما الحرفية التامة دون to_ascii_lowercase
        Ok(Self(format!("{issuer}#{subject}")))
    }
    fn as_str(&self) -> &str {
        &self.0
    }
}

let parsed = CanonicalSubjectId::parse("  https://idp.corp.example#usr_9A2f-41  ").unwrap();
let different_case = CanonicalSubjectId::parse("https://IdP.Corp.Example#usr_9A2f-41").unwrap();
assert_eq!(parsed.as_str(), "https://idp.corp.example#usr_9A2f-41");
assert_ne!(parsed, different_case); // مطابقة المُصدِر حرفية وحساسة لحالة الأحرف
assert_eq!(
    CanonicalSubjectId::parse("https://idp.example#usr\u{200B}1"),
    Err(SubjectIdError::InvalidCharacters),
);
assert_eq!(
    CanonicalSubjectId::parse("https://idp..corp.example#usr1"),
    Err(SubjectIdError::InvalidIssuer),
);
println!("CanonicalSubjectId verified: {}", parsed.as_str());
// CanonicalSubjectId verified: https://idp.corp.example#usr_9A2f-41
```

يفرض `CanonicalSubjectId::parse` ثلاثة ثوابت قبل قبول أي هوية: خلو النص من المحارف غير القياسية أو الخفية، وسلامة حدود الطول وبنية `issuer` و`subject`، والإبقاء على **المطابقة الحرفية الحساسة لحالة الأحرف** للمُصدِر حتى يتطابق بالضبط (`==`) مع القائمة الموثوقة دون تحويلات صامتة.

بعد أن أحكمنا تمثيل الهوية، ننتقل إلى مقارنة الأسرار ورموز التحقق دون تسريب معلومات عبر زمن التنفيذ.

## 2. المقارنة ثابتة الزمن (`Constant-Time`) لرموز التحقق

المقارنة العادية (`==`) تتوقف فور أول بايت مختلف، ما يفتح **قناة توقيت جانبية (`Timing Side-Channel`)** تسمح للمهاجم بتخمين رمز **`OTP` (`One-Time Password`)** بايتًا بعد بايت عبر قياس فروق الزمن الدقيقة.

قارن بين خبير أقفال يسمع «طقطقة» كل مسمار على حدة فيعرف الرقم الصحيح فورًا، وبين قفل رقمي لا يصدر أي إشارة إلا بعد إدخال الأرقام كلها معًا. **حدّ التشبيه:** توثّق `rustc 1.100.1` أن **`std::hint::black_box`** أداة قياس أداء تعليمية بلا ضمان تشفيري أو ضمان مترجم لثبات الزمن، لذا نستخدمها هنا للتوضيح بالمكتبة القياسية فقط، بينما يفرض الإنتاج **`subtle::ConstantTimeEq`**.

الفكرة الأساسية هي تراكم فروق العملية البتّية الحصرية (`XOR` — `^`) على جميع البايتات دون الخروج المبكر من الحلقة:

```rust
// توضيح تعليمي بالمكتبة القياسية فقط — للإنتاج استخدم `subtle::ConstantTimeEq`.
fn constant_time_eq_demo(expected: &[u8], provided: &[u8]) -> bool {
    if expected.len() != provided.len() {
        return false;
    }
    let diff = expected.iter().zip(provided).fold(0u8, |acc, (&lhs, &rhs)| {
        acc | std::hint::black_box(lhs ^ rhs)
    });
    std::hint::black_box(diff) == 0
}

let valid_match = constant_time_eq_demo(b"otp-930174", b"otp-930174");
let mismatched = constant_time_eq_demo(b"otp-930174", b"otp-930175");
assert!(valid_match && !mismatched);
println!("constant-time check => valid={valid_match} mismatched={mismatched}");
// constant-time check => valid=true mismatched=false
```

لأن الحلقة تعالج كل بايتات المصفوفتين قبل فحص `diff == 0`، لا يتغيّر مسار التنفيذ بناءً على موضع أول اختلاف. وفي شيفرة الإنتاج نستبدل هذه الحلقة اليدوية مباشرةً بحزمة **`subtle`** وسمة **`ConstantTimeEq`** المختبرة ضد تحسينات المترجم:

```rust
// [خارجي: يتطلب subtle = "2"]
use subtle::ConstantTimeEq;

fn verify_otp_constant_time(expected_otp: &[u8], provided_otp: &[u8]) -> bool {
    expected_otp.len() == provided_otp.len() && bool::from(expected_otp.ct_eq(provided_otp))
}

#[test]
fn verify_otp_constant_time_accepts_exact_and_rejects_diff() {
    assert!(verify_otp_constant_time(b"482910", b"482910"));
    assert!(!verify_otp_constant_time(b"482910", b"482911"));
}
```

تحوّل `bool::from(...)` نتيجة `subtle::Choice` إلى قيمة منطقية في النهاية فقط، ما يغلق قناة التوقيت الجانبية دون الاعتماد على سلوك تحسينات بنية التحسين وتوليد الشيفرة الخلفية (`LLVM`).

الآن وقد أحكمنا المقارنة نفسها، كيف نحمي معرّفات الجلسة والأسرار من التسرّب العرضي إلى السجلات (`Logs`)؟

## 3. حجب الأسرار ومعرّفات الجلسة عبر `Redacted<T>`

اشتقاق السمة التلقائي **`#[derive(Debug)]`** يطبع كل حقول الهيكل بنص صريح، ما يسرّب معرّفات الجلسة ومفاتيح API مباشرة إلى سجلات `tracing` وتقارير الأخطاء ورسائل `panic!`.

`Redacted<T>` مثل ظرف ورقي معتم يحمل ملصق `[REDACTED]` من الخارج: يمكنك تمريره وتسجيله في الدفاتر دون أن يرى أحد ما بداخله، ولا يُفتح إلا ببوابة صريحة واحدة (`reveal`) عند نقطة الاستخدام. **حدّ التشبيه:** إخفاء النص في السجلات لا يمسح الذاكرة وحده؛ لذا نضيف `ZeroizeOnDrop` في الإنتاج.

نجمع الغلاف `Redacted<T>` وبوابة `reveal` وتطبيقي `fmt::Debug` و`fmt::Display` في وحدة متماسكة واحدة تضمن ألا يظهر السرّ الخام في أي تنسيق تلقائي:

```rust
use std::fmt;

struct Redacted<T>(T);

impl<T> Redacted<T> {
    fn wrap(secret: T) -> Self {
        Self(secret)
    }
    fn reveal(&self) -> &T {
        &self.0
    }
}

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

let api_token = Redacted::wrap("sk_live_secret_token");
assert_eq!(*api_token.reveal(), "sk_live_secret_token");
assert_eq!(format!("{api_token:?}"), "[REDACTED]");
println!("logged token={api_token}");
// logged token=[REDACTED]
```

إخفاء الحقل الداخلي وإلغاء التنسيق الصريح يحوّلان تسريب الأسرار في السجلات إلى أمر شبه مستحيل عرضيًا، بينما تبقى كل عملية كشف صريحة (`reveal()`) سهلة الرصد في مراجعة الشيفرة.

> **ملاحظة إنتاجية:** في [`src/auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs) ومختبر [`ex-06-web-security`](../exercises/ex-06-web-security/src/auth_access.rs) نُقرن حجب `Debug` بأغلفة `SecretString` و`CtDigest32` من [`secret-primitives`](../examples/secret-primitives/src/lib.rs) (`ZeroizeOnDrop` تحت `#![forbid(unsafe_code)]`)، ونتجنّب اشتقاق `Debug`/`Clone`/`PartialEq`/`Eq` على أي هيكل أو `enum` يحوي أسرارًا.

## 4. نمط السمة المختومة (`mod sealed`) ومستويات الثقة

إذا كانت سمة مستوى الثقة أو مدقّق `MFA` مفتوحة للجميع، يستطيع أي كود خارجي تنفيذها بمدقّق وهمي يعيد `true` دائمًا وتجاوز المصادقة بالكامل.

السمة المختومة تشبه ختم جوازات رسمي: كل موظف حدود يستطيع فحص الختم وقراءته، لكن لا يستطيع أحد خارج وزارة الداخلية طباعة ختم جديد. **حدّ التشبيه:** الختم يمنع التنفيذ الخارجي وقت الترجمة، أما التحقق من البيانات القادمة من الشبكة فيظل مسؤولية نقطة الدخول على حدود `HTTP`.

نجمع هنا سمة مستوى الثقة المختومة (`TrustTier`) ومدقّق العامل الثاني المختوم (`StepUpVerifier: sealed::Sealed`) داخل وحدة مغلقة `mod sealed_verifier` بحيث يُسترجع المدقّق `OtpCheck` عبر بوابة الخادم فقط (مع التذكير بأن `std::hint::black_box` توضيح تعليمي بالمكتبة القياسية فقط، بينما يفرض الإنتاج **`subtle::ConstantTimeEq`**):

```rust,lib
pub mod sealed_verifier {
    mod sealed {
        pub trait Sealed {}
    }

    pub trait TrustTier: sealed::Sealed {}
    pub struct Primary(());
    pub struct StepUp(());
    impl sealed::Sealed for Primary {}
    impl sealed::Sealed for StepUp {}
    impl TrustTier for Primary {}
    impl TrustTier for StepUp {}

    pub trait StepUpVerifier: sealed::Sealed {
        fn verify(&self, candidate_code: &[u8]) -> bool;
    }

    pub struct OtpCheck([u8; 6]);
    impl sealed::Sealed for OtpCheck {}

    impl StepUpVerifier for OtpCheck {
        fn verify(&self, candidate_code: &[u8]) -> bool {
            if candidate_code.len() != self.0.len() {
                return false;
            }
            let diff = self.0.iter().zip(candidate_code).fold(0u8, |acc, (&lhs, &rhs)| {
                acc | std::hint::black_box(lhs ^ rhs)
            });
            std::hint::black_box(diff) == 0
        }
    }

    pub fn lookup_verifier(username: &str) -> Option<OtpCheck> {
        (username == "alice").then_some(OtpCheck(*b"482910"))
    }
}
```

لأن `mod sealed` خاصة والحقل `[u8; 6]` داخل `OtpCheck` خاص أيضًا، يستحيل خارج `sealed_verifier` بناء مدقّق وهمي أو قراءة الرمز المتوقَّع المخزَّن داخل الخادم؛ وعند تخزين الجلسات في الإنتاج تُعمّى رموزها برمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`) قبل الحفظ.

### كيف يتوسّع الختم إلى حدّ جلسات مشترك وفصل التعمية خارج القفل (`session-primitives`)؟

تخيّل خزينة مصرفية لا تسمح إلا لتعديل واحد في اللحظة: إذا أغلق موظّف الأمن الباب ثم بدأ **داخلها** بحساب التجزئة لكل بطاقة، تكدّس المراجعون؛ أمّا إذا حسب البصمة المُعمّاة **خارج** القفل ثم دخل لأقصر لحظة لإجراء بحث `O(1)` أو تبديل ذرّي `1:1`، بقي القفل شبه خالٍ من التزاحم.
- **تعمية خارج القفل (`registry.rs`):** يفصل [`examples/session-primitives/src/registry.rs`](../examples/session-primitives/src/registry.rs) (`BlindedSessionRegistry`) الزوج `(KeyBlinder<D>, BlindedSessionRegistry<D, C>)` عبر `try_split_with_capacity` وواجهات `*_blinded`، بحيث يُحسَب `BlindedKey` قبل لمس `RwLock` وتعمل `verify_status` بتمريرة وبحث واحد و`rotate_with_ttl` بعمليتَي تعمية على الأكثر.
- **الحدّ المختوم والتدوير بقفل واحد:** يغلق [`examples/session-primitives/src/adapter.rs`](../examples/session-primitives/src/adapter.rs) (`AuthIssuer` و`SessionVerifier` و`SessionAdapter`) السمة عبر `mod sealed`، ويطبّق [`capstones/mini-cms-reference/src/auth.rs`](../capstones/mini-cms-reference/src/auth.rs) هذا الفصل مع تدوير بقفل كتابة واحد ومقبض `Arc<SecretString>` صفري التخصيص عند التحقق.

## 5. مثال عملي: آلة حالة `Typestate` لـ `MFA` والتدوير المزدوج للجلسة

تخزين حالة `MFA` في `bool` أو تعريض دالة تدوير عامة أو كشف `token(&self)` كنص خام يفتح ثغرات تجاوز `MFA` وتثبيت الجلسة (`Session Fixation`) وتسريب المعرّف.

فكّر في بطاقة دخول فندق تُبطَل قديمتها وتُطبع بطاقة جديدة برقم مختلف فور ترقيتك إلى جناح خاص؛ فلا تنفع البطاقة القديمة إذا كانت منسوخة سابقًا. **حدّ التشبيه:** في Rust يُفرض هذا الإبطال بالملكية (`self` بالقيمة) فلا يمكن الاحتفاظ بنسخة من الجلسة السابقة بعد الترقية.

نجمع هنا **`PhantomData<fn() -> Tier>`** (علامة صفرية الحجم تحمل مستوى الثقة وقت الترجمة) مع مخزن خادمي مغلق وتدوير إلزامي لمعرّف الجلسة عند كل انتقال (مع التذكير بأن `std::hint::black_box` توضيح تعليمي بالمكتبة القياسية فقط، وتجد البنية الإنتاجية الكاملة بـ **`subtle::ConstantTimeEq`** ومولّد أرقام عشوائية آمن تشفيريًا (`CSPRNG`) في الملحق):

أولًا، نُعرّف السمة المختومة `Tier` وحالتي `Primary` و`StepUp` مع `Session<T>` التي تحمل `PhantomData<fn() -> T>` لربط مستوى الثقة بنوع الجلسة وقت الترجمة، ودالة التدوير الإلزامي لمعرّف الجلسة:

```rust
mod session_tier {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Tier {}
    }
    pub trait Tier: sealed::Tier {}
    pub struct Primary(());
    impl sealed::Tier for Primary {}
    impl Tier for Primary {}

    pub struct Session<T: Tier> {
        session_id: String,
        _tier: PhantomData<fn() -> T>,
    }

    impl Session<Primary> {
        pub fn issue_fresh(previous_id: &str, next_id: String) -> Option<Self> {
            let trimmed = next_id.trim();
            if trimmed.is_empty() || trimmed == previous_id {
                return None;
            }
            Some(Self { session_id: trimmed.to_owned(), _tier: PhantomData })
        }

        pub fn id(&self) -> &str {
            &self.session_id
        }
    }
}

let session = session_tier::Session::issue_fresh("anon-0", "sess-primary-1".into()).unwrap();
assert_eq!(session.id(), "sess-primary-1");
```

ثانيًا، يحتفظ مخزن الخادم بالأسرار المتوقَّعة داخليًا ويتحقق منها قبل إصدار الجلسة الأولية أو ترقيتها إلى `StepUp`:
- في الإنتاج نستخدم `subtle::ConstantTimeEq` للمقارنة الثابتة الزمن كما في [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md).
- تستهلك دالة `upgrade` جلسة `PrimarySession` بالملكية وتتحقق من تدوير `session_id` قبل إصدار `StepUpSession`.

```rust
struct PrimarySession {
    session_id: String,
}

struct StepUpSession {
    session_id: String,
}

struct AuthVerifier {
    expected_password: [u8; 6],
    expected_otp: [u8; 6],
}

impl AuthVerifier {
    fn upgrade(
        &self,
        primary: PrimarySession,
        candidate_otp: &[u8],
        next_id: &str,
    ) -> Option<StepUpSession> {
        // للإنتاج استبدل هذه المقارنة بـ `subtle::ConstantTimeEq` (انظر الكود المجمّع أدناه).
        let otp_diff = candidate_otp
            .iter()
            .zip(&self.expected_otp)
            .fold(0u8, |acc, (&lhs, &rhs)| acc | std::hint::black_box(lhs ^ rhs));
        let otp_ok = candidate_otp.len() == self.expected_otp.len()
            && std::hint::black_box(otp_diff) == 0;
        if !otp_ok || next_id == primary.session_id {
            return None;
        }
        Some(StepUpSession { session_id: next_id.to_owned() })
    }
}

let verifier = AuthVerifier { expected_password: *b"s3cr3t", expected_otp: *b"482910" };
assert_eq!(&verifier.expected_password, b"s3cr3t");
let primary = PrimarySession { session_id: "sess-1".into() };
let upgraded = verifier.upgrade(primary, b"482910", "sess-2").unwrap();
assert_eq!(upgraded.session_id, "sess-2");
```

يجمع الكود الكامل أدناه بين طبقة الحالة النوعية المغلفة وطبقة التحقق والتدوير المزدوج داخل وحدة واحدة:
- تُبقي الوحدة `mod auth_flow` حقول الجلسات والأسرار خاصة تمامًا لمنع التزوير من خارجها.
- توضيح تعليمي: دالة `ct_eq_demo` بالداخل تستخدم `std::hint::black_box` للشرح فقط، أما في الإنتاج فاستخدم `subtle::ConstantTimeEq`.

<details>
<summary>الكود المجمّع الكامل لآلة حالة المصادقة والتدوير المزدوج (`mod auth_flow`)</summary>

```rust
// توضيح تعليمي غير تشفيري — للإنتاج استخدم `subtle::ConstantTimeEq`.
mod auth_flow {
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
        session_id: String,
        _tier: PhantomData<fn() -> T>,
    }

    pub struct ServerAuthStore {
        expected_password: [u8; 6],
        expected_otp: [u8; 6],
    }

    fn ct_eq_demo(expected: &[u8], provided: &[u8]) -> bool {
        if expected.len() != provided.len() {
            return false;
        }
        let diff = expected.iter().zip(provided).fold(0u8, |acc, (&exp, &prov)| {
            acc | std::hint::black_box(exp ^ prov)
        });
        std::hint::black_box(diff) == 0
    }

    fn issue_fresh_session_id(previous_id: &str, next_id: String) -> Option<String> {
        let trimmed = next_id.trim();
        if trimmed.is_empty() || trimmed == previous_id {
            return None;
        }
        Some(trimmed.to_owned())
    }

    impl ServerAuthStore {
        pub fn for_server() -> Self {
            Self { expected_password: *b"s3cr3t", expected_otp: *b"482910" }
        }

        pub fn issue_primary(
            &self,
            previous_id: &str,
            candidate_password: &[u8],
            next_id: String,
        ) -> Option<Session<Primary>> {
            if !ct_eq_demo(&self.expected_password, candidate_password) {
                return None;
            }
            let session_id = issue_fresh_session_id(previous_id, next_id)?;
            Some(Session { session_id, _tier: PhantomData })
        }

        pub fn upgrade_to_step_up(
            &self,
            primary_session: Session<Primary>,
            candidate_otp: &[u8],
            next_id: String,
        ) -> Option<Session<StepUp>> {
            if !ct_eq_demo(&self.expected_otp, candidate_otp) {
                return None;
            }
            let session_id = issue_fresh_session_id(&primary_session.session_id, next_id)?;
            Some(Session { session_id, _tier: PhantomData })
        }
    }

    pub fn perform_key_rotation(step_up_session: &Session<StepUp>) -> &'static str {
        let _ = &step_up_session.session_id;
        "signing key rotated"
    }
}

let store = auth_flow::ServerAuthStore::for_server();
let primary = store.issue_primary("anon-0", b"s3cr3t", "sess-primary-1".into()).unwrap();
let step_up = store.upgrade_to_step_up(primary, b"482910", "sess-stepup-2".into()).unwrap();
assert_eq!(auth_flow::perform_key_rotation(&step_up), "signing key rotated");
```

</details>

لاحظ ثلاثة ثوابت مدمجة في التصميم: لا يستطيع المستدعي تمرير السرّ المتوقَّع من عنده لأن `ServerAuthStore` يحتفظ به داخليًا.

كما تستهلك `upgrade_to_step_up` جلسة `Primary` بالملكية وتفرض تدوير المعرّف (`next != previous`) لمنع تثبيت الجلسة.

وأخيرًا، لا يقبل `perform_key_rotation` إلا `&Session<StepUp>`، فلا مجال لتنفيذ العملية الإدارية بجلسة أولية.

### خطأ قريب (`Near-Miss`): تمرير جلسة `Primary` إلى مسار يشترط `StepUp`

لو حاول مطوّر استدعاء العملية الإدارية الحساسة بجلسة لم تجتز `MFA` بعد، يرفض مترجم Rust الشيفرة فورًا بخطأ **`E0308`** قبل تشغيل الخادم أصلًا:

```rust
use std::marker::PhantomData;

struct Primary;
struct StepUp;

struct ElevatedSession<Tier> {
    _tier: PhantomData<fn() -> Tier>,
}

fn perform_privileged_action(session: &ElevatedSession<StepUp>) {
    let _ = session;
}

let primary_session: ElevatedSession<Primary> = ElevatedSession { _tier: PhantomData };
// ❌ محاولة تخطّي خطوة MFA وتمرير جلسة Primary مباشرة للعملية الحساسة
perform_privileged_action(&primary_session); // E0308: expected `&ElevatedSession<StepUp>`
```

لأن `ElevatedSession<Primary>` و`ElevatedSession<StepUp>` نوعان مختلفان كليًا وقت الترجمة، يتحوّل نسيان فحص `MFA` من ثغرة أمنية خطيرة إلى خطأ ترجمة مستحيل المرور.

## 6. تجاوز التسجيل والتلاعب بالاستجابة (`Registration Bypass`)

السماح للعميل بإرسال حقول إضافية مثل `role: "admin"` أو الاعتماد على حقل JSON في استجابة العميل (`{"mfa_required": true}`) يتيح للمهاجم ترقية صلاحياته أو تخطّي `MFA` بتعديل الطلب أو الاستجابة عبر وكيل اعتراضي.

الأمر يشبه نموذج طلب عضوية مكتبة يكتب فيه الزائر بقلمه سطرًا إضافيًا «مدير المكتبة: نعم» فيقبله الموظف دون مراجعة. **حدّ التشبيه:** في Rust نرفض أي حقل غير متوقع عند فك التشفير نفسه (`#[serde(deny_unknown_fields)]`) ونجعل قرار الامتياز خادميًا خالصًا:

```rust
// [خارجي: يتطلب serde = { version = "1", features = ["derive"] } و serde_json = "1"]
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterRequest {
    email: String,
}

#[test]
fn rejects_extra_role_field() {
    assert!(serde_json::from_str::<RegisterRequest>(r#"{"email":"alice@example.com"}"#).is_ok());
    let injected = r#"{"email":"alice@example.com","role":"admin"}"#;
    assert!(serde_json::from_str::<RegisterRequest>(injected).is_err());
}
```

إغلاق نموذج الطلب على حقل `email` وحده يمنع حقن الصلاحيات عند طبقة تحليل `JSON` نفسها قبل وصول البيانات إلى منطق إنشاء الحساب.

## 7. تسريب رموز `OAuth 2.0 / OIDC` عبر `redirect_uri` ومخاطر وكيل `Evilginx`

مطابقة `redirect_uri` الجزئية بـ `starts_with` تسمح للمهاجم بإضافة نطاق فرعي أو مسار خبيث (`https://app.example.com/callback.evil.com`) لسرقة رمز التفويض (`Authorization Code`).

فكّر في ساعي بريد يسلم رسالة سرية لأي عنوان «يبدأ» بشارع الشركة، فيستأجر المحتال صندوقًا في «شارع الشركة الشمالي» ويستلم الرسالة! **حدّ التشبيه:** بالإضافة للمطابقة الحرفية التامة (`==`) ضد قائمة مسجّلة، نلزم **`PKCE (S256)`** (إثبات حيازة رمز التبادل) و`state` عشوائي (`256-bit CSPRNG`) ومطابقة **`iss` حرفيًا وبحساسية لحالة الأحرف (`RFC 9207`)**.

كما يجب الانتباه إلى حدٍّ مهم في مصادقة الويب: **فحص ترويسة `Origin` وحدها لا يوقف وكيل تصيّد عكسي (`AiTM`) مثل `Evilginx`**؛ لأن الوكيل يقف في المنتصف ويستطيع إعادة كتابة ترويسة `Origin` قبل تمريرها لخادمك. لإحباط `Evilginx` لا بد من ربط تشفيري للأصل عبر **`WebAuthn` (`clientDataJSON.origin` + `rpIdHash` الموقّعين من المصادِق)** أو بروتوكول أمان طبقة النقل المتبادل (**`mTLS`**) كما في [الدرس 6.1ب](01b-passkeys-argon2id-and-mfa-hardening.md).

```rust
fn is_registered_redirect(candidate_uri: &str, registered_uris: &[&str]) -> bool {
    registered_uris.contains(&candidate_uri)
}

let allowlist = ["https://app.example.com/callback"];
assert!(is_registered_redirect("https://app.example.com/callback", &allowlist));
assert!(!is_registered_redirect("https://app.example.com/callback.evil.com", &allowlist));
assert!(!is_registered_redirect("https://app.example.com/callback/../open", &allowlist));
```

المطابقة الحرفية التامة وفق `RFC 6749` تُسقط أي لاحقة نطاق مزوّرة أو اجتياز مسار قبل إصدار رمز التفويض.

## 8. تخمين رموز `OTP` ومنع تسجيل الدخول (`Brute Force` & `Login Denial`)

رمز `OTP` من 6 أرقام يُخَمَّن خلال ثوانٍ بلا سقف محاولات لكل حساب، بينما القفل الدائم بلا مهلة يتيح للمهاجم شلّ حساب الضحية عمدًا (**`Login Denial`**).

القفل الدائم يشبه كسر المفتاح داخل قفل بيت جارك لمنعه من الدخول، بينما التأخير الأسي (`Exponential Backoff`) والقفل المؤقت القصير يشبهان بوابة تتباطأ أمام المهاجم ثم تعود لطبيعتها لصاحب البيت. **حدّ التشبيه:** في [`rate_limit.rs`](../examples/level-06-web-security/src/auth/rate_limit.rs) نمرّر تعداد **`AccountPresence::{Existing, NonExistent}`** الصريح بدل `bool` لتفادي كشف وجود الحسابات:

```rust
fn backoff_secs(failed_attempts: u32) -> u64 {
    if failed_attempts == 0 {
        return 0;
    }
    (2u64 << failed_attempts.saturating_sub(1).min(6)).min(120)
}
assert_eq!((backoff_secs(0), backoff_secs(1), backoff_secs(3), backoff_secs(20)), (0, 2, 8, 120));
```

استخدام `saturating_sub` وتقييد الإزاحة عند `6` يمنعان فيضان الإزاحة الحسابية، بينما يمنع السقف `120` ثانية تحوّل الحماية إلى أداة تعطيل دائم لحساب الضحية.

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

let attacker = "https://app.example.com/callback.evil.com/steal";
let allowlist = ["https://app.example.com/callback"];
println!("naive={} strict={}", is_safe_naive(attacker), is_safe_strict(attacker, &allowlist));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`naive=true strict=false`**؛ لأن `starts_with` يقبل مسارًا إضافيًا خبيثًا أو اجتياز مسار (`/callback/../open-redirect`) ما يسرّب رمز `OAuth` للمهاجم. المطابقة الحرفية التامة ضد قائمة مسجّلة مسبقًا إلزامية في `RFC 6749`.

</details>

## تحدي

اكتب هيكل `OtpGuard` في Rust يفرض سياسة قفل صارمة ضد التخمين: يقبل رمز `OTP` صحيحًا بمقارنة ثابتة الزمن، يُبطل الرمز فورًا بعد أول نجاح (منع إعادة الاستخدام)، ويُقفل التحدّي نهائيًا بعد `3` محاولات فاشلة حتى لو أُدخل الرمز الصحيح في المحاولة الرابعة. أثبت السلوكين باستخدام `assert_eq!`.

<details><summary>الحل المقترح</summary>

> **تنبيه أمني:** استخدام `std::hint::black_box` هنا توضيح تعليمي بالمكتبة القياسية فقط ولا يوفّر ضمانًا تشفيريًا للزمن الثابت؛ في الإنتاج استخدم **`subtle::ConstantTimeEq`** (انظر الملحق أدناه).

```rust
#[derive(Debug, PartialEq, Eq)]
enum OtpGuardError {
    LockedOrConsumed,
}

pub struct OtpGuard {
    expected_code: [u8; 6],
    failed_attempts: u8,
    consumed: bool,
}

impl OtpGuard {
    const MAX_ATTEMPTS: u8 = 3;

    pub fn new(expected_code: [u8; 6]) -> Self {
        Self { expected_code, failed_attempts: 0, consumed: false }
    }
    pub fn verify(&mut self, candidate_code: &[u8]) -> Result<bool, OtpGuardError> {
        if self.consumed || self.failed_attempts >= Self::MAX_ATTEMPTS {
            return Err(OtpGuardError::LockedOrConsumed);
        }
        let diff = self.expected_code.iter().zip(candidate_code).fold(0u8, |acc, (&lhs, &rhs)| {
            acc | std::hint::black_box(lhs ^ rhs)
        });
        if candidate_code.len() == self.expected_code.len() && std::hint::black_box(diff) == 0 {
            self.consumed = true;
            Ok(true)
        } else {
            self.failed_attempts = self.failed_attempts.saturating_add(1);
            Ok(false)
        }
    }
}

let mut single_use = OtpGuard::new(*b"482910");
assert_eq!(single_use.verify(b"482910"), Ok(true));
assert_eq!(single_use.verify(b"482910"), Err(OtpGuardError::LockedOrConsumed));
let mut brute = OtpGuard::new(*b"482910");
for bad in [b"000001", b"000002", b"000003"] {
    assert_eq!(brute.verify(bad), Ok(false));
}
assert_eq!(brute.verify(b"482910"), Err(OtpGuardError::LockedOrConsumed));
```

بفصل حالتي الاستهلاك (`consumed`) وبلوغ سقف الإخفاقات (`failed_attempts >= 3`) يضمن `OtpGuard` أن الرمز الصحيح لا يُعاد استخدامه أبدًا وأن المحاولة الرابعة تُرفض حتى لو حملت الرمز السليم.

</details>

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

بعد إتقان تطبيع الهوية والمقارنة ثابتة الزمن وآلة حالة المصادقة (`Typestate`) وحماية `OAuth 2.0 / OIDC` ورموز `OTP` أعلاه، يجمع هذا الملحق البنية المرجعية الكاملة لمدقّقات `MFA`، ومصفوفة هجمات `JWT`، وضوابط الإنتاج لـ `SAML` ودورة حياة الجلسات وتدقيق `JWT` الزمني:

### 1. البنية المرجعية الكاملة لآلة حالة `MFA` عبر `level_06_web_security::auth`

في الإنتاج نفوّض آلة حالة المصادقة بالكامل إلى حزمة **`level_06_web_security::auth`** (`AuthSession` و`ConstantTimePasswordVerifier` و`ConstantTimeOtpVerifier`)؛ حيث تُغلَّف الأسرار داخليًا بـ `SecretString` (تصفير تلقائي عبر `ZeroizeOnDrop` بلا `unsafe`)، وتُقارن عبر **`subtle::ConstantTimeEq`**، ويُدوَّر معرّف الجلسة بـ `CSPRNG` تلقائيًا عند كل انتقال:

```rust
// [خارجي: يتطلب level_06_web_security]
mod auth_machine {
    use level_06_web_security::auth::{
        AuthSession, ConstantTimeOtpVerifier, ConstantTimePasswordVerifier, MfaVerified,
        PasswordVerified, SessionError,
    };

    pub fn login(
        initial_session_id: &str,
        candidate_password: &str,
    ) -> Result<AuthSession<PasswordVerified>, SessionError> {
        let password_verifier = ConstantTimePasswordVerifier::new("s3cr3t-pass")?;
        AuthSession::new(initial_session_id)?
            .verify_password(candidate_password, &password_verifier)
    }

    pub fn step_up(
        password_session: AuthSession<PasswordVerified>,
        candidate_otp: &str,
    ) -> Result<AuthSession<MfaVerified>, SessionError> {
        let otp_verifier = ConstantTimeOtpVerifier::new("482910")?;
        password_session.verify_mfa(candidate_otp, &otp_verifier)
    }
}

#[test]
fn mfa_typestate_rotates_and_redacts() {
    let initial_id = "session-initial-1";
    assert!(auth_machine::login(initial_id, "wrong-password").is_err());
    let primary = auth_machine::login(initial_id, "s3cr3t-pass").unwrap();
    let primary_id = primary.session_id().to_string();
    assert_ne!(primary_id, initial_id);
    let mfa = auth_machine::step_up(primary, "482910").unwrap();
    assert_ne!(mfa.session_id(), primary_id);
    assert_eq!(mfa.perform_privileged_action("rotate"), "[REDACTED]:rotate");
}
```

يُثبت الاختبار التدوير المزدوج لمعرّف الجلسة عند كل انتقال، ورفض كلمة المرور الخاطئة بفشل مغلق، وحجب المعرّف بـ `"[REDACTED]"` في إيصال العملية الحساسة؛ وراجع التنفيذ المرجعي الكامل في [`examples/level-06-web-security/src/auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs) عبر `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security auth`.

### 2. المصفوفة القياسية لهجمات `JWT` والدفاع في `token-primitives`

> **توزيع المرجعيات:** يمتلك هذا القسم مصفوفة هجمات `JWT`؛ بينما يمتلك [5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) تكامل `Axum`/`Tower` وتدوير **`JWKS`** (مفاتيح `JSON` العامة) وإلغاء `jti`، ويمتلك [9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md) صيغ التوقيع `JWS` والتشفير `JWE` وتأطير `PAE` ومقارنة `JWT` مقابل الرموز الأمنية `PASETO v4`.

قبل قراءة الجدول، تذكّر أن ترويسة `JWT` (`Header`) قادمة من العميل وغير موثوقة قبل التحقق من التوقيع؛ وتحتوي حقولًا مثل `alg` (الخوارزمية)، و`kid` (معرّف المفتاح)، و`jku`/`x5u` (روابط جلب المفاتيح)، و`typ` (نوع الرمز)، و`crit` (الامتدادات الحرجة)، بينما تحمل الحمولة ادعاءات زمنية مثل `exp` (الانتهاء) و`nbf` (ليس قبل) و`iat` (وقت الإصدار):

| هجوم `JWT` | كيف يحدث الاستغلال؟ | الكشف في التدقيق | الدفاع الصارم في Rust (`token-primitives`) |
| --- | --- | --- | --- |
| **`alg: none`** | يغيّر المهاجم الترويسة إلى `{"alg":"none"}` ويحذف التوقيع، فتقبل المكتبة الرمز بلا تحقق | إرسال رمز بـ `alg: none` وتوقيع فارغ | تثبيت الخوارزمية عبر `SafeJwtHeader::eddsa()` وإثبات `ValidatedJwtHeader::validate_eddsa` أحادي التحليل، وفي `HS256` التحقق بأولوية المصادقة (`MAC-First`) عبر `verify_jwt_hs256` |
| **خلط `RS256 → HS256`** | يغيّر المهاجم `alg` إلى `HS256` ويوقّع الرمز بالمفتاح **العام** كسرّ توقيع متماثل `HMAC` | استخراج `JWKS` العام وتوقيع رمز `HS256` به | فصل أنواع المفاتيح (`DecodingKey::from_rsa_pem` مع `Algorithm::RS256` فقط) ومنع خلط المتماثل وغير المتماثل |
| **حقن `jku` / `x5u`** | توجيه `jku` أو `x5u` نحو خادم المهاجم لجلب مفاتيح توقيع خبيثة | فحص قبول `jku`/`x5u` خارجي أو منفذ صفري | رفض `jku`/`x5u` والحقول المجهولة عبر `#[serde(deny_unknown_fields)]`، أو فرض قائمة مضيفين عبر `is_allowed_https_url_with_ports` |
| **حقن `kid`** | حقن `kid: "."` أو `../../dev/null` أو حقن SQL لاختيار مفتاح يتحكم به المهاجم | فحص قبول `kid == "."` أو رموز مسار/SQL | رفض `kid == "."` ورموز المسار/SQL والبحث عن `kid` حصرًا داخل `HashMap` محلية ثابتة |
| **تجاهل `crit` أو خلط `typ`** | حقن `crit: null` أو `crit: []` لتجاوز قيد أمني، أو تمرير `ID Token` مكان `Access Token` | إرسال `crit: []` أو `typ: "id_token"` نحو API | رفض `crit: null`/`[]` وأي `crit` غير مدعوم بفشل مغلق، ومقارنة `typ` دون حساسية لحالة الأحرف (`at+jwt`) |
| **الادعاءات الزمنية (`exp`/`nbf`/`iat`)** | إعادة رمز منتهٍ أو نافذة معكوسة `nbf >= exp` أو `iat` مستقبلي أو عمر مفرط | إرسال رمز بـ `nbf >= exp` أو `iat > now + 30s` | فرض `leeway <= 30s` (`DEFAULT_JWT_MAX_LEEWAY_SECS`) و`nbf < exp` و`iat < exp` وسقف عمر `3_600s` (`DEFAULT_JWT_MAX_TOKEN_AGE_SECS`) |
| **حقن `null` في `nbf`/`iat`** | تمرير `"nbf": null` أو `"iat": null` لتجاوز فحص الحقل الاختياري في محلّلات متساهلة | إرسال رمز يحوي `"nbf": null` وفحص قبوله | رفض `null` صراحةً عبر `deserialize_non_null_u64` لمنع تفريغ الادعاءات الزمنية |

### 3. ثغرات `SAML → ATO` ومعرّف `Okta` المشترك (`Shared Okta App ID`)

- **تغليف توقيع XML (`XML Signature Wrapping — XSW`):** يوقّع `SAML` عنصر `<Assertion>` محدّدًا بـ `ID`؛ فيضيف المهاجم عنصر `<Assertion>` مزوّرًا ببريد الضحية ويبقي الموقّع في موضع آخر، فيتحقق المدقّق من الثاني ويقرأ التطبيق الأول! **الدفاع:** استخرج الهوية من العقدة الموقَّعة نفسها وارفض تعدد `<Assertion>`.
- **حقن التعليقات وإعادة الإرسال:** ارفض تعليقات XML داخل `NameID` (مثل `victim@corp.com<!---->evil.com`) وخزّن `AssertionID` في ذاكرة تخزين مؤقت موزّعة (`Redis`/`redb`) حتى `NotOnOrAfter` لمنع الإعادة.
- **عزل مزوّد الهوية (`IdP`) متعدد المستأجرين (`Shared Okta App ID`):** اربط كل مستأجر بسجل `{ tenant_id, idp_entity_id, x509_cert_fingerprint, allowed_domains }` مع مطابقة `idp_entity_id` (المُصدِر) **حرفيًا وبحساسية لحالة الأحرف (`==`)** حتى لا ينتحل مدير في مستأجر آخر بريد `@tenant-a.com`.

### 4. دورة حياة الجلسة: الإنتروبيا والمهلات والحدّ المختوم (`session-primitives`)

- **التوليد والتخزين المُعمّى:** ولّد معرّفات الجلسة عبر `getrandom::fill` داخل `Zeroizing<[u8; 32]>` (`256` بت / `64` محرفًا سداسيًا) عند كل انتقال امتياز، وخزّنها في [`BlindedSessionRegistry`](../examples/session-primitives/src/registry.rs) ضمن [`session-primitives`](../examples/session-primitives/src/lib.rs) حتى لا يبقى أي رمز خام في الذاكرة.
- **المهلات (`Idle` و`Absolute`) والعلامة المائية الرتيبة:** افرض مهلة خمول (`15–30` دقيقة) ومهلة مطلقة (`8–24` ساعة)، واحسب المهلة في `ttl-store` عبر `FutureDeadline::after(now_unix, ttl_secs)` لرفض فيضان `u64::MAX` مع منع إحياء الجلسات عند تراجع الساعة.
- **الإبطال الخادمي والحدّ المختوم المشترك:** احذف الجلسة أو دوّرها ذرّيًا فور الخروج أو تغيير كلمة المرور، ووحّد مسار التحقق وسكّ القدرات عبر [`AuthIssuer`](../examples/session-primitives/src/adapter.rs) و[`SessionAdapter`](../examples/session-primitives/src/adapter.rs) و[`SessionVerifier`](../examples/session-primitives/src/adapter.rs) في `level-05-web-db` و`level-06-web-security` و`graphql-guard-primitives`.

### 5. حدود `jsonwebtoken::Validation::new` الافتراضية

- يثبّت `Validation::new(alg)` الخوارزمية ويفحص `exp` فقط (بمهلة `leeway = 60s`)، لكنه **لا يُلزم** `iat` أو `nbf` ولا يفحص `nbf < exp` أو سقف العمر.
- تجمع [`examples/level-06-web-security/src/auth.rs`](../examples/level-06-web-security/src/auth.rs) (`AuthError`) دفاعات المصادقة وإعادة تصدير `JWT` (المفوَّضة إلى [`token-primitives`](../examples/token-primitives/src/lib.rs)) و[`otp.rs`](../examples/level-06-web-security/src/auth/otp.rs) (`verify_otp_constant_time`).

### 6. أنماط الفشل الإنتاجية في `OAuth/OIDC` وإبطال الجلسات الموزّعة

| نمط الفشل في الإنتاج | سبب الكسر الأمني | الثابت الهندسي المطلوب في Rust |
| --- | --- | --- |
| **خلط مُصدِر `OAuth` (`Mix-Up Attack`)** | تطبيق يدعم أكثر من `IdP` يعيد استخدام مسار `callback` واحد دون التحقق من `iss` (`RFC 9207`) فيرسل `code` إلى المُصدِر الخاطئ | ربط `state` المولّد بـ `CSPRNG` بـ `{ idp_id, pkce_verifier, nonce, redirect_uri }` داخل الجلسة ومطابقة `iss` حرفيًا وبحساسية لحالة الأحرف (`==`) قبل تبديل `code` |
| **سباق إبطال الجلسة الموزّعة (`Split-Brain Revocation`)** | تغيير كلمة المرور يحذف الجلسة من قاعدة البيانات، لكن عقدة خلفية أو `JWT` قصير العمر يواصل قبول الهوية لعدة دقائق | تخزين `session_version` في ذاكرة تخزين مؤقت مركزية سريعة بمدة بقاء (`TTL`) قصيرة، وفرض إعادة تحقق على المسارات الحساسة (`re-auth` قبل تغيير البريد أو `MFA`) |
| **إعادة تشغيل رمز التحديث (`Refresh Token Replay`)** | سرقة `Refresh Token` من متصفح أو سجل واستخدامه بعد تدويره دون كشف العائلة المخترقة | تتبّع `family_id`؛ عند وصول `Refresh Token` مستهلَك سابقًا يُبطَل **كامل العائلة** فورًا ويُسجَّل تنبيه `ATO` |
| **كشف وجود الحساب عبر زمن الخطأ (`Account Enumeration`)** | ردّ `404` سريع للبريد غير الموجود مقابل حساب تجزئة بطيء للموجود يكشف قائمة العملاء | توحيد رسالة ورمز الخطأ وزمن الاستجابة عبر `Dummy Hash` (كما في [6.1ب](01b-passkeys-argon2id-and-mfa-hardening.md)) وتأخير متوازن على مسارات التسجيل والاسترداد |

---

- اجعل مراحل المصادقة وترقية `MFA` **أنواعًا مختومة بـ `Typestate`** مع مدقّقات مختومة (`mod sealed`) وتدوير معرّف الجلسة بـ `256-bit CSPRNG` عند كل انتقال (وفق معيار `OWASP ASVS V3.2.1`) دون طباعة أي سرّ خام.
- ثبّت خوارزمية ومفاتيح `JWT` على الخادم، واربط `SAML IdP` بنطاق المستأجر وشهادته، وافرض `PKCE (S256)` والمطابقة الحرفية الحساسة لحالة الأحرف لكلٍّ من `redirect_uri` و`issuer`.
- طبّع معرّفات الهوية بـ `CanonicalSubjectId` دون تحويل `issuer` لأحرف صغيرة، واحمِ رموز `OTP` بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`) وقفل صارم لكل حساب وإبطال فوري بعد أول استخدام.

**المصادر:** [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)، [PortSwigger Authentication & JWT/OAuth Labs](https://portswigger.net/web-security/authentication)، [RFC 8725 — JWT Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/subtle`](https://docs.rs/subtle/) | **السابق:** [5.5 دليل التحصين المتقدّم للإنتاج في المستوى 5](../level-05-web-and-databases/advanced-hardening.md) | **التالي:** [6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) | **الدليل:** [دليل المستوى](./README.md)
