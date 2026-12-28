# 6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)

المصادقة الآمنة ليست مجرّد مقارنة لكلمة مرور، بل **آلة حالة حتمية (`Deterministic State Machine`)** تثبت هوية المستخدم عبر حدود الثقة. أي ثغرة تسمح بتجاوز خطوة واحدة — مثل قبول توقيع فارغ في **`JWT` (رمز مصادقة موقّع — `JSON Web Token`)** أو تخطّي **المصادقة متعددة العوامل (`MFA` — Multi-Factor Authentication)** أو خلط الهويات — تفتح باب **الاستيلاء الكامل على الحساب (`ATO` — Account Takeover)**.

**خريطة الدرس:** هجوم تجاوز `MFA` على `Axum` وإغلاقه ← تطبيع الهوية (`CanonicalSubjectId`) ← المقارنة ثابتة الزمن (`ct_eq`) ← حجب الأسرار (`Redacted<T>`) ← السمة المختومة (`mod sealed`) و`::<T>` ← آلة `Typestate` مع `Session<Primary>` و`Session<StepUp>` ← تجاوز التسجيل ← تسريب `OAuth/OIDC` (بروتوكول التفويض المفتوح) ← تخمين رمز لمرة واحدة (`OTP`) ← ملحق التحصين الإنتاجي (ومصفوفة `JWT`).

- **الدروس المرتبطة:** [الدرس 6.1ب: `WebAuthn` (مصادقة الويب بالمفاتيح المشفّرة) و`Argon2id` (خوارزمية تجزئة كلمات المرور المقاومة للذاكرة) ومزالق `MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) و[الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](01c-account-recovery-and-enterprise-identity.md).
- **حدود الملكية (`6.1`):** يمتلك هذا الدرس **هجمات الاستيلاء على الحسابات (`ATO`)** ومصفوفة هجمات `JWT` و`SAML` (لغة تأكيد ترميز الأمن) و`OAuth` (بروتوكول التفويض المفتوح) و`MFA`.
- **التكامل مع المستويات الأخرى:** تدفقات الويب (`OAuth2`/`OIDC` — بروتوكول الهوية المفتوح — و`Axum`) في [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) ومفاتيح API في [5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)، والتشفير السلكي وتأطير ما قبل المصادقة (**`PAE`** — أسلوب تغليف الحقول بأطوالها قبل التوقيع لمنع تصادم الحقول) في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
- **الحزمة المرجعية والمختبر:** راجع [`src/auth.rs`](../examples/level-06-web-security/src/auth.rs) و[`src/auth/email.rs`](../examples/level-06-web-security/src/auth/email.rs) و[`src/auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs) في [`level-06-web-security`](../examples/level-06-web-security/)، وطبّق تمارين البداية (`constant_time_eq`، `CanonicalEmail`، `AuthSession<State>`) في [`src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs).

## 0. الهجوم أولًا: تجاوز `MFA` عمليًا ثم إغلاقه في `Axum`

**المشكلة:** كيف يمنع خادم `Axum` مهاجمًا يملك جلسة دخول أولية من القفز مباشرةً إلى مسارات حساسة قبل إتمام التحقق من العامل الثاني (`MFA`)؟

**التشبيه:** تخيّل **خزنة بنك ذات بابين متتاليين** — باب أول يُفتح ببطاقة الموظف (`Primary`) وباب داخلي لا يُفتح إلا ببصمته (`StepUp`)؛ معاملة الجلستين كحالة واحدة تشبه منح حامل البطاقة مفتاح الخزنة الداخلية مباشرةً؛ ويتوقف التشبيه لأن خادم الويب يتحقّق من الترويسة مع كل طلب `HTTP` مستقل.

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

**التشبيه:** فحص البادئة هنا كحارس يسمح بدخول غرفة الخزنة ببطاقة الاستقبال نفسها دون التحقّق من التصريح الأمني الإضافي؛ ويتوقف التشبيه لأن خطأ الخادم ينشأ من خلط حالتي الترويسة في شرط واحد.

تخيّل خادم **`Axum`** يحمي المسار الحساس `GET /admin/keys` بترويسة `x-session`. اكتفى المطوّر بفحص وجود جلسة تبدأ بـ `primary-` أو `stepup-` ونسي اشتراط إتمام **`MFA`** قبل تدوير مفاتيح التوقيع:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};

async fn rotate_keys(headers: HeaderMap) -> Result<&'static str, StatusCode> {
    let tok = headers.get("x-session").and_then(|v| v.to_str().ok()).unwrap_or("");
    if tok.starts_with("primary-") || tok.starts_with("stepup-") {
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

**ما يحدث خطوة خطوة:**
1. يستخرج المعالج `rotate_keys` قيمة ترويسة `"x-session"` من `HeaderMap` ويحوّلها إلى `&str` عبر `.and_then(|v| v.to_str().ok()).unwrap_or("")`.
2. يقبل الشرط `tok.starts_with("primary-") || tok.starts_with("stepup-")` الجلسة الأولية والمرقّاة معًا، فيُنفّذ تدوير المفاتيح ويعيد `Ok("signing key rotated")` (`200 OK`) بلا `MFA`.
3. لا يُعيد `Err(StatusCode::UNAUTHORIZED)` إلا عند غياب البادئتين، ما يفتح ثغرة تجاوز `MFA` على مسار `/admin/keys`.

### الخطوة 2 — الاستغلال الفعلي (`curl`)

يمتلك مهاجم جلسة أولية مسروقة `primary-4c1b` (اجتازت كلمة المرور فقط ولم تجتز `MFA`). يرسل الطلب التالي فيستجيب الخادم المصاب بـ `200 OK` ويُدوّر المفاتيح:

```bash
curl -i -H "x-session: primary-4c1b" http://127.0.0.1:3000/admin/keys
# HTTP/1.1 200 OK
# signing key rotated
```

### الخطوة 3 — لماذا نجح الهجوم وكيف نغلقه معماريًا؟

**التشبيه:** فصل حالات `match` يشبه ثلاث بوابات مميّزة: مفتاح الخزنة يفتح (`200`)، وبطاقة الاستقبال تُوقف عند الباب (`403`)، ومن لا يملك بطاقة يُعاد للخارج (`401`)؛ ويتوقف التشبيه لأن التطبيق الإنتاجي يتحقّق من الجلسة في مخزن خادمي لا بنص ثابت.

نجح الهجوم لأن الخادم عامل «الجلسة الأولية» و«الجلسة المرقّاة بـ `MFA`» كحالة واحدة. الإصلاح الصارم على حدود **`HTTP`** يفصل بين ثلاث حالات متمايزة: جلسة مكتملة `MFA` (`200 OK`)، وجلسة أولية ناقصة (`403 Forbidden`)، وطلب بلا جلسة صالحة (`401 Unauthorized`):

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};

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

**ما يحدث خطوة خطوة:**
1. يطابق `rotate_keys` قيمة ترويسة `"x-session"` ضد ثلاث حالات منفصلة عبر `match` بدل فحص بادئة عامة.
2. لا يُعيد `Ok("signing key rotated")` (`200 OK`) إلا لجلسة `Some("stepup-9f2a")` التي أتمّت ترقية `MFA`.
3. تُرفض الجلسة الأولية `Some("primary-4c1b")` بـ `StatusCode::FORBIDDEN` (`403`)، وتُرفض أي قيمة أخرى أو غائبة في الذراع `_` بـ `StatusCode::UNAUTHORIZED` (`401`).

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

**المشكلة في جملة:** مقارنة معرّفات المستخدمين القادمة من **`OIDC` (`OpenID Connect`)** أو **`SAML`** كنصوص خام تسمح بإدراج محارف `Unicode` خفية (مثل `\u{200B}`) أو تصادم معرّف `sub` بين مزوّدَين مختلفين (**`Pre-Hijacking`**).

**تشبيه حسي واضح:** فكّر في جواز سفر دولي: رقم الجواز وحده لا يكفي للتمييز لأن دولتين قد تصدران الرقم نفسه؛ لذلك ندمج «رمز الدولة (`issuer`) + رقم الجواز (`subject`)» مع رفض أي حبر خفي أو مسافات وهمية. **حدّ التشبيه:** هنا لا نعتمد على ثقة بصرية بل نفحص كل بايت رقميًا قبل قبول المعرّف.

**كود قصير:** أولًا نرفض المحارف غير القياسية ونقسم عند `#` ونوحّد حالة المُصدِر فقط مع إبقاء `subject` حساسًا لحالة الأحرف (`OIDC Core §5.7`):

```rust
fn split_canonical_identity(raw: &str) -> Result<(String, String), &'static str> {
    let trimmed = raw.trim();
    let has_bad = |b: u8| b.is_ascii_control() || b.is_ascii_whitespace();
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

**ما يحدث خطوة خطوة:**
1. تزيل `split_canonical_identity` المسافات الطرفية بـ `raw.trim()` وترفض النص الفارغ أو أي محرف غير `ASCII` أو محرف تحكم/مسافة عبر `has_bad`.
2. تقسم `trimmed.split_once('#')` النص إلى `raw_issuer` و`subject`، وتُعيد `Err("missing #")` إذا غاب الفاصل.
3. تزيل الشرطات الطرفية وتوحّد حالة الأحرف للمُصدِر فقط عبر `trim_end_matches('/').to_ascii_lowercase()` مع إبقاء `subject` حساسًا لحالة الأحرف (`"usr_9A2f"`).

ثانيًا، نفرض حدود الطول (`1..=128` للمُصدِر و`1..=192` للموضوع) ونرفض `..` داخل المُصدِر قبل تغليف المعرّف في **`CanonicalSubjectId`**:

```rust
struct CanonicalSubjectId(String);
impl CanonicalSubjectId {
    fn from_parts(iss: &str, sub: &str) -> Result<Self, &'static str> {
        let ok_i = (1..=128).contains(&iss.len()) && !iss.contains("..")
            && iss.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_/:".contains(&b));
        let ok_s = (1..=192).contains(&sub.len())
            && sub.bytes().all(|b| b.is_ascii_graphic() && b != b'#' && b != b'/');
        (ok_i && ok_s).then(|| Self(format!("{iss}#{sub}"))).ok_or("malformed")
    }
}
let id = CanonicalSubjectId::from_parts("idp.corp.example", "usr_9A2f-41").unwrap();
assert!(CanonicalSubjectId::from_parts("idp..corp.example", "usr1").is_err());
println!("CanonicalSubjectId verified: {}", id.0);
// CanonicalSubjectId verified: idp.corp.example#usr_9A2f-41
```

**ما يحدث خطوة خطوة:**
1. تفحص `CanonicalSubjectId::from_parts` طول `iss` ضمن `1..=128` وتمنع تتابع `..` وتقصر بايتاته على الأبجدية الرقمية و`.-_/:`.
2. تفحص طول `sub` ضمن `1..=192` وتقصر بايتاته على `is_ascii_graphic()` دون `#` أو `/`.
3. لا تبني الغلاف `Self(format!("{iss}#{sub}"))` إلا عند تحقق `ok_i && ok_s` معًا، وإلا ترفض بـ `Err("malformed")`.

بعد أن ضمنا سلامة معرّف الهوية، ننتقل إلى مقارنة الأسرار ورموز التحقق دون تسريب معلومات عبر زمن التنفيذ.

---

## 2. المقارنة ثابتة الزمن (`Constant-Time`) لرموز التحقق

**المشكلة في جملة:** المقارنة العادية (`==`) تتوقف فور أول بايت مختلف، ما يفتح **قناة توقيت جانبية (`Timing Side-Channel`)** تسمح للمهاجم بتخمين رمز **`OTP` (`One-Time Password`)** بايتًا بعد بايت.

**تشبيه حسي واضح:** قارن بين خبير أقفال يسمع «طقطقة» كل مسمار على حدة فيعرف الرقم الصحيح فورًا، وبين قفل رقمي لا يصدر أي إشارة إلا بعد إدخال الأرقام معًا. **حدّ التشبيه:** توثّق `rustc 1.100.1` أن **`std::hint::black_box`** أداة قياس أداء تعليمية بلا ضمان تشفيري لثبات الزمن، لذا نستخدمها هنا للشرح بالمكتبة القياسية فقط، أما الإنتاج فيتطلب **`subtle::ConstantTimeEq`**.

**كود قصير:** نفحص جميع البايتات بتراكم `XOR` (`^`) داخل **`std::hint::black_box`** كتوضيح تعليمي بالمكتبة القياسية فقط (لا كضمان تشفيري إنتاجي):

```rust
// توضيح تعليمي بالمكتبة القياسية فقط — للإنتاج استخدم `subtle::ConstantTimeEq`.
fn ct_eq_tag(expected: &[u8], provided: &[u8]) -> bool {
    if expected.len() != provided.len() {
        return false;
    }
    let diff = expected.iter().zip(provided).fold(0u8, |acc, (&a, &b)| {
        acc | std::hint::black_box(a ^ b)
    });
    std::hint::black_box(diff) == 0
}
let (ok, bad) = (ct_eq_tag(b"otp-930174", b"otp-930174"), ct_eq_tag(b"otp-930174", b"otp-930175"));
assert!(ok && !bad);
println!("constant-time check => ok={ok} bad={bad}");
// constant-time check => ok=true bad=false
```

**ما يحدث خطوة خطوة:**
1. تتحقق `ct_eq_tag` أولًا من تساوي طولَي `expected` و`provided` وتعيد `false` فورًا عند اختلافهما.
2. تمرّ `expected.iter().zip(provided).fold(0u8, ...)` على كل زوج بايتات وتراكم فروق `a ^ b` داخل `std::hint::black_box` كوسيلة إيضاح تعليمية بالمكتبة القياسية (دون ضمان تشفيري ضد تحسينات المعالج/المترجم).
3. تفحص `std::hint::black_box(diff) == 0` في النهاية لتعيد `true` لـ `"otp-930174"` و`false` عند اختلاف آخر بايت (`"otp-930175"`).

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

**ما يحدث خطوة خطوة:**
1. تستدعي `verify_otp_ct` التحقق من تساوي الطول `expected.len() == provided.len()` أولًا ثم تقارن البايتات عبر `expected.ct_eq(provided)` من حزمة `subtle` بزمن ثابت مقاوم لتحسينات المترجم.
2. يحوّل `bool::from(...)` نتيجة `subtle::Choice` إلى قيمة منطقية في النهاية فقط، وتؤكد دالة الاختبار قبول الرمز المطابق `b"482910"` ورفض الرمز المختلف بآخر رقم `b"482911"`.

الآن وقد أحكمنا المقارنة نفسها، كيف نحمي معرّفات الجلسة والأسرار من التسرّب العرضي إلى السجلات (`Logs`)؟

---

## 3. حجب الأسرار ومعرّفات الجلسة عبر `Redacted<T>`

**المشكلة في جملة:** اشتقاق السمة التلقائي **`#[derive(Debug)]`** يطبع كل حقول الهيكل بنص صريح، ما يسرّب معرّفات الجلسة ومفاتيح API مباشرة إلى سجلات `tracing` ورسائل `panic!`.

**تشبيه حسي واضح:** `Redacted<T>` مثل ظرف ورقي معتم يحمل ملصق `[REDACTED]` من الخارج؛ يمكنك تمريره وتسجيله في الدفاتر دون أن يرى أحد ما بداخله، ولا يُفتح إلا بمقص صريح واحد (`reveal`) عند نقطة الاستخدام. **حدّ التشبيه:** إخفاء النص في السجلات لا يمسح الذاكرة وحده؛ لذا نضيف `ZeroizeOnDrop` في الإنتاج.

**كود قصير:** أولًا نعرّف غلاف **`Redacted<T>`** ببوابة بناء (`wrap`) وبوابة قراءة صريحة (`reveal`) فقط:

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

**ما يحدث خطوة خطوة:**
1. يغلّف `Redacted::wrap` القيمة السرية داخل حقل صفّي خاص `0` فلا تصل إليها أي شيفرة خارجية مباشرةً.
2. لا يُستخرج مرجع السرّ `&T` إلا باستدعاء الدالة الصريحة `reveal(&self)`، ما يجعل كل نقطة كشف واضحة في مراجعة الكود.
3. يثبت التوكيد `assert_eq!(*api_token.reveal(), "sk_live_secret_token")` أن القيمة الأصلية محفوظة بدقة خلف البوابة الصريحة.

ثانيًا، نطبّق سمة **`fmt::Debug`** يدويًا لطباعة `"[REDACTED]"` دائمًا بدل القيمة الخام عند التنقيح:

```rust
use std::fmt;

struct Redacted<T>(T);

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

let tok = Redacted("sk_live_secret_token");
assert_eq!(format!("{tok:?}"), "[REDACTED]");
```

**ما يحدث خطوة خطوة:**
1. يطبّق `fmt::Debug` على `Redacted<T>` كتابة النص الثابت `"[REDACTED]"` عبر `f.write_str` بدل طباعة الحقل `self.0`.
2. يثبت `assert_eq!` أن تنسيق التنقيح `format!("{tok:?}")` يعيد `"[REDACTED]"` دون كشف السرّ.

وبالطريقة نفسها نطبّق **`fmt::Display`** بحيث تحجب سجلات `println!` و`tracing` القيمة الخام تلقائيًا:

```rust
use std::fmt;

struct Redacted<T>(T);

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

let tok = Redacted("sk_live_secret_token");
println!("logged token={tok}");
// logged token=[REDACTED]
```

**ما يحدث خطوة خطوة:**
1. يستبدل `fmt::Display` محتوى الحقل السري بالوسم الثابت `"[REDACTED]"` عند أي عرض نصي.
2. عند تمرير `tok` إلى `println!`، يُطبع `logged token=[REDACTED]` دون تسريب السرّ الخام.

> **ملاحظة إنتاجية:** في [`src/auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs) ومختبر [`ex-06-web-security`](../exercises/ex-06-web-security/src/auth_access.rs) نُقرن حجب `Debug` بأغلفة `SecretString` و `CtDigest32` من [`secret-primitives`](../examples/secret-primitives/src/lib.rs) (`ZeroizeOnDrop` تحت `#![forbid(unsafe_code)]`)، مع تجنّب كشف تصفير حيّ يكسر ثوابت البناء (`SessionId` و `NonEmptySecret`).

وينطبق المنع نفسه على **تعدادات (`enum`) الأسرار** والبنى الحاضنة لها: لا تشتق عليها `Debug`/`Clone`/`PartialEq`/`Eq`، بل غلّف حقولها السرية بـ `SecretString` أو `CtDigest32` لضمان التصفير عند الإسقاط.

---

## 4. نمط السمة المختومة (`mod sealed`) ومستويات الثقة

**المشكلة في جملة:** إذا كانت سمة مستوى الثقة أو مدقّق `MFA` مفتوحة للجميع، يستطيع أي كود خارجي تنفيذها بمدقّق وهمي يعيد `true` دائمًا وتجاوز المصادقة بالكامل.

**تشبيه حسي واضح:** السمة المختومة تشبه ختم جوازات رسمي: كل موظف حدود يستطيع فحص الختم وقراءته، لكن لا يستطيع أحد خارج وزارة الداخلية طباعة ختم جديد. **حدّ التشبيه:** الختم يمنع التنفيذ الخارجي وقت الترجمة، أما حماية البيانات القادمة من الشبكة فتظل مسؤولية نقطة التحقق على حدود `HTTP`.

نستخدم هنا صيغة `require_tier::<tiers::Primary>()` لتحديد مستوى الثقة صراحةً (راجع [الدرس 1.1](../level-01-foundations/01-cargo-variables-and-types.md) و[الدرس 2.2](../level-02-domain-and-abstractions/02-generics-and-trait-bounds.md) لصيغة تحديد النوع الصريح).

**كود قصير:** نضع سمة فارغة `pub trait Sealed {}` داخل وحدة خاصة `mod sealed`، ونجعل كل مستوى ثقة وحدة بحقل خاص `()` يمنع بناءها من الخارج:

```rust
mod tiers {
    mod sealed { pub trait Sealed {} }
    pub trait TrustTier: sealed::Sealed {}
    pub struct Primary(());
    pub struct StepUp(());
    impl sealed::Sealed for Primary {}
    impl sealed::Sealed for StepUp {}
    impl TrustTier for Primary {}
    impl TrustTier for StepUp {}
}
fn require_tier<T: tiers::TrustTier>() {
}
require_tier::<tiers::Primary>();
require_tier::<tiers::StepUp>();
```

**ما يحدث خطوة خطوة:**
1. تُعلن الوحدة الخاصة `mod sealed` السمة `pub trait Sealed {}` وتجعلها سمةً فائقة لـ `TrustTier: sealed::Sealed` فتمنع أي وحدة خارجية من تنفيذها.
2. يحمل كلٌ من `Primary(())` و`StepUp(())` حقلًا صفريًا خاصًا `()` يمنع إنشاءهما من خارج `mod tiers`.
3. تقيّد `require_tier::<T: tiers::TrustTier>()` معاملها بالمستويات المختومة فقط، فتمرّ `tiers::Primary` و`tiers::StepUp` بصفر كلفة تشغيلية.

بالمثل، نختم مدقّق العامل الثاني (**`StepUpVerifier`**) بحقل خاص (`OtpCheck`) داخل وحدة خاصة بحيث يُسترجع عبر `lookup_verifiers` فقط (ونستخدم `std::hint::black_box` هنا للتوضيح التعليمي بالمكتبة القياسية، بينما نعتمد `subtle::ConstantTimeEq` في الإنتاج والملحق):

```rust
mod verifiers {
    pub struct OtpCheck([u8; 6]);
    impl OtpCheck {
        pub fn verify(&self, c: &[u8]) -> bool {
            let d = self.0.iter().zip(c)
                .fold(0u8, |a, (x, y)| a | std::hint::black_box(x ^ y));
            c.len() == 6 && std::hint::black_box(d) == 0
        }
    }
    pub fn lookup_verifiers(u: &str) -> Option<OtpCheck> {
        (u == "alice").then_some(OtpCheck(*b"482910"))
    }
}
assert!(verifiers::lookup_verifiers("alice").unwrap().verify(b"482910"));
```

**ما يحدث خطوة خطوة:**
1. يُخفي `mod verifiers` مصفوفة الرمز `[u8; 6]` داخل حقل `OtpCheck` الخاص، فلا يُبنى إلا عبر `verifiers::lookup_verifiers` (بدل تعريض مخزن غير مختوم).
2. تستخدم `OtpCheck::verify` دالة `std::hint::black_box` كتوضيح تعليمي بالمكتبة القياسية فقط مع التحقق من `c.len() == 6` (بينما يفرض الإنتاج `subtle::ConstantTimeEq`).
3. يسترجع الاختبار حارس التحقق للمستخدم `"alice"` عبر `lookup_verifiers` ويتحقق من `b"482910"` دون كشف السرّ المخزَّن أبدًا.

ولإلزام واجهة موحّدة مختومة، نضيف السمة المختومة **`StepUpVerifier: sealed::Sealed`** بحيث لا ينفّذها أي نوع خارج الوحدة:

```rust,lib
pub mod sealed_verifier {
  mod sealed { pub trait Sealed {} }
  pub trait StepUpVerifier: sealed::Sealed {
    fn verify(&self, code: &[u8]) -> bool;
  }
  pub struct OtpCheck([u8; 6]);
  impl sealed::Sealed for OtpCheck {}
  impl StepUpVerifier for OtpCheck {
    fn verify(&self, c: &[u8]) -> bool {
      let d = self.0.iter().zip(c).fold(0u8, |a, (&x, &y)| a | std::hint::black_box(x ^ y));
      c.len() == 6 && std::hint::black_box(d) == 0
    }
  }
  pub const SAMPLE: OtpCheck = OtpCheck(*b"482910");
}
```

**ما يحدث خطوة خطوة:**
1. تربط `StepUpVerifier: sealed::Sealed` التنفيذ بالوحدة الخاصة `mod sealed` فيستحيل اختراع مدقّق وهمي من الخارج.
2. تمرّر `verify` كل بايت عبر `std::hint::black_box(x ^ y)` ثم تفحص `std::hint::black_box(d) == 0` مع `c.len() == 6` للتوضيح التعليمي بالمكتبة القياسية فقط، بينما يفرض الإنتاج `subtle::ConstantTimeEq`؛ ولا يُستدعى التحقق إلا عبر `StepUpVerifier::verify(&sealed_verifier::SAMPLE, b"482910")`.

---

## 5. مثال عملي: آلة حالة `Typestate` لـ `MFA` والتدوير المزدوج للجلسة

**المشكلة في جملة:** تخزين حالة `MFA` في `bool` أو تعريض دالة تدوير عامة `sess::rotate::<T>` أو كشف `token(&self)` كنص خام يسمح بتجاوز `MFA` أو تثبيت الجلسة (`Session Fixation`) أو تسريب المعرّف.

**تشبيه حسي واضح:** فكّر في بطاقة دخول فندق تُبطَل قديمتها وتُطبع بطاقة جديدة برقم مختلف فور ترقيتك إلى جناح خاص؛ فلا تنفع البطاقة القديمة إذا كانت منسوخة سابقًا. **حدّ التشبيه:** في Rust يُفرض هذا الإبطال بالملكية (`self` بالقيمة) فلا يمكن الاحتفاظ بنسخة من الحالة السابقة.

**كود قصير:** نجمع **`PhantomData<fn() -> Tier>`** (علامة صفرية الحجم تحمل نوع الحالة وقت الترجمة) مع **دالة تدوير خاصة مختومة** (`fn rotate` ليست `pub`) ومستوى الثقة `Primary` دون كشف المعرّف الخام (وتجد البنية الكاملة مع `StepUp` و`PrimaryVerifier` و`StepUpVerifier` في الملحق):

```rust
mod sess {
  mod sealed { pub trait Tier {} }
  pub trait Tier: sealed::Tier {}
  pub struct Primary(());
  impl sealed::Tier for Primary {}
  impl Tier for Primary {}
  pub struct Session<T: Tier>(std::marker::PhantomData<fn() -> T>);
  pub fn issue_primary(old: &str, pw: &[u8], next: String) -> Option<Session<Primary>> {
    let rotate = |o: &str, n: String| if n.trim().is_empty() || n == o { None } else { Some(n) };
    let d = b"s3cr3t".iter().zip(pw).fold(0u8, |a, (x, y)| a | std::hint::black_box(x ^ y));
    let _token = (pw.len() == 6 && std::hint::black_box(d) == 0).then(|| rotate(old, next))??;
    Some(Session(Default::default()))
  }
}
assert!(sess::issue_primary("s0", b"s3cr3t", "n1".into()).is_some());
```

**ما يحدث خطوة خطوة:**
1. تحفظ `Session<T: Tier>` حالة الثقة في علامة صفرية الحجم `PhantomData<fn() -> T>` وتُبقي `_token` خاصًا دون أي دالة `token(&self)` تكشفه.
2. تبقى الدالة `rotate` **خاصة** داخل `mod sess` وترفض المعرّف الفارغ أو المكرر (`!n.trim().is_empty() && n != o`).
3. تشترط `issue_primary(old, pw, next)` التحقق من كلمة المرور قبل استدعاء `rotate` وإصدار `Session<Primary>` (ونستخدم `std::hint::black_box` هنا للتوضيح التعليمي بالمكتبة القياسية فقط، بينما يفرض الإنتاج `subtle::ConstantTimeEq`).

الآن نضيف خطوة التحقق من رمز `OTP` مع اشتراط تدوير المعرّف (`next != old`) عبر دالة `verify_and_rotate` مملوكة لهيكل خادمي مغلق **`StepUpStore`** يحفظ الرمز المتوقَّع `[u8; 6]` داخليًا ولا يقبله أبدًا من المستدعي الخارجي (مع التذكير بأن `std::hint::black_box` تعليمي بالمكتبة القياسية فقط، وتجد التنفيذ الإنتاجي الكامل بـ `subtle::ConstantTimeEq` في الملحق):

```rust
mod step_up {
    pub struct StepUpStore([u8; 6]);
    impl StepUpStore {
        pub fn for_server() -> Self {
            Self(*b"482910")
        }
        pub fn verify_and_rotate(&self, old: &str, code: &[u8], next: &str) -> Option<String> {
            let d = self.0.iter().zip(code)
                .fold(0u8, |a, (&x, &y)| a | std::hint::black_box(x ^ y));
            let ok = code.len() == 6 && std::hint::black_box(d) == 0;
            (ok && !next.trim().is_empty() && next != old).then(|| next.to_string())
        }
    }
}
assert!(step_up::StepUpStore::for_server().verify_and_rotate("s1", b"482910", "s2").is_some());
```

**ما يحدث خطوة خطوة:**
1. يُخفي `StepUpStore([u8; 6])` مصفوفة الرمز المتوقَّع داخل وحدة `mod step_up` فلا يستطيع أي مستدعٍ خارجي تمرير سرّ `OTP` متوقَّع من عنده.
2. تفحص `verify_and_rotate(&self, old, code, next)` الرمز مقابل `self.0` (مع استخدام `std::hint::black_box` للتوضيح التعليمي فقط، بينما الإنتاج يستخدم `subtle::ConstantTimeEq`) وتشترط `!next.trim().is_empty() && next != old` لمنع تثبيت الجلسة.
3. لا تصدر المعرّف الجديد `"s2"` (المولَّد في الإنتاج عبر مولّد أرقام عشوائية آمن تشفيريًا `256-bit CSPRNG` في `src/auth/session.rs`) إلا عند تطابق `OTP` وتغيّر المعرّف معًا.

### خطأ قريب (`Near-Miss`): تمرير جلسة `Primary` إلى مسار يشترط `StepUp`

ماذا يحدث لو حاول مطوّر استدعاء عملية إدارية حساسة بجلسة لم تجتز `MFA` بعد؟ يرفض مترجم Rust الشيفرة فورًا بخطأ **`E0308`** قبل تشغيل الخادم أصلًا:

```rust
use std::marker::PhantomData;

struct Primary;
struct StepUp;
struct ElevatedSession<Tier> {
    _tier: PhantomData<fn() -> Tier>,
}

fn perform_privileged_action(_session: &ElevatedSession<StepUp>) {
}

let step1: ElevatedSession<Primary> = ElevatedSession { _tier: PhantomData };
// ❌ محاولة تخطّي خطوة MFA وتمرير جلسة Primary مباشرة للعملية الحساسة
perform_privileged_action(&step1); // E0308: expected `&ElevatedSession<StepUp>`
```

**لماذا يفشل؟** لأن `ElevatedSession<Primary>` و`ElevatedSession<StepUp>` نوعان مختلفان كليًا وقت الترجمة، فيتحوّل نسيان فحص `MFA` من ثغرة أمنية خطيرة إلى خطأ ترجمة مستحيل المرور.

## 6. تجاوز التسجيل والتلاعب بالاستجابة (`Registration Bypass`)

**المشكلة في جملة:** السماح للعميل بإرسال حقول إضافية مثل `role: "admin"` أو الاعتماد على حقل JSON في استجابة العميل (`{"mfa_required": true}`) يتيح للمهاجم ترقية صلاحياته أو تخطّي `MFA` بتعديل الطلب أو الاستجابة عبر وكيل اعتراضي.

**تشبيه حسي واضح:** الأمر يشبه نموذج طلب عضوية مكتبة يكتب فيه الزائر بقلمه سطرًا إضافيًا «مدير المكتبة: نعم» فيقبله الموظف دون مراجعة. **حدّ التشبيه:** في Rust نرفض أي حقل غير متوقع عند فك التشفير نفسه (`#[serde(deny_unknown_fields)]`) ونجعل قرار الامتياز خادميًا خالصًا.

**كود قصير:** نموذج تسجيل يقبل البريد فقط ويرفض أي حقل إضافي مثل `role` وقت فك JSON:

```rust
// [خارجي: يتطلب serde = { version = "1", features = ["derive"] } و serde_json = "1"]
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterReq { email: String }

#[test]
fn rejects_extra_role_field() {
    assert!(serde_json::from_str::<RegisterReq>(r#"{"email":"a@b.c"}"#).is_ok());
    assert!(serde_json::from_str::<RegisterReq>(r#"{"email":"a@b.c","role":"admin"}"#).is_err());
}
```

**ما يحدث خطوة خطوة:**
1. يشتق الهيكل `RegisterReq` سمة `Deserialize` ويقيّدها بـ `#[serde(deny_unknown_fields)]` لقبول حقل `email` وحده.
2. ينجح فك التسلسل `serde_json::from_str::<RegisterReq>` عند ورود `{"email":"a@b.c"}` فقط.
3. يُرفَض الطلب فورًا بـ `Err` عند حقن أي حقل إضافي مثل `"role":"admin"` قبل وصوله إلى منطق إنشاء الحساب.

## 7. تسريب رموز `OAuth 2.0 / OIDC` عبر `redirect_uri`

**المشكلة في جملة:** مطابقة `redirect_uri` الجزئية بـ `starts_with` تسمح للمهاجم بإضافة نطاق فرعي أو مسار خبيث (`https://app.example.com/callback.evil.com`) لسرقة رمز التفويض (`Authorization Code`).

**تشبيه حسي واضح:** فكّر في ساعي بريد يسلم رسالة سرية لأي عنوان «يبدأ» بشارع الشركة، فيستأجر المحتال صندوقًا في «شارع الشركة الشمالي» ويستلم الرسالة! **حدّ التشبيه:** بالإضافة للمطابقة الحرفية (`==`) ضد قائمة مسجّلة، نلزم **`PKCE (S256)`** (إثبات حيازة رمز التبادل) و`state` عشوائي (`256-bit CSPRNG`) في `HttpOnly` Cookie وترويسة `Referrer-Policy: no-referrer`.

**كود قصير:** المطابقة الحرفية التامة ضد قائمة عناوين مسجّلة مسبقًا (`RFC 6749`):

```rust
fn is_registered_redirect(uri: &str, registered: &[&str]) -> bool {
    registered.contains(&uri)
}

let allow = ["https://app.example.com/callback"];
assert!(is_registered_redirect("https://app.example.com/callback", &allow));
assert!(!is_registered_redirect("https://app.example.com/callback.evil.com", &allow));
assert!(!is_registered_redirect("https://app.example.com/callback/../open", &allow));
```

**ما يحدث خطوة خطوة:**
1. تفحص `is_registered_redirect` تطابق `uri` حرفيًا عبر `registered.contains(&uri)` ضد القائمة الموثّقة `allow`.
2. يُقبَل العنوان المطابق تمامًا `"https://app.example.com/callback"` وحده.
3. يُرفَض كل من اللاحقة الخبيثة `callback.evil.com` واجتياز المسار `/callback/../open` فورًا قبل إصدار رمز `OAuth`.

## 8. تخمين رموز `OTP` ومنع تسجيل الدخول (`Brute Force` & `Login Denial`)

**المشكلة في جملة:** رمز `OTP` من 6 أرقام يُخَمَّن خلال ثوانٍ بلا سقف محاولات لكل حساب، بينما القفل الدائم بلا مهلة يتيح للمهاجم شلّ حساب الضحية عمدًا (**`Login Denial`**).

**تشبيه حسي واضح:** القفل الدائم يشبه كسر المفتاح داخل قفل بيت جارك لمنعه من الدخول، بينما التأخير الأسي (`Exponential Backoff`) والقفل المؤقت القصير يشبهان بوابة تتباطأ أمام المهاجم ثم تعود لطبيعتها لصاحب البيت. **حدّ التشبيه:** في [`rate_limit.rs`](../examples/level-06-web-security/src/auth/rate_limit.rs) نمرّر تعداد **`AccountPresence::{Existing, NonExistent}`** الصريح بدل `bool` لتفادي كشف وجود الحسابات.

**كود قصير:** حساب التأخير الأسي المشبَع (`saturating_sub` والإزاحة اليسارية `<<`) مع سقف أعلى آمن لمنع الفيضان أو الشلل الدائم:

```rust
fn backoff_secs(failures: u32) -> u64 {
    if failures == 0 {
        return 0;
    }
    let shift = failures.saturating_sub(1).min(6);
    (2u64 << shift).min(120)
}

assert_eq!(backoff_secs(0), 0);
assert_eq!(backoff_secs(1), 2);
assert_eq!(backoff_secs(3), 8);
assert_eq!(backoff_secs(20), 120);
```

**ما يحدث خطوة خطوة:**
1. تُعيد `backoff_secs(0)` القيمة `0` فورًا عند غياب أي محاولات فاشلة.
2. تحسب `shift = failures.saturating_sub(1).min(6)` فتضاعف التأخير أسيًا عبر `2u64 << shift` (`2` ثم `4` ثم `8` ثوانٍ) دون فيضان إزاحة.
3. يقيّد `.min(120)` السقف الأعلى عند `120` ثانية (كما في `backoff_secs(20) == 120`) لمنع شلل الحساب الدائم (`Login Denial`).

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

> **تنبيه أمني:** استخدام `std::hint::black_box` هنا توضيح تعليمي بالمكتبة القياسية فقط ولا يوفّر ضمانًا تشفيريًا للزمن الثابت؛ في الإنتاج استخدم **`subtle::ConstantTimeEq`** (انظر الملحق أدناه).

```rust
pub struct OtpGuard([u8; 6], u8);
impl OtpGuard {
    pub fn new(code: [u8; 6]) -> Self {
        Self(code, 0)
    }
    pub fn verify(&mut self, c: &[u8]) -> Result<bool, &'static str> {
        let d = self.0.iter().zip(c).fold(0u8, |a, (&x, &y)| a | std::hint::black_box(x ^ y));
        let ok = c.len() == 6 && std::hint::black_box(d) == 0;
        if self.1 >= 3 { Err("locked") }
        else { Ok(ok).inspect(|&v| self.1 = if v { 3 } else { self.1 + 1 }) }
    }
}
let mut g = OtpGuard::new(*b"482910");
assert_eq!((g.verify(b"482910"), g.verify(b"482910")), (Ok(true), Err("locked")));
```
**ما يحدث خطوة خطوة:**
1. يهيّئ `OtpGuard::new` الرمز في `self.0` وعدّاد الإخفاقات في `self.1` عند `0`، وترفض `verify` أي محاولة فور بلوغ `self.1 >= 3` بإرجاع `Err("locked")`.
2. عند تطابق الرمز عبر `XOR` مع `std::hint::black_box` يضبط `self.1 = 3` لإبطاله نهائيًا ومنع إعادة الاستخدام، وإلا يرفع العدّاد بمقدار `1` حتى يُقفل نهائيًا بعد `3` إخفاقات.
</details>

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

بعد إتقان تطبيع الهوية والمقارنة ثابتة الزمن وآلة حالة المصادقة (`Typestate`) وحماية `OAuth 2.0 / OIDC` ورموز `OTP` أعلاه، يجمع هذا الملحق البنية المرجعية الكاملة لمدقّقات `MFA`، ومصفوفة هجمات `JWT`، وضوابط الإنتاج لـ `SAML` ودورة حياة الجلسات وتدقيق `JWT` الزمني:

### 1. البنية المرجعية الكاملة لآلة حالة `MFA` عبر `level_06_web_security::auth`

أولًا، نفوّض آلة حالة المصادقة بالكامل إلى حزمة **`level_06_web_security::auth`** (`AuthSession` و`ConstantTimePasswordVerifier` و`ConstantTimeOtpVerifier`) بحيث تُقارَن كلمة المرور ورمز `OTP` عبر **`subtle::ConstantTimeEq`** ويُدوَّر معرّف الجلسة بـ `CSPRNG` تلقائيًا عند كل انتقال:

```rust
// [خارجي: يتطلب level_06_web_security]
mod auth_machine {
    use level_06_web_security::auth::{
        AuthSession, ConstantTimeOtpVerifier as OtpV, ConstantTimePasswordVerifier as PwV,
        MfaVerified as Mfa, PasswordVerified as Pwd, SessionError as Err,
    };
    pub fn login(sid: &str, pw: &str) -> Result<AuthSession<Pwd>, Err> {
        AuthSession::new(sid)?.verify_password(pw, &PwV::new("s3cr3t-pass")?)
    }
    pub fn step_up(s: AuthSession<Pwd>, otp: &str) -> Result<AuthSession<Mfa>, Err> {
        s.verify_mfa(otp, &OtpV::new("482910")?)
    }
}
```

**ما يحدث خطوة خطوة:**
1. تفوّض `auth_machine::login` التحقق إلى `ConstantTimePasswordVerifier` (المبني على `subtle::ConstantTimeEq` والمغلَّف داخليًا بـ `SecretString` من `secret-primitives` لتصفير كلمة المرور عند الإسقاط عبر `ZeroizeOnDrop`) وتُنتج `AuthSession<PasswordVerified>` بمعرّف جلسة مُدوَّر عشوائيًا بدل أي منشئ غير مصادَق عليه.
2. تستهلك `auth_machine::step_up` جلسة `AuthSession<PasswordVerified>` بالملكية وتتحقق من رمز `OTP` عبر `ConstantTimeOtpVerifier` (المغلَّف هو الآخر بـ `SecretString` لضمان مسح الرمز المتوقَّع من الذاكرة عند الإسقاط دون `unsafe`) قبل إصدار `AuthSession<MfaVerified>` بمعرّف جديد.

ثانيًا، نختبر التدفق الكامل من `AuthSession::new` حتى `perform_privileged_action` مع التحقق من تدوير معرّف الجلسة وحجبه في الإيصال (`[REDACTED]`):

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::auth::{AuthSession, ConstantTimeOtpVerifier as OtpV};
use level_06_web_security::auth::ConstantTimePasswordVerifier as PwV;
#[test]
fn mfa_typestate_rotates_and_redacts() {
    let (pv, ov) = (PwV::new("s3cr3t-pass").unwrap(), OtpV::new("482910").unwrap());
    assert!(AuthSession::new("s1").unwrap().verify_password("wrong", &pv).is_err());
    let pwd = AuthSession::new("s1").unwrap().verify_password("s3cr3t-pass", &pv).unwrap();
    let p_id = pwd.session_id().to_string();
    assert_ne!(p_id, "s1");
    let mfa = pwd.verify_mfa("482910", &ov).unwrap();
    assert_ne!(mfa.session_id(), p_id);
    assert_eq!(mfa.perform_privileged_action("rotate"), "[REDACTED]:rotate");
}
```

**ما يحدث خطوة خطوة:**
1. ترفض `verify_password` كلمة المرور الخاطئة بفشل مغلق، وعند نجاحها تدور معرّف الجلسة تلقائيًا (`p_id != "s1"`).
2. تستهلك `verify_mfa` جلسة كلمة المرور وتُدوّر المعرّف مجددًا، ولا تُتاح `perform_privileged_action` إلا على `AuthSession<MfaVerified>` مع حجب المعرّف بـ `"[REDACTED]"`؛ وراجع [`examples/level-06-web-security/src/auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs) عبر `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security auth`.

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
- **عزل مزوّد الهوية (`IdP`) متعدد المستأجرين (`Shared Okta App ID`):** اربط كل مستأجر بسجل `{ tenant_id, idp_entity_id, x509_cert_fingerprint, allowed_domains }` حتى لا ينتحل مدير في مستأجر آخر بريد `@tenant-a.com`.

### 4. دورة حياة الجلسة: الإنتروبيا والمهلات والإبطال الخادمي

- **التوليد بـ `CSPRNG`:** ولّد معرّفات الجلسة عبر `getrandom::fill` داخل `Zeroizing<[u8; 32]>` (`256` بت / `64` محرفًا سداسيًا) عند كل انتقال امتياز.
- **المهلات (`Idle` و`Absolute`) و`FutureDeadline`:** افرض مهلة خمول (`15–30` دقيقة للجلسات الحساسة) ومهلة مطلقة (`8–24` ساعة). في المخازن المحدودة (`ttl-store`) احسب المهلة عبر `FutureDeadline::after(now_unix, ttl_secs)` لرفض فيضان `u64::MAX`.
- **الإبطال الخادمي الفوري:** احذف الجلسة من المخزن (أو ارفع `session_version`) فور تسجيل الخروج أو تغيير كلمة المرور أو الاشتباه بالاختراق.

### 5. حدود `jsonwebtoken::Validation::new` الافتراضية

- يثبّت `Validation::new(alg)` الخوارزمية ويفحص `exp` فقط (بمهلة `leeway = 60s`)، لكنه **لا يُلزم** `iat` أو `nbf` ولا يفحص `nbf < exp` أو سقف العمر.
- تجمع [`examples/level-06-web-security/src/auth.rs`](../examples/level-06-web-security/src/auth.rs) (`AuthError`) دفاعات المصادقة وإعادة تصدير `JWT` من [`src/auth.rs`](../examples/level-06-web-security/src/auth.rs) (المفوَّضة إلى [`token-primitives`](../examples/token-primitives/src/lib.rs)) و[`otp.rs`](../examples/level-06-web-security/src/auth/otp.rs) (`verify_otp_constant_time`).

### 6. أنماط الفشل الإنتاجية في `OAuth/OIDC` وإبطال الجلسات الموزّعة

| نمط الفشل في الإنتاج | سبب الكسر الأمني | الثابت الهندسي المطلوب في Rust |
| --- | --- | --- |
| **خلط مُصدِر `OAuth` (`Mix-Up Attack`)** | تطبيق يدعم أكثر من `IdP` يعيد استخدام مسار `callback` واحد دون التحقق من `iss` (`RFC 9207`) فيرسل `code` إلى المُصدِر الخاطئ | ربط `state` المولّد بـ `CSPRNG` بـ `{ idp_id, pkce_verifier, nonce, redirect_uri }` داخل الجلسة ومطابقة `iss` حرفيًا قبل تبديل `code` |
| **سباق إبطال الجلسة الموزّعة (`Split-Brain Revocation`)** | تغيير كلمة المرور يحذف الجلسة من قاعدة البيانات، لكن عقدة خلفية أو `JWT` قصير العمر يواصل قبول الهوية لعدة دقائق | تخزين `session_version` في ذاكرة تخزين مؤقت مركزية سريعة بمدة بقاء (`TTL`) قصيرة، وفرض إعادة تحقق على المسارات الحساسة (`re-auth` قبل تغيير البريد أو `MFA`) |
| **إعادة تشغيل رمز التحديث (`Refresh Token Replay`)** | سرقة `Refresh Token` من متصفح أو سجل واستخدامه بعد تدويره دون كشف العائلة المخترقة | تتبّع `family_id`؛ عند وصول `Refresh Token` مستهلَك سابقًا يُبطَل **كامل العائلة** فورًا ويُسجَّل تنبيه `ATO` |
| **كشف وجود الحساب عبر زمن الخطأ (`Account Enumeration`)** | ردّ `404` سريع للبريد غير الموجود مقابل حساب تجزئة بطيء للموجود يكشف قائمة العملاء | توحيد رسالة ورمز الخطأ وزمن الاستجابة عبر `Dummy Hash` (كما في [6.1ب](01b-passkeys-argon2id-and-mfa-hardening.md)) وتأخير متوازن على مسارات التسجيل والاسترداد |

---

- اجعل مراحل المصادقة وترقية `MFA` **أنواعًا مختومة بـ `Typestate`** مع مدقّقات مختومة (`mod sealed`) وتدوير معرّف الجلسة بـ `256-bit CSPRNG` عند كل انتقال (وفق معيار مشروع أمان تطبيقات الويب المفتوح `OWASP ASVS V3.2.1`) دون طباعة أي سرّ خام.
- ثبّت خوارزمية ومفاتيح `JWT` على الخادم، واربط `SAML IdP` بنطاق المستأجر وشهادته، وافرض `PKCE (S256)` والمطابقة الحرفية التامة لـ `redirect_uri`.
- طبّع معرّفات الهوية بـ `CanonicalSubjectId` لمنع `Pre-Hijacking`، واحمِ رموز `OTP` بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`) وقفل صارم لكل حساب وإبطال فوري بعد أول استخدام.

**المصادر:** [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)، [PortSwigger Authentication & JWT/OAuth Labs](https://portswigger.net/web-security/authentication)، [RFC 8725 — JWT Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/subtle`](https://docs.rs/subtle/) | **السابق:** [5.5 دليل التحصين المتقدّم للإنتاج في المستوى 5](../level-05-web-and-databases/advanced-hardening.md) | **التالي:** [6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) | **الدليل:** [دليل المستوى](./README.md)
