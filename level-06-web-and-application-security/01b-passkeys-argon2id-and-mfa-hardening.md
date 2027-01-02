# 6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA` (`WebAuthn`, `Argon2id` & `MFA Pitfalls`)

المصادقة المقاومة للتصيّد (**`WebAuthn` / `Passkeys`**) وتجزئة كلمات المرور المقاومة لبطاقات الرسوميات (**`Argon2id` + `Pepper`**) تفقدان قيمتهما فورًا إذا أغفل الخادم استهلاك التحدّي ذرّيًا، أو سمح بإعادة استخدام رموز كلمة المرور المؤقتة المستندة للوقت (**`TOTP`**)، أو كشف وجود الحساب عبر فروق التوقيت (**`User Enumeration`**)، أو أبقى بديلًا ضعيفًا كـ `SMS`.

**خريطة الدرس:** هجوم إعادة إرسال تحدّي `WebAuthn` وحدود ترويسة `Origin` في `Axum` ← حرق التحدّي ذرّيًا (Burn-First) ← مطابقة `clientDataJSON.origin` و`rpIdHash` الموقّعين ضد وكيل التصيّد `Evilginx` ← أعلام الحضور والتحقق وربط المالك ← تحصين `StoredPasskey::try_new` وقواعد عدّاد التوقيع (`signCount`) ← حارس إعادة استخدام `TOTP` ← تجزئة `Argon2id` مع المفتاح السري `Pepper` وتحييد التوقيت بـ Dummy Hash ← ملحق التحصين المتقدّم.

- **الدروس المرتبطة:** يُكمِّل هذا الدرس [الدرس 6.1: ثغرات المصادقة والهوية والاستيلاء على الحسابات](01-authentication-identity-and-ato.md) (آلة حالة الجلسة والتدوير المزدوج وفق مشروع أمان تطبيقات الويب المفتوح (`OWASP ASVS V3.2.1`))، ويمهّد لـ [الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](01c-account-recovery-and-enterprise-identity.md).
- **الحزمة المرجعية والمختبر:** راجع [`webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs) و[`totp.rs`](../examples/level-06-web-security/src/modern_auth/totp.rs) و[`keyed.rs`](../examples/ttl-store/src/keyed.rs) و[`replay.rs`](../examples/ttl-store/src/replay.rs)، وطبّق التمارين في [`webauthn_totp.rs`](../exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs).

## 0. الهجوم أولًا: إعادة إرسال تحدّي `WebAuthn` وحدود فحص ترويسة `Origin` في `Axum`

كيف يمنع خادم `Axum` المهاجم من إعادة إرسال تحدّي `WebAuthn` مُستهلك لانتزاع جلسة ثانية، وما الفرق الجوهري بين فحص ترويسة `Origin` في `HTTP` وبين الربط التشفيري للأصل داخل `WebAuthn` ضد وكيل التصيّد العكسي **`Evilginx`**؟

تخيّل **تذكرة دخول مرقّمة**: إذا فحص الحارس رقم التذكرة دون تمزيقها (`contains` بدل `remove`)، استطاع محتال نسخها واستخدامها مرارًا لاختطاف جلسة جديدة؛ ويتوقف التشبيه لأن `WebAuthn` في الإنتاج يضيف توقيعًا تشفيريًا يغطي التحدّي و`clientDataJSON.origin` و`rpIdHash` معًا.

### الخادم المصاب (`Vulnerable Server`)

**صياغة Rust قبل استخدامها — `Arc<Mutex<T>>`:** في خادم `Axum` المتزامن، تخدم عدة مهام الطلبات في الوقت نفسه؛ لذلك نغلّف الحالة المشتركة بـ **`Arc<T>`** (عدّاد مراجع ذرّي يتيح مشاركة الملكية بين المهام) حول **`Mutex<T>`** (قفل استبعاد متبادل يضمن تعديل البيانات بواسطة مهمة واحدة في كل لحظة).

يستقبل خادم **`Axum`** التالي إتمام المصادقة على `POST /webauthn/finish` ويصدر معرّف جلسة جديدًا عند النجاح. ارتكب المطوّر خطأين: فحص وجود التحدّي بـ `contains` فقط دون حذفه (**غياب `Burn-First`**)، ولم يتحقق من `Origin` للطلبات العابرة للمواقع:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::State, http::{HeaderMap, StatusCode}, routing::post};
use std::{collections::HashSet, sync::{Arc, Mutex}};
struct AuthState {
    pending_challenges: HashSet<&'static str>,
    issued_sessions: u32,
}
async fn finish_login(
    State(state): State<Arc<Mutex<AuthState>>>,
    headers: HeaderMap,
) -> Result<String, StatusCode> {
    let challenge = headers.get("x-challenge").and_then(|val| val.to_str().ok()).unwrap_or("");
    let mut guard = state.lock().unwrap_or_else(|err| err.into_inner());
    if guard.pending_challenges.contains(challenge) {
        // ثغرة: لم يُحذف التحدّي، فيستطيع المهاجم إعادة إرساله لإصدار جلسة ثانية!
        guard.issued_sessions += 1;
        return Ok(format!("session minted: sid-{}", guard.issued_sessions));
    }
    Err(StatusCode::UNAUTHORIZED)
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let state = Arc::new(Mutex::new(AuthState {
        pending_challenges: HashSet::from(["ch-9a2f"]),
        issued_sessions: 0,
    }));
    let app = Router::new().route("/webauthn/finish", post(finish_login)).with_state(state);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

لأن `contains` يترك `"ch-9a2f"` حيًّا داخل `pending_challenges`، فإن أي إعادة إرسال للتحدّي تصدر جلسة جديدة (`sid-2`, `sid-3`) لحساب الضحية نفسه.

### الاستغلال الفعلي (`curl`)

بعد إتمام الضحية الدخول بالتحدّي `ch-9a2f` (فيحصل على `sid-1`)، يعيد المهاجم إرسال التحدّي نفسه (**`Assertion Replay`**)، بل ويمرّره من أصل خارجي (`https://evil.example`)، فيصدر الخادم المصاب جلسات صالحة في كل مرة:

```bash
# 1) أول استخدام شرعي للتحدّي -> يصدر الجلسة sid-1:
curl -i -X POST -H "Origin: https://auth.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 200 OK
# session minted: sid-1
# 2) إعادة إرسال التحدّي نفسه (Assertion Replay) -> يصدر جلسة ثانية للمهاجم!
curl -i -X POST -H "Origin: https://auth.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 200 OK
# session minted: sid-2
# 3) طلب عابر للأصول من موقع خارجي -> ينجح أيضًا!
curl -i -X POST -H "Origin: https://evil.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 200 OK
# session minted: sid-3
```

### الإصلاح المعماري وحدود ترويسة `Origin` أمام `Evilginx`

نحرق التحدّي **أولًا** بعملية `remove` الذرّية (`Burn-First`) ثم نطابق ترويسة `Origin` حرفيًا مع `https://auth.example`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::State, http::{HeaderMap, StatusCode}, routing::post};
use std::{collections::HashSet, sync::{Arc, Mutex}};

struct AuthState {
    pending_challenges: HashSet<&'static str>,
    issued_sessions: u32,
}

async fn finish_login(
    State(state): State<Arc<Mutex<AuthState>>>,
    headers: HeaderMap,
) -> Result<String, StatusCode> {
    let challenge = headers.get("x-challenge").and_then(|val| val.to_str().ok()).unwrap_or("");
    let mut guard = state.lock().unwrap_or_else(|err| err.into_inner());
    let burned = guard.pending_challenges.remove(challenge);
    let origin_matches = headers.get("origin").and_then(|val| val.to_str().ok())
        == Some("https://auth.example");
    if burned && origin_matches {
        let next = guard.issued_sessions.checked_add(1).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        guard.issued_sessions = next;
        Ok(format!("session minted: sid-{next}"))
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let state = Arc::new(Mutex::new(AuthState {
        pending_challenges: HashSet::from(["ch-9a2f"]),
        issued_sessions: 0,
    }));
    let app = Router::new().route("/webauthn/finish", post(finish_login)).with_state(state);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

> **تنبيه معماري حاسم — حدود `Origin` أمام `Evilginx`:** فحص ترويسة `Origin` في `HTTP` يوقف الطلبات العابرة للأصول المباشرة من المتصفح، لكنه **لا يوقف وكيل التصيّد العكسي (`AiTM` مثل `Evilginx`)**؛ لأن الوكيل يستطيع إعادة كتابة `Origin` قبل تمرير الطلب لخادمك.
> لهزيمة `Evilginx` يلزم الربط التشفيري للأصل داخل `WebAuthn` (`clientDataJSON.origin` و`rpIdHash` الموقّعين من المصادِق) أو بروتوكول أمان طبقة النقل المتبادل (**`mTLS`**).

### إثبات الصدّ بالطلب نفسه (`curl`)

نعيد إرسال **نفس** طلبات الاستغلال السابقة ضد الخادم المُصلَح: ينجح الطلب الشرعي الأول فقط بـ `200 OK`، بينما يُرفض إعادة الإرسال والأصل الخارجي بـ `401 Unauthorized`:

```bash
# 1) أول استخدام للتحدّي بأصل مطابق -> ينجح مرة واحدة فقط:
curl -i -X POST -H "Origin: https://auth.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 200 OK
# session minted: sid-1

# 2) نفس طلب إعادة الإرسال السابق -> مرفوض الآن!
curl -i -X POST -H "Origin: https://auth.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 401 Unauthorized

# 3) طلب عابر للأصول من موقع خارجي -> مرفوض الآن!
curl -i -X POST -H "Origin: https://evil.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 401 Unauthorized
```

## 1. لماذا يُحرق تحدّي `WebAuthn` ذرّيًا قبل بقية الفحوصات؟ (`Burn-First`)

قراءة التحدّي ثم فحص الأصل والتوقيع ثم حذفه في النهاية تتيح لطلبين متزامنين تمرير التحدّي نفسه (**`Concurrent Replay`**) أو إعادة المحاولة بعد فشل التحقق.

حرق التحدّي يشبه تمزيق تذكرة دخول حفل عند البوابة **قبل** السماح بالدخول، لا بعد انتهاء الحفل؛ فحتى لو جاء شخصان بنسختين متطابقتين في اللحظة ذاتها، لن يعبر إلا واحد فقط. وفي الأنظمة الموزّعة نستخدم `GETDEL` أو `DELETE ... RETURNING` بدل `HashSet` محلي لضمان الذرّية عبر كل العقد:

```rust
use std::collections::HashSet;

#[derive(Debug, PartialEq, Eq)]
enum ChallengeError {
    UnknownOrReplayed,
}

fn burn_challenge(
    pending: &mut HashSet<&'static str>,
    challenge_id: &str,
) -> Result<(), ChallengeError> {
    if !pending.remove(challenge_id) {
        return Err(ChallengeError::UnknownOrReplayed);
    }
    Ok(())
}

let mut pending = HashSet::from(["challenge-1"]);
assert_eq!(burn_challenge(&mut pending, "challenge-1"), Ok(()));
assert_eq!(burn_challenge(&mut pending, "challenge-1"), Err(ChallengeError::UnknownOrReplayed));
println!("challenge burned on first use");
// challenge burned on first use
```

استهلاك التحدّي بـ `remove` قبل أي فحص لاحق يضمن أن كل تحدٍّ يُستعمل مرة واحدة كحد أقصى حتى لو فشل التحقق اللاحق أو تزامن طلبان.

## 2. الربط التشفيري لـ `clientDataJSON.origin` و`rpIdHash` ضد `Evilginx`

بخلاف ترويسة `Origin` العادية في `HTTP` التي يستطيع وكيل `Evilginx` تزويرها، يولّد متصفح الضحية حقل **`clientDataJSON.origin`** بنطاق موقع التصيّد الفعلي (مثل `https://evil-login.example`)، ويوقّع المصادِق العتادي على `authenticatorData` — التي تحمل بصمة **`rpIdHash`** بدالة التجزئة (`SHA-256`) لقيمة `rpId` — متبوعًا ببصمة `clientDataJSON`. لأن الوكيل لا يملك المفتاح الخاص للمصادِق، يستحيل عليه تعديل `origin` أو `rpIdHash` دون كسر التوقيع.

توثّق `rustc 1.100.1` أن `std::hint::black_box` أداة قياس أداء تعليمية بلا ضمان تشفيري لثبات الزمن؛ نستخدمها هنا للتوضيح بالمكتبة القياسية فقط، بينما يفرض الإنتاج **`subtle::ConstantTimeEq`**:

```rust
#[derive(Debug, PartialEq, Eq)]
enum OriginBindingError {
    OriginMismatch,
    RpIdHashMismatch,
}

// توضيح تعليمي بالمكتبة القياسية فقط — للإنتاج استخدم `subtle::ConstantTimeEq`.
fn ct_eq_32_demo(expected_hash: &[u8; 32], actual_hash: &[u8; 32]) -> bool {
    let diff_mask = expected_hash
        .iter()
        .zip(actual_hash.iter())
        .fold(0u8, |acc, (&exp_byte, &act_byte)| {
            acc | std::hint::black_box(exp_byte ^ act_byte)
        });
    std::hint::black_box(diff_mask) == 0
}

fn verify_signed_origin_and_rp(
    client_data_origin: &str,
    expected_origin: &str,
    rp_id_hash: &[u8; 32],
    expected_rp_id_hash: &[u8; 32],
) -> Result<(), OriginBindingError> {
    if client_data_origin != expected_origin {
        return Err(OriginBindingError::OriginMismatch);
    }
    if !ct_eq_32_demo(expected_rp_id_hash, rp_id_hash) {
        return Err(OriginBindingError::RpIdHashMismatch);
    }
    Ok(())
}

let expected_rp = [0xAB; 32];
let phishing_rp = [0xAC; 32];
let auth = "https://auth.example";
assert_eq!(verify_signed_origin_and_rp(auth, auth, &expected_rp, &expected_rp), Ok(()));
assert_eq!(
    verify_signed_origin_and_rp("https://evil-proxy.example", auth, &expected_rp, &expected_rp),
    Err(OriginBindingError::OriginMismatch)
);
assert_eq!(
    verify_signed_origin_and_rp(auth, auth, &phishing_rp, &expected_rp),
    Err(OriginBindingError::RpIdHashMismatch)
);
println!("signed origin and rpIdHash verified");
// signed origin and rpIdHash verified
```

هكذا يسقط هجوم `Evilginx` تلقائيًا: إن أبقى الوكيل نطاق التصيّد رفض الخادم `clientDataJSON.origin` و`rpIdHash`، وإن عدّلهما انكسر التوقيع التشفيري للمصادِق. **حدّ الدفاع:** تبقى هذه الحماية فعّالة فقط ما لم تترك بديلًا ضعيفًا غير مقاوم للتصيّد مثل `SMS` أو `TOTP` على الحساب نفسه.

## 3. فرض أعلام `UP` و`UV` وربط المالك من سياسة الخادم

الاكتفاء بعلم الوجود **`FLAG_UP` (`0x01`)** وتجاهل **`FLAG_UV` (`0x04`)** أو مطابقة المالك يخفض `Passkey` لعامل حيازة فقط ويسمح بربط الحسابات (**`Cross-Account Binding`**).

`UP` مثل جرس باب يثبت أن أحدًا ضغط الزر، بينما `UV` مثل قارئ بصمة يثبت أن صاحب المنزل نفسه هو الواقف أمام الباب؛ غير أن فحص `flags` وحده لا يكفي دون التحقق التشفيري من التوقيع الذي يغطي `authenticatorData`.

يحتفظ الخادم بـ `expected_user_id` وسياسة **`UvRequirement::{Required, Optional}`** (تعداد صريح بدل `bool` غامض):

```rust
const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum UvRequirement {
    Required,
    Optional,
}

#[derive(Debug, PartialEq, Eq)]
enum AssertionPolicyError {
    UserPresenceMissing,
    UserVerificationRequired,
    OwnerMismatch,
}

fn verify_flags_and_owner(
    authenticator_flags: u8,
    uv_policy: UvRequirement,
    credential_owner_id: u64,
    expected_user_id: u64,
) -> Result<(), AssertionPolicyError> {
    if (authenticator_flags & FLAG_USER_PRESENT) == 0 {
        return Err(AssertionPolicyError::UserPresenceMissing);
    }
    if uv_policy == UvRequirement::Required && (authenticator_flags & FLAG_USER_VERIFIED) == 0 {
        return Err(AssertionPolicyError::UserVerificationRequired);
    }
    if credential_owner_id != expected_user_id {
        return Err(AssertionPolicyError::OwnerMismatch);
    }
    Ok(())
}

assert_eq!(
    verify_flags_and_owner(FLAG_USER_PRESENT | FLAG_USER_VERIFIED, UvRequirement::Required, 7, 7),
    Ok(())
);
assert_eq!(
    verify_flags_and_owner(FLAG_USER_PRESENT, UvRequirement::Required, 7, 7),
    Err(AssertionPolicyError::UserVerificationRequired)
);
assert_eq!(
    verify_flags_and_owner(FLAG_USER_PRESENT, UvRequirement::Optional, 7, 9),
    Err(AssertionPolicyError::OwnerMismatch)
);
```

فرض السياسة من جانب الخادم يمنع المهاجم من خفض مستوى التحقق أو تمرير تأكيد مصادقة صالح لمستخدم آخر.

### خطأ قريب (`Near-Miss`): الاكتفاء بعلم `UP` وإغفال `UV` في عملية حساسة

إذا أهملت الدالة `UvRequirement::Required` واكتفت بلمسة الزر (`FLAG_USER_PRESENT`)، يستطيع أي شخص يسرق الجهاز المفتوح تمرير عملية حساسة بلا بصمة أو رقم سري:

```rust
// ❌ [runtime] قبول تأكيد WebAuthn يحمل UP فقط في عملية تتطلب UV (بصمة/رقم سري)!
const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;

#[derive(Copy, Clone, PartialEq, Eq)]
enum UvRequirement {
    Required,
    Optional,
}

fn accept_naive(authenticator_flags: u8, uv_policy: UvRequirement) -> bool {
    let _ = uv_policy;
    // خطأ: تجاهل Required يخفض Passkey إلى عامل حيازة فقط!
    (authenticator_flags & FLAG_USER_PRESENT) != 0
}

assert!(!accept_naive(FLAG_USER_PRESENT, UvRequirement::Required), "Accepted UP-only!");
let _ = (FLAG_USER_VERIFIED, UvRequirement::Optional);
```

يسقط التوكيد وقت التشغيل فورًا لأن `(authenticator_flags & FLAG_USER_PRESENT) != 0` تعيد `true` رغم أن السياسة `Required` وعلم `FLAG_USER_VERIFIED` غائب.

## 4. مثال عملي: التحصين عند البناء (`StoredPasskey::try_new`) وقواعد `signCount` (`0 -> 0`)

إتاحة حقول `StoredPasskey` كحقول عامة يسمح بتسجيل مفتاح توقيع بالمنحنى الإهليلجي (`Ed25519`) ضعيف الرتبة، كما أن تجاهل عدّاد `signCount` يعمي الخادم عن استنساخ المفاتيح التي تطبّق عدّادًا غير صفري.

عدّاد `signCount` يشبه عدّاد المسافة في السيارة: إذا سجّل الخادم قراءة غير صفرية (`stored > 0`) ثم عاد المفتاح بقراءة أصغر أو مساوية (`incoming <= stored`)، فهذا مؤشر قوي على وجود نسخة مستنسَخة تعمل بالتوازي.

غير أن هذا القياس له استثناء مهم في مواصفة `W3C WebAuthn §7.2` (الخطوة 21): كثير من المصادِقات — **سواء كانت متزامنة سحابيًا (`Synced`) أو مربوطة بجهاز (`DeviceBound`)** — لا تطبّق عدّاد توقيع وترسل `0` في كل مصادقة؛ لذلك فإن الانتقال **`stored == 0 && incoming == 0` صالح تمامًا ويجب قبوله دون تجميد المفتاح**، ولا نجمّد المفتاح إلا عندما يفشل عدّاد غير صفري في التقدّم (`stored > 0 && incoming <= stored`).

أولًا، يُبنى `StoredPasskey` عبر الباني القابل للفشل `try_new` فقط (حقوله خاصة فتُمنع البنية الحرفية بخطأ `E0451`):

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::modern_auth::{
    PasskeySyncState, StoredPasskey, WebAuthnError, WebAuthnVerifier,
};

fn register_hardware_passkey(
    verifier: &mut WebAuthnVerifier,
    public_key: [u8; 32],
) -> Result<(), WebAuthnError> {
    let passkey = StoredPasskey::try_new(7, public_key, 10, PasskeySyncState::DeviceBound)?;
    verifier.register_credential("cred-hw-1", passkey)
}
```

ثانيًا، تطبق `check_counter` قاعدة مواصفة `W3C WebAuthn §7.2` بدقة: تقبل `0 -> 0` لكل المصادِقات (بما فيها `DeviceBound` التي لا تطبّق عدّاد توقيع)، وتسمح بتقدّم العدّاد (`incoming > stored`)، وتجمّد المفتاح نهائيًا (`PasskeyStatus::Frozen`) فقط عندما يتوقف أو يتراجع عدّاد غير صفري (`stored > 0 && incoming <= stored`):

```rust
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PasskeyStatus {
    Active,
    Frozen,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CounterError {
    AlreadyFrozen,
    ClonedKeySuspected,
}

fn check_counter(
    stored_count: &mut u32,
    status: &mut PasskeyStatus,
    incoming_count: u32,
) -> Result<(), CounterError> {
    if *status == PasskeyStatus::Frozen {
        return Err(CounterError::AlreadyFrozen);
    }
    // W3C WebAuthn §7.2 خطوة 21: 0 -> 0 صالحة لكل المصادِقات التي لا تطبّق عدّاد توقيع
    if *stored_count == 0 && incoming_count == 0 {
        return Ok(());
    }
    if incoming_count > *stored_count {
        *stored_count = incoming_count;
        return Ok(());
    }
    *status = PasskeyStatus::Frozen;
    Err(CounterError::ClonedKeySuspected)
}

// مصادِق DeviceBound بلا عدّاد توقيع (0 -> 0): صالح ولا يُجمَّد!
let mut no_counter_stored = 0u32;
let mut no_counter_status = PasskeyStatus::Active;
assert_eq!(check_counter(&mut no_counter_stored, &mut no_counter_status, 0), Ok(()));
assert_eq!(no_counter_status, PasskeyStatus::Active);

// مصادِق بعدّاد غير صفري لم يتقدّم (10 -> 10): اشتباه استنساخ وتجميد فوري!
let mut hw_stored = 10u32;
let mut hw_status = PasskeyStatus::Active;
assert_eq!(
    check_counter(&mut hw_stored, &mut hw_status, 10),
    Err(CounterError::ClonedKeySuspected)
);
assert_eq!(hw_status, PasskeyStatus::Frozen);
```

توحيد شرط `0 -> 0` لجميع المصادِقات يمنع تعطيل المستخدمين الشرعيين الذين يملكون مصادِقات عتادية أو منصّية بدون عدّاد، مع الإبقاء على التجميد الفوري فور ثبات أو تراجع أي عدّاد غير صفري.

## 5. حارس منع إعادة استخدام `TOTP` وتقييد انحراف الساعة والرتابة الزمنية

يبقى رمز **`TOTP` (`RFC 6238`)** صالحًا 30 ثانية مع هامش انحراف ساعة مقيَّد؛ فبدون تتبّع آخر خطوة زمنية مقبولة (`high_water`) وفرض سقف صارم على الانحراف، يستطيع المهاجم إعادة استخدام الرمز نفسه داخل النافذة، أو تمرير انحراف غير محدود (مثل `u64::MAX`) يسمح بتسميم `high_water` بخطوة مستقبلية بعيدة فتُجمَّد مصادقة المستخدم الشرعي نهائيًا.

يشبه `high_water` ختم آخر صفحة استُخدمت في دفتر شيكات مرقَّم: لا تقبل شيكًا برقمه السابق أو المساوي له (`candidate_slot <= last`)، ولا تقبل شيكًا بتاريخ بعد عشر سنوات حتى لا تحرق الأرقام بينهما. ولهذا لا نقبل قيمة `u64` خامًا للانحراف، بل نغلّفه داخل نوع `TotpMaxSkew` بحقل خاص لا يُبنى إلا عبر `TotpMaxSkew::try_new` ضمن السقف `MAX_TOTP_SKEW_STEPS = 10` (`5` دقائق وفق `RFC 6238 §5.2`)، ويرفض أي قيمة أعلى بـ `TotpError::SkewOutOfBounds`.

وعند فحص نافذة الانحراف حول `now_slot`، قد يغريك استخدام الطرح والجمع المُشبَعَين (`saturating_sub` و`saturating_add`)، غير أن الإشباع يضغط حدود النافذة بصمت عند طرفَي `u64::MIN` و`u64::MAX`. الأدق رياضيًا قياس المسافة المطلقة غير المؤشَّرة مباشرةً عبر `candidate_slot.abs_diff(now_slot) > max_skew.steps()` دون أي فيضان عبر كامل نطاق `u64`.

ولأن مخزن التعمية يسحب مفتاحه من مولّد أرقام عشوائية آمن تشفيريًا (`CSPRNG`)، يفرض الحارس بناءً قابلًا للفشل عبر `try_new` يعيد `TotpError::RngUnavailable` بفشل مغلق بدل `.expect(...)`، ويطبّق `blinding_key` فعليًا مع معرّف الجهاز لاشتقاق مفتاح البحث في `high_water` بدل تخزين المعرّف الخام أو تجاهل المفتاح:

```rust
mod totp_guard {
    use std::collections::{HashMap, hash_map::DefaultHasher};
    use std::hash::{Hash, Hasher};
    pub const MAX_TOTP_SKEW_STEPS: u64 = 10;
    #[derive(Debug, PartialEq, Eq)]
    pub enum TotpError {
        RngUnavailable,
        SkewOutOfBounds,
        OutsideClockSkew,
        ReplayedStep,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TotpMaxSkew(u64);
    impl TotpMaxSkew {
        pub const fn try_new(steps: u64) -> Result<Self, TotpError> {
            if steps > MAX_TOTP_SKEW_STEPS {
                return Err(TotpError::SkewOutOfBounds);
            }
            Ok(Self(steps))
        }
        pub const fn steps(self) -> u64 {
            self.0
        }
    }
    pub struct TotpWindowGuard {
        blinding_key: [u8; 32],
        high_water: HashMap<u64, u64>,
    }
    impl TotpWindowGuard {
        pub fn try_new(os_csprng: Result<[u8; 32], ()>) -> Result<Self, TotpError> {
            let blinding_key = os_csprng.map_err(|()| TotpError::RngUnavailable)?;
            Ok(Self { blinding_key, high_water: HashMap::new() })
        }
        pub fn record_step(
            &mut self, device_id: &str, candidate_slot: u64, now_slot: u64, max_skew: TotpMaxSkew,
        ) -> Result<(), TotpError> {
            if candidate_slot.abs_diff(now_slot) > max_skew.steps() {
                return Err(TotpError::OutsideClockSkew);
            }
            let mut hasher = DefaultHasher::new();
            self.blinding_key.hash(&mut hasher);
            device_id.hash(&mut hasher);
            let key = hasher.finish();
            if self.high_water.get(&key).is_some_and(|&last| candidate_slot <= last) {
                return Err(TotpError::ReplayedStep);
            }
            self.high_water.insert(key, candidate_slot);
            Ok(())
        }
    }
}
use totp_guard::{MAX_TOTP_SKEW_STEPS, TotpError, TotpMaxSkew, TotpWindowGuard};
let skew = TotpMaxSkew::try_new(1).unwrap();
assert_eq!(TotpMaxSkew::try_new(MAX_TOTP_SKEW_STEPS + 1), Err(TotpError::SkewOutOfBounds));
let mut guard = TotpWindowGuard::try_new(Ok([5u8; 32])).unwrap();
assert_eq!(guard.record_step("dev-1", 100, 100, skew), Ok(()));
assert_eq!(guard.record_step("dev-1", 100, 100, skew), Err(TotpError::ReplayedStep));
```

بدمج `TotpMaxSkew::try_new` (المقيَّد بسقف `MAX_TOTP_SKEW_STEPS = 10` وحقل خاص داخل `totp_guard`) مع البناء القابل للفشل `TotpWindowGuard::try_new(...)` يُمنع تمرير انحراف `u64::MAX` يسمّم العلامة المائية، ويقلع الحارس بفشل مغلق (`RngUnavailable`) بلا `panic!` عند تعذّر مولّد العشوائية.

كما يعزل اشتقاق مفتاح البحث عبر `blinding_key` معرّفات الأجهزة عن التنبؤ، ويضمن فحص المسافة بـ `abs_diff` قبل لمس `high_water` سلوكًا منتظمًا عند حدَّي `u64::MIN` و`u64::MAX`.

أما تفاصيل مقاومة تراجع ساعة النظام وتنفيذ حارس الإنتاج عبر حزمة `ttl-store` والالتزام المرحلي للعلامة المائية فتجدها في الملحق آخر الدرس.

## 6. تجزئة `Argon2id` مع `Pepper` وتنسيق سلسلة التجزئة القياسي (`PHC`)

دوال التجزئة السريعة (`MD5` و`SHA-256`) مصمَّمة للسرعة القصوى؛ على بطاقة `GPU` واحدة تُجرَّب مليارات التخمينات في الثانية، بينما تقتطع `bcrypt` كلمة المرور بصمت بعد `72` بايتًا. لذلك يفرض المبدأ الأمني الأولي خوارزمية **مكلفة بالذاكرة والوقت معًا (`Memory-Hard`)** تمنع التوازي الرخيص على عتاد `GPU/ASIC`، مع سرّ خارجي يُبقي التجزئات غير قابلة للكسر حتى عند تسريب قاعدة البيانات بالكامل.

يعمل `Salt` الفريد لكل حساب على إبطال جداول القوس قزح وكشف الكلمات المتطابقة، بينما يربط `Pepper` المحفوظ في **نظام إدارة المفاتيح (`KMS`)** أو **وحدة الأمان العتادية (`HSM`)** كل تجزئة بسرّ خارج قاعدة البيانات.

نُدخل كلمة المرور أولًا عبر **`HMAC-SHA256(pepper_key, password)`** بعد فرض حد أدنى لطول المفتاح (`>= 32` بايتًا) لإزالة أي حدٍّ لطول كلمة المرور، ثم نُمرّر الملخّص (`32` بايتًا) إلى **`Argon2id` (`RFC 9106`)** بمعاملات (`m = 19_456 KiB`، `t = 2`، `p = 1`) تتحقّق منها `argon2::Params::new` وتُحفظ بصيغة سلسلة تجزئة كلمات المرور القياسية (**`PHC`**):

```rust
// [خارجي: يتطلب argon2 = "0.5" و hmac = "0.13" و sha2 = "0.11"]
use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version, password_hash::SaltString};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

#[derive(Debug, PartialEq, Eq)]
enum HashPasswordError {
    WeakPepperKey,
    InvalidParams,
    HashingFailed,
}

fn hash_password_argon2id(
    password: &str,
    pepper_key: &[u8],
    salt: &SaltString,
) -> Result<String, HashPasswordError> {
    if pepper_key.len() < 32 {
        return Err(HashPasswordError::WeakPepperKey);
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(pepper_key)
        .map_err(|_| HashPasswordError::WeakPepperKey)?;
    mac.update(password.as_bytes());
    let peppered_digest: [u8; 32] = mac.finalize().into_bytes().into();
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|_| HashPasswordError::InvalidParams)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(&peppered_digest, salt)
        .map(|hash| hash.to_string())
        .map_err(|_| HashPasswordError::HashingFailed)
}
```

رفض `pepper_key` الأقصر من 32 بايت وإرجاع `Result` بدل `.expect(...)` يوحّد انضباط الفشل المغلق مع دالة التحقق أدناه، كما يرفع `HMAC-SHA256(pepper_key, password)` كلفة الكسر دون تقييد طول كلمة المرور ويسمح بتدوير معاملات `Argon2id` بسلاسة عبر صيغة `PHC`.

## 7. تحييد توقيت الدخول عبر `Dummy Hash` ضد `User Enumeration`

عندما يعيد الخادم استجابة رفض في أقل من ملي ثانية لعدم وجود الحساب (`stored_phc: None`) مقابل `~80ms` لتشغيل `Argon2id` عند وجوده، يتحوّل فارق الزمن إلى قناة جانبية دقيقة تكشف عناوين البريد المسجّلة (**`User Enumeration`**).

الثابت الأمني هنا هو **توحيد كلفة التحقق بغضّ النظر عن وجود الحساب**: عند غياب `stored_phc` (أو تلف صيغته)، ننفّذ `Argon2::default().verify_password` الكامل على **`dummy_phc`** يحمل المعاملات نفسها (`m, t, p, version`) بالضبط، ثم نرفض الدخول دائمًا بـ `AuthenticationDenied`. وفي المقابل، نفصل أخطاء التهيئة (`WeakPepperKey` و`InvalidDummyHash`) بإرجاع فشل مغلق صريح حتى لا يختبئ عطل تشغيلي صامت في الإنتاج:

```rust
// [خارجي: يتطلب argon2 = "0.5" و hmac = "0.13" و sha2 = "0.11"]
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginVerifyError {
    WeakPepperKey, InvalidDummyHash, AuthenticationDenied,
}
fn verify_login_equalized(
    stored_phc: Option<&str>, dummy_phc: &str, candidate_password: &str, pepper_key: &[u8],
) -> Result<(), LoginVerifyError> {
    if pepper_key.len() < 32 {
        return Err(LoginVerifyError::WeakPepperKey);
    }
    let dummy_hash = PasswordHash::new(dummy_phc).map_err(|_| LoginVerifyError::InvalidDummyHash)?;
    let parsed_stored = stored_phc.and_then(|raw| PasswordHash::new(raw).ok());
    let (target_hash, has_valid_stored) = match parsed_stored {
        Some(hash) => (hash, true),
        None => (dummy_hash, false),
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(pepper_key)
        .map_err(|_| LoginVerifyError::WeakPepperKey)?;
    mac.update(candidate_password.as_bytes());
    let digest: [u8; 32] = mac.finalize().into_bytes().into();
    let verified = Argon2::default().verify_password(&digest, &target_hash).is_ok();
    if has_valid_stored && verified {
        Ok(())
    } else {
        Err(LoginVerifyError::AuthenticationDenied)
    }
}
```

تشغيل `Argon2id` الكامل حتى عند `stored_phc == None` يوحّد كلفة المعالج والزمن بين الحساب الموجود وغير الموجود؛ وبعد نجاح الدخول والمصادقة متعددة العوامل (`MFA`) دوّر الجلسة عبر مولّد أرقام عشوائية آمن تشفيريًا (`256-bit CSPRNG`) كما في [الدرس 6.1](01-authentication-identity-and-ato.md).

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار الأمن عند ترك بديل (`Fallback`) ضعيف مع `Passkeys`؟** لأن المصادقة تتبع قاعدة **الحلقة الأضعف (`Weakest-Link Principle`)**؛ وجود `Passkeys` بأعلى معايير `FIDO2` لا يمنع الاستيلاء على الحساب عبر `Evilginx` إذا بقي `SMS` أو `TOTP` أو `Device Code` (`RFC 8628`) مفعّلًا كبديل غير مقيَّد.
- **أين تتوقف ضمانات `Dummy Argon2id`؟** معادلة التوقيت تغلق `User Enumeration` في تسجيل الدخول، لكنها لا تغلقها في التسجيل أو «نسيت كلمة المرور» ما لم تُوحَّد الاستجابات والتوقيت فيهما أيضًا (مع إرسال البريد غير المتزامن عبر طابور مهام).

## خطأ شائع

> **الخطأ:** تجميد مصادِق `DeviceBound` عند `signCount` من `0 -> 0` (ما يطرد مستخدمين شرعيين لا يدعم مصادِقهم العدّاد)، أو الاعتقاد بأن فحص ترويسة `Origin` في `HTTP` وحده يوقف وكيل `Evilginx`.
> **التصحيح:** اقبل `0 -> 0` لجميع المصادِقات وفق `W3C WebAuthn §7.2` ولا تجمّد إلا عند فشل عدّاد غير صفري في التقدّم (`stored > 0 && incoming <= stored`)، واعتمد على الربط التشفيري لـ `clientDataJSON.origin` و`rpIdHash` (أو `mTLS`) لهزيمة `Evilginx`.

## توقّع النتيجة

ما ناتج التحقق من `signCount` وفق مواصفة `W3C WebAuthn §7.2` في الحالات الأربع التالية: مصادِق متزامن (`0 -> 0`)، ثم مصادِق `DeviceBound` لا يدعم العدّاد (`0 -> 0`)، ثم مفتاح عتادي تقدّم عدّاده (`5 -> 6`)، ثم اشتباه استنساخ (`6 -> 6`)؟

```rust
fn evaluate_sign_count(stored_count: u32, incoming_count: u32) -> &'static str {
    if stored_count == 0 && incoming_count == 0 {
        "allow_no_counter"
    } else if incoming_count > stored_count {
        "allow_advance"
    } else {
        "freeze_cloned"
    }
}

println!(
    "{} | {} | {} | {}",
    evaluate_sign_count(0, 0),
    evaluate_sign_count(0, 0),
    evaluate_sign_count(5, 6),
    evaluate_sign_count(6, 6),
);
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`allow_no_counter | allow_no_counter | allow_advance | freeze_cloned`**؛ لأن مواصفة `W3C WebAuthn` (§7.2 خطوة 21) تعدّ `0 -> 0` صالحة لكل مصادِق لا يطبّق عدّاد توقيع (سواء كان `Synced` أو `DeviceBound`)، ولا يُشتبه بالاستنساخ والتجميد إلا عندما يفشل عدّاد غير صفري في التقدّم (`stored > 0 && incoming <= stored`).

</details>

## تحدي

اكتب هيكل `SprayDetector` في Rust يكتشف هجوم **`Password Spraying`** (تجربة كلمة مرور شائعة ضد عدة حسابات مختلفة) عندما تتكرر محاولة دخول فاشلة بنفس بصمة كلمة المرور (`password_fingerprint`) عبر `max_distinct_accounts` حسابات مختلفة أو أكثر. أثبت أن محاولتين فاشلتين على نفس الحساب لا تُطلقان إنذار الرشّ بينما 3 حسابات مختلفة بنفس البصمة تُطلقه فورًا.

<details><summary>الحل المقترح</summary>

```rust
use std::collections::{HashMap, HashSet};

struct SprayDetector {
    max_distinct_accounts: usize,
    targets: HashMap<u64, HashSet<u64>>,
}

impl SprayDetector {
    fn new(max_distinct_accounts: usize) -> Self {
        Self { max_distinct_accounts, targets: HashMap::new() }
    }

    fn record_failed_attempt(&mut self, user_id: u64, password_fingerprint: u64) -> bool {
        let accounts = self.targets.entry(password_fingerprint).or_default();
        accounts.insert(user_id);
        accounts.len() >= self.max_distinct_accounts
    }
}

let mut detector = SprayDetector::new(3);
assert!(!detector.record_failed_attempt(101, 0xDEAD_BEEF));
assert!(!detector.record_failed_attempt(101, 0xDEAD_BEEF)); // الحساب نفسه لا يرفع العدّاد
assert!(!detector.record_failed_attempt(102, 0xDEAD_BEEF));
assert!(detector.record_failed_attempt(103, 0xDEAD_BEEF));  // 3 حسابات مختلفة -> إنذار رشّ!
```

استخدام `HashSet<u64>` لكل بصمة كلمة مرور يفرّق بين تكرار الخطأ على حساب واحد وبين استهداف عدة حسابات بكلمة مرور شائعة واحدة.

</details>

## ملحق: التحصين المتقدّم لـ `MFA` وكلمات المرور (MFA Hardening Appendix)

بعد إتقان بوابات `WebAuthn` و`TOTP` و`Argon2id` أعلاه، يجمع هذا الملحق البنية الموحدة لحارس عدّاد التوقيع والهجمات التشغيلية التي تستهدف كلمات المرور وبنى `MFA` في الإنتاج:

### 1. البنية الموحدة لحارس عدّاد التوقيع (`CounterGuard`) وفق `W3C WebAuthn §7.2`

نغلق `CounterGuard` داخل وحدة `pub mod counter_guard` بحقول خاصة مع تعدادي `SyncState` و`PasskeyStatus` حتى لا يستطيع أي كود خارجي تصفير العدّاد أو فك التجميد؛ ويقبل الحارس `0 -> 0` لكلٍّ من `DeviceBound` و`Synced` بينما يجمّد المفتاح نهائيًا عند فشل عدّاد غير صفري في التقدّم:

```rust,lib
pub mod counter_guard {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum SyncState {
        DeviceBound,
        Synced,
    }
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum PasskeyStatus {
        Active(u32),
        Frozen,
    }
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum CounterGuardError {
        SyncedMustStartAtZero,
        KeyFrozen,
        ClonedKeyDetected,
    }
    pub struct CounterGuard {
        sync_state: SyncState,
        status: PasskeyStatus,
    }
    impl CounterGuard {
        pub fn try_new(
            initial_count: u32, sync_state: SyncState,
        ) -> Result<Self, CounterGuardError> {
            if sync_state == SyncState::Synced && initial_count != 0 {
                return Err(CounterGuardError::SyncedMustStartAtZero);
            }
            Ok(Self { sync_state, status: PasskeyStatus::Active(initial_count) })
        }
        pub fn state(&self) -> (SyncState, PasskeyStatus) {
            (self.sync_state, self.status)
        }
        pub fn check_counter(&mut self, incoming_count: u32) -> Result<(), CounterGuardError> {
            let PasskeyStatus::Active(last_count) = self.status else {
                return Err(CounterGuardError::KeyFrozen);
            };
            // W3C WebAuthn §7.2 خطوة 21: 0 -> 0 صالحة لكل المصادِقات (DeviceBound وSynced)
            if last_count == 0 && incoming_count == 0 {
                return Ok(());
            }
            if incoming_count > last_count {
                self.status = PasskeyStatus::Active(incoming_count);
                return Ok(());
            }
            self.status = PasskeyStatus::Frozen;
            Err(CounterGuardError::ClonedKeyDetected)
        }
    }
}
```

إبقاء الحقول خاصة مع تعدادات صريحة يمنع التلاعب المباشر بالحالة، وراجع التنفيذ المرجعي الكامل في [`examples/level-06-web-security/src/modern_auth/webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs) عبر `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security webauthn`.

تضبط `AssertionInput` و`UserVerificationRequirement` في [`webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs) مدخلات المصادقة ضمن السقوف الصريحة `DEFAULT_CHALLENGE_TTL_SECS` و`DEFAULT_MAX_CREDENTIALS` و`DEFAULT_MAX_PENDING_CHALLENGES` و`MAX_AUTHENTICATOR_DATA_BYTES` و`MAX_CLIENT_DATA_JSON_BYTES`.

### 2. فحص الكلمات المسرَّبة عبر قاعدة البيانات (`HIBP k-Anonymity`) ورشّ كلمات المرور

- **`HIBP k-Anonymity`:** عند التسجيل أو تغيير كلمة المرور، احسب `SHA-1(password)` محليًا بصيغة Hex كبيرة وأرسل **أول 5 أحرف فقط** إلى `api.pwnedpasswords.com/range/{prefix5}` مع ترويسة `Add-Padding: true`، ثم قارن اللاحقة (`35` حرفًا) محليًا دون مغادرة كلمة المرور خادمك أبدًا.
- **`Password Spraying` مقابل `Credential Stuffing`:** الرشّ يجرّب بضع كلمات شائعة ضد آلاف الحسابات (فيتجاوز قفل الحساب الواحد)، بينما `Credential Stuffing` يجرّب أزواجًا مسرّبة عبر آلاف عناوين IP (فيتجاوز قفل عنوان IP وحده). **الدفاع:** إشارات متعددة الأبعاد (`IP/ASN` + لكل حساب + كشف تشتّت بصمة كلمة المرور + `HIBP` + تأخير أسي بدل القفل الدائم).

### 3. رموز النسخ الاحتياطي، `Push Bombing`، `SMS`، و`RFC 8628`

- **رموز النسخ الاحتياطي (`Backup Codes`):** ولّدها بإنتروبيا `>= 80` بت، وخزّنها مجزّأة (`SHA-256`/`Argon2id`) لا كنص خام، واستهلك كل رمز لمرة واحدة مع إبطال المجموعة القديمة عند إعادة التوليد.
- **إرهاق المصادقة (`Push Bombing`):** استبدل زر الموافقة البسيط بـ **مطابقة الرقم (`Number Matching`)** مع عرض اسم التطبيق والموقع الجغرافي وسقف معدل لإرسال الإشعارات.
- **`SMS` و`SIM Swapping`:** رسائل `SMS` معرّضة لتبديل الشريحة واعتراض بروتوكول تشوير شبكات الاتصالات (`SS7`) وتصيّد الوكيل العكسي (`Evilginx`)؛ عطّلها كبديل لحسابات `Passkeys`.
- **تصيّد رمز الجهاز (`RFC 8628 — Device Code`):** يقنع المهاجم الضحية بإدخال `user_code` في الرابط الرسمي الحقيقي فيتجاوز حتى `Passkeys`! عطّل `Device Code Flow` عبر `Conditional Access` للمستخدمين الذين لا يحتاجونه، واحصره بالأجهزة المُدارة بعمر قصير.

### 4. أعلام المزامنة (`BE`/`BS`) وميزانية `Argon2id` ضد حجب الخدمة (`CPU/RAM DoS`)

- **دلالات `Passkeys` المتزامنة (`BE` و`BS`) وقاعدة `0 -> 0`:** في `WebAuthn Level 3`، تشير راية `BE` (`Backup Eligible`, bit 3) و`BS` (`Backup State`, bit 4) إلى مفتاح متزامن عبر السحابة. ووفق **`W3C WebAuthn §7.2` خطوة 21**، فإن `stored == 0 && incoming == 0` صالحة لكل مصادِق لا يطبّق عدّاد توقيع (**سواء `DeviceBound` أو `Synced`**)، بينما يُجمَّد المفتاح فورًا عند أي عدم تقدّم لعدّاد غير صفري (`stored > 0 && incoming <= stored`) أو عند انتقال غير مصرح به من `BE=0` إلى `BS=1`.
- **الانتقال الهجين العابر للأجهزة (`Hybrid / caBLE`):** عند تسجيل الدخول من حاسوب عبر مسح رمز QR بالهاتف، يفرض البروتوكول تقارب Bluetooth (`BLE`) لمنع التصيّد عن بُعد؛ حافظ على التحقق التشفيري من `clientDataJSON.origin` و`rpIdHash` على الخادم ولا تقبل أي تجاوز عبر `redirect` مفتوح.
- **حماية الخادم من استنزاف `Argon2id` (`Memory/CPU DoS`):** لأن كل عملية `Argon2id` تستهلك `19–64 MiB` و`~50–150ms` من المعالج، فإن قبول 200 طلب تسجيل دخول متزامن قد يُسقط الحاوية بـ `OOMKilled`. **الثابت الإنتاجي:** نفّذ `Argon2id` داخل `tokio::task::spawn_blocking` مقيَّدًا بـ `Arc<tokio::sync::Semaphore>` بعدد تصاريح يساوي `min(num_cpus, ram_budget / m_cost)`، ورفض الطلبات الفائضة سريعًا بـ `429 Too Many Requests` قبل لمس الذاكرة.
- **بنية وحدات المصادقة الحديثة:** تجمع [`examples/level-06-web-security/src/modern_auth.rs`](../examples/level-06-web-security/src/modern_auth.rs) (`ModernAuthError` و`current_unix_secs`) وحدات `webauthn` و[`totp.rs`](../examples/level-06-web-security/src/modern_auth/totp.rs) (بسقف `DEFAULT_MAX_TOTP_REPLAY_ENTRIES`) و`recovery` و`remember_me` و`oauth_mixup`.
  - **أخطاء مفاتيح المرور:** تعزل [`webauthn/error.rs`](../examples/level-06-web-security/src/modern_auth/webauthn/error.rs) أخطاء التحقق في `WebAuthnError`.
- **تصفير أسرار التحقق عند الإسقاط:** في مدقّقات كلمة المرور ورموز التحقق المؤقتة داخل [`ex-06-web-security/src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs)، تُخزَّن الأسرار المتوقَّعة داخل `SecretString` من [`secret-primitives`](../examples/secret-primitives/src/lib.rs) لتصفير الذاكرة تلقائيًا عند الإسقاط تحت `#![forbid(unsafe_code)]` دون كشف تصفير حيّ يكسر ثابت عدم الفراغ.

### 5. تحصين حارس `TOTP` الإنتاجي عبر `ttl-store` والالتزام المرحلي

إذا قُلّمت سجلات منع الإعادة المنتهية ثم تراجعت ساعة النظام عبر تراجع ساعة الشبكة (`NTP Clock Rollback`)، فإن مخزن مدة البقاء (`TTL`) الخام يعيد قبول رمز قديم؛ لذلك تفرض حزم الإنتاج أربع ضمانات إضافية:

- **الرتابة الزمنية (`MonotonicKeyedTtlStore`):** يبني [`TotpReplayGuard`](../examples/level-06-web-security/src/modern_auth/totp.rs) (وتمرينه [`webauthn_totp.rs`](../exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs)) مخزن [`MonotonicKeyedTtlStore`](../examples/ttl-store/src/keyed/store.rs) (على غرار [`MonotonicReplayStore`](../examples/ttl-store/src/replay.rs)) بعلامة مائية رتيبة غير متناقصة (`MonotonicWatermark`) ومفتاح تعمية طازج عبر `try_new` و`try_with_capacity`.
- **الالتزام المرحلي للعلامة المائية (`StagedTtlOp` و`PendingWatermarkGuard`):** لكي لا يفسد طلب فاشل أو مفتاح مجهول العلامة المائية بتقديمها مبكرًا، تُجهَّز العملية عبر [`keyed/staged.rs`](../examples/ttl-store/src/keyed/staged.rs) (`StagedTtlOp`) على غرار حارس الساعة في [`clock.rs`](../examples/ttl-store/src/clock.rs) (`PendingWatermarkGuard`)؛ فيفحص السعة والمفتاح أولًا ولا يقدّم العلامة المائية إلا داخل دوال `commit_*` المستهلِكة.
- **سقف الانحراف وتثبيت عمر السجل (`TotpMaxSkew`):** يغلّف [`totp.rs`](../examples/level-06-web-security/src/modern_auth/totp.rs) نافذة الانحراف داخل `TotpMaxSkew` (`TotpMaxSkew::DEFAULT` = `±30s` وسقف `MAX_TOTP_SKEW_STEPS` = `10` خطوات / `5` دقائق وفق `RFC 6238` §5.2 مع رفض التجاوز بـ `TotpError::SkewOutOfBounds`)، وتربط `TotpReplayGuard::accept_step` انتهاء السجل بسقف الانحراف الأعلى عبر `time_step + MAX_TOTP_SKEW_STEPS + 1` حتى لا يُعيد توسيع `max_skew` لاحقًا فتح خطوة مقبولة.
- **التفويض الموحّد لدوال المخزن (`delegate_monotonic_ttl_store!`):** يفوّض الحارس دوال `try_with_capacity` و`watermark` و`prune_expired` و`len` و`is_empty` عبر ماكرو [`delegate_monotonic_ttl_store!`](../examples/ttl-store/src/keyed/delegate.rs) بدل نسخها يدويًا بين الملفات.

---

- احمِ `WebAuthn`/`Passkeys` بتحقق خادمي شامل: حرق `challenge` ذرّيًا أولًا، ربط تشفيري لـ `clientDataJSON.origin` و`rpIdHash` (لهزيمة `Evilginx` حيث لا تكفي ترويسة `Origin` وحدها)، فرض `UP`/`UV`، وقبول `0 -> 0` وفق `W3C WebAuthn §7.2` مع تجميد أي عدّاد غير صفري لا يتقدّم.
- خزّن كلمات المرور بـ `Argon2id + Pepper (KMS/HSM)` مع فحص `HIBP k-Anonymity` وتحييد توقيت الدخول بـ `Dummy Hash` مطابق المعاملات، وكافح `Password Spraying` بإشارات متعددة الأبعاد.
- قيّد `TOTP` بنوع `TotpMaxSkew` (المسقوف عند `MAX_TOTP_SKEW_STEPS = 10`) مع فحص المسافة المطلقة غير المؤشَّرة `candidate_slot.abs_diff(now_slot) <= max_skew.steps()` فوق `high_water` المعمّى بـ `blinding_key` (بلا التفاف ولا تشبّع مُضلِّل عند حدَّي `u64`)، واستبدل أزرار موافقة إشعارات الدفع الفورية (`Push`) البسيطة بـ `Number Matching`، مع إبطال كل رمز نسخ احتياطي بعد أول استخدام.

**المصادر:** [W3C WebAuthn Specification](https://www.w3.org/TR/webauthn-2/)، [FIDO2 Specifications](https://fidoalliance.org/specifications/)، [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [HIBP Pwned Passwords k-Anonymity API](https://haveibeenpwned.com/API/v3#PwnedPasswords)، [RFC 6238 — TOTP](https://datatracker.ietf.org/doc/html/rfc6238)، [RFC 8628 — OAuth 2.0 Device Authorization Grant](https://datatracker.ietf.org/doc/html/rfc8628)، [RFC 9106 — Argon2](https://datatracker.ietf.org/doc/html/rfc9106) | **السابق:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](01-authentication-identity-and-ato.md) | **التالي:** [6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)](01c-account-recovery-and-enterprise-identity.md) | **الدليل:** [دليل المستوى](./README.md)
