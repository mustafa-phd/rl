# 6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA` (`WebAuthn`, `Argon2id` & `MFA Pitfalls`)

المصادقة المقاومة للتصيّد (**`WebAuthn` / `Passkeys`**) وتجزئة كلمات المرور المقاومة لبطاقات الرسوميات (**`Argon2id` + `Pepper`**) تفقدان قيمتهما فورًا إذا أغفل الخادم استهلاك التحدّي ذرّيًا، أو سمح بإعادة استخدام رموز **`TOTP` (`Time-Based One-Time Password`)**، أو كشف وجود الحساب عبر فروق التوقيت (**`User Enumeration`**)، أو أبقى بديلًا ضعيفًا كـ `SMS`.

**خريطة الدرس:** هجوم إعادة إرسال تحدّي `WebAuthn` وتصيّد الأصل عمليًا على خادم `Axum` وإغلاقه ← قاعدة حرق التحدّي ذرّيًا (`Burn-First`) ← مطابقة `origin` و`rpIdHash` بزمن ثابت ← أعلام `UP`/`UV` وربط المالك ← تحصين `StoredPasskey::try_new` وكشف الاستنساخ عبر `signCount` ← حارس إعادة استخدام `TOTP` ← `Argon2id + Pepper + Dummy Hash` ← ملحق التحصين المتقدّم لـ `MFA` وكلمات المرور.

- **الدروس المرتبطة:** يُكمِّل هذا الدرس [الدرس 6.1: ثغرات المصادقة والهوية والاستيلاء على الحسابات](01-authentication-identity-and-ato.md) (الذي يغطي آلة حالة الجلسة والتدوير المزدوج `OWASP ASVS V3.2.1`)، ويمهّد لـ [الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](01c-account-recovery-and-enterprise-identity.md).
- **الحزمة المرجعية والمختبر:** راجع `WebAuthnVerifier` و`StoredPasskey` ([`webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs)) و`TotpReplayGuard` ([`totp.rs`](../examples/level-06-web-security/src/modern_auth/totp.rs)) و`KeyedTtlStore` ([`keyed.rs`](../examples/ttl-store/src/keyed.rs))، وطبّق تمارين البداية في [`src/modern_auth/webauthn_totp.rs`](../exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs).

## 0. الهجوم أولًا: إعادة إرسال تحدّي `WebAuthn` وتصيّد الأصل في `Axum`

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

تخيّل خادم **`Axum`** يستقبل إتمام مصادقة `WebAuthn` على المسار `POST /webauthn/finish` ويخزّن التحدّيات المعلّقة (`challenges`) داخل `Arc<Mutex<HashSet<&'static str>>>`. ارتكب المطوّر خطأين قاتلين: فحص وجود التحدّي بـ `contains` فقط دون حذفه (**غياب `Burn-First`**)، وتجاهل التحقق من ترويسة `Origin` التي يكتبها المتصفح لمنع مواقع التصيّد:

```rust
// [vulnerable]
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::State, http::{HeaderMap, StatusCode}, routing::post};
use std::{collections::HashSet, sync::{Arc, Mutex}};
async fn finish(State(s): State<Arc<Mutex<HashSet<&str>>>>, h: HeaderMap) -> StatusCode {
    let ch = h.get("x-challenge").and_then(|v| v.to_str().ok()).unwrap_or("");
    let ok = s.lock().unwrap_or_else(|e| e.into_inner()).contains(ch); // ثغرة: لا يحذف!
    if ok { StatusCode::OK } else { StatusCode::UNAUTHORIZED }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/webauthn/finish", post(finish))
        .with_state(Arc::new(Mutex::new(HashSet::from(["ch-9a2f"]))));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 2 — الاستغلال الفعلي (`curl`)

بعد إتمام الضحية الدخول بالتحدّي `ch-9a2f`، يعيد المهاجم إرسال الطلب نفسه (**`Assertion Replay`**)، بل ويمرّره عبر أصل تصيّد مزوَّر (`https://evil.example`)، فيعيد الخادم المصاب `200 OK` في كل مرة:

```bash
# 1) أول استخدام شرعي للتحدّي:
curl -i -X POST -H "Origin: https://auth.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 200 OK

# 2) استغلال إعادة الإرسال (Assertion Replay) بالتحدّي نفسه -> ينجح للأسف!
curl -i -X POST -H "Origin: https://auth.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 200 OK

# 3) استغلال أصل تصيّد مزوَّر (Evilginx) -> ينجح أيضًا!
curl -i -X POST -H "Origin: https://evil.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 200 OK
```

### الخطوة 3 — لماذا نجح الهجوم وكيف نغلقه معماريًا؟

نجح الهجوم لسببين مترابطين:
- **استخدام `contains` بدل الحذف الذرّي (`remove`):** بقاء التحدّي حيًّا في الذاكرة يسمح بإعادة تشغيل التأكيد نفسه عشرات المرات (**`Assertion Replay`**) قبل انتهاء صلاحيته.
- **إغفال ترويسة `Origin`:** ترويسة `Origin` هي خط الدفاع الأول ضد وكلاء التصيّد العكسيين (`Evilginx`) لأن المتصفح يكتب فيها عنوان الموقع الفعلي الذي يزوره المستخدم؛ تجاهلها يُفرغ `WebAuthn` من مقاومته للتصيّد.

الإصلاح المعماري يجمع بوابتين صارمتين: نحرق التحدّي **أولًا** بعملية `HashSet::remove` الذرّية (تعيد `true` لطلب واحد فقط مهما تزامنت الطلبات)، ثم نطابق `Origin` حرفيًا مع `https://auth.example`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};

async fn finish(
    State(challenges): State<Arc<Mutex<HashSet<&'static str>>>>,
    headers: HeaderMap,
) -> StatusCode {
    let challenge = headers.get("x-challenge").and_then(|v| v.to_str().ok()).unwrap_or("");
    let burned = challenges.lock().unwrap_or_else(|e| e.into_inner()).remove(challenge);
    let ok_origin =
        headers.get("origin").and_then(|v| v.to_str().ok()) == Some("https://auth.example");
    if burned && ok_origin { StatusCode::OK } else { StatusCode::UNAUTHORIZED }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let state = Arc::new(Mutex::new(HashSet::from(["ch-9a2f"])));
    let app = Router::new().route("/webauthn/finish", post(finish)).with_state(state);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 4 — إثبات الصدّ بالطلب نفسه (`curl`)

نعيد إرسال **نفس** طلبات الاستغلال السابقة تمامًا ضد الخادم المُصلَح: ينجح الطلب الشرعي الأول فقط بـ `200 OK`، بينما يُرفض كل من إعادة الإرسال وأصل التصيّد فورًا بـ `401 Unauthorized`:

```bash
# 1) أول استخدام للتحدّي بأصل مطابق -> ينجح مرة واحدة فقط:
curl -i -X POST -H "Origin: https://auth.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 200 OK

# 2) نفس طلب إعادة الإرسال السابق (Assertion Replay) -> مرفوض الآن!
curl -i -X POST -H "Origin: https://auth.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 401 Unauthorized

# 3) نفس طلب أصل التصيّد السابق (Evilginx) -> مرفوض الآن!
curl -i -X POST -H "Origin: https://evil.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 401 Unauthorized
```

رأينا الثغرة عمليًا وأغلقناها على حدود الشبكة. لنفكّك الآن كل بوابة دفاعية بالتفصيل، بمفهوم واحد في كل قسم، من حرق التحدّي وحتى تجزئة `Argon2id` ومكافحة إعادة تشغيل `TOTP`.

---

## 1. لماذا يُحرق تحدّي `WebAuthn` ذرّيًا قبل بقية الفحوصات؟ (`Burn-First`)

لو قرأ الخادم التحدّي (`challenge`) ثم فحص الأصل والتوقيع ثم حذفه في النهاية، لتمكّن طلبان متزامنان من تمرير التحدّي نفسه (**`Concurrent Replay`**)، كما يتمكّن المهاجم من إعادة المحاولة على التحدّي نفسه بعد فشل الأصل.

**التشبيه:** حرق التحدّي يشبه تمزيق تذكرة دخول حفل عند البوابة **قبل** السماح بالدخول، لا بعد انتهاء الحفل؛ فحتى لو جاء شخصان بصورة طبق الأصل من التذكرة نفسها في اللحظة ذاتها، لن يعبر إلا واحد فقط. **حدّ التشبيه:** في الأنظمة الموزّعة نستخدم `GETDEL` أو `DELETE ... RETURNING` بدل `HashSet` محلي لضمان الذرّية عبر كل العقد.

لذلك نستهلك التحدّي **أولًا** بعملية حذف ذرّية (`HashSet::remove` في الذاكرة):

```rust
use std::collections::HashSet;

fn burn_challenge(
    pending: &mut HashSet<&'static str>,
    challenge: &str,
) -> Result<(), &'static str> {
    if !pending.remove(challenge) {
        return Err("unknown or replayed challenge");
    }
    Ok(())
}

let mut pending = HashSet::from(["ch-1"]);
assert_eq!(burn_challenge(&mut pending, "ch-1"), Ok(()));
assert!(burn_challenge(&mut pending, "ch-1").is_err());
println!("challenge burned on first use");
// challenge burned on first use
```

**تتبّع السطور:** `pending.remove(challenge)` تبحث وتحذف في خطوة واحدة؛ أول استدعاء يعيد `true` والثاني يعيد `false` فورًا فيُرفض الإرسال المكرر.

بعد حرق التحدّي، تأتي البوابة الثانية التي تربط التوقيع التشفيري بنطاق موقعنا وحده وتُفشل مواقع التصيّد بالوكيل العكسي (`Evilginx`).

---

## 2. مطابقة `origin` و`rpIdHash` بزمن ثابت (`ct_eq_32`)

في بروتوكول `WebAuthn`، يوقّع المتصفح والمفتاح على قيمتين متكاملتين داخل التأكيد:
- **`origin`:** عنوان الموقع الحقيقي في شريط المتصفح (مثل `https://auth.example.com`)؛ يُفشل أي موقع تصيّد لأن المتصفح يكتب أصل المهاجم لا أصلنا.
- **`rpIdHash`:** تجزئة `SHA-256` لمعرّف الجهة المعتمِدة (**`Relying Party ID`** مثل `auth.example.com`) داخل بيانات المصادقة (`authenticatorData`).

**التشبيه:** `origin` هو اسم المتجر المطبوع على إيصال البنك مباشرة، و`rpIdHash` هو بصمة السجل التجاري للمتجر؛ حتى لو وقف محتال بينك وبين المتجر بواجهة مزوّرة، سيكشف المتصفح اسم واجهته الحقيقي في `origin`. **حدّ التشبيه:** هذه الحماية لا تمنع التصيّد إذا تركت بديلًا ضعيفًا مثل `SMS`.

أولًا، نكتب دالة مقارنة ثابتة الزمن لـ 32 بايت (`ct_eq_32`) عبر `std::hint::black_box` (وفي الإنتاج نستخدم `subtle::ConstantTimeEq`):

```rust
fn ct_eq_32(expected: &[u8; 32], actual: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&exp_byte, &act_byte) in expected.iter().zip(actual.iter()) {
        diff |= std::hint::black_box(exp_byte ^ act_byte);
    }
    std::hint::black_box(diff) == 0
}
assert!(ct_eq_32(&[0xAB; 32], &[0xAB; 32]) && !ct_eq_32(&[0xAB; 32], &[0xAC; 32]));
```

**تتبّع السطور:** تُجري الحلقة عملية `XOR` على كل البايتات الـ 32 دون توقف مبكر وتجمع النتيجة في `diff`.

ثانيًا، نربط مطابقة `origin` الحرفية مع فحص `rpIdHash` بزمن ثابت في بوابة واحدة:

```rust
fn check_origin_and_rp(
    origin: &str,
    expected_origin: &str,
    rp_hash: &[u8; 32],
    expected_rp: &[u8; 32],
) -> Result<(), &'static str> {
    if origin != expected_origin {
        return Err("origin mismatch");
    }
    let diff = rp_hash
        .iter()
        .zip(expected_rp)
        .fold(0u8, |acc, (&a, &b)| acc | std::hint::black_box(a ^ b));
    if std::hint::black_box(diff) != 0 {
        return Err("rpIdHash mismatch");
    }
    Ok(())
}
let rp_hash = [0xAB; 32];
assert_eq!(
    check_origin_and_rp(
        "https://auth.example.com",
        "https://auth.example.com",
        &rp_hash,
        &rp_hash
    ),
    Ok(())
);
assert!(
    check_origin_and_rp(
        "https://evil.example",
        "https://auth.example.com",
        &rp_hash,
        &rp_hash
    )
    .is_err()
);
println!("origin and rpIdHash verified");
// origin and rpIdHash verified
```

**تتبّع السطور:** أي اختلاف في `origin` يرفض الطلب فورًا، ثم يُتحقق من تطابق `rpIdHash` كاملًا بزمن ثابت.

بعد التحقق من الأصل والنطاق، ننتقل إلى البوابة الثالثة: التأكد من أن الشخص الحقيقي صاحب الحساب هو من صادق على العملية فعلًا.

---

## 3. فرض أعلام `UP` و`UV` وربط المالك من سياسة الخادم

تحمل استجابة `WebAuthn` بايت أعلام (`flags: u8`) يحدّد نوع التحقق الذي أجراه الجهاز:
- **`FLAG_UP` (`0x01` — User Presence):** مجرد لمسة زر تثبت وجود شخص أمام الجهاز.
- **`FLAG_UV` (`0x04` — User Verification):** تحقق فعلي من هوية المالك عبر البصمة أو `FaceID` أو رمز `PIN`.

**التشبيه:** `UP` مثل جرس باب يثبت أن أحدًا ضغط الزر، بينما `UV` مثل قارئ بصمة يثبت أن صاحب المنزل نفسه هو الواقف أمام الباب. **حدّ التشبيه:** لا يكفي فحص `flags` وحده دون التحقق التشفيري من التوقيع الذي يغطي `authenticatorData`.

يحتفظ الخادم بـ `expected_uid` وسياسة التحقق **`UserVerificationRequirement`** (`Required` أو `Optional` بدل `bool` غامض) إلى جانب التحدّي المحترق ولا يثق بما يرسله العميل؛ كما يمنع **ربط المفتاح عبر الحسابات (`Cross-Account Binding`)** برفض أي مفتاح لا يطابق صاحبه:

```rust
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
#[derive(Copy, Clone, PartialEq, Eq)]
enum UserVerificationRequirement {
    Required,
    Optional,
}
fn verify_flags_and_owner(
    flags: u8,
    uv: UserVerificationRequirement,
    claimed_uid: u64,
    expected_uid: u64,
) -> Result<(), &'static str> {
    if (flags & FLAG_UP) == 0 {
        return Err("UP missing");
    }
    if uv == UserVerificationRequirement::Required && (flags & FLAG_UV) == 0 {
        return Err("UV required");
    }
    if claimed_uid != expected_uid {
        return Err("owner mismatch");
    }
    Ok(())
}
assert_eq!(
    verify_flags_and_owner(FLAG_UP | FLAG_UV, UserVerificationRequirement::Required, 7, 7),
    Ok(())
);
assert_eq!(
    verify_flags_and_owner(FLAG_UP, UserVerificationRequirement::Required, 7, 7),
    Err("UV required")
);
assert_eq!(
    verify_flags_and_owner(FLAG_UP, UserVerificationRequirement::Optional, 7, 7),
    Ok(())
);
println!("UP/UV and owner gate verified");
// UP/UV and owner gate verified
```

**تتبّع السطور:** نفحص بت `UP` أولًا بقناع البتات `&`، ثم نلزم بت `UV` عندما تكون سياسة الخادم `Required`، وأخيرًا نطابق `claimed_uid` مع `expected_uid`.

> **حدود المثال المدمج (`std` فقط):** في الإنتاج داخل [`webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs)، يُنفَّذ التحقق الصارم من التوقيع التشفيري على بيانات المصادقة دائمًا **قبل** تعديل عدّاد التوقيع أو تجميد المفتاح.

### خطأ قريب (`Near-Miss`): الاكتفاء بعلم `UP` وإغفال `UV` في عملية حساسة

إذا أهملت الدالة الشرط `UserVerificationRequirement::Required` واكتفت بلمسة الزر (`FLAG_UP`)، يستطيع أي شخص يسرق المفتاح العتادي أو الجهاز المفتوح تمرير عملية حساسة بلا بصمة أو `PIN`:

```rust
// ❌ [runtime] قبول تأكيد WebAuthn يحمل UP فقط (لمسة زر) في عملية تتطلب UV (بصمة/PIN)!
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;

#[derive(Copy, Clone, PartialEq, Eq)]
enum UserVerificationRequirement {
    Required,
    Optional,
}

fn accept_sensitive_webauthn_naive(flags: u8, uv: UserVerificationRequirement) -> bool {
    let _ = uv;
    (flags & FLAG_UP) != 0 // خطأ: تجاهل Required يخفض Passkey إلى عامل حيازة فقط!
}

let touch_only = FLAG_UP;
let uv_req = UserVerificationRequirement::Required;
assert!(!accept_sensitive_webauthn_naive(touch_only, uv_req), "Accepted UP-only!");
let _ = (FLAG_UV, UserVerificationRequirement::Optional);
```

**لماذا يفشل؟** لأن `(flags & FLAG_UP) != 0` تعيد `true` رغم أن السياسة `UserVerificationRequirement::Required` وعلم `FLAG_UV` غائب، ما يسقط التوكيد وقت التشغيل ويكشف الثغرة فورًا.

---

## مثال عملي: التحصين عند البناء (`StoredPasskey::try_new`) وكشف الاستنساخ بـ `signCount`

قبل حفظ أي مفتاح عام للمستخدم، يجب ضمان قاعدة واحدة: **يستحيل وجود `StoredPasskey` بمفتاح `Ed25519` ضعيف الرتبة أو غير قياسي**.

لو كانت حقول `StoredPasskey` عامة (`pub`)، لأمكن لأي مستدعٍ تجاوز فحص المنحنى التشفيري عند الإنشاء. لذلك تبقى الحقول خاصة (فيُمنع البناء الحرفي بخطأ ترجمة `E0451`) ولا يُبنى إلا عبر الباني القابل للفشل **`StoredPasskey::try_new`**:

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::modern_auth::{
    PasskeySyncState, StoredPasskey, WebAuthnError, WebAuthnVerifier,
};

fn register_hw_passkey(
    v: &mut WebAuthnVerifier,
    pub_key: [u8; 32],
) -> Result<(), WebAuthnError> {
    let passkey = StoredPasskey::try_new(7, pub_key, 10, PasskeySyncState::DeviceBound)?;
    v.register_credential("cred-hw-1", passkey)
}
```

**التشبيه:** عدّاد `signCount` مثل عدّاد المسافة في السيارة: إذا أظهر المفتاح قراءة أصغر أو مساوية لآخر قراءة مسجَّلة، فهذا يعني وجود نسخة مستنسَخة تعمل بالتوازي. **حدّ التشبيه:** مفاتيح Passkeys المتزامنة سحابيًا (`Synced`) لا تستطيع تنسيق عدّاد موحّد بين الأجهزة فتثبّت العدّاد عند `0` دائمًا؛ لذلك نستثني حالة `0 -> 0` لها وحدها.

أولًا، نبني **`CounterGuard::try_new`** ببناء قابل للفشل يمنع تسجيل مفتاح متزامن بعدّاد غير صفري:

```rust
#[derive(Copy, Clone, PartialEq, Eq)]
enum PasskeySyncState {
    DeviceBound,
    Synced,
}
struct CounterGuard {
    last_count: u32,
    sync_state: PasskeySyncState,
    frozen: bool,
}
impl CounterGuard {
    fn try_new(last_count: u32, sync_state: PasskeySyncState) -> Result<Self, &'static str> {
        if sync_state == PasskeySyncState::Synced && last_count != 0 {
            return Err("synced passkey starts at 0");
        }
        Ok(Self { last_count, sync_state, frozen: false })
    }
}
assert!(CounterGuard::try_new(5, PasskeySyncState::Synced).is_err());
let guard = CounterGuard::try_new(10, PasskeySyncState::DeviceBound).unwrap();
assert_eq!((guard.last_count, guard.frozen), (10, false));
assert!(guard.sync_state == PasskeySyncState::DeviceBound);
```

**تتبّع السطور:** يضمن `try_new` عدم دخول حالة متناقضة إلى النظام منذ لحظة الإنشاء، باستخدام التعداد الصريح `PasskeySyncState` بدل `bool`.

ثانيًا، تفحص دالة **`check_counter`** تقدّم العدّاد وتجمّد المفتاح العتادي نهائيًا عند أول تراجع أو ثبات (`incoming <= self.last_count`):

```rust
#[derive(Copy, Clone, PartialEq, Eq)]
enum PasskeySyncState {
    DeviceBound,
    Synced,
}
struct CounterGuard {
    last_count: u32,
    sync_state: PasskeySyncState,
    frozen: bool,
}
impl CounterGuard {
    fn check_counter(&mut self, incoming: u32) -> Result<(), &'static str> {
        if self.frozen {
            return Err("frozen");
        }
        if self.sync_state == PasskeySyncState::Synced
            && self.last_count == 0
            && incoming == 0
        {
            return Ok(());
        }
        if incoming <= self.last_count {
            self.frozen = true;
            return Err("cloned suspected");
        }
        self.last_count = incoming;
        Ok(())
    }
}
let mut hw =
    CounterGuard { last_count: 10, sync_state: PasskeySyncState::DeviceBound, frozen: false };
assert_eq!(hw.check_counter(11), Ok(()));
assert_eq!(
    (hw.check_counter(11), hw.check_counter(12)),
    (Err("cloned suspected"), Err("frozen"))
);
```

**تتبّع السطور:** تمرّ القفزة `10 -> 11`، ثم عند تكرار `11` يُضبط `self.frozen = true` فيُرفض حتى الرقم اللاحق `12` حتى يراجع المالك حسابه.

أحكمنا الآن بوابات `WebAuthn` الأربع. لكن العديد من الأنظمة لا تزال تدعم رموز تطبيقات المصادقة (**`TOTP`**)؛ فلنحصّنها ضد إعادة التشغيل وتسميم نافذة الوقت.

---

## 4. حارس منع إعادة استخدام `TOTP` وتقييد انحراف الساعة

في عامل **`TOTP` (`RFC 6238`)**، يُشتق الرمز من خطوة زمنية `floor(unix_time / 30)` ويبقى صالحًا طوال 30 ثانية (وأكثر عند السماح بانحراف ساعة `skew`).

**التشبيه:** `high_water` يشبه ختم آخر صفحة استُخدمت في دفتر شيكات مرقَّم: لا تقبل شيكًا برقمه السابق، ولا تقبل شيكًا بتاريخ بعد عشر سنوات حتى لا تحرق كل الأرقام بينهما. **حدّ التشبيه:** في الإنتاج نضيف سقف ذاكرة وانتهاء صلاحية للخريطة حتى لا تنمو بلا حد.

لذلك نحصر `slot` أولًا داخل النطاق المشبَع `[now - skew, now + skew]` عبر `saturating_sub`/`saturating_add` ثم نشترط `slot > prev` في دالة `record_totp_slot` أدناه — وهو المنطق نفسه الذي تطبّقه الحزمة المرجعية `examples/level-06-web-security` عبر `TotpReplayGuard::accept_step`:

```rust
use std::collections::HashMap;
fn record_totp_slot(
    high_water: &mut HashMap<&'static str, u64>,
    dev: &'static str,
    slot: u64,
    now: u64,
    skew: u64,
) -> Result<(), &'static str> {
    if slot < now.saturating_sub(skew) || slot > now.saturating_add(skew) {
        return Err("slot outside clock skew");
    }
    if high_water.get(dev).is_some_and(|&prev| slot <= prev) {
        return Err("TOTP replay");
    }
    high_water.insert(dev, slot);
    Ok(())
}
let mut high_water = HashMap::new();
assert_eq!(record_totp_slot(&mut high_water, "dev-a", 100, 100, 1), Ok(()));
assert_eq!(record_totp_slot(&mut high_water, "dev-a", 100, 100, 1), Err("TOTP replay"));
assert_eq!(
    record_totp_slot(&mut high_water, "dev-a", 110, 100, 1),
    Err("slot outside clock skew")
);
```

**تتبّع السطور:** نرفض الخطوة `110` قبل لمس `high_water` فلا يتسمّم الحدّ الأعلى، ونرفض تكرار الخطوة `100` فورًا.

بعد إغلاق إعادة التشغيل في `WebAuthn` و`TOTP`، ننتقل إلى خط الدفاع الأساسي عندما تبقى كلمات المرور جزءًا من النظام: التجزئة المقاومة لبطاقات الرسوميات وتحييد قنوات التوقيت.

---

## 5. تجزئة `Argon2id` مع `Pepper` وتحييد التوقيت (`Dummy Hash`)

تجزئة `MD5` أو `SHA-256` ممنوعة لكلمات المرور لسرعتها الفائقة على `GPU`، كما تعاني `bcrypt` من اقتطاع صامت بعد `72` بايتًا. المعيار الذهبي هو **`Argon2id` (`RFC 9106`)** بذاكرة صعبة الكسر (`m = 19_456 KiB`، `t = 2`، `p = 1`) مسبوقًا بسرّ عام محفوظ خارج قاعدة البيانات في **`KMS/HSM`** يُسمى **`Pepper`** (يُطبَّق عبر `HMAC-SHA256`) إلى جانب **`Salt`** عشوائي فريد لكل مستخدم داخل سلسلة **`PHC`** القياسية.

**التشبيه:** `Salt` مثل قفل فريد لكل خزنة في البنك يمنع فتحها بمفتاح واحد، و`Pepper` مثل مفتاح مدير الخزينة المحفوظ خارج المبنى؛ أما **`Dummy Hash`** فيشبه موظفًا يستغرق نفس الوقت في البحث حتى لو لم يكن العميل مسجَّلًا فلا يكشف قائمة العملاء. **حدّ التشبيه:** يجب أن يطابق `dummy_phc` معاملات `(m, t, p, version)` بالضبط وإلا عاد فرق التوقيت.

الخطوة الأولى: تطبيق `Pepper` عبر `HMAC-SHA256` ثم تجزئة كلمة المرور بـ `Argon2id`:

```rust
// [خارجي: يتطلب argon2 = "0.5" و hmac = "0.13" و sha2 = "0.11"]
use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version, password_hash::SaltString};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
type HmacSha256 = Hmac<Sha256>;

fn apply_pepper(password: &[u8], pepper_key: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(pepper_key).expect("valid key");
    mac.update(password);
    mac.finalize().into_bytes().into()
}
fn hash_password_argon2id(password: &str, pepper_key: &[u8], salt: &SaltString) -> String {
    let params = Params::new(19_456, 2, 1, Some(32)).expect("valid argon2 params");
    let peppered = apply_pepper(password.as_bytes(), pepper_key);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(&peppered, salt)
        .expect("hash")
        .to_string()
}
```

**تتبّع السطور:** يُدمج `pepper_key` مع كلمة المرور عبر `HMAC-SHA256` أولًا ثم يمرّ الناتج إلى `Argon2id` مع `SaltString` فريد لكل مستخدم.

الخطوة الثانية: معادلة زمن تسجيل الدخول عبر **`dummy_phc`** عند غياب الحساب (`stored_phc: None`) لمنع **`User Enumeration`**:

```rust
// [خارجي: يتطلب argon2 = "0.5" و hmac = "0.13" و sha2 = "0.11"]
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
type HmacSha256 = Hmac<Sha256>;

fn verify_login_equalized(
    stored_phc: Option<&str>,
    dummy_phc: &str,
    candidate: &str,
    pepper_key: &[u8],
) -> bool {
    let target_phc = stored_phc.unwrap_or(dummy_phc);
    let parsed = PasswordHash::new(target_phc).expect("valid phc");
    let mut mac = HmacSha256::new_from_slice(pepper_key).expect("valid key");
    mac.update(candidate.as_bytes());
    let peppered: [u8; 32] = mac.finalize().into_bytes().into();
    let ok = Argon2::default().verify_password(&peppered, &parsed).is_ok();
    stored_phc.is_some() && ok
}
```

**تتبّع السطور:** حتى عند `stored_phc == None`، تُشغَّل عملية `Argon2id` الكاملة على `dummy_phc` قبل إرجاع `false` عبر `stored_phc.is_some() && ok`.

> **ملاحظة:** بعد نجاح التحقق من كلمة المرور ثم `MFA`، تذكّر قاعدة **`OWASP ASVS V3.2.1`** التي طبّقناها في [الدرس 6.1](01-authentication-identity-and-ato.md): دوّر معرّف الجلسة بـ `256-bit CSPRNG` عند **كل** انتقال امتياز.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار الأمن عند ترك بديل (`Fallback`) ضعيف مع `Passkeys`؟** لأن المصادقة تتبع قاعدة **الحلقة الأضعف (`Weakest-Link Principle`)**؛ وجود `Passkeys` بأعلى معايير `FIDO2` لا يمنع الاستيلاء على الحساب إذا بقي `SMS` أو `Device Code` (`RFC 8628`) مفعّلًا كبديل غير مقيَّد.
- **أين تتوقف ضمانات `Dummy Argon2id`؟** معادلة التوقيت تغلق `User Enumeration` في تسجيل الدخول، لكنها لا تغلقها في التسجيل أو «نسيت كلمة المرور» ما لم تُوحَّد الاستجابات والتوقيت فيهما أيضًا (مع إرسال البريد غير المتزامن عبر طابور مهام).

## خطأ شائع

> **الخطأ:** فرض `signCount > stored_count` بشكل أعمى لكل مفاتيح `WebAuthn` (ما يعطّل جميع مستخدمي Passkeys المتزامنة عبر iCloud/Google)، أو قبول خطوات `TOTP` مستقبلية غير مقيَّدة بنافذة انحراف ساعة.
> **التصحيح:** فرّق بين المفاتيح المتزامنة (`stored == 0 && incoming == 0`) والعتادية (`incoming > stored` مع تجميد فوري عند الفشل)، وقيّد `TOTP` بنافذة مشبَعة `now_slot ± skew` قبل فحص `slot > high_water`.

## توقّع النتيجة

ما ناتج التحقق من `signCount` في الحالات الثلاث التالية (مفتاح Passkey متزامن بعدّاد `0`، ثم مفتاح عتادي تقدّم عدّاده من `5` إلى `6`، ثم محاولة استنساخ بعدّاد `6` مرة أخرى)؟

```rust
#[derive(Copy, Clone, PartialEq, Eq)]
enum PasskeySyncState {
    DeviceBound,
    Synced,
}

fn check_sign_count(last: u32, incoming: u32, sync_state: PasskeySyncState) -> &'static str {
    match sync_state {
        PasskeySyncState::Synced if last == 0 && incoming == 0 => "allow_synced",
        _ if incoming > last => "allow_advance",
        _ => "freeze_cloned",
    }
}

println!(
    "{} | {} | {}",
    check_sign_count(0, 0, PasskeySyncState::Synced),
    check_sign_count(5, 6, PasskeySyncState::DeviceBound),
    check_sign_count(6, 6, PasskeySyncState::DeviceBound),
);
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`allow_synced | allow_advance | freeze_cloned`**؛ لأن مفاتيح Passkeys المتزامنة سحابيًا تُبقي `signCount == 0` شرعيًا، بينما أي مفتاح عتادي لا يتقدّم عدّاده (`incoming <= last`) يُعدّ مؤشر استنساخ يستدعي تجميد المفتاح فورًا.
</details>

## تحدي

اكتب هيكل `SprayDetector` في Rust يكتشف هجوم **`Password Spraying`** (تجربة كلمة مرور شائعة ضد عدة حسابات مختلفة) عندما تتكرر محاولة دخول فاشلة بنفس بصمة كلمة المرور (`password_fp`) عبر `max_distinct_accounts` حسابات مختلفة أو أكثر. أثبت أن محاولتين فاشلتين على نفس الحساب لا تُطلقان إنذار الرشّ بينما 3 حسابات مختلفة بنفس البصمة تُطلقه فورًا.

<details><summary>الحل المقترح</summary>

```rust
use std::collections::{HashMap, HashSet};
struct SprayDetector {
    max_accounts: usize,
    by_fp: HashMap<u64, HashSet<u64>>,
}
impl SprayDetector {
    fn record_failed(&mut self, user_id: u64, password_fp: u64) -> bool {
        let targets = self.by_fp.entry(password_fp).or_default();
        targets.insert(user_id);
        targets.len() >= self.max_accounts
    }
}
let mut detector = SprayDetector { max_accounts: 3, by_fp: HashMap::new() };
assert!(
    !detector.record_failed(101, 0xDEAD_BEEF) && !detector.record_failed(101, 0xDEAD_BEEF)
);
assert!(
    !detector.record_failed(102, 0xDEAD_BEEF) && detector.record_failed(103, 0xDEAD_BEEF)
);
println!("Password spraying detector verified");
// Password spraying detector verified
```

</details>

---

## ملحق: التحصين المتقدّم لـ `MFA` وكلمات المرور (MFA Hardening Appendix)

بعد إتقان بوابات `WebAuthn` و`TOTP` و`Argon2id` أعلاه، يجمع هذا الملحق الهجمات التشغيلية التي تستهدف كلمات المرور وبنى `MFA` في الإنتاج:

### 1. فحص الكلمات المسرَّبة (`HIBP k-Anonymity`) ورشّ كلمات المرور

- **`HIBP k-Anonymity`:** عند التسجيل أو تغيير كلمة المرور، احسب `SHA-1(password)` محليًا بصيغة Hex كبيرة وأرسل **أول 5 أحرف فقط** إلى `api.pwnedpasswords.com/range/{prefix5}` مع ترويسة `Add-Padding: true`، ثم قارن اللاحقة (`35` حرفًا) محليًا دون مغادرة كلمة المرور خادمك أبدًا.
- **`Password Spraying` مقابل `Credential Stuffing`:** الرشّ يجرّب بضع كلمات شائعة ضد آلاف الحسابات (فيتجاوز قفل الحساب الواحد)، بينما `Credential Stuffing` يجرّب أزواجًا مسرّبة عبر آلاف عناوين IP (فيتجاوز قفل الـ IP وحده). **الدفاع:** إشارات متعددة الأبعاد (`IP/ASN` + لكل حساب + كشف تشتّت بصمة كلمة المرور + `HIBP` + تأخير أسي بدل القفل الدائم).

### 2. رموز النسخ الاحتياطي، `Push Bombing`، `SMS`، و`RFC 8628`

- **رموز النسخ الاحتياطي (`Backup Codes`):** ولّدها بإنتروبيا `>= 80` بت، وخزّنها مجزّأة (`SHA-256`/`Argon2id`) لا كنص خام، واستهلك كل رمز لمرة واحدة مع إبطال المجموعة القديمة عند إعادة التوليد.
- **إرهاق المصادقة (`Push Bombing`):** استبدل زر الموافقة البسيط بـ **مطابقة الرقم (`Number Matching`)** مع عرض اسم التطبيق والموقع الجغرافي وسقف معدل لإرسال الإشعارات.
- **`SMS` و`SIM Swapping`:** رسائل `SMS` معرّضة لتبديل الشريحة و`SS7` وتصيّد الوكيل العكسي؛ عطّلها كبديل لحسابات `Passkeys`.
- **تصيّد رمز الجهاز (`RFC 8628 — Device Code`):** يقنع المهاجم الضحية بإدخال `user_code` في الرابط الرسمي الحقيقي فيتجاوز حتى `Passkeys`! عطّل `Device Code Flow` عبر `Conditional Access` للمستخدمين الذين لا يحتاجونه، واحصره بالأجهزة المُدارة بعمر قصير.

### 3. أعلام المزامنة (`BE`/`BS`) وميزانية `Argon2id` ضد حجب الخدمة (`CPU/RAM DoS`)

- **دلالات `Passkeys` المتزامنة (`BE` و`BS`):** في `WebAuthn Level 3`، تشير راية **`BE` (`Backup Eligible`, bit 3)** و **`BS` (`Backup State`, bit 4)** إلى مفتاح متزامن عبر السحابة (مثل iCloud/Google Password Manager). كثير من هذه المفاتيح تبقي `signCount == 0` دائمًا؛ لذلك **لا تجمّد** المفتاح المتزامن عند `0 -> 0`، بل جمّده فورًا عند أي تراجع غير صفري (`incoming <= last_count` عندما `last_count > 0`) أو عند انتقال غير مصرح به من مفتاح غير قابل للنسخ (`BE=0`) إلى متزامن (`BS=1`).
- **الانتقال الهجين العابر للأجهزة (`Hybrid / caBLE`):** عند تسجيل الدخول من حاسوب عبر مسح رمز QR بالهاتف، يفرض البروتوكول تقارب Bluetooth (`BLE`) لمنع التصيّد عن بُعد؛ حافظ على تطابق `origin` و`rpIdHash` على الخادم ولا تقبل أي تجاوز عبر `redirect` مفتوح.
- **حماية الخادم من استنزاف `Argon2id` (`Memory/CPU DoS`):** لأن كل عملية `Argon2id` تستهلك `19–64 MiB` و`~50–150ms` من المعالج، فإن قبول 200 طلب تسجيل دخول متزامن قد يُسقط الحاوية بـ `OOMKilled`. **الثابت الإنتاجي:** نفّذ `Argon2id` داخل `tokio::task::spawn_blocking` مقيَّدًا بـ `Arc<tokio::sync::Semaphore>` بعدد تصاريح يساوي `min(num_cpus, ram_budget / m_cost)`، ورفض الطلبات الفائضة سريعًا بـ `429 Too Many Requests` قبل لمس الذاكرة.

---

- احمِ `WebAuthn`/`Passkeys` بتحقق خادمي شامل: حرق `challenge` ذرّيًا أولًا، مطابقة `origin`/`rpIdHash` و`UP`/`UV`، التحقق من توقيع `Ed25519` قبل تحديث/تجميد `signCount`، وربط المالك بلا بدائل `SMS` أو `Device Code`.
- خزّن كلمات المرور بـ `Argon2id + Pepper (KMS/HSM)` مع فحص `HIBP k-Anonymity` وتحييد توقيت الدخول بـ `Dummy Hash` مطابق المعاملات، وكافح `Password Spraying` بإشارات متعددة الأبعاد.
- قيّد `TOTP` بنافذة انحراف مشبَعة `now_slot ± skew` فوق `high_water`، واستبدل أزرار موافقة Push البسيطة بـ `Number Matching`، مع إبطال كل رمز نسخ احتياطي بعد أول استخدام.

**المصادر:** [W3C WebAuthn Specification](https://www.w3.org/TR/webauthn-2/)، [FIDO2 Specifications](https://fidoalliance.org/specifications/)، [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [HIBP Pwned Passwords k-Anonymity API](https://haveibeenpwned.com/API/v3#PwnedPasswords)، [RFC 6238 — TOTP](https://datatracker.ietf.org/doc/html/rfc6238)، [RFC 8628 — OAuth 2.0 Device Authorization Grant](https://datatracker.ietf.org/doc/html/rfc8628)، [RFC 9106 — Argon2](https://datatracker.ietf.org/doc/html/rfc9106) | **السابق:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](01-authentication-identity-and-ato.md) | **التالي:** [6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)](01c-account-recovery-and-enterprise-identity.md) | **الدليل:** [دليل المستوى](./README.md)
