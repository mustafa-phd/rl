# 6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA` (`WebAuthn`, `Argon2id` & `MFA Pitfalls`)

المصادقة المقاومة للتصيّد (**`WebAuthn` / `Passkeys`**) وتجزئة كلمات المرور المقاومة لبطاقات الرسوميات (**`Argon2id` + `Pepper`**) تفقدان قيمتهما فورًا إذا أغفل الخادم استهلاك التحدّي ذرّيًا، أو سمح بإعادة استخدام رموز كلمة المرور المؤقتة المستندة للوقت (**`TOTP`**)، أو كشف وجود الحساب عبر فروق التوقيت (**`User Enumeration`**)، أو أبقى بديلًا ضعيفًا كـ `SMS`.

**خريطة الدرس:** هجوم إعادة إرسال تحدّي `WebAuthn` وتصيّد الأصل على خادم `Axum` وإغلاقه ← حرق التحدّي ذرّيًا (`Burn-First`) ← مطابقة `origin` و`rpIdHash` بزمن ثابت ← أعلام `UP`/`UV` وربط المالك ← تحصين `StoredPasskey::try_new` وكشف الاستنساخ بـ `signCount` ← حارس إعادة استخدام `TOTP` ← تجزئة `Argon2id` مع `Pepper` ← تحييد التوقيت عبر `Dummy Hash` ← ملحق التحصين المتقدّم.

- **الدروس المرتبطة:** يُكمِّل هذا الدرس [الدرس 6.1: ثغرات المصادقة والهوية والاستيلاء على الحسابات](01-authentication-identity-and-ato.md) (الذي يغطي آلة حالة الجلسة والتدوير المزدوج وفق معيار `OWASP ASVS V3.2.1`)، ويمهّد لـ [الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](01c-account-recovery-and-enterprise-identity.md).
- **الحزمة المرجعية والمختبر:** راجع `WebAuthnVerifier` و`StoredPasskey` ([`webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs)) و`TotpReplayGuard` ([`totp.rs`](../examples/level-06-web-security/src/modern_auth/totp.rs)) و`KeyedTtlStore` ([`keyed.rs`](../examples/ttl-store/src/keyed.rs))، وطبّق تمارين البداية في [`src/modern_auth/webauthn_totp.rs`](../exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs).

## 0. الهجوم أولًا: إعادة إرسال تحدّي `WebAuthn` وتصيّد الأصل في `Axum`

**المشكلة:** كيف يمنع خادم `Axum` المهاجم من إعادة إرسال تحدّي `WebAuthn` مُستهلك أو تمرير أصل نطاق مزوَّر لاختطاف تسجيل الدخول؟

**التشبيه:** فكّر في **تذكرة دخول حفل مرقّمة مختومة باسم القاعة**: إذا فحص الحارس رقم التذكرة دون تمزيقها (`contains` بدل `remove`) وتجاهل اسم القاعة (`Origin`)، استطاع محتال نسخها واستخدامها مرارًا من بوابة مزوّرة؛ ويتوقف التشبيه لأن `WebAuthn` في الإنتاج يضيف توقيعًا تشفيريًا يغطي التحدّي والأصل معًا.

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

**صياغة Rust قبل استخدامها — `Arc<Mutex<T>>`:** في خادم `Axum` المتزامن، تخدم عدة مهام الطلبات في الوقت نفسه؛ لذلك نغلّف الحالة المشتركة بـ **`Arc<T>`** (عدّاد مراجع ذرّي يتيح مشاركة الملكية بين المهام) حول **`Mutex<T>`** (قفل متبادل يضمن تعديل البيانات بواسطة مهمة واحدة في كل لحظة).

تخيّل خادم **`Axum`** يستقبل إتمام مصادقة `WebAuthn` على `POST /webauthn/finish` ويخزّن التحدّيات المعلّقة داخل `Arc<Mutex<HashSet<&str>>>`. ارتكب المطوّر خطأين قاتلين: فحص وجود التحدّي بـ `contains` فقط دون حذفه (**غياب `Burn-First`**)، وتجاهل ترويسة `Origin` التي يكتبها المتصفح لمنع التصيّد:

```rust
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

**ما يحدث خطوة خطوة:**
1. يقرأ المعالج `finish` ترويسة `"x-challenge"` من `HeaderMap` ويقفل مجموعة التحدّيات المشتركة `State<Arc<Mutex<HashSet<&str>>>>`.
2. يستدعي `contains(ch)` فقط للتحقق من وجود `"ch-9a2f"` دون حذفه، فيبقى التحدّي صالحًا لإعادة الإرسال مرات غير محدودة.
3. يتجاهل ترويسة `"origin"` تمامًا ويُعيد `StatusCode::OK` حتى لو وصل الطلب من أصل تصيّد مزوَّر مثل `https://evil.example`.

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

نجح الهجوم لأن `contains` أبقى التحدّي حيًّا لإعادة التشغيل، ولأن إغفال `Origin` سمح لوكلاء التصيّد العكسيين (`Evilginx`) بتمرير الطلب. الإصلاح يحرق التحدّي **أولًا** بعملية `remove` الذرّية ثم يطابق `Origin` حرفيًا مع `https://auth.example`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::State, http::{HeaderMap, StatusCode}, routing::post};
use std::{collections::HashSet, sync::{Arc, Mutex}};
async fn finish(State(s): State<Arc<Mutex<HashSet<&str>>>>, h: HeaderMap) -> StatusCode {
    let ch = h.get("x-challenge").and_then(|v| v.to_str().ok()).unwrap_or("");
    let burned = s.lock().unwrap_or_else(|e| e.into_inner()).remove(ch);
    let ok_origin = h.get("origin").and_then(|v| v.to_str().ok()) == Some("https://auth.example");
    if burned && ok_origin { StatusCode::OK } else { StatusCode::UNAUTHORIZED }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/webauthn/finish", post(finish))
        .with_state(Arc::new(Mutex::new(HashSet::from(["ch-9a2f"]))));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

**ما يحدث خطوة خطوة:**
1. يستخرج `finish` التحدّي `ch` ويحرقه ذرّيًا **أولًا** عبر `s.lock()...remove(ch)` (`Burn-First`) فتُعيد `burned = true` للطلب الأول فقط.
2. يطابق ترويسة `"origin"` حرفيًا مع `Some("https://auth.example")` لإحباط وكلاء التصيّد العكسيين.
3. لا يُعيد `StatusCode::OK` إلا عند تحقق `burned && ok_origin` معًا، وإلا يردّ بـ `StatusCode::UNAUTHORIZED` (`401`).

### الخطوة 4 — إثبات الصدّ بالطلب نفسه (`curl`)

نعيد إرسال **نفس** طلبات الاستغلال السابقة ضد الخادم المُصلَح: ينجح الطلب الشرعي الأول فقط بـ `200 OK`، بينما يُرفض إعادة الإرسال وأصل التصيّد بـ `401 Unauthorized`:

```bash
# 1) أول استخدام للتحدّي بأصل مطابق -> ينجح مرة واحدة فقط:
curl -i -X POST -H "Origin: https://auth.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 200 OK

# 2) نفس طلب إعادة الإرسال السابق -> مرفوض الآن!
curl -i -X POST -H "Origin: https://auth.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 401 Unauthorized

# 3) نفس طلب أصل التصيّد السابق -> مرفوض الآن!
curl -i -X POST -H "Origin: https://evil.example" -H "x-challenge: ch-9a2f" \
  http://127.0.0.1:3000/webauthn/finish
# HTTP/1.1 401 Unauthorized
```

---

## 1. لماذا يُحرق تحدّي `WebAuthn` ذرّيًا قبل بقية الفحوصات؟ (`Burn-First`)

**المشكلة في جملة:** قراءة التحدّي ثم فحص الأصل والتوقيع ثم حذفه في النهاية تتيح لطلبين متزامنين تمرير التحدّي نفسه (**`Concurrent Replay`**) أو إعادة المحاولة بعد فشل الأصل.

**تشبيه حسي واضح:** حرق التحدّي يشبه تمزيق تذكرة دخول حفل عند البوابة **قبل** السماح بالدخول، لا بعد انتهاء الحفل؛ فحتى لو جاء شخصان بنسختين متطابقتين في اللحظة ذاتها، لن يعبر إلا واحد فقط. **حدّ التشبيه:** في الأنظمة الموزّعة نستخدم `GETDEL` أو `DELETE ... RETURNING` بدل `HashSet` محلي لضمان الذرّية عبر كل العقد.

**كود قصير:** نستهلك التحدّي **أولًا** بعملية حذف ذرّية (`HashSet::remove`):

```rust
use std::collections::HashSet;

fn burn_challenge(pending: &mut HashSet<&'static str>, ch: &str) -> Result<(), &'static str> {
    if !pending.remove(ch) {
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

**ما يحدث خطوة خطوة:**
1. تستدعي `burn_challenge` الدالة الذرّية `pending.remove(ch)` للبحث عن التحدّي وحذفه في عملية واحدة.
2. يُعيد الاستدعاء الأول لـ `"ch-1"` القيمة `Ok(())` بعد إزالة التحدّي من `pending`.
3. يُعيد الاستدعاء الثاني للتحدّي نفسه `Err("unknown or replayed challenge")` فورًا ما يمنع إعادة التشغيل.

---

## 2. مطابقة `origin` و`rpIdHash` بزمن ثابت (`ct_eq_32`)

**المشكلة في جملة:** قبول تأكيد `WebAuthn` دون التحقق من `origin` (عنوان الموقع الحقيقي في المتصفح) وبصمة `rpIdHash` (`SHA-256` لمعرّف الجهة المعتمِدة) يسمح لوكلاء التصيّد العكسيين بانتحال موقعنا.

**تشبيه حسي واضح:** `origin` هو اسم المتجر المطبوع على إيصال البنك مباشرة، و`rpIdHash` هو بصمة السجل التجاري للمتجر؛ حتى لو وقف محتال بواجهة مزوّرة، سيكشف المتصفح اسم واجهته الحقيقي في `origin`. **حدّ التشبيه:** هذه الحماية لا تمنع التصيّد إذا تركت بديلًا ضعيفًا مثل `SMS`.

**كود قصير:** أولًا نوضّح فكرة تراكم فروق البايتات الـ 32 (`ct_eq_32`) عبر `std::hint::black_box` كوسيلة إيضاح تعليمية بالمكتبة القياسية فقط (توثّق `rustc 1.100.1` أن `std::hint::black_box` بلا ضمان تشفيري أو ضمان مترجم لثبات الزمن؛ وفي الإنتاج نستخدم **`subtle::ConstantTimeEq`**):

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

**ما يحدث خطوة خطوة:**
1. تهيّئ `ct_eq_32` المتغيّر `diff = 0u8` وتمرّ عبر `expected.iter().zip(actual.iter())` على جميع البايتات الـ 32.
2. تراكم `diff |= std::hint::black_box(exp_byte ^ act_byte)` أي اختلاف بتي كتوضيح تعليمي بالمكتبة القياسية فقط (لا يمنح `std::hint::black_box` ضمانًا تشفيريًا أو ضمان مترجم لثبات الزمن، لذا يفرض الإنتاج `subtle::ConstantTimeEq`).
3. تُعيد `std::hint::black_box(diff) == 0` القيمة `true` عند التطابق التام و`false` عند اختلاف أي بايت (`0xAB` مقابل `0xAC`).

ثانيًا، نربط مطابقة `origin` الحرفية مع فحص `rpIdHash` في بوابة واحدة (ونستخدم `std::hint::black_box` هنا للتوضيح التعليمي بالمكتبة القياسية فقط بلا ضمان تشفيري، بينما يفرض الإنتاج **`subtle::ConstantTimeEq`**):

```rust
fn check_origin_and_rp(
    origin: &str, expected_origin: &str, rp_hash: &[u8; 32], expected_rp: &[u8; 32],
) -> Result<(), &'static str> {
    if origin != expected_origin {
        return Err("origin mismatch");
    }
    let diff = rp_hash.iter().zip(expected_rp)
        .fold(0u8, |acc, (&a, &b)| acc | std::hint::black_box(a ^ b));
    (std::hint::black_box(diff) == 0).then_some(()).ok_or("rpIdHash mismatch")
}
let rp = [0xAB; 32];
assert_eq!(check_origin_and_rp("https://auth.example", "https://auth.example", &rp, &rp), Ok(()));
assert!(check_origin_and_rp("https://evil.example", "https://auth.example", &rp, &rp).is_err());
println!("origin and rpIdHash verified");
// origin and rpIdHash verified
```

**ما يحدث خطوة خطوة:**
1. تفحص `check_origin_and_rp` تطابق `origin == expected_origin` حرفيًا أولًا وتعيد `Err("origin mismatch")` عند أي انحراف (مثل `https://evil.example`).
2. تراكم فروق `rp_hash` و`expected_rp` على جميع البايتات الـ 32 عبر `zip` و`fold` داخل `std::hint::black_box` للتوضيح التعليمي بالمكتبة القياسية فقط (دون ضمان تشفيري لثبات الزمن؛ وفي الإنتاج استبدلها بـ `subtle::ConstantTimeEq`).
3. تُعيد `Ok(())` فقط عندما يكون `diff == 0`، وإلا تفشل بـ `Err("rpIdHash mismatch")`.

---

## 3. فرض أعلام `UP` و`UV` وربط المالك من سياسة الخادم

**المشكلة في جملة:** الاكتفاء بعلم الوجود **`FLAG_UP` (`0x01`)** وتجاهل **`FLAG_UV` (`0x04`)** أو مطابقة المالك يخفض `Passkey` لعامل حيازة ويسمح بربط الحسابات (**`Cross-Account Binding`**).

**تشبيه حسي واضح:** `UP` مثل جرس باب يثبت أن أحدًا ضغط الزر، بينما `UV` مثل قارئ بصمة يثبت أن صاحب المنزل نفسه هو الواقف أمام الباب. **حدّ التشبيه:** لا يكفي فحص `flags` وحده دون التحقق التشفيري من التوقيع الذي يغطي `authenticatorData`.

**كود قصير:** يحتفظ الخادم بـ `expected_uid` وسياسة **`UvReq::{Required, Optional}`** (تعداد صريح بدل `bool` غامض):

```rust
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
#[derive(Copy, Clone, PartialEq, Eq)]
enum UvReq {
    Required,
    Optional,
}
fn verify_flags_owner(flags: u8, uv: UvReq, uid: u64, exp_uid: u64) -> Result<(), &'static str> {
    (!((flags & FLAG_UP) == 0)).then_some(()).ok_or("UP missing")?;
    (!(uv == UvReq::Required && (flags & FLAG_UV) == 0)).then_some(()).ok_or("UV required")?;
    (uid == exp_uid).then_some(()).ok_or("owner mismatch")
}
assert_eq!(verify_flags_owner(FLAG_UP | FLAG_UV, UvReq::Required, 7, 7), Ok(()));
assert_eq!(verify_flags_owner(FLAG_UP, UvReq::Required, 7, 7), Err("UV required"));
assert_eq!(verify_flags_owner(FLAG_UP, UvReq::Optional, 7, 7), Ok(()));
```

**ما يحدث خطوة خطوة:**
1. تفحص `verify_flags_owner` وجود بت `FLAG_UP` (`0x01`) بقناع `&` وتعيد `Err("UP missing")` إن غاب.
2. عندما تكون السياسة `UvReq::Required`، تُلزم بوجود بت `FLAG_UV` (`0x04`) وإلا ترفض بـ `Err("UV required")`.
3. أخيرًا تطابق `uid == exp_uid` لمنع ربط المفتاح بحساب آخر (`Err("owner mismatch")`).

### خطأ قريب (`Near-Miss`): الاكتفاء بعلم `UP` وإغفال `UV` في عملية حساسة

إذا أهملت الدالة `UvReq::Required` واكتفت بلمسة الزر (`FLAG_UP`)، يستطيع أي شخص يسرق الجهاز المفتوح تمرير عملية حساسة بلا بصمة:

```rust
// ❌ [runtime] قبول تأكيد WebAuthn يحمل UP فقط (لمسة زر) في عملية تتطلب UV (بصمة/PIN)!
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
#[derive(Copy, Clone, PartialEq, Eq)]
enum UvReq {
    Required,
    Optional,
}
fn accept_naive(flags: u8, uv: UvReq) -> bool {
    let _ = uv;
    (flags & FLAG_UP) != 0 // خطأ: تجاهل Required يخفض Passkey إلى عامل حيازة فقط!
}
assert!(!accept_naive(FLAG_UP, UvReq::Required), "Accepted UP-only!");
let _ = (FLAG_UV, UvReq::Optional);
```

**لماذا يفشل؟** لأن `(flags & FLAG_UP) != 0` تعيد `true` رغم أن السياسة `Required` وعلم `FLAG_UV` غائب، ما يسقط التوكيد وقت التشغيل فورًا.

---

## 4. مثال عملي: التحصين عند البناء (`StoredPasskey::try_new`) وكشف الاستنساخ بـ `signCount`

**المشكلة في جملة:** إتاحة حقول `StoredPasskey` كحقول عامة يسمح بتسجيل مفتاح توقيع بالمنحنى الإهليلجي `Ed25519` ضعيف الرتبة، كما أن تجاهل عدّاد `signCount` يعمي الخادم عن استنساخ المفاتيح العتادية.

**تشبيه حسي واضح:** عدّاد `signCount` مثل عدّاد المسافة في السيارة: إذا أظهر المفتاح قراءة أصغر أو مساوية لآخر قراءة مسجَّلة، فهذا يعني وجود نسخة مستنسَخة تعمل بالتوازي. **حدّ التشبيه:** مفاتيح Passkeys المتزامنة سحابيًا (`Synced`) تثبّت العدّاد عند `0` دائمًا؛ لذلك نستثني حالة `0 -> 0` لها وحدها.

**كود قصير:** أولًا يُبنى `StoredPasskey` عبر الباني القابل للفشل `try_new` فقط (حقوله خاصة فتُمنع البنية الحرفية بخطأ `E0451`):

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

**ما يحدث خطوة خطوة:**
1. يستدعي `register_hw_passkey` الباني القابل للفشل `StoredPasskey::try_new(7, pub_key, 10, PasskeySyncState::DeviceBound)?` لأن حقول `StoredPasskey` خاصة.
2. يتحقق `try_new` من صحة نقطة `Ed25519` ومن اتساق `signCount` مع `PasskeySyncState` قبل إنشاء القيمة.
3. يسجّل `v.register_credential("cred-hw-1", passkey)` المفتاح الموثَّق داخل `WebAuthnVerifier` أو يعيد `WebAuthnError`.

ثانيًا، تفحص دالة **`check_counter`** تقدّم العدّاد وتجمّد المفتاح العتادي نهائيًا عند أول تراجع أو ثبات (`incoming <= last`) مع السماح بحالة `0 -> 0` للمتزامن فقط (وتجد `CounterGuard` الكامل في الملحق):

```rust
pub enum SyncState {
    DeviceBound, Synced,
}
pub enum PasskeyStatus {
    Active, Frozen,
}
pub fn check_counter(last: &mut u32, st: &mut PasskeyStatus, s: SyncState, n: u32)
    -> Result<(), u8> {
    (!matches!(*st, PasskeyStatus::Frozen)).then_some(()).ok_or(1)?;
    if (matches!(s, SyncState::Synced) && *last == 0 && n == 0) || n > *last { Ok(*last = n) }
    else { Err(2).inspect_err(|_| *st = PasskeyStatus::Frozen) }
}
let mut st = PasskeyStatus::Active;
assert!(check_counter(&mut 0, &mut st, SyncState::Synced, 0).is_ok());
assert!(check_counter(&mut 10, &mut st, SyncState::DeviceBound, 10).is_err());
```

**ما يحدث خطوة خطوة:**
1. ترفض `check_counter` فورًا أي مفتاح حالته `PasskeyStatus::Frozen` بخطأ `Err(1)`، وتستثني حالة `0 -> 0` لمفاتيح `SyncState::Synced` فقط.
2. لمفتاح عتادي `SyncState::DeviceBound`، إذا كان `n <= *last` (مثل `10 -> 10`) تقلب الحالة إلى `PasskeyStatus::Frozen` وتُعيد `Err(2)`.
3. عند تقدّم العدّاد بنجاح، تحدّث `*last = n` وتُعيد `Ok(())`.

---

## 5. حارس منع إعادة استخدام `TOTP` وتقييد انحراف الساعة

**المشكلة في جملة:** يبقى رمز **`TOTP` (`RFC 6238`)** صالحًا 30 ثانية مع انحراف الساعة (`skew`)؛ فبدون تتبّع آخر خطوة مقبولة (`high_water`) بسقف انحراف، يمكن إعادة استخدامه أو تسميم العدّاد.

**تشبيه حسي واضح:** `high_water` يشبه ختم آخر صفحة استُخدمت في دفتر شيكات مرقَّم: لا تقبل شيكًا برقمه السابق، ولا تقبل شيكًا بتاريخ بعد عشر سنوات حتى لا تحرق كل الأرقام بينهما. **حدّ التشبيه:** في الإنتاج نضيف سقف ذاكرة وانتهاء صلاحية للخريطة (`KeyedTtlStore`).

**كود قصير:** نحصر `slot` داخل `[now - skew, now + skew]` عبر الجمع والطرح المشبَعين ثم نشترط `slot > prev` (وانظر التطبيق الكامل `TotpReplayGuard::accept_step` في [`exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs`](../exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs)):

```rust
use std::collections::HashMap;
fn record_totp(
    hw: &mut HashMap<&'static str, u64>, dev: &'static str, slot: u64, now: u64, skew: u64,
) -> Result<(), &'static str> {
    if slot < now.saturating_sub(skew) || slot > now.saturating_add(skew) {
        return Err("outside skew");
    }
    (!hw.get(dev).is_some_and(|&prev| slot <= prev)).then_some(()).ok_or("TOTP replay")?;
    hw.insert(dev, slot);
    Ok(())
}
let mut hw = HashMap::new();
assert_eq!(record_totp(&mut hw, "d", 100, 100, 1), Ok(()));
assert_eq!(record_totp(&mut hw, "d", 100, 100, 1), Err("TOTP replay"));
```

**ما يحدث خطوة خطوة:**
1. تحصر `record_totp` الخطوة `slot` داخل النافذة `[now.saturating_sub(skew), now.saturating_add(skew)]` فتعيد `Err("outside skew")` قبل لمس `hw`.
2. تفحص `hw.get(dev).is_some_and(|&prev| slot <= prev)` لرفض إعادة استخدام الخطوة `100` فورًا بـ `Err("TOTP replay")`.
3. عند قبول الخطوة الجديدة، تحدّث `hw.insert(dev, slot)` وتعيد `Ok(())`.

---

## 6. تجزئة `Argon2id` مع `Pepper` وتنسيق `PHC`

**المشكلة في جملة:** تجزئة `MD5` أو `SHA-256` سريعة جدًا على بطاقات `GPU`، وتقتطع `bcrypt` كلمة المرور بصمت بعد `72` بايتًا؛ لذا نحتاج خوارزمية مكلفة بالذاكرة محصّنة بسرّ خارج قاعدة البيانات.

**تشبيه حسي واضح:** `Salt` مثل قفل فريد لكل خزنة يمنع فتحها بمفتاح واحد، و`Pepper` مثل مفتاح مدير الخزينة في نظام إدارة المفاتيح أو وحدة الأمن العتادية (`KMS/HSM`)؛ حتى لو سُرقت قاعدة البيانات، لا تُكسر التجزئات دونه. **حدّ التشبيه:** خزّن التجزئة بصيغة **تنسيق تجزئة كلمات المرور (`PHC`)** التي تحفظ `(m, t, p)` و`Salt` معًا.

**كود قصير:** تطبيق `Pepper` عبر رمز مصادقة الرسالة `HMAC-SHA256` ثم التجزئة بـ **`Argon2id` (`RFC 9106`)** (`m = 19_456 KiB`، `t = 2`، `p = 1`):

```rust
// [خارجي: يتطلب argon2 = "0.5" و hmac = "0.13" و sha2 = "0.11"]
use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version, password_hash::SaltString};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

fn hash_password_argon2id(password: &str, pepper_key: &[u8], salt: &SaltString) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(pepper_key).expect("valid key");
    mac.update(password.as_bytes());
    let peppered: [u8; 32] = mac.finalize().into_bytes().into();
    let params = Params::new(19_456, 2, 1, Some(32)).expect("valid params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(&peppered, salt)
        .expect("hash")
        .to_string()
}
```

**ما يحدث خطوة خطوة:**
1. تحسب `hash_password_argon2id` أولًا بصمة `HMAC-SHA256` لكلمة المرور باستخدام `pepper_key` المخزَّن خارج قاعدة البيانات.
2. تُنشئ معاملات `Argon2id` (`m = 19_456 KiB` و`t = 2` و`p = 1`) بإصدار `Version::V0x13`.
3. تمرّر `peppered` و`salt` الفريد إلى `hash_password` لتُعيد سلسلة `PHC` قياسية قابلة للتخزين والتحقق لاحقًا.

---

## 7. تحييد توقيت الدخول عبر `Dummy Hash` ضد `User Enumeration`

**المشكلة في جملة:** إذا ردّ الخادم فورًا عند غياب الحساب (`stored_phc: None`) واستغرق `~80ms` عند وجوده لتشغيل `Argon2id`، يستطيع المهاجم اكتشاف قائمة البريد المسجّلة عبر قياس زمن الاستجابة (**`User Enumeration`**).

**تشبيه حسي واضح:** **`Dummy Hash`** يشبه موظف بنك يستغرق الوقت نفسه في فتح الدرج والبحث حتى لو لم يكن العميل مسجَّلًا أصلًا، فلا يستطيع المراقب معرفة هل العميل موجود أم لا. **حدّ التشبيه:** يجب أن يطابق `dummy_phc` معاملات `(m, t, p, version)` بالضبط وإلا عاد فرق التوقيت.

**كود قصير:** تشغيل `Argon2id` الكامل على `dummy_phc` عند غياب الحساب قبل إرجاع `false`:

```rust
// [خارجي: يتطلب argon2 = "0.5" و hmac = "0.13" و sha2 = "0.11"]
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

fn verify_login_equalized(stored: Option<&str>, dummy: &str, cand: &str, pepper: &[u8]) -> bool {
    let parsed = PasswordHash::new(stored.unwrap_or(dummy)).expect("valid phc");
    let mut mac = Hmac::<Sha256>::new_from_slice(pepper).expect("valid key");
    mac.update(cand.as_bytes());
    let peppered: [u8; 32] = mac.finalize().into_bytes().into();
    let ok = Argon2::default().verify_password(&peppered, &parsed).is_ok();
    stored.is_some() && ok
}
```

**ما يحدث خطوة خطوة:**
1. تختار `verify_login_equalized` السلسلة المخزَّنة أو `dummy` عبر `stored.unwrap_or(dummy)` لتحليلها بـ `PasswordHash::new`.
2. تحسب `HMAC-SHA256(pepper, cand)` ثم تشغّل `Argon2::default().verify_password(&peppered, &parsed)` دائمًا حتى عند غياب الحساب لتوحيد الزمن.
3. تُعيد `stored.is_some() && ok` فتفشل دائمًا لـ `None` دون تسريب وجود الحساب؛ وبعد نجاح الدخول والمصادقة متعددة العوامل (`MFA`) دوّر الجلسة عبر مولّد أرقام عشوائية تشفيري `256-bit CSPRNG` كما في [الدرس 6.1](01-authentication-identity-and-ato.md).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار الأمن عند ترك بديل (`Fallback`) ضعيف مع `Passkeys`؟** لأن المصادقة تتبع قاعدة **الحلقة الأضعف (`Weakest-Link Principle`)**؛ وجود `Passkeys` بأعلى معايير المصادقة السريعة (`FIDO2`) لا يمنع الاستيلاء على الحساب إذا بقي `SMS` أو `Device Code` (`RFC 8628`) مفعّلًا كبديل غير مقيَّد.
- **أين تتوقف ضمانات `Dummy Argon2id`؟** معادلة التوقيت تغلق `User Enumeration` في تسجيل الدخول، لكنها لا تغلقها في التسجيل أو «نسيت كلمة المرور» ما لم تُوحَّد الاستجابات والتوقيت فيهما أيضًا (مع إرسال البريد غير المتزامن عبر طابور مهام).

## خطأ شائع

> **الخطأ:** فرض `signCount > stored_count` تلقائيًا دون تمييز لكل مفاتيح `WebAuthn` (ما يعطّل جميع مستخدمي Passkeys المتزامنة عبر iCloud/Google)، أو قبول خطوات `TOTP` مستقبلية غير مقيَّدة بنافذة انحراف ساعة.
> **التصحيح:** فرّق بين المفاتيح المتزامنة (`stored == 0 && incoming == 0`) والعتادية (`incoming > stored` مع تجميد فوري عند الفشل)، وقيّد `TOTP` بنافذة مشبَعة `now_slot ± skew` قبل فحص `slot > high_water`.

## توقّع النتيجة

ما ناتج التحقق من `signCount` في الحالات الثلاث التالية (مفتاح Passkey متزامن بعدّاد `0`، ثم مفتاح عتادي تقدّم عدّاده من `5` إلى `6`، ثم محاولة استنساخ بعدّاد `6` مرة أخرى)؟

```rust
#[derive(Copy, Clone, PartialEq, Eq)]
enum SyncState {
    DeviceBound,
    Synced,
}
fn check_sign_count(last: u32, incoming: u32, s: SyncState) -> &'static str {
    match s {
        SyncState::Synced if last == 0 && incoming == 0 => "allow_synced",
        _ if incoming > last => "allow_advance",
        _ => "freeze_cloned",
    }
}
let a = check_sign_count(0, 0, SyncState::Synced);
println!("{a} | {} | {}", check_sign_count(5, 6, SyncState::DeviceBound),
    check_sign_count(6, 6, SyncState::DeviceBound));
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
    fn record_failed(&mut self, uid: u64, fp: u64) -> bool {
        let targets = self.by_fp.entry(fp).or_default();
        targets.insert(uid);
        targets.len() >= self.max_accounts
    }
}
let mut d = SprayDetector { max_accounts: 3, by_fp: HashMap::new() };
assert!(!d.record_failed(101, 0xDEAD) && !d.record_failed(101, 0xDEAD));
assert!(!d.record_failed(102, 0xDEAD) && d.record_failed(103, 0xDEAD));
```

**ما يحدث خطوة خطوة:**
1. يجمع `SprayDetector::record_failed` معرّفات الحسابات الفاشلة `uid` داخل `HashSet<u64>` مفهرَس ببصمة كلمة المرور `fp` فلا يُحتسب تكرار الحساب نفسه مرتين.
2. يُعيد `true` فور بلوغ عدد الحسابات المميّزة حدّ `max_accounts` (`3` هنا عند وصول الحساب `103`) لرصد هجوم رشّ كلمات المرور.

</details>

---

## ملحق: التحصين المتقدّم لـ `MFA` وكلمات المرور (MFA Hardening Appendix)

بعد إتقان بوابات `WebAuthn` و`TOTP` و`Argon2id` أعلاه، يجمع هذا الملحق البنية الكاملة لحارس عدّاد التوقيع والهجمات التشغيلية التي تستهدف كلمات المرور وبنى `MFA` في الإنتاج:

### 1. البنية الكاملة لحارس عدّاد التوقيع (`CounterGuard::try_new`)

أولًا، نغلق `CounterGuard` داخل وحدة `pub mod counter_guard` بحقول خاصة (`last` و`sync` و`status`) حتى لا يستطيع أي كود خارجي تصفير العدّاد أو فك التجميد؛ ويرفض الباني `counter_guard::try_new` تسجيل مفتاح متزامن (`Synced`) بعدّاد ابتدائي غير صفري ويبدأ الحالة دائمًا بـ `Active`:

```rust,lib
pub mod counter_guard {
    pub enum SyncState {
        DeviceBound, Synced,
    }
    pub enum PasskeyStatus {
        Active, Frozen,
    }
    pub struct CounterGuard((u32, SyncState), PasskeyStatus);
    pub fn try_new(last: u32, sync: SyncState) -> Result<CounterGuard, &'static str> {
        let g = CounterGuard((last, sync), PasskeyStatus::Active);
        let active = matches!(g.1, PasskeyStatus::Active);
        (active && !(matches!(g.0.1, SyncState::Synced) && g.0.0 != 0)).then_some(g).ok_or("synced")
    }
}
```

**ما يحدث خطوة خطوة:**
1. تُبقي الوحدة حقول الصف الخاص في `CounterGuard((u32, SyncState), PasskeyStatus)` محجوبة عن الخارج، فلا يمكن تزوير بنائه أو قلب حالته من خارج الوحدة.
2. يمنع `try_new` تخزين مفتاح `Synced` بعدّاد غير صفري قبل دخوله قاعدة البيانات ويهيّئ كل مفتاح مقبول بحالة `PasskeyStatus::Active`.

ولتفحّص حالة الحارس من خارج الوحدة دون كشف حقول قابلة للتعديل، نوفّر بانيًا مدقَّقًا (`CounterGuard::try_new`) ومُطالِعًا للقراءة فقط (`CounterGuard::state`):

```rust,lib
pub enum SyncState {
    DeviceBound, Synced, }
pub enum PasskeyStatus {
    Active, Frozen, }
pub struct CounterGuard((u32, SyncState), PasskeyStatus);
impl CounterGuard {
    pub fn try_new(last: u32, sync: SyncState) -> Result<Self, &'static str> {
        let ok = !(matches!(sync, SyncState::Synced) && last != 0);
        ok.then_some(Self((last, sync), PasskeyStatus::Active)).ok_or("synced")
    }
    pub fn state(&self) -> (u32, &SyncState, &PasskeyStatus) {
        (self.0.0, &self.0.1, &self.1)
    }
}
```

**ما يحدث خطوة خطوة:**
1. يرفض `CounterGuard::try_new` بناء مفتاح `SyncState::Synced` بعدّاد غير صفري ويهيّئ كل مفتاح مقبول بحالة `PasskeyStatus::Active`.
2. يستقبل `CounterGuard::state(&self)` مرجعًا مشتركًا غير قابل للتعديل ويعيد `(self.0.0, &self.0.1, &self.1)` للقراءة فقط، بينما تبقى الحقول محجوبة عن أي تعديل مباشر من الخارج.

ثانيًا، تجمع وحدة `counter_guard` الباني `try_new` مع `check_counter` التي تسمح للمفتاح المتزامن بالبقاء عند `0` وتجمّد المفتاح العتادي نهائيًا (`Frozen`) عند أول ثبات أو تراجع، مع إبقاء حقول الصف في `CounterGuard` خاصة تمامًا:

```rust,lib
pub mod counter_guard {
    pub enum SyncState {
        DeviceBound, Synced, }
    pub enum PasskeyStatus {
        Active, Frozen, }
    pub struct CounterGuard((u32, SyncState), PasskeyStatus);
    pub fn try_new(last: u32, s: SyncState) -> Result<CounterGuard, &'static str> {
        let ok = !(matches!(s, SyncState::Synced) && last != 0);
        ok.then_some(CounterGuard((last, s), PasskeyStatus::Active)).ok_or("synced") }
    pub fn check_counter(g: &mut CounterGuard, n: u32) -> Result<(), &'static str> {
        (!matches!(g.1, PasskeyStatus::Frozen)).then_some(()).ok_or("frozen")?;
        let ok = (matches!(g.0.1, SyncState::Synced) && g.0.0 == 0 && n == 0) || n > g.0.0;
        let f = PasskeyStatus::Frozen;
      ok.then(|| g.0.0 = n).ok_or_else(|| match std::mem::replace(&mut g.1, f) { _ => "cloned" }) }
}
```

**ما يحدث خطوة خطوة:**
1. ينشئ `counter_guard::try_new` حارسًا بحالة `PasskeyStatus::Active`، ثم تقبل `check_counter` تقدّم المفتاح العتادي (`SyncState::DeviceBound`) وتُحدّث العدّاد `g.0.0` داخليًا، وعند ثبات العدّاد أو تراجعه تقلب `g.1` إلى `PasskeyStatus::Frozen` وتعيد `Err("cloned")`.
2. أي محاولة تالية على المفتاح المجمّد تُرفض فورًا بـ `Err("frozen")` دون قدرة أي مستدعٍ خارجي على تعديل `g.1`؛ وراجع التنفيذ المرجعي الكامل في [`examples/level-06-web-security/src/modern_auth/webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs) عبر `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security webauthn`.

### 2. فحص الكلمات المسرَّبة عبر قاعدة البيانات (`HIBP k-Anonymity`) ورشّ كلمات المرور

- **`HIBP k-Anonymity`:** عند التسجيل أو تغيير كلمة المرور، احسب `SHA-1(password)` محليًا بصيغة Hex كبيرة وأرسل **أول 5 أحرف فقط** إلى `api.pwnedpasswords.com/range/{prefix5}` مع ترويسة `Add-Padding: true`، ثم قارن اللاحقة (`35` حرفًا) محليًا دون مغادرة كلمة المرور خادمك أبدًا.
- **`Password Spraying` مقابل `Credential Stuffing`:** الرشّ يجرّب بضع كلمات شائعة ضد آلاف الحسابات (فيتجاوز قفل الحساب الواحد)، بينما `Credential Stuffing` يجرّب أزواجًا مسرّبة عبر آلاف عناوين IP (فيتجاوز قفل الـ IP وحده). **الدفاع:** إشارات متعددة الأبعاد (`IP/ASN` + لكل حساب + كشف تشتّت بصمة كلمة المرور + `HIBP` + تأخير أسي بدل القفل الدائم).

### 3. رموز النسخ الاحتياطي، `Push Bombing`، `SMS`، و`RFC 8628`

- **رموز النسخ الاحتياطي (`Backup Codes`):** ولّدها بإنتروبيا `>= 80` بت، وخزّنها مجزّأة (`SHA-256`/`Argon2id`) لا كنص خام، واستهلك كل رمز لمرة واحدة مع إبطال المجموعة القديمة عند إعادة التوليد.
- **إرهاق المصادقة (`Push Bombing`):** استبدل زر الموافقة البسيط بـ **مطابقة الرقم (`Number Matching`)** مع عرض اسم التطبيق والموقع الجغرافي وسقف معدل لإرسال الإشعارات.
- **`SMS` و`SIM Swapping`:** رسائل `SMS` معرّضة لتبديل الشريحة و`SS7` وتصيّد الوكيل العكسي؛ عطّلها كبديل لحسابات `Passkeys`.
- **تصيّد رمز الجهاز (`RFC 8628 — Device Code`):** يقنع المهاجم الضحية بإدخال `user_code` في الرابط الرسمي الحقيقي فيتجاوز حتى `Passkeys`! عطّل `Device Code Flow` عبر `Conditional Access` للمستخدمين الذين لا يحتاجونه، واحصره بالأجهزة المُدارة بعمر قصير.

### 4. أعلام المزامنة (`BE`/`BS`) وميزانية `Argon2id` ضد حجب الخدمة (`CPU/RAM DoS`)

- **دلالات `Passkeys` المتزامنة (`BE` و`BS`):** في `WebAuthn Level 3`، تشير راية **`BE` (`Backup Eligible`, bit 3)** و **`BS` (`Backup State`, bit 4)** إلى مفتاح متزامن عبر السحابة (مثل iCloud/Google Password Manager). كثير من هذه المفاتيح تبقي `signCount == 0` دائمًا؛ لذلك **لا تجمّد** المفتاح المتزامن عند `0 -> 0`، بل جمّده فورًا عند أي تراجع غير صفري (`incoming <= last_count` عندما `last_count > 0`) أو عند انتقال غير مصرح به من مفتاح غير قابل للنسخ (`BE=0`) إلى متزامن (`BS=1`).
- **الانتقال الهجين العابر للأجهزة (`Hybrid / caBLE`):** عند تسجيل الدخول من حاسوب عبر مسح رمز QR بالهاتف، يفرض البروتوكول تقارب Bluetooth (`BLE`) لمنع التصيّد عن بُعد؛ حافظ على تطابق `origin` و`rpIdHash` على الخادم ولا تقبل أي تجاوز عبر `redirect` مفتوح.
- **حماية الخادم من استنزاف `Argon2id` (`Memory/CPU DoS`):** لأن كل عملية `Argon2id` تستهلك `19–64 MiB` و`~50–150ms` من المعالج، فإن قبول 200 طلب تسجيل دخول متزامن قد يُسقط الحاوية بـ `OOMKilled`. **الثابت الإنتاجي:** نفّذ `Argon2id` داخل `tokio::task::spawn_blocking` مقيَّدًا بـ `Arc<tokio::sync::Semaphore>` بعدد تصاريح يساوي `min(num_cpus, ram_budget / m_cost)`، ورفض الطلبات الفائضة سريعًا بـ `429 Too Many Requests` قبل لمس الذاكرة.
- **بنية وحدات المصادقة الحديثة:** تجمع [`examples/level-06-web-security/src/modern_auth.rs`](../examples/level-06-web-security/src/modern_auth.rs) (`ModernAuthError` و`current_unix_secs`) وحدات `webauthn` و`totp` و`recovery` و`remember_me` و`oauth_mixup`، بينما تعزل [`examples/level-06-web-security/src/modern_auth/webauthn/error.rs`](../examples/level-06-web-security/src/modern_auth/webauthn/error.rs) أخطاء التحقق من مفاتيح المرور في `WebAuthnError`.
- **تصفير أسرار التحقق عند الإسقاط:** في مدقّقات كلمة المرور ورموز التحقق المؤقتة داخل [`ex-06-web-security/src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs)، تُخزَّن الأسرار المتوقَّعة داخل `SecretString` من [`secret-primitives`](../examples/secret-primitives/src/lib.rs) لتصفير الذاكرة تلقائيًا عند الإسقاط تحت `#![forbid(unsafe_code)]` دون كشف تصفير حيّ يكسر ثابت عدم الفراغ.

---

- احمِ `WebAuthn`/`Passkeys` بتحقق خادمي شامل: حرق `challenge` ذرّيًا أولًا، مطابقة `origin`/`rpIdHash` و`UP`/`UV`، التحقق من توقيع `Ed25519` قبل تحديث/تجميد `signCount`، وربط المالك بلا بدائل `SMS` أو `Device Code`.
- خزّن كلمات المرور بـ `Argon2id + Pepper (KMS/HSM)` مع فحص `HIBP k-Anonymity` وتحييد توقيت الدخول بـ `Dummy Hash` مطابق المعاملات، وكافح `Password Spraying` بإشارات متعددة الأبعاد.
- قيّد `TOTP` بنافذة انحراف مشبَعة `now_slot ± skew` فوق `high_water`، واستبدل أزرار موافقة Push البسيطة بـ `Number Matching`، مع إبطال كل رمز نسخ احتياطي بعد أول استخدام.

**المصادر:** [W3C WebAuthn Specification](https://www.w3.org/TR/webauthn-2/)، [FIDO2 Specifications](https://fidoalliance.org/specifications/)، [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [HIBP Pwned Passwords k-Anonymity API](https://haveibeenpwned.com/API/v3#PwnedPasswords)، [RFC 6238 — TOTP](https://datatracker.ietf.org/doc/html/rfc6238)، [RFC 8628 — OAuth 2.0 Device Authorization Grant](https://datatracker.ietf.org/doc/html/rfc8628)، [RFC 9106 — Argon2](https://datatracker.ietf.org/doc/html/rfc9106) | **السابق:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](01-authentication-identity-and-ato.md) | **التالي:** [6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)](01c-account-recovery-and-enterprise-identity.md) | **الدليل:** [دليل المستوى](./README.md)
