# 6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)

أقوى طبقة مصادقة (`Passkeys` والمصادقة متعددة العوامل `MFA`) تسقط بالكامل إذا تركت بابًا خلفيًا ضعيفًا في **استرداد الحساب (`Account Recovery`)** أو **الروابط السحرية (`Magic Links`)** أو **خلط غرض الرموز (`Token Purpose Confusion`)** أو **هوية آلة-لآلة (`M2M` — Machine-to-Machine)**؛ فالمهاجم يستهدف دائمًا أضعف مسار بديل يصل إلى الجلسة.

**خريطة الدرس:** هجوم استهلاك رابط الاسترداد على `GET` وإغلاقه بخطوتين في `Axum` ← فصل أغراض الرموز بـ `ActionTicket<K>` ← إبطال التذكرة السابقة (`Supersede`) ← استهلاك `MfaReset` ورفع `epoch` الجلسة ← ثغرات الاسترداد وتسميم `Host` و`CVE-2026-55075` ← نمط `Selector + Hashed Validator` لرموز «تذكّرني» ← ملحق التحصين المتقدّم للهوية المؤسسية و`M2M`.

- **الدروس المرتبطة:** يُكمِّل هذا الدرس [الدرس 6.1ب: مصادقة الويب `WebAuthn` وتجزئة كلمات المرور `Argon2id` ومزالق `MFA`](01b-passkeys-argon2id-and-mfa-hardening.md)، ويتكامل مع [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) و[الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) و[الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
- **الحزمة المرجعية:** راجع `ScopedToken<S>` و`RecoveryService` ([`recovery.rs`](../examples/level-06-web-security/src/modern_auth/recovery.rs)) و`RememberMeStore` ([`remember_me.rs`](../examples/level-06-web-security/src/modern_auth/remember_me.rs)) و`OAuthMixUpGuard` ([`oauth_mixup.rs`](../examples/level-06-web-security/src/modern_auth/oauth_mixup.rs)).
- **الأسرار والبدائيات المشتركة:** راجع [`secret-primitives`](../examples/secret-primitives/src/lib.rs) و[`ttl-store`](../examples/ttl-store/src/lib.rs) قبل تطبيق تمارين المختبر في القسم 5 أدناه.

## 0. الهجوم أولًا: حرق رمز الاسترداد عبر `GET` وإغلاقه بخطوتين في `Axum`

كيف يمنع خادم `Axum` أدوات فحص الروابط الآلية وروابط البريد من استهلاك رمز استرداد الحساب عن طريق الخطأ عبر طلب `GET` واحد وتسريب الرمز في سجلات الوكيل العكسي؟

استهلاك رمز استرداد داخل `GET` يشبه **مغلفًا ينفجر ويُتلف المفتاح بداخله بمجرّد أن يفحصه موظف البريد بالأشعة** قبل أن يصل إلى يدك؛ بينما الفصل إلى `GET` للعرض و`POST` للاستهلاك يضمن بقاء المفتاح سليمًا حتى يؤكّد صاحبه الطلب. **حدّ التشبيه:** `GET` لا يتلف الرمز فقط بل يسرّبه أيضًا في سجلات الوكيل العكسي وتاريخ المتصفح وترويسة `Referer`.

### الخادم المصاب (`Vulnerable Server`)

**صياغة Rust قبل استخدامها — `Arc<Mutex<T>>`:** في خادم `Axum` المتزامن، نشارك جدول الرموز بين الطلبات عبر **`Arc<Mutex<T>>`** (`Arc` للمشاركة الآمنة بين المهام، و`Mutex` لقفل التعديل لحظيًا).

بوابات أمن البريد (مثل Microsoft Safe Links) تزور كل رابط بطلب `GET` تلقائيًا. الخادم المصاب التالي يستهلك رمز الاسترداد ويعيد تعيين الوصول فورًا عند `GET /recover/{token}`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::{Path, State}, http::StatusCode, routing::get};
use std::{collections::HashSet, sync::{Arc, Mutex}};

type RecoveryTokens = Arc<Mutex<HashSet<String>>>;

async fn vulnerable_recover(
    State(active_tokens): State<RecoveryTokens>,
    Path(raw_token): Path<String>,
) -> Result<&'static str, StatusCode> {
    let consumed = active_tokens
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .remove(&raw_token); // ثغرة: GET يستهلك الرمز ويسرّبه في URL!
    if consumed {
        Ok("password reset unlocked")
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let active_tokens = Arc::new(Mutex::new(HashSet::from(["rec-7f3a".to_string()])));
    let app = Router::new()
        .route("/recover/{token}", get(vulnerable_recover))
        .with_state(active_tokens);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await
}
```

وضع الرمز في عنوان الرابط (`URL`) وربطه بفعل `GET` يكسر مبدأ عدم تغيير الحالة (`Safe Methods` في `RFC 9110`) ويجعل أي ماسح آلي يحرق الرمز قبل وصول الضحية.

### الاستغلال والأثر الفعلي (`curl`)

بمجرد أن يزور ماسح البريد الرابط تلقائيًا بطلب `GET`، يُستهلك الرمز فورًا ويُسجَّل خامًا في سجلات الوصول؛ ثم عندما ينقر المستخدم الشرعي على رابطه بعد ثوانٍ يجد الحساب مقفلًا بـ `401 Unauthorized`:

```bash
# 1) ماسح البريد يزور الرابط تلقائيًا بطلب GET فيحرق الرمز ويسرّبه في السجلات!
curl -i http://127.0.0.1:3000/recover/rec-7f3a
# HTTP/1.1 200 OK
# password reset unlocked

# 2) المستخدم الشرعي ينقر على رابطه بعدها بثوانٍ -> رُفض لأن الرمز أُحرق!
curl -i http://127.0.0.1:3000/recover/rec-7f3a
# HTTP/1.1 401 Unauthorized
```

### الشرح الجذري والإصلاح المعماري في `Axum`

القاعدة الذهبية في `HTTP` هي أن **`GET` آمن ولا يغيّر حالة الخادم أبدًا**. لذلك نقسم الاسترداد إلى خطوتين: `GET /recover` يعرض صفحة التأكيد فقط دون لمس المخزن، و`POST /recover` يقرأ الرمز من الترويسة أو جسم الطلب ويستهلكه ذرّيًا لمرة واحدة:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::State, http::{HeaderMap, StatusCode}, routing::get};
use std::{collections::HashSet, sync::{Arc, Mutex}};

type RecoveryTokens = Arc<Mutex<HashSet<&'static str>>>;

async fn confirm_recovery_page() -> &'static str {
    "confirm recovery via POST /recover"
}

async fn redeem_recovery_token(
    State(active_tokens): State<RecoveryTokens>,
    headers: HeaderMap,
) -> Result<&'static str, StatusCode> {
    let token = headers
        .get("x-recovery-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let consumed = active_tokens
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .remove(token);
    if consumed {
        Ok("password reset unlocked")
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let active_tokens = Arc::new(Mutex::new(HashSet::from(["rec-7f3a"])));
    let app = Router::new()
        .route("/recover", get(confirm_recovery_page).post(redeem_recovery_token))
        .with_state(active_tokens);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await
}
```

فصل العرض عن الاستهلاك يحمي الرمز من الماسحات الآلية ويُخرجه تمامًا من مسار `URL` وسجلات الوكيل العكسي.

### إثبات الصدّ بالطلب نفسه (`curl`)

الآن لا يستهلك `GET` شيئًا (و`GET /recover/rec-7f3a` مرفوض بـ `404`)، بينما يستهلك `POST` الرمز مرةً واحدة ويرفض أي إعادة استخدام بـ `401 Unauthorized`:

```bash
# 1) محاولة استهلاك الرابط عبر GET /recover/rec-7f3a -> مرفوضة!
curl -i http://127.0.0.1:3000/recover/rec-7f3a
# HTTP/1.1 404 Not Found

# 2) تأكيد المستخدم عبر POST يستهلك الرمز مرة واحدة ثم يرفض الإعادة:
curl -i -X POST -H "x-recovery-token: rec-7f3a" http://127.0.0.1:3000/recover
# HTTP/1.1 200 OK
# password reset unlocked
curl -i -X POST -H "x-recovery-token: rec-7f3a" http://127.0.0.1:3000/recover
# HTTP/1.1 401 Unauthorized
```

---

## 1. منع خلط غرض الرمز (`Token Purpose Confusion`) عبر `ActionTicket<K>`

تخزين رمز قبول الدعوة ورمز إعادة تعيين `MFA` كسلاسل `String` متشابهة يسمح للمهاجم بتمرير رمز الدعوة إلى مسار إعادة تعيين `MFA` لتعطيل حماية الضحية.

الأمر يشبه وضع قسيمة مقهى وقسيمة سحب نقدي في الظرف نفسه دون تمييز؛ أما `ActionTicket<K>` فيطبع نوع العملية في نوع الورقة نفسها فلا تقبل آلة الصرف ورقة المقهى أصلًا. **حدّ التشبيه:** يمنع النظام الخلط داخل الذاكرة وقت الترجمة، لكنه لا يغني عن حفظ حقل `purpose` الصريح في قاعدة البيانات.

**صياغة Rust قبل استخدامها — `::<T>` و`size_of::<T>()`:** نستخدم معامل النوع الصريح **`::<T>`** (Turbofish) لتحديد النوع `T` عند استدعاء دالة عامة لا تستنتجه من معاملاتها، وتعيد الدالة **`size_of::<T>()`** حجم النوع بالبايتات (`0` للعلامات الصفرية الحجم مثل `InviteAccept(())`).

نوحّد هنا السمة المختومة `TicketKind` ونوعَي الغرض وغلاف **`ActionTicket<K: TicketKind>`** في وحدة مغلقة واحدة لا تُصدر التذاكر إلا عبر بوابات موثَّقة:

```rust
mod recovery_tickets {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait TicketKind: sealed::Sealed {}
    pub struct InviteAccept(());
    pub struct MfaReset(());

    impl sealed::Sealed for InviteAccept {}
    impl sealed::Sealed for MfaReset {}
    impl TicketKind for InviteAccept {}
    impl TicketKind for MfaReset {}

    pub struct ActionTicket<K: TicketKind> {
        account_id: u64,
        _kind: PhantomData<fn() -> K>,
    }

    impl<K: TicketKind> ActionTicket<K> {
        pub fn account_id(&self) -> u64 {
            self.account_id
        }
    }

    pub fn issue_invite(account_id: u64) -> ActionTicket<InviteAccept> {
        ActionTicket {
            account_id,
            _kind: PhantomData,
        }
    }

    pub fn issue_mfa_reset(account_id: u64) -> ActionTicket<MfaReset> {
        ActionTicket {
            account_id,
            _kind: PhantomData,
        }
    }
}

assert_eq!(std::mem::size_of::<recovery_tickets::InviteAccept>(), 0);
assert_eq!(std::mem::size_of::<recovery_tickets::MfaReset>(), 0);

let invite_ticket = recovery_tickets::issue_invite(7);
let mfa_ticket = recovery_tickets::issue_mfa_reset(7);
assert_eq!(invite_ticket.account_id(), 7);
assert_eq!(mfa_ticket.account_id(), 7);
```

إغلاق `TicketKind` داخل `mod sealed` وإخفاء حقول `ActionTicket` يضمنان ألا يبتكر أي كود خارجي غرضًا مزوّرًا أو يخلط بين تذكرتين لهما الغرض نفسه ظاهريًا دون كلفة ذاكرة إضافية.

### خطأ قريب (`Near-Miss`): تمرير تذكرة دعوة إلى مسار إعادة تعيين `MFA`

عندما يطلب مسار إعادة تعيين `MFA` النوع `ActionTicket<MfaReset>` تحديدًا، يوقف المترجم أي محاولة لتمرير `ActionTicket<InviteAccept>` بخطأ **`E0308`**:

```rust
// ❌ محاولة استغلال تذكرة قبول الدعوة لتنفيذ إعادة تعيين MFA!
use std::marker::PhantomData;

struct InviteAccept;
struct MfaReset;

struct ActionTicket<K> {
    _kind: PhantomData<fn() -> K>,
}

fn redeem_mfa_reset(ticket: ActionTicket<MfaReset>) {
    let _ = ticket;
}

let invite_ticket: ActionTicket<InviteAccept> = ActionTicket { _kind: PhantomData };
redeem_mfa_reset(invite_ticket); // E0308: expected `ActionTicket<MfaReset>`
```

لأن `ActionTicket<InviteAccept>` و`ActionTicket<MfaReset>` نوعان مختلفان وقت الترجمة، يستحيل خلط أغراض الرموز داخل الشيفرة.

---

## 2. إبطال التذكرة النشطة السابقة عند إعادة الإصدار (`Supersede`)

إذا بقيت التذكرة الأولى صالحة بعد إصدار تذكرة استرداد ثانية للحساب نفسه، تتراكم روابط فعّالة في البريد وتتسع نافذة السرقة.

الأمر يشبه إصدار بطاقة بنكية بديلة: فور طباعة البطاقة الجديدة تُلغى القديمة تلقائيًا حتى لا تتراكم بطاقات نشطة. **حدّ التشبيه:** نحتفظ بسجل للرموز المستهلَكة (`consumed_tickets`) حتى لا يُعاد إصدار التذكرة القديمة نفسها لاحقًا:

```rust
use std::collections::{HashMap, HashSet};

#[derive(Debug, PartialEq, Eq)]
enum MintError {
    EmptyNonce,
    ReplayedNonce,
}

fn mint_ticket(
    live_tickets: &mut HashMap<u64, String>,
    consumed_tickets: &mut HashSet<String>,
    user_id: u64,
    nonce: &str,
) -> Result<String, MintError> {
    let cleaned_nonce = nonce.trim();
    if cleaned_nonce.is_empty() {
        return Err(MintError::EmptyNonce);
    }
    let ticket_id = format!("mfa:{user_id}:{cleaned_nonce}");
    if consumed_tickets.contains(&ticket_id) || live_tickets.get(&user_id) == Some(&ticket_id) {
        return Err(MintError::ReplayedNonce);
    }
    if let Some(previous_ticket) = live_tickets.insert(user_id, ticket_id.clone()) {
        consumed_tickets.insert(previous_ticket);
    }
    Ok(ticket_id)
}

let mut live_tickets = HashMap::new();
let mut consumed_tickets = HashSet::new();
let first_ticket = mint_ticket(&mut live_tickets, &mut consumed_tickets, 7, "mfa-1").unwrap();
let second_ticket = mint_ticket(&mut live_tickets, &mut consumed_tickets, 7, "mfa-2").unwrap();
assert_ne!(first_ticket, second_ticket);
assert!(consumed_tickets.contains(&first_ticket));
assert_eq!(
    mint_ticket(&mut live_tickets, &mut consumed_tickets, 7, "mfa-1"),
    Err(MintError::ReplayedNonce)
);
```

نقل التذكرة السابقة مباشرةً إلى `consumed_tickets` يضمن وجود تذكرة حية واحدة فقط لكل حساب في أي لحظة.

---

## 3. مثال عملي: استهلاك تذكرة `MfaReset` ورفع `epoch` لإبطال كل الجلسات القديمة

إذا غيّر الضحية كلمة مروره أو أعاد تعيين `MFA` بعد اختراق وبقيت جلسات المهاجم القديمة صالحة، يظل المهاجم داخل الحساب.

رفع `epoch` يشبه تغيير قفل الباب الرئيسي بعد فقدان مفتاح: كل نسخة قديمة تتوقف عن الفتح في اللحظة نفسها دون تعقّب مكانها. **حدّ التشبيه:** مع رموز الويب `JWT` عديمة الحالة، يجب فحص `epoch` في ذاكرة تخزين مؤقت مركزية سريعة وإلا بقيت الرموز صالحة حتى انتهاء `exp`:

```rust
use std::collections::{HashMap, HashSet};

#[derive(Debug, PartialEq, Eq)]
enum RedeemError {
    RevokedOrUnknown,
    AlreadyRedeemed,
    SessionEpochExhausted,
}

fn redeem_mfa_reset(
    live_tickets: &mut HashMap<u64, String>,
    consumed_tickets: &mut HashSet<String>,
    session_epochs: &mut HashMap<u64, u64>,
    user_id: u64,
    ticket_id: String,
) -> Result<u64, RedeemError> {
    if consumed_tickets.contains(&ticket_id) {
        return Err(RedeemError::AlreadyRedeemed);
    }
    if live_tickets.get(&user_id) != Some(&ticket_id) {
        return Err(RedeemError::RevokedOrUnknown);
    }
    let next_epoch = match session_epochs.get(&user_id) {
        Some(&current_epoch) => current_epoch
            .checked_add(1)
            .ok_or(RedeemError::SessionEpochExhausted)?,
        None => 2,
    };
    consumed_tickets.insert(ticket_id);
    live_tickets.remove(&user_id);
    session_epochs.insert(user_id, next_epoch);
    Ok(next_epoch)
}

let mut live_tickets = HashMap::from([(7, "ticket-2".to_string())]);
let mut consumed_tickets = HashSet::new();
let mut session_epochs = HashMap::new();

assert_eq!(
    redeem_mfa_reset(
        &mut live_tickets,
        &mut consumed_tickets,
        &mut session_epochs,
        7,
        "ticket-1".to_string()
    ),
    Err(RedeemError::RevokedOrUnknown)
);
assert_eq!(
    redeem_mfa_reset(
        &mut live_tickets,
        &mut consumed_tickets,
        &mut session_epochs,
        7,
        "ticket-2".to_string()
    ),
    Ok(2)
);
assert_eq!(
    redeem_mfa_reset(
        &mut live_tickets,
        &mut consumed_tickets,
        &mut session_epochs,
        7,
        "ticket-2".to_string()
    ),
    Err(RedeemError::AlreadyRedeemed)
);

live_tickets.insert(9, "ticket-max".to_string());
session_epochs.insert(9, u64::MAX);
assert_eq!(
    redeem_mfa_reset(
        &mut live_tickets,
        &mut consumed_tickets,
        &mut session_epochs,
        9,
        "ticket-max".to_string()
    ),
    Err(RedeemError::SessionEpochExhausted)
);
assert!(live_tickets.contains_key(&9));
assert!(!consumed_tickets.contains("ticket-max"));
```

لاحظ ترتيب الفحوصات في `redeem_mfa_reset`: نتحقق أولًا من `consumed_tickets.contains(&ticket_id)` **قبل** فحص `live_tickets.get(&user_id)`. فالتذكرة المستهلَكة تُزال من `live_tickets` وتُنقل إلى `consumed_tickets`؛ ولو فحصنا `live_tickets` أولًا لما أمكن الوصول إلى `RedeemError::AlreadyRedeemed` أبدًا ولضاعت إشارة هجوم إعادة الإرسال (`Replay`) وسط أخطاء `RevokedOrUnknown`.

وبعد اجتياز فحصَي الإعادة والتذكرة النشطة، نحسب `next_epoch` عبر `checked_add(1)` **قبل** تعديل المخازن، لأن `saturating_add(1)` عند بلوغ `u64::MAX` يُبقي `epoch` ثابتًا ويعيد نجاحًا وهميًا فتظل الجلسات القديمة صالحة؛ بينما الفشل المغلق بـ `RedeemError::SessionEpochExhausted` يحفظ ذرّية المخازن ويمنع إبطالًا صامتًا فاشلًا.

---

## 4. ثغرات استرداد الحساب: تسميم `Host` و`CVE-2026-55075`

بناء رابط الاسترداد من ترويسة `Host` أو قبول `email_verified` المفقود أو غير المنطقي (`CVE-2026-55075`) عند ربط حسابات بروتوكول الهوية المفتوحة (`OIDC`) فوق بروتوكول التفويض القياسي (`OAuth 2.0`) بالبريد يسمح بسرقة رابط الاسترداد أو الاستيلاء الفوري على الحساب.

بناء رابط الاسترداد من ترويسة `Host` يشبه ساعي بريد يكتب عنوان المرسل الذي يمليه عليه شخص غريب على المغلف، فيذهب المفتاح البديل إلى بيت المحتال! **حدّ التشبيه:** نولّد الرمز عبر مولّد أرقام عشوائية آمن تشفيريًا (`256-bit CSPRNG`)، ونخزّن تجزئة `SHA-256` فقط بمهلة `10–15` دقيقة، ونربط الهويات بثنائية `(iss, sub)` مع **مطابقة `iss` حرفيًا وبحساسية لحالة الأحرف (`==`)**.

تذكّر أيضًا أن روابط الاسترداد السحرية وحدها لا تقاوم وكيل التصيّد العكسي (`Evilginx`) الذي يعيد كتابة ترويسة `Origin`؛ لذا تتطلب العمليات الحساسة بعد الاسترداد ربطًا تشفيريًا عبر `WebAuthn` أو بروتوكول أمان طبقة النقل المتبادل (`mTLS`).

```rust
const CANONICAL_PUBLIC_ORIGIN: &str = "https://auth.example.com";

#[derive(Debug, PartialEq, Eq)]
enum RecoveryUrlError {
    InvalidSelector,
}

fn build_recovery_url(selector: &str) -> Result<String, RecoveryUrlError> {
    let is_valid = !selector.is_empty()
        && selector.bytes().all(|byte| byte.is_ascii_alphanumeric());
    if !is_valid {
        return Err(RecoveryUrlError::InvalidSelector);
    }
    Ok(format!("{CANONICAL_PUBLIC_ORIGIN}/recover?s={selector}"))
}

assert_eq!(
    build_recovery_url("rec7f3a"),
    Ok("https://auth.example.com/recover?s=rec7f3a".to_string())
);
assert_eq!(
    build_recovery_url("rec/../../evil"),
    Err(RecoveryUrlError::InvalidSelector)
);
```

تثبيت `CANONICAL_PUBLIC_ORIGIN` في إعدادات الخادم وتجاهل `Host`/`X-Forwarded-Host` يغلقان تسميم الروابط نهائيًا؛ وللدعوات (`Invite Hijacking`) اربط الدعوة بـ `CanonicalSubjectId` و`tenant_id` داخل معاملة مقفلة (`SELECT ... FOR UPDATE`).

---

## 5. نمط `Selector + Hashed Validator` لرموز «تذكّرني» (`Remember-Me`)

تخزين رمز «تذكّرني» كنص خام في قاعدة البيانات والبحث عنه مباشرةً في SQL يعرّضه لقناة توقيت وللسرقة الكاملة عند تسرّب نسخة احتياطية.

الأمر يشبه بطاقة استلام المعطف: رقم العلّاقة (`selector`) يحدّد المكان بسرعة، والرمز السري خلف البطاقة (`validator`) يُثبت الملكية؛ فإذا تطابق الرقم وفشل الرمز السري نعلم فورًا أن البطاقة سُرقت ونُبطل جميع بطاقات المالك (`Theft Detection`). **حدّ التشبيه:** نقيّد محارف الجزأين بقائمة سماح `RFC 6265 §4.1.1` (`cookie-octet`) دون `:` لمنع حقن ملف تعريف الارتباط:

```rust
fn is_valid_cookie_part(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|byte| {
            matches!(
                byte,
                0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E
            )
        })
}

fn parse_remember_cookie(raw_cookie: &str) -> Option<(&str, &str)> {
    let (selector, validator) = raw_cookie.split_once(':')?;
    if is_valid_cookie_part(selector) && is_valid_cookie_part(validator) {
        Some((selector, validator))
    } else {
        None
    }
}

assert_eq!(parse_remember_cookie("sel1:val9"), Some(("sel1", "val9")));
assert_eq!(parse_remember_cookie("sel 1:val9"), None);
assert_eq!(parse_remember_cookie("sel1:val;9"), None);
```

التحقق الصارم من بايتات `cookie-octet` قبل لمس المخزن يغلق حقن المسافات والفواصل المنقوطة والرموز الملتبسة عند حدود التحليل.

وفي التنفيذ الإنتاجي داخل [`remember_me.rs`](../examples/level-06-web-security/src/modern_auth/remember_me.rs) لا نكرّر نطاقات البايتات يدويًا، بل نستدعي الدالة الموحّدة `is_rfc6265_cookie_octet` من [`session-primitives`](../examples/session-primitives/src/cookie.rs) مع استثناء الفاصل `b != b':'` كي يرث كل مستوى أي تحديث أمني من مصدر واحد.

### 5.1 ثلاث ركائز إلزامية لمخازن الاسترداد والمصادقة قبل تطبيق المختبر

قبل أن تبدأ بكتابة الشيفرة، افهم لماذا لا تكفي الخرائط القياسية (`HashMap`/`HashSet`) ولا التجزئة القصيرة ولا التصفير اليدوي لحماية مسارات الاسترداد و«تذكّرني» و`OAuth`:

- **مخازن مدة البقاء (`TTL`) الرتيبة المحدودة (`MonotonicKeyedTtlStore`):** الخرائط غير المحدودة تفتح ثغرة استنزاف الذاكرة (`Memory DoS`) عند إغراق مسارات الاسترداد و`OAuth`. يفرض هذا المخزن سقف سعة يفشل مغلقًا عند الامتلاء، ويعمّي المفاتيح ببصمة رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC-SHA256`)، ويستخدم علامة مائية رتيبة (`Monotonic Watermark`) تمنع إحياء الرموز المنتهية عند تراجع ساعة النظام.
- **بصمات `256` بت ثابتة الزمن (`CtDigest32` مع `SHA-256`):** تجزئة قصيرة بطول `64` بت (`[u8; 8]`) تتآكل سريعًا أمام تصادمات عيد الميلاد (`Birthday Collisions`) والتخمين عند تسرب نسخة احتياطية؛ بينما يخزّن `CtDigest32` كامل بصمة `SHA-256` بطول `32` بايتًا ويقارنها بزمن ثابت عبر `subtle::ConstantTimeEq` ويحجبها تلقائيًا في `Debug`.
- **التصفير التلقائي عند الإسقاط (`SecretString` و`ZeroizeOnDrop`):** دوال التصفير اليدوية تُنسى بسهولة عند الإرجاع المبكر بالخطأ (`?`) أو الانهيار (`panic`) فتترك الأسرار عالقة في الكومة. تغليف ملفات تعريف الارتباط ومعرّفات الجلسات ورموز الاسترداد داخل `SecretString` واشتقاق `ZeroizeOnDrop` يضمنان مسح البايتات فور خروج القيمة من النطاق.

بعد استيعاب هذه الركائز الثلاث، طبّق تمارين استرداد الحساب و«تذكّرني» و`OAuth` في [`scoped_token.rs`](../exercises/ex-06-web-security/src/modern_auth/scoped_token.rs) و[`session_oauth.rs`](../exercises/ex-06-web-security/src/modern_auth/session_oauth.rs).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار الأمن عند ترك مسار استرداد ضعيف؟** لأن المصادقة تتبع قاعدة **الحلقة الأضعف**: أقوى `Passkeys` لا تحمي الحساب إذا سمح رابط الاسترداد بـ `Host Header Poisoning` أو استُهلك على `GET` أو لم يُبطل الجلسات القديمة.
- **أين تتوقف ضمانات `Typestate` في Rust؟** تمنع `ActionTicket<K>` خلط الأغراض داخل الذاكرة، لكنها لا تمنع تسريب الرمز إذا أُرسل في معامل استعلام `GET ?token=...` وسُجّل في سجلات الوكيل العكسي (`Access Logs`).

## خطأ شائع

> **الخطأ:** تخزين رمز `Remember-Me` أو `API Key` كنص خام في قاعدة البيانات والبحث عنه بالمساواة النصية في SQL، أو ربط حسابات `OIDC` بالبريد الإلكتروني مع قبول `email_verified` الغائب أو غير المنطقي.
> **التصحيح:** استخدم نمط **`Selector + Hashed Validator`** مع مقارنة ثابتة الزمن وكشف السرقة لـ `Remember-Me`، وخزّن مفاتيح API ببصمة `HMAC-SHA256(pepper, PAE(...))` (حيث **`PAE`** هو تأطير ما قبل المصادقة الذي يسبق كل حقل بطوله)، واربط الهويات بثنائية `(iss, sub)` مع مطابقة `iss` حرفيًا وبحساسية لحالة الأحرف (`==`).

## توقّع النتيجة

قبل قراءة المثال، تذكّر أن معامل **مدة الحياة `'a`** في `enum JsonValue<'a>` يخبر المترجم أن أي مرجع نصي `&'a str` داخل القيمة لا يعيش أطول من النص الأصلي المستعار. ماذا يطبع البرنامج التالي عند غياب ادعاء `email_verified` (`None`) أو وروده بقيمة غير منطقية (`"false"`) كما في **`CVE-2026-55075`**؟

```rust
enum JsonValue<'a> {
    Bool(bool),
    Str(&'a str),
}

fn allow_buggy(claim: Option<&JsonValue<'_>>) -> bool {
    !matches!(claim, Some(JsonValue::Bool(false)))
}

fn allow_strict(claim: Option<&JsonValue<'_>>) -> bool {
    matches!(claim, Some(JsonValue::Bool(true)))
}

let non_bool_claim = JsonValue::Str("false");
let verified_claim = JsonValue::Bool(true);
assert!(matches!(non_bool_claim, JsonValue::Str("false")));
println!(
    "missing: buggy={} strict={} | non_bool: buggy={} strict={} | ok: strict={}",
    allow_buggy(None),
    allow_strict(None),
    allow_buggy(Some(&non_bool_claim)),
    allow_strict(Some(&non_bool_claim)),
    allow_strict(Some(&verified_claim))
);
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`missing: buggy=true strict=false | non_bool: buggy=true strict=false | ok: strict=true`**؛ لأن الفحص السلبي (`!= false`) يقبل غياب `email_verified` (`None`) وأي قيمة غير منطقية كأنها موثَّقة، ومع ربط الحساب بالبريد الإلكتروني يستولي المهاجم على حساب الضحية فورًا! الفحص الصارم `matches!(claim, Some(JsonValue::Bool(true)))` يفشل مغلقًا في كلتا الحالتين.

</details>

## تحدي

ابنِ هيكل `DeviceTokenVault` في Rust يطبّق نمط **`Selector + Hashed Validator`** مع **كشف السرقة (`Theft Detection`)** وتحصين ملف تعريف الارتباط:
1. يتحقق من أن `selector` و`validator` و`next_validator` غير فارغة وضمن قائمة سماح `cookie-octet` وفق `RFC 6265 §4.1.1` باستثناء `:`.
2. يرفض في `register_device` أي مكون فارغ أو مخالف أو `selector` مكرّر، ويخزّن بصمة `validator` لا النص الخام.
3. في `rotate_or_revoke`: يرفض المدخلات غير الصالحة (بما فيها `next_validator` الفارغ `""`)، ويرفض التدوير الذاتي (`ValidatorReused`)، ويدوّر البصمة عند النجاح، وعند فشل `validator` يُبطل جميع جلسات المستخدم ويعيد `TheftDetected(user_id)`.

<details><summary>الحل المقترح</summary>

> **تنبيه تشفيري:** يستخدم `HashMap::hasher()` خوارزمية `SipHash-1-3` غير التشفيرية، و`std::hint::black_box` توضيح تعليمي بالمكتبة القياسية فقط وليست بديلًا عن التجزئة أو المقارنة التشفيرية؛ في الإنتاج استخدم **`SHA-256`** أو رمز مصادقة الرسالة المعتمد على التجزئة (**`HMAC-SHA256`**) مع **`subtle::ConstantTimeEq`** كما في `RememberMeStore` بالملحق أدناه.

نجمع هنا هيكل `DeviceTokenVault` بالكامل مع دالتَي `register_device` و`rotate_or_revoke`:

```rust
use std::{collections::HashMap, hash::BuildHasher};

#[derive(Debug, PartialEq, Eq)]
enum VaultError {
    InvalidInput,
    DuplicateSelector,
    ValidatorReused,
    TheftDetected(u64),
}

fn is_valid_cookie_part(part: &str) -> bool {
    !part.is_empty()
        && part
            .bytes()
            .all(|byte| matches!(byte, 0x21..=0x7E if !b"\",:;\\".contains(&byte)))
}

struct DeviceTokenVault {
    entries: HashMap<String, (u64, u64)>,
}

impl DeviceTokenVault {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn register_device(
        &mut self,
        user_id: u64,
        selector: &str,
        validator: &str,
    ) -> Result<(), VaultError> {
        if !is_valid_cookie_part(selector) || !is_valid_cookie_part(validator) {
            return Err(VaultError::InvalidInput);
        }
        if self.entries.contains_key(selector) {
            return Err(VaultError::DuplicateSelector);
        }
        let validator_hash = self.entries.hasher().hash_one(validator);
        self.entries
            .insert(selector.to_string(), (user_id, validator_hash));
        Ok(())
    }

    fn rotate_or_revoke(
        &mut self,
        selector: &str,
        current_validator: &str,
        next_validator: &str,
    ) -> Result<u64, VaultError> {
        if !is_valid_cookie_part(selector)
            || !is_valid_cookie_part(current_validator)
            || !is_valid_cookie_part(next_validator)
        {
            return Err(VaultError::InvalidInput);
        }
        let &(user_id, stored_digest) = self
            .entries
            .get(selector)
            .ok_or(VaultError::InvalidInput)?;
        let digest = |raw: &str| self.entries.hasher().hash_one(raw);
        let current_digest = digest(current_validator);
        let next_digest = digest(next_validator);

        if std::hint::black_box(stored_digest ^ current_digest) != 0 {
            self.entries.retain(|_, (owner_id, _)| *owner_id != user_id);
            return Err(VaultError::TheftDetected(user_id));
        }
        if std::hint::black_box(stored_digest ^ next_digest) == 0 {
            return Err(VaultError::ValidatorReused);
        }
        if let Some(record) = self.entries.get_mut(selector) {
            record.1 = next_digest;
        }
        Ok(user_id)
    }
}

let mut vault = DeviceTokenVault::new();
assert_eq!(vault.register_device(42, "sel-1", "val-1"), Ok(()));
assert_eq!(
    vault.register_device(42, "sel-1", "val-2"),
    Err(VaultError::DuplicateSelector)
);
assert_eq!(vault.rotate_or_revoke("sel-1", "val-1", "val-2"), Ok(42));
assert_eq!(
    vault.rotate_or_revoke("sel-1", "val-2", "val-2"),
    Err(VaultError::ValidatorReused)
);
assert_eq!(
    vault.rotate_or_revoke("sel-1", "val-1", "val-3"),
    Err(VaultError::TheftDetected(42))
);
```

في البنية السابقة يحفظ `DeviceTokenVault` بصمة `validator` فقط ويرفض أي مدخل يخالف قائمة سماح `cookie-octet` أو يعيد تدوير القيمة نفسها.

عند اكتشاف تطابق `selector` مع فشل `validator`، يُعدّ ذلك مؤشر سرقة مؤكدًا فتُمسح جميع جلسات المالك فورًا عبر `retain`.

</details>

---

## ملحق: التحصين المتقدّم للهوية المؤسسية و`M2M` (Enterprise Hardening Appendix)

بعد إتقان استرداد الحساب وفصل الأغراض أعلاه، يجمع هذا الملحق التنفيذ الإنتاجي لـ `RememberMeStore` وضوابط الهوية المؤسسية واتصالات خدمة-لخدمة (`M2M`):

### 1. التنفيذ الإنتاجي لمخزن «تذكّرني» (`RememberMeStore`)

في الإنتاج نفوّض الإصدار والتدوير وكشف السرقة إلى [`RememberMeStore`](../examples/level-06-web-security/src/modern_auth/remember_me.rs) المبني على `MonotonicKeyedTtlStore` و`ZeroizeOnDrop`؛ فهو يخزّن `SHA-256(validator)` داخل `CtDigest32` ويعيد ملف تعريف الارتباط داخل `SecretString` ويقارن بزمن ثابت عبر `subtle::ConstantTimeEq` ويرفض التدوير الذاتي (`ValidatorReused`) ويمسح جميع جلسات المستخدم عند السرقة (`TheftDetected`):

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::modern_auth::{RememberMeError, RememberMeStore};

#[test]
fn remember_me_rotates_and_revokes_on_theft() {
    let mut store = RememberMeStore::try_new().unwrap();
    let initial_cookie = store.issue(42, "sel1", "val1").unwrap();
    assert_eq!(store.issue(42, "sel1", "val2").unwrap_err(), RememberMeError::DuplicateSelector);
    assert_eq!(store.issue(42, "a b", "val1").unwrap_err(), RememberMeError::MalformedCookie);

    let (user_id, rotated_cookie) = store
        .verify_and_rotate(initial_cookie.as_str(), "val2")
        .unwrap();
    assert_eq!(user_id, 42);
    assert_eq!(
        store.verify_and_rotate(rotated_cookie.as_str(), "val2").unwrap_err(),
        RememberMeError::ValidatorReused
    );
    assert!(matches!(
        store.verify_and_rotate(initial_cookie.as_str(), "val3"),
        Err(RememberMeError::TheftDetected { .. })
    ));
    assert_eq!(
        store.verify_and_rotate(rotated_cookie.as_str(), "val4").unwrap_err(),
        RememberMeError::UnknownSelector
    );
}
```

عند إعادة تقديم `initial_cookie` القديم بعد التدوير، يكتشف المخزن السرقة (`TheftDetected`) ويبطل حتى `rotated_cookie` النشط فورًا؛ راجع الاختبارات عبر `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security modern_auth`:

- **حدود «تذكّرني» الافتراضية (`remember_me.rs`):** يفرض [`remember_me.rs`](../examples/level-06-web-security/src/modern_auth/remember_me.rs) السقفين الافتراضيين `DEFAULT_MAX_REMEMBER_ME_RECORDS` و`DEFAULT_REMEMBER_ME_TTL_SECS` عبر `RememberMeStore::try_new`.
- **بُناة السعة المقيّدة لكل مستخدم:** يوفّر المخزن `try_with_capacity` لضبط السعة الإجمالية و`try_with_limits` لضبط السعة الإجمالية وسقف الجلسات لكل مستخدم (`max_sessions_per_user`) معًا، لمنع حساب مخترَق واحد من استنزاف الجدول العام.
- **تذاكر الاسترداد (`recovery.rs`):** تقيّد [`recovery.rs`](../examples/level-06-web-security/src/modern_auth/recovery.rs) الأغراض بسمة `TokenScope` ونوعيها `PasswordResetScope` و`EmailVerifyScope` مع السقوف `DEFAULT_MAX_RECOVERY_ENTRIES` و`DEFAULT_RECOVERY_TOKEN_TTL_SECS` و`DEFAULT_USED_TOKEN_TTL_SECS`.
- **حالات التفويض المعلّقة (`oauth_mixup.rs`):** تحدّ [`oauth_mixup.rs`](../examples/level-06-web-security/src/modern_auth/oauth_mixup.rs) الحالات المعلّقة عبر `DEFAULT_MAX_PENDING_OAUTH_STATES` و`DEFAULT_OAUTH_STATE_TTL_SECS`.

### 2. مفاتيح `API Keys` والرموز المقترنة بالمُرسِل (`mTLS` وإثبات حيازة المفتاح `DPoP`)

- **مفاتيح `API Keys`:** اعتمد بادئة ثلاثية (`sk_live_<key_id>_<secret>`) بإنتروبيا `256-bit`، وخزّن **`HMAC-SHA256(pepper, PAE(...))`** داخل `Zeroizing<Vec<u8>>` مع تحقق **`MAC-First`** قبل فحص `revoked` أو `expires_at` (راجع [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)).
- **`mTLS` (`RFC 8705`) و`DPoP` (`RFC 9449`):** اربط رموز `M2M` ببصمة شهادة العميل (`cnf.x5t#S256`) أو بإثبات حيازة المفتاح لإظهار الملكية (`cnf.jkt`) فلا ينفع الرمز المسروق من جهاز آخر أو عبر وكيل `AiTM` (راجع [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)).

### 3. خلط مزوّدي التفويض `OAuth` (`RFC 9207`) وبروتوكول إدارة الهويات عبر النطاقات (`SCIM 2.0`) وأدلّة المؤسسة

- **`OAuth Mix-Up` وتزوير طلبات الدخول (`Login CSRF`):** اربط `state` الفريد بـ `session_id` وبمُصدِر موثَّق (`HttpsIssuer` في `authority-primitives`)، واستهلك `state` ذرّيًا حتى عند الفشل، وطابق **`iss` حرفيًا وبحساسية لحالة الأحرف (`==`)** دون تحويله لأحرف صغيرة (`RFC 9207`).
- **بروتوكول إدارة الهويات (`SCIM 2.0`) وانتحال المدير (`RFC 8693`):** عالج `PATCH /Users/{id} {active: false}` بإبطال فوري للجلسات ومفاتيح API وعزل `tenant_id`؛ وسجّل لانتحال المدير تدقيقًا ثنائي الفاعل `(actor_admin_id, subject_user_id, ticket_id, reason)` بعمر `15–30` دقيقة مع `WebAuthn/UV` حديث.
- **أدلّة المؤسسة وربط `(iss, sub)`:** عطّل مصادقة التحدّي والاستجابة القديمة (**`NTLM`**) لصالح بروتوكول المصادقة بالتذاكر (**`Kerberos`** مع `AES-256` وحسابات الخدمة المُدارة جماعيًا **`gMSA`**)، وافرض **بروتوكول الوصول الخفيف للأدلة المشفّر (`LDAPS`)** فوق أمان طبقة النقل (`TLS 1.3`) مع تهريب `RFC 4515`، واربط حسابات `OIDC` بثنائية **`(iss, sub)`** مع مطابقة `iss` حرفيًا.

---

- افصل نطاق رموز الاسترداد بالأنواع (`ActionTicket<K>`) مع إبطال التذكرة السابقة عند إعادة الإصدار، وابنِ الروابط من أصل ثابت (`CANONICAL_PUBLIC_ORIGIN`)، وأبطل كل الجلسات برفع `epoch` عند تغيير كلمة المرور أو `MFA`.
- استخدم تأكيدًا ثنائي الخطوات (`GET` للعرض ثم `POST` للاستهلاك) للروابط السحرية، واشترط `email_verified == Some(true)` الصريح مع الربط بـ `(iss, sub)` ومطابقة `iss` حرفيًا ضد `CVE-2026-55075`.
- اربط الهويات المؤسسية بثنائية `(iss, sub)` مع `DPoP`/`mTLS` و`RFC 9207` و`Remember-Me` بقائمة سماح `cookie-octet` وكشف السرقة وتدقيق ثنائي الفاعل لانتحال المدير.

**المصادر:** [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [RFC 6265 — HTTP State Management Mechanism](https://datatracker.ietf.org/doc/html/rfc6265)، [RFC 8693 — OAuth 2.0 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693)، [RFC 8705 — OAuth 2.0 Mutual-TLS](https://datatracker.ietf.org/doc/html/rfc8705)، [RFC 9207 — OAuth 2.0 Authorization Server Issuer Identification](https://datatracker.ietf.org/doc/html/rfc9207)، [RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)، [NVD CVE-2026-55075 (Coder OIDC Advisory)](https://nvd.nist.gov/vuln/detail/CVE-2026-55075)، [CWE Top 25](https://cwe.mitre.org/top25/) | **السابق:** [6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) | **التالي:** [6.2 التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)](02-authorization-idor-and-data-exposure.md) | **الدليل:** [دليل المستوى](./README.md)
