# 6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)

أقوى طبقة مصادقة (`Passkeys` والمصادقة متعددة العوامل `MFA`) تسقط بالكامل إذا تركت بابًا خلفيًا ضعيفًا في **استرداد الحساب (`Account Recovery`)** أو **الروابط السحرية (`Magic Links`)** أو **خلط غرض الرموز (`Token Purpose Confusion`)** أو **هوية آلة-لآلة (`M2M` — Machine-to-Machine)**؛ فالمهاجم يستهدف دائمًا أضعف مسار بديل يصل إلى الجلسة.

**خريطة الدرس:** هجوم استهلاك رابط الاسترداد على `GET` وإغلاقه بخطوتين في `Axum` ← فصل أغراض الرموز بـ `ActionTicket<K>` ← إبطال التذكرة السابقة (`Supersede`) ← استهلاك `MfaReset` ورفع `epoch` الجلسة ← ثغرات الاسترداد وتسميم `Host` و`CVE-2026-55075` ← نمط `Selector + Hashed Validator` لرموز «تذكّرني» ← ملحق التحصين المتقدّم للهوية المؤسسية و`M2M`.

- **الدروس المرتبطة:** يُكمِّل هذا الدرس [الدرس 6.1ب: مصادقة الويب `WebAuthn` وتجزئة كلمات المرور `Argon2id` ومزالق `MFA`](01b-passkeys-argon2id-and-mfa-hardening.md)، ويتكامل مع [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) و[الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) و[الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
- **الحزمة المرجعية:** راجع `ScopedToken<S>` و`RecoveryService` ([`recovery.rs`](../examples/level-06-web-security/src/modern_auth/recovery.rs)) و`RememberMeStore` ([`remember_me.rs`](../examples/level-06-web-security/src/modern_auth/remember_me.rs)) و`OAuthMixUpGuard` ([`oauth_mixup.rs`](../examples/level-06-web-security/src/modern_auth/oauth_mixup.rs)).
- **المختبر والأسرار:** راجع [`secret-primitives`](../examples/secret-primitives/src/lib.rs)، وطبّق تمارين المختبر في [`scoped_token.rs`](../exercises/ex-06-web-security/src/modern_auth/scoped_token.rs) و[`session_oauth.rs`](../exercises/ex-06-web-security/src/modern_auth/session_oauth.rs).

## 0. الهجوم أولًا: حرق رمز الاسترداد عبر `GET` وإغلاقه بخطوتين في `Axum`

**المشكلة:** كيف يمنع خادم `Axum` أدوات فحص الروابط الآلية وروابط البريد من استهلاك رمز استرداد الحساب عن طريق الخطأ عبر طلب `GET` واحد؟

**التشبيه:** استهلاك رمز استرداد داخل `GET` يشبه **مغلفًا ينفجر ويُتلف المفتاح بداخله بمجرّد أن يفحصه موظف البريد بالأشعة** قبل أن يصل إلى يدك؛ بينما الفصل إلى `GET` للعرض و`POST` للاستهلاك يضمن بقاء المفتاح سليمًا حتى يؤكّد صاحبه الطلب؛ ويتوقف التشبيه لأن `GET` يسرّب الرمز أيضًا في سجلات الوكيل العكسي وتاريخ المتصفح.

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

**التشبيه:** حرق الرمز داخل مسار `GET` يشبه ختمًا يُبطل القسيمة بمجرد أن ينظر إليها ساعي البريد قبل تسليمها لصاحبها؛ ويتوقف التشبيه لأن `GET` يترك الرمز أيضًا مكشوفًا في سجلات الوكيل العكسي وتاريخ المتصفح.

**صياغة Rust قبل استخدامها — `Arc<Mutex<T>>`:** في خادم `Axum` المتزامن، نشارك جدول الرموز بين الطلبات عبر **`Arc<Mutex<T>>`** (`Arc` للمشاركة الآمنة بين المهام، و`Mutex` لقفل التعديل لحظيًا).

بوابات أمن البريد (مثل Microsoft Safe Links) تزور كل رابط بطلب `GET` تلقائيًا، كما تُسجَّل مسارات `GET` في سجلات الوكيل العكسي. الخادم المصاب التالي يستهلك رمز الاسترداد مباشرةً عند `GET /recover/{token}`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::{Path, State}, http::StatusCode, routing::get};
use std::{collections::HashSet, sync::{Arc, Mutex}};
type Tokens = Arc<Mutex<HashSet<String>>>;
async fn bad_recover(State(t): State<Tokens>, Path(tok): Path<String>) -> StatusCode {
    let ok = t.lock().unwrap_or_else(|e| e.into_inner()).remove(&tok); // ثغرة: GET يستهلك الرمز!
    if ok { StatusCode::OK } else { StatusCode::UNAUTHORIZED }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let state = Arc::new(Mutex::new(HashSet::from(["rec-7f3a".to_string()])));
    let app = Router::new().route("/recover/{token}", get(bad_recover)).with_state(state);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

**ما يحدث خطوة خطوة:**
1. يربط `Router` المسار `/recover/{token}` بفعل `get(bad_recover)` فيمرّر الرمز السري مباشرةً داخل رابط `URL` قابل للتسجيل في السجلات.
2. يستخرج `bad_recover` الرمز عبر `Path(tok)` ويحذفه فورًا من `State<Tokens>` عبر `remove(&tok)` عند أول طلب `GET`.
3. أي زيارة تلقائية من ماسح البريد تستهلك `"rec-7f3a"` وتُعيد `200 OK`، فيصل المستخدم الشرعي لاحقًا ليجد الرمز محروقًا.

### الخطوة 2 — الاستغلال / الأعطال الفعلية (`curl`)

بمجرد أن يزور ماسح البريد المسار بطلب `GET`، يُستهلك الرمز فورًا بـ `200 OK` ويُسجَّل الرمز الخام في السجلات، فيفقد المستخدم الحقيقي رابط الاسترداد:

```bash
# ماسح البريد يزور الرابط تلقائيًا بطلب GET فيستهلك الرمز ويُتلفه!
curl -i http://127.0.0.1:3000/recover/rec-7f3a
# HTTP/1.1 200 OK
```

### الخطوة 3 — الشرح الجذري والإصلاح المعماري في `Axum`

**التشبيه:** فصل `GET` للعرض عن `POST` للاستهلاك يشبه نافذة استعلام تُري الزائر تعليمات الاستلام دون تسليم الأمانة، ونافذة مستقلة لا تسلّم الأمانة إلا بتوقيع مباشر؛ ويتوقف التشبيه لأن تمرير الرمز في الترويسة أو الجسم يمنع أيضًا تسريبه عبر `URL`.

القاعدة الذهبية في `HTTP` هي أن **`GET` آمن ولا يغيّر حالة الخادم أبدًا**. لذلك نقسم الاسترداد إلى خطوتين: `GET /recover` يعرض صفحة التأكيد فقط، و`POST /recover` يقرأ الرمز من الترويسة أو الجسم ويستهلكه ذرّيًا لمرة واحدة:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::State, http::{HeaderMap, StatusCode}, routing::get};
use std::{collections::HashSet, sync::{Arc, Mutex}};
async fn redeem(State(t): State<Arc<Mutex<HashSet<&str>>>>, h: HeaderMap) -> StatusCode {
    let tok = h.get("x-recovery-token").and_then(|v| v.to_str().ok()).unwrap_or("");
    let ok = t.lock().unwrap_or_else(|e| e.into_inner()).remove(tok);
    if ok { StatusCode::OK } else { StatusCode::UNAUTHORIZED }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let confirm = || async { "confirm recovery via POST /recover" };
    let s = Arc::new(Mutex::new(HashSet::from(["rec-7f3a"])));
    let app = Router::new().route("/recover", get(confirm).post(redeem)).with_state(s);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

**ما يحدث خطوة خطوة:**
1. يفصل `Router` مسار `/recover` إلى فعلين: `get(confirm)` يعرض رسالة التأكيد فقط دون تعديل أي حالة أو استهلاك أي رمز.
2. يقرأ `post(redeem)` الرمز من ترويسة `"x-recovery-token"` داخل `HeaderMap` بدل وضعه في مسار `URL`.
3. يحرق `redeem` الرمز ذرّيًا عبر `remove(tok)` ليعيد `200 OK` مرة واحدة فقط ثم `401 Unauthorized` لأي إعادة محاولة.

### الخطوة 4 — إثبات الصدّ بالطلب نفسه (`curl`)

الآن لا يستهلك `GET` شيئًا (و`GET /recover/rec-7f3a` مرفوض بـ `404`)، بينما يستهلك `POST` الرمز مرةً واحدة ويرفض أي إعادة استخدام بـ `401 Unauthorized`:

```bash
# 1) محاولة استهلاك الرابط عبر GET /recover/rec-7f3a -> مرفوضة!
curl -i http://127.0.0.1:3000/recover/rec-7f3a
# HTTP/1.1 404 Not Found

# 2) تأكيد المستخدم عبر POST يستهلك الرمز مرة واحدة ثم يرفض الإعادة:
curl -i -X POST -H "x-recovery-token: rec-7f3a" http://127.0.0.1:3000/recover
# HTTP/1.1 200 OK
curl -i -X POST -H "x-recovery-token: rec-7f3a" http://127.0.0.1:3000/recover
# HTTP/1.1 401 Unauthorized
```

---

## 1. منع خلط غرض الرمز (`Token Purpose Confusion`) عبر `ActionTicket<K>`

**المشكلة في جملة:** تخزين رمز قبول الدعوة ورمز إعادة تعيين `MFA` كسلاسل `String` متشابهة يسمح للمهاجم بتمرير رمز الدعوة إلى مسار إعادة تعيين `MFA` لتعطيل حماية الضحية.

**تشبيه حسي واضح:** الأمر يشبه وضع قسيمة مقهى وقسيمة سحب نقدي في الظرف نفسه دون تمييز؛ أما `ActionTicket<K>` فيطبع نوع العملية في نوع الورقة نفسها فلا تقبل آلة الصرف ورقة المقهى أصلًا. **حدّ التشبيه:** يمنع النظام الخلط داخل الذاكرة وقت الترجمة، لكنه لا يغني عن حفظ حقل `purpose` في قاعدة البيانات.

**صياغة Rust قبل استخدامها — `::<T>` و`size_of::<T>()`:** نستخدم معامل النوع الصريح **`::<T>`** (Turbofish) لتحديد النوع `T` عند استدعاء دالة عامة لا تستنتجه من معاملاتها، وتعيد الدالة المدمجة **`size_of::<T>()`** حجم النوع `T` بالبايتات في الذاكرة (`0` للأنواع الصفرية الحجم مثل `InviteAccept(())`).

**كود قصير:** أولًا نختم أنواع الغرض صفريّة الحجم داخل `mod sealed` بحيث لا يبتكر أحد غرضًا خارجيًا:

```rust
mod kinds {
    mod sealed { pub trait Sealed {} }
    pub trait TicketKind: sealed::Sealed {}
    pub struct InviteAccept(());
    pub struct MfaReset(());
    impl sealed::Sealed for InviteAccept {}
    impl sealed::Sealed for MfaReset {}
    impl TicketKind for InviteAccept {}
    impl TicketKind for MfaReset {}
}
fn accept_kind<K: kinds::TicketKind>() {
    assert_eq!(std::mem::size_of::<K>(), 0);
}
accept_kind::<kinds::InviteAccept>();
accept_kind::<kinds::MfaReset>();
```

**ما يحدث خطوة خطوة:**
1. تقفل `mod kinds` السمة `TicketKind: sealed::Sealed` وتخفي الحقل `()` داخل `InviteAccept(())` و`MfaReset(())` لمنع إنشائهما من الخارج.
2. تقبل `accept_kind::<K: kinds::TicketKind>()` نوعَي الغرض المختومين فقط عبر صيغة `::<T>`.
3. يثبت التوكيد `size_of::<kinds::InviteAccept>() == 0` أن العلامات صفرية الحجم ولا تستهلك أي ذاكرة وقت التشغيل.

ثانيًا، نربط **`ActionTicket<K: TicketKind>`** بسمة غرض مختومة داخل `mod sealed` عبر **`PhantomData<fn() -> K>`** ونُصدر التذكرة من دالة موثَّقة داخل الوحدة فقط:

```rust
mod ticket_auth {
    mod sealed { pub trait Sealed {} }
    pub trait TicketKind: sealed::Sealed {}
    pub struct InviteAccept(());
    impl sealed::Sealed for InviteAccept {}
    impl TicketKind for InviteAccept {}
    pub struct ActionTicket<K: TicketKind>(u64, std::marker::PhantomData<fn() -> K>);
    pub fn account_id<K: TicketKind>(t: &ActionTicket<K>) -> u64 {
        t.0
    }
    pub fn issue_invite(id: u64) -> ActionTicket<InviteAccept> {
        ActionTicket(id, std::marker::PhantomData)
    }
}
assert_eq!(ticket_auth::account_id(&ticket_auth::issue_invite(7)), 7);
```

**ما يحدث خطوة خطوة:**
1. يربط `ActionTicket<K: TicketKind>` معرّف الحساب `u64` بنوع الغرض عبر علامة صفرية الحجم `PhantomData<fn() -> K>` مع إبقاء الحقول خاصة.
2. تمنع السمة المختومة `TicketKind: sealed::Sealed` أي وحدة خارجية من اختراع نوع غرض مزوّر.
3. لا تُصدر التذكرة إلا عبر دالة موثَّقة مثل `issue_invite(7)`، وتُقرأ الهوية بأمان عبر `ticket_auth::account_id(&ticket_auth::issue_invite(7))`.

### خطأ قريب (`Near-Miss`): تمرير تذكرة دعوة إلى مسار إعادة تعيين `MFA`

عندما يطلب مسار إعادة تعيين `MFA` النوع `ActionTicket<MfaReset>` تحديدًا، يوقف المترجم أي محاولة لتمرير `ActionTicket<InviteAccept>` بخطأ **`E0308`**:

```rust
use std::marker::PhantomData;

struct InviteAccept;
struct MfaReset;
struct ActionTicket<K> { _kind: PhantomData<fn() -> K> }

fn redeem_mfa_reset(ticket: ActionTicket<MfaReset>) {
    let _ = ticket;
}

let invite_ticket: ActionTicket<InviteAccept> = ActionTicket { _kind: PhantomData };
// ❌ محاولة استغلال تذكرة قبول الدعوة لتنفيذ إعادة تعيين MFA!
redeem_mfa_reset(invite_ticket); // E0308: expected `ActionTicket<MfaReset>`
```

**لماذا يفشل؟** لأن `ActionTicket<InviteAccept>` و`ActionTicket<MfaReset>` نوعان مختلفان وقت الترجمة، فيستحيل خلط أغراض الرموز داخل الشيفرة.

---

## 2. إبطال التذكرة النشطة السابقة عند إعادة الإصدار (`Supersede`)

**المشكلة في جملة:** إذا بقيت التذكرة الأولى صالحة بعد إصدار تذكرة استرداد ثانية للحساب نفسه، تتراكم روابط فعّالة في البريد وتتسع نافذة السرقة.

**تشبيه حسي واضح:** الأمر يشبه إصدار بطاقة بنكية بديلة: فور طباعة البطاقة الجديدة تُلغى القديمة تلقائيًا حتى لا تتراكم بطاقات نشطة. **حدّ التشبيه:** نحتفظ بسجل للرموز المستهلَكة (`consumed`) حتى لا يُعاد إصدار التذكرة القديمة نفسها لاحقًا.

**كود قصير:** ترفض `mint_ticket` أي `nonce` (قيمة عشوائية فريدة لمرة واحدة) فارغ أو مستهلَك سابقًا وتنقل التذكرة النشطة السابقة إلى `consumed`:

```rust
use std::collections::{HashMap, HashSet};
fn mint_ticket(live: &mut HashMap<u64, String>, consumed: &mut HashSet<String>,
    uid: u64, nonce: &str) -> Result<String, &'static str> {
    let id = format!("mfa:{uid}:{}", nonce.trim());
    if nonce.trim().is_empty() { Err("empty nonce") }
    else if consumed.contains(&id) || live.get(&uid) == Some(&id) { Err("replayed") }
    else {
        consumed.extend(live.insert(uid, id.clone()));
        Ok(id)
    }
}
let mut live = HashMap::new();
let mut consumed = HashSet::new();
let old = mint_ticket(&mut live, &mut consumed, 7, "mfa-1").unwrap();
assert!(mint_ticket(&mut live, &mut consumed, 7, "mfa-2").is_ok() && consumed.contains(&old));
```

**ما يحدث خطوة خطوة:**
1. ترفض `mint_ticket` أي `nonce` فارغ بعد `trim()` ثم تبني المعرّف `id = format!("mfa:{uid}:{clean}")`.
2. تفحص `consumed.contains(&id) || live.get(&uid) == Some(&id)` لمنع إعادة إصدار تذكرة مستهلَكة أو نشطة حاليًا (`Err("replayed")`).
3. تستبدل `live.insert(uid, id.clone())` التذكرة السابقة `old` وتنقلها فورًا إلى `consumed` لإبطالها نهائيًا (`Supersede`).

---

## 3. مثال عملي: استهلاك تذكرة `MfaReset` ورفع `epoch` لإبطال كل الجلسات القديمة

**المشكلة في جملة:** إذا غيّر الضحية كلمة مروره أو أعاد تعيين `MFA` بعد اختراق وبقيت جلسات المهاجم القديمة صالحة، يظل المهاجم داخل الحساب.

**تشبيه حسي واضح:** رفع `epoch` يشبه تغيير قفل الباب الرئيسي بعد فقدان مفتاح: كل نسخة قديمة تتوقف عن الفتح في اللحظة نفسها دون تعقّب مكانها. **حدّ التشبيه:** مع رموز الويب `JWT` عديمة الحالة، يجب فحص `epoch` في ذاكرة تخزين مؤقت مركزية سريعة وإلا بقيت الرموز صالحة حتى انتهاء `exp`.

**كود قصير:** عند استهلاك التذكرة الحية، ننقلها إلى `consumed` ثم نرفع `epoch` عبر **`saturating_add(1)`** لتسقط كل الجلسات القديمة فورًا:

```rust
use std::collections::{HashMap, HashSet};
fn redeem_mfa(live: &mut HashMap<u64, String>, consumed: &mut HashSet<String>,
    epoch: &mut HashMap<u64, u64>, uid: u64, id: String) -> Result<u64, &'static str> {
    if live.get(&uid) != Some(&id) { Err("revoked") }
    else if !consumed.insert(id) { Err("already redeemed") }
    else {
        live.remove(&uid);
        Ok(*epoch.entry(uid).and_modify(|v| *v = v.saturating_add(1)).or_insert(2))
    }
}
let mut live = HashMap::from([(7, "t2".into())]);
let mut consumed = HashSet::new();
let mut epoch = HashMap::new();
assert_eq!(redeem_mfa(&mut live, &mut consumed, &mut epoch, 7, "t1".into()), Err("revoked"));
assert_eq!(redeem_mfa(&mut live, &mut consumed, &mut epoch, 7, "t2".into()), Ok(2));
```

**ما يحدث خطوة خطوة:**
1. تتحقق `redeem_mfa` أولًا أن `live.get(&uid) == Some(&id)` فترفض التذكرة الملغاة `"t1"` بـ `Err("revoked")`.
2. تزيل التذكرة الحية `"t2"` من `live` وتضيفها إلى `consumed` فتمنع أي استهلاك ثانٍ (`Err("already redeemed")`).
3. ترفع `epoch` للحساب `7` عبر `saturating_add(1)` (أو تبدأ من `2`) فتُسقط جميع الجلسات القديمة فورًا دون فيضان حسابي.

---

## 4. ثغرات استرداد الحساب: تسميم `Host` و`CVE-2026-55075`

**المشكلة في جملة:** بناء رابط الاسترداد من ترويسة `Host` أو قبول `email_verified` المفقود أو غير المنطقي (`CVE-2026-55075`) عند ربط حسابات بروتوكول الهوية المفتوحة (`OIDC`) بالبريد يسمح بسرقة رابط الاسترداد أو الاستيلاء الفوري على الحساب.

**تشبيه حسي واضح:** بناء رابط الاسترداد من ترويسة `Host` يشبه ساعي بريد يكتب عنوان المرسل الذي يمليه عليه شخص غريب على المغلف، فيذهب المفتاح البديل إلى بيت المحتال! **حدّ التشبيه:** نولّد الرمز بـ **مولّد أرقام عشوائية آمن تشفيريًا (`256-bit CSPRNG`)**، نخزّن تجزئة `SHA-256` فقط بمهلة `10–15` دقيقة، ونربط الهويات بثنائية `(iss, sub)` لا بالبريد.

**كود قصير:** بناء رابط الاسترداد حصرًا من أصل ثابت (`CANONICAL_PUBLIC_ORIGIN`) مع تجاهل ترويسة `Host`:

```rust
const CANONICAL_PUBLIC_ORIGIN: &str = "https://auth.example.com";

fn build_recovery_url(selector: &str) -> Result<String, &'static str> {
    let valid = !selector.is_empty() && selector.bytes().all(|b| b.is_ascii_alphanumeric());
    valid.then(|| format!("{CANONICAL_PUBLIC_ORIGIN}/recover?s={selector}")).ok_or("bad selector")
}

assert_eq!(build_recovery_url("rec7f3a").unwrap(), "https://auth.example.com/recover?s=rec7f3a");
assert!(build_recovery_url("rec/../../evil").is_err());
```

**ما يحدث خطوة خطوة:**
1. تفحص `build_recovery_url` أن `selector` غير فارغ وجميع بايتاته `is_ascii_alphanumeric()` فترفض `"rec/../../evil"` بـ `Err("bad selector")`.
2. تبني الرابط من الثابت `CANONICAL_PUBLIC_ORIGIN` وحده دون قراءة ترويسة `Host` أو `X-Forwarded-Host` القابلة للتسميم.
3. للدعوات (`Invite Hijacking`)، اربط الدعوة بـ `CanonicalSubjectId` و`tenant_id` داخل معاملة مقفلة (`SELECT ... FOR UPDATE`).

---

## 5. نمط `Selector + Hashed Validator` لرموز «تذكّرني» (`Remember-Me`)

**المشكلة في جملة:** تخزين رمز «تذكّرني» كنص خام في قاعدة البيانات والبحث عنه مباشرةً في SQL يعرّضه لقناة توقيت وللسرقة الكاملة عند تسرّب نسخة احتياطية.

**تشبيه حسي واضح:** الأمر يشبه بطاقة استلام المعطف: رقم العلّاقة (`selector`) يحدّد المكان بسرعة، والرمز السري خلف البطاقة (`validator`) يُثبت الملكية؛ فإذا تطابق الرقم وفشل الرمز السري نعلم فورًا أن البطاقة سُرقت ونُبطل جميع بطاقات المالك (`Theft Detection`). **حدّ التشبيه:** نقيّد محارف الجزأين بقائمة سماح `RFC 6265 §4.1.1` (`cookie-octet`) دون `:` لمنع حقن ملف تعريف الارتباط.

**كود قصير:** تحليل ملف تعريف الارتباط `selector:validator` بقائمة سماح `cookie-octet` الصارمة:

```rust
fn ok_part(part: &str) -> bool {
    !part.is_empty() && part.bytes().all(|b| {
        matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E)
    })
}
fn parse_remember_cookie(raw: &str) -> Option<(&str, &str)> {
    let (selector, validator) = raw.split_once(':')?;
    (ok_part(selector) && ok_part(validator)).then_some((selector, validator))
}
assert_eq!(parse_remember_cookie("sel1:val9"), Some(("sel1", "val9")));
assert_eq!(parse_remember_cookie("sel 1:val9"), None);
assert_eq!(parse_remember_cookie("sel1:val;9"), None);
```

**ما يحدث خطوة خطوة:**
1. تقسّم `parse_remember_cookie` النص الخام عند أول `:` عبر `raw.split_once(':')?` إلى `(selector, validator)`.
2. تتحقق `ok_part` من أن كل جزء غير فارغ وبايتاته ضمن قائمة سماح `cookie-octet` (`RFC 6265 §4.1.1`) دون `:` أو `;` أو مسافات.
3. تمرّ `"sel1:val9"` وحدها وتُرفَض `"sel 1:val9"` و`"sel1:val;9"` بـ `None` قبل لمس المخزن.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار الأمن عند ترك مسار استرداد ضعيف؟** لأن المصادقة تتبع قاعدة **الحلقة الأضعف**: أقوى `Passkeys` لا تحمي الحساب إذا سمح رابط الاسترداد بـ `Host Header Poisoning` أو استُهلك على `GET` أو لم يُبطل الجلسات القديمة.
- **أين تتوقف ضمانات `Typestate` في Rust؟** تمنع `ActionTicket<K>` خلط الأغراض داخل الذاكرة، لكنها لا تمنع تسريب الرمز إذا أُرسل في معامل استعلام `GET ?token=...` وسُجّل في سجلات الوكيل العكسي (`Access Logs`).

## خطأ شائع

> **الخطأ:** تخزين رمز `Remember-Me` أو `API Key` كنص خام في قاعدة البيانات والبحث عنه بالمساواة النصية في SQL، أو ربط حسابات `OIDC` بالبريد الإلكتروني مع قبول `email_verified` الغائب أو غير المنطقي.
> **التصحيح:** استخدم نمط **`Selector + Hashed Validator`** مع مقارنة ثابتة الزمن وكشف السرقة لـ `Remember-Me`، وخزّن مفاتيح API ببصمة `HMAC-SHA256(pepper, PAE(...))` (حيث **`PAE`** هو تأطير ما قبل المصادقة الذي يسبق كل حقل بطوله)، واربط الهويات بثنائية `(iss, sub)`.

## توقّع النتيجة

قبل قراءة المثال، تذكّر أن معامل **مدة الحياة `'a`** في `enum JsonVal<'a>` يخبر المترجم أن أي مرجع نصي `&'a str` داخل القيمة لا يعيش أطول من النص الأصلي المستعار. ماذا يطبع البرنامج التالي عند غياب ادعاء `email_verified` (`None`) أو وروده بقيمة غير منطقية (`"false"`) كما في **`CVE-2026-55075`**؟

```rust
enum JsonVal<'a> {
    Bool(bool),
    Str(&'a str),
}
fn allow_buggy(c: Option<&JsonVal<'_>>) -> bool {
    !matches!(c, Some(JsonVal::Bool(false)))
}
fn allow_strict(c: Option<&JsonVal<'_>>) -> bool {
    matches!(c, Some(JsonVal::Bool(true)))
}
let (nb, ok) = (JsonVal::Str("false"), JsonVal::Bool(true));
assert!(matches!(nb, JsonVal::Str("false")));
println!("missing: buggy={} strict={} | non_bool: buggy={} strict={} | ok: strict={}",
    allow_buggy(None), allow_strict(None), allow_buggy(Some(&nb)),
    allow_strict(Some(&nb)), allow_strict(Some(&ok)));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`missing: buggy=true strict=false | non_bool: buggy=true strict=false | ok: strict=true`**؛ لأن الفحص السلبي (`!= false`) يقبل غياب `email_verified` (`None`) وأي قيمة غير منطقية كأنها موثَّقة، ومع ربط الحساب بالبريد الإلكتروني يستولي المهاجم على حساب الضحية فورًا! الفحص الصارم `matches!(c, Some(JsonVal::Bool(true)))` يفشل مغلقًا في كلتا الحالتين.
</details>

## تحدي

ابنِ هيكل `DeviceTokenVault` في Rust يطبّق نمط **`Selector + Hashed Validator`** مع **كشف السرقة (`Theft Detection`)** وتحصين ملف تعريف الارتباط:
1. يتحقق من أن `selector` و`validator` و`next_validator` غير فارغة وضمن قائمة سماح `cookie-octet` وفق `RFC 6265 §4.1.1` باستثناء `:`.
2. يرفض في `register_device` أي مكون فارغ أو مخالف أو `selector` مكرّر، ويخزّن بصمة `validator` لا النص الخام.
3. في `rotate_or_revoke`: يرفض المدخلات غير الصالحة (بما فيها `next_validator` الفارغ `""`)، ويرفض التدوير الذاتي (`ValidatorReused`)، ويدوّر البصمة عند النجاح، وعند فشل `validator` يُبطل جميع جلسات المستخدم ويعيد `TheftDetected(user_id)`.

<details><summary>الحل المقترح</summary>

نبنِ الحل على مرحلتين موجزتين (وتجد التنفيذ الإنتاجي الكامل `RememberMeStore` في الملحق أدناه). أولًا، هيكل `DeviceTokenVault` وبوابة التسجيل `register_device` التي ترفض المحارف غير الصالحة وتكرار `selector` وتجزّئ `validator` عبر دالة التجزئة الموحّدة نفسها:

> **تنبيه تشفيري:** يستخدم `HashMap::hasher()` خوارزمية `SipHash-1-3` غير التشفيرية، و`std::hint::black_box` توضيح تعليمي بالمكتبة القياسية فقط وليست بديلًا عن التجزئة أو المقارنة التشفيرية؛ في الإنتاج استخدم **`SHA-256`** أو رمز مصادقة الرسالة المعتمد على التجزئة (**`HMAC`**) مع **`subtle::ConstantTimeEq`** كما في `RememberMeStore` بالملحق أدناه.

```rust
use std::{collections::HashMap, hash::BuildHasher};
fn ok_part(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| matches!(b, 0x21..=0x7E if !b"\",:;\\".contains(&b)))
}
struct DeviceTokenVault(HashMap<String, (u64, u64)>);
impl DeviceTokenVault {
    fn register_device(&mut self, uid: u64, sel: &str, val: &str) -> bool {
        let ok = ok_part(sel) && ok_part(val) && !self.0.contains_key(sel);
        let h = self.0.hasher().hash_one(val);
        ok && self.0.insert(sel.into(), (uid, h)).is_none()
    }
}
let mut v = DeviceTokenVault(HashMap::new());
assert!(v.register_device(42, "s1", "v1") && !v.register_device(42, "s1", "v2"));
```

**ما يحدث خطوة خطوة:**
1. تفحص `ok_part` أن كلًّا من `sel` و`val` غير فارغ وضمن بايتات `cookie-octet` المسموحة (`0x21..=0x7E` باستثناء `"`, `,`, `:`, `;`, `\`).
2. ترفض `register_device` تكرار `sel` وتخزّن بصمة `val` عبر `hash_one` مع معرّف المستخدم `uid` لا النص الخام.

ثانيًا، نضيف إلى `DeviceTokenVault` دالة `rotate_or_revoke` التي تعيد `ValidatorReused` عند التدوير الذاتي وتُبطل جميع جلسات المستخدم مع `TheftDetected(u)` عند اختلاف بصمة المدقّق (مع التنبيه أن `str::len` و`std::hint::black_box` هنا للتوضيح التعليمي فقط وليستا بديلًا عن **`SHA-256`** مع **`subtle::ConstantTimeEq`** في الإنتاج):

```rust,lib
#[derive(Debug, PartialEq, Eq)]
pub enum E {
    Bad,
    ValidatorReused,
    TheftDetected(u64),
}
pub struct DeviceTokenVault {
    entries: std::collections::HashMap<&'static str, (u64, usize)>,
}
impl DeviceTokenVault {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
```

**ما يحدث خطوة خطوة:**
1. يميّز التعداد `E` بين ثلاثة إخفاقات: `Bad` للمدخل غير الصالح، و`ValidatorReused` عند التدوير الذاتي، و`TheftDetected(u64)` عند اختلاف بصمة المدقّق.
2. يحفظ `DeviceTokenVault` السجلات في حقل `entries` الخاص وتتحقق `is_empty` من إفراغ الخزنة بعد كشف السرقة.

الآن ننفّذ `rotate_or_revoke` بخطوات شرطية صريحة: إذا اختلفت بصمة المدقّق تمسح الدالة جميع أجهزة المستخدم `u` عبر `retain` وتعيد `Err("theft")`، وإذا تطابقت مع المدقّق الجديد ترفض التدوير الذاتي:

```rust,lib
pub fn rotate_or_revoke(db: &mut std::collections::HashMap<&str, (u64, usize)>,
    p: [&str; 3], digest: fn(&str) -> usize) -> Result<u64, &'static str> {
    let ok_part = |s: &str| s.bytes().all(|b| matches!(b, 0x21..=0x7E if !b"\",:;\\".contains(&b)));
    let &(u, s) = db.get(p[0]).filter(|_| p.iter().all(|&x| !x.is_empty() && ok_part(x)))
        .ok_or("bad")?;
    if std::hint::black_box(s ^ digest(p[1])) != 0 {
        db.retain(|_, (i, _)| *i != u);
        Err("theft")
    } else if std::hint::black_box(s ^ digest(p[2])) == 0 {
        Err("reused")
    } else {
        db.get_mut(p[0]).map(|e| e.1 = digest(p[2])).map(|_| u).ok_or("bad")
    }
}
```

**ما يحدث خطوة خطوة:**
1. ترفض `rotate_or_revoke` أي مدخل فارغ أو خارج `cookie-octet` عبر `ok_part`، وعند اختلاف بصمة المدقّق الحالي تمسح جميع أجهزة المستخدم `u` عبر `retain` وتعيد `Err("theft")`.
2. ترفض التدوير الذاتي بـ `Err("reused")` وتحدّث البصمة عند النجاح ثم تعيد معرّف المستخدم `u`.

وللمقارنة مع دالة التدوير الحرّة `rot` المعتمدة على `hash_one` مباشرةً على خريطة الجلسات (مع التذكير بأن `SipHash-1-3` و`std::hint::black_box` للتوضيح التعليمي فقط وليستا بديلًا عن **`SHA-256`** و **`subtle::ConstantTimeEq`**):

```rust,lib
use std::{collections::HashMap, hash::BuildHasher};
fn is_cookie_part(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| matches!(b, 0x21..=0x7E if !b"\",:;\\".contains(&b)))
}
pub fn rot(db: &mut HashMap<&str, (u64, u64)>, p: [&str; 3]) -> Result<u64, &'static str> {
    let &(uid, stored) = db.get(p[0]).filter(|_| p.iter().all(|s| is_cookie_part(s))).ok_or("bad")?;
    let (ch, nh) = (db.hasher().hash_one(p[1]), db.hasher().hash_one(p[2]));
    if std::hint::black_box(stored ^ ch) != 0 {
        db.retain(|_, (id, _)| *id != uid);
        Err("theft")
    } else if std::hint::black_box(stored ^ nh) == 0 {
        Err("dup")
    } else { db.get_mut(p[0]).map(|e| e.1 = nh).map(|_| uid).ok_or("bad") }
}
```

**ما يحدث خطوة خطوة:**
1. تتحقق `is_cookie_part` من صلاحية عناصر `p` الثلاثة (`[sel, cur, next]`) قبل البحث في `db`، ثم تحسب `rot` بصمتي `ch` و`nh` عبر `hash_one`.
2. تمسح جميع جلسات `uid` وتعيد `Err("theft")` عند اختلاف البصمة، وترفض التدوير الذاتي بـ `Err("dup")`.

</details>

---

## ملحق: التحصين المتقدّم للهوية المؤسسية و`M2M` (Enterprise Hardening Appendix)

بعد إتقان استرداد الحساب وفصل الأغراض أعلاه، يجمع هذا الملحق البنية الموحدة لـ `DeviceTokenVault` وضوابط الهوية المؤسسية واتصالات خدمة-لخدمة (`M2M`) في الإنتاج:

### 1. البنية الموحدة الكاملة لمخزن «تذكّرني» (`RememberMeStore`)

أولًا، تتحقق الدالة `ok_part` من قائمة سماح `cookie-octet` (`RFC 6265` باستثناء `:`)، ثم ترفض `register` أي مُحدِّد مكرّر قبل تخزين بصمة المدقّق (مع التنبيه أن `RandomState` هنا للتوضيح التعليمي فقط ويُستبدل بـ `SHA-256` في المخزن الإنتاجي أدناه):

```rust
use std::{collections::{HashMap, hash_map::RandomState}, hash::BuildHasher};
fn ok_part(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| matches!(b, 0x21..=0x7E if !b"\",:;\\".contains(&b)))
}
let h = RandomState::new();
let mut db = HashMap::<String, (u64, u64)>::new();
let mut register = |sel: &str, uid: u64, val: &str| -> Result<(), &'static str> {
    if !ok_part(sel) || !ok_part(val) { Err("malformed") }
    else if db.contains_key(sel) { Err("duplicate") }
    else {
        db.insert(sel.into(), (uid, h.hash_one(val)));
        Ok(())
    }
};
assert!(register("a b", 42, "v1") == Err("malformed") && register("s1", 42, "v1").is_ok());
```

**ما يحدث خطوة خطوة:**
1. ترفض `register` عبر `ok_part` المسافات والأحرف الخارجة عن `cookie-octet` مثل `"a b"` بخطأ `"malformed"` قبل أي إدراج.
2. تتحقق `db.contains_key(sel)` من عدم وجود المحدِّد مسبقًا فترفض إعادة تسجيل `"s1"` بخطأ `"duplicate"`، ولا تخزّن في `db` سوى ثنائية `(uid, h.hash_one(val))` بدل المدقّق الخام.

ثانيًا، نفوّض الإصدار والتدوير وكشف السرقة إلى [`RememberMeStore`](../examples/level-06-web-security/src/modern_auth/remember_me.rs) الذي يخزّن `SHA-256(validator)` داخل `CtDigest32` ويقارن بزمن ثابت عبر `subtle::ConstantTimeEq` ويرفض التدوير الذاتي (`ValidatorReused`) ويمسح جميع جلسات المستخدم عند السرقة (`TheftDetected`):

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::modern_auth::{RememberMeError, RememberMeStore};
#[test]
fn remember_me_rotates_and_revokes_on_theft() {
    use RememberMeError as E;
    let mut s = RememberMeStore::try_new().unwrap();
    let c1 = s.issue(42, "sel1", "v1").unwrap();
    assert_eq!(s.issue(42, "sel1", "v2").unwrap_err(), E::DuplicateSelector);
    assert_eq!(s.issue(42, "a b", "v1").unwrap_err(), E::MalformedCookie);
    let (uid, c2) = s.verify_and_rotate(c1.as_str(), "v2").unwrap();
    assert_eq!(uid, 42);
    assert_eq!(s.verify_and_rotate(c2.as_str(), "v2").unwrap_err(), E::ValidatorReused);
    assert!(matches!(s.verify_and_rotate(c1.as_str(), "v3"), Err(E::TheftDetected { .. })));
    assert_eq!(s.verify_and_rotate(c2.as_str(), "v4").unwrap_err(), E::UnknownSelector);
}
```

**ما يحدث خطوة خطوة:**
1. ترفض `RememberMeStore::issue` تكرار `selector` (`DuplicateSelector`) وأحرف `cookie-octet` المخالفة مثل `"a b"` (`MalformedCookie`) وتخزّن بصمة `SHA-256` فقط لا النص الخام.
2. تتحقق `verify_and_rotate` بزمن ثابت عبر `subtle::ConstantTimeEq`، وترفض إعادة استخدام المدقّق (`ValidatorReused`)، وعند إعادة تقديم `c1` القديم تكتشف السرقة (`TheftDetected`) وتبطل حتى `c2` فورًا؛ وراجع التنفيذ المرجعي الكامل في [`examples/level-06-web-security/src/modern_auth/remember_me.rs`](../examples/level-06-web-security/src/modern_auth/remember_me.rs) عبر `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security remember_me`.

### 2. مفاتيح `API Keys` والرموز المقترنة بالمُرسِل (أمان طبقة النقل المتبادل `mTLS`/`TLS` وإثبات الحيازة `DPoP`)

- **مفاتيح `API Keys`:** اعتمد بادئة ثلاثية (`sk_live_<key_id>_<secret>`) بإنتروبيا `256-bit`، وخزّن **`HMAC-SHA256(pepper, PAE(...))`** داخل `Zeroizing<Vec<u8>>` مع تحقق **`MAC-First`** قبل فحص `revoked` أو `expires_at` (راجع [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)).
- **`mTLS` (`RFC 8705`) و`DPoP` (`RFC 9449`):** اربط رموز `M2M` ببصمة شهادة العميل (`cnf.x5t#S256`) أو بإثبات حيازة مفتاح خاص (`cnf.jkt`) فلا ينفع الرمز المسروق من جهاز آخر (راجع [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)).

### 3. خلط مزوّدي التفويض `OAuth` (`RFC 9207`) وآلية «تذكّرني» (`Remember-Me`)

- **`OAuth Mix-Up` وتزوير طلبات الدخول عبر المواقع (`Login CSRF`):** اربط `state` الفريد بـ `session_id` وبمُصدِر موثَّق (`HttpsIssuer` في `authority-primitives`)، واستهلك `state` ذرّيًا حتى عند الفشل، وقارن `session_id` بزمن ثابت وطابق `iss` حرفيًا (`RFC 9207`).
- **`Remember-Me` (`Selector + Hashed Validator`):** ابحث بـ `selector` (`128-bit`) وقارن `SHA-256(validator)` (`256-bit`) بزمن ثابت ودوّره فورًا؛ وإذا طابق `selector` وفشل `validator` فأبطل كل جلسات المستخدم.

### 4. إدارة الهويات عبر النطاقات (`SCIM 2.0`) وانتحال المدير (`RFC 8693`) وأدلّة `Kerberos`/`LDAP`/`NTLM`

- **`SCIM 2.0`:** عالج `PATCH /Users/{id} {active: false}` بإبطال فوري للجلسات ومفاتيح API، واعزل كل رمز `SCIM` بـ `tenant_id` ومنعه من منح `Super-Admin`.
- **انتحال المدير (`Admin Impersonation`):** سجّل تدقيقًا ثنائي الفاعل `(actor_admin_id, subject_user_id, ticket_id, reason)` (`RFC 8693`) بعمر `15–30` دقيقة واشتراط `WebAuthn/UV` حديث ومنع تعديل `MFA` أو كلمة مرور الضحية.
- **أدلّة المؤسسة وربط `(iss, sub)`:** عطّل `NTLM` لصالح `Kerberos` (`AES-256` و`gMSA`)، وافرض `LDAPS` (`TLS 1.3`) مع تهريب `RFC 4515`، واربط حسابات `OIDC` بثنائية **`(iss, sub)`** فقط لا بالبريد القابل لإعادة التخصيص.

---

- افصل نطاق رموز الاسترداد بالأنواع (`ActionTicket<K>`) مع إبطال التذكرة السابقة عند إعادة الإصدار، وابنِ الروابط من أصل ثابت (`CANONICAL_PUBLIC_ORIGIN`)، وأبطل كل الجلسات برفع `epoch` عند تغيير كلمة المرور أو `MFA`.
- استخدم تأكيدًا ثنائي الخطوات (`GET` للعرض ثم `POST` للاستهلاك) للروابط السحرية، واشترط `email_verified == Some(true)` الصريح مع الربط بـ `(iss, sub)` ضد `CVE-2026-55075`.
- اربط الهويات المؤسسية بثنائية `(iss, sub)` مع `DPoP`/`mTLS` و`RFC 9207` و`Remember-Me` بقائمة سماح `cookie-octet` وكشف السرقة وتدقيق ثنائي الفاعل لانتحال المدير.

**المصادر:** [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [RFC 6265 — HTTP State Management Mechanism](https://datatracker.ietf.org/doc/html/rfc6265)، [RFC 8693 — OAuth 2.0 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693)، [RFC 8705 — OAuth 2.0 Mutual-TLS](https://datatracker.ietf.org/doc/html/rfc8705)، [RFC 9207 — OAuth 2.0 Authorization Server Issuer Identification](https://datatracker.ietf.org/doc/html/rfc9207)، [RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)، [CWE Top 25](https://cwe.mitre.org/top25/) | **السابق:** [6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) | **التالي:** [6.2 التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)](02-authorization-idor-and-data-exposure.md) | **الدليل:** [دليل المستوى](./README.md)
