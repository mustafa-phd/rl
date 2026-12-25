# 6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)

أقوى طبقة مصادقة (`Passkeys` و`MFA`) تسقط بالكامل إذا تركت بابًا خلفيًا ضعيفًا في **استرداد الحساب (`Account Recovery`)** أو **الروابط السحرية (`Magic Links`)** أو **خلط غرض الرموز (`Token Purpose Confusion`)** أو **هوية آلة-لآلة (`M2M` — Machine-to-Machine)**؛ فالمهاجم يستهدف دائمًا أضعف مسار بديل يصل إلى الجلسة.

**خريطة الدرس:** هجوم استهلاك رابط الاسترداد على `GET` وإغلاقه بخطوتين في `Axum` ← فصل أغراض الرموز بـ `ActionTicket<K>` وقت الترجمة ← إبطال التذكرة السابقة عند إعادة الإصدار (`Supersede`) ← استهلاك `MfaReset` ورفع `epoch` الجلسة ← ثغرات الاسترداد والروابط السحرية (`Host` و`CVE-2026-55075`) ← ملحق التحصين المتقدّم للهوية المؤسسية و`M2M`.

- **الدروس المرتبطة:** يُكمِّل هذا الدرس [الدرس 6.1ب: `WebAuthn` و`Argon2id` ومزالق `MFA`](01b-passkeys-argon2id-and-mfa-hardening.md)، ويتكامل مع [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) و[الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) و[الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
- **الحزمة المرجعية:** راجع `ScopedToken<S>` و`RecoveryService` ([`recovery.rs`](../examples/level-06-web-security/src/modern_auth/recovery.rs)) و`RememberMeStore` ([`remember_me.rs`](../examples/level-06-web-security/src/modern_auth/remember_me.rs)) و`OAuthMixUpGuard` ([`oauth_mixup.rs`](../examples/level-06-web-security/src/modern_auth/oauth_mixup.rs)).
- **المختبر والأسرار:** راجع [`secret-primitives`](../examples/secret-primitives/src/lib.rs)، وطبّق تمارين المختبر في [`scoped_token.rs`](../exercises/ex-06-web-security/src/modern_auth/scoped_token.rs) و[`session_oauth.rs`](../exercises/ex-06-web-security/src/modern_auth/session_oauth.rs).

## 0. الهجوم أولًا: حرق رمز الاسترداد عبر `GET` وإغلاقه بخطوتين في `Axum`

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

بوابات أمن البريد (مثل Microsoft Safe Links) ووكلاء المعاينة يزورون كل رابط في الرسالة بطلب `GET` تلقائيًا، كما تُسجَّل معاملات `GET` في سجلات الوكيل العكسي (`Access Logs`). الخادم المصاب التالي يستهلك رمز الاسترداد مباشرةً عند طلب `GET /recover/{token}`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::{Path, State}, http::StatusCode, routing::get};
use std::{collections::HashSet, sync::{Arc, Mutex}};
type Tokens = Arc<Mutex<HashSet<String>>>;

async fn bad_recover(State(tokens): State<Tokens>, Path(tok): Path<String>) -> StatusCode {
    let ok = tokens.lock().unwrap_or_else(|e| e.into_inner()).remove(&tok);
    // ثغرة: GET يستهلك الرمز ويسرّبه في السجلات!
    if ok { StatusCode::OK } else { StatusCode::UNAUTHORIZED }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let state = Arc::new(Mutex::new(HashSet::from(["rec-7f3a".to_string()])));
    let app = Router::new().route("/recover/{token}", get(bad_recover)).with_state(state);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 2 — الاستغلال / الأعطال الفعلية (`curl`)

بمجرد أن يزور ماسح البريد أو رابط مُسبق التحميل المسار بطلب `GET`، يُستهلك الرمز فورًا بـ `200 OK` ويُسجَّل الرمز الخام في السجلات، فيفقد المستخدم الحقيقي رابط الاسترداد:

```bash
# ماسح البريد يزور الرابط تلقائيًا بطلب GET فيستهلك الرمز ويُتلفه!
curl -i http://127.0.0.1:3000/recover/rec-7f3a
# HTTP/1.1 200 OK
```

### الخطوة 3 — الشرح الجذري والإصلاح المعماري في `Axum`

القاعدة الذهبية في `HTTP` هي أن طلبات **`GET` آمنة ولا تغيّر حالة الخادم أبدًا**. لذلك نقسم الاسترداد إلى خطوتين: `GET /recover` يعرض صفحة التأكيد فقط دون استهلاك أي رمز، و`POST /recover` يقرأ الرمز من ترويسة/جسم الطلب ويستهلكه ذرّيًا لمرة واحدة:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};

async fn confirm() -> &'static str {
    "confirm recovery via POST /recover"
}

async fn redeem(
    State(tokens): State<Arc<Mutex<HashSet<&'static str>>>>,
    headers: HeaderMap,
) -> StatusCode {
    let token = headers.get("x-recovery-token").and_then(|v| v.to_str().ok()).unwrap_or("");
    let ok = tokens.lock().unwrap_or_else(|e| e.into_inner()).remove(token);
    if ok { StatusCode::OK } else { StatusCode::UNAUTHORIZED }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let state = Arc::new(Mutex::new(HashSet::from(["rec-7f3a"])));
    let app = Router::new().route("/recover", get(confirm).post(redeem)).with_state(state);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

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

الآن بعد أن حمينا مسار الاسترداد على مستوى `HTTP`، كيف نمنع مهاجمًا من أخذ رمز دعوة شرعي وتمريره إلى مسار إعادة تعيين `MFA`؟

---

## 1. منع خلط غرض الرمز (`Token Purpose Confusion`) عبر `ActionTicket<K>`

عندما يخزّن الخادم رمز قبول الدعوة ورمز إعادة تعيين `MFA` كسلاسل نصية متشابهة (`String`) في الجدول نفسه، يستطيع المهاجم تمرير رمز الدعوة إلى نقطة نهاية إعادة تعيين `MFA` لتعطيل حماية الضحية.

**التشبيه:** الأمر يشبه وضع قسيمة خصم مقهى وقسيمة سحب نقدي في الظرف نفسه دون تمييز؛ أما `ActionTicket<K>` فيطبع نوع العملية في «لون ونوع الورقة» نفسها فلا تقبل آلة الصرف ورقة المقهى أصلًا. **حدّ التشبيه:** يمنع النظام الخلط داخل الذاكرة وقت الترجمة، لكنه لا يغني عن حفظ حقل `purpose` منفصلًا في قاعدة البيانات.

الخطوة الأولى: نختم أنواع الغرض صفريّة الحجم (`InviteAccept(())` و`MfaReset(())`) داخل `mod sealed` بحيث لا يبتكر أحد غرضًا خارجيًا:

```rust
mod ticket_kinds {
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
}
fn accept_kind<K: ticket_kinds::TicketKind>() {}
accept_kind::<ticket_kinds::InviteAccept>();
accept_kind::<ticket_kinds::MfaReset>();
assert_eq!(
    (size_of::<ticket_kinds::InviteAccept>(), size_of::<ticket_kinds::MfaReset>()),
    (0, 0)
);
```

**تتبّع السطور:** الحجم الصفري (`0` بايت) يثبت أن النوعين لا يستهلكان أي ذاكرة وقت التشغيل، بينما يمنع الحقل الخاص `()` إنشاءهما من خارج الوحدة.

الخطوة الثانية: نربط **`ActionTicket<K>`** بالغرض عبر **`PhantomData<fn() -> K>`** ونُصدر التذكرة من دالة موثَّقة داخل الوحدة:

```rust
mod ticket_auth {
    use std::marker::PhantomData;
    pub struct InviteAccept(());
    pub struct ActionTicket<K> {
        account_id: u64,
        _kind: PhantomData<fn() -> K>,
    }
    impl<K> ActionTicket<K> {
        pub fn account_id(&self) -> u64 {
            self.account_id
        }
    }
    pub fn issue_invite(account_id: u64) -> ActionTicket<InviteAccept> {
        ActionTicket { account_id, _kind: PhantomData }
    }
}
let invite = ticket_auth::issue_invite(7);
println!("sealed ActionTicket issued for account {}", invite.account_id());
// sealed ActionTicket issued for account 7
```

**تتبّع السطور:** لا توجد أي طريقة لبناء `ActionTicket<MfaReset>` من دالة `issue_invite`، وبذلك ينفصل كل غرض عن الآخر على مستوى الأنواع.

### خطأ قريب (`Near-Miss`): تمرير تذكرة دعوة إلى مسار إعادة تعيين `MFA`

عندما يطلب مسار إعادة تعيين `MFA` النوع `ActionTicket<MfaReset>` تحديدًا، يوقف المترجم أي محاولة لتمرير `ActionTicket<InviteAccept>` بخطأ **`E0308`**:

```rust
use std::marker::PhantomData;

struct InviteAccept;
struct MfaReset;
struct ActionTicket<K> {
    _kind: PhantomData<fn() -> K>,
}

fn redeem_mfa_reset(_ticket: ActionTicket<MfaReset>) {}

let invite_ticket: ActionTicket<InviteAccept> = ActionTicket { _kind: PhantomData };
// ❌ محاولة استغلال تذكرة قبول الدعوة لتنفيذ إعادة تعيين MFA!
redeem_mfa_reset(invite_ticket); // E0308: expected `ActionTicket<MfaReset>`
```

**لماذا يفشل؟** لأن `ActionTicket<InviteAccept>` و`ActionTicket<MfaReset>` نوعان مختلفان وقت الترجمة، فيستحيل خلط أغراض الرموز داخل الشيفرة.

---

## 2. إبطال التذكرة النشطة السابقة عند إعادة الإصدار (`Supersede`)

ماذا لو طلب مستخدم رابط استرداد مرتين متتاليتين؟ إذا بقيت التذكرة الأولى صالحة بعد إصدار الثانية، تتراكم روابط فعّالة في صندوق البريد وتتسع نافذة السرقة.

**التشبيه:** الأمر يشبه إصدار بطاقة بنكية بديلة: فور طباعة البطاقة الجديدة تُلغى البطاقة القديمة تلقائيًا حتى لا تتراكم بطاقات نشطة في البريد. **حدّ التشبيه:** نحتفظ بسجل للرموز المستهلَكة (`consumed`) حتى لا يُعاد إصدار التذكرة القديمة نفسها لاحقًا.

لذلك ترفض دالة **`mint_ticket`** أي **`nonce`** (قيمة عشوائية فريدة لمرة واحدة) فارغ أو مستهلَك سابقًا، وتنقل أي تذكرة نشطة سابقة للحساب نفسه إلى مجموعة **`consumed`** فورًا:

```rust
use std::collections::{HashMap, HashSet};
fn mint_ticket(
    live: &mut HashMap<u64, String>,
    consumed: &mut HashSet<String>,
    account_id: u64,
    nonce: &str,
) -> Result<String, &'static str> {
    let clean_nonce = nonce.trim();
    if clean_nonce.is_empty() {
        return Err("empty nonce");
    }
    let ticket_id = format!("mfa:{account_id}:{clean_nonce}");
    if consumed.contains(&ticket_id)
        || live.get(&account_id).is_some_and(|active| active == &ticket_id)
    {
        return Err("replayed or duplicate ticket");
    }
    if let Some(prev) = live.insert(account_id, ticket_id.clone()) {
        consumed.insert(prev);
    }
    Ok(ticket_id)
}
let (mut live, mut consumed) = (HashMap::new(), HashSet::new());
let old_ticket = mint_ticket(&mut live, &mut consumed, 7, "mfa-1").unwrap();
let current_ticket = mint_ticket(&mut live, &mut consumed, 7, "mfa-2").unwrap();
assert!(consumed.contains(&old_ticket) && live.get(&7) == Some(&current_ticket));
```

**تتبّع السطور:** `live.insert(...)` تعيد التذكرة النشطة السابقة للحساب `7` (`old_ticket`) فتُنقل فورًا إلى `consumed` وتُبطَل نهائيًا.

---

## مثال عملي: استهلاك تذكرة `MfaReset` ورفع `epoch` لإبطال كل الجلسات القديمة

إذا غيّر الضحية كلمة مروره أو أعاد تعيين `MFA` بعد اختراق، وبقيت جلسات المهاجم القديمة أو رموز التحديث (`Refresh Tokens`) صالحة، يظل المهاجم داخل الحساب!

**التشبيه:** رفع `epoch` يشبه تغيير قفل الباب الرئيسي بعد فقدان مفتاح: كل نسخة قديمة في يد أي شخص تتوقف عن الفتح في اللحظة نفسها دون الحاجة لتعقّب مكان كل نسخة. **حدّ التشبيه:** إذا كنت تستخدم `JWT` عديم الحالة، يجب فحص `epoch` في كاش مركزي سريع وإلا بقيت الرموز صالحة حتى انتهاء `exp`.

لذلك نحتفظ لكل حساب بعدّاد جيل جلسات (**`epoch`**): عند استهلاك التذكرة الحية للحساب، نزيلها من `live` وننقلها إلى `consumed` ثم نرفع `epoch` عبر **`saturating_add(1)`** لتسقط جميع الجلسات الصادرة على الجيل السابق فورًا:

```rust
use std::collections::{HashMap, HashSet};
fn redeem_mfa(
    live: &mut HashMap<u64, String>,
    consumed: &mut HashSet<String>,
    epoch: &mut HashMap<u64, u64>,
    account_id: u64,
    ticket_id: String,
) -> Result<u64, &'static str> {
    if !live.get(&account_id).is_some_and(|cur| cur == &ticket_id) {
        return Err("revoked or unknown");
    }
    live.remove(&account_id);
    if !consumed.insert(ticket_id) {
        return Err("already redeemed");
    }
    let current_epoch = epoch.entry(account_id).or_insert(1);
    *current_epoch = current_epoch.saturating_add(1);
    Ok(*current_epoch)
}
let mut live = HashMap::from([(7, "mfa:7:t2".into())]);
let (mut consumed, mut epoch) = (HashSet::new(), HashMap::new());
assert_eq!(
    redeem_mfa(&mut live, &mut consumed, &mut epoch, 7, "mfa:7:t1".into()),
    Err("revoked or unknown")
);
assert_eq!(redeem_mfa(&mut live, &mut consumed, &mut epoch, 7, "mfa:7:t2".into()), Ok(2));
println!("session epoch bumped to {}", epoch[&7]);
// session epoch bumped to 2
```

**تتبّع السطور:** تُرفض التذكرة الملغاة `t1`، وتُحرق `t2` داخل `consumed` ثم يرتفع `epoch` من `1` إلى `2` بجمع مشبَع يمنع الفيضان.

---

## 4. ثغرات استرداد الحساب والروابط السحرية والدعوات

إلى جانب فصل الأغراض ورفع `epoch`، تتركّز أخطر ثغرات الاسترداد في أربع نقاط محددة:

- **تسميم ترويسة `Host` (`Host Header Poisoning`):** بناء رابط الاسترداد من ترويسة `Host` أو `X-Forwarded-Host` يسمح للمهاجم بإرسال `Host: attacker.example` فتصل تذكرة الضحية إلى خادمه. **الدفاع:** ابنِ الروابط حصرًا من ثابت إعدادات (`CANONICAL_PUBLIC_ORIGIN`) وتجاهل الترويسة.
- **عمر الرمز وتخزينه:** ولّد الرمز بـ `256-bit CSPRNG`، خزّن تجزئة `SHA-256` فقط لا النص الخام، وقيّده بمهلة قصيرة (`10–15` دقيقة).
- **قبول `email_verified` المفقود أو غير المنطقي مع الربط بالبريد (`CVE-2026-55075`):** تنشأ الثغرة حين يَقبل الخادم ادعاء `email_verified` **الغائب (`None`) أو غير المنطقي** (مثل سلسلة نصية) كبريد موثَّق، ثم **يربط الحساب بالبريد الإلكتروني** تلقائيًا! **الدفاع:** اشترط `email_verified == Some(true)` صراحةً كـ `bool` واربط الحسابات بثنائية `(iss, sub)` لا بالبريد.
- **سباق تبديل البريد واختطاف الدعوات (`Invite Hijacking`):** اربط رمز الدعوة تشفيريًا بـ `CanonicalSubjectId` و`tenant_id` والدور، واشترط إثبات ملكية البريد داخل معاملة مقفلة (`SELECT ... FOR UPDATE`).

---

## 5. نمط `Selector + Hashed Validator` لرموز «تذكّرني» (`Remember-Me`)

تخزين رمز «تذكّرني» كنص خام في قاعدة البيانات والبحث عنه مباشرة في SQL يعرّضك لقناة توقيت وللسرقة الكاملة عند تسرّب نسخة احتياطية. بدل ذلك نقسّم الرمز في الكوكي إلى جزأين (`selector:validator`): `selector` (مُحدِّد عام للبحث السريع في الفهرس) و`validator` (سرّ لا يُخزَّن إلا مجزّأً ويُقارن بزمن ثابت ويُدوَّر عند كل دخول).

**التشبيه:** الأمر يشبه بطاقة استلام المعطف: رقم العلّاقة (`selector`) يحدّد مكان المعطف بسرعة، بينما الرمز السري المطبوع خلف البطاقة (`validator`) يُثبت الملكية؛ فإذا تطابق الرقم وفشل الرمز السري نعلم فورًا أن البطاقة سُرقت ونُبطل جميع بطاقات المالك (`Theft Detection`). **حدّ التشبيه:** يجب تقييد محارف الجزأين بقائمة سماح `RFC 6265 §4.1.1` (`cookie-octet`) دون `:` لمنع حقن الكوكي.

```rust
fn ok_part(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(
            |b| matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E),
        )
}
fn parse_remember_cookie(raw: &str) -> Option<(&str, &str)> {
    let (selector, validator) = raw.split_once(':')?;
    (ok_part(selector) && ok_part(validator)).then_some((selector, validator))
}
assert_eq!(parse_remember_cookie("sel1:val9"), Some(("sel1", "val9")));
assert_eq!(parse_remember_cookie("sel 1:val9"), None);
assert_eq!(parse_remember_cookie("sel1:val;9"), None);
```

**تتبّع السطور:** تقبل `ok_part` بايتات `cookie-octet` الصالحة فقط وترفض المسافات و`;` و`:` وأحرف التحكم قبل تمرير `selector` و`validator` إلى مخزن الجلسات.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار الأمن عند ترك مسار استرداد ضعيف؟** لأن المصادقة تتبع قاعدة **الحلقة الأضعف**: أقوى `Passkeys` لا تحمي الحساب إذا سمح رابط الاسترداد بـ `Host Header Poisoning` أو استُهلك على `GET` أو لم يُبطل الجلسات القديمة.
- **أين تتوقف ضمانات `Typestate` في Rust؟** تمنع `ActionTicket<K>` خلط الأغراض داخل الذاكرة، لكنها لا تمنع تسريب الرمز إذا أُرسل في معامل استعلام `GET ?token=...` وسُجّل في سجلات الوكيل العكسي (`Access Logs`).

## خطأ شائع

> **الخطأ:** تخزين رمز `Remember-Me` أو `API Key` كنص خام في قاعدة البيانات والبحث عنه بالمساواة النصية في SQL، أو ربط حسابات `OIDC` بالبريد الإلكتروني مع قبول `email_verified` الغائب أو غير المنطقي.
> **التصحيح:** استخدم نمط **`Selector + Hashed Validator`** مع مقارنة ثابتة الزمن وكشف السرقة لـ `Remember-Me`، وخزّن مفاتيح API ببصمة `HMAC-SHA256(pepper, PAE(...))`، واربط الهويات بثنائية `(iss, sub)`.

## توقّع النتيجة

قبل قراءة المثال، تذكّر أن معامل **مدة الحياة `'a`** في `enum JsonVal<'a>` يخبر المترجم أن أي مرجع نصي `&'a str` داخل القيمة لا يعيش أطول من النص الأصلي المستعار. ماذا يطبع البرنامج التالي عند غياب ادعاء `email_verified` (`None`) أو وروده بقيمة غير منطقية (`"false"`) كما في **`CVE-2026-55075`**؟

```rust
enum JsonVal<'a> {
    Bool(bool),
    Str(&'a str),
}
fn allow_link_buggy(claim: Option<&JsonVal<'_>>) -> bool {
    !matches!(claim, Some(JsonVal::Bool(false)))
}
fn allow_link_strict(claim: Option<&JsonVal<'_>>) -> bool {
    matches!(claim, Some(JsonVal::Bool(true)))
}
let missing: Option<JsonVal<'_>> = None;
let non_bool = Some(JsonVal::Str("false"));
let verified = Some(JsonVal::Bool(true));
assert!(matches!(non_bool, Some(JsonVal::Str("false"))));
println!(
    "missing: buggy={} strict={} | non_bool: buggy={} strict={} | ok: strict={}",
    allow_link_buggy(missing.as_ref()),
    allow_link_strict(missing.as_ref()),
    allow_link_buggy(non_bool.as_ref()),
    allow_link_strict(non_bool.as_ref()),
    allow_link_strict(verified.as_ref())
);
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`missing: buggy=true strict=false | non_bool: buggy=true strict=false | ok: strict=true`**؛ لأن الفحص السلبي (`!= false`) يقبل غياب `email_verified` (`None`) وأي قيمة غير منطقية كأنها موثَّقة، ومع ربط الحساب بالبريد الإلكتروني يستولي المهاجم على حساب الضحية فورًا! الفحص الصارم `matches!(claim, Some(JsonVal::Bool(true)))` يفشل مغلقًا في كلتا الحالتين.
</details>

## تحدي

ابنِ هيكل `DeviceTokenVault` في Rust يطبّق نمط **`Selector + Hashed Validator`** مع **كشف السرقة (`Theft Detection`)** وتحصين الكوكي:
1. يتحقق من أن `selector` و`validator` و`next_validator` غير فارغة وضمن قائمة سماح `cookie-octet` وفق `RFC 6265 §4.1.1` باستثناء `:` (`0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E` — فيرفض المسافة، `"`، `,`، `:`، `;`، `\`، أحرف التحكم، وغير ASCII).
2. يرفض في `register_device` أي مكون فارغ أو مخالف أو `selector` مكرّر، ويخزّن بصمة `validator` لا النص الخام.
3. في `rotate_or_revoke`: يتحقق أولًا من صلاحية `selector` و`validator` و`next_validator` عبر `ok_part` (بما يشمل رفض `next_validator` الفارغ `""`)، ويرفض التدوير الذاتي (`ValidatorReused`) إذا طابق `next_validator` البصمة الحالية، ويدوّر البصمة عند النجاح، وعند فشل `validator` مع وجود `selector` يُبطل **جميع** جلسات المستخدم ويُعيد `TheftDetected(user_id)`.

<details><summary>الحل المقترح</summary>

```rust
use std::collections::{HashMap, hash_map::RandomState};
use std::hash::{BuildHasher, Hasher};
fn ok_part(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E)
        })
}
#[derive(Debug, PartialEq, Eq)]
enum RotateResult { Authenticated(u64), ValidatorReused, TheftDetected(u64), Invalid }
fn hash_val(rs: &RandomState, v: &str) -> u64 {
    let mut h = rs.build_hasher();
    h.write(v.as_bytes());
    h.finish()
}
fn rotate_or_revoke(
    rs: &RandomState,
    entries: &mut HashMap<String, (u64, u64)>,
    sel: &str,
    val: &str,
    next: &str,
) -> RotateResult {
    if !ok_part(sel) || !ok_part(val) || !ok_part(next) {
        return RotateResult::Invalid;
    }
    let Some(&(uid, stored)) = entries.get(sel) else {
        return RotateResult::Invalid;
    };
    if std::hint::black_box(stored ^ hash_val(rs, val)) != 0 {
        entries.retain(|_, (u, _)| *u != uid);
        return RotateResult::TheftDetected(uid);
    }
    let next_hash = hash_val(rs, next);
    if std::hint::black_box(stored ^ next_hash) == 0 {
        return RotateResult::ValidatorReused;
    }
    entries.insert(sel.into(), (uid, next_hash));
    RotateResult::Authenticated(uid)
}
let rs = RandomState::new();
let mut entries = HashMap::from([("s1".into(), (42, hash_val(&rs, "v1")))]);
assert_eq!(rotate_or_revoke(&rs, &mut entries, "s1", "v1", "v1"), RotateResult::ValidatorReused);
assert_eq!(rotate_or_revoke(&rs, &mut entries, "s1", "v1", "v2"), RotateResult::Authenticated(42));
assert_eq!(rotate_or_revoke(&rs, &mut entries, "s1", "v1", "x"), RotateResult::TheftDetected(42));
```

</details>

---

## ملحق: التحصين المتقدّم للهوية المؤسسية و`M2M` (Enterprise Hardening Appendix)

بعد إتقان استرداد الحساب وفصل الأغراض أعلاه، يجمع هذا الملحق ضوابط الهوية المؤسسية واتصالات خدمة-لخدمة (`M2M`) في الإنتاج:

### 1. مفاتيح `API Keys` والرموز المقترنة بالمُرسِل (`mTLS` و`DPoP`)

- **مفاتيح `API Keys`:** اعتمد بادئة ثلاثية (`sk_live_<key_id>_<secret>`) بإنتروبيا `256-bit`، وخزّن **`HMAC-SHA256(pepper, PAE(...))`** داخل `Zeroizing<Vec<u8>>` مع تحقق **`MAC-First`** قبل فحص `revoked` أو `expires_at` (راجع [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)).
- **`mTLS` (`RFC 8705`) و`DPoP` (`RFC 9449`):** اربط رموز `M2M` ببصمة شهادة العميل (`cnf.x5t#S256`) أو بإثبات حيازة مفتاح خاص (`cnf.jkt`) فلا ينفع الرمز المسروق من جهاز آخر (راجع [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md)).

### 2. خلط مزوّدي `OAuth` (`RFC 9207`) وآلية «تذكّرني» (`Remember-Me`)

- **`OAuth Mix-Up` و`Login CSRF`:** اربط `state` الفريد بـ `session_id` وبمُصدِر موثَّق (`HttpsIssuer` في `authority-primitives`)، واستهلك `state` ذرّيًا حتى عند الفشل، وقارن `session_id` بزمن ثابت وطابق `iss` حرفيًا (`RFC 9207`).
- **`Remember-Me` (`Selector + Hashed Validator`):** ابحث بـ `selector` (`128-bit`) وقارن `SHA-256(validator)` (`256-bit`) بزمن ثابت ودوّره فورًا؛ وإذا طابق `selector` وفشل `validator` فأبطل كل جلسات المستخدم.

### 3. `SCIM 2.0` وانتحال المدير (`RFC 8693`) وأدلّة `Kerberos`/`LDAP`/`NTLM`

- **`SCIM 2.0`:** عالج `PATCH /Users/{id} {active: false}` بإبطال فوري للجلسات ومفاتيح API، واعزل كل رمز `SCIM` بـ `tenant_id` ومنعه من منح `Super-Admin`.
- **انتحال المدير (`Admin Impersonation`):** سجّل تدقيقًا ثنائي الفاعل `(actor_admin_id, subject_user_id, ticket_id, reason)` (`RFC 8693`) بعمر `15–30` دقيقة واشتراط `WebAuthn/UV` حديث ومنع تعديل `MFA` أو كلمة مرور الضحية.
- **أدلّة المؤسسة وربط `(iss, sub)`:** عطّل `NTLM` لصالح `Kerberos` (`AES-256` و`gMSA`)، وافرض `LDAPS` (`TLS 1.3`) مع تهريب `RFC 4515`، واربط حسابات `OIDC` بثنائية **`(iss, sub)`** فقط لا بالبريد القابل لإعادة التخصيص.

---

- افصل نطاق رموز الاسترداد بالأنواع (`ActionTicket<K>`) مع إبطال التذكرة السابقة عند إعادة الإصدار، وابنِ الروابط من أصل ثابت (`CANONICAL_PUBLIC_ORIGIN`)، وأبطل كل الجلسات برفع `epoch` عند تغيير كلمة المرور أو `MFA`.
- استخدم تأكيدًا ثنائي الخطوات (`GET` للعرض ثم `POST` للاستهلاك) للروابط السحرية، واشترط `email_verified == Some(true)` الصريح مع الربط بـ `(iss, sub)` ضد `CVE-2026-55075`.
- اربط الهويات المؤسسية بثنائية `(iss, sub)` مع `DPoP`/`mTLS` و`RFC 9207` و`Remember-Me` بقائمة سماح `cookie-octet` وكشف السرقة وتدقيق ثنائي الفاعل لانتحال المدير.

**المصادر:** [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [RFC 6265 — HTTP State Management Mechanism](https://datatracker.ietf.org/doc/html/rfc6265)، [RFC 8693 — OAuth 2.0 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693)، [RFC 8705 — OAuth 2.0 Mutual-TLS](https://datatracker.ietf.org/doc/html/rfc8705)، [RFC 9207 — OAuth 2.0 Authorization Server Issuer Identification](https://datatracker.ietf.org/doc/html/rfc9207)، [RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)، [CWE Top 25](https://cwe.mitre.org/top25/) | **السابق:** [6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) | **التالي:** [6.2 التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)](02-authorization-idor-and-data-exposure.md) | **الدليل:** [دليل المستوى](./README.md)
