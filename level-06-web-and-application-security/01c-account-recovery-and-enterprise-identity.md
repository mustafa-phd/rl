# 6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)

أقوى طبقة مصادقة (`Passkeys` و`MFA`) تسقط بالكامل إذا تركت بابًا خلفيًا ضعيفًا في **استرداد الحساب (`Account Recovery`)** أو **الروابط السحرية (`Magic Links`)** أو **خلط غرض الرموز (`Token Purpose Confusion`)** أو **هوية آلة-لآلة (`M2M` — Machine-to-Machine)**؛ فالمهاجم يستهدف دائمًا أضعف مسار بديل يصل إلى الجلسة.

**خريطة الدرس:** خادم `Axum` عامل لتأكيد الاسترداد على خطوتين (`GET` ثم `POST`) ← فصل أغراض الرموز بـ `ActionTicket<K>` وقت الترجمة ← إبطال التذكرة السابقة عند إعادة الإصدار (`Supersede`) ← استهلاك `MfaReset` ورفع `epoch` الجلسة ← ثغرات الاسترداد والروابط السحرية (`Host` و`CVE-2026-55075`) ← ملحق التحصين المتقدّم للهوية المؤسسية و`M2M`.

- **الدروس المرتبطة:** يُكمِّل هذا الدرس [الدرس 6.1ب: `WebAuthn` و`Argon2id` ومزالق `MFA`](01b-passkeys-argon2id-and-mfa-hardening.md)، ويتكامل مع [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) و[الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) و[الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
- **الحزمة المرجعية:** راجع `ScopedToken<S>` و`RecoveryService` ([`recovery.rs`](../examples/level-06-web-security/src/modern_auth/recovery.rs)) و`RememberMeStore` ([`remember_me.rs`](../examples/level-06-web-security/src/modern_auth/remember_me.rs)) و`OAuthMixUpGuard` ([`oauth_mixup.rs`](../examples/level-06-web-security/src/modern_auth/oauth_mixup.rs)).
- **المختبر والأسرار:** راجع [`secret-primitives`](../examples/secret-primitives/src/lib.rs)، وطبّق تمارين المختبر في [`scoped_token.rs`](../exercises/ex-06-web-security/src/modern_auth/scoped_token.rs) و[`session_oauth.rs`](../exercises/ex-06-web-security/src/modern_auth/session_oauth.rs).

## خادمك الأول لاسترداد الحساب بخطوتين في `Axum`

بوابات أمن البريد الإلكتروني (مثل Microsoft Safe Links وProofpoint) تزور الروابط داخل الرسائل تلقائيًا بطلب `GET` لفحصها. إذا استهلك الخادم رمز الاسترداد على `GET`، أحرق الماسح الرابط قبل وصول المستخدم! لذلك يعرض `GET /recover` نموذج تأكيد فقط، بينما يستهلك `POST /recover` الرمز ذرّيًا مرة واحدة:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use std::{collections::HashSet, sync::{Arc, Mutex}};
use axum::{extract::State, http::{HeaderMap, StatusCode}, routing::get, Router};

async fn confirm() -> &'static str { "confirm recovery via POST /recover" }

async fn redeem(State(t): State<Arc<Mutex<HashSet<&'static str>>>>, h: HeaderMap) -> StatusCode {
    let tok = h.get("x-recovery-token").and_then(|v| v.to_str().ok()).unwrap_or("");
    let ok = t.lock().unwrap_or_else(|e| e.into_inner()).remove(tok);
    if ok { StatusCode::OK } else { StatusCode::UNAUTHORIZED }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let st = Arc::new(Mutex::new(HashSet::from(["rec-7f3a"])));
    let app = Router::new().route("/recover", get(confirm).post(redeem)).with_state(st);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

إليك الطلبات والاستجابات الفعلية عند اختبار الخادم عبر `curl`:

```bash
# 1) فحص بوابة البريد بطلب GET (لا يستهلك الرمز أبدًا):
curl -i http://127.0.0.1:3000/recover
# HTTP/1.1 200 OK
# confirm recovery via POST /recover

# 2) تأكيد المستخدم عبر POST (يستهلك الرمز لمرة واحدة ويُبطل الجلسات):
curl -i -X POST -H "x-recovery-token: rec-7f3a" http://127.0.0.1:3000/recover
# HTTP/1.1 200 OK

# 3) محاولة إعادة استخدام الرمز نفسه:
curl -i -X POST -H "x-recovery-token: rec-7f3a" http://127.0.0.1:3000/recover
# HTTP/1.1 401 Unauthorized
```

الآن بعد أن حمينا مسار الاسترداد على مستوى `HTTP`، كيف نمنع مهاجمًا من أخذ رمز دعوة شرعي وتمريره إلى مسار إعادة تعيين `MFA`؟

---

## مثال عملي: منع خلط غرض الرمز (`Token Purpose Confusion`) عبر `ActionTicket<K>`

عندما يخزّن الخادم رمز قبول الدعوة ورمز إعادة تعيين `MFA` كسلاسل نصية متشابهة (`String`) في الجدول نفسه، يستطيع المهاجم تمرير رمز الدعوة إلى نقطة نهاية إعادة تعيين `MFA` لتعطيل حماية الضحية.

لإغلاق هذه الثغرة وقت الترجمة، نعرّف **`ActionTicket<K: TicketKind>`** داخل وحدة مغلقة `mod ticket_auth` بسمة مختومة (`mod sealed`)، ونوعي غرض صفريي الحجم بحقل خاص `()` (`InviteAccept(())` و`MfaReset(())`)، مع **`PhantomData<fn() -> K>`** لربط نوع الغرض بالهيكل دون ملكية:

```rust
mod ticket_auth {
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
        ActionTicket { account_id, _kind: PhantomData }
    }
}

let inv = ticket_auth::issue_invite(7);
assert_eq!(size_of::<ticket_auth::InviteAccept>(), 0);
assert_eq!(size_of::<ticket_auth::MfaReset>(), 0);
println!("sealed ActionTicket issued for account {}", inv.account_id());
// sealed ActionTicket issued for account 7
```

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

لذلك ترفض دالة **`mint_ticket`** أي **`nonce`** (قيمة عشوائية فريدة لمرة واحدة) فارغ أو مستهلَك سابقًا، وتنقل أي تذكرة نشطة سابقة للحساب نفسه إلى مجموعة **`consumed`** فورًا:

```rust
use std::collections::{HashMap, HashSet};

fn mint_ticket(
    live: &mut HashMap<u64, String>,
    consumed: &mut HashSet<String>,
    aid: u64,
    nonce: &str,
) -> Result<String, &'static str> {
    let n = nonce.trim();
    if n.is_empty() {
        return Err("empty nonce");
    }
    let id = format!("mfa:{aid}:{n}");
    if consumed.contains(&id) || live.get(&aid).is_some_and(|a| a == &id) {
        return Err("replayed or duplicate ticket");
    }
    if let Some(prev) = live.insert(aid, id.clone()) {
        consumed.insert(prev);
    }
    Ok(id)
}

let (mut live, mut consumed) = (HashMap::new(), HashSet::new());
let old = mint_ticket(&mut live, &mut consumed, 7, "mfa-1").unwrap();
let cur = mint_ticket(&mut live, &mut consumed, 7, "mfa-2").unwrap();
assert!(consumed.contains(&old) && live.get(&7) == Some(&cur));
println!("superseded {old} with {cur}");
// superseded mfa:7:mfa-1 with mfa:7:mfa-2
```

---

## 3. استهلاك تذكرة `MfaReset` ورفع `epoch` لإبطال كل الجلسات القديمة

إذا غيّر الضحية كلمة مروره أو أعاد تعيين `MFA` بعد اختراق، وبقيت جلسات المهاجم القديمة أو رموز التحديث (`Refresh Tokens`) صالحة، يظل المهاجم داخل الحساب!

لذلك نحتفظ لكل حساب بعدّاد جيل جلسات (**`epoch`**): عند استهلاك التذكرة الحية للحساب، نزيلها من `live` وننقلها إلى `consumed` ثم نرفع `epoch` عبر **`saturating_add(1)`** لتسقط جميع الجلسات الصادرة على الجيل السابق فورًا:

```rust
use std::collections::{HashMap, HashSet};

fn redeem_mfa(
    live: &mut HashMap<u64, String>,
    consumed: &mut HashSet<String>,
    epoch: &mut HashMap<u64, u64>,
    aid: u64,
    ticket_id: String,
) -> Result<u64, &'static str> {
    if !live.get(&aid).is_some_and(|cur| cur == &ticket_id) {
        return Err("revoked or unknown");
    }
    live.remove(&aid);
    if !consumed.insert(ticket_id) {
        return Err("already redeemed");
    }
    let ep = epoch.entry(aid).or_insert(1);
    *ep = ep.saturating_add(1);
    Ok(*ep)
}

let mut live = HashMap::from([(7, "mfa:7:t2".into())]);
let (mut consumed, mut epoch) = (HashSet::new(), HashMap::new());
assert_eq!(
    redeem_mfa(&mut live, &mut consumed, &mut epoch, 7, "mfa:7:t1".into()),
    Err("revoked or unknown"),
);
assert_eq!(redeem_mfa(&mut live, &mut consumed, &mut epoch, 7, "mfa:7:t2".into()), Ok(2));
println!("session epoch bumped to {}", epoch[&7]);
// session epoch bumped to 2
```

---

## 4. ثغرات استرداد الحساب والروابط السحرية والدعوات

إلى جانب فصل الأغراض ورفع `epoch`، تتركّز أخطر ثغرات الاسترداد في أربع نقاط محددة:

- **تسميم ترويسة `Host` (`Host Header Poisoning`):** بناء رابط الاسترداد من ترويسة `Host` أو `X-Forwarded-Host` يسمح للمهاجم بإرسال `Host: attacker.example` فتصل تذكرة الضحية إلى خادمه. **الدفاع:** ابنِ الروابط حصرًا من ثابت إعدادات (`CANONICAL_PUBLIC_ORIGIN`) وتجاهل الترويسة.
- **عمر الرمز وتخزينه:** ولّد الرمز بـ `256-bit CSPRNG`، خزّن تجزئة `SHA-256` فقط لا النص الخام، وقيّده بمهلة قصيرة (`10–15` دقيقة).
- **خطأ تفسير `email_verified` (`CVE-2026-55075`):** إذا وصل الحقل `"false"` كسلسلة نصية إلى محلّل متساهل (`truthy`)، يُقيَّم كـ `true`! في Rust نستخدم تنميطًا صارمًا (`email_verified: bool` في `serde`) يرفض أي سلسلة نصية.
- **سباق تبديل البريد واختطاف الدعوات (`Invite Hijacking`):** اربط رمز الدعوة تشفيريًا بـ `CanonicalSubjectId` و`tenant_id` والدور، واشترط إثبات ملكية البريد داخل معاملة مقفلة (`SELECT ... FOR UPDATE`).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار الأمن عند ترك مسار استرداد ضعيف؟** لأن المصادقة تتبع قاعدة **الحلقة الأضعف**: أقوى `Passkeys` لا تحمي الحساب إذا سمح رابط الاسترداد بـ `Host Header Poisoning` أو استُهلك على `GET` أو لم يُبطل الجلسات القديمة.
- **أين تتوقف ضمانات `Typestate` في Rust؟** تمنع `ActionTicket<K>` خلط الأغراض داخل الذاكرة، لكنها لا تمنع تسريب الرمز إذا أُرسل في معامل استعلام `GET ?token=...` وسُجّل في سجلات الوكيل العكسي (`Access Logs`).

## خطأ شائع

> **الخطأ:** تخزين رمز `Remember-Me` أو `API Key` كنص خام في قاعدة البيانات والبحث عنه بالمساواة النصية في SQL، أو ربط حسابات `OIDC` بالبريد الإلكتروني بدل الثنائية `(iss, sub)`.
> **التصحيح:** استخدم نمط **`Selector + Hashed Validator`** مع مقارنة ثابتة الزمن وكشف السرقة لـ `Remember-Me`، وخزّن مفاتيح API ببصمة `HMAC-SHA256(pepper, PAE(...))`، واربط الهويات بثنائية `(iss, sub)`.

## توقّع النتيجة

ماذا يطبع البرنامج التالي عند تمرير `email_verified` كسلسلة `"false"` (كما في `CVE-2026-55075`) إلى محلّل متساهل (`truthy`) مقابل محلّل صارم يقبل `bool` فقط؟

```rust
enum JsonVal<'a> {
    Bool(bool),
    Str(&'a str),
}

fn is_verified_naive(val: &JsonVal<'_>) -> bool {
    match val {
        JsonVal::Bool(b) => *b,
        JsonVal::Str(s) => !s.is_empty(), // تقييم متساهل: أي سلسلة غير فارغة = true!
    }
}

fn is_verified_strict(val: &JsonVal<'_>) -> bool {
    matches!(val, JsonVal::Bool(true))
}

let str_false = JsonVal::Str("false");
let bool_true = JsonVal::Bool(true);
println!(
    "str_false: naive={} strict={} | bool_true: strict={}",
    is_verified_naive(&str_false),
    is_verified_strict(&str_false),
    is_verified_strict(&bool_true),
);
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`str_false: naive=true strict=false | bool_true: strict=true`**؛ لأن السلسلة `"false"` غير فارغة فتُعامل كـ `true` في التحليل المتساهل، بينما يرفض `matches!(val, JsonVal::Bool(true))` أي تمثيل نصي ويغلق الثغرة جذريًا.
</details>

## تحدي

ابنِ هيكل `DeviceTokenVault` في Rust يطبّق نمط **`Selector + Hashed Validator`** مع **كشف السرقة (`Theft Detection`)** وتحصين الكوكي:
1. يتحقق من أن `selector` و`validator` و`next_validator` غير فارغة وضمن قائمة سماح `cookie-octet` وفق `RFC 6265 §4.1.1` باستثناء `:` (`0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E`).
2. يرفض في `register_device` أي مكون مخالف أو `selector` مكرّر، ويخزّن بصمة `validator` لا النص الخام.
3. في `rotate_or_revoke`: يتحقق أولًا من صلاحية `selector` و`validator` و`next_validator` عبر `ok_part`، ويرفض التدوير الذاتي (`ValidatorReused`) إذا طابق `next_validator` البصمة الحالية، ويدوّر البصمة عند النجاح، وعند فشل `validator` مع وجود `selector` يُبطل **جميع** جلسات المستخدم ويُعيد `TheftDetected(user_id)`.

<details><summary>الحل المقترح</summary>

```rust
use std::collections::{HashMap, hash_map::RandomState};
use std::hash::{BuildHasher, Hasher};

fn ok_part(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| {
        matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E)
    })
}
#[derive(Debug, PartialEq, Eq)]
enum RotateResult { Authenticated(u64), ValidatorReused, TheftDetected(u64), Invalid }
struct DeviceTokenVault { hasher: RandomState, entries: HashMap<String, (u64, u64)> }
impl DeviceTokenVault {
    fn new() -> Self { Self { hasher: RandomState::new(), entries: HashMap::new() } }
    fn digest(&self, v: &str) -> u64 {
        let mut h = self.hasher.build_hasher();
        h.write(v.as_bytes());
        h.finish()
    }
    fn register_device(&mut self, uid: u64, sel: &str, val: &str) -> Result<(), &'static str> {
        if !ok_part(sel) || !ok_part(val) || self.entries.contains_key(sel) { return Err("bad"); }
        self.entries.insert(sel.into(), (uid, self.digest(val)));
        Ok(())
    }
    fn rotate_or_revoke(&mut self, sel: &str, val: &str, next: &str) -> RotateResult {
        if !ok_part(sel) || !ok_part(val) || !ok_part(next) { return RotateResult::Invalid; }
        let Some(&(uid, stored)) = self.entries.get(sel) else { return RotateResult::Invalid };
        if std::hint::black_box(stored ^ self.digest(val)) != 0 {
            self.entries.retain(|_, (u, _)| *u != uid);
            return RotateResult::TheftDetected(uid);
        }
        let nh = self.digest(next);
        if std::hint::black_box(stored ^ nh) == 0 { return RotateResult::ValidatorReused; }
        self.entries.insert(sel.into(), (uid, nh));
        RotateResult::Authenticated(uid)
    }
}
let mut v = DeviceTokenVault::new();
assert!(v.register_device(42, "bad:sel", "v1").is_err());
assert!(v.register_device(42, "s1", "b v").is_err() && v.register_device(42, "s1", "v1").is_ok());
assert_eq!(v.rotate_or_revoke("s1", "v1", "bad;next"), RotateResult::Invalid);
assert_eq!(v.rotate_or_revoke("s1", "v1", "v1"), RotateResult::ValidatorReused);
assert_eq!(v.rotate_or_revoke("s1", "v1", "v2"), RotateResult::Authenticated(42));
assert_eq!(v.rotate_or_revoke("s1", "v1", "evil"), RotateResult::TheftDetected(42));
println!("DeviceTokenVault verified");
// DeviceTokenVault verified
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
- استخدم تأكيدًا ثنائي الخطوات (`GET` للعرض ثم `POST` للاستهلاك) للروابط السحرية، وتنميطًا صارمًا لـ `email_verified: bool` ضد `CVE-2026-55075`.
- اربط الهويات المؤسسية بثنائية `(iss, sub)` مع `DPoP`/`mTLS` و`RFC 9207` و`Remember-Me` بقائمة سماح `cookie-octet` وكشف السرقة وتدقيق ثنائي الفاعل لانتحال المدير.

**المصادر:** [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [RFC 6265 — HTTP State Management Mechanism](https://datatracker.ietf.org/doc/html/rfc6265)، [RFC 8693 — OAuth 2.0 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693)، [RFC 8705 — OAuth 2.0 Mutual-TLS](https://datatracker.ietf.org/doc/html/rfc8705)، [RFC 9207 — OAuth 2.0 Authorization Server Issuer Identification](https://datatracker.ietf.org/doc/html/rfc9207)، [RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)، [CWE Top 25](https://cwe.mitre.org/top25/) | **السابق:** [6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) | **التالي:** [6.2 التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)](02-authorization-idor-and-data-exposure.md) | **الدليل:** [دليل المستوى](./README.md)
