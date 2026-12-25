# 6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)

أقوى طبقة مصادقة (`Passkeys`/`MFA`) تسقط بالكامل إذا تركت بابًا خلفيًا ضعيفًا في **استرداد الحساب (`Account Recovery`)** أو **الروابط السحرية (`Magic Links`)** أو **خلط نطاق الرموز (`Token Purpose Confusion`)** أو **ربط الهويات المؤسسية (`mTLS`/`DPoP`/`SCIM`/`Remember-Me`/`(iss, sub)`)**؛ فالمهاجم يستهدف دائمًا أضعف مسار بديل يصل إلى الجلسة الصالحة.

**خريطة الدرس:** نبدأ بشرح ثغرة خلط غرض الرمز (`Token Purpose Confusion`) وحلّها وقت الترجمة، ثم نبني نموذج `ActionTicket<K>` بسمة مغلقة وإبطال الجلسات، ثم نفصّل استرداد الحساب والروابط السحرية (`POST` و`CVE-2026-55075`)، ثم أنماط الهوية المؤسسية و`M2M` (`mTLS`، `DPoP`، `RFC 9207`، `Remember-Me`، `SCIM`، و`(iss, sub)`).

> **حدود الملكية المعمارية في الدورة:** يُكمِّل هذا الدرس [الدرس 6.1ب: `WebAuthn` و`Argon2id` ومزالق `MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) بتغطية **مسارات الاسترداد والدعوات والروابط السحرية وهوية `M2M`/المؤسسات**.

- **الدروس المرتبطة:** مستخرجات `Axum`/`Tower` و`OIDC` في [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)، ومفاتيح API ومصفوفة أساليب الوصول السبعة في [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)، والبنية السلكية لـ `JOSE`/`PASETO`/`PKCE` في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
- **الحزمة المرجعية:** راجع `ScopedToken<S>` و`RecoveryService` في [`src/modern_auth/recovery.rs`](../examples/level-06-web-security/src/modern_auth/recovery.rs)، و`RememberMeStore` في [`src/modern_auth/remember_me.rs`](../examples/level-06-web-security/src/modern_auth/remember_me.rs)، و`OAuthMixUpGuard` في [`src/modern_auth/oauth_mixup.rs`](../examples/level-06-web-security/src/modern_auth/oauth_mixup.rs).
- **مخزن التعمية والمختبر:** راجع `KeyedTtlStore<D, V>` (`KeyDomain` و`CtDigest32` مع `ZeroizeOnDrop`) في [`examples/ttl-store/src/keyed.rs`](../examples/ttl-store/src/keyed.rs)، وطبّق تمارين الاسترداد والجلسات في [`src/modern_auth/scoped_token.rs`](../exercises/ex-06-web-security/src/modern_auth/scoped_token.rs) و[`src/modern_auth/session_oauth.rs`](../exercises/ex-06-web-security/src/modern_auth/session_oauth.rs).
- **نظافة الأسرار المشتركة (`secret-primitives`):** تعتمد `level-06-web-security` على [`examples/secret-primitives`](../examples/secret-primitives/src/lib.rs) لحماية رموز الاسترداد وبصماتها (`SecretString` و`CtDigest32` إلى جانب `MinLenSecret` و`SecretKeyBytes` و`SecretBuffer` و`OutboundNonce`/`InboundNonce`) بضمانات **`ZeroizeOnDrop`** وحجب `Debug` (`[REDACTED]`) والمقارنة ثابتة الزمن عبر **`ConstantTimeEq`**.

## لماذا يُغلَق خلط غرض الرمز (`Token Purpose Confusion`) وقت الترجمة؟

عندما يمثّل الخادم رمز الدعوة ورمز إعادة تعيين `MFA` كسلسلة نصية واحدة (`String`) داخل الجدول نفسه، يستطيع المهاجم أخذ رمز دعوة شرعي وتمريره لنقطة نهاية إعادة تعيين `MFA`. فصل الأغراض بنوعين مختلفين يمنع هذا الخلط قبل أن يعمل البرنامج أصلًا:

```rust
struct InviteCode(u64);
struct MfaResetCode(u64);

fn reset_mfa(code: MfaResetCode) -> u64 { code.0 }

let invite = InviteCode(7);
let mfa = MfaResetCode(7);
assert_eq!((invite.0, reset_mfa(mfa)), (7, 7)); // تمرير invite إلى reset_mfa خطأ ترجمة!
println!("distinct token types verified: {}", invite.0);
// distinct token types verified: 7
```

## مثال عملي

قبل كتابة وحدة `ticket_auth`، ثبّت أربع قواعد معمارية وصياغية تمنع تزوير التذاكر أو إعادة استخدامها:

- **ختم الغرض (`mod sealed` + `pub struct InviteAccept(())`):** السمة المغلقة `sealed::Sealed` تمنع أي شيفرة خارجية من تعريف غرض تذكرة جديد، وحقل الوحدة الخاص `()` يمنع إنشاء `InviteAccept` أو `MfaReset` من خارج الوحدة مع بقاء الحجم `0` بايت.
- **ربط الغرض دون ملكية (`PhantomData<fn() -> K>`):** يثبّت معامل النوع `K` داخل `ActionTicket<K>` بتباين طردي (`Covariant`) بلا `Drop Check` ودون تسريب قيود `!Send`/`!Sync`.
- **إبطال الرمز النشط السابق (`Supersede`):** إصدار تذكرة جديدة للحساب نفسه ينقل التذكرة الحية السابقة فورًا إلى `consumed` حتى لا تتراكم روابط استرداد صالحة.
- **رفع `epoch` الجلسة عند `MfaReset`:** زيادة `epoch` بـ `saturating_add(1)` تبطل جميع جلسات المهاجم القديمة فور إتمام الاسترداد.

### 1) ختم نوع التذكرة (`ActionTicket<K: TicketKind>`) داخل وحدة مغلقة

نعرّف `ActionTicket<K>` داخل `mod ticket_auth` بحيث يفرض المترجم فصل `InviteAccept` عن `MfaReset` بصفر كلفة تشغيلية:

```rust
mod ticket_auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait TicketKind: sealed::Sealed {}

    pub struct InviteAccept(());
    pub struct MfaReset(());
    impl sealed::Sealed for InviteAccept {}
    impl sealed::Sealed for MfaReset {}
    impl TicketKind for InviteAccept {}
    impl TicketKind for MfaReset {}

    pub struct ActionTicket<K: TicketKind> { account_id: u64, _kind: PhantomData<fn() -> K> }
    impl<K: TicketKind> ActionTicket<K> {
        pub fn account_id(&self) -> u64 { self.account_id }
    }
    pub fn issue_invite(account_id: u64) -> ActionTicket<InviteAccept> {
        ActionTicket { account_id, _kind: PhantomData }
    }
}

let inv = ticket_auth::issue_invite(7);
assert_eq!((size_of::<ticket_auth::InviteAccept>(), size_of::<ticket_auth::MfaReset>()), (0, 0));
println!("sealed ActionTicket issued for account {}", inv.account_id());
// sealed ActionTicket issued for account 7
```

### 2) إبطال التذكرة السابقة تلقائيًا عند إعادة الإصدار (`Supersede`)

عند طلب رابط استرداد جديد، يجب رفض أي `nonce` فارغ أو مستهلَك سابقًا أو مكرر، ثم نقل أي تذكرة نشطة سابقة للحساب نفسه إلى مجموعة `consumed` فورًا حتى لا يبقى رابط أقدم صالحًا:

```rust
use std::collections::{HashMap, HashSet};

fn mint_ticket(
    live: &mut HashMap<u64, String>, consumed: &mut HashSet<String>, aid: u64, nonce: &str,
) -> Result<String, &'static str> {
    let n = nonce.trim();
    if n.is_empty() { return Err("empty nonce"); }
    let id = format!("mfa:{aid}:{n}");
    if consumed.contains(&id) || live.get(&aid).is_some_and(|a| a == &id) {
        return Err("replayed or duplicate ticket");
    }
    if let Some(prev) = live.insert(aid, id.clone()) { consumed.insert(prev); }
    Ok(id)
}

let (mut live, mut consumed) = (HashMap::new(), HashSet::new());
let old = mint_ticket(&mut live, &mut consumed, 7, "mfa-1").unwrap();
let cur = mint_ticket(&mut live, &mut consumed, 7, "mfa-2").unwrap();
assert!(consumed.contains(&old) && live.get(&7) == Some(&cur));
println!("superseded {old} with {cur}");
// superseded mfa:7:mfa-1 with mfa:7:mfa-2
```

### 3) استهلاك تذكرة `MfaReset` ورفع `epoch` لإبطال الجلسات القديمة

عند صرف تذكرة إعادة تعيين `MFA`، نتحقق أنها ما زالت التذكرة الحية للحساب (فلا تُقبل التذاكر الملغاة أو المستبدَلة أو الأجنبية)، ثم نستهلكها ونرفع `epoch` الحساب لإسقاط جميع الجلسات السابقة:

```rust
use std::collections::{HashMap, HashSet};

fn redeem_mfa(
    live: &mut HashMap<u64, String>, consumed: &mut HashSet<String>, epoch: &mut HashMap<u64, u64>,
    aid: u64, ticket_id: String,
) -> Result<u64, &'static str> {
    if !live.get(&aid).is_some_and(|cur| cur == &ticket_id) { return Err("revoked or unknown"); }
    live.remove(&aid);
    if !consumed.insert(ticket_id) { return Err("already redeemed"); }
    let ep = epoch.entry(aid).or_insert(1);
    *ep = ep.saturating_add(1);
    Ok(*ep)
}

let (mut live, mut consumed, mut epoch) = (HashMap::from([(7, "mfa:7:t2".into())]), HashSet::new(), HashMap::new());
assert_eq!(redeem_mfa(&mut live, &mut consumed, &mut epoch, 7, "mfa:7:t1".into()), Err("revoked or unknown"));
assert_eq!(redeem_mfa(&mut live, &mut consumed, &mut epoch, 7, "mfa:7:t2".into()), Ok(2));
println!("session epoch bumped to {}", epoch[&7]);
// session epoch bumped to 2
```

**توقّع الخطأ القريب:** ماذا يحدث وقت الترجمة لو حاول مسار إعادة تعيين `MFA` قبول `ActionTicket<InviteAccept>` صادر لقبول دعوة؟

### خطأ قريب (Near-Miss): خلط نطاق رموز الاسترداد (`Token Purpose Confusion`)

عندما يحمل كل رمز نوع غرضه في `ActionTicket<K>`، يرفض المترجم تمرير تذكرة قبول دعوة (`InviteAccept`) إلى مسار إعادة تعيين `MFA`:

```rust
use std::marker::PhantomData;

struct InviteAccept;
struct MfaReset;
struct ActionTicket<K> { _kind: PhantomData<fn() -> K> }

fn redeem_mfa_reset(_ticket: ActionTicket<MfaReset>) {}

let invite_ticket: ActionTicket<InviteAccept> = ActionTicket { _kind: PhantomData };
// ❌ محاولة استغلال تذكرة قبول الدعوة لتنفيذ إعادة تعيين MFA!
redeem_mfa_reset(invite_ticket); // E0308: expected `ActionTicket<MfaReset>`, found `ActionTicket<InviteAccept>`
```

**لماذا يفشل؟** المترجم يرفض الكود بـ `E0308`؛ في الأنظمة التي تولّد رموزًا عشوائية أو `JWT` موحّدة وتخزّنها في جدول واحد دون حقل `purpose` مقيَّد صراحةً (أو دون فصل مفاتيح التوقيع لكل غرض)، يستطيع المهاجم أخذ رمز `Email Verification` أو `Magic Link` وتمريره إلى نقطة `/reset-password` لتغيير كلمة مرور الضحية.

---

## تشريح استرداد الحسابات والروابط السحرية والهوية المؤسسية (`M2M`)

### 1. استرداد الحساب وإعادة تعيين كلمة المرور (`Account Recovery`)

- **تسميم ترويسة `Host` / `X-Forwarded-Host` (`Host Header Poisoning`):** عند توليد رابط الاسترداد ديناميكيًا من ترويسة الطلب (`format!("https://{host}/reset?token={tok}")`)، يرسل المهاجم `Host: attacker.example` لبريد الضحية؛ فور نقر الضحية، يُرسل الرمز السري مباشرة إلى خادم المهاجم. **الدفاع:** بناء الروابط حصرًا من ثابت إعدادات (`CANONICAL_PUBLIC_ORIGIN`) وتجاهل `Host`/`X-Forwarded-Host` تمامًا.
- **رموز غير أحادية الاستخدام أو طويلة العمر:** رمز استرداد يبقى صالحًا 24 ساعة أو لا يُبطل بعد الاستخدام يوسّع نافذة الاستيلاء. **الدفاع:** إنتروبيا `256-bit` (`CSPRNG`)، تخزين تجزئة `SHA-256` للرمز في القاعدة لا النص الخام، TTL قصير (10–15 دقيقة)، إبطال فوري عند أول استخدام أو عند طلب رمز جديد.
- **إغفال إبطال الجلسات ورموز التحديث (`Session & Refresh Token Invalidation`):** إذا غيّر الضحية كلمة مروره بعد اختراق، وبقيت جلسات المهاجم و`Refresh Tokens` صالحة، يظل المهاجم داخل الحساب! **الدفاع:** رفع `session_version` للمستخدم وإبطال كافة `Refresh Tokens` وجلسات الأجهزة النشطة ذرّيًا داخل نفس معاملة تحديث كلمة المرور.
- **خلط غرض الرمز (`Token Purpose / Domain Confusion`):** استخدام نفس مولّد الرموز أو نفس مفتاح توقيع `JWT` لـ `email_verify` و`magic_link` و`password_reset`. **الدفاع:** فصل نطاق صريح (`purpose` / `aud` + بادئة نوعية ومفاتيح مشتقة منفصلة بـ `HKDF` + فرض `Typestate` كما في المثال العملي).

### 2. الروابط السحرية، التحقق من البريد، والدعوات (`Magic Links`, `Email Verification` & `Invites`)

- **استهلاك الماسحات الأمنية لروابط `GET` (`Email Scanner Pre-fetching`):**
  - **آلية المشكلة:** بوابات أمن البريد (Microsoft Defender Safe Links، Proofpoint، Mimecast) تزور الروابط داخل الرسائل تلقائيًا بطلب `GET` لفحصها؛ إذا كان الرابط السحري أو رابط التفعيل يُنفّذ تسجيل الدخول أو يستهلك الرمز على `GET`، يُبطل الماسح الرابط قبل أن يفتحه المستخدم (أو يفتح جلسة داخل صندوق فحص).
  - **الدفاع:** صفحة `GET` تعرض زر تأكيد فقط ولا تغيّر الحالة، وتنفيذ الاستهلاك وإنشاء الجلسة يحدث حصرًا عبر طلب **`POST`** محمي برمز `CSRF` (نموذج التفعيل ثنائي الخطوات).
- **خطأ تفسير `email_verified` كسلسلة نصية صادقة (`CVE-2026-55075`):** عند استقبال حقل `email_verified` من مزوّد هوية خارجي أو مدخل JSON ضعيف التنميط كسلسلة `"false"` بدل `bool`، فإن التحويل المتساهل (`truthy` في لغات ديناميكية أو محلّل مخصّص) يُقيّم أي سلسلة غير فارغة — بما فيها `"false"` — على أنها `true`! **الدفاع في Rust:** تنميط صارم (`email_verified: bool` مع `serde` بدون محوّل string-to-bool، ورفض أي نوع غير `bool` صريحًا).
- **سباق تبديل البريد الإلكتروني (`Email Swap / Race Condition`):** يبدأ المهاجم تغيير البريد إلى بريد الضحية أو يرسل طلبين متزامنين لتبديل البريد والتحقق منه فيرتبط رمز التحقق بالبريد الجديد غير المُثبت. **الدفاع:** تخزين `(pending_email, token_hash, expires_at)` مقترنًا بالبريد المستهدَف بالذات داخل معاملة `SERIALIZABLE` أو قفل صف `SELECT ... FOR UPDATE`، وإلغاء أي رمز معلّق عند بدء طلب تغيير جديد.
- **اختطاف الدعوات (`Invite Hijacking`):**
  1. تسجيل مسبق لبريد غير موثّق (`victim@corp.com`) قبل وصول دعوة المنظمة، ثم قبول الدعوة تلقائيًا للحساب الذي يتحكم به المهاجم.
  2. تسريب رمز دعوة قابل للتخمين أو غير مقترن ببريد المدعو، مما يسمح لأي حساب آخر بقبولها والانضمام للمنظمة.
  - **الدفاع:** ربط رمز الدعوة تشفيريًا ببريد المدعو المطبَّع (`CanonicalSubjectId`) و`tenant_id` والدور، واشتراط إثبات ملكية البريد (أو مصادقة `OIDC/SAML` موثّقة) قبل تفعيل العضوية.

### 3. أنماط الهوية المؤسسية و`M2M` (`Enterprise & Machine-to-Machine Identity`)

#### أ. مفاتيح `API Keys` والرموز المقترنة بالمرسِل (`mTLS` و`DPoP`)

- **تصميم مفاتيح `API Keys` الاحترافي** (المعمارية الكاملة بست ركائز وتنفيذها في [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)):
  1. **بادئة وهيكلة ثلاثية (`sk_live_<key_id>_<secret>`):** تمكّن الماسحات الآلية (`GitHub Secret Scanning` / `gitleaks`) من كشف التسريب وإبطاله تلقائيًا، وتتيح البحث المفهرس بـ `key_id` دون كشف السرّ.
  2. **إنتروبيا عالية:** `>= 256` بت من `CSPRNG`؛ يُعرض المفتاح الخام للمستخدم **مرة واحدة فقط عند الإنشاء**.
  3. **تخزين مفتاحي مؤطَّر والتحقق `MAC-First`:** لا تخزّن السرّ الخام ولا تكتفِ بـ `SHA-256` عارٍ؛ خزّن **`HMAC-SHA256(server_pepper, PAE([env_prefix, key_id, secret]))`** داخل `Zeroizing<Vec<u8>>` لمنع غموض اللصق، وتحقّق من الـ **`MAC` أولًا بزمن ثابت (`subtle::ConstantTimeEq`) قبل** فحص `revoked` أو `expires_at` أو `scopes` لمنع كاشف الحالة (`State Oracle`).
  4. **أقل صلاحية والتدوير:** ربط كل مفتاح بـ **Scopes** دقيقة وتاريخ انتهاء (`expires_at`) مع نافذة تداخل (`Dual-Active Rotation`) للتدوير بلا توقّف.
- **رموز مقترنة بالمرسِل (`Sender-Constrained Tokens`: `mTLS` و`DPoP — RFC 9449`)** (راجع تشريح البنية السلكية والتحقق الكامل في [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md) ومصفوفة المقارنة والتكامل في [الدرس 5.3ب](../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md)):
  - **`mTLS` (`RFC 8705`):** ربط الرمز ببصمة شهادة العميل `cnf.x5t#S256` على مستوى TLS لاتصالات خدمة-لخدمة (`M2M`).
  - **`DPoP` (`RFC 9449`):** إثبات حيازة مفتاح خاص غير قابل للتصدير (`WebCrypto`/`TPM`) عبر ترويسة `DPoP` الموقَّعة وربطها ببصمة `cnf.jkt` داخل رمز الوصول، فلا يعمل الرمز المسروق دون المفتاح الخاص.

#### ب. خلط مزوّدي `OAuth` و`Login CSRF` وآلية «تذكّرني» (`Remember-Me`)

- **هجوم خلط مزوّدي `OAuth` و`Login CSRF` (`OAuth Mix-Up` و`RFC 9207`):**
  - **آلية الهجوم:** في تطبيق يدعم عدة مزوّدي هوية (`IdP A` موثوق و`IdP B` مخترَق أو خبيث)، يخدع المهاجم العميل ليبدأ التدفق عند `IdP B` لكنه يغيّر وجهة البدء إلى `IdP A`؛ يعود الضحية بـ `authorization code` من `IdP A` فيرسله العميل بالخطأ إلى `token endpoint` الخاص بـ `IdP B` فيسرق المهاجم الرمز! ودون ربط `state` بمعرّف جلسة المتصفح، يمكن للمهاجم حقن استدعاء `callback` بحسابه في جلسة الضحية (`Login CSRF`).
  - **الدفاع ضد خلط مزوّدي `OAuth`:** اربط `state` الفريد على الخادم بكلٍّ من `session_id` و`expected_issuer` المحقَّق وفق `RFC 8414` (رفض `http://` و`userinfo` و`?` و`#` ومحارف التحكم)، واستهلك `state` ذرّيًا لمرة واحدة **حتى عند الفشل**، ثم قارن `session_id` **بزمن ثابت (`Constant-Time`)** وطابق `iss` حرفيًا (`RFC 9207`).
  - **تطبيق المصدِر المختوم ببيانات مخزّنة مسبقًا (`HttpsIssuer`):** يعتمد `OAuthMixUpGuard` في [`oauth_mixup.rs`](../examples/level-06-web-security/src/modern_auth/oauth_mixup.rs) على `HttpsIssuer` في [`authority-primitives`](../examples/authority-primitives/) الذي يحلّل المضيف والمنفذ والمسار **مرة واحدة عند البناء** ويخزّن حدود البايتات، فتعمل `authority()` و `path()` بزمن `O(1)` وبصفر تخصيص وبلا أي `.expect()` قد يُهلِع الخادم.
- **آلية «تذكّرني» (`Remember-Me`: `Selector + Hashed Validator`):**
  - تخزين كوكي بالشكل `selector:validator` (حيث `selector` عشوائي 128-bit للبحث المفهرس في القاعدة، و`validator` عشوائي 256-bit يُخزَّن في القاعدة كتجزئة `SHA-256` فقط).
  - عند الدخول، نبحث بـ `selector` ثم نقارن `SHA-256(provided_validator)` بالمخزَّن بـ **مقارنة ثابتة الزمن (`Constant-Time`)**؛ عند النجاح نُدوّر `validator` فورًا.
  - **كشف السرقة (`Theft Detection`):** إذا تطابق `selector` لكن `validator` لم يطابق (لأن المهاجم أو الضحية دوّره مسبقًا)، نعتبر السلسلة مخترَقة فنُبطل **كافة** جلسات «تذكّرني» لهذا المستخدم وننبهه فورًا.

#### ج. التزويد المؤسسي (`SCIM 2.0`) وانتحال المدير (`Admin Impersonation`)

- **أمن التزويد المؤسسي (`SCIM 2.0`):**
  - **تأخّر إلغاء التزويد (`Deprovisioning Lag`):** بقاء جلسات الموظف المقال أو مفاتيح API الخاصة به نشطة ساعات أو أيامًا بعد تعطيله في `Okta`/`Entra ID`. **الدفاع:** معالجة `PATCH /Users/{id} {active: false}` بإبطال فوري للجلسات و`Refresh Tokens` و`API Keys` الشخصية.
  - **تصعيد الصلاحيات عبر `SCIM`:** ثقة عمياء بحقول `roles`/`groups` أو السماح لمفتاح `SCIM` لمستأجر بتعديل مستخدمي مستأجر آخر. **الدفاع:** عزل `tenant_id` صارم لكل رمز `SCIM` ومنع `SCIM` من منح صلاحية `Platform Super-Admin`.
- **انتحال المدير (`Admin Impersonation / Login-As`):** لدعم العملاء بأمان دون كسر المساءلة:
  1. **سجل تدقيق ثنائي الفاعل (`Dual-Principal Audit Trail`):** تسجيل `(actor_admin_id, subject_user_id, ticket_id, reason)` في كل عملية (تُقابل `act` claim في `RFC 8693`).
  2. **عمر قصير جدًا (`Short TTL`):** 15–30 دقيقة بلا تجديد تلقائي.
  3. **منع تصعيد الصلاحيات (`No Privilege Escalation`):** لا يُسمح لموظف دعم بانتحال `Super-Admin` أو تعديل إعدادات `MFA`/كلمة المرور/مفاتيح API الخاصة بالضحية.
  4. **إعادة مصادقة `MFA` حديثة (`Step-Up Auth`):** إلزام المدير بإثبات `WebAuthn/UV` حديث قبل بدء الانتحال، مع شريط مرئي واضح وزر خروج فوري.

#### د. أدلّة الهوية المؤسسية (`Kerberos`, `LDAP`, `NTLM`) وربط الحسابات

- **مخاطر أدلّة الهوية المؤسسية (`Kerberos`, `LDAP`, `NTLM`):**
  - **`NTLM` (`Pass-the-Hash` و`NTLM Relay`):** `NTLM` يعتمد على تحدّي-استجابة بتجزئة `NT Hash` غير المملَّحة؛ سرقة التجزئة تكفي للمصادقة مباشرة (`Pass-the-Hash`)، وغياب توقيع القناة يسمح بإعادة توجيه المصادقة إلى خوادم أخرى (`NTLM Relay` نحو `LDAP`/`SMB`/`ADCS`). **الدفاع:** تعطيل `NTLM` لصالح `Kerberos`، وفرض `SMB Signing` و`LDAP Signing + Channel Binding (EPA)`.
  - **`Kerberos` (`Kerberoasting` و`Golden/Silver Ticket`):** استخراج تذاكر `TGS` لحسابات خدمات ذات كلمات مرور ضعيفة وكسرها دون اتصال (`Kerberoasting`). **الدفاع:** استخدام `gMSA` (حسابات خدمات مدارة بكلمات مرور 240 بايت تدور تلقائيًا)، وتفعيل `AES-256` فقط وتعطيل `RC4`، وحماية حساب `krbtgt` وتدويره دوريًا.
  - **`LDAP`:** فرض `LDAPS` (`TLS 1.3`) أو `StartTLS` مع التحقق من الشهادة، ورفض `Anonymous Bind` و`Unauthenticated Bind` (كلمة مرور فارغة)، وتمرير معاملات البحث عبر تهريب `RFC 4515` لمنع `LDAP Injection`.
- **ربط الحسابات (`Account Linking`) عبر `(iss, sub)` فقط** (كما فصّلناه في [الدرس 5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)): معرّف الهوية الوحيد الثابت في `OIDC` هو الثنائية **`(iss, sub)`** (لأن `sub` فريد داخل `iss` واحد فقط). لا تربط حسابات المستخدمين أبدًا بناءً على `email` غير موثّق أو قابل لإعادة التخصيص في المؤسسات (عند استقالة موظف وإعادة منح بريده لموظف جديد، يرث الجديد حساب القديم إذا كان الربط بالبريد!).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار الأمن عند ترك مسار استرداد ضعيف؟** لأن أمان المصادقة يتبع قاعدة **الحلقة الأضعف (Weakest-Link Principle)**؛ وجود `Passkeys` بأعلى معايير `FIDO2` لا يمنع الاستيلاء على الحساب إذا كان رابط إعادة تعيين كلمة المرور يسمح بـ `Host Header Poisoning` أو يستهلك الرمز على `GET` أو لا يُبطل الجلسات القائمة بعد التغيير.
- **أين تتوقف ضمانات `Typestate` في Rust؟** تضمن Rust استحالة خلط `ActionTicket<InviteAccept>` مع `ActionTicket<MfaReset>` داخل الذاكرة، لكنها **لا تمنع** تسريب الرمز إذا سُجّل في `tracing`/Access Logs عبر معامل استعلام `GET ?token=...` أو أُرسل عبر قناة غير مشفّرة.

## خطأ شائع

> **الخطأ:** تخزين رمز `Remember-Me` و`API Key` كنص خام في قاعدة البيانات والبحث عنه بالمساواة النصية في SQL، أو ربط حسابات `OIDC` بالبريد الإلكتروني بدل الثنائية `(iss, sub)`.
> **التصحيح:** استخدم نمط **`Selector + Hashed Validator`** مع مقارنة ثابتة الزمن وتدوير فوري وكشف سرقة لـ `Remember-Me`، وخزّن مفاتيح API ببصمة **`HMAC-SHA256(pepper, PAE(...))`** مع تحقق **`MAC-First`**، واربط الهويات المؤسسية حصرًا بثنائية `(iss, sub)`.

## توقّع النتيجة

ماذا سيحدث عند تمرير حقل `email_verified` بقيمة `"false"` (سلسلة نصية كما في `CVE-2026-55075`) إلى محلّل متساهل (`truthy`) مقابل محلّل صارم يقبل القيم المنطقية `bool` فقط؟

```rust
enum JsonVal<'a> {
    Bool(bool),
    Str(&'a str),
}

fn is_verified_naive(val: &JsonVal<'_>) -> bool {
    match val {
        JsonVal::Bool(b) => *b,
        // سلوك شبيه بالتقييم المتساهل (truthy): أي سلسلة غير فارغة تُعامل كـ true!
        JsonVal::Str(s) => !s.is_empty(),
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

سيطبع **`str_false: naive=true strict=false | bool_true: strict=true`**؛ لأن السلسلة `"false"` غير فارغة، فتُعامل كقيمة صادقة (`truthy`) في التحليل المتساهل، مما يسمح بربط حساب أو تجاوز التحقق من البريد لبريد غير موثّق (`CVE-2026-55075`). التحليل الصارم بـ `matches!(val, JsonVal::Bool(true))` (أو حقل `email_verified: bool` في `serde`) يرفض أي تمثيل نصي ويغلق الثغرة جذريًا.
</details>

## تحدي

ابنِ هيكل `DeviceTokenVault` في Rust يطبّق نمط **`Selector + Hashed Validator`** مع **كشف السرقة (`Theft Detection`)** وتحصين الكوكي:
1. يتحقق من أن `selector` و`validator` و`next_validator` غير فارغة وضمن قائمة سماح `cookie-octet` وفق `RFC 6265 §4.1.1` باستثناء `:` (`0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E`).
2. يرفض في `register_device` أي مكون مخالف أو `selector` مكرّر، ويخزّن بصمة `validator` لا النص الخام.
3. في `rotate_or_revoke`: يرفض التدوير الذاتي (`ValidatorReused`) إذا طابق `next_validator` البصمة الحالية، ويدوّر البصمة عند النجاح، وعند فشل `validator` مع وجود `selector` يُبطل **جميع** جلسات المستخدم ويُعيد `TheftDetected(user_id)`.

<details><summary>الحل المقترح</summary>

نبدأ أولًا بفحص قائمة السماح `ok_part` وفق `RFC 6265 §4.1.1` (باستثناء `:` المستخدم كفاصل بين `selector` و`validator`) لمنع حقن الكوكي:

```rust
fn ok_part(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E))
}

assert!(ok_part("sel_1"));
assert!(!ok_part("bad:sel") && !ok_part(""));
```

بعد ذلك نبني `DeviceTokenVault` بحيث يخزّن بصمة `validator` فقط لا النص الخام.
وعند استدعاء `rotate_or_revoke`، إذا تطابق `selector` وفشل `validator` نُبطل جميع جلسات المستخدم ونُعيد `TheftDetected(uid)`.
كما نرفض إعادة تدوير نفس الـ `validator` (`ValidatorReused`) قبل تحديث البصمة الجديدة:

```rust
use std::collections::{HashMap, hash_map::RandomState};
use std::hash::{BuildHasher, Hasher};

#[derive(Debug, PartialEq, Eq)]
enum RotateResult { Authenticated(u64), ValidatorReused, TheftDetected(u64), Invalid }
struct DeviceTokenVault {
    // في الإنتاج استخدم SHA-256 / HMAC-SHA256؛ هنا نستخدم SipHash-1-3 بمفتاح عشوائي من std للتوضيح
    hasher_state: RandomState,
    entries: HashMap<String, (u64, u64)>,
}

impl DeviceTokenVault {
    fn new() -> Self { Self { hasher_state: RandomState::new(), entries: HashMap::new() } }
    fn digest(&self, v: &str) -> u64 {
        let mut h = self.hasher_state.build_hasher();
        h.write(v.as_bytes());
        h.finish()
    }
    fn register_device(&mut self, uid: u64, sel: &str, val: &str) -> Result<(), &'static str> {
        if sel.is_empty() || sel.contains(':') || val.is_empty() || self.entries.contains_key(sel) {
            return Err("invalid");
        }
        self.entries.insert(sel.into(), (uid, self.digest(val)));
        Ok(())
    }
    fn rotate_or_revoke(&mut self, sel: &str, val: &str, next: &str) -> RotateResult {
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
assert!(v.register_device(42, "bad:sel", "v1").is_err() && v.register_device(42, "s1", "v1").is_ok());
assert_eq!(v.rotate_or_revoke("s1", "v1", "v1"), RotateResult::ValidatorReused);
assert_eq!(v.rotate_or_revoke("s1", "v1", "v2"), RotateResult::Authenticated(42));
assert_eq!(v.rotate_or_revoke("s1", "v1", "evil"), RotateResult::TheftDetected(42));
println!("DeviceTokenVault verified");
// DeviceTokenVault verified
```

</details>

---

- افصل نطاق رموز الاسترداد بالأنواع (`ActionTicket<K>`) مع إبطال أي رمز نشط سابق عند إعادة الإصدار ورفض المعرّفات المكرّرة أو المستهلَكة أو الأجنبية، وابنِ الروابط من أصل ثابت (`CANONICAL_PUBLIC_ORIGIN`)، وأبطل كل الجلسات و`Refresh Tokens` عند تغيير كلمة المرور.
- استخدم تأكيدًا ثنائي الخطوات بـ `POST` للروابط السحرية، وتنميطًا صارمًا لـ `email_verified: bool` ضد `CVE-2026-55075`، وربط الدعوات بالبريد المطبَّع (`CanonicalSubjectId`) و`tenant_id`.
- اربط الهويات المؤسسية بثنائية `(iss, sub)` مع `DPoP`/`mTLS` و`RFC 9207` (وربط `state` بـ `session_id` بزمن ثابت لصد `Login CSRF`)، و`Remember-Me` بقائمة سماح `cookie-octet` وكشف السرقة، وتدقيق ثنائي الفاعل لانتحال المدير (`RFC 8693`).

**المصادر:** [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [RFC 6265 — HTTP State Management Mechanism](https://datatracker.ietf.org/doc/html/rfc6265)، [RFC 8693 — OAuth 2.0 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693)، [RFC 8705 — OAuth 2.0 Mutual-TLS](https://datatracker.ietf.org/doc/html/rfc8705)، [RFC 9207 — OAuth 2.0 Authorization Server Issuer Identification](https://datatracker.ietf.org/doc/html/rfc9207)، [RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)، [CWE Top 25](https://cwe.mitre.org/top25/) | **السابق:** [6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA`](01b-passkeys-argon2id-and-mfa-hardening.md) | **التالي:** [6.2 التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)](02-authorization-idor-and-data-exposure.md) | **الدليل:** [دليل المستوى](./README.md)
