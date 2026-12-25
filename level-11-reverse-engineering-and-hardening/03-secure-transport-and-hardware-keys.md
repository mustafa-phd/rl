# 11.3 النقل الآمن (`TLS 1.3`, `QUIC`, `Noise`) وإدارة المفاتيح العتادية (`HSM` / `TPM` / `PKCS#11`)

تشفير الاتصال عبر الشبكة ببروتوكولات حديثة مثل **`TLS 1.3`** (عبر حزمة `rustls`) و **`QUIC`** (عبر `quinn`) و **`Noise`** (عبر `snow`) يحمي البيانات أثناء انتقالها، لكن إبقاء المفتاح الخاص داخل ذاكرة العملية (`RAM`) يظل نقطة ضعف قاتلة عند أي تسرّب ذاكرة. الحل المؤسسي هو حبس المفتاح داخل شريحة عتادية (**`HSM`** أو **`TPM 2.0`**) والتعامل معه من Rust عبر **مقبض توقيع معتم (`Opaque Handle`)** لا يحوي أي بايتات سرّية.

**خريطة الدرس:** برنامج عملي لمقبض مفتاح عتادي معتم ← حدّ العزل بين `RAM` والسيليكون ← لماذا `Box<dyn Signer>` و`Arc<Mutex<Session>>` ودلالات النقل؟ ← بروتوكولَا `TLS 1.3` و`QUIC` ← بروتوكول `Noise` ومقارنة النقل ← مثال عملي لـ `HSM` وربط `rustls` عبر `cryptoki` وخطأ `E0382` ← ملحق التحصين المتقدّم للإنتاج (`TPM 2.0`، `Envelope Encryption`، `Session Pool`، و`Signing Oracle`).

## برنامجك الأول: مقبض مفتاح عتادي معتم بلا تصدير للذاكرة

قبل الغوص في البروتوكولات والعتاد، لنشغّل برنامجًا قصيرًا يفصل المفتاح السري داخل وحدة معزولة (`Vault`)، ولا يمنح شيفرة التطبيق إلا مقبضًا معتمًا (`VaultKeyRef`) يحمل رقم الفتحة (`slot_id`) والتسمية فقط:

```rust
struct VaultKeyRef { slot_id: u32, label: &'static str } // بلا Copy/Clone ولا بايتات سرّية
struct Vault { secret: u64 }

impl Vault {
    fn sign(&self, h: &VaultKeyRef, msg: u64) -> Result<u64, &'static str> {
        if h.slot_id != 1 {
            return Err("unknown slot");
        }
        Ok(self.secret.rotate_left(7) ^ msg)
    }
}

let vault = Vault { secret: 0xCAFE_1337 };
let handle = VaultKeyRef { slot_id: 1, label: "tls-ed25519" };
let sig = vault.sign(&handle, 0x42).unwrap();
println!("slot={} label={} sig=0x{sig:x}", handle.slot_id, handle.label);
// slot=1 label=tls-ed25519 sig=0x657f099bc2
```

لاحظ أن `Vault` لا تقدّم أي دالة `export_key()`؛ التطبيق يرسل الرسالة مع المقبض المعتم ويستلم التوقيع وحده. يبني هذا الدرس فوق تأطير البروتوكولات الثنائية في [الدرس 9.1](../level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md) وتشفير `AEAD` في [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md).

---

## 1. حدّ العزل بين ذاكرة Rust (`RAM`) وسيليكون العتاد (`HSM` / `TPM 2.0`)

لنفهم الفارق الجذري: **وحدة أمن العتاد (`HSM` — Hardware Security Module)** و**شريحة المنصة الموثوقة (`TPM 2.0` — Trusted Platform Module)** هما معالجان تشفيريان معزولان يحتفظان بالمفاتيح الخاصة داخل السيليكون، بينما **`PKCS#11`** هي الواجهة البرمجية القياسية للتخاطب معها.

تخيّل الـ `HSM` كخزنة بنكية بفتحة بريد ضيّقة: تُدخل إليها ورقة (ملخّص الرسالة) فتختمها الآلة بالداخل وتعيد لك الختم وحده، لكن يستحيل عليك إخراج الختم النحاسي نفسه من الخزنة. *(حدود التشبيه: إذا اخترق مهاجم الموظف الذي يقف أمام الفتحة، قد يطلب ختم أوراق مزوّرة — وهذا ما يُسمّى `Signing Oracle` وسنحصّنه في الملحق).*

```text
  Process RAM (Rust / rustls)               │  Hardware Silicon (HSM / TPM 2.0)
+-----------------------------------------+ │ +----------------------------------------+
| Pkcs11Key { session, key: ObjectHandle }| │ | Private Key / KEK                      |
|   (مقبض معتم فقط — صفر بايتات سرّية)    | │ | (CKA_EXTRACTABLE=FALSE, SENSITIVE=TRUE)|
+-------------------+---------------------+ │ +--------------------+-------------------+
                    │ C_Sign(CertificateVerify)                    ▲
                    │ أو C_WrapKey(DEK)                            │ لا يغادر السيليكون
                    └───────────────────────┼──────────────────────┘
```

عند إنشاء المفتاح داخل `HSM` عبر `PKCS#11`، تمنع صفتان وحيدتا الاتجاه خروجه أبدًا:
- **`CKA_EXTRACTABLE = FALSE`:** يمنع تغليف المفتاح أو تصديره (`C_WrapKey`) حتى بصيغة مشفّرة.
- **`CKA_SENSITIVE = TRUE`:** يمنع قراءة بايتاته الخام عبر `C_GetAttributeValue`.

---

## 2. لماذا `Box<dyn Signer>` و`Arc<Mutex<Session>>` ودلالات النقل؟

عند ربط مكتبة `rustls` بوحدة `HSM` عبر حزمة `cryptoki`، نختار أربعة تراكيب محدّدة في Rust لحراسة حدّ العتاد:

- **`Box<dyn Signer>` (كائن سمة مملوك على الكومة):** تعيد الدالة `SigningKey::choose_scheme` مُوقِّعًا يختاره التطبيق وقت التشغيل (`Pkcs11Key` أو مفتاح `TPM`) دون أن تعرف `rustls` حجمه وقت الترجمة؛ وبخلاف `&dyn` المستعار، يملك `Box<dyn Signer>` الكائن فتحتفظ به `rustls` طوال المصافحة ثم تحرّره عند `Drop`.
- **`Arc<Mutex<Session>>` (مشاركة آمنة للخيوط + استبعاد متبادل):** تعالج `rustls` مصافحات متوازية عبر عدة خيوط بينما جلسة `PKCS#11` (`Session`) ليست `!Sync`. يتيح **`Arc`** مشاركة الجلسة عبر `Arc::clone` بلا فتح جلسة جديدة، ويضمن **`Mutex`** دخول خيط واحد في اللحظة لتنفيذ `session.sign(...)` (وفي الإنتاج نستخدم مجمّع جلسات `Session Pool` كما في الملحق).
- **`&'static str`:** مرجع لنص ثابت في `.rodata` بلا تخصيص كومة لتسميات المفاتيح ورسائل الأخطاء الحرجة.
- **دلالات النقل (`Move Semantics` — `E0382`):** عدم اشتقاق `Copy` أو `Clone` على `VaultKeyRef` يجعل المقبض موردًا فريدًا يُنقل مرة واحدة فقط فيمنع المترجم تكراره بـ `E0382`.

---

## 3. بروتوكولَا النقل الآمن: `TLS 1.3` (`rustls`) و`QUIC` (`quinn`)

قبل اختيار مكتبة النقل في Rust، لنفهم الآلية الداخلية لكل من `TLS 1.3` و`QUIC`:

### أ. `TLS 1.3` (`rustls` — RFC 8446)
- **مصافحة `1-RTT` وسرية أمامية (`Forward Secrecy`) إلزامية:** يرسل العميل `ClientHello` مع حصته العابرة `key_share` (مثل `X25519` أو الهجين `X25519MLKEM768`)؛ يردّ الخادم فورًا بـ `ServerHello` ويشفّر بقية المصافحة بمفاتيح عابرة.
- **بصمة المصافحة (`Transcript Hash`) ومدخل `CertificateVerify`:** يحسب الطرفان تجزئة تراكمية لجميع رسائل المصافحة لمنع هجمات خفض الإصدار (`Downgrade Attack`). ولا يوقّع الخادم على التجزئة الخام، بل يبني `rustls` مدخلًا مركّبًا يفصل السياق عن `TLS 1.2` ويمرّره إلى `Signer::sign(msg)`:
  ```text
  CertificateVerify_input =
      [0x20; 64]                              // 64 بايت مسافة لفصل السياق
      || b"TLS 1.3, server CertificateVerify" // سلسلة السياق (أو client لـ mTLS)
      || [0x00]                               // فاصل صفري
      || Transcript-Hash(Handshake Context, Certificate)
  ```
- **المصادقة المتبادلة (`mTLS`) وشفافية الشهادات (`Certificate Transparency`):** في `mTLS` يقدّم العميل شهادته للخادم (مثالي بين الخدمات الداخلية) مع `OCSP Stapling` أو شهادات قصيرة العمر عبر `SPIFFE`/`SPIRE`. وتُلزم شفافية الشهادات (`CT`) هيئات الشهادات (`CAs`) بتسجيل كل شهادة عامة في سجلات Merkle إلحاق-فقط لكشف الشهادات المزوّرة.

### ب. `QUIC` (`quinn` — RFC 9000)
- **بلا اختناق رأس الطابور (`No TCP HoL Blocking`):** يعمل `QUIC` فوق `UDP` مع دمج `TLS 1.3` في طبقة النقل؛ فضياع حزمة في تدفق (`Stream`) لا يوقف بقية التدفقات بخلاف `HTTP/2` فوق `TCP`.
- **تبديل الشبكة السلس (`Connection ID Migration`):** يُعرَّف الاتصال بمعرّف عشوائي (`CID`) لا بعنوان `IP`، فيستمر الاتصال عند انتقال الجهاز من Wi-Fi إلى 5G دون إعادة مصافحة.
- **خطر إعادة `0-RTT` (`0-RTT Replay Attack`):** إرسال بيانات مشفّرة في أول حزمة عند استئناف جلسة يسمح لمهاجم بالتقاطها وإعادة إرسالها لينفّذ الطلب مرتين! لذا يُحصر `0-RTT` في طلبات متكافئة التكرار (`Idempotent` مثل `GET`) مع تذاكر أحادية الاستخدام وسجلات حظر زمنية (`Strike Registers`).

---

## 4. بروتوكول `Noise` (`snow`) ومقارنة تقنيات النقل

يوفر إطار **Noise** مصافحات خفيفة وحتمية بلا شهادات X.509 ولا سلسلة CA، وهو ما تعتمده WireGuard وحزمتنا [`examples/level-11-security/src/noise_transport.rs`](../examples/level-11-security/src/noise_transport.rs):

| النمط | تدفق الرسائل (`e`=عابر، `s`=ثابت) | ماذا يعرف المبادر مسبقًا؟ | متى تختاره؟ |
| --- | --- | --- | --- |
| **`Noise_XX`** | `-> e`, `<- e, ee, s, es`, `-> s, se` | لا يعرف مفتاح الخادم الثابت | مصادقة متبادلة ديناميكية مع فحص المفتاح المثبّت بعد المصافحة |
| **`Noise_IK`** | `-> e, es, s, ss`, `<- e, ee, se` | يعرف مفتاح الخادم العام مسبقًا | `1-RTT` (أسلوب WireGuard) لأنفاق VPN وخدمات بمفاتيح مثبّتة |
| **`Noise_NK`** | `-> e, es`, `<- e, ee` | يعرف مفتاح الخادم فقط | عميل مجهول الهوية يتصل بخادم موثَّق بمفتاح مثبّت |

تمتاز `Noise_XX` و`Noise_IK` بـ **مقاومة انتحال الهوية بعد تسريب المفتاح (`KCI` — Key Compromise Impersonation)**: حتى لو سرق مهاجم المفتاح الثابت للضحية `A`، لا يستطيع انتحال طرف آخر `B` تجاه `A` لأن اشتقاق مفاتيح الجلسة يمزج تبادلات عابرة (`ee` و`se`/`es`) تتطلب مفتاح `B`. انتبه إلى أن حمولة `0-RTT` الأولى في `Noise_IK` تظل معرّضة لـ `KCI` حتى اكتمال `se` في الرسالة الثانية.

وعند نقل إطارات `Noise` (حدها `65535` بايت) فوق `TCP`، اقرن كل رسالة ببادئة طول `u16` Big-Endian، وغلّف النص المفكوك بـ `zeroize::Zeroizing<Vec<u8>>`، وتحقّق فور اكتمال `Noise_XX` من `remote_static_public_key()` بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`).

| التقنية / الحزمة | الدور الأمني | متى تختارها؟ |
| --- | --- | --- |
| **`rustls`** (`TLS 1.3`) | نقل TCP موثَّق بلا C/OpenSSL مع واجهة `SigningKey` لـ HSM | خوادم HTTPS وgRPC وmTLS الإنتاجية |
| **`quinn`** (`QUIC`) | نقل فوق UDP مشفّر بـ TLS 1.3 بلا HoL Blocking مع `CID` | الشبكات المتقلبة وHTTP/3 والكمون المنخفض |
| **`snow`** (`Noise`) | مصافحات خفيفة بلا X.509 (`Noise_XX`/`IK`/`NK`) | شبكات P2P، أنفاق VPN، وخدمات مقترنة |
| **`cryptoki` / `tss-esapi`** | توقيع وفك تشفير داخل `HSM` (`PKCS#11`) أو `TPM 2.0` | مفاتيح الجذر `Root CA`، هويات الأجهزة، ومفاتيح TLS |

---

## مثال عملي: محاكاة `HSM` وربط `rustls` عبر `cryptoki` (`PKCS#11`)

يحاكي الجزء الأول وحدة `MockVault` تحتفظ بالمفتاح داخلها بلا `export_key()`، ولا تسمح إلا بطلب التوقيع عبر `VaultKeyRef`:

```rust
struct VaultKeyRef {
    slot_id: u32,
    key_label: &'static str,
}

trait HardwareSigner {
    fn attest_digest(
        &self,
        handle: &VaultKeyRef,
        digest: &[u8; 32],
    ) -> Result<[u8; 8], &'static str>;
}

struct MockVault { internal_secret: u64 }

impl HardwareSigner for MockVault {
    fn attest_digest(
        &self,
        handle: &VaultKeyRef,
        digest: &[u8; 32],
    ) -> Result<[u8; 8], &'static str> {
        if handle.slot_id != 1 || handle.key_label.is_empty() {
            return Err("unknown vault slot");
        }
        let seed = self.internal_secret ^ handle.slot_id as u64;
        let acc = digest.iter().fold(seed, |a, &b| a.rotate_left(5) ^ b as u64);
        Ok(acc.to_be_bytes())
    }
}

let vault = MockVault { internal_secret: 0xCAFE_BABE_1337_0001 };
let key_ref = VaultKeyRef { slot_id: 1, key_label: "tls-server-ed25519" };
let sig = vault.attest_digest(&key_ref, &[0x42u8; 32]).unwrap();
assert_eq!(sig.len(), 8);
println!("Vault signed via slot {}: {:02X?}", key_ref.slot_id, sig);
// Vault signed via slot 1: [13, 37, 00, 02, CA, FE, BA, BC]
```

ولربط خادم `rustls` الإنتاجي بوحدة `HSM` حقيقية عبر `cryptoki`، ننفّذ `rustls::sign::SigningKey` و`Signer` بحيث تفوّض التوقيع مباشرةً لجلسة `PKCS#11`:

```rust
// [خارجي: يتطلب حزمتي rustls و cryptoki (PKCS#11)]
use std::sync::{Arc, Mutex};
use cryptoki::{
    mechanism::{eddsa::{EddsaParams, EddsaSignatureScheme}, Mechanism},
    object::ObjectHandle,
    session::Session,
};
use rustls::{sign::{Signer, SigningKey}, SignatureAlgorithm, SignatureScheme};

#[derive(Debug)]
struct Pkcs11Key {
    session: Arc<Mutex<Session>>,
    key: ObjectHandle,
}

impl Signer for Pkcs11Key {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let session = self.session.lock().map_err(|_| {
            rustls::Error::General("PKCS#11 session lock failed".into())
        })?;
        let mech = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure));
        session
            .sign(&mech, self.key, msg)
            .map_err(|_| rustls::Error::General("PKCS#11 sign failed".into()))
    }

    fn scheme(&self) -> SignatureScheme { SignatureScheme::ED25519 }
}

impl SigningKey for Pkcs11Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::ED25519).then(|| {
            Box::new(Self {
                session: Arc::clone(&self.session),
                key: self.key,
            }) as Box<dyn Signer>
        })
    }

    fn algorithm(&self) -> SignatureAlgorithm { SignatureAlgorithm::ED25519 }
}
```

> **حزمة عملية ومختبر بداية:** جرّب مصافحة `Noise_XX` في [`examples/level-11-security`](../examples/level-11-security)، وطبّق `verify_pinned_fingerprint` وحارس الأسرار `SecretBuf` في [`exercises/ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs).

### خطأ قريب (Near-Miss)

بما أن مقبض المفتاح العتادي `VaultKeyRef` لا يشتق `Copy` ولا `Clone`، فإن محاولة تمريره مرتين في نفس التعبير تصطدم بقواعد الملكية الحصرية:

```rust
struct VaultKeyRef { slot_id: u32 } // غير قابل للاستنساخ (No Clone/Copy)
// ❌ محاولة استنساخ مقبض المفتاح العتادي أو نقله مرتين (E0382: use of moved value)
fn duplicate_key(h: VaultKeyRef) -> (VaultKeyRef, VaultKeyRef) {
    (h, h)
}
let _ = duplicate_key(VaultKeyRef { slot_id: 1 });
```

**لماذا يفشل؟** غياب `Copy`/`Clone` يفرض الملكية الحصرية على مسار التوقيع (فيُطلق المترجم **`E0382`** عند ثاني استخدام لـ `h`)، وعدم وجود أي حقل سرّي يمنع تسرّب المفتاح إلى RAM أو السجلات.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `rustls::sign::SigningKey` + `PKCS#11` أفضل من ملف `.pem`؟** يُرسَل للـ `HSM` مدخل التوقيع المُركَّب لـ `CertificateVerify` المتضمّن `Transcript Hash`، وحتى لو اخترق المهاجم ذاكرة العملية لا يستطيع سرقة المفتاح الخاص وتشغيل خادم مزوّر.
- **حدود `HSM`/`TPM`:** العتاد يمنع **استخراج المفتاح (`Key Exfiltration`)**، لكنه لا يمنع عملية مخترَقة على نفس الخادم من طلب توقيعات (`Signing Oracle`)؛ لذا نحتاج سقوف معدل وسياسات `TPM` وتدقيقًا خارجيًا.
- **متى لا يكفي `Noise_XX` وحده؟** `Noise_XX` يشفّر القناة ويكشف المفتاح العام الثابت للطرف المقابل، لكنه لا يتحقق من هويته تلقائيًا ما لم تقارن `remote_static_public_key()` بقائمة مفاتيح مثبّتة بزمن ثابت!

## خطأ شائع

> **الخطأ:** تفعيل `0-RTT` في `TLS 1.3` أو `QUIC` لطلبات غير متكافئة التكرار (مثل تحويل مالي)، أو تعطيل التحقق من اسم المضيف، أو إغفال فحص `remote_static` بعد مصافحة `Noise_XX`.
> **التصحيح:** احصر `0-RTT` في عمليات قراءة آمنة (`GET`) مع تذاكر أحادية الاستخدام، ودع `rustls` يفرض التحقق الكامل من الشهادات، وثبّت المفاتيح في `Noise_IK` أو بعد `Noise_XX` بمقارنة ثابتة الزمن.

## توقّع النتيجة

في `Noise_IK` (مفتاح الخادم الثابت معروف مسبقًا)، ماذا تُرجع دالة التحقق من البصمة عند تطابق المفتاح وعند تزويره؟

```rust
fn verify_pinned_key(expected: &[u8; 4], received: &[u8; 4]) -> bool {
    expected.iter().zip(received).fold(0u8, |acc, (&a, &b)| acc | (a ^ b)) == 0
}
let ok = verify_pinned_key(&[1, 2, 3, 4], &[1, 2, 3, 4]);
let bad = verify_pinned_key(&[1, 2, 3, 4], &[1, 2, 3, 9]);
println!("{ok} | {bad}");
```

<details><summary>تحقق من توقعك</summary>

ستطبع **`true | false`**؛ تثبيت المفتاح العام بمقارنة ثابتة الزمن يُسقط هجوم الرجل في المنتصف (`MITM`) فورًا.

> **تنبيه إنتاجي:** طيّ `XOR`/`OR` اليدوي تعليمي فقط لأن LLVM قد يُحسّنه إلى `memcmp`؛ في الإنتاج استخدم `subtle::ConstantTimeEq` ([`hardening.rs`](../examples/level-11-security/src/hardening.rs)).

</details>

## تحدي

أضف حدًا أقصى للتوقيعات (`max_ops: u32`) لمنع استغلال الـ `HSM` كـ **Signing Oracle** بحيث يُرجع `Err("rate limit exceeded")` عند تجاوز السقف، واختبر نجاح توقيعين وفشل الثالث.

<details><summary>الحل المقترح</summary>

```rust
struct RateLimitedHsm { secret: u64, ops: u32, max_ops: u32 }
impl RateLimitedHsm {
    fn sign(&mut self, msg: u64) -> Result<u64, &'static str> {
        if self.ops >= self.max_ops {
            return Err("rate limit exceeded");
        }
        self.ops += 1;
        let mixed = (msg ^ self.secret.rotate_left(13))
            .wrapping_add(0x9E37_79B9_7F4A_7C15);
        let folded = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        Ok(folded.wrapping_mul(folded.rotate_left(29) | 1) ^ (folded >> 31))
    }
}

let mut hsm = RateLimitedHsm { secret: 0xAA55, ops: 0, max_ops: 2 };
let sig0 = hsm.sign(0).unwrap();
assert!(sig0 != 0 && sig0 != hsm.secret && hsm.sign(2).is_ok());
assert_eq!(hsm.sign(3), Err("rate limit exceeded"));
println!("rate-limited HSM verified");
// rate-limited HSM verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

يجمع هذا الملحق تفاصيل ختم المفاتيح في `TPM 2.0`، والتشفير المغلَّف (`KEK`/`DEK`)، ومزالق `PKCS#11` تحت التوازي، والدفاع ضد `Signing Oracle`.

### 1. ختم المفاتيح والإثبات عن بُعد في `TPM 2.0` (`PCR Sealing` & `Remote Attestation`)

- **سجلات تكوين المنصة (`PCR 0..23`) والإقلاع المُقاس (`Measured Boot`):** أثناء إقلاع الجهاز، يمدّد كل مكوّن (`UEFI` ← `Bootloader` ← نواة Linux ← `initrd`) تجزئة المكوّن التالي في سجل `PCR` بعملية وحيدة الاتجاه: `PCR_new = SHA256(PCR_old || measurement)`؛ أي تعديل لبتّ واحد في النواة يغيّر قيمة الـ `PCR` بالكامل.
- **ختم المفاتيح (`PCR Sealing`):** يُختم المفتاح داخل `TPM` بسياسة تشترط تطابق قيم `PCR` محددة؛ إن بدّل مهاجم النواة رفضت الشريحة فك الختم (`Unseal`).
- **الإثبات عن بُعد (`Remote Attestation`):** يرسل المُتحقّق رقمًا عشوائيًا طازجًا (`Nonce`) لمنع الإعادة، فتصدر الشريحة تقرير **`TPM2_Quote`** يحوي قيم `PCR` والـ `Nonce` موقّعًا بمفتاح الإثبات (`AK`) المرتبط بشهادة مفتاح التزكية العتادي (`EK`) المحروق في المصنع.

### 2. دورة حياة مفاتيح `HSM` / `TPM` / `KMS` والتشفير المغلَّف (`Envelope Encryption`)

لأن وحدات **`HSM`** و **`TPM 2.0`** و**خدمات إدارة المفاتيح (`KMS` — Key Management Service)** بطيئة نسبيًا (مئات إلى آلاف العمليات/ثانية) ولا تصلح لتشفير غيغابايتات مباشرةً، يعتمد الإنتاج **التشفير المغلَّف (`Wrap-Before-Encrypt`)** مع دورة حياة صارمة للمفاتيح:

1. **توليد وتغليف `DEK`:** يولّد تطبيق Rust **مفتاح بيانات عشوائيًا فريدًا (`DEK` — `32` بايت)** في الذاكرة لتشفير الحمولة محليًا عبر **`AEAD`** (`AES-256-GCM` أو `ChaCha20-Poly1305`)، ويرسل `DEK` الصغير وحده إلى `HSM`/`TPM`/`KMS` لتغليفه بـ **مفتاح التغليف الرئيسي غير القابل للتصدير (`KEK`)** فتنتج `wrapped_dek`.
2. **التدوير والإصدارات عبر `(slot_id, key_version)`:** لا يُحذَف إصدار `KEK` القديم فور التدوير؛ بل يحمل كل مظروف زوج `(slot_id, key_version)` لتغليف السجلات الجديدة بالإصدار الأحدث مع إبقاء فكّ التغليف للسجلات القديمة عبر الإصدار المطابق حتى تكتمل إعادة التغليف التدريجية، ثم يُعطَّل الإصدار المتقاعد.
3. **بوابة التحقق قبل استدعاء `KMS` (`Fail-Closed Pre-KMS Validation`):** قبل إرسال أي طلب فكّ تغليف إلى `HSM`/`KMS`، تحقّق محليًا من تطابق `slot_id` و `key_version` وسقوف `wrapped_dek` والنص المشفّر وحساب طول `AAD`؛ هذا يمنع **هجوم استنزاف الذاكرة (`OOM DoS`)** ونداءات العتاد المهدورة عند وصول مظروف تالف.
4. **تصفير `DEK` فور الانتهاء:** يُخزَّن `wrapped_dek` بجوار النص المشفّر، ويُصفَّر `DEK` فورًا من `RAM` بتصفير مقاوم لحذف الكتابة الميتة (`DSE`) عبر **`SecretBuf<'a>`** (مختبر [`exercises/ex-11-hardening/src/lib.rs`](../exercises/ex-11-hardening/src/lib.rs)، يفوّض إلى `stack_buf_primitives::volatile_zeroize` ويحجب `Debug`).

وللمخازن المملوكة في الإنتاج استخدم `zeroize::Zeroizing` (مثل `SecretMaterial` في [`examples/level-11-security/src/hardening.rs`](../examples/level-11-security/src/hardening.rs)).

أما تفاصيل اشتقاق مفاتيح `AEAD` والالتزام الرباعي `CMT-4` في عقد `SealedEnvelope` فراجعها في [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md).

### 3. مجمّع جلسات `PKCS#11` (`Session Pool`)، فخّ `fork()`، ونموذج تهديد `Signing Oracle`

- **`Session Pool` و`fork()`:** تغليف جلسة `PKCS#11` واحدة في `Arc<Mutex<Session>>` يُسلسِل جميع مصافحات TLS على خيط واحد مما يخنق عدد الاتصالات بالثانية (`CPS`)؛ استخدم **مجمّع جلسات HSM (`Session Pool`)** للتوازي، واحذر من استدعاء `fork()` بعد `C_Initialize` لأن مواصفة `PKCS#11` تُبطل الجلسات والمقابض الموروثة في العملية الابنة وتتطلب إعادة تهيئة نظيفة.
- **الدفاع ضد `Signing Oracle` (عملية مخترَقة تستدعي `sign()`):** طبّق أربع طبقات متكاملة:
  1. **تحديد المعدل (`Rate Limiting`):** سقف صارم للتوقيعات في الثانية/الساعة لكشف الاستغلال مبكرًا.
  2. **سياسات تفويض `TPM`:** ربط الاستخدام بقيم `PCR` صالحة وجلسة `PIN`/`HMAC` و`PolicyCommandCode`.
  3. **فصل النطاق (`Domain Separation`):** مفتاح خاص لتوقيع TLS يختلف عن مفتاح توقيع الشهادات أو التحديثات.
  4. **سجلات تدقيق مقاومة للتلاعب (`Audit Logging`):** تسجيل كل توقيع مع الطابع الزمني وهوية الطالب خارج الجهاز.

---

- اعتمد حزم Rust النقية للنقل: **`rustls`** (`TLS 1.3` بـ `1-RTT` و`Transcript Hash` و`mTLS`)، و **`quinn`** (`QUIC` بلا HoL Blocking مع `CID`)، و **`snow`** (`Noise_XX`/`IK`/`NK` بمقاومة `KCI`).
- أبقِ المفاتيح الخاصة داخل **`HSM`/`TPM 2.0`/`PKCS#11`** (`CKA_EXTRACTABLE=FALSE` و`CKA_SENSITIVE=TRUE` و`PCR Sealing` و`Envelope Encryption`) عبر مقابض معتمة (`Box<dyn Signer>`)، واستبدل `Arc<Mutex<Session>>` بـ **`Session Pool`** في الإنتاج مع تجنّب `fork()` بعد `C_Initialize`.
- لا تستخدم `0-RTT` للعمليات غير المتكافئة التكرار، وطبّق سقوف معدل التوقيع وسياسات `TPM` وسجلات التدقيق للحد من خطر `Signing Oracle`.

**المصادر:** [`rustls`](https://github.com/rustls/rustls) ([RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446))، [`quinn`](https://github.com/quinn-rs/quinn) ([RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000))، [Noise Protocol](https://noiseprotocol.org/) ([`snow`](https://docs.rs/snow/))، [`cryptoki`](https://docs.rs/cryptoki/) ([`PKCS#11`](https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.0/pkcs11-base-v3.0.html)) & [`tss-esapi`](https://docs.rs/tss-esapi/) ([TPM 2.0](https://trustedcomputinggroup.org/resource/tpm-library-specification/))، [`zeroize`](https://docs.rs/zeroize/) | **السابق:** [11.2 دفاعات الذاكرة والقنوات الجانبية](02-memory-mitigations-and-side-channels.md) | **التالي:** [11.4 داخليات Linux المتقدمة](04-advanced-linux-internals-io-uring-and-isolation.md) | **الدليل:** [دليل المستوى](./README.md)
