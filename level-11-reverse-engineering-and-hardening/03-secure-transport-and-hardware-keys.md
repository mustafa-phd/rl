# 11.3 النقل الآمن (`TLS 1.3`, `QUIC`, `Noise`) وإدارة المفاتيح العتادية (`HSM` / `TPM` / `PKCS#11`)

تشفير الاتصال عبر الشبكة ببروتوكولات حديثة مثل **`TLS 1.3`** (عبر حزمة `rustls`) وبروتوكول النقل السريع المشفّر فوق UDP (**`QUIC`** عبر `quinn`) و **`Noise`** (عبر `snow`) يحمي البيانات أثناء انتقالها، لكن إبقاء المفتاح الخاص داخل ذاكرة العملية (`RAM`) يظل نقطة ضعف قاتلة عند أي تسرّب ذاكرة.

الحل المؤسسي هو حبس المفتاح داخل شريحة عتادية — مثل **وحدة أمن العتاد (`HSM` — Hardware Security Module)** أو **وحدة المنصة الموثوقة (`TPM 2.0` — Trusted Platform Module)** — والتعامل معه من Rust عبر **مقبض توقيع معتم (`Opaque Handle`)** لا يحوي أي بايتات سرّية.

**خريطة الدرس:** برنامج عملي لمقبض مفتاح عتادي معتم ← حدّ العزل بين الذاكرة والسيليكون ← كائنات السمات والمشاركة الآمنة ودلالات النقل ← بروتوكولَا `TLS 1.3` و`QUIC` ← بروتوكول `Noise` ومقارنة النقل ← مثال عملي لـ `HSM` وربط `rustls` ← ملحق التحصين المتقدّم للإنتاج.

## برنامجك الأول: مقبض مفتاح عتادي معتم بلا تصدير للذاكرة

**المشكلة:** كيف تمنح شيفرة التطبيق قدرة التوقيع بمفتاح خاص دون أن تلمس ذاكرة التطبيق أي بايت واحد من ذلك المفتاح؟

**التشبيه:** مقبض المفتاح المعتم (`VaultKeyRef`) يشبه **بطاقة استدعاء مرقّمة لخزنة محروسة**: تسلمها إلى أمين الخزنة مع الرسالة فيوقّعها بالداخل ويعيد التوقيع وحده دون أن تخرج نسخة المفتاح أبدًا؛ ويتوقف التشبيه لأن امتلاك البطاقة يسمح للمهاجم المخترق للعملية بطلب تواقيع غير مشروعة ما لم تُقيّد الصلاحيات.

```rust
// [خارجي: يتطلب حزمتي hmac و sha2]
use hmac::{digest::KeyInit, Hmac, Mac};
struct VaultKeyRef(u32, &'static str);
struct HmacVault([u8; 32]);
impl HmacVault {
    fn sign(&self, h: &VaultKeyRef, msg: &[u8]) -> Result<[u8; 32], &'static str> {
        if h.0 != 1 || h.1.is_empty() { return Err("unknown slot"); }
        let m = Hmac::<sha2::Sha256>::new_from_slice(&self.0).map_err(|_| "bad key")?;
        Ok(m.chain_update(msg).finalize().into_bytes().into())
    }
}
fn main() -> Result<(), &'static str> {
    HmacVault([0x42; 32]).sign(&VaultKeyRef(1, "tls"), b"msg").map(|s| println!("len={}", s.len()))
    // len=32
}
```

**شرح خطوةً بخطوة:**
1. لا يحمل `VaultKeyRef` أي بايتات سرّية ولا يطبّق `Copy`/`Clone`، بل يشير فقط إلى رقم الفتحة والتسمية داخل `HmacVault`.
2. لا تقدّم `HmacVault` أي دالة لتصدير المفتاح؛ بل تحسب **رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`)** عبر `SHA-256` (`32` بايت) غير قابل للعكس بدل أي مزج بتّي قابل للكسر.

يبني هذا الدرس فوق [الدرس 9.1](../level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md) و**التشفير المصادَق مع البيانات المرتبطة (`AEAD`)** في [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md).

---

## 1. حدّ العزل بين ذاكرة Rust (`RAM`) وسيليكون العتاد (`HSM` / `TPM 2.0`)

**المشكلة:** إذا بقي المفتاح الخاص داخل ذاكرة العملية (`RAM`)، فإن أي تفريغ ذاكرة أو ثغرة قراءة تكفي لسرقته وانتحال هوية الخادم إلى الأبد.

**التشبيه:** تخيّل **وحدة أمن العتاد (`HSM`)** أو **شريحة `TPM 2.0`** كخزنة بنكية بفتحة بريد ضيّقة: تُدخل إليها ورقة (ملخّص الرسالة) فتختمها الآلة بالداخل وتعيد لك الختم وحده، بينما يستحيل إخراج الختم النحاسي نفسه؛ ويتوقف التشبيه إذا اخترق مهاجم الموظف أمام الفتحة لطلب ختم أوراق مزوّرة (`Signing Oracle`).

تتخاطب Rust مع هذه الشرائح عبر واجهة **`PKCS#11`** كما يوضّح المخطط التالي:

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

**شرح خطوةً بخطوة:**
1. يمنع `CKA_EXTRACTABLE = FALSE` تصدير المفتاح أو تغليفه خارج الشريحة (`C_WrapKey`).
2. يمنع `CKA_SENSITIVE = TRUE` قراءة بايتاته الخام عبر `C_GetAttributeValue`.
3. لا يحمل هيكل Rust (`Pkcs11Key`) إلا مقبضًا رقميًا (`ObjectHandle`) بصفر بايتات سرّية في `RAM`.

---

## 2. لماذا `Box<dyn Signer>` و`Arc<Mutex<Session>>` ودلالات النقل؟

**المشكلة:** كيف نمرّر مُوقِّعًا عتاديًا إلى مكتبة `rustls` متعددة الخيوط دون أن تعرف المكتبة نوع العتاد وقت الترجمة ودون السماح باستنساخ المقبض؟

**التشبيه:** فكّر في `Box<dyn Signer>` كـ **ظرف مملوك يحمل أداة توقيع معتمدة**، وفي `Arc<Mutex<Session>>` كـ **دفتر دور أمام شباك واحد** يمنع دخول موظفَين معًا؛ ويتوقف التشبيه في الإنتاج عالي الحمل حيث نستبدل القفل الواحد بمجمّع جلسات (`Session Pool`).

تحرس أربعة تراكيب محدّدة في Rust هذا الحدّ العتادي:

- **`Box<dyn Signer>` (كائن سمة مملوك على الكومة):** تعيد الدالة `SigningKey::choose_scheme` مُوقِّعًا يختاره التطبيق وقت التشغيل (`Pkcs11Key` أو مفتاح `TPM`) دون أن تعرف `rustls` حجمه وقت الترجمة؛ وبخلاف `&dyn` المستعار، يملك `Box<dyn Signer>` الكائن فتحتفظ به `rustls` طوال المصافحة ثم تحرّره عند `Drop`.
- **`Arc<Mutex<Session>>` (مشاركة آمنة للخيوط + استبعاد متبادل):** تعالج `rustls` مصافحات متوازية عبر عدة خيوط بينما جلسة `PKCS#11` (`Session`) **ليست `Sync` (أي إنها `!Sync`)**. يتيح **`Arc`** مشاركة الجلسة عبر `Arc::clone` بلا فتح جلسة جديدة، ويضمن **`Mutex`** دخول خيط واحد في اللحظة لتنفيذ `session.sign(...)` (وفي الإنتاج نستخدم مجمّع جلسات `Session Pool` كما في الملحق).
- **`&'static str`:** مرجع لنص ثابت في `.rodata` بلا تخصيص كومة لتسميات المفاتيح ورسائل الأخطاء الحرجة.
- **دلالات النقل (`Move Semantics` — `E0382`):** عدم اشتقاق `Copy` أو `Clone` على `VaultKeyRef` يجعل المقبض موردًا فريدًا يُنقل مرة واحدة فقط فيمنع المترجم تكراره بـ `E0382`.

---

## 3. بروتوكولَا النقل الآمن: `TLS 1.3` (`rustls`) و`QUIC` (`quinn`)

**المشكلة:** كيف نحمي البيانات أثناء عبورها الشبكة بزمن مصافحة منخفض دون هجمات خفض الإصدار أو تجمّد التدفقات عند ضياع حزمة واحدة؟

**التشبيه:** `TLS 1.3` يشبه **حوارًا مشفّرًا يبدأ بمفتاح عابر من أول رسالة (`1-RTT`) ويوقّع محضر الجلسة كاملًا**، بينما `QUIC` يحوّل الطريق من **مسار واحد يختنق بسيارة متعطلة** — ما يُعرف بـ **اختناق رأس الطابور (`TCP HoL` — Head-of-Line Blocking)** — إلى **عدة مسارات مستقلة فوق `UDP`**؛ ويتوقف التشبيه في `0-RTT` لأن إعادة إرسال الحزمة الأولى قد تكرّر الطلب (`Replay Attack`).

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
- **المصادقة المتبادلة (`mTLS`) وشفافية الشهادات (`Certificate Transparency`):** في `mTLS` يقدّم العميل شهادته للخادم مع **تدبيس حالة الشهادة (`OCSP Stapling`)** أو شهادات قصيرة العمر عبر إطار هوية أعباء العمل (`SPIFFE`/`SPIRE`). وتُلزم شفافية الشهادات (`CT`) هيئات الشهادات (`CAs`) بتسجيل كل شهادة عامة في سجلات Merkle لكشف المزوّر.

### ب. `QUIC` (`quinn` — RFC 9000)
- **بلا اختناق رأس الطابور (`No TCP HoL Blocking`):** يعمل `QUIC` فوق `UDP` مع دمج `TLS 1.3` في طبقة النقل؛ فضياع حزمة في تدفق (`Stream`) لا يوقف بقية التدفقات بخلاف `HTTP/2` فوق `TCP`.
- **تبديل الشبكة السلس (`Connection ID Migration`):** يُعرَّف الاتصال بمعرّف عشوائي (`CID`) لا بعنوان `IP`، فيستمر الاتصال عند انتقال الجهاز من Wi-Fi إلى 5G دون إعادة مصافحة.
- **خطر إعادة `0-RTT` (`0-RTT Replay Attack`):** إرسال بيانات مشفّرة في أول حزمة عند استئناف جلسة يسمح لمهاجم بالتقاطها وإعادة إرسالها لينفّذ الطلب مرتين! لذا يُحصر `0-RTT` في طلبات متكافئة التكرار (`Idempotent` مثل `GET`) مع تذاكر أحادية الاستخدام وسجلات حظر زمنية (`Strike Registers`).

---

## 4. بروتوكول `Noise` (`snow`) ومقارنة تقنيات النقل

**المشكلة:** كيف نُشفّر اتصالًا بين خدمات متقارنة أو أنفاق **الشبكات الخاصة الافتراضية (`VPN`)** دون تعقيد الشهادات القياسية **`X.509`** وهيئات التوثيق (`CA`)؟

**التشبيه:** إطار **Noise** يشبه **تعارفًا مباشرًا بمفاتيح عامة مثبتة مسبقًا بين طاقمين** بدل التحقق من جوازات سفر عبر سفارات (`CA`)؛ ويتوقف التشبيه في `Noise_XX` لأن التعارف يكشف المفتاح العام فقط ولا يثبت الهوية ما لم تقارنه بقائمة مفاتيح مثبّتة بزمن ثابت.

تعتمد WireGuard وحزمتنا [`examples/level-11-security/src/noise_transport.rs`](../examples/level-11-security/src/noise_transport.rs) الأنماط التالية:

| النمط | تدفق الرسائل (`e`=عابر، `s`=ثابت) | ماذا يعرف المبادر مسبقًا؟ | متى تختاره؟ |
| --- | --- | --- | --- |
| **`Noise_XX`** | `-> e`, `<- e, ee, s, es`, `-> s, se` | لا يعرف مفتاح الخادم الثابت | مصادقة متبادلة ديناميكية مع فحص المفتاح المثبّت بعد المصافحة |
| **`Noise_IK`** | `-> e, es, s, ss`, `<- e, ee, se` | يعرف مفتاح الخادم العام مسبقًا | `1-RTT` (أسلوب WireGuard) لأنفاق VPN وخدمات بمفاتيح مثبّتة |
| **`Noise_NK`** | `-> e, es`, `<- e, ee` | يعرف مفتاح الخادم فقط | عميل مجهول الهوية يتصل بخادم موثَّق بمفتاح مثبّت |

تمتاز `Noise_XX` و`Noise_IK` بـ **مقاومة انتحال الهوية بعد تسريب المفتاح (`KCI` — Key Compromise Impersonation)**: حتى لو سرق مهاجم المفتاح الثابت للضحية `A`، لا يستطيع انتحال طرف آخر `B` تجاه `A` لأن اشتقاق مفاتيح الجلسة يمزج تبادلات عابرة (`ee` و`se`/`es`) تتطلب مفتاح `B`. انتبه إلى أن حمولة `0-RTT` الأولى في `Noise_IK` تظل معرّضة لـ `KCI` حتى اكتمال `se` في الرسالة الثانية.

وعند نقل إطارات `Noise` (حدها `65535` بايت) فوق `TCP`، اقرن كل رسالة ببادئة طول `u16` Big-Endian، وغلّف النص المفكوك بـ `zeroize::Zeroizing<Vec<u8>>`، وتحقّق فور اكتمال `Noise_XX` من `remote_static_public_key()` بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`).

| التقنية / الحزمة | الدور الأمني | متى تختارها؟ |
| --- | --- | --- |
| **`rustls`** (`TLS 1.3`) | نقل TCP موثَّق بلا C/OpenSSL مع واجهة `SigningKey` لـ HSM | خوادم HTTPS وخدمات الاستدعاء البعيد `gRPC` وmTLS الإنتاجية |
| **`quinn`** (`QUIC`) | نقل فوق UDP مشفّر بـ TLS 1.3 بلا HoL Blocking مع `CID` | الشبكات المتقلبة وHTTP/3 والكمون المنخفض |
| **`snow`** (`Noise`) | مصافحات خفيفة بلا X.509 (`Noise_XX`/`IK`/`NK`) | شبكات الند للند (`P2P`)، أنفاق VPN، وخدمات مقترنة |
| **`cryptoki` / `tss-esapi`** | توقيع وفك تشفير داخل `HSM` (`PKCS#11`) أو `TPM 2.0` | مفاتيح الجذر `Root CA`، هويات الأجهزة، ومفاتيح TLS |

---

## مثال عملي: محاكاة `HSM` وربط `rustls` عبر `cryptoki` (`PKCS#11`)

**المشكلة:** كيف نعزل المفتاح داخل وحدة توقيع محليًا للاختبار، ثم نربط خادم `rustls` الإنتاجي بوحدة `HSM` حقيقية عبر `PKCS#11`؟

**التشبيه:** نبني أولًا **نسخة تدريب من الخزنة (`MockVault`)** ترفض التصدير وتعيد التوقيع فقط، ثم نصل **مقبض `rustls`** مباشرةً بجلسة `cryptoki` الحقيقية.

في الشريحة الأولى، ننفّذ حدّ العزل بتوقيع وتحقق حقيقيين عبر **`HMAC-SHA256`** داخل `HmacVault` بلا أي دالة `export_key()`:

```rust
// [خارجي: يتطلب حزمتي hmac و sha2]
use hmac::{digest::KeyInit, Hmac, Mac};
struct VaultKeyRef { slot_id: u32, label: &'static str }
struct HmacVault { key: [u8; 32] }
impl HmacVault {
    fn mac(&self, h: &VaultKeyRef, msg: &[u8]) -> Result<Hmac<sha2::Sha256>, &'static str> {
        if h.slot_id != 1 || h.label.is_empty() { return Err("unknown vault slot"); }
        let mut m = Hmac::<sha2::Sha256>::new_from_slice(&self.key).map_err(|_| "bad key")?;
        m.update(msg);
        Ok(m)
    }
    fn verify(&self, h: &VaultKeyRef, msg: &[u8], tag: &[u8]) -> bool {
        self.mac(h, msg).is_ok_and(|m| m.verify_slice(tag).is_ok())
    }
}
```

**شرح خطوةً بخطوة:**
1. ترفض `mac` أي مقبض يحمل فتحة غير معروفة أو تسمية فارغة قبل تهيئة `Hmac<Sha256>` بالمفتاح الداخلي.
2. تتحقّق `verify` من وسم `HMAC-SHA256` عبر `verify_slice` بزمن ثابت دون كشف المفتاح أبدًا (والتطبيق الكامل مع `sign` في [`vault.rs`](../examples/level-11-security/src/vault.rs)).

وفي الشريحة الثانية، نربط `rustls::sign::Signer` بجلسة `PKCS#11` عبر `cryptoki` (وتجد تطبيق `SigningKey` الكامل في الملحق):

```rust
// [خارجي: يتطلب حزمتي rustls و cryptoki (PKCS#11)]
use std::sync::{Arc, Mutex};
use cryptoki::mechanism::{eddsa::{EddsaParams, EddsaSignatureScheme}, Mechanism};
use cryptoki::{object::ObjectHandle, session::Session};
use rustls::{sign::Signer, SignatureScheme};
#[derive(Debug)]
struct Pkcs11Key { session: Arc<Mutex<Session>>, key: ObjectHandle }
impl Signer for Pkcs11Key {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let s = self.session.lock().map_err(|_| rustls::Error::General("lock".into()))?;
        let mech = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure));
        s.sign(&mech, self.key, msg).map_err(|_| rustls::Error::General("sign".into()))
    }
    fn scheme(&self) -> SignatureScheme { SignatureScheme::ED25519 }
}
```

**شرح خطوةً بخطوة:**
1. يحتفظ `Pkcs11Key` بمرجع جلسة `PKCS#11` ومقبض `ObjectHandle` فقط دون أي مفتاح في ذاكرة Rust.
2. تقفل `sign` الجلسة وتفوّض توقيع `CertificateVerify` إلى العتاد بآلية `Ed25519 Pure`.
3. عند وقوع أي فشل، تُحوّل الخطأ إلى `rustls::Error::General` دون تسريب تفاصيل حساسة.

> **حزمة عملية ومختبر بداية:** جرّب `HmacVault` في [`vault.rs`](../examples/level-11-security/src/vault.rs) و`VaultEd25519Key` مع مصافحة `TLS 1.3` في [`tls_signer.rs`](../examples/level-11-security/src/tls_signer.rs)، وطبّق `verify_pinned_fingerprint` و`SecretBuf` في [`exercises/ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs).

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

> **تنبيه إنتاجي:** طيّ `XOR`/`OR` اليدوي تعليمي فقط لأن محرّك التحسين `LLVM` قد يُحسّنه إلى `memcmp`؛ في الإنتاج استخدم `subtle::ConstantTimeEq` ([`hardening.rs`](../examples/level-11-security/src/hardening.rs)).

</details>

## تحدي

أضف حدًا أقصى للتوقيعات (`max_ops: u32`) إلى وحدة توقيع تعتمد **`HMAC-SHA256`** لمنع استغلال الـ `HSM` كـ **Signing Oracle** بحيث تُرجع `Err("rate limit exceeded")` عند تجاوز السقف، وتحقّق من نجاح توقيعين وفشل الثالث.

<details><summary>الحل المقترح</summary>

```rust
// [خارجي: يتطلب حزمتي hmac و sha2]
use hmac::{digest::KeyInit, Hmac, Mac};
struct RateLimitedHsm { key: [u8; 32], ops: u32, max_ops: u32 }
impl RateLimitedHsm {
    fn sign(&mut self, msg: &[u8]) -> Result<[u8; 32], &'static str> {
        if self.ops >= self.max_ops { return Err("rate limit exceeded"); }
        self.ops += 1;
        let m = Hmac::<sha2::Sha256>::new_from_slice(&self.key).map_err(|_| "bad key")?;
        Ok(m.chain_update(msg).finalize().into_bytes().into())
    }
}
#[test] fn demo_rate_limit() {
    let mut h = RateLimitedHsm { key: [0x5A; 32], ops: 0, max_ops: 2 };
    assert!(h.sign(b"m1").is_ok() && h.sign(b"m2").is_ok() && h.sign(b"m3").is_err());
}
```

**شرح خطوةً بخطوة:**
1. ترفض `sign` أي عملية بعد بلوغ `max_ops` بإرجاع `Err("rate limit exceeded")`، ثم تحسب وسم `HMAC-SHA256` حقيقيًا دون تسريب المفتاح.
2. تُثبت الاختبارات نجاح أول عمليتَي توقيع على `RateLimitedHsm` ثم رفض العملية الثالثة عند بلوغ السقف (انظر التطبيق الإنتاجي بـ `SecretKeyBytes<32>` في [`vault.rs`](../examples/level-11-security/src/vault.rs)).

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

يجمع هذا الملحق تفاصيل ختم المفاتيح في `TPM 2.0`، والتشفير المغلَّف (مفتاح التغليف `KEK` ومفتاح تشفير البيانات `DEK`)، ومزالق `PKCS#11` تحت التوازي، والدفاع ضد `Signing Oracle`.

### 1. ختم المفاتيح والإثبات عن بُعد في `TPM 2.0` (`PCR Sealing` & `Remote Attestation`)

- **سجلات تكوين المنصة (`PCR 0..23`) والإقلاع المُقاس (`Measured Boot`):** أثناء إقلاع الجهاز، يمدّد كل مكوّن (`UEFI` ← `Bootloader` ← نواة Linux ← `initrd`) تجزئة المكوّن التالي في سجل `PCR` بعملية وحيدة الاتجاه: `PCR_new = SHA256(PCR_old || measurement)`؛ أي تعديل لبتّ واحد في النواة يغيّر قيمة الـ `PCR` بالكامل.
- **ختم المفاتيح (`PCR Sealing`):** يُختم المفتاح داخل `TPM` بسياسة تشترط تطابق قيم `PCR` محددة؛ إن بدّل مهاجم النواة رفضت الشريحة فك الختم (`Unseal`).
- **الإثبات عن بُعد (`Remote Attestation`):** يرسل المُتحقّق رقمًا عشوائيًا طازجًا (`Nonce`) لمنع الإعادة، فتصدر الشريحة تقرير **`TPM2_Quote`** يحوي قيم `PCR` والـ `Nonce` موقّعًا بمفتاح الإثبات (`AK`) المرتبط بشهادة مفتاح التزكية العتادي (`EK`) المحروق في المصنع.

### 2. دورة حياة مفاتيح `HSM` و`TPM` ونظام إدارة المفاتيح (`KMS`) والتشفير المغلَّف (`Envelope Encryption`)

لأن وحدات **`HSM`** و **`TPM 2.0`** و**خدمات إدارة المفاتيح (`KMS` — Key Management Service)** بطيئة نسبيًا (مئات إلى آلاف العمليات/ثانية) ولا تصلح لتشفير غيغابايتات مباشرةً، يعتمد الإنتاج **التشفير المغلَّف (`Wrap-Before-Encrypt`)** مع دورة حياة صارمة للمفاتيح:

1. **توليد وتغليف `DEK`:** يولّد تطبيق Rust **مفتاح بيانات عشوائيًا فريدًا (`DEK` — `32` بايت)** في الذاكرة لتشفير الحمولة محليًا عبر **`AEAD`** (`AES-256-GCM` أو `ChaCha20-Poly1305`)، ويرسل `DEK` الصغير وحده إلى `HSM`/`TPM`/`KMS` لتغليفه بـ **مفتاح التغليف الرئيسي غير القابل للتصدير (`KEK`)** فتنتج `wrapped_dek`.
2. **التدوير والإصدارات عبر `(slot_id, key_version)`:** لا يُحذَف إصدار `KEK` القديم فور التدوير؛ بل يحمل كل مظروف زوج `(slot_id, key_version)` لتغليف السجلات الجديدة بالإصدار الأحدث مع إبقاء فكّ التغليف للسجلات القديمة عبر الإصدار المطابق حتى تكتمل إعادة التغليف التدريجية، ثم يُعطَّل الإصدار المتقاعد.
3. **بوابة التحقق قبل استدعاء `KMS` (`Fail-Closed Pre-KMS Validation`):** قبل إرسال أي طلب فكّ تغليف إلى `HSM`/`KMS`، تحقّق محليًا من تطابق `slot_id` و `key_version` وسقوف `wrapped_dek` والنص المشفّر وحساب طول **البيانات المرتبطة الإضافية (`AAD`)**؛ هذا يمنع **هجوم استنزاف الذاكرة (`OOM DoS`)** ونداءات العتاد المهدورة.
4. **تصفير `DEK` فور الانتهاء:** يُخزَّن `wrapped_dek` بجوار النص المشفّر، ويُصفَّر `DEK` فورًا من `RAM` بتصفير مقاوم لحذف الكتابة الميتة (`DSE`) عبر **`SecretBuf<'a>`** (مختبر [`exercises/ex-11-hardening/src/lib.rs`](../exercises/ex-11-hardening/src/lib.rs)، يفوّض إلى `stack_buf_primitives::volatile_zeroize` ويحجب `Debug`).

وللمخازن المملوكة في الإنتاج استخدم `zeroize::Zeroizing` (مثل `SecretMaterial` في [`examples/level-11-security/src/hardening.rs`](../examples/level-11-security/src/hardening.rs)).

أما تفاصيل اشتقاق مفاتيح `AEAD` والالتزام الرباعي `CMT-4` في عقد `SealedEnvelope` فراجعها في [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md).

### 3. مجمّع جلسات `PKCS#11` (`Session Pool`)، فخّ `fork()`، ونموذج تهديد `Signing Oracle`

- **`Session Pool` و`fork()`:** تغليف جلسة `PKCS#11` واحدة في `Arc<Mutex<Session>>` يُسلسِل جميع مصافحات TLS على خيط واحد مما يخنق عدد الاتصالات بالثانية (`CPS`)؛ استخدم **مجمّع جلسات HSM (`Session Pool`)** للتوازي، واحذر من استدعاء `fork()` بعد `C_Initialize` لأن مواصفة `PKCS#11` تُبطل الجلسات والمقابض الموروثة في العملية الابنة وتتطلب إعادة تهيئة نظيفة.
- **الدفاع ضد `Signing Oracle` (عملية مخترَقة تستدعي `sign()`):** طبّق أربع طبقات متكاملة:
  1. **تحديد المعدل (`Rate Limiting`):** سقف صارم للتوقيعات في الثانية/الساعة لكشف الاستغلال مبكرًا.
  2. **سياسات تفويض `TPM`:** ربط الاستخدام بقيم `PCR` صالحة وجلسة رمز شخصي (`PIN`) أو وسم مصادقة (`HMAC`) و`PolicyCommandCode`.
  3. **فصل النطاق (`Domain Separation`):** مفتاح خاص لتوقيع TLS يختلف عن مفتاح توقيع الشهادات أو التحديثات.
  4. **سجلات تدقيق مقاومة للتلاعب (`Audit Logging`):** تسجيل كل توقيع مع الطابع الزمني وهوية الطالب خارج الجهاز.

### 4. تكامل `SigningKey` الكامل لربط `Pkcs11Key` بخادم `rustls`

لتسليم `Pkcs11Key` إلى إعدادات خادم `rustls`، نطبّق سمة `SigningKey` التي تعيد `Box<dyn Signer>` مملوكًا عند توافق خوارزمية التوقيع:

أولًا، نعرّف مقبض المفتاح `Pkcs11Key` ونطبّق سمة `Signer` لتفويض التوقيع مباشرةً إلى جلسة `PKCS#11`:

```rust
// [خارجي: يتطلب حزمتي rustls و cryptoki (PKCS#11)]
use std::sync::{Arc, Mutex};
use cryptoki::mechanism::{eddsa::{EddsaParams, EddsaSignatureScheme}, Mechanism};
use cryptoki::{object::ObjectHandle, session::Session};
use rustls::{sign::Signer, SignatureScheme};
#[derive(Debug, Clone)]
struct Pkcs11Key { session: Arc<Mutex<Session>>, key: ObjectHandle }
impl Signer for Pkcs11Key {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let s = self.session.lock().map_err(|_| rustls::Error::General("lock".into()))?;
        let mech = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure));
        s.sign(&mech, self.key, msg).map_err(|_| rustls::Error::General("sign".into()))
    }
    fn scheme(&self) -> SignatureScheme { SignatureScheme::ED25519 }
}
```

**شرح خطوةً بخطوة:**
1. يحتفظ `Pkcs11Key` بمقبض الكائن (`ObjectHandle`) وجلسة `PKCS#11` فقط دون أي بايتات سرّية في ذاكرة التطبيق.
2. تقفل `sign` الجلسة وتمرّر الرسالة إلى الشريحة العتادية عبر `s.sign(&mech, self.key, msg)` باستخدام خوارزمية `Pure Ed25519`.
3. نربط هذا الموقِّع في الخطوة التالية بسمة `SigningKey` ليختار منه خادم `rustls` خوارزمية المصافحة.

ثانيًا، نطبّق سمة `SigningKey` عبر غلاف `HsmSigningKey<S>` لإرجاع `Box<dyn Signer>` مملوك عند توافق قائمة الخوارزميات المعروضة من العميل:

```rust
// [خارجي: يتطلب حزمة rustls]
use rustls::{sign::{Signer, SigningKey}, SignatureAlgorithm, SignatureScheme};
#[derive(Debug)]
struct HsmSigningKey<S>(S);
impl<S: Signer + Clone + 'static> SigningKey for HsmSigningKey<S> {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&self.0.scheme())
            .then(|| Box::new(self.0.clone()) as Box<dyn Signer>)
    }
    fn algorithm(&self) -> SignatureAlgorithm { SignatureAlgorithm::ED25519 }
}
```

**شرح خطوةً بخطوة:**
1. تفحص `choose_scheme` وجود خوارزمية الموقّع (`self.0.scheme()`) ضمن قائمة الخوارزميات المعروضة (`offered`) من العميل.
2. عند التطابق، تنشئ غلاف `Box<dyn Signer>` جديدًا يستنسخ المقبض المشترك (`Arc<Mutex<Session>>`) فقط دون استنساخ أي مفتاح خاص.
3. تُعلن `algorithm()` عن نوع الخوارزمية `ED25519` لخادم `rustls` أثناء تهيئة سلسلة الشهادات؛ وتجد تنفيذًا قابلًا للتشغيل والاختبار الكامل لمصافحة `TLS 1.3` حقيقية عبر `VaultEd25519Key` في [`examples/level-11-security/src/tls_signer.rs`](../examples/level-11-security/src/tls_signer.rs) و[`tests/tls_handshake_tests.rs`](../examples/level-11-security/tests/tls_handshake_tests.rs).

---

- اعتمد حزم Rust النقية للنقل: **`rustls`** (`TLS 1.3` بـ `1-RTT` و`Transcript Hash` و`mTLS`)، و **`quinn`** (`QUIC` بلا HoL Blocking مع `CID`)، و **`snow`** (`Noise_XX`/`IK`/`NK` بمقاومة `KCI`).
- أبقِ المفاتيح الخاصة داخل **`HSM`/`TPM 2.0`/`PKCS#11`** (`CKA_EXTRACTABLE=FALSE` و`CKA_SENSITIVE=TRUE` و`PCR Sealing` و`Envelope Encryption`) عبر مقابض معتمة (`Box<dyn Signer>`)، واستبدل `Arc<Mutex<Session>>` بـ **`Session Pool`** في الإنتاج مع تجنّب `fork()` بعد `C_Initialize`.
- لا تستخدم `0-RTT` للعمليات غير المتكافئة التكرار، وطبّق سقوف معدل التوقيع وسياسات `TPM` وسجلات التدقيق للحد من خطر `Signing Oracle`.

**المصادر:** [`rustls`](https://github.com/rustls/rustls) ([RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446))، [`quinn`](https://github.com/quinn-rs/quinn) ([RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000))، [Noise Protocol](https://noiseprotocol.org/) ([`snow`](https://docs.rs/snow/))، [`cryptoki`](https://docs.rs/cryptoki/) ([`PKCS#11`](https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.0/pkcs11-base-v3.0.html)) & [`tss-esapi`](https://docs.rs/tss-esapi/) ([TPM 2.0](https://trustedcomputinggroup.org/resource/tpm-library-specification/))، [`zeroize`](https://docs.rs/zeroize/) | **السابق:** [11.2 دفاعات الذاكرة والقنوات الجانبية](02-memory-mitigations-and-side-channels.md) | **التالي:** [11.4 داخليات Linux المتقدمة](04-advanced-linux-internals-io-uring-and-isolation.md) | **الدليل:** [دليل المستوى](./README.md)
