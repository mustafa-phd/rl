# 11.3 النقل الآمن (`TLS 1.3`, `QUIC`, `Noise`) وإدارة المفاتيح العتادية (`HSM` / `TPM` / `PKCS#11`)

تشفير الاتصال عبر الشبكة ببروتوكولات حديثة مثل **`TLS 1.3`** (عبر حزمة `rustls`) وبروتوكول النقل السريع المشفّر (**`QUIC`** فوق بروتوكول حزم البيانات الخفيف `UDP` عبر `quinn`) و **`Noise`** (عبر `snow`) يحمي البيانات أثناء انتقالها، لكن إبقاء المفتاح الخاص داخل ذاكرة العملية (`RAM`) يظل نقطة ضعف قاتلة عند أي تسرّب ذاكرة.

الحل المؤسسي هو حبس المفتاح داخل شريحة عتادية — مثل **وحدة أمن العتاد (`HSM` — Hardware Security Module)** أو **وحدة المنصة الموثوقة (`TPM 2.0` — Trusted Platform Module)** — والتعامل معه من Rust عبر **مقبض توقيع معتم (`Opaque Handle`)** لا يحوي أي بايتات سرّية.

**خريطة الدرس:** برنامج عملي لمقبض مفتاح عتادي معتم ← حدّ العزل بين الذاكرة والسيليكون ← كائنات السمات والمشاركة الآمنة ودلالات النقل ← بروتوكولَا `TLS 1.3` و`QUIC` ← بروتوكول `Noise` ومقارنة النقل ← مثال عملي لـ `HSM` وربط `rustls` ← ملحق التحصين المتقدّم للإنتاج.

## برنامجك الأول: مقبض مفتاح عتادي معتم غير قابل للتزوير (`Unforgeable Handle`)

**المشكلة:** كيف تمنح شيفرة التطبيق قدرة التوقيع بمفتاح خاص دون أن تلمس ذاكرة التطبيق أي بايت واحد من ذلك المفتاح، ودون أن يتمكّن أي مستدعٍ خارجي من تزوير مقبض ثانٍ لنفس الفتحة؟

**التشبيه:** مقبض المفتاح المعتم (`VaultKeyRef`) يشبه **بطاقة استدعاء مرقّمة لخزنة محروسة لا يطبعها إلا أمين الخزنة لحظة تهيئة الفتحة (`provision`)**: تسلم البطاقة مع الرسالة فيوقّعها بالداخل ويعيد التوقيع وحده دون أن تخرج نسخة المفتاح أبدًا؛ ويتوقف التشبيه لأن امتلاك البطاقة يسمح للمهاجم المخترق للعملية بطلب تواقيع غير مشروعة ما لم تُقيّد الصلاحيات وسقوف التوقيع.

### لماذا لا يكفي غياب `Copy` و`Clone` وحده لحماية المقبض؟

من السهل أن نظن أن الامتناع عن اشتقاق `Copy` و`Clone` على `VaultKeyRef` يكفي لجعل المقبض «قدرةً فريدةً» (`Unique Capability`). في الحقيقة، غياب `Copy`/`Clone` يمنع المبرمج من **نسخ مقبض يملكه فعلًا** (فينتج الخطأ **`E0382`** عند محاولة نقله مرتين).

لكن ذلك لا يمنع أي شيفرة خارجية من **صكّ مقبض جديد مطابق من الصفر** إذا بقيت دالة البناء `pub const fn new(...)` أو الحقول `slot_id` و`label` عامة! عندها يستطيع أي مستدعٍ اختلاق `VaultKeyRef::new(1, "tls")` وتمريره للخزنة أو توزيعه بحرية، فتنهار فكرة الملكية الحصرية تمامًا.

الحل المعماري في Rust هو الجمع بين **دلالات النقل (`!Copy`/`!Clone`)** و**حدّ الخصوصية على مستوى الوحدة (`Module Privacy Boundary`)**:
1. نُبقي حقول `VaultKeyRef` خاصة (`slot_id` و`label`)، ونجعل دالة بنائه `const fn new` **خاصة بالوحدة فقط** (بلا `pub`).
2. نُصدر المقبض من بوابة واحدة فقط هي **`HmacVault::provision(slot_id, label, secret)`**، التي ترفض التسميات الفارغة وتعيد زوجًا مملوكًا `(HmacVault, VaultKeyRef)`.
3. بذلك يفرض المترجم ثلاثة حواجز مستقلة وقت الترجمة: نقل المقبض مرتين يفشل بـ **`E0382`**، استدعاء `VaultKeyRef::new` من خارج الوحدة يفشل بـ **`E0624`**، ومحاولة بنائه كبنية حرفية `VaultKeyRef { ... }` تفشل بـ **`E0451`**.

وإلى جانب عدم قابلية التزوير، نخزّن المفتاح السري في `secret_key: [u8; 32]` ونشتق **`#[derive(ZeroizeOnDrop)]`** على `HmacVault` مع `#[zeroize(skip)]` للحقول غير السرية لتصفير البايتات تلقائيًا عند الخروج من النطاق أو فك المكدس؛ وتضيف الحزمة الكاملة في `examples/level-11-security/src/vault.rs` غلاف `SecretKeyBytes<32>` وحجبًا بـ `"[REDACTED]"` في `Debug`.

### إيقاف «عرّاف التوقيع» (`Signing Oracle`) عبر `RateLimitedVault`

لكن ماذا لو اخترق مهاجم ذاكرة العملية واستحوذ على مقبض `VaultKeyRef` صالح؟ صحيح أنه لن يقرأ بايتات المفتاح السري، لكنه يستطيع استدعاء `HmacVault::sign(&self, ...)` ملايين المرات لتوقيع رسائل مزوّرة. لذلك نغلّف الخزنة ببنية **`RateLimitedVault`** تحمل عدّادًا (`ops`) وسقفًا أقصى (`max_ops`) وتشتق هي الأخرى `ZeroizeOnDrop`.

لاحظ الفرق الجوهري في التوقيع بين الدالتين قبل قراءة الشيفرة:
- تأخذ `HmacVault::sign(&self, handle: &VaultKeyRef, message: &[u8])` مرجعًا غير متغيّر `&self` لأنها تقرأ المفتاح دون تعديل حالة.
- أما **`RateLimitedVault::sign(&mut self, handle: &VaultKeyRef, message: &[u8])`** فتفرض مرجعًا حصريًا متغيّرًا **`&mut self`** لأنها تفحص سقف `max_ops` وترفع العدّاد `self.ops` قبل تفويض التوقيع إلى `self.inner.sign(handle, message)`.

أولًا، نُعرّف الخزنة المعزولة `HmacVault` والمقبض المعتم `VaultKeyRef` بحقول خاصة تمنع التزوير، مع اشتقاق `ZeroizeOnDrop` لتصفير `secret_key` تلقائيًا عند الهدم. ولا نعيد التوقيع الناتج في غلاف بايتات محلي يشتق `Debug` و`Clone` و`PartialEq`، بل نستورد النوع المعتمد **`secret_primitives::CtDigest32`** الذي يفرض أربع ضمانات أمنية متكاملة:
- **تصفير تلقائي (`ZeroizeOnDrop`):** يمسح بايتات البصمة من الذاكرة فور خروجها من النطاق.
- **مقارنة ثابتة الزمن (`ConstantTimeEq`):** ينفّذ `PartialEq` بلا دائرة قصيرة لمنع تسريب الزمن.
- **حجب في السجلات (`Debug`):** يطبع `CtDigest32([REDACTED])` بدل كشف البايتات الخام.
- **ملكية أحادية (`!Clone`):** يمنع استنساخ البصمات السرية في نسخ غير خاضعة للتصفير.

```rust
// [خارجي: يتطلب حزم hmac و secret_primitives و sha2 و zeroize]
mod vault {
    use hmac::{digest::KeyInit, Hmac, Mac};
    use secret_primitives::CtDigest32;
    use zeroize::ZeroizeOnDrop;
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum VaultError {
        UnknownSlot,
        InvalidKeyLength,
        RateLimitExceeded,
    }
    /// مقبض معتم غير قابل للاستنساخ ولا للتزوير: حقوله ودالة بنائه خاصة بالوحدة.
    #[derive(Debug, PartialEq, Eq)]
    pub struct VaultKeyRef {
        slot_id: u32,
        label: &'static str,
    }
    #[derive(ZeroizeOnDrop)]
    pub struct HmacVault {
        #[zeroize(skip)]
        slot_id: u32,
        #[zeroize(skip)]
        label: &'static str,
        secret_key: [u8; 32],
    }
    impl HmacVault {
        pub fn provision(
            slot_id: u32, label: &'static str, secret_key: [u8; 32],
        ) -> Result<(Self, VaultKeyRef), VaultError> {
            if label.is_empty() {
                return Err(VaultError::UnknownSlot);
            }
            Ok((Self { slot_id, label, secret_key }, VaultKeyRef { slot_id, label }))
        }
        pub fn sign(&self, handle: &VaultKeyRef, message: &[u8]) -> Result<CtDigest32, VaultError> {
            if handle.slot_id != self.slot_id || handle.label != self.label {
                return Err(VaultError::UnknownSlot);
            }
            let mac = Hmac::<sha2::Sha256>::new_from_slice(&self.secret_key)
                .map_err(|_| VaultError::InvalidKeyLength)?;
            Ok(CtDigest32::new(mac.chain_update(message).finalize().into_bytes().into()))
        }
    }
}
fn main() -> Result<(), vault::VaultError> {
    let (vault, handle) = vault::HmacVault::provision(1, "tls", [0x11u8; 32])?;
    let sig = vault.sign(&handle, b"hello")?;
    println!("sig_len={}", sig.as_bytes().len());
    // sig_len=32
    Ok(())
}
```

ثانيًا، نغلّف **`HmacVault`** تغليفًا ملموسًا غير عام (`RateLimitedVault`) بدل معامل نوع عام `V` قد يُمرِّر نوعًا لا يلتزم بعزل المفتاح أو بمقبض `VaultKeyRef`؛ فيضمن `RateLimitedVault::new(inner: HmacVault, max_ops: u32)` تصفير الخزنة تلقائيًا عبر `ZeroizeOnDrop`، وتفرض `sign(&mut self, ...)` مرجعًا حصريًا متغيّرًا لحساب الحصة المستهلكة `ops` وإيقاف أي «عرّاف توقيع» فور بلوغ `max_ops` بخطأ `VaultError::RateLimitExceeded`:

```rust
// [خارجي: يتطلب level_11_security و secret_primitives و zeroize]
use level_11_security::vault::{HmacVault, VaultError, VaultKeyRef};
use secret_primitives::CtDigest32;
use zeroize::ZeroizeOnDrop;

#[derive(ZeroizeOnDrop)]
pub struct RateLimitedVault {
    inner: HmacVault,
    #[zeroize(skip)]
    ops: u32,
    #[zeroize(skip)]
    max_ops: u32,
}

impl RateLimitedVault {
    pub const fn new(inner: HmacVault, max_ops: u32) -> Self {
        Self { inner, ops: 0, max_ops }
    }

    pub fn sign(&mut self, handle: &VaultKeyRef, message: &[u8]) -> Result<CtDigest32, VaultError> {
        if self.ops >= self.max_ops {
            return Err(VaultError::RateLimitExceeded);
        }
        let tag = self.inner.sign(handle, message)?;
        self.ops += 1;
        Ok(tag)
    }
}
```

**كيف يجتمع عزل المفتاح مع عدم قابلية التزوير وسقف التوقيع والتصفير التلقائي؟** من خارج وحدة `vault` لا توجد أي وسيلة لبناء `VaultKeyRef` إلا عبر `HmacVault::provision`، التي تربط المقبض بفتحة وتسمية صالحتين ولا تكشف بايتات المفتاح أبدًا، بينما يقيّد `RateLimitedVault::sign(&mut self, ...)` عدد التوقيعات المسموحة قبل استهلاك الحصة.

تتحقّق اختبارات التوثيق `compile_fail` من فشل النسخ (`E0382`) وفشل التزوير عبر دالة البناء (`E0624`) والبنية الحرفية (`E0451`) معًا وقت الترجمة.

> **مرجع التنفيذ والمختبر:** راجع `HmacVault` و`RateLimitedVault` بـ `SecretKeyBytes<32>` و`ZeroizeOnDrop` في [`vault.rs`](../examples/level-11-security/src/vault.rs)، وتمرّن على `HsmQuotaVault::provision` في [`exercises/ex-11-hardening/src/hsm_transport.rs`](../exercises/ex-11-hardening/src/hsm_transport.rs).

يبني هذا الدرس فوق [الدرس 9.1](../level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md) و**التشفير المصادَق مع البيانات المرتبطة (`AEAD`)** في [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md).

**حدود الملكية مع المستوى 20:** يركّز هذا الدرس (11.3) على عزل المفاتيح العتادية (`HSM` و`TPM 2.0` و`PKCS#11`) ودمج `rustls` و`quinn` و`snow` معها.

بينما يفصّل [الدرس 20.5: أمان طبقة النقل، التشفير ما بعد الكمّي، والأنفاق المشفّرة](../level-20-network-edge-and-protocols/05-tls-pqc-and-tunnels.md) تفاوض `TLS 1.3` عبر الشبكة والتشفير الهجين ما بعد الكمّي (`Hybrid PQC`) وأنفاق `WireGuard` و`OpenVPN` و`IPsec` و`WARP`.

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

**كيف تمنع سمات `PKCS#11` تسرب المفتاح إلى `RAM`؟** يحظر `CKA_EXTRACTABLE = FALSE` تصدير المفتاح أو تغليفه (`C_WrapKey`)، ويمنع `CKA_SENSITIVE = TRUE` قراءة بايتاته الخام (`C_GetAttributeValue`)، فلا يحمل `Pkcs11Key` إلا مقبضًا رقميًا (`ObjectHandle`) بصفر أسرار في الذاكرة.

---

## 2. لماذا `Box<dyn Signer>` و`Arc<Mutex<Session>>` ودلالات النقل؟

**المشكلة:** كيف نمرّر مُوقِّعًا عتاديًا إلى مكتبة `rustls` متعددة الخيوط دون أن تعرف المكتبة نوع العتاد وقت الترجمة ودون السماح باستنساخ المقبض؟

**التشبيه:** فكّر في `Box<dyn Signer>` كـ **ظرف مملوك يحمل أداة توقيع معتمدة**، وفي `Arc<Mutex<Session>>` كـ **دفتر دور أمام شباك واحد** يمنع دخول موظفَين معًا؛ ويتوقف التشبيه في الإنتاج عالي الحمل حيث نستبدل القفل الواحد بمجمّع جلسات (`Session Pool`).

تحرس أربعة تراكيب محدّدة في Rust هذا الحدّ العتادي:

- **`Box<dyn Signer>` (كائن سمة مملوك على الكومة):** تعيد الدالة `SigningKey::choose_scheme` مُوقِّعًا يختاره التطبيق وقت التشغيل (`Pkcs11Key` أو مفتاح `TPM`) دون أن تعرف `rustls` حجمه وقت الترجمة؛ وبخلاف `&dyn` المستعار، يملك `Box<dyn Signer>` الكائن فتحتفظ به `rustls` طوال المصافحة ثم تحرّره عند `Drop`.
- **`Arc<Mutex<Session>>` (مشاركة آمنة للخيوط + استبعاد متبادل):** تعالج `rustls` مصافحات متوازية عبر عدة خيوط بينما جلسة `PKCS#11` (`Session`) **ليست `Sync` (أي إنها `!Sync`)**. يتيح **`Arc`** مشاركة الجلسة عبر `Arc::clone` بلا فتح جلسة جديدة، ويضمن **`Mutex`** دخول خيط واحد في اللحظة لتنفيذ `session.sign(...)` (وفي الإنتاج نستخدم مجمّع جلسات `Session Pool` كما في الملحق).
- **`&'static str`:** مرجع لنص ثابت في `.rodata` بلا تخصيص كومة لتسميات المفاتيح ورسائل الأخطاء الحرجة.
- **دلالات النقل (`Move Semantics` — `E0382`) وخصوصية الصكّ (`E0624`/`E0451`):** عدم اشتقاق `Copy` أو `Clone` على `VaultKeyRef` يمنع تكرار مقبض قائم (`E0382`).
- **حصر الإنشاء في بوابة واحدة:** إغلاق حقول `VaultKeyRef` ودالة `new` داخل الوحدة خلف `HmacVault::provision` يمنع المستدعين الخارجيين من تزوير مقبض جديد (خطأ `E0624` عند استدعاء `new` و`E0451` عند البناء الحرفي).

---

## 3. بروتوكولَا النقل الآمن: `TLS 1.3` (`rustls`) و`QUIC` (`quinn`)

**المشكلة:** كيف نحمي البيانات أثناء عبورها الشبكة بزمن مصافحة منخفض دون هجمات خفض الإصدار أو تجمّد التدفقات عند ضياع حزمة واحدة؟

**التشبيه:** `TLS 1.3` يشبه **حوارًا مشفّرًا يبدأ بمفتاح عابر من أول رسالة (`1-RTT`) ويوقّع محضر الجلسة كاملًا**، بينما `QUIC` يحوّل الطريق من **مسار واحد يختنق بسيارة متعطلة** — ما يُعرف بـ **اختناق رأس الطابور في بروتوكول التحكم في النقل (`TCP HoL` — Head-of-Line Blocking)** — إلى **عدة مسارات مستقلة فوق `UDP`**؛ ويتوقف التشبيه في `0-RTT` لأن إعادة إرسال الحزمة الأولى قد تكرّر الطلب (`Replay Attack`).

### أ. `TLS 1.3` (`rustls` — RFC 8446)
- **مصافحة `1-RTT` وسرية أمامية (`Forward Secrecy`) إلزامية:** يرسل العميل `ClientHello` مع حصته العابرة `key_share` (مثل خوارزمية تبادل المفاتيح بالمنحنى الإهليلجي `X25519` أو الهجين `X25519MLKEM768`)؛ يردّ الخادم فورًا بـ `ServerHello` ويشفّر بقية المصافحة بمفاتيح عابرة.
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
- **تبديل الشبكة السلس (`Connection ID Migration`):** يُعرَّف الاتصال بمعرّف عشوائي (`CID`) لا بعنوان `IP`، فيستمر الاتصال عند انتقال الجهاز من الشبكة اللاسلكية (Wi-Fi) إلى 5G دون إعادة مصافحة.
- **خطر إعادة `0-RTT` (`0-RTT Replay Attack`):** إرسال بيانات مشفّرة في أول حزمة عند استئناف جلسة يسمح لمهاجم بالتقاطها وإعادة إرسالها لينفّذ الطلب مرتين! لذا يُحصر `0-RTT` في طلبات متكافئة التكرار (`Idempotent` مثل `GET`) مع تذاكر أحادية الاستخدام وسجلات حظر زمنية (`Strike Registers`).

---

## 4. بروتوكول `Noise` (`snow`) ومقارنة تقنيات النقل

**المشكلة:** كيف نُشفّر اتصالًا بين خدمات متقارنة أو أنفاق **الشبكات الخاصة الافتراضية (`VPN`)** دون تعقيد الشهادات القياسية **`X.509`** وهيئات التوثيق (`CA`)؟

**التشبيه:** إطار **Noise** يشبه **تعارفًا مباشرًا بمفاتيح عامة مثبتة مسبقًا بين طاقمين** بدل التحقق من جوازات سفر عبر سفارات (`CA`)؛ ويتوقف التشبيه في `Noise_XX` لأن التعارف يكشف المفتاح العام فقط ولا يثبت الهوية ما لم تقارنه بقائمة مفاتيح مثبّتة بزمن ثابت.

تعتمد شبكة الأنفاق المشفّرة (WireGuard) وحزمتنا [`examples/level-11-security/src/noise_transport.rs`](../examples/level-11-security/src/noise_transport.rs) الأنماط التالية:

| النمط | تدفق الرسائل (`e`=عابر، `s`=ثابت) | ماذا يعرف المبادر مسبقًا؟ | متى تختاره؟ |
| --- | --- | --- | --- |
| **`Noise_XX`** | `-> e`, `<- e, ee, s, es`, `-> s, se` | لا يعرف مفتاح الخادم الثابت | مصادقة متبادلة ديناميكية مع فحص المفتاح المثبّت بعد المصافحة |
| **`Noise_IK`** | `-> e, es, s, ss`, `<- e, ee, se` | يعرف مفتاح الخادم العام مسبقًا | `1-RTT` (أسلوب WireGuard) لأنفاق VPN وخدمات بمفاتيح مثبّتة |
| **`Noise_NK`** | `-> e, es`, `<- e, ee` | يعرف مفتاح الخادم فقط | عميل مجهول الهوية يتصل بخادم موثَّق بمفتاح مثبّت |

تمتاز `Noise_XX` و`Noise_IK` بـ **مقاومة انتحال الهوية بعد تسريب المفتاح (`KCI` — Key Compromise Impersonation)**: حتى لو سرق مهاجم المفتاح الثابت للضحية `A`، لا يستطيع انتحال طرف آخر `B` تجاه `A` لأن اشتقاق مفاتيح الجلسة يمزج تبادلات عابرة (`ee` و`se`/`es`) تتطلب مفتاح `B`.

انتبه إلى أن حمولة `0-RTT` الأولى في `Noise_IK` تظل معرّضة لـ `KCI` حتى اكتمال `se` في الرسالة الثانية.

وعند نقل إطارات `Noise` — التي يحدّد بروتوكول **`NOISE_XX_PATTERN`** (`"Noise_XX_25519_ChaChaPoly_SHA256"`) سلسلتها ويضبط ثابت **`MAX_NOISE_MESSAGE_LEN`** (`65_535` بايت) سقف رسالتها — فوق `TCP`، نقرن كل رسالة ببادئة طول `u16` بترتيب البايت الأكبر أولًا (`Big-Endian`) ونغلّف النص المفكوك بـ `SecretBuffer` (`ZeroizeOnDrop`).

### فرض تثبيت المفتاح وقت الترجمة عبر آلة حالة `NoiseSession<Pinned>`

المشكلة الأمنية الأخطر في `Noise_XX` هي أن إتمام المصافحة يكشف المفتاح العام الثابت للطرف المقابل لكنه لا يثبت هويته بعد؛ فإذا نسي المبرمج مقارنة ذلك المفتاح بقائمة المفاتيح المثبَّتة، وقَع الاتصال فريسةً لـ **هجوم الوسيط (`MitM`)**.

الحل في Rust هو تمثيل حالة التثبيت في نظام الأنواع عبر سمة مختومة **`PinState`** وحالتين بلا حجم وقت التشغيل (**`Unpinned`** و **`Pinned`**):
1. تبدأ الجلسة بعد المصافحة من النوع **`NoiseSession<Unpinned>`**؛ في هذه الحالة لا تتوفر دوال التشفير أو فك التشفير أصلًا، فأي محاولة لاستدعاء `encrypt` أو `decrypt` تفشل فورًا وقت الترجمة (`E0599`).
2. تستهلك دالة **`NoiseSession<Unpinned>::pin_remote_static(self, expected: &[u8; 32])`** الجلسة بالملكية (`self`)، وتقارن المفتاح العام الثابت للطرف المقابل (`remote_static_public_key()`) بالمفتاح المتوقَّع بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`).
3. إن تطابق المفتاحان، تُرقّى الجلسة إلى **`NoiseSession<Pinned>`** حيث تصبح `encrypt` و`decrypt` و`encrypt_into` و`decrypt_into` متاحةً بأمان:

نعرّف أولًا السمة المختومة `PinState` وحالتي `Unpinned` و`Pinned` مع انتقال التثبيت `pin_remote_static(self, expected)` الذي يفحص البايتات الاثنين والثلاثين (`32` بايتًا) بلا دائرة قصيرة قبل ترقية نوع الجلسة:

```rust
mod noise_pin {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait PinState: sealed::Sealed {}
    pub struct Unpinned(());
    pub struct Pinned(());
    impl sealed::Sealed for Unpinned {}
    impl sealed::Sealed for Pinned {}
    impl PinState for Unpinned {}
    impl PinState for Pinned {}

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum NoiseError {
        RemoteKeyMismatch,
    }

    pub struct NoiseSession<State: PinState> {
        remote_static: [u8; 32],
        _state: PhantomData<fn() -> State>,
    }

    impl NoiseSession<Unpinned> {
        pub fn from_handshake(remote_static: [u8; 32]) -> Self {
            Self { remote_static, _state: PhantomData }
        }

        pub fn pin_remote_static(
            self,
            expected: &[u8; 32],
        ) -> Result<NoiseSession<Pinned>, NoiseError> {
            let mut diff = 0u8;
            for (actual_byte, expected_byte) in self.remote_static.iter().zip(expected.iter()) {
                diff |= actual_byte ^ expected_byte;
            }
            if diff != 0 {
                return Err(NoiseError::RemoteKeyMismatch);
            }
            Ok(NoiseSession { remote_static: self.remote_static, _state: PhantomData })
        }
    }
}

let expected_peer_key = [0xA5u8; 32];
let _pinned = noise_pin::NoiseSession::from_handshake(expected_peer_key)
    .pin_remote_static(&expected_peer_key)
    .expect("peer key matches pinned fingerprint");
```

بعد ترقية الجلسة إلى الحالة المثبَّتة، تصبح دالة `encrypt` متاحة وتفرض سقف إطار بروتوكول `Noise` (`MAX_NOISE_MESSAGE_LEN = 65_535` بايتًا) قبل إرسال الحمولة:

```rust
const NOISE_XX_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const MAX_NOISE_MESSAGE_LEN: usize = 65_535;

struct PinnedNoiseSession {
    remote_static: [u8; 32],
}

impl PinnedNoiseSession {
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        if plaintext.len() > MAX_NOISE_MESSAGE_LEN {
            return Err("payload exceeds MAX_NOISE_MESSAGE_LEN");
        }
        let _ = self.remote_static;
        Ok(plaintext.to_vec())
    }
}

let mut pinned = PinnedNoiseSession { remote_static: [0xA5u8; 32] };
let frame = pinned.encrypt(b"hello-noise").expect("within Noise frame limit");
println!("pattern={NOISE_XX_PATTERN} bytes={}", frame.len());
// pattern=Noise_XX_25519_ChaChaPoly_SHA256 bytes=11
```

**لماذا نستهلك `self` في `pin_remote_static` بدل `&mut self`؟** استهلاك `NoiseSession<Unpinned>` بالقيمة يضمن عدم بقاء أي نسخة غير مثبَّتة قابلة لإعادة الاستخدام، ويجبر كل مسار تشفير على امتلاك برهان `NoiseSession<Pinned>` وقت الترجمة (والتنفيذ الكامل عبر `snow` و`subtle::ConstantTimeEq` في [`examples/level-11-security/src/noise_transport.rs`](../examples/level-11-security/src/noise_transport.rs)).

| التقنية / الحزمة | الدور الأمني | متى تختارها؟ |
| --- | --- | --- |
| **`rustls`** (`TLS 1.3`) | نقل TCP موثَّق بلا C/OpenSSL مع واجهة `SigningKey` لـ HSM | خوادم HTTPS وخدمات الاستدعاء البعيد `gRPC` وmTLS الإنتاجية |
| **`quinn`** (`QUIC`) | نقل فوق UDP مشفّر بـ TLS 1.3 بلا اختناق رأس الطابور (HoL Blocking) مع `CID` | الشبكات المتقلبة وHTTP/3 والكمون المنخفض |
| **`snow`** (`Noise`) | مصافحات خفيفة بلا X.509 (`Noise_XX`/`IK`/`NK`) | شبكات الند للند (`P2P`)، أنفاق VPN، وخدمات مقترنة |
| **`cryptoki` / `tss-esapi`** | توقيع وفك تشفير داخل `HSM` (`PKCS#11`) أو `TPM 2.0` | مفاتيح الجذر `Root CA`، هويات الأجهزة، ومفاتيح TLS |

---

## مثال عملي: محاكاة `HSM` وربط `rustls` عبر `cryptoki` (`PKCS#11`)

**المشكلة:** كيف نعزل المفتاح داخل وحدة توقيع محليًا للاختبار، ثم نربط خادم `rustls` الإنتاجي بوحدة `HSM` حقيقية عبر `PKCS#11`؟

**التشبيه:** نبني أولًا **نسخة تدريب من الخزنة (`MockVault`)** ترفض التصدير وتعيد التوقيع فقط، ثم نصل **مقبض `rustls`** مباشرةً بجلسة `cryptoki` الحقيقية.

في الشريحة الأولى، نستخدم `HmacVault` المعرَّف في حزمة الأمثلة (`examples/level-11-security/src/vault.rs`) لتوقيع الرسالة بـ **رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`)** (`HMAC-SHA256`) والتحقق منها بزمن ثابت دون أي دالة `export_key()`:

```rust
// [خارجي: يتطلب حزمة level_11_security]
use level_11_security::vault::{HmacVault, VaultError};

fn sign_and_verify_demo(message: &[u8]) -> Result<bool, VaultError> {
    let (vault, handle) = HmacVault::provision(1, "tls-hmac-root", [0x11u8; 32])?;
    let tag = vault.sign(&handle, message)?;
    vault.verify(&handle, message, tag.as_bytes())
}

#[test]
fn hmac_vault_signs_and_verifies_without_exporting_key() {
    assert_eq!(sign_and_verify_demo(b"handshake-transcript"), Ok(true));
}
```

**لماذا يحفظ `HmacVault` حدّ العزل؟** ترفض `provision` أي تسمية فارغة ولا تصدّر بايتات المفتاح أبدًا، بينما تتحقّق `verify` من الوسم بزمن ثابت (`constant_time_eq`) مع تصفير المفتاح تلقائيًا عند الهدم عبر `ZeroizeOnDrop` ([`vault.rs`](../examples/level-11-security/src/vault.rs)).

وفي الشريحة الثانية، نربط `rustls::sign::Signer` بجلسة `PKCS#11` عبر `cryptoki` (وتجد تطبيق `SigningKey` الكامل في الملحق):

```rust
// [خارجي: يتطلب حزمتي rustls و cryptoki (PKCS#11)]
use std::sync::{Arc, Mutex};
use cryptoki::mechanism::{
    eddsa::{EddsaParams, EddsaSignatureScheme},
    Mechanism,
};
use cryptoki::{object::ObjectHandle, session::Session};

#[derive(Debug, Clone)]
struct Pkcs11Key {
    session: Arc<Mutex<Session>>,
    key_handle: ObjectHandle,
}

impl rustls::sign::Signer for Pkcs11Key {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let session = self
            .session
            .lock()
            .map_err(|_| rustls::Error::General("pkcs11 session lock poisoned".into()))?;
        let mechanism = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure));
        session
            .sign(&mechanism, self.key_handle, message)
            .map_err(|_| rustls::Error::General("pkcs11 hardware sign failed".into()))
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        rustls::SignatureScheme::ED25519
    }
}
```

**كيف يمنع هذا الربط خروج المفتاح من العتاد؟** لا يحمل `Pkcs11Key` سوى مقبض الجلسة ومعرّف الكائن `key_handle`؛ فعند مصافحة `TLS 1.3` تفوّض `sign` توقيع `CertificateVerify` إلى العتاد بآلية `Ed25519 Pure` وتحوّل أي عطل إلى `rustls::Error::General` دون تسريب تفاصيل حساسة.

> **حزمة عملية ومختبر بداية:** جرّب `HmacVault` في [`vault.rs`](../examples/level-11-security/src/vault.rs) و`VaultEd25519Key` مع مصافحة `TLS 1.3` في [`tls_signer.rs`](../examples/level-11-security/src/tls_signer.rs)، وطبّق `verify_pinned_fingerprint` (بشرائح ثابتة الطول `&[u8; 32]` تمنع أخطاء الطول المتغيّر وقت الترجمة) و`SecretBuf` في [`exercises/ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs).

### خطأ قريب (Near-Miss)

غياب `Copy`/`Clone` يحظر نقل المقبض مرتين (`E0382`)، وبالمثل فإن خصوصية حقول المقبض داخل وحدته تحظر على الشيفرة الخارجية تزويره كبنية حرفية (`E0451`):

```rust
// ❌ محاولة تزوير مقبض المفتاح العتادي مباشرة من خارج الوحدة (E0451: field is private)
mod hsm {
    pub struct VaultKeyRef {
        slot_id: u32,
    }
}
let _forged = hsm::VaultKeyRef { slot_id: 1 };
```

**لماذا يفشل؟** لأن `slot_id` خاص داخل وحدة `hsm`، يرفض المترجم تزوير المقبض بالخطأ **`E0451`** (كما يرفض استدعاء دالة بناء خاصة بـ **`E0624`**، ويرفض نقل مقبض غير قابل للنسخ مرتين بـ **`E0382`**). وهكذا تصبح `provision` البوابة الوحيدة لصكّ المقابض المعتمدة دون أي مسار جانبي.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `rustls::sign::SigningKey` + `PKCS#11` أفضل من ملف `.pem`؟** يُرسَل إلى وحدة `HSM` مدخل التوقيع المُركَّب لـ `CertificateVerify` المتضمّن `Transcript Hash`، وحتى لو اخترق المهاجم ذاكرة العملية لا يستطيع سرقة المفتاح الخاص وتشغيل خادم مزوّر.
- **حدود `HSM`/`TPM`:** العتاد يمنع **استخراج المفتاح (`Key Exfiltration`)**، لكنه لا يمنع عملية مخترَقة على نفس الخادم من طلب توقيعات (`Signing Oracle`)؛ لذا نحتاج سقوف معدل وسياسات `TPM` وتدقيقًا خارجيًا.
- **متى لا يكفي `Noise_XX` وحده؟** `Noise_XX` يشفّر القناة ويكشف المفتاح العام الثابت للطرف المقابل، لكنه لا يتحقق من هويته تلقائيًا ما لم تقارن `remote_static_public_key()` بقائمة مفاتيح مثبّتة بزمن ثابت!

## خطأ شائع

> **الخطأ:** تفعيل `0-RTT` في `TLS 1.3` أو `QUIC` لطلبات غير متكافئة التكرار (مثل تحويل مالي)، أو تعطيل التحقق من اسم المضيف، أو إغفال فحص `remote_static` بعد مصافحة `Noise_XX`.
> **التصحيح:** احصر `0-RTT` في عمليات قراءة آمنة (`GET`) مع تذاكر أحادية الاستخدام، ودع `rustls` يفرض التحقق الكامل من الشهادات، وثبّت المفاتيح في `Noise_IK` أو بعد `Noise_XX` بمقارنة ثابتة الزمن.

## توقّع النتيجة

في `Noise_IK` (مفتاح الخادم الثابت معروف مسبقًا)، ماذا تُرجع دالة التحقق من البصمة عند تطابق المفتاح وعند تزويره؟

```rust
fn verify_pinned_key(expected: &[u8; 4], received: &[u8; 4]) -> bool {
    expected.iter().zip(received).fold(0u8, |acc, (&lhs, &rhs)| acc | (lhs ^ rhs)) == 0
}
let ok = verify_pinned_key(&[1, 2, 3, 4], &[1, 2, 3, 4]);
let bad = verify_pinned_key(&[1, 2, 3, 4], &[1, 2, 3, 9]);
println!("{ok} | {bad}");
```

<details><summary>تحقق من توقعك</summary>

ستطبع **`true | false`**؛ تثبيت المفتاح العام بمقارنة ثابتة الزمن يُسقط هجوم الرجل في المنتصف (`MITM`) فورًا.

> **تنبيه إنتاجي:** طيّ العملية البتّية الحصرية (`XOR`/`OR`) اليدوي تعليمي فقط لأن محرّك التحسين `LLVM` قد يُحسّنه إلى `memcmp`؛ في الإنتاج استخدم `subtle::ConstantTimeEq` ([`hardening.rs`](../examples/level-11-security/src/hardening.rs)).

</details>

## تحدي

أضف حدًا أقصى للتوقيعات (`max_ops: u32`) إلى وحدة توقيع تعتمد **`HMAC-SHA256`** لمنع استغلال وحدة `HSM` كأداة **Signing Oracle** بحيث تُرجع `Err(HsmError::RateLimitExceeded)` عند تجاوز السقف، وتحقّق من نجاح توقيعين وفشل الثالث.

<details><summary>الحل المقترح</summary>

```rust
// [خارجي: يتطلب حزم hmac و sha2 و zeroize]
use hmac::{digest::KeyInit, Hmac, Mac};
use zeroize::{ZeroizeOnDrop, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HsmError {
    RateLimitExceeded,
}

#[derive(ZeroizeOnDrop)]
struct RateLimitedHsm {
    key: [u8; 32],
    #[zeroize(skip)]
    ops: u32,
    #[zeroize(skip)]
    max_ops: u32,
}

impl RateLimitedHsm {
    fn sign(&mut self, msg: &[u8]) -> Result<[u8; 32], HsmError> {
        if self.ops >= self.max_ops {
            return Err(HsmError::RateLimitExceeded);
        }
        self.ops += 1;
        let mut key_block = Zeroizing::new([0u8; 64]);
        key_block[..32].copy_from_slice(&self.key);
        let mac = Hmac::<sha2::Sha256>::new((&*key_block).into());
        Ok(mac.chain_update(msg).finalize().into_bytes().into())
    }
}

#[test]
fn enforces_signing_rate_limit() {
    let mut hsm = RateLimitedHsm { key: [0x42; 32], ops: 0, max_ops: 2 };
    assert!(hsm.sign(b"tx-1").is_ok());
    assert!(hsm.sign(b"tx-2").is_ok());
    assert_eq!(hsm.sign(b"tx-3"), Err(HsmError::RateLimitExceeded));
}
```

**لماذا يمنع هذا القيد هجوم Signing Oracle؟**
تفحص `RateLimitedHsm::sign` السقف `self.ops >= self.max_ops` قبل أي عملية توقيع وتعيد `Err(HsmError::RateLimitExceeded)` فور تجاوزه، بينما يصفّر `#[derive(ZeroizeOnDrop)]` مفتاح `key` وتُهيّئ كتلة `Zeroizing<[u8; 64]>` وسم `HMAC-SHA256` وفق RFC 2104 بلا فرع `InvalidKeyLength`.

ويثبت اختبار الوحدة `enforces_signing_rate_limit` نجاح أول توقيعين ورفض التوقيع الثالث فور بلوغ السقف (انظر التطبيق الإنتاجي بـ `SecretKeyBytes<32>` في [`vault.rs`](../examples/level-11-security/src/vault.rs)).

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

يجمع هذا الملحق تفاصيل ختم المفاتيح في `TPM 2.0`، والتشفير المغلَّف (مفتاح التغليف `KEK` ومفتاح تشفير البيانات `DEK`)، ومزالق `PKCS#11` تحت التوازي، والدفاع ضد `Signing Oracle`.

### 1. ختم المفاتيح والإثبات عن بُعد في `TPM 2.0` (`PCR Sealing` & `Remote Attestation`)

- **سجلات تكوين المنصة (`PCR 0..23`) والإقلاع المُقاس (`Measured Boot`):** أثناء إقلاع الجهاز، يمدّد كل مكوّن (`UEFI` ← `Bootloader` ← نواة Linux ← `initrd`) تجزئة المكوّن التالي في سجل `PCR` بعملية وحيدة الاتجاه: `PCR_new = SHA256(PCR_old || measurement)`؛ أي تعديل لبتّ واحد في النواة يغيّر قيمة سجل `PCR` بالكامل.
- **ختم المفاتيح (`PCR Sealing`):** يُختم المفتاح داخل `TPM` بسياسة تشترط تطابق قيم `PCR` محددة؛ إن بدّل مهاجم النواة رفضت الشريحة فك الختم (`Unseal`).
- **الإثبات عن بُعد (`Remote Attestation`):** يرسل المُتحقّق رقمًا عشوائيًا طازجًا (`Nonce`) لمنع الإعادة، فتصدر الشريحة تقرير **`TPM2_Quote`** يحوي قيم `PCR` ورقم `Nonce` موقّعًا بمفتاح الإثبات (`AK`) المرتبط بشهادة مفتاح التزكية العتادي (`EK`) المحروق في المصنع.

### 2. دورة حياة مفاتيح `HSM` و`TPM` ونظام إدارة المفاتيح (`KMS`) والتشفير المغلَّف (`Envelope Encryption`)

لأن وحدات **`HSM`** و **`TPM 2.0`** و**خدمات إدارة المفاتيح (`KMS` — Key Management Service)** بطيئة نسبيًا (مئات إلى آلاف العمليات/ثانية) ولا تصلح لتشفير غيغابايتات مباشرةً، يعتمد الإنتاج **التشفير المغلَّف (`Wrap-Before-Encrypt`)** مع دورة حياة صارمة للمفاتيح:

1. **توليد وتغليف `DEK`:** يولّد تطبيق Rust **مفتاح بيانات عشوائيًا فريدًا (`DEK` — `32` بايت)** في الذاكرة لتشفير الحمولة محليًا عبر **`AEAD`** (`AES-256-GCM` أو `ChaCha20-Poly1305`)، ويرسل `DEK` الصغير وحده إلى `HSM`/`TPM`/`KMS` لتغليفه بـ **مفتاح التغليف الرئيسي غير القابل للتصدير (`KEK`)** فتنتج `wrapped_dek`.
2. **التدوير والإصدارات عبر `(slot_id, key_version)`:** لا يُحذَف إصدار `KEK` القديم فور التدوير؛ بل يحمل كل مظروف زوج `(slot_id, key_version)` لتغليف السجلات الجديدة بالإصدار الأحدث مع إبقاء فكّ التغليف للسجلات القديمة عبر الإصدار المطابق حتى تكتمل إعادة التغليف التدريجية، ثم يُعطَّل الإصدار المتقاعد.
3. **بوابة التحقق قبل استدعاء `KMS` (بسياسة الفشل المغلق `Fail-Closed Pre-KMS Validation`):** قبل إرسال أي طلب فكّ تغليف إلى `HSM`/`KMS`، تحقّق محليًا من تطابق `slot_id` و `key_version` وسقوف `wrapped_dek` والنص المشفّر وحساب طول **البيانات المرتبطة الإضافية (`AAD`)**؛ هذا يمنع **هجوم استنزاف الذاكرة (`OOM DoS`)** ونداءات العتاد المهدورة.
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

### 4. تكامل `SigningKey` العام لربط أي مقبض `HSM` بخادم `rustls`

لتسليم مقبض التوقيع `Pkcs11Key` (أو أي موقّع `HSM` يطبّق `Signer + Clone + 'static`) إلى إعدادات خادم `rustls` دون تضارب بين خوارزمية الموقّع وما يُعلَن للخادم، نشتق `SignatureAlgorithm` من `signer.scheme()` ونتحقّق من دعمها عند الإنشاء داخل `HsmSigningKey::try_new`:

```rust
// [خارجي: يتطلب حزمة rustls مع Pkcs11Key المعرَّف أعلاه]
use rustls::{
    SignatureAlgorithm, SignatureScheme,
    sign::{Signer, SigningKey},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HsmKeyError {
    UnsupportedScheme(SignatureScheme),
}

fn algorithm_for_scheme(scheme: SignatureScheme) -> Option<SignatureAlgorithm> {
    match scheme {
        SignatureScheme::ED25519 => Some(SignatureAlgorithm::ED25519),
        SignatureScheme::ED448 => Some(SignatureAlgorithm::ED448),
        SignatureScheme::ECDSA_NISTP256_SHA256
        | SignatureScheme::ECDSA_NISTP384_SHA384
        | SignatureScheme::ECDSA_NISTP521_SHA512 => Some(SignatureAlgorithm::ECDSA),
        SignatureScheme::RSA_PSS_SHA256
        | SignatureScheme::RSA_PSS_SHA384
        | SignatureScheme::RSA_PSS_SHA512
        | SignatureScheme::RSA_PKCS1_SHA256
        | SignatureScheme::RSA_PKCS1_SHA384
        | SignatureScheme::RSA_PKCS1_SHA512 => Some(SignatureAlgorithm::RSA),
        _ => None,
    }
}

#[derive(Debug)]
struct HsmSigningKey<S> {
    signer: S,
    algorithm: SignatureAlgorithm,
}

impl<S: Signer> HsmSigningKey<S> {
    fn try_new(signer: S) -> Result<Self, HsmKeyError> {
        let scheme = signer.scheme();
        let algorithm =
            algorithm_for_scheme(scheme).ok_or(HsmKeyError::UnsupportedScheme(scheme))?;
        Ok(Self { signer, algorithm })
    }
}

impl<S: Signer + Clone + 'static> SigningKey for HsmSigningKey<S> {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&self.signer.scheme())
            .then(|| Box::new(self.signer.clone()) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}
```

**كيف يمنع `HsmSigningKey<S>` تضارب الخوارزمية دون استنساخ المفتاح الخاص؟** يتحقّق الباني `try_new` مرةً واحدةً من مطابقة `signer.scheme()` إلى `SignatureAlgorithm` الموافق، سواء `Ed25519` أو توقيع المنحنى الإهليلجي (`ECDSA`) أو `RSA`، ويرفض أي مخطط غير مدعوم بفشل مغلق، فتُعيد `algorithm()` دائمًا الخوارزمية المطابقة للموقّع بينما تستنسخ `choose_scheme` المقبض المشترك فقط.

وللاطّلاع على التطبيق الملموس المخصّص لخوارزمية Ed25519 وحدها في مصافحة `TLS 1.3` كاملة، راجع `VaultEd25519Key` في [`examples/level-11-security/src/tls_signer.rs`](../examples/level-11-security/src/tls_signer.rs) و[`tests/tls_handshake_tests.rs`](../examples/level-11-security/tests/tls_handshake_tests.rs).

---

- اعتمد حزم Rust النقية للنقل: **`rustls`** (`TLS 1.3` بـ `1-RTT` و`Transcript Hash` و`mTLS`)، و **`quinn`** (`QUIC` بلا HoL Blocking مع `CID`)، و **`snow`** (`Noise_XX`/`IK`/`NK` بمقاومة `KCI`).
- أبقِ المفاتيح الخاصة داخل **`HSM`/`TPM 2.0`/`PKCS#11`** (`CKA_EXTRACTABLE=FALSE` و`CKA_SENSITIVE=TRUE` و`PCR Sealing` و`Envelope Encryption`) عبر مقابض معتمة (`Box<dyn Signer>`)، واستبدل `Arc<Mutex<Session>>` بـ **`Session Pool`** في الإنتاج مع تجنّب `fork()` بعد `C_Initialize`.
- لا تستخدم `0-RTT` للعمليات غير المتكافئة التكرار، وطبّق سقوف معدل التوقيع وسياسات `TPM` وسجلات التدقيق للحد من خطر `Signing Oracle`.

**المصادر:** [`rustls`](https://github.com/rustls/rustls) ([RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446))، [`quinn`](https://github.com/quinn-rs/quinn) ([RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000))، [Noise Protocol](https://noiseprotocol.org/) ([`snow`](https://docs.rs/snow/))، [`cryptoki`](https://docs.rs/cryptoki/) ([`PKCS#11`](https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.0/pkcs11-base-v3.0.html)) & [`tss-esapi`](https://docs.rs/tss-esapi/) ([TPM 2.0](https://trustedcomputinggroup.org/resource/tpm-library-specification/))، [`zeroize`](https://docs.rs/zeroize/) | **السابق:** [11.2 دفاعات الذاكرة والقنوات الجانبية](02-memory-mitigations-and-side-channels.md) | **التالي:** [11.4 داخليات Linux المتقدمة](04-advanced-linux-internals-io-uring-and-isolation.md) | **الدليل:** [دليل المستوى](./README.md)
