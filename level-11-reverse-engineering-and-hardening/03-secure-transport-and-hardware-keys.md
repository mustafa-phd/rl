# 11.3 النقل الآمن (`TLS 1.3`, `QUIC`, `Noise`) وإدارة المفاتيح العتادية (`HSM` / `TPM` / `PKCS#11`)

حتى مع تشفير النقل الحديث (**`rustls`** لـ TLS 1.3، و **`quinn`** لـ QUIC، و **`snow`** لبروتوكول Noise)، يظل حفظ المفتاح الخاص في ذاكرة العملية (**RAM**) نقطة ضعف قاتلة عند تسرّب الذاكرة؛ الحل المؤسسي هو إبقاء المفتاح **داخل العتاد (`HSM` / `TPM 2.0` / `PKCS#11`)** والتعامل معه في Rust عبر **مقبض توقيع معتم (Opaque Signing Handle)**.

**خريطة الدرس:** نبدأ بحدّ العزل العتادي بين ذاكرة العملية (`RAM`) وسيليكون `HSM`/`TPM` (لماذا نحتاج مقبضًا معتمًا بدل مفتاح خام)، ثم نفكّك تراكيب Rust (`Box<dyn Signer>`، `Arc<Mutex<Session>>`، ودلالات النقل `E0382`) ونطبّق مقبض مفتاح عتادي وربطه بـ `rustls` عبر `cryptoki`، ثم نغوص في معمارية **TLS 1.3** و**QUIC** و**Noise** وتفاصيل **TPM 2.0** و**Envelope Encryption** ونموذج تهديد **Signing Oracle**.

> **حدود الملكية والترابط المنهجي:**
> - **نطاق `11.3`:** المرجع القياسي للنقل الآمن (**TLS 1.3**، **QUIC**، **Noise**) وداخليات المفاتيح العتادية (`HSM`/`TPM 2.0`/`PKCS#11`).
> - **مراجع المستوى 9:** لتأطير السلك و`Cursor<'a>` و`MTU`/`MSS` راجع [الدرس 9.1](../level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md)، ولتشفير `AEAD` المغلَّف (`Wrap-Before-Encrypt`) راجع [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md).

## النموذج الذهني: حدّ العزل بين ذاكرة Rust (`RAM`) وسيليكون العتاد (`HSM`/`TPM`)

قبل كتابة أي سطر من كود التوقيع، انظر إلى القاعدة الذهبية التي تفصل بين **ذاكرة عملية Rust** (القابلة للقراءة عند ثغرة تسريب أو `Core Dump`) وبين **سيليكون العتاد** (`HSM` / `TPM 2.0`):

```text
  Process RAM (Rust / rustls)                 │  Hardware Silicon Boundary (HSM / TPM 2.0)
+-------------------------------------------+ │ +------------------------------------------+
| Pkcs11Key { session, key: ObjectHandle }  | │ | Private Key / KEK                        |
|   (مقبض معتم فقط — صفر بايتات سرّية)       | │ | (CKA_EXTRACTABLE=FALSE, SENSITIVE=TRUE)  |
+-------------------+-----------------------+ │ +--------------------+---------------------+
                    │ C_Sign(CertificateVerify)                      ▲
                    │ أو C_WrapKey(DEK)                              │ لا يغادر السيليكون أبدًا
                    └─────────────────────────┼──────────────────────┘
                                              │
  DEK (32B في RAM) ──▶ تشفير سريع AEAD ──▶ Ciphertext + wrapped_dek ──▶ Zeroizing::drop(DEK)
```

عند إنشاء المفتاح الخاص داخل HSM بخصائص **`CKA_EXTRACTABLE = FALSE`** و **`CKA_SENSITIVE = TRUE`**، لا يرى برنامج Rust بايتات المفتاح أبدًا؛ بل يحتفظ فقط بـ **مقبض معتم (`ObjectHandle` أو `slot_id`)** ويرسل رسالة التوقيع إلى العتاد ليعود التوقيع وحده.

## التأسيس اللغوي: المقابض المعتمة، `Box<dyn Signer>`، و `Arc<Mutex<Session>>`

قبل قراءة مثالي المحاكاة وربط `rustls` عبر `cryptoki`، افهم لماذا نختار هذه الأنواع بالذات لحراسة المفاتيح العتادية:

- **`Box<dyn Signer>` (كائن سمة مملوك على الكومة):** الدالة `SigningKey::choose_scheme` تُعيد مُوقِّعًا يختاره التطبيق وقت التشغيل (قد يكون `Pkcs11Key` أو مفتاح `TPM` أو مفتاح برمجي) دون أن تعرف `rustls` حجمه وقت الترجمة. بخلاف `&dyn` المستعار في الدرس 11.1، فإن **`Box<dyn Signer>`** يملك الكائن على الـ Heap مع مؤشر سمين `(data_ptr, vtable_ptr)` فتستطيع `rustls` نقله والاحتفاظ به طوال مدة المصافحة ثم تحريره تلقائيًا عند `Drop`.
- **`Arc<Mutex<Session>>` (ملكية مشتركة آمنة للخيوط + تعديل داخلي حصري):** خادم `rustls` يعالج مئات مصافحات TLS بالتوازي عبر خيوط متعددة، بينما جلسة PKCS#11 (`Session`) ليست آمنة للاستدعاء المتزامن المباشر (`!Sync`). لذلك نجمع بين طبقتين:
  - **`Arc`** (عدّاد مراجع ذرّي): يتيح مشاركة الجلسة نفسها عبر كل `Pkcs11Key` يُنشأ في `choose_scheme` عبر `Arc::clone(&self.session)` (نسخ مؤشر وزيادة عدّاد فقط بلا فتح جلسة HSM جديدة).
  - **`Mutex`**: يضمن دخول خيط واحد فقط في اللحظة الواحدة لتنفيذ `session.sign(...)` داخل العتاد، ويحوّل التعديل المشترك إلى استبعاد متبادل آمن وقت التشغيل.
  - **تحذير إنتاجي (`Session Pool` و `fork()`):** تغليف جلسة واحدة في `Arc<Mutex<Session>>` يُسلسِل (**serialize**) جميع مصافحات TLS على خيط واحد في اللحظة، ما يخلق عنق زجاجة حادًا في عدد الاتصالات بالثانية (**CPS**). في الإنتاج، استخدم **مجمّع جلسات HSM (`Session Pool`)** لتوزيع التوقيعات بالتوازي عبر جلسات متعددة، واحذر من استدعاء `fork()` بعد `C_Initialize` مع مكتبات `PKCS#11` لأن مواصفة PKCS#11 تُبطل الجلسات والمقابض الموروثة في العملية الابنة وتتطلب إعادة تهيئة نظيفة.
- **`&'static str`:** مرجع لسلسلة نصية تعيش طوال عمر البرنامج (مخزَّنة في `.rodata` بلا أي تخصيص Heap)، مثالي لتسميات المفاتيح الثابتة (`"tls-server-ed25519"`) ورسائل الأخطاء الثابتة في المسارات الحرجة.
- **دلالات النقل (`Move Semantics` — `E0382`):** عدم اشتقاق `Copy` أو `Clone` على `VaultKeyRef` يجعل المقبض **موردًا فريدًا** يُنقل مرة واحدة فقط؛ أي محاولة لتكراره عبر مسارين متوازيين يوقفها المترجم فورًا بالخطأ `E0382`.

لرؤية بنية المقبض المعتم الخالي من أي بايتات سرّية قبل بناء محاكاة `HSM` الكاملة:

```rust
struct VaultKeyRef { slot_id: u32, key_label: &'static str } // بلا Copy/Clone ولا بايتات سرّية

let handle = VaultKeyRef { slot_id: 1, key_label: "tls-server-ed25519" };
assert_eq!((handle.slot_id, handle.key_label), (1, "tls-server-ed25519"));
```

## مثال عملي: مقبض مفتاح عتادي معتم (`HSM`/`PKCS#11`) يمنع خروج المفتاح إلى RAM

يحاكي المثال التالي وحدة `MockVault` تحتفظ بالمفتاح داخلها دون أي دالة `export_key()`، ولا تسمح لبرنامج Rust إلا بطلب التوقيع عبر المقبض المعتم `VaultKeyRef`:

```rust
// مقبض معتم — بلا بايتات سرية ولا Clone/Copy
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

// محاكاة HSM/TPM: لا توجد دالة export_key()
struct MockVault {
    internal_secret: u64,
}

impl HardwareSigner for MockVault {
    fn attest_digest(&self, handle: &VaultKeyRef, digest: &[u8; 32]) -> Result<[u8; 8], &'static str> {
        if handle.slot_id != 1 || handle.key_label.is_empty() {
            return Err("unknown vault slot");
        }
        let acc = digest.iter().fold(self.internal_secret ^ handle.slot_id as u64, |a, &b| a.rotate_left(5) ^ b as u64);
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

### ربط `rustls::sign::SigningKey` بوحدة `HSM` عبر `cryptoki` (`PKCS#11`)

لتبقية المفتاح الخاص محتجزًا داخل وحدة الأمن العتادية (`HSM`) دون استخراجه إلى ذاكرة العملية، ننفّذ سمة `rustls::sign::SigningKey` بحيث تفوّض عملية التوقيع مباشرةً عبر جلسة `PKCS#11`:

```rust
// [خارجي: يتطلب حزمتي rustls و cryptoki (PKCS#11)]
use std::sync::{Arc, Mutex};
use cryptoki::{
    mechanism::{eddsa::{EddsaParams, EddsaSignatureScheme}, Mechanism},
    object::ObjectHandle,
    session::Session,
};
use rustls::{sign::{Signer, SigningKey}, SignatureAlgorithm, SignatureScheme};

// مقبض معتم فقط — بلا مفتاح في RAM
#[derive(Debug)]
struct Pkcs11Key {
    session: Arc<Mutex<Session>>,
    key: ObjectHandle,
}

impl Signer for Pkcs11Key {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let session = self.session.lock().map_err(|_| rustls::Error::General("PKCS#11 session lock failed".into()))?;
        session
            .sign(&Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure)), self.key, msg)
            .map_err(|_| rustls::Error::General("PKCS#11 sign failed".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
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

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}
```

> **حزمة عملية:** جرّب مصافحة `Noise_XX` (`snow`) وتصفير الأسرار في [`examples/level-11-security`](../examples/level-11-security).
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `verify_pinned_fingerprint` وحارس الأسرار `SecretBuf` (بتفويض التصفير المتطاير إلى حزمة `stack-buf-primitives`) في [`ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-11-hardening`.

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

**لماذا يفشل؟** عدم اشتقاق `Copy`/`Clone` يفرض الملكية الحصرية على مسار التوقيع (فيُطلق المترجم **`E0382`** عند ثاني استخدام لـ `h`)، وغياب أي حقل يحمل بايتات المفتاح يمنع استخراجه إلى RAM أو طباعته في السجلات.

---

## تشريح بروتوكولات النقل الآمن بعمق (`TLS 1.3`، `QUIC`، و `Noise`)

### 1. **TLS 1.3** (`rustls` — RFC 8446)

- **مصافحة `1-RTT` وتشفير مبكّر:** يرسل العميل `ClientHello` متضمنًا حصته العابرة `key_share` (مثل X25519 أو هجين `X25519MLKEM768`) في الدورة الأولى؛ يردّ الخادم فورًا بـ `ServerHello + key_share` ثم يشفّر بقية المصافحة (`EncryptedExtensions`، `Certificate`، `CertificateVerify`، `Finished`) بمفاتيح مصافحة عابرة (**Forward Secrecy** إلزامية — أُلغي تبادل مفاتيح RSA الثابت نهائيًا).
- **بصمة المصافحة (`Transcript Hash`) وبنية مدخل `CertificateVerify`:**
  - يحسب الطرفان تجزئة تراكمية لجميع رسائل المصافحة المتبادلة (`Transcript-Hash`) لمنع أي تعديل أو خفض إصدار (**Downgrade Attack**).
  - لا يوقّع الخادم على `Transcript-Hash` الخام مباشرةً؛ بل يبني `rustls` مدخل التوقيع المُركَّب وفق RFC 8446 §4.4.3 ثم يمرّره إلى `Signer::sign(msg)`:
    ```text
    CertificateVerify_input =
        [0x20; 64]                              // 64 بايت مسافة (فصل سياق ضد توقيعات TLS 1.2 القديمة)
        || b"TLS 1.3, server CertificateVerify" // سلسلة السياق (أو client لـ mTLS)
        || [0x00]                               // فاصل صفري
        || Transcript-Hash(Handshake Context, Certificate)
    ```
  - لذلك ترسل `rustls` هذا المدخل المركّب للـ HSM عبر `Signer::sign(msg)`، ولا يحتاج التطبيق لإعادة بنائه يدويًا.
- **المصادقة المتبادلة (`mTLS`) وشفافية الشهادات (`Certificate Transparency — CT`):**
  - في **`mTLS`** يرسل الخادم `CertificateRequest` فيقدّم العميل شهادته وتوقيع `CertificateVerify` الخاص به (مثالي لاتصال الخدمات الداخلية `Service-to-Service`). وللتعامل مع إبطال الشهادات دون كلفة أو تسريب خصوصية استعلامات CRL/OCSP التقليدية، يُعتمد حديثًا **`OCSP Stapling`** أو إصدار **شهادات قصيرة العمر (`Short-Lived Certificates`)** عبر هويات أعباء العمل مثل **`SPIFFE`/`SPIRE`** تُدوَّر تلقائيًا كل دقائق أو ساعات.
  - **`Certificate Transparency`** يُلزم هيئات الشهادات (CAs) بتسجيل كل شهادة عامة في سجلات إلحاق-فقط (**Append-Only Merkle Logs**) وإرفاق **SCTs**، مما يكشف فورًا أي شهادة مزوّرة أصدرتها CA مخترقة.

### 2. **QUIC** (`quinn` — RFC 9000)

- **تعدّد التدفقات بلا اختناق رأس الطابور (`No TCP HoL Blocking`):** في HTTP/2 فوق TCP، ضياع حزمة واحدة يوقف تسليم **جميع** التدفقات في النواة حتى يُعاد إرسالها. في QUIC (فوق UDP مع TLS 1.3 مدمج في طبقة النقل)، كل تدفق (`Stream`) مستقل؛ فضياع حزمة في التدفق A لا يوقف التدفق B.
- **الانتقال السلس عبر معرّف الاتصال (`Connection ID Migration`):** يُعرَّف اتصال QUIC بـ **Connection ID (CID)** عشوائي وليس برباعية `(src_ip, src_port, dst_ip, dst_port)`؛ فعند انتقال الهاتف من Wi-Fi إلى 5G يستمر الاتصال بلا إعادة مصافحة TLS!
- **ميكانيكا هجوم إعادة `0-RTT` (`0-RTT Replay Attack`) وضوابطه:**
  - عند استئناف جلسة سابقة، يسمح `0-RTT` للعميل بإرسال بيانات تطبيق مشفّرة مع أول حزمة قبل استلام رد الخادم (بمفتاح مشتق من تذكرة الجلسة السابقة).
  - **كيف يهاجم الخصم؟** يلتقط حزمة الـ `0-RTT` الأولى من الشبكة ويعيد إرسالها للخادم (أو لخادم آخر في نفس العنقود)؛ يقبلها الخادم وينفّذ الطلب **مرتين**!
  - **الضوابط الإلزامية:** (1) حصر `0-RTT` في طلبات **متكافئة التكرار (`Idempotent`)** فقط (مثل `GET` بلا أثر جانبي — ممنوع تمامًا للتحويلات المالية أو `POST` غير المحمي بمفتاح Idempotency)، (2) **تذاكر جلسة أحادية الاستخدام (`Single-Use Tickets`)**، و (3) **سجلات حظر زمنية (`Strike Registers` + نافذة عمر قصيرة)** لرفض التذاكر المعاد إرسالها.

### 3. **Noise Protocol** (`snow`) — أنماط المصافحة ومقاومة **KCI**

يوفر إطار **Noise** مصافحات خفيفة وحتمية بلا شهادات X.509 ولا سلسلة CA، وهو ما تعتمده **WireGuard** وحزمتنا العملية [`examples/level-11-security/src/noise_transport.rs`](../examples/level-11-security/src/noise_transport.rs):

| النمط | تدفق الرسائل (`e`=عابر، `s`=ثابت) | ماذا يعرف المبادر مسبقًا؟ | متى تختاره؟ |
| --- | --- | --- | --- |
| **`Noise_XX`** | `-> e`, `<- e, ee, s, es`, `-> s, se` | لا يعرف المفتاح الثابت للخادم مسبقًا | مصادقة متبادلة ديناميكية (مثل `examples/level-11-security`) مع التحقق من المفتاح المثبّت بعد المصافحة |
| **`Noise_IK`** | `-> e, es, s, ss`, `<- e, ee, se` | يعرف المفتاح العام الثابت للخادم مسبقًا | **1-RTT** (أسلوب WireGuard): أنفاق VPN وخدمات مقترنة بمفاتيح مثبّتة (`Pinned Keys`) |
| **`Noise_NK`** | `-> e, es`, `<- e, ee` | يعرف المفتاح العام الثابت للخادم فقط | عميل مجهول الهوية يتصل بخادم موثَّق بمفتاح مثبّت |

- **مقاومة انتحال الهوية بعد تسريب المفتاح (`KCI Resistance — Key Compromise Impersonation`):**
  - **آلية الحماية في `Noise_XX` و `Noise_IK`:** حتى لو سرق مهاجم المفتاح الثابت الطويل الأمد للضحية `A`، لا يستطيع انتحال شخصية طرف آخر `B` تجاه `A`؛ لأن اشتقاق مفاتيح الجلسة يمزج ناتج تبادل **المفاتيح العابرة (`ee` و `se`/`es`)** الذي يتطلب معرفة المفتاح الثابت لـ `B`، مما يوفر حماية أقوى من مخططات المصادقة الساذجة.
  - **قيد حرج في `Noise_IK` و `Noise_NK`:** حمولة الرسالة الأولى في `Noise_IK` (`0-RTT` payload) **معرّضة لهجوم KCI** وفق مواصفة إطار Noise القسم **7.6** (*Source Authentication Level 1*) إلى أن تمزج الرسالة الثانية عملية `se`؛ أما `Noise_NK` فمصمَّم لعميل مجهول الهوية بلا مفتاح ثابت للعميل.
- **التأطير على السلك (`TCP Framing`) وتصفير النص الصريح (`Zeroizing`):** رسائل Noise هي إطارات منفصلة (`Vec<u8>` بحد أقصى `65535` بايت) وليست تدفق بايتات خام؛ لذا عند نقلها فوق **TCP** اقرن كل رسالة ببادئة طول **`u16` Big-Endian** (كما في [الدرس 9.1](../level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md)). وعند حمل بيانات حساسة، غلّف النص المفكوك (`plaintext`) في `zeroize::Zeroizing<Vec<u8>>` لتصفير الذاكرة تلقائيًا عند `Drop`.
- **تثبيت هوية الطرف المقابل فور اكتمال `Noise_XX`:** مباشرةً بعد انتهاء المصافحة، اقرأ `remote_static_public_key()` وقارنها بالمفتاح المثبّت بزمن ثابت عبر `subtle::ConstantTimeEq` (تمامًا كما في `hardening::verify_pinned_fingerprint` داخل `examples/level-11-security`) قبل تبادل أي بيانات تطبيق.

## مقارنة بروتوكولات النقل الآمن وطبقات حماية المفاتيح في Rust

| التقنية / الحزمة | الدور الأمني | متى تختارها؟ |
| --- | --- | --- |
| **`rustls`** (**TLS 1.3**) | نقل TCP موثَّق بلا C/OpenSSL مع واجهة `SigningKey` مخصصة لـ HSM | خوادم HTTPS و gRPC و mTLS الإنتاجية |
| **`quinn`** (**QUIC**) | نقل فوق UDP مشفّر بـ TLS 1.3 بلا Head-of-Line Blocking وتبديل شبكة سلس (`CID`) | شبكات متقلبة، HTTP/3، ووصلات منخفضة الكمون |
| **`snow`** (**Noise Protocol**) | مصافحات خفيفة بلا X.509: `Noise_XX` و `Noise_IK` (بمقاومة KCI بعد اكتمال المصافحة) بالإضافة إلى `Noise_NK` لعميل مجهول الهوية | شبكات P2P، أنفاق VPN مخصصة، وخدمات مقترنة |
| **`cryptoki` (`PKCS#11`) / `tss-esapi` (`TPM 2.0`)** | تنفيذ التوقيع وفك التشفير داخل شريحة TPM أو HSM معزول | مفاتيح الجذر (Root CA)، هويات الأجهزة، ومفاتيح TLS الحساسة |

---

## حفظ المفاتيح العتادية بعمق (`HSM` / `TPM 2.0` / `PKCS#11`)

### 1. خصائص `PKCS#11` الإلزامية (`CKA_EXTRACTABLE` و `CKA_SENSITIVE`)

عند توليد مفتاح خاص داخل HSM عبر `PKCS#11`، القاعدتان اللتان تمنعان خروجه من السيليكون هما:
- **`CKA_EXTRACTABLE = FALSE`:** يمنع العتاد تغليف المفتاح أو تصديره (`C_WrapKey`) حتى بصيغة مشفّرة.
- **`CKA_SENSITIVE = TRUE`:** يمنع قراءة بايتات المفتاح الخام عبر `C_GetAttributeValue` — ولا يمكن عكس هاتين الصفتين بعد إنشاء المفتاح (خصائص وحيدة الاتجاه).

### 2. ختم المفاتيح والإثبات عن بُعد في **`TPM 2.0`** (`PCR Sealing` & `Remote Attestation`)

- **سجلات تكوين المنصة (`PCR 0..23`) والإقلاع المُقاس (`Measured Boot`):** أثناء إقلاع الجهاز، يمدّد كل مكوّن (UEFI Firmware -> Bootloader -> نواة Linux -> initrd) تجزئة المكوّن التالي في سجل `PCR` عبر عملية وحيدة الاتجاه: `PCR_new = SHA256(PCR_old || measurement)`؛ أي تعديل لبتّ واحد في النواة يغيّر قيمة الـ PCR بالكامل.
- **ختم المفاتيح (`PCR Sealing`):** يُختم المفتاح السري داخل TPM بسياسة تشترط تطابق قيم `PCR` محددة؛ إذا عبث مهاجم بالقرص أو بدّل النواة، ترفض شريحة TPM فك ختم المفتاح (**Unseal**) نهائيًا.
- **الإثبات عن بُعد (`Remote Attestation`):** لإثبات سلامة الخادم لجهة تحقّق خارجية (Verifier)، يرسل المُتحقّق رقمًا عشوائيًا طازجًا (**Nonce**) لمنع الإعادة، فتصدر شريحة TPM تقرير **`TPM2_Quote`** يحوي قيم الـ PCRs والـ Nonce موقّعًا بـ **مفتاح الإثبات (`AK`)** المرتبط بسلسلة شهادة **مفتاح التزكية العتادي (`EK`)** المحروق في المصنع.

### 3. التشفير المغلَّف (`Envelope Encryption: KEK / DEK`)

كما أوضح مخطط حدّ العزل العتادي في بداية الدرس، فإن وحدات HSM و TPM بطيئة نسبيًا (مئات إلى آلاف العمليات/ثانية) ولا تصلح لتشفير غيغابايتات من البيانات مباشرةً. النمط المؤسسي القياسي هو **التشفير المغلَّف**:
1. يولّد تطبيق Rust مفتاح بيانات عشوائي فريدًا (**`DEK`**) في الذاكرة لتشفير البيانات بسرعة عبر **AEAD** (`AES-256-GCM` أو `ChaCha20-Poly1305`).
2. يرسل `DEK` الصغير (32 بايت) إلى HSM/TPM/KMS لتغليفه بمفتاح التشفير الرئيسي غير القابل للتصدير (**`KEK`**) فتنتج `wrapped_dek`.
3. يُخزَّن `wrapped_dek` بجوار النص المشفّر، ويُصفَّر `DEK` فورًا من RAM عبر `zeroize` (`Zeroizing`).

### 4. حراسة الأسرار العابرة في RAM (التصفير المقاوم لـ `DSE` وحجب `Debug`)

حتى مع إبقاء `KEK` داخل HSM/TPM، تمرّ أسرار مؤقتة عبر ذاكرة العملية — مثل مفتاح البيانات **`DEK`** أثناء التشفير المغلَّف، والنص المفكوك بعد مصافحة **`Noise_XX`**، ورموز التفويض العابرة. تصفير هذه الشرائح بـ `fill(0)` أو `black_box` وحده لا يضمن مقاومة حذف الكتابة الميتة (`DSE`)؛ بل يلزم تفويض المسح إلى كتابة متطايرة معزولة ومدقَّقة (راجع [الدرس 11.2](02-memory-mitigations-and-side-channels.md)):

- **حارس النطاق المستعار (`SecretBuf<'a>` في [`exercises/ex-11-hardening/src/lib.rs`](../exercises/ex-11-hardening/src/lib.rs)):** يمسك استعارة حصرية `&'a mut [u8]`، وعند خروج النطاق (طبيعيًا أو عبر `?` أو `panic unwind`) يفوّض `Drop::drop` التصفير إلى **`stack_buf_primitives::volatile_zeroize`** التي تعزل `core::ptr::write_volatile` و `compiler_fence(Ordering::SeqCst)` مع إبقاء حزمة التطبيق تحت `#![forbid(unsafe_code)]`.
- **حجب `fmt::Debug` الإلزامي:** تنفيذ `fmt::Debug` يدويًا لإخراج `"SecretBuf([REDACTED])"` في المختبر — أو `"SecretBuffer([REDACTED])"` في الحزمة المرجعية لأن `SecretMaterial` اسم مستعار للنوع `SecretBuffer` — يمنع تسريب `DEK` أو رموز الجلسات في سجلات أخطاء TLS أو مقاطع `tracing`/`OTLP`.
- **الحاويات المملوكة في الإنتاج:** للمخازن المملوكة متغيرة الطول (`Vec<u8>`) استخدم **`zeroize::Zeroizing`** (كما في `SecretMaterial` داخل [`examples/level-11-security/src/hardening.rs`](../examples/level-11-security/src/hardening.rs)) الذي يصفّر السعة الاحتياطية أيضًا عند التحرير.

### 5. نموذج تهديد **Signing Oracle** (حدود الحماية العتادية)

العتاد (`HSM`/`TPM`) يمنع **استخراج المفتاح (`Key Exfiltration`)**، لكنه **لا يمنع عملية مخترَقة على نفس الخادم من استدعاء `sign()` لتوقيع بيانات مزوّرة (`Signing Oracle`)**! لإغلاق هذا التهديد طبّق أربع طبقات:
- **تحديد المعدل (`Rate Limiting`):** سقف صارم لعدد التوقيعات في الثانية/الساعة لإبطاء أي استغلال وكشفه مبكرًا.
- **سياسات تفويض TPM (`Authorization Policies`):** ربط استخدام المفتاح بقيم `PCR` صالحة + جلسة مصادقة PIN/HMAC + `PolicyCommandCode` يقيّد العمليات المسموحة.
- **فصل النطاق (`Domain Separation`):** مفتاح خاص لتوقيع TLS يختلف عن مفتاح توقيع الشهادات أو التحديثات، فلا يمكن استخدام توقيع TLS في سياق آخر.
- **سجلات تدقيق مقاومة للتلاعب (`Audit Logging`):** تسجيل كل عملية توقيع مع الطابع الزمني وهوية الطالب والملخّص خارج الجهاز المخترَق.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `rustls::sign::SigningKey` + `PKCS#11` أفضل من ملف `.pem`؟** يُرسَل للـ HSM **مدخل التوقيع المُركَّب لرسالة `CertificateVerify` المتضمِّن بصمة المصافحة (Transcript Hash)** وليس مجرّد بصمة خام بطول 32 بايت؛ وحتى لو اخترق المهاجم ذاكرة العملية لا يستطيع سرقة المفتاح الخاص وتشغيل خادم مزوّر!
- **حدود HSM/TPM:** العتاد يمنع **استخراج المفتاح (Key Exfiltration)**، لكنه لا يمنع عملية مخترَقة من طلب توقيعات (**Signing Oracle**)؛ لذا قيّد الوصول بسياسات TPM وسقوف المعدل والتدقيق المستقل.
- **متى لا يكفي `Noise_XX` وحده؟** `Noise_XX` يشفّر القناة ويكشف المفتاح العام الثابت للطرف المقابل، لكنه **لا يتحقق من هويته تلقائيًا** ما لم تقارن `remote_static_public_key()` بقائمة مفاتيح مثبّتة (`verify_pinned_key` أدناه، أو `verify_pinned_fingerprint` في مختبر [`exercises/ex-11-hardening/src/lib.rs`](../exercises/ex-11-hardening/src/lib.rs)) بزمن ثابت!

## خطأ شائع

> **الخطأ:** تفعيل `0-RTT` في TLS 1.3 أو QUIC لطلبات غير متكافئة التكرار (مثل تحويل مالي)، أو تعطيل التحقق من اسم المضيف (Hostname Verification)، أو إغفال فحص `remote_static` بعد مصافحة `Noise_XX`.
> **التصحيح:** بيانات `0-RTT` قابلة لهجوم الإعادة (**Replay Attack**) فلا تستخدمها إلا لعمليات قراءة آمنة (`GET` idempotent) مع تذاكر أحادية الاستخدام، ودع `rustls` يفرض التحقق الكامل من الشهادات (أو ثبّت المفاتيح في `Noise_IK` / بعد `Noise_XX` بمقارنة ثابتة الزمن).

## توقّع النتيجة

في `Noise_IK` (مفتاح الخادم الثابت معروف مسبقًا)، ماذا تُرجع دالة التحقق من البصمة عند تطابق المفتاح وعند تزويره؟

```rust
fn verify_pinned_key(expected: &[u8; 4], received: &[u8; 4]) -> bool {
    expected.iter().zip(received).fold(0u8, |acc, (&a, &b)| acc | (a ^ b)) == 0
}
println!("{} | {}", verify_pinned_key(&[1, 2, 3, 4], &[1, 2, 3, 4]), verify_pinned_key(&[1, 2, 3, 4], &[1, 2, 3, 9]));
```

<details><summary>تحقق من توقعك</summary>

ستطبع **`true | false`**؛ تثبيت المفتاح العام مع مقارنة ثابتة الزمن يُسقط هجوم الرجل في المنتصف (**MITM**) فورًا بلا اعتماد على سلسلة CA خارجية.

> **تنبيه إنتاجي (`verify_pinned_key`):** طيّ `XOR`/`OR` اليدوي هنا يوضّح الفكرة بلا تبعيات، **لكنّ LLVM قد يُحسّنه إلى مقارنة ذات دائرة قصر (short-circuiting) أو `memcmp`** فيسرّب التوقيت؛ في الإنتاج استخدم `subtle::ConstantTimeEq` كما في `verify_pinned_fingerprint` داخل [`examples/level-11-security/src/hardening.rs`](../examples/level-11-security/src/hardening.rs).
</details>

## تحدي

أضف حدًا أقصى للتوقيعات (`max_ops: u32`) لمنع استغلال الـ HSM كـ **Signing Oracle** بحيث يُرجع `Err("rate limit exceeded")` عند تجاوز السقف، واختبر نجاح توقيعين وفشل الثالث.

<details><summary>الحل المقترح</summary>

```rust
struct RateLimitedHsm { secret: u64, ops: u32, max_ops: u32 }
impl RateLimitedHsm {
    fn sign(&mut self, msg: u64) -> Result<u64, &'static str> {
        if self.ops >= self.max_ops { return Err("rate limit exceeded"); }
        self.ops += 1;
        let mixed = (msg ^ self.secret.rotate_left(13)).wrapping_add(0x9E37_79B9_7F4A_7C15);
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

- اعتمد حزم Rust النقية للنقل: **`rustls`** (TLS 1.3 بـ `1-RTT` و `Transcript Hash` و mTLS)، **`quinn`** (QUIC بلا HoL Blocking مع `CID Migration`)، و **`snow`** (`Noise_XX` و `Noise_IK` بمقاومة KCI بعد اكتمال المصافحة، و `Noise_NK` لعميل مجهول الهوية).
- أبقِ المفاتيح الخاصة داخل **`HSM`/`TPM 2.0`/`PKCS#11`** (`CKA_EXTRACTABLE=FALSE`، `CKA_SENSITIVE=TRUE`، `PCR Sealing`، و`Envelope Encryption`) عبر مقابض معتمة (`Box<dyn Signer>`) بلا تصدير لـ RAM، واستبدل `Arc<Mutex<Session>>` بـ **`Session Pool`** في الإنتاج مع تجنّب `fork()` بعد `C_Initialize`.
- لا تستخدم `0-RTT` للعمليات غير المتكافئة التكرار، وطبّق سقوف معدل التوقيع وسياسات TPM وسجلات التدقيق للحد من خطر **Signing Oracle**.

**المصادر:** [`rustls`](https://github.com/rustls/rustls) ([RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446))، [`quinn`](https://github.com/quinn-rs/quinn) ([RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000))، [Noise Protocol](https://noiseprotocol.org/) ([`snow`](https://docs.rs/snow/))، [`cryptoki`](https://docs.rs/cryptoki/) ([`PKCS#11`](https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.0/pkcs11-base-v3.0.html)) & [`tss-esapi`](https://docs.rs/tss-esapi/) ([TPM 2.0](https://trustedcomputinggroup.org/resource/tpm-library-specification/))، [`zeroize`](https://docs.rs/zeroize/) | **السابق:** [11.2 دفاعات الذاكرة والقنوات الجانبية](02-memory-mitigations-and-side-channels.md) | **التالي:** [11.4 داخليات Linux المتقدمة](04-advanced-linux-internals-io-uring-and-isolation.md) | **الدليل:** [دليل المستوى](./README.md)
