# 9.3 التهديدات الكمّية والتشفير ما بعد الكمّي (`Quantum Threats & PQC`)

الحاسوب الكمّي واسع النطاق القادر على تصحيح الأخطاء (**`CRQC`**) يكسر خوارزميات المفتاح العام الكلاسيكية (`RSA` و `DH` و `X25519` و `Ed25519`) عبر **خوارزمية شور**، بينما يخفض أمان التشفير المتماثل تربيعيًا عبر **خوارزمية غروفر**. لذلك يفرض **التشفير ما بعد الكمّي (`PQC` — Post-Quantum Cryptography)** الانتقال اليوم إلى تبادل مفاتيح هجين (`X25519 + ML-KEM-768`) وتوقيعات **`ML-DSA`** و **`SLH-DSA`**.

**خريطة الدرس:** جولة تغليف وفكّ تغليف `ML-KEM-768` في 15 سطرًا ← شور مقابل غروفر ← خطر `HNDL` ومتباينة موسكا ← حدس الشبكات في `ML-KEM` ← توقيعات `ML-DSA` ← التوقيعات بالتجزئة `SLH-DSA` ← معايير `PQC` الاحتياطية ← جدول أحجام `FIPS 203/204/205` ← معمارية المُجمِّع الهجين ← تطبيق عملي متدرّج في Rust ← ملحق التحصين المتقدّم للإنتاج.

## برنامجك الأول: جولة تغليف وفكّ تغليف `ML-KEM-768`

قبل الخوض في الرياضيات الكمّية، لنشاهد كيف يعمل تبادل المفاتيح ما بعد الكمّي في Rust عبر **آلية تغليف المفاتيح (`KEM` — Key Encapsulation Mechanism)** القياسية **`ML-KEM-768` (`NIST FIPS 203`)**:
- **`ek` (مفتاح التغليف العام):** يُرسَل للطرف الآخر ليغلف به سرًّا مشتركًا عشوائيًا (`32` بايتًا) داخل نص مشفّر `ct` (`1,088` بايتًا).
- **`dk` (مفتاح فكّ التغليف الخاص):** يستخدمه المستلم لاسترجاع السرّ المشترك نفسه (`receiver_ss`) من `ct`.
- **`Zeroizing` + `ct_eq`:** نغلّف السرَّين لتصفيرهما تلقائيًا عند `Drop` ونقارنهما بزمن ثابت.

```rust
// [خارجي: يتطلب ml-kem (0.3 مع getrandom و zeroize) و subtle و zeroize (1.9)]
use ml_kem::{MlKem768, kem::{Decapsulate, Encapsulate, Kem}};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

fn main() -> Result<(), &'static str> {
    let (dk, ek) = MlKem768::generate_keypair();
    let (ct, sender_ss) = ek.encapsulate();
    let (sender_ss, receiver_ss) = (Zeroizing::new(sender_ss), Zeroizing::new(dk.decapsulate(&ct)));
    println!("ct_len={} ss_len={}", ct.as_slice().len(), sender_ss.as_slice().len());
    // ct_len=1088 ss_len=32
    let matched = bool::from(sender_ss.as_slice().ct_eq(receiver_ss.as_slice()));
    println!("keys_match={matched}");
    // keys_match=true
    matched.then_some(()).ok_or("mismatch")
}
```

في 15 سطرًا فقط أنتجنا مفتاحًا مشتركًا مقاومًا للحواسيب الكمّية بطول `32` بايتًا. الآن لنفهم بدقة ما الذي تكسره الحواسيب الكمّية ولماذا نحتاج دمج `ML-KEM-768` مع `X25519` اليوم.

---

## 1. خوارزمية شور (`Shor`) مقابل غروفر (`Grover`)

### أ. خوارزمية شور: كسر رياضي كامل للمفتاح العام الكلاسيكي

تعتمد أنظمة المفتاح العام التقليدية على مسألتين من عائلة **الزمرة الجزئية المخفية الأبيلية**: تحليل الأعداد الكبيرة (`RSA`) واللوغاريتم المتقطع (`DH`/`X25519`/`ECDSA`/`Ed25519`). تستخدم **خوارزمية شور** تحويل فورييه الكمّي (**`QFT`**) لإيجاد دورة دالة دورية بزمن متعدد الحدود $O((\log N)^3)$.

النتيجة الحاسمة: **مضاعفة طول مفتاح `RSA` (مثل `2048 → 4096` بت) لا تمنح أمانًا ضد شور**؛ الحل الوحيد هو تغيير الأساس الرياضي إلى مسائل لا تكسرها `QFT` مثل الشبكات (`Lattices`) أو دوال التجزئة.

### ب. خوارزمية غروفر: التسريع التربيعي وحدوده العملية

توفّر **خوارزمية غروفر** بحثًا في فضاء حجمه $N = 2^k$ بتكلفة $O(2^{k/2})$ استعلامًا، مما ينصف نظريًا بتّات أمان المفاتيح المتماثلة (`AES-128 → 64-bit`، بينما يحتفظ **`AES-256`** و **`ChaCha20-Poly1305`** بهامش `128-bit`).

بسبب الطبيعة **التسلسلية** لغروفر (توزيع البحث على $P$ حاسوبًا يعطي تسريع $\sqrt{P}$ فقط) وتكلفة تصحيح الأخطاء الكمّية، يظل كسر `AES-256` غير ممكن عمليًا؛ كما تحتفظ تجزئات `256-bit` بـ **مقاومة إيجاد المدخل الأصلي (`Preimage` — استحالة إيجاد رسالة تُنتج بصمة معيّنة)** قدرها `128-bit` (ويُفضَّل **`SHA-384`/`SHA-512`** للسرية طويلة الأمد).

| الفئة / الخوارزمية | التهديد الكمّي | التأثير النظري والعملي | البديل المعياري الآمن كمّيًا |
| --- | --- | --- | --- |
| **`RSA` / `DH` / `X25519`** | **خوارزمية شور** | كسر كامل بزمن متعدد الحدود (`QFT`) | **`ML-KEM` (`FIPS 203`)** — تغليف مفاتيح بالشبكات |
| **`RSA-Sign` / `ECDSA` / `Ed25519`** | **خوارزمية شور** | تزوير التوقيعات واستخراج المفتاح الخاص | **`ML-DSA` (`FIPS 204`)** أو **`SLH-DSA` (`FIPS 205`)** |
| **`AES-128`** | **خوارزمية غروفر** | تنصيف بتّات الأمان (`128 → 64`) | **`AES-256`** أو **`ChaCha20-Poly1305`** (`256-bit`) |
| **`SHA-256`** | **غروفر** | مقاومة `Preimage` تنخفض إلى `128-bit` | **`SHA-384` / `SHA-512` / `SHA3-384+`** |

---

## 2. فرز مخاطر "احصد الآن وفُكّ لاحقًا" (`HNDL` — متباينة موسكا)

تحكم **متباينة موسكا (`Mosca's Inequality`)** توقيت الهجرة: إذا كانت مدة سرية البيانات $x$ سنة، وزمن ترحيل أنظمتك $y$ سنة، والزمن لظهور `CRQC` هو $z$ سنة، فأنت في خطر فعلي اليوم متى كان $x + y > z$:

| نوع العملية التشفيرية | هل تتأثر بـ `HNDL` بأثر رجعي؟ | الأولوية الهندسية | السبب الدقيق |
| --- | --- | --- | --- |
| **تبادل المفاتيح (`KEM` / `TLS` / `VPN`)** | **نعم — فورًا** | **عاجلة اليوم (`P0`)** | حركة الشبكة المسجَّلة اليوم يمكن فكّها بعد 10–15 سنة عند توفر `CRQC` |
| **التوقيعات قصيرة العمر (`TLS Leaf` / `JWT`)** | **لا (بأثر رجعي)** | **متوسطة (`P1`)** | لا يمكن تزوير مصافحة حدثت في الماضي إلا بامتلاك `CRQC` أثناءها |
| **توقيعات البنية طويلة العمر (`Root CA` / `Firmware`)** | **تتأثر بطول دورة التحديث** | **عالية (`P0`/`P1`)** | الأجهزة المدمجة وجذور الشهادات تعيش 10–20 سنة دون استبدال سهل |

---

## 3. الحدس الرياضي للشبكات في `ML-KEM` (`Module-LWE` و `NTT`)

يعتمد **`ML-KEM` (`FIPS 203`)** على مسألة **التعلّم مع الضوضاء الوحدوية (`Module-LWE`)**:
- حل نظام معادلات خطية نقي $\mathbf{b} = \mathbf{A}\mathbf{s} \pmod q$ سهل بالحذف الغاوسي؛ لكن إضافة متجه **ضوضاء صغيرة عشوائية** $\mathbf{e}$ ($\mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e} \pmod q$) يجعل إيجاد $\mathbf{s}$ مكافئًا لمسألة **أقصر متجه في شبكة (`SVP`)** المستعصية كلاسيكيًا وكمّيًا.
- **الأداء الفائق عبر `NTT`:** يعمل `ML-KEM` داخل حلقة كثيرات حدود $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$ مع $q = 3329$ مستفيدًا من **التحويل النظري العددي (`NTT`)** بزمن $O(n \log n)$، فيستغرق تغليف وفكّ `ML-KEM-768` عشرات الميكروثواني فقط.

> **حدود التشبيه الهندسي:** تشبيه الشبكة بنقاط في فضاء ثلاثي الأبعاد يوضّح صعوبة إيجاد أقرب نقطة، لكنه **ينهار** تنفيذيًا لأن الحسابات تجري على كثيرات حدود بدرجة 256 modulo $q$ (أبعاد فعالة 512–1024)، وأي خلل في التوزيع الإحصائي أو المقارنة غير ثابتة الزمن يفتح قناة جانبية قاتلة.

---

## 4. توقيعات الشبكات في `ML-DSA` (`Fiat-Shamir with Aborts`)

يبني معيار التوقيعات **`ML-DSA` (`FIPS 204`)** فوق بنية الشبكات نفسها بنمط **فيات-شامير مع الإلغاء (`Fiat-Shamir with Aborts`)**:
- يختار الموقّع متجهًا مؤقتًا $\mathbf{y}$ ويحسب تحديًا $c = H(\mathbf{w}_1, \mu)$ واستجابة $\mathbf{z} = \mathbf{y} + c\mathbf{s}$.
- لمنع تسريب توزيع $\mathbf{z}$ لاتجاه المفتاح السري $\mathbf{s}$ عبر التوقيعات المتكررة، يطبّق **أخذ العينات بالرفض (`Rejection Sampling`)** فيُعيد المحاولة بعشوائية جديدة إذا اقترب $\mathbf{z}$ من حواف النطاق المسموح.

---

## 5. التوقيعات بالتجزئة عديمة الحالة (`SLH-DSA` — `FIPS 205`)

بخلاف الشبكات، يعتمد **`SLH-DSA` (`SPHINCS+` — `FIPS 205`)** على **أمان دالة التجزئة فقط (`SHA2` أو `SHAKE`)**: يجمع بين توقيعات المرة الواحدة (`WOTS+`) وتوقيعات القليل من المرات (`FORS`) داخل شجرة عملاقة (`Hypertree`) دون حفظ حالة (**`Stateless`**). متغيرات **`s` (`Small`)** تنتج توقيعًا أصغر لكنه أبطأ، ومتغيرات **`f` (`Fast`)** أسرع 10–20× مقابل حجم مضاعف تقريبًا.

---

## 6. مستجدات معايير `PQC` الاحتياطية (`HQC` و `FN-DSA` و `LMS`/`XMSS`)

لتفادي الاعتماد الكامل على افتراض رياضي واحد (الشبكات)، تصنّف `NIST` الخوارزميات وفق **فئات الأمان الخمس (`Cat 1–5` — NIST Security Categories)**، حيث تكافئ `Cat 1` أمان `AES-128`، و `Cat 3` أمان `AES-192`، و `Cat 5` أمان `AES-256`:

| الخوارزمية / المعيار | الأساس الرياضي والوضع القياسي | أين تتفوّق؟ وأين يكمن الخطر التنفيذي؟ |
| --- | --- | --- |
| **`HQC`** | تشفير قائم على الأكواد (`Code-Based KEM`)؛ اختارته `NIST` في مارس 2025 كبديل احتياطي | تنويع رياضي مستقل عن الشبكات تحسبًا لاختراق `Module-LWE`؛ أحجامه أكبر من `ML-KEM` |
| **`FN-DSA` (`Falcon` — مسودة `FIPS 206`)** | شبكات `NTRU` | توقيعات مدمجة جدًا (~666 B عند `Cat 1`)، لكن تنفيذها ثابت الزمن شديد التعقيد لاعتمادها على الفاصلة العائمة |
| **`LMS` / `XMSS` (`NIST SP 800-208`)** | توقيعات **حالاتية** قائمة على التجزئة | سريعة التحقق ومثالية لـ `Firmware Signing`، لكن إعادة استخدام فهرس ورقة يكشف المفتاح الخاص (تُدار حصريًا داخل `HSM`) |

---

## 7. جدول المعاملات والأحجام المعيارية (`FIPS 203 / 204 / 205`)

| المعيار والخوارزمية | فئة `NIST` | المفتاح العام (`pk`) | المفتاح الخاص (`sk`) | النص المشفّر / التوقيع | الاستخدام الأمثل |
| --- | --- | ---: | ---: | ---: | --- |
| **`ML-KEM-512`** (`FIPS 203`) | Cat 1 | `800 B` | `1,632 B` | `768 B` (`ss = 32 B`) | للبيئات المقيَّدة جدًا فقط |
| **`ML-KEM-768`** (`FIPS 203`) | Cat 3 | `1,184 B` | `2,400 B` | `1,088 B` (`ss = 32 B`) | **الخيار القياسي (`TLS 1.3 X25519MLKEM768`)** |
| **`ML-KEM-1024`** (`FIPS 203`) | Cat 5 | `1,568 B` | `3,168 B` | `1,568 B` (`ss = 32 B`) | بيانات سيادية/أقصى هامش أمان |
| **`ML-DSA-44`** (`FIPS 204`) | Cat 2 | `1,312 B` | `2,560 B` | `2,420 B` | شهادات وتوقيعات عالية التردد |
| **`ML-DSA-65`** (`FIPS 204`) | Cat 3 | `1,952 B` | `4,032 B` | `3,309 B` | **الخيار القياسي لمعظم التطبيقات و `PKI`** |
| **`ML-DSA-87`** (`FIPS 204`) | Cat 5 | `2,592 B` | `4,896 B` | `4,627 B` | شهادات الجذر والحزم الحرجة |
| **`SLH-DSA-128s`** (`FIPS 205`) | Cat 1 | `32 B` | `64 B` | `7,856 B` | مفتاح عام ضئيل؛ `Firmware`/`Root` |
| **`SLH-DSA-128f`** (`FIPS 205`) | Cat 1 | `32 B` | `64 B` | `17,088 B` | توقيع أسرع مقابل حجم مضاعف |
| **`SLH-DSA-192s`** (`FIPS 205`) | Cat 3 | `48 B` | `96 B` | `16,224 B` | احتياطي محافظ لتوقيع الإصدارات |
| **`SLH-DSA-192f`** (`FIPS 205`) | Cat 3 | `48 B` | `96 B` | `35,664 B` | سريع التوقيع (~35.7 KB) |
| **`SLH-DSA-256s`** (`FIPS 205`) | Cat 5 | `64 B` | `128 B` | `29,792 B` | أقصى محافظة رياضية (تجزئة فقط) |
| **`SLH-DSA-256f`** (`FIPS 205`) | Cat 5 | `64 B` | `128 B` | `49,856 B` | أسرع توقيع Cat 5 لكنه الأضخم |

---

## 8. معمارية مُجمِّع المفاتيح الهجين (`X25519 + ML-KEM-768`)

لضمان بقاء الجلسة آمنةً **إذا صمد أحد المكوِّنَين فقط** (`X25519` أو `ML-KEM-768`)، لا نلصق السرَّين خامًا فحسب؛ بل ندمج **مادة المفتاح الأولية (`IKM` — Input Keying Material)** المكونة من `ss_classical || ss_pqc` داخل `HKDF-SHA256` مع ربط النصوص المشفّرة والمفاتيح العامة ومعرّف المجموعة (`SuiteId`) وسياق المصافحة بوسم طول `u64 BE` لمنع هجمات **إعادة الربط (`Re-encapsulation`)** و**التخفيض (`Downgrade`)**:

```text
  X25519 (Classical)               ML-KEM-768 (FIPS 203 PQC)
  +------------------+             +------------------------+
  | ss_classical 32B |             | ss_pqc 32B  | ct 1088B |
  +--------+---------+             +------+------+----+-----+
           |                              |           |
           +--------------+---------------+           |
                          v                           |
         +--------------------------------+           |
         |   IKM = Zeroizing<[u8; 64]>    |           |
         |     ss_classical || ss_pqc     |           |
         +----------------+---------------+           |
                          |                           |
  salt = domain_label ----+                           |
                          v                           |
         +--------------------------------+           |
         |      HKDF-SHA256 Extract       |           |
         +----------------+---------------+           |
                          |                           v
                          |         +----------------------------------------+
                          |         | Expand info (u64 BE Length-Prefixed):  |
                          |         | ROLE_PINNED_TAG || suite_id (u16)      |
                          |         | || len(pk_init) || pk_init             |
                          |         | || len(pk_resp) || pk_resp             |
                          |         | || len(ct) || ct || len(ctx) || ctx    |
                          |         +--------------------+-------------------+
                          +------------------------------+
                                        v
                           Zeroizing<SessionKey (32B)>
```

- **`TLS 1.3` (`X25519MLKEM768`) مقابل `X-Wing`:** في `TLS 1.3` يُلصق السرّان داخل جدول المفاتيح لأن `Transcript Hash` يربط `ClientKeyShare`/`ServerKeyShare` ومعرّف المجموعة تلقائيًا؛ أما في البروتوكولات المستقلة (خارج `TLS`) فيربط معيار **`X-Wing`** الصيغة `SHA3-256(ss_M || ss_X || ct_X || pk_X || label)`.

---

## مثال عملي: تصفير الأسرار، المُجمِّع الهجين، وتوقيع `ML-DSA-65`

### أ. تصفير المكدّس وكامل سعة `Vec<u8>` (`0..capacity`)

مع `Vec<u8>` يمسح التكرار العادي `0..len` فقط ويترك السعة الاحتياطية `len..capacity`؛ لذا نُوسّع الطول إلى `capacity()` قبل التصفير المتطاير (`write_volatile` + `compiler_fence`)، ونغلّف مصفوفات المكدّس بـ `Drop` (وفي الإنتاج نستخدم `Zeroizing<T>`):

```rust
use std::ptr;
use std::sync::atomic::{Ordering, compiler_fence};

fn zeroize_vec(buf: &mut Vec<u8>) {
    buf.resize(buf.capacity(), 0);
    for b in buf.as_mut_slice() {
        // SAFETY: `b` مرجع حصري لبايت مهيّأ داخل كامل السعة `0..capacity`.
        unsafe { ptr::write_volatile(b, 0); }
    }
    compiler_fence(Ordering::SeqCst);
    buf.clear();
}

struct ZeroizingBuffer([u8; 64]);
impl Drop for ZeroizingBuffer {
    fn drop(&mut self) {
        for b in &mut self.0 {
            // SAFETY: `b` مرجع حصري لبايت مهيّأ داخل المصفوفة.
            unsafe { ptr::write_volatile(b, 0); }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

let mut ikm = ZeroizingBuffer([0xAA; 64]);
ikm.0[0] = 0x55;
let mut transcript = Vec::with_capacity(64);
transcript.extend_from_slice(b"secret-session-transcript");
zeroize_vec(&mut transcript);
assert_eq!((ikm.0[0], transcript.is_empty()), (0x55, true));
```

### ب. فرض أطوال `ML-KEM-768` ومعرّف المجموعة وقت الترجمة (`#[repr(u16)]`)

يثبّت `#[repr(u16)]` التمثيل السلكي لمعرّف المجموعة `KemSuite` حتى لا يتغيّر حجمه عبر المنصات.
ويمنع النوع `MlKem768Ciphertext<'a>(&'a [u8; 1088])` تمرير نص مشفّر بطول خاطئ وقت الترجمة.
كما يمنع تأطير الطول `u64 BE` حول كل حقل أي تصادم لصق بين سياق المصافحة والنص المشفّر والسرَّين:

```rust
const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;

#[derive(Clone, Copy)]
struct MlKem768Ciphertext<'a>(&'a [u8; ML_KEM_768_CIPHERTEXT_LEN]);
impl<'a> MlKem768Ciphertext<'a> {
    fn try_from_bytes(b: &'a [u8]) -> Result<Self, &'static str> {
        b.try_into().map(Self).map_err(|_| "ML-KEM-768 ciphertext must be 1088 bytes")
    }
    const fn as_bytes(&self) -> &'a [u8; ML_KEM_768_CIPHERTEXT_LEN] { self.0 }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
enum KemSuite { X25519MlKem768 = 0x11EC }

fn build_hybrid_transcript(
    suite: KemSuite, x25519_ss: &[u8; 32], mlkem_ss: &[u8; 32],
    ct: MlKem768Ciphertext<'_>, context: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if context.is_empty() {
        return Err("context must not be empty");
    }
    let mut out = Vec::with_capacity(128 + context.len() + ML_KEM_768_CIPHERTEXT_LEN);
    out.extend_from_slice(b"hybrid-kdf-sha256-v1");
    out.extend_from_slice(&(suite as u16).to_be_bytes());
    for part in [context, ct.as_bytes().as_slice(), x25519_ss.as_slice(), mlkem_ss.as_slice()] {
        out.extend_from_slice(&(part.len() as u64).to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(out)
}

let raw_ct = [0xAAu8; ML_KEM_768_CIPHERTEXT_LEN];
let ct = MlKem768Ciphertext::try_from_bytes(&raw_ct).unwrap();
assert!(MlKem768Ciphertext::try_from_bytes(&raw_ct[..1087]).is_err());
let t1 = build_hybrid_transcript(
    KemSuite::X25519MlKem768, &[0x11; 32], &[0x22; 32], ct, b"tls13-v1",
).unwrap();
let t2 = build_hybrid_transcript(
    KemSuite::X25519MlKem768, &[0x11; 32], &[0x22; 32], ct, b"tls13-v2",
).unwrap();
assert_ne!(t1, t2);
```

### ج. استخلاص `PRK` وتوسيع مفتاح الجلسة الهجين بترتيب أدوار ثابت

نعتمد `Hmac<Sha256>` (`hmac 0.13` + `sha2 0.11`) مع `Zeroizing` لكتابة `PRK` مباشرةً دون ترك نسخ على المكدّس.
نرفض أي سرّ مشترك صفري (سواء الكلاسيكي أو الكمّي) بزمن ثابت عبر `subtle::ConstantTimeEq` قبل دمج `IKM`.
وبعد دمج السرَّين داخل `Zeroizing<[u8; 64]>` نستخلص `PRK` بوسم نطاق صريح `X25519-MLKEM768-v1`:

```rust
// [خارجي: يتطلب ml-kem (0.3) و hmac (0.13) و sha2 (0.11) و subtle و zeroize و secret-primitives]
use hmac::{digest::FixedOutput, Hmac, KeyInit, Mac};
use ml_kem::{kem::{Decapsulate, Encapsulate, Kem}, MlKem768};
use secret_primitives::SecretKeyBytes;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

fn extract_hybrid_prk(
    classical_shared: &SecretKeyBytes<32>,
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), &'static str> {
    let (dk, ek) = MlKem768::generate_keypair();
    let (ct, sender_ss) = ek.encapsulate();
    let sender_ss = Zeroizing::new(sender_ss);
    let receiver_ss = Zeroizing::new(dk.decapsulate(&ct));
    if !bool::from(sender_ss.as_slice().ct_eq(receiver_ss.as_slice())) {
        return Err("ML-KEM-768 decapsulation mismatch");
    }
    let pqc_shared = SecretKeyBytes::<32>::from_writer(|out| {
        out.copy_from_slice(sender_ss.as_slice());
    });
    let zero = [0u8; 32];
    let is_zero = classical_shared.as_bytes().ct_eq(&zero) | pqc_shared.as_bytes().ct_eq(&zero);
    if bool::from(is_zero) {
        return Err("all-zero classical or PQC shared secret rejected");
    }
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(classical_shared.as_bytes());
    ikm[32..].copy_from_slice(pqc_shared.as_bytes());
    let mut prk = Zeroizing::new([0u8; 32]);
    let mut extract = Hmac::<Sha256>::new_from_slice(b"X25519-MLKEM768-v1").expect("valid salt");
    extract.update(&ikm[..]);
    FixedOutput::finalize_into(extract, (&mut *prk).into());
    Ok((ct.as_slice().to_vec(), prk))
}
```

بعد استخلاص `PRK`، نوسّع مفتاح الجلسة النهائي بترتيب أدوار ثابت (`initiator_pk` ثم `responder_pk`).
تمرير المفتاحين عبر `X25519PublicKey<'_>` مع `MlKem768Ciphertext<'_>` يمنع عكس الأدوار أو إعادة ربط النص المشفّر بجلسة أخرى.
نرفض أيضًا أي `transcript_context` فارغ ونُؤطّر كل حقل بطول `u64 BE` قبل استدعاء `HKDF-Expand`:

```rust
// [خارجي: يتطلب hmac (0.13) و sha2 (0.11) و zeroize (1.9) و level-09-crypto-pqc]
use hmac::{digest::FixedOutput, Hmac, KeyInit, Mac};
use level_09_crypto_pqc::{MlKem768Ciphertext, X25519PublicKey};
use sha2::Sha256;
use zeroize::Zeroizing;

fn expand_role_pinned_session_key(
    prk: &Zeroizing<[u8; 32]>,
    initiator_pk: X25519PublicKey<'_>,
    responder_pk: X25519PublicKey<'_>,
    mlkem_ct: MlKem768Ciphertext<'_>,
    transcript_context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if transcript_context.is_empty() {
        return Err("transcript_context must not be empty");
    }
    const ROLE_PINNED_EXPAND_TAG: &[u8] = b"hybrid-role-pinned-v1";
    let mut session_key = Zeroizing::new([0u8; 32]);
    let mut expand = Hmac::<Sha256>::new_from_slice(prk.as_slice()).expect("valid prk");
    expand.update(ROLE_PINNED_EXPAND_TAG);
    expand.update(&0x11ECu16.to_be_bytes()); // SuiteId::X25519MlKem768
    for field in [
        initiator_pk.as_bytes().as_slice(),
        responder_pk.as_bytes().as_slice(),
        mlkem_ct.as_bytes().as_slice(),
        transcript_context,
    ] {
        expand.update(&(field.len() as u64).to_be_bytes());
        expand.update(field);
    }
    expand.update(&[0x01u8]);
    FixedOutput::finalize_into(expand, (&mut *session_key).into());
    Ok(session_key)
}
```

### د. توقيع رقمي ما بعد كمّي في Rust (`ML-DSA-65` — `FIPS 204`)

نحدّد مجموعة المعاملات صراحةً بـ `::<MlDsa65>` لإنتاج توقيعات من فئة `Cat 3` وفق `FIPS 204`.
نستخدم **`sign_randomized`** — أي **الوضع المُحصَّن بعشوائية إضافية (`Hedged` — خلط 32 بايت عشوائية من نظام التشغيل مع الرسالة والمفتاح لصدّ حقن الأعطال)**.
كما نربط سياقًا صريحًا (`ctx`) عند التوقيع والتحقق لمنع إعادة استخدام التوقيع في بروتوكول مختلف:

```rust
// [خارجي: يتطلب حزمة ml-dsa (FIPS 204) مع features = ["getrandom", "zeroize"]]
use ml_dsa::common::getrandom::SysRng;
use ml_dsa::{ExpandedSigningKey, Generate, MlDsa65, SigningKey};

fn sign_and_verify_ml_dsa_65() {
    let sk = SigningKey::<MlDsa65>::generate(); // يُصفَّر تلقائيًا عبر ZeroizeOnDrop
    let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(sk.as_seed());
    let vk = expanded.verifying_key();

    let (msg, ctx) = (b"release-manifest-v1", b"firmware-sign-v1");
    let sig = expanded
        .sign_randomized(msg, ctx, &mut SysRng)
        .expect("ctx <= 255 bytes and OS RNG available");

    assert!(vk.verify_with_context(msg, ctx, &sig));
    assert!(!vk.verify_with_context(msg, b"other-context", &sig));
}
```

- **تطبيق عملي في [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/):** راجع [`src/pqc/kem_hybrid.rs`](../examples/level-09-crypto-pqc/src/pqc/kem_hybrid.rs) و [`src/pqc/p256_field.rs`](../examples/level-09-crypto-pqc/src/pqc/p256_field.rs) و [`src/pqc/ml_dsa.rs`](../examples/level-09-crypto-pqc/src/pqc/ml_dsa.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `build_hybrid_kdf_input` و `fips_param_sizes` و `hybrid_x25519_mlkem768_fits_mtu` في [`ex-09-constant-time/src/pqc.rs`](../exercises/ex-09-constant-time/src/pqc.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

### خطأ قريب (Near-Miss): خلط سرّ `X25519` مع سرّ `ML-KEM-768`

بما أن كلا السرَّين بطول `32` بايتًا، يمنع تغليفهما في `Newtype` مستقل عكسهما صمتًا وقت الترجمة:

```rust
// ❌ محاولة تبديل موضعَي سرّ X25519 و ML-KEM-768 تفشل وقت الترجمة بفضل Newtypes
struct X25519Shared([u8; 32]);
struct MlKem768Shared([u8; 32]);

fn combine_hybrid(_classical: &X25519Shared, _pqc: &MlKem768Shared) -> u8 { 0 }

let x25519_ss = X25519Shared([0x11; 32]);
let mlkem_ss = MlKem768Shared([0x22; 32]);
// خطأ ترجمة E0308: expected `&X25519Shared`, found `&MlKem768Shared`
let _ = combine_hybrid(&mlkem_ss, &x25519_ss);
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نبدأ بالهجين (`X25519 + ML-KEM-768`) بدل `ML-KEM` وحده اليوم؟** لأن الدمج الهجين السليم يضمن بقاء الاتصال محميًا حتى لو اكتُشفت ثغرة في إحدى الخوارزميتين أو خطأ تنفيذ فيها.
- **لماذا `ML-DSA` للاستخدام العام و `SLH-DSA` للاحتياط الحرج؟** توقيع `ML-DSA-65` (`3,309 B`) سريع جدًا؛ أما `SLH-DSA` (`7.8–49.9 KB`) فأبطأ لكنه لا يعتمد إلا على أمان دوال التجزئة، مما يجعله مثاليًا لجذور الشهادات (`Root CA`) و `Firmware`.
- **متى يتوقف الـ `KEM` الهجين عن حمايتك؟** إذا سمحت للخادم بالتفاوض الصامت للرجوع إلى `X25519` وحده، أو لم تصفّر `IKM` والأسرار الوسيطة (`zeroize`).

## خطأ شائع

> **الخطأ:** دمج سرَّي `X25519` و `ML-KEM` بـ `XOR` خام مباشرةً دون `KDF` أو ربط للنص المشفّر، أو تأجيل هجرة `KEM` بحجة عدم وجود حاسوب كمّي اليوم.
> **التصحيح:** استخدم `HKDF-SHA256` أو `KMAC256`/`SHA3` فوق كلا السرَّين مع ربط النصوص المشفّرة ووسم `Domain Separation`، وانشر `X25519MLKEM768` اليوم للبيانات طويلة الأمد ضد `HNDL`.

## توقّع النتيجة

كم بتّ أمان فعلي يبقى نظريًا لـ `AES-128` و `AES-256` تحت **خوارزمية غروفر**؟

```rust
fn post_quantum_symmetric_bits(classical_bits: u32) -> u32 {
    classical_bits / 2 // خوارزمية غروفر تخفض البحث من 2^n إلى 2^(n/2)
}

println!(
    "AES-128 -> {}-bit, AES-256 -> {}-bit",
    post_quantum_symmetric_bits(128),
    post_quantum_symmetric_bits(256),
);
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`AES-128 -> 64-bit, AES-256 -> 128-bit`**؛ لذلك يظل `AES-256` (و `ChaCha20-Poly1305`) آمنًا كمّيًا بينما ينخفض `AES-128` نظريًا إلى `64-bit`.

</details>

## تحدي

اكتب هيكل `HybridPolicy` يمثّل نتيجة مصافحة هجينة (`suite_id: u16`, `x25519_ok: bool`, `mlkem_ok: bool`, `require_pqc: bool`) مع `is_quantum_safe(&self) -> bool` و `accept(&self) -> Result<(), &'static str>` لرفض أي تخفيض (`"pqc downgrade rejected"`) عند `require_pqc == true` واشتراط `x25519_ok` دائمًا.

<details>
<summary>الحل المقترح</summary>

```rust
const SUITE_X25519_MLKEM768: u16 = 0x11EC;

struct HybridPolicy { suite_id: u16, x25519_ok: bool, mlkem_ok: bool, require_pqc: bool }

impl HybridPolicy {
    fn is_quantum_safe(&self) -> bool { self.mlkem_ok && self.suite_id == SUITE_X25519_MLKEM768 }
    fn accept(&self) -> Result<(), &'static str> {
        if self.require_pqc && !self.is_quantum_safe() {
            return Err("pqc downgrade rejected");
        }
        if !self.x25519_ok {
            return Err("incomplete hybrid handshake");
        }
        Ok(())
    }
}

let p = |suite_id, x25519_ok, mlkem_ok, require_pqc| HybridPolicy {
    suite_id, x25519_ok, mlkem_ok, require_pqc,
};
assert!(!p(0x001D, false, false, true).is_quantum_safe());
assert_eq!(p(0x001D, true, false, true).accept(), Err("pqc downgrade rejected"));
let pqc_only = p(SUITE_X25519_MLKEM768, false, true, true);
assert_eq!(
    (pqc_only.is_quantum_safe(), pqc_only.accept()),
    (true, Err("incomplete hybrid handshake")),
);
assert_eq!(p(SUITE_X25519_MLKEM768, true, true, true).accept(), Ok(()));
assert_eq!(p(0x001D, true, false, false).accept(), Ok(()));
println!("hybrid downgrade-resistant policy verified");
// hybrid downgrade-resistant policy verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

يجمع هذا الملحق فحوصات المعيار الصارمة (`FIPS 203`/`204`)، وقناة `KyberSlash`، وفحص نقاط المنحنى منخفضة الرتبة، وميزانية حزم `TCP`/`QUIC`.

### 1. تحويل `Fujisaki-Okamoto`، فحوصات `FIPS 203 §§7.2–7.3`، وقناة `KyberSlash`

- **الرفض الضمني (`Fujisaki-Okamoto` — `IND-CCA2`):** عند فكّ تغليف `ML-KEM` يُعاد التغليف داخليًا للتحقق؛ وفي حال التلاعب لا يُعاد خطأ صريح بل **سرّ زائف حتمي** لمنع هجمات الأوراكل.
- **فحوصات `FIPS 203 §7.2` و `§7.3`:** يُلزم `§7.2` بفحص كل معامل `12-bit` في مفتاح التغليف `ek` ليكون أصغر قطعيًا من $q = 3329$ (ورفض `[3329..4095]` فورًا). ويُلزم `§7.3` عند استيراد `dk` بالتحقق من تطابق بصمة `H(ek)` المضمَّنة مع تجزئة `ek`.
- **قناة `KyberSlash` الجانبية:** استخدام تعليمة القسمة الصحيحة (`/` أو `%`) أثناء ضغط/فكّ ضغط المعاملات يُسرّب المفتاح السري عبر التوقيت المتغير لتعليمة `DIV`؛ الحل الإلزامي هو استبدال القسمة بضرب **`Barrett`** أو **`Montgomery`** ثابت الزمن بلا تفرّع أو قسمة.

### 2. أوضاع `FIPS 204` (`Hedged`/`HashML-DSA`) وفحص نقاط `X25519` منخفضة الرتبة

- **أوضاع `ML-DSA` (`FIPS 204`):** يخلط الوضع الافتراضي **المُحصَّن (`Hedged`)** 32 بايت عشوائية (`rnd`) مع الرسالة والمفتاح لصدّ حقن الأعطال (`Fault Injection`)، بينما يضبط الوضع الحتمي `rnd = 0^{32}` للاختبارات؛ ويوفر **`HashML-DSA`** تجزئة مسبقة بـ `OID` صريح للرسائل الضخمة و `HSM`.
- **نقاط الرتبة المنخفضة (`Low-Order Curve Checks`):** في [`kem_hybrid.rs`](../examples/level-09-crypto-pqc/src/pqc/kem_hybrid.rs) و [`p256_field.rs`](../examples/level-09-crypto-pqc/src/pqc/p256_field.rs)، يفرض `HybridKeyBinding` نوع `X25519PublicKey` الذي يرفض جميع نقاط الرتبة المنخفضة الـ **`7` إجمالًا** (النقطة الصفرية `0` ونقاط `RFC 7748` الست الأخرى) بزمن ثابت مع قناع البت 255، إلى جانب `SecP256r1PublicKey` ورفض الأسرار الصفرية قبل `HKDF-Expand`.

### 3. ميزانية السلك (`TCP MSS` و `QUIC` Anti-Amplification) ومرونة التشفير (`Crypto-Agility`)

- **تجزئة `TCP MSS` (~`1,460 B`):** يبلغ `ClientKeyShare` لـ `X25519MLKEM768` **`1,216 B`** (`1,184 + 32`) و `ServerKeyShare` **`1,120 B`** (`1,088 + 32`). بالتالي تتجاوز `TLS ClientHello` (~`1,550–1,800 B`) مقطع `TCP` واحد (`1 MSS`) وتُجزّأ على حزمتين، ما قد يُربك الجدران النارية القديمة (`Ossified Middleboxes`).
- **تضخيم `QUIC` (`3× Anti-Amplification`):** مع حشو `Initial` (`1,200 B` في `RFC 9000`) و `MTU` فعلي (`1,280–1,472 B`) تضطر مصافحة `X25519MLKEM768` لحزمتي `Initial` تحت حدّ التضخيم `3×` حتى يُتحقّق من عنوان العميل.
- **مرونة التشفير ضد التخفيض (`Downgrade`):** اربط معرّف المجموعة `SuiteId` صراحةً في نص المصافحة داخل `KDF` ولا تخمّن الخوارزمية من طول البايتات، وارفض أي تخفيض لا تسمح به سياسة الأمان.

---

- **شور** تكسر `RSA` و `ECC` بالكامل؛ **غروفر** تنصف أمان المتماثل والتجزئة نظريًا (اعتمد مفاتيح `256-bit` و `SHA-384`/`SHA-512`).
- افصل أولويات الهجرة وفق **`HNDL`**: انشر الهجين **`X25519 + ML-KEM-768` (`FIPS 203`)** اليوم، وخطّط لتوقيعات **`ML-DSA` (`FIPS 204`)** و **`SLH-DSA` (`FIPS 205`)** حسب عمر الشهادات.
- اربط في مُجمِّع المفاتيح الهجين كلا السرَّين والنصوص المشفّرة و `SuiteId` داخل `HKDF`/`KMAC` مع تصفير فوري (`zeroize`) ومراعاة ميزانية حزم `TLS`/`QUIC`.

**المصادر:** [معيار NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) / [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) / [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)، [مسودة IETF `X25519MLKEM768`](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)، [مسودة `X-Wing`](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)، [بحث `KyberSlash`](https://kyberslash.cr.yp.to/)، [RustCrypto](https://github.com/RustCrypto) ([`ml-kem`](https://docs.rs/ml-kem/)، [`ml-dsa`](https://docs.rs/ml-dsa/)، [`slh-dsa`](https://docs.rs/slh-dsa/))، [توثيق `rustls` Hybrid PQC](https://github.com/rustls/rustls) | **السابق:** [9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`)](02b-cryptographic-token-security-jwt-paseto-oauth.md) | **التالي:** [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](04-fuzzing-and-supply-chain-hardening.md) | **الدليل:** [دليل المستوى](./README.md)
