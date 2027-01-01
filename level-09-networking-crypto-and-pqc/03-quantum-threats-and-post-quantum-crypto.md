# 9.3 التهديدات الكمّية والتشفير ما بعد الكمّي (`Quantum Threats & PQC`)

الحاسوب الكمّي واسع النطاق القادر على تصحيح الأخطاء (**`CRQC` — Cryptographically Relevant Quantum Computer**) يكسر خوارزميات المفتاح العام الكلاسيكية (`RSA` و `DH` و `X25519` و `Ed25519`) عبر **خوارزمية شور (`Shor`)**، بينما يخفض أمان التشفير المتماثل تربيعيًا عبر **خوارزمية غروفر (`Grover`)**.

لذلك يفرض **التشفير ما بعد الكمّي (`PQC` — Post-Quantum Cryptography)** الانتقال اليوم إلى تبادل مفاتيح هجين (`X25519 + ML-KEM-768`) وتوقيعات **`ML-DSA`** (التوقيع الرقمي الشبكي — *Module-Lattice-Based Digital Signature Algorithm*) و **`SLH-DSA`** (التوقيع بالتجزئة عديم الحالة — *Stateless Hash-Based Digital Signature Algorithm*).

> **حدود الملكية والترابط المنهجي:**
> - **نطاق `9.3`:** بدائيات التشفير ما بعد الكمّي وفق **معايير المعالجة الفيدرالية للمعلومات (`NIST FIPS 203/204/205`)** (`ML-KEM-768` و`ML-DSA-65` و`SLH-DSA`) والمُجمِّع الهجين (`X25519 + ML-KEM-768`) وفحوصات المعاملات القياسية وتصفير الأسرار.
> - **نشر أمان طبقة النقل (`TLS 1.3`) الهجين والأنفاق المشفّرة (`WireGuard` و`IPsec` و`WARP`):** مرجعها الشبكي العملي في [الدرس 20.5: أمان طبقة النقل، التشفير ما بعد الكمّي، والأنفاق المشفّرة](../level-20-network-edge-and-protocols/05-tls-pqc-and-tunnels.md).

**خريطة الدرس:** تشغيل جولة تغليف `ML-KEM-768` ← خوارزميتا شور وغروفر وخطر احصد الآن وفُكّ لاحقًا (`HNDL`) ← التعلّم مع الخطأ (`LWE`) ← التحويل النظري العددي (`NTT`) ← أخذ العينات بالرفض في `ML-DSA` ← التوقيعات بالتجزئة (`SLH-DSA`) ← جدول الأحجام المعيارية (`FIPS 203/204/205`) ← المُجمِّع الهجين (`X25519 + ML-KEM-768`) ← فرض الأطوال وتأطير نص المصافحة ← توقيع `ML-DSA-65` ← ملحق التحصين الإنتاجي.

## برنامجك الأول: جولة تغليف وفكّ تغليف `ML-KEM-768`

**المشكلة:** كيف يتفق طرفان على مفتاح جلسة مشترك (`32` بايتًا) عبر قناة عامة بحيث يعجز حتى الحاسوب الكمّي المستقبلي عن استرجاعه؟

**التشبيه:** **آلية تغليف المفاتيح (`KEM` — Key Encapsulation Mechanism)** القياسية **`ML-KEM-768`** (*Module-Lattice-Based KEM* وفق معيار **المعهد الوطني للمعايير والتكنولوجيا `NIST FIPS 203`**) تشبه **قفلًا مفتوحًا (`encapsulation_key`) ترسله لصديقك**: يضع صديقك مفتاحًا عشوائيًا داخل صندوق ويُغلقه بقفلك فيُنتج الطرد المغلّف (`ciphertext` بطول `1,088` بايتًا)، ولا يفتحه إلا مفتاحك الخاص (`decapsulation_key`).

ويتوقف التشبيه لأن الصندوق في `ML-KEM` لا يحمل رسالة تختارها أنت، بل يولّد سرًّا مشتركًا عشوائيًا (`32` بايتًا) مباشرةً.

```rust
// [خارجي: يتطلب ml-kem (0.3 مع getrandom و zeroize) و subtle و zeroize (1.9)]
use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KemRoundError {
    SharedSecretMismatch,
}

fn main() -> Result<(), KemRoundError> {
    let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
    let (ciphertext, sender_shared) = encapsulation_key.encapsulate();
    let sender_secret = Zeroizing::new(sender_shared);
    let receiver_secret = Zeroizing::new(decapsulation_key.decapsulate(&ciphertext));
    println!(
        "ct_len={} ss_len={}",
        ciphertext.as_slice().len(),
        sender_secret.as_slice().len(),
    );
    // ct_len=1088 ss_len=32
    let secrets_match = sender_secret.as_slice().ct_eq(receiver_secret.as_slice());
    if bool::from(secrets_match) {
        Ok(())
    } else {
        Err(KemRoundError::SharedSecretMismatch)
    }
}
```

**كيف يلتقي الطرفان على سرّ مشترك واحد؟** يولّد المستلم `(decapsulation_key, encapsulation_key)` ويغلّف المرسل سرًّا في `ciphertext` (`1,088` بايتًا) عبر `encapsulate()`، ثم يفكّ المستلم تغليفه عبر `decapsulate(&ciphertext)` مع تغليف السرّين في `Zeroizing` ومقارنتهما بزمن ثابت (`ct_eq`) وإرجاع `KemRoundError::SharedSecretMismatch` عند أي اختلاف.

---

## 1. شور (`Shor`) مقابل غروفر (`Grover`) وخطر "احصد الآن وفُكّ لاحقًا" (`HNDL`)

**المشكلة:** ما الذي ينكسر بالكامل أمام الحاسوب الكمّي، وما الذي يكفيه مضاعفة طول المفتاح، ولماذا تُعدّ هجرة تبادل المفاتيح عاجلة اليوم قبل توفر `CRQC`؟

**التشبيه:** **خوارزمية شور** عبر **تحويل فورييه الكمّي (`QFT` — Quantum Fourier Transform)** تشبه **مفتاحًا سحريًا يفتح كل أقفال `RSA` وتشفير المنحنيات الإهليلجية (`ECC` — Elliptic Curve Cryptography) مهما كبّرت حجم القفل**، بينما **خوارزمية غروفر** تشبه **مضاعفة سرعة التخمين فقط** فيكفيها `AES-256`.

أما هجوم **احصد الآن وفُكّ لاحقًا (`HNDL` — Harvest Now, Decrypt Later)** فيشبه تسجيل رسائلك المشفّرة اليوم وانتظار فتحها بعد عشر سنوات (وفق **متباينة موسكا**: متى كان `عمر السرية x + زمن الترحيل y > زمن ظهور الحاسوب الكمّي z` فأنت في خطر فعلي اليوم).

ويتوقف التشبيه عند التوقيعات قصيرة العمر (شهادات أمان طبقة النقل `TLS Leaf` ورموز الويب `JWT`) التي لا يمكن تزويرها بأثر رجعي.

| الفئة / الخوارزمية | التهديد الكمّي | التأثير النظري والعملي | البديل المعياري الآمن كمّيًا |
| --- | --- | --- | --- |
| **`RSA` / `DH` / `X25519`** | **خوارزمية شور** | كسر كامل بزمن متعدد الحدود (`QFT`) | **`ML-KEM` (`FIPS 203`)** — تغليف مفاتيح بالشبكات |
| **`RSA-Sign` / `ECDSA` / `Ed25519`** | **خوارزمية شور** | تزوير التوقيعات واستخراج المفتاح الخاص | **`ML-DSA` (`FIPS 204`)** أو **`SLH-DSA` (`FIPS 205`)** |
| **`AES-128`** | **خوارزمية غروفر** | تنصيف بتّات الأمان (`128 → 64`) | **`AES-256`** أو **`ChaCha20-Poly1305`** (`256-bit`) |
| **`SHA-256`** | **غروفر** | مقاومة إيجاد المدخل (`Preimage`) تنخفض إلى `128-bit` | **`SHA-384` / `SHA-512` / `SHA3-384+`** |

| نوع العملية التشفيرية | هل تتأثر بـ `HNDL` بأثر رجعي؟ | الأولوية الهندسية | السبب الدقيق |
| --- | --- | --- | --- |
| **تبادل المفاتيح (`KEM` / `TLS` / الشبكات الخاصة الافتراضية `VPN`)** | **نعم — فورًا** | **عاجلة اليوم (`P0`)** | حركة الشبكة المسجَّلة اليوم يمكن فكّها عند توفر `CRQC` |
| **التوقيعات قصيرة العمر (`TLS Leaf` / `JWT`)** | **لا (بأثر رجعي)** | **متوسطة (`P1`)** | لا يمكن تزوير مصافحة ماضية إلا بامتلاك `CRQC` أثناءها |
| **توقيعات البنية طويلة العمر (هيئات الشهادات الجذرية `Root CA` / `Firmware`)** | **تتأثر بطول دورة التحديث** | **عالية (`P0`/`P1`)** | الأجهزة المدمجة وجذور الشهادات تعيش 10–20 سنة دون استبدال سهل |

```rust
fn hndl_urgent_today(shelf_life_yrs: u16, migration_yrs: u16, crqc_eta_yrs: u16) -> bool {
    shelf_life_yrs.saturating_add(migration_yrs) > crqc_eta_yrs
}

assert!(hndl_urgent_today(10, 3, 12));  // 10 + 3 > 12 => يجب الترحيل اليوم!
assert!(!hndl_urgent_today(1, 2, 12));  // بيانات قصيرة العمر
println!("hndl_urgent={}", hndl_urgent_today(10, 3, 12));
// hndl_urgent=true
```

**لماذا نبدأ الهجرة اليوم؟** تطبّق الدالة متباينة موسكا `x + y > z` عبر `saturating_add` لمنع فيضان `u16`؛ فسرية 10 سنوات + هجرة 3 سنوات تتجاوز أفق 12 سنة، ما يجعل خطر `HNDL` قائمًا الآن ويوجب تفعيل `X25519 + ML-KEM-768`.

---

## 2. حدس التشفير الشبكي ومسألة التعلّم مع الخطأ (`LWE`)

**المشكلة:** إذا كانت خوارزمية شور تكسر التحليل واللوغاريتم المتقطع، فكيف تبدو المسألة الرياضية الشبكية التي تصمد أمام الحاسوب الكمّي؟

**التشبيه:** تخيّل محاولة استنتاج أوزان مكونات سرّية من قياسات على ميزان يرتجف قليلًا؛ فبلا ارتجاف يكشف حذف غاوس الأوزان فورًا، أما إضافة ارتجاف عشوائي صغير (`e`) لكل قياس فيُربك الحذف الخطي ويحوّل المسألة إلى مشكلة شبكية تصمد أمام الحاسوب الكمّي.

ويتوقف هذا التشبيه عند الأبعاد الصغيرة مثل $2\times 2$ التي تُكسر بالبحث الشامل، بينما تستخدم `ML-KEM-768` كثيرات حدود بدرجة `256` ومصفوفة $3\times 3$ فوق $q = 3329$ (**التعلّم مع الخطأ على الوحدات `Module-LWE`**).

**مثال عددي مصغّر (`LWE` فوق $\mathbb{Z}_{17}$ — حلقة الأعداد الصحيحة بباقي القسمة على `17`، أي `{0..16}`):**
- المصفوفة العامة $\mathbf{A} = \begin{pmatrix} 3 & 5 \\ 7 & 2 \end{pmatrix}$، والمفتاح السري $\mathbf{s} = \begin{pmatrix} 4 \\ 6 \end{pmatrix}$، ومتجه الخطأ الصغير $\mathbf{e} = \begin{pmatrix} 1 \\ -1 \end{pmatrix}$.
- بدون ضجيج: $\mathbf{A}\mathbf{s} \bmod 17 = \begin{pmatrix} 8 \\ 6 \end{pmatrix}$ ويمكن استخراج $\mathbf{s}$ فورًا بحذف غاوس بزمن $O(n^3)$.
- بإضافة الضجيج نحصل على المفتاح العام $\mathbf{b} = (\mathbf{A}\mathbf{s} + \mathbf{e}) \bmod 17 = \begin{pmatrix} 9 \\ 5 \end{pmatrix}$، وهو ما يُفشل حذف غاوس تمامًا.

```rust
const TOY_Q: i32 = 17;

fn lwe_public_b(matrix_a: [[i32; 2]; 2], secret: [i32; 2], error: [i32; 2]) -> [i32; 2] {
    let row_dot = |row: [i32; 2], err: i32| {
        (row[0] * secret[0] + row[1] * secret[1] + err).rem_euclid(TOY_Q)
    };
    [row_dot(matrix_a[0], error[0]), row_dot(matrix_a[1], error[1])]
}

let public_b = lwe_public_b([[3, 5], [7, 2]], [4, 6], [1, -1]);
assert_eq!(public_b, [9, 5]);
println!("lwe_b={public_b:?}");
// lwe_b=[9, 5]
```

**لماذا نستخدم `rem_euclid(TOY_Q)` بدل `%`؟** لأن المعادلة $\mathbf{b} = (\mathbf{A}\mathbf{s} + \mathbf{e}) \bmod 17$ تتطلب بقاء الباقي موجبًا ضمن `0..17` حتى مع الخطأ السالب `-1`، فتنتج `[9, 5]` التي تمزج الضجيج بالمعادلات الخطية.

---

## 3. التسريع عبر التحويل النظري العددي (`NTT`) وفحص معاملات `FIPS 203`

**المشكلة:** ضرب كثيرتي حدود بدرجة `256` بالطريقة المدرسية يكلّف $256^2 = 65{,}536$ عملية ضرب ($O(n^2)$)، كما أن قبول معاملات خارج النطاق القياسي في مفتاح `ML-KEM` يفسد التحويل.

**التشبيه:** **التحويل النظري العددي (`NTT` — Number Theoretic Transform)** يعمل كنسخة صحيحة بلا فواصل عشرية من **تحويل فورييه السريع (`FFT`)**: يقيّم كثيرتي الحدود عند **جذور الوحدة المعيارية** modulo **معامل الحلقة (`Ring Modulus`)** $q = 3329$ بزمن $O(n \log n)$، فيتحوّل الضرب إلى ضرب مباشر لكل معامل بنظيره ($O(n)$) ثم يعكس التحويل؛ ويتوقف التشبيه عند أمان التنفيذ لأن أي تفرّع يعتمد على السرّ داخل `NTT` يفتح قناة جانبية.

```rust
const ML_KEM_Q: u16 = 3329; // 3329 - 1 = 2^8 * 13 لتوفير جذور وحدة لـ NTT

fn all_coeffs_canonical(coeffs: &[u16]) -> bool {
    coeffs.iter().all(|&coeff| coeff < ML_KEM_Q) // FIPS 203 §7.2: رفض [3329..4095]
}

assert!(all_coeffs_canonical(&[0, 128, 3328]));
assert!(!all_coeffs_canonical(&[12, 3329]));
println!("fips203_canonical_check=ok");
// fips203_canonical_check=ok
```

**لماذا يُرفض النطاق `[3329..4095]` وفق `FIPS 203 §7.2`؟** معامل الحلقة القياسي `ML_KEM_Q = 3329` يتيح تسريع `NTT`، وفحص كل معامل `12-bit` قبل `NTT` يفرض تمثيلًا فريدًا للمفتاح العام ويمنع التباين بين التنفيذات.

---

## 4. توقيعات `ML-DSA` ونمط أخذ العينات بالرفض (`Rejection Sampling`)

**المشكلة:** في توقيعات **`ML-DSA` (`FIPS 204`)** ($q = 8{,}380{,}417$) يجمع التوقيع قناعًا عشوائيًا مع المفتاح السري، فتكشف المعاملات القريبة من حواف النطاق عن المفتاح تدريجيًا.

**التشبيه:** نمط **فيات-شامير مع الإلغاء (`Fiat-Shamir with Aborts`)** عبر **أخذ العينات بالرفض (`Rejection Sampling`)** يشبه **قصّ شريط من المنتصف فقط وإتلاف أي قطعة تلامس الحافة**: إذا تجاوز أي معامل السقف `bound = gamma1 - beta`، يُلغي الموقِّع المحاولة ويعيدها بقناع جديد حتى يستقل التوزيع عن المفتاح السري؛ ويتوقف التشبيه لأن الإعادة ليست فشلًا بل سلوك متوقَّع يستغرق بضع دورات.

```rust
fn accept_sig_coeffs(z_coeffs: &[i32], gamma1: i32, beta: i32) -> bool {
    let bound = gamma1 - beta;
    z_coeffs.iter().all(|&coeff| coeff.abs() < bound)
}

assert!(accept_sig_coeffs(&[0, -120, 4_000], 1 << 19, 196));
assert!(!accept_sig_coeffs(&[10, (1 << 19) - 196], 1 << 19, 196)); // حافة ML-DSA-65 => رفض وإعادة
println!("rejection_sampling_guard=ok");
// rejection_sampling_guard=ok
```

**لماذا نرفض التوقيع عند ملامسة الحدّ `gamma1 - beta`؟** وفق معاملات **`ML-DSA-65` (`FIPS 204`: `gamma1 = 2^19` و`beta = 196`)**، أي معامل يبلغ الحدّ يسرّب إحصائيًا معلومات عن المفتاح السري، فتُعيد الدالة `false` لإعادة المحاولة بقناع جديد.

---

## 5. التوقيعات بالتجزئة (`SLH-DSA`) والبدائل الاحتياطية

**المشكلة:** ماذا لو اكتُشفت مستقبلًا ثغرة رياضية في عائلة الشبكات كلها؛ كيف نحافظ على تنوّع رياضي لتوقيع جذور الشهادات والبرمجيات الثابتة؟

**التشبيه:** **`SLH-DSA` (`SPHINCS+` — `FIPS 205`)** يشبه **خزنة احتياطية تعتمد على أقفال التجزئة فقط (`SHA2`/`SHAKE`)** بلا أي افتراضات شبكية؛ متغيرات `s` (`Small`) أصغر حجمًا وأبطأ، ومتغيرات `f` (`Fast`) أسرع 10–20× مقابل حجم مضاعف.

ويتوقف التشبيه عند **التوقيعات ذات الحالة (`Stateful Signatures`)** مثل **`LMS`/`XMSS`** (`NIST SP 800-208`) التي تصبح قاتلة أمنيًا إذا أُعيد استخدام فهرس ورقة واحد، لذا تُدار حصريًا داخل **وحدة الأمن العتادية (`HSM` — Hardware Security Module)**.

كما اختارت `NIST` خوارزمية **`HQC`** (قائمة على الأكواد) كبديل احتياطي لـ `ML-KEM` في مارس 2025، و **`FN-DSA`** (`Falcon` — شبكات `NTRU` بتوقيع ~`666 B` لكن تنفيذها ثابت الزمن معقّد).

```rust,lib
pub struct StatefulLeafCounter {
    next: u64,
    max_leaves: u64,
}
impl StatefulLeafCounter {
    pub fn reserve_leaf(&mut self) -> Option<u64> {
        if self.next >= self.max_leaves {
            return None;
        }
        let leaf = self.next;
        self.next = self.next.checked_add(1)?;
        Some(leaf)
    }
}
```

**لماذا تستلزم `LMS`/`XMSS` وحدة `HSM` غير قابلة للاستنساخ؟** لأن `reserve_leaf` تحجز كل ورقة مرة واحدة فقط عبر `checked_add(1)` وترفض التوقيع فور النفاد؛ وأي استعادة للقطة قديمة تعيد استخدام ورقة وتكسر المفتاح، بخلاف `SLH-DSA` عديم الحالة.

---

## 6. جدول المعاملات والأحجام المعيارية (`FIPS 203 / 204 / 205`)

**المشكلة:** كيف تختار فئة الأمان المناسبة دون مفاجآت في حجم الحزم الشبكية أو مساحة تخزين الشهادات؟

**التشبيه:** فئات أمان `NIST` (`Cat 1–5`) تشبه **درجات تصفيح الأبواب** (تكافئ `Cat 1` أمان `AES-128`، و `Cat 3` أمان `AES-192`، و `Cat 5` أمان `AES-256`): كلما رفعت التصفيح زاد وزن الباب (حجم المفتاح والتوقيع بالبايتات)؛ ويتوقف التشبيه لأن بعض الخوارزميات مثل `SLH-DSA` تحمل مفتاحًا عامًا صغيرًا جدًا مقابل توقيع ضخم.

يعرض الجدول التالي الأحجام الدقيقة للمعايير المعتمدة (و **`PKI`** هي البنية التحتية للمفاتيح العامة — *Public Key Infrastructure*):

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

```rust
const MLKEM768_PK: usize = 1_184;
const MLKEM768_CT: usize = 1_088;
const X25519_PUB: usize = 32;
const TCP_IPV4_MSS: usize = 1_460;

let client_share = MLKEM768_PK + X25519_PUB; // 1,216 B
let server_share = MLKEM768_CT + X25519_PUB; // 1,120 B
assert!(client_share < TCP_IPV4_MSS && client_share + 300 > TCP_IPV4_MSS);
println!("client_share={client_share}B server_share={server_share}B");
// client_share=1216B server_share=1120B
```

**لماذا تتجاوز المصافحة الهجينة مقطعًا واحدًا؟** يبلغ `ClientKeyShare` وحده `1,216 B` (`1,184 + 32`)؛ ومع ترويسات `TLS ClientHello` (~`300 B`) يتجاوز أقصى حجم مقطع لبروتوكول التحكم في النقل (**`TCP MSS`** — *Maximum Segment Size*، `1,460 B`)، فتخطّط البروتوكولات لميزانية حزمتين على بروتوكول التحكم في النقل (`TCP`) وبروتوكول النقل السريع المشفّر (`QUIC`).

---

## 7. معمارية المُجمِّع الهجين (`X25519 + ML-KEM-768`)

**المشكلة:** دمج سرّ كلاسيكي (`X25519`) مع سرّ ما بعد كمّي (`ML-KEM-768`) بالعملية البتّية الحصرية (`XOR`) خام دون فحص الأسرار الصفرية ودون ربط السياق يعرّض الجلسة لهجمات التخفيض وإعادة الربط.

**التشبيه:** المُجمِّع الهجين يشبه **خزنة بقفلين مختلفين من مصنعين مستقلين**: لا تُفتح إلا بجمع مفتاحَي القفلين داخل **دالة اشتقاق مفاتيح (`KDF` — Key Derivation Function)** مثل `HKDF-SHA256` فوق **مادة المفتاح الأولية (`IKM` — Input Keying Material)** داخل `Zeroizing<[u8; 64]>` (راجع الدرس 9.2 لآلية التصفير)؛ فتستخلص مرحلة `HKDF-Extract` أولًا **المفتاح شبه العشوائي (`PRK` — Pseudorandom Key)** بطول `32` بايتًا قبل توسيعه إلى مفتاح الجلسة.

كما يُنقش رقم الغرفة وهوية الطرفين (معرّف الجناح [`SuiteId`](../examples/level-09-crypto-pqc/src/pqc/kem_hybrid.rs) والمفاتيح العامة و `ct`، كلٌّ مسبوقٌ بطوله بصيغة **`u64 BE`** — عدد صحيح غير موقّع من 64 بت بترتيب البايت الأعلى قيمةً أولًا *Big-Endian*) على القالب، ثم تُتلف المفاتيح المؤقتة فورًا؛ ويتوقف التشبيه إذا سمح الخادم بالتفاوض الصامت للرجوع إلى قفل واحد فقط.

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
         |  HKDF-Extract: HMAC(salt, IKM) |           |
         |       -> PRK (32B)             |           |
         +----------------+---------------+           |
                          |                           v
                          |         +----------------------------------------+
                          |         | Expand info (u64 BE Length-Prefixed):  |
                          |         | ROLE_PINNED_EXPAND_TAG || suite_id (u16) |
                          |         | || len(pk_init) || pk_init             |
                          |         | || len(pk_resp) || pk_resp             |
                          |         | || len(ct) || ct || len(ctx) || ctx    |
                          |         +--------------------+-------------------+
                          +------------------------------+
                                        v
                   +-------------------------------------------+
                   | HKDF-Expand: HMAC(PRK, info || 0x01)      |
                   |     -> Zeroizing<SessionKey (32B)>        |
                   +-------------------------------------------+
```

يبني المقطع التالي مادة المفتاح الأولية الهجينة (`IKM` بطول `64` بايتًا) بعد رفض أي سرّ صفري بزمن ثابت عبر `subtle::ConstantTimeEq` وتغليف الناتج بـ `Zeroizing`:

```rust
// [خارجي: يتطلب subtle و zeroize]
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

fn is_all_zero(bytes: &[u8; 32]) -> Choice {
    bytes.ct_eq(&[0u8; 32])
}

pub fn assemble_hybrid_ikm(
    ss_x25519: &[u8; 32],
    ss_mlkem: &[u8; 32],
) -> Option<Zeroizing<[u8; 64]>> {
    let is_invalid = is_all_zero(ss_x25519) | is_all_zero(ss_mlkem);
    if bool::from(is_invalid) {
        return None;
    }
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_x25519);
    ikm[32..].copy_from_slice(ss_mlkem);
    Some(ikm)
}
```

**لماذا نستخدم `ct_eq` مع `|` غير المختصر بدل `||`؟** لأن `||` يسمح لبنية التحسين وتوليد الشيفرة الخلفية (`LLVM`) بتوليد تفرّع يسرّب عبر التوقيت أيّ السرَّين كان صفريًا؛ بينما يدمج `assemble_hybrid_ikm` السرَّين داخل `Zeroizing<[u8; 64]>` للتصفير التلقائي.

وفي `TLS 1.3` تربط **تجزئة سجل المصافحة (`Transcript Hash`)** الحقول، ويعتمد **`X-Wing`** (**مُغلِّف مفاتيح هجين يجمع `ML-KEM-768` و `X25519`**) صيغة `SHA3-256(ss_M || ss_X || ct_X || pk_X || label)`.

---

## مثال عملي: فرض أطوال `ML-KEM-768` وتأطير نص المصافحة العام وقت الترجمة

**المشكلة:** تمرير شريحة `&[u8]` خام للنص المغلّف `ct` يسمح بقبول طول خاطئ، كما أن وضع الأسرار الخام داخل `Vec<u8>` عادي مع حقول المصافحة العامة يُبقي الأسرار بلا تصفير في الذاكرة.

**التشبيه:** تغليف `ct` داخل نوع ثابت الطول `MlKem768Ciphertext<'a>(&'a [u8; 1088])` يشبه **مقياسًا هندسيًا يرفض أي قطعة لا تساوي 1088 ملم بالضبط قبل دخول خط التجميع**، مع إبقاء الأسرار داخل `Zeroizing<[u8; 64]>` وبناء سياق `info` من الحقول العامة المؤطّرة بالطول فقط؛ ويتوقف التشبيه إذا كان طول الحقل يتغيّر ديناميكيًا، فهناك نستخدم بادئة طول `u32 BE` محمية بـ `u32::try_from` و`checked_add`.

```rust
#[derive(Clone, Copy)]
struct MlKem768Ciphertext<'a>(&'a [u8; 1088]);

#[repr(u16)]
#[derive(Clone, Copy)]
enum KemSuite {
    X25519MlKem768 = 0x11EC,
}

fn build_public_info(
    suite: KemSuite,
    ciphertext: MlKem768Ciphertext<'_>,
    context: &[u8],
) -> Option<Vec<u8>> {
    if context.is_empty() {
        return None;
    }
    let context_len = u32::try_from(context.len()).ok()?;
    let ciphertext_len = u32::try_from(ciphertext.0.len()).ok()?;
    // 2 بايت لمعرّف المجموعة + 4 لطول السياق + السياق + 4 لطول النص المغلّف + 1088
    let total_capacity = 2usize
        .checked_add(4)?
        .checked_add(context.len())?
        .checked_add(4)?
        .checked_add(ciphertext.0.len())?;
    let mut info = Vec::with_capacity(total_capacity);
    info.extend_from_slice(&(suite as u16).to_be_bytes());
    info.extend_from_slice(&context_len.to_be_bytes());
    info.extend_from_slice(context);
    info.extend_from_slice(&ciphertext_len.to_be_bytes());
    info.extend_from_slice(ciphertext.0.as_slice());
    Some(info)
}

assert!(build_public_info(
    KemSuite::X25519MlKem768,
    MlKem768Ciphertext(&[9; 1088]),
    b"",
).is_none());
```

**لماذا يحمي هذا التغليف سياق الاشتقاق؟** يثبّت `#[repr(u16)]` معرّف المجموعة `0x11EC`، ويضمن `MlKem768Ciphertext<'a>` طول `1088` بايتًا وقت الترجمة. ولا يضع `build_public_info` أي أسرار داخل `Vec<u8>` عادي؛ بل يبني حقل `info` العام لـ `HKDF-Expand` عبر `u32::try_from` و`checked_add` لفشل مغلق عند أي فيضان، مع تسبيق كل حقل بطوله `u32` بترتيب البايت الأكبر أولًا (`Big-Endian`) لمنع تصادم اللصق بين السياق والنص المغلّف.

### خطأ قريب (Near-Miss): منع خلط سرّ `X25519` مع سرّ `ML-KEM-768`

يوضح هذا المثال كيف تمنع الأنواع المغلِّفة (`Newtypes`) تبديل سرّ `X25519` مع سرّ `ML-KEM-768` وقت الترجمة:

```rust
// ❌ محاولة تبديل موضعَي سرّ X25519 و ML-KEM-768 تفشل وقت الترجمة بفضل Newtypes
struct X25519Shared([u8; 32]);
struct MlKem768Shared([u8; 32]);

fn combine_hybrid(_classical: &X25519Shared, _pqc: &MlKem768Shared) -> u8 {
    0
}

let x25519_ss = X25519Shared([0x11; 32]);
let mlkem_ss = MlKem768Shared([0x22; 32]);
// خطأ ترجمة E0308: expected `&X25519Shared`, found `&MlKem768Shared`
let _ = combine_hybrid(&mlkem_ss, &x25519_ss);
```

**لماذا يفشل وقت الترجمة؟** لأن تغليف السرّين في نوعين متمايزين (`X25519Shared` و `MlKem768Shared`) يمنع تبديل موضعيهما صمتًا، فيوقف المترجم الخطأ فورًا برمز `E0308`.

---

## 8. توقيع رقمي ما بعد كمّي في Rust (`ML-DSA-65` — `FIPS 204`)

**المشكلة:** كيف توقّع بيان إصدار أو برمجية ثابتة (`Firmware`) بتوقيع مقاوم للحواسيب الكمّية مع منع إعادة استخدام التوقيع في سياق بروتوكول مختلف وحماية المفتاح من هجمات حقن الأعطال؟

**التشبيه:** التوقيع بـ **`ML-DSA-65`** مع سياق صريح (`ctx`) يشبه **ختمًا رسميًا يحمل اسم الوزارة وتاريخ المعاملة داخل الختم نفسه**: حتى لو سرق أحد صورة الختم، لا تصلح إلا لتلك المعاملة تحديدًا.

كما يخلط الوضع المُحصَّن (**`Hedged`** عبر `sign_randomized`) `32` بايت عشوائية من النظام لمنع تسريب المفتاح عند حقن أعطال؛ ويتوقف التشبيه عند الحاجة لتوقيع حتمي قابل للتكرار في اختبارات المتجهات القياسية.

```rust
// [خارجي: يتطلب حزمة ml-dsa (FIPS 204) مع features = ["getrandom", "zeroize"]]
use ml_dsa::common::getrandom::SysRng;
use ml_dsa::{ExpandedSigningKey, Generate, MlDsa65, SigningKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaSignError {
    SigningFailed,
}

pub fn sign_and_verify_release() -> Result<(), MlDsaSignError> {
    let signing_key = SigningKey::<MlDsa65>::generate(); // يُصفَّر تلقائيًا عبر ZeroizeOnDrop
    let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(signing_key.as_seed());
    let verifying_key = expanded.verifying_key();
    let message = b"release-manifest-v1";
    let context = b"firmware-sign-v1";
    let signature = expanded
        .sign_randomized(message, context, &mut SysRng)
        .map_err(|_| MlDsaSignError::SigningFailed)?;
    assert!(verifying_key.verify_with_context(message, context, &signature));
    assert!(!verifying_key.verify_with_context(message, b"other-context", &signature));
    Ok(())
}
```

**كيف يحمي التوقيع بالسياق والوضع المُحصَّن (`Hedged`)؟** يصفّر `SigningKey::<MlDsa65>` نفسه عبر `ZeroizeOnDrop`، وتمزج `sign_randomized` عشوائية `SysRng` لصدّ حقن الأعطال مع سياق `context` (`<= 255` بايتًا) فترفض `verify_with_context` أي سياق مختلف فورًا.

- **تطبيق عملي في [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/):** راجع [`src/pqc/kem_hybrid.rs`](../examples/level-09-crypto-pqc/src/pqc/kem_hybrid.rs) و [`src/pqc/p256_field.rs`](../examples/level-09-crypto-pqc/src/pqc/p256_field.rs) و [`src/pqc/ml_dsa.rs`](../examples/level-09-crypto-pqc/src/pqc/ml_dsa.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `build_hybrid_kdf_input` و `fips_param_sizes` و `hybrid_x25519_mlkem768_fits_mtu` (فحص **أقصى وحدة نقل للشبكة MTU — *Maximum Transmission Unit***) في [`ex-09-constant-time/src/pqc.rs`](../exercises/ex-09-constant-time/src/pqc.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نبدأ بالهجين (`X25519 + ML-KEM-768`) بدل `ML-KEM` وحده اليوم؟** لأن الدمج الهجين السليم يضمن بقاء الاتصال محميًا حتى لو اكتُشفت ثغرة في إحدى الخوارزميتين أو خطأ تنفيذ فيها.
- **لماذا `ML-DSA` للاستخدام العام و `SLH-DSA` للاحتياط الحرج؟** توقيع `ML-DSA-65` (`3,309 B`) سريع جدًا؛ أما `SLH-DSA` (`7.8–49.9 KB`) فأبطأ لكنه لا يعتمد إلا على أمان دوال التجزئة، مما يجعله مثاليًا لجذور الشهادات (`Root CA`) و `Firmware`.
- **متى يتوقف تغليف المفاتيح الهجين (`KEM`) عن حمايتك؟** إذا سمحت للخادم بالتفاوض الصامت للرجوع إلى `X25519` وحده، أو لم تصفّر `IKM` والأسرار الوسيطة (`zeroize`).

## خطأ شائع

> **الخطأ:** دمج سرَّي `X25519` و `ML-KEM` بـ `XOR` خام مباشرةً دون `KDF` أو ربط للنص المشفّر، أو تأجيل هجرة `KEM` بحجة عدم وجود حاسوب كمّي اليوم.
> **التصحيح:** استخدم `HKDF-SHA256` أو `KMAC256` (**دالة مصادقة واشتقاق مفاتيح من عائلة `Keccak`/`SHA-3`**)/`SHA3` فوق كلا السرَّين مع ربط النصوص المشفّرة ووسم **فصل النطاقات (`Domain Separation` — وسم مميّز يمنع إعادة استخدام البصمة بين سياقات مختلفة)**، وانشر `X25519MLKEM768` اليوم ضد `HNDL`.

## توقّع النتيجة

كم بتّ أمان فعلي يبقى نظريًا لـ `AES-128` و `AES-256` تحت **خوارزمية غروفر**؟

```rust
fn post_quantum_symmetric_bits(classical_bits: u32) -> u32 {
    classical_bits / 2
}

println!(
    "AES-128 -> {}-bit, AES-256 -> {}-bit",
    post_quantum_symmetric_bits(128),
    post_quantum_symmetric_bits(256),
);
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`AES-128 -> 64-bit, AES-256 -> 128-bit`**؛ لأن خوارزمية غروفر تخفض تعقيد البحث من $2^n$ إلى $2^{n/2}$ (نصف عدد البتّات)، لذلك يظل `AES-256` (و `ChaCha20-Poly1305`) آمنًا كمّيًا بينما ينخفض `AES-128` نظريًا إلى `64-bit`.

</details>

## تحدي

صمّم أداة فحص لميزانية تواقيع سلسلة شهادات ما بعد كمّية عبر التعداد `CertSigKind` (بقيم `Ed25519` = 64 بايتًا، `MlDsa65` = 3,309 بايتات، و`SlhDsa128s` = 7,856 بايتًا) وتعداد الخطأ `ChainBudgetError`، ثم اكتب الدالة `validate_pqc_chain_budget` بالضوابط التالية:

- رفض السلسلة الفارغة بالخطأ `EmptyChain`.
- اشتراط وجود توقيع ما بعد كمّي واحد على الأقل، وإلا إعادة `NoPostQuantumAnchor`.
- جمع أحجام التواقيع عبر `checked_add` ورفض تجاوز سقف الميزانية بالخطأ `ExceedsHandshakeBudget`.

<details>
<summary>الحل المقترح</summary>

```rust,lib
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertSigKind {
    Ed25519,
    MlDsa65,
    SlhDsa128s,
}

impl CertSigKind {
    pub const fn sig_bytes(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::MlDsa65 => 3_309,
            Self::SlhDsa128s => 7_856,
        }
    }

    pub const fn is_post_quantum(self) -> bool {
        !matches!(self, Self::Ed25519)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainBudgetError {
    EmptyChain,
    NoPostQuantumAnchor,
    ExceedsHandshakeBudget { total: usize, limit: usize },
}

pub fn validate_pqc_chain_budget(
    chain: &[CertSigKind],
    max_sig_bytes: usize,
) -> Result<usize, ChainBudgetError> {
    if chain.is_empty() {
        return Err(ChainBudgetError::EmptyChain);
    }
    let mut total = 0usize;
    let mut has_pqc = false;
    for &kind in chain {
        has_pqc |= kind.is_post_quantum();
        total = total
            .checked_add(kind.sig_bytes())
            .ok_or(ChainBudgetError::ExceedsHandshakeBudget {
                total: usize::MAX,
                limit: max_sig_bytes,
            })?;
    }
    if !has_pqc {
        return Err(ChainBudgetError::NoPostQuantumAnchor);
    }
    if total > max_sig_bytes {
        return Err(ChainBudgetError::ExceedsHandshakeBudget {
            total,
            limit: max_sig_bytes,
        });
    }
    Ok(total)
}
```

**كيف تضبط `validate_pqc_chain_budget` أمان سلسلة الشهادات وحجم المصافحة؟** ترفض أي سلسلة فارغة (`EmptyChain`) أو خالية من أي مرساة ما بعد كمّية (`NoPostQuantumAnchor`)، وتجمع أحجام التواقيع عبر `checked_add` لمنع فيضان الحسابات قبل فرض سقف `max_sig_bytes` حتى لا تتضخم رسالة المصافحة بصمت.

</details>

---

## ملحق التحصين الإنتاجي: المُجمِّع الهجين الكامل، فحوصات `FIPS 203`/`204`، و `KyberSlash` (اختياري ويمكن تخطيه في القراءة الأولى)

> **ملاحظة:** هذا الملحق **اختياري ويمكن تخطيه في القراءة الأولى**؛ يغطي الاستخلاص والتوسيع الكاملين لمفتاح الجلسة الهجين، وفحوصات المعيار الصارمة (`FIPS 203`/`204`)، وقناة `KyberSlash`، وميزانية حزم `TCP`/`QUIC`.

### 1. استخلاص `PRK` (`HKDF-Extract`) وتوسيع مفتاح الجلسة (`HKDF-Expand`) وفق `RFC 5869`

نبني تدفّق المُجمِّع الهجين الإنتاجي عبر ثلاث مراحل مترابطة في المقاطع الثلاثة التالية: تشغيل جولة تغليف وفكّ تغليف `ML-KEM-768` (`run_mlkem768_round`)، ثم دمج سرّ `X25519` مع السرّ ما بعد الكمّي داخل `Zeroizing<[u8; 64]>` بعد رفض الأسرار الصفرية بزمن ثابت (`build_hybrid_ikm`).

وأخيرًا ننفّذ مرحلتَي `RFC 5869` كاملتين (`hkdf_extract_and_expand`): **`HKDF-Extract`** (`PRK = HMAC-SHA256(salt, IKM)`) لاستخلاص **المفتاح شبه العشوائي (`PRK` — Pseudorandom Key)** تليها **`HKDF-Expand`** (`OKM = HMAC-SHA256(PRK, info || 0x01)`) لتوسيع مفتاح الجلسة مع ربط السياق والنص المغلّف.

نبدأ أولًا بالدالة `run_mlkem768_round` التي تولّد زوج مفاتيح `ML-KEM-768` وتنفّذ التغليف وفكّ التغليف وتتحقّق بزمن ثابت من تطابق السرّ وعدم صفريته، لتعيد النص المغلّف والسرّ المشترك داخل `Zeroizing<[u8; 32]>` قبل خطوة الدمج الهجين التالية:

```rust
// [خارجي: يتطلب ml-kem (0.3) و subtle و zeroize]
use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemRoundError {
    SecretMismatchOrZero,
}

pub fn run_mlkem768_round() -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), MlKemRoundError> {
    let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
    let (ciphertext, sender_shared) = encapsulation_key.encapsulate();
    let sender_secret = Zeroizing::new(sender_shared);
    let receiver_secret = Zeroizing::new(decapsulation_key.decapsulate(&ciphertext));
    let matched = sender_secret.as_slice().ct_eq(receiver_secret.as_slice());
    let non_zero = !sender_secret.as_slice().ct_eq(&[0u8; 32]);
    if !bool::from(matched & non_zero) {
        return Err(MlKemRoundError::SecretMismatchOrZero);
    }
    let mut shared_out = Zeroizing::new([0u8; 32]);
    shared_out.copy_from_slice(sender_secret.as_slice());
    Ok((ciphertext.as_slice().to_vec(), shared_out))
}
```

**لماذا تُغلَّف الأسرار بـ `Zeroizing` وتُقارن بـ `ct_eq`؟** تضمن `run_mlkem768_round` مسح السرَّين الوسيطَين تلقائيًا عند الإسقاط، وتتحقّق بزمن ثابت من تطابق السرّ المفكوك وعدم صفريته وإلا تعيد `MlKemRoundError::SecretMismatchOrZero` قبل تسليم `ciphertext`.

بعد الحصول على السرّ ما بعد الكمّي، ننتقل إلى `build_hybrid_ikm` لدمج سرّ `X25519` مع سرّ `ML-KEM-768` وتجميع **مادة المفتاح الأولية (`IKM` — Input Keying Material)** داخل `Zeroizing<[u8; 64]>` بعد رفض أي سرّ صفري بزمن ثابت:

```rust
// [خارجي: يتطلب subtle و zeroize و secret-primitives]
use secret_primitives::SecretKeyBytes;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridIkmError {
    ZeroSharedSecret,
}

pub fn build_hybrid_ikm(
    classical_secret: &SecretKeyBytes<32>,
    pqc_secret: &[u8; 32],
) -> Result<Zeroizing<[u8; 64]>, HybridIkmError> {
    let classical_zero = classical_secret.as_bytes().ct_eq(&[0u8; 32]);
    let pqc_zero = pqc_secret.ct_eq(&[0u8; 32]);
    if bool::from(classical_zero | pqc_zero) {
        return Err(HybridIkmError::ZeroSharedSecret);
    }
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(classical_secret.as_bytes());
    ikm[32..].copy_from_slice(pqc_secret);
    Ok(ikm)
}
```

**لماذا نرفض السرّ الصفري قبل دالة اشتقاق المفاتيح (`HKDF`)؟** تفحص `build_hybrid_ikm` كلا السرَّين بـ `ct_eq` ومعامل `|` غير المختصر بزمن ثابت، ثم تدمجهما داخل `Zeroizing<[u8; 64]>` ليُصفَّر تلقائيًا عند الخروج من النطاق.

بعد تجهيز `ikm`، ننفّذ مرحلتَي `RFC 5869` كاملتين: **`HKDF-Extract`** (`PRK = HMAC-SHA256(salt, IKM)`) تليها **`HKDF-Expand`** (`OKM = HMAC-SHA256(PRK, info || 0x01)`) لربط معرّف المجموعة والسياق والنص المغلّف:

```rust
// [خارجي: يتطلب hmac (0.13) و sha2 (0.11) و zeroize]
use hmac::{digest::FixedOutput, Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

const HYBRID_SUITE_ID: u16 = 0x11EC;
const HYBRID_HKDF_SALT: &[u8] = b"X25519-MLKEM768-v1";

pub fn hkdf_extract_and_expand(
    ikm: &[u8; 64],
    context: &[u8],
    ciphertext: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut prk = Zeroizing::new([0u8; 32]);
    let mut okm = Zeroizing::new([0u8; 32]);

    // المرحلة 1: HKDF-Extract — PRK = HMAC-SHA256(salt, IKM)
    let mut extractor = Hmac::<Sha256>::new_from_slice(HYBRID_HKDF_SALT)
        .expect("fixed HKDF salt is valid");
    extractor.update(ikm);
    FixedOutput::finalize_into(extractor, (&mut *prk).into());

    // المرحلة 2: HKDF-Expand — OKM = HMAC-SHA256(PRK, info || 0x01)
    let mut expander = Hmac::<Sha256>::new_from_slice(&prk[..])
        .expect("32-byte PRK is valid");
    let context_len = u64::try_from(context.len()).expect("context length fits in u64");
    let ciphertext_len = u64::try_from(ciphertext.len()).expect("ciphertext length fits in u64");
    expander.update(&HYBRID_SUITE_ID.to_be_bytes());
    expander.update(&context_len.to_be_bytes());
    expander.update(context);
    expander.update(&ciphertext_len.to_be_bytes());
    expander.update(ciphertext);
    expander.update(&[0x01]);
    FixedOutput::finalize_into(expander, (&mut *okm).into());

    okm
}
```

**لماذا ننفّذ المرحلتين بهذا الترتيب الصريح؟** تركّز مرحلة **`HKDF-Extract`** الإنتروبيا من `ikm` مع ملح فصل النطاق داخل `prk` محمي بـ `Zeroizing`.

ثم تربط مرحلة **`HKDF-Expand`** معرّف المجموعة `0x11EC` والسياق والنص المغلّف (كلٌّ مسبوقٌ بطوله `u64` بترتيب `Big-Endian` لمنع غموض اللصق) متبوعةً ببايت العدّاد الإلزامي `0x01` لإنتاج مفتاح جلسة `32` بايتًا داخل `Zeroizing`.

*(يعتمد هذا التأطير المسبوق بالطول الأسلوب نفسه المطبَّق في `derive_hybrid_session_key_with_roles` داخل [`kem_hybrid.rs`](../examples/level-09-crypto-pqc/src/pqc/kem_hybrid.rs)).*

### 2. تحويل `Fujisaki-Okamoto`، فحوصات `FIPS 203 §§7.2–7.3`، وقناة `KyberSlash`

- **الرفض الضمني (`Fujisaki-Okamoto` — أمان `IND-CCA2` ضد هجمات النص المشفّر المختار):** عند فكّ تغليف `ML-KEM` يُعاد التغليف داخليًا للتحقق؛ وفي حال التلاعب لا يُعاد خطأ صريح بل **سرّ زائف حتمي** لمنع هجمات التمييز (`Decryption Oracle`).
- **فحوصات `FIPS 203 §7.2` و `§7.3`:** يُلزم `§7.2` بفحص كل معامل `12-bit` في **مفتاح التغليف (`ek` — *Encapsulation Key*)** ليكون أصغر قطعيًا من $q = 3329$ (ورفض `[3329..4095]` فورًا). ويُلزم `§7.3` عند استيراد **مفتاح فكّ التغليف (`dk` — *Decapsulation Key*)** بالتحقق من تطابق بصمة `H(ek)` المضمَّنة مع تجزئة `ek`.
- **قناة `KyberSlash` الجانبية:** استخدام تعليمة القسمة الصحيحة (`/` أو `%`) أثناء ضغط/فكّ ضغط المعاملات يُسرّب المفتاح السري عبر التوقيت المتغير لتعليمة `DIV`؛ الحل الإلزامي هو استبدال القسمة بضرب **`Barrett`** أو **`Montgomery`** ثابت الزمن بلا تفرّع أو قسمة.

### 3. أوضاع `FIPS 204` (`Hedged`/`HashML-DSA`)، نقاط `X25519`، وميزانية `TCP`/`QUIC`

- **أوضاع `ML-DSA` (`FIPS 204`):** يخلط الوضع الافتراضي **المُحصَّن (`Hedged`)** 32 بايت عشوائية (`rnd`) لصدّ حقن الأعطال (`Fault Injection`)، ويوفر **`HashML-DSA`** تجزئة مسبقة بـ **معرّف كائن (`OID` — Object Identifier)** صريح للرسائل الضخمة و `HSM`.
- **نقاط الرتبة المنخفضة (`Low-Order Curve Checks`):** في [`kem_hybrid.rs`](../examples/level-09-crypto-pqc/src/pqc/kem_hybrid.rs) و [`p256_field.rs`](../examples/level-09-crypto-pqc/src/pqc/p256_field.rs)، يفرض `HybridKeyBinding` نوع `X25519PublicKey` الذي يرفض جميع نقاط الرتبة المنخفضة الـ **`7` إجمالًا** بزمن ثابت مع قناع البت 255، إلى جانب `SecP256r1PublicKey` ورفض الأسرار الصفرية قبل `HKDF-Extract` و `HKDF-Expand`.
- **ميزانية حزم الشبكة (الحد الأقصى لمقطع `TCP MSS` و `QUIC` Anti-Amplification):** يبلغ `ClientKeyShare` لـ `X25519MLKEM768` **`1,216 B`** (`1,184 + 32`) و `ServerKeyShare` **`1,120 B`** (`1,088 + 32`). بالتالي تتجاوز `TLS ClientHello` مقطع `TCP` واحد (`1 MSS ≈ 1,460 B`) وتضطر مصافحة `QUIC` لحزمتي `Initial` تحت حدّ التضخيم `3×` حتى يُتحقّق من عنوان العميل؛ اربط دائمًا `SuiteId` داخل `KDF` لصدّ التخفيض (`Downgrade`).

### 4. نظافة ميزة `zeroize` عبر التبعيات الثماني ووحدة `pqc.rs`

**المشكلة:** يضاعف التشفير الهجين وما بعد الكمّي الأسرار الوسيطة على المكدس، ونسيان تفعيل ميزة `zeroize` في أي تبعية تشفيرية يترك بقايا المفاتيح حيةً في الذاكرة بعد المصافحة.

**التشبيه:** يشبه ذلك **إحكام قفل الخزنة الخارجية وترك نسخة من المفتاح داخل آلة النسخ**؛ ويتوقف التشبيه لأن مفاتيح `ML-KEM` و`ML-DSA` تشغل آلاف البايتات وتتعرض لـ `core dump` أو إعادة استخدام إطارات المكدس ما لم يُفرض `ZeroizeOnDrop` عبر كامل سلسلة التبعيات.

- **لماذا التبعيات الثماني (`features = ["zeroize"]`)؟** تجمع المصافحة الهجينة والتوقيعات بين 6 حزم كلاسيكية (`hmac` و`sha2` و`aes-gcm` و`blake2` و`chacha20` و`ed25519-dalek`) وحزمتي ما بعد الكمّي (`ml-kem` و`ml-dsa`)، فيفرض `examples/Cargo.toml` تفعيل ميزة `zeroize` على الثماني جميعًا.
- **وراثة `hkdf 0.13` عبر `hmac`:** لا تعرّف `hkdf 0.13` ميزة `zeroize` مستقلة، بل تعتمد على `hmac 0.13` لتصفير المفتاح الوسيط (`Prk`) تلقائيًا عند `Drop` كما في [`examples/level-09-crypto-pqc/src/hkdf.rs`](../examples/level-09-crypto-pqc/src/hkdf.rs).
- **بنية وحدة `pqc`:** تنسّق [`examples/level-09-crypto-pqc/src/pqc.rs`](../examples/level-09-crypto-pqc/src/pqc.rs) وحدتَي [`kem_hybrid.rs`](../examples/level-09-crypto-pqc/src/pqc/kem_hybrid.rs) (`MlKem768EncapsulationKey` و`MlKem768DecapsulationKey` و`ML_KEM_768_CIPHERTEXT_LEN`) و[`ml_dsa.rs`](../examples/level-09-crypto-pqc/src/pqc/ml_dsa.rs) (`MlDsa65Signer`).
  - **التحقق السكوني للتصفير:** تتحقق الاختبارات وقت الترجمة عبر `assert_zeroize_on_drop` و`assert_send_sync` من [`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs) (بميزة `zeroize`).

---

- **شور** تكسر `RSA` و `ECC` بالكامل؛ **غروفر** تنصف أمان المتماثل والتجزئة نظريًا (اعتمد مفاتيح `256-bit` و `SHA-384`/`SHA-512`).
- افصل أولويات الهجرة وفق **`HNDL`**: انشر الهجين **`X25519 + ML-KEM-768` (`FIPS 203`)** اليوم، وخطّط لتوقيعات **`ML-DSA` (`FIPS 204`)** و **`SLH-DSA` (`FIPS 205`)** حسب عمر الشهادات.
- اربط في مُجمِّع المفاتيح الهجين كلا السرَّين والنصوص المشفّرة ومعرّف الجناح التشفيري داخل دالة اشتقاق المفاتيح (`HKDF`)/`KMAC` مع تصفير فوري (`zeroize`) ومراعاة ميزانية حزم `TLS`/`QUIC`.

**المصادر:** [معيار NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) / [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) / [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)، [مسودة IETF `X25519MLKEM768`](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)، [مسودة `X-Wing`](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)، [بحث `KyberSlash`](https://kyberslash.cr.yp.to/)، [RustCrypto](https://github.com/RustCrypto) ([`ml-kem`](https://docs.rs/ml-kem/)، [`ml-dsa`](https://docs.rs/ml-dsa/)، [`slh-dsa`](https://docs.rs/slh-dsa/))، [توثيق `rustls` Hybrid PQC](https://github.com/rustls/rustls) | **السابق:** [9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و `PKCE S256`)](02b-cryptographic-token-security-jwt-paseto-oauth.md) | **التالي:** [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](04-fuzzing-and-supply-chain-hardening.md) | **الدليل:** [دليل المستوى](./README.md)
