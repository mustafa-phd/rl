# 9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار

التشفير الآمن في Rust لا يقتصر على اختيار خوارزمية قوية، بل يجمع ثلاث ركائز متكاملة: **التشفير المصادَق مع بيانات مرتبطة (`AEAD` — Authenticated Encryption with Associated Data)** الذي يحمي السرية والسلامة معًا، و**العمليات ثابتة الزمن (`Constant-Time`)** التي تمنع كشف الأسرار بقياس زمن التنفيذ، و**تصفير الذاكرة الحتمي (`Zeroize`)** الذي يمسح المفاتيح فور انتهاء استخدامها دون أن يحذفه المحسّن.

> **حدود الملكية والترابط المنهجي:**
> - **نطاق `9.2`:** التشفير ثابت الزمن (`subtle`)، تصفير الأسرار (`zeroize`)، وهندسة `AEAD`/`Nonce` واشتقاق المفاتيح (`HKDF`) ونموذج التشفير المغلَّف (`Wrap-Before-Encrypt`).
> - **دفاعات الذاكرة و `Spectre`:** راجع [الدرس 11.2](../level-11-reverse-engineering-and-hardening/02-memory-mitigations-and-side-channels.md).
> - **داخليات وحدة الأمن العتادية (`HSM` — Hardware Security Module) ووحدة النظام الأساسي الموثوق (`TPM 2.0`) ومعيار `PKCS#11`:** مرجعها القياسي في [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

**خريطة الدرس:** جولة `AEAD` في 14 سطرًا ← القنوات الجانبية والمقارنة ثابتة الزمن (`subtle`) ← تصفير الأسرار (`zeroize`) ← القناع ثابت الزمن ← تصفير `Drop` وحجب `Debug` ← هندسة `AEAD` وربط البيانات المرتبطة (`AAD`) ← رياضيات `Nonce` وحدّ عيد الميلاد ← اشتقاق المفاتيح `HKDF` والسرية الأمامية (`PFS`) ← حدّ الثقة العتادي والتشفير المغلَّف ← ملحق التحصين الإنتاجي الاختياري.

## برنامجك الأول: جولة ختم وفتح تشفير مصادَق (`AEAD`) ورفض التلاعب

**المشكلة:** التشفير وحده يخفي المحتوى لكنه لا يمنع المهاجم من قلب بتّات النص المشفّر أو تبديل الترويسة صمتًا دون أن يكتشف المستقبل التلاعب.

**التشبيه:** التشفير المصادَق **`AEAD`** يشبه **مظروفًا مضادًا للعبث مختومًا بالشمع فوق عنوان المرسل**: العنوان هو **البيانات المرتبطة (`AAD`)** المقروءة بوضوح لكن أي تغيير فيها أو في المحتوى يكسر الختم (`16` بايتًا) فورًا؛ ويتوقف التشبيه إذا أعدت استخدام الرقم الفريد (**`Nonce`**) نفسه مرتين تحت المفتاح نفسه، فهنا ينهار أمان المظروفين معًا.

```rust
// [خارجي: يتطلب حزمة aes-gcm = "0.11"]
use aes_gcm::{Aes256Gcm, Nonce, aead::{Aead, KeyInit, Payload}};

fn main() -> Result<(), &'static str> {
    let cipher = Aes256Gcm::new(&[0x42u8; 32].into()); // في الإنتاج: OsRng + Zeroizing
    let nonce = Nonce::from([0x24u8; 12]);
    let aad = b"v1|c2s|seq=1";
    let mut ct = cipher.encrypt(&nonce, Payload { msg: b"pay:500", aad }).map_err(|_| "seal")?;
    let pt = cipher.decrypt(&nonce, Payload { msg: &ct, aad }).map_err(|_| "open")?;
    println!("sealed_len={} opened={}", ct.len(), String::from_utf8_lossy(&pt));
    // sealed_len=23 opened=pay:500
    ct[0] ^= 0x01; // قلب بت واحد في النص المشفّر
    println!("tampered_rejected={}", cipher.decrypt(&nonce, Payload { msg: &ct, aad }).is_err());
    // tampered_rejected=true
    Ok(())
}
```

**شرح خطوةً بخطوة:**
1. أنشأنا مشفّر `AES-256-GCM` بمفتاح طوله `32` بايتًا، ومرّرنا رقمًا فريدًا (`Nonce` بطول `12` بايتًا) مع ترويسة `AAD` غير مشفّرة لكنها مصادَقة.
2. أضافت `encrypt` وسم مصادقة بطول `16` بايتًا فتحوّل النص (`7` بايتات) إلى `23` بايتًا، وأعادت `decrypt` النص الأصلي بعد التحقق من الوسم.
3. فور قلب بتّ واحد (`ct[0] ^= 0x01`)، رفضت `decrypt` النص المشفّر قبل تسليم أي بايت واضح.

## 1. هجمات القنوات الجانبية والمقارنة ثابتة الزمن عبر `subtle`

**المشكلة:** حتى مع خوارزمية قوية، تتوقف المقارنة العادية بـ `==` عند أول بايت مختلف، فتكشف رمز المصادقة (**`HMAC` — Hash-based Message Authentication Code**) بقياس زمن الاستجابة.

**التشبيه:** مقارنة `==` العادية تشبه **قفل خزنة يُصدر صوت نقرة عند كل رقم صحيح**: السارق لا يجرّب كل التركيبات بل يصغي للزمن رقمًا بعد رقم؛ أما **`subtle`** فتغلق الصوت بجعل كل محاولة تستغرق الزمن نفسه؛ ويتوقف التشبيه عند جداول البحث في الذاكرة المخبّأة (`Cache`) حيث نحتاج عتاد `AES-NI`/`ARMv8` أو خوارزمية `ChaCha20` القائمة على **عمليات الجمع والتدوير والعملية البتّية الحصرية (`XOR`، `ARX` — Add-Rotate-XOR)**.

```rust
// [خارجي: يتطلب حزمة subtle]
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

pub fn verify_mac_ct(expected: &[u8; 32], actual: &[u8; 32]) -> Result<u8, &'static str> {
    let eq: Choice = expected.ct_eq(actual); // مقارنة ثابتة الزمن محصّنة ضد LLVM
    let picked = u8::conditional_select(&0u8, &1u8, eq); // اختيار بلا تفرّع شرطي
    if bool::from(eq) {
        Ok(picked)
    } else {
        Err("mac mismatch")
    }
}
```

**شرح خطوةً بخطوة:**
1. تقارن `ct_eq` جميع البايتات الـ `32` دون خروج مبكر وتُعيد `subtle::Choice` الذي يمنع محسّن `LLVM` من تحويلها إلى تفرّع شرطي (`if`/`jmp`).
2. تختار `conditional_select` بين `0u8` و `1u8` بعمليات بتّية ثابتة الزمن دون أي تفرّع يعتمد على السرّ.
3. نحول `Choice` إلى `bool` عبر `bool::from(eq)` فقط عند الحدّ النهائي للقرار، لا داخل حلقة المقارنة.

---

## 2. تصفير الأسرار حتميًا عبر `zeroize`

**المشكلة:** ترك المفاتيح في الذاكرة بعد انتهاء استخدامها يعرّضها للتسريب عبر تفريغ الذاكرة أو إعادة استخدام الكومة، كما أن تصفيرها العادي قد يحذفه المحسّن.

**التشبيه:** **`zeroize`** تشبه **مسح السبّورة فور مغادرة القاعة بتوثيق إجباري لا يُلغى**: تمسح البايتات والسعة الاحتياطية حتميًا عند `Drop`؛ ويتوقف التشبيه عند `mem::forget` أو `panic = "abort"` حيث لا يُستدعى `Drop`، كما قد تترك عمليات النقل بالقيمة نسخًا مؤقتة في السجلات.

```rust
// [خارجي: يتطلب حزمة zeroize (مع ميزة derive)]
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EphemeralSeed([u8; 32]);

pub fn zeroize_demo() -> (usize, usize) {
    let seed = EphemeralSeed([0x42u8; 32]);
    let scratch = Zeroizing::new(vec![0xABu8; 64]); // يُصفّر حتى السعة الاحتياطية عند Drop
    (seed.0.len(), scratch.len()) // (32, 64)
}
```

**شرح خطوةً بخطوة:**
1. يولّد الاشتقاق `#[derive(Zeroize, ZeroizeOnDrop)]` على `EphemeralSeed` دالة `Drop` تصفّر مصفوفة `[u8; 32]` تلقائيًا عند الخروج من النطاق.
2. يغلّف `Zeroizing::new(vec![...])` المخزن المؤقت على الكومة فيمسح كامل السعة (`0..capacity`) بما فيها البايتات الاحتياطية.
3. تعتمد `zeroize` داخليًا على `ptr::write_volatile` وحاجز `compiler_fence` لمنع المحسّن من حذف التصفير.

---

## 3. بناء القناع ثابت الزمن من المبادئ الأولى

**المشكلة:** كيف تكتب عملية اختيار أو مقارنة بلا أي جملة `if` يمكن لمحسّن المترجم أو متنبّئ التفرّع (`Branch Predictor`) استغلالها لتسريب بتّ سري؟

**التشبيه:** القناع البتّي يعمل كـ **مفتاح إضاءة شامل (`0x00` أو `0xFF`)**: بدل اختيار مسار تنفيذ مختلف، تُنفَّذ المعادلة نفسها دائمًا وتطفئ النتيجة غير المرغوبة أو تبقيها في دورة واحدة؛ ويتوقف التشبيه تعليميًا لأن `std::hint::black_box` ليست ضمانًا تشفيريًا رسميًا بديلًا عن `subtle::Choice` في الإنتاج.

```rust
fn ct_tag_match_mask(expected: &[u8; 16], actual: &[u8; 16]) -> u8 {
    let mut diff = 0u8;
    for (&x, &y) in expected.iter().zip(actual.iter()) {
        diff |= std::hint::black_box(x ^ y); // يراكم كل الاختلافات دون خروج مبكر
    }
    ((u16::from(std::hint::black_box(diff)).wrapping_sub(1)) >> 8) as u8
}

assert_eq!(ct_tag_match_mask(&[0xAA; 16], &[0xAA; 16]), 0xFF);
assert_eq!(ct_tag_match_mask(&[0xAA; 16], &[0xAB; 16]), 0x00);
println!("mask_eq=0x{:02X}", ct_tag_match_mask(&[0xAA; 16], &[0xAA; 16]));
// mask_eq=0xFF
```

**شرح خطوةً بخطوة:**
1. تراكم الحلقة `diff |= x ^ y` عبر البايتات الـ `16` كاملةً؛ فيبقى `diff == 0` فقط عند التطابق التام.
2. نحسب `u16::from(diff).wrapping_sub(1)`: إذا كان `diff == 0` يلتفّ الناتج إلى `0xFFFF`، وإلا يبقى البايت الأعلى `0x00`.
3. الإزاحة `>> 8` تنتج القناع `0xFF` عند التطابق و `0x00` عند أي اختلاف بلا أي `if`.

---

## مثال عملي: تصفير الأسرار حتميًا عند `Drop` وحجب `Debug`

**المشكلة:** قد يحذف محسّن `LLVM` سطر `self.0.fill(0)` في `Drop` عبر **حذف الكتابة الميتة (`DSE` — Dead Store Elimination)**، كما يسرّب `#[derive(Debug)]` المفاتيح إلى السجلات.

**التشبيه:** `ptr::write_volatile` مع `compiler_fence` يشبهان **أمر إتلاف وثائق موثّق بكاميرا**: لا يُسمح للمحسّن بتخطّي خطوة التمزيق بحجة أن الملف سيُلقى في سلة المهملات بعد ثانية؛ ويتوقف التشبيه لأن نقل المفتاح بالقيمة قد يترك نسخًا في سجلات المعالج، و `Drop` لا يعمل مع `panic = "abort"` أو `mem::forget`.

```rust
use std::{ptr, sync::atomic::{compiler_fence, Ordering}};

struct SecretWord(u32);
impl Drop for SecretWord {
    fn drop(&mut self) {
        // SAFETY: `&mut self.0` مرجع حصري صالح؛ `write_volatile` يمنع حذف التصفير.
        unsafe { ptr::write_volatile(&mut self.0, 0); }
        compiler_fence(Ordering::SeqCst);
    }
}

let word = SecretWord(0xCAFE_BABE);
println!("secret word active={} (will zeroize on drop)", word.0 != 0);
// secret word active=true (will zeroize on drop)
```

**شرح خطوةً بخطوة:**
1. امتنعنا عمدًا عن اشتقاق `Debug` و `Clone` و `Copy` على `SecretWord` لمنع تسريب القيمة أو نسخها.
2. عند خروج `word` من النطاق، تكتب `ptr::write_volatile` صفرًا لا يستطيع المحسّن حذفه بـ `DSE`.
3. يمنع `compiler_fence(Ordering::SeqCst)` إعادة ترتيب عملية التصفير عبر حدود التحرير.

### خطأ قريب (Near-Miss): منع طباعة مفتاح سري في `Debug`

نمتنع عمدًا عن اشتقاق `Debug` لهياكل تحوي مفاتيح سرية حتى لا تتسرّب البايتات الحساسة إلى السجلات عند الطباعة:

```rust
// ❌ عدم اشتقاق Debug لهيكل يحوي مادة مفتاح لمنع تسريب السر في السجلات
struct TlsClientConfig {
    server_name: &'static str,
    ticket_key: [u8; 16],
    alpn_port: u16,
}

let cfg = TlsClientConfig {
    server_name: "vault.internal", ticket_key: [0x55; 16], alpn_port: 8443,
};
println!("{cfg:?}"); // خطأ ترجمة E0277: `TlsClientConfig` doesn't implement `Debug`
```

**لماذا يفشل (وهي ميزة أمنية!)؟** منع `#[derive(Debug)]` و `Clone`/`Copy` عن هياكل الأسرار يحوّل أي محاولة طباعة أو نسخ عرضي للمفتاح إلى خطأ ترجمة فوري.

---

## 4. هندسة `AEAD` وربط السياق عبر `AAD`

**المشكلة:** التشفير بلا مصادقة يعرّضك لهجمات **مُنبّئ الحشو (`Padding Oracle`)**، وحتى مع `AEAD` يستطيع المهاجم تبديل السجلات (**`Record Swapping`**) ما لم نربط السياق عبر `AAD`.

**التشبيه:** حقل **`AAD`** يشبه **رقم الفاتورة واسم المستلم المطبوعَين على الختم الرقمي**: إذا نقل مهاجم المظروف المختوم من فاتورة إلى أخرى، يختلف الرقم المطبوع فينكسر الختم فورًا؛ ويتوقف التشبيه لأن محتوى `AAD` نفسه يظل مكشوفًا غير مشفّر، لذا لا تضع فيه أسرارًا.

| الغرض الأمني | المعيار الحديث | حزمة Rust الموصى بها |
| --- | --- | --- |
| التشفير المصادَق (**AEAD**) | `AES-256-GCM` / `ChaCha20-Poly1305` / `XChaCha20-Poly1305` | `aes-gcm` / `chacha20poly1305` / `ring` |
| التجزئة واشتقاق المفاتيح | **SHA-256** / **BLAKE3** / **HKDF** | `sha2` / `blake3` / `hkdf` (0.13) + `Zeroizing` |
| اشتقاق مفاتيح كلمات المرور | **Argon2id** | `argon2` |
| التوقيع الرقمي وتبادل المفاتيح | **Ed25519** / **X25519** | `ed25519-dalek` / `x25519-dalek` / `ring` |
| المقارنة ثابتة الزمن والتصفير | المقارنة ثابتة الزمن (`Constant-Time`) + التصفير الفوري (`Zeroize`) | **`subtle`** + **`zeroize`** (`ZeroizeOnDrop`) |

```text
  Key (32 B, Secret) -------+
  Nonce (12 B, Unique) -----+--> +------- AES-256-GCM -----+
  AAD (version|dir|seq) ----+--> |   Encrypt + Auth Tag    |
  Plaintext (N B) ----------+--> +-----------+-------------+
                                             |
                                             v
                       [ Ciphertext (N B) || Auth Tag (16 B) ]
          (Any 1-bit flip in Ciphertext, AAD, or Tag => Authentication Error!)
```

يبني المقطع التالي ترويسة `AAD` مسبوقة الطول تربط الإصدار والاتجاه والرقم التسلسلي والمستأجر لمنع تبديل السجلات:

```rust
fn build_record_aad(ver: u8, dir: u8, seq: u64, tenant: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(14 + tenant.len());
    aad.extend_from_slice(&[ver, dir]);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.extend_from_slice(&(tenant.len() as u32).to_be_bytes());
    aad.extend_from_slice(tenant);
    aad
}

let c2s = build_record_aad(1, 0, 7, b"acme");
let s2c = build_record_aad(1, 1, 7, b"acme");
assert_ne!(c2s, s2c);
println!("aad_len={} distinct_dir={}", c2s.len(), c2s != s2c);
// aad_len=18 distinct_dir=true
```

**شرح خطوةً بخطوة:**
1. نضع الإصدار `ver` والاتجاه `dir` (`0` من العميل للخادم و`1` بالعكس) والرقم التسلسلي `seq` بترتيب `Big-Endian` في بداية الـ `AAD`.
2. نُلحق طول اسم المستأجر `tenant.len()` كـ `u32` قبل البايتات نفسها لمنع أي غموض عند اللصق.
3. أي محاولة لنسخ سجلّ صالح وإعادة إرساله في الاتجاه المعاكس (`s2c` بدل `c2s`) تُنتج `AAD` مختلفًا فينهار وسم المصادقة فورًا.

- **تطبيق عملي في [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/):** راجع `seal_aes_256_gcm_in_place` و `open_aes_256_gcm_in_place` ([`oneshot.rs`](../examples/level-09-crypto-pqc/src/aead/oneshot.rs))، و `SecretKey`/`SecretBuffer` ([`primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs))، و `AeadSealer`/`AeadOpener` ([`session.rs`](../examples/level-09-crypto-pqc/src/aead/session.rs)) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `ct_eq` و `ct_select` و `zeroize_bytes` وحجب `Debug` في `SecretBuf<N>` بصفر تبعيات في [`ex-09-constant-time`](../exercises/ex-09-constant-time/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

---

## 5. رياضيات الـ `Nonce` وحدّ عيد الميلاد (`Birthday Bounds`)

**المشكلة:** إعادة استخدام قيمة `Nonce` واحدة مرتين تحت المفتاح نفسه في `AES-256-GCM` أو `ChaCha20-Poly1305` تُلغي تيار التشفير (`keystream`) فتكشف $P_1 \oplus P_2$ وتكسر مفتاح المصادقة بالكامل.

**التشبيه:** الـ `Nonce` يشبه **رقم تسلسل شيك بنكي لا يجوز تكراره**: إذا كان طول الرقم `96-bit` (`AES-GCM`) فإن التوليد العشوائي يصطدم عند نحو $2^{32}$ رسالة (مفارقة عيد الميلاد)، لذا نستخدم عدّادًا حتميًا رتيبًا مع **متجه التهيئة (`IV` — Initialization Vector)** (`IV ^ seq_u64`)، بينما يمنح `XChaCha20` (`192-bit`) مساحة عشوائية هائلة.

ويتوقف التشبيه عند استعادة لقطة جهاز افتراضي (`VM Snapshot`) قد تعيد العدّاد للخلف، وهنا نلجأ لـ `AES-GCM-SIV` (**متجه التهيئة الاصطناعي — Synthetic Initialization Vector**).

| الخوارزمية | حجم الـ `Nonce` | سقف العشوائية (`Birthday Bound`) | أثر تكرار `Nonce` واحد | الاستراتيجية الصحيحة |
| --- | --- | --- | --- | --- |
| **AES-256-GCM** | **96-bit** (12B) | $\approx 2^{32}$ رسالة (`SP 800-38D`) | كشف $P_1 \oplus P_2$ + كسر مفتاح `GHASH` | **عدّاد حتمي رتيب** (`IV ^ seq_u64`) وتدوير قبل $2^{23}$ حزمة |
| **خوارزمية `ChaCha20-Poly1305`** | **96-bit** (12B) | $\approx 2^{32}$ رسالة | كشف $P_1 \oplus P_2$ + كسر مفتاح `Poly1305` | **عدّاد حتمي رتيب** بلا التفاف؛ مثالي بلا `AES-NI` |
| **خوارزمية `XChaCha20-Poly1305`** | **192-bit** (24B) | $\approx 2^{80}$ رسالة ($p \le 2^{-32}$) | نفس كسر `ChaCha20-Poly1305` إن فُرض التكرار | **آمن للتوليد العشوائي المستقل (`OsRng`)** |

```rust
fn derive_counter_nonce(static_iv: [u8; 12], seq: u64, limit: u64) -> Option<[u8; 12]> {
    if seq >= limit {
        return None; // إيقاف الجلسة وطلب تدوير المفتاح قبل السقف
    }
    let mut nonce = static_iv;
    for (dst, b) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
        *dst ^= b;
    }
    Some(nonce)
}
let iv = [0x10u8; 12];
assert_ne!(derive_counter_nonce(iv, 0, 100), derive_counter_nonce(iv, 1, 100));
assert_eq!(derive_counter_nonce(iv, 100, 100), None);
println!("monotonic nonce derivation ok");
// monotonic nonce derivation ok
```

**شرح خطوةً بخطوة:**
1. تفحص الدالة `seq >= limit` أولًا لإجبار تدوير المفتاح قبل بلوغ حدّ الأمان ومنع التفاف العدّاد.
2. تدمج بايتات `seq.to_be_bytes()` عبر `XOR` مع البايتات الثمانية الأخيرة من `static_iv` وفق أسلوب أمان طبقة النقل (`TLS 1.3`).
3. تضمن هذه الصيغة الحتمية أن كل رقم تسلسل ينتج `Nonce` فريدًا دون الاعتماد على العشوائية في مساحة `96-bit`.

### خطأ قريب (Near-Miss): تكرار `Nonce` يكشف $P_1 \oplus P_2$

يكشف المثال التالي كيف يؤدي تكرار تيار التشفير الناتج عن `(Key, Nonce)` واحد إلى فضح الفارق بين الرسالتين فورًا:

```rust
// ❌ [runtime] تكرار نفس keystream (بسبب تكرار Nonce مع نفس المفتاح) يكشف P1 ^ P2 فورًا!
fn xor_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(&x, &y)| x ^ y).collect()
}

let keystream = *b"0123456789abcdef"; // ناتج (Key, Nonce) واحد أُعيد استخدامه
let p1 = b"TRANSFER:0010USD";
let p2 = b"TRANSFER:9999USD";
let c1 = xor_bytes(p1, &keystream);
let c2 = xor_bytes(p2, &keystream);
assert_ne!(xor_bytes(&c1, &c2), xor_bytes(p1, p2), "فشل السرية: C1 ^ C2 كشف P1 ^ P2!");
```

**لماذا يفشل؟** عند حساب `c1 ^ c2` يُلغى `keystream ^ keystream = 0` ويبقى `p1 ^ p2` مكشوفًا للمهاجم؛ لذلك تفرض واجهات Rust الآمنة استهلاك الـ `Nonce` بالنقل (`move`) مع عدّاد رتيب لا يلتفّ.

---

## 6. اشتقاق المفاتيح عبر `HKDF` (`RFC 5869`) والسرية الأمامية (`PFS`)

**المشكلة:** استخدام سرّ خام (كناتج تبادل `X25519`) كمفتاح `AES` مباشر أو استخدام المفتاح نفسه للاتجاهين يخلق تداخلًا غير منتظم ويفتح هجمات الانعكاس (`Reflection Attacks`).

**التشبيه:** دالة اشتقاق المفاتيح **`HKDF` (`HMAC-based Key Derivation Function`)** تعمل كـ **مصفاة ثم خط تعبئة بملصقات منفصلة**: مرحلة **`Extract`** تركّز **مادة المفتاح الأولية (`IKM`)** مع ملح (`salt`) في **مفتاح شبه عشوائي منتظم (`PRK`)**، ثم تنتج **`Expand`** مفاتيح مستقلة لكل اتجاه عبر وسم نطاق صريح (`info`)؛ ويتوقف التشبيه مع كلمات المرور البشرية الضعيفة، فهناك نستخدم `Argon2id` لا `HKDF`.

```rust
// [خارجي: يتطلب حزم hkdf (0.13) و sha2 (0.11) و zeroize (1.9)]
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

pub fn derive_c2s_key(salt: &[u8], ikm: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm); // مرحلة Extract (RFC 5869)
    let mut c2s_key = Zeroizing::new([0u8; 32]);
    hk.expand(b"myproto-v1/c2s-aead-key", &mut *c2s_key)
        .map_err(|_| "hkdf expand")?;
    Ok(c2s_key)
}
```

**شرح خطوةً بخطوة:**
1. نعتمد حزمة **`hkdf 0.13`** المتوافقة مباشرةً مع `sha2 0.11` و `hmac 0.13` (بميزة `zeroize`) بدل إعادة كتابة حلقة `RFC 5869` يدويًا؛ فـ `Hkdf::<Sha256>::new` تنفّذ مرحلة `Extract` آليًا.
2. تستقبل `hk.expand` وسم فصل النطاق (`info` مثل `b"myproto-v1/c2s-aead-key"`) وتكتب المفتاح المشتق داخل `Zeroizing<[u8; 32]>` لضمان تصفيره حتميًا عند الخروج من النطاق (وراجع [`src/hkdf.rs`](../examples/level-09-crypto-pqc/src/hkdf.rs) لاستخلاص الشرائح المتعددة عبر `HkdfExtract` و `expand_multi_info`).
3. لتحقيق **السرية الأمامية التامة (`PFS` — Perfect Forward Secrecy)**، افصل مفاتيح الهوية (`Ed25519`) عن مفاتيح الجلسة العابرة (`X25519`) ودوّر مفتاح الحركة قبل $2^{23}$ حزمة في بروتوكول النقل السريع المشفّر فوق بروتوكول حزم البيانات الخفيف `UDP` (`QUIC`) أو $2^{24.5}$ سجلًا في `TLS 1.3`.

---

## 7. حدّ الثقة العتادي ونموذج التشفير المغلَّف (`Wrap-Before-Encrypt`)

**المشكلة:** إبقاء **مفتاح التغليف الرئيسي (`KEK` — Key Encryption Key)** داخل ذاكرة العملية يعرّض جميع السجلات للسرقة عند أي تسريب ذاكرة أو ملف عطل (`core dump`).

**التشبيه:** التشفير المغلَّف يشبه **صندوق أمانات بنكي**: لكل سجلّ قفل جديد (**مفتاح بيانات عشوائي `DEK`**)، ثم يُحفَظ مفتاح هذا القفل داخل خزنة البنك العتادية (**`HSM`** أو **`TPM 2.0`** أو **خدمة إدارة المفاتيح `KMS`**) فلا يرى تطبيقك سوى مقبض معتم (`KekHandle`).

ويُختَم المفتاح المغلَّف داخل `AAD` قبل التشفير (**`Wrap-Before-Encrypt`**)؛ ويتوقف التشبيه عند تفاصيل جلسات `PKCS#11` وختم `TPM`، فمرجعها القياسي في [الدرس 11.3: النقل الآمن وإدارة المفاتيح العتادية](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

```rust
mod kms {
    #[derive(Debug, PartialEq, Eq)]
    pub struct KekHandle {
        slot_id: u32,
        key_version: u32,
    }
    impl KekHandle {
        pub fn new(slot_id: u32, key_version: u32) -> Option<Self> {
            (slot_id > 0 && key_version > 0).then_some(Self { slot_id, key_version })
        }
    }
}
assert!(kms::KekHandle::new(0, 1).is_none());
let Some(handle) = kms::KekHandle::new(2, 5) else { return };
assert_eq!(format!("{handle:?}"), "KekHandle { slot_id: 2, key_version: 5 }");
```

**شرح خطوةً بخطوة:**
1. تُبقي وحدة `mod kms` الحقلين `slot_id` و `key_version` خاصين فلا يمكن تزوير مقبض صفري ببناء الهيكل مباشرةً خارج الوحدة.
2. يرفض الباني `KekHandle::new` أي فتحة أو إصدار صفري (`None`) ولا يُنتج مقبضًا إلا لقيم موجبة صالحة، مع عدم اشتقاق `Clone`/`Copy` لفرض ملكية واضحة.

وفي الحزمة المرافقة [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs)، يحتفظ `KekHandle` بالخصوصية نفسها ويكشف رقم الفتحة والإصدار للقراءة فقط عبر `slot_id()` و `key_version()`:

```rust
// [خارجي: يتطلب level-09-crypto-pqc]
use level_09_crypto_pqc::aead::{KekHandle, KekHandleError};
pub fn demo_kek_handle() -> Result<(u32, u32), KekHandleError> {
    assert_eq!(KekHandle::new(0, 1), Err(KekHandleError::ZeroSlotId));
    assert_eq!(KekHandle::new(2, 0), Err(KekHandleError::ZeroKeyVersion));
    let handle = KekHandle::new(2, 5)?;
    assert_eq!((handle.slot_id(), handle.key_version()), (2, 5));
    Ok((handle.slot_id(), handle.key_version()))
}
```

**شرح خطوةً بخطوة:**
1. يرفض `KekHandle::new` القيم الصفرية بأخطاء مهيكلة (`KekHandleError::ZeroSlotId` و `KekHandleError::ZeroKeyVersion`) بينما تبقى الحقول خاصة فيُمنع تزوير المقبض وقت الترجمة (`E0451`).
2. تُقرأ الفتحة والإصدار عبر `slot_id()` و `key_version()` فقط للتحقق المسبق من تطابق المظروف وسقف `wrapped_dek` (`1..=1024` بايتًا في [`envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs)) **قبل** أي نداء إلى `KMS`.
3. بذلك ترفض المظاريف المبدَّلة أو المتضخّمة محليًا بتكلفة صفرية؛ وراجع العقد الإنتاجي الكامل لـ `KekProvider` و `seal_record`/`open_record` مع **الالتزام الرباعي بالمفتاح (`CMT-4`)** في الملحق الاختياري أدناه وفي [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `self.0.fill(0)` العادية داخل `Drop` غير كافية؟** يحذفها محسّن `LLVM` عبر **حذف الكتابة الميتة (`DSE`)** لأن الذاكرة ستُحرَّر فورًا؛ الحل هو `ptr::write_volatile` + `compiler_fence` عبر `zeroize`.
- **متى لا تكفي `ct_tag_match_mask` البسيطة؟** `std::hint::black_box` ليست ضمانًا تشفيريًا رسميًا؛ في الإنتاج اعتمد **`subtle::ConstantTimeEq`** و **`subtle::ConditionallySelectable`**.
- **حدود التصفير عبر `Drop`:** نقل المفتاح بالقيمة على المكدّس قد يترك نسخًا في السجلات، و `Drop` لا يُنفَّذ عند `mem::forget` أو `panic = "abort"` ولا يحمي من `Swap` أو `core dumps`.

## خطأ شائع

> **الخطأ:** استخدام `==` العادي لمقارنة رمز `HMAC` أو رمز جلسة، أو توليد مفاتيح بـ `rand::rngs::SmallRng`، أو إهمال فرادة الـ `Nonce` في `AES-GCM`.
> **التصحيح:** استخدم `subtle::ConstantTimeEq` للمقارنة، و `OsRng` لتوليد المفاتيح (علمًا أن `ThreadRng` **مولّد عشوائي آمن تشفيريًا `CSPRNG`** بخوارزمية `ChaCha12`)؛ ولا تكرّر `Nonce` أبدًا تحت المفتاح نفسه.

## توقّع النتيجة

لماذا ننفّذ `fmt::Debug` يدويًا على هيكل إعدادات متعدد الحقول عبر `DebugStruct::finish_non_exhaustive()` بدل اشتقاق `#[derive(Debug)]`؟

```rust
struct GatewayConfig {
    endpoint: &'static str,
    timeout_ms: u16,
    bearer_secret: String,
}
impl std::fmt::Debug for GatewayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayConfig").field("endpoint", &self.endpoint)
            .field("timeout_ms", &self.timeout_ms).finish_non_exhaustive()
    }
}
let ep = "https://api.internal";
let ms = 2_500;
let sec = "sk_live_999".into();
let cfg = GatewayConfig { endpoint: ep, timeout_ms: ms, bearer_secret: sec };
assert!(!format!("{cfg:?}").contains(&cfg.bearer_secret));
println!("{cfg:?}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`GatewayConfig { endpoint: "https://api.internal", timeout_ms: 2500, .. }`** فيُظهر الحقول التشخيصية الآمنة ويحجب `bearer_secret` بالكامل دون كشف `"sk_live_999"`.

</details>

## تحدي

اكتب هيكلًا `SecretKeyWords(Vec<u64>)` يطبّق `Drop` لتصفير كل كلماته عبر `ptr::write_volatile` و `compiler_fence(Ordering::SeqCst)`، ويطبّق `Debug` عبر `DebugStruct::finish_non_exhaustive()` مع عرض عدد الكلمات فقط دون قيمها.

<details>
<summary>الحل المقترح</summary>

```rust
use std::{fmt, ptr, sync::atomic::{compiler_fence, Ordering}};
struct SecretKeyWords(Vec<u64>);
impl Drop for SecretKeyWords {
    fn drop(&mut self) {
        // SAFETY: كل كلمة مرجع حصري صالح؛ في الإنتاج استخدم Zeroizing<Vec<u64>>.
        self.0.iter_mut().for_each(|w| unsafe { ptr::write_volatile(w, 0u64) });
        compiler_fence(Ordering::SeqCst);
    }
}
impl fmt::Debug for SecretKeyWords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKeyWords").field("word_count", &self.0.len()).finish_non_exhaustive()
    }
}
assert_eq!(format!("{:?}", SecretKeyWords(vec![1, 2])), "SecretKeyWords { word_count: 2, .. }");
```

**شرح خطوةً بخطوة:**
1. يمسح `Drop` جميع كلمات المفتاح عبر `ptr::write_volatile` وحاجز `compiler_fence(Ordering::SeqCst)` لمنع حذف الكتابة الميتة (`DSE`).
2. يُخفي `fmt::Debug` القيم السرية ويعرض `word_count` فقط عبر `finish_non_exhaustive()`، كما تثبت `assert_eq!`.

</details>

---

## ملحق التحصين الإنتاجي: القنوات الجانبية، آلة `Nonce` أحادية الاستخدام، و `CMT-4` (اختياري ويمكن تخطيه في القراءة الأولى)

> **ملاحظة:** هذا الملحق **اختياري ويمكن تخطيه في القراءة الأولى**؛ يغطي الداخليات المتقدمة للقنوات الجانبية، وآلة حالة الـ `Nonce` أحادية الاستخدام (`Affine Typestate`) مع نافذة منع الإعادة، والتشفير المغلَّف الكامل مع التزام المفتاح الرباعي **`CMT-4`** (*Key-Committing AEAD*).

### 1. هجمات الذاكرة المخبّأة وتحسينات `LLVM` (`Flush+Reload`، `Branch Synthesis`، و `DSE`)

| المحاولة الساذجة | ما يفعله محسّن `LLVM` أو العتاد | كيف تُصلحه الحزم المدقّقة (`subtle` / `zeroize`) |
| --- | --- | --- |
| `if cond { a } else { b }` أو قناع `bool` | **توليد تفرّع (`Branch Synthesis`):** يستبدل القناع البتّي بتفرّع `jmp` يكسر ثبات الزمن | **`subtle::Choice`:** يخفي القيمة خلف حاجز تحسين يمنع التفرّع |
| `self.0.fill(0)` داخل `Drop` | **حذف الكتابة الميتة (`DSE`):** يحذف التصفير لأن الذاكرة ستُحرَّر فورًا | **`zeroize`:** `ptr::write_volatile` + `compiler_fence` + مسح `len..capacity` |
| جداول بحث `SBOX[secret]` | هجمات **`Flush+Reload`** / **`Prime+Probe`** على ذاكرة `L3` المخبّأة | عتاد `AES-NI`/`ARMv8` أو **تنفيذات مقسّمة بالبتّات (`Bitsliced`)** أو `ChaCha20` |

### 2. آلة الحالة أحادية الاستخدام (`Affine Typestate`)، `NonceSequence`، و `AeadOpener`

لمنع تكرار الـ `Nonce` وقت الترجمة، يغلّف `NonceSequence` العدّاد المحصَّن `AesGcmNonceCounter` (المُنشأ من `SecretKeyBytes<12>`) ويُصدر `(AesGcmOutboundNonce, u64)` كقيمة أحادية الاستخدام تُستهلك بالنقل (`move`) عبر `consume_with` (مطابقًا تمامًا لـ [`src/aead/primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs)):

```rust
// [خارجي: يتطلب secret-primitives و zeroize و level-09-crypto-pqc]
use level_09_crypto_pqc::aead::AeadError;
use secret_primitives::{AesGcmNonceCounter, AesGcmOutboundNonce};
#[derive(zeroize::ZeroizeOnDrop)]
pub struct NonceSequence {
    counter: AesGcmNonceCounter,
    #[zeroize(skip)] emitted: u64,
    #[zeroize(skip)] max_messages: u64,
}
impl NonceSequence {
    pub fn next_nonce(&mut self) -> Result<(AesGcmOutboundNonce, u64), AeadError> {
        if self.emitted >= self.max_messages {
            return Err(AeadError::RekeyRequired);
        }
        let (nonce, seq) = self.counter.next_nonce().ok_or(AeadError::NonceOverflow)?;
        self.emitted += 1;
        Ok((nonce, seq))
    }
}
```

**شرح خطوةً بخطوة:**
1. يشتق `NonceSequence` السمة `ZeroizeOnDrop` لتصفير العدّاد السري الداخلي `counter` تلقائيًا عند الإتلاف، بينما تستثني `#[zeroize(skip)]` الحقلين غير السرّيين `emitted` و`max_messages` المخزَّنَين داخل الهيكل نفسه مطابقةً تمامًا لـ `src/aead/primitives.rs`.
2. قبل إصدار أي قيمة جديدة، تفحص `next_nonce(&mut self)` شرط `self.emitted >= self.max_messages` فتعيد `AeadError::RekeyRequired` لإجبار تدوير المفتاح عند بلوغ السقف (الذي يبلغ افتراضيًا `1 << 23` عبر `DEFAULT_MAX_MESSAGES` في الحزمة المرافقة)، وإلا تستدعي `self.counter.next_nonce()` فتزيد `self.emitted` وتعيد قيمة `AesGcmOutboundNonce` أحادية الاستخدام تُستهلك بالنقل (`move`) أو `AeadError::NonceOverflow` عند استنفاد العدّاد.

فوق `NonceSequence`، تستخدم قناة الإرسال **`AeadSealer<S>`** سمة مختومة (`mod sealed`) مع `PhantomData<fn() -> S>` للانتقال إلى `RekeyNeeded` عند بلوغ `max_messages`.

وعلى الطرف المقابل، تمثّل **`AeadOpener`** نافذة منع الإعادة المنزلقة بتعداد جبري **`ReplayWindow`** (`Empty` قبل أول حزمة، و `Active { highest_seq, bitmap }` بعدها) فتلغي أي علم `bool` خام أو حالة غير مهيّأة غامضة:

```rust
#[derive(Default)]
enum ReplayWindow {
    #[default]
    Empty,
    Active { hi: u64, bits: u64 },
}
impl ReplayWindow {
    fn check(&self, seq: u64) -> bool {
        let Self::Active { hi, bits } = *self else { return true; };
        seq > hi || (hi - seq < 64 && (bits & (1u64 << (hi - seq))) == 0)
    }
}
let w = ReplayWindow::Active { hi: 10, bits: 1 };
assert!(!w.check(10));
assert!(w.check(11));
assert!(ReplayWindow::default().check(0));
```

**شرح خطوةً بخطوة:**
1. يمثّل `ReplayWindow` حالة النافذة بتعداد جبري (`Empty` أو `Active { hi, bits }`) دون أعلام `bool` غامضة.
2. تفحص `check(seq)` رقم التسلسل مقابل `hi` وخريطة البتّات ذات الـ `64` خانة قبل فك التشفير، فترفض أي رقم مكرر أو أقدم من النافذة.

وبعد المصادقة، تحرّك `accept` النافذة المنزلقة عبر `checked_shl` عند وصول رقم أعلى، أو ترفع البتّ المقابل للحزم المتأخرة داخل النافذة:

```rust,lib
pub enum ReplayWindow {
    Empty,
    Active { hi: u64, bits: u64 },
}
impl ReplayWindow {
    pub fn accept(&mut self, seq: u64) {
        let (hi, bits) = match *self {
            Self::Empty => (seq, 1),
            Self::Active { hi, bits } if seq > hi =>
                (seq, bits.checked_shl((seq - hi).min(64) as u32).unwrap_or(0) | 1),
            Self::Active { hi, bits } => (hi, bits | (1u64 << (hi - seq))),
        };
        *self = Self::Active { hi, bits };
    }
}
```

**شرح خطوةً بخطوة:**
1. تحرّك `ReplayWindow::accept` النافذة عبر `checked_shl` عند وصول رقم أعلى (`seq > hi`) وتضبط البتّ الأدنى للرقم الجديد.
2. للحزم المتأخرة داخل النافذة ترفع البتّ المقابل لـ `hi - seq`، ويلغي التعداد `Empty`/`Active` الحاجة إلى علم `bool` خام.

ولا تُحدَّث نافذة منع الإعادة داخل `AeadOpener` إلا **بعد** نجاح مصادقة `AES-256-GCM` لمنع تسميم النافذة بحزم مزوّرة:

```rust
// [خارجي: يتطلب aes-gcm (0.11 مع zeroize) و zeroize (1.9) و level-09-crypto-pqc]
use aes_gcm::Aes256Gcm;
use level_09_crypto_pqc::aead::{ReplayWindow, SecretKeyBytes};
use zeroize::ZeroizeOnDrop;
pub struct AeadOpener {
    cipher: Aes256Gcm,
    static_iv: SecretKeyBytes<12>,
    replay_window: ReplayWindow,
}
impl ZeroizeOnDrop for AeadOpener {}
```

**شرح خطوةً بخطوة:**
1. يجمع `AeadOpener` محرّك التشفير `Aes256Gcm` مع `static_iv` المغلّف في `SecretKeyBytes<12>` ونافذة منع الإعادة المنزلقة المغلّفة `replay_window: ReplayWindow` مطابقةً لـ `src/aead/session/opener.rs`.
2. السمة `ZeroizeOnDrop` هي سمة علامية فارغة (`marker trait`) لا تولّد أي شيفرة `Drop` تلقائيًا عند تنفيذها يدويًا؛ وإنما يحدث التصفير الفعلي لأن `Aes256Gcm` (بميزة `zeroize`) و`SecretKeyBytes<12>` ينفّذ كلٌّ منهما `Drop` الخاص به لمسح مادته السرّية عند الإسقاط، ويعلن `impl ZeroizeOnDrop for AeadOpener {}` هذا العقد لنظام الأنواع فقط.

ثم تنفّذ `open_in_place` فحص نافذة منع الإعادة والطول أولًا، وتشتق الـ `Nonce` عبر `derive_inbound_nonce` قبل فكّ التشفير وتحديث `replay_window`:

```rust
// [خارجي: يتطلب aes-gcm (0.11 مع zeroize) و level-09-crypto-pqc]
use aes_gcm::{Aes256Gcm, Nonce, aead::AeadInOut};
use level_09_crypto_pqc::aead::{
    AES_GCM_TAG_LEN, AeadError, ReplayWindow, SecretKeyBytes, derive_inbound_nonce,
};
pub fn open_in_place(
    cipher: &Aes256Gcm, static_iv: &SecretKeyBytes<12>,
    replay_window: &mut ReplayWindow, seq: u64, aad: &[u8], buffer: &mut Vec<u8>,
) -> Result<(), AeadError> {
    replay_window.check(seq)?;
    if buffer.len() < AES_GCM_TAG_LEN {
        return Err(AeadError::CiphertextTooShort {
            ciphertext_len: buffer.len(), min_ciphertext_len: AES_GCM_TAG_LEN,
        });
    }
    let inbound = derive_inbound_nonce(static_iv.as_bytes(), seq);
    cipher.decrypt_in_place(&Nonce::from(*inbound.as_bytes()), aad, buffer)
        .map_err(|_| AeadError::AuthenticationFailed)?;
    replay_window.accept(seq);
    Ok(())
}
```

**شرح خطوةً بخطوة:**
1. ترفض `open_in_place` الحزم المكررة أو الخارجة عن النافذة عبر `replay_window.check(seq)?`، ثم ترفض أي مخزن أقصر من `AES_GCM_TAG_LEN` بـ `AeadError::CiphertextTooShort` قبل لمس الـ `Nonce` أو محرك التشفير.
2. تُشتق قيمة الـ `Nonce` الواردة عبر `derive_inbound_nonce(static_iv.as_bytes(), seq)` (المغلَّفة داخليًا بالتصفير الآمن)، ثم تُفكّ الحزمة وتُصادَق موضعيًا عبر `cipher.decrypt_in_place`.
3. لا تُستدعى `replay_window.accept(seq)` إلا بعد نجاح المصادقة، مما يمنع المهاجم من تسميم نافذة مقاومة الإعادة بحزم مزوّرة.

### 3. التشفير المغلَّف الإنتاجي (`Wrap-Before-Encrypt`) مع `CMT-4` وفحوصات ما قبل `KMS`

خطّية GHASH و Poly1305 تسمح لمهاجم يملك مفتاحين $K_1, K_2$ ببناء نص مشفّر واحد يُفكّ بنجاح تحت كليهما (هجوم *Invisible Salamanders*)؛ ووفق **Bellare & Hoang (EUROCRYPT 2022)**، نحقّق الالتزام الرباعي **`CMT-4`** باشتقاق `enc_key` ووسم `key_commitment` (`32` بايتًا) عبر `HKDF-SHA256` فوق `(dek, nonce)`.

كما نعزل `SecretKey` كغلاف سرّي محمي بـ `ZeroizeOnDrop` (ومعرَّف في [`src/aead/primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs) كاسم مستعار `pub type SecretKey = DomainSecretKey<32, ...>`) ونقيّد السمة `KekProvider: Send + Sync` حتى تُشارَك عبر `Arc<dyn KekProvider>` بين مهام `Tokio` المتزامنة دون قيود إضافية، مطابقةً للعقد في [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs):

```rust
// [خارجي: يتطلب secret-primitives و zeroize]
use secret_primitives::SecretKeyBytes;
use zeroize::{Zeroize, ZeroizeOnDrop};
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(SecretKeyBytes<32>);
#[derive(Debug, PartialEq, Eq)]
pub struct KekHandle {
    slot_id: u32,
    key_version: u32,
}
impl KekHandle {
    pub fn new(slot_id: u32, key_version: u32) -> Option<Self> {
        (slot_id > 0 && key_version > 0).then_some(Self { slot_id, key_version })
    }
}
```

**شرح خطوةً بخطوة:**
1. يغلّف `SecretKey` مصفوفة `SecretKeyBytes<32>` بسمتي `Zeroize` و`ZeroizeOnDrop` فيمنع تسريب المفتاح الخام عبر `Debug` ويصفّره حتميًا عند انتهاء عمره.
2. يُبقي `KekHandle` حقلي `slot_id` و`key_version` خاصين فلا يُبنى إلا عبر `KekHandle::new` بعد رفض القيم الصفرية، ويفصل هوية المفتاح الرئيسي عن البايتات السرّية داخل `KMS`.

وفوق `SecretKey` و `KekHandle`، نعرّف تعداد الأخطاء `KmsError` والسمة `KekProvider: Send + Sync` لتغليف وفك تغليف مفتاح البيانات داخل مخزن ثابت `FixedBuf`:

```rust
// [خارجي: يتطلب level-09-crypto-pqc و stack-buf-primitives]
use {level_09_crypto_pqc::aead::{KekHandle, SecretKey}, stack_buf_primitives::FixedBuf};
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KmsError {
    KeyUnavailable { slot_id: u32, key_version: u32 },
    InvalidWrappedDek,
    BufferTooSmall { capacity: usize },
    BackendUnavailable,
}
pub trait KekProvider: Send + Sync {
    fn wrap_dek_into(&self, k: &KekHandle, dek: &SecretKey,
        out: &mut FixedBuf<1024>) -> Result<(), KmsError>;
    fn unwrap_dek(&self, k: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError>;
}
```

**شرح خطوةً بخطوة:**
1. يُوسَم تعداد الأخطاء `KmsError` بـ `#[non_exhaustive]` ليتيح إضافة حالات عطل مستقبلية دون كسر التوافق، ويغطّي غياب المفتاح أو تلف المفتاح المغلَّف أو ضيق سعة المخزن أو تعذّر الوصول إلى `KMS`.
2. تقيّد السمة `KekProvider: Send + Sync` عمليتَي التغليف (`wrap_dek_into` داخل مخزن ثابت `FixedBuf<1024>`) وفك التغليف (`unwrap_dek`) لتعمل بأمان عبر `Arc<dyn KekProvider>` بين المهام المتزامنة.

يتكوّن الـ `AAD` المهيكل (`Wrap-Before-Encrypt`) من بادئة ثابتة بطول **59 بايتًا** (`19` بايتًا لنطاق الفصل + `4` لـ `slot_id` + `4` لـ `key_version` + `32` لوسم `key_commitment`)، يتبعها حقلان متداخلا الطول والبيانات: طول `record_id` بترميز `Big-Endian` من `8` بايتات متبوعًا ببايتات `record_id`، ثم طول `wrapped_dek` بترميز `Big-Endian` من `8` بايتات متبوعًا ببايتات `wrapped_dek`، بإجمالي عبء ثابت قدره **75 بايتًا**.

قبل أي نداء `KMS`، تتحقّق `open_record` من جميع السقوف المحلية (`RecordIdTooLarge`، الفتحة والإصدار، `wrapped_dek`، حدود `ciphertext` نسبةً إلى `max_plaintext`، وفيضان طول `AAD`).

بعد اجتياز البوابات المحلية وفك تغليف `dek`، تشتق الدالة مفتاح التشفير ووسم الالتزام الرباعي (`CMT-4`) عبر `HKDF-SHA256` وتتحقّق منه بزمن ثابت (`ct_eq`) **قبل** `Aes256Gcm::decrypt` (التنفيذ الكامل في [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`):

```rust
// [خارجي: يتطلب level-09-crypto-pqc]
use level_09_crypto_pqc::aead::{DEFAULT_MAX_RECORD_ID_LEN as MAX_ID, EnvelopeError as E};
use level_09_crypto_pqc::aead::{KekHandle, SealedEnvelope};
pub fn open_record(k: &KekHandle, rid: &[u8], env: &SealedEnvelope, pt: usize) -> Result<(), E> {
    let cl = env.ciphertext.len();
    let m = pt.saturating_add(16);
    if rid.len() > MAX_ID {
        Err(E::RecordIdTooLarge { record_id_len: rid.len(), max_record_id_len: MAX_ID })
    } else if k.slot_id() != env.slot_id {
        Err(E::SlotIdMismatch { kek_slot: k.slot_id(), envelope_slot: env.slot_id })
    } else if cl > m {
        Err(E::CiphertextTooLarge { ciphertext_len: cl, max_ciphertext_len: m })
    } else {
        Ok(())
    }
}
```

**شرح خطوةً بخطوة:**
1. ترفض `open_record` محليًا قبل أي اتصال خارجي بـ `KMS` أي سجل يتجاوز `RecordIdTooLarge` أو يخالف الفتحة (`SlotIdMismatch`) أو يتجاوز `CiphertextTooLarge`.
2. في التنفيذ المرجعي الكامل بـ [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs)، يتبع هذه البوابات المحلية فكّ تغليف مفتاح البيانات ثم التحقّق من التزام `CMT-4` بزمن ثابت قبل فك تشفير `Aes256Gcm`.

- **`AES-GCM-SIV` (`RFC 8452`):** في البيئات المعرّضة لإعادة استخدام `Nonce` (مثل استعادة لقطات `VM Snapshot`)، يحسب `AES-GCM-SIV` وسمًا اصطناعيًا عبر `POLYVAL` فوق `(AAD, Plaintext)` فلا يكشف تكرار `(Key, Nonce)` سوى تطابق الرسالتين.

### 4. ضوابط المعاملات الحرجة لـ `Argon2id` و `Ed25519` و `X25519`

| الخوارزمية | الخطر العملي الصامت عند الاستدعاء الافتراضي | الضابط الهندسي الإلزامي |
| --- | --- | --- |
| **`Argon2id` (`RFC 9106`)** | معاملات ذاكرة ضعيفة تتيح كسر كلمات المرور على معالجات الرسوميات (`GPU`) والدوائر المتخصصة (`ASIC`) | حدّد `(m, t, p)` صراحةً وفق توصيات أمان تطبيقات الويب (`OWASP`) مع ملح `16 B` من `OsRng` |
| **`Ed25519` (`ed25519-dalek`)** | `verify()` تفحص $S < L$ لكنها تقبل نقاط رتبة صغيرة (`Small-Order`) لـ $A$ و $R$ | استخدم **`VerifyingKey::verify_strict`** للتحقق بلا عامل مرافق (`Cofactorless`) ورفض $A$/$R$ الضعيفة |
| **`X25519` (`x25519-dalek`)** | نقطة عامة من رتبة صغيرة تُنتج سرًّا مشتركًا صفريًا `[0u8; 32]` | تحقّق صراحةً من **`shared_secret.was_contributory()`** قبل `HKDF` |

### 5. نظافة ميزة `zeroize` عبر التبعيات التشفيرية الثماني ووحدات `aead`

**المشكلة:** تغليف مفاتيحك بـ `Zeroizing<T>` وحده لا يمسح الحالة الداخلية لمحركات التشفير (`KeySchedule` وحالة الجولات ومفاتيح التوقيع) إذا تُركت ميزة `zeroize` معطَّلة في `Cargo.toml`.

**التشبيه:** يشبه ذلك **تنظيف مكتبك بعد الاجتماع وترك مسوّدات المفاتيح على السبورة الداخلية**؛ ويتوقف التشبيه لأن المترجم يحذف التصفير العادي (`Dead Store Elimination`) ما لم تُفعَّل `zeroize` فتُنفّذ `write_volatile` تلقائيًا عند `Drop`.

- **الحدود الإلزامية للتبعيات الثماني (`features = ["zeroize"]`):** يجب تفعيل ميزة `zeroize` صراحةً في التبعيات الثماني التي توفّرها في `examples/Cargo.toml` (`aes-gcm` و`blake2` و`chacha20` و`ed25519-dalek` و`hmac` و`ml-dsa` و`ml-kem` و`sha2`) حتى تُمسح جداول الجولات ومفاتيح التوقيع وتغليف ما بعد الكمّي فور تحريرها.
- **وراثة تصفير `hkdf 0.13` عبر `hmac`:** لا تعرّف حزمة `hkdf 0.13` ميزة `zeroize` خاصة بها (تعرّف `["kdf"]` فقط)، بل ترث تصفير المفتاح الوسيط عند الإسقاط (`ZeroizeOnDrop`) تلقائيًا من ميزة `zeroize` في `hmac 0.13` كما في [`examples/level-09-crypto-pqc/src/hkdf.rs`](../examples/level-09-crypto-pqc/src/hkdf.rs).
- **بنية قناة الفتح الاتجاهية:** تجمع [`examples/level-09-crypto-pqc/src/lib.rs`](../examples/level-09-crypto-pqc/src/lib.rs) و[`examples/level-09-crypto-pqc/src/aead.rs`](../examples/level-09-crypto-pqc/src/aead.rs) قناة الفتح ونافذة منع الإعادة في [`examples/level-09-crypto-pqc/src/aead/session/opener.rs`](../examples/level-09-crypto-pqc/src/aead/session/opener.rs) (`AeadOpener` و`open_in_place` و`rekey`).

#### بنية حزمتَي البدائيات المشتركة (`secret-primitives` و`stack-buf-primitives`)

لتجنب خلط المفاتيح أو تسريبها ولعزل مخازن المكدّس الصفرية التخصيص عن كود التطبيق، قُسِّمت الحزمتان كما يلي:

- **المقارنة والبصمات وتأطير التوقيع (`secret-primitives`):** تجمع [`lib.rs`](../examples/secret-primitives/src/lib.rs) المقارنة ثابتة الزمن في [`ct.rs`](../examples/secret-primitives/src/ct.rs) (`constant_time_eq`) وبصمات 32 بايت في [`digest.rs`](../examples/secret-primitives/src/digest.rs) (`CtDigest32`) وتأطير التوقيع النطاقي في [`hmac_framing.rs`](../examples/secret-primitives/src/hmac_framing.rs) (`DomainHmacVerifier`).
- **عدّادات الأرقام الأحادية وأغلفة التصفير:** تعزل [`nonce.rs`](../examples/secret-primitives/src/nonce.rs) (`OutboundNonce` و`AesGcmNonceCounter`) توليد الأرقام الأحادية المختومة، وتغلّف [`wrappers.rs`](../examples/secret-primitives/src/wrappers.rs) (`Secret` و`SecretString`) الأسرار بتصفير تلقائي عند الإسقاط، بالتكامل مع مخازن [`examples/stack-buf-primitives/src/lib.rs`](../examples/stack-buf-primitives/src/lib.rs).

---

- لا تستخدم `==` أو فهرسة مصفوفة بمؤشّر سري في مسارات التشفير؛ اعتمد `subtle` للمقارنة والاختيار ثابتي الزمن، وعتاد `AES-NI` أو `ChaCha20` لتفادي هجمات الذاكرة المخبّأة.
- صفّر الأسرار عبر `zeroize` (`write_volatile` + `compiler_fence`) وأخفِها في `Debug`، مع الانتباه لحدود المكدّس و `Swap` و `core dumps`.
- اربط سياق البروتوكول كاملًا في `AAD`، واستخدم عدّادات حتمية لـ 96-bit `Nonce` (`AES-256-GCM`/`ChaCha20-Poly1305`) أو `XChaCha20-Poly1305` (192-bit) للعشوائية، واشتق المفاتيح بـ `HKDF` مع حفظ الجذور في `HSM`/`TPM`/`KMS`.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [RFC 5869 (HKDF)](https://datatracker.ietf.org/doc/html/rfc5869)، [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)، [RFC 8446 §5.5 (TLS 1.3 Limits)](https://datatracker.ietf.org/doc/html/rfc8446#section-5.5)، [RFC 9001 §6.6 (QUIC Limits)](https://datatracker.ietf.org/doc/html/rfc9001#section-6.6)، [RFC 8452 (AES-GCM-SIV)](https://datatracker.ietf.org/doc/html/rfc8452)، [RFC 9106 (Argon2)](https://datatracker.ietf.org/doc/html/rfc9106)، [RustCrypto](https://github.com/RustCrypto) ([`subtle`](https://docs.rs/subtle/)، [`zeroize`](https://docs.rs/zeroize/))، [`cryptoki`](https://docs.rs/cryptoki/)، [`tss-esapi`](https://docs.rs/tss-esapi/)، [OWASP Cryptographic Storage](https://cheatsheetseries.owasp.org/) | **السابق:** [9.1 البروتوكولات الثنائية والتحليل الصفري النسخ](01-binary-protocols-and-zero-copy.md) | **التالي:** [9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و `PKCE S256`)](02b-cryptographic-token-security-jwt-paseto-oauth.md) | **الدليل:** [دليل المستوى](./README.md)
