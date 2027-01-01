# 9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار

التشفير الآمن في Rust لا يقتصر على اختيار خوارزمية قوية، بل يجمع ثلاث ركائز متكاملة: **التشفير المصادَق مع بيانات مرتبطة (`AEAD` — Authenticated Encryption with Associated Data)** الذي يحمي السرية والسلامة معًا، و**العمليات ثابتة الزمن (`Constant-Time`)** التي تمنع كشف الأسرار بقياس زمن التنفيذ، و**تصفير الذاكرة الحتمي (`Zeroize`)** الذي يمسح المفاتيح فور انتهاء استخدامها دون أن يحذفه المحسّن.

> **حدود الملكية والترابط المنهجي:**
> - **نطاق `9.2`:** التشفير ثابت الزمن (`subtle`)، التصفير (`zeroize`)، `AEAD`، الرقم غير المتكرر (`Nonce`)، اشتقاق المفاتيح (`HKDF`)، والتشفير المغلَّف.
> - **دفاعات الذاكرة و `Spectre`:** راجع [الدرس 11.2](../level-11-reverse-engineering-and-hardening/02-memory-mitigations-and-side-channels.md).
> - **وحدة الأمن العتادية (`HSM`) ووحدة المنصة الموثوقة (`TPM 2.0`) و `PKCS#11`:** راجع [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

**خريطة الدرس:** جولة التشفير المصادَق (`AEAD`) ← القنوات الجانبية والمقارنة ثابتة الزمن (`subtle`) ← تصفير الأسرار (`zeroize`) ← القناع ثابت الزمن ← تصفير `Drop` وحجب `Debug` ← هندسة `AEAD` وربط البيانات المرتبطة (`AAD`) ← رياضيات `Nonce` وحدّ عيد الميلاد ← اشتقاق المفاتيح `HKDF` والسرية الأمامية (`PFS`) ← حدّ الثقة العتادي والتشفير المغلَّف ← ملحق التحصين الإنتاجي الاختياري.

## برنامجك الأول: جولة ختم وفتح تشفير مصادَق (`AEAD`) ورفض التلاعب

**المشكلة:** التشفير وحده يخفي المحتوى لكنه لا يمنع المهاجم من قلب بتّات النص المشفّر أو تبديل الترويسة صمتًا دون أن يكتشف المستقبل التلاعب.

**التشبيه:** يشبه **`AEAD`** **مظروفًا مختومًا بالشمع فوق عنوان المرسل**: العنوان هو **`AAD`** المقروء لكن أي تغيير فيه أو في المحتوى يكسر الختم (`16` بايتًا) فورًا؛ ويفشل التشبيه إذا أُعيد استخدام **`Nonce`** مرتين مع المفتاح نفسه. نستخدم هنا مفتاحًا ثابتًا للتجربة، بينما يولّد الإنتاج المفاتيح عبر **مولّد العشوائية التشفيري للنظام (`OsRng`)** ويغلّفها بـ `Zeroizing`.

```rust
// [خارجي: يتطلب حزمة aes-gcm = "0.11"]
use aes_gcm::{Aes256Gcm, Nonce, aead::{Aead, KeyInit, Payload}};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AeadDemoError {
    SealFailed,
    OpenFailed,
}
fn main() -> Result<(), AeadDemoError> {
    let cipher = Aes256Gcm::new(&[0x42u8; 32].into()); // في الإنتاج: OsRng + Zeroizing
    let nonce = Nonce::from([0x24u8; 12]);
    let associated_data = b"v1|c2s|seq=1";
    let mut ciphertext = cipher
        .encrypt(&nonce, Payload { msg: b"pay:500", aad: associated_data })
        .map_err(|_| AeadDemoError::SealFailed)?;
    assert_eq!(ciphertext.len(), 23);
    let plaintext = cipher
        .decrypt(&nonce, Payload { msg: &ciphertext, aad: associated_data })
        .map_err(|_| AeadDemoError::OpenFailed)?;
    assert_eq!(plaintext.as_slice(), b"pay:500");
    println!("sealed_len={} opened={}", ciphertext.len(), String::from_utf8_lossy(&plaintext));
    // sealed_len=23 opened=pay:500
    ciphertext[0] ^= 0x01; // قلب بت واحد في النص المشفّر
    let tampered = cipher.decrypt(&nonce, Payload { msg: &ciphertext, aad: associated_data });
    assert!(tampered.is_err());
    println!("tampered_rejected={}", tampered.is_err());
    // tampered_rejected=true
    Ok(())
}
```

**لماذا ينهار فكّ التشفير عند قلب بتّ واحد؟** يضيف `AES-256-GCM` وسم مصادقة (`16` بايتًا) يربط النص المشفّر `ciphertext` بالرقم الفريد `nonce` والبيانات المرتبطة `associated_data`، فتتحقّق `decrypt` من الوسم أولًا وترفض `ciphertext[0] ^= 0x01` قبل تسليم أي بايت واضح.

## 1. هجمات القنوات الجانبية والمقارنة ثابتة الزمن عبر `subtle`

**المشكلة:** حتى مع خوارزمية قوية، تتوقف المقارنة العادية بـ `==` عند أول بايت مختلف، فتكشف رمز المصادقة (**`HMAC` — Hash-based Message Authentication Code**) بقياس زمن الاستجابة.

**التشبيه:** مقارنة `==` العادية تشبه **قفل خزنة يُصدر صوت نقرة عند كل رقم صحيح**: السارق لا يجرّب كل التركيبات بل يصغي للزمن رقمًا بعد رقم؛ أما **`subtle`** فتغلق الصوت بجعل كل محاولة تستغرق الزمن نفسه.

ويتوقف التشبيه عند جداول البحث في الذاكرة المخبّأة (`Cache`) حيث نحتاج عتاد `AES-NI` (**تعليمات تسريع `AES` العتادية**) أو `ARMv8` (**تعليمات التشفير في معمارية `ARM`**) أو `ChaCha20` القائمة على **عمليات الجمع والتدوير والبوابة المنطقية الحصرية `XOR` (`ARX` — Add-Rotate-XOR)**.

```rust
// [خارجي: يتطلب حزمة subtle]
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacError { Mismatch }

pub fn verify_mac_ct(expected: &[u8; 32], actual: &[u8; 32]) -> Result<u8, MacError> {
    let is_equal: Choice = expected.ct_eq(actual); // مقارنة ثابتة الزمن محصّنة ضد LLVM
    let picked = u8::conditional_select(&0u8, &1u8, is_equal); // اختيار بلا تفرّع شرطي
    if bool::from(is_equal) {
        Ok(picked)
    } else {
        Err(MacError::Mismatch)
    }
}
```

**لماذا نؤجّل التحويل إلى `bool` حتى الحدّ النهائي؟** تقارن `ct_eq` البايتات الاثنين والثلاثين (`32` بايتًا) كافةً وتعيد `subtle::Choice` لمنع بنية التحسين وتوليد الشيفرة الخلفية (`LLVM`) من توليد تفرّع شرطي يسرّب التوقيت، وتختار `conditional_select` بعمليات بتّية بحتة قبل التحويل بـ `bool::from(is_equal)`.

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

**كيف تضمن `zeroize` مسح المكدس والكومة معًا؟** يولّد `#[derive(Zeroize, ZeroizeOnDrop)]` دالة `Drop` لمسح `EphemeralSeed`، ويمسح `Zeroizing` كامل السعة (`0..capacity`) باستخدام `ptr::write_volatile` وحاجز `compiler_fence` ضد حذف الكتابة الميتة.

## 3. بناء القناع ثابت الزمن من المبادئ الأولى

**المشكلة:** كيف تكتب عملية اختيار أو مقارنة بلا أي جملة `if` يمكن لمحسّن المترجم أو متنبّئ التفرّع (`Branch Predictor`) استغلالها لتسريب بتّ سري؟

**التشبيه:** القناع البتّي يعمل كـ **مفتاح إضاءة شامل (`0x00` أو `0xFF`)**: بدل اختيار مسار تنفيذ مختلف، تُنفَّذ المعادلة نفسها دائمًا وتطفئ النتيجة غير المرغوبة أو تبقيها في دورة واحدة؛ ويتوقف التشبيه تعليميًا لأن `std::hint::black_box` ليست ضمانًا تشفيريًا رسميًا بديلًا عن `subtle::Choice` في الإنتاج.

```rust
fn ct_tag_match_mask(expected: &[u8; 16], actual: &[u8; 16]) -> u8 {
    let mut diff = 0u8;
    for (&expected_byte, &actual_byte) in expected.iter().zip(actual.iter()) {
        diff |= std::hint::black_box(expected_byte ^ actual_byte); // يراكم الاختلافات دون خروج مبكر
    }
    ((u16::from(std::hint::black_box(diff)).wrapping_sub(1)) >> 8) as u8
}

assert_eq!(ct_tag_match_mask(&[0xAA; 16], &[0xAA; 16]), 0xFF);
assert_eq!(ct_tag_match_mask(&[0xAA; 16], &[0xAB; 16]), 0x00);
println!("mask_eq=0x{:02X}", ct_tag_match_mask(&[0xAA; 16], &[0xAA; 16]));
// mask_eq=0xFF
```

**كيف ننتج القناع دون أي تفرّع `if`؟** تراكم الحلقة `diff |= expected_byte ^ actual_byte` عبر البايتات الستة عشر (`16` بايتًا) كاملةً، فإذا كان `diff == 0` يلتفّ `u16::from(diff).wrapping_sub(1)` إلى `0xFFFF` وتنتج الإزاحة `>> 8` القناع `0xFF` وإلا `0x00`.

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

**لماذا نجمع بين منع الاشتقاق و`write_volatile`؟** غياب `Debug`/`Clone`/`Copy` يمنع تسريب `SecretWord` أو نسخه، وتجبر `ptr::write_volatile` مع `compiler_fence(Ordering::SeqCst)` المحسّن على تنفيذ التصفير وعدم إعادة ترتيبه عند `Drop`؛ وفي الإنتاج استبدل هذا الغلاف اليدوي بـ `zeroize::Zeroizing` (أو `#[derive(ZeroizeOnDrop)]`) لتفادي `unsafe` تمامًا.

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AadError { LengthOverflow }

fn build_record_aad(ver: u8, dir: u8, seq: u64, tenant: &[u8]) -> Result<Vec<u8>, AadError> {
    let tenant_len = u32::try_from(tenant.len()).map_err(|_| AadError::LengthOverflow)?;
    let total_len = 14usize.checked_add(tenant.len()).ok_or(AadError::LengthOverflow)?;
    let mut aad = Vec::with_capacity(total_len);
    aad.extend_from_slice(&[ver, dir]);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.extend_from_slice(&tenant_len.to_be_bytes());
    aad.extend_from_slice(tenant);
    Ok(aad)
}

let Ok(c2s) = build_record_aad(1, 0, 7, b"acme") else { return };
let Ok(s2c) = build_record_aad(1, 1, 7, b"acme") else { return };
assert_ne!(c2s, s2c);
println!("aad_len={} distinct_dir={}", c2s.len(), c2s != s2c);
// aad_len=18 distinct_dir=true
```

**كيف يمنع هذا التأطير هجوم الانعكاس وفيضان الطول؟** تتحقّق `u32::try_from` و`checked_add` من عدم فيضان طول `tenant` وتُعيدان `AadError::LengthOverflow` بفشل مغلق.

كما يجعل إدراج `ver` و`dir` و`seq` بترتيب `Big-Endian` مع تسبيق طول `tenant` كـ `u32` أي سجلّ معكوس الاتجاه (`s2c` بدل `c2s`) ينتج `AAD` مختلفًا فينهار الوسم فورًا.

- **تطبيق عملي في [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/):** راجع `seal_aes_256_gcm_in_place` و `open_aes_256_gcm_in_place` ([`oneshot.rs`](../examples/level-09-crypto-pqc/src/aead/oneshot.rs))، و `SecretKey`/`SecretBuffer` ([`primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs))، و `AeadSealer`/`AeadOpener` ([`session.rs`](../examples/level-09-crypto-pqc/src/aead/session.rs)) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `ct_eq` و `ct_select` و `zeroize_bytes` وحجب `Debug` في `SecretBuf<N>` بصفر تبعيات في [`ex-09-constant-time`](../exercises/ex-09-constant-time/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

## 5. رياضيات الرقم غير المتكرر (`Nonce`) وحدّ عيد الميلاد (`Birthday Bounds`)

**المشكلة:** إعادة استخدام قيمة `Nonce` واحدة مرتين تحت المفتاح نفسه في `AES-256-GCM` أو `ChaCha20-Poly1305` تُلغي تيار التشفير (`keystream`) فتكشف $P_1 \oplus P_2$ وتكسر مفتاح المصادقة بالكامل.

**التشبيه:** الرقم غير المتكرر (`Nonce`) يشبه **رقم تسلسل شيك بنكي لا يجوز تكراره**: إذا كان طول الرقم `96-bit` (`AES-GCM`) فإن التوليد العشوائي يصطدم عند نحو $2^{32}$ رسالة (مفارقة عيد الميلاد)، لذا نستخدم عدّادًا حتميًا رتيبًا مع **متجه التهيئة (`IV` — Initialization Vector)** (`IV ^ seq_u64`)، بينما يمنح `XChaCha20` (`192-bit`) مساحة عشوائية هائلة.

ويتوقف التشبيه عند استعادة لقطة جهاز افتراضي (`VM Snapshot`) قد تعيد العدّاد للخلف، وهنا نلجأ لـ `AES-GCM-SIV` (**متجه التهيئة الاصطناعي — Synthetic Initialization Vector**). ويحمي كلٌّ من `AES-256-GCM` و`ChaCha20-Poly1305` سلامة النص عبر دالة مصادقة متعددة الحدود (`GHASH` في وضع `GCM`، و `Poly1305` مع `ChaCha20`)؛ وتكرار `Nonce` واحد يكشف مفتاح المصادقة لهذه الدالة فيتيح تزوير رسائل لاحقة.

| الخوارزمية | حجم `Nonce` | سقف العشوائية (`Birthday Bound`) | أثر تكرار `Nonce` واحد | الاستراتيجية الصحيحة |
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
    for (dst, seq_byte) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
        *dst ^= seq_byte;
    }
    Some(nonce)
}
let iv = [0x10u8; 12];
assert_ne!(derive_counter_nonce(iv, 0, 100), derive_counter_nonce(iv, 1, 100));
assert_eq!(derive_counter_nonce(iv, 100, 100), None);
println!("monotonic nonce derivation ok");
// monotonic nonce derivation ok
```

**لماذا تتفوّق هذه الصيغة الحتمية على العشوائية في `96-bit`؟** فحص `seq >= limit` يفرض تدوير المفتاح قبل التفاف العدّاد، ودمج `seq.to_be_bytes()` بـ `XOR` مع `static_iv` وفق أمان طبقة النقل (`TLS 1.3`) يضمن تفرّد كل `Nonce` حتميًا.

### خطأ قريب (Near-Miss): تكرار `Nonce` يكشف $P_1 \oplus P_2$

يكشف المثال التالي كيف يؤدي تكرار تيار التشفير الناتج عن `(Key, Nonce)` واحد إلى فضح الفارق بين الرسالتين فورًا:

```rust
// ❌ [runtime] تكرار نفس keystream (بسبب تكرار Nonce مع نفس المفتاح) يكشف P1 ^ P2 فورًا!
fn xor_bytes(left: &[u8], right: &[u8]) -> Vec<u8> {
    left.iter().zip(right).map(|(&left_byte, &right_byte)| left_byte ^ right_byte).collect()
}
let keystream = *b"0123456789abcdef"; // ناتج (Key, Nonce) واحد أُعيد استخدامه
let p1 = b"TRANSFER:0010USD";
let p2 = b"TRANSFER:9999USD";
let c1 = xor_bytes(p1, &keystream);
let c2 = xor_bytes(p2, &keystream);
assert_ne!(xor_bytes(&c1, &c2), xor_bytes(p1, p2), "فشل السرية: C1 ^ C2 كشف P1 ^ P2!");
```

**لماذا يفشل؟** عند حساب `c1 ^ c2` يُلغى `keystream ^ keystream = 0` ويبقى `p1 ^ p2` مكشوفًا للمهاجم؛ لذلك تفرض واجهات Rust الآمنة استهلاك قيمة `Nonce` بالنقل (`move`) مع عدّاد رتيب لا يلتفّ.

## 6. اشتقاق المفاتيح عبر `HKDF` (`RFC 5869`) والسرية الأمامية (`PFS`)

**المشكلة:** استخدام سرّ خام (كناتج تبادل `X25519`) كمفتاح `AES` مباشر أو استخدام المفتاح نفسه للاتجاهين يخلق تداخلًا غير منتظم ويفتح هجمات الانعكاس (`Reflection Attacks`).

**التشبيه:** دالة اشتقاق المفاتيح **`HKDF` (`HMAC-based Key Derivation Function`)** تعمل كـ **مصفاة ثم خط تعبئة بملصقات منفصلة**: مرحلة **`Extract`** تركّز **مادة المفتاح الأولية (`IKM`)** مع ملح (`salt`) في **مفتاح شبه عشوائي منتظم (`PRK`)**، ثم تنتج **`Expand`** مفاتيح مستقلة لكل اتجاه عبر وسم نطاق صريح (`info`)؛ ويتوقف التشبيه مع كلمات المرور البشرية الضعيفة، فهناك نستخدم `Argon2id` لا `HKDF`.

```rust
// [خارجي: يتطلب حزم hkdf (0.13) و sha2 (0.11) و zeroize (1.9)]
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HkdfExpandError { InvalidOutputLength }

pub fn derive_c2s_key(
    salt: &[u8],
    ikm: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, HkdfExpandError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm); // مرحلة Extract (RFC 5869)
    let mut c2s_key = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"myproto-v1/c2s-aead-key", &mut *c2s_key)
        .map_err(|_| HkdfExpandError::InvalidOutputLength)?;
    Ok(c2s_key)
}
```

**لماذا نفصل النطاق ونحقّق السرية الأمامية؟** تنفّذ `hkdf 0.13` (المتوافقة مع `sha2 0.11` و`hmac 0.13`) مرحلتَي `Extract`/`Expand` داخل `Zeroizing<[u8; 32]>` مع فصل نطاق `info`.

ولتحقيق **السرية الأمامية التامة (`PFS` — Perfect Forward Secrecy)**، افصل `Ed25519` عن `X25519`، ومع **`AES-GCM`** دوّر المفتاح قبل $2^{23}$ حزمة في بروتوكول النقل السريع المشفّر (`QUIC`) فوق بروتوكول حزم البيانات الخفيف (`UDP`) أو $2^{24.5}$ سجلًا في `TLS 1.3`.

راجع التنفيذ المرجعي لاشتقاق المفاتيح في [`src/hkdf.rs`](../examples/level-09-crypto-pqc/src/hkdf.rs).

## 7. حدّ الثقة العتادي ونموذج التشفير المغلَّف (`Wrap-Before-Encrypt`)

**المشكلة:** إبقاء **مفتاح التغليف الرئيسي (`KEK` — Key Encryption Key)** داخل ذاكرة العملية يعرّض جميع السجلات للسرقة عند أي تسريب ذاكرة أو ملف عطل (`core dump`).

**التشبيه:** التشفير المغلَّف يشبه **صندوق أمانات بنكي**: لكل سجلّ قفل جديد (**مفتاح بيانات عشوائي `DEK`**)، ثم يُحفَظ مفتاح هذا القفل داخل خزنة البنك العتادية (**`HSM`** أو **`TPM 2.0`** أو **خدمة إدارة المفاتيح `KMS`**) فلا يرى تطبيقك سوى مقبض معتم (`KekHandle`).

ويُختَم المفتاح المغلَّف داخل `AAD` قبل التشفير (**`Wrap-Before-Encrypt`**)؛ ويتوقف التشبيه عند تفاصيل جلسات `PKCS#11` وختم `TPM`، فمرجعها القياسي في [الدرس 11.3: النقل الآمن وإدارة المفاتيح العتادية](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

```rust
mod kms {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum KekHandleError {
        ZeroSlotId,
        ZeroKeyVersion,
    }
    #[derive(Debug, PartialEq, Eq)]
    pub struct KekHandle {
        slot_id: u32,
        key_version: u32,
    }
    impl KekHandle {
        pub const fn new(slot_id: u32, key_version: u32) -> Result<Self, KekHandleError> {
            if slot_id == 0 {
                return Err(KekHandleError::ZeroSlotId);
            }
            if key_version == 0 {
                return Err(KekHandleError::ZeroKeyVersion);
            }
            Ok(Self { slot_id, key_version })
        }
    }
}
assert_eq!(kms::KekHandle::new(0, 1), Err(kms::KekHandleError::ZeroSlotId));
assert_eq!(kms::KekHandle::new(2, 0), Err(kms::KekHandleError::ZeroKeyVersion));
let Ok(handle) = kms::KekHandle::new(2, 5) else { return };
assert_eq!(format!("{handle:?}"), "KekHandle { slot_id: 2, key_version: 5 }");
```

**لماذا نُرجع `Result<Self, KekHandleError>` بدل `Option<Self>` مع حقول خاصة؟** إبقاء `slot_id` و`key_version` خاصين داخل `mod kms` يجبر كل بناء على المرور عبر `KekHandle::new` (فيمنع التزوير وقت الترجمة بخطأ `E0451`)، مع غياب `Clone`/`Copy` لفرض ملكية واضحة للمقبض.

كما يفصل الخطأ المهيكل `KekHandleError` بدقة بين فتحة عتادية غير مهيأة (`ZeroSlotId`) وإصدار مفتاح غير صالح (`ZeroKeyVersion`) لتشخيص الخلل محليًا قبل أي اتصال بالخزنة العتادية.

وفي الحزمة المرافقة [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs)، يحتفظ `KekHandle` بالخصوصية نفسها ويكشف رقم الفتحة والإصدار للقراءة فقط عبر `slot_id()` و `key_version()`:

```rust
// [خارجي: يتطلب level-09-crypto-pqc]
use level_09_crypto_pqc::aead::{KekHandle, KekHandleError};
pub fn demo_kek_handle() -> Result<(u32, u32), KekHandleError> {
    assert_eq!(KekHandle::new(0, 1), Err(KekHandleError::ZeroSlotId));
    assert_eq!(KekHandle::new(2, 0), Err(KekHandleError::ZeroKeyVersion));
    let handle = KekHandle::new(2, 5)?;
    assert_eq!(handle.slot_id(), 2);
    assert_eq!(handle.key_version(), 5);
    Ok((handle.slot_id(), handle.key_version()))
}
```

**لماذا يُفحص المقبض والمظروف محليًا قبل `KMS`؟** يرفض `KekHandle::new` القيم الصفرية بـ `KekHandleError` وتمنع خصوصية الحقول التزوير وقت الترجمة (`E0451`)، فتُرفض المظاريف المبدَّلة أو ذات `wrapped_dek` خارج النطاق الصالح (`1..=1024` بايتًا) محليًا قبل أي نداء خارجي.
راجع تطبيق **الالتزام الرباعي بالمفتاح (`CMT-4`)** في [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs).

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `self.0.fill(0)` العادية داخل `Drop` غير كافية؟** يحذفها محسّن `LLVM` عبر **حذف الكتابة الميتة (`DSE`)** لأن الذاكرة ستُحرَّر فورًا؛ الحل هو `ptr::write_volatile` + `compiler_fence` عبر `zeroize`.
- **متى لا تكفي `ct_tag_match_mask` البسيطة؟** `std::hint::black_box` ليست ضمانًا تشفيريًا رسميًا؛ في الإنتاج اعتمد **`subtle::ConstantTimeEq`** و **`subtle::ConditionallySelectable`**.
- **حدود التصفير عبر `Drop`:** نقل المفتاح بالقيمة على المكدّس قد يترك نسخًا في السجلات، و `Drop` لا يُنفَّذ عند `mem::forget` أو `panic = "abort"` ولا يحمي من `Swap` أو `core dumps`.

## خطأ شائع

> **الخطأ:** استخدام `==` العادي لمقارنة رمز `HMAC` أو رمز جلسة، أو توليد مفاتيح بـ `rand::rngs::SmallRng`، أو إهمال فرادة `Nonce` في `AES-GCM`.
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
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GatewayConfig")
            .field("endpoint", &self.endpoint)
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}
let config = GatewayConfig {
    endpoint: "https://api.internal",
    timeout_ms: 2_500,
    bearer_secret: "sk_live_999".into(),
};
assert!(!format!("{config:?}").contains(&config.bearer_secret));
println!("{config:?}");
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`GatewayConfig { endpoint: "https://api.internal", timeout_ms: 2500, .. }`** فيُظهر الحقول التشخيصية الآمنة ويحجب `bearer_secret` بالكامل دون كشف `"sk_live_999"`.

</details>

## تحدي

اكتب هيكلًا `SecretKeyWords(Vec<u64>)` يطبّق `Drop` لتصفير كل كلماته عبر `ptr::write_volatile` و `compiler_fence(Ordering::SeqCst)`، ويطبّق `Debug` عبر `DebugStruct::finish_non_exhaustive()` مع عرض عدد الكلمات فقط دون قيمها.

<details><summary>الحل المقترح</summary>

```rust
use std::{fmt, ptr, sync::atomic::{compiler_fence, Ordering}};
struct SecretKeyWords(Vec<u64>);
impl Drop for SecretKeyWords {
    fn drop(&mut self) {
        // SAFETY: كل كلمة مرجع حصري صالح؛ في الإنتاج استخدم Zeroizing<Vec<u64>>.
        self.0.iter_mut().for_each(|word| unsafe { ptr::write_volatile(word, 0u64) });
        compiler_fence(Ordering::SeqCst);
    }
}
impl fmt::Debug for SecretKeyWords {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretKeyWords")
            .field("word_count", &self.0.len())
            .finish_non_exhaustive()
    }
}
let formatted = format!("{:?}", SecretKeyWords(vec![1, 2]));
assert_eq!(formatted, "SecretKeyWords { word_count: 2, .. }");
```

**كيف يجمع الغلاف بين المسح الحتمي وإخفاء السجلات؟** يمسح `Drop` عناصر `0..len` عبر `ptr::write_volatile` و`compiler_fence(Ordering::SeqCst)` لمنع `DSE`، بينما يعرض `fmt::Debug` الحقل `word_count` فقط؛ ولأن `iter_mut()` لا يطال السعة الاحتياطية (`len..capacity`) التي قد تحتفظ ببقايا كلمات بعد تقليص أو نمو `Vec<u64>`، اعتمد في الإنتاج على `Zeroizing<Vec<u64>>` (الذي يصفّر السعة الاحتياطية أيضًا).

</details>

## ملحق التحصين الإنتاجي: القنوات الجانبية، آلة `Nonce` أحادية الاستخدام، و `CMT-4` (اختياري ويمكن تخطيه في القراءة الأولى)

> **ملاحظة:** هذا الملحق **اختياري ويمكن تخطيه في القراءة الأولى**؛ يغطي الداخليات المتقدمة للقنوات الجانبية، وآلة حالة `Nonce` أحادية الاستخدام (`Affine Typestate`) مع نافذة منع الإعادة، والتشفير المغلَّف الكامل مع التزام المفتاح الرباعي **`CMT-4`** (*Key-Committing AEAD*).

### 1. هجمات الذاكرة المخبّأة وتحسينات `LLVM` (`Flush+Reload`، `Branch Synthesis`، و `DSE`)

| المحاولة الساذجة | ما يفعله محسّن `LLVM` أو العتاد | كيف تُصلحه الحزم المدقّقة (`subtle` / `zeroize`) |
| --- | --- | --- |
| `if cond { a } else { b }` أو قناع `bool` | **توليد تفرّع (`Branch Synthesis`):** يستبدل القناع البتّي بتفرّع `jmp` يكسر ثبات الزمن | **`subtle::Choice`:** يخفي القيمة خلف حاجز تحسين يمنع التفرّع |
| `self.0.fill(0)` داخل `Drop` | **حذف الكتابة الميتة (`DSE`):** يحذف التصفير لأن الذاكرة ستُحرَّر فورًا | **`zeroize`:** `ptr::write_volatile` + `compiler_fence` + مسح `len..capacity` |
| جداول بحث `SBOX[secret]` | هجمات **`Flush+Reload`** / **`Prime+Probe`** على ذاكرة `L3` المخبّأة | عتاد `AES-NI`/`ARMv8` أو **تنفيذات مقسّمة بالبتّات (`Bitsliced`)** أو `ChaCha20` |

### 2. آلة الحالة أحادية الاستخدام (`Affine Typestate`)، `NonceSequence`، و `AeadOpener`

لمنع تكرار `Nonce` وقت الترجمة، يغلّف `NonceSequence` العدّاد المحصَّن `AesGcmNonceCounter` (المُنشأ من `SecretKeyBytes<12>`) ويُصدر `(AesGcmOutboundNonce, u64)` كقيمة أحادية الاستخدام تُستهلك بالنقل (`move`) عبر `consume_with` (مطابقًا تمامًا لـ [`src/aead/primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs)):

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

**كيف تفرض `NonceSequence` سقف الرسائل والتصفير معًا؟** يصفّر `ZeroizeOnDrop` العدّاد السري مع استثناء `emitted` و`max_messages` بـ `#[zeroize(skip)]`، وتفحص `next_nonce` بلوغ السقف (`AeadError::RekeyRequired`، افتراضيًا `DEFAULT_MAX_MESSAGES` = `1 << 23`) قبل إصدار `AesGcmOutboundNonce` أحادية الاستخدام.

طابق [`examples/level-09-crypto-pqc/src/aead/primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs) (`AeadSecretKeyDomain`) مع مخزن المكدس المصفَّر `SecretStackBuf` في [`aead/oneshot.rs`](../examples/level-09-crypto-pqc/src/aead/oneshot.rs).

فوق `NonceSequence`، تستخدم قناة الإرسال **`AeadSealer<S>`** في [`examples/level-09-crypto-pqc/src/aead/session.rs`](../examples/level-09-crypto-pqc/src/aead/session.rs) سمة مختومة (`SealedSessionState` و`SessionState`) مع `PhantomData<fn() -> S>` للانتقال إلى `RekeyNeeded` عند بلوغ `max_messages` (عبر `SealerStep` ودور النظير `PeerRole` وسقف النص الواضح `DEFAULT_MAX_PLAINTEXT_LEN`).

وعلى الطرف المقابل، تمثّل **`AeadOpener`** نافذة منع الإعادة المنزلقة بتعداد جبري **`ReplayWindow`** (`Empty` قبل أول حزمة، و `Active { highest_seq, bitmap }` بعدها) فتلغي أي علم `bool` خام أو حالة غير مهيّأة غامضة، وتجمع `check` و`accept` في وحدة واحدة مع حارس الإزاحة `delta < 64` لمنع فيضان الإزاحة عند الحزم القديمة جدًا:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AeadError {
    ReplayDetected,
}

#[derive(Default)]
enum ReplayWindow {
    #[default]
    Empty,
    Active { highest_seq: u64, bitmap: u64 },
}

impl ReplayWindow {
    fn check(&self, seq: u64) -> Result<(), AeadError> {
        let Self::Active { highest_seq, bitmap } = *self else {
            return Ok(());
        };
        if seq > highest_seq {
            return Ok(());
        }
        let delta = highest_seq - seq;
        if delta < 64 && (bitmap & (1u64 << delta)) == 0 {
            Ok(())
        } else {
            Err(AeadError::ReplayDetected)
        }
    }

    fn accept(&mut self, seq: u64) {
        match self {
            Self::Empty => *self = Self::Active { highest_seq: seq, bitmap: 1u64 },
            Self::Active { highest_seq, bitmap } => {
                if seq > *highest_seq {
                    let shift = seq - *highest_seq;
                    *bitmap = if shift >= 64 { 1u64 } else { (*bitmap << shift) | 1u64 };
                    *highest_seq = seq;
                } else {
                    let delta = *highest_seq - seq;
                    if delta < 64 {
                        *bitmap |= 1u64 << delta;
                    }
                }
            }
        }
    }
}

let mut window = ReplayWindow::default();
assert_eq!(window.check(0), Ok(()));
window.accept(10);
assert_eq!(window.check(10), Err(AeadError::ReplayDetected));
assert_eq!(window.check(11), Ok(()));
// حزمة قديمة خارج نافذة 64 بت تُرفض في check ولا تسبب فيضان إزاحة في accept
window.accept(100);
assert_eq!(window.check(10), Err(AeadError::ReplayDetected));
window.accept(10);
```

**لماذا يُعدّ حارس `delta < 64` شرطًا إلزاميًا في `accept` كما في `check`؟** تفحص `check(seq)` رقم التسلسل قبل فك التشفير فترفض الأرقام المكررة أو الأقدم من `64` حزمة؛ وفي `accept(seq)` يضمن الشرطان `shift >= 64` و`delta < 64` ألا تقع أي إزاحة بتّات متجاوزة لـ `63` (والتي تسبب `panic!` في وضع التصحيح وسلوك التفاف في وضع الإصدار)، مع إلغاء أي علم `bool` خام عبر التعداد `Empty`/`Active`.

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

**ما دور `impl ZeroizeOnDrop for AeadOpener {}` هنا؟** السمة `ZeroizeOnDrop` هي سمة علامية فارغة (`marker trait`) لا تولّد أي شيفرة `Drop` تلقائيًا؛ وإنما يحدث التصفير الفعلي لأن `Aes256Gcm` (بميزة `zeroize`) و`SecretKeyBytes<12>` ينفّذ كلٌّ منهما `Drop` الخاص به عند الإسقاط، ويعلن `impl ZeroizeOnDrop` هذا العقد لنظام الأنواع فقط.

ثم تنفّذ `open_in_place` فحص نافذة منع الإعادة والطول أولًا، وتشتق قيمة `Nonce` عبر `derive_inbound_nonce` قبل فكّ التشفير وتحديث `replay_window`:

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

**لماذا يتأخّر `replay_window.accept(seq)` إلى ما بعد فك التشفير؟** ترفض `open_in_place` التكرار والمخازن الأقصر من `AES_GCM_TAG_LEN` قبل لمس محرك التشفير، ولا تحدّث النافذة إلا بعد نجاح مصادقة `decrypt_in_place` لمنع المهاجم من تسميم النافذة بحزم مزوّرة.

### 3. التشفير المغلَّف الإنتاجي (`Wrap-Before-Encrypt`) مع `CMT-4` وفحوصات ما قبل `KMS`

خطّية GHASH و Poly1305 تسمح لمهاجم يملك مفتاحين $K_1, K_2$ ببناء نص مشفّر واحد يُفكّ بنجاح تحت كليهما (هجوم *Invisible Salamanders*).

وفق **Bellare & Hoang (EUROCRYPT 2022)**، يعني الالتزام الأحادي (**`CMT-1`**) الالتزام بالمفتاح $K$ وحده (بحيث يتعذّر فكّ النص المشفّر نفسه تحت مفتاحين مختلفين $K_1 \neq K_2$)، بينما يعني الالتزام الرباعي (**`CMT-4`**) الالتزام بالمدخلات الأربعة مجتمعةً: المفتاح $K$ والرقم غير المتكرر (`Nonce`) $N$ والبيانات المرتبطة $A$ والنص الواضح $M$.

وفي [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs)، تستخلص `HKDF-SHA256` مفتاحًا وسيطًا من `(dek, nonce)`، ثم توسّع منه مفتاح تشفير فرعيًّا مستقلًا `enc_key` وتوسّع وسم التزام `key_commitment` (`32` بايتًا) مباشرةً فوق `slot_id` و`key_version` و`record_id` و`wrapped_dek` لتحقيق `CMT-4`، قبل ربطه داخل `AAD` عند التشفير.

كما نعزل `SecretKey` كغلاف سرّي محمي بـ `ZeroizeOnDrop` (ومعرَّف في [`src/aead/primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs) كاسم مستعار `pub type SecretKey = DomainSecretKey<32, ...>`) ونقيّد السمة `KekProvider: Send + Sync` حتى تُشارَك عبر `Arc<dyn KekProvider>` بين مهام `Tokio` المتزامنة دون قيود إضافية، مطابقةً للعقد في [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs):

```rust
// [خارجي: يتطلب level-09-crypto-pqc و stack-buf-primitives]
use level_09_crypto_pqc::aead::{KekHandle, SecretKey};
use stack_buf_primitives::FixedBuf;

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KmsError {
    KeyUnavailable { slot_id: u32, key_version: u32 },
    InvalidWrappedDek,
    BufferTooSmall { capacity: usize },
    BackendUnavailable,
}

pub trait KekProvider: Send + Sync {
    fn wrap_dek_into(
        &self, kek: &KekHandle, dek: &SecretKey, out: &mut FixedBuf<1024>,
    ) -> Result<(), KmsError>;
    fn unwrap_dek(&self, kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError>;
}
```

**لماذا نوسم `KmsError` بـ `#[non_exhaustive]` ونقيّد `KekProvider: Send + Sync`؟** يصفّر `SecretKey` بايتاته عبر `ZeroizeOnDrop` ويطبّق `Debug` محجوبًا يطبع `SecretKey([REDACTED])`، ويُبقي `KekHandle` حقليه خاصين؛ كما يتيح `#[non_exhaustive]` توسعة `KmsError`، ويسمح `Send + Sync` بمشاركة المزوّد عبر `Arc<dyn KekProvider>` بين المهام، بينما تكتب `wrap_dek_into` المفتاح المغلّف داخل `FixedBuf<1024>` بلا تخصيص كومة.

تتكوّن البيانات المرتبطة المهيكلة (`AAD` بنمط `Wrap-Before-Encrypt`) من بادئة ثابتة بطول **59 بايتًا** (`19` لنطاق الفصل + `4` لـ `slot_id` + `4` لـ `key_version` + `32` لوسم `key_commitment`)، يتبعها حقلان مسبوقان بالطول (**`Length-Prefixed`**): طول `record_id` (`8` بايتات `Big-Endian`) متبوعًا ببايتاته، ثم طول `wrapped_dek` (`8` بايتات `Big-Endian`) متبوعًا ببايتاته، بإجمالي عبء ثابت قدره **75 بايتًا**.

قبل أي نداء `KMS`، تتحقّق بوابة الفحص المحلي في `open_record` من جميع السقوف (`RecordIdTooLarge`، الفتحة والإصدار، `wrapped_dek`، حدود `ciphertext`، وفيضان `AAD`)، ثم تفوّض في [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs) فك تغليف `dek` والتحقّق من التزام `CMT-4` بزمن ثابت (`ct_eq`) **قبل** `Aes256Gcm::decrypt`:

```rust
// [خارجي: يتطلب level-09-crypto-pqc]
use level_09_crypto_pqc::aead::{
    self, AES_GCM_TAG_LEN, DEFAULT_MAX_RECORD_ID_LEN, DEFAULT_MAX_WRAPPED_DEK_LEN, EnvelopeError,
    KekHandle, KekProvider, SealedEnvelope, SecretBuffer,
};
const ENVELOPE_AAD_FIXED_OVERHEAD: usize = 75;
pub fn open_record(
    kms: &impl KekProvider,
    kek: &KekHandle,
    record_id: &[u8],
    envelope: &SealedEnvelope,
    max_plaintext: usize,
) -> Result<SecretBuffer, EnvelopeError> {
    if record_id.len() > DEFAULT_MAX_RECORD_ID_LEN {
        return Err(EnvelopeError::RecordIdTooLarge {
            record_id_len: record_id.len(), max_record_id_len: DEFAULT_MAX_RECORD_ID_LEN,
        });
    }
    if kek.slot_id() != envelope.slot_id {
        return Err(EnvelopeError::SlotIdMismatch {
            kek_slot: kek.slot_id(), envelope_slot: envelope.slot_id,
        });
    }
    if kek.key_version() != envelope.key_version {
        return Err(EnvelopeError::KeyVersionMismatch {
            kek_version: kek.key_version(), envelope_version: envelope.key_version,
        });
    }
    if envelope.wrapped_dek.is_empty() {
        return Err(EnvelopeError::EmptyWrappedDek);
    }
    if envelope.wrapped_dek.len() > DEFAULT_MAX_WRAPPED_DEK_LEN {
        return Err(EnvelopeError::WrappedDekTooLarge {
            wrapped_dek_len: envelope.wrapped_dek.len(),
            max_wrapped_dek_len: DEFAULT_MAX_WRAPPED_DEK_LEN,
        });
    }
    if envelope.ciphertext.len() < AES_GCM_TAG_LEN {
        return Err(EnvelopeError::CiphertextTooShort {
            ciphertext_len: envelope.ciphertext.len(), min_ciphertext_len: AES_GCM_TAG_LEN,
        });
    }
    let max_ciphertext_len = max_plaintext.saturating_add(AES_GCM_TAG_LEN);
    if envelope.ciphertext.len() > max_ciphertext_len {
        return Err(EnvelopeError::CiphertextTooLarge {
            ciphertext_len: envelope.ciphertext.len(), max_ciphertext_len,
        });
    }
    ENVELOPE_AAD_FIXED_OVERHEAD
        .checked_add(record_id.len())
        .and_then(|total| total.checked_add(envelope.wrapped_dek.len()))
        .ok_or(EnvelopeError::AadLengthOverflow)?;
    aead::open_record(kms, kek, record_id, envelope, max_plaintext)
}
```

**لماذا نُغلق البوابات الثماني قبل أي اتصال بـ `KMS`؟** كل فحص محلي هنا يمنع استنزاف خدمة المفاتيح أو الذاكرة بمدخلات معطوبة (`RecordIdTooLarge`، `SlotIdMismatch`، `KeyVersionMismatch`، `EmptyWrappedDek`، `WrappedDekTooLarge`، `CiphertextTooShort`، `CiphertextTooLarge`، و`AadLengthOverflow`).

وفي التنفيذ المرجعي الكامل بـ [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs)، يتبع هذه البوابات الثماني فكّ تغليف مفتاح البيانات ثم التحقّق من التزام `CMT-4` بزمن ثابت قبل فك تشفير `Aes256Gcm`.

- **`AES-GCM-SIV` (`RFC 8452`):** في البيئات المعرّضة لإعادة استخدام `Nonce` (مثل استعادة لقطات `VM Snapshot`)، يحسب `AES-GCM-SIV` وسمًا اصطناعيًا عبر `POLYVAL` فوق `(AAD, Plaintext)` فلا يكشف تكرار `(Key, Nonce)` سوى تطابق الرسالتين.

### 4. ضوابط المعاملات الحرجة لـ `Argon2id` و `Ed25519` و `X25519`

في توقيعات `Ed25519` يتكوّن التوقيع من زوج $(R, S)$ حيث $R$ نقطة الالتزام العشوائية و $S$ العدد القياسي مقابل رتبة المجموعة الفرعية الأولية $L$، وتمثّل $A$ نقطة المفتاح العام:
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
