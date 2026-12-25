# 9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار

التشفير الآمن في Rust لا يقتصر على اختيار خوارزمية قوية، بل يتطلب الجمع بين ثلاث ركائز متكاملة: **التشفير المصادَق (`AEAD`)** الذي يحمي السرية والسلامة معًا، و**العمليات ثابتة الزمن (`Constant-Time`)** التي تمنع كشف الأسرار بقياس زمن التنفيذ، و**تصفير الذاكرة الحتمي (`Zeroize`)** الذي يمسح المفاتيح فور انتهاء استخدامها دون أن يحذفه المحسّن.

> **حدود الملكية والترابط المنهجي:**
> - **نطاق `9.2`:** التشفير ثابت الزمن (`subtle`)، تصفير الأسرار (`zeroize`)، وهندسة `AEAD`/`Nonce`/`HKDF` ونموذج التشفير المغلَّف (`Wrap-Before-Encrypt`).
> - **دفاعات الذاكرة و `Spectre`:** راجع [الدرس 11.2](../level-11-reverse-engineering-and-hardening/02-memory-mitigations-and-side-channels.md).
> - **داخليات `HSM` و `TPM 2.0` و `PKCS#11`:** مرجعها القياسي في [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

**خريطة الدرس:** جولة `AEAD` حقيقية قابلة للتشغيل ← القنوات الجانبية ← `subtle` و `zeroize` ← القناع الثابت الزمن وتصفير `Drop` ← مثال عملي لوسم 16 بايتًا وجدول المفاتيح ← ربط السياق عبر `AAD` ← رياضيات `Nonce` وحدّ عيد الميلاد ← اشتقاق المفاتيح `HKDF` و `PFS` ← حدود الثقة العتادية والتشفير المغلَّف ← ملحق التحصين المتقدّم للإنتاج.

## برنامجك الأول: جولة ختم وفتح تشفير مصادَق (`AEAD`) ورفض التلاعب

**التشفير المصادَق مع بيانات مرتبطة (`AEAD` — Authenticated Encryption with Associated Data)** يجمع خطوتين في عملية واحدة: يُشفّر النص الأصلي ويُلحق به **وسم مصادقة (`Auth Tag`)** بطول `16` بايتًا يكشف أي تعديل ولو لبتّ واحد. قبل قراءة الشيفرة، تعرّف على ثلاثة مدخلات أساسية:
- **المفتاح (`Key`):** `32` بايتًا سرّية في `AES-256-GCM` (يُولَّد في الإنتاج عبر `OsRng`).
- **الـ `Nonce` (رقم يُستخدم مرةً واحدة):** `12` بايتًا يجب ألا تتكرّر أبدًا تحت المفتاح نفسه.
- **البيانات المرتبطة (`AAD`):** ترويسة تُرسَل واضحة لكنها محمية بالوسم ضد التعديل أو إعادة التوجيه.

```rust
// [خارجي: يتطلب حزمة aes-gcm = "0.11"]
use aes_gcm::{Aes256Gcm, Nonce, aead::{Aead, KeyInit, Payload}};

fn main() -> Result<(), &'static str> {
    let cipher = Aes256Gcm::new(&[0x42u8; 32].into()); // في الإنتاج: OsRng + Zeroizing
    let (nonce, aad) = (Nonce::from([0x24u8; 12]), b"v1|c2s|seq=1");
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

لاحظ أن النص الأصلي (`7` بايتات) تحوّل إلى `23` بايتًا (`7` + `16` بايتًا للوسم)، وأن قلب بتّ واحد أسقط فكّ التشفير فورًا. الآن نسأل السؤال الأهم: حتى مع خوارزمية قوية، كيف يستطيع مهاجم سرقة مفاتيحك عبر قياس الزمن أو قراءة الذاكرة؟

---

## 1. هجمات القنوات الجانبية: التوقيت والتفرّع والذاكرة المخبّأة

أمان الذاكرة في `Safe Rust` يمنع تجاوز الحدود، لكنه **لا يمنع تلقائيًا هجمات القنوات الجانبية (`Side-Channels`)** التي تستنتج الأسرار من سلوك المعالج الفيزيائي:
- **الخروج المبكر (`Early-Exit Comparison`):** المشغّل `==` (أو `memcmp`) يتوقف عند أول بايت مختلف. مهاجم يقيس زمن الاستجابة يخمن رمز `HMAC` بطول `32` بايتًا بـ $256 \times 32 = 8192$ محاولة فقط بدل $256^{32}$!
- **تنبّؤ التفرّع (`Branch Predictor`):** أي جملة `if secret_bit { ... }` تغيّر عدد دورات المعالج عند خطأ التنبّؤ، مما يسرّب البتّات السرية.
- **الفهرسة المعتمدة على سرّ (`Secret-Dependent Indexing`):** فهرسة جدول بحث عبر `table[secret_byte]` تجلب أسطرًا محددة إلى الذاكرة المخبّأة (`Cache Lines`)، مما يسرّب المفتاح. الحل: استخدام تعليمات العتاد (**`AES-NI`** / **`ARMv8 Crypto`**)، أو خوارزمية **`ChaCha20`** القائمة على **عمليات الجمع والتدوير والـ XOR (`ARX` — Add-Rotate-XOR)** بلا جداول بحث.

---

## 2. الحل الإنتاجي: حزمتا `subtle` و `zeroize`

لإغلاق قنوات التوقيت وبقاء الأسرار في الذاكرة، نعتمد في الإنتاج على حزمتين مدقّقتين من منظومة `RustCrypto`:
- **`subtle`:** توفّر `ConstantTimeEq` (`ct_eq`) و `ConditionallySelectable` (`conditional_select`) مع نوع `Choice` الذي يمنع محسّن `LLVM` من تحويل المقارنات إلى تفرّعات `jmp`.
- **`zeroize`:** توفّر `Zeroize` و `ZeroizeOnDrop` و `Zeroizing<T>` لمسح المفاتيح عند `Drop` عبر `ptr::write_volatile` وحاجز `compiler_fence` بما يشمل السعة الاحتياطية (`len..capacity`) في `Vec`/`String`.

```rust
// [خارجي: يتطلب حزمتي subtle و zeroize (مع ميزة derive)]
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Zeroize, ZeroizeOnDrop)]
struct EphemeralSeed([u8; 32]);

fn verify_mac_and_pick(expected: &[u8; 32], actual: &[u8; 32], a: u8, b: u8) -> (bool, u8) {
    let eq: Choice = expected.ct_eq(actual); // مقارنة ثابتة الزمن محصّنة ضد LLVM
    let selected = u8::conditional_select(&b, &a, eq); // اختيار ثابت الزمن
    let _tmp = Zeroizing::new(vec![0u8; 64]); // يُصفّر حتى السعة الاحتياطية عند Drop
    (bool::from(eq), selected)
}
```

لفهم ما تفعله `subtle` و `zeroize` تحت الغطاء، لنبنِ اللبنتين الأساسيتين من المبادئ الأولى بـ `std` فقط.

---

## 3. بناء القناع الثابت الزمن وتصفير `Drop` من المبادئ الأولى

في الحساب الملتفّ (`wrapping_sub`) بنظام المتمّم الثنائي، يعطي `0u8.wrapping_sub(0)` القيمة `0x00` ويعطي `0u8.wrapping_sub(1)` القيمة `0xFF` بلا أي `if`. نستخدم `std::hint::black_box` كحاجز تعليمي لإخفاء القيمة عن المحسّن (وفي الإنتاج نعتمد `subtle::Choice`):

```rust
fn mask_from_bit(bit: u8) -> u8 {
    0u8.wrapping_sub(std::hint::black_box(bit & 1))
}

assert_eq!((mask_from_bit(0), mask_from_bit(1)), (0x00, 0xFF));
println!("m0=0x{:02X} m1=0x{:02X}", mask_from_bit(0), mask_from_bit(1));
// m0=0x00 m1=0xFF
```

ولتصفير السرّ حتميًا عند الخروج من النطاق، نغلّفه في هيكل خاص بلا `#[derive(Debug)]` ونمسحه في `Drop` عبر `ptr::write_volatile` مع `compiler_fence(Ordering::SeqCst)` حتى لا يحذف المحسّن التصفير:

```rust
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

struct SecretWord(u32);

impl Drop for SecretWord {
    fn drop(&mut self) {
        // SAFETY: `&mut self.0` مرجع حصري ومحاذى وصالح؛ `write_volatile` يمنع حذف التصفير.
        unsafe { ptr::write_volatile(&mut self.0, 0); }
        compiler_fence(Ordering::SeqCst);
    }
}

let word = SecretWord(0xCAFE_BABE);
assert_eq!(word.0, 0xCAFE_BABE);
println!("word ready for deterministic zeroize");
// word ready for deterministic zeroize
```

---

## مثال عملي: مطابقة وسم 16 بايتًا وتصفير جدول المفاتيح

### أ. مطابقة الوسم والتبديل الشرطي بلا `bool` (`ct_tag_match_mask` و `ct_cswap_u32`)

لتحويل `diff: u8` إلى قناع (`0xFF` عند التطابق و `0x00` عند الاختلاف) دون أي `if`، نوسّع `diff` إلى `u16` ونطرح `1` بحساب ملتفّ (`wrapping_sub(1)`): عند `diff == 0` يلتف الناتج إلى `0xFFFF` فيعطي `>> 8` القيمة `0xFF`، وعند أي `diff` غير صفري يبقى البايت الأعلى `0x00`:

```rust
// في الإنتاج استخدم `subtle::ConstantTimeEq` و `subtle::ConditionallySelectable`
fn ct_tag_match_mask(expected: &[u8; 16], actual: &[u8; 16]) -> u8 {
    let mut diff = 0u8;
    for (&x, &y) in expected.iter().zip(actual.iter()) {
        diff |= std::hint::black_box(x ^ y); // يراكم كل الاختلافات دون خروج مبكر
    }
    ((u16::from(std::hint::black_box(diff)).wrapping_sub(1)) >> 8) as u8
}

fn ct_cswap_u32(swap: u8, x: &mut u32, y: &mut u32) {
    let mask = 0u32.wrapping_sub(u32::from(std::hint::black_box(swap & 1)));
    let delta = (*x ^ *y) & mask;
    *x ^= delta;
    *y ^= delta;
}

assert_eq!(ct_tag_match_mask(&[0xAA; 16], &[0xAA; 16]), 0xFF);
assert_eq!(ct_tag_match_mask(&[0xAA; 16], &[0xAB; 16]), 0x00);
let (mut left, mut right) = (0x1122_3344u32, 0xAABB_CCDDu32);
ct_cswap_u32(1, &mut left, &mut right);
assert_eq!((left, right), (0xAABB_CCDD, 0x1122_3344));
println!("constant-time tag mask & cswap passed");
// constant-time tag mask & cswap passed
```

### ب. جدول مفاتيح الجولات المُصفَّر حتميًا عند `Drop` (`RoundKeySchedule`)

نغلّف كلمات الجولات `[u32; 8]` ووسم المصادقة `[u8; 16]` في هيكل بلا `Debug`/`Clone`/`Copy`، ونمسح كل عنصر في `Drop` بـ `ptr::write_volatile` و `compiler_fence`:

```rust
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

struct RoundKeySchedule { round_words: [u32; 8], auth_tag: [u8; 16] }

impl Drop for RoundKeySchedule {
    fn drop(&mut self) {
        for word in &mut self.round_words {
            // SAFETY: `word` مرجع حصري ومحاذى وصالح؛ `write_volatile` يمنع حذف التصفير.
            unsafe { ptr::write_volatile(word, 0u32); }
        }
        // SAFETY: `&mut self.auth_tag` مرجع حصري ومحاذى وصالح لمصفوفة `[u8; 16]`.
        unsafe { ptr::write_volatile(&mut self.auth_tag, [0u8; 16]); }
        compiler_fence(Ordering::SeqCst);
    }
}

let schedule = RoundKeySchedule {
    round_words: [0x1122_3344, 0xAABB_CCDD, 0, 0, 0, 0, 0, 0], auth_tag: [0xAA; 16],
};
assert_eq!((schedule.round_words[0], schedule.auth_tag[0]), (0x1122_3344, 0xAA));
println!("schedule will zeroize on drop");
// schedule will zeroize on drop
```

### خطأ قريب (Near-Miss)

نمتنع عمدًا عن اشتقاق `Debug` لهياكل تحوي مفاتيح سرّية حتى لا تتسرّب البايتات الحساسة إلى السجلات عند الطباعة؛ هنا يرفض المترجم محاولة طباعة `TlsClientConfig`:

```rust
// ❌ عدم اشتقاق Debug لهيكل يحوي مادة مفتاح لمنع تسريب السر في السجلات
struct TlsClientConfig { server_name: &'static str, ticket_key: [u8; 16], alpn_port: u16 }

let cfg = TlsClientConfig {
    server_name: "vault.internal", ticket_key: [0x55; 16], alpn_port: 8443,
};
println!("{cfg:?}"); // خطأ ترجمة E0277: `TlsClientConfig` doesn't implement `Debug`
```

**لماذا يفشل (وهي ميزة أمنية!)؟** إزالة `#[derive(Debug)]` ومنع `Clone`/`Copy` عن هياكل الأسرار يمنع تسريب المفاتيح في السجلات ومضاعفة نسخها غير المصفَّرة في الذاكرة.

---

## 4. هندسة التشفير المصادَق (`AEAD`) وربط السياق عبر `AAD`

التشفير وحده (مثل `AES-CBC` أو `AES-CTR` بلا `MAC`) مكسور عمليًا أمام تعديل البتّات وهجمات `Padding Oracle`. في الإنتاج استخدم دائمًا معايير **`AEAD`** من حزم مدقّقة (**`RustCrypto`** / **`ring`**):

| الغرض الأمني | المعيار الحديث | حزمة Rust الموصى بها |
| --- | --- | --- |
| التشفير المصادَق (**AEAD**) | **AES-256-GCM** / **ChaCha20-Poly1305** / **XChaCha20-Poly1305** | `aes-gcm` / `chacha20poly1305` / `ring` |
| التجزئة واشتقاق المفاتيح | **SHA-256** / **BLAKE3** / **HKDF** | `sha2` / `blake3` / `hmac` + `Zeroizing` |
| اشتقاق مفاتيح كلمات المرور | **Argon2id** | `argon2` |
| التوقيع الرقمي وتبادل المفاتيح | **Ed25519** / **X25519** | `ed25519-dalek` / `x25519-dalek` / `ring` |
| المقارنة ثابتة الزمن والتصفير | Constant-Time + Zeroize | **`subtle`** + **`zeroize`** (`ZeroizeOnDrop`) |

**ماذا يربط حقل `AAD` فعليًا؟** بيانات تُرسَل واضحة لكنها تدخل في حساب وسم المصادقة لمنع خفض الإصدار (`version`/`flags`)، أو الانعكاس (`c2s` مقابل `s2c` + `seq_num`)، أو نقل نص مشفّر صالح إلى سجل آخر (**`Record Swapping`** عبر `session_id`/`record_id`):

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

- **تطبيق عملي في [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/):** راجع `seal_aes_256_gcm_in_place` و `open_aes_256_gcm_in_place` ([`oneshot.rs`](../examples/level-09-crypto-pqc/src/aead/oneshot.rs))، و `SecretKey`/`SecretBuffer` ([`primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs))، و `AeadSealer`/`AeadOpener` ([`session.rs`](../examples/level-09-crypto-pqc/src/aead/session.rs)) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `ct_eq` و `ct_select` و `zeroize_bytes` وحجب `Debug` في `SecretBuf<N>` بصفر تبعيات في [`ex-09-constant-time`](../exercises/ex-09-constant-time/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

---

## 5. رياضيات الـ `Nonce` وحدّ عيد الميلاد (`Birthday Bounds`)

إعادة استخدام `Nonce` واحد مرتين تحت المفتاح نفسه هي **كارثة تشفيرية كاملة**. يحدّد الجدول التالي سقف التوليد العشوائي واستراتيجية `Nonce` الصحيحة لكل خوارزمية:

| الخوارزمية | حجم الـ `Nonce` | سقف العشوائية (`Birthday Bound`) | أثر تكرار `Nonce` واحد | الاستراتيجية الصحيحة |
| --- | --- | --- | --- | --- |
| **AES-256-GCM** | **96-bit** (12B) | $\approx 2^{32}$ رسالة (`SP 800-38D`) | كشف $P_1 \oplus P_2$ + استخراج مفتاح `GHASH` (`Forbidden Attack`) | **عدّاد حتمي رتيب** (`IV ^ seq_u64`) مع تدوير قبل $2^{23}$ حزمة |
| **ChaCha20-Poly1305** | **96-bit** (12B) | $\approx 2^{32}$ رسالة | كشف $P_1 \oplus P_2$ + كسر مفتاح `Poly1305` لتلك الـ `Nonce` | **عدّاد حتمي رتيب** بلا التفاف؛ مثالي بلا `AES-NI` |
| **XChaCha20-Poly1305** | **192-bit** (24B) | $\approx 2^{80}$ رسالة ($p \le 2^{-32}$) | نفس كسر `ChaCha20-Poly1305` إن فُرض التكرار | **آمن للتوليد العشوائي المستقل (`OsRng`)** (ملفات/رموز) |

### خطأ قريب: إعادة استخدام `Nonce` تكشف `XOR` النصَّين الأصليَين

عند تكرار `(Key, Nonce)` في خوارزميات التدفّق والعدادات (`AES-GCM` و `ChaCha20`)، يكون $C_1 \oplus C_2 = P_1 \oplus P_2$ فيُلغى الـ `keystream` بالكامل:

```rust
// ❌ [runtime] تكرار نفس keystream (بسبب تكرار Nonce مع نفس المفتاح) يكشف P1 ^ P2 فورًا!
fn xor_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(&x, &y)| x ^ y).collect()
}

let keystream = *b"0123456789abcdef"; // ناتج (Key, Nonce) واحد أُعيد استخدامه
let (p1, p2) = (b"TRANSFER:0010USD", b"TRANSFER:9999USD");
let (c1, c2) = (xor_bytes(p1, &keystream), xor_bytes(p2, &keystream));
let leaked_xor = xor_bytes(&c1, &c2);
assert_ne!(
    leaked_xor, xor_bytes(p1, p2),
    "فشل السرية: C1 ^ C2 كشف P1 ^ P2 ({leaked_xor:02X?}) بسبب تكرار Nonce!"
);
```

---

## 6. اشتقاق المفاتيح عبر `HKDF` (`RFC 5869`) والسرية الأمامية (`PFS`)

لا تستخدم أبدًا سرًّا خامًا (مثل ناتج `X25519`) كمفتاح `AES` مباشر، ولا تستخدم المفتاح نفسه في الاتجاهين. يفصل **`HKDF` (`HMAC-based Key Derivation Function` — `RFC 5869`)** الاشتقاق إلى مرحلتين:
1. **`Extract`:** يركّز الإنتروبيا من **مادة المفتاح الأولية (`IKM` — Input Keying Material)** مع ملح (`salt`) لإنتاج مفتاح شبه عشوائي منتظم (`PRK = HMAC(salt, IKM)`).
2. **`Expand`:** يوسّع `PRK` إلى مفاتيح مستقلة بربط كل مفتاح بوسم **فصل نطاق صريح (`info`)** يحدّد البروتوكول والاتجاه (`T(i) = HMAC(PRK, T(i-1) || info || 0x0i)`).

نستخدم `Hmac<Sha256>` مع `Zeroizing<[u8; 32]>` بدل `hkdf 0.12` لأن `hkdf 0.12` لا تصفّر `PRK` عند `Drop` وغير متوافقة مع `digest 0.11`:

```rust
// [خارجي: يتطلب حزم hmac (0.13) و sha2 (0.11) و zeroize (1.9)]
use hmac::{digest::FixedOutput, Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut okm = Zeroizing::new([0u8; 32]);
    let mut expand = Hmac::<Sha256>::new_from_slice(prk).expect("HMAC accepts any key");
    expand.update(info);
    expand.update(&[0x01u8]); // T(1) وفق RFC 5869 لكتلة بطول 32 بايت
    FixedOutput::finalize_into(expand, (&mut *okm).into());
    okm
}

fn derive_directional_keys(
    shared_secret: &[u8; 32],
    session_salt: &[u8],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut prk = Zeroizing::new([0u8; 32]);
    let mut ext = Hmac::<Sha256>::new_from_slice(session_salt).expect("HMAC accepts any key");
    ext.update(shared_secret);
    FixedOutput::finalize_into(ext, (&mut *prk).into());
    (
        hkdf_expand_32(&prk, b"myproto-v1/c2s-aead-key"),
        hkdf_expand_32(&prk, b"myproto-v1/s2c-aead-key"),
    )
}
```

- **السرية الأمامية التامة (`Forward Secrecy — PFS`) والتدوير:** افصل مفاتيح الهوية الدائمة (`Ed25519`) عن مفاتيح الجلسة العابرة (`X25519`) التي تُصفَّر فور اشتقاق المفاتيح، ودوّر مفتاح الحركة عند أول حدٍّ يتحقّق: $2^{23}$ حزمة في `QUIC` أو $2^{24.5}$ سجلًا في `TLS 1.3` أو مدة زمنية (1–24 ساعة).

---

## 7. حدّ الثقة العتادي ونموذج التشفير المغلَّف (`Wrap-Before-Encrypt`)

إبقاء **مفتاح التغليف الرئيسي (`KEK` — Key Encryption Key)** داخل ذاكرة العملية يعرّضه للسرقة عبر تسريب الذاكرة أو ملفات الأعطال (`core dumps`). لذلك يفصل نموذج الثقة في طبقة `AEAD` بين دورين واضحين:
- **حدّ الثقة العتادي (`Opaque Handle`):** يُحفَظ `KEK` غير قابل للتصدير داخل سيليكون معزول (**`HSM`** أو **`TPM 2.0`**) أو **خدمة إدارة المفاتيح (`KMS` — Key Management Service)**، ولا يملك تطبيق Rust سوى مقبض معتم (`KekHandle`) بلا `Copy`/`Clone`. أما دورة حياة المفاتيح العتادية والتدوير ومجمّع جلسات `PKCS#11` وختم `TPM` فمرجعها القياسي في [الدرس 11.3: النقل الآمن وإدارة المفاتيح العتادية](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).
- **التغليف قبل التشفير (`Wrap-Before-Encrypt`):** لكل سجلّ يولّد التطبيق **مفتاح بيانات عشوائيًا (DEK — Data Encryption Key)**، ويغلّفه أولًا لإنتاج `wrapped_dek`، ثم يربطه مع معرّف السجل وإصدار المفتاح داخل `AAD` قبل التشفير بـ `AES-256-GCM` لمنع تبديل السجلات (`Record Swapping`). راجع عقد AEAD الكامل مع الالتزام الرباعي `CMT-4` في الملحق أدناه وفي [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `self.0.fill(0)` العادية داخل `Drop` غير كافية؟** محسّن `LLVM` يرى أن الذاكرة ستُحرّر فورًا ولا أحد يقرؤها، فيحذف التصفير بالكامل (**`Dead Store Elimination — DSE`**).
- **متى لا تكفي `ct_tag_match_mask` البسيطة؟** `std::hint::black_box` ليست ضمانًا تشفيريًا رسميًا؛ في الإنتاج اعتمد **`subtle::ConstantTimeEq`** و **`subtle::ConditionallySelectable`**.
- **حدود التصفير عبر `Drop`:** نقل المفتاح بالقيمة على الـ `Stack` قد يترك نسخًا قديمة في السجلات، و `Drop` لا يُنفَّذ عند `mem::forget` أو `panic = "abort"` ولا يحمي من `Swap` أو `core dumps`.

## خطأ شائع

> **الخطأ:** استخدام `==` العادي لمقارنة رمز `HMAC` أو توكن جلسة، أو توليد مفاتيح بـ `rand::rngs::SmallRng`، أو إهمال فرادة الـ **`Nonce`** في `AES-GCM`.
> **التصحيح:** استخدم `subtle::ConstantTimeEq` للمقارنة، و `OsRng` لتوليد المفاتيح (علمًا أن `ThreadRng` مولّد تشفيري `CSPRNG` بخوارزمية `ChaCha12`)؛ ولا تكرّر `Nonce` أبدًا مع المفتاح نفسه في `AES-GCM` أو `ChaCha20-Poly1305`.

## توقّع النتيجة

لماذا ننفّذ `fmt::Debug` يدويًا على هيكل إعدادات متعدد الحقول عبر `DebugStruct::finish_non_exhaustive()` بدل اشتقاق `#[derive(Debug)]`؟

```rust
use std::fmt;

struct GatewayConfig { endpoint: &'static str, timeout_ms: u16, bearer_secret: String }

impl fmt::Debug for GatewayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayConfig")
            .field("endpoint", &self.endpoint)
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}

let cfg = GatewayConfig {
    endpoint: "https://api.internal", timeout_ms: 2_500, bearer_secret: "sk_live_999".into(),
};
assert!(!cfg.bearer_secret.is_empty());
let rendered = format!("{cfg:?}");
assert!(
    rendered.contains("endpoint: \"https://api.internal\"") && !rendered.contains("sk_live_999")
);
println!("{rendered}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`GatewayConfig { endpoint: "https://api.internal", timeout_ms: 2500, .. }`** فيُظهر الحقول التشخيصية الآمنة ويحجب `bearer_secret` بالكامل دون كشف `"sk_live_999"`.

</details>

## تحدي

اكتب هيكلًا `SecretKeyWords(Vec<u64>)` يطبّق `Drop` لتصفير كل كلماته عبر `ptr::write_volatile` و `compiler_fence(Ordering::SeqCst)`، ويطبّق `Debug` عبر `DebugStruct::finish_non_exhaustive()` مع عرض عدد الكلمات فقط دون قيمها، وتحقّق من أن `format!("{:?}", s)` لا يكشف أي كلمة سرّية.

<details>
<summary>الحل المقترح</summary>

```rust
use std::{fmt, ptr};
use std::sync::atomic::{compiler_fence, Ordering};

struct SecretKeyWords(Vec<u64>);

impl Drop for SecretKeyWords {
    fn drop(&mut self) {
        // في الإنتاج استخدم `zeroize::Zeroizing<Vec<u64>>` لتصفير السعة الاحتياطية أيضًا
        for word in &mut self.0 {
            // SAFETY: `word` مرجع صالح وحصري لكلمة مهيّأة داخل Vec
            unsafe { ptr::write_volatile(word, 0u64); }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl fmt::Debug for SecretKeyWords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKeyWords").field("word_count", &self.0.len()).finish_non_exhaustive()
    }
}

let s = SecretKeyWords(vec![0xDEAD_BEEF_CAFE_BABEu64, 0x0123_4567_89AB_CDEF]);
let dbg = format!("{s:?}");
assert_eq!(dbg, "SecretKeyWords { word_count: 2, .. }");
println!("{dbg}");
// SecretKeyWords { word_count: 2, .. }
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

يجمع هذا الملحق الداخليات المتقدّمة للقنوات الجانبية، وآلة حالة الـ `Nonce` الأفينية مع نافذة منع الإعادة، والتشفير المغلَّف الكامل مع التزام المفتاح الرباعي **`CMT-4`** (*Key-Committing AEAD* فوق المفتاح والـ `Nonce` والـ `AAD` والرسالة)، وضوابط `Argon2id`/`Ed25519`/`X25519`.

### 1. هجمات الذاكرة المخبّأة وتحسينات `LLVM` (`Flush+Reload`، `Branch Synthesis`، و `DSE`)

| المحاولة الساذجة | ما يفعله محسّن `LLVM` أو العتاد | كيف تُصلحه الحزم المدقّقة (`subtle` / `zeroize`) |
| --- | --- | --- |
| `if cond { a } else { b }` أو قناع `bool` | **توليد تفرّع (`Branch Synthesis`):** يستبدل القناع البتّي بتفرّع `jmp` يكسر ثبات الزمن | **`subtle::Choice`:** يخفي القيمة خلف حاجز تحسين يمنع التفرّع |
| `self.0.fill(0)` داخل `Drop` | **حذف المخزن الميت (`DSE`):** يحذف التصفير لأن الذاكرة ستُحرَّر فورًا | **`zeroize`:** `ptr::write_volatile` + `compiler_fence` + مسح `len..capacity` |
| جداول بحث `SBOX[secret]` | هجمات **`Flush+Reload`** / **`Prime+Probe`** على ذاكرة `L3` المخبّأة | عتاد `AES-NI`/`ARMv8` أو تنفيذات `Bitsliced` أو `ChaCha20` |

### 2. آلة الحالة الأفينية (`Affine Typestate`)، `OutboundNonce`، و `AeadOpener`

لمنع تكرار الـ `Nonce` وقت الترجمة، نستهلك `OutboundNonce` بالقيمة عبر `consume_with(impl FnOnce(&[u8; 12]) -> R)` ونُخفي `static_iv` داخل `NonceSequence::next_nonce` (مطابقًا لـ [`src/aead/primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs)):

```rust
// [خارجي: يتطلب حزمة zeroize (1.9 مع derive)]
use zeroize::{Zeroize, ZeroizeOnDrop};

pub struct OutboundNonce([u8; 12]); // بلا Clone/Copy ولا Zeroize عام ولا as_bytes()
impl Drop for OutboundNonce { fn drop(&mut self) { self.0.zeroize(); } }
impl ZeroizeOnDrop for OutboundNonce {}

impl OutboundNonce {
    pub fn consume_with<R>(mut self, f: impl FnOnce(&[u8; 12]) -> R) -> R {
        let out = f(&self.0);
        self.0.zeroize();
        out
    }
}

#[derive(ZeroizeOnDrop)]
pub struct NonceSequence {
    static_iv: [u8; 12], // خاص بالكامل لمنع إعادة بناء العدّاد
    #[zeroize(skip)] next_seq: Option<u64>,
    #[zeroize(skip)] emitted: u64,
    #[zeroize(skip)] max_messages: u64,
}

impl NonceSequence {
    pub fn next_nonce(&mut self) -> Result<(OutboundNonce, u64), &'static str> {
        if self.emitted >= self.max_messages {
            return Err("rekey required");
        }
        let seq = self.next_seq.ok_or("nonce overflow")?;
        self.next_seq = seq.checked_add(1);
        self.emitted += 1;
        let mut nonce = self.static_iv;
        for (dst, src) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) { *dst ^= src; }
        Ok((OutboundNonce(nonce), seq))
    }
}
```

فوق `NonceSequence`، تستخدم قناة الإرسال **`AeadSealer<S>`** سمة مختومة (`mod sealed`) مع `PhantomData<fn() -> S>` للانتقال أفينيًا إلى `RekeyNeeded` عند بلوغ `max_messages`.

وعلى الطرف المقابل، تتحقّق قناة الاستقبال **`AeadOpener`** من نافذة منع الإعادة المنزلقة (`replay_bitmap: u64`) قبل فكّ التشفير لتفادي معالجة الحزم المكرّرة.

ولا تُحدَّث `highest_seq` ولا `replay_bitmap` إلا **بعد** نجاح مصادقة `AES-256-GCM` لمنع تسميم النافذة بحزم مزوّرة:

```rust
// [خارجي: يتطلب aes-gcm (0.11 مع zeroize) و zeroize (1.9) و secret-primitives]
use aes_gcm::{aead::AeadInOut, Aes256Gcm, Nonce};
use secret_primitives::SecretKeyBytes;
use zeroize::{ZeroizeOnDrop, Zeroizing};
pub const AES_GCM_TAG_LEN: usize = 16;
pub struct AeadOpener {
    cipher: Aes256Gcm, static_iv: SecretKeyBytes<12>,
    highest_seq: Option<u64>, replay_bitmap: u64,
}
impl ZeroizeOnDrop for AeadOpener {}
impl AeadOpener {
    fn check_replay(&self, seq: u64) -> Result<(), &'static str> {
        if let Some(hi) = self.highest_seq && seq <= hi {
            let d = hi - seq;
            if d >= 64 || (self.replay_bitmap & (1u64 << d)) != 0 {
                return Err("replay detected");
            }
        }
        Ok(())
    }
    fn accept_seq(&mut self, seq: u64) {
        match self.highest_seq {
            None => (self.highest_seq, self.replay_bitmap) = (Some(seq), 1),
            Some(hi) if seq > hi => {
                let b = &mut self.replay_bitmap;
                *b = b.checked_shl((seq - hi).min(64) as u32).unwrap_or(0) | 1;
                self.highest_seq = Some(seq);
            }
            Some(hi) => self.replay_bitmap |= 1u64 << (hi - seq),
        }
    }
    pub fn open_in_place(
        &mut self, seq: u64, aad: &[u8], buf: &mut Vec<u8>,
    ) -> Result<(), &'static str> {
        self.check_replay(seq)?;
        if buf.len() < AES_GCM_TAG_LEN {
            return Err("ciphertext too short");
        }
        let mut iv = Zeroizing::new(*self.static_iv.as_bytes());
        for (d, s) in iv[4..].iter_mut().zip(seq.to_be_bytes()) { *d ^= s; }
        self.cipher.decrypt_in_place(&Nonce::from(*iv), aad, buf).map_err(|_| "auth failed")?;
        self.accept_seq(seq);
        Ok(())
    }
}
```

### 3. التشفير المغلَّف الإنتاجي (`Wrap-Before-Encrypt`) مع `CMT-4` وفحوصات ما قبل `KMS`

خطّية `GHASH`/`Poly1305` تسمح لمهاجم يملك مفتاحين $K_1, K_2$ ببناء نص مشفّر واحد يُفكّ بنجاح تحت كليهما (هجوم *Invisible Salamanders*). وفق **Bellare & Hoang (EUROCRYPT 2022)**، نحقّق الالتزام الرباعي **`CMT-4`** باشتقاق `enc_key` ووسم التزام `key_commitment` (`32` بايتًا) عبر `HKDF-SHA256` فوق `(dek, nonce)`.

كما نربط `(slot_id, key_version, record_id, wrapped_dek)` في الاشتقاق والـ `AAD` لمنع تبديل السجلات؛ ويعرّف العقد التالي `EnvelopeError` و `KekProvider` مطابقةً لـ [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs):

```rust
// [خارجي: يتطلب secret-primitives و stack-buf-primitives]
use secret_primitives::SecretKeyBytes;
use stack_buf_primitives::FixedBuf;

pub type SecretKey = SecretKeyBytes<32>;
pub const DEFAULT_MAX_WRAPPED_DEK_LEN: usize = 1024;
pub struct KekHandle {
    pub slot_id: u32,
    pub key_version: u32,
}

#[non_exhaustive]
#[derive(Debug, PartialEq, Eq)]
pub enum KmsError {
    KeyUnavailable { slot_id: u32, key_version: u32 },
    InvalidWrappedDek,
    BufferTooSmall { capacity: usize },
    BackendUnavailable,
}

#[derive(Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    RngFailed,
    KmsFailed(KmsError),
    SlotIdMismatch { kek_slot: u32, envelope_slot: u32 },
    KeyVersionMismatch { kek_version: u32, envelope_version: u32 },
    CiphertextTooShort { ciphertext_len: usize, min_ciphertext_len: usize },
    CiphertextTooLarge { ciphertext_len: usize, max_ciphertext_len: usize },
    EmptyWrappedDek,
    WrappedDekTooLarge { wrapped_dek_len: usize, max_wrapped_dek_len: usize },
    AadLengthOverflow,
    EncryptionFailed,
    AuthenticationFailed,
}

pub trait KekProvider {
    fn wrap_dek_into(
        &self, kek: &KekHandle, dek: &SecretKey, out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
    ) -> Result<(), KmsError>;
    fn unwrap_dek(&self, kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError>;
}
```

قبل أي نداء `KMS`، تتحقّق `open_record` من الفتحة والإصدار وسقوف `wrapped_dek` و `ciphertext` وفيضان `AAD` بأخطاء مهيكلة.
هذا الترتيب الصارم يمنع هجمات استنزاف الذاكرة (`OOM DoS`) والنداءات المهدورة إلى وحدة `HSM`/`KMS` قبل إثبات سلامة حدود المظروف.
بعد فكّ التغليف، تتحقّق الدالة من `key_commitment` بزمن ثابت وتُعيد النص الواضح داخل `SecretBuffer` (كما في `seal_record`/`open_record` بملف `envelope.rs`):

```rust
// [خارجي: يتطلب aes-gcm (0.11) و subtle و level-09-crypto-pqc]
use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
use level_09_crypto_pqc::aead::{
    AES_GCM_TAG_LEN as TAG, AesGcmInboundNonce, CtDigest32,
    DEFAULT_MAX_WRAPPED_DEK_LEN as MAX_DEK, EnvelopeError::{self, AuthenticationFailed as Auth, *},
    KekHandle, KekProvider, SealedEnvelope, SecretBuffer, SecretKey,
};
use subtle::ConstantTimeEq;
type R<T> = Result<T, EnvelopeError>;
fn envelope_aad_len(rec_len: usize, dek_len: usize) -> R<usize> {
    75usize.checked_add(rec_len).and_then(|n| n.checked_add(dek_len)).ok_or(AadLengthOverflow)
}
pub fn open_record(
    kms: &impl KekProvider, kek: &KekHandle, rec_id: &[u8], e: &SealedEnvelope, max_pt: usize,
    derive_keys: &dyn Fn(&SecretKey, &[u8; 12], u32, u32, &[u8], &[u8]) -> (SecretKey, CtDigest32),
    aad: &dyn Fn(u32, u32, &[u8; 32], &[u8], &[u8], &dyn Fn(&[u8]) -> R<Vec<u8>>) -> R<R<Vec<u8>>>,
) -> R<SecretBuffer> {
    let (wdl, ctl, max_ct) = (e.wrapped_dek.len(), e.ciphertext.len(), max_pt.saturating_add(TAG));
    let (ks, es, kv, ev) = (kek.slot_id, e.slot_id, kek.key_version, e.key_version);
    match () {
        _ if ks != es => return Err(SlotIdMismatch { kek_slot: ks, envelope_slot: es }),
        _ if kv != ev => return Err(KeyVersionMismatch { kek_version: kv, envelope_version: ev }),
        _ if wdl == 0 => return Err(EmptyWrappedDek),
        _ if wdl > MAX_DEK =>
            return Err(WrappedDekTooLarge { wrapped_dek_len: wdl, max_wrapped_dek_len: MAX_DEK }),
        _ if ctl < TAG =>
            return Err(CiphertextTooShort { ciphertext_len: ctl, min_ciphertext_len: TAG }),
        _ if ctl > max_ct =>
            return Err(CiphertextTooLarge { ciphertext_len: ctl, max_ciphertext_len: max_ct }),
        _ => {}
    }
    envelope_aad_len(rec_id.len(), wdl)?;
    let dek = kms.unwrap_dek(kek, &e.wrapped_dek).map_err(KmsFailed)?;
    let inbound = AesGcmInboundNonce::from_bytes(e.nonce);
    let (k, exp) = derive_keys(&dek, inbound.as_bytes(), es, ev, rec_id, &e.wrapped_dek);
    bool::from(exp.ct_eq(&CtDigest32::new(e.key_commitment))).then_some(()).ok_or(Auth)?;
    let c = Aes256Gcm::new(k.as_bytes().into());
    let pt = aad(es, ev, &e.key_commitment, rec_id, &e.wrapped_dek, &|a| {
        c.decrypt(&Nonce::from(*inbound.as_bytes()), Payload { msg: &e.ciphertext, aad: a })
            .map_err(|_| Auth)
    })??;
    Ok(SecretBuffer::new(pt))
}
```

- **`AES-GCM-SIV` (`RFC 8452`):** في البيئات المعرّضة لإعادة استخدام `Nonce` (مثل استعادة لقطات `VM Snapshot`)، يحسب `AES-GCM-SIV` وسمًا اصطناعيًا عبر `POLYVAL` فوق `(AAD, Plaintext)` فلا يكشف تكرار `(Key, Nonce)` سوى تطابق الرسالتين.

### 4. ضوابط المعاملات الحرجة لـ `Argon2id` و `Ed25519` و `X25519`

| الخوارزمية | الخطر العملي الصامت عند الاستدعاء الافتراضي | الضابط الهندسي الإلزامي |
| --- | --- | --- |
| **`Argon2id` (`RFC 9106`)** | معاملات ذاكرة ضعيفة تتيح كسر كلمات المرور على `GPU`/`ASIC` | حدّد `(m, t, p)` صراحةً وفق `OWASP` مع ملح `16 B` من `OsRng` |
| **`Ed25519` (`ed25519-dalek`)** | التحقق غير الصارم يقبل نقاط زمر فرعية صغيرة (`Small-Order`) | استخدم **`VerifyingKey::verify_strict`** دائمًا للتحقق من $S < L$ |
| **`X25519` (`x25519-dalek`)** | نقطة عامة من رتبة صغيرة تُنتج سرًّا مشتركًا صفريًا `[0u8; 32]` | تحقّق صراحةً من **`shared_secret.was_contributory()`** قبل `HKDF` |

---

- لا تستخدم `==` أو فهرسة مصفوفة بمؤشّر سري في مسارات التشفير؛ اعتمد `subtle` للمقارنة والاختيار ثابتي الزمن، وعتاد `AES-NI` أو `ChaCha20` لتفادي هجمات الذاكرة المخبّأة.
- صفّر الأسرار عبر `zeroize` (`write_volatile` + `compiler_fence`) وأخفِها في `Debug`، مع الانتباه لحدود الـ `Stack` و `Swap` و `core dumps`.
- اربط سياق البروتوكول كاملًا في `AAD`، واستخدم عدّادات حتمية لـ 96-bit `Nonce` (`AES-256-GCM`/`ChaCha20-Poly1305`) أو `XChaCha20-Poly1305` (192-bit) للعشوائية، واشتق المفاتيح بـ `HKDF` مع حفظ الجذور في `HSM`/`TPM`/`KMS`.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [RFC 5869 (HKDF)](https://datatracker.ietf.org/doc/html/rfc5869)، [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)، [RFC 8446 §5.5 (TLS 1.3 Limits)](https://datatracker.ietf.org/doc/html/rfc8446#section-5.5)، [RFC 9001 §6.6 (QUIC Limits)](https://datatracker.ietf.org/doc/html/rfc9001#section-6.6)، [RFC 8452 (AES-GCM-SIV)](https://datatracker.ietf.org/doc/html/rfc8452)، [RFC 9106 (Argon2)](https://datatracker.ietf.org/doc/html/rfc9106)، [RustCrypto](https://github.com/RustCrypto) ([`subtle`](https://docs.rs/subtle/)، [`zeroize`](https://docs.rs/zeroize/))، [`cryptoki`](https://docs.rs/cryptoki/)، [`tss-esapi`](https://docs.rs/tss-esapi/)، [OWASP Cryptographic Storage](https://cheatsheetseries.owasp.org/) | **السابق:** [9.1 البروتوكولات الثنائية والتحليل الصفري النسخ](01-binary-protocols-and-zero-copy.md) | **التالي:** [9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`)](02b-cryptographic-token-security-jwt-paseto-oauth.md) | **الدليل:** [دليل المستوى](./README.md)
