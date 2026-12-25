# 9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار

التشفير الآمن في Rust لا يقتصر على اختيار خوارزمية قوية، بل يتطلب الجمع بين ثلاث ركائز متكاملة: **التشفير المصادَق (`AEAD`)** الذي يحمي السرية والسلامة معًا، و**العمليات ثابتة الزمن (`Constant-Time`)** التي تمنع كشف الأسرار بقياس زمن التنفيذ، و**تصفير الذاكرة الحتمي (`Zeroize`)** الذي يمسح المفاتيح فور انتهاء استخدامها دون أن يحذفه المحسّن.

> **حدود الملكية والترابط المنهجي:**
> - **نطاق `9.2`:** التشفير ثابت الزمن (`subtle`)، تصفير الأسرار (`zeroize`)، وهندسة `AEAD`/`Nonce`/`HKDF` والتشفير المغلَّف (`Wrap-Before-Encrypt`).
> - **دفاعات الذاكرة و `Spectre`:** راجع [الدرس 11.2](../level-11-reverse-engineering-and-hardening/02-memory-mitigations-and-side-channels.md).
> - **داخليات `HSM` و `TPM 2.0` و `PKCS#11`:** مرجعها القياسي في [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

**خريطة الدرس:** جولة `AEAD` حقيقية في 14 سطرًا ← لماذا تنكسر المقارنة العادية (`==`) ← `subtle` و `zeroize` ← القناع الثابت الزمن وتصفير `Drop` من المبادئ الأولى ← مثال عملي لوسم 16 بايت وجدول المفاتيح ← ربط السياق عبر `AAD` ← رياضيات `Nonce` وحدّ عيد الميلاد ← اشتقاق المفاتيح `HKDF` و `PFS` ← حدود الثقة العتادية والتشفير المغلَّف ← ملحق التحصين المتقدّم للإنتاج.

## برنامجك الأول: جولة ختم وفتح تشفير مصادَق (`AEAD`) ورفض التلاعب

**التشفير المصادَق مع بيانات مرتبطة (`AEAD` — Authenticated Encryption with Associated Data)** يجمع خطوتين في عملية واحدة: يُشفّر النص الأصلي ويُلحق به **وسم مصادقة (`Auth Tag`)** بطول `16` بايتًا يكشف أي تعديل ولو لبتّ واحد. قبل قراءة الشيفرة، تعرّف على ثلاثة مدخلات أساسية:
- **المفتاح (`Key`):** `32` بايتًا سرّية في `AES-256-GCM` (يُولَّد في الإنتاج عبر `OsRng`).
- **الـ `Nonce` (رقم يُستخدم مرةً واحدة):** `12` بايتًا يجب ألا تتكرّر أبدًا تحت المفتاح نفسه.
- **البيانات المرتبطة (`AAD`):** ترويسة تُرسَل واضحة لكنها محمية بالوسم ضد التعديل أو إعادة التوجيه.

```rust
// [خارجي: يتطلب حزمة aes-gcm = "0.11"]
use aes_gcm::{Aes256Gcm, Nonce, aead::{Aead, KeyInit, Payload}};

fn demo_aead() {
    let cipher = Aes256Gcm::new(&[0x42u8; 32].into()); // في الإنتاج: OsRng + Zeroizing
    let (nonce, aad) = (Nonce::from([0x24u8; 12]), b"v1|c2s|seq=1");
    let mut ct = cipher.encrypt(&nonce, Payload { msg: b"pay:500", aad }).unwrap();
    println!("sealed_len={} (7B + 16B tag)", ct.len());
    // sealed_len=23 (7B + 16B tag)
    let pt = cipher.decrypt(&nonce, Payload { msg: &ct, aad }).unwrap();
    println!("opened={}", String::from_utf8_lossy(&pt));
    // opened=pay:500
    ct[0] ^= 0x01; // قلب بت واحد في النص المشفّر
    println!("tampered_rejected={}", cipher.decrypt(&nonce, Payload { msg: &ct, aad }).is_err());
    // tampered_rejected=true
}
```

لاحظ أن النص الأصلي (`7` بايتات) تحوّل إلى `23` بايتًا (`7` + `16` بايتًا للوسم)، وأن قلب بتّ واحد أسقط فكّ التشفير فورًا. الآن نسأل السؤال الأهم: حتى مع خوارزمية قوية، كيف يستطيع مهاجم سرقة مفاتيحك عبر قياس الزمن أو قراءة الذاكرة؟

---

## 1. هجمات القنوات الجانبية: التوقيت والتفرّع والذاكرة المخبّأة

أمان الذاكرة في `Safe Rust` يمنع تجاوز الحدود، لكنه **لا يمنع تلقائيًا هجمات القنوات الجانبية (`Side-Channels`)** التي تستنتج الأسرار من سلوك المعالج الفيزيائي:

- **الخروج المبكر (`Early-Exit Comparison`):** المشغّل `==` (أو `memcmp`) يتوقف عند أول بايت مختلف. مهاجم يقيس زمن الاستجابة يستطيع تخمين رمز مصادقة `HMAC` بطول `32` بايتًا بايتًا تلو الآخر بـ $256 \times 32 = 8192$ محاولة فقط بدل $256^{32}$!
- **تنبّؤ التفرّع (`Branch Predictor`):** أي جملة `if secret_bit { ... }` تغيّر عدد دورات المعالج عند خطأ التنبّؤ (`Branch Misprediction`)، مما يسرّب البتّات السرية.
- **الفهرسة المعتمدة على سرّ (`Secret-Dependent Indexing`):** فهرسة جدول بحث في الذاكرة عبر `table[secret_byte]` تجلب أسطرًا محددة إلى الذاكرة المخبّأة (`Cache Lines`)، مما يسرّب المفتاح. الحل: استخدام تعليمات العتاد (**`AES-NI`** / **`ARMv8 Crypto`**)، أو خوارزمية **`ChaCha20`** القائمة على عمليات `ARX` بلا جداول بحث، أو مسح المصفوفة كاملةً بالاختيار ثابت الزمن.

---

## 2. الحل الإنتاجي: حزمتا `subtle` و `zeroize`

لإغلاق قنوات التوقيت وبقاء الأسرار في الذاكرة، نعتمد في الإنتاج على حزمتين مدقّقتين من منظومة `RustCrypto`:
- **`subtle`:** توفّر `ConstantTimeEq` (`ct_eq`) و `ConditionallySelectable` (`conditional_select`) مع نوع `Choice` الذي يمنع محسّن `LLVM` من تحويل المقارنات إلى تفرّعات `jmp`.
- **`zeroize`:** توفّر `Zeroize` و `ZeroizeOnDrop` و `Zeroizing<T>` لمسح المفاتيح عند `Drop` عبر `ptr::write_volatile` وحاجز `compiler_fence` بحيث لا يحذف المحسّن عملية التصفير، بما في ذلك السعة الاحتياطية (`len..capacity`) في `Vec`/`String`.

```rust
// [خارجي: يتطلب حزمتي subtle و zeroize (مع ميزة derive)]
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Zeroize, ZeroizeOnDrop)]
struct EphemeralSeed([u8; 32]);

fn verify_mac_and_pick(
    expected: &[u8; 32],
    actual: &[u8; 32],
    a: u8,
    b: u8,
) -> (bool, u8) {
    let eq: Choice = expected.ct_eq(actual); // مقارنة ثابتة الزمن محصّنة ضد LLVM
    let selected = u8::conditional_select(&b, &a, eq); // اختيار ثابت الزمن
    let _tmp = Zeroizing::new(vec![0u8; 64]); // يُصفّر حتى السعة الاحتياطية عند Drop
    (bool::from(eq), selected)
}
```

لفهم ما تفعله `subtle` و `zeroize` تحت الغطاء، لنبنِ اللبنتين الأساسيتين من المبادئ الأولى بـ `std` فقط.

---

## 3. بناء القناع الثابت الزمن وتصفير `Drop` من المبادئ الأولى

### أ. قناع بتّي بلا تفرّع عبر `wrapping_sub`

في الحساب الملتفّ (`wrapping_sub`) بنظام المتمّم الثنائي، يعطي `0u8.wrapping_sub(0)` القيمة `0x00` ويعطي `0u8.wrapping_sub(1)` القيمة `0xFF` بلا أي `if`. نستخدم `std::hint::black_box` كحاجز تعليمي لإخفاء القيمة عن المحسّن (وفي الإنتاج نعتمد `subtle::Choice`):

```rust
fn mask_from_bit(bit: u8) -> u8 {
    0u8.wrapping_sub(std::hint::black_box(bit & 1))
}

assert_eq!(mask_from_bit(0), 0x00);
assert_eq!(mask_from_bit(1), 0xFF);
println!("m0=0x{:02X} m1=0x{:02X}", mask_from_bit(0), mask_from_bit(1));
// m0=0x00 m1=0xFF
```

### ب. مسح السرّ حتميًا عند الخروج من النطاق (`Drop` + `write_volatile`)

تغليف السرّ في هيكل خاص بلا `#[derive(Debug)]` يمنع تسريبه في السجلات، وتنفيذ `Drop` عبر `ptr::write_volatile` مع `compiler_fence(Ordering::SeqCst)` يُجبر المترجم على كتابة الأصفار فعليًا دون حذفها:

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

الآن ندمج هاتين اللبنتين في مثال عملي متكامل لمطابقة وسم 16 بايتًا وتصفير جدول مفاتيح.

فصلنا خطوة المطابقة الثابتة الزمن عن خطوة المسح الحتمي عند `Drop` حتى نختبر كل خاصية أمنية باستقلال تام.

لاحظ كيف يتجنّب كلا المثالين أي تفرّع على البيانات السرية أو نسخة غير مصفَّرة على المكدس:

---

## مثال عملي: مطابقة وسم 16 بايتًا وتصفير جدول المفاتيح

### أ. مطابقة الوسم والتبديل الشرطي بلا `bool` (`ct_tag_match_mask` و `ct_cswap_u32`)

لتحويل `diff: u8` إلى قناع (`0xFF` عند التطابق و `0x00` عند الاختلاف) دون أي مقارنة `bool`، نوسّع `diff` إلى `u16` ونطرح `1` بحساب ملتفّ (`wrapping_sub(1)`): عند `diff == 0` يلتف الناتج إلى `0xFFFF` فيعطي `>> 8` القيمة `0xFF`، وعند أي `diff` غير صفري يبقى البايت الأعلى `0x00`:

```rust
// في الإنتاج استخدم `subtle::ConstantTimeEq` و `subtle::ConditionallySelectable`
fn ct_tag_match_mask(expected: &[u8; 16], actual: &[u8; 16]) -> u8 {
    let mut diff = 0u8;
    for (&x, &y) in expected.iter().zip(actual.iter()) {
        diff |= std::hint::black_box(x ^ y); // يراكم كل الاختلافات دون خروج مبكر
    }
    // 0xFF عند التطابق التام، و 0x00 عند أي اختلاف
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
ct_cswap_u32(0, &mut left, &mut right);
assert_eq!((left, right), (0x1122_3344, 0xAABB_CCDD));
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

struct RoundKeySchedule {
    round_words: [u32; 8],
    auth_tag: [u8; 16],
}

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
    round_words: [0x1122_3344, 0xAABB_CCDD, 0, 0, 0, 0, 0, 0],
    auth_tag: [0xAA; 16],
};
assert_eq!((schedule.round_words[0], schedule.auth_tag[0]), (0x1122_3344, 0xAA));
println!("schedule will zeroize on drop");
// schedule will zeroize on drop
```

### خطأ قريب (Near-Miss)

نمتنع عمدًا عن اشتقاق `Debug` لهياكل تحوي مفاتيح سرّية حتى لا تتسرّب البايتات الحساسة إلى السجلات عند الطباعة؛ هنا يرفض المترجم محاولة طباعة `TlsClientConfig`:

```rust
// ❌ عدم اشتقاق Debug لهيكل يحوي مادة مفتاح لمنع تسريب السر في السجلات
struct TlsClientConfig {
    server_name: &'static str,
    ticket_key: [u8; 16],
    alpn_port: u16,
}

let cfg = TlsClientConfig {
    server_name: "vault.internal",
    ticket_key: [0x55; 16],
    alpn_port: 8443,
};
println!("{cfg:?}"); // خطأ ترجمة E0277: `TlsClientConfig` doesn't implement `Debug`
```

**لماذا يفشل (وهي ميزة أمنية!)؟** إزالة `#[derive(Debug)]` (أو تطبيق `fmt::Debug` يدويًا عبر `DebugStruct::finish_non_exhaustive`) ومنع `Clone`/`Copy` عن هياكل الأسرار يمنع تسريب المفاتيح في السجلات ومضاعفة نسخها غير المصفَّرة في الذاكرة.

---

## 5. هندسة التشفير المصادَق (`AEAD`) وربط السياق عبر `AAD`

التشفير وحده (مثل `AES-CBC` أو `AES-CTR` بلا `MAC`) مكسور عمليًا أمام تعديل البتّات وهجمات `Padding Oracle`. في الإنتاج استخدم دائمًا معايير **`AEAD`** من حزم مدقّقة (**`RustCrypto`** / **`ring`**):

| الغرض الأمني | المعيار الحديث | حزمة Rust الموصى بها |
| --- | --- | --- |
| التشفير المصادَق (**AEAD**) | **AES-256-GCM** / **ChaCha20-Poly1305** / **XChaCha20-Poly1305** | `aes-gcm` / `chacha20poly1305` / `ring` |
| التجزئة واشتقاق المفاتيح | **SHA-256** / **BLAKE3** / **HKDF** | `sha2` / `blake3` / `hmac` (`Hmac<Sha256>`) + `Zeroizing` |
| اشتقاق مفاتيح كلمات المرور | **Argon2id** | `argon2` |
| التوقيع الرقمي وتبادل المفاتيح | **Ed25519** / **X25519** | `ed25519-dalek` / `x25519-dalek` / `ring` |
| المقارنة ثابتة الزمن والتصفير | Constant-Time + Zeroize | **`subtle`** + **`zeroize`** (`ZeroizeOnDrop`) |

**ماذا يربط حقل `AAD` فعليًا؟** بيانات تُرسَل واضحة لكنها تدخل في حساب وسم المصادقة لمنع إعادة التوجيه أو التبديل:
- **ترويسة البروتوكول والإصدار** (`version`, `flags`, `cipher_suite`) لمنع خفض الإصدار (`Downgrade`).
- **اتجاه الرسالة ورقم التسلسل** (`c2s` مقابل `s2c` + `seq_num`) لمنع الانعكاس (`Reflection`) وإعادة الترتيب.
- **معرّف الجلسة أو السجل** (`session_id` / `record_id`) لمنع نقل نص مشفّر صالح إلى سجل آخر (**`Record Swapping`**).

```text
  derive_directional_channels(SecretKey, PeerRole) --HKDF-SHA256-->
    (AeadSealer<Active> { send_key, NonceSequence(send_iv + seq) },
     AeadOpener         { recv_key, recv_iv, ReplayWindow(64-bit) })

    send_iv (12B) XOR [0,0,0,0 || seq_u64 BE] ==> OutboundNonce (consume_with!)
                                                        |
  AAD (version|flags|seq) --> +------- AES-256-GCM -----+
  Plaintext ----------------> |   Encrypt + GHASH Tag   |
                              +-----------+-------------+
                                          |
                                          v
                    [ Ciphertext (N B) || Auth Tag (16 B) ]
       (Any 1-bit flip, reflection, or replay => AuthError / ReplayDetected!)
```

- **تطبيق عملي في [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/):** اختبر `seal_aes_256_gcm_in_place` و `open_aes_256_gcm_in_place` و `SecretStackBuf` في [`src/aead/oneshot.rs`](../examples/level-09-crypto-pqc/src/aead/oneshot.rs).
- **البدائيات وقنوات الجلسة:** راجع `SecretKey`/`SecretBuffer` في [`src/aead/primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs)، و `AeadSealer`/`AeadOpener` في [`src/aead/session.rs`](../examples/level-09-crypto-pqc/src/aead/session.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `ct_eq` و `ct_select` و `zeroize_bytes` وحجب `Debug` في `SecretBuf<N>` بصفر تبعيات في [`ex-09-constant-time`](../exercises/ex-09-constant-time/src/lib.rs) (راجع [`exercises/README.md`](../exercises/README.md)) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

---

## 6. رياضيات الـ `Nonce` وحدّ عيد الميلاد (`Birthday Bounds`)

إعادة استخدام `Nonce` واحد مرتين تحت المفتاح نفسه هي **كارثة تشفيرية كاملة**. يحدّد الجدول التالي سقف التوليد العشوائي واستراتيجية `Nonce` الصحيحة لكل خوارزمية:

| الخوارزمية | حجم الـ `Nonce` | سقف التوليد العشوائي (`Birthday Bound`) | أثر تكرار `Nonce` واحد فقط | استراتيجية الـ `Nonce` الصحيحة |
| --- | --- | --- | --- | --- |
| **AES-256-GCM** | **96-bit** (12B) | $\approx 2^{32}$ **رسالة** (`NIST SP 800-38D`) | كشف $P_1 \oplus P_2$ + **استخراج مفتاح `GHASH` نهائيًا (`Forbidden Attack`)** لتزوير أي رسالة للأبد | **عدّاد حتمي رتيب** (`IV ^ seq_u64`) مع تدوير قبل $2^{23}$ حزمة (`RFC 9001 §6.6`) أو $2^{24.5}$ سجلًا (`RFC 8446 §5.5`) |
| **ChaCha20-Poly1305** | **96-bit** (12B) | $\approx 2^{32}$ **رسالة** | كشف $P_1 \oplus P_2$ + كسر مفتاح `Poly1305` لمرة واحدة لتلك الـ `Nonce` | **عدّاد حتمي رتيب** بلا التفاف؛ مثالي للأجهزة الخالية من `AES-NI` |
| **XChaCha20-Poly1305** | **192-bit** (24B) | $\approx 2^{80}$ **رسالة** (عند $p \le 2^{-32}$) | نفس كسر `ChaCha20-Poly1305` إن فُرض التكرار يدويًا | **آمن للتوليد العشوائي المستقل (`OsRng`)** بلا عدّاد (ملفات، صفوف قواعد بيانات، رموز) |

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
let expected_plaintext_xor = xor_bytes(p1, p2);
assert_ne!(
    leaked_xor, expected_plaintext_xor,
    "فشل السرية: C1 ^ C2 كشف P1 ^ P2 ({leaked_xor:02X?}) بسبب تكرار Nonce!"
);
```

**لماذا يفشل؟** مع معرفة أي جزء من $P_1$ (مثل ترويسة `JSON`/`HTTP`) يُكشف $P_2$ فورًا — وفوق ذلك في `AES-GCM` ينهار نظام المصادقة بالكامل باستخراج مفتاح `GHASH`. *(تجد بناء `OutboundNonce` و `AeadSealer<S>` الأفيني و `AeadOpener` بملحق الإنتاج في نهاية الدرس).*

---

## 7. اشتقاق المفاتيح عبر `HKDF` (`RFC 5869`) والسرية الأمامية (`PFS`)

لا تستخدم أبدًا سرًّا خامًا (مثل ناتج `X25519`) كمفتاح `AES` مباشر، ولا تستخدم المفتاح نفسه في الاتجاهين. يفصل **`HKDF` (`HMAC-based Key Derivation Function` — `RFC 5869`)** الاشتقاق إلى مرحلتين:

1. **`Extract`:** يركّز الإنتروبيا من مادة الإدخال (`IKM`) مع ملح (`salt`) لإنتاج مفتاح شبه عشوائي منتظم (`PRK`):
   $$\mathrm{PRK} = \mathrm{HMAC\text{-}Hash}(\mathrm{salt},\; \mathrm{IKM})$$
2. **`Expand`:** يوسّع `PRK` إلى مفاتيح مستقلة بربط كل مفتاح بوسم **فصل نطاق صريح (`info`)** يحدّد البروتوكول والاتجاه:
   $$T(i) = \mathrm{HMAC\text{-}Hash}\bigl(\mathrm{PRK},\; T(i-1) \mathbin{\|} \mathrm{info} \mathbin{\|} \mathrm{0x}i\bigr)$$

نستخدم `Hmac<Sha256>` مع `Zeroizing<[u8; 32]>` بدل `hkdf 0.12` لأن `hkdf 0.12` لا تصفّر `PRK` عند `Drop` وغير متوافقة مع `digest 0.11` (`sha2 0.11` / `hmac 0.13`):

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
    let mut extract =
        Hmac::<Sha256>::new_from_slice(session_salt).expect("HMAC accepts any key");
    extract.update(shared_secret);
    FixedOutput::finalize_into(extract, (&mut *prk).into());
    let c2s_key = hkdf_expand_32(&prk, b"myproto-v1/c2s-aead-key");
    let s2c_key = hkdf_expand_32(&prk, b"myproto-v1/s2c-aead-key");
    (c2s_key, s2c_key)
}
```

> **ملاحظة صياغية (`(&mut *okm).into()`):** يفكّ `*` غلاف `Zeroizing<[u8; 32]>` عبر `DerefMut` ويأخذ مرجعًا `&mut [u8; 32]` ثم يحوّله `.into()` إلى مخزن الخرج مباشرةً دون نسخ وسطي غير مصفَّر.

- **السرية الأمامية التامة (`Forward Secrecy — PFS`) والتدوير:** افصل مفاتيح الهوية الدائمة (`Ed25519`) عن مفاتيح الجلسة العابرة (`X25519`) التي تُصفَّر فور اشتقاق المفاتيح، ودوّر مفتاح الحركة عند أول حدٍّ يتحقّق: عدد الرسائل ($2^{23}$ حزمة في `QUIC` أو $2^{24.5}$ سجلًا في `TLS 1.3`)، أو حدّ الفشل ($2^{52}$)، أو مدة زمنية (1–24 ساعة).

---

## 8. حدود الثقة العتادية (`HSM` / `TPM 2.0` / `KMS`) والتشفير المغلَّف

### أ. جسر المقبض المعتم (`Opaque Handle`)

- **فصل مفتاح التغليف الرئيسي (`KEK`) عن `RAM`:** إبقاء `KEK` في ذاكرة العملية يعرّضه للسرقة عبر تسريب الذاكرة أو ملفات الأعطال (`core dumps`).
- **مقبض معتم بلا تصدير:** يُحفَظ `KEK` داخل سيليكون معزول (`HSM` عبر `PKCS#11`/`cryptoki`، أو `TPM 2.0` عبر `tss-esapi`، أو `KMS`)، ولا يملك تطبيق Rust سوى مقبض معتم (`KekHandle`) بلا `Copy`/`Clone` لتنفيذ التغليف داخل العتاد. للتفاصيل الكاملة لـ `PKCS#11` و `TPM 2.0` راجع [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

### ب. التشفير المغلَّف بترتيب التغليف قبل التشفير (`Wrap-Before-Encrypt`)

لكل سجلّ بيانات، نولّد مفتاح بيانات عشوائيًا (**`DEK`**) داخل `SecretKey`، ثم **نغلّفه أولًا** لدى `KMS` (`wrap_dek_into`) داخل مخزن مكدّس ثابت السعة (`FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>`) بصفر تخصيص كومة. لأن `wrapped_dek` أصبح جاهزًا قبل التشفير، نربطه تشفيريًا مع `slot_id` و `key_version` و `record_id` داخل كلٍّ من **`AAD`** ووسم الالتزام **`key_commitment`** (`CMT-4`) لمنع نقل `wrapped_dek` إلى سجل آخر (**`Record Swapping`**).

أولًا، نبني الـ `AAD` على المكدّس عبر إغلاق محصور النطاق (`impl FnOnce(&[u8]) -> R`) بصفر تخصيص كومة لمعظم السجلات (مع تراجع تلقائي إلى `Vec<u8>` عند تجاوز `256` بايتًا) وحساب الطول بـ `checked_add`:

```rust
fn with_envelope_aad<R>(
    slot_id: u32,
    key_version: u32,
    key_commitment: &[u8; 32],
    record_id: &[u8],
    wrapped_dek: &[u8],
    f: impl FnOnce(&[u8]) -> R,
) -> Result<R, &'static str> {
    const DOMAIN: &[u8] = b"rl-envelope-aead-v2";
    let total = DOMAIN
        .len()
        .checked_add(56)
        .and_then(|n| n.checked_add(record_id.len()))
        .and_then(|n| n.checked_add(wrapped_dek.len()))
        .ok_or("aad length overflow")?;
    let write = |dst: &mut [u8]| {
        let mut pos = 0;
        for part in [
            DOMAIN, &slot_id.to_be_bytes(), &key_version.to_be_bytes(), key_commitment,
            &(record_id.len() as u64).to_be_bytes(), record_id,
            &(wrapped_dek.len() as u64).to_be_bytes(), wrapped_dek,
        ] {
            dst[pos..pos + part.len()].copy_from_slice(part);
            pos += part.len();
        }
    };
    if total <= 256 {
        let mut stack = [0u8; 256];
        write(&mut stack[..total]);
        Ok(f(&stack[..total]))
    } else {
        let mut heap = vec![0u8; total];
        write(&mut heap);
        Ok(f(&heap))
    }
}

let aad_len = with_envelope_aad(1, 2, &[0xAA; 32], b"rec-1", b"wrapped", <[u8]>::len).unwrap();
assert_eq!(aad_len, 19 + 56 + 5 + 7);
```

ثانيًا، يعرّف العقد التالي `KekProvider` وهيكل الغلاف المختوم `SealedEnvelope`.

تكتب الدالة `wrap_dek_into` داخل `FixedBuf` بصفر تخصيص كومة، ما يمنع استنزاف الذاكرة في مسار التغليف الحرج.

وتوفّر [`src/aead/oneshot.rs`](../examples/level-09-crypto-pqc/src/aead/oneshot.rs) دالتَي `seal_aes_256_gcm_in_place`/`open_aes_256_gcm_in_place` فوق `SecretStackBuf<N>` للتغليف الموضعي:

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
    RngFailed, KmsFailed(KmsError), KekMismatch, EmptyWrappedDek,
    InvalidEnvelopeLen, AadLengthOverflow, EncryptionFailed, AuthenticationFailed,
}

pub trait KekProvider {
    fn wrap_dek_into(
        &self,
        kek: &KekHandle,
        dek: &SecretKey,
        out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
    ) -> Result<(), KmsError>;
    fn unwrap_dek(&self, kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError>;
}

pub struct SealedEnvelope {
    pub slot_id: u32,
    pub key_version: u32,
    pub nonce: [u8; 12],
    pub key_commitment: [u8; 32],
    pub wrapped_dek: Vec<u8>,
    pub ciphertext: Vec<u8>,
}
```

ثالثًا، نكتب دالة الختم `seal_record` التي تطبّق مبدأ `Wrap-Before-Encrypt` خطوةً بخطوة.

تغلّف الدالة `dek` أولًا لدى `KMS` داخل `FixedBuf`، ثم تشتق `enc_key` و `key_commitment` مع ربط `wrapped_dek` داخل الـ `AAD`.

لاحظ استخدام `??` لفكّ نوع `Result<Result<...>>` المتداخل الناتج من إغلاق `with_aad`:

```rust
// [خارجي: يتطلب aes-gcm (0.11) و getrandom (0.4) و level-09-crypto-pqc]
use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
use level_09_crypto_pqc::aead::{
    AesGcmOutboundNonce, CtDigest32, DEFAULT_MAX_WRAPPED_DEK_LEN, EnvelopeError,
    FixedBuf, KekHandle, KekProvider, SecretKey,
};
pub struct SealedEnvelope {
    pub slot_id: u32,
    pub key_version: u32,
    pub nonce: [u8; 12],
    pub key_commitment: [u8; 32],
    pub wrapped_dek: Vec<u8>,
    pub ciphertext: Vec<u8>,
}
type DeriveFn = dyn Fn(&SecretKey, &[u8; 12], u32, u32, &[u8], &[u8]) -> (SecretKey, CtDigest32);
type AadFn = dyn Fn(
    u32, u32, &[u8; 32], &[u8], &[u8], &dyn Fn(&[u8]) -> Result<Vec<u8>, EnvelopeError>,
) -> Result<Result<Vec<u8>, EnvelopeError>, EnvelopeError>;
pub fn seal_envelope(
    kms: &impl KekProvider, kek: &KekHandle, record_id: &[u8], plaintext: &[u8],
    derive_keys: &DeriveFn, with_aad: &AadFn,
) -> Result<SealedEnvelope, EnvelopeError> {
    let dek = SecretKey::try_from_writer(|o| {
        getrandom::fill(o).map_err(|_| EnvelopeError::RngFailed)
    })?;
    let nonce = AesGcmOutboundNonce::generate().map_err(|_| EnvelopeError::RngFailed)?;
    let mut buf = FixedBuf::<DEFAULT_MAX_WRAPPED_DEK_LEN>::new();
    kms.wrap_dek_into(kek, &dek, &mut buf).map_err(EnvelopeError::KmsFailed)?;
    if buf.is_empty() { return Err(EnvelopeError::EmptyWrappedDek); }
    let wrapped_dek = buf.as_bytes().to_vec();
    nonce.consume_with(|nb| {
        let (enc_key, commit) =
            derive_keys(&dek, nb, kek.slot_id, kek.key_version, record_id, &wrapped_dek);
        let kc = *commit.as_bytes();
        let cipher = Aes256Gcm::new(enc_key.as_bytes().into());
        let ct = with_aad(kek.slot_id, kek.key_version, &kc, record_id, &wrapped_dek, &|aad| {
            cipher.encrypt(&Nonce::from(*nb), Payload { msg: plaintext, aad })
                .map_err(|_| EnvelopeError::EncryptionFailed)
        })??;
        Ok(SealedEnvelope {
            slot_id: kek.slot_id, key_version: kek.key_version, nonce: *nb,
            key_commitment: kc, wrapped_dek, ciphertext: ct,
        })
    })
}
```

رابعًا، نكتب دالة الفتح `open_envelope` التي تتحقّق من كل الحدود قبل لمس `KMS`.

تفحص الدالة `envelope_aad_len` وسقوف الطول أولًا، ثم تستدعي `kms.unwrap_dek` وتطابق `key_commitment` بزمن ثابت (`CtDigest32::ct_eq`).

أخيرًا تفكّ التشفير وتعيد النص الأصلي داخل `Zeroizing<Vec<u8>>` لضمان مسحه حتميًا عند انتهاء الاستخدام:

```rust
// [خارجي: يتطلب aes-gcm (0.11) و subtle و zeroize (1.9) و level-09-crypto-pqc]
use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
use level_09_crypto_pqc::aead::{
    AesGcmInboundNonce, CtDigest32, DEFAULT_MAX_WRAPPED_DEK_LEN,
    EnvelopeError, KekHandle, KekProvider, SecretKey,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
pub struct SealedEnvelope {
    slot_id: u32, key_version: u32, nonce: [u8; 12],
    key_commitment: [u8; 32], wrapped_dek: Vec<u8>, ciphertext: Vec<u8>,
}
type DeriveFn = dyn Fn(&SecretKey, &[u8; 12], u32, u32, &[u8], &[u8]) -> (SecretKey, CtDigest32);
type AadFn = dyn Fn(
    u32, u32, &[u8; 32], &[u8], &[u8], &dyn Fn(&[u8]) -> Result<Vec<u8>, EnvelopeError>,
) -> Result<Result<Vec<u8>, EnvelopeError>, EnvelopeError>;
fn envelope_aad_len(rec_len: usize, dek_len: usize) -> Result<usize, EnvelopeError> {
    (75usize).checked_add(rec_len).and_then(|n| n.checked_add(dek_len))
        .ok_or(EnvelopeError::AadLengthOverflow)
}
pub fn open_envelope(
    e: &SealedEnvelope, kms: &impl KekProvider, kek: &KekHandle,
    rec_id: &[u8], max_pt: usize, derive_keys: &DeriveFn, with_aad: &AadFn,
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    if kek.slot_id != e.slot_id || kek.key_version != e.key_version || e.wrapped_dek.is_empty()
        || e.wrapped_dek.len() > DEFAULT_MAX_WRAPPED_DEK_LEN
        || e.ciphertext.len() < 16 || e.ciphertext.len() > max_pt.saturating_add(16)
    {
        return Err(EnvelopeError::AuthenticationFailed);
    }
    envelope_aad_len(rec_id.len(), e.wrapped_dek.len())?;
    let dek = kms.unwrap_dek(kek, &e.wrapped_dek).map_err(EnvelopeError::KmsFailed)?;
    let inbound = AesGcmInboundNonce::from_bytes(e.nonce);
    let (enc_key, exp) =
        derive_keys(&dek, inbound.as_bytes(), e.slot_id, e.key_version, rec_id, &e.wrapped_dek);
    if !bool::from(exp.ct_eq(&CtDigest32::new(e.key_commitment))) {
        return Err(EnvelopeError::AuthenticationFailed);
    }
    let cipher = Aes256Gcm::new(enc_key.as_bytes().into());
    let pt = with_aad(e.slot_id, e.key_version, &e.key_commitment, rec_id, &e.wrapped_dek, &|a| {
        cipher.decrypt(&Nonce::from(*inbound.as_bytes()), Payload { msg: &e.ciphertext, aad: a })
            .map_err(|_| EnvelopeError::AuthenticationFailed)
    })??;
    Ok(Zeroizing::new(pt))
}
```

> **تطبيق مترجَم ومختبَر (`level-09-crypto-pqc`):** قنوات الجلسة `AeadSealer`/`SealerStep`/`AeadOpener` في [`src/aead/session.rs`](../examples/level-09-crypto-pqc/src/aead/session.rs)، والتشفير المغلَّف `CMT-4` (`seal_record`/`open_record`) في [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `self.0.fill(0)` العادية داخل `Drop` غير كافية؟** محسّن `LLVM` يرى أن الذاكرة ستُحرّر فورًا ولا أحد يقرؤها، فيحذف التصفير بالكامل (**`Dead Store Elimination — DSE`**).
- **متى لا تكفي `ct_tag_match_mask` البسيطة؟** `std::hint::black_box` ليست ضمانًا تشفيريًا رسميًا؛ في الإنتاج اعتمد **`subtle::ConstantTimeEq`** و **`subtle::ConditionallySelectable`**.
- **حدود التصفير عبر `Drop`:** نقل المفتاح بالقيمة على الـ `Stack` قد يترك نسخًا قديمة في السجلات، و `Drop` لا يُنفَّذ عند `mem::forget` أو `panic = "abort"`, ولا يحمي من `Swap` أو `core dumps` (استخدم `Box<Zeroizing<[u8; 32]>>` مع `mlock` وتعطيل `core dumps` للأسرار الحرجة).

## خطأ شائع

> **الخطأ:** استخدام `==` العادي لمقارنة رمز `HMAC` أو توكن جلسة، أو توليد مفاتيح بـ `rand::rngs::SmallRng`، أو إهمال فرادة الـ **`Nonce`** في `AES-GCM`.
> **التصحيح:** استخدم `subtle::ConstantTimeEq` للمقارنة، و `OsRng` لتوليد المفاتيح (علمًا أن `ThreadRng` مولّد تشفيري `CSPRNG` بخوارزمية `ChaCha12`)؛ ولا تكرّر `Nonce` أبدًا مع المفتاح نفسه في `AES-GCM` أو `ChaCha20-Poly1305`.

## توقّع النتيجة

لماذا ننفّذ `fmt::Debug` يدويًا على هيكل إعدادات متعدد الحقول عبر `DebugStruct::finish_non_exhaustive()` بدل اشتقاق `#[derive(Debug)]`؟

```rust
use std::fmt;

struct GatewayConfig {
    endpoint: &'static str,
    timeout_ms: u16,
    bearer_secret: String,
}

impl fmt::Debug for GatewayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayConfig")
            .field("endpoint", &self.endpoint)
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}

let cfg = GatewayConfig {
    endpoint: "https://api.internal",
    timeout_ms: 2_500,
    bearer_secret: "sk_live_999".into(),
};
assert!(!cfg.bearer_secret.is_empty());
let rendered = format!("{cfg:?}");
assert!(rendered.contains("endpoint: \"https://api.internal\""));
assert!(rendered.contains("..") && !rendered.contains("sk_live_999"));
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
use std::fmt;
use std::ptr;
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
        f.debug_struct("SecretKeyWords")
            .field("word_count", &self.0.len())
            .finish_non_exhaustive()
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

يجمع هذا الملحق الداخليات المتقدّمة للقنوات الجانبية، وآلة حالة الـ `Nonce` الأفينية مع نافذة منع الإعادة، وتصادمات `GHASH`/`CMT-4`، وضوابط `Argon2id`/`Ed25519`/`X25519`.

### 1. هجمات الذاكرة المخبّأة وتحسينات `LLVM` (`Flush+Reload`، `Prime+Probe`، `Branch Synthesis`، و `DSE`)

- **جداول البحث (`AES T-Tables / S-Box`):** تفهرس مصفوفة `SBOX[secret_byte]` تمتد عبر عدة أسطر مخبّأة (`64-byte Cache Lines`). عبر هجمات **`Flush+Reload`** أو **`Prime+Probe`** على ذاكرة `L3` المشتركة، يراقب المهاجم أي سطر جُلب ويستخرج مفتاح `AES` الكامل. استخدم عتاد `AES-NI`/`ARMv8` أو تنفيذات **`Bitsliced`** أو `ChaCha20`.

| المحاولة الساذجة | ما يفعله محسّن `LLVM` | كيف تُصلحه الحزم المدقّقة (`subtle` / `zeroize`) |
| --- | --- | --- |
| `if cond { a } else { b }` أو قناع مبني على `bool` | **توليد تفرّع (`Branch Synthesis`):** يستنتج `LLVM` أن القيمة `0` أو `1` فيستبدل القناع البتّي بتفرّع `jmp` يكسر ثبات الزمن | **`subtle::Choice`:** يخفي القيمة خلف حاجز تحسين يمنع استبدال `cmov`/الأقنعة بتفرّع |
| `self.0.fill(0)` داخل `Drop` | **حذف المخزن الميت (`Dead Store Elimination — DSE`):** يحذف التصفير بالكامل لأن الذاكرة ستُحرَّر فورًا | **`zeroize` (`ZeroizeOnDrop`):** `ptr::write_volatile` + `compiler_fence(Ordering::SeqCst)` + مسح `len..capacity` |

### 2. آلة الحالة الأفينية (`Affine Typestate`)، `OutboundNonce`، ونافذة منع الإعادة (`ReplayWindow`)

لمنع تكرار الـ `Nonce` وإعادة التشغيل وقت الترجمة، نستهلك `OutboundNonce` بالقيمة عبر `consume_with(impl FnOnce(&[u8; 12]) -> R)` ونُخفي `static_iv` داخل `NonceSequence`:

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
    pub fn mint_outbound_nonce(&mut self) -> Result<(OutboundNonce, u64), &'static str> {
        if self.emitted >= self.max_messages { return Err("rekey required"); }
        let seq = self.next_seq.ok_or("nonce overflow")?;
        self.next_seq = seq.checked_add(1);
        self.emitted += 1;
        let mut nonce = self.static_iv;
        for (dst, src) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) { *dst ^= src; }
        Ok((OutboundNonce(nonce), seq))
    }
}
```

فوق `NonceSequence`، تستخدم قناة الإرسال **`AeadSealer<S>`** سمة مختومة (`mod sealed`) مع `PhantomData<fn() -> S>`.

عند بلوغ `max_messages`، تنتقل الآلة أفينيًا من `Active` إلى `RekeyNeeded`، فيمنع المترجم أي ختم لاحق قبل `rekey(self, ...)`.

تُنفّذ `seal_in_place` الختم موضعيًا، كما توفّر `level-09-crypto-pqc` دالة `seal` المغلَّفة بـ `Zeroizing` للنسخ الآمن:

```rust
// [خارجي: يتطلب aes-gcm (0.11 مع zeroize) و level-09-crypto-pqc]
pub mod sealer {
    use std::{marker::PhantomData, num::NonZeroU64};
    use aes_gcm::{aead::AeadInOut, Aes256Gcm, Nonce};
    use level_09_crypto_pqc::aead::NonceSequence;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Active(());
    pub struct RekeyNeeded(());
    impl sealed::Sealed for Active {}
    impl SessionState for Active {}
    impl sealed::Sealed for RekeyNeeded {}
    impl SessionState for RekeyNeeded {}
    pub struct AeadSealer<S: SessionState = Active> {
        cipher: Aes256Gcm,
        nonces: NonceSequence,
        max_messages: NonZeroU64,
        _state: PhantomData<fn() -> S>,
    }
    pub enum SealerStep { Active(AeadSealer<Active>), RekeyNeeded(AeadSealer<RekeyNeeded>) }
    impl AeadSealer<Active> {
        fn next_step(self) -> SealerStep {
            if self.nonces.emitted() >= self.max_messages.get()
                || self.nonces.next_seq().is_none()
            {
                SealerStep::RekeyNeeded(AeadSealer {
                    cipher: self.cipher, nonces: self.nonces,
                    max_messages: self.max_messages, _state: PhantomData,
                })
            } else {
                SealerStep::Active(self)
            }
        }
        pub fn seal_in_place(
            mut self, aad: &[u8], buf: &mut Vec<u8>,
        ) -> Result<(u64, SealerStep), &'static str> {
            let (nonce, seq) = self.nonces.next_nonce().map_err(|_| "rekey required")?;
            nonce.consume_with(|nb| {
                self.cipher.encrypt_in_place(&Nonce::from(*nb), aad, buf)
                    .map_err(|_| "encrypt failed")
            })?;
            Ok((seq, self.next_step()))
        }
    }
}
```

أما قناة الاستقبال **`AeadOpener`** فتغلّف `static_iv` داخل `SecretKeyBytes<12>` مع `ZeroizeOnDrop`.

وتتحقّق أولًا من نافذة منع الإعادة (`replay_bitmap: u64` مع `let`-Chains في Rust 2024) وتشتق الـ `Nonce` داخل `Zeroizing<[u8; 12]>`.

ولا تحدّث `replay_bitmap` إلا **بعد** نجاح مصادقة `AES-256-GCM` حتى لا يسمّم مهاجم النافذة بحزم مزوّرة:

```rust
// [خارجي: يتطلب aes-gcm (0.11 مع zeroize) و zeroize (1.9) و secret-primitives]
use aes_gcm::{aead::AeadInOut, Aes256Gcm, Nonce};
use secret_primitives::SecretKeyBytes;
use zeroize::{ZeroizeOnDrop, Zeroizing};
pub const AES_GCM_TAG_LEN: usize = 16;
pub struct AeadOpener {
    cipher: Aes256Gcm,
    static_iv: SecretKeyBytes<12>,
    highest_seq: Option<u64>,
    replay_bitmap: u64,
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
        if buf.len() < AES_GCM_TAG_LEN { return Err("ciphertext too short"); }
        let mut iv = Zeroizing::new(*self.static_iv.as_bytes());
        for (d, s) in iv[4..].iter_mut().zip(seq.to_be_bytes()) { *d ^= s; }
        self.cipher.decrypt_in_place(&Nonce::from(*iv), aad, buf).map_err(|_| "auth failed")?;
        self.accept_seq(seq);
        Ok(())
    }
}
```

فوق المسار الموضعي، تفرض `open_bounded` في `level-09-crypto-pqc` السقف `AES_GCM_TAG_LEN <= ct.len() <= max_plaintext.saturating_add(AES_GCM_TAG_LEN)` قبل أي تخصيص (بسقف افتراضي `DEFAULT_MAX_PLAINTEXT_LEN = 64 KiB`).

### 3. داخليات `GHASH`/`Poly1305`، هجوم *Invisible Salamanders*، التزام `CMT-4`، و `AES-GCM-SIV`

- **`GHASH` مقابل `Poly1305`:** تعتمد `GHASH` في `AES-GCM` على كثيرة حدود فوق $\text{GF}(2^{128})$ بمفتاح فرعي ثابت $H = \text{AES}_K(0^{128})$ لكل الجلسة (لذلك يكشف تكرار `Nonce` واحد $H$ نهائيًا في **`Forbidden Attack`**). أما `Poly1305` فتعمل فوق العدد الأولي $p = 2^{130} - 5$ بمفتاح لمرة واحدة $(r, s)$ مشتق لكل `Nonce`.
- **غياب الالتزام بالمفتاح (*Invisible Salamanders*) و `CMT-4`:** خطّية `GHASH`/`Poly1305` تسمح لمهاجم يملك مفتاحين $K_1, K_2$ ببناء نص مشفّر واحد يُفكّ بنجاح تحت كليهما. وفق **Bellare & Hoang (EUROCRYPT 2022)**، لا يكفي **`CMT-1`** (`DEK, nonce` فقط)؛ لتحقيق **`CMT-4` الحقيقي** نربط `(key, nonce, AAD, message)` باشتقاق `enc_key` و `key_commitment` (32 بايتًا) عبر `Hmac<Sha256>` مع ضخّ البيانات الوصفية المؤطَّرة بالطول (بصفر تخصيص كومة عبر `SecretKey::from_writer`):

```rust
// [خارجي: يتطلب hmac (0.13) و sha2 (0.11) و zeroize (1.9) و secret-primitives]
use hmac::{digest::FixedOutput, Hmac, KeyInit, Mac};
use secret_primitives::{CtDigest32, SecretKeyBytes};
use sha2::Sha256;
use zeroize::Zeroizing;

type SecretKey = SecretKeyBytes<32>;

fn derive_envelope_keys(
    dek: &SecretKey, nonce: &[u8; 12], slot_id: u32, key_version: u32,
    record_id: &[u8], wrapped_dek: &[u8],
) -> (SecretKey, CtDigest32) {
    let mut prk = Zeroizing::new([0u8; 32]);
    let mut ext = Hmac::<Sha256>::new_from_slice(b"rl-envelope-cmt4-v2").expect("valid key");
    ext.update(dek.as_bytes());
    ext.update(nonce);
    FixedOutput::finalize_into(ext, (&mut *prk).into());

    let enc_key = SecretKey::from_writer(|out| {
        let mut mac = Hmac::<Sha256>::new_from_slice(&*prk).expect("valid key");
        mac.update(b"rl-envelope-enc-key-v2");
        mac.update(&[0x01u8]);
        FixedOutput::finalize_into(mac, out.into());
    });

    let mut commit = Zeroizing::new([0u8; 32]);
    let mut mac = Hmac::<Sha256>::new_from_slice(&*prk).expect("valid key");
    for part in [
        b"rl-envelope-commit-v2".as_slice(), &slot_id.to_be_bytes(), &key_version.to_be_bytes(),
        &(record_id.len() as u64).to_be_bytes(), record_id,
        &(wrapped_dek.len() as u64).to_be_bytes(), wrapped_dek, &[0x01u8],
    ] {
        mac.update(part);
    }
    FixedOutput::finalize_into(mac, (&mut *commit).into());
    (enc_key, CtDigest32::new(*commit))
}
```

- **`AES-GCM-SIV` (`RFC 8452`):** في البيئات المعرّضة لإعادة استخدام `Nonce` (مثل استعادة لقطات `VM Snapshot`)، يحسب `AES-GCM-SIV` وسمًا اصطناعيًا عبر `POLYVAL` فوق `(AAD, Plaintext)`، فلا يكشف تكرار `(Key, Nonce)` سوى تطابق الرسالتين دون كسر المصادقة أو تسريب $P_1 \oplus P_2$.

### 4. ضوابط المعاملات الحرجة لـ `Argon2id` و `Ed25519` و `X25519`

| الخوارزمية | الخطر العملي الصامت عند الاستدعاء الافتراضي | الضابط الهندسي الإلزامي |
| --- | --- | --- |
| **`Argon2id` (`RFC 9106`)** | معاملات ذاكرة ضعيفة تتيح كسر كلمات المرور على `GPU`/`ASIC` | حدّد `(m, t, p)` صراحةً وفق `OWASP`: مثل `m = 19 MiB, t = 2, p = 1` أو `m = 46 MiB, t = 1, p = 1` مع ملح `16 B` من `OsRng` |
| **`Ed25519` (`ed25519-dalek`)** | التحقق غير الصارم يقبل نقاط زمر فرعية صغيرة (`Small-Order`) أو توقيعات قابلة للتشكيل | استخدم **`VerifyingKey::verify_strict`** دائمًا لاستبعاد نقاط الرتبة الصغيرة والتحقق من $S < L$ |
| **`X25519` (`x25519-dalek`)** | نقطة عامة من رتبة صغيرة (`Low-Order`) تُنتج سرًّا مشتركًا صفريًا `[0u8; 32]` | تحقّق صراحةً بعد `diffie_hellman` من **`shared_secret.was_contributory()`** قبل `HKDF` |

---

- لا تستخدم `==` أو فهرسة مصفوفة بمؤشّر سري في مسارات التشفير؛ اعتمد `subtle` للمقارنة والاختيار ثابتي الزمن، وعتاد `AES-NI` أو `ChaCha20` لتفادي هجمات الذاكرة المخبّأة.
- صفّر الأسرار عبر `zeroize` (`write_volatile` + `compiler_fence`) وأخفِها في `Debug`، مع الانتباه لحدود الـ `Stack` و `Swap` و `core dumps`.
- اربط سياق البروتوكول كاملًا في `AAD`، واستخدم عدّادات حتمية لـ 96-bit `Nonce` (`AES-256-GCM`/`ChaCha20-Poly1305`) أو `XChaCha20-Poly1305` (192-bit) للعشوائية، واشتق المفاتيح بـ `HKDF` مع حفظ الجذور في `HSM`/`TPM`/`KMS`.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [RFC 5869 (HKDF)](https://datatracker.ietf.org/doc/html/rfc5869)، [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)، [RFC 8446 §5.5 (TLS 1.3 Limits)](https://datatracker.ietf.org/doc/html/rfc8446#section-5.5)، [RFC 9001 §6.6 (QUIC Limits)](https://datatracker.ietf.org/doc/html/rfc9001#section-6.6)، [RFC 8452 (AES-GCM-SIV)](https://datatracker.ietf.org/doc/html/rfc8452)، [RFC 9106 (Argon2)](https://datatracker.ietf.org/doc/html/rfc9106)، [RustCrypto](https://github.com/RustCrypto) ([`subtle`](https://docs.rs/subtle/)، [`zeroize`](https://docs.rs/zeroize/))، [`cryptoki`](https://docs.rs/cryptoki/)، [`tss-esapi`](https://docs.rs/tss-esapi/)، [OWASP Cryptographic Storage](https://cheatsheetseries.owasp.org/) | **السابق:** [9.1 البروتوكولات الثنائية والتحليل الصفري النسخ](01-binary-protocols-and-zero-copy.md) | **التالي:** [9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`)](02b-cryptographic-token-security-jwt-paseto-oauth.md) | **الدليل:** [دليل المستوى](./README.md)
