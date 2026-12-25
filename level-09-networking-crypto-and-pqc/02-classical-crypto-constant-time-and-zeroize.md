# 9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار

أمان الذاكرة في Rust **لا يمنع تلقائيًا هجمات القنوات الجانبية (Timing & Cache Side-Channels)** ولا يمنع محسّن LLVM من حذف تصفير المفاتيح أو تحويل المقارنات إلى تفرّعات تكشف الأسرار؛ لبناء تشفير إنتاجي آمن يجب الجمع بين **العمليات ثابتة الزمن (`subtle`)**، و**تصفير الذاكرة المقاوم للحذف (`zeroize`)**، و**تشفير مصادَق (`AEAD`) بـ `AAD` صريح وفرادة صارمة للـ `Nonce`**، و**هرمية مفاتيح مشتقة بـ `HKDF` ومحميّة داخل حدود عتادية (`HSM`/`TPM`/`KMS`)**.

> **حدود الملكية والترابط المنهجي:**
> - **نطاق `9.2`:** التشفير ثابت الزمن (`subtle`)، تصفير الأسرار (`zeroize`)، وهندسة `AEAD`/`Nonce`/`HKDF` والتشفير المغلَّف (`Wrap-Before-Encrypt`).
> - **دفاعات الذاكرة و`Spectre`:** راجع [الدرس 11.2](../level-11-reverse-engineering-and-hardening/02-memory-mitigations-and-side-channels.md).
> - **داخليات `HSM` و`TPM 2.0` و`PKCS#11`:** مرجعها القياسي في [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

**خريطة الدرس:** نبدأ بميكانيكا هجمات القنوات الجانبية وتحسينات LLVM (لماذا تنكسر المقارنة العادية والتصفير الساذج)، ثم نبني بدائيات القناع الثابت الزمن وتصفير `Drop` خطوة بخطوة قبل دمجها في مثال عملي، ثم نغطّي هندسة `AEAD` (`AAD` و`Nonce`) وهرمية المفاتيح (`HKDF`، `PFS`، `HSM`/`KMS`).

## ميكانيكا هجمات القنوات الجانبية وتحسينات LLVM (`Side-Channels`)

حتى لو كانت خوارزمية التشفير سليمة رياضيًا وكود Rust خاليًا من `unsafe`، فإن المعالج والمترجم يكشفان الأسرار عبر أربع قنوات فيزيائية وهندسية:

### 1. هجمات التوقيت والتفرّع (`Timing & Branch Prediction Attacks`)

- **الخروج المبكر (`Early-Exit Comparison`):** المشغّل `==` (أو `memcmp`) يتوقف عند أول بايت مختلف. مهاجم يقيس زمن الاستجابة عبر الشبكة (أو محليًا بدقة النانوثانية) يستطيع تخمين رمز HMAC بايتًا تلو الآخر من $256^{32}$ إلى $256 \times 32 = 8192$ محاولة فقط!
- **تنبّؤ التفرّع (`Branch Predictor`):** أي `if secret_bit { ... }` يُدرّب وحدة التنبؤ في المعالج ويغيّر عدد دورات التنفيذ عند الخطأ (`Branch Misprediction`)، مما يسرّب البتّات السرية.

### 2. هجمات توقيت الذاكرة المخبّأة (`Cache-Timing & Secret-Dependent Indexing`)

- **جداول البحث (`AES T-Tables / S-Box`):** تنفيذ AES البرمجي القديم يفهرس مصفوفة بحث `SBOX[secret_byte]` تمتد عبر عدة أسطر مخبّأة (`64-byte Cache Lines`). عبر هجمات مثل **Flush+Reload** أو **Prime+Probe** على نفس النواة أو ذاكرة L3 المشتركة، يراقب المهاجم أي سطر مخبّأ تم جلبه ويستخرج مفتاح AES الكامل!
- **الحل الهندسي:** استخدام تعليمات العتاد المخصّصة (**AES-NI** على x86 / **ARMv8 Crypto Extensions**) التي تنفّذ جولات AES بزمن ثابت داخل المعالج بلا وصول للذاكرة، أو تنفيذات **Bitsliced** (عمليات بتّات متوازية بلا جداول بحث) أو خوارزمية **ChaCha20** المصمّمة أصلًا من عمليات جمع/تدوير/XOR فقط (`ARX` — بلا جداول بحث تمامًا).
- **قاعدة الفهرسة العامة:** لا تفهرس مصفوفة أبدًا بمؤشّر مشتق من سر (`table[secret_idx]`)؛ بدلًا من ذلك امسح المصفوفة كاملةً واستخدم `subtle::ConditionallySelectable::conditional_select` لاختيار العنصر المطابق بلا تفرّع في كل دورة.

### 3. لماذا يُفسد محسّن LLVM الكود "ثابت الزمن" والتصفير الساذج؟

| المحاولة الساذجة | ما يفعله محسّن LLVM | كيف تُصلحه الحزم المدقّقة (`subtle` / `zeroize`) |
| --- | --- | --- |
| `if cond { a } else { b }` أو قناع مبني على `bool` | **حذف `cmov` وتوليد تفرّع (`Branch Synthesis`):** إذا استنتج LLVM أن القيمة `0` أو `1` فقد يستبدل القناع البتّي بتفرّع `jmp` سريع يكسر ثبات الزمن | **`subtle::Choice`:** يخفي القيمة خلف حاجز تحسين (`optimization_barrier`) يمنع LLVM من معاملتها كـ `bool` أو استبدال `cmov`/الأقنعة بتفرّع |
| `self.0.fill(0)` داخل `Drop` | **حذف المخزن الميت (`Dead Store Elimination — DSE`):** يرى LLVM أن الذاكرة ستُحرّر فورًا ولا أحد يقرؤها بعد `Drop`، فيحذف التصفير بالكامل من كود الآلة! | **`zeroize` (`ZeroizeOnDrop`):** يكتب الأصفار عبر `ptr::write_volatile` متبوعًا بـ `compiler_fence(Ordering::SeqCst)`، ويمسح السعة الاحتياطية (`len..capacity`) في `Vec`/`String` |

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

## بناء العمليات ثابتة الزمن وتصفير الأسرار من المبادئ الأولى

لفهم ما تفعله `subtle` و `zeroize` تحت الغطاء، نبني اللبنتين الأساسيتين بأصغر شيفرة ممكنة قبل دمجهما في المثال الكامل:

### 1. قناع بتّي بلا تفرّع عبر `wrapping_sub`

في الحساب الملتفّ (`wrapping_sub`) بنظام المتمّم الثنائي، يعطي `0u8.wrapping_sub(0)` القيمة `0x00` ويعطي `0u8.wrapping_sub(1)` القيمة `0xFF` بلا أي تفرّع شرطي (`if`). نستخدم `std::hint::black_box` هنا كحاجز تعليمي لإخفاء القيمة عن المحسّن (وفي الإنتاج نعتمد `subtle::Choice`):

```rust
fn mask_from_bit(bit: u8) -> u8 {
    0u8.wrapping_sub(std::hint::black_box(bit & 1))
}

assert_eq!(mask_from_bit(0), 0x00);
assert_eq!(mask_from_bit(1), 0xFF);
```

### 2. مسح السرّ حتميًا عند الخروج من النطاق (`Drop` + `write_volatile`)

تغليف السرّ في هيكل خاص بلا `#[derive(Debug)]` يمنع تسريبه في السجلات، وتنفيذ `Drop` عبر `ptr::write_volatile` + `compiler_fence(Ordering::SeqCst)` يُجبر المترجم على كتابة الأصفار فعليًا دون حذفها كـ `Dead Store`:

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
// عند نهاية النطاق يُستدعى Drop وتُمسح الكلمة حتميًا
```

بهاتين اللبنتين نكون قد أغلقنا الثغرتين الجذريتين: تجنّب التفرّعات المعتمدة على السرّ عبر قناع `wrapping_sub`، ومنع بقاء الأسرار في الذاكرة بعد التحرير عبر `write_volatile` و `compiler_fence`.

## مثال عملي متدرّج: المقارنة بلا تفرّع، التبديل الشرطي، وتصفير جدول المفاتيح

### 1. مطابقة وسم 16 بايت وتبديل `XOR` بحسابات بلا `bool` (`ct_tag_match_mask` و `ct_cswap_u32`)

لتحويل `diff: u8` إلى قناع (`0xFF` عند `diff == 0` و`0x00` عند `diff != 0`) **دون أي مقارنة `bool` قد يحوّلها LLVM إلى تفرّع**، نوسّع `diff` إلى `u16` ونطرح `1` بحساب ملتفّ (`wrapping_sub(1)`): عند `diff == 0` يلتف الناتج إلى `0xFFFF` فيُعطي الإزاحة `>> 8` القيمة `0xFF`؛ أمّا عند أي `diff` بين `1` و`255` فيبقى البايت الأعلى `0x00` بعد الإزاحة:

```rust
// في الإنتاج استخدم `subtle::ConstantTimeEq` و`subtle::ConditionallySelectable`
fn ct_tag_match_mask(expected: &[u8; 16], actual: &[u8; 16]) -> u8 {
    let mut diff = 0u8;
    for (&x, &y) in expected.iter().zip(actual.iter()) {
        diff |= std::hint::black_box(x ^ y); // يراكم كل الاختلافات دون خروج مبكر
    }
    ((u16::from(std::hint::black_box(diff)).wrapping_sub(1)) >> 8) as u8 // 0xFF عند التطابق، 0x00 عند الاختلاف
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

### 2. جدول مفاتيح الجولات المُصفَّر حتميًا عند `Drop` (`RoundKeySchedule`)

نغلّف كلمات الجولات `[u32; 8]` ووسم المصادقة `[u8; 16]` في هيكل بلا `Debug`/`Clone`/`Copy`، ونمسح كل عنصر في `Drop` بـ `ptr::write_volatile` متبوعًا بـ `compiler_fence(Ordering::SeqCst)`:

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
            // SAFETY: `word` مرجع حصري ومحاذى وصالح؛ `write_volatile` يمنع حذف التصفير كـ Dead Store.
            unsafe { ptr::write_volatile(word, 0u32); }
        }
        // SAFETY: `&mut self.auth_tag` مرجع حصري ومحاذى وصالح لمصفوفة `[u8; 16]`.
        unsafe { ptr::write_volatile(&mut self.auth_tag, [0u8; 16]); }
        compiler_fence(Ordering::SeqCst);
    }
}

let schedule = RoundKeySchedule { round_words: [0x1122_3344, 0xAABB_CCDD, 0, 0, 0, 0, 0, 0], auth_tag: [0xAA; 16] };
assert_eq!((schedule.round_words[0], schedule.auth_tag[0]), (0x1122_3344, 0xAA));
println!("schedule will zeroize on drop");
// schedule will zeroize on drop
```

### خطأ قريب (Near-Miss)

عند تصميم هياكل تحوي مفاتيح سرّية، نمتنع عمدًا عن اشتقاق `Debug` حتى لا تتسرّب البايتات الحساسة إلى السجلات عند الطباعة؛ هنا يرفض المترجم محاولة طباعة `TlsClientConfig`:

```rust
// ❌ عدم اشتقاق Debug لهيكل إعدادات متعدد الحقول يحوي مادة مفتاح لمنع تسريب السر في السجلات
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

**لماذا يفشل (وهي ميزة أمنية!)؟** إزالة `#[derive(Debug)]` (أو تطبيق `fmt::Debug` يدويًا عبر `DebugStruct::finish_non_exhaustive` لإخفاء الحقول الحساسة) ومنع `Clone`/`Copy` عن هياكل الإعدادات والأسرار يمنع تسريب المفاتيح في السجلات (`tracing`/`log`) أو مضاعفة نسخها غير المصفَّرة في الذاكرة.

وبالمبدأ نفسه، يحمي نظام الأنواع واجهات التشفير عبر **نقل الملكية الأحادي (`Move Semantics`)** لاستهلاك الـ `Nonce` مرةً واحدة، وعبر **آلة الحالة المختومة (`Sealed Typestate`)** (`AeadSealer<Active>` ← `AeadSealer<RekeyNeeded>`) لفرض تدوير المفتاح بعد استنفاد حدّ `Nonce` (أما ربط المفتاح فيُعالَج مستقلًا بـ `HybridKeyBinding` في [الدرس 9.3](03-quantum-threats-and-post-quantum-crypto.md)).

## هندسة التشفير المصادَق (`AEAD Engineering: AAD & Nonce`)

التشفير وحده (مثل AES-CBC أو AES-CTR بلا MAC) **مكسور عمليًا** أمام هجمات تعديل البتّات وهجمات Padding Oracle. في الإنتاج استخدم دائمًا **التشفير المصادَق مع بيانات مرتبطة (`AEAD`)** من حزم مدقّقة (**RustCrypto** / **`ring`**):

| الغرض الأمني | المعيار الحديث | حزمة Rust الموصى بها |
| --- | --- | --- |
| التشفير المصادَق (**AEAD**) | **AES-256-GCM** / **ChaCha20-Poly1305** / **XChaCha20-Poly1305** | `aes-gcm` / `chacha20poly1305` / `ring` |
| التجزئة واشتقاق المفاتيح | **SHA-256** / **BLAKE3** / **HKDF** | `sha2` / `blake3` / `hmac` (`Hmac<Sha256>`) + `Zeroizing` (تجنّب `hkdf 0.12` — راجع التنبيه أدناه) |
| اشتقاق مفاتيح كلمات المرور | **Argon2id** | `argon2` |
| التوقيع الرقمي وتبادل المفاتيح | **Ed25519** / **X25519** | `ed25519-dalek` / `x25519-dalek` / `ring` |
| المقارنة ثابتة الزمن والتصفير | Constant-Time + Zeroize | **`subtle`** + **`zeroize`** (`ZeroizeOnDrop`) |

- **تطبيق عملي قابل للتشغيل في [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/):**
  - اختبر `AES-256-GCM` أحادي اللقطة (المخصِّص والموضعي بصفر تخصيص عبر `seal_aes_256_gcm_in_place` و `open_aes_256_gcm_in_place` و `SecretStackBuf`) في [`src/aead/oneshot.rs`](../examples/level-09-crypto-pqc/src/aead/oneshot.rs)، وبدائيات `SecretKey`/`SecretBuffer`/المقارنة ثابتة الزمن في [`src/aead/primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs).
  - راجع قنوات الجلسة `AeadSealer`/`AeadOpener` في [`src/aead/session.rs`](../examples/level-09-crypto-pqc/src/aead/session.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `ct_eq` و`ct_select` و`zeroize_bytes` وحجب `Debug` في `SecretBuf<N>` بصفر تبعيات (للتدريب قبل استخدام `subtle` و`zeroize` في الإنتاج) في [`ex-09-constant-time`](../exercises/ex-09-constant-time/src/lib.rs) (راجع [`exercises/README.md`](../exercises/README.md)) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

### 1. ماذا يربط حقل `AAD` (`Associated Authenticated Data`) فعليًا؟

الـ `AAD` بيانات **تُرسَل واضحة (غير مشفّرة) لكنها داخلة في حساب وسم المصادقة (`Auth Tag`)**. يجب أن يربط الـ `AAD` كل سياق البروتوكول الذي يمنع إعادة التوجيه أو التبديل:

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

- **ترويسة البروتوكول والإصدار** (`version`, `flags`, `cipher_suite`) لمنع هجمات خفض الإصدار (`Downgrade`).
- **اتجاه الرسالة ورقم التسلسل** (`client->server` مقابل `server->client` + `seq_num`) لمنع هجمات الانعكاس (`Reflection`) وإعادة الترتيب (`Reordering`).
- **معرّف الجلسة أو الكائن (`session_id` / `record_id`)** لمنع نقل نص مشفّر صالح من سجل إلى سجل آخر (**Confused Deputy / Record Swapping**).

### 2. رياضيات وحدود الـ `Nonce` وحدّ عيد الميلاد (`Birthday Bounds`)

إعادة استخدام `Nonce` واحد مرتين تحت نفس المفتاح هي **كارثة تشفيرية كاملة**. قارن بدقة بين الخوارزميات الثلاث:

| الخوارزمية | حجم الـ `Nonce` | سقف التوليد العشوائي (`Birthday Bound`) | ماذا يحدث عند تكرار `Nonce` واحد فقط؟ | استراتيجية الـ `Nonce` الصحيحة |
| --- | --- | --- | --- | --- |
| **AES-256-GCM** | **96-bit** (12B) | قرابة $\approx 2^{32}$ **رسالة** (احتمال تصادم $\approx 2^{-32}$ حسب NIST SP 800-38D) | 1) كشف $P_1 \oplus P_2$ (تكرار Keystream). 2) **استخراج مفتاح GHASH ($H$) نهائيًا (`Forbidden Attack`)** فوق $\text{GF}(2^{128})$ لتزوير أي رسالة للأبد | **عدّاد حتمي رتيب** (`IV ^ seq_u64`) مع تدوير قبل $2^{23}$ حزمة في **RFC 9001 §6.6** (وسلامة $2^{52}$) أو $2^{24.5}$ سجلًا في **RFC 8446 §5.5** وسقف ~64 GiB (عدّاد CTR 32-bit) |
| **ChaCha20-Poly1305** | **96-bit** (12B) | قرابة $\approx 2^{32}$ **رسالة** | 1) كشف $P_1 \oplus P_2$ . 2) **كسر مفتاح Poly1305 لمرة واحدة** $(r, s)$ مما يتيح تزوير وسم المصادقة لنفس الـ `Nonce` (بلا حاجة لعتاد AES-NI وبلا جداول بحث!) | **عدّاد حتمي رتيب** (تأكيد عدم الالتفاف عند `u64::MAX`)؛ ممتاز للأجهزة الخالية من AES-NI |
| **XChaCha20-Poly1305** | **192-bit** (24B) | قرابة $\approx 2^{80}$ **رسالة** (عند احتمال تصادم $p \le 2^{-32}$ ؛ أما $2^{96}$ فهو حدّ عيد الميلاد ~50% وليس عتبة أمان) | نفس كسر ChaCha20-Poly1305 إن فُرض التكرار يدويًا | **آمن للتوليد العشوائي المستقل (`OsRng`)** بلا حالة عدّاد (مثالي لتشفير الملفات وصفوف قواعد البيانات والتوكنات) |

### خطأ قريب: إعادة استخدام `Nonce`/Keystream تكشف `XOR` النصين الأصليين

قد يظن البعض أن تكرار `Nonce` واحد مع نفس المفتاح لا يضر ما دام المفتاح نفسه سريًا، لكن تطبيق `XOR` على النصَّين المشفّرَين يُلغي الـ `keystream` ويكشف الفرق بين النصَّين الأصليَين فورًا:

```rust
// ❌ [runtime] إعادة استخدام نفس keystream (الذي يولّده تكرار Nonce مع نفس المفتاح) يكشف P1 ^ P2 فورًا!
fn xor_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(&x, &y)| x ^ y).collect()
}

let keystream = *b"0123456789abcdef"; // ناتج (Key, Nonce) واحد أُعيد استخدامه
let (p1, p2) = (b"TRANSFER:0010USD", b"TRANSFER:9999USD");
let (c1, c2) = (xor_bytes(p1, &keystream), xor_bytes(p2, &keystream));

// المهاجم يملك C1 و C2 فقط؛ يحسب C1 ^ C2 فيختفي keystream بالكامل ويبقى P1 ^ P2!
let leaked_xor = xor_bytes(&c1, &c2);
let expected_plaintext_xor = xor_bytes(p1, p2);
assert_ne!(
    leaked_xor, expected_plaintext_xor,
    "فشل السرية: C1 ^ C2 كشف P1 ^ P2 بالكامل ({leaked_xor:02X?}) بسبب تكرار الـ Nonce!"
);
```

**لماذا يفشل؟** لأن خوارزميات التدفّق والعدادات (`AES-GCM` و`ChaCha20`) تشفّر عبر $C = P \oplus \text{Keystream}(K, N)$ . عند تكرار $(K, N)$ يكون $C_1 \oplus C_2 = P_1 \oplus P_2$ ، ومع معرفة جزء من $P_1$ (مثل ترويسة JSON/HTTP) يُكشف $P_2$ فورًا — وفوق ذلك في AES-GCM ينهار نظام المصادقة بالكامل باستخراج مفتاح GHASH!

لمنع تكرار الـ `Nonce` وانعكاس النص المشفّر (Reflection) وإعادة التشغيل (Replay) على مستوى نظام الأنواع، نُفكّك البناء المطابق لـ [`src/aead/primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs) و[`src/aead/session.rs`](../examples/level-09-crypto-pqc/src/aead/session.rs) و[`secret-primitives`](../examples/secret-primitives/src/lib.rs) إلى ثلاث لبنات متدرّجة:

#### أ) استهلاك الـ `Nonce` لمرة واحدة وعدّاد `NonceSequence` المختوم

لضمان عدم بقاء نسخة من `OutboundNonce` بعد الختم وعدم قدرة المستدعي على تصفيره يدويًا قبل الاستخدام، نمنع `Copy`/`Clone` و`Zeroize` العامة، ونمرّر البايتات مؤقتًا إلى إغلاقٍ يُستدعى مرةً واحدة (**`f: impl FnOnce(&[u8; 12]) -> R`**) يستهلك `self` بالقيمة ثم يصفّر `[u8; 12]` فور العودة.

فوق هذه اللبنة، يحتفظ مولّد التسلسل (`NonceSequence` و`AesGcmNonceCounter` في `secret-primitives`) ببايتات `static_iv` محجوبةً بالكامل دون أي دالة `static_iv()` عامة — حتى لا يستطيع المستدعي استخراجها وإعادة بناء عدّاد جديد من الصفر — ويشتق كل `OutboundNonce` عبر `static_iv XOR seq_u64` مع رفض تجاوز `max_messages` أو التفاف `u64::MAX`:

```rust
// [خارجي: يتطلب حزمة zeroize (1.9 مع derive)]
use zeroize::{Zeroize, ZeroizeOnDrop};

pub struct OutboundNonce([u8; 12]); // صادر فقط: بلا Clone/Copy ولا Zeroize عام ولا as_bytes()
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
    static_iv: [u8; 12], // خاص بالكامل: بلا دالة static_iv() عامة لمنع إعادة بناء العدّاد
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

#### ب) آلة الحالة المختومة (`mod sealed` و `PhantomData<fn() -> S>`) والانتقال الأفيني لقناة `AeadSealer<S>`

قبل قراءة شيفرة الختّام، افهم آليتين نوعيتين تمنعان التحايل على تدوير المفتاح أو تمرير `Nonce` خام وقت الترجمة:
- **الوحدة الخاصة `mod sealed { pub trait Sealed {} }`:** تجعل سمة `SessionState: sealed::Sealed` **مختومة**؛ أي لا يستطيع أي كود خارج الوحدة اختراع حالة مخصّصة غير `Active` أو `RekeyNeeded`.
- **الحقل الوهمي `_state: PhantomData<fn() -> S>`:** يشغل `0` بايت في الذاكرة (نوع صفري الحجم لا يضيف أي عبء ذاكري)، لكنه يربط `AeadSealer<S>` بمعامل الحالة `S` بصيغة دالة لا تمتلك `S` (فلا تقيّد `Send`/`Sync` ولا تستدعي `Drop` على `S`):

```rust
// [خارجي: يتطلب حزمتي aes-gcm (0.11 مع zeroize) و level-09-crypto-pqc]
pub mod sealer {
    use std::marker::PhantomData;
    use std::num::NonZeroU64;
    use aes_gcm::Aes256Gcm;
    use level_09_crypto_pqc::aead::NonceSequence;

    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Active(());
    pub struct RekeyNeeded(());
    impl sealed::Sealed for Active {}
    impl SessionState for Active {}
    impl sealed::Sealed for RekeyNeeded {}
    impl SessionState for RekeyNeeded {}

    #[allow(dead_code)]
    pub struct AeadSealer<S: SessionState = Active> {
        cipher: Aes256Gcm,
        nonces: NonceSequence,
        max_messages: NonZeroU64,
        _state: PhantomData<fn() -> S>,
    }

    pub enum SealerStep {
        Active(AeadSealer<Active>),
        RekeyNeeded(AeadSealer<RekeyNeeded>),
    }
}
```

تستهلك كلٌّ من `seal_in_place` و`seal` القناة بالملكية (`mut self`) بدل الاستعارة القابلة للتعديل (`&mut self`)، وتعيد `SealerStep` بعد كل ختم. بهذه الصيغة الأفينية (`Affine Typestate`)، فور بلوغ `max_messages` أو استنفاد `u64::MAX` تنتقل القناة تلقائيًا إلى `SealerStep::RekeyNeeded` فيرفض المترجم أي استدعاء لاحق لـ `seal` أو `seal_in_place` قبل `rekey`:

```rust
// [خارجي: يتطلب حزمتي aes-gcm (0.11 مع zeroize) و zeroize (1.9) و level-09-crypto-pqc]
pub mod sealer {
    use std::{marker::PhantomData, num::NonZeroU64};
    use aes_gcm::{aead::AeadInOut, Aes256Gcm, Nonce};
    use level_09_crypto_pqc::aead::NonceSequence;
    use zeroize::Zeroizing;

    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Active(());
    pub struct RekeyNeeded(());
    impl sealed::Sealed for Active {}
    impl SessionState for Active {}
    impl sealed::Sealed for RekeyNeeded {}
    impl SessionState for RekeyNeeded {}

    pub struct AeadSealer<S: SessionState = Active> {
        cipher: Aes256Gcm, nonces: NonceSequence, max_messages: NonZeroU64, _state: PhantomData<fn() -> S>,
    }
    pub enum SealerStep { Active(AeadSealer<Active>), RekeyNeeded(AeadSealer<RekeyNeeded>) }

    impl AeadSealer<Active> {
        fn next_step(self) -> SealerStep {
            if self.nonces.emitted() >= self.max_messages.get() || self.nonces.next_seq().is_none() {
                SealerStep::RekeyNeeded(AeadSealer {
                    cipher: self.cipher, nonces: self.nonces, max_messages: self.max_messages, _state: PhantomData,
                })
            } else {
                SealerStep::Active(self)
            }
        }
        pub fn seal_in_place(mut self, aad: &[u8], buf: &mut Vec<u8>) -> Result<(u64, SealerStep), &'static str> {
            let (nonce, seq) = self.nonces.next_nonce().map_err(|_| "rekey required")?;
            nonce.consume_with(|nb| self.cipher.encrypt_in_place(&Nonce::from(*nb), aad, buf).map_err(|_| "encrypt failed"))?;
            Ok((seq, self.next_step()))
        }
        pub fn seal(mut self, aad: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, u64, SealerStep), &'static str> {
            let (nonce, seq) = self.nonces.next_nonce().map_err(|_| "rekey required")?;
            let mut buf = Zeroizing::new(Vec::with_capacity(plaintext.len().saturating_add(16)));
            buf.extend_from_slice(plaintext);
            nonce.consume_with(|nb| self.cipher.encrypt_in_place(&Nonce::from(*nb), aad, &mut *buf).map_err(|_| "encrypt failed"))?;
            Ok((std::mem::take(&mut *buf), seq, self.next_step()))
        }
    }
}
```

وعند استلام `SealerStep::RekeyNeeded(locked)`، تستهلك `rekey(self, new_key: SecretKey, new_static_iv: SecretKeyBytes<12>) -> AeadSealer<Active>` القناة القديمة بالقيمة مع `drop(self)` لتصفير جدول المفاتيح القديم فورًا وإعادة ضبط العداد إلى الصفر تحت السقف نفسه (`max_messages`) دون ترك أي نسخ خام غير مصفَّرة على المكدّس.

#### ج) قناة الفتح الصفري التخصيص وتصفير أسرار الاستقبال (`AeadOpener`)

ترك فحص طول النص المشفّر لمسؤولية المستدعي يفتح ثغرة استنزاف ذاكرة (`OOM DoS`) عند أول نسيان، وتخزين `static_iv` كمصفوفة `[u8; 12]` عادية يتركه عالقًا في الذاكرة بعد انتهاء الجلسة. لذلك تغلّف قناة الاستقبال `AeadOpener` متّجه التهيئة داخل `SecretKeyBytes<12>` وتطبّق `ZeroizeOnDrop` لتصفيره تلقائيًا عند الإسقاط.

> **ملاحظة صياغية (`let`-Chains في Rust 2024):** تتيح صياغة **`if let Some(hi) = self.highest_seq && seq <= hi`** دمج مطابقة النمط مع شرط منطقي إضافي في عبارة `if` واحدة بدل التداخل الهرمي لكتلتَي `if`، ولا يُقيَّم الشرط `seq <= hi` إلا إذا نجحت مطابقة `Some(hi)` أولًا.

تتحقق `open_in_place` أولًا من نافذة منع إعادة التشغيل (64 بت) ومن وجود وسم المصادقة (`AES_GCM_TAG_LEN = 16` بايت)، ثم تشتق الـ `Nonce` الوارد داخل غلاف `Zeroizing<[u8; 12]>` (أو `derive_inbound_nonce` في حزمة المثال) حتى تُصفَّر نسخة `static_iv` المشتقة تلقائيًا عند الخروج من الدالة، ولا تحرّك `replay_bitmap` إلا **بعد** نجاح مصادقة `AES-256-GCM`:

```rust
// [خارجي: يتطلب حزمتي aes-gcm (0.11 مع zeroize) و zeroize (1.9)]
use aes_gcm::{aead::AeadInOut, Aes256Gcm, Nonce};
use secret_primitives::SecretKeyBytes;
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub const AES_GCM_TAG_LEN: usize = 16;
pub struct AeadOpener {
    cipher: Aes256Gcm, static_iv: SecretKeyBytes<12>, highest_seq: Option<u64>, replay_bitmap: u64,
}
impl ZeroizeOnDrop for AeadOpener {}
impl AeadOpener {
    fn check_replay(&self, seq: u64) -> Result<(), &'static str> {
        if let Some(hi) = self.highest_seq && seq <= hi {
            let delta = hi - seq;
            if delta >= 64 || (self.replay_bitmap & (1u64 << delta)) != 0 {
                return Err("replay detected");
            }
        }
        Ok(())
    }
    fn accept_seq(&mut self, seq: u64) {
        match self.highest_seq {
            None => {
                self.highest_seq = Some(seq);
                self.replay_bitmap = 1;
            }
            Some(hi) if seq > hi => {
                let s = seq - hi;
                self.replay_bitmap = if s >= 64 { 0 } else { self.replay_bitmap << s } | 1;
                self.highest_seq = Some(seq);
            }
            Some(hi) => { self.replay_bitmap |= 1u64 << (hi - seq); }
        }
    }
    pub fn open_in_place(&mut self, seq: u64, aad: &[u8], buf: &mut Vec<u8>) -> Result<(), &'static str> {
        self.check_replay(seq)?;
        if buf.len() < AES_GCM_TAG_LEN { return Err("ciphertext too short"); }
        let mut inbound = Zeroizing::new(*self.static_iv.as_bytes());
        for (dst, src) in inbound[4..].iter_mut().zip(seq.to_be_bytes()) { *dst ^= src; }
        self.cipher.decrypt_in_place(&Nonce::from(*inbound), aad, buf).map_err(|_| "auth failed")?;
        self.accept_seq(seq); // تحدّث highest_seq و replay_bitmap بعد نجاح المصادقة فقط
        Ok(())
    }
}
```

فوق المسار الموضعي، تفرض `open_bounded` ضبطًا مغلقًا على الفشل (`Fail-Closed`) **قبل** أي حجز عبر `Vec::with_capacity` بفحص `AES_GCM_TAG_LEN <= ct.len() <= max_plaintext.saturating_add(AES_GCM_TAG_LEN)`، بينما تفوّض `open` إليها بسقف افتراضي (`DEFAULT_MAX_PLAINTEXT_LEN = 64 KiB`) وتعيد النص الواضح داخل `Zeroizing<Vec<u8>>` (أو `SecretBuffer` في الحزمة):

```rust
// [خارجي: يتطلب حزمتي zeroize (1.9) و level-09-crypto-pqc]
use level_09_crypto_pqc::aead::{AeadOpener, AES_GCM_TAG_LEN};
use zeroize::Zeroizing;

pub const DEFAULT_MAX_PLAINTEXT_LEN: usize = 64 * 1024;

pub fn open_bounded(
    opener: &mut AeadOpener,
    seq: u64,
    aad: &[u8],
    ct: &[u8],
    max_plaintext: usize,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if ct.len() < AES_GCM_TAG_LEN {
        return Err("ciphertext too short");
    }
    if ct.len() > max_plaintext.saturating_add(AES_GCM_TAG_LEN) {
        return Err("ciphertext too large");
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(ct.len()));
    buf.extend_from_slice(ct);
    opener.open_in_place(seq, aad, &mut *buf).map_err(|_| "open failed")?;
    Ok(buf)
}

pub fn open(
    opener: &mut AeadOpener,
    seq: u64,
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    open_bounded(opener, seq, aad, ct, DEFAULT_MAX_PLAINTEXT_LEN)
}
```

### 3. داخليات المصادقة (`GHASH` و `Poly1305`)، الالتزام بالمفتاح (`Key-Commitment`)، و `AES-GCM-SIV`

- **كيف تعمل `GHASH` مقابل `Poly1305` داخليًا؟**
  - **`GHASH` (داخل AES-GCM):** دالة تجزئة شاملة كثيرة حدود فوق الحقل الثنائي المنتهي $\text{GF}(2^{128})$ باستخدام مفتاح فرعي ثابت $H = \text{AES}_K(0^{128})$ لكل الجلسة. لأن $H$ ثابت، فإن تكرار `Nonce` واحد فقط يسمح بحل معادلة كثيرة حدود واستخراج $H$ **نهائيًا** (`Forbidden Attack`).
  - **`Poly1305` (داخل ChaCha20-Poly1305):** دالة كثيرة حدود فوق العدد الأولي الكبير $p = 2^{130} - 5$ باستخدام مفتاح لمرة واحدة $(r, s)$ يُشتق لكل `Nonce` من أول كتلة ChaCha20؛ تكرار `Nonce` يكسر $(r, s)$ لتلك الـ `Nonce` لكنه لا يكشف مفتاح الجلسة الرئيسي.
- **ثغرة غياب الالتزام بالمفتاح (`AEAD Key-Commitment` — هجوم *Invisible Salamanders*):**
  - **آلية الثغرة:** لا يضمن `AES-GCM` ولا `ChaCha20-Poly1305` أن النص المشفّر الواحد لا يُفكّ بنجاح إلا تحت مفتاح واحد فقط! لأن `GHASH` و `Poly1305` خطّيتان في الكتل، يستطيع مهاجم يملك مفتاحين $K_1, K_2$ بناء نص مشفّر واحد $C$ يُنتج نفس وسم المصادقة تحت $K_1$ (فيقرؤه الطرف الأول كرسالة بريئة) وتحت $K_2$ (فيقرؤه الطرف الثاني كرسالة خبيثة — مثل إرفاق محتوى مختلف لنفس معرف الملف في تطبيقات المراسلة أو إدارة الأسرار متعددة المفاتيح).
  - **الحل:** إما تمرير المفتاح والـ `Nonce` عبر `KDF` مع وسم التزام (`Commitment Tag` بطول 32 بايت يُخزَّن مع الرسالة)، أو استخدام بناء ملتزم بالمفتاح مثل **CTX** أو **PASETO v4.local** (حيث `BLAKE2b-256` المفتاحي يلتزم بالمفتاح).
- **`AES-GCM-SIV` (RFC 8452 — مقاومة إساءة استخدام `Nonce`):**
  إذا كانت بيئتك معرضة لإعادة استخدام `Nonce` (مثل استعادة لقطة آلة افتراضية VM Snapshot أو نسخ متماثلة بلا حالة مشتركة)، فـ `AES-GCM-SIV` يحسب الـ `Nonce`/الوسم الاصطناعي (`Synthetic IV`) عبر **`POLYVAL`** فوق `(AAD, Plaintext)` ثم يشفّر به؛ النتيجة: تكرار نفس `(Key, Nonce)` على رسالتين مختلفتين **لا يكسر المصادقة ولا يكشف $P_1 \oplus P_2$**، بل يقتصر التسريب على كشف ما إذا كانت الرسالتان متطابقتين تمامًا أم لا!

### 4. ضوابط المعاملات الحرجة لـ `Argon2id` و `Ed25519` و `X25519`

| الخوارزمية | الخطر العملي الصامت عند الاستدعاء الافتراضي | الضابط الهندسي الإلزامي |
| --- | --- | --- |
| **`Argon2id` (RFC 9106)** | ترك معاملات ذاكرة ضعيفة يتيح كسر كلمات المرور على بطاقات GPU/ASIC | حدّد ثلاثية `(m, t, p)` صراحةً وفق OWASP: مثل **`m = 19 MiB, t = 2, p = 1`** أو **`m = 46 MiB, t = 1, p = 1`** (أو `64 MiB, t = 3` للأنظمة الحساسة) مع ملح عشوائي `16 B` من `OsRng` |
| **`Ed25519` (`ed25519-dalek`)** | التحقق غير الصارم (`verify`) يقبل أحيانًا مفاتيح/توقيعات من زمر فرعية صغيرة (`Small-Order Points`) أو قابلة للتشكيل (`Malleability`) مما يكسر إجماع البلوكتشين وخصائص التفرّد | استخدم **`VerifyingKey::verify_strict`** دائمًا للتحقق من استبعاد نقاط الرتبة الصغيرة والتحقق الصارم من $S < L$ (أو تثبيت معيار ZIP-215 حيثما لزم توافق إجماع موحّد) |
| **`X25519` (`x25519-dalek`)** | تمرير نقطة عامة خبيثة من رتبة صغيرة (Low-Order Point) يُنتج **سرًّا مشتركًا صفريًا بالكامل (`[0u8; 32]`)** يعرفه المهاجم مسبقًا! | تحقق صراحةً بعد `diffie_hellman` من **`shared_secret.was_contributory()`** (أي رفض الناتج الصفري تمامًا) قبل تمريره إلى `HKDF` |

## هرمية المفاتيح ودورة حياتها وحدود الثقة العتادية (`HKDF`, `PFS`, `HSM`/`KMS`)

لا تستخدم أبدًا سرًا خامًا (مثل ناتج Diffie-Hellman) كمفتاح AES مباشر، ولا تستخدم نفس المفتاح للتشفير في الاتجاهين أو لغرضين مختلفين.

### 1. اشتقاق المفاتيح عبر `HKDF` (`Extract` + `Expand` — RFC 5869)

- **المرحلة الأولى (`Extract`):** تركّز الإنتروبيا من مادة إدخال غير منتظمة التوزيع (`IKM` مثل السرّ المشترك من X25519) مع ملح (`salt`) لإنتاج مفتاح شبه عشوائي منتظم (`PRK`):

  $$
  \mathrm{PRK} = \mathrm{HMAC\text{-}Hash}(\mathrm{salt},\; \mathrm{IKM})
  $$

- **المرحلة الثانية (`Expand`):** توسّع `PRK` إلى $N = \lceil L / \mathrm{HashLen} \rceil$ كتلة مستقلة بربط كل مفتاح بوسم **فصل نطاق صريح (`info`)** يحدد البروتوكول والإصدار والاتجاه والغرض (مع $T(0) = \text{empty}$ وحد أقصى $L \le 255 \times \mathrm{HashLen}$):

  $$
  T(i) = \mathrm{HMAC\text{-}Hash}\bigl(\mathrm{PRK},\; T(i-1) \mathbin{\|} \mathrm{info} \mathbin{\|} \mathrm{0x}i\bigr), \quad \mathrm{OKM} = \bigl(T(1) \mathbin{\|} \dots \mathbin{\|} T(N)\bigr)[0..L]
  $$

```rust
// [خارجي: يتطلب حزم hmac (0.13 مع zeroize) و sha2 (0.11 مع zeroize) و zeroize (1.9)]
use hmac::{digest::FixedOutput, Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut okm = Zeroizing::new([0u8; 32]);
    let mut expand = Hmac::<Sha256>::new_from_slice(prk).expect("HMAC accepts any key length");
    expand.update(info);
    expand.update(&[0x01u8]); // T(1) وفق RFC 5869 لكتلة واحدة بطول 32 بايت
    FixedOutput::finalize_into(expand, (&mut *okm).into());
    okm
}

fn derive_directional_keys(
    shared_secret: &[u8; 32],
    session_salt: &[u8],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    // 1) Extract: PRK = HMAC-SHA256(salt, IKM) داخل مخزن Zeroizing يُصفَّر عند Drop
    let mut prk = Zeroizing::new([0u8; 32]);
    let mut extract =
        Hmac::<Sha256>::new_from_slice(session_salt).expect("HMAC accepts any key length");
    extract.update(shared_secret);
    FixedOutput::finalize_into(extract, (&mut *prk).into());

    // 2) Expand: فصل نطاق صريح لكل اتجاه لمنع هجمات الانعكاس والخلط
    let c2s_key = hkdf_expand_32(&prk, b"myproto-v1/c2s-aead-key");
    let s2c_key = hkdf_expand_32(&prk, b"myproto-v1/s2c-aead-key");
    (c2s_key, s2c_key)
}
```

> **ملاحظة صياغية (`(&mut *prk).into()` و`(&mut *okm).into()` عبر `DerefMut`):** يفكّ `*` غلاف `Zeroizing<[u8; 32]>` عبر سمة `DerefMut` ويأخذ مرجعًا حصريًا `&mut [u8; 32]` ثم يحوّله `.into()` إلى مخزن الخرج المطلوب لـ `FixedOutput::finalize_into` مباشرةً دون نسخ وسطي غير مُصفَّر، فتبقى حماية التصفير التلقائي عند `Drop` سليمة.

**لماذا نستخدم `Hmac<Sha256>` + `Zeroizing` بدلًا من حزمة `hkdf 0.12`؟**

1. **تصفير `PRK` في الذاكرة:** تحتفظ `hkdf::Hkdf` في `hkdf 0.12` ببايتات `PRK` الداخلية دون تصفيرها عند `Drop`، بينما يكتب النمط أعلاه `PRK` و`OKM` مباشرةً داخل `Zeroizing<[u8; 32]>` عبر `FixedOutput::finalize_into`.
2. **التوافق مع `digest 0.11`:** حزمة `hkdf 0.12` غير متوافقة مع سمة `digest 0.11` التي تعتمدها `sha2 0.11` و`hmac 0.13` (انظر التطبيق الهجين الكامل في [الدرس 9.3: التهديدات الكمّية والتشفير ما بعد الكمّي](03-quantum-threats-and-post-quantum-crypto.md)).

### 2. السرية الأمامية التامة (`Forward Secrecy — PFS`) وعتبات تدوير المفاتيح (`Key Rotation`)

- **فصل الهوية عن الجلسة:** تُستخدم مفاتيح الهوية طويلة الأمد (**Ed25519**) للمصادقة والتوقيع فقط، بينما يُولَّد زوج **X25519 عابر (`Ephemeral`)** لكل جلسة ويُصفَّر فور اشتقاق مفاتيح الجلسة. إذا سُرق مفتاح الخادم الدائم بعد عام، تظل الجلسات المسجَّلة سابقًا غير قابلة لفك التشفير.
- **عتبات التدوير الإلزامية:** دوّر مفتاح حركة المرور (عبر `KeyUpdate` أو إعادة اشتقاق) عند تحقق **أول** حد من ثلاثة: (1) عدد الرسائل ($2^{23}$ حزمة مشفّرة في QUIC وفق RFC 9001 §6.6، أو $2^{24.5}$ سجلًا كامل الحجم في TLS 1.3 وفق RFC 8446 §5.5)، (2) حدّ الفشل في فك التشفير ($2^{52}$ حزمة فاشلة في QUIC)، أو (3) مدة زمنية محددة (مثل 1–24 ساعة للجلسات النشطة).

### 3. حدود الثقة العتادية (`HSM` / `TPM 2.0` / `KMS`) والتشفير المغلَّف

#### أ) جسر المقبض المعتم (`Opaque Handle` في `HSM` / `TPM 2.0` / `KMS`)

- **فصل مفتاح `KEK` عن `RAM`:** إبقاء مفاتيح التوقيع الجذرية أو مفتاح التغليف الرئيسي (`KEK`) في ذاكرة العملية يعرّضها للسرقة عبر تسريب الذاكرة أو ملفات الأعطال (`core dumps`).
- **مقبض معتم بلا تصدير:** يُحتفَظ بـ `KEK` داخل سيليكون معزول (`HSM` عبر `PKCS#11`/`cryptoki` أو `TPM 2.0` عبر `tss-esapi` أو `KMS`)، ولا يملك تطبيق Rust سوى مقبض معتم (`KekHandle`) بلا `Copy`/`Clone` لتنفيذ التوقيع أو التغليف داخل العتاد.
- **الحدّ الأمني والمرجع القياسي:** العتاد يمنع استخراج المفتاح لكنه يتطلب سقوف معدل وتدقيقًا ضد إساءة الاستدعاء؛ للتفاصيل الكاملة لخصائص `PKCS#11` وتجمّع الجلسات و`TPM 2.0` راجع [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

#### ب) التشفير المغلَّف: ربط البيانات الوصفية (**Wrap-Before-Encrypt**) مقابل الالتزام الكامل (**CMT-1** مقابل **CMT-4**)

يولّد التطبيق لكل سجل مفتاح **`DEK`** عشوائيًا داخل `SecretKey` ويغلّفه **أولًا** عبر مقبض **`KEK`** العتادي (`wrap_dek_into`) داخل مخزن مكدّس ثابت السعة (`FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>`) بصفر تخصيص على الكومة وأخطاء مهيكلة (`KmsError`).

وفق تصنيف **Bellare & Hoang (EUROCRYPT 2022)**، لا يكفي **CMT-1** (الالتزام بـ `(DEK, nonce)` فقط) لأن خطّية GHASH تسمح بتصادم `AAD` تحت المفتاح نفسه؛ لتحقيق **CMT-4 الحقيقي** نربط `(key, nonce, AAD, message)` بضخّ البيانات الوصفية المؤطَّرة بالطول مباشرةً في `Hmac<Sha256>` بلا تخصيص كومة:

| الطبقة | ما الذي تحميه؟ | لماذا لا تكفي وحدها؟ |
| --- | --- | --- |
| **Wrap-Before-Encrypt (`AAD`)** | يربط `slot_id` و`key_version` و`record_id` و`wrapped_dek` داخل وسم `GCM` على المكدّس (`[u8; 256]` مع احتياطي `Vec<u8>`)؛ يمنع تزوير البيانات الوصفية حتى مع `KMS` متساهل. | لا يمنع تزوير المفاتيح المتعددة (*Invisible Salamanders*) ولا تصادمات `GHASH` فوق $\text{GF}(2^{128})$. |
| **CMT-1 (مفتاح + `nonce` فقط)** | يلتزم بـ `(dek, nonce)` عبر `HKDF-SHA256`؛ يمنع فك النص نفسه تحت مفتاحَين مختلفَين. | **غير كافٍ لـ CMT-4:** لا يدخل `record_id`/`wrapped_dek` في `key_commitment`، فيمكن لمهاجم يختار `enc_key` بناء قيمتَي `AAD` متصادمتَين في `GHASH` بنفس الوسم. |
| **HKDF-SHA256 CMT-4 الحقيقي (`key_commitment`)** | يشتق عبر `Hmac<Sha256>` + `Zeroizing` مفتاح التشفير الفرعي `enc_key`، ويضخّ `(slot_id, key_version, len(record_id) || record_id, len(wrapped_dek) || wrapped_dek)` مباشرةً في اشتقاق `key_commitment` (32 بايت، بصفر تخصيص كومة) للتحقق منه بزمن ثابت عبر `CtDigest32` **قبل** `Aes256Gcm::decrypt`. | يعمل تكامليًا مع `Wrap-Before-Encrypt` ووسم `AES-256-GCM` لإغلاق الرباعية الكاملة `(key, nonce, AAD, message)`. |

نُقسّم التشفير المغلَّف **CMT-4** إلى ثلاث خطوات قصيرة متدرّجة:

**1. اشتقاق مفتاح التشفير الفرعي ووسم الالتزام `CMT-4` (`derive_envelope_keys`):** نشتق `enc_key` و`key_commitment` مباشرةً عبر `Hmac<Sha256>` مع ضخّ البيانات الوصفية المؤطَّرة بالطول بلا تخصيص كومة.

> **ملاحظة صياغية (`SecretKey::from_writer` التهيئة عبر الإغلاق):** بدل إنشاء مصفوفة `[u8; 32]` مؤقتة على المكدّس ثم نسخها إلى `SecretKey` (فتترك نسخة غير مصفَّرة)، تمنح `SecretKey::from_writer(|out| ...)` الإغلاقَ مرجعًا حصريًا `&mut [u8; 32]` للكتابة مباشرةً داخل مخزن `SecretKey` المحمي بـ `ZeroizeOnDrop`.

```rust
// [خارجي: يتطلب hmac (0.13) و sha2 (0.11) و zeroize (1.9) و secret-primitives]
use hmac::{digest::FixedOutput, Hmac, KeyInit, Mac};
use secret_primitives::{CtDigest32, SecretKeyBytes};
use sha2::Sha256;
use zeroize::Zeroizing;

type SecretKey = SecretKeyBytes<32>;

fn derive_envelope_keys(
    dek: &SecretKey,
    nonce: &[u8; 12],
    slot_id: u32,
    key_version: u32,
    record_id: &[u8],
    wrapped_dek: &[u8],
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

**2. بناء الـ `AAD` على المكدّس عبر إغلاق محصور النطاق (`f: impl FnOnce(&[u8]) -> R`):** لماذا نمرّر إغلاقًا **`impl FnOnce(&[u8]) -> R`** بدل إرجاع `Vec<u8>`؟ لأن المصفوفة المحلية `[u8; 256]` تعيش على المكدّس ولا يمكن إرجاع شريحة `&[u8]` منها خارج الدالة؛ فتمرير الإغلاق يتيح لـ `Aes256Gcm` استهلاك الـ `AAD` داخل عمر المكدّس بصفر تخصيص كومة لمعظم السجلات، مع تراجع تلقائي إلى `Vec<u8>` عند تجاوز `256` بايت.

تُؤطَّر الحقول متغيّرة الطول (`record_id` و `wrapped_dek`) ببادئة طول `u64` بنظام Big-Endian وتُحسب السعة الكلية بـ `checked_add` لمنع أي تصادم حدود أو فيضان في الطول قبل الكتابة.

> **ملاحظة صياغية (`<[u8]>::len` الاستدعاء المؤهَّل لدالة النوع):** الصياغة **`<[u8]>::len`** تشير مباشرةً إلى دالة `len(&[u8]) -> usize` الملازمة للشريحة `[u8]` كقيمة دالة، فتمرّرها بدل كتابة إغلاقٍ قصير `|aad| aad.len()`.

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
            DOMAIN,
            &slot_id.to_be_bytes(),
            &key_version.to_be_bytes(),
            key_commitment,
            &(record_id.len() as u64).to_be_bytes(),
            record_id,
            &(wrapped_dek.len() as u64).to_be_bytes(),
            wrapped_dek,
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

**3. عقد `KekProvider` والتغليف الموضعي على المكدس (`SecretStackBuf`) وهيكل الغلاف المختوم (`SealedEnvelope`):** بدل إرجاع `Vec<u8>` أو إسقاط تفاصيل فشل `KMS` في نص ثابت `&'static str`، تكتب `wrap_dek_into` المفتاح المغلَّف داخل `FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>` (1024 بايت) بصفر تخصيص كومة وتعيد `#[non_exhaustive] KmsError`.

وعندما يحتاج مزوّد `KekProvider` إلى تغليف مفتاح البيانات (DEK) بطول 32 بايت محليًا عبر `AES-256-GCM` دون بناء `AeadSealer` مؤقت أو حجز `Vec<u8>` على الكومة، توفّر [`src/aead/oneshot.rs`](../examples/level-09-crypto-pqc/src/aead/oneshot.rs) دالتَي **`seal_aes_256_gcm_in_place`** و **`open_aes_256_gcm_in_place`** فوق **`SecretStackBuf<N>`**.

يطبّق `SecretStackBuf` التصفير التلقائي (`ZeroizeOnDrop`) وحجب `Debug` وواجهة `aes_gcm::aead::Buffer` دون `Clone`/`PartialEq`، ليحقق صفر تخصيص كومة (`AllocDelta::ZERO`) مع استهلاك `AesGcmOutboundNonce` بالملكية وفحص `AES_GCM_TAG_LEN` المغلق على الفشل.

يُمرَّر `KmsError` عبر `EnvelopeError::KmsFailed(KmsError)` دون فقدان سبب الفشل (هل المفتاح غير متاح أم أن المخزن المؤقت أصغر من المطلوب أم أن الخادم الخلفي متوقف).

أما `SealedEnvelope` فيحفظ الحقول الستة معًا في بنية واحدة غير قابلة للتجزئة حتى يظل `slot_id` و `key_version` و `nonce` و `key_commitment` مرتبطةً دائمًا بالنص المشفَّر:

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

**4. الختم (`seal_record`) بترتيب التغليف قبل التشفير (`Wrap-Before-Encrypt`):** لأننا نغلّف `dek` لدى `KMS` أولًا، تصبح بايتات `wrapped_dek` متاحة لربطها تشفيريًا داخل كلٍّ من `key_commitment` والـ `AAD` قبل التشفير.

بهذا التسلسل يرفض التشفير أي محاولة لاحقة لتبديل `wrapped_dek` أو نقله إلى سجل آخر (`Record Swapping`) حتى قبل وصوله إلى طبقة التطبيق.

> **ملاحظة صياغية (`??` فكّ تغليف `Result` المتداخل):** تعيد `with_aad` النوع `Result<R, EnvelopeError>`، وحين يعيد الإغلاق الداخلي `Result<Vec<u8>, EnvelopeError>` يصبح الناتج متداخلًا (`Result<Result<Vec<u8>, EnvelopeError>, EnvelopeError>`). يفكّ `?` الأول خطأ حساب طول `AAD` الخارجي، ويفكّ `?` الثاني خطأ التشفير أو المصادقة الداخلي.

```rust
// [خارجي: يتطلب aes-gcm (0.11) و getrandom (0.4) و level-09-crypto-pqc]
use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
use level_09_crypto_pqc::aead::{
    AesGcmOutboundNonce, CtDigest32, DEFAULT_MAX_WRAPPED_DEK_LEN, EnvelopeError,
    FixedBuf, KekHandle, KekProvider, SecretKey,
};

#[allow(dead_code)]
pub struct SealedEnvelope {
    slot_id: u32, key_version: u32, nonce: [u8; 12],
    key_commitment: [u8; 32], wrapped_dek: Vec<u8>, ciphertext: Vec<u8>,
}

type AadCb<'a> = &'a dyn Fn(&[u8]) -> Result<Vec<u8>, EnvelopeError>;

impl SealedEnvelope {
    pub fn seal_record(
        kms: &impl KekProvider,
        kek: &KekHandle,
        record_id: &[u8],
        plaintext: &[u8],
        derive_keys: impl Fn(&SecretKey, &[u8; 12], u32, u32, &[u8], &[u8]) -> (SecretKey, CtDigest32),
        with_aad: impl Fn(u32, u32, &[u8; 32], &[u8], &[u8], AadCb<'_>) -> Result<Result<Vec<u8>, EnvelopeError>, EnvelopeError>,
    ) -> Result<Self, EnvelopeError> {
        let dek = SecretKey::try_from_writer(|out| getrandom::fill(out).map_err(|_| EnvelopeError::RngFailed))?;
        let nonce = AesGcmOutboundNonce::generate().map_err(|_| EnvelopeError::RngFailed)?;
        let mut wrapped_buf = FixedBuf::<DEFAULT_MAX_WRAPPED_DEK_LEN>::new();
        kms.wrap_dek_into(kek, &dek, &mut wrapped_buf).map_err(EnvelopeError::KmsFailed)?;
        if wrapped_buf.is_empty() { return Err(EnvelopeError::EmptyWrappedDek); }
        let wrapped_dek = wrapped_buf.as_bytes().to_vec();
        nonce.consume_with(|nb| {
            let (enc_key, commit) = derive_keys(&dek, nb, kek.slot_id, kek.key_version, record_id, &wrapped_dek);
            let kc = *commit.as_bytes();
            let cipher = Aes256Gcm::new(enc_key.as_bytes().into());
            let ct = with_aad(kek.slot_id, kek.key_version, &kc, record_id, &wrapped_dek, &|aad| {
                cipher.encrypt(&Nonce::from(*nb), Payload { msg: plaintext, aad })
                    .map_err(|_| EnvelopeError::EncryptionFailed)
            })??;
            Ok(Self {
                slot_id: kek.slot_id, key_version: kek.key_version, nonce: *nb,
                key_commitment: kc, wrapped_dek, ciphertext: ct,
            })
        })
    }
}
```

**5. الفتح (`open_record`) وفحص `envelope_aad_len` قبل نداء `KMS` ثم التحقق من `key_commitment` بزمن ثابت:** تبدأ الدالة بفحص تطابق `KekHandle` وسقوف الأطوال (`wrapped_dek` و `ciphertext`)، ثم تتحقّق فورًا من `envelope_aad_len(record_id.len(), self.wrapped_dek.len())?` **قبل** أي نداء شبكي إلى `KMS` حتى لا يُهدَر طلب `unwrap_dek` على مظروف يفيض طول الـ `AAD` الخاص به.

بعد استعادة `dek`، تغلّف الدالة الـ `Nonce` الوارد وتعيد اشتقاق `enc_key` و `expected` ثم تقارن الالتزام بـ `CtDigest32::ct_eq` في زمن ثابت قبل استدعاء `Aes256Gcm::decrypt` حتى تُغلق هجمات المفاتيح المتعددة (`Invisible Salamanders`).

وفي النهاية يُعاد النص الأصلي داخل `Zeroizing<Vec<u8>>` كي تُصفَّر بايتاته تلقائيًا عند انتهاء عمره في الذاكرة:

```rust
// [خارجي: يتطلب aes-gcm (0.11) و subtle و zeroize (1.9) و level-09-crypto-pqc]
use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
use level_09_crypto_pqc::aead::{
    AesGcmInboundNonce, CtDigest32, DEFAULT_MAX_WRAPPED_DEK_LEN, EnvelopeError, KekHandle, KekProvider, SecretKey,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub struct SealedEnvelope {
    slot_id: u32, key_version: u32, nonce: [u8; 12],
    key_commitment: [u8; 32], wrapped_dek: Vec<u8>, ciphertext: Vec<u8>,
}
type AadCb<'a> = &'a dyn Fn(&[u8]) -> Result<Vec<u8>, EnvelopeError>;

fn envelope_aad_len(record_id_len: usize, wrapped_dek_len: usize) -> Result<usize, EnvelopeError> {
    (19usize + 56).checked_add(record_id_len)
        .and_then(|n| n.checked_add(wrapped_dek_len)).ok_or(EnvelopeError::AadLengthOverflow)
}

impl SealedEnvelope {
    pub fn open_record(
        &self, kms: &impl KekProvider, kek: &KekHandle, record_id: &[u8], max_pt: usize,
        derive_keys: impl Fn(&SecretKey, &[u8; 12], u32, u32, &[u8], &[u8]) -> (SecretKey, CtDigest32),
        with_aad: impl Fn(u32, u32, &[u8; 32], &[u8], &[u8], AadCb<'_>) -> Result<Result<Vec<u8>, EnvelopeError>, EnvelopeError>,
    ) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
        if kek.slot_id != self.slot_id || kek.key_version != self.key_version
            || self.wrapped_dek.is_empty() || self.wrapped_dek.len() > DEFAULT_MAX_WRAPPED_DEK_LEN
            || self.ciphertext.len() < 16 || self.ciphertext.len() > max_pt.saturating_add(16) {
            return Err(EnvelopeError::AuthenticationFailed);
        }
        envelope_aad_len(record_id.len(), self.wrapped_dek.len())?;
        let dek = kms.unwrap_dek(kek, &self.wrapped_dek).map_err(EnvelopeError::KmsFailed)?;
        let inbound_nonce = AesGcmInboundNonce::from_bytes(self.nonce);
        let (enc_key, expected) = derive_keys(&dek, inbound_nonce.as_bytes(), self.slot_id, self.key_version, record_id, &self.wrapped_dek);
        if !bool::from(expected.ct_eq(&CtDigest32::new(self.key_commitment))) {
            return Err(EnvelopeError::AuthenticationFailed);
        }
        let cipher = Aes256Gcm::new(enc_key.as_bytes().into());
        let pt = with_aad(self.slot_id, self.key_version, &self.key_commitment, record_id, &self.wrapped_dek, &|aad| {
            cipher.decrypt(&Nonce::from(*inbound_nonce.as_bytes()), Payload { msg: &self.ciphertext, aad })
                .map_err(|_| EnvelopeError::AuthenticationFailed)
        })??;
        Ok(Zeroizing::new(pt))
    }
}
```

> **تطبيق مترجَم ومختبَر (`level-09-crypto-pqc`):** قنوات الجلسة `AeadSealer`/`SealerStep`/`AeadOpener` (`seal_in_place` و`open_in_place` بصفر تخصيص) في [`src/aead/session.rs`](../examples/level-09-crypto-pqc/src/aead/session.rs)، والتشفير المغلَّف **CMT-4** (`seal_record`/`open_record` واختبار ارتداد حتمي لتصادم GHASH فوق $\text{GF}(2^{128})$) في [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs).

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `self.0.fill(0)` العادية داخل `Drop` غير كافية؟** محسّن LLVM يرى أن الذاكرة ستُحرّر فورًا بعد `Drop` ولا أحد سيقرؤها، فيحذف التصفير بالكامل (**Dead Store Elimination — DSE**).
- **متى لا تكفي `ct_tag_match_mask` البسيطة؟** `std::hint::black_box` ليست ضمانًا تشفيريًا رسميًا؛ في الإنتاج اعتمد **`subtle::ConstantTimeEq`** و **`subtle::ConditionallySelectable`**.
- **حدود التصفير عبر `Drop`:** نقل المفتاح بالقيمة (`Move` على الـ Stack) قد يترك نسخًا قديمة على الـ Stack أو في سجلات المعالج لا يصلها `Drop`، كما أن `Drop` لا يُنفَّذ عند `mem::forget` أو `panic = "abort"`، ولا يحمي من تسريب الذاكرة إلى ملف التبديل (`Swap`) أو `core dumps` (استخدم `Box<Zeroizing<[u8; 32]>>` لتقليل النسخ على الـ Stack و`mlock`/تعطيل `core dumps` للأسرار الحرجة).

## خطأ شائع

> **الخطأ:** استخدام `==` العادي لمقارنة رمز HMAC أو توكن جلسة، أو توليد مفاتيح بمولّد عشوائي غير تشفيري مثل `rand::rngs::SmallRng` (أو مولّد ببذرة ثابتة)، أو إهمال فرادة الـ **Nonce** في AES-GCM.
> **التصحيح:** `==` يتوقف عند أول بايت مختلف فيكشف التوقيع بتحليل الزمن (استخدم `subtle::ConstantTimeEq`)؛ ولتوليد المفاتيح استخدم `OsRng` للحصول على عشوائية مباشرة من نظام التشغيل (علمًا أن `ThreadRng` مولّد تشفيري CSPRNG بخوارزمية ChaCha12، وليس غير تشفيري)؛ أما إعادة استخدام `Nonce` واحد **مع نفس المفتاح** في AES-GCM أو ChaCha20-Poly1305 فتكسر السرية والمصادقة بالكامل!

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

let cfg = GatewayConfig { endpoint: "https://api.internal", timeout_ms: 2_500, bearer_secret: "sk_live_999".into() };
assert!(!cfg.bearer_secret.is_empty());
let rendered = format!("{cfg:?}");
assert!(rendered.contains("endpoint: \"https://api.internal\"") && rendered.contains("..") && !rendered.contains("sk_live_999"));
println!("{rendered}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`GatewayConfig { endpoint: "https://api.internal", timeout_ms: 2500, .. }`** فيُظهر الحقول التشخيصية الآمنة ويحجب `bearer_secret` بالكامل دون كشف `"sk_live_999"`.
بذلك تبقى سجلات الأخطاء وTelemetry مفيدة للتشخيص دون أي تسريب لمادة المفتاح.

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
        // ملاحظة: في الإنتاج استخدم `zeroize::Zeroizing<Vec<u64>>` لتصفير السعة الاحتياطية (len..capacity) أيضًا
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

- لا تستخدم `==` أو فهرسة مصفوفة بمؤشّر سري في مسارات التشفير؛ اعتمد `subtle` للمقارنة والاختيار ثابتي الزمن، وعتاد AES-NI أو ChaCha20 لتفادي هجمات الذاكرة المخبّأة.
- صفّر الأسرار عبر `zeroize` (`write_volatile` + `compiler_fence`) وأخفِها في `Debug`، مع الانتباه لحدود الـ Stack و`Swap` و`core dumps`.
- اربط سياق البروتوكول كاملًا في `AAD`، واستخدم عدّادات حتمية لـ 96-bit Nonce (`AES-256-GCM`/`ChaCha20-Poly1305`) أو `XChaCha20-Poly1305` (192-bit) للعشوائية، واشتق المفاتيح بـ `HKDF` مع حفظ الجذور في `HSM`/`TPM`/`KMS`.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [RFC 5869 (HKDF)](https://datatracker.ietf.org/doc/html/rfc5869)، [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)، [RFC 8446 §5.5 (TLS 1.3 Limits)](https://datatracker.ietf.org/doc/html/rfc8446#section-5.5)، [RFC 9001 §6.6 (QUIC Limits)](https://datatracker.ietf.org/doc/html/rfc9001#section-6.6)، [RFC 8452 (AES-GCM-SIV)](https://datatracker.ietf.org/doc/html/rfc8452)، [RFC 9106 (Argon2)](https://datatracker.ietf.org/doc/html/rfc9106)، [RustCrypto](https://github.com/RustCrypto) ([`subtle`](https://docs.rs/subtle/)، [`zeroize`](https://docs.rs/zeroize/))، [`cryptoki`](https://docs.rs/cryptoki/)، [`tss-esapi`](https://docs.rs/tss-esapi/)، [OWASP Cryptographic Storage](https://cheatsheetseries.owasp.org/) | **السابق:** [9.1 البروتوكولات الثنائية والتحليل الصفري النسخ](01-binary-protocols-and-zero-copy.md) | **التالي:** [9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`)](02b-cryptographic-token-security-jwt-paseto-oauth.md) | **الدليل:** [دليل المستوى](./README.md)
