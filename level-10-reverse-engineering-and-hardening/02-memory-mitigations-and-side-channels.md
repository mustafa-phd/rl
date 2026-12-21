# 10.2 دفاعات استغلال الذاكرة والقنوات الجانبية (`ASLR`, `PIE`, `CFI`, `Spectre`)

أمان الذاكرة في Rust يغلق معظم ثغرات التجاوز، لكن عند الربط مع **C/FFI** أو `unsafe` أو مقاومة **القنوات الجانبية للمعالج (`Spectre` وتوقيت الكاش)** يجب تفعيل دفاعات المترجم والعتاد (**`PIE`/`ASLR`**، **`NX/DEP`**، **`Stack Canaries`**، **`CFI`**، **`Shadow Stack`**) وكتابة الشيفرات الحساسة بنمط **ثابت الزمن وخالٍ من الفهارس المعتمدة على السر**.

## مثال عملي: بحث في جدول بزمن وكاش ثابتين + قناع حدود ضد Spectre v1

```rust
// ملاحظة حدّية: `black_box` تلميح للمُحسِّن للتعليم والقياس فقط، وليس حاجزًا أمنيًا لزمن ثابت أو ضد Spectre
use std::hint::black_box;

// 1) Constant-Time Table Lookup: يزور كل الخانات فلا يكشف خط الكاش الفهرس السري `secret_idx`
fn ct_lookup(table: &[u8; 8], secret_idx: usize) -> u8 {
    let mut out = 0u8;
    for (i, &val) in table.iter().enumerate() {
        let mask = 0u8.wrapping_sub(((i ^ secret_idx) == 0) as u8); // 0xFF عند التطابق، 0x00 خلاف ذلك
        out |= black_box(val & mask);
    }
    out
}

// 2) Spectre v1 Bounds Masking: حتى لو خُمّن الفرع خطأً، القناع يُقيّد الفهرس داخل المصفوفة
fn spectre_safe_get(buf: &[u8; 8], idx: usize) -> Option<u8> {
    if idx >= buf.len() { return None; }
    Some(buf[black_box(idx & (buf.len() - 1))])
}

fn main() {
    let sbox = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
    assert_eq!((ct_lookup(&sbox, 3), spectre_safe_get(&sbox, 7), spectre_safe_get(&sbox, 99)), (0x7B, Some(0xC5), None));
    println!("constant-time & spectre-safe lookup verified");
}
```

### تفعيل دفاعات المترجم (`RUSTFLAGS`) والمقارنة ثابتة الزمن (`subtle`)

```bash
# 1) تفعيل Full RELRO و PIE على الإصدار المستقر (يمنع تعديل جدول GOT):
RUSTFLAGS="-C relocation-model=pic -C link-arg=-Wl,-z,relro,-z,now" cargo build --release

# 2) تفعيل حراس المكدس و CFI (على Nightly مع LTO خصوصًا عند الربط بـ C/FFI؛ يتطلب `-Z build-std` مكوّن `rust-src` على nightly):
RUSTFLAGS="-Z stack-protector=strong -Z sanitizer=cfi -C lto -C embed-bitcode=yes -C codegen-units=1" \
  cargo +nightly build --release -Z build-std --target x86_64-unknown-linux-gnu
```

```rust
// [خارجي: يتطلب حزمة subtle = "2"]
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

// مقارنة وسم مصادقة (MAC/HMAC) بزمن ثابت بلا تفرّع مبكر يسرّب عدد البايتات المتطابقة
fn verify_tag_and_select(expected: &[u8; 32], actual: &[u8; 32], secret: u32, fallback: u32) -> (Choice, u32) {
    let is_valid: Choice = expected.ct_eq(actual);              // مقارنة ثابتة الزمن لكل البايتات
    let out = u32::conditional_select(&fallback, &secret, is_valid); // اختيار بلا فرع شرطي
    (is_valid, out)
}
```

> **حزمة عملية:** جرّب تمارين المقارنة ثابتة الزمن (`subtle`) وتصفير الأسرار (`zeroize`) في `hardening.rs` داخل [`examples/level-10-security`](../examples/level-10-security).
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `spectre_safe_get` و `SecretBuf` (حجب `Debug` وتصفير عند `Drop`) من اختبارات فاشلة بصفر تبعيات في [`ex-10-hardening`](../exercises/ex-10-hardening/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-hardening`.

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة تعديل شريحة قراءة فقط (.rodata / NX) عبر مرجع مشترك
fn corrupt_rodata(ro: &[u8]) {
    ro[0] = 0x90; // خطأ ترجمة E0594: cannot assign to `ro[_]`, which is behind a `&` reference
}
fn main() { corrupt_rodata(b"CONST"); }
```

**لماذا يفشل؟** `&[u8]` يمنع التعديل وقت الترجمة، وعلى مستوى العتاد تُوسم صفحات الثوابت للقراءة فقط وصفحات البيانات بـ **`NX/DEP`** (غير قابلة للتنفيذ) لمنع حقن الشيفرة.

## خريطة دفاعات الاستغلال وأعلام المترجم في Rust (`RUSTFLAGS`)

| الدفاع | ما الهجوم الذي يوقفه؟ | التفعيل في Rust / الرابط (Linker) |
| --- | --- | --- |
| **`PIE` + `ASLR`** | عشوائية عناوين الذاكرة لمنع عناوين ROP الثابتة | افتراضي في Linux (`-C relocation-model=pic`) |
| **`NX/DEP` + `Full RELRO`** | منع تنفيذ المكدس/الكومة ومنع تعديل جدول GOT | افتراضي لـ NX؛ لـ Full RELRO: `-C link-arg=-Wl,-z,relro,-z,now` |
| **`Stack Canaries`** | كشف فيضان المكدس قبل القفز لعنوان العودة (`ret`) | في Nightly لـ FFI/`unsafe`: `-Z stack-protector=strong` |
| **`CFI` + `Shadow Stack`** | منع اختطاف مؤشرات الدوال (JOP/ROP) وحماية عناوين العودة | `-Z sanitizer=cfi` (مع LTO) + عتاد Intel CET / ARM PAC+BTI |
| **Constant-Time / Fence** | هجمات توقيت الكاش (**Flush+Reload**) و **Spectre** | خوارزميات بلا تفرّع (`subtle`)، قناع فهارس، و `lfence` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `if idx < len` وحده لا يوقف Spectre v1؟** قد يُنفّذ المعالج القراءة `buf[idx]` تخمينيًا قبل التحقق من الشرط، فيُحمّل خط كاش يكشف بايتًا سريًا؛ القناع البتّي أو حاجز `lfence` يكبح القراءة خارج النطاق حتى تخمينيًا.
- **حدود `std::hint::black_box`:** مجرد تلميح بأفضل جهد (best-effort) للمُحسِّن لغرض التعليم وقياس الأداء، ولا يُعد حاجزًا تشفيريًا للزمن الثابت أو ضد Spectre؛ في الإنتاج اعتمد على `subtle` أو حاجز العتاد `lfence` أو تعليمات التشفير العتادية (`AES-NI`/`ARMv8 AES`).
- **حدود CFI و Shadow Stack:** تحمي من اختطاف تدفق التحكم، لكنها لا تمنع الهجمات المعتمدة على البيانات فقط (Data-Only Attacks) ولا ثغرات المنطق.
- **لماذا نضيف `-C embed-bitcode=yes` و `--target` مع CFI؟** يمرّر Cargo الخيار `-C embed-bitcode=no` افتراضيًا، فيتعارض مع `-C lto` ما لم تُضمّن الـ bitcode صراحةً بـ `-C embed-bitcode=yes`؛ كما يعزل `--target` أعلام `RUSTFLAGS` عن سكربتات البناء (`build.rs`) والماكرو الإجرائية (`proc-macros`)، وعلى أجهزة Linux غير `x86_64` (مثل `aarch64-unknown-linux-gnu`) استبدل ثلاثية الهدف الخاصة بجهازك.

## خطأ شائع

> **الخطأ:** استخدام `SBOX[secret_byte]` داخل تشفير AES بالاعتماد على أن Rust "آمن للذاكرة".
> **التصحيح:** الفهرسة المعتمدة على سر تُغيّر خطوط الكاش وتكشف المفتاح عبر توقيت الكاش؛ استخدم تعليمات العتاد (`AES-NI`/`ARMv8 AES`) أو مسح الجدول كاملًا بزمن ثابت (`ct_lookup`).

## توقّع النتيجة

ما القيمة التي تُرجعها `ct_select(true, 10, 99)` و `ct_select(false, 10, 99)` بلا أي جملة `if`؟

```rust
fn ct_select(cond: bool, a: u32, b: u32) -> u32 {
    let mask = 0u32.wrapping_sub(cond as u32);
    (a & mask) | (b & !mask)
}
fn main() { println!("{} | {}", ct_select(true, 10, 99), ct_select(false, 10, 99)); }
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`10 | 99`**؛ عند `true` يصبح `mask = 0xFFFF_FFFF` فتمر `a`، وعند `false` يصبح `0` فتمر `b` دون أي فرع شرطي يسرّب `cond` عبر متنبّئ الفروع.

</details>

## تحدي

اكتب `ct_swap(cond: bool, a: &mut u64, b: &mut u64)` تُبدّل `a` و `b` عند `true` وتتركهما عند `false` **بلا `if`** عبر القناع البتّي و `XOR`، واختبر الحالتين في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
fn ct_swap(cond: bool, a: &mut u64, b: &mut u64) {
    let diff = (*a ^ *b) & 0u64.wrapping_sub(cond as u64);
    *a ^= diff; *b ^= diff;
}
fn main() {
    let (mut x, mut y) = (11, 22);
    ct_swap(false, &mut x, &mut y); assert_eq!((x, y), (11, 22));
    ct_swap(true, &mut x, &mut y);  assert_eq!((x, y), (22, 11));
    println!("ct_swap verified");
}
```

</details>

---

- فعّل حزمة التحصين في الإنتاج (`PIE/ASLR`, `NX`, `Full RELRO`, `Stack Protector`, `CFI`/CET) خصوصًا مع FFI/`unsafe`.
- تجنّب التفرّعات والفهارس المعتمدة على أسرار (`SBOX[secret]`) لمنع قنوات توقيت الكاش وهجمات Spectre.
- استخدم الأقنعة البتّية (`wrapping_sub`) أو حزمة `subtle` وتعليمات التشفير العتادية للمسارات الحساسة.

**المصادر:** Rust Unstable Book (`cfi`, `stack-protector`)، Spectre Paper، Intel CET / ARM PAC Specs | **السابق:** [10.1 الهندسة العكسية ولغة التجميع](01-reverse-engineering-and-assembly.md) | **التالي:** [10.3 النقل الآمن والمفاتيح العتادية](03-secure-transport-and-hardware-keys.md)
