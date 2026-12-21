# 10.1 الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)

قراءة لغة التجميع (**Disassembly**) تُمكّنك من التحقق مما ولّده المترجم فعليًا ومن تحليل ثنائيات Rust المجرَّدة من الرموز (**Stripped Binaries**)؛ بفهم **اتفاقيات الاستدعاء** (`System V AMD64` و `AAPCS64`)، **إطارات المكدس (Stack Frames)**، وبصمات Rust الثنائية (أسماء الرموز المشوَّهة **Mangled Names**، سلاسل `panic!`، وجداول الدوال الافتراضية **Vtables**).

## مثال عملي: تتبّع بصمة ABI و Vtable والاسم المشوَّه في Rust

```rust
use std::any::type_name;
use std::mem::size_of;

trait Verifier {
    fn check(&self, token: u64) -> bool;
}

struct Gate { key: u64 }
impl Verifier for Gate {
    fn check(&self, token: u64) -> bool { (token ^ self.key) == 0 }
}

// #[unsafe(no_mangle)] + extern "C" يثبّت اسم الرمز واتفاقية الاستدعاء (rdi/rsi على x86_64، و x0/x1 على ARM64)
#[unsafe(no_mangle)]
pub extern "C" fn fast_xor(a: u64, b: u64) -> u64 { a ^ b }

fn main() {
    let gate = Gate { key: 0xDEAD_BEEF };
    let obj: &dyn Verifier = &gate; // مؤشر سمين (Fat Pointer) = (data_ptr, vtable_ptr)
    assert_eq!(size_of::<&dyn Verifier>(), 2 * size_of::<usize>());
    assert!(obj.check(0xDEAD_BEEF));
    assert_eq!(fast_xor(0xAA, 0xFF), 0x55);
    println!("type={} | dyn_size={}B", type_name::<Gate>(), size_of::<&dyn Verifier>());
}
```

> **ملاحظة (Rust 2024):** يشترط إصدار Rust 2024 كتابة `#[unsafe(no_mangle)]` بدلًا من `#[no_mangle]` لأن تصدير اسم رمز غير مشوّه قد يسبّب تصادم رموز (Duplicate Symbols) وسلوكًا غير معرّف (UB) وقت الربط، كما في [الدرس 7.6](../level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md) (وتعمل الصيغة نفسها على Rust 2021 بدءًا من Rust 1.82).

### فحص التجميع الفعلي وتقليص البصمة الثنائية (`cargo asm`, `objdump`, `RUSTFLAGS`)

```bash
# 1) فك تجميع دالة واحدة بتحسينات الإصدار (يتطلب cargo-show-asm):
cargo asm --release my_crate::fast_xor

# 2) فك تجميع الثنائي مع فك تشويه أسماء Rust (Demangle):
objdump -dC target/release/my_app | grep -A 20 "<fast_xor>:"

# 3) إزالة مسارات الجهاز والمشروع وتجريد الرموز (مع strip = true و panic = "abort" في [profile.release]):
RUSTFLAGS="-C strip=symbols -C panic=abort --remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src" \
  cargo build --release
```

### خطأ قريب (Near-Miss)

```rust
trait RawInspect {
    fn decode<T>(&self, x: T); // دالة عامة (Generic) لا يمكن وضعها في Vtable ثابت!
}

// ❌ محاولة بناء مؤشر &dyn (يحتاج Vtable) لسمة غير متوافقة مع Dyn (Not Dyn-Compatible)
fn inspect(v: &dyn RawInspect) { let _ = v; }

fn main() {}
```

**لماذا يفشل؟** جدول `vtable` في الثنائي يحتوي عناوين دوال ثابتة وقت الترجمة؛ الدوال العامة `fn decode<T>` تتعدد نسخها بـ Monomorphization ولا تملك خانة واحدة في الـ Vtable، فيرفضها المترجم بـ `E0038`.

## خريطة السجلات وأدوات التحليل العكسي لثنائيات Rust

| المعمارية / الأداة | اتفاقية الاستدعاء / الدور | ما تبحث عنه عند التحليل العكسي |
| --- | --- | --- |
| **`x86_64` (System V AMD64)** | المعاملات: `rdi, rsi, rdx, rcx, r8, r9` — الإرجاع: `rax, rdx` | إطار المكدس (`rbp`/`rsp`)، تعليمات `call`/`ret`، وحجم المؤشر السمين (16B) |
| **`ARM64` (`AAPCS64`)** | المعاملات: `x0..x7` — الإرجاع: `x0, x1` — عنوان العودة: `x30` (`lr`) | `stp x29, x30, [sp, #-16]!` في مقدمة الدالة و `bl`/`ret` |
| **`cargo-show-asm` (`cargo asm`) / `objdump -dC`** | فك تجميع دالة واحدة أو ثنائي كامل مع فك التشويه (Demangle) | فحص التحسينات (`-C opt-level=3`) والتأكد من اختفاء فحوصات الحدود غير الضرورية |
| **Ghidra / `radare2` / `strings`** | تحليل الثنائيات المجرَّدة (`strip = true`) | سلاسل مسارات `panic!` (تُظهر أسماء الحزم والملفات) وجداول `vtable` في `.data.rel.ro` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تبقى بصمات Rust حتى بعد `strip`؟** مسارات ملفات `panic!` وسلاسل `.rodata` وجداول `vtable` تبقى في الثنائي؛ لتقليل التسريب استخدم `panic = "abort"` و `strip = true` مع `--remap-path-prefix`.
- **حدود ABI الافتراضي في Rust:** التمثيل `extern "Rust"` غير مستقر وقد يعيد ترتيب المعاملات أو يضمّن الدالة؛ لتثبيت التوقيع في التجميع استخدم `extern "C"` و `#[inline(never)]`.

## خطأ شائع

> **الخطأ:** تفعيل `strip = true` وحده والاعتقاد أن الثنائي أصبح عصيًا على الهندسة العكسية أو خاليًا من أسماء الحزم والمسارات.
> **التصحيح:** `strip` يحذف جدول الرموز فقط، لكن سلاسل `panic!` ومسارات المصدر تبقى في `.rodata`؛ امحُ المسارات بـ `--remap-path-prefix` وفعّل `panic = "abort"` ولا تضع أسرارًا ثابتة أبدًا داخل الثنائي.

## توقّع النتيجة

كم حجم المؤشر المرجعي `&[u8]` (شريحة) مقارنةً بالمؤشر المرجعي `&u8` على معمارية 64-بت، ولماذا يظهر في سجلّين (`rdi`, `rsi`) عند التمرير؟

```rust
use std::mem::size_of;
fn main() {
    println!("&u8={}B | &[u8]={}B", size_of::<&u8>(), size_of::<&[u8]>());
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`&u8=8B | &[u8]=16B`**.
لأن الشريحة `&[u8]` مؤشر سمين `(ptr, len)`، فيمرّره المترجم في سجلّين متجاورين (`rdi`/`rsi` على `x86_64` أو `x0`/`x1` على `ARM64`) — وهي أبرز علامة لتمييز شرائح Rust وسلاسل `&str` في Ghidra.

</details>

## تحدي

اكتب دالة `#[unsafe(no_mangle)] pub extern "C" fn rotl32(x: u32, n: u32) -> u32` تُدوّر `x` يسارًا بمقدار `n` بت عبر `rotate_left`، ثم تحقق في `main` أن تدوير `0x8000_0001` بمقدار 1 يعطي `0x0000_0003` (على `x86_64` يُترجمها LLVM لتعليمة واحدة `rol eax, cl`).

<details>
<summary>الحل المقترح</summary>

```rust
#[unsafe(no_mangle)]
pub extern "C" fn rotl32(x: u32, n: u32) -> u32 {
    x.rotate_left(n)
}

fn main() {
    assert_eq!(rotl32(0x8000_0001, 1), 0x0000_0003);
    assert_eq!(rotl32(0x1234_5678, 8), 0x3456_7812);
    println!("rotl32 ABI verified");
}
```

</details>

---

- ميّز دوال Rust في التجميع عبر المؤشرات السمينة (`&[T]`, `&str`, `&dyn Trait` بحجم 16B على 64-بت) وسلاسل `panic!` في `.rodata`.
- افحص كود الآلة الفعلي بـ `cargo-show-asm` و `objdump -dC` للتحقق من اتفاقيات الاستدعاء (`System V AMD64` / `AAPCS64`).
- لا تعتمد على `strip` لإخفاء الأسرار؛ فعّل `--remap-path-prefix` و `panic = "abort"` ولا تضمّن مفاتيح داخل الثنائي.

**المصادر:** System V AMD64 ABI، ARM64 AAPCS64 Spec، `cargo-show-asm`، Ghidra Docs | **السابق:** [9.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)](../level-09-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md) | **التالي:** [10.2 دفاعات الذاكرة والقنوات الجانبية](02-memory-mitigations-and-side-channels.md)
