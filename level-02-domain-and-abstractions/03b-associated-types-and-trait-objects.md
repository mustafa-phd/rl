# 2.3ب الأنواع المرتبطة وكائنات السمات (`type Item` مقابل `dyn Trait`)

استخدم **النوع المرتبط (`type Item;`)** عندما يملك كل نوع ناتجًا وحيدًا منطقيًا للسمة، واستخدم **المعامل العام (`Trait<T>`)** عندما يطبّق النوع السمة لعدة أهداف؛ ولا تنتقل من التوزيع الساكن إلى **`&dyn Trait`** عبر `vtable` إلا عند الحاجة لأنواع مختلطة وقت التشغيل.

## مثال عملي

```rust
// 1) نوع مرتبط (Associated Type): لكل محلّل نوع ناتج واحد محدد
trait Parser { type Item; fn parse(&self, raw: &[u8]) -> Self::Item; }
struct LenParser;
impl Parser for LenParser {
    type Item = usize;
    fn parse(&self, raw: &[u8]) -> usize { raw.len() }
}

// 2) Static Dispatch مقابل Dynamic Dispatch (&dyn Trait)
trait Hasher { fn digest(&self, data: &[u8]) -> u64; }
struct XorHash;
impl Hasher for XorHash {
    fn digest(&self, data: &[u8]) -> u64 { data.iter().fold(0u64, |a, &b| a ^ b as u64) }
}
struct SumHash;
impl Hasher for SumHash {
    fn digest(&self, data: &[u8]) -> u64 { data.iter().map(|&b| b as u64).sum() }
}
fn hash_static<H: Hasher>(h: &H, data: &[u8]) -> u64 { h.digest(data) }
fn hash_all(list: &[&dyn Hasher], data: &[u8]) -> Vec<u64> {
    list.iter().map(|h| h.digest(data)).collect()
}
fn main() {
    let payload = b"rust";
    println!("len={} | static={} | dyn={:?}",
        LenParser.parse(payload), hash_static(&XorHash, payload), hash_all(&[&XorHash, &SumHash], payload));
}
```

### خطأ قريب (Near-Miss)

```rust
trait Factory { fn create() -> Self; } // ❌ بدون &self → السمة غير متوافقة مع dyn
fn build(f: &dyn Factory) { let _ = f; } // E0038: `Factory` is not dyn compatible
fn main() {}
```

**لماذا يفشل؟** الاستدعاء عبر `dyn Trait` يمر بجدول `vtable` مرتبط بكائن حي (`&self`)؛ الدوال التي تعيد `Self` بحجم غير معروف أو الدوال العامة (`fn f<T>`) لا يمكن تمثيلها في `vtable`.

## مقارنة: `Trait<T>` مقابل `type Item` مقابل `&dyn Trait`

| الأداة | عدد التطبيقات للنوع | التوزيع والأداء | متى تختارها؟ |
| --- | --- | --- | --- |
| معامل عام (`Trait<T>`) | متعدد (`From<u16>` و `From<u32>`) | ساكن (Monomorphization) | حين ينفّذ النوع السمة لعدة أنواع مختلفة |
| نوع مرتبط (`type Item`) | **واحد فقط** لكل نوع (`Iterator::Item`) | ساكن (توقيع أنظف بلا `<T>`) | حين يكون الناتج ثابتًا ومحددًا بطبيعة النوع |
| كائن سمة (`&dyn Trait`) | يجمع أنواعًا مختلفة في مجموعة واحدة | ديناميكي (`vtable`، بلا Inlining) | الإضافات والمصفوفات المختلطة `Vec<Box<dyn Trait>>` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة اليتيم (Orphan Rule):** يمكنك تطبيق سمة على نوع فقط إذا كانت **السمة أو النوع** معرّفة في حزمتك الحالية لمنع تضارب التطبيقات؛ لتطبيق سمة خارجية على نوع خارجي غلّفه بنمط `Newtype`.
- **متى يتوقف `dyn Trait`؟** عند وجود دوال عامة داخل السمة أو إعادة `Self` بالقيمة، أو في المسارات الساخنة التي تتطلب Inlining.

## خطأ شائع

> **الخطأ:** استخدام `Box<dyn Trait>` في كل مكان مثل واجهات Java/C# بدافع العادة.
> **التصحيح:** `Box<dyn Trait>` يفرض تخصيص Heap واستدعاءً غير مباشر؛ ابدأ بـ `impl Trait` أو `T: Trait` ولا تستخدم `dyn` إلا للتعددية غير المتجانسة وقت التشغيل.

## توقّع النتيجة

ما حجم `&dyn Hasher` مقارنة بـ `&XorHash` على معمارية 64 بت؟
```rust
use std::mem::size_of;
trait Hasher { fn digest(&self) -> u64; }
struct XorHash;
impl Hasher for XorHash { fn digest(&self) -> u64 { 0 } }
fn main() {
    let _ = (&XorHash as &dyn Hasher).digest();
    println!("&XorHash={} | &dyn Hasher={}", size_of::<&XorHash>(), size_of::<&dyn Hasher>());
}
```
<details>
<summary>تحقق من توقعك</summary>

سيطبع **`&XorHash=8 | &dyn Hasher=16`**؛ المرجع العادي مؤشر واحد (8 بايت)، بينما `&dyn Trait` مؤشر سمين (**Fat Pointer**: مؤشر البيانات + مؤشر `vtable`).
</details>

## تحدي

عرّف سمة `Decoder` بنوع مرتبط `type Out;` ودالة `fn decode(&self, b: &[u8]) -> Self::Out` على `ByteCount` (`type Out = usize`)، وسمة `Metric` (`fn score(&self) -> u32`) على `Cpu(u32)` و `Mem(u32)` مع `total_score(items: &[&dyn Metric]) -> u32` واختبرهما في `main`.
<details>
<summary>الحل المقترح</summary>

```rust
trait Decoder { type Out; fn decode(&self, b: &[u8]) -> Self::Out; }
struct ByteCount;
impl Decoder for ByteCount { type Out = usize; fn decode(&self, b: &[u8]) -> usize { b.len() } }
trait Metric { fn score(&self) -> u32; }
struct Cpu(u32);
struct Mem(u32);
impl Metric for Cpu { fn score(&self) -> u32 { self.0 } }
impl Metric for Mem { fn score(&self) -> u32 { self.0 } }
fn total_score(items: &[&dyn Metric]) -> u32 { items.iter().map(|m| m.score()).sum() }
fn main() {
    let (c, m) = (Cpu(40), Mem(60));
    println!("bytes={} | total={}", ByteCount.decode(b"ok"), total_score(&[&c, &m]));
}
```
</details>

---

- اختر `type Item;` عندما يكون للنوع ناتج واحد منطقيًا لتبسيط التوقيعات، و `Trait<T>` عند تعدد الأهداف.
- `&dyn Trait` مؤشر سمين (16 بايت: بيانات + `vtable`) للأنواع المختلطة وقت التشغيل بشرط توافق السمة (`dyn-compatible`).
- قاعدة اليتيم (Orphan Rule) تحفظ تماسك المنظومة؛ استخدم `Newtype` للالتفاف الآمن عند الحاجة.

**المصادر:** [The Rust Programming Language (Ch. 10, 19)](https://doc.rust-lang.org/book/)، [Effective Rust](https://effective-rust.com/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) | **التالي:** [2.4 المكررات والدوال المغلقة](04-iterators-and-closures.md)
