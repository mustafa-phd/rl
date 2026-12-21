# 2.3 التعميم والسمات (`Monomorphization` مقابل `dyn Trait`)

التعميم (`Generics`) مع السمات (`Traits`) يحقق **توزيعًا ساكنًا (Static Dispatch)** عبر **التخصيص الأحادي (Monomorphization)** — يولّد المترجم نسخة آلة مخصصة لكل نوع ملموس فتعمل بسرعة كود مكتوب يدويًا بلا أي تكلفة زمنية؛ وعندما تحتاج أنواعًا مختلطة وقت التشغيل تنتقل إلى **`dyn Trait`** (توزيع ديناميكي عبر vtable).

## مثال عملي

```rust
trait Hasher {
    fn digest(&self, data: &[u8]) -> u64;
}

struct XorHash;
impl Hasher for XorHash {
    fn digest(&self, data: &[u8]) -> u64 {
        data.iter().fold(0u64, |acc, &b| acc ^ (b as u64))
    }
}

struct SumHash;
impl Hasher for SumHash {
    fn digest(&self, data: &[u8]) -> u64 {
        data.iter().map(|&b| b as u64).sum()
    }
}

// 1) Static Dispatch (Monomorphization): أسرع، قابل للـ Inlining، صفر تكلفة
fn hash_static<H: Hasher>(h: &H, data: &[u8]) -> u64 {
    h.digest(data)
}

// 2) Dynamic Dispatch (Fat Pointer = data_ptr + vtable_ptr): يقبل أنواعًا مختلفة في مصفوفة واحدة
fn hash_all(hashers: &[&dyn Hasher], data: &[u8]) -> Vec<u64> {
    hashers.iter().map(|h| h.digest(data)).collect()
}

fn main() {
    let payload = b"rust";
    println!("static={}", hash_static(&XorHash, payload));
    let list: [&dyn Hasher; 2] = [&XorHash, &SumHash];
    println!("dynamic={:?}", hash_all(&list, payload));
}
```

### خطأ قريب (Near-Miss)

```rust
trait Factory {
    fn create() -> Self; // ❌ دالة بدون &self تجعل السمة غير متوافقة مع dyn (Not Dyn-Compatible)
}

fn build(f: &dyn Factory) { // خطأ ترجمة E0038: `Factory` is not dyn compatible
    let _ = f;
}

fn main() {}
```

**لماذا يفشل؟** استدعاء دالة عبر `dyn Trait` يعتمد على جدول `vtable` مرتبط بكائن موجود (`&self`)؛ الدوال التي تعيد `Self` بحجم غير معروف أو دوال عامة (`fn foo<T>`) لا يمكن وضعها في `vtable`.

## مقارنة: Static Dispatch مقابل Dynamic Dispatch

| المعيار | `fn f<T: Trait>(x: &T)` / `impl Trait` | `fn f(x: &dyn Trait)` / `Box<dyn Trait>` |
| --- | --- | --- |
| آلية الاستدعاء | مباشر (مؤهّل للـ Inlining) | غير مباشر عبر مؤشر `vtable` |
| حجم الملف التنفيذي | أكبر قليلًا (نسخة لكل نوع ملموس) | أصغر (نسخة واحدة للدالة) |
| مصفوفة أنواع مختلفة (`Vec<...>`) | غير ممكن مباشرة | **ممكن** (`Vec<Box<dyn Trait>>`) |
| متى تختاره؟ | **الافتراضي** في المسارات الساخنة (Hot Paths) | الإضافات (Plugins)، المعالجات المختلطة، تقليل زمن الترجمة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة اليتيم (Orphan Rule):** يمكنك تطبيق سمة `Trait` على نوع `Type` فقط إذا كانت **السمة أو النوع** معرّفة داخل حزمتك الحالية؛ هذا يمنع تضارب التطبيقات بين حزمتين مختلفتين.
- **الأنواع المرتبطة (`type Item;`) مقابل المعاملات العامة (`Trait<T>`):** استخدم `type Output;` عندما يوجد ناتج وحيد منطقيًا لكل نوع (مثل `Iterator::Item`)، واستخدم `Trait<T>` عندما يطبّق النوع السمة لعدة أهداف (مثل `From<u16>` و `From<u32>`).

## خطأ شائع

> **الخطأ:** استخدام `Box<dyn Trait>` في كل مكان مثل واجهات Java/C# بدافع العادة.
> **التصحيح:** `Box<dyn Trait>` يفرض تخصيص Heap واستدعاءً غير مباشر يمنع الـ Inlining؛ ابدأ دائمًا بـ `impl Trait` أو `T: Trait`، ولا تنتقل إلى `dyn` إلا عندما تحتاج فعلًا لتعددية غير متجانسة وقت التشغيل.

## توقّع النتيجة

ما حجم `&dyn Hasher` مقارنة بـ `&XorHash` على معمارية 64 بت؟

```rust
use std::mem::size_of;
trait Hasher { fn digest(&self) -> u64; }
struct XorHash;
impl Hasher for XorHash { fn digest(&self) -> u64 { 0 } }

fn main() {
    println!("&XorHash={} | &dyn Hasher={}", size_of::<&XorHash>(), size_of::<&dyn Hasher>());
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`&XorHash=8 | &dyn Hasher=16`**.
المرجع العادي مؤشر واحد (8 بايت)، بينما `&dyn Trait` مؤشر سمين (**Fat Pointer**) يحمل مؤشرين: مؤشر البيانات + مؤشر جدول الدوال (`vtable`).

</details>

## تحدي

عرّف سمة `Metric` بدالة `fn score(&self) -> u32`، وطبّقها على هيكلين `Cpu(u32)` و `Mem(u32)`، ثم اكتب دالة `max_score<T: Metric>(a: &T, b: &T) -> u32` (Static) ودالة `total_score(items: &[&dyn Metric]) -> u32` (Dynamic) واختبرهما في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
trait Metric { fn score(&self) -> u32; }
struct Cpu(u32);
struct Mem(u32);
impl Metric for Cpu { fn score(&self) -> u32 { self.0 } }
impl Metric for Mem { fn score(&self) -> u32 { self.0 } }

fn max_score<T: Metric>(a: &T, b: &T) -> u32 { a.score().max(b.score()) }
fn total_score(items: &[&dyn Metric]) -> u32 { items.iter().map(|m| m.score()).sum() }

fn main() {
    let (c1, c2, m1) = (Cpu(40), Cpu(85), Mem(60));
    println!("max={} | total={}", max_score(&c1, &c2), total_score(&[&c1, &m1]));
}
```

</details>

---

- `Monomorphization` يمنحك تجريدًا صفري التكلفة مع Inlining كامل؛ اجعله خيارك الافتراضي.
- `&dyn Trait` مؤشر سمين (16 بايت: بيانات + vtable) مناسب للأنواع المختلطة وقت التشغيل، بشرط توافق السمة (`dyn-compatible`).
- قاعدة اليتيم (Orphan Rule) تضمن تماسك تطبيقات السمات عبر كل حزم المنظومة.

**المصادر:** The Rust Programming Language (Ch. 10)، Rust for Rustaceans (Ch. 2)، Rust Reference | **التالي:** [2.4 المكررات والدوال المغلقة](04-iterators-and-closures.md)
