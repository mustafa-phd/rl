# 6.3 التحسين الصفري التخصيص والمسارات الساخنة (`Zero-Allocation & Hot Paths`)

في المسار الساخن (Hot Path) الذي يتكرر ملايين المرات في الثانية، كل استدعاء غير ضروري لمخصّص الذاكرة (`malloc`/`free` عبر `String::new` أو `Vec::new` أو `format!`) يسرق عشرات إلى مئات الدورات؛ **إعادة استخدام المخازن (`clear()` + `with_capacity`)** و **`Cow<'a, str>`** والتخزين على المكدس تزيل التخصيص تمامًا من الحلقة الساخنة.

## مثال عملي: إعادة استخدام مخزن واحد (`clear()`) + `Cow` لتصفير تخصيصات الـ Heap

```rust
use std::borrow::Cow;
use std::fmt::Write;

// 1) صفر تخصيص في الحالة الشائعة (عندما لا يحتوي النص على محرف الجدولة '\t')
fn sanitize(input: &str) -> Cow<'_, str> {
    if !input.contains('\t') {
        Cow::Borrowed(input) // لا تخصيص Heap!
    } else {
        Cow::Owned(input.replace('\t', " "))
    }
}

// 2) إعادة استخدام نفس String عبر كل دورة: clear() يصفّر len ويبقي capacity محجوزة
fn format_batch(ids: &[u32]) -> usize {
    let mut scratch = String::with_capacity(64); // تخصيص واحد فقط خارج الحلقة!
    let mut total_bytes = 0;
    for &id in ids {
        scratch.clear(); // لا يحرّر الذاكرة المحجوزة!
        let _ = write!(&mut scratch, "id={id}");
        total_bytes += scratch.len();
    }
    total_bytes
}

fn main() {
    assert!(matches!(sanitize("clean"), Cow::Borrowed(_)));
    assert!(matches!(sanitize("has\ttab"), Cow::Owned(_)));
    assert_eq!(format_batch(&[1, 22, 333]), 15);
    println!("zero-alloc hot path verified");
}
```

> **تطبيق عملي قابل للتشغيل:** جرّب دوال `format_batch_alloc` و `format_batch_reuse` و `append_csv` في [`lib.rs`](../examples/level-06-performance/src/lib.rs) وقياسات إعادة استخدام المخازن في [`layout_and_hot_path.rs`](../examples/level-06-performance/benches/layout_and_hot_path.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-06-performance
> cargo bench --manifest-path examples/Cargo.toml -p level-06-performance --bench layout_and_hot_path
> ```
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `append_csv_reuse` و `sanitize_tabs` في [`ex-06-perf-swar`](../exercises/ex-06-perf-swar/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-perf-swar`.

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة تمرير Vec معاد استخدامه بالملكية (Move) داخل حلقة بدل الاستعارة الحصرية `&mut`
fn fill_buf(mut buf: Vec<u8>, n: u8) -> usize {
    buf.clear();
    buf.push(n);
    buf.len()
}

fn main() {
    let buf = Vec::with_capacity(16);
    for i in 0..3 {
        let _ = fill_buf(buf, i); // خطأ ترجمة E0382: use of moved value `buf` في التكرار الثاني!
    }
}
```

**لماذا يفشل؟** نقل ملكية `buf` إلى `fill_buf` يحرّر الذاكرة في نهاية أول دورة ويمنع إعادة استخدامه؛ مرّر **`&mut Vec<u8>`** ليبقى المخزن حيًا ومعاد الاستخدام طوال الحلقة.

## مقارنة تقنيات إزالة التخصيص وتحسين المسار الساخن

| التقنية | ماذا توفر؟ | البديل البطيء الذي تستبدله |
| --- | --- | --- |
| **`buf.clear()` + `write!(&mut buf, ...)`** | صفر تخصيص داخل الحلقة | `format!(...)` الذي يخصّص `String` جديدًا في كل دورة |
| **`Vec::with_capacity(n)`** | تخصيص واحد بالحجم المطلوب | إعادة التخصيص والنسخ المتكرر (`realloc`) مع نمو المتجه |
| **`Cow<'a, str>` / `&'a [u8]`** | استعارة مجانية في المسار الشائع | `.to_string()` / `.to_vec()` غير المشروط |
| **مخصّص الساحة (`bumpalo`)** | تخصيص **O(1)** بتحريك مؤشر واحد وتحرير جماعي فوري (`reset()`) | آلاف استدعاءات `malloc`/`free` لكائنات قصيرة العمر (مثل AST أو طلب واحد) |
| **تنسيق الأرقام السريع (`itoa` / `ryu`)** | تحويل الأعداد الصحيحة والعشرية إلى نص أسرع بـ 5×–10× | مسار `std::fmt` العام ذو التوجيه الديناميكي داخل حلقات التسلسل (JSON/Logs) |
| **`#[cold]` على مسارات الأخطاء** | يُخرج كود الخطأ النادر من كاش التعليمات (I-Cache) | خلط كود الخطأ الضخم داخل المسار الساخن وإرباك متنبئ التفرعات |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما دور `#[inline]` و `#[cold]`؟** `#[inline]` يُتيح للمترجم دمج دالة صغيرة عبر حدود الحزم (Cross-Crate Inlining)، بينما `#[cold]` يخبر LLVM أن مسار الخطأ نادر الحدوث فينقله بعيدًا ليحافظ على كثافة كاش التعليمات (I-Cache) وتنبؤ التفرعات (Branch Prediction) في المسار الساخن.
- **مصفوفة المكدس (`[T; N]` أو `SmallVec`) مقابل `Vec`:** إذا كان 99% من العناصر طولها ≤ 16 بايت، فتخزينها على المكدس يتفادى الـ Heap تمامًا؛ لكن لا تضع مصفوفات ضخمة (عشرات الكيلوبايت) على المكدس لئلا تسبّب Stack Overflow أو نسخًا باهظًا عند النقل.
- **المخصّص العام (`jemalloc` / `mimalloc`) وتخصيص الساحة (`bumpalo`):** في الخوادم متعددة الخيوط، استبدال مخصّص النظام عبر `#[global_allocator]` بـ **`jemalloc`** (`tikv-jemallocator`) أو **`mimalloc`** يقلّل التنازع على الأقفال والتجزئة؛ وعندما تُنشأ مئات الكائنات وتُهدم معًا بنهاية طلب أو دفعة، استخدم **`bumpalo::Bump`** لتحويل التخصيص إلى زيادة مؤشر واحدة دون تحرير فردي.
- **إعدادات ملف الإصدار (`[profile.release]`) و PGO:** بعد تنظيف المسار الساخن، ارفع كفاءة الشفرة المولّدة في `Cargo.toml` بـ:
  - `lto = true` (أو `"thin"` لتوازن سرعة البناء): يمكّن LLVM من الدمج والحذف عبر جميع الحزم.
  - `codegen-units = 1`: يوحّد وحدة التوليد لأقصى تحسين (على حساب زمن ترجمة أطول).
  - `panic = "abort"`: يحذف جداول فك المكدس (Unwinding Tables) فيصغّر الحجم ويسرّع المسارات الحرجة.
  - **PGO (Profile-Guided Optimization):** بناء بـ `-C profile-generate` لتسجيل مسارات التشغيل الحقيقية، ثم إعادة البناء بـ `-C profile-use` ليرتّب LLVM التفرعات والـ Inlining وفق البيانات الفعلية (زيادة نموذجية 5%–15%).

## خطأ شائع

> **الخطأ:** وضع `#[inline(always)]` على كل الدوال ظنًا أن هذا يجعل البرنامج أسرع دائمًا.
> **التصحيح:** الإفراط في `#[inline(always)]` يُضخّم حجم الكود التنفيذي (**Code Bloat**) فيُخرج التعليمات من كاش التعليمات (L1 I-Cache) ويُبطّئ البرنامج فعليًا! اترك قرار الـ Inlining لـ LLVM واستخدم `#[inline]` بانتقائية بعد القياس فقط.

## توقّع النتيجة

هل تنخفض قيمة `v.capacity()` بعد استدعاء `v.clear()`؟

```rust
fn main() {
    let mut v = Vec::with_capacity(100);
    v.extend(0..50);
    v.clear();
    println!("len={}, cap={}", v.len(), v.capacity());
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`len=0, cap=100`**؛ لأن `clear()` يُسقط العناصر ويصفّر `len` فقط مع الإبقاء على المخزن المحجوز (`capacity`) جاهزًا للدورة التالية دون أي `malloc` جديد!

</details>

## تحدي

اكتب دالة `append_csv(buf: &mut String, items: &[u32])` تفرّغ `buf` (`clear()`) ثم تكتب العناصر مفصولة بفاصلة باستخدام `std::fmt::Write` دون أي تخصيص جديد إذا كانت السعة كافية، وتحقّق في `main` أن `buf.capacity()` لم تتغير بعد استدعائها مرتين!

<details>
<summary>الحل المقترح</summary>

```rust
use std::fmt::Write;

fn append_csv(buf: &mut String, items: &[u32]) {
    buf.clear();
    for (i, &n) in items.iter().enumerate() {
        if i > 0 { buf.push(','); }
        let _ = write!(buf, "{n}");
    }
}

fn main() {
    let mut buf = String::with_capacity(64);
    let initial_cap = buf.capacity();
    append_csv(&mut buf, &[10, 20, 30]);
    assert_eq!(buf, "10,20,30");
    append_csv(&mut buf, &[1, 2]);
    assert_eq!(buf, "1,2");
    assert_eq!(buf.capacity(), initial_cap); // صفر إعادة تخصيص!
    println!("cap preserved = {initial_cap}");
}
```

</details>

---

- انقل تخصيص المخازن (`String`/`Vec`) خارج الحلقة الساخنة وأعد استخدامها عبر `clear()` و `std::fmt::Write` (أو `itoa`/`ryu` للأرقام).
- استخدم `Cow<'a, T>` لتجنب النسخ، و `bumpalo` لتخصيص الساحة، و `jemalloc`/`mimalloc` لتقليل تنازع الـ Heap متعدد الخيوط.
- فعّل إعدادات الإصدار (`lto`، `codegen-units = 1`، `panic = "abort"`، و PGO) وتحقّق من أثر كل تحسين بالقياس عبر `criterion` و `perf`.

**المصادر:** The Rust Performance Book (Heap Allocations, Inlining)، Effective Rust | **التالي:** [6.4 المعالجة المتجهية (`SIMD`): Auto-Vectorization و `std::simd` و `std::arch`](04-simd-vectorization-and-intrinsics.md)
