# 6.2 التحليل (Profiling) والقياس الدقيق (`perf`, Flamegraphs, `criterion`)

قاعدة الأداء الأولى هي **"قِس أولًا، لا تُخمّن أبدًا"**: تحسين دالة لا تستهلك إلا 2% من وقت المعالج مضيعة للوقت؛ استخدم **`perf`** و **Flamegraphs** لتحديد الاختناق الحقيقي (Hotspot) في وضع `--release`، ثم استخدم **`criterion`** مع **`std::hint::black_box`** لإثبات التحسن إحصائيًا بلا خداع من محسّن LLVM.

## مثال عملي: قياس دقيق يتجنب خداع Dead-Code Elimination عبر `black_box`

```rust
use std::hint::black_box;
use std::time::Instant;

fn sum_squares(xs: &[u64]) -> u64 {
    xs.iter().map(|&x| x.wrapping_mul(x)).sum()
}

fn main() {
    let data: Vec<u64> = (1..=10_000).collect();

    let start = Instant::now();
    // black_box يمنع المترجم من حذف الحساب أو حسابه مسبقًا وقت الترجمة (Constant Folding)
    let result = black_box(sum_squares(black_box(&data)));
    let elapsed = start.elapsed();

    assert!(result > 0);
    println!("result={result}, elapsed={elapsed:?}");
}
```

### قياس إحصائي احترافي بـ `criterion` وتوليد Flamegraph بـ `perf`

```rust
// [خارجي: يتطلب حزمة criterion في dev-dependencies]
// use criterion::{criterion_group, criterion_main, Criterion};
// use std::hint::black_box;
//
// fn bench_sum(c: &mut Criterion) {
//     let data: Vec<u64> = (1..=10_000).collect();
//     c.bench_function("sum_squares_10k", |b| {
//         b.iter(|| sum_squares(black_box(&data)))
//     });
// }
// criterion_group!(benches, bench_sum);
// criterion_main!(benches);
```

```bash
# تفعيل رموز التصحيح داخل release (debug = true) دون التأثير على سرعة opt-level = 3:
# [profile.profiling]
# inherits = "release"
# debug = true

# توليد خريطة اللهب (Flamegraph) وتتبّع Cache Misses بـ perf على Linux:
cargo flamegraph --profile profiling --bin my-service
perf stat -e cycles,instructions,cache-misses,branch-misses ./target/profiling/my-service
```

> **تطبيق عملي قابل للتشغيل:** جرّب قياسات `criterion` الجاهزة في [`layout_and_hot_path.rs`](../examples/level-06-performance/benches/layout_and_hot_path.rs) ومثال التحليل في [`profiling_workload.rs`](../examples/level-06-performance/examples/profiling_workload.rs) عبر حزمة [`level-06-performance`](../examples/level-06-performance/Cargo.toml):
> ```bash
> cargo bench --manifest-path examples/Cargo.toml -p level-06-performance
> cargo build --manifest-path examples/Cargo.toml -p level-06-performance --examples --profile profiling
> ```

### خطأ قريب (Near-Miss)

```rust
use std::time::Instant;

fn main() {
    let t = Instant::now();
    // ❌ محاولة إسناد قيمة Duration من Instant::elapsed() مباشرةً إلى متغير من النوع u64 (E0308)
    let elapsed_ms: u64 = t.elapsed(); // خطأ ترجمة E0308: expected `u64`, found `Duration`
    println!("{elapsed_ms}");
}
```

**لماذا يفشل؟** `Instant::elapsed()` يعيد **`std::time::Duration`** (نوعًا آمنًا يمنع خلط الثواني بالملي ثانية والنانو ثانية) وليس رقمًا خامًا؛ استخدم `.as_nanos()` أو `.as_micros()` أو `.as_secs_f64()`.

## مقارنة أدوات القياس والتحليل في Rust

| الأداة | نوع الاختناق الذي تكشفه | كيف تفسّر نتيجتها؟ |
| --- | --- | --- |
| **`cargo flamegraph` (`perf`)** | استهلاك المعالج (CPU Hotspots) | كلما كان الشريط **أعرض أفقيًا** استهلكت الدالة وقتًا أطول (الارتفاع = عمق الاستدعاء فقط) |
| **`perf stat`** | اختناقات العتاد (IPC، `cache-misses`، `branch-misses`) | IPC منخفض + `cache-misses` مرتفع يعني مشكلة تخطيط ذاكرة لا خوارزمية |
| **`criterion`** | قياس زمن دالة واحدة (Microbenchmark) مع كشف التراجع الإحصائي | يعطيك المتوسط + فاصل الثقة + نسبة التغير (`-18.4%`) عبر مئات العينات |
| **`dhat` / `heaptrack`** | عدد وحجم التخصيصات في الـ Heap | يكشف الدوال التي تخصّص `String`/`Vec` داخل الحلقات الساخنة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نُفعّل `debug = true` في ملف `profiling` المنفصل؟** بدون رموز التصحيح (DWARF) ستظهر لك Flamegraph عناوين سداسية عشرية غامضة بدل أسماء الدوال! وجود `debug = true` يُضيف رموزًا للتحليل دون أن يُبطّئ تعليمات الآلة المولّدة بـ `opt-level = 3`.
- **متى يُضلّلك Microbenchmark؟** قياس دالة على بيانات صغيرة ملائمة لـ L1 Cache (مثلاً 1KB) قد يعطي نتائج مثالية تنهار تمامًا في الإنتاج على 100MB عندما تضرب الـ RAM؛ قِس دائمًا على أحجام بيانات واقعية.

## خطأ شائع

> **الخطأ:** قياس الأداء بـ `cargo run` (وضع `debug`) واستنتاج أن المكررات أو التجريدات بطيئة.
> **التصحيح:** وضع `debug` يُعطّل التحسينات و الـ Inlining ويفعّل فحوصات الفيضان، فقد يكون أبطأ بـ **10×–50×** من `--release`! لا تُجرِ أي قياس أداء أبدًا إلا بـ `--release` (أو `--profile profiling`).

## توقّع النتيجة

لماذا قد يعطي قياس `for _ in 0..1_000_000 { let _ = 2 + 2; }` زمنًا يقارب **0 نانو ثانية** في وضع `--release`؟

```rust
use std::hint::black_box;

fn compute(x: u64) -> u64 { x.wrapping_mul(3).wrapping_add(1) }

fn main() {
    // بدون black_box يمكن للمترجم حذف الحلقة تمامًا؛ مع black_box يُجبر على تنفيذها
    let mut acc = 0u64;
    for i in 0..100 {
        acc = acc.wrapping_add(compute(black_box(i)));
    }
    assert!(black_box(acc) > 0);
    println!("measured acc={acc}");
}
```

<details>
<summary>تحقق من توقعك</summary>

لأن محسّن LLVM يكتشف أن `let _ = 2 + 2;` ليس له أثر جانبي فيحذف الحلقة بالكامل (**Dead-Code Elimination**)؛ لذلك يلتفّ `criterion` و `std::hint::black_box` حول المدخلات والمخرجات لإجبار المعالج على التنفيذ الفعلي.

</details>

## تحدي

اكتب دالة `bench_ns<F: FnMut()>(iters: u32, mut f: F) -> u128` تقيس متوسط زمن تنفيذ الدالة `f` بالنانو ثانية لكل تكرار باستخدام `Instant::now()`، واستخدمها لقياس دالة تحسب مجموع شريحة `&[u64]` محمية بـ `std::hint::black_box`.

<details>
<summary>الحل المقترح</summary>

```rust
use std::hint::black_box;
use std::time::Instant;

fn bench_ns<F: FnMut()>(iters: u32, mut f: F) -> u128 {
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    start.elapsed().as_nanos() / (iters as u128).max(1)
}

fn main() {
    let xs: Vec<u64> = (0..1_000).collect();
    let ns = bench_ns(50, || {
        let s: u64 = black_box(&xs).iter().sum();
        black_box(s);
    });
    println!("avg = {ns} ns/iter");
}
```

</details>

---

- قِس دائمًا بـ `--release` (أو ملف `profiling` مع `debug = true`) ولا تُخمّن موقع الاختناق.
- استخدم **Flamegraphs** و **`perf stat`** لاكتشاف الاختناقات في المعالج والكاش، و **`criterion`** لإثبات التحسّن إحصائيًا.
- غلّف مدخلات ومخرجات القياس بـ **`std::hint::black_box`** لمنع LLVM من حذف الحساب أو طيّه وقت الترجمة.

**المصادر:** The Rust Performance Book (Profiling & Benchmarking)، توثيق `criterion` و `cargo-flamegraph` | **التالي:** [6.3 التحسين الصفري التخصيص والمسارات الساخنة](03-zero-allocation-and-hot-paths.md)
