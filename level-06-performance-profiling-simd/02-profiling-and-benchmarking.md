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
use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;

fn bench_sum(c: &mut Criterion) {
    let data: Vec<u64> = (1..=10_000).collect();
    c.bench_function("sum_squares_10k", |b| {
        b.iter(|| sum_squares(black_box(&data)))
    });
}
criterion_group!(benches, bench_sum);
criterion_main!(benches);
```

```bash
# تفعيل رموز التصحيح داخل release (debug = true) دون التأثير على سرعة opt-level = 3:
# [profile.profiling]
# inherits = "release"
# debug = true

# توليد خريطة اللهب (Flamegraph) وتتبّع Cache Misses بـ perf على Linux:
cargo flamegraph --profile profiling --bin my-service
perf stat -e cycles,instructions,cache-misses,branch-misses ./target/profiling/my-service

# للتحليل المستمر في الإنتاج (Continuous Profiling) بدون DWARF ثقيل، أبقِ مؤشر الإطار (Frame Pointer):
RUSTFLAGS="-C force-frame-pointers=yes" cargo build --profile profiling

# فحص تعليمات التجميع المولّدة لدالة محددة (للتحقق من Inlining أو SIMD):
cargo asm --lib -p level-06-performance sum_squares
```

> **تطبيق عملي قابل للتشغيل:** جرّب قياسات `criterion` الجاهزة في [`layout_and_hot_path.rs`](../examples/level-06-performance/benches/layout_and_hot_path.rs) وقياس الإنتاجية بـ `Throughput::Bytes` في [`scanner_benchmarks.rs`](../examples/level-06-performance/benches/scanner_benchmarks.rs)، وشغّل مثال التحليل [`profiling_workload.rs`](../examples/level-06-performance/examples/profiling_workload.rs) بالمدة الافتراضية (~500–1000ms لجمع عينات كافية لـ Flamegraph) أو مع تمرير عدد تكرارات مخصّص للفحص السريع:
> ```bash
> cargo bench --manifest-path examples/Cargo.toml -p level-06-performance
> cargo run --manifest-path examples/Cargo.toml -p level-06-performance --profile profiling --example profiling_workload
> cargo run --manifest-path examples/Cargo.toml -p level-06-performance --profile profiling --example profiling_workload -- 25
> ```

### خطأ قريب (Near-Miss)

```rust
use std::hint::black_box;

fn run_bench<F: FnMut() -> u64>(mut f: F) -> u64 {
    let mut acc = 0;
    for _ in 0..10 {
        acc = acc.wrapping_add(f());
    }
    acc
}

fn main() {
    let data: Vec<u64> = (1..=1_000).collect();
    // ❌ نقل ملكية data داخل black_box يلتهمها في أول تكرار داخل إغلاق FnMut (E0507)
    let _ = run_bench(|| black_box(data).iter().sum()); // خطأ ترجمة E0507: cannot move out of `data`, a captured variable in an `FnMut` closure
}
```

**لماذا يفشل؟** حلقة القياس (`FnMut`) تستدعي الإغلاق مئات المرات؛ تمرير `data` بالملكية (`black_box(data)`) ينقلها في التكرار الأول فيمنعه المترجم (`E0507`). **انتبه:** اتباع اقتراح المترجم بكتابة `data.clone()` داخل الحلقة **يفسد القياس** لأنه يقيس تخصيص الـ Heap والنسخ في كل دورة بدل الخوارزمية! الحل الصحيح هو استعارة البيانات **`black_box(&data)`** للقراءة، أو استخدام **`Bencher::iter_batched`** عندما تتطلب الدالة ملكية أو تعديلًا على المدخلات في كل دورة.

## مقارنة أدوات القياس والتحليل في Rust

| الأداة / الميزة | نوع الاختناق الذي تكشفه | كيف تفسّر نتيجتها؟ |
| --- | --- | --- |
| **`cargo flamegraph` (`perf`)** | استهلاك المعالج (CPU Hotspots) | كلما كان الشريط **أعرض أفقيًا** استهلكت الدالة وقتًا أطول (الارتفاع = عمق الاستدعاء فقط) |
| **`perf stat`** | اختناقات العتاد (IPC، `cache-misses`، `branch-misses`) | IPC منخفض + `cache-misses` مرتفع يعني مشكلة تخطيط ذاكرة لا خوارزمية |
| **`criterion`** (`Throughput::Bytes` / `iter_batched`) | قياس زمن وإنتاجية دالة واحدة (Microbenchmark) | يقيس `ns/iter` و `GiB/s` (مع `Throughput::Bytes`) ويعزل زمن التهيئة عبر `iter_batched` |
| **`cargo-show-asm`** | فحص التجميع المولّد (LLVM Assembly / IR) | يتحقق فعليًا هل نجح الـ Inlining أو Auto-Vectorization دون تخمين |
| **`dhat` / `heaptrack`** | عدد وحجم التخصيصات في الـ Heap | يكشف الدوال التي تخصّص `String`/`Vec` داخل الحلقات الساخنة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `Throughput::Bytes` و `Bencher::iter_batched` في `criterion`؟** ضبط `group.throughput(Throughput::Bytes(payload.len() as u64))` (كما في [`scanner_benchmarks.rs`](../examples/level-06-performance/benches/scanner_benchmarks.rs)) يحوّل الزمن الخام إلى سرعة تدفّق (`MiB/s` / `GiB/s`) قابلة للمقارنة عبر أحجام مدخلات مختلفة؛ أما `b.iter_batched(|| setup(), |input| work(input), BatchSize::SmallInput)` فيفصل زمن بناء/نسخ البيانات (`setup`) عن زمن القياس الفعلي (`work`).
- **لماذا `debug = true` و `RUSTFLAGS="-C force-frame-pointers=yes"`؟** بدون رموز التصحيح (DWARF) ستظهر Flamegraph عناوين سداسية عشرية غامضة بدل أسماء الدوال؛ وفي بيئات الإنتاج (Continuous Profiling عبر `perf` أو eBPF) يتيح `-C force-frame-pointers=yes` تتبّع مكدس الاستدعاءات بتكلفة شبه صفرية (~1%) دون الحاجة لفك DWARF الثقيل.
- **متى يُضلّلك Microbenchmark؟** قياس دالة على بيانات صغيرة ملائمة لـ L1 Cache (مثلاً 1KB) قد يعطي نتائج مثالية تنهار تمامًا في الإنتاج على 100MB عندما تضرب الـ RAM؛ قِس دائمًا على أحجام بيانات واقعية وتحقق من التجميع بـ `cargo-show-asm`.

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
