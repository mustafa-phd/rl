# 7.2 التحليل (Profiling) والقياس الدقيق (`perf`, Flamegraphs, `criterion`)

قاعدة الأداء الأولى هي **"قِس أولًا، لا تُخمّن أبدًا"**: تحسين دالة لا تستهلك إلا 2% من وقت المعالج مضيعة للوقت؛ استخدم منهجية **التحليل المعماري من الأعلى للأسفل (`Top-Down Microarchitecture Analysis`)** مع **`perf`** و **Flamegraphs** لتحديد سبب توقف خط الأنابيب في وضع `--release`، ثم استخدم **`criterion`** مع **`std::hint::black_box`** وضبط الضوضاء لإثبات التحسّن إحصائيًا بلا خداع من محسّن LLVM.

**خريطة الدرس:** نبدأ بمثال عملي محمي بـ `black_box`، ثم نفكّك صياغة Rust من المبادئ الأولى (آلية التقاط المتغيرات في `FnOnce`/`FnMut`/`Fn` ودلالات حاجز `black_box`)، ثم نطبّق منهجية **Top-Down (TMA)** وفرز عدّادات **`perf`** وضبط ضوضاء القياس، وأخيرًا نقارن أدوات التحليل في Rust.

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

### تفكيك صياغة Rust من المبادئ الأولى (إغلاقات `FnOnce`/`FnMut`/`Fn` وحاجز `black_box`)

كتابة دوال قياس (`Bencher::iter`) أو دوال عامة عالية الأداء تتطلب فهم ما يولّده المترجم لكل إغلاق (`Closure`) وحاجز تحسين:

- **كيف يترجم المترجم الإغلاق إلى `struct` مجهول؟** يولّد المترجم لكل إغلاق نوعًا فريدًا مجهول الاسم يحوي المتغيرات الملتقَطة كحقول، ويطبّق عليه أوسع سمة ممكنة من الهرمية **`Fn: FnMut: FnOnce`**:
  - **`FnOnce` (`self` بالملكية):** يستهلك الإغلاق نفسه؛ يلتقط المتغير بالملكية (`Move`) فلا يمكن استدعاؤه إلا **مرة واحدة** (مثل إغلاق ينقل `Vec` إلى `drop` أو دالة مستهلِكة).
  - **`FnMut` (`&mut self`):** يلتقط المتغير باستعارة حصرية `&mut T` (أو يعدّل حالة داخلية)؛ يمكن استدعاؤه **مرات عديدة متتالية** كما تفعل حلقة القياس `b.iter(...)`، لكنه يمنع نقل ملكية متغير ملتقَط (`E0507`) لأن التكرار الثاني سيجده مُستهلكًا!
  - **`Fn` (`&self`):** يلتقط المتغيرات باستعارة مشتركة `&T` فقط؛ يمكن استدعاؤه مرارًا وحتى بالتوازي عبر خيوط متعددة.
- **دلالات `std::hint::black_box::<T>(dummy: T) -> T` (وحدود التشبيه):** هي دالة محايدة تُدخل حاجز تحسين مبهم (`Optimization Barrier`) يخبر LLVM: «افترض أن أي كود خارجي قد يقرأ/يكتب هذه القيمة»، فتمنع **Constant Folding** و **Dead-Code Elimination** ورفع الحساب خارج الحلقة (**LICM**).
  - **أين ينكسر التشبيه؟** `black_box` **ليست** حاجز ذاكرة للمعالج (`Memory Fence` مثل `fence(SeqCst)` أو `mfence`)، و**لا تُفرّغ الكاش**، و**لا تمنع إعادة ترتيب التعليمات داخل المعالج** (`Out-of-Order Execution`)؛ أثرها محصور في محسّن المترجم فقط.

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

# توليد خريطة اللهب (Flamegraph) وتتبّع عدّادات العتاد بـ perf على Linux:
cargo flamegraph --profile profiling --bin my-service
perf stat -e cycles,instructions,branches,branch-misses,L1-dcache-load-misses,LLC-load-misses,dTLB-load-misses \
  ./target/profiling/my-service

# على معالجات Intel الحديثة: فرز Top-Down المستوى الأول مباشرة:
perf stat -M TopdownL1 ./target/profiling/my-service

# للتحليل المستمر في الإنتاج (Continuous Profiling) بدون DWARF ثقيل، أبقِ مؤشر الإطار (Frame Pointer):
RUSTFLAGS="-C force-frame-pointers=yes" cargo build --profile profiling

# فحص تعليمات التجميع المولّدة لدالة محددة (للتحقق من Inlining أو SIMD):
cargo asm --lib -p level-07-performance sum_squares
```

> **تطبيق عملي قابل للتشغيل:** جرّب قياسات `criterion` الجاهزة في [`layout_and_hot_path.rs`](../examples/level-07-performance/benches/layout_and_hot_path.rs) و [`simd_benchmarks.rs`](../examples/level-07-performance/benches/simd_benchmarks.rs) و [`scanner_benchmarks.rs`](../examples/level-07-performance/benches/scanner_benchmarks.rs)، وشغّل مثال التحليل [`profiling_workload.rs`](../examples/level-07-performance/examples/profiling_workload.rs):
> ```bash
> cargo bench --manifest-path examples/Cargo.toml -p level-07-performance
> cargo run --manifest-path examples/Cargo.toml -p level-07-performance --profile profiling --example profiling_workload -- 25
> ```
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق دالة القياس الدقيق `measure_ns_per_iter` بـ `black_box` و `Instant` في [`ex-07-perf-swar`](../exercises/ex-07-perf-swar/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-07-perf-swar`.

### خطأ قريب (Near-Miss)

```rust
use std::hint::black_box;

fn run_bench<F: FnMut() -> u64>(mut f: F) -> u64 {
    let mut acc = 0u64;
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

**لماذا يفشل؟** حلقة القياس (`FnMut`) تستدعي الإغلاق مرارًا؛ تمرير `data` بالملكية (`black_box(data)`) ينقلها في التكرار الأول فيمنعه المترجم (`E0507`). **انتبه:** اتباع اقتراح المترجم بكتابة `data.clone()` داخل الحلقة **يفسد القياس** لأنه يقيس تخصيص الـ Heap والنسخ في كل دورة بدل الخوارزمية! الحل الصحيح هو استعارة البيانات **`black_box(&data)`** للقراءة، أو استخدام **`Bencher::iter_batched`** عندما تتطلب الدالة ملكية أو تعديلًا على المدخلات في كل دورة.

---

## منهجية Top-Down (`TMA`)، فرز `perf`، وضبط الضوضاء

### 1. التحليل المعماري من الأعلى للأسفل (`Top-Down Microarchitecture Analysis`)

في كل دورة ساعة يملك المعالج عددًا ثابتًا من **خانات خط الأنابيب (`Pipeline Slots`، مثلًا 4–6 خانات/دورة)**؛ تقسّم منهجية **Intel TMA** كل خانة ضائعة أو مستغلّة إلى أربع فئات رئيسية متكاملة (مجموعها 100%):

| الفئة (`TMA Level 1`) | ماذا تعني في خط الأنابيب؟ | مؤشرات `perf` الكاشفة | العلاج العملي في Rust |
| --- | --- | --- | --- |
| **1. Retiring** | عمليات دقيقة (`uOps`) نُفّذت وأُغلقت بنجاح | `IPC` مرتفع (`> 2.5`) مع قلة الإخفاقات | الهدف الأعلى؛ إن ظل الكود بطيئًا فقلّل عدد التعليمات بـ **SIMD** أو خوارزمية أفضل |
| **2. Bad Speculation** | خانات أُهدرت بسبب تنبؤ تفرّع خاطئ أو مسح خط الأنابيب (`Machine Clear`) | ارتفاع `branch-misses` (`> 2–5%`) | استبدال التفرّع بكود بلا تفرّع (`Branchless` / `CMOV` / LUT / Bitmasks) أو فرز المدخلات |
| **3. Frontend Bound** | الواجهة الأمامية عاجزة عن تزويد الواجهة الخلفية بالتعليمات | إخفاقات `L1-icache-load-misses` و `iTLB-load-misses` | وسم مسارات الأخطاء بـ `#[cold]`، تجنّب الإفراط في `#[inline(always)]`، واستخدام **PGO** |
| **4. Backend Bound** | الواجهة الخلفية مسدودة: إما **Memory Bound** (انتظار L1/L2/L3/DRAM/TLB) أو **Core Bound** (ازدحام وحدات التنفيذ/سلاسل التبعية) | `IPC` منخفض (`< 1.0`) + ارتفاع `LLC-load-misses` أو `dTLB-load-misses` | لـ **Memory Bound**: `SoA`، تقليص الهياكل، تجنّب خطوات قوى 2؛ لـ **Core Bound**: كسر سلاسل التبعية بمجمّعات متعددة (`ILP`) |

### 2. ضبط الضوضاء وقابلية التكرار (`Benchmark Noise Control`)

قياس ميكروي بفارق ±5% يصبح عديم القيمة إذا غطّته ضوضاء النظام. قبل اعتماد أي نتيجة `criterion`، ثبّت البيئة بأربع خطوات:

1. **تثبيت التردد ومنع Turbo Boost:** تقلّب التردد الديناميكي يغيّر الزمن بنسبة 20–40%؛ اضبط الحاكم على `performance` وعطّل Turbo Boost مؤقتًا على Linux (`cpupower frequency-set -g performance` و `echo 1 | sudo tee /sys/devices/system/cpu/intel_pstate/no_turbo`).
2. **تثبيت النواة (`Core Pinning`) وعزل SMT:** ثبّت العملية على نواة فيزيائية محددة عبر **`taskset -c 2 cargo bench ...`** لمنع ترحيل الخيط بين الأنوية وفقدان الكاش الساخن، وتجنّب تشغيل أعباء ثقيلة على الخيط الشقيق (Hyper-Threading / SMT).
3. **التسخين (`Warmup`) وتوزيع الإحصاءات:** تجاهل الدورات الأولى قبل استقرار الكاش ومتنبّئ التفرّعات، واعتمد **الوسيط (`Median`) والمدى الربيعي (`IQR`)** بدل المتوسط الحسابي الذي تشوّهه قفزات مقاطعات النظام (`OS Interrupts`).
4. **فحص التجميع لا الزمن وحده:** تغيير بسيط في تخطيط الكود قد يزيح محاذاة حلقة (`32B Loop Alignment`) فيغيّر السرعة بـ 5% دون تحسين خوارزمي؛ تحقّق دائمًا بـ `cargo-show-asm` و `perf stat`.

```rust
use std::hint::black_box;
use std::time::Instant;

// نموذج مبسّط لقياس مضبوط الضوضاء: تسخين (Warmup) ثم حساب الوسيط (Median) بدل المتوسط
fn median_ns<F: FnMut()>(warmup: u32, samples: usize, mut f: F) -> u128 {
    for _ in 0..warmup {
        f();
    }
    let mut times = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        f();
        times.push(t0.elapsed().as_nanos());
    }
    times.sort_unstable();
    times[times.len() / 2]
}

fn main() {
    let data: Vec<u64> = (1..=4_096).collect();
    let med = median_ns(5, 15, || {
        let s: u64 = black_box(&data).iter().map(|&x| x.wrapping_mul(x)).sum();
        black_box(s);
    });
    assert!(med < 10_000_000); // أقل من 10ms حتى في وضع debug
    println!("median = {med} ns");
}
```

## مقارنة أدوات القياس والتحليل في Rust

| الأداة / الميزة | نوع الاختناق الذي تكشفه | كيف تفسّر نتيجتها؟ |
| --- | --- | --- |
| **`cargo flamegraph` (`perf`)** | استهلاك المعالج (CPU Hotspots) | كلما كان الشريط **أعرض أفقيًا** استهلكت الدالة وقتًا أطول (الارتفاع = عمق الاستدعاء فقط) |
| **`perf stat`** | اختناقات العتاد (`TMA`, `IPC`, `cache-misses`, `branch-misses`) | `IPC < 1` + `LLC-load-misses` مرتفع = **Memory Bound**؛ `branch-misses` مرتفع = **Bad Speculation** |
| **`criterion`** (`Throughput::Bytes` / `iter_batched`) | قياس زمن وإنتاجية دالة واحدة (Microbenchmark) | يقيس `ns/iter` و `GiB/s` (مع `Throughput::Bytes`) ويعزل زمن التهيئة عبر `iter_batched` |
| **`cargo-show-asm`** | فحص التجميع المولّد (LLVM Assembly / IR) | يتحقق فعليًا هل نجح الـ Inlining أو Auto-Vectorization دون تخمين |
| **`dhat` / `heaptrack`** | عدد وحجم التخصيصات في الـ Heap | يكشف الدوال التي تخصّص `String`/`Vec` داخل الحلقات الساخنة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `Throughput::Bytes` و `Bencher::iter_batched` في `criterion`؟** ضبط `group.throughput(Throughput::Bytes(payload.len() as u64))` يحوّل الزمن الخام إلى سرعة تدفّق (`MiB/s` / `GiB/s`) قابلة للمقارنة عبر أحجام مدخلات مختلفة؛ أما `b.iter_batched(|| setup(), |input| work(input), BatchSize::SmallInput)` فيفصل زمن بناء/نسخ البيانات (`setup`) عن زمن القياس الفعلي (`work`).
- **لماذا `debug = true` و `RUSTFLAGS="-C force-frame-pointers=yes"`؟** بدون رموز التصحيح (DWARF) ستظهر Flamegraph عناوين سداسية عشرية غامضة بدل أسماء الدوال؛ وفي بيئات الإنتاج (Continuous Profiling عبر `perf` أو eBPF) يتيح `-C force-frame-pointers=yes` تتبّع مكدس الاستدعاءات بتكلفة شبه صفرية (~1%) دون الحاجة لفك DWARF الثقيل.
- **متى يُضلّلك Microbenchmark؟** قياس دالة على بيانات صغيرة ملائمة لـ L1 Cache (مثلًا 1 KiB) قد يعطي نتائج مثالية تنهار تمامًا في الإنتاج على 100 MiB عندما تضرب `DRAM`؛ قِس دائمًا على أحجام بيانات واقعية وتحقق من التجميع بـ `cargo-show-asm`.

## خطأ شائع

> **الخطأ:** قياس الأداء بـ `cargo run` (وضع `debug`) واستنتاج أن المكررات أو التجريدات بطيئة.
> **التصحيح:** وضع `debug` يُعطّل التحسينات والـ Inlining ويفعّل فحوصات الفيضان، فقد يكون أبطأ بـ **10×–50×** من `--release`! لا تُجرِ أي قياس أداء أبدًا إلا بـ `--release` (أو `--profile profiling`).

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

- قِس دائمًا بـ `--release` (أو `--profile profiling` مع `debug = true` و `force-frame-pointers=yes`) وثبّت التردد والنواة (`taskset`) قبل المقارنة.
- طبّق **Top-Down (`TMA`)** عبر `perf stat` لتمييز **Bad Speculation** و **Frontend Bound** و **Backend (Memory/Core) Bound** بدل التخمين.
- افهم التقاط **`FnMut`** لتجنب `data.clone()` المدمّر داخل حلقات القياس، واستخدم **`std::hint::black_box`** كحاجز تحسين لا كحاجز ذاكرة عتادي.

**المصادر:** Brendan Gregg — *Systems Performance (2nd ed.)*، Ahmad Yasin — *A Top-Down Method for Performance Analysis and Counters Architecture (ISPASS 2014)*، [*The Rust Performance Book (Profiling & Benchmarking)*](https://nnethercote.github.io/perf-book/)، توثيق [`criterion`](https://bheisler.github.io/criterion.rs/book/) و [`cargo-flamegraph`](https://github.com/flamegraph-rs/flamegraph) | **السابق:** [7.1 تخطيط الذاكرة، محلية الكاش، التشارك الزائف، و `SoA` مقابل `AoS`](01-memory-layout-and-cache-locality.md) | **التالي:** [7.3 التحسين الصفري التخصيص والمسارات الساخنة](03-zero-allocation-and-hot-paths.md)
