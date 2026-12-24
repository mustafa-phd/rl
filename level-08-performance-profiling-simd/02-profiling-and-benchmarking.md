# 8.2 التحليل (Profiling) والقياس الدقيق (`perf`, Flamegraphs, `criterion`)

قاعدة الأداء الأولى هي **"قِس أولًا، لا تُخمّن أبدًا"**: تحسين دالة لا تستهلك إلا 2% من وقت المعالج مضيعة للوقت؛ استخدم منهجية **التحليل المعماري من الأعلى للأسفل (`Top-Down Microarchitecture Analysis`)** مع **`perf`** و **Flamegraphs** لتحديد سبب توقف خط الأنابيب في وضع `--release`، ثم استخدم **`criterion`** مع **`std::hint::black_box`** وضبط الضوضاء لإثبات التحسّن إحصائيًا بلا خداع من محسّن LLVM.

**خريطة الدرس:** نبدأ بتفكيك صياغة Rust من المبادئ الأولى (آلية التقاط المتغيرات في `FnOnce`/`FnMut`/`Fn`، دلالات حاجز `black_box`، والحساب الالتفافي `wrapping_mul`/`wrapping_add`)، ثم نطبّقها في مثال عملي محمي بـ `black_box` و `criterion`، ثم ننتقل إلى منهجية **Top-Down (TMA)** وفرز عدّادات **`perf`** وضبط ضوضاء القياس، وأخيرًا نقارن أدوات التحليل في Rust.

## تفكيك صياغة Rust من المبادئ الأولى (إغلاقات `FnOnce`/`FnMut`/`Fn` وحاجز `black_box`)

كتابة دوال قياس (`Bencher::iter`) أو دوال عامة عالية الأداء تتطلب فهم ما يولّده المترجم لكل إغلاق (`Closure`) وحاجز تحسين:

- **كيف يترجم المترجم الإغلاق إلى `struct` مجهول؟** يولّد المترجم لكل إغلاق نوعًا فريدًا مجهول الاسم يحوي المتغيرات الملتقَطة كحقول، ويطبّق عليه أوسع سمة ممكنة من الهرمية **`Fn: FnMut: FnOnce`**:
  - **`FnOnce` (`self` بالملكية):** يستهلك الإغلاق نفسه؛ يلتقط المتغير بالملكية (`Move`) فلا يمكن استدعاؤه إلا **مرة واحدة** (مثل إغلاق ينقل `Vec` إلى `drop` أو دالة مستهلِكة).
  - **`FnMut` (`&mut self`):** يلتقط المتغير باستعارة حصرية `&mut T` (أو يعدّل حالة داخلية)؛ يمكن استدعاؤه **مرات عديدة متتالية** كما تفعل حلقة القياس `b.iter(...)`، لكنه يمنع نقل ملكية متغير ملتقَط (`E0507`) لأن التكرار الثاني سيجده مُستهلكًا!
  - **`Fn` (`&self`):** يلتقط المتغيرات باستعارة مشتركة `&T` فقط؛ يمكن استدعاؤه مرارًا وحتى بالتوازي عبر خيوط متعددة.
- **لماذا `fn sample_loop<F: FnMut() -> u64>(mut f: F)` بالتعميم الساكن بدل `&mut dyn FnMut()`؟**
  - تمرير **`mut f: F`** يُفعّل **الإرسال الساكن والتخصيص الأحادي (`Static Dispatch & Monomorphization`)**: يولّد المترجم نسخة مخصّصة من `sample_loop` لنوع الإغلاق المحدد ويستطيع **تضمين جسم الإغلاق (`Inlining`)** مباشرةً داخل الحلقة بلا أي تكلفة استدعاء.
  - أما **`&mut dyn FnMut() -> u64`** فيفرض **إرسالًا ديناميكيًا عبر جدول دوال (`vtable Indirect Call`)** يمنع التضمين ويُضيف عبء قفزة غير مباشرة وتنبؤ تفرّع في كل تكرار، وهو عبء كافٍ لتشويه قياس ميكروي لعمليات تستغرق بضع نانوثوانٍ!
- **دلالات `std::hint::black_box::<T>(dummy: T) -> T` (وحدود التشبيه):** هي دالة محايدة تُدخل حاجز تحسين مبهم (`Optimization Barrier`) يخبر LLVM: «افترض أن أي كود خارجي قد يقرأ/يكتب هذه القيمة»، فتمنع **Constant Folding** و **Dead-Code Elimination** ورفع الحساب خارج الحلقة (**LICM**).
  - **أين ينكسر التشبيه؟** `black_box` **ليست** حاجز ذاكرة للمعالج (`Memory Fence` مثل `fence(SeqCst)` أو `mfence`)، و**لا تُفرّغ الكاش**، و**لا تمنع إعادة ترتيب التعليمات داخل المعالج** (`Out-of-Order Execution`)؛ أثرها محصور في محسّن المترجم فقط.
- **الحساب الالتفافي (`wrapping_mul` / `wrapping_add`):** يُجري الضرب والجمع بمقياس $2^{64}$ دون فحص فيضان ولا `panic!` في وضع `debug`، ما يحفظ حتمية دوال القياس والاختبار عبر وضعَي `debug` و `--release` معًا.

## مثال عملي: قياس دقيق يتجنب خداع Dead-Code Elimination عبر `black_box`

```rust
use std::hint::black_box;
use std::time::Instant;

fn sum_squares(xs: &[u64]) -> u64 {
    // نستخدم fold مع wrapping_add بدل .sum() لأن .sum() يطلق panic! عند الفيضان في وضع debug
    xs.iter()
        .map(|&x| x.wrapping_mul(x))
        .fold(0u64, u64::wrapping_add)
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

fn sum_squares(xs: &[u64]) -> u64 {
    xs.iter().map(|&x| x.saturating_mul(x)).sum()
}

fn bench_sum(c: &mut Criterion) {
    let data: Vec<u64> = (1..=10_000).collect();
    c.bench_function("sum_squares_10k", |b| {
        b.iter(|| sum_squares(black_box(&data)))
    });
}
criterion_group!(benches, bench_sum);
criterion_main!(benches);
```

وبعد تثبيت القياس الميكروي عبر `criterion`، تشخّص الأوامر التالية اختناقات العتاد وخرائط اللهب وتجميع الدوال المولَّدة على مستوى النظام:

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
cargo asm --manifest-path examples/Cargo.toml --lib -p level-08-performance sum_squares

# تحليل معماري ساكن للتجميع (Port Pressure والإنتاجية وسلاسل التبعية) دون تشغيل المعالج الهدف:
cargo asm --manifest-path examples/Cargo.toml --lib -p level-08-performance sum_squares | llvm-mca -mcpu=znver4

# بديل حديث لـ cargo-flamegraph يعمل بسلاسة على Linux و macOS مع واجهة Firefox Profiler:
samply record ./target/profiling/my-service

# محاكاة حتمية لإخفاقات الكاش والتعليمات (مناسبة لبوابات CI الخالية من ضوضاء العتاد):
valgrind --tool=cachegrind --cache-sim=yes ./target/profiling/my-service
```

> **تطبيق عملي قابل للتشغيل:** جرّب قياسات `criterion` الجاهزة في [`layout_and_hot_path.rs`](../examples/level-08-performance/benches/layout_and_hot_path.rs) و [`simd_benchmarks.rs`](../examples/level-08-performance/benches/simd_benchmarks.rs) و [`scanner_benchmarks.rs`](../examples/level-08-performance/benches/scanner_benchmarks.rs)، وشغّل مثال التحليل [`profiling_workload.rs`](../examples/level-08-performance/examples/profiling_workload.rs):
> ```bash
> cargo bench --manifest-path examples/Cargo.toml -p level-08-performance
> cargo run --manifest-path examples/Cargo.toml -p level-08-performance --profile profiling --example profiling_workload -- 25
> ```

- **مختبر بداية عملي (`Starter Lab`):** طبّق دالة القياس الدقيق `measure_ns_per_iter` بـ `black_box` و `Instant` في [`ex-08-perf-swar`](../exercises/ex-08-perf-swar/src/zero_copy.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar`.

### خطأ قريب (Near-Miss)

```rust
// ❌ الإغلاق يلتقط مرجعًا متغيّرًا `&mut latencies`؛ قراءة المتجه قبل انتهاء استخدام الإغلاق مرفوضة (E0502)
fn main() {
    let mut latencies = Vec::with_capacity(8);
    let mut record = |ns: u64| latencies.push(ns);
    record(120);
    println!("count={}", latencies.len()); // خطأ ترجمة E0502: cannot borrow `latencies` as immutable because it is also borrowed as mutable
    record(145);
}
```

**لماذا يفشل؟** إغلاق `FnMut` الذي يعدّل `latencies` يحتجز استعارةً حصريةً `&mut latencies` طوال فترة حياته (حتى آخر استدعاء لـ `record`)؛ لذا تمنع قواعد الاستعارة قراءة `latencies.len()` بين استدعاءَين (`E0502`).

**التصحيح:** أتمّ جميع استدعاءات `record(...)` قبل فحص `latencies`، أو مرّر `&mut latencies` كمعامل صريح إلى الإغلاق بدل التقاطه (`|buf: &mut Vec<u64>, ns: u64| buf.push(ns)`). وتذكّر عند قياس دوال تستهلك المدخلات في `criterion` استخدام **`Bencher::iter_batched`** لفصل التهيئة عن القياس بدل نسخ البيانات داخل الحلقة.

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

#### مخطط معماري: شجرة فرز خانات خط الأنابيب (`Top-Down TMA`) وحاجز `black_box`

```text
                      Pipeline Slots (4-6 uOps / Cycle)
                                      |
          +---------------------------+---------------------------+
          | (uOp issued?)                                         | (Not issued)
          v                                                       v
    [Issued uOps]                                         [Not Issued]
      /       \                                             /        \
     v         v                                           v          v
[Retiring]  [Bad Speculation]                     [Frontend Bound]  [Backend Bound]
 (هدفنا!)    (Branch Miss / Clear)                 (I-Cache / iTLB)   /          \
              -> Branchless / CMOV                  -> #[cold]/PGO   v            v
                                                              [Memory Bound]  [Core Bound]
                                                               (SoA/Padding)   (ILP / SIMD)

  دور std::hint::black_box (حاجز مترجم فقط — ليس Memory Fence):
  input --> black_box(&data) --> [LLVM Optimizer يمنع Constant Folding & DCE] --> sum_squares() --> black_box(res)
```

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
        let s: u64 = black_box(&data)
            .iter()
            .map(|&x| x.wrapping_mul(x))
            .fold(0u64, u64::wrapping_add);
        black_box(s);
    });
    assert!(med < 10_000_000); // أقل من 10ms حتى في وضع debug
    println!("median = {med} ns");
}
```

## مقارنة أدوات القياس والتحليل في Rust

| الأداة / الميزة | نوع الاختناق الذي تكشفه | كيف تفسّر نتيجتها؟ |
| --- | --- | --- |
| **`cargo flamegraph` (`perf`)** | استهلاك المعالج (On-CPU Hotspots) | كلما كان الشريط **أعرض أفقيًا** استهلكت الدالة وقتًا أطول (الارتفاع = عمق الاستدعاء فقط) |
| **`samply`** | بديل حديث لـ `cargo-flamegraph` على **macOS و Linux** | يسجّل عينات منخفضة العبء ويفتحها تفاعليًا في **Firefox Profiler** (يدعم خرائط اللهب، الجداول الزمنية، والخيوط المتعددة) |
| **`perf stat`** | اختناقات العتاد (`TMA`, `IPC`, `cache-misses`, `branch-misses`) | `IPC < 1` + `LLC-load-misses` مرتفع = **Memory Bound**؛ `branch-misses` مرتفع = **Bad Speculation** |
| **`perf record` + `perf annotate` (`PEBS`/`LBR`)** | إسناد دقيق لتعليمة التجميع المسبّبة للإخفاق | يزيل انزلاق المؤشر (`Skid`) عبر `:pp`/`:ppp` ويكشف المسار الفعلي عبر LBR |
| **`llvm-mca`** | تحليل معماري ساكن للتجميع (**`Port Pressure`** وسلاسل التبعية) | يحسب الإنتاجية النظرية (`RThroughput`) وضغط منافذ التنفيذ لأي معمارية (`-mcpu=...`) دون الحاجة لامتلاك المعالج الهدف |
| **`valgrind --tool=cachegrind`** | محاكاة **حتمية** للتعليمات وإخفاقات L1/LL Cache (`Ir`, `D1mr`, `LLmr`) | نتائج متطابقة 100% بلا ضوضاء تردد أو جدولة — مثالي لبوابات **CI** لرصد تراجع الأداء والكاش |
| **`offcputime` (eBPF) / `perf sched`** | زمن الانتظار خارج المعالج (`Off-CPU`: `futex`، I/O، جدولة) | يكشف لماذا يبلغ الكمون 200ms بينما استهلاك CPU لا يتجاوز 5% |
| **`criterion`** (`Throughput::Bytes` / `iter_batched`) | قياس زمن وإنتاجية دالة واحدة (Microbenchmark) | يقيس `ns/iter` و `GiB/s` (مع `Throughput::Bytes`) ويعزل زمن التهيئة عبر `iter_batched` |
| **`cargo-show-asm`** | فحص التجميع المولّد (LLVM Assembly / IR) | يتحقق فعليًا هل نجح الـ Inlining أو Auto-Vectorization دون تخمين |
| **`dhat-rs` / `heaptrack`** | عدد وحجم التخصيصات في الـ Heap وذروتها | يكشف الدوال التي تخصّص `String`/`Vec` داخل الحلقات الساخنة (`t-gmax` و `t-end`) |

## التحليل المتقدم للإنتاج: `Off-CPU`، `PEBS`/`LBR`، `dhat-rs`، كمون الذيل، و `PGO` + `BOLT`

### 1. التحليل خارج المعالج (`Off-CPU Profiling`)

محلّل On-CPU التقليدي لا يأخذ عينات إلا من الخيوط الجارية على نواة؛ إذا توقّفت خدمة عن الاستجابة بسبب **تنازع قفل (`futex` / `Mutex`)** أو **انتظار إدخال/إخراج (`epoll`/`read`)** أو **طابور المجدوِل (`Scheduler Runqueue`)** فستظهر Flamegraph شبه فارغة!

```bash
# تتبّع أين تنام الخيوط خارج المعالج بـ eBPF (حزمة bcc / bpftrace):
sudo offcputime-bpfcc -df -p $(pgrep my-service) 10 | flamegraph.pl --color=io --title="Off-CPU" > offcpu.svg

# أو عبر perf sched لقياس تأخير المجدوِل (Scheduler Wait Latency) دون eBPF:
sudo perf sched record -p $(pgrep my-service) -- sleep 10
sudo perf sched latency
```

### 2. الإسناد الدقيق للتعليمات: `perf record` و `perf annotate` مع `PEBS` و `LBR`

في أخذ العينات العادي، يتأخر إشعار المقاطعة عدة تعليمات بعد التعليمة التي سبّبت الإخفاق (**Instruction Skid**)، فيُنسَب إخفاق الكاش للسطر التالي خطأً! الحل هو تفعيل **PEBS** (أخذ عينات دقيق على Intel عبر `:pp` أو `:ppp`) و **LBR** (سجل آخر الفروع العتادي `-b` / `--call-graph lbr` لتسجيل مكدس الاستدعاءات بتكلفة شبه صفرية):

```bash
# تسجيل عينات دقيقة (PEBS :ppp) مع سجل الفروع الأخير (LBR):
perf record -e cycles:ppp,LLC-load-misses:pp --call-graph lbr ./target/profiling/my-service

# عرض نسب الإخفاق ملتصقة مباشرةً بكل تعليمة تجميع وسطر Rust:
perf annotate --stdio -s sum_squares
```

### 3. تحليل تخصيصات الكومة بدقة عبر `dhat-rs`

لمعرفة **عدد** التخصيصات وحجمها التراكمي والذروة اللحظية (`t-gmax`) ومكان كل تخصيص في الكومة، غلّف المخصّص العام بـ **`dhat`** خلف ميزة اختيارية (`--features dhat-heap`) ثم افتح ملف `dhat-heap.json` الناتج في عارض DHAT:

```rust
// [خارجي: يتطلب حزمة dhat في Cargo.toml تحت ميزة اختيارية مثل dhat-heap]
#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn main() {
    #[cfg(feature = "dhat-heap")]
    let _profiler = dhat::Profiler::new_heap();

    let mut out = Vec::new();
    for i in 0..10_000u32 {
        out.push(format!("req-{i}")); // سيُظهر dhat هنا 10,000 تخصيص Heap بدقة السطر!
    }
    std::hint::black_box(&out);
}
```

### 4. كمون الذيل (`p99` / `p999`) وفخّ الإغفال المنسّق (`Coordinated Omission`)

في الخوادم الإنتاجية، متوسط الزمن (`Mean`) عديم الفائدة: إذا كان 99% من الطلبات يستغرق `1ms` و 1% يستغرق `500ms` (بسبب توقّف `fsync` أو تنازع قفل)، فالمتوسط يبدو مقبولًا (`~6ms`) بينما **`p99 = 500ms`** يدمّر تجربة المستخدم!

- **فخّ الإغفال المنسّق (`Coordinated Omission`):** يحدث عندما يستخدم مولّد الحمل **حلقة مغلقة (`Closed-Loop`)** لا تُرسل الطلب التالي إلا بعد وصول رد الطلب السابق. إذا تجمّد الخادم لثانية واحدة، يتوقف مولّد الحمل أيضًا عن الإرسال، فيُسجّل **طلبًا واحدًا بطيئًا فقط** بدل مئات الطلبات التي كانت ستنتظر في الطابور في الواقع — فتُخفي الأداة أسوأ انقطاعات `p999`!
- **الحل الهندسي:** استخدم **جدول وصول مفتوح الحلقة (`Open-Loop Arrival Schedule`)** يقيس زمن الاستجابة بدءًا من **موعد الإرسال المجدوَل** لا موعد البدء الفعلي، وسجّل التوزيع داخل **`HdrHistogram`** لحساب `p50`/`p99`/`p999`/`p9999` بدقة ثابتة وذاكرة محدودة.

### 5. التحسين الموجَّه بالملف الشخصي (`PGO`) وإعادة التخطيط بعد الربط (`BOLT`)

بعد استنفاد تحسينات الخوارزميات والذاكرة، يرفع **`PGO`** و **`BOLT`** أداء الثنائيات الضخمة (المحلّلات، المترجمات، قواعد البيانات) بنسبة **10%–25%** عبر تحسين `L1 I-Cache` و `iTLB` ومتنبّئ التفرعات:

```bash
# 1) PGO (Profile-Guided Optimization): بناء مُراقَب -> تشغيل حمل واقعي -> دمج -> إعادة بناء
RUSTFLAGS="-Cprofile-generate=/tmp/pgo-data" cargo build --release
./target/release/my-service --realistic-workload
llvm-profdata merge -o /tmp/pgo-data/merged.profdata /tmp/pgo-data
RUSTFLAGS="-Cprofile-use=/tmp/pgo-data/merged.profdata" cargo build --release

# 2) BOLT (Post-Link Binary Layout Optimization): إعادة ترتيب الكتل الأساسية على الثنائي النهائي باستخدام LBR
RUSTFLAGS="-Cprofile-use=/tmp/pgo-data/merged.profdata -Clink-arg=-Wl,--emit-relocs" cargo build --release
perf record -e cycles:u -j any,u -o /tmp/perf.data -- ./target/release/my-service --realistic-workload
perf2bolt -p /tmp/perf.data -o /tmp/perf.fdata ./target/release/my-service
llvm-bolt ./target/release/my-service -o ./target/release/my-service.bolt \
  -data=/tmp/perf.fdata -reorder-blocks=ext-tsp -reorder-functions=hfsort -split-functions
```

### 6. الجسر الأمني: من القياس الإحصائي إلى كشف تسريب التوقيت التشفيري (`dudect`)

نفس الانضباط الإحصائي الذي نطبّقه هنا لعزل ضوضاء القياس في `criterion` (مقارنة توزيعَين، قصّ القيم الشاذة، واختبار الفرضيات) هو بالضبط الأساس الذي تبني عليه أداة **`dudect`** (وحزمة **`dudect-bencher`** في Rust) لاختبار ما إذا كانت دالة تشفيرية **ثابتة الزمن (`Constant-Time`)** فعلًا على العتاد الحقيقي:

- **كيف تعمل `dudect`؟** تُمرّر فئتَين من المدخلات بترتيب عشوائي متداخل (مثلًا مفتاح ثابت مقابل مفاتيح عشوائية) وتقيس دورات التنفيذ عبر `rdtsc`/`cntvct_el0`، ثم تحسب إحصائية **اختبار Welch's t-test** بين التوزيعَين.
- **حكم النتيجة:** تجاوز **`|t| > 4.5`** يثبت إحصائيًا (احتمال الصدفة `< 0.001%`) وجود **تسرّب توقيت يعتمد على السر** بسبب تفرّع خفي أو إخفاق كاش أو تحويل LLVM لقناع إلى فرع. راجع [9.2 التشفير الثابت الزمن](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md) و [11.2 تخفيفات الذاكرة](../level-11-reverse-engineering-and-hardening/02-memory-mitigations-and-side-channels.md).

### 7. «ماذا تتوقّع أن ترى» — جدول مرجعي توضيحي لقياسات المستوى 8

عند تشغيل قياسات `criterion` المرفقة في `examples/level-08-performance` على معمارية مرجعية محددة (**AMD Ryzen / EPYC Zen 4 (`x86_64`، `AVX2 + PCLMULQDQ`، Linux 6.x، `rustc 1.100.1+ --release`)**)، تعكس النطاقات التالية الترتيب النسبي المتوقع للتحسّن:

| ملف القياس (`cargo bench`) | المجموعة / الحالة | النتيجة المرجعية التقريبية (Zen 4) | نسبة التسريع / الدلالة الهندسية |
| --- | --- | --- | --- |
| `layout_and_hot_path` | `particle_layout_16k` (`aos_update` مقابل `soa_update`) | `~14–22 µs` ← **`~5–8 µs`** | **~2.5×–3.5×** بفضل استبعاد `mass` من سطور L1d وتمكين Auto-Vectorization |
| `layout_and_hot_path` | `hot_path_formatting_1k` (`format_alloc_each_iter` مقابل `string_clear_reuse`) | `~28–45 µs` ← **`~11–16 µs`** | **~2.5×–3.0×** بإزالة 1,000 استدعاء `malloc`/`free` من الحلقة |
| `layout_and_hot_path` | `false_sharing_atomics` (`unpadded_atomics` مقابل `cache_padded_atomics`) | `~700–1,400 µs` ← **`~180–260 µs`** | **~4×–6×** بالقضاء على ارتداد سطر الكاش (`MESI Bouncing`) عبر `align(128)` |
| `scanner_benchmarks` | `structural_scanner_tape` (`naive` ← `swar_u64` ← `simd_64b`) | `~0.45 GiB/s` ← `~1.1 GiB/s` ← **`~2.5–3.8 GiB/s`** | **~5×–8×** بتحويل الفروع البايتية إلى أقنعة `u64` و `PCLMULQDQ` |
| `scanner_benchmarks` | `gigatoken_pretokenizer` (`naive` مقابل `simd_64b`) | `~0.35 GiB/s` ← **`~1.6–2.4 GiB/s`** | **~4.5×–6.5×** عبر تصنيف 64 بايت بجدولَي Nibble وقناع استمرار UTF-8 |
| `scanner_benchmarks` | `simdxml_flat_tape` (`naive` مقابل `simd_64b`) | `~0.40 GiB/s` ← **`~1.8–2.8 GiB/s`** | **~4.5×–7×** عبر أقنعة الوسوم والمحدّدات المزاحة وشريط `Flat Tape` |

> **تنبيه منهجي مهم:** هذه الأرقام **توضيحية مرجعية فقط** لإعطائك حسًّا بمرتبة المقدار (`Order of Magnitude`) ونسب التسريع المتوقعة؛ الأرقام الفعلية تختلف حتمًا باختلاف المعالج (`Zen 4` مقابل `Intel` مقابل `Apple M3` / `AWS Graviton3`)، التردد والحرارة، نظام التشغيل، وإصدار `rustc`/LLVM. اعتمد دائمًا قياسك المحلي تحت نفس بيئة التثبيت.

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

اكتب دالة `p99_latency_ns(samples: &mut [u64]) -> Option<u64>` تفرز عينات زمن الاستجابة في مكانها عبر `sort_unstable()` وتعيد المئين `99` (بطريقة أقرب رتبة `Nearest-Rank` مع إرجاع `None` للشريحة الفارغة)، ثم أثبت في `main` كيف يكشف `p99` قفزة الذيل بينما يخفيها المتوسط الحسابي.

<details>
<summary>الحل المقترح</summary>

```rust
fn p99_latency_ns(samples: &mut [u64]) -> Option<u64> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_unstable();
    let idx = (samples.len() * 99).div_ceil(100).saturating_sub(1);
    Some(samples[idx])
}

fn main() {
    assert_eq!(p99_latency_ns(&mut []), None);

    let mut samples = vec![1_000u64; 98];
    samples.extend([500_000, 600_000]); // 2% عينات ذيل مرتفعة
    let mean = samples.iter().sum::<u64>() / samples.len() as u64;
    let p99 = p99_latency_ns(&mut samples).unwrap();

    assert_eq!(p99, 500_000);
    assert!(mean < 20_000);
    println!("mean={mean} ns, p99={p99} ns");
}
```

</details>

---

- قِس دائمًا بـ `--release` (أو `--profile profiling` مع `debug = true` و `force-frame-pointers=yes`) وثبّت التردد والنواة (`taskset`) قبل المقارنة.
- طبّق **Top-Down (`TMA`)** عبر `perf stat` لتمييز **Bad Speculation** و **Frontend Bound** و **Backend (Memory/Core) Bound** بدل التخمين.
- افهم حدود التقاط **`FnMut`** لتجنب تعارض الاستعارة أو التخصيص داخل حلقات القياس، واستخدم **`std::hint::black_box`** كحاجز تحسين لا كحاجز ذاكرة عتادي.

**المصادر:** [Brendan Gregg — *Systems Performance (2nd ed.)*](https://www.brendangregg.com/systems-performance-2nd-edition-book.html)، [Ahmad Yasin — *A Top-Down Method for Performance Analysis and Counters Architecture (ISPASS 2014)*](https://ieeexplore.ieee.org/document/6844459)، [*The Rust Performance Book (Profiling & Benchmarking)*](https://nnethercote.github.io/perf-book/)، توثيق [`criterion`](https://bheisler.github.io/criterion.rs/book/) و [`cargo-flamegraph`](https://github.com/flamegraph-rs/flamegraph) | **السابق:** [8.1 تخطيط الذاكرة، محلية الكاش، التشارك الزائف، و `SoA` مقابل `AoS`](01-memory-layout-and-cache-locality.md) | **التالي:** [8.3 التحسين الصفري التخصيص والمسارات الساخنة](03-zero-allocation-and-hot-paths.md) | **الدليل:** [دليل المستوى](./README.md)
