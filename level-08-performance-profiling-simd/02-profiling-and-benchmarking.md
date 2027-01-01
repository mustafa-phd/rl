# 8.2 التحليل (Profiling) والقياس الدقيق (`perf`, Flamegraphs, `criterion`)

قاعدة الأداء الأولى هي **"قِس أولًا، لا تُخمّن أبدًا"**: تحسين دالة لا تستهلك إلا 2% من وقت المعالج مضيعة للوقت؛ استخدم منهجية **التحليل المعماري من الأعلى للأسفل (`Top-Down Microarchitecture Analysis`)** مع **`perf`** و**خرائط اللهب (`Flamegraphs`)** لتحديد سبب توقف خط الأنابيب في وضع `--release`، ثم استخدم **`criterion`** مع **`std::hint::black_box`** وضبط الضوضاء لإثبات التحسّن إحصائيًا بلا خداع من محسّن محرّك الترجمة **LLVM**.

**خريطة الدرس:** نبدأ ببرنامج عملي قصير يقيس زمن التنفيذ مع منع المحسّن من حذف الحساب، ثم نشرح كيف يضيع وقت المعالج في خط الأنابيب، ثم الدوال المغلقة للقياس والتعميم الساكن، فالمثال العملي لقياس الوسيط مضبوط الضوضاء وأدوات التحليل على Linux، ونختم بملحق التحصين الإنتاجي.

## نظرة أولى عملية: قياس دالة بدقة ومنع المحسّن من خداعك

**المشكلة:** عند قياس دالة على مدخلات ثابتة في وضع `--release`، قد يحسبها محسّن LLVM وقت الترجمة (**Constant Folding**) أو يحذفها تمامًا (**Dead-Code Elimination**) فتقرأ زمنًا وهميًا يقارب الصفر.

**التشبيه:** فكّر في `std::hint::black_box` كـ **ستار معتم أمام المترجم**: يراه المترجم صندوقًا مجهول المدخلات والمخرجات فيضطر لتنفيذ الحساب كاملًا في كل تشغيل، ويتوقف التشبيه عند العتاد لأن `black_box` حاجز للمترجم فقط وليس `Memory Fence` ولا يفرّغ الذاكرة المخبأة.

<!-- verify: nondeterministic-stdout -->
```rust
#![forbid(unsafe_code)]
use std::{hint::black_box, time::Instant};
fn main() {
    let data: Vec<u64> = (1..=10_000).collect();
    let start = Instant::now();
    let total = black_box(&data)
        .iter()
        .map(|&val| val.wrapping_mul(val))
        .fold(0u64, u64::wrapping_add);
    let result = black_box(total);
    let elapsed = start.elapsed();
    println!("result={result}, elapsed={elapsed:?}");
    // result=333383335000, elapsed=... (يعتمد على العتاد ووضع البناء)
}
```

يحجب `black_box(&data)` المدخل ويحجب `black_box(total)` الناتج عن محسّن LLVM، فيمنع طيّ الثوابت وحذف الشيفرة الميتة بينما تمنع `wrapping_mul` و`wrapping_add` ذعر الفيضان في وضع `debug`. وبعد ضمان قياس صادق، ننتقل إلى منهجية التحليل المعماري من الأعلى للأسفل لنعرف *لماذا* تبطؤ الحلقة على المعالج الفعلي.

## 1. منهجية التحليل من الأعلى للأسفل (Top-Down — `TMA`): كيف يضيع وقت المعالج؟

**المشكلة:** إذا أخبرك المحلّل أن دالةً ما تستهلك 70% من وقت المعالج، كيف تعرف هل السبب انتظار الذاكرة أم أخطاء التنبؤ بالتفرّع أم ازدحام وحدات الحساب؟

**التشبيه:** تخيّل المعالج كخط إنتاج يمرّ فيه 4 إلى 6 عمّال في كل دورة: منهجية **`TMA`** (التحليل المعماري من الأعلى للأسفل) تفرز كل دورة عمل بين إنتاج فعلي، أو عمل أُعيد بسبب خطأ، أو انتظار للتعليمات، أو انتظار للمواد الخام من الذاكرة؛ ويتوقف التشبيه عند اختناقات خارج المعالج (مثل انتظار الأقفال والشبكة) حيث لا تكفي عدّادات المعالج وحدها.

في كل دورة ساعة يملك المعالج عددًا ثابتًا من **خانات خط الأنابيب (`Pipeline Slots`، مثلًا 4–6 خانات/دورة)**؛ تقسّم منهجية **Intel TMA** كل خانة ضائعة أو مستغلّة إلى أربع فئات رئيسية متكاملة (مجموعها 100%، ويُقاس الإنتاج الفعلي بمؤشر **`IPC`** — عدد التعليمات المنفَّذة في كل دورة ساعة):

| الفئة (`TMA Level 1`) | ماذا تعني في خط الأنابيب؟ | مؤشرات `perf` الكاشفة | العلاج العملي في Rust |
| --- | --- | --- | --- |
| **1. الإتمام الفعّال (Retiring)** | عمليات دقيقة (`uOps`) نُفّذت وأُغلقت بنجاح | `IPC` مرتفع (`> 2.5`) مع قلة الإخفاقات | الهدف الأعلى؛ إن ظل الكود بطيئًا فقلّل عدد التعليمات بـ **المعالجة المتجهية (`SIMD`)** أو خوارزمية أفضل |
| **2. Bad Speculation** | خانات أُهدرت بسبب تنبؤ تفرّع خاطئ أو مسح خط الأنابيب (`Machine Clear`) | ارتفاع `branch-misses` (`> 2–5%`) | استبدال التفرّع بكود بلا تفرّع (`Branchless` / `CMOV` / LUT / Bitmasks) أو فرز المدخلات |
| **3. Frontend Bound** | الواجهة الأمامية عاجزة عن تزويد الواجهة الخلفية بالتعليمات | إخفاقات `L1-icache-load-misses` و `iTLB-load-misses` | وسم مسارات الأخطاء بـ `#[cold]`، تجنّب الإفراط في `#[inline(always)]`، واستخدام **التحسين الموجَّه بالملف الشخصي (`PGO`)** |
| **4. Backend Bound** | الواجهة الخلفية مسدودة: **Memory Bound** (انتظار الذاكرة المخبأة أو الذاكرة الرئيسية `DRAM` أو **مخزن ترجمة العناوين `TLB`**) أو **Core Bound** | `IPC` منخفض (`< 1.0`) + ارتفاع إخفاقات **آخر مستوى تخزين مؤقت (`LLC`)** أو `dTLB` | لـ **Memory Bound**: هيكل المصفوفات (`SoA`) وتقليص الهياكل؛ لـ **Core Bound**: مجمّعات متعددة (`ILP`) |

تفرز الشجرة التالية كل خانة في خط أنابيب المعالج إلى فئات `Top-Down TMA` الأربع، ثم تُبيّن أين يقف حاجز `std::hint::black_box`:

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
  input --> black_box(&data) --> [LLVM: يمنع Constant Folding & DCE]
        --> sum_squares() --> black_box(res)
```

## 2. الدوال المغلقة `FnOnce`/`FnMut`/`Fn` والتعميم الساكن `<F: FnMut()>`

**المشكلة:** كيف تكتب دالة قياس تقبل أي شيفرة اختبار وتعيد تشغيلها آلاف المرات دون إضافة كلفة استدعاء ديناميكي تشوّه النتيجة؟

**التشبيه:** التعميم الساكن **`<F: FnMut()>`** يشبه طباعة نسخة مخصّصة من المسار لكل متسابق بحيث لا يتوقف عند نقطة تفتيش في كل لفة، بينما الاستدعاء الديناميكي (`&mut dyn FnMut()`) يضيف نقطة تفتيش غير مباشرة في كل دورة؛ ويتوقف التشبيه إذا احتجت تخزين دوال قياس مختلفة الأنواع داخل قائمة واحدة، فهنا يصبح التوجيه الديناميكي ضروريًا.

عند كتابة دالة قياس تستقبل دالةً مغلقة (`Closure`)، يولّد المترجم لكل دالة مغلقة نوعًا فريدًا يحمل المتغيرات الملتقَطة ويطبّق أوسع سمة من **`Fn: FnMut: FnOnce`**:

- **`FnOnce` (`self`):** تستهلك متغيرًا بالملكية فلا تُستدعى إلا مرة واحدة.
- **`FnMut` (`&mut self`):** تلتقط `&mut T` وتُستدعى مرارًا مثل حلقة `b.iter(...)`، لكنها تمنع قراءة المتغير الملتقَط أثناء حياة الدالة المغلقة (`E0502`).
- **`Fn` (`&self`):** تلتقط `&T` فقط وتُستدعى مرارًا وحتى بالتوازي.

ولذلك نكتب دوال القياس بالتعميم الساكن **`fn median_ns<F: FnMut()>(...)`** (**Static Dispatch & Monomorphization**) لتضمين الدالة المغلقة داخل الحلقة بدل `&mut dyn FnMut()` الذي يضيف قفزة `vtable` غير مباشرة تشوّه القياس الميكروي.

## مثال عملي: قياس مضبوط الضوضاء بالوسيط (`Median`) والتسخين (`Warmup`)

**المشكلة:** قياس تشغيل واحد بـ `Instant` قد يخدعك بسبب برودة الذاكرة المخبأة وتبدّل تردد المعالج ومقاطعات النظام؛ فكيف نضبط القياس إحصائيًا بصفر تبعيات؟

**التشبيه:** فكّر في **تسجيل زمن عدّاء في مضمار**: الجولات الأولى للإحماء (**`Warmup`**) لا تُحسب، ثم نأخذ 15 جولة ونعتمد **الوسيط (`Median`)** بدل المتوسط الحسابي كي لا تشوّه عثرة واحدة (مقاطعة نظام) النتيجة؛ ويتوقف التشبيه عند قياسات الإنتاج الدقيقة حيث نحتاج `criterion` واختبارات التوزيع الإحصائي.

```rust
#![forbid(unsafe_code)]
use std::{hint::black_box, time::Instant};

fn median_ns<R, F: FnMut() -> R>(warmup: u32, samples: usize, mut op: F) -> u128 {
    for _ in 0..warmup {
        let _ = op();
    }
    let mut times: Vec<u128> = (0..samples)
        .map(|_| {
            let start = Instant::now();
            let _ = op();
            start.elapsed().as_nanos()
        })
        .collect();
    times.sort_unstable();
    times[times.len() / 2]
}

let data: Vec<u64> = (1..=4_096).collect();
let median = median_ns(5, 15, || black_box(black_box(&data).iter().sum::<u64>()));
assert!(median < 10_000_000);
```

تستخدم `median_ns<R, F: FnMut() -> R>` التعميم الساكن لتضمين الدالة المغلقة بلا قفزة `vtable`، وتسخّن الذاكرة المخبأة ومتنبّئ التفرعات قبل أخذ العينات، ثم تختار الوسيط بعد `sort_unstable()` حتى لا تُشوّه مقاطعة نظام عابرة النتيجة، فيما يمنع `black_box` طيّ المدخل أو حذف المجموع.

### قياس إحصائي احترافي بـ `criterion` وأدوات التحليل على Linux

**المشكلة:** كيف نثبت إحصائيًا أن تحسينًا معيّنًا في شيفرة مشروع حقيقي أسرع فعلًا وليس مجرد ضوضاء قياس؟

**التشبيه:** حزمة **`criterion`** تعمل كـ **مختبر قياس آلي**: تجري التسخين وتجمع مئات العينات وتقارن التوزيع الجديد بالقديم لتخبرك هل الفارق حقيقي أم ضوضاء؛ ويتوقف التشبيه إذا قست على مدخلات صغيرة جدًا تقبع كلها في `L1d` بينما الإنتاج يضرب `DRAM`.

```rust
// [خارجي: يتطلب حزمة criterion في dev-dependencies]
use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;

fn sum_squares(xs: &[u64]) -> u64 {
    xs.iter().map(|&val| val.saturating_mul(val)).sum()
}

fn bench_sum(crit: &mut Criterion) {
    let data: Vec<u64> = (1..=10_000).collect();
    crit.bench_function("sum_squares_10k", |bencher| {
        bencher.iter(|| sum_squares(black_box(&data)))
    });
}
criterion_group!(benches, bench_sum);
criterion_main!(benches);
```

تُجهّز `bench_sum` مصفوفة الاختبار `data` مرة واحدة خارج `bencher.iter(...)` كي لا يختلط زمن التهيئة بزمن الحساب، ويحمي `black_box(&data)` المدخل من الطيّ في كل دورة بينما يتولى `criterion_group!` و`criterion_main!` تشغيل التقرير الإحصائي عبر `cargo bench`.

وبعد تثبيت القياس الميكروي عبر `criterion`، ابدأ في Linux بأمرين أساسيين لتحديد الدالة الأثقل وقياس عدّادات العتاد (`cargo flamegraph` و`perf stat`) بعد تفعيل رموز التصحيح في ملف `profiling` (أما أوامر التحليل المتقدمة مثل `TopdownL1` و`force-frame-pointers` و`cargo asm` و`llvm-mca` و`samply` و`cachegrind` فستجدها مفصّلةً في الملحق أدناه):

```bash
# في Cargo.toml: [profile.profiling] inherits="release", debug=true, split-debuginfo="packed"
# 1) توليد خريطة اللهب (Flamegraph) لكشف الدوال الأثقل على المعالج:
cargo flamegraph --profile profiling --bin my-service

# 2) قياس عدّادات العتاد (الدورات، التعليمات، التفرعات، إخفاقات الذاكرة المخبأة و dTLB):
perf stat \
  -e cycles,instructions,branches,branch-misses,L1-dcache-load-misses,LLC-load-misses,dTLB-load-misses \
  ./target/profiling/my-service
```

> **تطبيق عملي قابل للتشغيل:** جرّب قياسات `criterion` الجاهزة في [`layout_and_hot_path.rs`](../examples/level-08-performance/benches/layout_and_hot_path.rs) و [`simd_benchmarks.rs`](../examples/level-08-performance/benches/simd_benchmarks.rs) و [`scanner_benchmarks.rs`](../examples/level-08-performance/benches/scanner_benchmarks.rs)، وشغّل مثال التحليل [`profiling_workload.rs`](../examples/level-08-performance/examples/profiling_workload.rs):
> ```bash
> cargo bench --manifest-path examples/Cargo.toml -p level-08-performance
> cargo run --manifest-path examples/Cargo.toml -p level-08-performance --profile profiling --example profiling_workload -- 25
> ```

- **مختبر بداية عملي (`Starter Lab`):** طبّق دالة القياس الدقيق `measure_ns_per_iter` بـ `black_box` و `Instant` في [`ex-08-perf-swar`](../exercises/ex-08-perf-swar/src/zero_copy.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar`.

### خطأ قريب (Near-Miss)

عند جمع عينات زمن التنفيذ عبر دالة مغلقة من نوع `FnMut`، من الشائع محاولة قراءة طول المتجه `latencies` بين استدعاءين للدالة المغلقة نفسها، وهو ما يكسر قواعد الاستعارة الحصرية:

```rust
// ❌ الدالة المغلقة تلتقط `&mut latencies`؛ قراءة المتجه قبل انتهائها مرفوضة (E0502)
let mut latencies = Vec::with_capacity(8);
let mut record = |ns: u64| latencies.push(ns);
// خطأ ترجمة E0502: cannot borrow `latencies` as immutable while borrowed as mutable
record(120);
println!("count={}", latencies.len());
record(145);
```

**لماذا يفشل؟** الدالة المغلقة من نوع `FnMut` التي تعدّل `latencies` تحتجز استعارةً حصريةً `&mut latencies` طوال فترة حياتها (حتى آخر استدعاء لـ `record`)؛ لذا تمنع قواعد الاستعارة قراءة `latencies.len()` بين استدعاءَين (`E0502`).

**التصحيح:** أتمّ جميع استدعاءات `record(...)` قبل فحص `latencies`، أو مرّر `&mut latencies` كمعامل صريح إلى الدالة المغلقة بدل التقاطه (`|buf: &mut Vec<u64>, ns: u64| buf.push(ns)`).

---

## 3. ضبط الضوضاء ومقارنة أدوات التحليل على Linux

قبل اعتماد أي نتيجة `criterion` بفارق ±5%، ثبّت بيئة Linux بأربع خطوات:

1. **تثبيت التردد ومنع Turbo Boost:** اضبط الحاكم على `performance` وعطّل Turbo Boost مؤقتًا (`cpupower frequency-set -g performance` و `echo 1 | sudo tee /sys/devices/system/cpu/intel_pstate/no_turbo`).
2. **تثبيت النواة (`Core Pinning`) وعزل تعدد الخيوط المتزامن (`SMT`):** ثبّت العملية على نواة فيزيائية محددة عبر **`taskset -c 2 cargo bench ...`** لمنع ترحيل الخيط بين الأنوية وفقدان الذاكرة المخبأة الساخنة.
3. **التسخين (`Warmup`) والوسيط (`Median`) والمدى الربيعي (`IQR`):** تجاهل الدورات الأولى قبل استقرار الذاكرة المخبأة ومتنبّئ التفرّعات، وتجنّب المتوسط الحسابي الذي تشوّهه مقاطعات النظام.
4. **فحص التجميع لا الزمن وحده:** تغيير بسيط في تخطيط الكود قد يزيح محاذاة حلقة (`32B Loop Alignment`) فيغيّر السرعة بـ 5% دون تحسين خوارزمي؛ تحقّق دائمًا بـ `cargo-show-asm` و `perf stat`.

| الأداة / الميزة (Linux) | نوع الاختناق الذي تكشفه | كيف تفسّر نتيجتها؟ |
| --- | --- | --- |
| **`cargo flamegraph` (`perf`)** | استهلاك المعالج (`On-CPU Hotspots`) | كلما كان الشريط **أعرض أفقيًا** استهلكت الدالة وقتًا أطول (الارتفاع = عمق الاستدعاء فقط) |
| **`samply`** | بديل حديث لـ `cargo-flamegraph` على **Linux** | يسجّل عينات منخفضة العبء عبر `perf_event_open` ويفتحها تفاعليًا في **Firefox Profiler** (خرائط اللهب، الجداول الزمنية، والخيوط المتعددة) |
| **`perf stat`** | اختناقات العتاد (`TMA`, `IPC`, `cache-misses`, `branch-misses`) | `IPC < 1` + `LLC-load-misses` مرتفع = **Memory Bound**؛ `branch-misses` مرتفع = **Bad Speculation** |
| **`perf record` + `perf annotate`** | إسناد دقيق لتعليمة التجميع المسبّبة للإخفاق (`PEBS` / سجل الفروع الأخيرة `LBR`) | يزيل انزلاق المؤشر (`Skid`) عبر `:pp`/`:ppp` ويكشف المسار الفعلي عبر LBR |
| **`llvm-mca`** | تحليل معماري ساكن للتجميع (**`Port Pressure`** وسلاسل التبعية) | يحسب الإنتاجية النظرية (`RThroughput`) وضغط منافذ التنفيذ لأي معمارية (`-mcpu=...`) |
| **`valgrind --tool=cachegrind`** | محاكاة **حتمية** للتعليمات وإخفاقات L1/LL Cache (`Ir`, `D1mr`, `LLmr`) | نتائج متطابقة 100% بلا ضوضاء تردد أو جدولة — مثالي لبوابات **CI** على Linux |
| **`offcputime` (تتبّع النواة `eBPF`) / `perf sched`** | زمن الانتظار خارج المعالج (`Off-CPU`: `futex`، I/O، جدولة) | يكشف لماذا يبلغ الكمون 200ms بينما استهلاك CPU لا يتجاوز 5% |
| **`criterion`** (`Throughput::Bytes` / `iter_batched`) | قياس زمن وإنتاجية دالة واحدة (Microbenchmark) | يقيس `ns/iter` و `GiB/s` ويعزل زمن التهيئة عبر `iter_batched` |
| **`cargo-show-asm`** | فحص التجميع المولّد (LLVM Assembly / التمثيل الوسيط `IR`) | يتحقق فعليًا هل نجح التضمين المباشر (`Inlining`) أو التحويل المتجهي التلقائي (`Auto-Vectorization`) دون تخمين |
| **`dhat-rs` / `heaptrack`** | عدد وحجم التخصيصات في ذاكرة الكومة (`Heap`) وذروتها | يكشف الدوال التي تخصّص `String`/`Vec` داخل الحلقات الساخنة (`t-gmax` و `t-end`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `Throughput::Bytes` و `Bencher::iter_batched` في `criterion`؟** ضبط `group.throughput(Throughput::Bytes(payload.len() as u64))` يحوّل الزمن الخام إلى سرعة تدفّق (`MiB/s` / `GiB/s`) قابلة للمقارنة عبر أحجام مدخلات مختلفة؛ أما `b.iter_batched(|| setup(), |input| work(input), BatchSize::SmallInput)` فيفصل زمن بناء/نسخ البيانات عن زمن القياس الفعلي.
- **لماذا `debug = true` و `RUSTFLAGS="-C force-frame-pointers=yes"`؟** بدون رموز التصحيح (`DWARF`) ستظهر Flamegraph عناوين سداسية عشرية غامضة بدل أسماء الدوال؛ وفي بيئات الإنتاج (`Continuous Profiling` عبر `perf` أو `eBPF`) يتيح `-C force-frame-pointers=yes` تتبّع مكدس الاستدعاءات بتكلفة شبه صفرية (~1%) دون الحاجة لفك DWARF الثقيل.
- **متى يُضلّلك Microbenchmark؟** قياس دالة على بيانات صغيرة ملائمة لـ L1 Cache (مثلًا 1 KiB) قد يعطي نتائج مثالية تنهار تمامًا في الإنتاج على 100 MiB عندما تضرب `DRAM`؛ قِس دائمًا على أحجام بيانات واقعية وتحقق من التجميع بـ `cargo-show-asm`.

## خطأ شائع

> **الخطأ:** قياس الأداء بـ `cargo run` (وضع `debug`) واستنتاج أن المكررات أو التجريدات بطيئة.
> **التصحيح:** وضع `debug` يُعطّل التحسينات وتضمين الدوال (`Inlining`) ويفعّل فحوصات الفيضان، فقد يكون أبطأ بـ **10×–50×** من `--release`! لا تُجرِ أي قياس أداء أبدًا إلا بـ `--release` (أو `--profile profiling`).

## توقّع النتيجة

ماذا سيطبع المقطع التالي، ولماذا نمرّر `i` و`acc` عبر `std::hint::black_box` داخل حلقة القياس عند الترجمة بوضع `--release`؟

```rust
use std::hint::black_box;

fn compute(val: u64) -> u64 {
    val.wrapping_mul(3).wrapping_add(1)
}

let mut acc = 0u64;
for i in 0..100 {
    acc = acc.wrapping_add(compute(black_box(i)));
}
assert!(black_box(acc) > 0);
println!("measured acc={acc}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع البرنامج `measured acc=14950` (مجموع `3 * i + 1` للقيم من `0` إلى `99`). بدون `std::hint::black_box` يستطيع محسّن `LLVM` طيّ الحلقة الثابتة وقت الترجمة أو حذف الحسابات غير المستخدمة (**حذف الشيفرة الميتة — Dead-Code Elimination**) فيُظهر زمن قياس وهميًا يقارب **0 نانو ثانية**؛ بينما يجبر `black_box(i)` المحسّن على معاملة كل مُدخل كقيمة مجهولة، ويمنع `black_box(acc)` حذف النتيجة النهائية بحيث يُقاس التنفيذ الفعلي.

</details>

## تحدي

اكتب دالة `p99_latency_ns(samples: &mut [u64]) -> Option<u64>` تفرز عينات زمن الاستجابة في مكانها عبر `sort_unstable()` وتعيد المئين `99` (بطريقة أقرب رتبة `Nearest-Rank` مع إرجاع `None` للشريحة الفارغة)، ثم أثبت عمليًا كيف يكشف `p99` قفزة الذيل بينما يخفيها المتوسط الحسابي.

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

assert_eq!(p99_latency_ns(&mut []), None);
let mut samples = vec![1_000u64; 98];
samples.extend([500_000, 600_000]); // 2% عينات ذيل مرتفعة
let mean = samples.iter().sum::<u64>() / samples.len() as u64;
let p99 = p99_latency_ns(&mut samples).unwrap();
assert!(p99 == 500_000 && mean < 20_000);
println!("mean={mean} ns, p99={p99} ns");
// mean=11980 ns, p99=500000 ns
```

تحمي القاعدة المبكرة الشريحة الفارغة بـ `None`، ثم يحسب `div_ceil(100).saturating_sub(1)` رتبة المئين 99 دون تجاوز الحدود بعد `sort_unstable()`؛ وبذلك يكشف `p99` (`500000 ns`) قفزة الذيل التي يُخفيها المتوسط الحسابي (`11980 ns`).

</details>

## ملحق التحصين الإنتاجي: التحليل المعماري الدقيق (`PEBS`/`LBR`، `Off-CPU`، `PGO`/`BOLT`، و `dudect`)

بعد إتقان القياس بـ `criterion` والتحليل الأساسي بـ `perf`، يغطي هذا الملحق أوامر التحليل المتقدمة وتقنيات التشخيص والتحسين لخدمات Linux الإنتاجية.

### 1. أوامر التحليل المتقدمة على Linux: `TopdownL1`، التجميع، `samply`، و`cachegrind`

عند الحاجة لتحليل مستمر في الإنتاج (`Continuous Profiling`) أو فرز `Top-Down` المباشر أو تتبّع تفاعلي عبر المتصفح، استخدم الأوامر التالية:

```bash
# فرز Top-Down المستوى الأول مباشرةً على معالجات Intel الحديثة على Linux:
perf stat -M TopdownL1 ./target/profiling/my-service

# إبقاء مؤشر الإطار (Frame Pointer) للتحليل المستمر بلا فك DWARF ثقيل:
RUSTFLAGS="-C force-frame-pointers=yes" cargo build --profile profiling

# بديل حديث لـ cargo-flamegraph على Linux يفتح العينات تفاعليًا في Firefox Profiler:
samply record ./target/profiling/my-service
```

وللتحقق الساكن من تعليمات التجميع وضغط المنافذ أو تشغيل بوابة قياس حتمية في `CI` خالية من ضوضاء العتاد:

```bash
# فحص تعليمات التجميع المولّدة لدالة محددة (للتحقق من Inlining أو SIMD):
cargo asm --manifest-path examples/Cargo.toml --lib -p level-08-performance sum_squares

# تحليل معماري ساكن للتجميع (Port Pressure والإنتاجية وسلاسل التبعية):
cargo asm --manifest-path examples/Cargo.toml --lib -p level-08-performance sum_squares \
  | llvm-mca -mcpu=znver4

# محاكاة حتمية لإخفاقات الذاكرة المخبأة والتعليمات لبوابات CI على Linux:
valgrind --tool=cachegrind --cache-sim=yes ./target/profiling/my-service
```

### 2. التحليل خارج المعالج (`Off-CPU Profiling`)

محلّل On-CPU التقليدي لا يأخذ عينات إلا من الخيوط الجارية على نواة؛ إذا توقّفت خدمة عن الاستجابة بسبب تنازع قفل (`futex` / `Mutex`) أو انتظار إدخال/إخراج (`epoll`/`read`) أو طابور المجدوِل فستظهر Flamegraph شبه فارغة:

```bash
# تتبّع أين تنام الخيوط خارج المعالج بـ eBPF (حزمة bcc / bpftrace):
sudo offcputime-bpfcc -df -p $(pgrep my-service) 10 | flamegraph.pl --color=io --title="Off-CPU" > offcpu.svg

# أو عبر perf sched لقياس تأخير المجدوِل (Scheduler Wait Latency) دون eBPF:
sudo perf sched record -p $(pgrep my-service) -- sleep 10
sudo perf sched latency
```

### 3. الإسناد الدقيق للتعليمات: `perf record` و `perf annotate` مع `PEBS` و `LBR`

في أخذ العينات العادي يتأخر إشعار المقاطعة عدة تعليمات بعد التعليمة التي سبّبت الإخفاق (**Instruction Skid**)، فيُنسَب إخفاق الذاكرة المخبأة للسطر التالي خطأً. فعّل **PEBS** (`:pp` أو `:ppp`) و **LBR** (`--call-graph lbr`) لإسناد الإخفاقات بدقة التعليمة:

```bash
# تسجيل عينات دقيقة (PEBS :ppp) مع سجل الفروع الأخير (LBR):
perf record -e cycles:ppp,LLC-load-misses:pp --call-graph lbr ./target/profiling/my-service

# عرض نسب الإخفاق ملتصقة مباشرةً بكل تعليمة تجميع وسطر Rust:
perf annotate --stdio -s sum_squares
```

### 4. تحليل تخصيصات الكومة بدقة عبر `dhat-rs`

لمعرفة عدد التخصيصات وحجمها التراكمي والذروة اللحظية (`t-gmax`) ومكان كل تخصيص في الكومة، غلّف المخصّص العام بـ `dhat` خلف ميزة اختيارية (`--features dhat-heap`)، ثم أنشئ حارس التنميط `dhat::Profiler::new_heap()` ليكتب `dhat-heap.json` تلقائيًا عند سقوطه (`Drop`):

```rust
// [خارجي: يتطلب حزمة dhat في Cargo.toml تحت ميزة اختيارية مثل dhat-heap]
#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn profile_heap_allocations() {
    #[cfg(feature = "dhat-heap")]
    let _profiler = dhat::Profiler::new_heap();

    let mut out = Vec::new();
    for i in 0..10_000u32 {
        out.push(format!("req-{i}")); // سيُظهر dhat هنا 10,000 تخصيص Heap بدقة السطر!
    }
    std::hint::black_box(&out);
}
```

يعزل `#[cfg(feature = "dhat-heap")]` مخصّص `dhat::Alloc` وحارس `Profiler::new_heap()` في جلسات التنميط فقط بلا أي عبء على ثنائي الإنتاج، فيلتقط كل تخصيص ناتج عن `format!("req-{i}")` وذروة الذاكرة ثم يكتب `dhat-heap.json` عند `Drop`، بينما يمنع `black_box(&out)` حذف المتجه قبل القياس.

### 5. كمون الذيل (`p99` / `p999`) وفخّ الإغفال المنسّق (`Coordinated Omission`)

في الخوادم الإنتاجية، متوسط الزمن (`Mean`) عديم الفائدة: إذا كان 99% من الطلبات يستغرق `1ms` و 1% يستغرق `500ms` فالمتوسط يبدو مقبولًا (`~6ms`) بينما `p99 = 500ms` يدمّر تجربة المستخدم.

- **فخّ الإغفال المنسّق (`Coordinated Omission`):** يحدث عندما يستخدم مولّد الحمل حلقة مغلقة (`Closed-Loop`) لا تُرسل الطلب التالي إلا بعد وصول رد الطلب السابق؛ فإذا تجمّد الخادم لثانية واحدة، يسجّل مولّد الحمل طلبًا واحدًا بطيئًا فقط بدل مئات الطلبات التي كانت ستنتظر في الطابور!
- **الحل الهندسي:** استخدم جدول وصول مفتوح الحلقة (`Open-Loop Arrival Schedule`) يقيس زمن الاستجابة بدءًا من موعد الإرسال المجدوَل، وسجّل التوزيع داخل **`HdrHistogram`** لحساب `p50`/`p99`/`p999`/`p9999` بدقة ثابتة وذاكرة محدودة.

### 6. التحسين الموجَّه بالملف الشخصي (`PGO`) وإعادة التخطيط بعد الربط (`BOLT`)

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

### 7. الجسر الأمني: من القياس الإحصائي إلى كشف تسريب التوقيت التشفيري (`dudect`)

نفس الانضباط الإحصائي الذي نطبّقه لعزل ضوضاء القياس في `criterion` هو الأساس الذي تبني عليه أداة **`dudect`** (وحزمة `dudect-bencher` في Rust) لاختبار ما إذا كانت دالة تشفيرية **ثابتة الزمن (`Constant-Time`)** فعلًا على العتاد الحقيقي:

- **الآلية:** تُمرّر فئتَين من المدخلات بترتيب عشوائي متداخل (مفتاح ثابت مقابل مفاتيح عشوائية) وتقيس دورات التنفيذ عبر `rdtsc`/`cntvct_el0`، ثم تحسب إحصائية **اختبار ويلش الإحصائي (`Welch's t-test`)** بين التوزيعَين.
- **حكم النتيجة:** تجاوز **`|t| > 4.5`** يثبت إحصائيًا (`p < 0.001%`) وجود تسرّب توقيت يعتمد على السر بسبب تفرّع خفي أو إخفاق ذاكرة مخبأة أو تحويل LLVM لقناع إلى فرع. راجع [9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md) و [11.2](../level-11-reverse-engineering-and-hardening/02-memory-mitigations-and-side-channels.md).

### 8. جدول مرجعي توضيحي لقياسات المستوى 8 (Linux / AMD Zen 4)

عند تشغيل قياسات `criterion` المرفقة في `examples/level-08-performance` على معمارية مرجعية (**AMD Ryzen / EPYC Zen 4 (`x86_64`، `AVX2` + تعليمة الضرب بلا حمل `PCLMULQDQ`، Linux 6.x، `rustc 1.100.1+ --release`)**)، تعكس النطاقات التالية الترتيب النسبي المتوقع للتحسّن:

| ملف القياس (`cargo bench`) | المجموعة / الحالة | النتيجة المرجعية التقريبية (Zen 4) | نسبة التسريع / الدلالة الهندسية |
| --- | --- | --- | --- |
| `layout_and_hot_path` | `particle_layout_16k` (`aos_update` مقابل `soa_update`) | `~14–22 µs` ← **`~5–8 µs`** | **~2.5×–3.5×** بفضل استبعاد `mass` من سطور L1d وتمكين Auto-Vectorization |
| `layout_and_hot_path` | `hot_path_formatting_1k` (`format_alloc_each_iter` مقابل `string_clear_reuse`) | `~28–45 µs` ← **`~11–16 µs`** | **~2.5×–3.0×** بإزالة 1,000 استدعاء `malloc`/`free` من الحلقة |
| `layout_and_hot_path` | `false_sharing_atomics` (`unpadded_atomics` مقابل `cache_padded_atomics`) | `~700–1,400 µs` ← **`~180–260 µs`** | **~4×–6×** بالقضاء على ارتداد سطر الذاكرة المخبأة (`MESI Bouncing`) عبر `align(128)` |
| `scanner_benchmarks` | `structural_scanner_tape` (`naive` ← `swar_u64` ← `simd_64b`) | `~0.45 GiB/s` ← `~1.1 GiB/s` ← **`~2.5–3.8 GiB/s`** | **~5×–8×** بتحويل الفروع البايتية إلى أقنعة `u64` و `PCLMULQDQ` |
| `scanner_benchmarks` | `gigatoken_pretokenizer` (`naive` مقابل `simd_64b`) | `~0.35 GiB/s` ← **`~1.6–2.4 GiB/s`** | **~4.5×–6.5×** عبر تصنيف 64 بايت بجدولَي Nibble وقناع استمرار UTF-8 |
| `scanner_benchmarks` | `simdxml_flat_tape` (`naive` مقابل `simd_64b`) | `~0.40 GiB/s` ← **`~1.8–2.8 GiB/s`** | **~4.5×–7×** عبر أقنعة الوسوم والمحدّدات المزاحة وشريط `Flat Tape` |

> **تنبيه منهجي:** هذه الأرقام توضيحية مرجعية فقط لإعطائك حسًّا بمرتبة المقدار (`Order of Magnitude`)؛ الأرقام الفعلية تختلف باختلاف المعالج (`Zen 4` مقابل `Intel Xeon` مقابل خوادم `Linux ARM64 / AWS Graviton3`)، التردد والحرارة، وإصدار `rustc`/LLVM. اعتمد دائمًا قياسك المحلي تحت نفس بيئة التثبيت.

---

- قِس دائمًا بـ `--release` (أو `--profile profiling` مع `debug = true` و `force-frame-pointers=yes`) وثبّت التردد والنواة (`taskset`) على Linux قبل المقارنة.
- طبّق منهجية **التحليل من الأعلى للأسفل (`Top-Down` / `TMA`)** عبر `perf stat` لتمييز **التكهن الخاطئ (`Bad Speculation`)** و **اختناق الواجهة الأمامية (`Frontend Bound`)** و **اختناق الواجهة الخلفية (`Backend Bound`: الذاكرة أو النوى)** بدل التخمين.
- افهم حدود التقاط **`FnMut`** لتجنب تعارض الاستعارة أو التخصيص داخل حلقات القياس، واستخدم **`std::hint::black_box`** كحاجز تحسين لا كحاجز ذاكرة عتادي.

**المصادر:** [Brendan Gregg — *Systems Performance (2nd ed.)*](https://www.brendangregg.com/systems-performance-2nd-edition-book.html)، [Ahmad Yasin — *A Top-Down Method for Performance Analysis and Counters Architecture (ISPASS 2014)*](https://ieeexplore.ieee.org/document/6844459)، [*The Rust Performance Book (Profiling & Benchmarking)*](https://nnethercote.github.io/perf-book/)، توثيق [`criterion`](https://bheisler.github.io/criterion.rs/book/) و [`cargo-flamegraph`](https://github.com/flamegraph-rs/flamegraph) | **السابق:** [8.1 تخطيط الذاكرة، محلية الذاكرة المخبأة، التشارك الزائف، و `SoA` مقابل `AoS`](01-memory-layout-and-cache-locality.md) | **التالي:** [8.3 التحسين الصفري التخصيص والمسارات الساخنة](03-zero-allocation-and-hot-paths.md) | **الدليل:** [دليل المستوى](./README.md)
