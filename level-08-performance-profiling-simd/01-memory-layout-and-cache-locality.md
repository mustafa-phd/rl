# 8.1 تخطيط الذاكرة، محلية الكاش، التشارك الزائف، و `SoA` مقابل `AoS`

سرعة المعالج الحديث أسرع بـ **100 مرة** من الوصول للذاكرة الرئيسية (`DRAM`)؛ لذلك فإن تنظيم البايتات داخل الهيكل (`Alignment`, `#[repr(...)]`, `Niche Optimization`)، وتفادي **تصادمات مجموعات الكاش (Cache-Set Conflict Misses)** و **التشارك الزائف (False Sharing)**، واختيار **`SoA` مقابل `AoS`** يصنع فارقًا يصل إلى **5×–20×** في الأداء الحقيقي قبل أي تحسين خوارزمي آخر.

**خريطة الدرس:** نبدأ بميكانيكا العتاد (سُلّم الكاش و `DRAM`، `AoS` مقابل `SoA`، والتشارك الزائف)، ثم نبني تدريجيًا سمات تخطيط الذاكرة (`#[repr(C/align/transparent/packed)]` و `Turbofish` و `Niche Optimization`) حتى المثال العملي الجامع، ثم نغوص في **تصادمات مجموعات الكاش** و **حدود المُجلِب** و **`TLB`/Huge Pages** و `write_unaligned` مع `&raw mut`.

## ميكانيكا العتاد بعمق: سُلّم الذاكرة، `AoS` مقابل `SoA`، والتشارك الزائف

قبل كتابة أي سمة تخطيط في Rust، افهم لماذا يصنع ترتيب البايتات فارقًا بعشرات الأضعاف على المعالج الفعلي:

| المستوى في الذاكرة | زمن الوصول التقريبي | الأثر العملي على تخطيط البيانات |
| --- | --- | --- |
| **L1d Cache** (32–48 KiB/نواة) | **~1 ns** (~4 دورات) | البيانات الساخنة المتجاورة تُعالج بأقصى عرض نطاق للمعالج |
| **L2 Cache** (256 KiB–2 MiB/نواة) | **~4 ns** (~12–14 دورة) | يتسع لمجموعات عمل متوسطة قبل الهبوط للكاش المشترك |
| **L3 Cache** (مشترك بين الأنوية) | **~12–20 ns** (~40–60 دورة) | تضاعُف حجم الهيكل بسبب الحشو يُخرِج البيانات منه مبكرًا |
| **dTLB Miss** (4-Level Page Walk) | **~10–100+ ns** | تشتّت الصفحات يفرض 4 قراءات متسلسلة لجدول الصفحات (`PML4 → PT`) |
| **DRAM** (الذاكرة الرئيسية) | **~60–100 ns** (~200+ دورة) | كل Cache Miss يوقف المعالج مئات الدورات في انتظار الذاكرة |

| النمط / المفهوم | كيف يُرتَّب في الذاكرة؟ | متى يتفوق؟ |
| --- | --- | --- |
| **AoS** (`Vec<Particle>`) | `[x0,y0,mass0, x1,y1,mass1, ...]` | عند قراءة كل حقول الكائن الواحد معًا (وصول عشوائي لكائن فردي) |
| **SoA** (`struct Particles { xs: Vec<f32>, ys: Vec<f32> }`) | `[x0,x1,x2,...]` ثم `[y0,y1,y2,...]` | عند معالجة حقل واحد عبر ملايين العناصر — **كثافة كاش قصوى + تمهيد مثالي لـ SIMD** |
| **False Sharing** | عدّادان لخيطين مختلفين يقعان في نفس سطر الكاش (64B) أو زوج الجلب المكاني (128B) | يسبّب ارتداد السطر عبر بروتوكول MESI (**Cache Line Bouncing**) — يُحل بـ `#[repr(align(128))]` |

#### مخطط معماري: التشارك الزائف (`False Sharing`) مقابل عزل سطر الكاش و `AoS` مقابل `SoA`

يوضّح المخطط التالي كيف يتنازع نواتان على سطر كاش واحد في التشارك الزائف، وكيف يفصلهما العزل بمحاذاة `128B`، ثم يقارن كثافة البيانات داخل سطر كاش `L1d` بين تخطيط `AoS` وتخطيط `SoA`:

```text
[1] False Sharing (بدون عزل) مقابل #[repr(align(128))]:

  Unpadded (64B Cache Line واحدة يتنازع عليها Core 0 و Core 1):
  +----------+----------+--------------------------------------------+
  | ctr_0 8B | ctr_1 8B | ... بقية سطر الكاش (48B) ...               |
  +----------+----------+--------------------------------------------+
       ^          ^
    Core 0 (W)  Core 1 (W)  ==>  MESI Invalidate / Cache-Line Bouncing!

  #[repr(align(128))] (كل عدّاد في نطاق 128B مستقل — يمنع Spatial Prefetcher):
  |<------------ 128B (Core 0) ----------->|<------------ 128B (Core 1) ----------->|
  +----------+-----------------------------+----------+-----------------------------+
  | ctr_0 8B |        padding 120B         | ctr_1 8B |        padding 120B         |
  +----------+-----------------------------+----------+-----------------------------+

[2] AoS مقابل SoA داخل سطر كاش L1d (64 بايت) عند تحديث المواضع فقط (x += vx * dt):

  AoS — Vec<Particle { x, y, vx, vy, mass }> (20B/عنصر؛ 3 عناصر فقط/سطر + mass مهدرة):
  | x0 y0 vx0 vy0 [mass0] | x1 y1 vx1 vy1 [mass1] | x2 y2 vx2 vy2 [mass2] | .. |
                   ^^^^^                   ^^^^^                   ^^^^^  حقول باردة تلوّث L1d!

  SoA — ParticlesSoa { xs, ys, vxs, vys, masses } (16 قيمة f32 متجاورة في كل سطر 64B!):
  xs : | x0  | x1  | x2  | x3  | x4  | x5  | x6  | x7  | ... (16x f32 => تحميل AVX2/NEON مباشر)
  vxs: | vx0 | vx1 | vx2 | vx3 | vx4 | vx5 | vx6 | vx7 | ... (عمود masses لا يدخل L1d أصلًا!)
```

## البناء المتدرّج: سمات `#[repr(...)]` و `Turbofish` و `Niche Optimization`

الآن نترجم هذا الفهم العتادي إلى أدوات Rust، لبنةً بعد لبنة، بأصغر مثال لكل مفهوم.

### الخطوة 1: الحشو (`Padding`)، `#[repr(C)]` مقابل الافتراضي، وعامل Turbofish (`::<T>`)

يتطلب المعالج أن يبدأ كل `u64` عند عنوان يقبل القسمة على `8` (`Alignment`). افتراضيًا يُعيد Rust ترتيب حقول `struct` لتقليص الحشو، بينما يُجمّد **`#[repr(C)]`** الترتيب كما كتبته لمطابقة C ABI. ونستخدم **`::<T>` (Turbofish)** في `size_of::<T>()` و`align_of::<T>()` لتمرير النوع صراحةً وقت الترجمة بلا كلفة تشغيلية:

```rust
use std::mem::size_of;

#[repr(C)]
struct PaddedC { a: u8, b: u64 } // 1 + 7(pad) + 8 = 16 بايت

assert_eq!(size_of::<PaddedC>(), 16);
```

بهذا المثال الصغير نرى كيف يُدرج المترجم `7` بايتات حشو خلف `u8` لمحاذاة `u64` على مضاعف `8`.

### الخطوة 2: المحاذاة (`#[repr(align(N))]`)، الغلاف الشفاف (`#[repr(transparent)]`)، و `Niche Optimization`

- **`#[repr(align(N))]` و `#[repr(C, align(64))]`:** يرفع الحد الأدنى للمحاذاة إلى `N` (قوة للعدد 2 مثل `64` أو `128`) لعزل سطور الكاش أو موصّفات DMA.
- **`#[repr(transparent)]`:** يضمن تطابق الحجم وABI مع الحقل الوحيد غير الصفري الحجم (ومثله **`#[repr(u8)]`** لتثبيت مميّز `enum` على بايت واحد، و **`#[repr(C, packed)]`** لإزالة الحشو مع استخراج مؤشّر عبر **`&raw const`/`&raw mut`** بدل `&` لتجنّب `E0793`/`UB`).
- **`Niche Optimization`:** يستغل القيم المحرّمة في النوع (مثل `0` للمرجع `&T`) لتمثيل `None` داخل `Option<&T>` بصفر بايت إضافي:

```rust
use std::mem::size_of;

#[repr(transparent)]
struct QueueId(u32);

assert_eq!(size_of::<QueueId>(), size_of::<u32>());
assert_eq!(size_of::<Option<&u64>>(), size_of::<&u64>());
```

الآن نجمع كل سمات التخطيط والنيش في مثال عملي واحد لموصّفات حلقات العتاد (`RingDesc`).

## مثال عملي: ترتيب الحقول، `#[repr(...)]`، و `Niche Optimization`

يقارن هذا المثال بين حجم ومحاذات الهياكل بتمثيل Rust الافتراضي مقابل `#[repr(C)]`، ويُظهر كيف يستغل `Option<NonZeroU32>` تحسين الفراغ (`Niche Optimization`) دون زيادة بايت واحد:

```rust
use std::mem::{align_of, size_of};

// بـ #[repr(C)] يحتفظ المترجم بترتيب الحقول تمامًا كما كتبته -> حشو (Padding) مهدر!
#[repr(C)]
struct LooseRingDesc { flags: u16, dma_addr: u64, len: u32 } // 2 + (6 pad) + 8 + 4 + (4 pad) = 24 بايت

// Rust الافتراضي (#[repr(Rust)]) يعيد ترتيب الحقول تلقائيًا لتقليل الحشو
struct AutoRingDesc { flags: u16, dma_addr: u64, len: u32 } // 8 + 4 + 2 + (2 pad) = 16 بايت

// #[repr(transparent)] غلاف صفري التكلفة له نفس تخطيط و ABI الحقل الوحيد غير الصفري
#[repr(transparent)]
struct QueueId(u32);

// محاذاة موصّف حلقة DMA على حدود سطر كاش كامل (64 بايت) مع تخطيط C حتمي
#[repr(C, align(64))]
struct AlignedRingDesc {
    dma_addr: u64,
    len: u32,
    flags: u16,
}

let loose = LooseRingDesc { flags: 0x03, dma_addr: 0x4000, len: 512 };
let auto = AutoRingDesc { flags: 0x03, dma_addr: 0x4000, len: 512 };
let qid = QueueId(7);
let aligned = AlignedRingDesc { dma_addr: loose.dma_addr, len: loose.len, flags: loose.flags };

assert_eq!(loose.dma_addr + u64::from(loose.len), auto.dma_addr + u64::from(auto.len));
assert_eq!(loose.flags, auto.flags);
assert_eq!((aligned.dma_addr, aligned.len, aligned.flags), (0x4000, 512, 0x03));
assert_eq!(qid.0, 7);
assert_eq!(size_of::<LooseRingDesc>(), 24);
assert_eq!(size_of::<AutoRingDesc>(), 16);
assert_eq!(size_of::<QueueId>(), size_of::<u32>());
assert_eq!(align_of::<AlignedRingDesc>(), 64);
assert_eq!(size_of::<AlignedRingDesc>(), 64);

// Niche Optimization: Option<&T> حجمه نفس &T بالضبط لأن المرجع لا يكون null أبدًا
assert_eq!(size_of::<Option<&u64>>(), size_of::<&u64>());
println!("LooseRingDesc=24B, AutoRingDesc=16B, QueueId=4B, AlignedRingDesc=64B");
// LooseRingDesc=24B, AutoRingDesc=16B, QueueId=4B, AlignedRingDesc=64B
```

### خطأ قريب (Near-Miss)

قد يظن المبرمج أن إضافة `#[repr(transparent)]` على هيكل يضم حقلَين من نوع `u32` يكفي لتمريره مباشرةً عبر `FFI` دون كلفة، لكن المترجم يرفض ذلك فورًا:

```rust
// ❌ وضع حقلَين غير صفريَّي الحجم داخل #[repr(transparent)]
#[repr(transparent)] // خطأ ترجمة E0690: transparent struct needs at most one field with non-trivial size or alignment, but has 2
struct BadHandle {
    fd: u32,
    epoch: u32,
}

let _ = std::mem::size_of::<BadHandle>();
```

**لماذا يفشل؟** تشترط `#[repr(transparent)]` تطابق التخطيط و `ABI` مع **حقل واحد فقط** غير صفري الحجم (مع جواز حقول `1-ZST` مثل `PhantomData`)؛ وجود حقلَين من نوع `u32` يكسر هذا الضمان فيرفضه المترجم (`E0690`). استخدم `#[repr(C)]` للهياكل متعددة الحقول.

---

### 2. ترابط مجموعات الكاش (`Cache-Set Associativity`) وتصادمات قوى العدد 2

الكاش ليس جدولًا واحدًا كامل الترابط، بل يُقسّم العنوان إلى ثلاثة حقول بتّية: **`Tag | Set Index | Line Offset`**. في كاش **L1d نموذجي بسعة 32 KiB وترابط 8 طرق (`8-way Set-Associative`) وسطر 64 بايت**:

- **إزاحة السطر (`Line Offset`):** بتات `[5:0]` (`6` بتات = `64` بايت).
- **فهرس المجموعة (`Set Index`):** بتات `[11:6]` (`6` بتات = `64` مجموعة)، فتكون سعة كل طريق (`Way`) مساوية `64 × 64B = 4096B` (**4 KiB**).
- **كارثة خطوة قوى العدد 2 (`Power-of-Two Conflict Misses`):** إذا قرأت مصفوفة بخطوة **`4096B`** (أو `8192B` أو عمود مصفوفة عرضها `1024 × f32`)، فإن بتات `[11:6]` تتطابق في كل وصول فتسقط جميع القراءات في **المجموعة 0 وحدها**! بعد 8 وصولات فقط تبدأ المجموعة 0 بطرد سطورها الحيّة (**Thrashing**) بينما **63 مجموعة أخرى (98% من L1d) فارغة تمامًا**.
- **الحل الهندسي:** أضف حشوًا بسيطًا للصف (`Row Padding`) بمقدار سطر كاش واحد (مثل خطوة **`4160B = 65 × 64B`** بدل `4096B`) لتصبح الخطوة أولية نسبيًا مع عدد المجموعات (`gcd(65, 64) = 1`) فتتوزع الوصولات على جميع الـ 64 مجموعة بالتساوي.

لاستخراج فهرس المجموعة من أي إزاحة بايتية في Rust دون قسمة، تُعيد `line_bytes.trailing_zeros()` عدد بتات الإزاحة (`6` لسطر `64` بايت)، فتُزيل الإزاحة اليمينية `>>` بتات السطر، ثم يعزل القناع البتّي `& (num_sets - 1)` بتات الفهرس السفلية لأن `num_sets` قوة للعدد 2:

```rust
// محاكاة حتمية لتصادم مجموعات الكاش في L1d (32 KiB، 8-way، سطر 64B => 64 مجموعة)
fn cache_set_index(byte_offset: usize, line_bytes: usize, num_sets: usize) -> usize {
    (byte_offset >> line_bytes.trailing_zeros()) & (num_sets - 1)
}

fn unique_sets_touched(stride_bytes: usize, steps: usize) -> usize {
    let mut seen = [false; 64];
    for step in 0..steps {
        seen[cache_set_index(step * stride_bytes, 64, 64)] = true;
    }
    seen.into_iter().filter(|&used| used).count()
}

// خطوة 4096B (قوة للعدد 2): كل الـ 64 وصولًا تتصادم في مجموعة واحدة!
assert_eq!(unique_sets_touched(4096, 64), 1);
// خطوة 4160B (65 * 64B): توزيع كامل على جميع المجموعات الـ 64
assert_eq!(unique_sets_touched(4160, 64), 64);
println!("stride 4096B -> 1 set (conflict!), stride 4160B -> 64 sets (balanced)");
// stride 4096B -> 1 set (conflict!), stride 4160B -> 64 sets (balanced)
```

### 3. حدود المُجلِب العتادي (`Hardware Prefetcher`) وكاش `TLB` والصفحات الضخمة (`Huge Pages`)

#### أ. حدود المُجلِب العتادي (`Hardware Prefetcher`)

- **أين يتوقف المُجلِب العتادي؟** يتفوق مُجلِب L1d/L2 على الوصول الخطي والخطوات الثابتة، لكنه يتعطل في ثلاث حالات:
  1. **حدود صفحة 4 KiB:** يتوقف المُجلِب عند كل حدّ صفحة افتراضية `4 KiB` لئلا يطلق خطأ صفحة (`Page Fault`) على صفحة غير مخصصة.
  2. **مطاردة المؤشرات (`Pointer Chasing`):** هياكل مثل `LinkedList` أو شجرة `Box<Node>` ذات العناوين غير المتوقعة تُعمي المُجلِب بالكامل؛ استبدلها بمصفوفات مسطّحة وفهارس (`Vec<Node>` + `u32`).
  3. **عدد التدفقات المحدود:** يتتبع كل نواة عددًا محدودًا من تدفقات الجلب المتزامنة (~16–32 تدفقًا)؛ قراءة 40 مصفوفة متوازية داخل حلقة واحدة تُنهك المُجلِب.

#### ب. عنق زجاجة `TLB` والصفحات الضخمة (`2 MiB Huge Pages` و `THP`)

- **عنق زجاجة `TLB` (`TLB Reach`):** كاش ترجمة العناوين L1 dTLB لصفحات `4 KiB` يملك عادةً **64 مدخلًا** فقط، فلا يغطي إلا **`256 KiB`** من الذاكرة! عند الوصول العشوائي لجدول بحجم 1 GiB تقع كل قراءة تقريبًا في **dTLB Miss** تكلّف جولة 4 مستويات في جدول الصفحات.
- **تغطية صفحات `2 MiB` الضخمة:** عبر `madvise(MADV_HUGEPAGE)` أو `hugetlbfs` على Linux يتراوح عدد مداخل L1 dTLB بين **`32–64` مدخلًا** (تغطية **`64–128 MiB`**): **`32` مدخلًا (`64 MiB`)** على معالجات **Intel Skylake حتى Raptor Cove**، و **`64` مدخلًا (`128 MiB`)** على معالجات **AMD Zen** — أي زيادة في التغطية بمقدار **256×–512×**.
- **الصفحات الضخمة الشفافة (`THP`: `madvise` مقابل `always`) ومخاطر كمون الذيل:** في خوادم الكمون المنخفض (`Low-Latency Servers` وقواعد البيانات مثل Redis/PostgreSQL)، تفعيل `THP` بوضع **`always`** يحوّل كل تخصيص تلقائيًا إلى صفحات `2 MiB`، ما يسبّب خطرَين تشغيليَين:
  1. **قفزات كمون `khugepaged`:** خيط النواة `khugepaged` يجمد أقفال الذاكرة (`mmap_lock`) ويضغط الصفحات المتجاورة في الخلفية لترقيتها إلى `2 MiB`، فيُحدث تجمّدات `p99`/`p999` مفاجئة تمتد لعشرات الميلي ثانية (خاصةً عند `fork()`/`Copy-on-Write` حيث تُنسخ `2 MiB` كاملة بدل `4 KiB`).
  2. **تضخّم الذاكرة ومخاطر `overcommit`:** تخصيص بضع عشرات من الكيلوبايتات قد يُحجز له `2 MiB` كاملة، فيرتفع استهلاك `RSS` الفعلي وتقترب الخوادم المضبوطة على سياسات `overcommit` صارمة من القتل المفاجئ (`OOM Killer`).
- **القاعدة الإنتاجية:** اضبط `/sys/kernel/mm/transparent_hugepage/enabled` على **`madvise`** (وليس `always`) واطلب `madvise(MADV_HUGEPAGE)` صراحةً للمخازن الضخمة طويلة العمر فقط، أو احجز صفحات ضخمة ساكنة عبر **`hugetlbfs`** عندما تتطلب الخدمة كمونًا حتميًا بلا `khugepaged`.

### 4. سياسة اللمسة الأولى في `NUMA`، وفصل الساخن/البارد، وتقطيع الكاش (`Cache Tiling`)

في خوادم الإنتاج متعددة المقابس (`Multi-Socket Servers`) ومصفوفات البيانات الضخمة، لا يكفي ضبط L1/L2 وحده:

- **سياسة اللمسة الأولى في `NUMA` (`First-Touch Page Placement`):** في أنظمة Linux، لا يُعيّن استدعاء `Vec::with_capacity` أو `mmap` الصفحات الفيزيائية لعقدة ذاكرة (`NUMA Node`) محددة؛ بل تُخصّص الصفحة الفيزيائية على **العقدة التي ينفّذ عليها الخيط الذي يكتب فيها أول مرة** (عند أول `Page Fault`).
  - **الفخ الإنتاجي:** تهيئة مخزن ضخم (`vec![0u8; 512_000_000]`) في الخيط الرئيسي على العقدة `0` ثم توزيعه على عمّال في العقدة `1` يُجبر كل قراءة على عبور وصلة الربط بين المقابس (`UPI`/`Infinity Fabric`) بضعف إلى ثلاثة أضعاف زمن الوصول (`Remote DRAM Penalty`).
  - **الحل الهندسي:** دع كل خيط عامل يهيّئ حصته من الذاكرة محليًا داخل `std::thread::scope` (أو ثبّت الذاكرة بـ `numactl --localalloc` / `mbind`).
- **فصل الحقول الساخنة والباردة (`Hot/Cold Struct Splitting`):** عندما يُفحَص هيكل `Session` مليون مرة في الثانية للتحقق من `id` و `expires_at` و `flags` (16 بايت ساخنة)، فإن تضمين حقول باردة نادرة الاستخدام (مثل `audit_note: String` و `peer_cert: [u8; 256]`) داخل نفس الهيكل يُهدر 95% من عرض نطاق L1d على بايتات لا تُقرأ في المسار الساخن.
  - **الحل الهندسي:** افصل الحقول الساخنة في مصفوفة متراصّة `Vec<SessionHot>` (4 عناصر في سطر كاش واحد 64B)، وانقل الحقول الباردة إلى مصفوفة موازية `Vec<SessionCold>` مفهرسة بنفس `idx` أو إلى `Box<SessionCold>` لا يُلمس إلا في المسار البارد.
- **تقطيع الكاش / حجب الحلقات (`Cache Tiling / Loop Blocking`):** في نقل المصفوفات (`Matrix Transpose`) أو ضربها، قراءة الصفوف خطيًا تسبّب كتابة عمودية بخطوة كبيرة (`Stride`) تطرد سطور L1d قبل إعادة استخدامها. تقسيم المصفوفة إلى **بلاطات صغيرة `B × B`** (مثل `16 × 16` من `u32` = `1 KiB`، تتسع بسهولة في L1d) يجعل كل سطر كاش يُستغل بالكامل قبل طرده:

```rust
// تقطيع الكاش (Cache Tiling): نقل مصفوفة مربعة ببلاطات B×B لإبقاء مجموعة العمل داخل L1d
fn transpose_naive(src: &[u32], dst: &mut [u32], n: usize) {
    for r in 0..n {
        for c in 0..n {
            dst[c * n + r] = src[r * n + c];
        }
    }
}

fn transpose_tiled(src: &[u32], dst: &mut [u32], n: usize, tile: usize) {
    for rr in (0..n).step_by(tile) {
        for cc in (0..n).step_by(tile) {
            let r_end = (rr + tile).min(n);
            let c_end = (cc + tile).min(n);
            for r in rr..r_end {
                for c in cc..c_end {
                    dst[c * n + r] = src[r * n + c];
                }
            }
        }
    }
}

let n = 64;
let src: Vec<u32> = (0..(n * n) as u32).collect();
let (mut dst_naive, mut dst_tiled) = (vec![0u32; n * n], vec![0u32; n * n]);
transpose_naive(&src, &mut dst_naive, n);
transpose_tiled(&src, &mut dst_tiled, n, 16);
assert_eq!(dst_naive, dst_tiled);
println!("tiled transpose {n}x{n} verified");
// tiled transpose 64x64 verified
```

> **ربط حاسم مع القسم 2 (`Set-Associativity Conflict` داخل البلاطة!):** عند تشغيل `transpose_tiled` على مصفوفة **`n = 1024`** من `u32` (خطوة صف **`1024 × 4B = 4096B`**، قوة للعدد 2)، تقع صفوف البلاطة الـ 16 كلها في **نفس مجموعة الكاش (`Set 0`)** داخل L1d ذي 8 طرق (`32 KiB`)، فتحدث **تصادمات طرد (`Conflict Thrashing`)** داخل البلاطة ويضيع معظم مكسب التقطيع.

- **الحل:** أضف **حشو صف (`Row Padding`)** بجعل خطوة التخزين `stride = n + 16` (`4160B` بدل `4096B`) لتوزيع الصفوف على المجموعات الـ 64، أو خزّن المصفوفة بترتيب منحنى **`Z-order` / `Morton`** الذي يحفظ المحلية في البُعدَين معًا بلا تصادم خطوات.

### 5. البُعد الأمني: قنوات توقيت كاش `L1d` الجانبية (`Prime+Probe` و `Flush+Reload`)

نفس آلية **مجموعات الكاش (Cache Sets)** التي استغللناها لتسريع الأداء تصبح **ثغرة أمنية خطيرة** عندما يعتمد فهرس الوصول للذاكرة على بايت سري (مثل `sbox[secret_key_byte]` في تنفيذ AES الساذج):

- **`Prime+Probe`:** يملأ المهاجم (على نفس النواة الفيزيائية عبر SMT أو بعد تبديل السياق) جميع طرق مجموعة كاش معيّنة في `L1d` ببياناته (`Prime`)، ثم ينتظر تنفيذ الضحية، ثم يعيد قياس زمن قراءة بياناته (`Probe`)؛ أي مجموعة ازداد زمن قراءتها قد طُردت بفعل وصول الضحية، ما يكشف بتّات `Set Index` من العنوان المعتمد على السر!
- **`Flush+Reload`:** عندما تشترك الذاكرة (مكتبة مشتركة أو صفحة مقروءة فقط)، يطرد المهاجم سطرًا محددًا بتعليمة `clflush` (`Flush`) ثم يقيس زمن إعادة تحميله (`Reload`): إصابة L1/L3 (`~30` دورة) تثبت أن الضحية قرأت ذلك الفهرس، وإخفاق DRAM (`~200+` دورة) ينفيه.
- **القاعدة الهندسية للأمن والأداء معًا:** لا تفهرس مصفوفات الذاكرة بقيم سرية أبدًا (لا `table[secret]`). استبدل جداول البحث الذاكرية بحسابات **ثابتة الزمن (`Constant-Time`)** داخل السجلات (`Bitsliced` أو `AES-NI`/`vpshufb`؛ راجع [8.4](04-simd-vectorization-and-intrinsics.md) و [9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md)).

> **تطبيق عملي (`level-08-performance`):** جرّب `ParticleAos`/`ParticlesSoa`، و`CachePaddedCounters` (128B)، و`cache_set_index`/`count_unique_cache_sets`/`strided_sum_u64` في [`lib.rs`](../examples/level-08-performance/src/lib.rs) وقياسات [`layout_and_hot_path.rs`](../examples/level-08-performance/benches/layout_and_hot_path.rs) و[`simd_benchmarks.rs`](../examples/level-08-performance/benches/simd_benchmarks.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-08-performance
> cargo bench --manifest-path examples/Cargo.toml -p level-08-performance --bench layout_and_hot_path
> cargo bench --manifest-path examples/Cargo.toml -p level-08-performance --bench simd_benchmarks -- cache_set_stride
> ```

- **مختبر بداية عملي (`Starter Lab`):** طبّق إعادة ترتيب `CompactRecord`، ومحاذاة `CachePaddedSlot`، وتحويل `ParticleAos` إلى `ParticleSoa` مع `update_positions_soa` في [`ex-08-perf-swar` (`layout.rs`)](../exercises/ex-08-perf-swar/src/layout.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `#[repr(align(128))]` أدق من 64 بايت في الإنتاج؟** يعمل MESI على سطر 64 بايت، لكن معالجات `x86_64` تفعّل **المُجلِب المكاني (Adjacent Cache-Line Prefetcher)** الذي يجلب 128 بايت معًا، كما تستخدم Apple Silicon سطور 128 بايت؛ لذا العزل بـ 128 بايت يحمي جميع المعماريات. طبّقه على العدّادات المتنازَع عليها فقط لا على مصفوفات ضخمة.
- **تضخّم الـ `enum` وحلّه بـ `Box<T>` (Enum Variant Boxing):** حجم أي `enum` يساوي حجم **أكبر حالة فيه** زائد المميّز؛ فإذا كانت حالة نادرة تحمل `[u8; 512]` فستدفع كل الحالات الشائعة 512+ بايت! تغليف الحالة الضخمة النادرة بـ `Large(Box<[u8; 512]>)` يقلّص حجم الـ `enum` إلى حجم مؤشر واحد ويضاعف العناصر داخل L1/L2.
- **خطر `#[repr(packed)]` والكتابة الآمنة غير المحاذاة:** للكتابة في حقل داخل هيكل `#[repr(packed)]` (مثل تذييل تدقيق ثنائي `AuditFooter`) دون UB، استخرج عنوانه بمؤشر خام مباشرةً عبر `&raw mut footer.crc32` ثم اكتب بـ `std::ptr::write_unaligned` (وبالمثل `read_unaligned` مع `&raw const` للقراءة؛ راجع [7.2](../level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md) و [7.6](../level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md)):

```rust
use std::ptr::write_unaligned;

#[repr(C, packed)]
struct AuditFooter {
    version: u8,
    crc32: u32,
}

let mut footer = AuditFooter { version: 1, crc32: 0 };
// SAFETY: المؤشر يشير إلى حقل `crc32` الصالح والمهيّأ داخل `footer`، و write_unaligned لا يشترط محاذاة 4B.
unsafe { write_unaligned(&raw mut footer.crc32, 0xCAFE_BABE) };
let crc = footer.crc32; // نسخ قيمة Copy مسموح دون أخذ مرجع غير محاذٍ
assert_eq!(footer.version, 1);
assert_eq!(crc, 0xCAFE_BABE);
assert_eq!(std::mem::size_of::<AuditFooter>(), 5);
```

## خطأ شائع

> **الخطأ:** افتراض أن `#[repr(C)]` يسرّع الكود تلقائيًا في Rust.
> **التصحيح:** `#[repr(C)]` يمنع المترجم من إعادة ترتيب الحقول لتقليص الحشو، فغالبًا **يكبّر** حجم الهيكل ويقلّل عدد العناصر التي تتسع في الكاش! استخدم `#[repr(C)]` فقط عند الحاجة لـ FFI أو تخطيط ثنائي ثابت، ورتّب حقوله يدويًا من الأكبر محاذاة للأصغر.

## توقّع النتيجة

ما حجم `Option<std::num::NonZeroU32>` بالبايت مقارنةً بـ `Option<u32>`؟

```rust
use std::mem::size_of;
use std::num::NonZeroU32;

println!("Option<u32>={}, Option<NonZeroU32>={}",
    size_of::<Option<u32>>(),
    size_of::<Option<NonZeroU32>>());
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`Option<u32>=8, Option<NonZeroU32>=4`**؛ لأن `NonZeroU32` يستحيل أن يساوي `0`، فيستغل المترجم القيمة `0` لتمثيل `None` مجانًا (**Niche Optimization**) دون أي بايت إضافي!

</details>

## تحدي

قارن حجم موصّف حلقة DMA مبعثر الحقول `#[repr(C)] struct DmaDescRaw { flags: u16, dma_addr: u64, byte_len: u32, ring_slot: u16 }` مقابل نسخة مرتّبة تنازليًا حسب المحاذاة `#[repr(C)] struct DmaDescCompact { dma_addr: u64, byte_len: u32, flags: u16, ring_slot: u16 }`، وأثبت بـ `assert_eq!` أن إعادة الترتيب أزالت كل بايتات الحشو (24 بايت → 16 بايت).

<details>
<summary>الحل المقترح</summary>

```rust
use std::mem::size_of;

#[repr(C)]
struct DmaDescRaw {
    flags: u16,
    dma_addr: u64,
    byte_len: u32,
    ring_slot: u16,
}

#[repr(C)]
struct DmaDescCompact {
    dma_addr: u64,
    byte_len: u32,
    flags: u16,
    ring_slot: u16,
}

let raw = DmaDescRaw { flags: 1, dma_addr: 0x8000, byte_len: 1500, ring_slot: 3 };
let compact = DmaDescCompact { dma_addr: 0x8000, byte_len: 1500, flags: 1, ring_slot: 3 };
assert_eq!(raw.dma_addr, compact.dma_addr);
assert_eq!(raw.byte_len, compact.byte_len);
assert_eq!(raw.flags + raw.ring_slot, compact.flags + compact.ring_slot);
assert_eq!(size_of::<DmaDescRaw>(), 24);
assert_eq!(size_of::<DmaDescCompact>(), 16);
println!("DmaDescRaw=24B -> DmaDescCompact=16B (0B padding)");
// DmaDescRaw=24B -> DmaDescCompact=16B (0B padding)
```

</details>

---

- ترتيب الحقول و `Niche Optimization` و `#[repr(transparent)]` وتغليف حالات `enum` الضخمة بـ `Box<T>` تقلّص بصمة الذاكرة وترفع الإصابة في L1/L2/L3 و TLB.
- تجنّب خطوات قوى العدد 2 (مثل 4096B) لمنع **Cache-Set Conflict Misses**، وتجنّب مطاردة المؤشرات لإبقاء المُجلِب العتادي فعّالًا، وفكّر بصفحات `2 MiB` للبيانات الضخمة العشوائية.
- استخدم **`#[repr(align(128))]`** لعزل العدّادات المتنازَع عليها ومنع **False Sharing**، ومع `#[repr(packed)]` تعامل مع الحقول عبر **`&raw const`/`&raw mut`** و `read_unaligned`/`write_unaligned` (كما في [7.2](../level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md) و [7.6](../level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md)).

**المصادر:** [Ulrich Drepper — *What Every Programmer Should Know About Memory*](https://people.freebsd.org/~lstewart/articles/cpumemory.pdf)، [Hennessy & Patterson — *Computer Architecture: A Quantitative Approach*](https://www.elsevier.com/books-and-journals/book-companion/9780128119051)، [*The Rust Performance Book*](https://nnethercote.github.io/perf-book/)، [*The Rust Reference (Type Layout)*](https://doc.rust-lang.org/reference/type-layout.html)، [*Rust Atomics and Locks (Ch. 7 — Cache Coherence)*](https://mara.nl/atomics/foreword.html) | **السابق:** [7.6 قواعد `unsafe` و FFI والمتانة في إصدار Rust 2024](../level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md) | **التالي:** [8.2 التحليل (Profiling) والقياس الدقيق (`perf`, Flamegraphs, `criterion`)](02-profiling-and-benchmarking.md) | **الدليل:** [دليل المستوى](./README.md)
