# 8.1 تخطيط الذاكرة، محلية الذاكرة المخبأة، التشارك الزائف، و `SoA` مقابل `AoS`

سرعة المعالج الحديث أسرع بـ **100 مرة** من الوصول للذاكرة الرئيسية الديناميكية (**`DRAM`** — *Dynamic Random-Access Memory*).

لذلك فإن تنظيم البايتات داخل الهيكل (`Alignment` و `#[repr(...)]` و `Niche Optimization`)، وتفادي **تصادمات مجموعات الذاكرة المخبأة (`Cache-Set Conflict Misses`)** و **التشارك الزائف (`False Sharing`)**، واختيار **هيكل المصفوفات (`SoA` — Struct of Arrays) مقابل مصفوفة الهياكل (`AoS` — Array of Structs)** يصنع فارقًا يصل إلى **5×–20×** قبل أي تحسين خوارزمي آخر.

**خريطة الدرس:** نبدأ ببرنامج عملي قصير يقيس كيف يغيّر ترتيب الحقول حجم الهيكل في الذاكرة، ثم نشرح سُلّم الذاكرة المخبأة وتنظيم المصفوفات والتشارك الزائف، فسمات تخطيط الذاكرة وتحسين الفراغ، ثم تصادمات مجموعات التخزين المؤقت وتقطيعه وفصل الحقول الساخنة عن الباردة، ونختم بملحق التحصين الإنتاجي.

## نظرة أولى عملية: كيف يغيّر ترتيب الحقول حجم الهيكل في الذاكرة؟

**المشكلة:** يتطلّب المعالج محاذاة كل حقل عند مضاعفات حجمه (**المحاذاة — Alignment**)، فيُدرج المترجم بايتات حشو فارغة (**Padding**) إذا رُتّبت الحقول عشوائيًا، ما يهدر مساحة سطر الذاكرة المخبأة.

**التشبيه:** فكّر في ترتيب حقول الهيكل كـ **رصّ صناديق بأحجام مختلفة داخل شاحنة شحن**: تجميد الترتيب (`#[repr(C)]`) يترك فراغات كبيرة بين الصناديق، بينما يسمح التمثيل الافتراضي في Rust بإعادة الرصّ لتقليص الفراغ؛ ويتوقف التشبيه هنا لأن `#[repr(C)]` يظل ضروريًا عند التبادل الثنائي عبر واجهة الدوال الأجنبية (`FFI`).

```rust
#[repr(C)]
struct PaddedHeader {
    _kind: u16,
    _addr: u64,
    _len: u32,
}
struct CompactHeader {
    _kind: u16,
    _addr: u64,
    _len: u32,
}
fn main() {
    println!("C={}B, Rust={}B", size_of::<PaddedHeader>(), size_of::<CompactHeader>());
    // C=24B, Rust=16B
}
```

**شرح خطوةً بخطوة:**
1. يجمّد `#[repr(C)]` الحقول الثلاثة (`2 + 8 + 4 = 14` بايتًا) بترتيبها المكتوب، فيضيف المترجم `10` بايتات حشو ليصبح حجم `PaddedHeader` هو `24` بايتًا.
2. يعيد Rust افتراضيًا ترتيب حقول `CompactHeader` ليصبح حجمه `16` بايتًا فقط عبر `size_of::<T>()` — أي **50% عناصر أكثر داخل سطر الذاكرة المخبأة الواحد**.
3. الآن نفهم لماذا يغيّر سطر الذاكرة المخبأة الأداء بعشرات الأضعاف عبر سُلّم الذاكرة وتنظيم المصفوفات.

## 1. ميكانيكا العتاد: سُلّم الذاكرة، `AoS` مقابل `SoA`، والتشارك الزائف

**المشكلة:** لماذا يتضاعف زمن تنفيذ حلقة بسيطة عشر مرات بمجرد تغيير ترتيب تخزين الحقول في الذاكرة أو تجاور عدّادَي خيطين؟

**التشبيه:** تخيّل المعالج كطاهٍ يعمل على طاولة صغيرة (**الذاكرة المخبأة `L1d`**) بينما المخزن الرئيسي (**`DRAM`**) في آخر الشارع؛ كل سطر ذاكرة مخبأة (**64 بايت**) يشبه صينية تُجلب كاملةً في الرحلة الواحدة.

وضع الحقول المتماثلة معًا (**`SoA`** — هيكل مصفوفات، *Structure of Arrays*) يملأ الصينية بمكونات الوصفة وحدها بدل إهدارها بحقول غير مستخدمة كما في **`AoS`** (مصفوفة هياكل، *Array of Structures*)؛ ويتوقف التشبيه عند الوصول العشوائي لكائن واحد كامل حيث يتفوق `AoS`.

قبل كتابة أي سمة تخطيط إضافية، تأمّل الفجوة الزمنية الهائلة بين مستويات الذاكرة على المعالج الحديث:

| المستوى في الذاكرة | زمن الوصول التقريبي | الأثر العملي على تخطيط البيانات |
| --- | --- | --- |
| **L1d Cache** (32–48 KiB/نواة) | **~1 ns** (~4 دورات) | البيانات الساخنة المتجاورة تُعالج بأقصى عرض نطاق للمعالج |
| **L2 Cache** (256 KiB–2 MiB/نواة) | **~4 ns** (~12–14 دورة) | يتسع لمجموعات عمل متوسطة قبل الهبوط للذاكرة المخبأة المشتركة |
| **L3 Cache** (مشترك بين الأنوية) | **~12–20 ns** (~40–60 دورة) | تضاعُف حجم الهيكل بسبب الحشو يُخرِج البيانات منه مبكرًا |
| **dTLB Miss** (إخفاق مخزن ترجمة العناوين *Data Translation Lookaside Buffer*) | **~10–100+ ns** | تشتّت الصفحات يفرض 4 قراءات متسلسلة لجدول الصفحات (`PML4 → PT`) |
| **DRAM** (الذاكرة الرئيسية) | **~60–100 ns** (~200+ دورة) | كل Cache Miss يوقف المعالج مئات الدورات في انتظار الذاكرة |

وبناءً على سطر الذاكرة المخبأة (**64 بايت**)، يحدّد تنظيم المصفوفات وتوزيع العدّادات سرعة التنفيذ الفعلية:

| النمط / المفهوم | كيف يُرتَّب في الذاكرة؟ | متى يتفوق؟ |
| --- | --- | --- |
| **AoS** (`Vec<Particle>`) | `[x0,y0,mass0, x1,y1,mass1, ...]` | عند قراءة كل حقول الكائن الواحد معًا (وصول عشوائي لكائن فردي) |
| **SoA** (`struct Particles { xs: Vec<f32>, ys: Vec<f32> }`) | `[x0,x1,x2,...]` ثم `[y0,y1,y2,...]` | عند معالجة حقل واحد عبر ملايين العناصر — كثافة تخزين مؤقت قصوى وتمهيد مثالي للمعالجة المتجهية (**`SIMD`** — *Single Instruction, Multiple Data*) |
| **False Sharing** | عدّادان لخيطين مختلفين يقعان في نفس سطر الذاكرة المخبأة (64B) أو زوج الجلب المكاني (128B) | يسبّب ارتداد السطر عبر بروتوكول اتساق الذاكرة المخبأة **`MESI`** (*Modified/Exclusive/Shared/Invalid*) — يُحل بـ `#[repr(align(128))]` |

يوضّح المخطط التالي كيف يتنازع نواتان على سطر ذاكرة مخبأة واحد في التشارك الزائف، وكيف يفصلهما العزل بمحاذاة `128B`، ثم يقارن كثافة البيانات داخل سطر `L1d` بين تخطيط `AoS` وتخطيط `SoA`:

```text
[1] False Sharing (بدون عزل) مقابل #[repr(align(128))]:

  Unpadded (64B Cache Line واحدة يتنازع عليها Core 0 و Core 1):
  +----------+----------+--------------------------------------------+
  | ctr_0 8B | ctr_1 8B | ... بقية سطر الذاكرة المخبأة (48B) ...     |
  +----------+----------+--------------------------------------------+
       ^          ^
    Core 0 (W)  Core 1 (W)  ==>  MESI Invalidate / Cache-Line Bouncing!

  #[repr(align(128))] (كل عدّاد في نطاق 128B مستقل — يمنع Spatial Prefetcher):
  |<------------ 128B (Core 0) ----------->|<------------ 128B (Core 1) ----------->|
  +----------+-----------------------------+----------+-----------------------------+
  | ctr_0 8B |        padding 120B         | ctr_1 8B |        padding 120B         |
  +----------+-----------------------------+----------+-----------------------------+

[2] AoS مقابل SoA داخل سطر الذاكرة المخبأة L1d (64 بايت) عند تحديث المواضع فقط (x += vx * dt):

  AoS — Vec<Particle { x, y, vx, vy, mass }> (20B/عنصر؛ 3 عناصر فقط/سطر + mass مهدرة):
  | x0 y0 vx0 vy0 [mass0] | x1 y1 vx1 vy1 [mass1] | x2 y2 vx2 vy2 [mass2] | .. |
                   ^^^^^                   ^^^^^                   ^^^^^  حقول باردة تلوّث L1d!

  SoA — ParticlesSoa { xs, ys, vxs, vys, masses } (16 قيمة f32 متجاورة في كل سطر 64B!):
  xs : | x0  | x1  | x2  | x3  | x4  | x5  | x6  | x7  | ... (16x f32 => تحميل AVX2/NEON مباشر)
  vxs: | vx0 | vx1 | vx2 | vx3 | vx4 | vx5 | vx6 | vx7 | ... (عمود masses لا يدخل L1d أصلًا!)
```

## 2. سمات تخطيط الذاكرة (`#[repr(...)]`) وتحسين الفراغ (`Niche Optimization`)

**المشكلة:** كيف نتحكم في محاذاة الهيكل أو نضمن تطابق تمثيله الثنائي مع العتاد وواجهات C دون خسارة تحسينات Rust المجانية؟

**التشبيه:** سمات **`#[repr(...)]`** تشبه تعليمات التغليف على صناديق الشحن: إما أن تترك للمستودع (مترجم Rust) حرية الرصّ الأمثل، أو تفرض عليه مقاسًا أو محاذاة محددة (`align(64)` / `transparent`)؛ ويتوقف التشبيه عند استخدام `#[repr(C)]` عشوائيًا، إذ يقيّد المترجم ويزيد الحشو غالبًا.

قبل المثال العملي الجامع، تعرّف على ثلاث سمات تخطيط أساسية وميزة مجانية في مترجم Rust:

- **`#[repr(align(N))]` و `#[repr(C, align(64))]`:** يرفع الحد الأدنى للمحاذاة إلى `N` (قوة للعدد 2 مثل `64` أو `128`) لعزل سطور الذاكرة المخبأة أو موصّفات **الوصول المباشر للذاكرة (`DMA` — Direct Memory Access)**.
- **`#[repr(transparent)]`:** يضمن تطابق الحجم و**الواجهة الثنائية للتطبيقات (`ABI` — Application Binary Interface)** مع الحقل الوحيد غير الصفري الحجم (ومثله `#[repr(u8)]` لتثبيت مميّز `enum` على بايت واحد، و `#[repr(C, packed)]` لإزالة الحشو مع استخراج مؤشّر عبر `&raw const`/`&raw mut` بدل `&`).
- **`Niche Optimization` (تحسين الفراغ):** يستغل القيم المحرّمة في النوع (مثل `0` للمرجع `&T` أو `NonZeroU32`) لتمثيل `None` داخل `Option<T>` بصفر بايت إضافي.

## مثال عملي: ترتيب الحقول، `#[repr(...)]`، و `Niche Optimization`

### أ. مقارنة `#[repr(C)]` وRust الافتراضي و`#[repr(transparent)]` و`Niche`

**المشكلة:** كيف يغيّر ترتيب الحقول وحذف الحشو وتحسين الفراغ (`Niche Optimization`) بصمة الذاكرة لهيكل موصّف حلقة عتاد (`RingDesc`)؟

**التشبيه:** تخيّل **صندوق شحن بمقاسات ثابتة**: في `#[repr(C)]` تضع البضائع بالترتيب الذي وصلت به فتبقى فراغات كبيرة بينها (`24B`)، أما Rust الافتراضي فيُعيد رصّها تلقائيًا (`16B`)؛ بينما يستغل **`Niche Optimization`** القيمة المحرّمة `0` داخل `&u64` لتمثيل `None` مجانًا، ويتوقف التشبيه عند **واجهة الدوال الأجنبية (`FFI` — Foreign Function Interface)** حيث يجب تثبيت الترتيب بـ `#[repr(C)]`.

```rust
#![forbid(unsafe_code)]
use std::mem::size_of;
#[repr(C)]
struct LooseRingDesc {
    _flags: u16,
    _dma_addr: u64,
    _len: u32,
}
struct AutoRingDesc {
    _flags: u16,
    _dma_addr: u64,
    _len: u32,
}
println!("Loose={}B, Auto={}B", size_of::<LooseRingDesc>(), size_of::<AutoRingDesc>());
// Loose=24B, Auto=16B
```

**شرح خطوةً بخطوة:**
1. يحافظ `#[repr(C)]` على ترتيب الحقول في `LooseRingDesc` (`u16` ← `u64` ← `u32`) فيضيف بايتات حشو ترفع الحجم إلى `24B`.
2. يُعيد مترجم Rust ترتيب حقول `AutoRingDesc` تلقائيًا حسب المحاذاة فيقلّص الحجم إلى `16B` دون تغيير البيانات.

أما النوع الجديد المغلّف بـ **`#[repr(transparent)]`** وتحسين الموضع الصفري (`Niche Optimization`) لـ `Option<&u64>` فيحافظان على الحجم الدقيق بلا أي بايت إضافي:

```rust
#![forbid(unsafe_code)]
use std::mem::size_of;
#[repr(transparent)]
struct QueueId(u32);
let qid = QueueId(7);
assert_eq!(size_of::<QueueId>(), size_of::<u32>());
assert_eq!(size_of::<Option<&u64>>(), size_of::<&u64>());
println!("QueueId={}B, qid={}", size_of::<QueueId>(), qid.0);
// QueueId=4B, qid=7
```

**شرح خطوةً بخطوة:**
1. يستهلك `LooseRingDesc` (`#[repr(C)]`) 24 بايتًا بسبب حشو المحاذاة، بينما يضغطه `AutoRingDesc` إلى 16 بايتًا تلقائيًا.
2. يطابق `QueueId` (`#[repr(transparent)]`) حجم `u32` تمامًا (`4B`) دون أي كلفة غلاف.
3. يحتفظ `Option<&u64>` بحجم مرجع واحد (`8B`) بفضل تحسين الفراغ (`Niche Optimization`).

### ب. عزل سطر الذاكرة المخبأة بـ `#[repr(C, align(64))]`

**المشكلة:** كيف نضمن أن كل موصّف حلقة عتاد (`AlignedRingDesc`) يبدأ عند بداية سطر ذاكرة مخبأة 64 بايت دون انقسام عبر سطرين؟

**التشبيه:** السمة **`#[repr(C, align(64))]`** تعمل كـ **مواقف سيارات مرسومة بعرض 64 بايت بالضبط**: يقف كل عنصر داخل سطر ذاكرة مخبأة مستقل فلا يضطر المعالج لجلب سطرين لقراءة عنصر واحد؛ ويتوقف التشبيه إذا طبّقتها على مصفوفات ضخمة غير متنازَع عليها لأنها تزيد الحشو وتقلّل كثافة التخزين المؤقت.

```rust
#![forbid(unsafe_code)]
use std::mem::{align_of, size_of};

#[repr(C, align(64))]
struct AlignedRingDesc {
    dma_addr: u64,
    len: u32,
    flags: u16,
}

let desc = AlignedRingDesc { dma_addr: 0x4000, len: 512, flags: 0x03 };
assert_eq!((desc.dma_addr, desc.len, desc.flags), (0x4000, 512, 0x03));
assert_eq!((align_of::<AlignedRingDesc>(), size_of::<AlignedRingDesc>()), (64, 64));
println!("AlignedRingDesc: size=64B, align=64B");
// AlignedRingDesc: size=64B, align=64B
```

**شرح خطوةً بخطوة:**
1. نرتّب الحقول تنازليًا حسب المحاذاة (`u64` ثم `u32` ثم `u16`) مع السمة `#[repr(C, align(64))]`.
2. يرفع المترجم المحاذاة والحجم إلى `64` بايتًا بالضبط كي لا ينقسم أي عنصر عبر سطرَي ذاكرة مخبأة.
3. نتحقق من ذلك وقت التشغيل بـ `align_of` و`size_of` تحت `#![forbid(unsafe_code)]`.

### خطأ قريب (Near-Miss)

قد يظن المبرمج أن إضافة `#[repr(transparent)]` على هيكل يضم حقلَين من نوع `u32` يكفي لتمريره مباشرةً عبر `FFI` دون كلفة، لكن المترجم يرفض ذلك فورًا:

```rust
// ❌ وضع حقلَين غير صفريَّي الحجم داخل #[repr(transparent)]
// خطأ ترجمة E0690: transparent struct needs at most one non-ZST field, but has 2
#[repr(transparent)]
struct BadHandle {
    fd: u32,
    epoch: u32,
}

let _ = std::mem::size_of::<BadHandle>();
```

**لماذا يفشل؟** تشترط `#[repr(transparent)]` تطابق التخطيط و `ABI` مع **حقل واحد فقط** غير صفري الحجم (مع جواز **الأنواع صفرية الحجم `1-ZST`** — *Zero-Sized Types* مثل `PhantomData`)؛ وجود حقلَين من نوع `u32` يكسر هذا الضمان فيرفضه المترجم (`E0690`). استخدم `#[repr(C)]` للهياكل متعددة الحقول.

---

## 3. ترابط مجموعات الذاكرة المخبأة (`Cache-Set Associativity`) وتصادمات قوى العدد 2

**المشكلة:** لماذا تنهار سرعة قراءة مصفوفة بخطوة `4096B` رغم أن البيانات أصغر بكثير من سعة الذاكرة المخبأة `L1d` (32 KiB)؟

**التشبيه:** تخيّل **مكتبة فيها 64 رفًا (`Sets`) وكل رف يتسع لـ 8 كتب (`8-way`)**: القفز بخطوة `4096B` يُلقي بجميع الكتب على **الرف 0 وحده** فيطرد الكتب الحيّة باستمرار بينما 63 رفًا فارغة تمامًا؛ بينما إضافة حشو سطر واحد (`4160B = 65 × 64B`) يوزّع الكتب على الرفوف الـ 64 كلها بالتساوي، ويتوقف التشبيه عند الذاكرات المخبأة ذات العنونة الفيزيائية المعقّدة في `L3` التي تستخدم دالة تجزئة عتادية.

في الذاكرة المخبأة **L1d بسعة 32 KiB وترابط 8 طرق وسطر 64 بايت**: بتات `[5:0]` هي إزاحة السطر (`6` بتات)، وبتات `[11:6]` هي **فهرس المجموعة (`Set Index`)** (`64` مجموعة، أي سعة كل طريق `4096B`). لاستخراج فهرس المجموعة دون قسمة نزيح يمينًا بمقدار `line_bytes.trailing_zeros()` ثم نطبّق القناع `& (num_sets - 1)`:

```rust
#![forbid(unsafe_code)]

fn unique_sets_touched(stride_bytes: usize, steps: usize) -> usize {
    let mut seen = [false; 64];
    for step in 0..steps {
        let set_idx = ((step * stride_bytes) >> 6) & 63; // سطر 64B (6 بتات) و64 مجموعة
        seen[set_idx] = true;
    }
    seen.into_iter().filter(|&used| used).count()
}

assert_eq!(unique_sets_touched(4096, 64), 1);
assert_eq!(unique_sets_touched(4160, 64), 64);
println!("stride 4096B -> 1 set (conflict!), stride 4160B -> 64 sets (balanced)");
// stride 4096B -> 1 set (conflict!), stride 4160B -> 64 sets (balanced)
```

**شرح خطوةً بخطوة:**
1. نحسب فهرس المجموعة بـ `((step * stride_bytes) >> 6) & 63` (حيث `6 = 64usize.trailing_zeros()`).
2. عند الخطوة `4096B` تصيب جميع الخطوات الـ 64 المجموعة `0` فقط (`1 set`) فتحدث تصادمات حادة.
3. عند إضافة حشو سطر واحد (`4160B`) تتوزع الوصولات على جميع المجموعات الـ 64 (`gcd(65, 64) = 1`).

## 4. فصل الحقول الساخنة والباردة وتقطيع الذاكرة المخبأة (`Cache Tiling`)

**المشكلة:** في نقل مصفوفة (`Matrix Transpose`)، تسبّب الكتابة العمودية بخطوة كبيرة طرد سطور `L1d` قبل إعادة استخدامها؛ كما يُهدر دمج الحقول الباردة مع الساخنة 95% من عرض نطاق الذاكرة المخبأة.

**التشبيه:** فكّر في **تقطيع الذاكرة المخبأة (`Cache Tiling`)** كـ **تنظيف قاعة كبيرة مربعًا بمربع (`16×16`) بدل المشي ذهابًا وإيابًا بطول القاعة لكل بلاطة**: كل سطر يُجلب لـ `L1d` يُستغل بالكامل داخل البلاطة الصغيرة (`1 KiB`) قبل الانتقال للتالية؛ ويتوقف التشبيه إذا كان عرض الصف `4096B` (قوة للعدد 2) فهنا نضيف حشو صف `stride = n + 16`.

وبالمثل في **فصل الحقول الساخنة والباردة (`Hot/Cold Struct Splitting`)**: افصل الحقول المفحوصة مليون مرة في `Vec<SessionHot>` وانقل الحقول النادرة (`audit_note: String`، `peer_cert`) إلى `Vec<SessionCold>` أو `Box<SessionCold>`:

```rust
#![forbid(unsafe_code)]
fn transpose_tiled(src: &[u32], dst: &mut [u32], n: usize, tile: usize) {
    for rr in (0..n).step_by(tile) {
        for cc in (0..n).step_by(tile) {
            for r in rr..(rr + tile).min(n) {
                for c in cc..(cc + tile).min(n) {
                    dst[c * n + r] = src[r * n + c];
                }
            }
        }
    }
}
let (src, mut dst) = ((0..256u32).collect::<Vec<_>>(), vec![0u32; 256]);
transpose_tiled(&src, &mut dst, 16, 8);
assert_eq!((dst[18], dst[33]), (src[33], src[18]));
```

**شرح خطوةً بخطوة:**
1. تقسّم الحلقتان الخارجيتان المصفوفة إلى بلاطات `tile × tile` (`step_by(tile)`).
2. تعالج الحلقتان الداخليتان عناصر البلاطة الحالية فقط فتبقى سطور `src` و`dst` ساخنة داخل `L1d`.
3. نتحقق من انعكاس الموضعين `(1, 2)` و`(2, 1)` بدقة عبر `transpose_tiled` على مصفوفة `16×16` ببلاطات `8×8`.

> **ربط حاسم مع تصادم المجموعات:** عند تشغيل `transpose_tiled` على مصفوفة `n = 1024` من `u32` (خطوة صف `4096B`)، تسقط صفوف البلاطة الـ 16 كلها في **المجموعة 0** داخل L1d ذي 8 طرق. أضف حشو صف (`stride = n + 16`) أو خزّن المصفوفة بترتيب منحنى **`Z-order` / `Morton`** لتفادي التصادم.

> **تطبيق عملي (`level-08-performance`):** جرّب `ParticleAos`/`ParticlesSoa`، و `CachePaddedCounters` (128B)، و `cache_set_index`/`count_unique_cache_sets`/`strided_sum_u64` في [`lib.rs`](../examples/level-08-performance/src/lib.rs) وقياسات [`layout_and_hot_path.rs`](../examples/level-08-performance/benches/layout_and_hot_path.rs) و [`simd_benchmarks.rs`](../examples/level-08-performance/benches/simd_benchmarks.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-08-performance
> cargo bench --manifest-path examples/Cargo.toml -p level-08-performance --bench layout_and_hot_path
> cargo bench --manifest-path examples/Cargo.toml -p level-08-performance --bench simd_benchmarks -- cache_set_stride
> ```

- **مختبر بداية عملي (`Starter Lab`):** طبّق إعادة ترتيب `CompactRecord`، ومحاذاة `CachePaddedSlot`، وتحويل `ParticleAos` إلى `ParticleSoa` مع `update_positions_soa` في [`ex-08-perf-swar` (`layout.rs`)](../exercises/ex-08-perf-swar/src/layout.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar`.

## لماذا يعمل هكذا ومتى يتوقف؟

**المشكلة:** قد يبدو تحسين تخطيط الذاكرة بلا حدود، لكن إغفال الجلب المسبق للذاكرة المخبأة أو تضخّم `enum` أو محاذاة `#[repr(packed)]` يُفسد الأداء أو يوقعك في **سلوك غير معرَّف (`UB`)**.

**التشبيه:** ضبط التخطيط العتادي يشبه **رصّ البضائع في شاحنة بمقاسات محدّدة**: العزل الواسع يمنع تصادم الصناديق الساخنة، بينما نزع الفواصل بـ `packed` يوفّر مساحةً لكنه يتطلب رافعةً خاصة (`write_unaligned`) كي لا تتلف الشحنة؛ وحدّ التشبيه أن القياس المعملي بـ `perf` هو الحكم النهائي.

- **لماذا `#[repr(align(128))]` أدق من 64 بايت في الإنتاج؟** يعمل بروتوكول اتساق الذاكرة المخبأة **MESI** (*Modified/Exclusive/Shared/Invalid*) على سطر 64 بايت، لكن معالجات `x86_64` تفعّل **الجالب المسبق المكاني (`Adjacent Cache-Line Prefetcher`)** الذي يجلب 128 بايت معًا، كما تستخدم بعض خوادم `aarch64` سطور 128 بايت؛ لذا العزل بـ 128 بايت يحمي جميع المعماريات. طبّقه على العدّادات المتنازَع عليها فقط لا على مصفوفات ضخمة.
- **تضخّم الـ `enum` وحلّه بـ `Box<T>` (`Enum Variant Boxing`):** حجم أي `enum` يساوي حجم **أكبر حالة فيه** زائد المميّز؛ فإذا كانت حالة نادرة تحمل `[u8; 512]` فستدفع كل الحالات الشائعة 512+ بايت! تغليف الحالة الضخمة النادرة بـ `Large(Box<[u8; 512]>)` يقلّص حجم الـ `enum` إلى حجم مؤشر واحد ويضاعف العناصر داخل L1/L2.
- **خطر `#[repr(packed)]` والكتابة الآمنة غير المحاذاة:** للكتابة في حقل داخل هيكل `#[repr(packed)]` (مثل تذييل تدقيق ثنائي `AuditFooter`) دون **سلوك غير معرَّف (`UB` — Undefined Behavior)**، استخرج عنوانه بمؤشر خام مباشرةً عبر `&raw mut footer.crc32` ثم اكتب بـ `std::ptr::write_unaligned` (وبالمثل `read_unaligned` مع `&raw const` للقراءة؛ راجع [7.2](../level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md) و [7.6](../level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md)):

```rust
use std::ptr::write_unaligned;

#[repr(C, packed)]
struct AuditFooter {
    version: u8,
    crc32: u32,
}

let mut footer = AuditFooter { version: 1, crc32: 0 };
// SAFETY: المؤشر يشير إلى حقل `crc32` الصالح والمهيّأ داخل `footer`،
// و write_unaligned لا يشترط محاذاة 4B.
unsafe { write_unaligned(&raw mut footer.crc32, 0xCAFE_BABE) };
let crc = footer.crc32; // نسخ قيمة Copy مسموح دون أخذ مرجع غير محاذٍ
assert_eq!((footer.version, crc, std::mem::size_of::<AuditFooter>()), (1, 0xCAFE_BABE, 5));
```

**شرح خطوةً بخطوة:**
1. يضغط `#[repr(C, packed)]` الهيكل `AuditFooter` إلى 5 بايتات فقط دون حشو بين `u8` و`u32`.
2. يستخرج `&raw mut footer.crc32` مؤشرًا خامًا دون إنشاء مرجع `&mut u32` غير محاذٍ، ثم تكتب `write_unaligned` القيمة بأمان.
3. ينسخ السطر `let crc = footer.crc32;` القيمة لأنها `Copy`، ثم تتحقق `assert_eq!` من الحجم والقيم بدقة.

## خطأ شائع

> **الخطأ:** افتراض أن `#[repr(C)]` يسرّع الكود تلقائيًا في Rust.
> **التصحيح:** `#[repr(C)]` يمنع المترجم من إعادة ترتيب الحقول لتقليص الحشو، فغالبًا **يكبّر** حجم الهيكل ويقلّل عدد العناصر التي تتسع في الذاكرة المخبأة! استخدم `#[repr(C)]` فقط عند الحاجة لواجهة الدوال الأجنبية (**FFI**) أو تخطيط ثنائي ثابت، ورتّب حقوله يدويًا من الأكبر محاذاة للأصغر.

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

قارن حجم موصّف حلقة **الوصول المباشر للذاكرة (`DMA` — *Direct Memory Access*)** مبعثر الحقول `#[repr(C)] struct DmaDescRaw { flags: u16, dma_addr: u64, byte_len: u32, ring_slot: u16 }` مقابل نسخة مرتّبة تنازليًا حسب المحاذاة `#[repr(C)] struct DmaDescCompact { dma_addr: u64, byte_len: u32, flags: u16, ring_slot: u16 }`، وأثبت بـ `assert_eq!` أن إعادة الترتيب أزالت كل بايتات الحشو (24 بايت → 16 بايت).

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]
use std::mem::size_of;
#[repr(C)]
struct DmaDescRaw {
    flags: u16,
    dma_addr: u64,
    byte_len: u32,
    ring_slot: u16,
}
let raw = DmaDescRaw { flags: 1, dma_addr: 0x8000, byte_len: 1500, ring_slot: 3 };
assert_eq!((raw.dma_addr, raw.byte_len, raw.flags + raw.ring_slot), (0x8000, 1500, 4));
assert_eq!(size_of::<DmaDescRaw>(), 24);
println!("DmaDescRaw={}B", size_of::<DmaDescRaw>());
// DmaDescRaw=24B
```

**شرح خطوةً بخطوة:**
1. يثبّت `#[repr(C)]` في `DmaDescRaw` ترتيب الحقول (`u16` ← `u64` ← `u32` ← `u16`) فيضطر المترجم لإضافة حشو قبل `dma_addr` وفي نهاية الهيكل ليبلغ `24B`.
2. تؤكّد `assert_eq!(size_of::<DmaDescRaw>(), 24)` وجود `8` بايتات حشو مهدرة مقارنةً بمجموع الحقول الفعلي (`16B`).

والآن عند إعادة ترتيب الحقول تنازليًا حسب المحاذاة (`u64` ثم `u32` ثم `u16` ثم `u16`) يختفي الحشو بالكامل:

```rust
#![forbid(unsafe_code)]
use std::mem::size_of;
#[repr(C)]
struct DmaDescCompact {
    dma_addr: u64,
    byte_len: u32,
    flags: u16,
    ring_slot: u16,
}
let c = DmaDescCompact { dma_addr: 0x8000, byte_len: 1500, flags: 1, ring_slot: 3 };
assert_eq!((c.dma_addr, c.byte_len, c.flags + c.ring_slot), (0x8000, 1500, 4));
assert_eq!(size_of::<DmaDescCompact>(), 16);
println!("DmaDescCompact={}B (0B padding)", size_of::<DmaDescCompact>());
// DmaDescCompact=16B (0B padding)
```

**شرح خطوةً بخطوة:**
1. يضع `DmaDescCompact` الحقول تنازليًا بحسب المحاذاة (`u64` ثم `u32` ثم `u16` ثم `u16`) تحت `#[repr(C)]` فيلغي جميع فجوات الحشو.
2. تثبت `assert_eq!(size_of::<DmaDescCompact>(), 16)` تقليص البصمة من `24B` إلى `16B` (`0B padding`) مع الحفاظ على القيم نفسها.

</details>

## ملحق التحصين الإنتاجي: حدود الجالب المسبق، ومخزن ترجمة العناوين (`TLB`/`Huge Pages`)، و`NUMA`، وقنوات الذاكرة المخبأة الجانبية

بعد إتقان تخطيط الهياكل ومحلية L1/L2، يجمع هذا الملحق أربع آليات معمارية وأمنية حاسمة في خوادم Linux الإنتاجية عالية الأداء.

### 1. حدود الجالب المسبق العتادي (`Hardware Prefetcher`)

يتفوق الجالب المسبق لـ `L1d`/`L2` على الوصول الخطي والخطوات الثابتة، لكنه يتعطل في ثلاث حالات:
1. **حدود صفحة 4 KiB:** يتوقف الجالب المسبق عند كل حدّ صفحة افتراضية `4 KiB` لئلا يطلق خطأ صفحة (`Page Fault`) على صفحة غير مخصصة.
2. **تتبّع المؤشرات المتسلسل (`Pointer Chasing`):** هياكل مثل `LinkedList` أو شجرة `Box<Node>` ذات العناوين غير المتوقعة تُعطّل الجالب المسبق بالكامل؛ استبدلها بمصفوفات مسطّحة وفهارس (`Vec<Node>` + `u32`).
3. **عدد التدفقات المحدود:** يتتبع كل نواة عددًا محدودًا من تدفقات الجلب المتزامنة (~16–32 تدفقًا)؛ قراءة 40 مصفوفة متوازية داخل حلقة واحدة تُنهك الجالب المسبق.

### 2. عنق زجاجة `TLB` والصفحات الضخمة (`2 MiB Huge Pages` و `THP`)

- **تغطية مخزن ترجمة العناوين (`TLB` — Translation Lookaside Buffer):** يملك `L1 dTLB` لصفحات `4 KiB` عادةً **64 مدخلًا** فقط، فلا يغطي إلا **`256 KiB`** من الذاكرة! عند الوصول العشوائي لجدول بحجم 1 GiB تقع كل قراءة تقريبًا في **dTLB Miss** تكلّف جولة 4 مستويات في جدول الصفحات.
- **صفحات `2 MiB` الضخمة:** عبر `madvise(MADV_HUGEPAGE)` أو `hugetlbfs` على Linux يتراوح عدد مداخل L1 dTLB بين **`32–64` مدخلًا** (تغطية **`64–128 MiB`**): `32` مدخلًا (`64 MiB`) على معالجات Intel Skylake حتى Raptor Cove، و `64` مدخلًا (`128 MiB`) على معالجات AMD Zen — أي زيادة بمقدار **256×–512×**.
- **الصفحات الضخمة الشفافة (`THP` — Transparent Huge Pages: `madvise` مقابل `always`):** تفعيل `THP` بوضع `always` يسبّب خطرَين تشغيليَين:
  1. **قفزات كمون `khugepaged`:** خيط النواة `khugepaged` يجمد `mmap_lock` ويضغط الصفحات في الخلفية لترقيتها إلى `2 MiB`، فيُحدث تجمّدات `p99`/`p999` مفاجئة (خاصةً عند `fork()`/`Copy-on-Write` حيث تُنسخ `2 MiB` كاملة بدل `4 KiB`).
  2. **تضخّم الذاكرة ومخاطر `overcommit`:** تخصيص بضع عشرات من الكيلوبايتات قد يُحجز له `2 MiB` كاملة، فيرتفع **حجم الذاكرة الفيزيائية المقيمة (`RSS` — Resident Set Size)** ويقترب الخادم من **قاتل نفاد الذاكرة (`OOM Killer` — Out-of-Memory)**.
- **القاعدة الإنتاجية:** اضبط `/sys/kernel/mm/transparent_hugepage/enabled` على **`madvise`** واطلب `madvise(MADV_HUGEPAGE)` صراحةً للمخازن الضخمة طويلة العمر فقط، أو احجز صفحات ضخمة ساكنة عبر `hugetlbfs`.

### 3. سياسة التخصيص عند أول كتابة في `NUMA` (`First-Touch Page Placement`)

في خوادم Linux متعددة المقابس ذات **الوصول غير الموحّد للذاكرة (`NUMA` — Non-Uniform Memory Access)**، لا يُعيّن استدعاء `Vec::with_capacity` أو `mmap` الصفحات الفيزيائية لعقدة ذاكرة (`NUMA Node`) محددة؛ بل تُخصّص الصفحة الفيزيائية على **العقدة التي ينفّذ عليها الخيط الذي يكتب فيها أول مرة** (عند أول `Page Fault`):
- **الفخ الإنتاجي:** تهيئة مخزن ضخم (`vec![0u8; 512_000_000]`) في الخيط الرئيسي على العقدة `0` ثم توزيعه على عمّال في العقدة `1` يُجبر كل قراءة على عبور وصلة الربط بين المقابس (`UPI` — *Ultra Path Interconnect* / `Infinity Fabric`) بضعف إلى ثلاثة أضعاف زمن الوصول (`Remote DRAM Penalty`).
- **الحل الهندسي:** دع كل خيط عامل يهيّئ حصته من الذاكرة محليًا داخل `std::thread::scope` (أو ثبّت الذاكرة بـ `numactl --localalloc` / `mbind`).

### 4. البُعد الأمني: قنوات توقيت الذاكرة المخبأة `L1d` الجانبية (`Prime+Probe` و `Flush+Reload`)

نفس آلية **مجموعات الذاكرة المخبأة (`Cache Sets`)** التي استغللناها لتسريع الأداء تصبح **ثغرة أمنية خطيرة** عندما يعتمد فهرس الوصول للذاكرة على بايت سري (مثل `sbox[secret_key_byte]` في تنفيذ **معيار التشفير المتقدم `AES`** الساذج):

- **`Prime+Probe`:** يملأ المهاجم (على نفس النواة الفيزيائية عبر **تعدد الخيوط المتزامن `SMT`** — *Simultaneous Multithreading* أو بعد تبديل السياق) جميع طرق مجموعة معيّنة في `L1d` ببياناته (`Prime`)، ثم ينتظر تنفيذ الضحية، ثم يعيد قياس زمن قراءة بياناته (`Probe`)؛ أي مجموعة ازداد زمن قراءتها قد طُردت بفعل وصول الضحية، ما يكشف بتّات `Set Index` من العنوان المعتمد على السر!
- **`Flush+Reload`:** عندما تشترك الذاكرة (مكتبة مشتركة أو صفحة مقروءة فقط)، يطرد المهاجم سطرًا محددًا بتعليمة `clflush` (`Flush`) ثم يقيس زمن إعادة تحميله (`Reload`): إصابة L1/L3 (`~30` دورة) تثبت أن الضحية قرأت ذلك الفهرس، وإخفاق DRAM (`~200+` دورة) ينفيه.
- **القاعدة الهندسية للأمن والأداء معًا:** لا تفهرس مصفوفات الذاكرة بقيم سرية أبدًا (لا `table[secret]`). استبدل جداول البحث الذاكرية بحسابات **ثابتة الزمن (`Constant-Time`)** داخل السجلات (`Bitsliced` أو `AES-NI`/`vpshufb`؛ راجع [8.4](04-simd-vectorization-and-intrinsics.md) و [9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md)).

---

- ترتيب الحقول و `Niche Optimization` و `#[repr(transparent)]` وتغليف حالات `enum` الضخمة بـ `Box<T>` تقلّص بصمة الذاكرة وترفع الإصابة في L1/L2/L3 و TLB.
- تجنّب خطوات قوى العدد 2 (مثل 4096B) لمنع **Cache-Set Conflict Misses**، وتجنّب مطاردة المؤشرات لإبقاء المُجلِب العتادي فعّالًا، واضبط `THP` على `madvise` مع `First-Touch` في خوادم `NUMA`.
- استخدم **`#[repr(align(128))]`** لعزل العدّادات المتنازَع عليها ومنع **False Sharing**، ومع `#[repr(packed)]` تعامل مع الحقول عبر **`&raw const`/`&raw mut`** و `read_unaligned`/`write_unaligned` (كما في [7.2](../level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md) و [7.6](../level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md)).

**المصادر:** [Ulrich Drepper — *What Every Programmer Should Know About Memory*](https://people.freebsd.org/~lstewart/articles/cpumemory.pdf)، [Hennessy & Patterson — *Computer Architecture: A Quantitative Approach*](https://www.elsevier.com/books-and-journals/book-companion/9780128119051)، [*The Rust Performance Book*](https://nnethercote.github.io/perf-book/)، [*The Rust Reference (Type Layout)*](https://doc.rust-lang.org/reference/type-layout.html)، [*Rust Atomics and Locks (Ch. 7 — Cache Coherence)*](https://mara.nl/atomics/foreword.html) | **السابق:** [7.6 قواعد `unsafe` و FFI والمتانة في إصدار Rust 2024](../level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md) | **التالي:** [8.2 التحليل (Profiling) والقياس الدقيق (`perf`, Flamegraphs, `criterion`)](02-profiling-and-benchmarking.md) | **الدليل:** [دليل المستوى](./README.md)
