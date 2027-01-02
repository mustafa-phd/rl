//! أمثلة واختبارات عملية للمستوى 8: محلية ذاكرة التخزين المؤقت (`AoS`/`SoA`)، المسارات الصفرية التخصيص (`BumpArena` في [`arena`])،
//! المعالجة المتجهية (`wide::f32x8` و`std::arch`)، وماسحات SWAR/AVX2 ([`scanner`]، [`gigatoken`]، [`simdxml`]، [`utf8`]).

pub mod arena;
#[forbid(unsafe_code)]
pub mod gigatoken;
#[forbid(unsafe_code)]
pub mod scanner;
pub(crate) mod simd_ops;
#[forbid(unsafe_code)]
pub mod simdxml;
#[forbid(unsafe_code)]
mod span_tape;
#[forbid(unsafe_code)]
pub mod utf8;

pub use arena::{ArenaError, BumpArena, alloc_from};
pub(crate) use span_tape::{SliceTapeSink, SliceTokenBuilder};
pub use span_tape::{SpanEntry, SpanSink, SpanTape};

use std::borrow::Cow;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use wide::f32x8;

/// مجموع مربعات شريحة من الأعداد الصحيحة مع جمع/ضرب آمن من الفيضان (`wrapping`).
///
/// ```
/// assert_eq!(level_08_performance::sum_squares(&[1, 2, 3, 4]), 30);
/// ```
pub fn sum_squares(xs: &[u64]) -> u64 {
    xs.iter()
        .map(|&x| x.wrapping_mul(x))
        .fold(0u64, u64::wrapping_add)
}

/// تمثيل جُسَيم بنمط مصفوفة من الهياكل (**AoS**: Array of Structures).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ParticleAos {
    pub x: f32,
    pub y: f32,
    pub vx: f32,
    pub vy: f32,
    pub mass: f32,
}

/// تمثيل جُسَيمات بنمط هيكل من المصفوفات (**SoA**: Structure of Arrays) لرفع كثافة ذاكرة التخزين المؤقت وتسهيل SIMD.
#[derive(Debug, Clone, PartialEq)]
pub struct ParticlesSoa {
    pub xs: Vec<f32>,
    pub ys: Vec<f32>,
    pub vxs: Vec<f32>,
    pub vys: Vec<f32>,
    pub masses: Vec<f32>,
}

impl ParticlesSoa {
    /// تحويل مجموعة جُسَيمات من تخطيط AoS إلى تخطيط SoA.
    pub fn from_aos(particles: &[ParticleAos]) -> Self {
        let len = particles.len();
        let mut xs = Vec::with_capacity(len);
        let mut ys = Vec::with_capacity(len);
        let mut vxs = Vec::with_capacity(len);
        let mut vys = Vec::with_capacity(len);
        let mut masses = Vec::with_capacity(len);

        for p in particles {
            xs.push(p.x);
            ys.push(p.y);
            vxs.push(p.vx);
            vys.push(p.vy);
            masses.push(p.mass);
        }

        Self {
            xs,
            ys,
            vxs,
            vys,
            masses,
        }
    }
}

/// إنشاء مجموعة جُسَيمات حتمية للاختبار والقياس.
pub fn sample_particles_aos(count: usize) -> Vec<ParticleAos> {
    (0..count)
        .map(|idx| {
            let coord_base = (idx % 64) as f32;
            ParticleAos {
                x: coord_base * 0.5,
                y: coord_base * 0.25,
                vx: 1.0 + (idx % 7) as f32 * 0.125,
                vy: -0.5 + (idx % 5) as f32 * 0.25,
                mass: 1.0 + (idx % 11) as f32,
            }
        })
        .collect()
}

/// تحديث مواضع الجُسَيمات بنمط AoS (يحمّل الحقل غير المستخدَم `mass` داخل نفس سطور ذاكرة التخزين المؤقت).
pub fn update_positions_aos(particles: &mut [ParticleAos], dt: f32) {
    for particle in particles {
        particle.x += particle.vx * dt;
        particle.y += particle.vy * dt;
    }
}

/// تحديث مواضع الجُسَيمات بنمط SoA (يقرأ `xs/vxs` و `ys/vys` بتجاور كامل دون لمس `masses`).
pub fn update_positions_soa(particles: &mut ParticlesSoa, dt: f32) {
    for (x, &vx) in particles.xs.iter_mut().zip(&particles.vxs) {
        *x += vx * dt;
    }
    for (y, &vy) in particles.ys.iter_mut().zip(&particles.vys) {
        *y += vy * dt;
    }
}

/// عدّادان ذرّيان متجاوران في نفس سطر الذاكرة المخبئية (16 بايت إجمالًا) لإظهار أثر التشارك الزائف (False Sharing).
#[derive(Debug, Default)]
pub struct UnpaddedCounters {
    pub a: AtomicU64,
    pub b: AtomicU64,
}

impl UnpaddedCounters {
    pub fn new() -> Self {
        Self::default()
    }
}

/// غلاف محاذى لـ 128 بايت لمنع التشارك الزائف على سطور 64B ومُجلِب ذاكرة التخزين المؤقت المكاني (Spatial Prefetcher) على x86_64 و Apple Silicon.
#[repr(align(128))]
#[derive(Debug, Default)]
pub struct CachePaddedU64 {
    pub value: AtomicU64,
}

impl CachePaddedU64 {
    pub fn new() -> Self {
        Self::default()
    }
}

/// عدّادان ذرّيان معزولان بمحاذاة 128 بايت لكل منهما لمنع ارتداد سطور ذاكرة التخزين المؤقت بين الأنوية.
#[derive(Debug, Default)]
pub struct CachePaddedCounters {
    pub a: CachePaddedU64,
    pub b: CachePaddedU64,
}

impl CachePaddedCounters {
    pub fn new() -> Self {
        Self::default()
    }
}

/// زيادة عدّادَي `UnpaddedCounters` بشكل حتمي عبر خيطين متوازيين باستخدام `std::thread::scope` و `Ordering::Relaxed`.
pub fn increment_unpadded_counters(counters: &UnpaddedCounters, iters: u64) -> (u64, u64) {
    thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..iters {
                counters.a.fetch_add(1, Ordering::Relaxed);
            }
        });
        scope.spawn(|| {
            for _ in 0..iters {
                counters.b.fetch_add(1, Ordering::Relaxed);
            }
        });
    });

    (
        counters.a.load(Ordering::Relaxed),
        counters.b.load(Ordering::Relaxed),
    )
}

/// زيادة عدّادَي `CachePaddedCounters` بشكل حتمي عبر خيطين متوازيين باستخدام `std::thread::scope` و `Ordering::Relaxed`.
pub fn increment_cache_padded_counters(counters: &CachePaddedCounters, iters: u64) -> (u64, u64) {
    thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..iters {
                counters.a.value.fetch_add(1, Ordering::Relaxed);
            }
        });
        scope.spawn(|| {
            for _ in 0..iters {
                counters.b.value.fetch_add(1, Ordering::Relaxed);
            }
        });
    });

    (
        counters.a.value.load(Ordering::Relaxed),
        counters.b.value.load(Ordering::Relaxed),
    )
}

/// خط أساس بطيء يخصّص `String` جديدًا في كل دورة عبر `format!`.
pub fn format_batch_alloc(ids: &[u32]) -> usize {
    let mut total_bytes = 0;
    for &id in ids {
        let formatted = format!("id={id}");
        total_bytes += formatted.len();
    }
    total_bytes
}

/// مسار ساخن صفري التخصيص يعيد استخدام نفس `String` عبر `clear()` و `std::fmt::Write`.
pub fn format_batch_reuse(ids: &[u32]) -> usize {
    let mut scratch = String::with_capacity(64);
    let mut total_bytes = 0;
    for &id in ids {
        scratch.clear();
        let _ = write!(&mut scratch, "id={id}");
        total_bytes += scratch.len();
    }
    total_bytes
}

/// كتابة قائمة أرقام بصيغة CSV داخل مخزن معاد استخدامه دون تحرير سعته المحجوزة.
pub fn append_csv(buf: &mut String, items: &[u32]) {
    buf.clear();
    for (idx, &item) in items.iter().enumerate() {
        if idx > 0 {
            buf.push(',');
        }
        let _ = write!(buf, "{item}");
    }
}

/// تطبيع مسار نصي بدمج الشرطات المائلة المتتالية (`//`) في شرطة واحدة بصفر تخصيص للمسارات النظيفة.
///
/// يحافظ على `"/"` عند تطبيع `"//"` أو `"///"` (بدل إرجاع سلسلة فارغة `""`):
///
/// ```
/// use std::borrow::Cow;
/// use level_08_performance::normalize_path;
///
/// assert!(matches!(normalize_path("/api/v1/health"), Cow::Borrowed("/api/v1/health")));
/// assert_eq!(normalize_path("//").as_ref(), "/");
/// assert_eq!(normalize_path("/a//b/").as_ref(), "/a/b/");
/// ```
#[must_use]
pub fn normalize_path(path: &str) -> Cow<'_, str> {
    if !path.contains("//") {
        return Cow::Borrowed(path);
    }
    let mut out = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '/' && prev_slash {
            continue;
        }
        prev_slash = ch == '/';
        out.push(ch);
    }
    Cow::Owned(out)
}

/// الضرب النقطي القياسي (Scalar) كخط أساس للمقارنة.
pub fn dot_product_scalar(lhs: &[f32], rhs: &[f32]) -> f32 {
    let mut sum = 0.0f32;
    for (&left, &right) in lhs.iter().zip(rhs) {
        sum += left * right;
    }
    sum
}

/// الضرب النقطي الصديق للتحويل التلقائي (**Auto-Vectorization**) باستخدام `as_chunks::<8>()` و 8 مجمّعات.
pub fn dot_product_auto_simd(lhs: &[f32], rhs: &[f32]) -> f32 {
    let len = lhs.len().min(rhs.len());
    let lhs = lhs.get(..len).unwrap_or_default();
    let rhs = rhs.get(..len).unwrap_or_default();

    let mut acc = [0.0f32; 8];
    let (a_chunks, a_rem) = lhs.as_chunks::<8>();
    let (b_chunks, b_rem) = rhs.as_chunks::<8>();

    for (ac, bc) in a_chunks.iter().zip(b_chunks) {
        for ((acc_lane, &a_val), &b_val) in acc.iter_mut().zip(ac).zip(bc) {
            *acc_lane += a_val * b_val;
        }
    }

    let tail: f32 = a_rem
        .iter()
        .zip(b_rem)
        .map(|(left, right)| left * right)
        .sum();

    acc.into_iter().sum::<f32>() + tail
}

/// الضرب النقطي باستخدام SIMD محمول على Rust المستقر عبر `wide::f32x8`.
pub fn dot_product_wide(lhs: &[f32], rhs: &[f32]) -> f32 {
    let len = lhs.len().min(rhs.len());
    let lhs = lhs.get(..len).unwrap_or_default();
    let rhs = rhs.get(..len).unwrap_or_default();

    let mut acc = f32x8::ZERO;
    let (a_chunks, a_rem) = lhs.as_chunks::<8>();
    let (b_chunks, b_rem) = rhs.as_chunks::<8>();

    for (&ac, &bc) in a_chunks.iter().zip(b_chunks) {
        let va = f32x8::new(ac);
        let vb = f32x8::new(bc);
        acc += va * vb;
    }

    let tail: f32 = a_rem
        .iter()
        .zip(b_rem)
        .map(|(left, right)| left * right)
        .sum();

    acc.reduce_add() + tail
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn add_i32x8_avx2(_token: simd_ops::Avx2Token, lhs: [i32; 8], rhs: [i32; 8]) -> [i32; 8] {
    use std::arch::x86_64::_mm256_add_epi32;

    let va = simd_ops::load_i32x8(&lhs);
    let vb = simd_ops::load_i32x8(&rhs);
    let sum = _mm256_add_epi32(va, vb);
    let mut out = [0i32; 8];
    simd_ops::store_i32x8(&mut out, sum);
    out
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
fn add_i32x8_neon(_token: simd_ops::NeonToken, lhs: [i32; 8], rhs: [i32; 8]) -> [i32; 8] {
    use std::arch::aarch64::vaddq_s32;

    let (va0, va1) = simd_ops::load_i32x8(&lhs);
    let (vb0, vb1) = simd_ops::load_i32x8(&rhs);
    let s0 = vaddq_s32(va0, vb0);
    let s1 = vaddq_s32(va1, vb1);
    let mut out = [0i32; 8];
    simd_ops::store_i32x8(&mut out, (s0, s1));
    out
}

/// جمع 8 أعداد `i32` باستخدام AVX2 على `x86_64` أو NEON على `aarch64` مع مسار احتياطي آمن لجميع المعماريات.
///
/// ملاحظة: فحص الميزة هنا لكل متجه منفرد هو مثال نحوي مبسّط فقط؛ في حلقات الإنتاج
/// يجب رفع فحص الميزة (`Dispatch Hoisting`) خارج الحلقة فوق الشريحة الكاملة (انظر [`add_slices_i32_simd`]).
///
/// لا يُصدَّر أي مغلّف إرسال يقبل مؤشر `unsafe fn` اعتباطيًا؛ فالوصول إلى `simd_ops`
/// محصور داخل الحزمة وبمغلّفات مربوطة برموز قدرات ملموسة:
///
/// ```compile_fail,E0603
/// use level_08_performance::simd_ops;
/// let _ = simd_ops::Avx2Token::summon();
/// ```
pub fn add_i32x8(lhs: [i32; 8], rhs: [i32; 8]) -> [i32; 8] {
    simd_ops::dispatch_simd!(
        avx2: simd_ops::kernels::add_i32x8_avx2,
        neon: simd_ops::kernels::add_i32x8_neon,
        fallback: {
            let mut out = [0i32; 8];
            for ((dst, &a), &b) in out.iter_mut().zip(&lhs).zip(&rhs) {
                *dst = a.wrapping_add(b);
            }
            out
        },
        args: (lhs, rhs)
    )
}

/// جمع شريحتَي `i32` قياسيًا (`wrapping_add`) كخط أساس ومسار احتياطي لجميع المعماريات.
pub fn add_slices_i32_scalar(lhs: &[i32], rhs: &[i32], out: &mut [i32]) {
    for ((&left, &right), dst) in lhs.iter().zip(rhs).zip(out) {
        *dst = left.wrapping_add(right);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn add_slices_i32_avx2(_token: simd_ops::Avx2Token, lhs: &[i32], rhs: &[i32], out: &mut [i32]) {
    use std::arch::x86_64::_mm256_add_epi32;

    let (a_chunks, a_rem) = lhs.as_chunks::<8>();
    let (b_chunks, b_rem) = rhs.as_chunks::<8>();
    let (out_chunks, out_rem) = out.as_chunks_mut::<8>();

    for ((ac, bc), oc) in a_chunks.iter().zip(b_chunks).zip(out_chunks) {
        let va = simd_ops::load_i32x8(ac);
        let vb = simd_ops::load_i32x8(bc);
        let sum = _mm256_add_epi32(va, vb);
        simd_ops::store_i32x8(oc, sum);
    }

    for ((&left, &right), dst) in a_rem.iter().zip(b_rem).zip(out_rem) {
        *dst = left.wrapping_add(right);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
fn add_slices_i32_neon(_token: simd_ops::NeonToken, lhs: &[i32], rhs: &[i32], out: &mut [i32]) {
    use std::arch::aarch64::vaddq_s32;

    let (a_chunks, a_rem) = lhs.as_chunks::<4>();
    let (b_chunks, b_rem) = rhs.as_chunks::<4>();
    let (out_chunks, out_rem) = out.as_chunks_mut::<4>();

    for ((ac, bc), oc) in a_chunks.iter().zip(b_chunks).zip(out_chunks) {
        let va = simd_ops::load_i32x4(ac);
        let vb = simd_ops::load_i32x4(bc);
        let sum = vaddq_s32(va, vb);
        simd_ops::store_i32x4(oc, sum);
    }

    for ((&left, &right), dst) in a_rem.iter().zip(b_rem).zip(out_rem) {
        *dst = left.wrapping_add(right);
    }
}

/// جمع شريحتَي `i32` مع رفع فحص ميزة العتاد (`Dispatch Hoisting`) مرة واحدة خارج الحلقة:
/// يستخدم `AVX2` على `x86_64`، و `NEON` على `aarch64`، ومسارًا قياسيًا احتياطيًا لبقية المعماريات.
///
/// يطابق الجمع القياسي (`wrapping_add`) على الشرائح الفارغة، المحاذاة وغير المحاذاة،
/// والأطوال غير المتساوية (`min(lhs.len(), rhs.len(), out.len())`)، وحالات الفيضان.
pub fn add_slices_i32_simd(lhs: &[i32], rhs: &[i32], out: &mut [i32]) {
    let len = lhs.len().min(rhs.len()).min(out.len());
    let Some(lhs) = lhs.get(..len) else { return };
    let Some(rhs) = rhs.get(..len) else { return };
    let Some(out) = out.get_mut(..len) else {
        return;
    };

    simd_ops::dispatch_simd!(
        avx2: simd_ops::kernels::add_slices_i32_avx2,
        neon: simd_ops::kernels::add_slices_i32_neon,
        fallback: add_slices_i32_scalar(lhs, rhs, out),
        args: (lhs, rhs, out)
    );
}

/// حساب فهرس مجموعة ذاكرة التخزين المؤقت (`Cache Set Index`) لإزاحة بايتية معطاة في ذاكرة تخزين مؤقت مقسّم إلى `num_sets` مجموعة
/// بحجم سطر `line_bytes` بايت (كلاهما من قوى العدد 2؛ مثل L1d 32 KiB 8-way => `line_bytes=64, num_sets=64`).
///
/// ```
/// // خطوة 4096B (قوة للعدد 2) تسقط كل الوصولات في المجموعة 0 (تصادمات Cache-Set Conflict Misses)
/// assert_eq!(level_08_performance::cache_set_index(0, 64, 64), 0);
/// assert_eq!(level_08_performance::cache_set_index(4096, 64, 64), 0);
/// // خطوة 4160B (65 * 64B) توزّع الوصولات عبر المجموعات
/// assert_eq!(level_08_performance::cache_set_index(4160, 64, 64), 1);
/// ```
pub fn cache_set_index(byte_offset: usize, line_bytes: usize, num_sets: usize) -> usize {
    assert!(
        line_bytes.is_power_of_two(),
        "line_bytes must be a power of two"
    );
    assert!(
        num_sets.is_power_of_two(),
        "num_sets must be a power of two"
    );
    (byte_offset >> line_bytes.trailing_zeros()) & (num_sets - 1)
}

/// حساب عدد مجموعات ذاكرة التخزين المؤقت الفريدة التي يمسّها نمط وصول متكرر بخطوة `stride_bytes` لعدد `steps` خطوة.
///
/// يستخدم مجموعة بتّية على المكدس (`[u64; 64]` = 4,096 مجموعة، بصفر تخصيصات على الكومة)
/// لجميع أحجام ذاكرة تخزين مؤقت L1/L2 الشائعة (`num_sets <= 4096`)، ولا يلجأ إلى `Vec<u64>` إلا عند `num_sets > 4096`.
pub fn count_unique_cache_sets(
    base_offset: usize,
    stride_bytes: usize,
    steps: usize,
    line_bytes: usize,
    num_sets: usize,
) -> usize {
    assert!(
        line_bytes.is_power_of_two(),
        "line_bytes must be a power of two"
    );
    assert!(
        num_sets.is_power_of_two(),
        "num_sets must be a power of two"
    );

    if steps == 0 {
        return 0;
    }

    const STACK_WORDS: usize = 64;
    const STACK_MAX_SETS: usize = STACK_WORDS * 64;

    let mark_and_count = |seen: &mut [u64]| -> usize {
        let mut unique = 0usize;
        for step in 0..steps {
            let offset = base_offset.wrapping_add(step.wrapping_mul(stride_bytes));
            let set = cache_set_index(offset, line_bytes, num_sets);
            if let Some(word) = seen.get_mut(set >> 6) {
                let bit = 1u64 << (set & 63);
                if (*word & bit) == 0 {
                    *word |= bit;
                    unique += 1;
                }
            }
        }
        unique
    };

    if num_sets <= STACK_MAX_SETS {
        let mut stack_seen = [0u64; STACK_WORDS];
        mark_and_count(&mut stack_seen)
    } else {
        let mut heap_seen = vec![0u64; num_sets.div_ceil(64)];
        mark_and_count(&mut heap_seen)
    }
}

/// جمع عناصر من شريحة `u64` بخطوة ثابتة `stride_elems` لقياس أثر تصادم مجموعات ذاكرة التخزين المؤقت
/// (مثل مقارنة خطوة 512 عنصرًا = 4096B مقابل خطوة 520 عنصرًا = 4160B).
pub fn strided_sum_u64(buf: &[u64], stride_elems: usize, steps: usize) -> u64 {
    if buf.is_empty() || stride_elems == 0 {
        return 0;
    }
    let len = buf.len();
    let step = stride_elems % len;
    let mut idx = 0usize;
    let mut acc = 0u64;
    for _ in 0..steps {
        if let Some(&val) = buf.get(idx) {
            acc = acc.wrapping_add(val);
        }
        let dist = len - idx;
        idx = if step < dist { idx + step } else { step - dist };
    }
    acc
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
