//! أمثلة واختبارات عملية للمستوى 5: هندسة الأداء، محلية الكاش (`AoS` مقابل `SoA`)،
//! المسارات الساخنة الصفرية التخصيص، والمعالجة المتجهية (`Auto-Vectorization` و `wide::f32x8` و `std::arch`).

use std::fmt::Write;
use wide::f32x8;

/// مجموع مربعات شريحة من الأعداد الصحيحة مع جمع/ضرب آمن من الفيضان (`wrapping`).
///
/// ```
/// assert_eq!(level_05_performance::sum_squares(&[1, 2, 3, 4]), 30);
/// ```
pub fn sum_squares(xs: &[u64]) -> u64 {
    xs.iter().map(|&x| x.wrapping_mul(x)).sum()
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

/// تمثيل جُسَيمات بنمط هيكل من المصفوفات (**SoA**: Structure of Arrays) لرفع كثافة الكاش وتسهيل SIMD.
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
        .map(|i| {
            let f = (i % 64) as f32;
            ParticleAos {
                x: f * 0.5,
                y: f * 0.25,
                vx: 1.0 + (i % 7) as f32 * 0.125,
                vy: -0.5 + (i % 5) as f32 * 0.25,
                mass: 1.0 + (i % 11) as f32,
            }
        })
        .collect()
}

/// تحديث مواضع الجُسَيمات بنمط AoS (يحمّل الحقل غير المستخدَم `mass` داخل نفس سطور الكاش).
pub fn update_positions_aos(particles: &mut [ParticleAos], dt: f32) {
    for p in particles {
        p.x += p.vx * dt;
        p.y += p.vy * dt;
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

/// خط أساس بطيء يخصّص `String` جديدًا في كل دورة عبر `format!`.
pub fn format_batch_alloc(ids: &[u32]) -> usize {
    let mut total_bytes = 0;
    for &id in ids {
        let s = format!("id={id}");
        total_bytes += s.len();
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
    for (i, &n) in items.iter().enumerate() {
        if i > 0 {
            buf.push(',');
        }
        let _ = write!(buf, "{n}");
    }
}

/// الضرب النقطي القياسي (Scalar) كخط أساس للمقارنة.
pub fn dot_product_scalar(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut sum = 0.0f32;
    for (&x, &y) in a[..n].iter().zip(&b[..n]) {
        sum += x * y;
    }
    sum
}

/// الضرب النقطي الصديق للتحويل التلقائي (**Auto-Vectorization**) باستخدام `chunks_exact(8)` و 8 مجمّعات.
pub fn dot_product_auto_simd(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let (a, b) = (&a[..n], &b[..n]);

    let mut acc = [0.0f32; 8];
    let mut a_chunks = a.chunks_exact(8);
    let mut b_chunks = b.chunks_exact(8);

    for (ac, bc) in a_chunks.by_ref().zip(b_chunks.by_ref()) {
        for i in 0..8 {
            acc[i] += ac[i] * bc[i];
        }
    }

    let tail: f32 = a_chunks
        .remainder()
        .iter()
        .zip(b_chunks.remainder())
        .map(|(x, y)| x * y)
        .sum();

    acc.into_iter().sum::<f32>() + tail
}

/// الضرب النقطي باستخدام SIMD محمول على Rust المستقر عبر `wide::f32x8`.
pub fn dot_product_wide(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let (a, b) = (&a[..n], &b[..n]);

    let mut acc = f32x8::ZERO;
    let mut a_chunks = a.chunks_exact(8);
    let mut b_chunks = b.chunks_exact(8);

    for (ac, bc) in a_chunks.by_ref().zip(b_chunks.by_ref()) {
        let va = f32x8::new([
            ac[0], ac[1], ac[2], ac[3], ac[4], ac[5], ac[6], ac[7],
        ]);
        let vb = f32x8::new([
            bc[0], bc[1], bc[2], bc[3], bc[4], bc[5], bc[6], bc[7],
        ]);
        acc += va * vb;
    }

    let tail: f32 = a_chunks
        .remainder()
        .iter()
        .zip(b_chunks.remainder())
        .map(|(x, y)| x * y)
        .sum();

    acc.reduce_add() + tail
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn add_i32x8_avx2(a: [i32; 8], b: [i32; 8]) -> [i32; 8] {
    use std::arch::x86_64::*;

    let va = _mm256_loadu_si256(a.as_ptr() as *const __m256i);
    let vb = _mm256_loadu_si256(b.as_ptr() as *const __m256i);
    let sum = _mm256_add_epi32(va, vb);
    let mut out = [0i32; 8];
    _mm256_storeu_si256(out.as_mut_ptr() as *mut __m256i, sum);
    out
}

/// جمع 8 أعداد `i32` باستخدام AVX2 عند توفره وقت التشغيل مع مسار احتياطي آمن لجميع المعماريات.
pub fn add_i32x8(a: [i32; 8], b: [i32; 8]) -> [i32; 8] {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم AVX2 واستخدمنا loadu/storeu غير المشروطين بمحاذاة 32B.
        return unsafe { add_i32x8_avx2(a, b) };
    }
    core::array::from_fn(|i| a[i].wrapping_add(b[i]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sum_squares_matches_formula() {
        let data: Vec<u64> = (1..=100).collect();
        // مجموع المربعات من 1 إلى n يساوي n(n+1)(2n+1)/6
        assert_eq!(sum_squares(&data), 100 * 101 * 201 / 6);
    }

    #[test]
    fn aos_and_soa_produce_identical_positions() {
        let mut aos = sample_particles_aos(128);
        let mut soa = ParticlesSoa::from_aos(&aos);
        let dt = 0.016f32;

        update_positions_aos(&mut aos, dt);
        update_positions_soa(&mut soa, dt);

        for (i, p) in aos.iter().enumerate() {
            assert_eq!(p.x, soa.xs[i]);
            assert_eq!(p.y, soa.ys[i]);
        }
    }

    #[test]
    fn buffer_reuse_matches_alloc_and_preserves_capacity() {
        let ids: Vec<u32> = (0..500).collect();
        assert_eq!(format_batch_reuse(&ids), format_batch_alloc(&ids));

        let mut buf = String::with_capacity(64);
        let initial_cap = buf.capacity();
        append_csv(&mut buf, &[10, 20, 30]);
        assert_eq!(buf, "10,20,30");
        append_csv(&mut buf, &[1, 2, 3, 4]);
        assert_eq!(buf, "1,2,3,4");
        assert_eq!(buf.capacity(), initial_cap);
    }

    #[test]
    fn dot_product_implementations_match_exactly_on_binary_floats() {
        let cases: &[(&[f32], &[f32])] = &[
            (&[], &[]),
            (&[1.5, -2.0, 4.0], &[2.0, 3.0, -0.5]),
            (&[1.0; 8], &[2.0; 8]),
            (&[1.0; 19], &[3.0; 19]),
            // أطوال غير متساوية للتأكد من استخدام min(len) بشكل متطابق
            (&[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0], &[2.0; 9]),
        ];

        for &(a, b) in cases {
            let scalar = dot_product_scalar(a, b);
            let auto_simd = dot_product_auto_simd(a, b);
            let portable_wide = dot_product_wide(a, b);

            assert_eq!(scalar, auto_simd);
            assert_eq!(scalar, portable_wide);
        }
    }

    #[test]
    fn dot_product_implementations_agree_on_large_vectors() {
        let a: Vec<f32> = (0..1027).map(|i| ((i % 16) as f32) * 0.25).collect();
        let b: Vec<f32> = (0..1027).map(|i| (((i + 3) % 16) as f32) * 0.5).collect();

        let scalar = dot_product_scalar(&a, &b);
        let auto_simd = dot_product_auto_simd(&a, &b);
        let portable_wide = dot_product_wide(&a, &b);

        assert_eq!(scalar, auto_simd);
        assert_eq!(scalar, portable_wide);
    }

    #[test]
    fn add_i32x8_matches_scalar_including_wrapping() {
        let a = [1, -5, i32::MAX, i32::MIN, 42, 0, -100, 7];
        let b = [2, 5, 1, -1, 58, 0, 25, -7];
        let expected = core::array::from_fn(|i| a[i].wrapping_add(b[i]));

        assert_eq!(add_i32x8(a, b), expected);
    }
}
