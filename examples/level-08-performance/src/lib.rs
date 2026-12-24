//! أمثلة واختبارات عملية للمستوى 8: هندسة الأداء، محلية الكاش (`AoS` مقابل `SoA`)،
//! المسارات الساخنة الصفرية التخصيص، المعالجة المتجهية (`Auto-Vectorization` و `wide::f32x8` و `std::arch`)،
//! وماسحات الأقنعة البتّية بنمط SWAR و AVX2 بكتل 64 بايت: `scanner` (`scan_simd`)، ومقطّع النصوص `gigatoken`، ومحلّل `simdxml` بالشريط المسطّح، ومُحقِّق `UTF-8` المتجهي `utf8`.

pub mod gigatoken;
pub mod scanner;
pub(crate) mod simd_ops;
pub mod simdxml;
pub mod utf8;

/// مدخل شريط مسطّح خالٍ من مدد الصلاحية (`Lifetime-Free Span Entry`) يختزن النوع والإزاحة والطول
/// لإعادة استخدام نفس المتجه عبر مدخلات قصيرة العمر بصفر تخصيصات ودون فخّ ثبات التباين (`&mut Vec<Token<'a>>`).
///
/// حجمه 24 بايت على معماريات 64-بت عندما يكون `K` تعدادًا ببايت واحد، ولا يفرض حدّ 4 GiB لأنه يستخدم `usize`.
/// حقلا `pos` و `len` خاصّان لمنع تزوير الإزاحات خارجيًا، بينما توفّر [`Self::checked_slice_with_offset`]
/// قصًّا محميًا ضد الفيضان وتجاوز الحدود يعيد `Option`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanEntry<K> {
    pub kind: K,
    pos: usize,
    len: usize,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<SpanEntry<u8>>() == 24);

impl<K> SpanEntry<K> {
    /// بناء مدخل إزاحة داخليًا داخل الحزمة فقط للحفاظ على سلامة الإزاحات الصادرة من الماسحات.
    #[inline]
    pub(crate) const fn new(kind: K, pos: usize, len: usize) -> Self {
        Self { kind, pos, len }
    }

    /// إزاحة بداية المدخل بالبايت داخل شريحة المدخل الأصلية.
    #[inline]
    pub const fn pos(&self) -> usize {
        self.pos
    }

    /// طول الشريحة الدلالية بالبايت.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// يعيد `true` إذا كان طول الشريحة الدلالية صفرًا.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// استرجاع شريحة `&'a [u8]` صفرية النسخ مع إزاحة ترويسة إضافية (`extra_offset`) وحماية من الفيضان
    /// وتجاوز الحدود (`checked_add` + `input.get(start..end)`).
    #[inline]
    pub fn checked_slice_with_offset<'a>(
        &self,
        input: &'a [u8],
        extra_offset: usize,
    ) -> Option<&'a [u8]> {
        let start = self.pos.checked_add(extra_offset)?;
        let end = start.checked_add(self.len)?;
        input.get(start..end)
    }
}

/// شريط إزاحات مسطّح خالٍ من مدد الصلاحية قابل لإعادة الاستخدام عبر `clear()` مع الاحتفاظ بالسعة المحجوزة.
pub type SpanTape<K> = Vec<SpanEntry<K>>;

/// مصرف صفري الكلفة (`Zero-Cost Sink`) لاستقبال إزاحات الرموز (`kind`, `pos`, `len`)
/// وتوجيهها أحاديًا (`Monomorphization`) إما إلى شريط إزاحات معاد استخدامه [`SpanTape<K>`]
/// أو مباشرةً إلى شريط رموز مستعارة في تمريرة واحدة دون تخصيص وسيط أو إرسال ديناميكي (`dyn`).
pub trait SpanSink<K> {
    /// تهيئة المصرف قبل بدء مسح جديد (تفريغ المخزن المعاد استخدامه دون تحرير سعته).
    fn clear(&mut self);

    /// تسجيل رمز جديد من النوع `kind` عند الإزاحة `pos` وطول الشريحة الدلالية `len`.
    fn push_span(&mut self, kind: K, pos: usize, len: usize);
}

impl<K> SpanSink<K> for SpanTape<K> {
    #[inline(always)]
    fn clear(&mut self) {
        Vec::clear(self);
    }

    #[inline(always)]
    fn push_span(&mut self, kind: K, pos: usize, len: usize) {
        self.push(SpanEntry::new(kind, pos, len));
    }
}

/// محوّل صفري الكلفة يبني رمزًا مستعارًا `T` من مدخل الشريط `(input, kind, pos, len)` دون إرسال ديناميكي.
pub(crate) trait SliceTokenBuilder<'a, K, T> {
    fn build(&mut self, input: &'a [u8], kind: K, pos: usize, len: usize) -> T;
}

impl<'a, K, T, F> SliceTokenBuilder<'a, K, T> for F
where
    F: FnMut(&'a [u8], K, usize, usize) -> T,
{
    #[inline(always)]
    fn build(&mut self, input: &'a [u8], kind: K, pos: usize, len: usize) -> T {
        self(input, kind, pos, len)
    }
}

/// مصرف عام صفري الكلفة يبني متجه رموز مستعارة `Vec<T>` في تمريرة واحدة دون شريط إزاحات وسيط
/// ودون إرسال ديناميكي (`dyn SpanSink`)، مع الحفاظ على التضمين الأحادي داخل حلقات `#[target_feature]`.
pub(crate) struct SliceTapeSink<'a, K, T, F> {
    input: &'a [u8],
    tape: Vec<T>,
    build: F,
    _kind: std::marker::PhantomData<K>,
}

impl<'a, K, T, F> SliceTapeSink<'a, K, T, F>
where
    F: SliceTokenBuilder<'a, K, T>,
{
    #[inline]
    pub(crate) fn with_capacity(input: &'a [u8], capacity: usize, build: F) -> Self {
        Self {
            input,
            tape: Vec::with_capacity(capacity),
            build,
            _kind: std::marker::PhantomData,
        }
    }

    #[inline]
    pub(crate) fn into_tape(self) -> Vec<T> {
        self.tape
    }
}

impl<'a, K, T, F> SpanSink<K> for SliceTapeSink<'a, K, T, F>
where
    F: SliceTokenBuilder<'a, K, T>,
{
    #[inline(always)]
    fn clear(&mut self) {
        self.tape.clear();
    }

    #[inline(always)]
    fn push_span(&mut self, kind: K, pos: usize, len: usize) {
        let token = self.build.build(self.input, kind, pos, len);
        self.tape.push(token);
    }
}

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

/// عدّادان ذرّيان متجاوران في نفس سطر الكاش (16 بايت إجمالًا) لإظهار أثر التشارك الزائف (False Sharing).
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

/// غلاف محاذى لـ 128 بايت لمنع التشارك الزائف على سطور 64B ومُجلِب الكاش المكاني (Spatial Prefetcher) على x86_64 و Apple Silicon.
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

/// عدّادان ذرّيان معزولان بمحاذاة 128 بايت لكل منهما لمنع ارتداد سطور الكاش بين الأنوية.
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
    thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..iters {
                counters.a.fetch_add(1, Ordering::Relaxed);
            }
        });
        s.spawn(|| {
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
    thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..iters {
                counters.a.value.fetch_add(1, Ordering::Relaxed);
            }
        });
        s.spawn(|| {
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

/// الضرب النقطي الصديق للتحويل التلقائي (**Auto-Vectorization**) باستخدام `as_chunks::<8>()` و 8 مجمّعات.
pub fn dot_product_auto_simd(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let (a, b) = (&a[..n], &b[..n]);

    let mut acc = [0.0f32; 8];
    let (a_chunks, a_rem) = a.as_chunks::<8>();
    let (b_chunks, b_rem) = b.as_chunks::<8>();

    for (ac, bc) in a_chunks.iter().zip(b_chunks) {
        for i in 0..8 {
            acc[i] += ac[i] * bc[i];
        }
    }

    let tail: f32 = a_rem.iter().zip(b_rem).map(|(x, y)| x * y).sum();

    acc.into_iter().sum::<f32>() + tail
}

/// الضرب النقطي باستخدام SIMD محمول على Rust المستقر عبر `wide::f32x8`.
pub fn dot_product_wide(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let (a, b) = (&a[..n], &b[..n]);

    let mut acc = f32x8::ZERO;
    let (a_chunks, a_rem) = a.as_chunks::<8>();
    let (b_chunks, b_rem) = b.as_chunks::<8>();

    for (&ac, &bc) in a_chunks.iter().zip(b_chunks) {
        let va = f32x8::new(ac);
        let vb = f32x8::new(bc);
        acc += va * vb;
    }

    let tail: f32 = a_rem.iter().zip(b_rem).map(|(x, y)| x * y).sum();

    acc.reduce_add() + tail
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn add_i32x8_avx2(_token: simd_ops::Avx2Token, a: [i32; 8], b: [i32; 8]) -> [i32; 8] {
    use std::arch::x86_64::_mm256_add_epi32;

    let va = simd_ops::load_i32x8(&a);
    let vb = simd_ops::load_i32x8(&b);
    let sum = _mm256_add_epi32(va, vb);
    let mut out = [0i32; 8];
    simd_ops::store_i32x8(&mut out, sum);
    out
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
fn add_i32x8_neon(_token: simd_ops::NeonToken, a: [i32; 8], b: [i32; 8]) -> [i32; 8] {
    use std::arch::aarch64::vaddq_s32;

    let (va0, va1) = simd_ops::load_i32x8(&a);
    let (vb0, vb1) = simd_ops::load_i32x8(&b);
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
pub fn add_i32x8(a: [i32; 8], b: [i32; 8]) -> [i32; 8] {
    simd_ops::dispatch_simd!(
        avx2: add_i32x8_avx2,
        neon: add_i32x8_neon,
        fallback: core::array::from_fn(|i| a[i].wrapping_add(b[i])),
        args: (a, b)
    )
}

/// جمع شريحتَي `i32` قياسيًا (`wrapping_add`) كخط أساس ومسار احتياطي لجميع المعماريات.
pub fn add_slices_i32_scalar(a: &[i32], b: &[i32], out: &mut [i32]) {
    let n = a.len().min(b.len()).min(out.len());
    for ((&x, &y), dst) in a[..n].iter().zip(&b[..n]).zip(&mut out[..n]) {
        *dst = x.wrapping_add(y);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn add_slices_i32_avx2(_token: simd_ops::Avx2Token, a: &[i32], b: &[i32], out: &mut [i32]) {
    use std::arch::x86_64::_mm256_add_epi32;

    let (a_chunks, a_rem) = a.as_chunks::<8>();
    let (b_chunks, b_rem) = b.as_chunks::<8>();
    let (out_chunks, out_rem) = out.as_chunks_mut::<8>();

    for ((ac, bc), oc) in a_chunks.iter().zip(b_chunks).zip(out_chunks) {
        let va = simd_ops::load_i32x8(ac);
        let vb = simd_ops::load_i32x8(bc);
        let sum = _mm256_add_epi32(va, vb);
        simd_ops::store_i32x8(oc, sum);
    }

    for ((&x, &y), dst) in a_rem.iter().zip(b_rem).zip(out_rem) {
        *dst = x.wrapping_add(y);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
fn add_slices_i32_neon(_token: simd_ops::NeonToken, a: &[i32], b: &[i32], out: &mut [i32]) {
    use std::arch::aarch64::vaddq_s32;

    let (a_chunks, a_rem) = a.as_chunks::<4>();
    let (b_chunks, b_rem) = b.as_chunks::<4>();
    let (out_chunks, out_rem) = out.as_chunks_mut::<4>();

    for ((ac, bc), oc) in a_chunks.iter().zip(b_chunks).zip(out_chunks) {
        let va = simd_ops::load_i32x4(ac);
        let vb = simd_ops::load_i32x4(bc);
        let sum = vaddq_s32(va, vb);
        simd_ops::store_i32x4(oc, sum);
    }

    for ((&x, &y), dst) in a_rem.iter().zip(b_rem).zip(out_rem) {
        *dst = x.wrapping_add(y);
    }
}

/// جمع شريحتَي `i32` مع رفع فحص ميزة العتاد (`Dispatch Hoisting`) مرة واحدة خارج الحلقة:
/// يستخدم `AVX2` على `x86_64`، و `NEON` على `aarch64`، ومسارًا قياسيًا احتياطيًا لبقية المعماريات.
///
/// يطابق الجمع القياسي (`wrapping_add`) على الشرائح الفارغة، المحاذاة وغير المحاذاة،
/// والأطوال غير المتساوية (`min(a.len(), b.len(), out.len())`)، وحالات الفيضان.
pub fn add_slices_i32_simd(a: &[i32], b: &[i32], out: &mut [i32]) {
    let n = a.len().min(b.len()).min(out.len());
    let (a, b, out) = (&a[..n], &b[..n], &mut out[..n]);

    simd_ops::dispatch_simd!(
        avx2: add_slices_i32_avx2,
        neon: add_slices_i32_neon,
        fallback: add_slices_i32_scalar(a, b, out),
        args: (a, b, out)
    );
}

/// حساب فهرس مجموعة الكاش (`Cache Set Index`) لإزاحة بايتية معطاة في كاش مقسّم إلى `num_sets` مجموعة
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

/// حساب عدد مجموعات الكاش الفريدة التي يمسّها نمط وصول متكرر بخطوة `stride_bytes` لعدد `steps` خطوة.
///
/// يستخدم مجموعة بتّية على المكدس (`[u64; 64]` = 4,096 مجموعة، بصفر تخصيصات على الكومة)
/// لجميع أحجام كاش L1/L2 الشائعة (`num_sets <= 4096`)، ولا يلجأ إلى `Vec<u64>` إلا عند `num_sets > 4096`.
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

    #[inline(always)]
    fn mark_and_count(
        seen: &mut [u64],
        base_offset: usize,
        stride_bytes: usize,
        steps: usize,
        line_bytes: usize,
        num_sets: usize,
    ) -> usize {
        let mut unique = 0usize;
        for step in 0..steps {
            let offset = base_offset.wrapping_add(step.wrapping_mul(stride_bytes));
            let set = cache_set_index(offset, line_bytes, num_sets);
            let word = &mut seen[set >> 6];
            let bit = 1u64 << (set & 63);
            if (*word & bit) == 0 {
                *word |= bit;
                unique += 1;
            }
        }
        unique
    }

    if num_sets <= STACK_MAX_SETS {
        let mut stack_seen = [0u64; STACK_WORDS];
        mark_and_count(
            &mut stack_seen,
            base_offset,
            stride_bytes,
            steps,
            line_bytes,
            num_sets,
        )
    } else {
        let mut heap_seen = vec![0u64; num_sets.div_ceil(64)];
        mark_and_count(
            &mut heap_seen,
            base_offset,
            stride_bytes,
            steps,
            line_bytes,
            num_sets,
        )
    }
}

/// جمع عناصر من شريحة `u64` بخطوة ثابتة `stride_elems` لقياس أثر تصادم مجموعات الكاش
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
        acc = acc.wrapping_add(buf[idx]);
        let dist = len - idx;
        idx = if step < dist { idx + step } else { step - dist };
    }
    acc
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
