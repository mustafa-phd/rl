//! # وحدة تخطيط الذاكرة ومحاذاة الكاش (`layout` — درس 8.1)
//!
//! تحتوي هذه الوحدة على ثلاثة تمارين لتخطيط الذاكرة ومحلية الكاش:
//! 1. تقليص حشو `#[repr(C)]` في [`CompactRecord`] (`24 B -> 16 B`).
//! 2. عزل سطر الكاش في [`CachePaddedSlot`] بمحاذاة `128 B` لمنع `False Sharing`.
//! 3. التحويل من `AoS` ([`ParticleAos`]) إلى `SoA` ([`ParticleSoa`]) وتحديث المواضع في [`update_positions_soa`] دون لمس حقل `masses`.

use std::sync::atomic::AtomicU64;

/// سجلّ ذو تخطيط C ثابت (`#[repr(C)]`) يحتوي حشوًا مهدرًا عمدًا (24 بايت).
///
/// المطلوب: أعد ترتيب الحقول من الأكبر محاذاة إلى الأصغر مع الإبقاء على `#[repr(C)]`
/// حتى ينخفض `size_of::<CompactRecord>()` من `24` بايت إلى `16` بايت دون تغيير أسماء الحقول.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct CompactRecord {
    // ثابت مكسور عمدًا: 1 + (7 pad) + 8 + 1 + (7 pad) = 24 بايت.
    pub tag: u8,
    pub timestamp: u64,
    pub flags: u8,
}

/// عدّاد ذرّي معزول بمحاذاة 128 بايت لمنع التشارك الزائف (`False Sharing`) مع مُجلِب الكاش المكاني (Spatial Prefetcher) على `x86_64` ومعالجات Apple Silicon.
///
/// المطلوب: أضف سمة المحاذاة `#[repr(align(128))]` حتى يصبح كلٌّ من
/// `align_of::<CachePaddedSlot>()` و `size_of::<CachePaddedSlot>()` مساويًا لـ `128` بايت.
#[derive(Debug)]
// ثابت مكسور عمدًا: المحاذاة الحالية 8 بايت فقط؛ أضف #[repr(align(128))].
pub struct CachePaddedSlot {
    pub counter: AtomicU64,
}

impl CachePaddedSlot {
    pub fn new(initial: u64) -> Self {
        Self {
            counter: AtomicU64::new(initial),
        }
    }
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
pub struct ParticleSoa {
    pub xs: Vec<f32>,
    pub ys: Vec<f32>,
    pub vxs: Vec<f32>,
    pub vys: Vec<f32>,
    pub masses: Vec<f32>,
}

impl ParticleSoa {
    /// حوّل شريحة جُسَيمات من تخطيط `AoS` ([`ParticleAos`]) إلى تخطيط `SoA` ([`ParticleSoa`]).
    ///
    /// المطلوب:
    /// - احجز السعة مسبقًا بـ `Vec::with_capacity(particles.len())` لكل حقل لتجنّب إعادة التخصيص.
    /// - انسخ كل حقل (`x`, `y`, `vx`, `vy`, `mass`) إلى عموده المقابل بنفس الترتيب.
    #[allow(unused_variables)]
    pub fn from_aos(particles: &[ParticleAos]) -> Self {
        todo!("احجز خمسة متجهات بسعة particles.len() ووزّع حقول ParticleAos إلى أعمدة ParticleSoa")
    }
}

/// حدّث مواضع الجُسَيمات بنمط `SoA`: احسب `x += vx * dt` و `y += vy * dt` دون لمس عمود `masses`.
///
/// المطلوب:
/// - مرّر على `particles.xs.iter_mut().zip(&particles.vxs)` ثم `particles.ys.iter_mut().zip(&particles.vys)`
///   بأمان دون `panic!` حتى لو اختلفت أطوال الأعمدة أو كانت فارغة.
/// - لا تعدّل `particles.masses` أبدًا (هذا جوهر ميزة `SoA`: تخطّي الحقول الباردة خارج الكاش).
#[allow(unused_variables)]
pub fn update_positions_soa(particles: &mut ParticleSoa, dt: f32) {
    todo!("حدّث xs و ys عبر zip مع vxs و vys دون لمس masses")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};
    use std::sync::atomic::Ordering;

    #[test]
    fn compact_record_reordered_to_16_bytes() {
        let rec = CompactRecord {
            tag: 7,
            timestamp: 0x0102_0304_0506_0708,
            flags: 0xAA,
        };
        assert_eq!(rec.tag, 7);
        assert_eq!(rec.timestamp, 0x0102_0304_0506_0708);
        assert_eq!(rec.flags, 0xAA);
        assert_eq!(size_of::<CompactRecord>(), 16);
        assert_eq!(align_of::<CompactRecord>(), 8);
    }

    #[test]
    fn cache_padded_slot_aligned_to_cache_line() {
        let slot = CachePaddedSlot::new(42);
        assert_eq!(slot.counter.load(Ordering::Relaxed), 42);
        assert_eq!(align_of::<CachePaddedSlot>(), 128);
        assert_eq!(size_of::<CachePaddedSlot>(), 128);
    }

    #[test]
    fn particle_soa_from_aos_preserves_order_and_handles_empty() {
        let empty = ParticleSoa::from_aos(&[]);
        assert!(empty.xs.is_empty());
        assert!(empty.ys.is_empty());
        assert!(empty.vxs.is_empty());
        assert!(empty.vys.is_empty());
        assert!(empty.masses.is_empty());

        let aos = [
            ParticleAos {
                x: 1.0,
                y: -2.0,
                vx: 0.5,
                vy: 1.5,
                mass: 4.0,
            },
            ParticleAos {
                x: 3.5,
                y: 8.0,
                vx: -1.0,
                vy: 0.25,
                mass: 9.0,
            },
        ];
        let soa = ParticleSoa::from_aos(&aos);
        assert_eq!(soa.xs, vec![1.0, 3.5]);
        assert_eq!(soa.ys, vec![-2.0, 8.0]);
        assert_eq!(soa.vxs, vec![0.5, -1.0]);
        assert_eq!(soa.vys, vec![1.5, 0.25]);
        assert_eq!(soa.masses, vec![4.0, 9.0]);
    }

    #[test]
    fn update_positions_soa_matches_aos_and_leaves_masses_untouched() {
        // قيم بقوى دقيقة للعدد 2 في IEEE-754 لتكون المقارنة بـ assert_eq! دقيقة بلا تقريب.
        let mut aos = vec![
            ParticleAos {
                x: 1.0,
                y: 2.0,
                vx: 0.5,
                vy: -1.5,
                mass: 10.0,
            },
            ParticleAos {
                x: -4.0,
                y: 0.25,
                vx: 2.0,
                vy: 0.5,
                mass: 25.0,
            },
            ParticleAos {
                x: 8.0,
                y: -3.0,
                vx: -0.25,
                vy: 4.0,
                mass: 7.5,
            },
        ];
        let mut soa = ParticleSoa::from_aos(&aos);
        let original_masses = soa.masses.clone();

        // خطوة زمنية صفرية لا تغيّر المواضع
        update_positions_soa(&mut soa, 0.0);
        assert_eq!(soa.xs, vec![1.0, -4.0, 8.0]);
        assert_eq!(soa.ys, vec![2.0, 0.25, -3.0]);

        let dt = 0.5;
        for p in &mut aos {
            p.x += p.vx * dt;
            p.y += p.vy * dt;
        }
        update_positions_soa(&mut soa, dt);

        let expected_xs: Vec<f32> = aos.iter().map(|p| p.x).collect();
        let expected_ys: Vec<f32> = aos.iter().map(|p| p.y).collect();
        assert_eq!(soa.xs, expected_xs);
        assert_eq!(soa.ys, expected_ys);
        assert_eq!(soa.masses, original_masses);
    }

    #[test]
    fn update_positions_soa_handles_mismatched_column_lengths_without_panic() {
        let mut soa = ParticleSoa {
            xs: vec![1.0, 2.0, 3.0],
            ys: vec![4.0],
            vxs: vec![2.0],
            vys: vec![0.5, 1.0, 2.0],
            masses: vec![99.0],
        };
        update_positions_soa(&mut soa, 2.0);
        assert_eq!(soa.xs, vec![5.0, 2.0, 3.0]);
        assert_eq!(soa.ys, vec![5.0]);
        assert_eq!(soa.masses, vec![99.0]);
    }
}
