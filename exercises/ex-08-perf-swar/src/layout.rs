//! # وحدة تخطيط الذاكرة ومحاذاة الكاش (`layout` — درس 8.1)
//!
//! تغطي هذه الوحدة ثلاث ركائز لتخطيط الذاكرة ومحلية الكاش:
//! 1. تقليص الحشو في [`CompactRecord`] مع الحفاظ على `#[repr(C)]`.
//! 2. عزل سطر الكاش في [`CachePaddedSlot`] لمنع التشارك الزائف (`False Sharing`).
//! 3. التحويل من `AoS` ([`ParticleAos`]) إلى `SoA` ([`ParticleSoa`]) وتحديث المواضع في [`update_positions_soa`].

use std::sync::atomic::AtomicU64;

/// سجلّ ذو تخطيط `#[repr(C)]` ثابت.
///
/// العقد المطلوب:
/// - حافظ على `#[repr(C)]` وعلى أسماء الحقول وأنواعها كما هي.
/// - قلّص `size_of::<CompactRecord>()` إلى `16` بايت بمحاذاة `8` بايت عبر إزالة الحشو المهدر.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct CompactRecord {
    pub tag: u8,
    pub timestamp: u64,
    pub flags: u8,
}

/// عدّاد ذرّي معزول لمنع التشارك الزائف (`False Sharing`) مع المُجلِب المكاني على `x86_64` ومعالجات `ARM64`.
///
/// العقد المطلوب:
/// - يجب أن يساوي كلٌّ من `align_of::<CachePaddedSlot>()` و `size_of::<CachePaddedSlot>()` القيمة `128` بايت.
/// - يجب أن تفصل مسافة لا تقل عن `128` بايت بين أي عنصرَين متجاورَين داخل مصفوفة `[CachePaddedSlot; N]`.
#[derive(Debug)]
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
    /// العقد المطلوب:
    /// - احفظ ترتيب العناصر في جميع الأعمدة الخمسة دون فقدان أو تبديل.
    /// - تعامل مع الشريحة الفارغة بأمان بإرجاع أعمدة فارغة.
    /// - تفادَ إعادة التخصيص المتكررة أثناء بناء الأعمدة.
    #[expect(
        unused_variables,
        reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
    )]
    pub fn from_aos(particles: &[ParticleAos]) -> Self {
        todo!("حوّل شريحة AoS إلى هيكل ParticleSoa")
    }
}

/// حدّث مواضع الجُسَيمات بنمط `SoA` وفق المعادلة `x += vx * dt` و `y += vy * dt`.
///
/// العقد المطلوب:
/// - حدّث كل موضع حتى أصغر طول مشترك لكل محور (`xs`/`vxs` و `ys`/`vys`) دون `panic!` عند اختلاف الأطوال أو الفراغ.
/// - لا تقرأ أو تعدّل عمود `masses` إطلاقًا (تبقى قيمه متطابقة بتًّا لبتّ).
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn update_positions_soa(particles: &mut ParticleSoa, dt: f32) {
    todo!("حدّث موضعي xs و ys بنمط SoA دون المساس بـ masses")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};
    use std::sync::atomic::Ordering;

    /// إثبات وقت الترجمة لبقاء `CompactRecord` متوافقًا مع `C ABI` (`#[repr(C)]`).
    /// حذف `#[repr(C)]` يفشل الترجمة فورًا بخطأ `improper_ctypes_definitions`.
    #[deny(improper_ctypes_definitions)]
    extern "C" fn assert_compact_record_c_abi(rec: CompactRecord) -> CompactRecord {
        rec
    }

    #[test]
    fn compact_record_reordered_to_16_bytes() {
        const SIZE: usize = size_of::<CompactRecord>();
        const ALIGN: usize = align_of::<CompactRecord>();
        const TAG_OFF: usize = offset_of!(CompactRecord, tag);
        const TS_OFF: usize = offset_of!(CompactRecord, timestamp);
        const FLAGS_OFF: usize = offset_of!(CompactRecord, flags);

        let rec = assert_compact_record_c_abi(CompactRecord {
            tag: 7,
            timestamp: 0x0102_0304_0506_0708,
            flags: 0xAA,
        });
        assert_eq!(rec.tag, 7);
        assert_eq!(rec.timestamp, 0x0102_0304_0506_0708);
        assert_eq!(rec.flags, 0xAA);
        assert_eq!(SIZE, 16);
        assert_eq!(ALIGN, 8);
        assert!(
            matches!(
                (TS_OFF, TAG_OFF, FLAGS_OFF),
                (0, 8, 9) | (0, 9, 8) | (8, 0, 1) | (8, 1, 0)
            ),
            "ترتيب #[repr(C)] غير صالح بحجم 16 بايت: timestamp@{TS_OFF}, tag@{TAG_OFF}, flags@{FLAGS_OFF}"
        );
    }

    #[test]
    fn cache_padded_slot_aligned_to_cache_line() {
        let slots = [CachePaddedSlot::new(42), CachePaddedSlot::new(99)];
        assert_eq!(slots[0].counter.load(Ordering::Relaxed), 42);
        assert_eq!(slots[1].counter.load(Ordering::Relaxed), 99);
        assert_eq!(align_of::<CachePaddedSlot>(), 128);
        assert_eq!(size_of::<CachePaddedSlot>(), 128);

        let addr0 = (&raw const slots[0]) as usize;
        let addr1 = (&raw const slots[1]) as usize;
        assert_eq!(addr0 % 128, 0);
        assert_eq!(addr1 % 128, 0);
        assert!(addr1.saturating_sub(addr0) >= 128);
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
        assert!(soa.xs.capacity() >= aos.len());
        assert!(soa.ys.capacity() >= aos.len());
        assert!(soa.vxs.capacity() >= aos.len());
        assert!(soa.vys.capacity() >= aos.len());
        assert!(soa.masses.capacity() >= aos.len());
    }

    #[test]
    fn update_positions_soa_matches_aos_and_leaves_masses_untouched() {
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
                mass: -0.0,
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
        let original_mass_bits: Vec<u32> = soa.masses.iter().map(|m| m.to_bits()).collect();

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
        let current_mass_bits: Vec<u32> = soa.masses.iter().map(|m| m.to_bits()).collect();
        assert_eq!(soa.xs, expected_xs);
        assert_eq!(soa.ys, expected_ys);
        assert_eq!(current_mass_bits, original_mass_bits);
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

        let mut empty = ParticleSoa::from_aos(&[]);
        update_positions_soa(&mut empty, 1.0);
        assert!(empty.xs.is_empty());
    }
}
