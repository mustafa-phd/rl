use super::*;
use std::mem::{align_of, size_of};
use std::sync::atomic::Ordering;

#[test]
fn compact_record_reordered_to_16_bytes() {
    const SIZE: usize = size_of::<CompactRecord>();
    const ALIGN: usize = align_of::<CompactRecord>();
    const OFFSETS: (usize, usize, usize) = super::abi_proof::compact_record_offsets();
    const TS_OFF: usize = OFFSETS.0;
    const TAG_OFF: usize = OFFSETS.1;
    const FLAGS_OFF: usize = OFFSETS.2;

    let rec = super::abi_proof::assert_compact_record_c_abi(CompactRecord {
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
