//! تدريب 01 — محاذاة سطر الكاش ومنع التشارك الزائف (`E0589` + ثابت 64 بايت).
//!
//! المهمة: أصلح سمة المحاذاة على `ShardCounter` بحيث تكون قوة للعدد 2 وتضمن
//! محاذاة وحجمًا بمقدار `64` بايت (سطر كاش كامل) مع تباعد لا يقل عن `64` بايت
//! بين العناصر المتجاورة في المصفوفة، دون تعديل التأكيدات في `main`.

use std::mem::{align_of, size_of};
use std::sync::atomic::{AtomicU64, Ordering};

#[repr(align(48))]
struct ShardCounter {
    hits: AtomicU64,
}

impl ShardCounter {
    const fn new(v: u64) -> Self {
        Self {
            hits: AtomicU64::new(v),
        }
    }
}

fn main() {
    let shards = [ShardCounter::new(10), ShardCounter::new(20)];
    assert_eq!(align_of::<ShardCounter>(), 64);
    assert_eq!(size_of::<ShardCounter>(), 64);

    let a0 = (&raw const shards[0]) as usize;
    let a1 = (&raw const shards[1]) as usize;
    assert_eq!(a0 % 64, 0);
    assert!(a1.saturating_sub(a0) >= 64);
    assert_eq!(shards[0].hits.load(Ordering::Relaxed), 10);
    assert_eq!(shards[1].hits.load(Ordering::Relaxed), 20);
}
