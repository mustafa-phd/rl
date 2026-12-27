//! تدريب 01 — محاذاة سطر الذاكرة المخبئية ومنع التشارك الزائف (`E0589` + ثابت 64 بايت).
//!
//! المهمة: أصلح سمة المحاذاة على `ShardCounter` بحيث تكون قوة للعدد 2 وتضمن
//! محاذاة وحجمًا بمقدار `64` بايت (سطر ذاكرة مخبئية كامل) مع تباعد لا يقل عن `64` بايت
//! بين العناصر المتجاورة في المصفوفة.

#![crate_type = "lib"]

use std::sync::atomic::{AtomicU64, Ordering};

#[repr(align(48))]
pub struct ShardCounter {
    hits: AtomicU64,
}

impl ShardCounter {
    pub const fn new(v: u64) -> Self {
        Self {
            hits: AtomicU64::new(v),
        }
    }

    pub fn load(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }
}
