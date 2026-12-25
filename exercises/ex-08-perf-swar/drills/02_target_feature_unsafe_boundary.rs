//! تدريب 02 — حدود `#[target_feature]` و `unsafe` في Rust 2024 (`E0133`).
//!
//! المهمة: في Rust 2024 (`target_feature_11`) تُكتَب الدالة `sum_u32_kernel` بوصفها
//! دالة `fn` آمنة تحمل `#[target_feature]`، لكن استدعاءها من مستدعٍ عادي لا يزال يتطلب
//! فحص ميزة العتاد وقت التشغيل وكتلة `unsafe` صريحة موثّقة بـ `// SAFETY:`. أصلح
//! `sum_u32_fast` دون إزالة `#[target_feature]` ودون تحويل `sum_u32_kernel` إلى `unsafe fn`.

#![crate_type = "lib"]

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn sum_u32_kernel(xs: &[u32]) -> u32 {
    xs.iter().copied().fold(0u32, u32::wrapping_add)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
fn sum_u32_kernel(xs: &[u32]) -> u32 {
    xs.iter().copied().fold(0u32, u32::wrapping_add)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn sum_u32_kernel(xs: &[u32]) -> u32 {
    xs.iter().copied().fold(0u32, u32::wrapping_add)
}

pub fn sum_u32_fast(xs: &[u32]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return sum_u32_kernel(xs);
        }
        return xs.iter().copied().fold(0u32, u32::wrapping_add);
    }
    #[cfg(target_arch = "aarch64")]
    {
        return sum_u32_kernel(xs);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        sum_u32_kernel(xs)
    }
}
