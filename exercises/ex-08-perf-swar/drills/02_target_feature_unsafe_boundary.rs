//! تدريب 02 — حدود `#[target_feature]` و `unsafe` في Rust 2024 (`E0133`).
//!
//! المهمة: استدعاء دالة تحمل `#[target_feature]` من مستدعٍ عادي يتطلب فحص ميزة العتاد
//! وقت التشغيل وكتلة `unsafe` صريحة موثّقة بـ `// SAFETY:`. أصلح `sum_u32_fast` دون
//! إزالة `#[target_feature]` أو تغيير التأكيدات في `main`.

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn sum_u32_kernel(xs: &[u32]) -> u32 {
    xs.iter().copied().fold(0u32, u32::wrapping_add)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn sum_u32_kernel(xs: &[u32]) -> u32 {
    xs.iter().copied().fold(0u32, u32::wrapping_add)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
unsafe fn sum_u32_kernel(xs: &[u32]) -> u32 {
    xs.iter().copied().fold(0u32, u32::wrapping_add)
}

fn sum_u32_fast(xs: &[u32]) -> u32 {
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

fn main() {
    let data = [1u32, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    assert_eq!(sum_u32_fast(&data), 55);
    assert_eq!(sum_u32_fast(&[]), 0);
}
