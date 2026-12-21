//! برنامج تطبيقي صغير للتدريب على التحليل بـ `--profile profiling` و `perf stat` و `cargo flamegraph`.
//!
//! التشغيل:
//! ```bash
//! cargo build --manifest-path examples/Cargo.toml -p level-05-performance --examples --profile profiling
//! cargo run --manifest-path examples/Cargo.toml -p level-05-performance --profile profiling --example profiling_workload
//! ```

use level_05_performance::{
    dot_product_wide, format_batch_reuse, sample_particles_aos, update_positions_soa, ParticlesSoa,
};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let start = Instant::now();

    let aos = sample_particles_aos(32_768);
    let mut soa = ParticlesSoa::from_aos(&aos);
    let ids: Vec<u32> = (0..4_096).collect();
    let a: Vec<f32> = (0..32_768).map(|i| ((i % 16) as f32) * 0.25).collect();
    let b: Vec<f32> = (0..32_768).map(|i| (((i + 3) % 16) as f32) * 0.5).collect();

    let mut formatted_bytes = 0usize;
    let mut dot_acc = 0.0f32;

    for _ in 0..25 {
        update_positions_soa(black_box(&mut soa), black_box(0.016));
        formatted_bytes = formatted_bytes.wrapping_add(format_batch_reuse(black_box(&ids)));
        dot_acc += dot_product_wide(black_box(&a), black_box(&b));
    }

    let elapsed = start.elapsed();
    println!(
        "profiling_workload done: first_x={:.2}, bytes={}, dot_acc={:.2}, elapsed={elapsed:?}",
        black_box(soa.xs[0]),
        black_box(formatted_bytes),
        black_box(dot_acc),
    );
}
