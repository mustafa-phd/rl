//! مثال تشغيل متكامل لمشروع تخرج المستوى 12 (`capstone_system`).
//!
//! يوضح التدفق الكامل:
//! `protocol (Big-Endian) -> SlotPool(SlabStorage) -> lock-free copy -> RingQueue<SlotIndex, 4> -> Tokio CapstoneService(FrameLease) -> Graceful Shutdown + Zero-Alloc Fuzz`
//!
//! التشغيل:
//! ```text
//! cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification --example capstone_system
//! ```

#![forbid(unsafe_code)]

use std::time::Duration;

use level_12_verification::fuzz::run_deterministic_fuzz_corpus;
use level_12_verification::protocol::{Frame, FrameKind};
use level_12_verification::service::{BackpressurePolicy, CapstoneService, ServiceConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ServiceConfig {
        backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_millis(50)),
    };

    let service = CapstoneService::<4>::spawn(config, |frame| async move {
        println!(
            "[worker] processed kind={:?} seq={} payload_len={}",
            frame.kind(),
            frame.seq(),
            frame.payload().len()
        );
    });
    let handle = service.handle();

    // 1) إرسال إطارات صالحة عبر البروتوكول المؤطَّر
    let frames = [
        Frame::new(FrameKind::Telemetry, 1, b"cpu=34%")?,
        Frame::new(FrameKind::Command, 2, b"set-window=64")?,
        Frame::new(FrameKind::Heartbeat, 3, [])?,
    ];

    for frame in &frames {
        let wire = frame.encode();
        handle.submit_raw(&wire).await?;
    }

    // 2) إرسال حزمة مشوّهة للتأكد من الرفض النظيف دون تعطيل الخدمة
    if let Err(err) = handle.submit_raw(b"corrupted-wire-bytes").await {
        println!("[ingress] rejected untrusted bytes cleanly: {err}");
    }

    // 3) الإغلاق المنظّم وتفريغ الطابور بالكامل
    let service_report = service.shutdown().await?;
    println!("[shutdown] report: {service_report:?}");

    // 4) تشغيل محرك الاختبار العشوائي (`Fuzzing`) الحتمي للتحقق من الثوابت ضد المدخلات العشوائية
    let fuzz_report = run_deterministic_fuzz_corpus(250, 0x0011_C4F5_2026);
    println!("[fuzz] report: {fuzz_report:?}");

    Ok(())
}
