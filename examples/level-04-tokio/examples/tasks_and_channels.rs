//! مثال قابل للتشغيل: `tokio::spawn` + `spawn_blocking` + قنوات `mpsc`/`oneshot` مع الضغط العكسي.
//! شغّله عبر: `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example tasks_and_channels`

#![forbid(unsafe_code)]

use level_04_tokio::{JobRequest, compute_sum_blocking, spawn_request_worker};
use tokio::sync::oneshot;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1) عامل خلفي بقناة mpsc محدودة (سعة 4) لفرض الضغط العكسي
    let (tx, worker_handle) = spawn_request_worker(4);

    // 2) إرسال 3 طلبات واستلام الرد لكل طلب عبر قناة oneshot مخصصة
    for value in [5u32, 12, 21] {
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(JobRequest {
            payload: value,
            reply: reply_tx,
        })
        .await?;
        let doubled = reply_rx.await?;
        println!("الطلب {value} => الرد {doubled}");
    }

    // 3) نقل عمل حسابي إلى spawn_blocking حتى لا نحجب خيوط المنفّذ
    let sum = compute_sum_blocking(1_000).await?;
    println!("مجموع 1..=1000 عبر spawn_blocking = {sum}");

    // إغلاق المرسل يُنهي العامل بنظافة
    drop(tx);
    let total = worker_handle.await?;
    println!("اكتملت معالجة {total} طلبات بنظافة.");
    Ok(())
}
