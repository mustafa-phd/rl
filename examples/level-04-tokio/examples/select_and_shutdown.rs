//! مثال قابل للتشغيل: `tokio::select!` والإيقاف الآمن (`CancellationToken` + تفريغ الرسائل).
//! شغّله عبر: `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example select_and_shutdown`

#![forbid(unsafe_code)]

use level_04_tokio::spawn_cancellable_worker;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (tx, rx) = mpsc::channel::<String>(16);
    let cancel = CancellationToken::new();
    let worker = spawn_cancellable_worker(rx, cancel.clone());

    tx.send("طلب-1".into()).await?;
    tx.send("طلب-2".into()).await?;

    // في الإنتاج الحقيقي ننتظر tokio::signal::ctrl_c()؛
    // هنا نسابق ctrl_c() بمهلة قصيرة حتى يكتمل المثال تلقائيًا عند التشغيل.
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            println!("تم استقبال إشارة Ctrl-C...");
        }
        _ = tokio::time::sleep(Duration::from_millis(20)) => {
            println!("محاكاة إشارة إيقاف آمن بعد 20ms...");
        }
    }

    cancel.cancel(); // إعلام كل المهام بالتوقف النظيف
    let drained = worker.await?;
    println!("تم تفريغ {} رسائل قبل الخروج: {:?}", drained.len(), drained);
    Ok(())
}
