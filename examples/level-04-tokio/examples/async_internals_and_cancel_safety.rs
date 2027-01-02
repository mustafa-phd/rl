//! مثال قابل للتشغيل: داخليات `async`/`Future` (آلة الحالات، Executor/Reactor بلا Busy-Spin)
//! وسلامة الإلغاء في `tokio::select!` (`read_buf` + `BytesMut` + `tokio::pin!`).
//! شغّله عبر:
//! `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example async_internals_and_cancel_safety`

#![forbid(unsafe_code)]

use bytes::BytesMut;
use level_04_tokio::async_internals::{
    TimerFuture, TwoPhaseStateMachine, block_on_reactor, read_frame_cancel_safe,
};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1) تشغيل آلة حالات يدوية مع Reactor مؤقّت حقيقي بصفر unsafe وبصفر دوران نشط
    let machine_out = block_on_reactor(TwoPhaseStateMachine::new(5));
    let timer_out = block_on_reactor(TimerFuture::new(Duration::from_millis(10)))?;
    println!("TwoPhaseStateMachine(5) => {machine_out}, TimerFuture => {timer_out}");

    // 2) تشغيل قراءة إطار آمنة للإلغاء فوق Tokio عبر read_buf + BytesMut + tokio::pin!
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            client.write_all(b"RU").await?;
            tokio::time::sleep(Duration::from_millis(10)).await;
            client.write_all(b"ST").await?;
            Ok::<(), std::io::Error>(())
        });

        let mut buf = BytesMut::with_capacity(16);
        let frame = read_frame_cancel_safe(&mut server, &mut buf, 4, Duration::from_secs(1))
            .await?
            .ok_or("expected 4-byte frame")?;
        writer.await??;
        println!(
            "Cancel-Safe Frame via read_buf + BytesMut => {:?}",
            String::from_utf8_lossy(&frame)
        );
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;

    Ok(())
}
