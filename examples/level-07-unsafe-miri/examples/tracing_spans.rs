//! مثال قابل للتشغيل: التتبع المهيكَل (`tracing`) بصيغة JSON مع حجب الأسرار عبر `skip(...)`.
//!
//! شغّله عبر:
//! `cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example tracing_spans`

#![forbid(unsafe_code)]

use level_07_unsafe_miri::checked_ffi_slice;
use tracing_subscriber::EnvFilter;

/// معالجة طلب مصادق عليه داخل Span مهيكَل يحمل `req_id` ويحجب `secret_key` من السجلات.
#[tracing::instrument(skip(secret_key, payload), fields(req_id = %id))]
fn handle_request(id: u64, payload: &[u8], offset: usize, len: usize, secret_key: &[u8]) {
    tracing::info!(
        secret_len = secret_key.len(),
        payload_len = payload.len(),
        "processing authenticated request"
    );

    match checked_ffi_slice(payload, offset, len) {
        Some(slice) => {
            tracing::info!(slice_len = slice.len(), "ffi slice bounds verified");
        }
        None => {
            tracing::warn!(offset, len, "rejected out-of-bounds ffi slice");
        }
    }
}

fn main() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,tracing_spans=debug"));

    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_current_span(true)
        .init();

    let packet = [0x10u8, 0x20, 0x30, 0x40];
    let secret_key = b"TOP-SECRET-API-KEY-DO-NOT-LOG";

    handle_request(9042, &packet, 1, 2, secret_key);
    handle_request(9043, &packet, usize::MAX, 1, secret_key);
}
