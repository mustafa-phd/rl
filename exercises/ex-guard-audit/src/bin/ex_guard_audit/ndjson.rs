//! وضع العامل المستمر `ex-guard-audit --serve-ndjson` عبر سطر واحد من JSON لكل طلب.

use std::io::{self, BufRead, Write};

use super::run_batch_manifest;

/// يقرأ سطرًا واحدًا من JSON (حزمة دُفعية) لكل طلب من `stdin`، وينفّذ `run_batch_manifest`،
/// ويكتب سطرًا واحدًا مضغوطًا من JSON إلى `stdout` متبوعًا بـ `\n` وتفريغ فوري،
/// ثم ينتهي بنجاح عند `EOF` على `stdin` (أو إغلاق أنبوب `stdout`).
pub(super) fn serve_ndjson() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut line = String::new();
    let mut out = String::new();

    loop {
        line.clear();
        let bytes_read = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed reading NDJSON manifest line from stdin: {e}"))?;
        if bytes_read == 0 {
            return Ok(());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        run_batch_manifest(trimmed, &mut out)?;
        debug_assert!(
            !out.contains('\n') && !out.contains('\r'),
            "NDJSON response must be strictly single-line"
        );
        if let Err(err) = writer
            .write_all(out.as_bytes())
            .and_then(|()| writer.write_all(b"\n"))
            .and_then(|()| writer.flush())
        {
            if err.kind() == io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(format!("failed writing NDJSON response to stdout: {err}"));
        }
    }
}
