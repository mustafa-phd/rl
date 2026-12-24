//! أداة سطر أوامر للمستوى 3 (درسا 3.2 و 3.5):
//! تجمع بين `clap`، و `anyhow` مع سياق الأخطاء، و `BufReader`/`BufWriter`،
//! و `#[derive(TypeName)]`، وتسلسل التقارير عبر `serde_json`.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use level_03_core_lib::ServiceConfig;
use level_03_derive::TypeName;
use serde::{Deserialize, Serialize};

/// الحد الأقصى الافتراضي لطول السطر الواحد بالبايت (64 KiB) لمنع استنفاد الذاكرة (OOM DoS).
const DEFAULT_MAX_LINE_BYTES: usize = 64 * 1024;

/// أداة تحليل سجلات سريعة توضّح أنماط المستوى 3.
#[derive(Debug, Parser)]
#[command(
    version,
    about = "أداة تحليل سجلات سريعة مع تقرير JSON والتحقق من المنفذ"
)]
struct Cli {
    /// مسار ملف الإدخال (إذا تُرك فارغًا تُقرأ البيانات من stdin)
    #[arg(short, long)]
    input: Option<PathBuf>,

    /// النص المطلوب تصفيته داخل السطور
    #[arg(short, long, default_value = "ERROR")]
    pattern: String,

    /// رقم المنفذ للتحقق منه عبر `level_03_core_lib`
    #[arg(long, default_value = "8080")]
    port: String,

    /// طباعة التقرير النهائي بصيغة JSON عبر `serde_json`
    #[arg(long, default_value_t = false)]
    json: bool,

    /// الحد الأقصى المسموح به لطول السطر بالبايت قبل رفض الإدخال
    #[arg(long, default_value_t = DEFAULT_MAX_LINE_BYTES)]
    max_line_bytes: usize,
}

/// تقرير ناتج التصفية مع اسم النوع المولّد وقت الترجمة عبر `#[derive(TypeName)]`.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize, TypeName)]
struct Report {
    report_type: String,
    service: ServiceConfig,
    pattern: String,
    matched: usize,
    status: String,
}

/// يصفّي التدفق بأمان مع مدخلات غير UTF-8 وحدّ أعلى صارم لطول السطر عبر `read_until` + `take`.
fn filter_lines_bounded<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    needle: &str,
    max_line_bytes: usize,
) -> io::Result<usize> {
    if max_line_bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "الحد الأقصى لطول السطر يجب أن يكون أكبر من صفر",
        ));
    }

    let read_limit = u64::try_from(max_line_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    let mut count = 0;

    loop {
        buf.clear();
        let bytes_read = (&mut reader).take(read_limit).read_until(b'\n', &mut buf)?;
        if bytes_read == 0 {
            break;
        }

        let has_newline = buf.ends_with(b"\n");
        let mut line_bytes = buf.as_slice();
        if let Some(stripped) = line_bytes.strip_suffix(b"\n") {
            line_bytes = stripped;
            if let Some(stripped) = line_bytes.strip_suffix(b"\r") {
                line_bytes = stripped;
            }
        }

        if (!has_newline && bytes_read > max_line_bytes) || line_bytes.len() > max_line_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("تجاوز السطر الحد الأقصى المسموح به ({max_line_bytes} بايت)"),
            ));
        }

        let line_text = String::from_utf8_lossy(line_bytes);
        if line_text.contains(needle) {
            writeln!(writer, "{line_text}")?;
            count += 1;
        }
    }

    writer.flush()?;
    Ok(count)
}

fn build_report<R: BufRead, W: Write>(
    reader: R,
    writer: W,
    pattern: &str,
    raw_port: &str,
    max_line_bytes: usize,
) -> Result<Report> {
    let service = ServiceConfig::new("127.0.0.1", raw_port)
        .with_context(|| format!("فشل التحقق من المنفذ '{raw_port}'"))?;

    let matched = filter_lines_bounded(reader, writer, pattern, max_line_bytes)
        .with_context(|| format!("فشل تصفية تدفق السجلات بالنمط '{pattern}'"))?;

    let status = if matched > 0 { "matched" } else { "clean" }.to_string();

    Ok(Report {
        report_type: Report::type_name().to_string(),
        service,
        pattern: pattern.to_string(),
        matched,
        status,
    })
}

fn is_broken_pipe(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|io_err| io_err.kind() == io::ErrorKind::BrokenPipe)
    })
}

fn run_stream<R: BufRead, W: Write>(
    reader: R,
    mut out: BufWriter<W>,
    pattern: &str,
    port: &str,
    json_mode: bool,
    max_line_bytes: usize,
) -> Result<()> {
    let result: Result<()> = (|| {
        if json_mode {
            let report = build_report(reader, io::sink(), pattern, port, max_line_bytes)?;
            let json =
                serde_json::to_string_pretty(&report).context("فشل تحويل التقرير إلى JSON")?;
            writeln!(out, "{json}")?;
        } else {
            let report = build_report(reader, &mut out, pattern, port, max_line_bytes)?;
            writeln!(
                out,
                "[{}] port={} pattern='{}' matched={} status={}",
                report.report_type,
                report.service.port(),
                report.pattern,
                report.matched,
                report.status
            )?;
        }
        out.flush().context("فشل تفريغ مخزن الإخراج القياسي")?;
        Ok(())
    })();

    match result {
        Err(err) if is_broken_pipe(&err) => Ok(()),
        other => other,
    }
}

fn run(cli: Cli) -> Result<()> {
    let stdout = io::stdout();
    let out = BufWriter::new(stdout.lock());
    match cli.input {
        Some(path) => {
            let file = File::open(&path)
                .with_context(|| format!("تعذّر فتح ملف السجل '{}'", path.display()))?;
            run_stream(
                BufReader::new(file),
                out,
                &cli.pattern,
                &cli.port,
                cli.json,
                cli.max_line_bytes,
            )
        }
        None => {
            let stdin = io::stdin();
            run_stream(
                BufReader::new(stdin.lock()),
                out,
                &cli.pattern,
                &cli.port,
                cli.json,
                cli.max_line_bytes,
            )
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    run(cli)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_derives_type_name() {
        assert_eq!(Report::type_name(), "Report");
    }

    #[test]
    fn parses_cli_arguments() {
        let cli = Cli::try_parse_from([
            "level-03-cli",
            "--pattern",
            "WARN",
            "--port",
            "9000",
            "--json",
        ])
        .expect("تحليل وسيطات CLI");

        assert!(cli.input.is_none());
        assert_eq!(cli.pattern, "WARN");
        assert_eq!(cli.port, "9000");
        assert!(cli.json);
        assert_eq!(cli.max_line_bytes, DEFAULT_MAX_LINE_BYTES);
    }

    #[test]
    fn filters_stream_and_serializes_json_report() {
        let sample = b"INFO ok\nERROR disk full\nERROR timeout\n";
        let mut filtered = Vec::new();
        let report = build_report(
            BufReader::new(&sample[..]),
            BufWriter::new(&mut filtered),
            "ERROR",
            "8080",
            DEFAULT_MAX_LINE_BYTES,
        )
        .expect("بناء التقرير");

        assert_eq!(report.report_type, "Report");
        assert_eq!(report.matched, 2);
        assert_eq!(report.status, "matched");
        assert_eq!(
            String::from_utf8(filtered).unwrap(),
            "ERROR disk full\nERROR timeout\n"
        );

        let serialized = serde_json::to_string(&report).expect("تسلسل JSON");
        let roundtrip: Report = serde_json::from_str(&serialized).expect("فك تسلسل JSON");
        assert_eq!(roundtrip, report);
    }

    #[test]
    fn preserves_anyhow_context_chain_for_invalid_port() {
        let sample = b"INFO ok\n";
        let mut filtered = Vec::new();
        let err = build_report(
            BufReader::new(&sample[..]),
            BufWriter::new(&mut filtered),
            "INFO",
            "80",
            DEFAULT_MAX_LINE_BYTES,
        )
        .unwrap_err();

        let full_chain = format!("{err:#}");
        assert!(full_chain.contains("فشل التحقق من المنفذ '80'"));
        assert!(full_chain.contains("خارج النطاق المسموح"));
    }

    struct BrokenPipeWriter;

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
    }

    #[test]
    fn run_stream_discards_matched_lines_in_json_mode_and_streams_plain_text() {
        let sample = b"INFO ok\nERROR disk full\nERROR timeout\n";

        let mut json_out = Vec::new();
        run_stream(
            BufReader::new(&sample[..]),
            BufWriter::new(&mut json_out),
            "ERROR",
            "8080",
            true,
            DEFAULT_MAX_LINE_BYTES,
        )
        .expect("تشغيل وضع JSON");
        let parsed: Report =
            serde_json::from_slice(&json_out).expect("إخراج JSON صالح بدون أسطر خام");
        assert_eq!(parsed.matched, 2);
        assert_eq!(parsed.status, "matched");

        let mut text_out = Vec::new();
        run_stream(
            BufReader::new(&sample[..]),
            BufWriter::new(&mut text_out),
            "ERROR",
            "8080",
            false,
            DEFAULT_MAX_LINE_BYTES,
        )
        .expect("تشغيل الوضع النصي");
        let text = String::from_utf8(text_out).unwrap();
        assert!(text.starts_with("ERROR disk full\nERROR timeout\n"));
        assert!(text.contains("[Report] port=8080 pattern='ERROR' matched=2 status=matched"));
    }

    #[test]
    fn run_stream_exits_cleanly_on_broken_pipe() {
        let sample = b"ERROR one\nERROR two\n";
        run_stream(
            BufReader::new(&sample[..]),
            BufWriter::new(BrokenPipeWriter),
            "ERROR",
            "8080",
            false,
            DEFAULT_MAX_LINE_BYTES,
        )
        .expect("يجب التعامل مع BrokenPipe كخروج نظيف في الوضع النصي");

        run_stream(
            BufReader::new(&sample[..]),
            BufWriter::new(BrokenPipeWriter),
            "ERROR",
            "8080",
            true,
            DEFAULT_MAX_LINE_BYTES,
        )
        .expect("يجب التعامل مع BrokenPipe كخروج نظيف في وضع JSON");
    }

    #[test]
    fn handles_non_utf8_bytes_without_error_or_panic() {
        let sample = b"INFO \xff\xfe binary noise\nERROR bad \xff\xfe payload\r\nOK tail\n";
        let mut out = Vec::new();
        let report = build_report(
            BufReader::new(&sample[..]),
            BufWriter::new(&mut out),
            "ERROR",
            "8080",
            DEFAULT_MAX_LINE_BYTES,
        )
        .expect("يجب معالجة البايتات غير الصالحة كـ UTF-8 بأمان");

        assert_eq!(report.matched, 1);
        assert_eq!(report.status, "matched");
        let rendered = String::from_utf8(out).expect("المخرج UTF-8 صالح عبر from_utf8_lossy");
        assert_eq!(rendered, "ERROR bad \u{FFFD}\u{FFFD} payload\n");
    }

    #[test]
    fn enforces_max_line_bytes_upper_bound() {
        let exact_limit = b"12345\n";
        let mut out = Vec::new();
        let report = build_report(
            BufReader::new(&exact_limit[..]),
            BufWriter::new(&mut out),
            "123",
            "8080",
            5,
        )
        .expect("السطر عند الحد بالضبط يجب أن يُقبل");
        assert_eq!(report.matched, 1);

        let too_long = b"123456\n";
        let mut out_err = Vec::new();
        let err = build_report(
            BufReader::new(&too_long[..]),
            BufWriter::new(&mut out_err),
            "123",
            "8080",
            5,
        )
        .expect_err("السطر المتجاوز للحد يجب أن يُرفض");
        assert!(format!("{err:#}").contains("تجاوز السطر الحد الأقصى"));

        let unbounded_no_newline = vec![b'A'; 4096];
        let mut out_oom = Vec::new();
        let err = build_report(
            BufReader::new(&unbounded_no_newline[..]),
            BufWriter::new(&mut out_oom),
            "A",
            "8080",
            64,
        )
        .expect_err("التدفق الطويل بلا سطر جديد يجب أن يُرفض فور تجاوز الحد");
        let io_err = err
            .chain()
            .find_map(|cause| cause.downcast_ref::<io::Error>())
            .expect("يجب وجود io::Error في سلسلة الأسباب");
        assert_eq!(io_err.kind(), io::ErrorKind::InvalidData);
    }
}
