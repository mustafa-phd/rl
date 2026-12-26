//! أداة سطر أوامر للمستوى 3 (درسا 3.2 و 3.5):
//! تجمع بين `clap`، و `anyhow` مع سياق الأخطاء، و `BufReader`/`BufWriter`،
//! و `#[derive(TypeName)]`، وتسلسل التقارير عبر `serde_json`.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use level_03_core_lib::{DEFAULT_MAX_LINE_BYTES, ServiceConfig, filter_lines_bounded};
use level_03_derive::TypeName;
use serde::{Deserialize, Serialize};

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

fn build_report<R: BufRead, W: Write>(
    reader: R,
    writer: W,
    pattern: &str,
    raw_port: &str,
    max_line_bytes: usize,
) -> Result<Report> {
    let service = ServiceConfig::new("127.0.0.1", raw_port)
        .with_context(|| format!("فشل التحقق من المنفذ '{raw_port}'"))?;

    let matched = filter_lines_bounded(reader, writer, pattern, max_line_bytes).map_err(|err| {
        let context = if err.kind() == io::ErrorKind::InvalidData {
            format!(
                "فشل تصفية تدفق السجلات بالنمط '{pattern}': تجاوز السطر الحد الأقصى ({max_line_bytes} بايت)"
            )
        } else {
            format!("فشل تصفية تدفق السجلات بالنمط '{pattern}'")
        };
        anyhow::Error::new(err).context(context)
    })?;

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
#[path = "main_tests.rs"]
mod tests;
