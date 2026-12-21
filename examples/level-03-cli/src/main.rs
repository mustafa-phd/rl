//! أداة سطر أوامر للمستوى 3 (درسا 3.2 و 3.5):
//! تجمع بين `clap`، و `anyhow` مع سياق الأخطاء، و `BufReader`/`BufWriter`،
//! و `#[derive(TypeName)]`، وتسلسل التقارير عبر `serde_json`.

use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use level_03_core_lib::{filter_lines, ServiceConfig};
use level_03_derive::TypeName;
use serde::{Deserialize, Serialize};

/// أداة تحليل سجلات سريعة توضّح أنماط المستوى 3.
#[derive(Debug, Parser)]
#[command(version, about = "أداة تحليل سجلات سريعة مع تقرير JSON والتحقق من المنفذ")]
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
) -> Result<Report> {
    let service = ServiceConfig::new("127.0.0.1", raw_port)
        .with_context(|| format!("فشل التحقق من المنفذ '{raw_port}'"))?;

    let matched = filter_lines(reader, writer, pattern)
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

fn run(cli: Cli) -> Result<()> {
    let mut matched_lines = Vec::new();
    let report = match cli.input {
        Some(path) => {
            let file = File::open(&path)
                .with_context(|| format!("تعذّر فتح ملف السجل '{}'", path.display()))?;
            build_report(
                BufReader::new(file),
                BufWriter::new(&mut matched_lines),
                &cli.pattern,
                &cli.port,
            )?
        }
        None => {
            let stdin = io::stdin();
            build_report(
                BufReader::new(stdin.lock()),
                BufWriter::new(&mut matched_lines),
                &cli.pattern,
                &cli.port,
            )?
        }
    };

    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    if cli.json {
        let json = serde_json::to_string_pretty(&report)
            .context("فشل تحويل التقرير إلى JSON")?;
        writeln!(out, "{json}")?;
    } else {
        out.write_all(&matched_lines)?;
        writeln!(
            out,
            "[{}] port={} pattern='{}' matched={} status={}",
            report.report_type,
            report.service.port,
            report.pattern,
            report.matched,
            report.status
        )?;
    }
    out.flush().context("فشل تفريغ مخزن الإخراج القياسي")?;
    Ok(())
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
        )
        .unwrap_err();

        let full_chain = format!("{err:#}");
        assert!(full_chain.contains("فشل التحقق من المنفذ '80'"));
        assert!(full_chain.contains("خارج النطاق المسموح"));
    }
}
