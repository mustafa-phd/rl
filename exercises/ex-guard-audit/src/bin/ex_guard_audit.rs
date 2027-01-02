//! أداة سطر الأوامر `ex-guard-audit` لتدقيق تعليقات `// SAFETY:` وختم سمات `*Verifier`
//! واشتقاقات البنى الحاملة للأسرار وحواجز الأمان وبنية التمارين عبر `syn` 2 AST
//! بوضع دُفعي موحّد (`--batch-stdin`) مع تحليل مصدري وحيد لكل ملف وإخراج JSON حتمي
//! دون تبعيات تسلسل خارجية.

#![forbid(unsafe_code)]

#[path = "ex_guard_audit/batch.rs"]
mod batch;
#[path = "ex_guard_audit/ndjson.rs"]
mod ndjson;
#[path = "ex_guard_audit/parallel.rs"]
mod parallel;
#[path = "ex_guard_audit/prepare.rs"]
mod prepare;
#[path = "ex_guard_audit/registry.rs"]
mod registry;
#[path = "ex_guard_audit/registry_policy.rs"]
mod registry_policy;
#[path = "ex_guard_audit/render.rs"]
mod render;
use batch::{
    DrillPrewarmItem, collect_drill_prewarm_items, push_batch_parse_errors, run_parsed_batch_checks,
};
use prepare::{PreparedRequest, prepare_batch_requests};
use registry::{CrateContextKind, find_audit};
use render::{
    BatchItemOutput, BatchItemProjection, JsonFinding, render_batch_json_projected,
    render_batch_json_raw_items,
};

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::env;
use std::io::{self, Read};
use std::process::ExitCode;
use std::rc::Rc;

use ex_guard_audit::json_mini::{JsonValue, parse_json};
use ex_guard_audit::{
    CrateStringAliasContext, CrateTypestateContext, ParsedSource, SecurityAuditFinding,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ex-guard-audit error: {err}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<(), String> {
    let (mut batch_stdin, mut serve_ndjson, mut dump_registry) = (false, false, false);
    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--batch-stdin" => batch_stdin = true,
            "--serve-ndjson" => serve_ndjson = true,
            "--dump-registry" => dump_registry = true,
            "--help" | "-h" => {
                println!(
                    "Usage: ex-guard-audit [--batch-stdin | --serve-ndjson | --dump-registry]"
                );
                return Ok(());
            }
            other => {
                return Err(format!(
                    "unknown argument `{other}` (expected `--batch-stdin`, `--serve-ndjson`, or `--dump-registry`)"
                ));
            }
        }
    }
    match (batch_stdin, serve_ndjson, dump_registry) {
        (true, false, false) => {
            let mut raw_manifest = String::new();
            io::stdin()
                .read_to_string(&mut raw_manifest)
                .map_err(|e| format!("failed reading batch manifest from stdin: {e}"))?;
            let mut out = String::new();
            run_batch_manifest(&raw_manifest, &mut out)?;
            println!("{out}");
            Ok(())
        }
        (false, true, false) => ndjson::serve_ndjson(),
        (false, false, true) => {
            println!("{}", registry::render_registry_json());
            Ok(())
        }
        (false, false, false) => Err(
            "missing required `--batch-stdin`, `--serve-ndjson`, or `--dump-registry` flag"
                .to_owned(),
        ),
        _ => Err(
            "cannot combine `--batch-stdin`, `--serve-ndjson`, and `--dump-registry`".to_owned(),
        ),
    }
}

fn sort_findings(findings: &mut [JsonFinding<'_>]) {
    findings.sort_by(|a, b| {
        a.file
            .cmp(b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.kind.cmp(b.kind))
            .then_with(|| a.item_name.cmp(&b.item_name))
            .then_with(|| a.audit.cmp(b.audit))
    });
}

fn push_security_findings<'a>(
    out: &mut Vec<JsonFinding<'a>>,
    id: &'a str,
    line_offset: usize,
    items: Vec<SecurityAuditFinding>,
) {
    for f in items {
        out.push(JsonFinding {
            file: id,
            line: f.line.saturating_sub(line_offset).max(1),
            kind: f.kind,
            item_name: Cow::Owned(f.item_name),
            forbidden_derives: Vec::new(),
            detail: f.detail.into(),
            audit: f.audit,
        });
    }
}

// ---------------------------------------------------------------------------
// Batch manifest mode (`--batch-stdin`)
// ---------------------------------------------------------------------------

struct CrateAuditContexts<'a> {
    typestate: HashMap<&'a str, CrateTypestateContext>,
    string_aliases: HashMap<&'a str, CrateStringAliasContext<'a>>,
}

fn collect_crates_needing_ctx<'a>(
    requests: &[&'a JsonValue<'a>],
) -> (HashSet<&'a str>, HashSet<&'a str>, HashSet<&'a str>) {
    let mut crates_needing_ctx: HashSet<&'a str> = HashSet::new();
    let mut crates_needing_typestate: HashSet<&'a str> = HashSet::new();
    let mut crates_needing_aliases: HashSet<&'a str> = HashSet::new();
    for &req in requests {
        let opts = req.get("options");
        let crate_id = req
            .get("crate_id")
            .and_then(JsonValue::as_str)
            .or_else(|| {
                opts.and_then(|o| o.get("crate_id"))
                    .and_then(JsonValue::as_str)
            })
            .filter(|s| !s.is_empty());
        if let Some(cid) = crate_id
            && let Some(arr) = req.get("checks").and_then(JsonValue::as_array)
        {
            for check_name in arr.iter().filter_map(JsonValue::as_str) {
                if let Some(desc) = find_audit(check_name) {
                    match desc.crate_context {
                        CrateContextKind::Typestate => {
                            crates_needing_typestate.insert(cid);
                            crates_needing_ctx.insert(cid);
                        }
                        CrateContextKind::StringAliases => {
                            crates_needing_aliases.insert(cid);
                            crates_needing_ctx.insert(cid);
                        }
                        CrateContextKind::None => {}
                    }
                }
            }
        }
    }
    (
        crates_needing_ctx,
        crates_needing_typestate,
        crates_needing_aliases,
    )
}

type ShardRenderedOutput = (Vec<(usize, String)>, Vec<(String, String)>);

fn run_batch_slice(
    all_requests: &[JsonValue<'_>],
    indices: &[usize],
) -> Result<ShardRenderedOutput, String> {
    let req_refs: Vec<&JsonValue<'_>> = indices
        .iter()
        .map(|&i| {
            all_requests
                .get(i)
                .ok_or_else(|| format!("internal error: shard index {i} out of bounds"))
        })
        .collect::<Result<_, _>>()?;
    let (crates_needing_ctx, crates_needing_typestate, crates_needing_aliases) =
        collect_crates_needing_ctx(&req_refs);
    let prepared = prepare_batch_requests(&req_refs, &crates_needing_ctx)?;

    let mut crate_files: HashMap<&str, Vec<&ParsedSource>> = HashMap::new();
    for item in &prepared {
        if let (Some(cid), Some(Ok((_, _, parsed)))) = (item.crate_id, &item.parsed)
            && crates_needing_ctx.contains(cid)
        {
            crate_files.entry(cid).or_default().push(parsed);
        }
    }
    let crate_contexts = CrateAuditContexts {
        typestate: crate_files
            .iter()
            .filter(|(cid, _)| crates_needing_typestate.contains(*cid))
            .map(|(&cid, files)| {
                (
                    cid,
                    CrateTypestateContext::from_parsed_files(files.iter().copied()),
                )
            })
            .collect(),
        string_aliases: crate_files
            .iter()
            .filter(|(cid, _)| crates_needing_aliases.contains(*cid))
            .map(|(&cid, files)| {
                (
                    cid,
                    CrateStringAliasContext::from_parsed_files(files.iter().copied()),
                )
            })
            .collect(),
    };

    let mut rendered_items: Vec<(usize, String)> = Vec::with_capacity(prepared.len());
    let mut drill_items: Vec<DrillPrewarmItem> = Vec::new();
    let mut seen_drill_canons: HashSet<String> = HashSet::new();
    for (orig_idx, item) in indices.iter().copied().zip(prepared.iter()) {
        let out_item = run_prepared_item(
            item,
            &crate_contexts,
            &mut seen_drill_canons,
            &mut drill_items,
        );
        rendered_items.push((
            orig_idx,
            parallel::render_single_item(&out_item, item.projection),
        ));
    }
    let mut rendered_drills: Vec<(String, String)> = Vec::with_capacity(drill_items.len());
    for mut d in drill_items {
        let insp = d.exercise_inspect.take();
        let sym = d.symbol_index.take();
        let proj = d.projection;
        let out_item = BatchItemOutput {
            id: d.id.as_str(),
            findings: Vec::new(),
            exercise_inspect: insp,
            lex: Some(&d.lex),
            symbol_index: sym,
        };
        let rendered = parallel::render_single_item(&out_item, proj);
        rendered_drills.push((d.id, rendered));
    }
    Ok((rendered_items, rendered_drills))
}

fn run_prepared_item<'a>(
    item: &'a PreparedRequest<'a>,
    crate_contexts: &CrateAuditContexts<'a>,
    seen_drill_canons: &mut HashSet<String>,
    drill_items: &mut Vec<DrillPrewarmItem>,
) -> BatchItemOutput<'a> {
    let id = item.id;
    if let Some(err_detail) = &item.io_error {
        return BatchItemOutput {
            id,
            findings: vec![JsonFinding {
                file: id,
                line: 1,
                kind: "io_error",
                item_name: Cow::Borrowed(""),
                forbidden_derives: Vec::new(),
                detail: Rc::from(err_detail.as_str()),
                audit: "io",
            }],
            exercise_inspect: None,
            lex: None,
            symbol_index: None,
        };
    }

    let mut findings = Vec::new();
    let mut exercise_out = None;
    let mut symbol_index_out = None;

    if let Some(parse_res) = &item.parsed {
        match parse_res {
            Ok((effective_src, line_offset, parsed)) => run_parsed_batch_checks(
                item,
                effective_src,
                *line_offset,
                parsed,
                crate_contexts,
                &mut findings,
                &mut exercise_out,
                &mut symbol_index_out,
            ),
            Err(err) => push_batch_parse_errors(
                id,
                &item.checks,
                err,
                &mut findings,
                &mut exercise_out,
                &mut symbol_index_out,
            ),
        }
    }

    if item.prewarm_drill_literals
        && let Some(ref insp) = exercise_out
    {
        collect_drill_prewarm_items(id, insp, item.projection, seen_drill_canons, drill_items);
    }

    sort_findings(&mut findings);
    BatchItemOutput {
        id,
        findings,
        exercise_inspect: exercise_out,
        lex: item.lex_out.as_ref(),
        symbol_index: symbol_index_out,
    }
}

fn run_batch_manifest(raw_manifest: &str, out: &mut String) -> Result<(), String> {
    let parse_calls_before = ParsedSource::__parse_call_count();
    let root_val = parse_json(raw_manifest)?;
    let request_id = root_val
        .get("request_id")
        .filter(|v| matches!(v, JsonValue::Number(_) | JsonValue::Str(_)));
    let requests = root_val
        .get("requests")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "batch manifest missing `requests` array".to_owned())?;

    let workers = parallel::should_run_parallel(requests.len());
    if workers > 1 {
        let raw_items = parallel::run_parallel_shards(requests, workers)?;
        let parse_calls = ParsedSource::__parse_call_count().saturating_sub(parse_calls_before);
        render_batch_json_raw_items(&raw_items, parse_calls, request_id, out);
        return Ok(());
    }

    let req_refs: Vec<&JsonValue<'_>> = requests.iter().collect();
    // Phase 1: determine which crate_ids need cross-file context (`typestate` / `token_issuer_secret`).
    let (crates_needing_ctx, crates_needing_typestate, crates_needing_aliases) =
        collect_crates_needing_ctx(&req_refs);

    // Phase 2: read source, run lex if requested, and parse AST at most once per request.
    let prepared = prepare_batch_requests(&req_refs, &crates_needing_ctx)?;

    // Phase 3: build per-crate contexts from sibling parsed ASTs.
    let mut crate_files: HashMap<&str, Vec<&ParsedSource>> = HashMap::new();
    for item in &prepared {
        if let (Some(cid), Some(Ok((_, _, parsed)))) = (item.crate_id, &item.parsed)
            && crates_needing_ctx.contains(cid)
        {
            crate_files.entry(cid).or_default().push(parsed);
        }
    }
    let crate_contexts = CrateAuditContexts {
        typestate: crate_files
            .iter()
            .filter(|(cid, _)| crates_needing_typestate.contains(*cid))
            .map(|(&cid, files)| {
                (
                    cid,
                    CrateTypestateContext::from_parsed_files(files.iter().copied()),
                )
            })
            .collect(),
        string_aliases: crate_files
            .iter()
            .filter(|(cid, _)| crates_needing_aliases.contains(*cid))
            .map(|(&cid, files)| {
                (
                    cid,
                    CrateStringAliasContext::from_parsed_files(files.iter().copied()),
                )
            })
            .collect(),
    };

    // Phase 4: run requested audits.
    let mut outputs = Vec::with_capacity(prepared.len());
    let mut projections: Vec<BatchItemProjection> = Vec::with_capacity(prepared.len());
    let mut drill_items: Vec<DrillPrewarmItem> = Vec::new();
    let mut seen_drill_canons: HashSet<String> = HashSet::new();
    for item in &prepared {
        outputs.push(run_prepared_item(
            item,
            &crate_contexts,
            &mut seen_drill_canons,
            &mut drill_items,
        ));
        projections.push(item.projection);
    }

    let drill_taken: Vec<_> = drill_items
        .iter_mut()
        .map(|d| {
            (
                d.exercise_inspect.take(),
                d.symbol_index.take(),
                d.projection,
            )
        })
        .collect();
    for (d, (insp, sym, proj)) in drill_items.iter().zip(drill_taken) {
        outputs.push(BatchItemOutput {
            id: d.id.as_str(),
            findings: Vec::new(),
            exercise_inspect: insp,
            lex: Some(&d.lex),
            symbol_index: sym,
        });
        projections.push(proj);
    }

    let parse_calls = ParsedSource::__parse_call_count().saturating_sub(parse_calls_before);
    render_batch_json_projected(&outputs, &projections, parse_calls, request_id, out);
    Ok(())
}
