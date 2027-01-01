//! تنفيذ فحوصات AST وأخطاء التحليل لكل عنصر في وضع الدُفعة (`--batch-stdin`).

use std::borrow::Cow;
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::Arc;

use ex_guard_audit::batch_render::BatchItemProjection;
use ex_guard_audit::{
    AstPassRule, AuditContext, CrateAuditContext, ExerciseInspection, ParsedSource, RustLexExport,
    SymbolIndex, extract_symbol_index, inspect_exercise_ast, lex_rust2024_for_export,
    run_ast_pass_rules,
};

use super::prepare::parse_lenient_for_ast;
use super::registry::{AuditDescriptor, AuditKind, AuditRunContext, find_audit};
use super::{CrateAuditContexts, JsonFinding, PreparedRequest, push_security_findings};

pub(super) struct DrillPrewarmItem {
    pub(super) id: String,
    pub(super) lex: RustLexExport,
    pub(super) exercise_inspect: Option<ExerciseInspection>,
    pub(super) symbol_index: Option<SymbolIndex>,
    pub(super) projection: BatchItemProjection,
}

fn has_drill_rust_hint(s: &str) -> bool {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    while i < n {
        let b = bytes[i];
        if b == b'#'
            && ((i + 1 < n && bytes[i + 1] == b'[')
                || (i + 2 < n && bytes[i + 1] == b'!' && bytes[i + 2] == b'['))
        {
            return true;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &s[start..i];
            if matches!(word, "fn" | "struct" | "enum" | "trait" | "impl" | "mod") {
                return true;
            }
            if let Some(rest) = word.strip_prefix("drill_")
                && !rest.is_empty()
                && rest.bytes().all(|c| c.is_ascii_digit())
                && i + 1 < n
                && bytes[i] == b':'
                && bytes[i + 1] == b':'
            {
                return true;
            }
            continue;
        }
        i += 1;
    }
    false
}

fn inspect_and_adjust_exercise(
    effective_src: &str,
    parsed: &ParsedSource,
    line_offset: usize,
) -> ExerciseInspection {
    let mut insp = inspect_exercise_ast(effective_src, parsed);
    if line_offset > 0 {
        const WRAP_PREFIX_CHARS: usize = 32;
        insp.free_fns.retain(|n| n != "__ex_guard_audit_snippet");
        insp.top_level_symbols
            .retain(|n| n != "__ex_guard_audit_snippet");
        for (_, line) in &mut insp.ct_eq_defs {
            *line = line.saturating_sub(line_offset).max(1);
        }
        for cand in &mut insp.string_candidates {
            cand.line = cand.line.saturating_sub(line_offset).max(1);
        }
        for (s, e) in &mut insp.cfg_test_spans {
            *s = s.saturating_sub(WRAP_PREFIX_CHARS);
            *e = e.saturating_sub(WRAP_PREFIX_CHARS);
        }
    }
    insp
}

pub(super) fn collect_drill_prewarm_items(
    parent_id: &str,
    insp: &ExerciseInspection,
    parent_projection: BatchItemProjection,
    seen_canons: &mut HashSet<String>,
    out: &mut Vec<DrillPrewarmItem>,
) {
    let drill_proj = BatchItemProjection {
        omit_lex_masked_code: parent_projection.omit_lex_masked_code,
        omit_lex_ident_tokens: true,
        omit_symbol_index: parent_projection.omit_symbol_index,
        compact_symbol_index: parent_projection.compact_symbol_index,
    };
    for (cand_idx, cand) in insp.string_candidates.iter().enumerate() {
        if !has_drill_rust_hint(&cand.value) {
            continue;
        }
        let canon = cand.value.trim_end_matches(['\r', '\n']);
        if canon.is_empty() || !seen_canons.insert(canon.to_owned()) {
            continue;
        }
        let lex = lex_rust2024_for_export(&cand.value);
        let raw_src: Arc<str> = Arc::from(cand.value.as_str());
        let (exercise_inspect, symbol_index) = match parse_lenient_for_ast(raw_src, None) {
            Ok((eff_src, line_offset, parsed)) => (
                Some(inspect_and_adjust_exercise(&eff_src, &parsed, line_offset)),
                if drill_proj.omit_symbol_index {
                    None
                } else {
                    Some(extract_symbol_index(&parsed, line_offset))
                },
            ),
            Err(_) => (
                Some(ExerciseInspection::default()),
                if drill_proj.omit_symbol_index {
                    None
                } else {
                    Some(SymbolIndex::default())
                },
            ),
        };
        out.push(DrillPrewarmItem {
            id: format!("drill:{parent_id}:{cand_idx}"),
            lex,
            exercise_inspect,
            symbol_index,
            projection: drill_proj,
        });
    }
}

fn resolve_requested_audits(checks: &[&str]) -> Vec<&'static AuditDescriptor> {
    let mut matched: Vec<&'static AuditDescriptor> =
        checks.iter().filter_map(|&name| find_audit(name)).collect();
    matched.sort_unstable_by_key(|d| d.name);
    matched.dedup_by_key(|d| d.name);
    matched
}

fn resolve_skip_cfg_test(item: &PreparedRequest<'_>, desc: &AuditDescriptor) -> bool {
    item.check_skip_cfg_test
        .iter()
        .find(|&&(name, _)| name == desc.name)
        .map(|&(_, val)| val)
        .unwrap_or_else(|| {
            if item.skip_cfg_test_explicit {
                item.skip_cfg_test
            } else {
                desc.default_skip_cfg_test
            }
        })
}

fn build_audit_context<'a>(
    item: &PreparedRequest<'a>,
    effective_src: &'a str,
    parsed: &'a ParsedSource,
    crate_contexts: &'a CrateAuditContexts<'a>,
    skip_cfg_test: bool,
) -> AuditContext<'a> {
    let mut audit_ctx = AuditContext::new(parsed)
        .with_skip_cfg_test(skip_cfg_test)
        .with_raw_src(effective_src)
        .with_typestate_options(item.require_inline_mod, item.check_sealed_unit_markers);
    if let Some(cid) = item.crate_id {
        let typestate = crate_contexts.typestate.get(cid);
        let string_aliases = crate_contexts.string_aliases.get(cid);
        if typestate.is_some() || string_aliases.is_some() {
            audit_ctx = audit_ctx.with_crate_ctx(CrateAuditContext {
                typestate,
                string_aliases,
            });
        }
    }
    audit_ctx
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_parsed_batch_checks<'a>(
    item: &PreparedRequest<'a>,
    effective_src: &str,
    line_offset: usize,
    parsed: &ParsedSource,
    crate_contexts: &CrateAuditContexts<'a>,
    findings: &mut Vec<JsonFinding<'a>>,
    exercise_out: &mut Option<ExerciseInspection>,
    symbol_index_out: &mut Option<SymbolIndex>,
) {
    let id = item.id;
    let ctx = AuditRunContext {
        item,
        effective_src,
        line_offset,
        parsed,
        crate_contexts,
    };

    let mut include_test_passes: Vec<&'static dyn AstPassRule> = Vec::new();
    let mut skip_test_passes: Vec<&'static dyn AstPassRule> = Vec::new();

    for desc in resolve_requested_audits(&item.checks) {
        match desc.kind {
            AuditKind::Rule(rule) => {
                let skip_cfg_test = resolve_skip_cfg_test(item, desc);
                let audit_ctx =
                    build_audit_context(item, effective_src, parsed, crate_contexts, skip_cfg_test);
                push_security_findings(findings, id, line_offset, rule.run(&audit_ctx));
            }
            AuditKind::AstPass(rule) => {
                if resolve_skip_cfg_test(item, desc) {
                    skip_test_passes.push(rule);
                } else {
                    include_test_passes.push(rule);
                }
            }
            AuditKind::CustomFindings(run_fn) => run_fn(&ctx, findings),
            AuditKind::ExerciseInspect => {
                *exercise_out = Some(inspect_and_adjust_exercise(
                    effective_src,
                    parsed,
                    line_offset,
                ));
            }
            AuditKind::SymbolIndex => {
                if !item.projection.omit_symbol_index {
                    *symbol_index_out = Some(extract_symbol_index(parsed, line_offset));
                }
            }
            AuditKind::ContextOnly => {}
        }
    }

    if !include_test_passes.is_empty() {
        let audit_ctx = build_audit_context(item, effective_src, parsed, crate_contexts, false);
        push_security_findings(
            findings,
            id,
            line_offset,
            run_ast_pass_rules(&audit_ctx, &include_test_passes),
        );
    }
    if !skip_test_passes.is_empty() {
        let audit_ctx = build_audit_context(item, effective_src, parsed, crate_contexts, true);
        push_security_findings(
            findings,
            id,
            line_offset,
            run_ast_pass_rules(&audit_ctx, &skip_test_passes),
        );
    }
}

pub(super) fn push_batch_parse_errors<'a>(
    id: &'a str,
    checks: &[&str],
    err: &str,
    findings: &mut Vec<JsonFinding<'a>>,
    exercise_out: &mut Option<ExerciseInspection>,
    symbol_index_out: &mut Option<SymbolIndex>,
) {
    let err: Rc<str> = err.into();
    for desc in resolve_requested_audits(checks) {
        if desc.emits_parse_error {
            findings.push(JsonFinding {
                file: id,
                line: 1,
                kind: "parse_error",
                item_name: Cow::Borrowed(""),
                forbidden_derives: Vec::new(),
                detail: Rc::clone(&err),
                audit: desc.name,
            });
        }
        match desc.kind {
            AuditKind::ExerciseInspect => *exercise_out = Some(ExerciseInspection::default()),
            AuditKind::SymbolIndex => *symbol_index_out = Some(SymbolIndex::default()),
            _ => {}
        }
    }
}
