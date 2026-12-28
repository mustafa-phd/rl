//! تنفيذ فحوصات AST وأخطاء التحليل لكل عنصر في وضع الدُفعة (`--batch-stdin`).

use std::borrow::Cow;
use std::rc::Rc;

use ex_guard_audit::{
    ExerciseInspection, ParsedSource, SymbolIndex, extract_symbol_index, inspect_exercise_ast,
};

use super::registry::{AUDIT_REGISTRY, AuditKind, AuditRunContext};
use super::{CrateAuditContexts, JsonFinding, PreparedRequest, push_security_findings};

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
    let want = |name: &str| item.checks.contains(&name);
    let index = parsed.expanded_index(item.skip_cfg_test);
    let ctx = AuditRunContext {
        item,
        effective_src,
        line_offset,
        parsed,
        _index: index,
        crate_contexts,
    };

    for desc in AUDIT_REGISTRY {
        if !want(desc.name) {
            continue;
        }
        match desc.kind {
            AuditKind::Security(audit_fn) => push_security_findings(
                findings,
                id,
                line_offset,
                audit_fn(parsed, item.skip_cfg_test),
            ),
            AuditKind::CustomFindings(run_fn) => run_fn(&ctx, findings),
            AuditKind::ExerciseInspect => {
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
                *exercise_out = Some(insp);
            }
            AuditKind::SymbolIndex => {
                *symbol_index_out = Some(extract_symbol_index(parsed, line_offset));
            }
            AuditKind::ContextOnly => {}
        }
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
    let want = |name: &str| checks.contains(&name);
    for desc in AUDIT_REGISTRY {
        if !want(desc.name) {
            continue;
        }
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
