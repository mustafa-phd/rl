//! تنفيذ فحوصات AST وأخطاء التحليل لكل عنصر في وضع الدُفعة (`--batch-stdin`).

use std::borrow::Cow;
use std::rc::Rc;

use ex_guard_audit::{
    ExerciseInspection, ParsedSource, SymbolIndex, VerifierAuditKind, audit_filtered_verifiers,
    audit_invariant_zeroize_guard_with_context, audit_safety_comments_for_parsed,
    audit_token_issuer_secret_with_context_and_cfg, audit_typestate_with_context_and_cfg,
    extract_symbol_index, inspect_exercise_ast,
};

use super::{
    CFG_AWARE_SECURITY_AUDITS, CrateAuditContexts, JsonFinding, PreparedRequest,
    SIMPLE_SECURITY_AUDITS, push_security_findings,
};

#[allow(clippy::too_many_arguments)]
pub(super) fn run_parsed_batch_checks<'a>(
    item: &PreparedRequest<'a>,
    effective_src: &str,
    line_offset: usize,
    parsed: &ParsedSource,
    crate_contexts: &CrateAuditContexts<'_>,
    findings: &mut Vec<JsonFinding<'a>>,
    exercise_out: &mut Option<ExerciseInspection>,
    symbol_index_out: &mut Option<SymbolIndex>,
) {
    let id = item.id;
    let want = |name: &str| item.checks.contains(&name);
    if want("safety") {
        for f in audit_safety_comments_for_parsed(effective_src, parsed) {
            findings.push(JsonFinding {
                file: id,
                line: f.line.saturating_sub(line_offset).max(1),
                kind: "missing_safety_comment",
                item_name: Cow::Borrowed(""),
                forbidden_derives: Vec::new(),
                detail: f.detail.into(),
                audit: "safety",
            });
        }
    }
    if want("verifier") {
        match parsed.filtered_prod_view() {
            Ok(view) => {
                for f in audit_filtered_verifiers(&view) {
                    let kind = match f.kind {
                        VerifierAuditKind::UnsealedVerifierTrait => "unsealed_verifier_trait",
                        VerifierAuditKind::ForbiddenSecretDerive => "forbidden_secret_derive",
                        VerifierAuditKind::ForbiddenSecretTraitImpl => {
                            "forbidden_secret_trait_impl"
                        }
                        VerifierAuditKind::MissingSecretDropScrubbing => {
                            "missing_secret_drop_scrubbing"
                        }
                    };
                    findings.push(JsonFinding {
                        file: id,
                        line: f.line.saturating_sub(line_offset).max(1),
                        kind,
                        item_name: Cow::Owned(f.item_name),
                        forbidden_derives: f.forbidden_derives,
                        detail: f.detail.into(),
                        audit: "verifier",
                    });
                }
            }
            Err(err) => findings.push(JsonFinding {
                file: id,
                line: 1,
                kind: "parse_error",
                item_name: Cow::Borrowed(""),
                forbidden_derives: Vec::new(),
                detail: err.into(),
                audit: "verifier",
            }),
        }
    }
    if want("typestate") {
        let crate_ctx = item
            .crate_id
            .and_then(|cid| crate_contexts.typestate.get(cid));
        for f in audit_typestate_with_context_and_cfg(
            parsed,
            item.require_inline_mod,
            item.check_sealed_unit_markers,
            crate_ctx,
            item.skip_cfg_test,
        ) {
            findings.push(JsonFinding {
                file: id,
                line: f.line.saturating_sub(line_offset).max(1),
                kind: f.kind.as_str(),
                item_name: Cow::Owned(f.item_name),
                forbidden_derives: Vec::new(),
                detail: f.detail.into(),
                audit: "typestate",
            });
        }
    }
    if want("token_issuer_secret") {
        let alias_ctx = item
            .crate_id
            .and_then(|cid| crate_contexts.string_aliases.get(cid));
        push_security_findings(
            findings,
            id,
            line_offset,
            audit_token_issuer_secret_with_context_and_cfg(parsed, alias_ctx, item.skip_cfg_test),
        );
    }
    if want("invariant_zeroize_guard") {
        let alias_ctx = item
            .crate_id
            .and_then(|cid| crate_contexts.string_aliases.get(cid));
        push_security_findings(
            findings,
            id,
            line_offset,
            audit_invariant_zeroize_guard_with_context(parsed, item.skip_cfg_test, alias_ctx),
        );
    }
    for &(check_name, audit_fn) in SIMPLE_SECURITY_AUDITS {
        if want(check_name) {
            push_security_findings(
                findings,
                id,
                line_offset,
                audit_fn(parsed, item.skip_cfg_test),
            );
        }
    }
    for &(check_name, audit_fn) in CFG_AWARE_SECURITY_AUDITS {
        if want(check_name) {
            push_security_findings(
                findings,
                id,
                line_offset,
                audit_fn(parsed, item.skip_cfg_test),
            );
        }
    }
    if want("exercise_inspect") {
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
    if want("symbol_index") {
        *symbol_index_out = Some(extract_symbol_index(parsed, line_offset));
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
    let mut push_parse_err = |audit: &'static str| {
        findings.push(JsonFinding {
            file: id,
            line: 1,
            kind: "parse_error",
            item_name: Cow::Borrowed(""),
            forbidden_derives: Vec::new(),
            detail: Rc::clone(&err),
            audit,
        });
    };
    for name in [
        "safety",
        "verifier",
        "typestate",
        "token_issuer_secret",
        "blocking_in_async",
        "invariant_zeroize_guard",
        "level11_traceparent",
        "level11_empty_signer",
        "level11_vault_xor",
        "level11_slsa_gate",
        "safe_raw_ptr_write",
        "discarded_audit_log",
    ] {
        if want(name) {
            push_parse_err(name);
        }
    }
    for &(check_name, _) in SIMPLE_SECURITY_AUDITS {
        if want(check_name) {
            push_parse_err(check_name);
        }
    }
    if want("exercise_inspect") {
        *exercise_out = Some(ExerciseInspection::default());
    }
    if want("symbol_index") {
        *symbol_index_out = Some(SymbolIndex::default());
    }
}
