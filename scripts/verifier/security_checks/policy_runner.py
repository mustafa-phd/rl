"""Thin single-batch policy orchestration helpers over `ex-guard-audit`."""

from __future__ import annotations

from typing import Callable, Dict, Iterable, List, Optional, Sequence

from verifier.rust_audit import audit_ast_checks_via_audit


def append_rust_parse_errors(
    findings: Sequence[Dict[str, object]],
    loc: str,
    errors: List[str],
    *,
    include_line: bool = True,
    prefix: str = "",
) -> bool:
    """Append any `parse_error` findings into `errors` and return True if at least one was emitted."""
    emitted = False
    for finding in findings:
        if str(finding.get("kind", "")) != "parse_error":
            continue
        detail = str(finding.get("detail", "")) or "Rust syntax parse_error"
        if include_line:
            line_no = int(finding.get("line", 1) or 1)
            errors.append(f"{loc}:{line_no}: {prefix}{detail}")
        else:
            errors.append(f"{loc}: {prefix}{detail}")
        emitted = True
    return emitted


def run_rust_policy_checks(
    code: str,
    checks: Sequence[str],
    loc: str,
    errors: List[str],
    *,
    crate_id: Optional[str] = None,
    skip_cfg_test: bool = False,
    allowed_kinds: Optional[Iterable[str]] = None,
    include_line: bool = False,
    predicate: Optional[Callable[[Dict[str, object]], bool]] = None,
    prefix: str = "",
) -> List[Dict[str, object]]:
    """Run `checks` via `ex-guard-audit` and forward matching findings into `errors`."""
    findings = audit_ast_checks_via_audit(
        code,
        checks,
        crate_id=crate_id,
        skip_cfg_test=skip_cfg_test,
    )
    kind_filter = frozenset(allowed_kinds) if allowed_kinds is not None else None
    for finding in findings:
        kind = str(finding.get("kind", ""))
        if kind == "parse_error":
            detail = str(finding.get("detail", "")) or "Rust syntax parse_error"
            if include_line:
                line_no = int(finding.get("line", 1) or 1)
                errors.append(f"{loc}:{line_no}: {prefix}{detail}")
            else:
                errors.append(f"{loc}: {prefix}{detail}")
            continue
        if kind_filter is not None and kind not in kind_filter:
            continue
        if predicate is not None and not predicate(finding):
            continue
        detail = str(finding.get("detail", ""))
        if not detail:
            continue
        if include_line:
            line_no = int(finding.get("line", 1) or 1)
            errors.append(f"{loc}:{line_no}: {prefix}{detail}")
        else:
            errors.append(f"{loc}: {prefix}{detail}")
    return findings
