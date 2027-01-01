"""Additional sealed-typestate guards for `verifier.security_checks` (AST-backed)."""

from __future__ import annotations

from typing import FrozenSet, List

from verifier.rust_audit import audit_ast_checks_via_audit

_SEALED_EXTRA_KINDS: FrozenSet[str] = frozenset(
    {
        "sealed_attested_tuple_pub",
        "sealed_can_rw_trait",
        "sealed_order_tuple",
        "sealed_order_brace",
    }
)


def verify_sealed_typestate_extra_rules(
    raw_code: str,
    masked: str,
    loc: str,
    errors: List[str],
) -> None:
    """Delegate attested tuple, unsealed `CanRead`/`CanWrite`, and `Order<S>` rules to `ex-guard-audit` AST."""
    del masked
    for finding in audit_ast_checks_via_audit(raw_code, ["typestate_extra"]):
        if finding.get("kind") in _SEALED_EXTRA_KINDS:
            detail = str(finding.get("detail", ""))
            if detail:
                errors.append(f"{loc}: {detail}")
