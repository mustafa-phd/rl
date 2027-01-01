"""Declarative prewarm contract registry for `ex-guard-audit` AST and lex caches."""

from __future__ import annotations

import dataclasses
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from verifier.snapshot import RUST_WORKSPACE_ROOTS, RepoSnapshot, snapshot_read_text

from .ast_cache import _AstFindingsCacheEntry, canonical_ast_cache_key_for_check
from .lazy_variants import _canonical_cache_key

__all__ = [
    "AstPrewarmContract",
    "collect_prewarm_contract_requests",
    "collect_prewarm_lex_snippets",
    "get_registered_ast_prewarm_contracts",
    "merge_extra_ast_requests",
    "register_ast_prewarm_contract",
    "register_lex_prewarm_collector",
]


@dataclasses.dataclass(frozen=True)
class AstPrewarmContract:
    """Declarative `(path_scope, checks, skip_cfg_test)` contract for parent-process prewarming."""

    name: str
    checks: Tuple[str, ...]
    skip_cfg_test: bool = False
    path_prefixes: Tuple[str, ...] = ()
    exact_paths: Tuple[str, ...] = ()
    exclude_path_parts: Tuple[str, ...] = ()
    filename_prefixes: Tuple[str, ...] = ()
    source_any_substrings: Tuple[str, ...] = ()
    source_all_substrings: Tuple[str, ...] = ()
    predicate: Optional[Callable[[str, str], bool]] = None

    def matches(self, rel_posix: str, filename: str, text: str) -> bool:
        """Return True iff `(rel_posix, filename, text)` falls inside this contract's scope."""
        if self.exact_paths:
            if rel_posix not in self.exact_paths:
                return False
        elif self.path_prefixes:
            if not rel_posix.startswith(self.path_prefixes):
                return False
        if self.exclude_path_parts:
            parts = rel_posix.split("/")
            if any(p in parts for p in self.exclude_path_parts):
                return False
        if self.filename_prefixes:
            if not filename.startswith(self.filename_prefixes):
                return False
        if self.source_any_substrings:
            if not any(tok in text for tok in self.source_any_substrings):
                return False
        if self.source_all_substrings:
            if not all(tok in text for tok in self.source_all_substrings):
                return False
        if self.predicate is not None and not self.predicate(rel_posix, text):
            return False
        return True


_AST_PREWARM_CONTRACTS: Dict[str, AstPrewarmContract] = {}
_LEX_PREWARM_COLLECTORS: Dict[str, Callable[[RepoSnapshot], Sequence[str]]] = {}


def register_ast_prewarm_contract(contract: AstPrewarmContract) -> AstPrewarmContract:
    """Register (or update) a declarative AST prewarm contract by `contract.name`."""
    _AST_PREWARM_CONTRACTS[contract.name] = contract
    return contract


def get_registered_ast_prewarm_contracts() -> Tuple[AstPrewarmContract, ...]:
    """Return all currently registered declarative AST prewarm contracts."""
    return tuple(_AST_PREWARM_CONTRACTS.values())


def register_lex_prewarm_collector(
    name: str,
    collector: Callable[[RepoSnapshot], Sequence[str]],
) -> None:
    """Register a derived lex-only snippet collector (e.g. `.rs` doctests) for parent prewarm."""
    _LEX_PREWARM_COLLECTORS[name] = collector


def _is_non_tooling_exercise_crate(parts: Sequence[str]) -> bool:
    return (
        len(parts) >= 4
        and parts[0] == "exercises"
        and parts[1].startswith("ex-")
        and not parts[1].startswith("ex-guard-")
        and parts[1] != "ex-ast-core"
    )


def _is_newtype_privacy_path(rel_posix: str, _text: str) -> bool:
    parts = rel_posix.split("/")
    return len(parts) >= 4 and parts[2] == "src" and (
        parts[0] == "examples" or _is_non_tooling_exercise_crate(parts)
    )


def _is_api_guard_calls_path(rel_posix: str, _text: str) -> bool:
    parts = rel_posix.split("/")
    return _is_non_tooling_exercise_crate(parts) and parts[2] in ("src", "tests") and "ui" not in parts


def _is_primitives_boilerplate_target(rel_posix: str, text: str) -> bool:
    filename = rel_posix.rsplit("/", 1)[-1]
    return (
        (filename.startswith("allocation_budgets") and filename.endswith(".rs"))
        or "HEX" in text
        or "hex_nibble" in text
        or "global_allocator" in text
    )


def _is_ctor_safety_target(rel_posix: str, _text: str) -> bool:
    if not rel_posix.startswith(("examples/", "exercises/", "capstones/")):
        return False
    if "/src/" not in f"/{rel_posix}" or "/tests/" in f"/{rel_posix}" or "/benches/" in f"/{rel_posix}":
        return False
    filename = rel_posix.rsplit("/", 1)[-1]
    return not (
        filename == "tests.rs"
        or filename.endswith("_tests.rs")
        or filename.startswith("tests_")
    )


def _register_core_contracts() -> None:
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="core:newtype_privacy",
            checks=("newtype_privacy",),
            skip_cfg_test=False,
            predicate=_is_newtype_privacy_path,
        )
    )
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="core:api_guard_calls",
            checks=("api_guard_calls",),
            skip_cfg_test=False,
            predicate=_is_api_guard_calls_path,
        )
    )
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="core:primitives_boilerplate",
            checks=("primitives_boilerplate",),
            skip_cfg_test=False,
            predicate=_is_primitives_boilerplate_target,
        )
    )
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="core:generic_zeroize_on_drop",
            checks=("generic_zeroize_on_drop",),
            skip_cfg_test=True,
            source_any_substrings=("ZeroizeOnDrop",),
        )
    )
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="core:ctor_safety",
            checks=("ctor_safety",),
            skip_cfg_test=True,
            predicate=_is_ctor_safety_target,
        )
    )
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="guard_hygiene_extra:json_redaction",
            checks=("guard_hygiene_extra",),
            skip_cfg_test=False,
            path_prefixes=tuple(f"{r}/" for r in RUST_WORKSPACE_ROOTS),
            source_any_substrings=("[REDACTED]",),
        )
    )
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="guard_hygiene_extra:redact_primitives",
            checks=("guard_hygiene_extra",),
            skip_cfg_test=False,
            exact_paths=("examples/redact-primitives/src/lib.rs",),
        )
    )
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="guard_hygiene_extra:scope_tokens",
            checks=("guard_hygiene_extra",),
            skip_cfg_test=False,
            path_prefixes=("exercises/",),
            source_any_substrings=("enter_scope", "leave_scope"),
        )
    )
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="guard_hygiene_extra:ident_to_string",
            checks=("guard_hygiene_extra",),
            skip_cfg_test=False,
            path_prefixes=("exercises/ex-ast-core/src/", "exercises/ex-guard-audit/src/"),
            source_all_substrings=("ident", "to_string"),
        )
    )
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="guard_hygiene_extra:alloc_budgets",
            checks=("guard_hygiene_extra",),
            skip_cfg_test=False,
            filename_prefixes=("allocation_budgets",),
        )
    )
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="plaintext_and_ssrf:ex05_parity",
            checks=("plaintext_and_ssrf",),
            skip_cfg_test=False,
            exact_paths=(
                "exercises/ex-05-web-db/src/web_forms.rs",
                "exercises/ex-05-web-db/src/api_keys.rs",
            ),
        )
    )
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="plaintext_and_ssrf:addr_of",
            checks=("plaintext_and_ssrf",),
            skip_cfg_test=False,
            path_prefixes=tuple(f"{r}/" for r in RUST_WORKSPACE_ROOTS),
            source_any_substrings=("addr_of",),
        )
    )
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="parity_and_bounds:targeted_parity",
            checks=("parity_and_bounds",),
            skip_cfg_test=False,
            exact_paths=(
                "examples/level-20-network-edge/src/cloud_primitives/multipart.rs",
                "examples/level-20-network-edge/src/cloud_primitives.rs",
                "exercises/ex-04-atomics/src/durable_queue.rs",
                "exercises/ex-06-web-security/src/auth_access.rs",
                "exercises/ex-05-web-db/src/web_forms.rs",
            ),
        )
    )
    register_ast_prewarm_contract(
        AstPrewarmContract(
            name="level_hygiene:jwt_strict_doctest",
            checks=("level_hygiene",),
            skip_cfg_test=False,
            path_prefixes=("examples/",),
            source_any_substrings=("JwtValidationPolicy::strict",),
        )
    )


_register_core_contracts()


def collect_prewarm_contract_requests(
    snapshot: RepoSnapshot,
) -> List[Tuple[str, Tuple[str, ...], bool, Optional[str]]]:
    """Evaluate all registered `AstPrewarmContract` entries against `snapshot.rs_files`."""
    contracts = tuple(_AST_PREWARM_CONTRACTS.values())
    reqs: List[Tuple[str, Tuple[str, ...], bool, Optional[str]]] = []
    for rs_path in snapshot.rs_files:
        rel = snapshot.rel_posix(rs_path) or ""
        filename = rs_path.name
        text = snapshot_read_text(rs_path)
        checks_false: List[str] = []
        checks_true: List[str] = []
        for contract in contracts:
            if not contract.matches(rel, filename, text):
                continue
            target = checks_true if contract.skip_cfg_test else checks_false
            for chk in contract.checks:
                if chk not in target:
                    target.append(chk)
        if checks_false:
            reqs.append((text, tuple(checks_false), False, None))
        if checks_true:
            reqs.append((text, tuple(checks_true), True, None))
    return reqs


def collect_prewarm_lex_snippets(snapshot: RepoSnapshot) -> List[str]:
    """Collect derived lex-only snippets (such as `.rs` doctest blocks) for parent prewarm."""
    snippets: List[str] = []
    seen: set[str] = set()
    for collector in _LEX_PREWARM_COLLECTORS.values():
        for snip in collector(snapshot):
            if snip and snip not in seen:
                seen.add(snip)
                snippets.append(snip)
    return snippets


_DUAL_CFG_TEST_CHECKS = frozenset({"guard_hygiene_extra", "plaintext_and_ssrf"})


def merge_extra_ast_requests(
    extra_ast_requests: Sequence[Tuple[str, Tuple[str, ...], bool, Optional[str]]],
    rs_requests: List[Dict[str, object]],
    rs_seen: Mapping[Tuple[str, Optional[str]], Tuple[str, str]],
    sec_cache: Mapping[Tuple[str, bool, bool, bool, Optional[str]], _AstFindingsCacheEntry],
) -> Tuple[List[Dict[str, object]], Dict[str, Tuple[str, Tuple[str, ...], bool, Optional[str]]]]:
    """Merge `extra_ast_requests` into primary `rs_requests` where sound, returning residual batch items."""
    if not extra_ast_requests:
        return [], {}
    rs_by_id = {str(r["id"]): r for r in rs_requests}
    rs_req_by_canon: Dict[str, List[Dict[str, object]]] = {}
    for (canon, _cid), (req_id, _orig) in rs_seen.items():
        req_obj = rs_by_id.get(req_id)
        if req_obj is not None and isinstance(req_obj.get("checks"), list) and "exercise_inspect" in req_obj["checks"]:
            rs_req_by_canon.setdefault(canon, []).append(req_obj)

    grouped: Dict[Tuple[str, bool, Optional[str]], Tuple[str, List[str]]] = {}
    for code, checks, skip_cfg_test, crate_id in extra_ast_requests:
        if not code or not checks:
            continue
        canon = _canonical_cache_key(code)
        candidates = rs_req_by_canon.get(canon)
        matched_rs = [r for r in candidates if crate_id is None or r.get("crate_id") == crate_id] if candidates else []
        if matched_rs:
            residual_checks: List[str] = []
            for rs_req in matched_rs:
                if isinstance(existing := rs_req["checks"], list):
                    existing_set = set(existing)
                    for chk in checks:
                        if not skip_cfg_test and chk in _DUAL_CFG_TEST_CHECKS and chk in existing_set:
                            if chk not in residual_checks:
                                residual_checks.append(chk)
                            continue
                        if chk not in existing_set:
                            existing.append(chk)
                            existing_set.add(chk)
                        if not skip_cfg_test and isinstance(rs_req.get("options"), dict):
                            ov = rs_req["options"].setdefault("check_skip_cfg_test", {})  # type: ignore[union-attr]
                            if isinstance(ov, dict):
                                ov[chk] = False
            if not residual_checks:
                continue
            checks = tuple(residual_checks)
        missing = [
            chk for chk in checks
            if (e := sec_cache.get(canonical_ast_cache_key_for_check(canon, chk, False, True, skip_cfg_test, crate_id))) is None
            or chk not in e.executed_checks
        ]
        if not missing:
            continue
        bucket = grouped.setdefault((canon, skip_cfg_test, crate_id), (code, []))[1]
        for chk in missing:
            if chk not in bucket:
                bucket.append(chk)

    extra_reqs: List[Dict[str, object]] = []
    extra_meta: Dict[str, Tuple[str, Tuple[str, ...], bool, Optional[str]]] = {}
    for (canon, skip_cfg_test, crate_id), (code, checks_list) in grouped.items():
        req_id = f"exast:{len(extra_reqs)}"
        extra_meta[req_id] = (canon, tuple(checks_list), skip_cfg_test, crate_id)
        req: Dict[str, object] = {
            "id": req_id, "source": code, "checks": checks_list,
            "options": {
                "require_inline_mod": False, "check_sealed_unit_markers": True,
                "skip_cfg_test": skip_cfg_test, "omit_symbol_index": True,
            },
        }
        if crate_id is not None:
            req["crate_id"] = crate_id
        extra_reqs.append(req)
    return extra_reqs, extra_meta
