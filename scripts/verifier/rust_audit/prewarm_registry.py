"""Declarative prewarm contract registry for `ex-guard-audit` AST and lex caches."""

from __future__ import annotations

import dataclasses
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from verifier.snapshot import RepoSnapshot, snapshot_read_text

from .ast_cache import (
    _AstFindingsCacheEntry,
    canonical_ast_cache_key_for_check,
    dump_audit_registry_payload,
    registry_str_tuple,
)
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

_TEST_FILE_SUFFIXES = ("_tests.rs", "_test.rs")


def _is_test_filename(filename: str) -> bool:
    return (
        filename == "tests.rs"
        or filename.endswith(_TEST_FILE_SUFFIXES)
        or filename.startswith("tests_")
    )


@dataclasses.dataclass(frozen=True)
class AstPrewarmContract:
    """Declarative `(path_scope, checks, skip_cfg_test)` contract for parent-process prewarming."""

    name: str
    checks: Tuple[str, ...]
    skip_cfg_test: bool = False
    path_prefixes: Tuple[str, ...] = ()
    exact_paths: Tuple[str, ...] = ()
    exclude_path_parts: Tuple[str, ...] = ()
    exclude_path_prefixes: Tuple[str, ...] = ()
    exclude_test_filenames: bool = False
    require_src_segment: bool = False
    src_at_index_2: bool = False
    src_or_tests_at_index_2: bool = False
    filename_prefixes: Tuple[str, ...] = ()
    source_any_substrings: Tuple[str, ...] = ()
    source_all_substrings: Tuple[str, ...] = ()
    case_insensitive_substrings: bool = False
    predicate: Optional[Callable[[str, str], bool]] = None

    def matches(self, rel_posix: str, filename: str, text: str) -> bool:
        """Return True iff `(rel_posix, filename, text)` falls inside this contract's scope."""
        if self.exact_paths:
            if rel_posix not in self.exact_paths:
                return False
        elif self.path_prefixes:
            if not rel_posix.startswith(self.path_prefixes):
                return False
        if self.exclude_path_prefixes and rel_posix.startswith(self.exclude_path_prefixes):
            return False
        parts = rel_posix.split("/")
        if self.exclude_path_parts and any(p in parts for p in self.exclude_path_parts):
            return False
        if self.exclude_test_filenames and _is_test_filename(filename):
            return False
        if self.require_src_segment and "src" not in parts[2:]:
            return False
        if self.src_at_index_2 and (len(parts) < 4 or parts[2] != "src"):
            return False
        if self.src_or_tests_at_index_2 and (len(parts) < 4 or parts[2] not in ("src", "tests")):
            return False
        if self.filename_prefixes and not filename.startswith(self.filename_prefixes):
            return False
        haystack = text.lower() if self.case_insensitive_substrings else text
        if self.source_any_substrings:
            if not any(tok in haystack for tok in self.source_any_substrings):
                return False
        if self.source_all_substrings:
            if not all(tok in haystack for tok in self.source_all_substrings):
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


def _register_contracts_from_rust_registry() -> None:
    payload = dump_audit_registry_payload()
    raw_contracts = payload.get("prewarm_contracts")
    if isinstance(raw_contracts, list):
        for spec in raw_contracts:
            if not isinstance(spec, dict):
                continue
            name = spec.get("name")
            checks = registry_str_tuple(spec.get("checks"))
            if not isinstance(name, str) or not checks:
                continue
            register_ast_prewarm_contract(
                AstPrewarmContract(
                    name=name,
                    checks=checks,
                    skip_cfg_test=bool(spec.get("skip_cfg_test", False)),
                    path_prefixes=registry_str_tuple(spec.get("path_prefixes")),
                    exact_paths=registry_str_tuple(spec.get("exact_paths")),
                    exclude_path_parts=registry_str_tuple(spec.get("exclude_path_parts")),
                    exclude_path_prefixes=registry_str_tuple(spec.get("exclude_path_prefixes")),
                    exclude_test_filenames=bool(spec.get("exclude_test_filenames", False)),
                    require_src_segment=bool(spec.get("require_src_segment", False)),
                    src_at_index_2=bool(spec.get("src_at_index_2", False)),
                    src_or_tests_at_index_2=bool(spec.get("src_or_tests_at_index_2", False)),
                    filename_prefixes=registry_str_tuple(spec.get("filename_prefixes")),
                    source_any_substrings=registry_str_tuple(spec.get("source_any_substrings")),
                    source_all_substrings=registry_str_tuple(spec.get("source_all_substrings")),
                )
            )
    raw_audits = payload.get("audits")
    if isinstance(raw_audits, list):
        for entry in raw_audits:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            repo_guard = entry.get("repo_guard_name")
            if not isinstance(name, str) or not isinstance(repo_guard, str) or not repo_guard:
                continue
            contract_name = f"registry:{name}"
            if contract_name in _AST_PREWARM_CONTRACTS:
                continue
            register_ast_prewarm_contract(
                AstPrewarmContract(
                    name=contract_name,
                    checks=(name,),
                    skip_cfg_test=bool(entry.get("default_skip_cfg_test", False)),
                    path_prefixes=registry_str_tuple(entry.get("path_prefixes")),
                    exact_paths=registry_str_tuple(entry.get("exact_paths")),
                    exclude_path_parts=registry_str_tuple(entry.get("exclude_path_parts")),
                    exclude_path_prefixes=registry_str_tuple(entry.get("exclude_path_prefixes")),
                    exclude_test_filenames=bool(entry.get("exclude_test_filenames", False)),
                    require_src_segment=bool(entry.get("require_src_segment", False)),
                    filename_prefixes=registry_str_tuple(entry.get("filename_prefixes")),
                    source_any_substrings=registry_str_tuple(entry.get("source_any_substrings")),
                    source_all_substrings=registry_str_tuple(entry.get("source_all_substrings")),
                    case_insensitive_substrings=bool(entry.get("case_insensitive_substrings", False)),
                )
            )


_register_contracts_from_rust_registry()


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
