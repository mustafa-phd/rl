"""AST-backed public-API-export parity check for shared primitives crates.

Uses `ex-guard-audit`'s `syn 2` symbol index (`get_rust_symbol_index`) to extract
primary public types exported from `examples/idempotency-primitives/src/lib.rs`
and `examples/ttl-store/src/lib.rs` (including their `pub mod` submodules) and
verifies that every primary public export is documented in the root `README.md`
shared-crate inventory table and the corresponding Level 6 module inventory.
"""

from __future__ import annotations

import dataclasses
import pathlib
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from verifier.core import strip_fenced_blocks_for_links
from verifier.rust_audit import get_rust_symbol_index
from verifier.snapshot import snapshot_is_file, snapshot_read_text


@dataclasses.dataclass(frozen=True, slots=True)
class _SharedCrateExportSpec:
    """Documentation parity specification for one shared primitives crate."""

    crate_name: str
    readme_auxiliary_types: FrozenSet[str]
    inventory_targets: Tuple[Tuple[str, FrozenSet[str]], ...]


_LEVEL06_INVENTORY_REL = (
    "level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md"
)

_TTL_STORE_COMMON_AUXILIARY: FrozenSet[str] = frozenset(
    {
        "AtomicMonotonicWatermark",
        "BlindedKey",
        "CapacityError",
        "CapacityExceeded",
        "ClockError",
        "FailingClock",
        "KeyDomain",
        "KeyDomainSeal",
        "KeyInput",
        "MonotonicWatermark",
        "OccupiedTtlEntry",
        "PendingAtomicWatermarkGuard",
        "RateLimitError",
        "ReplayError",
        "TickClock",
        "TtlEntryRef",
        "VacantTtlEntry",
        "VacantTtlEntryRef",
    }
)

_TTL_STORE_README_AUXILIARY: FrozenSet[str] = _TTL_STORE_COMMON_AUXILIARY | frozenset(
    {
        "Clock",
        "DomainTag",
        "FixedClock",
        "FutureDeadline",
        "LockoutPolicy",
        "LockoutWindowState",
        "StagedTtlOp",
        "SystemClock",
        "TtlEntry",
    }
)

_TTL_STORE_INVENTORY_AUXILIARY: FrozenSet[str] = _TTL_STORE_COMMON_AUXILIARY | frozenset(
    {"OverflowPolicy"}
)

_SHARED_CRATE_EXPORT_SPECS: Tuple[_SharedCrateExportSpec, ...] = (
    _SharedCrateExportSpec(
        crate_name="idempotency-primitives",
        readme_auxiliary_types=frozenset(),
        inventory_targets=((_LEVEL06_INVENTORY_REL, frozenset()),),
    ),
    _SharedCrateExportSpec(
        crate_name="ttl-store",
        readme_auxiliary_types=_TTL_STORE_README_AUXILIARY,
        inventory_targets=((_LEVEL06_INVENTORY_REL, _TTL_STORE_INVENTORY_AUXILIARY),),
    ),
)


def _is_camel_case_type_name(name: str) -> bool:
    """Return True for CamelCase Rust type identifiers (excludes snake_case and SCREAMING_SNAKE)."""
    return bool(name) and name[0].isupper() and any(ch.islower() for ch in name)


def _is_local_use_tree(tree: str) -> bool:
    """Return True when a `pub use` tree re-exports from the current crate rather than an external dep."""
    stripped = tree.lstrip()
    return stripped.startswith(("self::", "crate::", "super::"))


def _collect_file_public_types(rs_path: pathlib.Path) -> Tuple[Set[str], List[str]]:
    """Extract directly defined `pub` types, local `pub use` type names, and `pub mod` names."""
    idx = get_rust_symbol_index(rs_path)
    if not idx.parse_ok:
        return set(), []

    exports: Set[str] = set()
    for item in (*idx.structs, *idx.enums, *idx.traits, *idx.type_aliases):
        if (
            item.visibility == "pub"
            and not item.in_cfg_test
            and not item.in_fn_body
            and not item.is_deprecated
            and _is_camel_case_type_name(item.name)
        ):
            exports.add(item.name)

    for use_item in idx.uses:
        if (
            use_item.visibility == "pub"
            and not use_item.in_cfg_test
            and not use_item.in_fn_body
            and _is_local_use_tree(use_item.tree)
        ):
            for name in use_item.imported_names:
                if _is_camel_case_type_name(name):
                    exports.add(name)

    pub_mods = [
        mod.name
        for mod in idx.mods
        if (
            mod.visibility == "pub"
            and not mod.is_inline
            and not mod.in_cfg_test
            and not mod.in_fn_body
            and not mod.is_deprecated
        )
    ]
    return exports, pub_mods


def collect_crate_public_export_types(crate_dir: pathlib.Path) -> Set[str]:
    """Return all AST-discovered public CamelCase types exported by `crate_dir/src/lib.rs`
    and its non-test `pub mod` submodules."""
    src_dir = crate_dir / "src"
    lib_rs = src_dir / "lib.rs"
    if not snapshot_is_file(lib_rs):
        return set()

    exports, pub_mods = _collect_file_public_types(lib_rs)
    for mod_name in pub_mods:
        candidates = (src_dir / f"{mod_name}.rs", src_dir / mod_name / "mod.rs")
        for mod_rs in candidates:
            if snapshot_is_file(mod_rs):
                sub_exports, _ = _collect_file_public_types(mod_rs)
                exports.update(sub_exports)
                break
    return exports


def _find_readme_crate_row(readme_text: str, crate_name: str) -> Optional[Tuple[int, str]]:
    """Locate the table row for `examples/<crate_name>/` in root `README.md`."""
    marker = f"examples/{crate_name}/"
    for line_no, raw_line in strip_fenced_blocks_for_links(readme_text):
        stripped = raw_line.lstrip()
        if stripped.startswith("|") and marker in raw_line:
            return line_no, raw_line
    return None


def _non_fenced_text(md_text: str) -> str:
    return "\n".join(line for _, line in strip_fenced_blocks_for_links(md_text))


def verify_shared_crate_public_api_export_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify primary public types exported by `idempotency-primitives` and `ttl-store`
    appear in root `README.md` and the Level 6 module inventory."""
    readme_path = repo_root / "README.md"
    readme_text = snapshot_read_text(readme_path) if snapshot_is_file(readme_path) else None
    inventory_cache: Dict[str, Optional[str]] = {}

    for spec in _SHARED_CRATE_EXPORT_SPECS:
        crate_dir = repo_root / "examples" / spec.crate_name
        if not snapshot_is_file(crate_dir / "src" / "lib.rs"):
            continue

        exported_types = collect_crate_public_export_types(crate_dir)
        if not exported_types:
            continue

        if readme_text is not None:
            row_hit = _find_readme_crate_row(readme_text, spec.crate_name)
            if row_hit is None:
                errors.append(
                    f"README.md: public-api-export-parity lint: missing shared crate table row "
                    f"for `examples/{spec.crate_name}/`"
                )
            else:
                line_no, row_text = row_hit
                required_readme = sorted(exported_types - spec.readme_auxiliary_types)
                missing_readme = [sym for sym in required_readme if f"`{sym}`" not in row_text]
                if missing_readme:
                    joined = ", ".join(f"`{sym}`" for sym in missing_readme)
                    errors.append(
                        f"README.md:{line_no}: public-api-export-parity lint: "
                        f"`examples/{spec.crate_name}` exports {joined} missing from the "
                        f"`README.md` crate inventory row"
                    )

        for rel_inventory, auxiliary in spec.inventory_targets:
            if rel_inventory not in inventory_cache:
                inv_path = repo_root / rel_inventory
                inventory_cache[rel_inventory] = (
                    _non_fenced_text(snapshot_read_text(inv_path))
                    if snapshot_is_file(inv_path)
                    else None
                )
            inv_text = inventory_cache[rel_inventory]
            if inv_text is None:
                continue
            required_inv = sorted(exported_types - auxiliary)
            missing_inv = [sym for sym in required_inv if f"`{sym}`" not in inv_text]
            if missing_inv:
                joined = ", ".join(f"`{sym}`" for sym in missing_inv)
                errors.append(
                    f"{rel_inventory}: public-api-export-parity lint: "
                    f"`examples/{spec.crate_name}` exports {joined} missing from the "
                    f"module inventory"
                )
