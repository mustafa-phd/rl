"""Permanent parity gate between `capstones/mini-cms` starter and `capstones/mini-cms-reference`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Set

from verifier.rust_audit import (
    extract_fn_body_spans,
    mask_rust_literals,
    strip_cfg_test_via_audit,
    strip_line_comments,
)
from verifier.snapshot import (
    TOMLDecodeError,
    load_manifest,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

_PUB_USE_STMT_RE = re.compile(r"\bpub\s+use\s+([^;]+);")
_REQUIRED_ROUTE_REEXPORTS: frozenset[str] = frozenset({"UNKNOWN_LOGIN_ACTOR_ID"})
_SHARED_TESTS_PREFIX = "../mini-cms-tests/"
_BORROWED_SEMAPHORE_ACQUIRE_RE = re.compile(r"\.\s*acquire\s*\(\s*\)\s*\.\s*await\b")
_SPAWN_BLOCKING_CALL_RE = re.compile(r"\bspawn_blocking\s*\(")
_SQL_PASSWORD_HASH_RE = re.compile(
    r"(?:SELECT|INSERT\s+INTO|UPDATE)\b[^;]*?\bpassword_hash\b",
    re.IGNORECASE | re.DOTALL,
)
_ALLOWED_PASSWORD_HASH_SQL_FNS: frozenset[str] = frozenset(
    {"insert_user", "find_user_for_login"}
)
_FORBIDDEN_PUBLIC_HTML_POST_CALLS: tuple[str, ...] = (
    "find_user_by_id",
    "find_user_identity_by_id",
    "lookup_public_by_slug",
)


def _expand_pub_use_symbols(rust_source: str) -> Set[str]:
    """Expand `pub use` statements into normalized exported leaf symbol names."""
    code = strip_line_comments(rust_source)
    symbols: Set[str] = set()
    for match in _PUB_USE_STMT_RE.finditer(code):
        stmt = " ".join(match.group(1).split())
        if "{" in stmt and "}" in stmt:
            prefix, rest = stmt.split("{", 1)
            prefix = prefix.strip().rstrip(":")
            inner = rest.rsplit("}", 1)[0]
            for item in inner.split(","):
                leaf = item.strip()
                if not leaf:
                    continue
                if " as " in leaf:
                    leaf = leaf.split(" as ", 1)[1].strip()
                symbols.add(f"{prefix}::{leaf}" if prefix else leaf)
        else:
            leaf = stmt.split(" as ", 1)[1].strip() if " as " in stmt else stmt
            if leaf:
                symbols.add(leaf)
    return symbols


def _extract_shared_test_targets(
    manifest_path: pathlib.Path,
    rel_manifest: str,
    shared_tests_dir: pathlib.Path,
    errors: List[str],
) -> Dict[str, str]:
    """Extract and validate `[[test]]` entries pointing into `../mini-cms-tests/`."""
    if not snapshot_is_file(manifest_path):
        errors.append(
            f"{rel_manifest}: mini-cms-starter-parity lint: missing Cargo manifest"
        )
        return {}

    try:
        manifest = load_manifest(manifest_path)
    except (TOMLDecodeError, OSError) as exc:
        errors.append(
            f"{rel_manifest}: mini-cms-starter-parity lint: failed to parse Cargo.toml: {exc}"
        )
        return {}

    entries = manifest.get("test")
    if not isinstance(entries, list) or not entries:
        errors.append(
            f"{rel_manifest}: mini-cms-starter-parity lint: "
            "must declare explicit `[[test]]` targets pointing to `../mini-cms-tests/`"
        )
        return {}

    targets: Dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            errors.append(
                f"{rel_manifest}: mini-cms-starter-parity lint: malformed `[[test]]` entry"
            )
            continue
        name = entry.get("name")
        path = entry.get("path")
        if not isinstance(name, str) or not name or not isinstance(path, str) or not path:
            errors.append(
                f"{rel_manifest}: mini-cms-starter-parity lint: "
                "each `[[test]]` entry must specify non-empty `name` and `path`"
            )
            continue
        if name in targets:
            errors.append(
                f"{rel_manifest}: mini-cms-starter-parity lint: "
                f"duplicate `[[test]]` target `{name}`"
            )
            continue
        if (
            not path.startswith(_SHARED_TESTS_PREFIX)
            or not path.endswith(".rs")
            or ".." in path[len(_SHARED_TESTS_PREFIX) :]
        ):
            errors.append(
                f"{rel_manifest}: mini-cms-starter-parity lint: "
                f"`[[test]]` target `{name}` path `{path}` must point to `../mini-cms-tests/<target>.rs`"
            )
        else:
            rel_file = path[len(_SHARED_TESTS_PREFIX) :]
            if not snapshot_is_file(shared_tests_dir / rel_file):
                errors.append(
                    f"{rel_manifest}: mini-cms-starter-parity lint: "
                    f"`[[test]]` target `{name}` points to missing file `capstones/mini-cms-tests/{rel_file}`"
                )
        targets[name] = path
    return targets


def verify_mini_cms_starter_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce `capstones/mini-cms` shared `[[test]]` wiring and `src/routes/mod.rs` parity with reference."""
    starter_root = repo_root / "capstones" / "mini-cms"
    ref_root = repo_root / "capstones" / "mini-cms-reference"
    shared_tests_dir = repo_root / "capstones" / "mini-cms-tests"
    if not snapshot_is_dir(starter_root) or not snapshot_is_dir(ref_root):
        return

    for label, crate_root in (
        ("capstones/mini-cms", starter_root),
        ("capstones/mini-cms-reference", ref_root),
    ):
        if snapshot_is_dir(crate_root / "tests"):
            errors.append(
                f"{label}/tests: mini-cms-starter-parity lint: "
                "legacy duplicated `tests/` directory must be removed; wire shared tests in `capstones/mini-cms-tests/` via `Cargo.toml` `[[test]]`"
            )

    starter_targets = _extract_shared_test_targets(
        starter_root / "Cargo.toml",
        "capstones/mini-cms/Cargo.toml",
        shared_tests_dir,
        errors,
    )
    ref_targets = _extract_shared_test_targets(
        ref_root / "Cargo.toml",
        "capstones/mini-cms-reference/Cargo.toml",
        shared_tests_dir,
        errors,
    )
    for missing in sorted(set(ref_targets) - set(starter_targets)):
        errors.append(
            f"capstones/mini-cms/Cargo.toml: mini-cms-starter-parity lint: "
            f"missing `[[test]]` target `{missing}` declared in `capstones/mini-cms-reference/Cargo.toml`"
        )
    for extra in sorted(set(starter_targets) - set(ref_targets)):
        errors.append(
            f"capstones/mini-cms/Cargo.toml: mini-cms-starter-parity lint: "
            f"extra `[[test]]` target `{extra}` not declared in `capstones/mini-cms-reference/Cargo.toml`"
        )
    for name in sorted(set(ref_targets) & set(starter_targets)):
        if starter_targets[name] != ref_targets[name]:
            errors.append(
                f"capstones/mini-cms/Cargo.toml: mini-cms-starter-parity lint: "
                f"`[[test]]` target `{name}` path `{starter_targets[name]}` differs from reference `{ref_targets[name]}`"
            )

    starter_routes = starter_root / "src" / "routes" / "mod.rs"
    ref_routes = ref_root / "src" / "routes" / "mod.rs"
    if not snapshot_is_file(starter_routes) or not snapshot_is_file(ref_routes):
        errors.append(
            "capstones/mini-cms/src/routes/mod.rs: mini-cms-starter-parity lint: "
            "missing `src/routes/mod.rs` in starter or reference capstone"
        )
        return

    starter_reexports = _expand_pub_use_symbols(snapshot_read_text(starter_routes))
    ref_reexports = _expand_pub_use_symbols(snapshot_read_text(ref_routes))
    for sym in sorted(ref_reexports - starter_reexports):
        errors.append(
            f"capstones/mini-cms/src/routes/mod.rs: mini-cms-starter-parity lint: "
            f"missing public re-export `{sym}` present in `capstones/mini-cms-reference/src/routes/mod.rs`"
        )
    starter_leaves = {sym.rsplit("::", 1)[-1] for sym in starter_reexports}
    for req_sym in sorted(_REQUIRED_ROUTE_REEXPORTS - starter_leaves):
        errors.append(
            f"capstones/mini-cms/src/routes/mod.rs: mini-cms-starter-parity lint: "
            f"required public re-export `{req_sym}` is missing from starter `src/routes/mod.rs`"
        )

    starter_security = starter_root / "src" / "security.rs"
    if snapshot_is_file(starter_security) and "KeyedTtlStore" in snapshot_read_text(starter_security):
        errors.append(
            "capstones/mini-cms/src/security.rs: mini-cms-starter-parity lint: "
            "stale `KeyedTtlStore` reference; use `ttl_store::TtlStore` to match `capstones/mini-cms-reference`"
        )

    verify_borrowed_semaphore_spawn_blocking_guard(repo_root, errors)
    verify_minicms_projection_and_credential_guards(repo_root, errors)


def _is_test_only_rs_path(rel_posix: str) -> bool:
    """Return True for standalone integration/unit test files outside production crate sources."""
    parts = rel_posix.split("/")
    if "tests" in parts or "mini-cms-tests" in parts:
        return True
    filename = parts[-1]
    return filename.endswith("_tests.rs") or filename == "tests.rs"


def verify_borrowed_semaphore_spawn_blocking_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Flag borrowed `.acquire().await` paired with `spawn_blocking` in the same function."""
    for tree_name in ("capstones", "examples"):
        tree_root = repo_root / tree_name
        if not snapshot_is_dir(tree_root):
            continue
        for rs_path in snapshot_iter_rs_files(tree_root):
            rel_posix = snapshot_rel_posix(rs_path, repo_root)
            if _is_test_only_rs_path(rel_posix):
                continue
            source = snapshot_read_text(rs_path)
            if "spawn_blocking" not in source or "acquire(" not in source:
                continue
            stripped = strip_cfg_test_via_audit(source)
            masked = strip_line_comments(mask_rust_literals(stripped))
            for fn_name, start, end in extract_fn_body_spans(masked):
                body = masked[start:end]
                if _BORROWED_SEMAPHORE_ACQUIRE_RE.search(body) and _SPAWN_BLOCKING_CALL_RE.search(
                    body
                ):
                    errors.append(
                        f"{rel_posix}: borrowed-permit-spawn-blocking lint: "
                        f"function `{fn_name}` acquires a borrowed semaphore permit "
                        "(`.acquire().await`) in the same function as `spawn_blocking`; "
                        "use `acquire_owned().await` and move `OwnedSemaphorePermit` into the closure"
                    )


def verify_minicms_projection_and_credential_guards(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Mini-CMS credential least-privilege SQL scope and narrow public HTML projections."""
    ref_src = repo_root / "capstones" / "mini-cms-reference" / "src"
    if not snapshot_is_dir(ref_src):
        return

    for rs_path in snapshot_iter_rs_files(ref_src):
        rel_posix = snapshot_rel_posix(rs_path, repo_root)
        if _is_test_only_rs_path(rel_posix):
            continue
        source = snapshot_read_text(rs_path)
        if "password_hash" not in source:
            continue
        stripped = strip_line_comments(strip_cfg_test_via_audit(source))
        for fn_name, start, end in extract_fn_body_spans(stripped):
            body = stripped[start:end]
            if _SQL_PASSWORD_HASH_RE.search(body) and fn_name not in _ALLOWED_PASSWORD_HASH_SQL_FNS:
                errors.append(
                    f"{rel_posix}: minicms-password-hash-projection lint: "
                    f"function `{fn_name}` references `password_hash` in a SQL query; "
                    "restrict `password_hash` SQL access strictly to `find_user_for_login` and `insert_user`"
                )

    public_rs = ref_src / "routes" / "public.rs"
    if not snapshot_is_file(public_rs):
        return
    public_source = snapshot_read_text(public_rs)
    public_stripped = strip_line_comments(
        mask_rust_literals(strip_cfg_test_via_audit(public_source))
    )
    for fn_name, start, end in extract_fn_body_spans(public_stripped):
        body = public_stripped[start:end]
        if fn_name == "list_public_posts_html" and "list_published_contents" in body:
            errors.append(
                "capstones/mini-cms-reference/src/routes/public.rs: minicms-narrow-projection lint: "
                "`list_public_posts_html` must not call `list_published_contents` (which transfers `body_md`); "
                "use `list_published_post_summaries`"
            )
        if fn_name == "get_public_post_html":
            for forbidden in _FORBIDDEN_PUBLIC_HTML_POST_CALLS:
                if forbidden in body:
                    errors.append(
                        "capstones/mini-cms-reference/src/routes/public.rs: minicms-narrow-projection lint: "
                        f"`get_public_post_html` must not call `{forbidden}`; "
                        "use single-query `lookup_public_post_view_by_slug`"
                    )
