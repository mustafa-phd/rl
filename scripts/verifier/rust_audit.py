"""Compiled Rust `ex-guard-audit` bridge, batch runner, and RepoSnapshot cache.

Centralizes invocation of the `ex-guard-audit` Rust 2024 binary (`syn` 2 AST +
`lex_rust2024`) with per-`RepoSnapshot` batching and `lru_cache` memoization for
standalone snippets so Python verifier modules contain zero hand-rolled Rust lexers.
"""

from __future__ import annotations

import atexit
import dataclasses
import functools
import json
import os
import pathlib
import subprocess
import weakref
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple

from verifier.snapshot import (
    RepoSnapshot,
    get_active_snapshot,
    register_snapshot_close_hook,
)

_EX_GUARD_AUDIT_BIN_ENV = "RL_EX_GUARD_AUDIT_BIN"
_REAL_SUBPROCESS_RUN = subprocess.run
_REAL_SUBPROCESS_POPEN = subprocess.Popen
_EX_GUARD_AUDIT_BIN_CACHE: Dict[pathlib.Path, pathlib.Path] = {}
_SNAPSHOT_AUDIT_BIN_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[Tuple[pathlib.Path, str], pathlib.Path]]" = (
    weakref.WeakKeyDictionary()
)
_DEFAULT_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


@dataclasses.dataclass(frozen=True)
class RustCommentSpan:
    """Single Rust comment (`// ...` or nested `/* ... */`) with char-index offsets."""

    start: int
    end: int
    line_no: int
    col_start: int
    end_line_no: int
    col_end: int
    text: str
    is_block: bool
    in_attr: bool


@dataclasses.dataclass(frozen=True)
class RustLexResult:
    """Immutable Rust 2024 lexical analysis produced by `ex-guard-audit`."""

    source: str
    masked_code: str
    comment_spans: Tuple[RustCommentSpan, ...]
    literal_spans: Tuple[Tuple[int, int], ...]
    attr_spans: Tuple[Tuple[int, int], ...]
    line_ranges: Tuple[Tuple[int, int], ...]


def compute_line_ranges(code: str) -> Tuple[Tuple[int, int], ...]:
    """Compute `(start_offset, end_offset)` (excluding trailing `\\r`/`\\n`) for each line."""
    ranges: List[Tuple[int, int]] = []
    n = len(code)
    start = 0
    while True:
        nl = code.find("\n", start)
        if nl == -1:
            end = n - 1 if n > start and code[n - 1] == "\r" else n
            ranges.append((start, end))
            break
        end = nl - 1 if nl > start and code[nl - 1] == "\r" else nl
        ranges.append((start, end))
        start = nl + 1
    return tuple(ranges)


def _find_exercises_workspace_for_audit(repo_root: pathlib.Path) -> pathlib.Path:
    """Locate the `exercises/` workspace containing `ex-guard-kit`."""
    candidate = repo_root / "exercises"
    if (candidate / "ex-guard-kit" / "Cargo.toml").is_file():
        return candidate
    fallback = _DEFAULT_REPO_ROOT / "exercises"
    if (fallback / "ex-guard-kit" / "Cargo.toml").is_file():
        return fallback
    raise RuntimeError(
        f"ex-guard-kit crate not found under {candidate} or {fallback}; "
        "cannot run ex-guard-audit"
    )


def _is_ex_guard_audit_fresh(bin_path: pathlib.Path, exercises_dir: pathlib.Path) -> bool:
    if not bin_path.is_file():
        return False
    try:
        bin_mtime = bin_path.stat().st_mtime
    except OSError:
        return False
    kit_dir = exercises_dir / "ex-guard-kit"
    tracked = [kit_dir / "Cargo.toml", exercises_dir / "Cargo.toml"]
    src_dir = kit_dir / "src"
    if src_dir.is_dir():
        for dp, _, fnames in os.walk(src_dir):
            for fn in fnames:
                if fn.endswith(".rs"):
                    tracked.append(pathlib.Path(dp) / fn)
    for src_file in tracked:
        try:
            if src_file.is_file() and src_file.stat().st_mtime > bin_mtime:
                return False
        except OSError:
            continue
    return True


def resolve_ex_guard_audit_bin(
    repo_root: Optional[pathlib.Path] = None,
) -> pathlib.Path:
    """Return path to an up-to-date `ex-guard-audit` binary, building it if missing or stale."""
    snap = get_active_snapshot(repo_root)
    env_override = os.environ.get(_EX_GUARD_AUDIT_BIN_ENV, "").strip()
    snap_cache_key: Optional[Tuple[pathlib.Path, str]] = None
    if snap is not None:
        snap_cache_key = (snap.resolved_root, env_override)
        cached_snap_bin = _SNAPSHOT_AUDIT_BIN_CACHE.get(snap, {}).get(snap_cache_key)
        if cached_snap_bin is not None:
            return cached_snap_bin

    base_root = (
        snap.resolved_root
        if (snap is not None and repo_root is None)
        else (repo_root if repo_root is not None else _DEFAULT_REPO_ROOT)
    )
    exercises_dir = _find_exercises_workspace_for_audit(base_root).resolve()

    resolved_bin: Optional[pathlib.Path] = None
    if env_override:
        override_path = pathlib.Path(env_override).expanduser()
        if _is_ex_guard_audit_fresh(override_path, exercises_dir):
            resolved_bin = override_path

    if resolved_bin is None:
        cached = _EX_GUARD_AUDIT_BIN_CACHE.get(exercises_dir)
        if cached is not None and _is_ex_guard_audit_fresh(cached, exercises_dir):
            resolved_bin = cached

    if resolved_bin is None:
        exe_name = "ex-guard-audit.exe" if os.name == "nt" else "ex-guard-audit"
        bin_path = exercises_dir / "target" / "release" / exe_name
        if not _is_ex_guard_audit_fresh(bin_path, exercises_dir):
            manifest = exercises_dir / "Cargo.toml"
            proc = subprocess.run(
                [
                    "cargo",
                    "build",
                    "--release",
                    "--locked",
                    "--manifest-path",
                    str(manifest),
                    "-p",
                    "ex-guard-kit",
                    "--bin",
                    "ex-guard-audit",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not bin_path.is_file():
                detail = (proc.stderr or proc.stdout or "").strip()
                raise RuntimeError(
                    f"failed to build ex-guard-audit binary (exit {proc.returncode}): {detail}"
                )

        _EX_GUARD_AUDIT_BIN_CACHE[exercises_dir] = bin_path
        resolved_bin = bin_path

    if snap is not None and snap_cache_key is not None:
        _SNAPSHOT_AUDIT_BIN_CACHE.setdefault(snap, {})[snap_cache_key] = resolved_bin
    return resolved_bin


class _AuditWorker:
    """Persistent `ex-guard-audit --serve-ndjson` subprocess scoped to a `RepoSnapshot`."""

    def __init__(self, bin_path: pathlib.Path) -> None:
        self.bin_path = bin_path
        self.proc: Optional[subprocess.Popen[str]] = None

    def _start(self) -> subprocess.Popen[str]:
        proc = subprocess.Popen(
            [str(self.bin_path), "--serve-ndjson"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self.proc = proc
        return proc

    def close(self) -> None:
        proc = self.proc
        self.proc = None
        if proc is None:
            return
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass
        try:
            if proc.poll() is None:
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
            else:
                proc.wait()
        finally:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass

    def _read_stderr_snippet(self, proc: subprocess.Popen[str]) -> str:
        if proc.stderr is None:
            return ""
        try:
            if proc.poll() is not None:
                return (proc.stderr.read() or "").strip()
        except OSError:
            return ""
        return ""

    def request(self, payload_str: str) -> str:
        last_error = ""
        for attempt in range(2):
            proc = self.proc
            if proc is None or proc.poll() is not None:
                self.close()
                proc = self._start()
            assert proc.stdin is not None and proc.stdout is not None
            try:
                proc.stdin.write(payload_str + "\n")
                proc.stdin.flush()
                line = proc.stdout.readline()
            except (BrokenPipeError, OSError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                stderr_text = self._read_stderr_snippet(proc)
                if stderr_text:
                    last_error = f"{last_error}; stderr: {stderr_text}"
                self.close()
                if attempt == 0:
                    continue
                raise RuntimeError(
                    f"ex-guard-audit --serve-ndjson pipe failed after retry: {last_error}"
                ) from exc
            if not line:
                rc = proc.poll()
                stderr_text = self._read_stderr_snippet(proc)
                last_error = f"unexpected EOF (exit {rc})"
                if stderr_text:
                    last_error = f"{last_error}: {stderr_text}"
                self.close()
                if attempt == 0:
                    continue
                raise RuntimeError(
                    f"ex-guard-audit --serve-ndjson failed after retry: {last_error}"
                )
            return line
        raise RuntimeError(f"ex-guard-audit --serve-ndjson failed: {last_error}")


_SNAPSHOT_WORKERS: "weakref.WeakKeyDictionary[RepoSnapshot, _AuditWorker]" = (
    weakref.WeakKeyDictionary()
)
_LIVE_WORKERS: Set[_AuditWorker] = set()


def close_snapshot_audit_worker(snap: RepoSnapshot) -> None:
    """Close any persistent `ex-guard-audit --serve-ndjson` worker bound to `snap`."""
    worker = _SNAPSHOT_WORKERS.pop(snap, None)
    if worker is not None:
        _LIVE_WORKERS.discard(worker)
        worker.close()


def close_all_audit_workers() -> None:
    """Close all active persistent `ex-guard-audit` workers (invoked on process exit)."""
    for worker in list(_LIVE_WORKERS):
        _LIVE_WORKERS.discard(worker)
        worker.close()
    _SNAPSHOT_WORKERS.clear()


register_snapshot_close_hook(close_snapshot_audit_worker)
atexit.register(close_all_audit_workers)


def _get_snapshot_worker(snap: RepoSnapshot, bin_path: pathlib.Path) -> _AuditWorker:
    worker = _SNAPSHOT_WORKERS.get(snap)
    if worker is not None and worker.bin_path != bin_path:
        close_snapshot_audit_worker(snap)
        worker = None
    if worker is None:
        worker = _AuditWorker(bin_path)
        _SNAPSHOT_WORKERS[snap] = worker
        _LIVE_WORKERS.add(worker)
    return worker


def _should_use_persistent_worker(snap: Optional[RepoSnapshot]) -> bool:
    if snap is None:
        return False
    if subprocess.run is not _REAL_SUBPROCESS_RUN and subprocess.Popen is _REAL_SUBPROCESS_POPEN:
        return False
    return True


def run_ex_guard_audit_batch(
    requests: Sequence[Mapping[str, object]],
    *,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[str, Dict[str, object]]:
    """Invoke `ex-guard-audit` for `requests` (persistent NDJSON worker per snapshot or `--batch-stdin`) and return `{id: result_dict}`."""
    if not requests:
        return {}
    snap = get_active_snapshot(repo_root)
    bin_path = resolve_ex_guard_audit_bin(
        snap.resolved_root if (snap is not None and repo_root is None) else repo_root
    )
    payload_str = json.dumps(
        {"requests": list(requests)},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    if _should_use_persistent_worker(snap):
        assert snap is not None
        worker = _get_snapshot_worker(snap, bin_path)
        raw_stdout = worker.request(payload_str)
        try:
            parsed = json.loads(raw_stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"ex-guard-audit --serve-ndjson emitted invalid JSON: {exc}: {raw_stdout[:500]!r}"
            ) from exc
    else:
        proc = subprocess.run(
            [str(bin_path), "--batch-stdin"],
            input=payload_str,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(
                f"ex-guard-audit --batch-stdin failed (exit {proc.returncode}): {detail}"
            )
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"ex-guard-audit --batch-stdin emitted invalid JSON: {exc}: {proc.stdout[:500]!r}"
            ) from exc
    results = parsed.get("results", [])
    return {
        str(item["id"]): item
        for item in results
        if isinstance(item, dict) and "id" in item
    }


def _decode_lex_result(code: str, raw_lex: Mapping[str, object]) -> RustLexResult:
    masked_code = str(raw_lex.get("masked_code", code))
    raw_comments = raw_lex.get("comment_spans", [])
    comment_spans: List[RustCommentSpan] = []
    if isinstance(raw_comments, list):
        for entry in raw_comments:
            if isinstance(entry, list) and len(entry) >= 8:
                s, e = int(entry[0]), int(entry[1])
                comment_spans.append(
                    RustCommentSpan(
                        start=s,
                        end=e,
                        line_no=int(entry[2]),
                        col_start=int(entry[3]),
                        end_line_no=int(entry[4]),
                        col_end=int(entry[5]),
                        text=code[s:e],
                        is_block=bool(entry[6]),
                        in_attr=bool(entry[7]),
                    )
                )
    raw_lits = raw_lex.get("literal_spans", [])
    literal_spans = tuple(
        (int(pair[0]), int(pair[1]))
        for pair in raw_lits
        if isinstance(pair, list) and len(pair) >= 2
    )
    raw_attrs = raw_lex.get("attr_spans", [])
    attr_spans = tuple(
        (int(pair[0]), int(pair[1]))
        for pair in raw_attrs
        if isinstance(pair, list) and len(pair) >= 2
    )
    return RustLexResult(
        source=code,
        masked_code=masked_code,
        comment_spans=tuple(comment_spans),
        literal_spans=literal_spans,
        attr_spans=attr_spans,
        line_ranges=compute_line_ranges(code),
    )


def _canonical_cache_key(code: str) -> str:
    """Normalize trailing newlines so `block.body` and `block.body + '\\n'` share cache entries."""
    return code.rstrip("\r\n")


def _adapt_lex_result(cached: RustLexResult, code: str) -> RustLexResult:
    """Adapt a canonical-keyed `RustLexResult` to preserve `code`'s exact trailing newline suffix."""
    if cached.source == code:
        return cached
    canon_len = len(_canonical_cache_key(cached.source))
    trailing = code[canon_len:]
    base_masked = cached.masked_code[:canon_len]
    return RustLexResult(
        source=code,
        masked_code=base_masked + trailing,
        comment_spans=cached.comment_spans,
        literal_spans=cached.literal_spans,
        attr_spans=cached.attr_spans,
        line_ranges=compute_line_ranges(code),
    )


_SNAPSHOT_CRATE_ID_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[pathlib.Path, Optional[str]]]" = (
    weakref.WeakKeyDictionary()
)


def crate_id_for_rs_path(
    rs_path: pathlib.Path,
    repo_root: pathlib.Path,
) -> Optional[str]:
    """Return the owning crate relative POSIX directory for a workspace `.rs` file, or None."""
    snap = get_active_snapshot(repo_root)
    if snap is not None:
        cache = _SNAPSHOT_CRATE_ID_CACHE.setdefault(snap, {})
        if rs_path in cache:
            return cache[rs_path]
        rel_posix = snap._rel_posix(rs_path)
        if rel_posix is None:
            cache[rs_path] = None
            return None
        parts = rel_posix.split("/")
        if len(parts) < 3 or parts[0] not in ("examples", "exercises"):
            cache[rs_path] = None
            return None
        for depth in range(len(parts) - 1, 1, -1):
            candidate = "/".join(parts[:depth])
            if f"{candidate}/Cargo.toml" in snap.text_by_rel:
                cache[rs_path] = candidate
                return candidate
        fallback = f"{parts[0]}/{parts[1]}"
        cache[rs_path] = fallback
        return fallback

    try:
        resolved_root = repo_root.resolve()
        resolved_file = rs_path.resolve()
        rel = resolved_file.relative_to(resolved_root)
    except ValueError:
        return None
    if len(rel.parts) < 3 or rel.parts[0] not in ("examples", "exercises"):
        return None
    cur = resolved_file.parent
    while cur != resolved_root and cur.parent != cur:
        if (cur / "Cargo.toml").is_file():
            rel_dir = cur.relative_to(resolved_root)
            if len(rel_dir.parts) >= 2:
                return rel_dir.as_posix()
        cur = cur.parent
    return f"{rel.parts[0]}/{rel.parts[1]}"


# Per-RepoSnapshot caches populated in a single batch call for all workspace `.rs` files
# (plus optional prewarmed lesson Rust blocks).
_SNAPSHOT_LEX_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[str, RustLexResult]]" = (
    weakref.WeakKeyDictionary()
)
_SNAPSHOT_EXERCISE_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[str, Dict[str, object]]]" = (
    weakref.WeakKeyDictionary()
)
_SNAPSHOT_AST_FINDINGS_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[Tuple[str, bool, bool, bool, Optional[str]], List[Dict[str, object]]]]" = (
    weakref.WeakKeyDictionary()
)

_RS_BATCH_CHECKS: Tuple[str, ...] = (
    "lex",
    "exercise_inspect",
    "safety",
    "verifier",
    "typestate",
    "jwt",
    "ct_helpers",
    "auth_extractor",
    "session_auth",
    "provenance",
    "from_request_parts",
    "blocking_in_async",
    "typestate_builder_option",
    "token_issuer_secret",
    "invariant_zeroize_guard",
    "app_state_and_order_by",
    "primitive_policy_enums",
    "ttl_store_hygiene",
    "prod_panics",
    "stack_buf_zeroize",
)

_SNIPPET_SECURITY_CHECKS: Tuple[str, ...] = (
    "safety",
    "verifier",
    "typestate",
    "jwt",
    "ct_helpers",
    "auth_extractor",
    "session_auth",
    "provenance",
    "from_request_parts",
    "blocking_in_async",
    "typestate_builder_option",
    "token_issuer_secret",
    "invariant_zeroize_guard",
    "app_state_and_order_by",
    "primitive_policy_enums",
    "ttl_store_hygiene",
    "prod_panics",
    "stack_buf_zeroize",
)


def _make_masked_self_lex(lex_res: RustLexResult) -> RustLexResult:
    return RustLexResult(
        source=lex_res.masked_code,
        masked_code=lex_res.masked_code,
        comment_spans=(),
        literal_spans=(),
        attr_spans=lex_res.attr_spans,
        line_ranges=lex_res.line_ranges,
    )


def _ensure_snapshot_rs_batch(snap: RepoSnapshot) -> None:
    """Batch-lex, inspect, and AST-audit all `.rs` files in `snap` with ONE `ex-guard-audit` call."""
    if snap in _SNAPSHOT_LEX_CACHE:
        return
    lex_by_text: Dict[str, RustLexResult] = {}
    insp_by_text: Dict[str, Dict[str, object]] = {}
    sec_by_key = _SNAPSHOT_AST_FINDINGS_CACHE.setdefault(snap, {})
    requests: List[Dict[str, object]] = []
    seen_entries: Dict[Tuple[str, Optional[str]], Tuple[str, str]] = {}
    rs_checks = list(_RS_BATCH_CHECKS)
    for rs_path in snap.rs_files:
        text = snap.read_text(rs_path)
        canon = _canonical_cache_key(text)
        cid = crate_id_for_rs_path(rs_path, snap.resolved_root)
        entry_key = (canon, cid)
        if entry_key in seen_entries:
            continue
        req_id = f"rs:{len(requests)}"
        seen_entries[entry_key] = (req_id, text)
        req: Dict[str, object] = {
            "id": req_id,
            "source": text,
            "checks": rs_checks,
            "options": {
                "require_inline_mod": False,
                "check_sealed_unit_markers": True,
                "skip_cfg_test": True,
            },
        }
        if cid is not None:
            req["crate_id"] = cid
        requests.append(req)
    if requests:
        results = run_ex_guard_audit_batch(requests, repo_root=snap.resolved_root)
        for (canon, cid), (req_id, orig_text) in seen_entries.items():
            item = results.get(req_id)
            if not item:
                continue
            raw_lex = item.get("lex")
            if isinstance(raw_lex, dict):
                decoded_lex = _decode_lex_result(orig_text, raw_lex)
                lex_by_text.setdefault(canon, decoded_lex)
                lex_by_text.setdefault(
                    _canonical_cache_key(decoded_lex.masked_code),
                    _make_masked_self_lex(decoded_lex),
                )
            raw_insp = item.get("exercise_inspect")
            if isinstance(raw_insp, dict):
                insp_by_text.setdefault(canon, raw_insp)
            raw_findings = item.get("findings", [])
            findings_list = [f for f in raw_findings if isinstance(f, dict)]
            sec_by_key[(canon, False, True, True, cid)] = findings_list
            sec_by_key.setdefault((canon, False, True, True, None), findings_list)
    _SNAPSHOT_LEX_CACHE[snap] = lex_by_text
    _SNAPSHOT_EXERCISE_CACHE[snap] = insp_by_text


def prewarm_snapshot_snippets(
    snap: RepoSnapshot,
    snippets: Sequence[str],
    *,
    include_security_checks: bool = True,
) -> None:
    """Batch-audit and batch-lex a collection of Markdown Rust snippets in ONE `ex-guard-audit` call."""
    _ensure_snapshot_rs_batch(snap)
    lex_cache = _SNAPSHOT_LEX_CACHE[snap]
    insp_cache = _SNAPSHOT_EXERCISE_CACHE[snap]
    sec_cache = _SNAPSHOT_AST_FINDINGS_CACHE.setdefault(snap, {})

    checks = ["lex", "exercise_inspect"]
    if include_security_checks:
        checks.extend(_SNIPPET_SECURITY_CHECKS)

    requests: List[Dict[str, object]] = []
    seen: Dict[str, Tuple[str, str]] = {}
    for snip in snippets:
        if not snip:
            continue
        canon = _canonical_cache_key(snip)
        if not canon or canon in seen:
            continue
        if canon in lex_cache and canon in insp_cache and (
            not include_security_checks or (canon, True, True, False, None) in sec_cache
        ):
            continue
        req_id = f"snip:{len(requests)}"
        seen[canon] = (req_id, snip)
        requests.append(
            {
                "id": req_id,
                "source": snip,
                "checks": checks,
                "options": {
                    "require_inline_mod": True,
                    "check_sealed_unit_markers": True,
                    "skip_cfg_test": False,
                },
            }
        )
    if not requests:
        return
    results = run_ex_guard_audit_batch(requests, repo_root=snap.resolved_root)
    for canon, (req_id, snip) in seen.items():
        item = results.get(req_id)
        if not item:
            continue
        raw_lex = item.get("lex")
        if isinstance(raw_lex, dict):
            decoded_lex = _decode_lex_result(snip, raw_lex)
            lex_cache[canon] = decoded_lex
            lex_cache.setdefault(
                _canonical_cache_key(decoded_lex.masked_code),
                _make_masked_self_lex(decoded_lex),
            )
        raw_insp = item.get("exercise_inspect")
        if isinstance(raw_insp, dict):
            insp_cache[canon] = raw_insp
        if include_security_checks:
            raw_findings = item.get("findings", [])
            sec_cache[(canon, True, True, False, None)] = [
                f for f in raw_findings if isinstance(f, dict)
            ]


@functools.lru_cache(maxsize=2048)
def _lex_rust2024_standalone(code: str) -> RustLexResult:
    results = run_ex_guard_audit_batch(
        [{"id": "lex:0", "source": code, "checks": ["lex"]}]
    )
    item = results.get("lex:0", {})
    raw_lex = item.get("lex")
    if isinstance(raw_lex, dict):
        return _decode_lex_result(code, raw_lex)
    return RustLexResult(
        source=code,
        masked_code=code,
        comment_spans=(),
        literal_spans=(),
        attr_spans=(),
        line_ranges=compute_line_ranges(code),
    )


def lex_rust2024_via_audit(code: str) -> RustLexResult:
    """Lex Rust 2024 source using compiled `ex-guard-audit`, reusing `RepoSnapshot` batch cache."""
    if not code:
        return RustLexResult(
            source="",
            masked_code="",
            comment_spans=(),
            literal_spans=(),
            attr_spans=(),
            line_ranges=((0, 0),),
        )
    # Fast path for already-masked code slices that contain no comments, quotes, or attributes.
    if (
        '"' not in code
        and "'" not in code
        and "//" not in code
        and "/*" not in code
        and "#[" not in code
    ):
        return RustLexResult(
            source=code,
            masked_code=code,
            comment_spans=(),
            literal_spans=(),
            attr_spans=(),
            line_ranges=compute_line_ranges(code),
        )
    snap = get_active_snapshot()
    if snap is not None:
        _ensure_snapshot_rs_batch(snap)
        canon = _canonical_cache_key(code)
        cached = _SNAPSHOT_LEX_CACHE[snap].get(canon)
        if cached is not None:
            return _adapt_lex_result(cached, code)
        res = _lex_rust2024_standalone(code)
        _SNAPSHOT_LEX_CACHE[snap][canon] = res
        _SNAPSHOT_LEX_CACHE[snap].setdefault(
            _canonical_cache_key(res.masked_code), _make_masked_self_lex(res)
        )
        return res
    return _lex_rust2024_standalone(code)


@functools.lru_cache(maxsize=2048)
def _inspect_exercise_standalone(code: str) -> Dict[str, object]:
    results = run_ex_guard_audit_batch(
        [{"id": "insp:0", "source": code, "checks": ["exercise_inspect"]}]
    )
    item = results.get("insp:0", {})
    raw_insp = item.get("exercise_inspect")
    return raw_insp if isinstance(raw_insp, dict) else {}


def inspect_exercise_via_audit(code: str) -> Dict[str, object]:
    """Run `exercise_inspect` AST inspection via `ex-guard-audit` with snapshot & LRU caching."""
    if not code:
        return {}
    snap = get_active_snapshot()
    if snap is not None:
        _ensure_snapshot_rs_batch(snap)
        canon = _canonical_cache_key(code)
        cached = _SNAPSHOT_EXERCISE_CACHE[snap].get(canon)
        if cached is not None:
            return cached
        res = _inspect_exercise_standalone(code)
        _SNAPSHOT_EXERCISE_CACHE[snap][canon] = res
        return res
    return _inspect_exercise_standalone(code)


@functools.lru_cache(maxsize=2048)
def _audit_ast_checks_standalone(
    code: str,
    checks_tuple: Tuple[str, ...],
    require_inline_mod: bool,
    check_sealed_unit_markers: bool,
    skip_cfg_test: bool,
    repo_root: Optional[pathlib.Path] = None,
    crate_id: Optional[str] = None,
    crate_siblings: Tuple[Tuple[str, str], ...] = (),
) -> Tuple[Dict[str, object], ...]:
    primary_req: Dict[str, object] = {
        "id": "ast:0",
        "source": code,
        "checks": list(checks_tuple),
        "options": {
            "require_inline_mod": require_inline_mod,
            "check_sealed_unit_markers": check_sealed_unit_markers,
            "skip_cfg_test": skip_cfg_test,
        },
    }
    if crate_id is not None:
        primary_req["crate_id"] = crate_id
    batch_reqs: List[Dict[str, object]] = [primary_req]
    if crate_id is not None and crate_siblings:
        for idx, (sib_id, sib_src) in enumerate(crate_siblings):
            batch_reqs.append(
                {
                    "id": f"sib:{idx}:{sib_id}",
                    "crate_id": crate_id,
                    "source": sib_src,
                    "checks": ["typestate_context"],
                }
            )
    results = run_ex_guard_audit_batch(batch_reqs, repo_root=repo_root)
    item = results.get("ast:0", {})
    findings = item.get("findings", [])
    return tuple(f for f in findings if isinstance(f, dict))


def _filter_cached_findings(
    cached: Sequence[Dict[str, object]],
    checks: Sequence[str],
) -> List[Dict[str, object]]:
    want_audits = set()
    want_kinds = set()
    for c in checks:
        if c == "safety":
            want_audits.add("safety")
        elif c == "verifier":
            want_audits.add("verifier")
        elif c == "typestate":
            want_audits.add("typestate")
        elif c == "jwt":
            want_audits.add("jwt")
        elif c == "ct_helpers":
            want_kinds.update(("ct_eq_unhardened", "ct_select_unhardened"))
        elif c == "auth_extractor":
            want_kinds.update(("auth_extractor_pub_field", "security_struct_pub_field"))
        elif c == "session_auth":
            want_kinds.update(
                (
                    "auth_raw_bool_transition",
                    "caller_expected_secret_param",
                    "caller_scope_slice_param",
                    "unauthenticated_session_role_ctor",
                    "unauthenticated_actor_role_mint",
                    "session_refcell_audit_log",
                )
            )
        elif c == "provenance":
            want_kinds.add("self_attesting_provenance_struct")
        elif c == "from_request_parts":
            want_kinds.add("from_request_parts_raw_header")
        elif c == "blocking_in_async":
            want_kinds.add("blocking_in_async")
        elif c == "typestate_builder_option":
            want_kinds.add("typestate_builder_option")
        elif c == "token_issuer_secret":
            want_kinds.add("token_issuer_secret")
        elif c == "invariant_zeroize_guard":
            want_kinds.update(("invariant_zeroize_impl", "invariant_zeroize_derive"))
        elif c in (
            "app_state_and_order_by",
            "primitive_policy_enums",
            "ttl_store_hygiene",
            "prod_panics",
            "stack_buf_zeroize",
        ):
            want_audits.add(c)
    return [
        f
        for f in cached
        if f.get("audit") in want_audits or f.get("kind") in want_kinds
    ]


def audit_ast_checks_via_audit(
    code: str,
    checks: Sequence[str],
    *,
    require_inline_mod: bool = True,
    check_sealed_unit_markers: bool = True,
    skip_cfg_test: bool = False,
    repo_root: Optional[pathlib.Path] = None,
    crate_id: Optional[str] = None,
    crate_siblings: Optional[Sequence[Tuple[str, str]]] = None,
) -> List[Dict[str, object]]:
    """Run one or more AST security checks via `ex-guard-audit`, reusing snapshot cache when available."""
    if not code or not checks:
        return []
    canon = _canonical_cache_key(code)
    snap = get_active_snapshot(repo_root)
    if snap is not None:
        _ensure_snapshot_rs_batch(snap)
        sec_cache = _SNAPSHOT_AST_FINDINGS_CACHE.get(snap)
        if sec_cache is not None:
            key = (canon, require_inline_mod, check_sealed_unit_markers, skip_cfg_test, crate_id)
            cached = sec_cache.get(key)
            if cached is None:
                uses_cfg_opt = (
                    "blocking_in_async" in checks
                    or "invariant_zeroize_guard" in checks
                )
                cfg_irrelevant = uses_cfg_opt and ("cfg" not in canon)
                if "typestate" in checks:
                    if not uses_cfg_opt or cfg_irrelevant:
                        cached = sec_cache.get(
                            (canon, require_inline_mod, check_sealed_unit_markers, not skip_cfg_test, crate_id)
                        )
                elif uses_cfg_opt and not cfg_irrelevant:
                    for rim in (False, True):
                        cached = sec_cache.get((canon, rim, True, skip_cfg_test, None))
                        if cached is not None:
                            break
                else:
                    for fallback_key in (
                        (canon, False, True, True, None),
                        (canon, True, True, False, None),
                    ):
                        cached = sec_cache.get(fallback_key)
                        if cached is not None:
                            break
            if cached is not None:
                return _filter_cached_findings(cached, checks)
            if (
                crate_id is None
                and not crate_siblings
                and set(checks).issubset(_SNIPPET_SECURITY_CHECKS)
            ):
                fetched = list(
                    _audit_ast_checks_standalone(
                        code,
                        _SNIPPET_SECURITY_CHECKS,
                        require_inline_mod,
                        check_sealed_unit_markers,
                        skip_cfg_test,
                        snap.resolved_root,
                        None,
                        (),
                    )
                )
                sec_cache[key] = fetched
                return _filter_cached_findings(fetched, checks)
    return list(
        _audit_ast_checks_standalone(
            code,
            tuple(checks),
            require_inline_mod,
            check_sealed_unit_markers,
            skip_cfg_test,
            repo_root,
            crate_id,
            tuple(crate_siblings) if crate_siblings else (),
        )
    )


def get_cfg_test_spans_via_audit(code: str) -> Tuple[Tuple[int, int], ...]:
    """Return merged `(start_char, end_char)` spans of `#[cfg(test)]`/`#[cfg(kani)]` items from `ex-guard-audit`."""
    if not code or "cfg" not in code or ("test" not in code and "kani" not in code):
        return ()
    insp = inspect_exercise_via_audit(code)
    raw = insp.get("cfg_test_spans", [])
    if not isinstance(raw, list):
        return ()
    n = len(code)
    spans: List[Tuple[int, int]] = []
    for pair in raw:
        if isinstance(pair, list) and len(pair) >= 2:
            s = max(0, min(int(pair[0]), n))
            e = max(s, min(int(pair[1]), n))
            if e > s:
                spans.append((s, e))
    return tuple(spans)


def strip_cfg_test_via_audit(code: str) -> str:
    """Blank out all `#[cfg(test)]` item spans with spaces while preserving newlines."""
    spans = get_cfg_test_spans_via_audit(code)
    if not spans:
        return code
    chars = list(code)
    for start, end in spans:
        for idx in range(start, end):
            if chars[idx] not in ("\n", "\r"):
                chars[idx] = " "
    return "".join(chars)


def count_inline_cfg_test_lines_via_audit(code: str) -> int:
    """Return the number of distinct lines covered by inline `#[cfg(test)]` items via `ex-guard-audit`."""
    if not code or "cfg" not in code or "test" not in code:
        return 0
    insp = inspect_exercise_via_audit(code)
    val = insp.get("inline_cfg_test_lines", 0)
    return int(val) if isinstance(val, int) else 0


def run_ex_guard_audit_files(
    repo_root: pathlib.Path,
    files: Sequence[pathlib.Path],
    *,
    mode: str = "all",
) -> Dict[str, object]:
    """Run `safety` / `verifier` audits over `files` via unified `--batch-stdin` (reusing `RepoSnapshot` cache)."""
    if not files:
        return {"schema_version": 1, "files_audited": 0, "findings": []}
    if mode == "all":
        checks = ["safety", "verifier"]
    elif mode in ("safety", "verifier"):
        checks = [mode]
    else:
        raise ValueError(f"unknown ex-guard-audit mode: {mode!r}")

    snap = get_active_snapshot(repo_root)
    if snap is not None:
        _ensure_snapshot_rs_batch(snap)
        sec_cache = _SNAPSHOT_AST_FINDINGS_CACHE.get(snap, {})
        all_findings: List[Dict[str, object]] = []
        uncached_requests: List[Dict[str, object]] = []
        base_root = snap.resolved_root
        for fpath in sorted(set(files)):
            rel_posix = snap._rel_posix(fpath)
            if rel_posix is None:
                try:
                    rel_posix = fpath.relative_to(base_root).as_posix()
                except ValueError:
                    rel_posix = fpath.relative_to(repo_root).as_posix()
            try:
                text = snap.read_text(fpath)
            except OSError:
                uncached_requests.append(
                    {"id": rel_posix, "path": str(fpath), "checks": checks}
                )
                continue
            cached = sec_cache.get((_canonical_cache_key(text), False, True, True, None))
            if cached is not None:
                for finding in _filter_cached_findings(cached, checks):
                    copied = dict(finding)
                    copied["file"] = rel_posix
                    all_findings.append(copied)
            else:
                uncached_requests.append(
                    {"id": rel_posix, "source": text, "checks": checks}
                )
        if uncached_requests:
            batch_res = run_ex_guard_audit_batch(uncached_requests, repo_root=base_root)
            for req in uncached_requests:
                item = batch_res.get(str(req["id"]), {})
                for finding in item.get("findings", []):
                    if isinstance(finding, dict):
                        all_findings.append(finding)
        all_findings.sort(
            key=lambda f: (
                str(f.get("file", "")),
                int(f.get("line", 0)),
                str(f.get("kind", "")),
                str(f.get("item_name", "")),
                str(f.get("audit", "")),
            )
        )
        return {
            "schema_version": 1,
            "files_audited": len(set(files)),
            "findings": all_findings,
        }

    unique_files = sorted(set(files))
    requests = []
    for fpath in unique_files:
        try:
            rel_posix = fpath.relative_to(repo_root).as_posix()
        except ValueError:
            rel_posix = fpath.as_posix()
        requests.append({"id": rel_posix, "path": str(fpath), "checks": checks})

    batch_res = run_ex_guard_audit_batch(requests, repo_root=repo_root)
    all_findings = []
    for req in requests:
        item = batch_res.get(str(req["id"]), {})
        for finding in item.get("findings", []):
            if isinstance(finding, dict):
                all_findings.append(finding)
    all_findings.sort(
        key=lambda f: (
            str(f.get("file", "")),
            int(f.get("line", 0)),
            str(f.get("kind", "")),
            str(f.get("item_name", "")),
            str(f.get("audit", "")),
        )
    )
    return {
        "schema_version": 1,
        "files_audited": len(unique_files),
        "findings": all_findings,
    }
