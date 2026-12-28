"""Submodule `close_snapshot_audit` for `verifier.rust_audit`."""

from __future__ import annotations

import atexit
import json
import os
import pathlib
import subprocess
import threading
import weakref
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple
from verifier.snapshot import RepoSnapshot, get_active_snapshot, register_snapshot_close_hook

from .batch_sharding import run_parallel_batch_shards
from .rust_comment_span import (
    RustCommentSpan, RustConstSymbol, RustCrateAttrs, RustEnumSymbol, RustFnSymbol, RustImplSymbol,
    RustLexResult, RustMacroSymbol, RustModSymbol, RustStructField, RustStructSymbol,
    RustSymbolIndex, RustTraitSymbol, RustTypeAliasSymbol, RustUseSymbol,
    _REAL_SUBPROCESS_POPEN, _REAL_SUBPROCESS_RUN, compute_line_ranges,
    resolve_ex_guard_audit_bin,
)


class _AuditWorker:
    """Persistent `ex-guard-audit --serve-ndjson` subprocess scoped to a `RepoSnapshot`."""

    def __init__(self, bin_path: pathlib.Path) -> None:
        self.bin_path = bin_path
        self.proc: Optional[subprocess.Popen[str]] = None
        self._lock = threading.Lock()
        self._next_request_id: int = 0

    def alloc_request_id(self) -> int:
        with self._lock:
            self._next_request_id += 1
            return self._next_request_id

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

    def _close_unlocked(self) -> None:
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

    def close(self) -> None:
        with self._lock:
            self._close_unlocked()

    def _read_stderr_snippet(self, proc: subprocess.Popen[str]) -> str:
        if proc.stderr is None:
            return ""
        try:
            if proc.poll() is not None:
                return (proc.stderr.read() or "").strip()
        except OSError:
            return ""
        return ""

    def request(
        self,
        payload_str: str,
        *,
        expected_request_id: Optional[int] = None,
    ) -> str:
        with self._lock:
            last_error = ""
            for attempt in range(2):
                proc = self.proc
                if proc is None or proc.poll() is not None:
                    self._close_unlocked()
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
                    self._close_unlocked()
                    if attempt == 0:
                        continue
                    raise RuntimeError(
                        f"ex-guard-audit --serve-ndjson pipe failed after retry: {last_error}"
                    ) from exc
                except BaseException:
                    self._close_unlocked()
                    raise
                if not line:
                    rc = proc.poll()
                    stderr_text = self._read_stderr_snippet(proc)
                    last_error = f"unexpected EOF (exit {rc})"
                    if stderr_text:
                        last_error = f"{last_error}: {stderr_text}"
                    self._close_unlocked()
                    if attempt == 0:
                        continue
                    raise RuntimeError(
                        f"ex-guard-audit --serve-ndjson failed after retry: {last_error}"
                    )
                if expected_request_id is not None:
                    try:
                        parsed_head = json.loads(line)
                    except json.JSONDecodeError:
                        parsed_head = None
                    if isinstance(parsed_head, dict) and parsed_head.get("request_id") is not None:
                        resp_id = parsed_head.get("request_id")
                        if resp_id != expected_request_id:
                            last_error = (
                                f"request_id mismatch (expected {expected_request_id!r}, got {resp_id!r})"
                            )
                            self._close_unlocked()
                            if attempt == 0:
                                continue
                            raise RuntimeError(
                                f"ex-guard-audit --serve-ndjson failed after retry: {last_error}"
                            )
                return line
            raise RuntimeError(f"ex-guard-audit --serve-ndjson failed: {last_error}")


_WORKERS_LOCK = threading.Lock()


_SNAPSHOT_WORKERS: "weakref.WeakKeyDictionary[RepoSnapshot, _AuditWorker]" = (
    weakref.WeakKeyDictionary()
)


_FALLBACK_WORKERS: Dict[pathlib.Path, _AuditWorker] = {}


_LIVE_WORKERS: Set[_AuditWorker] = set()


def close_snapshot_audit_worker(snap: RepoSnapshot) -> None:
    """Close any persistent `ex-guard-audit --serve-ndjson` worker bound to `snap`."""
    with _WORKERS_LOCK:
        worker = _SNAPSHOT_WORKERS.pop(snap, None)
        if worker is not None:
            _LIVE_WORKERS.discard(worker)
    if worker is not None:
        worker.close()


def close_all_audit_workers() -> None:
    """Close all active persistent `ex-guard-audit` workers (invoked on process exit)."""
    with _WORKERS_LOCK:
        workers = list(_LIVE_WORKERS)
        _LIVE_WORKERS.clear()
        _SNAPSHOT_WORKERS.clear()
        _FALLBACK_WORKERS.clear()
    for worker in workers:
        worker.close()


register_snapshot_close_hook(close_snapshot_audit_worker)


atexit.register(close_all_audit_workers)


def _get_snapshot_worker(snap: RepoSnapshot, bin_path: pathlib.Path) -> _AuditWorker:
    stale_worker: Optional[_AuditWorker] = None
    with _WORKERS_LOCK:
        worker = _SNAPSHOT_WORKERS.get(snap)
        if worker is not None and worker.bin_path != bin_path:
            stale_worker = _SNAPSHOT_WORKERS.pop(snap, None)
            if stale_worker is not None:
                _LIVE_WORKERS.discard(stale_worker)
            worker = None
        if worker is None:
            worker = _AuditWorker(bin_path)
            _SNAPSHOT_WORKERS[snap] = worker
            _LIVE_WORKERS.add(worker)
    if stale_worker is not None:
        stale_worker.close()
    return worker


def _get_fallback_worker(bin_path: pathlib.Path) -> _AuditWorker:
    resolved = bin_path.resolve()
    with _WORKERS_LOCK:
        worker = _FALLBACK_WORKERS.get(resolved)
        if worker is None:
            worker = _AuditWorker(resolved)
            _FALLBACK_WORKERS[resolved] = worker
            _LIVE_WORKERS.add(worker)
    return worker


def _should_use_persistent_worker(snap: Optional[RepoSnapshot]) -> bool:
    if subprocess.run is not _REAL_SUBPROCESS_RUN and subprocess.Popen is _REAL_SUBPROCESS_POPEN:
        return False
    return True


def run_ex_guard_audit_batch(
    requests: Sequence[Mapping[str, object]],
    *,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[str, Dict[str, object]]:
    """Invoke `ex-guard-audit` for `requests` (persistent NDJSON worker per snapshot or process fallback, or `--batch-stdin`) and return `{id: result_dict}`."""
    if not requests:
        return {}
    snap = get_active_snapshot(repo_root)
    if snap is not None:
        metrics = snap.get_cache("_audit_metrics")
        metrics["batch_calls"] = int(metrics.get("batch_calls", 0)) + 1
    bin_path = resolve_ex_guard_audit_bin(
        snap.resolved_root if (snap is not None and repo_root is None) else repo_root
    )
    workers = min(4, os.cpu_count() or 1)
    if (
        workers > 1
        and len(requests) >= 128
        and _should_use_persistent_worker(snap)
        and subprocess.run is _REAL_SUBPROCESS_RUN
        and subprocess.Popen is _REAL_SUBPROCESS_POPEN
    ):
        return run_parallel_batch_shards(bin_path, requests, workers)
    if _should_use_persistent_worker(snap):
        worker = (
            _get_snapshot_worker(snap, bin_path)
            if snap is not None
            else _get_fallback_worker(bin_path)
        )
        req_id = worker.alloc_request_id()
        ndjson_payload = json.dumps(
            {"request_id": req_id, "requests": list(requests)},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        raw_stdout = worker.request(ndjson_payload, expected_request_id=req_id)
        try:
            parsed = json.loads(raw_stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"ex-guard-audit --serve-ndjson emitted invalid JSON: {exc}: {raw_stdout[:500]!r}"
            ) from exc
    else:
        payload_str = json.dumps(
            {"requests": list(requests)},
            ensure_ascii=False,
            separators=(",", ":"),
        )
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
    )


def _str_tuple(val: object) -> Tuple[str, ...]:
    if not isinstance(val, list):
        return ()
    return tuple(str(x) for x in val if isinstance(x, str))


def _opt_str(val: object) -> Optional[str]:
    return str(val) if isinstance(val, str) else None


def _iter_dict_list(raw: Mapping[str, object], key: str) -> List[Dict[str, object]]:
    val = raw.get(key, [])
    if not isinstance(val, list):
        return []
    return [entry for entry in val if isinstance(entry, dict)]


def _decode_crate_attrs(raw_ca: object) -> RustCrateAttrs:
    if not isinstance(raw_ca, dict):
        return RustCrateAttrs()
    return RustCrateAttrs(
        forbid_unsafe_code=bool(raw_ca.get("forbid_unsafe_code", False)),
        cfg_attr_forbid_unsafe_code=_str_tuple(raw_ca.get("cfg_attr_forbid_unsafe_code")),
        no_std=bool(raw_ca.get("no_std", False)),
        cfg_attr_no_std=bool(raw_ca.get("cfg_attr_no_std", False)),
        forbid=_str_tuple(raw_ca.get("forbid")),
        deny=_str_tuple(raw_ca.get("deny")),
        allow=_str_tuple(raw_ca.get("allow")),
    )


def _decode_fn_symbols(raw: Mapping[str, object]) -> Tuple[RustFnSymbol, ...]:
    return tuple(
        RustFnSymbol(
            name=str(e.get("name", "")),
            kind=str(e.get("kind", "free")),
            owner=_opt_str(e.get("owner")),
            in_trait_impl=bool(e.get("in_trait_impl", False)),
            visibility=str(e.get("visibility", "private")),
            start_line=int(e.get("start_line", 1)),
            end_line=int(e.get("end_line", 1)),
            is_unsafe=bool(e.get("is_unsafe", False)),
            is_async=bool(e.get("is_async", False)),
            is_const=bool(e.get("is_const", False)),
            is_extern=bool(e.get("is_extern", False)),
            abi=_opt_str(e.get("abi")),
            has_body=bool(e.get("has_body", False)),
            is_empty_body=bool(e.get("is_empty_body", False)),
            has_todo_or_unimplemented=bool(e.get("has_todo_or_unimplemented", False)),
            is_stub_body=bool(e.get("is_stub_body", False)),
            has_hrtb=bool(e.get("has_hrtb", False)),
            generics=_str_tuple(e.get("generics")),
            is_test=bool(e.get("is_test", False)),
            is_proc_macro=bool(e.get("is_proc_macro", False)),
            is_deprecated=bool(e.get("is_deprecated", False)),
            has_target_feature=bool(e.get("has_target_feature", False)),
            has_deny_improper_ctypes=bool(e.get("has_deny_improper_ctypes", False)),
            in_cfg_test=bool(e.get("in_cfg_test", False)),
            in_fn_body=bool(e.get("in_fn_body", False)),
            param_types=_str_tuple(e.get("param_types")),
            return_type=_opt_str(e.get("return_type")),
            is_infallible_result_main=bool(e.get("is_infallible_result_main", False)),
        )
        for e in _iter_dict_list(raw, "functions")
    )


def _decode_struct_symbols(raw: Mapping[str, object]) -> Tuple[RustStructSymbol, ...]:
    structs: List[RustStructSymbol] = []
    for entry in _iter_dict_list(raw, "structs"):
        raw_fields = entry.get("fields", [])
        fields = tuple(
            RustStructField(
                name=_opt_str(f.get("name")),
                visibility=str(f.get("visibility", "private")),
                ty=str(f.get("ty", "")),
            )
            for f in (raw_fields if isinstance(raw_fields, list) else ())
            if isinstance(f, dict)
        )
        structs.append(
            RustStructSymbol(
                name=str(entry.get("name", "")),
                visibility=str(entry.get("visibility", "private")),
                start_line=int(entry.get("start_line", 1)),
                end_line=int(entry.get("end_line", 1)),
                kind=str(entry.get("kind", "unit")),
                fields=fields,
                derives=_str_tuple(entry.get("derives")),
                serde_attrs=_str_tuple(entry.get("serde_attrs")),
                reprs=_str_tuple(entry.get("reprs")),
                is_non_exhaustive=bool(entry.get("is_non_exhaustive", False)),
                is_deprecated=bool(entry.get("is_deprecated", False)),
                in_cfg_test=bool(entry.get("in_cfg_test", False)),
                in_fn_body=bool(entry.get("in_fn_body", False)),
            )
        )
    return tuple(structs)


def _decode_type_and_trait_symbols(
    raw: Mapping[str, object],
) -> Tuple[
    Tuple[RustEnumSymbol, ...],
    Tuple[RustTraitSymbol, ...],
    Tuple[RustImplSymbol, ...],
    Tuple[RustTypeAliasSymbol, ...],
]:
    enums = tuple(
        RustEnumSymbol(
            name=str(e.get("name", "")),
            visibility=str(e.get("visibility", "private")),
            start_line=int(e.get("start_line", 1)),
            end_line=int(e.get("end_line", 1)),
            variants=_str_tuple(e.get("variants")),
            is_non_exhaustive=bool(e.get("is_non_exhaustive", False)),
            is_deprecated=bool(e.get("is_deprecated", False)),
            in_cfg_test=bool(e.get("in_cfg_test", False)),
            in_fn_body=bool(e.get("in_fn_body", False)),
        )
        for e in _iter_dict_list(raw, "enums")
    )
    traits = tuple(
        RustTraitSymbol(
            name=str(e.get("name", "")),
            visibility=str(e.get("visibility", "private")),
            start_line=int(e.get("start_line", 1)),
            end_line=int(e.get("end_line", 1)),
            is_unsafe=bool(e.get("is_unsafe", False)),
            is_deprecated=bool(e.get("is_deprecated", False)),
            in_cfg_test=bool(e.get("in_cfg_test", False)),
            in_fn_body=bool(e.get("in_fn_body", False)),
        )
        for e in _iter_dict_list(raw, "traits")
    )
    impls = tuple(
        RustImplSymbol(
            self_ty=str(e.get("self_ty", "")),
            trait_name=_opt_str(e.get("trait_name")),
            is_unsafe=bool(e.get("is_unsafe", False)),
            start_line=int(e.get("start_line", 1)),
            end_line=int(e.get("end_line", 1)),
            in_cfg_test=bool(e.get("in_cfg_test", False)),
            in_fn_body=bool(e.get("in_fn_body", False)),
        )
        for e in _iter_dict_list(raw, "impls")
    )
    type_aliases = tuple(
        RustTypeAliasSymbol(
            name=str(e.get("name", "")),
            visibility=str(e.get("visibility", "private")),
            start_line=int(e.get("start_line", 1)),
            end_line=int(e.get("end_line", 1)),
            is_deprecated=bool(e.get("is_deprecated", False)),
            in_cfg_test=bool(e.get("in_cfg_test", False)),
            in_fn_body=bool(e.get("in_fn_body", False)),
            in_trait_or_trait_impl=bool(e.get("in_trait_or_trait_impl", False)),
        )
        for e in _iter_dict_list(raw, "type_aliases")
    )
    return enums, traits, impls, type_aliases


def _decode_item_symbols(
    raw: Mapping[str, object],
) -> Tuple[
    Tuple[RustConstSymbol, ...],
    Tuple[RustModSymbol, ...],
    Tuple[RustUseSymbol, ...],
    Tuple[RustMacroSymbol, ...],
]:
    consts = tuple(
        RustConstSymbol(
            name=str(e.get("name", "")),
            kind=str(e.get("kind", "const")),
            visibility=str(e.get("visibility", "private")),
            ty=str(e.get("ty", "")),
            expr=str(e.get("expr", "")),
            start_line=int(e.get("start_line", 1)),
            end_line=int(e.get("end_line", 1)),
            is_deprecated=bool(e.get("is_deprecated", False)),
            has_global_allocator=bool(e.get("has_global_allocator", False)),
            in_cfg_test=bool(e.get("in_cfg_test", False)),
            in_fn_body=bool(e.get("in_fn_body", False)),
            in_trait_or_trait_impl=bool(e.get("in_trait_or_trait_impl", False)),
        )
        for e in _iter_dict_list(raw, "consts")
    )
    mods = tuple(
        RustModSymbol(
            name=str(e.get("name", "")),
            visibility=str(e.get("visibility", "private")),
            start_line=int(e.get("start_line", 1)),
            end_line=int(e.get("end_line", 1)),
            is_inline=bool(e.get("is_inline", False)),
            forbids_unsafe=bool(e.get("forbids_unsafe", False)),
            path_attr=_opt_str(e.get("path_attr")),
            has_cfg_not_test=bool(e.get("has_cfg_not_test", False)),
            is_deprecated=bool(e.get("is_deprecated", False)),
            in_cfg_test=bool(e.get("in_cfg_test", False)),
            in_fn_body=bool(e.get("in_fn_body", False)),
        )
        for e in _iter_dict_list(raw, "mods")
    )
    uses = tuple(
        RustUseSymbol(
            visibility=str(e.get("visibility", "private")),
            start_line=int(e.get("start_line", 1)),
            end_line=int(e.get("end_line", 1)),
            tree=str(e.get("tree", "")),
            imported_names=_str_tuple(e.get("imported_names")),
            in_cfg_test=bool(e.get("in_cfg_test", False)),
            in_fn_body=bool(e.get("in_fn_body", False)),
        )
        for e in _iter_dict_list(raw, "uses")
    )
    macros = tuple(
        RustMacroSymbol(
            name=str(e.get("name", "")),
            start_line=int(e.get("start_line", 1)),
            end_line=int(e.get("end_line", 1)),
            is_exported=bool(e.get("is_exported", False)),
            is_deprecated=bool(e.get("is_deprecated", False)),
            in_cfg_test=bool(e.get("in_cfg_test", False)),
            in_fn_body=bool(e.get("in_fn_body", False)),
        )
        for e in _iter_dict_list(raw, "macros")
    )
    return consts, mods, uses, macros


def _decode_symbol_index(raw: Mapping[str, object]) -> RustSymbolIndex:
    enums, traits, impls, type_aliases = _decode_type_and_trait_symbols(raw)
    consts, mods, uses, macros = _decode_item_symbols(raw)
    return RustSymbolIndex(
        parse_ok=bool(raw.get("parse_ok", False)),
        crate_attrs=_decode_crate_attrs(raw.get("crate_attrs")),
        functions=_decode_fn_symbols(raw), structs=_decode_struct_symbols(raw),
        enums=enums, traits=traits, impls=impls, type_aliases=type_aliases,
        consts=consts, mods=mods, uses=uses, macros=macros,
    )
