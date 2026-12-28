"""Parallel batch sharding for large `ex-guard-audit` IPC requests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import pathlib
import subprocess
from typing import Dict, List, Mapping, Sequence


def _run_batch_stdin_shard(
    bin_path: pathlib.Path,
    shard: List[Mapping[str, object]],
) -> Dict[str, Dict[str, object]]:
    payload_str = json.dumps(
        {"requests": shard},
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
    out: Dict[str, Dict[str, object]] = {}
    for item in parsed.get("results", []):
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            out[item["id"]] = item
    return out


def _request_weight(req: Mapping[str, object]) -> int:
    """Estimate audit CPU weight from source byte length and requested check count."""
    src = req.get("source")
    src_len = len(src) if isinstance(src, str) else 256
    checks = req.get("checks")
    check_count = len(checks) if isinstance(checks, (list, tuple)) else 1
    return max(1, src_len) * max(1, check_count)


def _shard_requests_by_crate(
    requests: Sequence[Mapping[str, object]],
    workers: int,
) -> List[List[Mapping[str, object]]]:
    groups: Dict[object, List[Mapping[str, object]]] = {}
    group_weights: Dict[object, int] = {}
    for req in requests:
        cid = req.get("crate_id")
        key = cid if cid is not None else id(req)
        groups.setdefault(key, []).append(req)
        group_weights[key] = group_weights.get(key, 0) + _request_weight(req)
    shards: List[List[Mapping[str, object]]] = [[] for _ in range(workers)]
    loads = [0] * workers
    for key in sorted(groups, key=lambda k: (group_weights[k], len(groups[k])), reverse=True):
        idx = min(range(workers), key=loads.__getitem__)
        shards[idx].extend(groups[key])
        loads[idx] += group_weights[key]
    return [s for s in shards if s]


def run_parallel_batch_shards(
    bin_path: pathlib.Path,
    requests: Sequence[Mapping[str, object]],
    workers: int,
) -> Dict[str, Dict[str, object]]:
    """Run `requests` across up to `workers` parallel `ex-guard-audit --batch-stdin` processes."""
    shards = _shard_requests_by_crate(requests, workers)
    if len(shards) <= 1:
        return _run_batch_stdin_shard(bin_path, shards[0]) if shards else {}
    merged: Dict[str, Dict[str, object]] = {}
    with ThreadPoolExecutor(max_workers=len(shards)) as pool:
        futures = [pool.submit(_run_batch_stdin_shard, bin_path, s) for s in shards]
        for fut in futures:
            merged.update(fut.result())
    return merged
