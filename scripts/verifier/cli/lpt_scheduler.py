"""Seeded and self-calibrating LPT (Longest Processing Time) task weight scheduler."""

from __future__ import annotations

import json
import os
import pathlib
import tempfile
from typing import Dict, List, Mapping, Optional, Sequence

__all__ = [
    "DEFAULT_REPO_TASK_LPT_WEIGHT",
    "LPT_CACHE_PATH_ENV",
    "SEEDED_REPO_TASK_LPT_WEIGHTS",
    "get_lpt_cache_path",
    "load_calibrated_lpt_weights",
    "resolve_repo_task_weights",
    "update_calibrated_lpt_weights",
]

DEFAULT_REPO_TASK_LPT_WEIGHT = 50
LPT_CACHE_PATH_ENV = "RL_VERIFIER_LPT_CACHE_PATH"
_EWMA_ALPHA = 0.5
_MIN_CALIBRATED_WEIGHT_MS = 10
_MAX_CALIBRATED_WEIGHT_MS = 60_000

SEEDED_REPO_TASK_LPT_WEIGHTS: Dict[str, int] = {
    "verify_cross_crate_clone_windows": 2400,
    "verify_no_near_duplicate_positive_blocks": 1320,
    "repo_md:curriculum_snippet_harness_coverage": 1130,
    "verify_lesson_prose_symbol_drift": 1070,
    "verify_ttl_store_consumer_hygiene": 810,
    "verify_exercise_guard_anti_regression": 790,
    "verify_guard_stack_hygiene": 600,
    "verify_exercise_test_counts": 540,
    "repo_md:prose_acronym_coverage": 520,
    "verify_exercise_typestate_compile_fail_coverage": 420,
    "verify_verifier_meta_lint": 390,
    "verify_stack_buf_and_zeroization_guardrails": 390,
    "verify_compile_fail_doctest_pins": 360,
    "verify_workspace_manifest_hygiene": 290,
    "_run_cached_offline_lockfile_drift": 260,
    "verify_drill_harness_guard_coverage": 250,
    "verify_lesson_walkthrough_consistency": 240,
    "verify_no_exercise_test_fallback_engines": 240,
    "verify_embedded_drill_solutions_and_l05_anti_spoilers": 220,
    "repo_md:glossary_acronym_completeness": 210,
    "verify_no_option_unwrap_or_default_in_typestate_builders": 200,
    "verify_lesson_exercise_coverage": 180,
    "verify_untested_public_todo_starter_apis": 170,
    "verify_exercise_structural_and_level3_parity": 150,
}


def get_lpt_cache_path() -> pathlib.Path:
    """Return the local (out-of-tree) path for the self-calibrating LPT weight cache."""
    override = os.environ.get(LPT_CACHE_PATH_ENV, "").strip()
    if override:
        return pathlib.Path(override)
    return pathlib.Path(tempfile.gettempdir()) / "rl_verifier_lpt_weights.json"


def load_calibrated_lpt_weights(cache_path: Optional[pathlib.Path] = None) -> Dict[str, int]:
    """Load persisted EWMA task weights (ms) from disk, failing open to an empty dict."""
    path = cache_path or get_lpt_cache_path()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError, TypeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    weights_obj = raw.get("weights", raw)
    if not isinstance(weights_obj, dict):
        return {}
    parsed: Dict[str, int] = {}
    for name, val in weights_obj.items():
        if isinstance(name, str) and isinstance(val, (int, float)) and not isinstance(val, bool):
            clamped = max(_MIN_CALIBRATED_WEIGHT_MS, min(_MAX_CALIBRATED_WEIGHT_MS, int(round(val))))
            parsed[name] = clamped
    return parsed


def resolve_repo_task_weights(
    task_names: Sequence[str],
    *,
    cache_path: Optional[pathlib.Path] = None,
) -> List[int]:
    """Resolve LPT weights for `task_names`, preferring calibrated durations over seeded weights."""
    calibrated = load_calibrated_lpt_weights(cache_path)
    return [
        calibrated.get(name, SEEDED_REPO_TASK_LPT_WEIGHTS.get(name, DEFAULT_REPO_TASK_LPT_WEIGHT))
        for name in task_names
    ]


def update_calibrated_lpt_weights(
    observed_ms: Mapping[str, float],
    *,
    cache_path: Optional[pathlib.Path] = None,
) -> Dict[str, int]:
    """Merge observed task durations (ms) into the local EWMA cache atomically."""
    if not observed_ms:
        return load_calibrated_lpt_weights(cache_path)
    path = cache_path or get_lpt_cache_path()
    merged = load_calibrated_lpt_weights(path)
    for name, dur_ms in observed_ms.items():
        if not isinstance(name, str) or not isinstance(dur_ms, (int, float)) or dur_ms < 0:
            continue
        clamped_obs = max(_MIN_CALIBRATED_WEIGHT_MS, min(_MAX_CALIBRATED_WEIGHT_MS, int(round(dur_ms))))
        prev = merged.get(name, SEEDED_REPO_TASK_LPT_WEIGHTS.get(name))
        if prev is None:
            merged[name] = clamped_obs
        else:
            blended = int(round((1.0 - _EWMA_ALPHA) * prev + _EWMA_ALPHA * clamped_obs))
            merged[name] = max(_MIN_CALIBRATED_WEIGHT_MS, min(_MAX_CALIBRATED_WEIGHT_MS, blended))
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "weights": merged}, fh, sort_keys=True, separators=(",", ":"))
        os.replace(tmp_path, path)
    except OSError:
        pass
    return merged
