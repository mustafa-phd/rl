"""Tests for level-scoped Cargo feature gating in `tools/rl-snippet-externs`."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
_REPO_ROOT = _SCRIPTS_DIR.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks import (
    classify_external_rust,
    external_rust_blocks,
    rust_block,
)
from verifier.cargo_checks.externs_features import (
    RL_SNIPPET_EXTERNS_LEVEL_FEATURES,
    resolve_harness_features_for_levels,
)
from verifier.core import CodeBlock, Stats, extract_fenced_blocks, parse_workspace_members
from verifier.rust_audit import lex_rust2024_via_audit


def _fake_artifact_stdout(crate_name: str, artifact_path: pathlib.Path) -> str:
    msg = {
        "reason": "compiler-artifact",
        "package_id": f"{crate_name} 0.1.0 (registry+https://github.com/rust-lang/crates.io-index)",
        "target": {"name": crate_name, "kind": ["lib"]},
        "filenames": [str(artifact_path)],
        "profile": {"debuginfo": 0},
        "features": [],
    }
    return json.dumps(msg) + "\n"


class SnippetExternsFeaturesTests(unittest.TestCase):
    def setUp(self) -> None:
        classify_external_rust._WORKSPACE_EXTERNS_CACHE.clear()
        rust_block._EXAMPLES_EXTERNS_CACHE.clear()

    def tearDown(self) -> None:
        classify_external_rust._WORKSPACE_EXTERNS_CACHE.clear()
        rust_block._EXAMPLES_EXTERNS_CACHE.clear()

    def test_resolve_harness_features_for_levels_mapping_and_fallback(self) -> None:
        self.assertIsNone(resolve_harness_features_for_levels(None))
        self.assertIsNone(resolve_harness_features_for_levels(set()))
        self.assertEqual(resolve_harness_features_for_levels({"level-09"}), ("level-09",))
        self.assertEqual(resolve_harness_features_for_levels({"9", "05"}), ("level-05", "level-09"))
        # Zero-externs scoped levels return () so Cargo uses --no-default-features without --features
        self.assertEqual(resolve_harness_features_for_levels({"level-01"}), ())
        self.assertEqual(resolve_harness_features_for_levels({"level-02"}), ())
        self.assertEqual(resolve_harness_features_for_levels({"level-01", "level-12"}), ("level-12",))
        self.assertEqual(resolve_harness_features_for_levels({"level-12"}), ("level-12",))
        self.assertEqual(resolve_harness_features_for_levels({"level-20"}), ("level-20",))
        # Mixed mapped + unmapped selects only the mapped features
        self.assertEqual(
            resolve_harness_features_for_levels({"level-01", "level-09"}),
            ("level-09",),
        )

    def test_resolve_examples_workspace_externs_passes_features_and_isolates_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "examples"
            ex_dir.mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text("[workspace]\nmembers = []\n", encoding="utf-8")
            (ex_dir / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")

            harness_dir = root / "tools" / "rl-snippet-externs"
            harness_dir.mkdir(parents=True)
            (harness_dir / "Cargo.toml").write_text(
                '[package]\nname = "rl-snippet-externs"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (harness_dir / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")

            art_dir = root / "artifacts"
            art_dir.mkdir()
            jwt_rmeta = art_dir / "libjsonwebtoken.rmeta"
            jwt_rmeta.write_bytes(b"")
            cs_rmeta = art_dir / "libcompact_str.rmeta"
            cs_rmeta.write_bytes(b"")

            seen_cmds: list[list[str]] = []

            def fake_run(cmd, **kwargs):
                seen_cmds.append(list(cmd))
                if "--features" in cmd:
                    feat_val = cmd[cmd.index("--features") + 1]
                    if feat_val == "level-09":
                        out = _fake_artifact_stdout("jsonwebtoken", jwt_rmeta)
                    else:
                        out = _fake_artifact_stdout("compact_str", cs_rmeta)
                elif "--no-default-features" in cmd:
                    out = ""
                else:
                    out = _fake_artifact_stdout("jsonwebtoken", jwt_rmeta) + _fake_artifact_stdout(
                        "compact_str", cs_rmeta
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

            with mock.patch("verifier.cargo_checks.subprocess.run", side_effect=fake_run):
                map_l09, _ = classify_external_rust.resolve_examples_workspace_externs(
                    root, packages=[], harness_features=("level-09",)
                )
                # Second call with same feature hits cache
                map_l09_cached, _ = classify_external_rust.resolve_examples_workspace_externs(
                    root, packages=[], harness_features=("level-09",)
                )
                # Different feature must miss cache and invoke cargo separately
                map_l08, _ = classify_external_rust.resolve_examples_workspace_externs(
                    root, packages=[], harness_features=("level-08",)
                )
                # Empty tuple () must miss cache and pass --no-default-features without --features
                map_empty, _ = classify_external_rust.resolve_examples_workspace_externs(
                    root, packages=[], harness_features=()
                )
                # Second call with empty tuple () hits cache
                map_empty_cached, _ = classify_external_rust.resolve_examples_workspace_externs(
                    root, packages=[], harness_features=()
                )
                # Default (None) must also miss cache (isolated from ()) and omit --no-default-features
                map_default, _ = classify_external_rust.resolve_examples_workspace_externs(
                    root, packages=[], harness_features=None
                )

            self.assertEqual(map_l09, map_l09_cached)
            self.assertIn("jsonwebtoken", map_l09)
            self.assertNotIn("compact_str", map_l09)
            self.assertIn("compact_str", map_l08)
            self.assertNotIn("jsonwebtoken", map_l08)
            self.assertEqual(map_empty, {})
            self.assertEqual(map_empty, map_empty_cached)
            self.assertIn("jsonwebtoken", map_default)
            self.assertIn("compact_str", map_default)

            self.assertEqual(len(seen_cmds), 4)
            self.assertIn("--no-default-features", seen_cmds[0])
            self.assertIn("--features", seen_cmds[0])
            self.assertEqual(seen_cmds[0][seen_cmds[0].index("--features") + 1], "level-09")
            self.assertEqual(seen_cmds[1][seen_cmds[1].index("--features") + 1], "level-08")
            self.assertIn("--no-default-features", seen_cmds[2])
            self.assertNotIn("--features", seen_cmds[2])
            self.assertNotIn("--no-default-features", seen_cmds[3])
            self.assertNotIn("--features", seen_cmds[3])

    def test_verify_external_rust_blocks_threads_only_levels_to_resolver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir()
            (root / "examples" / "Cargo.toml").write_text(
                "[workspace]\nmembers = []\n", encoding="utf-8"
            )
            lesson = root / "level-09-crypto-pqc" / "01.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text("", encoding="utf-8")

            block = CodeBlock(
                file_path=lesson,
                line_no=10,
                fence_len=3,
                info="rust",
                body="// [خارجي: jsonwebtoken]\nuse jsonwebtoken::Header;\npub fn h() -> Header { Header::default() }\n",
            )
            captured_kwargs: list[dict] = []

            def fake_resolver(repo_root, **kwargs):
                captured_kwargs.append(kwargs)
                return {}, ()

            errors: list[str] = []
            with (
                mock.patch(
                    "verifier.cargo_checks.resolve_examples_workspace_externs",
                    side_effect=fake_resolver,
                ),
                mock.patch(
                    "verifier.cargo_checks.external_rust_blocks._compile_one_external_block",
                    return_value=(1, None, None),
                ),
            ):
                external_rust_blocks.verify_external_rust_blocks(
                    [block],
                    root,
                    root / "tmp",
                    Stats(),
                    errors,
                    only_levels={"level-09"},
                )

            self.assertEqual(errors, [])
            self.assertEqual(len(captured_kwargs), 1)
            self.assertEqual(captured_kwargs[0].get("harness_features"), ("level-09",))

    @staticmethod
    def _find_missing_harness_level_crates(
        repo_root: pathlib.Path,
        *,
        features_override: dict[str, list[str]] | None = None,
    ) -> list[str]:
        harness_dir = repo_root / "tools" / "rl-snippet-externs"
        harness_toml = tomllib.loads((harness_dir / "Cargo.toml").read_text(encoding="utf-8"))
        harness_lock = tomllib.loads((harness_dir / "Cargo.lock").read_text(encoding="utf-8"))
        features: dict[str, list[str]] = (
            features_override if features_override is not None else harness_toml.get("features", {})
        )

        harness_deps: dict[str, object] = dict(harness_toml.get("dependencies", {}))
        for target_cfg in harness_toml.get("target", {}).values():
            if isinstance(target_cfg, dict) and isinstance(target_cfg.get("dependencies"), dict):
                harness_deps.update(target_cfg["dependencies"])
        all_harness_crates = {name.replace("-", "_") for name in harness_deps}

        # Build transitive dependency graph from Cargo.lock (package name -> dep names).
        lock_deps: dict[str, set[str]] = {}
        for pkg in harness_lock.get("package", []):
            pkg_name = pkg.get("name")
            if not isinstance(pkg_name, str):
                continue
            deps = lock_deps.setdefault(pkg_name, set())
            for dep in pkg.get("dependencies", []):
                if isinstance(dep, str):
                    deps.add(dep.split()[0])

        def _reachable_crates(level_feat: str) -> set[str]:
            direct_deps = [
                entry.removeprefix("dep:")
                for entry in features.get(level_feat, [])
                if isinstance(entry, str) and entry.startswith("dep:")
            ]
            seen_pkgs: set[str] = set()
            stack = list(direct_deps)
            while stack:
                cur = stack.pop()
                if cur in seen_pkgs:
                    continue
                seen_pkgs.add(cur)
                for nxt in lock_deps.get(cur, ()):
                    if nxt not in seen_pkgs:
                        stack.append(nxt)
            return {pkg.replace("-", "_") for pkg in seen_pkgs}

        # Collect crates declared only in examples/ workspace (excluding tools/rl-snippet-externs).
        examples_root = repo_root / "examples" / "Cargo.toml"
        examples_only_crates: set[str] = set()
        ex_manifests = [examples_root] + [
            repo_root / "examples" / member / "Cargo.toml"
            for member in parse_workspace_members(examples_root)
        ]
        for mp in ex_manifests:
            if not mp.is_file():
                continue
            data = tomllib.loads(mp.read_text(encoding="utf-8"))
            pkg = data.get("package")
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                examples_only_crates.add(pkg["name"].replace("-", "_"))
            for table in (
                data.get("workspace", {}).get("dependencies", {}),
                data.get("dependencies", {}),
                data.get("dev-dependencies", {}),
                data.get("build-dependencies", {}),
            ):
                if isinstance(table, dict):
                    for dep_name in table:
                        examples_only_crates.add(dep_name.replace("-", "_"))

        available = (
            set(rust_block.LEVEL10_HOST_EXTERNAL_CRATES)
            | set(rust_block.OPTIONAL_NON_WORKSPACE_CRATES)
            | examples_only_crates
            | all_harness_crates
        )

        tracing_spec = harness_deps.get("tracing")
        tracing_has_attributes = (
            isinstance(tracing_spec, dict)
            and "attributes" in (tracing_spec.get("features") or ())
        )
        instrument_re = re.compile(r"\btracing::instrument\b|#\[\s*(?:tracing::)?instrument\b")

        violations: list[str] = []
        for lv_dir in sorted(repo_root.glob("level-*")):
            if not lv_dir.is_dir():
                continue
            parts = lv_dir.name.split("-")
            if len(parts) < 2:
                continue
            lv_key = f"{parts[0]}-{parts[1]}"
            if lv_key not in RL_SNIPPET_EXTERNS_LEVEL_FEATURES:
                continue
            direct_level_deps = {
                entry.removeprefix("dep:")
                for entry in features.get(lv_key, [])
                if isinstance(entry, str) and entry.startswith("dep:")
            }
            reachable = _reachable_crates(lv_key)
            for md_file in sorted(lv_dir.glob("*.md")):
                for block in extract_fenced_blocks(md_file, md_file.read_text(encoding="utf-8")):
                    if not block.info_tokens or block.info_tokens[0].lower() not in ("rust", "rs"):
                        continue
                    if not any(crate in block.body for crate in all_harness_crates):
                        continue
                    ctype = classify_external_rust.classify_external_rust_block(
                        block, available_externs=available
                    )
                    if ctype is None:
                        continue
                    masked = lex_rust2024_via_audit(block.body).masked_code
                    roots = rust_block._extract_crate_root_refs(block.body, masked)
                    ext_roots = {
                        r for r in roots if r in examples_only_crates or r in all_harness_crates
                    }
                    harness_only = {
                        r for r in ext_roots if r in all_harness_crates and r not in examples_only_crates
                    }
                    if not harness_only:
                        continue
                    direct_level_crates = {dep.replace("-", "_") for dep in direct_level_deps}
                    missing = sorted(
                        r
                        for r in ext_roots
                        if (r in all_harness_crates and r not in direct_level_crates)
                        or (r not in all_harness_crates and r not in reachable)
                    )
                    if missing:
                        rel = md_file.relative_to(repo_root).as_posix()
                        violations.append(
                            f"{lv_key} ({rel}:{block.line_no}): missing co-imported crate(s) {missing}"
                        )
                    if instrument_re.search(masked) and (
                        "tracing" not in direct_level_deps or not tracing_has_attributes
                    ):
                        rel = md_file.relative_to(repo_root).as_posix()
                        violations.append(
                            f"{lv_key} ({rel}:{block.line_no}): uses tracing::instrument without "
                            "dep:tracing + attributes feature"
                        )
        return violations

    def test_every_level_feature_covers_all_mixed_crate_snippets(self) -> None:
        harness_toml = tomllib.loads(
            (_REPO_ROOT / "tools" / "rl-snippet-externs" / "Cargo.toml").read_text(encoding="utf-8")
        )
        features = harness_toml["features"]
        deps = harness_toml["dependencies"]
        self.assertIn("dep:thiserror", features["level-03"])
        self.assertIn("dep:bytes", features["level-08"])
        self.assertIn("dep:tracing", features["level-11"])
        self.assertIn("dep:tracing-subscriber", features["level-11"])
        self.assertIn("attributes", deps["tracing"].get("features", []))

        violations = self._find_missing_harness_level_crates(_REPO_ROOT)
        self.assertEqual(violations, [], f"Missing per-level harness crates: {violations}")

    def test_mixed_crate_snippet_feature_check_detects_missing_crates(self) -> None:
        harness_toml = tomllib.loads(
            (_REPO_ROOT / "tools" / "rl-snippet-externs" / "Cargo.toml").read_text(encoding="utf-8")
        )
        base_features = {k: list(v) for k, v in harness_toml["features"].items()}

        for level_key, dep_to_remove in (
            ("level-03", "dep:thiserror"),
            ("level-08", "dep:bytes"),
            ("level-11", "dep:tracing"),
            ("level-11", "dep:tracing-subscriber"),
        ):
            mutated = {k: list(v) for k, v in base_features.items()}
            mutated[level_key] = [f for f in mutated[level_key] if f != dep_to_remove]
            violations = self._find_missing_harness_level_crates(
                _REPO_ROOT, features_override=mutated
            )
            self.assertTrue(
                any(v.startswith(f"{level_key} ") for v in violations),
                f"Expected violation when removing {dep_to_remove} from {level_key}, got {violations}",
            )


if __name__ == "__main__":
    unittest.main()
