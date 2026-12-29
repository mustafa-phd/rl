"""Tests for level-scoped Cargo feature gating in `tools/rl-snippet-externs`."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks import (
    classify_external_rust,
    external_rust_blocks,
    rust_block,
)
from verifier.cargo_checks.externs_features import resolve_harness_features_for_levels
from verifier.core import CodeBlock, Stats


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
        # Unmapped levels fall back to None (default `all-levels`)
        self.assertIsNone(resolve_harness_features_for_levels({"level-01", "level-12"}))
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
                # Default (None) must also miss cache and omit --no-default-features
                map_default, _ = classify_external_rust.resolve_examples_workspace_externs(
                    root, packages=[], harness_features=None
                )

            self.assertEqual(map_l09, map_l09_cached)
            self.assertIn("jsonwebtoken", map_l09)
            self.assertNotIn("compact_str", map_l09)
            self.assertIn("compact_str", map_l08)
            self.assertNotIn("jsonwebtoken", map_l08)
            self.assertIn("jsonwebtoken", map_default)
            self.assertIn("compact_str", map_default)

            self.assertEqual(len(seen_cmds), 3)
            self.assertIn("--no-default-features", seen_cmds[0])
            self.assertIn("--features", seen_cmds[0])
            self.assertEqual(seen_cmds[0][seen_cmds[0].index("--features") + 1], "level-09")
            self.assertEqual(seen_cmds[1][seen_cmds[1].index("--features") + 1], "level-08")
            self.assertNotIn("--no-default-features", seen_cmds[2])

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


if __name__ == "__main__":
    unittest.main()
