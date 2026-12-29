"""Unit tests for `verifier.cargo_checks.capstone_parity.verify_mini_cms_starter_parity`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks.capstone_parity import verify_mini_cms_starter_parity  # noqa: E402

REPO_ROOT = _SCRIPTS_DIR.parent


def _seed_mini_cms_pair(root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    starter = root / "capstones" / "mini-cms"
    ref = root / "capstones" / "mini-cms-reference"
    shared_tests = root / "capstones" / "mini-cms-tests"
    shared_tests.mkdir(parents=True, exist_ok=True)
    (shared_tests / "stage5_routes.rs").write_text(
        "#[test]\nfn routes_ok() { assert_eq!(1, 1); }\n", encoding="utf-8"
    )
    for pkg_name, base in (("mini-cms", starter), ("mini-cms-reference", ref)):
        (base / "src" / "routes").mkdir(parents=True, exist_ok=True)
        (base / "Cargo.toml").write_text(
            f'[package]\nname = "{pkg_name}"\nversion = "0.1.0"\nedition = "2024"\n\n'
            '[[test]]\nname = "stage5_routes"\npath = "../mini-cms-tests/stage5_routes.rs"\n',
            encoding="utf-8",
        )
        (base / "src" / "routes" / "mod.rs").write_text(
            "pub use self::admin::parse_if_match_version;\n"
            "pub use self::auth::{UNKNOWN_LOGIN_ACTOR_ID, dummy_login_verification_count};\n",
            encoding="utf-8",
        )
    return starter, ref, shared_tests


class MiniCmsStarterParityTests(unittest.TestCase):
    def test_real_repo_mini_cms_starter_parity_passes(self) -> None:
        errors: list[str] = []
        verify_mini_cms_starter_parity(REPO_ROOT, errors)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_rejects_legacy_tests_dir_and_mismatched_manifest_test_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            starter, ref, shared_tests = _seed_mini_cms_pair(root)
            (starter / "tests").mkdir(parents=True, exist_ok=True)
            (shared_tests / "stage6_ops.rs").write_text("#[test]\nfn ops() {}\n", encoding="utf-8")
            (ref / "Cargo.toml").write_text(
                '[package]\nname = "mini-cms-reference"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[[test]]\nname = "stage5_routes"\npath = "../mini-cms-tests/stage5_routes.rs"\n\n'
                '[[test]]\nname = "stage6_ops"\npath = "../mini-cms-tests/stage6_ops.rs"\n',
                encoding="utf-8",
            )
            (starter / "Cargo.toml").write_text(
                '[package]\nname = "mini-cms"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[[test]]\nname = "stage5_routes"\npath = "tests/stage5_routes.rs"\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_mini_cms_starter_parity(root, errors)
            self.assertTrue(
                any("legacy duplicated `tests/` directory" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("stage6_ops" in e and "missing `[[test]]` target" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("stage5_routes" in e and "../mini-cms-tests/" in e for e in errors),
                errors,
            )

    def test_rejects_missing_route_reexport_including_unknown_login_actor_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            starter, _ref, _shared = _seed_mini_cms_pair(root)
            (starter / "src" / "routes" / "mod.rs").write_text(
                "pub use self::admin::parse_if_match_version;\n"
                "pub use self::auth::dummy_login_verification_count;\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_mini_cms_starter_parity(root, errors)
            self.assertTrue(
                any("UNKNOWN_LOGIN_ACTOR_ID" in e and "mini-cms-starter-parity lint" in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
