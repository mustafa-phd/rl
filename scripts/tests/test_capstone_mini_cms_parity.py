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


def _seed_mini_cms_pair(root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    starter = root / "capstones" / "mini-cms"
    ref = root / "capstones" / "mini-cms-reference"
    for base in (starter, ref):
        (base / "tests").mkdir(parents=True, exist_ok=True)
        (base / "src" / "routes").mkdir(parents=True, exist_ok=True)
        (base / "tests" / "stage5_routes.rs").write_text(
            "#[test]\nfn routes_ok() { assert_eq!(1, 1); }\n", encoding="utf-8"
        )
        (base / "src" / "routes" / "mod.rs").write_text(
            "pub use self::admin::parse_if_match_version;\n"
            "pub use self::auth::{UNKNOWN_LOGIN_ACTOR_ID, dummy_login_verification_count};\n",
            encoding="utf-8",
        )
    return starter, ref


class MiniCmsStarterParityTests(unittest.TestCase):
    def test_real_repo_mini_cms_starter_parity_passes(self) -> None:
        errors: list[str] = []
        verify_mini_cms_starter_parity(REPO_ROOT, errors)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_rejects_missing_or_drifted_starter_test_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            starter, ref = _seed_mini_cms_pair(root)
            (ref / "tests" / "stage6_ops.rs").write_text("#[test]\nfn ops() {}\n", encoding="utf-8")
            (starter / "tests" / "stage5_routes.rs").write_text(
                "#[test]\nfn routes_ok() { assert_eq!(2, 2); }\n", encoding="utf-8"
            )
            errors: list[str] = []
            verify_mini_cms_starter_parity(root, errors)
            self.assertTrue(
                any("stage6_ops.rs" in e and "missing integration test file" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("stage5_routes.rs" in e and "drifted" in e for e in errors),
                errors,
            )

    def test_rejects_missing_route_reexport_including_unknown_login_actor_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            starter, _ref = _seed_mini_cms_pair(root)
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
