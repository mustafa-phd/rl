"""Unit tests for Wave 38B Mini-CMS blocking & read-projection anti-regression guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks.capstone_parity import (  # noqa: E402
    verify_borrowed_semaphore_spawn_blocking_guard,
    verify_minicms_projection_and_credential_guards,
)

REPO_ROOT = _SCRIPTS_DIR.parent


class Wave38BMiniCmsGuardsTests(unittest.TestCase):
    def test_real_repo_passes_both_wave38b_guards(self) -> None:
        errors: list[str] = []
        verify_borrowed_semaphore_spawn_blocking_guard(REPO_ROOT, errors)
        verify_minicms_projection_and_credential_guards(REPO_ROOT, errors)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_flags_borrowed_semaphore_acquire_with_spawn_blocking_in_same_fn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_rs = root / "capstones" / "demo" / "src" / "routes.rs"
            bad_rs.parent.mkdir(parents=True, exist_ok=True)
            bad_rs.write_text(
                "async fn bad_offload(sem: &Semaphore) {\n"
                "    let _permit = sem.acquire().await.unwrap();\n"
                "    tokio::task::spawn_blocking(move || 42).await.unwrap();\n"
                "}\n",
                encoding="utf-8",
            )
            good_rs = root / "examples" / "demo" / "src" / "good.rs"
            good_rs.parent.mkdir(parents=True, exist_ok=True)
            good_rs.write_text(
                "async fn good_offload(sem: Arc<Semaphore>) {\n"
                "    let permit = sem.acquire_owned().await.unwrap();\n"
                "    tokio::task::spawn_blocking(move || { let _p = permit; 42 }).await.unwrap();\n"
                "}\n"
                "async fn separate_acquire(sem: &Semaphore) {\n"
                "    let _permit = sem.acquire().await.unwrap();\n"
                "}\n"
                "async fn separate_blocking() {\n"
                "    tokio::task::spawn_blocking(move || 1).await.unwrap();\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_borrowed_semaphore_spawn_blocking_guard(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("bad_offload", errors[0])
            self.assertIn("borrowed-permit-spawn-blocking lint", errors[0])

    def test_flags_non_login_password_hash_sql_and_wide_public_html_reads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ref_src = root / "capstones" / "mini-cms-reference" / "src"
            (ref_src / "db").mkdir(parents=True, exist_ok=True)
            (ref_src / "routes").mkdir(parents=True, exist_ok=True)
            (ref_src / "db" / "users_media.rs").write_text(
                "impl CmsStore {\n"
                "    pub async fn insert_user(&self) {\n"
                '        let _q = "INSERT INTO users (id, password_hash) VALUES (?1, ?2)";\n'
                "    }\n"
                "    pub async fn find_user_for_login(&self) {\n"
                '        let _q = "SELECT id, password_hash FROM users WHERE username = ?1";\n'
                "    }\n"
                "    pub async fn find_user_identity_by_id(&self) {\n"
                '        let _q = "SELECT id, username, password_hash FROM users WHERE id = ?1";\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ref_src / "routes" / "public.rs").write_text(
                "async fn list_public_posts_html(state: CmsAppState) {\n"
                "    let _ = state.store().list_published_contents(50).await;\n"
                "}\n"
                "async fn get_public_post_html(state: CmsAppState) {\n"
                "    let _ = state.store().lookup_public_by_slug(\"a\").await;\n"
                "    let _ = state.store().find_user_by_id(\"u1\").await;\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_minicms_projection_and_credential_guards(root, errors)
            self.assertTrue(
                any(
                    "find_user_identity_by_id" in e and "minicms-password-hash-projection lint" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "list_public_posts_html" in e and "list_published_contents" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any("get_public_post_html" in e and "find_user_by_id" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("get_public_post_html" in e and "lookup_public_by_slug" in e for e in errors),
                errors,
            )
            self.assertFalse(any("find_user_for_login" in e and "function `find_user_for_login`" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
