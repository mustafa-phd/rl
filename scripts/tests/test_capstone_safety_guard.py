"""Fast-tier unit tests for `verify_capstone_safety_guard`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cli.guard_registry import REPO_GUARD_BY_NAME
from verifier.security_checks import verify_capstone_safety_guard


class CapstoneSafetyGuardTests(unittest.TestCase):
    """Verify detection of unbounded SELECTs, silent `.max(1)` clamps, and unguarded asserts."""

    def _run_on_code(self, rel_path: str, code: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(code, encoding="utf-8")
            errors: list[str] = []
            verify_capstone_safety_guard(root, errors)
            return errors

    def test_guard_is_registered_in_repo_registry(self) -> None:
        self.assertIn("verify_capstone_safety_guard", REPO_GUARD_BY_NAME)
        self.assertEqual(REPO_GUARD_BY_NAME["verify_capstone_safety_guard"].requires_dir, "capstones")

    def test_compliant_bounded_query_fail_closed_ctor_and_gated_helper_pass(self) -> None:
        code = """
pub async fn list_revisions(conn: &Conn, content_id: &str, limit: i64) -> Result<Vec<Row>, Err> {
    let mut rows = conn.query(
        "SELECT id, title FROM content_revisions WHERE content_id = ?1 ORDER BY rowid ASC LIMIT ?2",
        (content_id, limit),
    ).await?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().await? {
        out.push(row);
    }
    Ok(out)
}

pub fn new_store(max_entries: usize) -> Result<Store, Err> {
    Store::try_new(max_entries)
}

pub fn infallible_pool(max_workers: usize) -> Pool {
    Pool::with_cap(max_workers.max(1))
}

#[cfg(any(test, feature = "test-support"))]
pub fn assert_helper(flag: bool) {
    assert!(flag, "test helper assertion");
}

pub fn debug_only_check(len: usize) {
    debug_assert_eq!(len, 32);
}

#[cfg(test)]
mod tests {
    #[test]
    fn unit_test_assert_is_allowed() {
        assert_eq!(1 + 1, 2);
    }
}
"""
        errors = self._run_on_code("capstones/mini-cms-reference/src/db/content_reads.rs", code)
        self.assertEqual(errors, [])

    def test_rejects_unbounded_multi_row_select_query(self) -> None:
        code = """
pub async fn list_revisions(conn: &Conn, content_id: &str) -> Result<Vec<Row>, Err> {
    let mut rows = conn.query(
        "SELECT id, title FROM content_revisions WHERE content_id = ?1 ORDER BY rowid ASC",
        (content_id,),
    ).await?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().await? {
        out.push(row);
    }
    Ok(out)
}
"""
        errors = self._run_on_code("capstones/mini-cms-reference/src/db/content_reads.rs", code)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("list_revisions", errors[0])
        self.assertIn("LIMIT", errors[0])

    def test_allows_internal_schema_migrations_select(self) -> None:
        code = """
pub async fn applied_migrations(conn: &Conn) -> Result<Vec<i64>, Err> {
    let mut rows = conn.query(
        "SELECT version FROM schema_migrations ORDER BY version ASC",
        (),
    ).await?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().await? {
        out.push(row);
    }
    Ok(out)
}
"""
        errors = self._run_on_code("capstones/mini-cms-reference/src/db/mod.rs", code)
        self.assertEqual(errors, [])

    def test_rejects_silent_max_one_clamp_in_fallible_function(self) -> None:
        code = """
pub fn new_cms_idempotency_store(max_entries: usize) -> Result<Store, CmsError> {
    let cap = max_entries.max(1);
    Store::try_new(cap)
}
"""
        errors = self._run_on_code("capstones/mini-cms-reference/src/security.rs", code)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("new_cms_idempotency_store", errors[0])
        self.assertIn(".max(1)", errors[0])

    def test_rejects_unguarded_assert_in_production_helper(self) -> None:
        code = """
pub async fn assert_ctrl_c_error_waits_for_terminate(ok: bool) {
    assert!(ok, "must wait for SIGTERM");
}
"""
        errors = self._run_on_code("capstones/mini-cms-core/src/server.rs", code)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("assert_ctrl_c_error_waits_for_terminate", errors[0])
        self.assertIn("assert!", errors[0])

    def test_ignores_files_outside_capstones_src(self) -> None:
        code = """
pub fn helper(ok: bool) {
    assert!(ok);
}
"""
        errors = self._run_on_code("capstones/mini-cms-tests/stage_01_db_migrations.rs", code)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
