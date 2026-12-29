"""Unit tests for Wave 38C affine LeasedJob, Capability::Projection, and Slug JSON-boundary guards."""

from __future__ import annotations

import pathlib
import sys
import unittest

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_SCRIPTS_DIR = _REPO_ROOT / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.auth_extractor_encapsulation import (  # noqa: E402
    verify_auth_extractor_encapsulation_guardrails,
)
from verifier.security_checks.typestate_compliance import (  # noqa: E402
    verify_rust_file_typestate_compliance,
)


class TestWave38cAffineTypestateGuards(unittest.TestCase):
    def test_leased_job_rejects_derive_clone(self) -> None:
        code = """
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct LeasedJob {
            id: u64,
            lease_token: u64,
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _REPO_ROOT / "examples/level-04-tokio/src/durable_queue/types.rs",
            code,
            _REPO_ROOT,
            errors,
            rel_posix="examples/level-04-tokio/src/durable_queue/types.rs",
        )
        self.assertTrue(
            any("LeasedJob" in e and "Clone" in e for e in errors),
            f"expected Clone violation on LeasedJob, got: {errors}",
        )

    def test_leased_job_rejects_manual_clone_impl(self) -> None:
        code = """
        #[derive(Debug)]
        pub struct LeasedJob {
            id: u64,
        }
        impl Clone for LeasedJob {
            fn clone(&self) -> Self { Self { id: self.id } }
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _REPO_ROOT / "examples/level-04-tokio/src/durable_queue/types.rs",
            code,
            _REPO_ROOT,
            errors,
            rel_posix="examples/level-04-tokio/src/durable_queue/types.rs",
        )
        self.assertTrue(
            any("LeasedJob" in e and "Clone" in e for e in errors),
            f"expected manual Clone impl violation on LeasedJob, got: {errors}",
        )

    def test_leased_job_rejects_pub_fields(self) -> None:
        code = """
        #[derive(Debug)]
        pub struct LeasedJob {
            pub id: u64,
            pub lease_token: u64,
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _REPO_ROOT / "examples/level-04-tokio/src/durable_queue/types.rs",
            code,
            _REPO_ROOT,
            errors,
            rel_posix="examples/level-04-tokio/src/durable_queue/types.rs",
        )
        self.assertTrue(
            any("LeasedJob" in e and "private" in e for e in errors),
            f"expected private-fields violation on LeasedJob, got: {errors}",
        )

    def test_leased_job_accepts_move_only_private_struct(self) -> None:
        code = """
        #[derive(Debug, PartialEq, Eq)]
        pub struct LeasedJob {
            id: u64,
            lease_token: u64,
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _REPO_ROOT / "examples/level-04-tokio/src/durable_queue/types.rs",
            code,
            _REPO_ROOT,
            errors,
            rel_posix="examples/level-04-tokio/src/durable_queue/types.rs",
        )
        self.assertEqual(errors, [])

    def test_can_edit_post_handler_rejects_role_viewer_fallback(self) -> None:
        code = """
        pub(super) async fn admin_update_content(
            actor: CsrfAuthorizedActor<CanEditPost>,
        ) -> Result<(), CmsError> {
            let require_author = match actor.actor().role() {
                Role::Admin | Role::Editor => None,
                Role::Author => Some(actor.actor().user_id()),
                Role::Viewer => return Err(CmsError::Forbidden),
            };
            let _ = require_author;
            Ok(())
        }
        """
        errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(code, "admin.rs", errors)
        self.assertTrue(
            any("CanEditPost" in e and "Role::Viewer" in e for e in errors),
            f"expected Role::Viewer fallback violation, got: {errors}",
        )

    def test_can_edit_post_handler_accepts_edit_scope_projection(self) -> None:
        code = """
        pub(super) async fn admin_update_content(
            actor: CsrfAuthorizedActor<CanEditPost>,
        ) -> Result<(), CmsError> {
            let require_author = match actor.projection() {
                EditScope::Any => None,
                EditScope::OwnOnly { author_id } => Some(author_id.as_str()),
            };
            let _ = require_author;
            Ok(())
        }
        """
        errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(code, "admin.rs", errors)
        self.assertEqual(errors, [])

    def test_slug_dtos_reject_raw_string_fields(self) -> None:
        code = """
        #[derive(Debug, Deserialize)]
        pub struct CreateContentRequest {
            pub slug: String,
            pub title: String,
        }
        #[derive(Debug, Deserialize)]
        pub struct RenameSlugRequest {
            pub new_slug: String,
        }
        """
        errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(code, "routes/mod.rs", errors)
        self.assertTrue(
            any("CreateContentRequest.slug" in e for e in errors),
            f"expected CreateContentRequest.slug violation, got: {errors}",
        )
        self.assertTrue(
            any("RenameSlugRequest.new_slug" in e for e in errors),
            f"expected RenameSlugRequest.new_slug violation, got: {errors}",
        )

    def test_slug_dtos_accept_validated_slug_type(self) -> None:
        code = """
        #[derive(Debug, Deserialize)]
        pub struct CreateContentRequest {
            pub slug: Slug,
            pub title: String,
        }
        #[derive(Debug, Deserialize)]
        pub struct RenameSlugRequest {
            pub new_slug: Slug,
        }
        """
        errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(code, "routes/mod.rs", errors)
        self.assertEqual(errors, [])

    def test_repo_files_pass_wave38c_guards(self) -> None:
        dq_types = _REPO_ROOT / "examples/level-04-tokio/src/durable_queue/types.rs"
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            dq_types,
            dq_types.read_text(encoding="utf-8"),
            _REPO_ROOT,
            errors,
            rel_posix="examples/level-04-tokio/src/durable_queue/types.rs",
        )
        self.assertEqual(errors, [])

        for rel in (
            "capstones/mini-cms-reference/src/routes/admin.rs",
            "capstones/mini-cms-reference/src/routes/mod.rs",
            "capstones/mini-cms/src/routes/admin.rs",
            "capstones/mini-cms/src/routes/mod.rs",
        ):
            path = _REPO_ROOT / rel
            file_errors: list[str] = []
            verify_auth_extractor_encapsulation_guardrails(
                path.read_text(encoding="utf-8"), rel, file_errors
            )
            self.assertEqual(file_errors, [], f"unexpected errors in {rel}: {file_errors}")


if __name__ == "__main__":
    unittest.main()
