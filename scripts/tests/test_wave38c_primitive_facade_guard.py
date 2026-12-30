"""Unit tests for `verify_primitive_facade_guard` (Wave 38c)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks import verify_primitive_facade_guard


class PrimitiveFacadeGuardTests(unittest.TestCase):
    def test_current_repo_passes_primitive_facade_guard(self) -> None:
        repo_root = _SCRIPTS_DIR.parent
        errors: list[str] = []
        verify_primitive_facade_guard(repo_root, errors)
        self.assertEqual(errors, [])

    def test_rejects_mirrored_allowed_mime_enums_outside_media_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            uploads = root / "examples" / "level-05-web-db" / "src" / "uploads.rs"
            uploads.parent.mkdir(parents=True)
            uploads.write_text("pub enum AllowedMime { Png, Jpeg }\n", encoding="utf-8")

            media = root / "capstones" / "mini-cms" / "src" / "media.rs"
            media.parent.mkdir(parents=True)
            media.write_text("pub enum AllowedImageMime { Png, Webp }\n", encoding="utf-8")

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("enum AllowedMime" in e for e in errors))
            self.assertTrue(any("enum AllowedImageMime" in e for e in errors))

    def test_rejects_bespoke_bounded_ttl_store_session_maps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            auth = root / "capstones" / "mini-cms-reference" / "src" / "auth.rs"
            auth.parent.mkdir(parents=True)
            auth.write_text(
                "pub struct SessionManager {\n"
                "    sessions: RwLock<BoundedTtlStore<BlindedKey<D>, StoredSession>>,\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertTrue(len(errors) >= 1)
            self.assertTrue(any("BoundedTtlStore" in e for e in errors))

    def test_rejects_cms_error_internal_erasure_and_missing_typed_from_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sec = root / "capstones" / "mini-cms-reference" / "src" / "security.rs"
            sec.parent.mkdir(parents=True)
            sec.write_text(
                'fn f() -> Result<(), CmsError> {\n'
                '    Err(CmsError::Internal(Cow::Owned(format!("idempotency failed: {err}"))))\n'
                '}\n',
                encoding="utf-8",
            )
            err_rs = root / "capstones" / "mini-cms-reference" / "src" / "error.rs"
            err_rs.write_text(
                "pub enum CmsError { Internal(Cow<'static, str>) }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertTrue(any("must not erase" in e for e in errors))
            self.assertTrue(any("#[from] MediaValidationError" in e for e in errors))
            self.assertTrue(any("#[from] IdempotencyError" in e for e in errors))
            self.assertTrue(any("#[from] SessionRegistryError" in e for e in errors))

    def test_allows_canonical_primitives_and_non_primitive_internal_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # media-primitives and session-primitives are exempt from the consumer bans.
            media_prim = root / "examples" / "media-primitives" / "src" / "lib.rs"
            media_prim.parent.mkdir(parents=True)
            media_prim.write_text("pub enum AllowedMime { Png }\n", encoding="utf-8")

            session_prim = root / "examples" / "session-primitives" / "src" / "registry.rs"
            session_prim.parent.mkdir(parents=True)
            session_prim.write_text(
                "pub struct Registry { sessions: BoundedTtlStore<K, StoredSession> }\n",
                encoding="utf-8",
            )

            admin = root / "capstones" / "mini-cms-reference" / "src" / "routes" / "admin.rs"
            admin.parent.mkdir(parents=True)
            admin.write_text(
                'let _ = CmsError::Internal(Cow::Owned(format!("serialization failed: {err}")));\n',
                encoding="utf-8",
            )

            err_rs = root / "capstones" / "mini-cms-reference" / "src" / "error.rs"
            err_rs.write_text(
                "pub enum CmsError {\n"
                "    Media(#[from] MediaValidationError),\n"
                "    Idempotency(#[from] IdempotencyError),\n"
                "    Session(#[from] SessionRegistryError),\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_hs256_facades_and_missing_eddsa_or_paseto_public_reexports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            tokens_rs = root / "examples" / "level-09-crypto-pqc" / "src" / "tokens.rs"
            tokens_rs.parent.mkdir(parents=True)
            tokens_rs.write_text(
                "pub use token_primitives::{sign_jwt_hs256, verify_jwt_hs256};\n"
                "pub enum TokenError { Jwt(JwtError) }\n"
                "pub fn sign_jws_hs256() {}\n"
                "pub fn verify_jws_hs256_with_typ() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertTrue(any("sign_jws_hs256" in e for e in errors), errors)
            self.assertTrue(any("verify_jws_hs256_with_typ" in e for e in errors), errors)
            self.assertTrue(any("TokenError" in e for e in errors), errors)
            self.assertTrue(any("sign_jwt_eddsa" in e for e in errors), errors)
            self.assertTrue(any("sign_paseto_v4_public" in e for e in errors), errors)

    def test_allows_canonical_level09_tokens_reexports_without_facades(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            tokens_rs = root / "examples" / "level-09-crypto-pqc" / "src" / "tokens.rs"
            tokens_rs.parent.mkdir(parents=True)
            tokens_rs.write_text(
                "pub use token_primitives::{\n"
                "    ValidatedJwtHeader, sign_jwt_eddsa, sign_jwt_eddsa_with_header,\n"
                "    sign_jwt_eddsa_with_kid, sign_paseto_v4_public, sign_paseto_v4_public_into,\n"
                "    verify_eddsa_signature_and_claims, verify_eddsa_signature_and_claims_with_hook,\n"
                "    verify_jwt_eddsa, verify_paseto_v4_public, verify_paseto_v4_public_into,\n"
                "};\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_multiline_format_erasure_ignores_block_comments_and_fails_closed_on_missing_error_rs(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "capstones" / "mini-cms" / "src").mkdir(parents=True)
            (root / "capstones" / "mini-cms" / "Cargo.toml").write_text(
                '[package]\nname = "mini-cms"\n', encoding="utf-8"
            )
            (root / "capstones" / "mini-cms" / "src" / "routes.rs").write_text(
                "/* pub enum AllowedMime { Png } */\n"
                "fn handler(err: &str) -> Result<(), CmsError> {\n"
                "    Err(CmsError::Internal(\n"
                "        Cow::Owned(\n"
                "            format!(\n"
                '                "session registry failed: {}",\n'
                "                err,\n"
                "            )\n"
                "        )\n"
                "    ))\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertFalse(any("AllowedMime" in e for e in errors), errors)
            self.assertTrue(any("routes.rs:3" in e and "must not erase" in e for e in errors), errors)
            self.assertTrue(
                any("capstones/mini-cms/src/error.rs" in e and "missing" in e for e in errors),
                errors,
            )

    def test_accepts_core_error_with_reexport_shims_and_fails_closed_when_core_missing_or_erased(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            core_err = root / "capstones" / "mini-cms-core" / "src" / "error.rs"
            core_err.parent.mkdir(parents=True)
            (root / "capstones" / "mini-cms-core" / "Cargo.toml").write_text(
                '[package]\nname = "mini-cms-core"\n', encoding="utf-8"
            )
            core_err.write_text(
                "pub enum CmsError {\n"
                "    Media(#[from] MediaValidationError),\n"
                "    Idempotency(#[from] IdempotencyError),\n"
                "    Session(#[from] SessionRegistryError),\n"
                "}\n",
                encoding="utf-8",
            )
            for crate in ("mini-cms", "mini-cms-reference"):
                shim = root / "capstones" / crate / "src" / "error.rs"
                shim.parent.mkdir(parents=True)
                shim.write_text(
                    "pub use mini_cms_core::error::CmsError;\n",
                    encoding="utf-8",
                )

            errors: list[str] = []
            verify_primitive_facade_guard(root, errors)
            self.assertEqual(errors, [])

            # Erasing typed #[from] variants in mini-cms-core/src/error.rs must fail closed.
            core_err.write_text("pub enum CmsError { Internal }\n", encoding="utf-8")
            errors = []
            verify_primitive_facade_guard(root, errors)
            self.assertTrue(
                any("capstones/mini-cms-core/src/error.rs" in e and "MediaValidationError" in e for e in errors),
                errors,
            )

            # Deleting mini-cms-core/src/error.rs while shims re-export it must fail closed.
            core_err.unlink()
            errors = []
            verify_primitive_facade_guard(root, errors)
            self.assertTrue(
                any("capstones/mini-cms-core/src/error.rs" in e and "missing" in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
