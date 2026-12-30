"""Unit tests for Wave 42 RAII multipart guard & affine queue lease parity checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.exercise_security_parity import verify_exercise_security_parity

_REPO_ROOT = _SCRIPTS_DIR.parent

_VALID_MULTIPART = (
    "use std::num::NonZeroU16;\n"
    "pub struct S3BucketStore;\n"
    "pub struct MultipartUploadGuard<'a>(&'a mut S3BucketStore);\n"
    "impl S3BucketStore {\n"
    "    pub fn begin_multipart(&mut self, _key: &str) -> Result<MultipartUploadGuard<'_>, ()> { Ok(MultipartUploadGuard(self)) }\n"
    "}\n"
    "impl MultipartUploadGuard<'_> {\n"
    "    pub fn upload_part(&mut self, _part_number: NonZeroU16, _bytes: Vec<u8>) -> Result<(), ()> { Ok(()) }\n"
    "    pub fn complete(self) -> Result<(), ()> { Ok(()) }\n"
    "}\n"
    "impl Drop for MultipartUploadGuard<'_> { fn drop(&mut self) {} }\n"
)

_VALID_CLOUD_PRIMITIVES = (
    "pub struct QueueMessage { pub id: u64 }\n"
    "#[derive(Debug, PartialEq, Eq)]\n"
    "pub struct QueueLease { msg_id: u64, lease_token: u64 }\n"
    "pub struct EdgeQueue;\n"
    "impl EdgeQueue {\n"
    "    pub fn ack(&mut self, _lease: QueueLease, _now: u64) -> Result<(), ()> { Ok(()) }\n"
    "    pub fn nack(&mut self, _lease: QueueLease, _now: u64) -> Result<bool, ()> { Ok(false) }\n"
    "}\n"
)

_VALID_DURABLE_QUEUE = (
    "#[derive(Debug, PartialEq, Eq)]\n"
    "pub struct FencedLease { job_id: u64, token: u64 }\n"
    "pub struct FencedLeaseTracker;\n"
    "impl FencedLeaseTracker {\n"
    "    pub fn claim_lease(&mut self, _job_id: u64) -> Option<FencedLease> { None }\n"
    "    pub fn ack_lease(&mut self, _lease: FencedLease) -> Result<(), ()> { Ok(()) }\n"
    "}\n"
)


def _write_synthetic(
    root: pathlib.Path,
    *,
    multipart: str = _VALID_MULTIPART,
    cloud_primitives: str = _VALID_CLOUD_PRIMITIVES,
    durable_queue: str = _VALID_DURABLE_QUEUE,
) -> None:
    l20_src = root / "examples" / "level-20-network-edge" / "src"
    (l20_src / "cloud_primitives").mkdir(parents=True, exist_ok=True)
    (l20_src / "cloud_primitives" / "multipart.rs").write_text(multipart, encoding="utf-8")
    (l20_src / "cloud_primitives.rs").write_text(cloud_primitives, encoding="utf-8")
    ex04_src = root / "exercises" / "ex-04-atomics" / "src"
    ex04_src.mkdir(parents=True, exist_ok=True)
    (ex04_src / "durable_queue.rs").write_text(durable_queue, encoding="utf-8")


class Wave42RaiiAffineParityTests(unittest.TestCase):
    def test_real_repo_passes_wave42_parity(self) -> None:
        errors: list[str] = []
        verify_exercise_security_parity(
            _REPO_ROOT,
            errors,
            scoped_crates={"level-20-network-edge", "ex-04-atomics"},
        )
        self.assertEqual(errors, [])

    def test_synthetic_valid_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_synthetic(root)
            errors: list[str] = []
            verify_exercise_security_parity(
                root,
                errors,
                scoped_crates={"level-20-network-edge", "ex-04-atomics"},
            )
            self.assertEqual(errors, [])

    def test_multipart_regressions_are_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_synthetic(
                root,
                multipart=(
                    "pub struct S3BucketStore;\n"
                    "pub struct MultipartUploadGuard<'a>(&'a mut S3BucketStore);\n"
                    "impl S3BucketStore {\n"
                    "    pub fn begin_multipart(&mut self, _key: &str) -> Result<u64, ()> { Ok(1) }\n"
                    "    pub fn upload_part(&mut self, _id: u64, _part: u16, _b: Vec<u8>) -> Result<(), ()> { Ok(()) }\n"
                    "    pub fn complete_multipart(&mut self, _id: u64) -> Result<(), ()> { Ok(()) }\n"
                    "}\n"
                ),
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors, scoped_crates={"level-20-network-edge"})
            self.assertTrue(any("Drop" in e for e in errors), errors)
            self.assertTrue(any("begin_multipart" in e for e in errors), errors)
            self.assertTrue(any("NonZeroU16" in e for e in errors), errors)
            self.assertTrue(any("S3BucketStore::complete_multipart" in e for e in errors), errors)

    def test_affine_queue_and_fenced_lease_regressions_are_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_synthetic(
                root,
                cloud_primitives=(
                    "pub struct QueueMessage { pub id: u64, pub lease_token: u64 }\n"
                    "#[derive(Copy, Clone)]\n"
                    "pub struct QueueLease { msg_id: u64, lease_token: u64 }\n"
                    "pub struct EdgeQueue;\n"
                    "impl EdgeQueue {\n"
                    "    pub fn ack(&mut self, _id: u64, _tok: u64, _now: u64) -> Result<(), ()> { Ok(()) }\n"
                    "    pub fn nack(&mut self, _id: u64, _tok: u64, _now: u64) -> Result<bool, ()> { Ok(false) }\n"
                    "}\n"
                ),
                durable_queue=(
                    "#[derive(Clone)]\n"
                    "pub struct FencedLease { job_id: u64, token: u64 }\n"
                    "pub struct FencedLeaseTracker;\n"
                    "impl FencedLeaseTracker {\n"
                    "    pub fn claim_lease(&mut self, _job_id: u64) -> Option<u64> { None }\n"
                    "    pub fn ack_lease(&mut self, _job_id: u64, _tok: u64) -> Result<(), ()> { Ok(()) }\n"
                    "}\n"
                ),
            )
            errors: list[str] = []
            verify_exercise_security_parity(
                root,
                errors,
                scoped_crates={"level-20-network-edge", "ex-04-atomics"},
            )
            self.assertTrue(any("pub lease_token" in e for e in errors), errors)
            self.assertTrue(any("QueueLease" in e and "Copy" in e for e in errors), errors)
            self.assertTrue(any("EdgeQueue::ack" in e for e in errors), errors)
            self.assertTrue(any("FencedLease" in e and "Copy" in e for e in errors), errors)
            self.assertTrue(any("claim_lease" in e for e in errors), errors)
            self.assertTrue(any("ack_lease" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
