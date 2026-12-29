"""Unit tests for `verify_level12_backpressure_guard`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks import verify_level12_backpressure_guard


def _write_clean_fixture(root: pathlib.Path) -> None:
    src = root / "examples" / "level-12-verification" / "src"
    tests = root / "examples" / "level-12-verification" / "tests"
    src.mkdir(parents=True)
    tests.mkdir(parents=True)

    (src / "service.rs").write_text(
        "impl<const N: usize> Drop for EnqueueSlotGuard<'_, N> {\n"
        "    fn drop(&mut self) {\n"
        "        if let Some(slot) = self.slot.take() {\n"
        "            self.shared.pool.release(slot);\n"
        "        }\n"
        "    }\n"
        "}\n"
        "impl<const N: usize> ServiceHandle<N> {\n"
        "    async fn enqueue_wait_with_timeout(&self, target: Instant) {\n"
        "        if Instant::now() >= target || timeout_at(target, notified).await.is_err() {\n"
        "            return;\n"
        "        }\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (src / "slot_pool.rs").write_text(
        "pub(crate) struct SlabStorage { slots: Box<[UnsafeCell<FrameSlot>]> }\n"
        "impl SlabStorage {\n"
        "    #[allow(unsafe_code)]\n"
        "    fn slot_ref(&self, slot: &SlotIndex) -> Option<&FrameSlot> { None }\n"
        "}\n",
        encoding="utf-8",
    )
    (src / "service_tests.rs").write_text(
        "async fn retained_lease_timeout() {\n"
        "    let _retained: Vec<FrameLease> = Vec::new();\n"
        "    let _ = BackpressurePolicy::WaitWithTimeout(Duration::from_millis(20));\n"
        "    let _ = ServiceError::BackpressureTimeout;\n"
        "}\n",
        encoding="utf-8",
    )
    (tests / "allocation_budgets.rs").write_text(
        "fn multi_lease() {\n"
        "    let _retained: Vec<FrameLease> = Vec::new();\n"
        "    let (_, delta) = ALLOC.measure_allocs(|| {});\n"
        "    assert_eq!(delta, AllocDelta::ZERO);\n"
        "}\n",
        encoding="utf-8",
    )


class Level12BackpressureGuardTests(unittest.TestCase):
    def test_current_repo_passes_level12_backpressure_guard(self) -> None:
        repo_root = _SCRIPTS_DIR.parent
        errors: list[str] = []
        verify_level12_backpressure_guard(repo_root, errors)
        self.assertEqual(errors, [])

    def test_clean_synthetic_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_clean_fixture(root)
            errors: list[str] = []
            verify_level12_backpressure_guard(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_unconditional_notify_space_available_in_enqueue_guard_drop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_clean_fixture(root)
            service_rs = root / "examples" / "level-12-verification" / "src" / "service.rs"
            service_rs.write_text(
                "impl<const N: usize> Drop for EnqueueSlotGuard<'_, N> {\n"
                "    fn drop(&mut self) {\n"
                "        if let Some(slot) = self.slot.take() {\n"
                "            self.shared.pool.release(slot);\n"
                "        } else {\n"
                "            self.shared.pool.notify_space_available();\n"
                "        }\n"
                "    }\n"
                "}\n"
                "impl<const N: usize> ServiceHandle<N> {\n"
                "    async fn enqueue_wait_with_timeout(&self, target: Instant) {\n"
                "        if Instant::now() >= target || timeout_at(target, notified).await.is_err() {\n"
                "            return;\n"
                "        }\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level12_backpressure_guard(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("EnqueueSlotGuard::drop", errors[0])
            self.assertIn("notify_space_available", errors[0])

    def test_rejects_missing_deadline_check_in_enqueue_wait_with_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_clean_fixture(root)
            service_rs = root / "examples" / "level-12-verification" / "src" / "service.rs"
            service_rs.write_text(
                "impl<const N: usize> Drop for EnqueueSlotGuard<'_, N> {\n"
                "    fn drop(&mut self) {\n"
                "        if let Some(slot) = self.slot.take() {\n"
                "            self.shared.pool.release(slot);\n"
                "        }\n"
                "    }\n"
                "}\n"
                "impl<const N: usize> ServiceHandle<N> {\n"
                "    async fn enqueue_wait_with_timeout(&self, target: Instant) {\n"
                "        if timeout_at(target, notified).await.is_err() {\n"
                "            return;\n"
                "        }\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level12_backpressure_guard(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("Instant::now() >= target", errors[0])

    def test_rejects_worker_scratch_and_copy_slot_into_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_clean_fixture(root)
            slot_pool_rs = root / "examples" / "level-12-verification" / "src" / "slot_pool.rs"
            slot_pool_rs.write_text(
                "#![allow(unsafe_code)]\n"
                "pub(crate) struct SlotPool { worker_scratch: Mutex<Option<Box<FrameSlot>>> }\n"
                "impl SlabStorage { fn copy_slot_into(&self) {} }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level12_backpressure_guard(root, errors)
            self.assertEqual(len(errors), 3)
            self.assertTrue(any("worker_scratch" in e for e in errors))
            self.assertTrue(any("copy_slot_into" in e for e in errors))
            self.assertTrue(any("#![allow(unsafe_code)]" in e for e in errors))

    def test_rejects_missing_retained_lease_and_multi_lease_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_clean_fixture(root)
            (root / "examples" / "level-12-verification" / "src" / "service_tests.rs").write_text(
                "async fn basic_test() {}\n",
                encoding="utf-8",
            )
            (
                root / "examples" / "level-12-verification" / "tests" / "allocation_budgets.rs"
            ).write_text(
                "fn basic_budget() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level12_backpressure_guard(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("service_tests.rs" in e for e in errors))
            self.assertTrue(any("allocation_budgets.rs" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
