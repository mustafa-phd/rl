"""Unit tests for the persistent `ex-guard-audit --serve-ndjson` worker and snapshot path index."""

from __future__ import annotations

import concurrent.futures
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier import cargo_checks, rust_audit, security_checks  # noqa: E402
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402

_REPO_ROOT = _SCRIPTS_DIR.parent


class RustAuditWorkerTests(unittest.TestCase):
    def test_snapshot_spawns_worker_and_checks_freshness_at_most_once(self) -> None:
        """A full snapshot workflow spawns `ex-guard-audit` at most once and checks freshness at most once."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "examples" / "demo-crate" / "src").mkdir(parents=True)
            (root / "examples" / "demo-crate" / "Cargo.toml").write_text(
                '[package]\nname = "demo-crate"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples" / "demo-crate" / "src" / "lib.rs").write_text(
                "pub fn safe_add(a: u32, b: u32) -> u32 { a.wrapping_add(b) }\n",
                encoding="utf-8",
            )
            (root / "examples" / "demo-crate" / "src" / "extra.rs").write_text(
                "pub struct Helper { val: u32 }\n",
                encoding="utf-8",
            )

            # Ensure the binary is already built outside the wrapped counters.
            rust_audit.resolve_ex_guard_audit_bin(_REPO_ROOT)

            popen_orig = subprocess.Popen
            run_orig = subprocess.run
            fresh_orig = rust_audit._is_ex_guard_audit_fresh
            counts = {"audit_popen": 0, "audit_run": 0, "fresh": 0}

            def counting_popen(*args: object, **kwargs: object) -> subprocess.Popen[str]:
                cmd = args[0] if args else kwargs.get("args", [])
                if isinstance(cmd, (list, tuple)) and cmd and "ex-guard-audit" in str(cmd[0]):
                    counts["audit_popen"] += 1
                return popen_orig(*args, **kwargs)  # type: ignore[arg-type]

            def counting_run(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
                cmd = args[0] if args else kwargs.get("args", [])
                if isinstance(cmd, (list, tuple)) and cmd and "ex-guard-audit" in str(cmd[0]):
                    counts["audit_run"] += 1
                return run_orig(*args, **kwargs)  # type: ignore[arg-type]

            def counting_fresh(
                bin_path: pathlib.Path, exercises_dir: pathlib.Path
            ) -> bool:
                counts["fresh"] += 1
                return fresh_orig(bin_path, exercises_dir)

            snap = RepoSnapshot.build(root)
            with (
                mock.patch.object(subprocess, "Popen", side_effect=counting_popen),
                mock.patch.object(subprocess, "run", side_effect=counting_run),
                mock.patch.object(
                    rust_audit, "_is_ex_guard_audit_fresh", side_effect=counting_fresh
                ),
            ):
                with use_snapshot(snap):
                    # 1. Prewarm snippets (triggers _ensure_snapshot_rs_batch + snippet batch).
                    rust_audit.prewarm_snapshot_snippets(
                        snap,
                        [
                            "fn s1() { let _ = 1; }\n",
                            "pub trait BadVerifier {}\n",
                            "async fn s3() { let _ = 2; }\n",
                        ],
                        include_security_checks=True,
                    )
                    # 2. Direct cache hits and uncached slice misses routed over the same worker.
                    findings = rust_audit.audit_ast_checks_via_audit(
                        "pub trait BadVerifier {}\n",
                        ["verifier"],
                        repo_root=root,
                    )
                    self.assertTrue(
                        any(f.get("kind") == "unsealed_verifier_trait" for f in findings),
                        findings,
                    )
                    lex_miss = rust_audit.lex_rust2024_via_audit(
                        'fn uncached_slice() { let _ = "hi"; }\n'
                    )
                    self.assertIn("uncached_slice", lex_miss.masked_code)
                    # 3. Extra explicit batch call over the same worker.
                    extra = rust_audit.run_ex_guard_audit_batch(
                        [
                            {
                                "id": "direct:0",
                                "source": "fn direct() { unsafe { core::ptr::read(1 as *const u8); } }\n",
                                "checks": ["safety"],
                            }
                        ],
                        repo_root=root,
                    )
                    self.assertEqual(len(extra["direct:0"]["findings"]), 1)

            self.assertLessEqual(
                counts["audit_popen"] + counts["audit_run"],
                1,
                f"expected at most 1 ex-guard-audit spawn, got {counts}",
            )
            self.assertEqual(counts["audit_run"], 0, counts)
            self.assertLessEqual(
                counts["fresh"],
                1,
                f"expected at most 1 _is_ex_guard_audit_fresh call, got {counts}",
            )

    def test_worker_crash_recovery_and_clean_teardown_no_zombies(self) -> None:
        """Killing the worker mid-snapshot respawns once cleanly, and `use_snapshot` exit reaps it."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "dummy.rs").write_text("fn ok() {}\n", encoding="utf-8")
            snap = RepoSnapshot.build(root)

            with use_snapshot(snap):
                res1 = rust_audit.run_ex_guard_audit_batch(
                    [{"id": "r1", "source": "fn a() {}\n", "checks": ["lex"]}],
                    repo_root=root,
                )
                self.assertIn("r1", res1)
                worker = rust_audit._SNAPSHOT_WORKERS.get(snap)
                self.assertIsNotNone(worker)
                assert worker is not None
                first_proc = worker.proc
                self.assertIsNotNone(first_proc)
                assert first_proc is not None
                first_pid = first_proc.pid

                # Simulate an unexpected worker crash.
                first_proc.kill()
                first_proc.wait(timeout=5.0)
                self.assertIsNotNone(first_proc.poll())

                # Next request must automatically respawn and succeed.
                res2 = rust_audit.run_ex_guard_audit_batch(
                    [
                        {
                            "id": "r2",
                            "source": "pub trait LeakyVerifier {}\n",
                            "checks": ["verifier"],
                        }
                    ],
                    repo_root=root,
                )
                self.assertIn("r2", res2)
                self.assertTrue(
                    any(
                        f.get("kind") == "unsealed_verifier_trait"
                        for f in res2["r2"].get("findings", [])
                    ),
                    res2,
                )
                second_proc = worker.proc
                self.assertIsNotNone(second_proc)
                assert second_proc is not None
                self.assertNotEqual(second_proc.pid, first_pid)
                self.assertIsNone(second_proc.poll())

            # After exiting `use_snapshot`, worker must be closed and reaped (no zombie).
            self.assertNotIn(snap, rust_audit._SNAPSHOT_WORKERS)
            self.assertNotIn(worker, rust_audit._LIVE_WORKERS)
            self.assertIsNotNone(second_proc.poll())
            with self.assertRaises(OSError):
                os.kill(second_proc.pid, 0)

    def test_snapshot_rel_posix_parity_and_relative_to_reduction(self) -> None:
        """`RepoSnapshot._rel_posix` matches `Path.relative_to` with >95% fewer `relative_to` calls."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "examples" / "alpha" / "src").mkdir(parents=True)
            (root / "level-01").mkdir(parents=True)
            f1 = root / "examples" / "alpha" / "src" / "lib.rs"
            f2 = root / "level-01" / "01-intro.md"
            f1.write_text("pub fn x() {}\n", encoding="utf-8")
            f2.write_text("# Intro\n", encoding="utf-8")
            outside = pathlib.Path(tempfile.gettempdir()).resolve() / "outside_rl_test.rs"

            snap = RepoSnapshot.build(root)
            sample_paths = [
                root,
                root / "examples",
                root / "examples" / "alpha" / "src",
                f1,
                f2,
                root / "examples" / "alpha" / "src" / "nonexistent.rs",
                outside,
            ]
            # Expected results via standard Path.relative_to
            expected = []
            for p in sample_paths:
                try:
                    expected.append(p.resolve().relative_to(root).as_posix())
                except ValueError:
                    expected.append(None)

            rel_orig = pathlib.PurePath.relative_to
            rel_calls = 0

            def counting_rel(self: pathlib.PurePath, *args: object, **kwargs: object) -> pathlib.PurePath:
                nonlocal rel_calls
                rel_calls += 1
                return rel_orig(self, *args, **kwargs)  # type: ignore[arg-type]

            iterations = 200
            with mock.patch.object(pathlib.PurePath, "relative_to", counting_rel):
                for _ in range(iterations):
                    actual = [snap._rel_posix(p) for p in sample_paths]
                    self.assertEqual(actual, expected)

            total_lookups = iterations * len(sample_paths)
            self.assertLess(
                rel_calls,
                total_lookups * 0.05,
                f"expected >95% reduction in Path.relative_to calls: {rel_calls}/{total_lookups}",
            )

    def test_memoized_crate_id_typestate_siblings_and_link_targets(self) -> None:
        """`crate_id_for_rs_path`, `_collect_crate_typestate_siblings`, and link target resolution memoize per snapshot."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "examples" / "demo" / "src").mkdir(parents=True)
            (root / "examples" / "demo" / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            lib_rs = root / "examples" / "demo" / "src" / "lib.rs"
            sib_rs = root / "examples" / "demo" / "src" / "sib.rs"
            lib_rs.write_text("pub mod sib;\n", encoding="utf-8")
            sib_rs.write_text("pub struct State(());\n", encoding="utf-8")
            (root / "level-01").mkdir(parents=True)
            lesson = root / "level-01" / "01-demo.md"
            lesson.write_text(
                "See [demo](../examples/demo/src/lib.rs) and `State`.\n",
                encoding="utf-8",
            )

            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                cid1 = rust_audit.crate_id_for_rs_path(lib_rs, root)
                cid2 = rust_audit.crate_id_for_rs_path(lib_rs, root)
                self.assertEqual(cid1, "examples/demo")
                self.assertEqual(cid2, "examples/demo")
                self.assertIn(lib_rs, rust_audit._SNAPSHOT_CRATE_ID_CACHE[snap])

                sibs1 = security_checks._collect_crate_typestate_siblings(
                    lib_rs, "examples/demo", root
                )
                sibs2 = security_checks._collect_crate_typestate_siblings(
                    lib_rs, "examples/demo", root
                )
                self.assertEqual(sibs1, sibs2)
                self.assertEqual(len(sibs1), 1)
                self.assertEqual(sibs1[0][0], "examples/demo/src/sib.rs")
                self.assertIn(
                    "examples/demo",
                    security_checks._SNAPSHOT_CRATE_TYPESTATE_SOURCES_CACHE[snap],
                )

                formal, ex_crates, exer_crates, has_ex = (
                    cargo_checks._extract_line_linked_targets(
                        "See [demo](../examples/demo/src/lib.rs).",
                        lesson,
                        root,
                    )
                )
                self.assertEqual(formal, [])
                self.assertEqual(ex_crates, ["demo"])
                self.assertEqual(exer_crates, [])
                self.assertTrue(has_ex)
                self.assertIn(
                    (lesson.parent, "../examples/demo/src/lib.rs"),
                    cargo_checks._SNAPSHOT_LINK_TARGET_CACHE[snap],
                )

    def test_worker_concurrent_requests_and_close_are_thread_safe(self) -> None:
        """Concurrent `_AuditWorker.request()` calls and snapshot worker teardown do not corrupt NDJSON I/O or race."""
        bin_path = rust_audit.resolve_ex_guard_audit_bin(_REPO_ROOT)
        worker = rust_audit._AuditWorker(bin_path)
        barrier = threading.Barrier(6)

        def call_worker(idx: int) -> str:
            barrier.wait(timeout=5.0)
            req_id = f"concurrent:{idx}"
            raw = worker.request(
                json.dumps(
                    {
                        "requests": [
                            {
                                "id": req_id,
                                "source": f"pub fn f_{idx}() -> u32 {{ {idx} }}\n",
                                "checks": ["lex"],
                            }
                        ]
                    }
                )
            )
            parsed = json.loads(raw)
            results_map = {item["id"]: item for item in parsed["results"]}
            self.assertIn(req_id, results_map)
            self.assertIn(f"f_{idx}", results_map[req_id]["lex"]["masked_code"])
            return req_id

        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                futs = [pool.submit(call_worker, i) for i in range(6)]
                results = [f.result(timeout=15.0) for f in futs]
            self.assertEqual(len(set(results)), 6)

            # Exercise concurrent close + request recovery without raising or deadlocking.
            def close_and_call(idx: int) -> None:
                if idx % 2 == 0:
                    worker.close()
                req_id = f"rec:{idx}"
                raw = worker.request(
                    json.dumps(
                        {
                            "requests": [
                                {
                                    "id": req_id,
                                    "source": f"fn r_{idx}() {{}}\n",
                                    "checks": ["lex"],
                                }
                            ]
                        }
                    )
                )
                parsed = json.loads(raw)
                ids = {item["id"] for item in parsed["results"]}
                self.assertIn(req_id, ids)

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                futs = [pool.submit(close_and_call, i) for i in range(4)]
                for f in futs:
                    f.result(timeout=15.0)
        finally:
            worker.close()

    def test_freshness_tracks_both_ex_guard_kit_and_ex_guard_audit(self) -> None:
        """`_is_ex_guard_audit_fresh` invalidates when `ex-ast-core`, `ex-guard-kit`, or `ex-guard-audit` changes."""
        with tempfile.TemporaryDirectory() as tmp:
            ex_dir = pathlib.Path(tmp) / "exercises"
            core_src = ex_dir / "ex-ast-core" / "src"
            kit_src = ex_dir / "ex-guard-kit" / "src"
            audit_src = ex_dir / "ex-guard-audit" / "src"
            core_src.mkdir(parents=True)
            kit_src.mkdir(parents=True)
            audit_src.mkdir(parents=True)

            ws_toml = ex_dir / "Cargo.toml"
            core_toml = ex_dir / "ex-ast-core" / "Cargo.toml"
            kit_toml = ex_dir / "ex-guard-kit" / "Cargo.toml"
            audit_toml = ex_dir / "ex-guard-audit" / "Cargo.toml"
            core_lib = core_src / "lib.rs"
            kit_lib = kit_src / "lib.rs"
            audit_lib = audit_src / "lib.rs"
            bin_path = ex_dir / "target" / "release" / "ex-guard-audit"
            bin_path.parent.mkdir(parents=True)

            for p in (ws_toml, core_toml, kit_toml, audit_toml, core_lib, kit_lib, audit_lib, bin_path):
                p.write_text("", encoding="utf-8")

            base_ts = 1_700_000_000.0
            for p in (ws_toml, core_toml, kit_toml, audit_toml, core_lib, kit_lib, audit_lib):
                os.utime(p, (base_ts, base_ts))
            os.utime(bin_path, (base_ts + 10.0, base_ts + 10.0))
            self.assertTrue(rust_audit._is_ex_guard_audit_fresh(bin_path, ex_dir))

            # Newer file in ex-guard-audit invalidates binary
            os.utime(audit_lib, (base_ts + 20.0, base_ts + 20.0))
            self.assertFalse(rust_audit._is_ex_guard_audit_fresh(bin_path, ex_dir))

            # Reset audit_lib; newer file in ex-guard-kit also invalidates binary
            os.utime(audit_lib, (base_ts, base_ts))
            self.assertTrue(rust_audit._is_ex_guard_audit_fresh(bin_path, ex_dir))
            os.utime(kit_lib, (base_ts + 20.0, base_ts + 20.0))
            self.assertFalse(rust_audit._is_ex_guard_audit_fresh(bin_path, ex_dir))

            # Reset kit_lib; newer file in ex-ast-core also invalidates binary
            os.utime(kit_lib, (base_ts, base_ts))
            self.assertTrue(rust_audit._is_ex_guard_audit_fresh(bin_path, ex_dir))
            os.utime(core_lib, (base_ts + 20.0, base_ts + 20.0))
            self.assertFalse(rust_audit._is_ex_guard_audit_fresh(bin_path, ex_dir))

    def test_worker_base_exception_interrupt_closes_subprocess_and_prevents_desync(self) -> None:
        """A BaseException (e.g. SIGALRM _ModuleTimeoutError) inside readline closes the worker so the next call never shifts."""
        class _FakeTimeout(BaseException):
            pass

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "dummy.rs").write_text("fn ok() {}\n", encoding="utf-8")
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                # Prime the worker cleanly.
                res0 = rust_audit.run_ex_guard_audit_batch(
                    [{"id": "p0", "source": "fn p0() {}\n", "checks": ["lex"]}],
                    repo_root=root,
                )
                self.assertIn("p0", res0)
                worker = rust_audit._SNAPSHOT_WORKERS[snap]
                first_proc = worker.proc
                self.assertIsNotNone(first_proc)
                assert first_proc is not None
                first_pid = first_proc.pid

                # Interrupt proc.stdout.readline with a non-OSError BaseException.
                with mock.patch.object(first_proc.stdout, "readline", side_effect=_FakeTimeout("sigalrm")):
                    with self.assertRaises(_FakeTimeout):
                        rust_audit.run_ex_guard_audit_batch(
                            [{"id": "interrupted", "source": "fn bad() {}\n", "checks": ["lex"]}],
                            repo_root=root,
                        )

                # Worker subprocess must have been torn down immediately.
                self.assertIsNone(worker.proc)
                self.assertIsNotNone(first_proc.poll())

                # Subsequent request must spawn a fresh worker and return its own exact result.
                res_after = rust_audit.run_ex_guard_audit_batch(
                    [{"id": "after", "source": "pub trait OpenVerifier {}\n", "checks": ["verifier"]}],
                    repo_root=root,
                )
                self.assertIn("after", res_after)
                self.assertNotIn("interrupted", res_after)
                self.assertTrue(
                    any(f.get("kind") == "unsealed_verifier_trait" for f in res_after["after"].get("findings", [])),
                    res_after,
                )
                self.assertIsNotNone(worker.proc)
                assert worker.proc is not None
                self.assertNotEqual(worker.proc.pid, first_pid)

    def test_worker_request_id_mismatch_and_legacy_omitted_id_compat(self) -> None:
        """Mismatched request_id discards the corrupted worker; omitted request_id stays backward-compatible."""
        from verifier.rust_audit.close_snapshot_audit import _AuditWorker

        class _FakePipe:
            def __init__(self, lines: list[str]) -> None:
                self._lines = list(lines)
                self.written: list[str] = []

            def write(self, data: str) -> int:
                self.written.append(data)
                return len(data)

            def flush(self) -> None:
                pass

            def readline(self) -> str:
                return self._lines.pop(0) if self._lines else ""

            def close(self) -> None:
                pass

        class _FakeProc:
            def __init__(self, lines: list[str]) -> None:
                self.stdin = _FakePipe([])
                self.stdout = _FakePipe(lines)
                self.stderr = _FakePipe([])
                self._rc: int | None = None

            def poll(self) -> int | None:
                return self._rc

            def wait(self, timeout: float | None = None) -> int:
                self._rc = 0
                return 0

            def kill(self) -> None:
                self._rc = -9

        # 1. Legacy binary omits `request_id` -> accepted seamlessly.
        worker = _AuditWorker(pathlib.Path("/nonexistent/bin"))
        legacy_proc = _FakeProc([json.dumps({"results": [{"id": "ok"}]}) + "\n"])
        worker.proc = legacy_proc  # type: ignore[assignment]
        resp = json.loads(worker.request(json.dumps({"request_id": 42, "requests": []}), expected_request_id=42))
        self.assertEqual(resp, {"results": [{"id": "ok"}]})

        # 2. Mismatched `request_id` -> discards corrupted worker and retries cleanly on fresh worker.
        bad_proc = _FakeProc([json.dumps({"request_id": 999, "results": [{"id": "stale"}]}) + "\n"])
        good_proc = _FakeProc([json.dumps({"request_id": 43, "results": [{"id": "fresh"}]}) + "\n"])
        worker.proc = bad_proc  # type: ignore[assignment]
        with mock.patch.object(worker, "_start", side_effect=lambda: (setattr(worker, "proc", good_proc) or good_proc)):
            resp2 = json.loads(worker.request(json.dumps({"request_id": 43, "requests": []}), expected_request_id=43))
        self.assertEqual(resp2["results"], [{"id": "fresh"}])
        self.assertEqual(bad_proc.poll(), 0)


if __name__ == "__main__":
    unittest.main()
