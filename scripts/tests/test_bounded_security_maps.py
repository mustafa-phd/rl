#!/usr/bin/env python3
"""Isolated fast-tier unit tests for `verifier.security_checks.bounded_security_maps`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.security_checks.bounded_security_maps import (  # noqa: E402
    verify_bounded_security_maps_guard,
)


def _write(root: pathlib.Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class TestBoundedSecurityMapsGuard(unittest.TestCase):
    """Verify `verify_bounded_security_maps_guard` passes compliant stores and catches regressions."""

    def _seed_compliant_tree(self, root: pathlib.Path) -> None:
        _write(
            root,
            "examples/level-05-web-db/src/auth/jwks.rs",
            (
                "pub const MAX_JWKS_KEYS: usize = 64;\n"
                "pub enum JwksError { TooManyKeys { actual: usize, max: usize }, EmptyJwks }\n"
                "fn build_validated_jwks_map(entries: Vec<u8>, max_keys: usize) -> Result<(), JwksError> {\n"
                "    if entries.len() > max_keys { return Err(JwksError::TooManyKeys { actual: entries.len(), max: max_keys }); }\n"
                "    let mut keys = HashMap::with_capacity(entries.len());\n"
                "    let _ = keys;\n"
                "    Ok(())\n"
                "}\n"
            ),
        )
        _write(
            root,
            "exercises/ex-05-web-db/src/auth_tokens_jwks.rs",
            (
                "pub enum JwksResolveError { UnknownKeyId, CapacityExceeded }\n"
                "pub struct JwksCache { keys: HashMap<String, String>, max_keys: usize }\n"
            ),
        )
        _write(
            root,
            "exercises/ex-05-web-db/src/auth_tokens_jwks_tests.rs",
            (
                "#[test] fn test_bounds() {\n"
                "    let _ = JwksCache::try_with_max_keys(&[], 30, 1);\n"
                "    let _ = JwksResolveError::CapacityExceeded;\n"
                "    let refresh_calls = 1;\n"
                "    let _ = (refresh_calls, JwksResolveError::UnknownKeyId);\n"
                "}\n"
            ),
        )
        _write(
            root,
            "examples/level-02-auth-fsm/src/domain.rs",
            "pub enum AuthError { DuplicateUser, CapacityExceeded { max: usize } }\n",
        )
        _write(
            root,
            "examples/level-02-auth-fsm/src/auth.rs",
            (
                "pub struct AuthStore { identities: HashMap<u64, ()>, max_identities: usize }\n"
                "impl AuthStore {\n"
                "    pub fn register(&mut self, id: u64) -> Result<(), AuthError> {\n"
                "        let is_full = self.identities.len() >= self.max_identities;\n"
                "        if is_full { return Err(AuthError::CapacityExceeded { max: self.max_identities }); }\n"
                "        self.identities.insert(id, ());\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
            ),
        )
        _write(
            root,
            "examples/level-02-auth-fsm/src/incident.rs",
            (
                "pub enum IncidentError { DuplicateIncident, CapacityExceeded { max: usize } }\n"
                "pub struct IncidentStore { rows: BTreeMap<u64, ()>, active_ids: BTreeSet<u64>, max_incidents: usize }\n"
                "impl IncidentStore {\n"
                "    pub fn insert(&mut self, id: u64) -> Result<(), IncidentError> {\n"
                "        let is_full = self.rows.len() >= self.max_incidents;\n"
                "        if is_full { return Err(IncidentError::CapacityExceeded { max: self.max_incidents }); }\n"
                "        self.rows.insert(id, ());\n"
                "        self.active_ids.insert(id);\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
            ),
        )

    def test_compliant_tree_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_compliant_tree(root)
            errors: list[str] = []
            verify_bounded_security_maps_guard(root, errors)
            self.assertEqual(errors, [])

    def test_unbounded_jwks_with_capacity_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_compliant_tree(root)
            _write(
                root,
                "examples/level-05-web-db/src/auth/jwks.rs",
                (
                    "pub const MAX_JWKS_KEYS: usize = 64;\n"
                    "pub enum JwksError { TooManyKeys { actual: usize, max: usize } }\n"
                    "fn build_validated_jwks_map(entries: Vec<u8>, max_keys: usize) -> Result<(), JwksError> {\n"
                    "    let mut keys = HashMap::with_capacity(entries.len());\n"
                    "    if entries.len() > max_keys { return Err(JwksError::TooManyKeys { actual: entries.len(), max: max_keys }); }\n"
                    "    let _ = keys;\n"
                    "    Ok(())\n"
                    "}\n"
                ),
            )
            errors: list[str] = []
            verify_bounded_security_maps_guard(root, errors, scoped_crates={"level-05-web-db"})
            self.assertTrue(
                any("build_validated_jwks_map" in e or "HashMap::with_capacity" in e for e in errors),
                f"expected unbounded with_capacity error, got: {errors}",
            )

    def test_unbounded_ex05_jwks_cache_and_missing_test_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_compliant_tree(root)
            _write(
                root,
                "exercises/ex-05-web-db/src/auth_tokens_jwks.rs",
                "pub enum JwksResolveError { UnknownKeyId }\npub struct JwksCache { keys: HashMap<String, String> }\n",
            )
            _write(
                root,
                "exercises/ex-05-web-db/src/auth_tokens_jwks_tests.rs",
                "#[test] fn test_only_cooldown() { let refresh_calls = 1; let _ = (refresh_calls, JwksResolveError::UnknownKeyId); }\n",
            )
            errors: list[str] = []
            verify_bounded_security_maps_guard(root, errors, scoped_crates={"ex-05-web-db"})
            self.assertGreaterEqual(len(errors), 3, f"expected 3 ex-05 errors, got: {errors}")

    def test_unbounded_level02_auth_and_incident_stores_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_compliant_tree(root)
            _write(
                root,
                "examples/level-02-auth-fsm/src/auth.rs",
                (
                    "pub struct AuthStore { identities: HashMap<u64, ()> }\n"
                    "impl AuthStore { pub fn register(&mut self, id: u64) { self.identities.insert(id, ()); } }\n"
                ),
            )
            _write(
                root,
                "examples/level-02-auth-fsm/src/incident.rs",
                (
                    "pub enum IncidentError { DuplicateIncident }\n"
                    "pub struct IncidentStore { rows: BTreeMap<u64, ()>, active_ids: BTreeSet<u64> }\n"
                    "impl IncidentStore { pub fn insert(&mut self, id: u64) { self.rows.insert(id, ()); self.active_ids.insert(id); } }\n"
                ),
            )
            errors: list[str] = []
            verify_bounded_security_maps_guard(root, errors, scoped_crates={"level-02-auth-fsm"})
            self.assertTrue(any("AuthStore" in e for e in errors), errors)
            self.assertTrue(any("IncidentStore" in e for e in errors), errors)

    def test_unbounded_stateful_struct_fails_and_bounded_or_immutable_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_compliant_tree(root)
            _write(
                root,
                "exercises/ex-04-atomics/src/bounded_ok.rs",
                (
                    "use std::collections::{BTreeMap, VecDeque};\n"
                    "pub struct BoundedTracker {\n"
                    "    items: BTreeMap<u64, String>,\n"
                    "    queue: VecDeque<u64>,\n"
                    "    max_items: usize,\n"
                    "}\n"
                    "impl BoundedTracker {\n"
                    "    pub fn push(&mut self, id: u64, val: String) {\n"
                    "        self.items.insert(id, val);\n"
                    "        self.queue.push_back(id);\n"
                    "    }\n"
                    "}\n"
                    "pub struct ImmutableFixture {\n"
                    "    labels: BTreeMap<u64, String>,\n"
                    "}\n"
                    "impl ImmutableFixture {\n"
                    "    pub fn get(&self, id: u64) -> Option<&str> {\n"
                    "        self.labels.get(&id).map(String::as_str)\n"
                    "    }\n"
                    "}\n"
                ),
            )
            errors: list[str] = []
            verify_bounded_security_maps_guard(root, errors, scoped_crates={"ex-04-atomics"})
            self.assertEqual(errors, [])

            _write(
                root,
                "exercises/ex-04-atomics/src/unbounded_bad.rs",
                (
                    "use std::collections::HashMap;\n"
                    "pub struct UnboundedLedger {\n"
                    "    entries: HashMap<String, u64>,\n"
                    "}\n"
                    "impl UnboundedLedger {\n"
                    "    pub fn record(&mut self, k: String, v: u64) {\n"
                    "        self.entries.insert(k, v);\n"
                    "    }\n"
                    "}\n"
                ),
            )
            errors = []
            verify_bounded_security_maps_guard(root, errors, scoped_crates={"ex-04-atomics"})
            self.assertTrue(
                any("UnboundedLedger" in e and "entries" in e for e in errors),
                f"expected UnboundedLedger struct-field error, got: {errors}",
            )

    def test_unbounded_bft_detector_and_warp_policy_regressions_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_compliant_tree(root)
            _write(
                root,
                "examples/level-04-tokio/src/bft_dst/types.rs",
                (
                    "use std::collections::{BTreeMap, BTreeSet};\n"
                    "pub struct EquivocationDetector {\n"
                    "    seen_votes: BTreeMap<u64, u64>,\n"
                    "    evidences: Vec<u64>,\n"
                    "    flagged_byzantine: BTreeSet<u64>,\n"
                    "}\n"
                    "impl EquivocationDetector {\n"
                    "    pub fn observe(&mut self, k: u64, v: u64) {\n"
                    "        self.seen_votes.insert(k, v);\n"
                    "        self.evidences.push(v);\n"
                    "    }\n"
                    "}\n"
                ),
            )
            errors: list[str] = []
            verify_bounded_security_maps_guard(root, errors, scoped_crates={"level-04-tokio"})
            self.assertTrue(
                any("EquivocationDetector" in e and "unbounded collection" in e for e in errors),
                f"expected AST struct finding for EquivocationDetector, got: {errors}",
            )
            self.assertTrue(
                any("prune_before_view" in e for e in errors),
                f"expected prune_before_view finding, got: {errors}",
            )

            _write(
                root,
                "examples/level-20-network-edge/src/tls_pqc_tunnels.rs",
                (
                    "use std::collections::HashSet;\n"
                    "pub struct UnboundedBuckets {\n"
                    "    by_prefix_len: [HashSet<u32>; 33],\n"
                    "}\n"
                    "impl UnboundedBuckets {\n"
                    "    pub fn insert(&mut self, p: usize, v: u32) {\n"
                    "        self.by_prefix_len[p].insert(v);\n"
                    "    }\n"
                    "}\n"
                ),
            )
            errors = []
            verify_bounded_security_maps_guard(
                root, errors, scoped_crates={"level-20-network-edge"}
            )
            self.assertTrue(
                any("UnboundedBuckets" in e and "by_prefix_len" in e for e in errors),
                f"expected array HashSet AST finding, got: {errors}",
            )
            self.assertTrue(
                any("MAX_SPLIT_CIDRS" in e for e in errors),
                f"expected MAX_SPLIT_CIDRS finding, got: {errors}",
            )


if __name__ == "__main__":
    unittest.main()
