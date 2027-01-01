"""Isolated unit tests for `verifier.security_checks.hot_clone_guard`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.security_checks.hot_clone_guard import verify_hot_clone_guard  # noqa: E402


def _write(root: pathlib.Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


class HotCloneGuardTests(unittest.TestCase):
    def test_clean_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-guard-audit/src/security_audit/unbounded_capacity.rs",
                "fn handle_if_expr(bounded: &mut ScopedBoundedSet) {\n"
                "    bounded.with_scope(|inner| { let _ = inner; });\n"
                "}\n",
            )
            _write(
                root,
                "exercises/ex-ast-core/src/index/use_aliases.rs",
                "impl UseAliasTable {\n"
                "    pub fn extend_from_trees(&self) -> Option<Self> {\n"
                "        self.node.as_ref().map(std::rc::Rc::clone).map(|_| Self::default())\n"
                "    }\n"
                "}\n",
            )
            _write(
                root,
                "exercises/ex-guard-audit/src/security_audit/extra_guards/policy_ttl/consumer.rs",
                "fn resolve_alias_root_name<'a>(type_name: &'a str) -> &'a str {\n"
                "    type_name\n"
                "}\n",
            )
            _write(
                root,
                "exercises/ex-guard-audit/src/security_audit/non_clone_secret.rs",
                "fn audit_non_clone_secret(info: bool) -> bool { info }\n",
            )
            _write(
                root,
                "examples/level-04-tokio/src/raft_dst/node/replication.rs",
                "fn broadcast(log: &[LogEntry]) -> Vec<LogEntry> {\n"
                "    log.iter().map(LogEntry::share).collect()\n"
                "}\n",
            )
            _write(
                root,
                "exercises/ex-04-atomics/src/raft.rs",
                "pub trait RaftStorage {\n"
                "    fn load_state(&self) -> Option<()>;\n"
                "    fn state_ref(&self) -> Option<&()> { None }\n"
                "}\n",
            )
            _write(
                root,
                "exercises/ex-02-typestate/src/milestone.rs",
                "pub struct MemoryAuditSink;\n"
                "impl MemoryAuditSink {\n"
                "    pub fn events(&self) -> &[String] { &[] }\n"
                "    pub fn snapshot(&self) -> Vec<String> { Vec::new() }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_hot_clone_guard(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_bounded_clone_in_unbounded_capacity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-guard-audit/src/security_audit/unbounded_capacity.rs",
                "fn handle_if_expr(bounded: &mut std::collections::HashSet<String>) {\n"
                "    let mut then_bounded = bounded.clone();\n"
                "    let _ = then_bounded;\n"
                "}\n",
            )
            errors: list[str] = []
            verify_hot_clone_guard(root, errors)
            self.assertTrue(
                any("bounded.clone()" in e for e in errors),
                f"expected bounded.clone() violation, got: {errors}",
            )

    def test_rejects_self_clone_in_extend_from_trees(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-ast-core/src/index/use_aliases.rs",
                "impl UseAliasTable {\n"
                "    pub fn extend_from_trees(&self) -> Option<Self> {\n"
                "        let mut child = None;\n"
                "        let _ = child.get_or_insert_with(|| self.clone());\n"
                "        child\n"
                "    }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_hot_clone_guard(root, errors)
            self.assertTrue(
                any("self.clone()" in e for e in errors),
                f"expected self.clone() violation, got: {errors}",
            )

    def test_rejects_per_hop_alloc_in_resolve_alias_root_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-guard-audit/src/security_audit/extra_guards/policy_ttl/consumer.rs",
                "fn resolve_alias_root_name(type_name: &str) -> String {\n"
                "    let current = type_name.to_owned();\n"
                "    current.clone()\n"
                "}\n",
            )
            errors: list[str] = []
            verify_hot_clone_guard(root, errors)
            self.assertTrue(
                any("type_name.to_owned()" in e for e in errors),
                f"expected type_name.to_owned() violation, got: {errors}",
            )
            self.assertTrue(
                any("current.clone()" in e for e in errors),
                f"expected current.clone() violation, got: {errors}",
            )

    def test_rejects_duplicate_struct_arc_only_map(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-guard-audit/src/security_audit/non_clone_secret.rs",
                "fn audit_non_clone_secret() {\n"
                "    let mut struct_arc_only = std::collections::HashMap::new();\n"
                "    struct_arc_only.insert(String::from(\"Foo\"), true);\n"
                "}\n",
            )
            errors: list[str] = []
            verify_hot_clone_guard(root, errors)
            self.assertTrue(
                any("struct_arc_only" in e for e in errors),
                f"expected struct_arc_only violation, got: {errors}",
            )

    def test_rejects_dot_cloned_in_raft_replication(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "examples/level-04-tokio/src/raft_dst/node/replication.rs",
                "fn broadcast(log: &[u8]) -> Vec<u8> {\n"
                "    log.iter().cloned().collect()\n"
                "}\n",
            )
            errors: list[str] = []
            verify_hot_clone_guard(root, errors)
            self.assertTrue(
                any(".cloned()" in e for e in errors),
                f"expected .cloned() violation, got: {errors}",
            )

    def test_allows_o1_arc_rc_bytes_clone_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "examples/level-04-tokio/src/raft_dst/node/replication.rs",
                "// Never call .cloned() or bounded.clone() here.\n"
                "use std::sync::Arc;\n"
                "fn share(a: &Arc<[u8]>) -> Arc<[u8]> {\n"
                "    Arc::clone(a)\n"
                "}\n",
            )
            _write(
                root,
                "exercises/ex-ast-core/src/index/use_aliases.rs",
                "use std::rc::Rc;\n"
                "fn extend_from_trees(parent: &Option<Rc<()>>) -> Option<Rc<()>> {\n"
                "    parent.as_ref().map(Rc::clone)\n"
                "}\n",
            )
            errors: list[str] = []
            verify_hot_clone_guard(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_missing_borrowing_accessors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-04-atomics/src/raft.rs",
                "pub trait RaftStorage { fn load_state(&self) -> Option<()>; }\n",
            )
            _write(
                root,
                "exercises/ex-02-typestate/src/milestone.rs",
                "pub struct MemoryAuditSink;\n"
                "impl MemoryAuditSink { pub fn snapshot(&self) -> Vec<String> { Vec::new() } }\n",
            )
            errors: list[str] = []
            verify_hot_clone_guard(root, errors)
            self.assertTrue(any("state_ref" in e for e in errors), f"got: {errors}")
            self.assertTrue(any("events" in e for e in errors), f"got: {errors}")

    def test_rejects_chained_and_indexed_hot_clones(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-guard-audit/src/security_audit/sample_hot.rs",
                "fn hot_path(slice: &[String]) -> (String, String) {\n"
                "    let a = get_value().clone();\n"
                "    let b = slice[0].clone();\n"
                "    (a, b)\n"
                "}\n",
            )
            errors: list[str] = []
            verify_hot_clone_guard(root, errors)
            self.assertTrue(
                any("sample_hot.rs:2:" in e and "expr().clone()" in e for e in errors),
                f"expected chained clone violation at line 2, got: {errors}",
            )
            self.assertTrue(
                any("sample_hot.rs:3:" in e and "slice[i].clone()" in e for e in errors),
                f"expected indexed clone violation at line 3, got: {errors}",
            )

    def test_allows_o1_refcount_and_documented_snapshot_clones(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-guard-audit/src/security_audit/o1_ok.rs",
                "fn share(a: &Arc<[u8]>) -> (Arc<[u8]>, Bytes, HeaderValue) {\n"
                "    let x = Arc::clone(a);\n"
                "    let y = Bytes::from_static(b\"ok\").clone();\n"
                "    let z = HeaderValue::from_static(\"ok\").clone();\n"
                "    (x, y, z)\n"
                "}\n",
            )
            _write(
                root,
                "examples/level-02-auth-fsm/src/audit.rs",
                "impl AuditLog {\n"
                "    pub fn events(&self) -> Vec<String> {\n"
                "        self.events.borrow().clone()\n"
                "    }\n"
                "}\n",
            )
            _write(
                root,
                "exercises/ex-02-typestate/src/milestone.rs",
                "pub struct MemoryAuditSink;\n"
                "impl MemoryAuditSink {\n"
                "    pub fn events(&self) -> &[String] { &[] }\n"
                "    pub fn snapshot(&self) -> Vec<String> {\n"
                "        self.events.borrow().clone()\n"
                "    }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_hot_clone_guard(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_level3_macro_loop_to_string(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "examples/level-03-derive/src/lib.rs",
                "fn route_table(entries: &[Entry]) {\n"
                "    for entry in entries {\n"
                "        let _ = entry.method.to_string();\n"
                "    }\n"
                "}\n",
            )
            _write(
                root,
                "exercises/ex-03-errors-and-macros/ex-03-proc-macro/src/lib.rs",
                "fn parse_fn_name(mut iter: impl Iterator<Item = Ident>) {\n"
                "    while let Some(ident) = iter.next() {\n"
                "        if ident.to_string() == \"fn\" { break; }\n"
                "    }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_hot_clone_guard(root, errors)
            self.assertTrue(
                any("level-03-derive/src/lib.rs:3:" in e and ".to_string()" in e for e in errors),
                f"expected level-03-derive loop to_string violation, got: {errors}",
            )
            self.assertTrue(
                any("ex-03-proc-macro/src/lib.rs:3:" in e and ".to_string()" in e for e in errors),
                f"expected ex-03-proc-macro loop to_string violation, got: {errors}",
            )

    def test_rejects_dataloader_cache_double_probe_sequences(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "examples/level-05-web-db/src/graphql_guard.rs",
                "pub trait DataLoaderCache<K, V> {\n"
                "    fn get_or_insert_ref_with(&mut self, key: &K) -> Option<&V> {\n"
                "        if self.get_ref(key).is_none() { return None; }\n"
                "        self.get_ref(key).flatten()\n"
                "    }\n"
                "}\n"
                "impl DataLoader {\n"
                "    pub fn load_one(&mut self, key: u64) -> Option<u64> {\n"
                "        if let Some(hit) = self.cache.get_ref(&key) { return hit.cloned(); }\n"
                "        self.cache.insert_and_get_ref(key, None).ok().flatten().cloned()\n"
                "    }\n"
                "    pub fn load_many_refs_into(&mut self, keys: &[u64]) {\n"
                "        let _ = self.ensure_cached(keys);\n"
                "        for k in keys { let _ = self.cache.get_ref(k); }\n"
                "    }\n"
                "}\n",
            )
            errors: list[str] = []
            verify_hot_clone_guard(root, errors)
            self.assertTrue(
                any("required single-probe trait method" in e for e in errors),
                f"expected trait default violation, got: {errors}",
            )
            self.assertTrue(
                any("load_one" in e for e in errors),
                f"expected load_one double-probe violation, got: {errors}",
            )
            self.assertTrue(
                any("load_many_refs_into" in e for e in errors),
                f"expected load_many_refs_into double-probe violation, got: {errors}",
            )


if __name__ == "__main__":
    unittest.main()
