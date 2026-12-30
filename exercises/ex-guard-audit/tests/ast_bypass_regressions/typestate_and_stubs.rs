use ex_guard_audit::{AuditContext, ParsedSource, audit_transport_typestate, extract_symbol_index};

#[test]
fn transport_typestate_catches_all_5_peer_addr_mutation_bypasses() {
    let bypasses = [
        (
            "trait impl mutating peer_addr",
            r#"
pub struct QuicConnection { peer_addr: u32 }
pub trait AddrMutator { fn set_peer(&mut self, addr: u32); }
impl AddrMutator for QuicConnection {
    fn set_peer(&mut self, addr: u32) {
        self.peer_addr = addr;
    }
}
"#,
        ),
        (
            "free function taking &mut QuicConnection",
            r#"
pub struct QuicConnection { peer_addr: u32 }
pub fn hijack_peer(conn: &mut QuicConnection, addr: u32) {
    conn.peer_addr = addr;
}
"#,
        ),
        (
            "local self alias",
            r#"
pub struct QuicConnection { peer_addr: u32 }
impl QuicConnection {
    pub fn migrate_unchecked(&mut self, addr: u32) {
        let this = self;
        this.peer_addr = addr;
    }
}
"#,
        ),
        (
            "struct destructuring of peer_addr",
            r#"
pub struct QuicConnection { peer_addr: u32 }
impl QuicConnection {
    pub fn migrate_destructured(&mut self, addr: u32) {
        let Self { peer_addr, .. } = self;
        *peer_addr = addr;
    }
}
"#,
        ),
        (
            "aliased private helper call",
            r#"
pub struct QuicConnection { peer_addr: u32 }
impl QuicConnection {
    fn apply_addr(&mut self, addr: u32) {
        self.peer_addr = addr;
    }
    pub fn migrate_via_alias(&mut self, addr: u32) {
        let f = Self::apply_addr;
        f(self, addr);
    }
}
"#,
        ),
    ];

    for (label, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse quic bypass");
        let findings = audit_transport_typestate(&AuditContext::new(&parsed));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "transport_quic_peer_addr_mutation"),
            "QUIC bypass `{label}` must be flagged: {findings:?}"
        );
    }

    // Positive controls: validated migration typestate and read-only trait impl must pass.
    let valid = r#"
pub struct QuicConnection { peer_addr: u32 }
pub struct PathChallenged;
pub struct QuicPathMigration<S> {
    conn: QuicConnection,
    _state: core::marker::PhantomData<S>,
}
impl QuicPathMigration<PathChallenged> {
    pub fn complete_migration(mut self, addr: u32) -> QuicConnection {
        self.conn.peer_addr = addr;
        self.conn
    }
}
impl core::fmt::Debug for QuicConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.peer_addr)
    }
}
"#;
    let parsed_valid = ParsedSource::parse(valid).expect("parse valid quic");
    let valid_findings = audit_transport_typestate(&AuditContext::new(&parsed_valid));
    assert!(
        valid_findings.is_empty(),
        "valid QuicPathMigration<PathChallenged> and read-only Debug impl must pass: {valid_findings:?}"
    );
}

#[test]
fn symbol_index_marks_normalized_noop_bodies_as_empty_and_stub() {
    let noop_cases = [
        ("unit expr body", "fn main() { () }"),
        ("nested empty block body", "fn main() { {} }"),
        ("empty semicolon body", "fn main() { ; }"),
        ("nested unit and semis", "fn main() { ; { (); } () }"),
    ];

    for (label, src) in noop_cases {
        let parsed = ParsedSource::parse(src).expect("parse noop fn");
        let idx = extract_symbol_index(&parsed, 0);
        let main_fn = idx
            .functions
            .iter()
            .find(|f| f.name == "main")
            .expect("main function indexed");
        assert!(
            main_fn.is_empty_body && main_fn.is_stub_body,
            "{label} must set is_empty_body=true and is_stub_body=true: {main_fn:?}"
        );
    }

    // Positive controls: real bodies must NOT be marked empty or stub.
    let real_cases = [
        ("println body", r#"fn main() { println!("hello"); }"#),
        (
            "let binding body",
            "fn main() { let x = 1 + 2; let _ = x; }",
        ),
        ("return value body", "fn compute() -> u32 { 42 }"),
    ];
    for (label, src) in real_cases {
        let parsed = ParsedSource::parse(src).expect("parse real fn");
        let idx = extract_symbol_index(&parsed, 0);
        let func = &idx.functions[0];
        assert!(
            !func.is_empty_body && !func.is_stub_body,
            "{label} must NOT be marked empty or stub: {func:?}"
        );
    }
}
