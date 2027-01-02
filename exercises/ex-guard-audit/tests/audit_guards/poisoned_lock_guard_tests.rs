//! اختبارات قاعدة `poisoned_lock_guard` في `ex-guard-audit`.

use ex_guard_audit::{AuditContext, ParsedSource, SecurityAuditFinding, audit_poisoned_lock_guard};

fn run_audit(src: &str, skip_cfg_test: bool) -> Vec<SecurityAuditFinding> {
    let parsed = ParsedSource::parse(src).expect("valid Rust test snippet");
    let ctx = AuditContext::new(&parsed).with_skip_cfg_test(skip_cfg_test);
    audit_poisoned_lock_guard(&ctx)
}

#[test]
fn flags_poison_error_into_inner_function_item() {
    let src = r#"
use std::sync::{Mutex, PoisonError};
pub fn bad(m: &Mutex<usize>) -> usize {
    let g = m.lock().unwrap_or_else(PoisonError::into_inner);
    *g
}
"#;
    let findings = run_audit(src, true);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "poison_error_into_inner");
}

#[test]
fn flags_closure_and_match_into_inner_on_locks() {
    let src = r#"
use std::sync::{Mutex, RwLock};
pub fn bad_closure(m: &Mutex<usize>) -> usize {
    let g = m.lock().unwrap_or_else(|e| e.into_inner());
    *g
}
pub fn bad_match(rw: &RwLock<usize>) -> usize {
    let g = match rw.read() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    *g
}
"#;
    let findings = run_audit(src, true);
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].kind, "poison_closure_into_inner");
    assert_eq!(findings[1].kind, "poison_match_into_inner");
}

#[test]
fn allows_fail_closed_locks_non_lock_into_inner_and_cfg_test() {
    let src = r#"
use std::sync::{Mutex, PoisonError};

pub struct Wrapper(usize);
impl Wrapper {
    pub fn into_inner(self) -> usize {
        self.0
    }
}

pub enum MyErr {
    StatePoisoned,
}

pub fn good_lock(m: &Mutex<usize>) -> Result<usize, MyErr> {
    let g = m.lock().map_err(|_| MyErr::StatePoisoned)?;
    Ok(*g)
}

pub fn good_drop(m: &Mutex<usize>) {
    if let Ok(mut g) = m.lock() {
        *g = 0;
    }
}

pub fn good_wrapper(w: Wrapper) -> usize {
    w.into_inner()
}

#[cfg(test)]
mod inner_tests {
    use super::*;
    #[test]
    fn test_only_helper() {
        let m = Mutex::new(1usize);
        let _g = m.lock().unwrap_or_else(PoisonError::into_inner);
    }
}
"#;
    let findings = run_audit(src, true);
    assert!(
        findings.is_empty(),
        "unexpected findings on clean fail-closed code: {findings:?}"
    );
}
