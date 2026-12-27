#[allow(unused_imports)]
use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};
#[allow(unused_imports)]
use std::fs;
#[allow(unused_imports)]
use std::path::PathBuf;

fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn test_drill_suite_default_verifier_audit_and_workspace_scan() {
    // 1) Verify DrillSuite automatically rejects unsealed *Verifier and forbidden secret derives by default
    let temp = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_verifier_audit_default");
    let drills_dir = temp.path();

    fs::write(
        drills_dir.join("unsealed_verifier.rs"),
        "pub trait CustomVerifier { fn ok(&self) -> bool; }\nfn main() {}\n",
    )
    .unwrap();
    fs::write(
        drills_dir.join("secret_derive.rs"),
        "#[derive(Clone)]\nstruct KeyHolder { secret: [u8; 32] }\nfn main() { let _ = KeyHolder { secret: [0; 32] }; }\n",
    )
    .unwrap();

    let failures = DrillSuite::new("audit_default", drills_dir)
        .with_drills_dir(drills_dir)
        .add_lib_with_driver(
            "unsealed_verifier.rs",
            "unsealed_verifier_crate",
            false,
            "fn main() {}\n",
        )
        .add_lib_with_driver(
            "secret_derive.rs",
            "secret_derive_crate",
            false,
            "fn main() {}\n",
        )
        .run_collecting_errors();

    assert_eq!(
        failures.len(),
        2,
        "DrillSuite must reject both unsealed verifier and forbidden secret derive by default: {failures:?}"
    );
    assert!(
        failures
            .iter()
            .any(|m| m.contains("unsealed_verifier.rs") && m.contains("CustomVerifier")),
        "expected CustomVerifier finding, got: {failures:?}"
    );
    assert!(
        failures
            .iter()
            .any(|m| m.contains("secret_derive.rs") && m.contains("KeyHolder")),
        "expected KeyHolder finding, got: {failures:?}"
    );

    // 2) Automated workspace audit: scan all exercises/*/src/**/*.rs with audit_parsed_verifiers
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let exercises_dir = manifest_dir
        .parent()
        .expect("ex-guard-kit must live directly under exercises/");

    let mut crate_dirs: Vec<PathBuf> = fs::read_dir(exercises_dir)
        .expect("read exercises/ dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("ex-"))
        })
        .collect();
    crate_dirs.sort();
    assert!(
        crate_dirs.len() >= 12,
        "expected at least 12 exercise crates under exercises/, found {}",
        crate_dirs.len()
    );

    let mut scanned_files = 0usize;
    let mut violations = Vec::new();
    for crate_dir in &crate_dirs {
        let src_dir = crate_dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let mut rs_files = Vec::new();
        collect_rs_files(&src_dir, &mut rs_files);
        for rs_file in rs_files {
            let raw = fs::read_to_string(&rs_file)
                .unwrap_or_else(|e| panic!("failed reading {}: {e}", rs_file.display()));
            let parsed = ParsedSource::parse(&raw)
                .unwrap_or_else(|e| panic!("failed parsing {}: {e}", rs_file.display()));
            let findings = audit_parsed_verifiers(&parsed);
            let is_ex09_starter_stub = rs_file
                .to_string_lossy()
                .replace('\\', "/")
                .ends_with("exercises/ex-09-constant-time/src/lib.rs");
            for finding in findings {
                // `ex-09-constant-time/src/lib.rs::SecretBuf` is an intentionally broken starter
                // exercise stub whose `Drop` body is a TODO for the learner.
                if is_ex09_starter_stub
                    && finding.item_name == "SecretBuf"
                    && finding.kind == ex_guard_kit::VerifierAuditKind::MissingSecretDropScrubbing
                {
                    continue;
                }
                violations.push(format!(
                    "{}: [{:?}] {} — {}",
                    rs_file.display(),
                    finding.kind,
                    finding.item_name,
                    finding.detail
                ));
            }
            scanned_files += 1;
        }
    }

    assert!(
        scanned_files >= 12,
        "expected to audit at least 12 source files, scanned {scanned_files}"
    );
    assert!(
        violations.is_empty(),
        "workspace audit_parsed_verifiers found violations:\n{}",
        violations.join("\n")
    );
}

fn test_single_pass_parse_and_sealed_mod_supertrait() {
    // 1) التحقق من التحليل الأحادي (Single-Pass Parse) عبر ParsedSource::__parse_call_count()
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_single_pass");
    let drills_dir = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    let single_pass_src = r#"
pub unsafe fn read_word(ptr: *const u32) -> u32 {
    // SAFETY: المؤشر صالح ومُحاذى لـ u32.
    unsafe { core::ptr::read_volatile(ptr) }
}
"#;
    fs::write(drills_dir.join("single_pass.rs"), single_pass_src).unwrap();

    let contract = DrillContract::new("single_pass.rs")
        .require_unsafe_fn("read_word")
        .require_call_in_unsafe_block("read_word", "read_volatile")
        .require_unsafe_safety_comments();

    let before = ParsedSource::__parse_call_count();
    let failures = DrillSuite::new("single_pass_parse_suite", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver_contract(
            contract,
            "single_pass_crate",
            false,
            "fn main() { let val = 42u32; assert_eq!(unsafe { single_pass_crate::read_word(&raw const val) }, 42); }\n",
        )
        .run_collecting_errors();
    let after = ParsedSource::__parse_call_count();

    assert!(
        failures.is_empty(),
        "single-pass drill must pass cleanly, got: {failures:?}"
    );
    assert_eq!(
        after - before,
        1,
        "DrillSuite must invoke syn::parse_file exactly once per drill file (delta = {})",
        after - before
    );

    // 2) private `mod sealed` و qualified supertrait في has_trait_with_supertrait و sealed_typestate
    let valid_sealed_variants = [
        r#"
        mod sealed { pub trait Sealed {} }
        pub trait State: sealed::Sealed {}
        "#,
        r#"
        mod sealed { pub trait Sealed {} }
        pub trait State: self::sealed::Sealed {}
        "#,
        r#"
        mod sealed { pub trait Sealed {} }
        pub trait State: crate::sealed::Sealed {}
        "#,
        r#"
        mod sealed { pub trait Sealed {} }
        use sealed::Sealed;
        pub trait State: Sealed {}
        "#,
    ];
    for src in valid_sealed_variants {
        let p = ParsedSource::parse(src).unwrap();
        assert!(
            p.has_private_mod_with_pub_trait("sealed", "Sealed"),
            "valid private mod sealed must pass: {src}"
        );
        assert!(
            p.has_trait_with_supertrait("State", "sealed::Sealed"),
            "qualified supertrait must match: {src}"
        );
    }

    for bad_mod_src in [
        "pub mod sealed { pub trait Sealed {} }\npub trait State: sealed::Sealed {}",
        "pub(crate) mod sealed { pub trait Sealed {} }\npub trait State: sealed::Sealed {}",
        "mod sealed { trait Sealed {} }\npub trait State: sealed::Sealed {}",
        "pub trait State {}",
    ] {
        let p = ParsedSource::parse(bad_mod_src).unwrap();
        assert!(
            !p.has_private_mod_with_pub_trait("sealed", "Sealed"),
            "public or non-pub-trait mod sealed must be rejected: {bad_mod_src}"
        );
    }

    let ts_contract = DrillContract::new("typestate_drill.rs").sealed_typestate(
        &["Init", "Ready"],
        Some(("Phase", "sealed::Sealed")),
        "Machine",
        &["id", "_state"],
        true,
    );
    let ts_valid = r#"
mod machine {
    mod sealed { pub trait Sealed {} }
    pub struct Init(());
    pub struct Ready(());
    impl sealed::Sealed for Init {}
    impl sealed::Sealed for Ready {}
    pub trait Phase: sealed::Sealed {}
    impl Phase for Init {}
    impl Phase for Ready {}
    pub struct Machine<S: Phase> { id: u64, _state: core::marker::PhantomData<S> }
}
"#;
    assert!(
        ts_contract.verify(ts_valid).is_ok(),
        "valid sealed_typestate must pass: {:?}",
        ts_contract.verify(ts_valid)
    );
    ts_contract.assert_rejects_bypasses(&[
        (
            "pub mod sealed bypass",
            &ts_valid.replace("mod sealed {", "pub mod sealed {"),
        ),
        (
            "pub(crate) mod sealed bypass",
            &ts_valid.replace("mod sealed {", "pub(crate) mod sealed {"),
        ),
        (
            "flattened struct bypass",
            r#"
mod sealed { pub trait Sealed {} }
pub struct Init(());
pub struct Ready(());
impl sealed::Sealed for Init {}
impl sealed::Sealed for Ready {}
pub trait Phase: sealed::Sealed {}
impl Phase for Init {}
impl Phase for Ready {}
pub struct Machine<S: Phase> { id: u64, _state: core::marker::PhantomData<S> }
"#,
        ),
    ]);
}

fn test_builtin_non_executing_macros_and_unsafe_block_contract() {
    // 3) تجاهل الماكروز المدمجة غير المنفِّذة (stringify!/concat!/env!)
    let stringify_macro_src = r#"
macro_rules! fake_metric {
    ($v:expr) => {
        let _ = stringify!($crate::render_metric($v));
    };
}

unsafe fn spoof_call(ptr: *const u32) -> u32 {
    let _ = stringify!(core::ptr::read_volatile(ptr));
    let _ = concat!("read_volatile", "(ptr)");
    unsafe {
        let _ = stringify!(ptr.read_volatile());
    }
    0
}
"#;
    let p_str = ParsedSource::parse(stringify_macro_src).unwrap();
    assert!(
        !p_str.macro_rules_contains_tokens("fake_metric", &["$", "crate", "::", "render_metric"]),
        "stringify!($crate::render_metric) must NOT satisfy macro_rules_contains_tokens"
    );
    assert!(
        p_str.macro_rules_contains_tokens("fake_metric", &["stringify", "!"]),
        "matching stringify! itself must still succeed"
    );
    let spoof_body = p_str.fn_body("spoof_call").unwrap();
    assert_eq!(
        spoof_body.count_calls("read_volatile"),
        0,
        "stringify!/concat! must not count as read_volatile calls"
    );
    assert!(
        !spoof_body.contains_call_in_unsafe_block("read_volatile"),
        "stringify! inside unsafe block must not satisfy contains_call_in_unsafe_block"
    );

    // 4) DrillContract::require_call_in_unsafe_block يرفض unsafe {} الوهمي
    let unsafe_contract = DrillContract::new("mmio.rs")
        .require_unsafe_fn("mmio_read")
        .require_call_in_unsafe_block("mmio_read", "read_volatile");
    let valid_mmio = r#"
unsafe fn mmio_read(addr: *const u32) -> u32 {
    // SAFETY: العنوان صالح ومُحاذى.
    unsafe { core::ptr::read_volatile(addr) }
}
"#;
    assert!(unsafe_contract.verify(valid_mmio).is_ok());
    unsafe_contract.assert_rejects_bypasses(&[
        (
            "decoy empty unsafe block",
            r#"
unsafe fn mmio_read(addr: *const u32) -> u32 {
    // SAFETY: كتلة فارغة.
    unsafe {}
    core::ptr::read_volatile(addr)
}
"#,
        ),
        (
            "stringify inside unsafe block",
            r#"
unsafe fn mmio_read(addr: *const u32) -> u32 {
    // SAFETY: نص فقط.
    unsafe { let _ = stringify!(core::ptr::read_volatile(addr)); }
    0
}
"#,
        ),
    ]);
}

fn test_where_self_sized_and_trait_impl_with_type_arg() {
    // 5) الدوال الدلالية الجديدة: has_where_self_sized و has_trait_impl_with_type_arg
    //    و has_any_mut_reborrow و has_disjoint_mut_slice_pattern و has_non_wildcard_slice_split
    let sized_src = r#"
trait Factory {
    fn from_env() -> Self where Self: core::marker::Sized { todo!() }
    fn from_std() -> Self where Self: std::marker::Sized { todo!() }
    fn from_bare() -> Self where Self: Sized { todo!() }
    fn no_sized(&self) {}
}
"#;
    let p_sized = ParsedSource::parse(sized_src).unwrap();
    assert!(p_sized.fn_body("from_env").unwrap().has_where_self_sized());
    assert!(p_sized.fn_body("from_std").unwrap().has_where_self_sized());
    assert!(p_sized.fn_body("from_bare").unwrap().has_where_self_sized());
    assert!(!p_sized.fn_body("no_sized").unwrap().has_where_self_sized());

    let from_src = r#"
impl From<std::num::ParseIntError> for PortError {
    fn from(_: std::num::ParseIntError) -> Self { todo!() }
}
impl From<String> for OtherError {
    fn from(_: String) -> Self { todo!() }
}
"#;
    let p_from = ParsedSource::parse(from_src).unwrap();
    assert!(p_from.has_trait_impl_with_type_arg("From", "ParseIntError", "PortError"));
    assert!(!p_from.has_trait_impl_with_type_arg("From", "String", "PortError"));
    assert!(!p_from.has_trait_impl_with_type_arg("From", "ParseIntError", "OtherError"));

    let reborrow_src = r#"
fn renamed_reborrow(log_ref: &mut String) {
    let sub: &mut String = &mut *log_ref;
    sub.push('a');
}
fn shared_only(log_ref: &mut String) {
    let _sub: &String = &*log_ref;
}
"#;
    let p_reb = ParsedSource::parse(reborrow_src).unwrap();
    assert!(
        p_reb
            .fn_body("renamed_reborrow")
            .unwrap()
            .has_any_mut_reborrow()
    );
    assert!(!p_reb.fn_body("shared_only").unwrap().has_any_mut_reborrow());

    let slice_src = r#"
fn ref_mut_pattern(scores: &mut [u32]) {
    if let [ref mut a, ref mut b, ..] = scores {
        *a += *b;
    }
}
fn valid_split(scores: &mut [u32]) {
    let (left, right) = scores.split_at_mut(1);
    left[0] += right[0];
}
fn valid_split_first(scores: &mut [u32]) {
    let Some((first, rest)) = scores.split_first_mut() else { return; };
    *first += rest[0];
}
fn discarded_split(scores: &mut [u32]) {
    let _ = scores.split_at_mut(0);
}
fn wildcard_tuple_split(scores: &mut [u32]) {
    let (_, _) = scores.split_at_mut(0);
}
fn bare_stmt_split(scores: &mut [u32]) {
    scores.split_at_mut(0);
}
"#;
    let p_slice = ParsedSource::parse(slice_src).unwrap();
    assert!(
        p_slice
            .fn_body("ref_mut_pattern")
            .unwrap()
            .has_disjoint_mut_slice_pattern("scores", 2)
    );
    let split_apis = &["split_at_mut", "split_first_mut", "get_disjoint_mut"];
    assert!(
        p_slice
            .fn_body("valid_split")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
    assert!(
        p_slice
            .fn_body("valid_split_first")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
    assert!(
        !p_slice
            .fn_body("discarded_split")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
    assert!(
        !p_slice
            .fn_body("wildcard_tuple_split")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
    assert!(
        !p_slice
            .fn_body("bare_stmt_split")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
}

pub(super) fn run() {
    test_drill_suite_default_verifier_audit_and_workspace_scan();
    test_single_pass_parse_and_sealed_mod_supertrait();
    test_builtin_non_executing_macros_and_unsafe_block_contract();
    test_where_self_sized_and_trait_impl_with_type_arg();
}
