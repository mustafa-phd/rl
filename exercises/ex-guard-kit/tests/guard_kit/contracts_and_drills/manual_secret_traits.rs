use ex_guard_kit::VerifierAuditKind;

fn kinds_and_traits(src: &str) -> Vec<(VerifierAuditKind, String, Vec<String>)> {
    ex_guard_kit::audit_verifier_sealing(src)
        .expect("test snippet must parse")
        .into_iter()
        .filter(|f| f.kind != VerifierAuditKind::MissingSecretDropScrubbing)
        .map(|f| (f.kind, f.item_name, f.forbidden_derives))
        .collect()
}

fn test_manual_secret_copy_and_clone_auditing() {
    // 1) Manual Copy / Clone on owned raw secret struct and *Verifier struct must be flagged
    let owned_copy_clone = r#"
mod sealed { pub trait Sealed {} }
pub trait TokenVerifier: sealed::Sealed { fn ok(&self) -> bool; }

pub struct RawSecretKey {
    secret_key: [u8; 32],
}
impl Copy for RawSecretKey {}
impl Clone for RawSecretKey {
    fn clone(&self) -> Self { *self }
}

pub struct LiveTokenVerifier {
    key_material: [u8; 32],
}
impl sealed::Sealed for LiveTokenVerifier {}
impl TokenVerifier for LiveTokenVerifier {
    fn ok(&self) -> bool { true }
}
impl Clone for LiveTokenVerifier {
    fn clone(&self) -> Self { Self { key_material: self.key_material } }
}
"#;
    let findings = kinds_and_traits(owned_copy_clone);
    assert_eq!(
        findings,
        vec![
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "RawSecretKey".to_owned(),
                vec!["Copy".to_owned()],
            ),
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "RawSecretKey".to_owned(),
                vec!["Clone".to_owned()],
            ),
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "LiveTokenVerifier".to_owned(),
                vec!["Clone".to_owned()],
            ),
        ],
        "manual Copy/Clone on owned secret struct and *Verifier must be flagged"
    );

    // 2) Manual Copy / Clone on borrowed-only secret struct (&[u8] / &str) must be allowed
    let borrowed_copy_clone = r#"
pub struct BorrowedToken<'a> {
    secret: &'a [u8],
    bearer_token: &'a str,
}
impl Copy for BorrowedToken<'_> {}
impl Clone for BorrowedToken<'_> {
    fn clone(&self) -> Self { *self }
}
"#;
    assert!(
        kinds_and_traits(borrowed_copy_clone).is_empty(),
        "manual Copy/Clone on borrowed-only secret struct must be allowed"
    );
}

fn test_manual_secret_debug_auditing() {
    // 3) Unredacted manual Debug (debug_struct, write!, destructuring, tuple .0, self alias)
    let unredacted_debug_cases = [
        (
            "debug_struct field",
            r#"
pub struct ApiKey { secret_key: [u8; 32] }
impl core::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApiKey").field("secret_key", &self.secret_key).finish()
    }
}
"#,
        ),
        (
            "write! macro",
            r#"
pub struct ApiKey { secret_key: [u8; 32] }
impl core::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self.secret_key)
    }
}
"#,
        ),
        (
            "destructuring secret field",
            r#"
pub struct ApiKey { secret_key: [u8; 32] }
impl core::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Self { secret_key } = self;
        write!(f, "{:?}", secret_key)
    }
}
"#,
        ),
        (
            "tuple struct .0",
            r#"
pub struct SecretToken(pub [u8; 32]);
impl core::fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("SecretToken").field(&self.0).finish()
    }
}
"#,
        ),
        (
            "self alias",
            r#"
pub struct ApiKey { secret_key: [u8; 32] }
impl core::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let this = self;
        write!(f, "{:?}", this.secret_key)
    }
}
"#,
        ),
    ];
    for (label, src) in unredacted_debug_cases {
        let f = kinds_and_traits(src);
        assert_eq!(
            f.len(),
            1,
            "unredacted manual Debug ({label}) must produce exactly 1 finding: {f:?}"
        );
        assert_eq!(f[0].0, VerifierAuditKind::ForbiddenSecretTraitImpl);
        assert_eq!(f[0].2, vec!["Debug".to_owned()]);
    }

    // 4) Redacted manual Debug (omitting secret fields / metadata-only .len() / wildcard pat)
    let redacted_debug = r#"
pub struct ApiKey {
    label: String,
    secret_key: [u8; 32],
}
impl core::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Self { label, secret_key: _ } = self;
        f.debug_struct("ApiKey")
            .field("label", label)
            .field("len", &self.secret_key.len())
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}
"#;
    assert!(
        kinds_and_traits(redacted_debug).is_empty(),
        "properly redacted manual Debug must not be flagged"
    );
}

fn test_manual_secret_partial_eq_auditing() {
    // 5) Short-circuit manual PartialEq variants
    let unsafe_partial_eq_cases = [
        (
            "binary ==",
            r#"
pub struct SecretKey { secret_key: [u8; 32] }
impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool { self.secret_key == other.secret_key }
}
"#,
        ),
        (
            "binary !=",
            r#"
pub struct SecretKey { secret_key: [u8; 32] }
impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool { !(self.secret_key != other.secret_key) }
}
"#,
        ),
        (
            "method .eq",
            r#"
pub struct SecretKey { secret_key: [u8; 32] }
impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool { self.secret_key.eq(&other.secret_key) }
}
"#,
        ),
        (
            "qualified PartialEq::eq",
            r#"
pub struct SecretKey { secret_key: [u8; 32] }
impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        core::cmp::PartialEq::eq(&self.secret_key, &other.secret_key)
    }
}
"#,
        ),
        (
            "as_bytes == and local binding",
            r#"
pub struct ApiPassword { password: String }
impl PartialEq for ApiPassword {
    fn eq(&self, other: &Self) -> bool {
        let a = self.password.as_bytes();
        let b = other.password.as_bytes();
        a == b
    }
}
"#,
        ),
        (
            "tuple destructuring ==",
            r#"
pub struct SecretToken(pub [u8; 32]);
impl PartialEq for SecretToken {
    fn eq(&self, other: &Self) -> bool {
        let (Self(a), Self(b)) = (self, other);
        a == b
    }
}
"#,
        ),
    ];
    for (label, src) in unsafe_partial_eq_cases {
        let f = kinds_and_traits(src);
        assert_eq!(
            f.len(),
            1,
            "short-circuit manual PartialEq ({label}) must produce 1 finding: {f:?}"
        );
        assert_eq!(f[0].0, VerifierAuditKind::ForbiddenSecretTraitImpl);
        assert_eq!(f[0].2, vec!["PartialEq".to_owned()]);
    }

    // 6) Constant-time manual PartialEq + Eq (including Eq declared before PartialEq) must pass
    let safe_ct_eq = r#"
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
pub struct SafeSecretKey { secret_key: [u8; 32] }
impl Eq for SafeSecretKey {}
impl PartialEq for SafeSecretKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.secret_key, &other.secret_key)
    }
}
"#;
    assert!(
        kinds_and_traits(safe_ct_eq).is_empty(),
        "constant-time PartialEq + Eq (even with Eq declared first) must be allowed"
    );
}

fn test_manual_secret_unbacked_eq_and_edge_cases() {
    // 7) Unbacked manual Eq (no PartialEq, unsafe PartialEq, or heterogeneous PartialEq<&[u8]>)
    let unbacked_eq_alone = r#"
pub struct UnbackedSecret { secret_key: [u8; 32] }
impl Eq for UnbackedSecret {}
"#;
    assert_eq!(
        kinds_and_traits(unbacked_eq_alone),
        vec![(
            VerifierAuditKind::ForbiddenSecretTraitImpl,
            "UnbackedSecret".to_owned(),
            vec!["Eq".to_owned()],
        )],
        "manual Eq without safe PartialEq must be flagged"
    );

    let unbacked_eq_heterogeneous = r#"
fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() }
pub struct HeteroSecret { secret_key: [u8; 32] }
impl PartialEq<&[u8]> for HeteroSecret {
    fn eq(&self, other: &&[u8]) -> bool { ct_eq(&self.secret_key, other) }
}
impl Eq for HeteroSecret {}
"#;
    assert_eq!(
        kinds_and_traits(unbacked_eq_heterogeneous),
        vec![(
            VerifierAuditKind::ForbiddenSecretTraitImpl,
            "HeteroSecret".to_owned(),
            vec!["Eq".to_owned()],
        )],
        "manual Eq backed only by PartialEq<&[u8]> (not Self) must be flagged"
    );

    let unbacked_eq_with_unsafe_peq = r#"
pub struct UnsafePair { secret_key: [u8; 32] }
impl PartialEq for UnsafePair {
    fn eq(&self, other: &Self) -> bool { self.secret_key == other.secret_key }
}
impl Eq for UnsafePair {}
"#;
    assert_eq!(
        kinds_and_traits(unbacked_eq_with_unsafe_peq),
        vec![
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "UnsafePair".to_owned(),
                vec!["PartialEq".to_owned()],
            ),
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "UnsafePair".to_owned(),
                vec!["Eq".to_owned()],
            ),
        ],
        "both unsafe PartialEq and unbacked Eq must be flagged"
    );

    // 8) Edge cases: impl before struct, generics/lifetimes, qualified paths, renamed imports
    let edge_cases = r#"
use core::marker::Copy as SecretCopyAlias;
use core::fmt::Debug as SecretDebugAlias;
use core::cmp::PartialEq as SecretPeqAlias;
use core::cmp::Eq as SecretEqAlias;

impl<'a, const N: usize> SecretCopyAlias for GenericSecret<'a, N> {}
impl<'a, const N: usize> SecretDebugAlias for GenericSecret<'a, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self.secret_key)
    }
}
impl<'a, const N: usize> SecretPeqAlias for GenericSecret<'a, N> {
    fn eq(&self, other: &Self) -> bool { self.secret_key == other.secret_key }
}
impl<'a, const N: usize> SecretEqAlias for GenericSecret<'a, N> {}

pub struct GenericSecret<'a, const N: usize> {
    _tag: &'a str,
    secret_key: [u8; N],
}
"#;
    assert_eq!(
        kinds_and_traits(edge_cases),
        vec![
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "GenericSecret".to_owned(),
                vec!["Copy".to_owned()],
            ),
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "GenericSecret".to_owned(),
                vec!["Debug".to_owned()],
            ),
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "GenericSecret".to_owned(),
                vec!["PartialEq".to_owned()],
            ),
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "GenericSecret".to_owned(),
                vec!["Eq".to_owned()],
            ),
        ],
        "impl-before-struct, generics/lifetimes, and renamed trait imports must all be caught"
    );
}

pub(super) fn run() {
    test_manual_secret_copy_and_clone_auditing();
    test_manual_secret_debug_auditing();
    test_manual_secret_partial_eq_auditing();
    test_manual_secret_unbacked_eq_and_edge_cases();
}
