use rl_snippet_harness::SnippetSpec;

pub fn specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l111_fast_xor",
            "01-reverse-engineering-and-assembly.md",
            &["pub fn fast_xor(buf: &mut [u8], mut key: u8)"],
        ),
        SnippetSpec::new(
            "l112_ext_zeroizing_lease",
            "02-memory-mitigations-and-side-channels.md",
            &[
                "struct ZeroizingLease<'a> {",
                "stack_buf_primitives::volatile_zeroize",
            ],
        )
        .with_replacements(&[
            (
                "struct ZeroizingLease<'a> {",
                "pub(crate) struct ZeroizingLease<'a> {",
            ),
            (
                "    bytes: &'a mut [u8],",
                "    pub(crate) bytes: &'a mut [u8],",
            ),
        ]),
        SnippetSpec::new(
            "l113_ext_hmac_vault_mod",
            "03-secure-transport-and-hardware-keys.md",
            &["mod vault {", "pub struct HmacVault {"],
        )
        .with_replacements(&[
            ("mod vault {", "pub(crate) mod vault {"),
            (
                "fn main() -> Result<(), vault::VaultError>",
                "pub(crate) fn demo() -> Result<(), vault::VaultError>",
            ),
        ]),
        SnippetSpec::new(
            "l113_ext_rate_limited_vault",
            "03-secure-transport-and-hardware-keys.md",
            &["pub struct RateLimitedVault<V: zeroize::ZeroizeOnDrop>"],
        ),
        SnippetSpec::new(
            "l113_ext_hmac_vault_verify",
            "03-secure-transport-and-hardware-keys.md",
            &["fn compute_mac(", "fn verify("],
        )
        .with_replacements(&[
            ("enum VaultError {", "pub(crate) enum VaultError {"),
            ("struct VaultKeyRef {", "pub(crate) struct VaultKeyRef {"),
            ("    slot_id: u32,", "    pub(crate) slot_id: u32,"),
            (
                "    label: &'static str,",
                "    pub(crate) label: &'static str,",
            ),
            ("struct HmacVault {", "pub(crate) struct HmacVault {"),
            ("    key: [u8; 32],", "    pub(crate) key: [u8; 32],"),
            ("fn compute_mac(", "pub(crate) fn compute_mac("),
            ("fn verify(", "pub(crate) fn verify("),
        ]),
        SnippetSpec::new(
            "l113_ext_rate_limited_hsm",
            "03-secure-transport-and-hardware-keys.md",
            &[
                "struct RateLimitedHsm {",
                "fn enforces_signing_rate_limit()",
            ],
        )
        .with_replacements(&[
            ("enum HsmError {", "pub(crate) enum HsmError {"),
            (
                "struct RateLimitedHsm {",
                "pub(crate) struct RateLimitedHsm {",
            ),
            ("    key: [u8; 32],", "    pub(crate) key: [u8; 32],"),
            ("    ops: u32,", "    pub(crate) ops: u32,"),
            ("    max_ops: u32,", "    pub(crate) max_ops: u32,"),
            ("fn sign(", "pub(crate) fn sign("),
        ]),
        SnippetSpec::new(
            "l115_ext_ed25519_gate",
            "05-supply-chain-sbom-slsa-and-observability.md",
            &["pub mod gate {", "pub fn attest("],
        ),
        SnippetSpec::new(
            "l115_ext_ed25519_policy",
            "05-supply-chain-sbom-slsa-and-observability.md",
            &["struct TrustedRootPolicy<'a> {", "fn demo_policy()"],
        )
        .with_replacements(&[
            ("enum PolicyError {", "pub(crate) enum PolicyError {"),
            (
                "struct TrustedRootPolicy<'a> {",
                "pub(crate) struct TrustedRootPolicy<'a> {",
            ),
            (
                "    trusted_issuer: &'a str,",
                "    pub(crate) trusted_issuer: &'a str,",
            ),
            (
                "    verifying_key: VerifyingKey,",
                "    pub(crate) verifying_key: VerifyingKey,",
            ),
            ("fn frame_pair(", "pub(crate) fn frame_pair("),
            ("fn verify(", "pub(crate) fn verify("),
        ]),
    ]
}
