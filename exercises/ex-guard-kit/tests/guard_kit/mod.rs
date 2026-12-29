#[cfg(all(feature = "safety", feature = "taint"))]
mod alias_and_shadow_regressions;
#[cfg(all(feature = "safety", feature = "taint"))]
mod ast_basic;
#[cfg(feature = "safety")]
mod ast_types_and_traits;
mod bypass_combinators;
#[cfg(all(feature = "safety", feature = "taint"))]
mod cfg_and_safety;
#[cfg(all(feature = "safety", feature = "taint"))]
mod contract_and_safety_regressions;
#[cfg(all(
    feature = "safety",
    feature = "streaming",
    feature = "taint",
    feature = "verifier-audit"
))]
mod contracts_and_drills;
#[cfg(all(feature = "safety", feature = "taint"))]
mod ct_and_branchless_regressions;
mod enum_variant_injection;
#[cfg(all(feature = "safety", feature = "taint"))]
mod hardening_regressions;
mod hygiene;
#[cfg(feature = "lifetime-audit")]
mod lifetime_audit;
#[cfg(feature = "mmio-guard")]
mod mmio_guard;
#[cfg(feature = "taint")]
mod positional_secret_ct;
#[cfg(feature = "mmio-guard")]
mod rust2024_and_l10_regressions;
#[cfg(all(feature = "safety", feature = "taint"))]
mod shadow_and_pae_regressions;
#[cfg(all(feature = "safety", feature = "taint"))]
mod taint_and_branchless;
#[cfg(all(feature = "safety", feature = "taint"))]
mod taint_and_cfg_regressions;
#[cfg(all(feature = "safety", feature = "taint"))]
mod zeroize_and_verifier_regressions;

pub fn run_all() {
    #[cfg(all(feature = "safety", feature = "taint"))]
    ast_basic::run();
    #[cfg(feature = "safety")]
    ast_types_and_traits::run();
    bypass_combinators::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    cfg_and_safety::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    hardening_regressions::run();
    #[cfg(feature = "lifetime-audit")]
    lifetime_audit::run();
    #[cfg(feature = "mmio-guard")]
    mmio_guard::run();
    #[cfg(feature = "taint")]
    positional_secret_ct::run();
    #[cfg(feature = "mmio-guard")]
    rust2024_and_l10_regressions::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    taint_and_branchless::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    contract_and_safety_regressions::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    alias_and_shadow_regressions::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    taint_and_cfg_regressions::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    ct_and_branchless_regressions::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    zeroize_and_verifier_regressions::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    shadow_and_pae_regressions::run();
    #[cfg(all(
        feature = "safety",
        feature = "streaming",
        feature = "taint",
        feature = "verifier-audit"
    ))]
    contracts_and_drills::run();
    enum_variant_injection::run();
    hygiene::run();
}
