#[cfg(all(feature = "safety", feature = "taint"))]
mod ast_basic;
#[cfg(feature = "safety")]
mod ast_types_and_traits;
mod bypass_combinators;
#[cfg(all(feature = "safety", feature = "taint"))]
mod cfg_and_safety;
#[cfg(all(
    feature = "safety",
    feature = "streaming",
    feature = "taint",
    feature = "verifier-audit"
))]
mod contracts_and_drills;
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
mod taint_and_branchless;
#[cfg(all(feature = "safety", feature = "taint"))]
mod wave16_shadow_and_pae;
#[cfg(all(feature = "safety", feature = "taint"))]
mod wave3a_regressions;
#[cfg(all(feature = "safety", feature = "taint"))]
mod wave6a_regressions;
#[cfg(all(feature = "safety", feature = "taint"))]
mod wave8b_regressions;
#[cfg(all(feature = "safety", feature = "taint"))]
mod wave9c_regressions;
#[cfg(all(feature = "safety", feature = "taint"))]
mod wave9d_regressions;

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
    wave3a_regressions::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    wave6a_regressions::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    wave8b_regressions::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    wave9c_regressions::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    wave9d_regressions::run();
    #[cfg(all(feature = "safety", feature = "taint"))]
    wave16_shadow_and_pae::run();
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
