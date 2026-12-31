use level_09_fuzz::{
    fuzz_envelope_encryption, fuzz_hkdf_sha256, fuzz_hmac_framing, fuzz_ml_dsa_65,
    fuzz_ml_kem_768_decapsulate, fuzz_pqc_kdf,
};
use rl_alloc_counter::AllocDelta;

use super::ALLOC;

pub(crate) fn assert_pqc_hkdf_hmac_and_envelope_fuzz_budgets() {
    // 1) fuzz_pqc_kdf
    let pqc_kdf_input = vec![0x3Au8; 96];
    fuzz_pqc_kdf(&pqc_kdf_input);
    ALLOC.assert_max_allocs("fuzz_pqc_kdf steady-state", AllocDelta::new(8, 0), || {
        fuzz_pqc_kdf(&pqc_kdf_input)
    });

    // 2) fuzz_hkdf_sha256
    let hkdf_input = vec![0x4Bu8; 80];
    fuzz_hkdf_sha256(&hkdf_input);
    ALLOC.assert_max_allocs("fuzz_hkdf_sha256 steady-state", AllocDelta::new(8, 0), || {
        fuzz_hkdf_sha256(&hkdf_input)
    });

    // 3) fuzz_hmac_framing
    let hmac_input = vec![0x5Cu8; 80];
    fuzz_hmac_framing(&hmac_input);
    ALLOC.assert_max_allocs("fuzz_hmac_framing steady-state", AllocDelta::new(4, 0), || {
        fuzz_hmac_framing(&hmac_input)
    });

    // 4) fuzz_ml_dsa_65
    let dsa_input = vec![0x6Du8; 96];
    fuzz_ml_dsa_65(&dsa_input);
    ALLOC.assert_max_allocs("fuzz_ml_dsa_65 steady-state", AllocDelta::new(16, 0), || {
        fuzz_ml_dsa_65(&dsa_input)
    });

    // 5) fuzz_ml_kem_768_decapsulate
    let kem_input = vec![0x7Eu8; 1120];
    fuzz_ml_kem_768_decapsulate(&kem_input);
    ALLOC.assert_max_allocs(
        "fuzz_ml_kem_768_decapsulate steady-state",
        AllocDelta::new(8, 0),
        || fuzz_ml_kem_768_decapsulate(&kem_input),
    );

    // 6) fuzz_envelope_encryption
    let env_input = vec![0x8Fu8; 96];
    fuzz_envelope_encryption(&env_input);
    ALLOC.assert_max_allocs(
        "fuzz_envelope_encryption steady-state",
        AllocDelta::new(32, 0),
        || fuzz_envelope_encryption(&env_input),
    );
}
