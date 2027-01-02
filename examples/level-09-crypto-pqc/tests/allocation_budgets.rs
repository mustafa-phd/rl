#![cfg(test)]
#![forbid(unsafe_code)]

rl_alloc_counter::allocation_budget_suite! {
    modules {
        #[path = "allocation_budgets/aead.rs"]
        mod aead;
        #[path = "allocation_budgets/framing_and_vm.rs"]
        mod framing_and_vm;
        #[path = "allocation_budgets/pqc.rs"]
        mod pqc;
        #[path = "allocation_budgets/tokens.rs"]
        mod tokens;
    }
    /// Runs all level-09-crypto-pqc allocation budget assertions in a single test thread so the
    /// global `CountingAllocator` observes deterministic counts without parallel test noise.
    runner framing_allocation_budgets {
        framing_and_vm::assert_quic_varint_zero_allocs,
        framing_and_vm::assert_frame_decoder_zero_allocs,
        framing_and_vm::assert_binary_vm_zero_allocs,
        framing_and_vm::assert_binary_header_parsers_and_display_zero_allocs,
        aead::assert_aead_in_place_zero_allocs,
        aead::assert_oneshot_in_place_zero_allocs,
        aead::assert_envelope_aad_zero_allocs,
        pqc::assert_pqc_kem_dsa_and_hybrid_kdf_budgets,
        tokens::assert_tokens_zero_copy_and_paseto_into_budgets,
    }
}
