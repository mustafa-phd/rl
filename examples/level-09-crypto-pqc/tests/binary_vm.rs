#![cfg(test)]
#![forbid(unsafe_code)]

use level_09_crypto_pqc::binary_vm::ELF64_HEADER_LEN;

pub(crate) fn sample_elf64_le() -> Vec<u8> {
    // 64 (header) + 56 (1 Program Header) + 128 (2 Section Headers) = 248 bytes
    let mut elf = vec![0u8; 248];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // Little-Endian
    elf[6] = 1; // EI_VERSION = 1
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (PIE)
    elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // x86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version = EV_CURRENT (1)
    elf[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[40..48].copy_from_slice(&120u64.to_le_bytes()); // e_shoff
    elf[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes()); // e_ehsize = 64
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    elf[60..62].copy_from_slice(&2u16.to_le_bytes()); // e_shnum
    elf
}

#[path = "binary_vm/elf64_layout_tests.rs"]
mod elf64_layout_tests;
#[path = "binary_vm/elf64_tests.rs"]
mod elf64_tests;
#[path = "binary_vm/vm_tests.rs"]
mod vm_tests;
