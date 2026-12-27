//! أهداف الاختبار العشوائي التفاضلي والمهيكَل لمحلّل الصيغة الثنائية (`ELF64`)
//! وآلة الشيفرة الوسيطة المحدودة الموارد (`level-09-crypto-pqc::binary_vm`).
//!
//! مقسَّمة إلى ثلاث وحدات فرعية متخصّصة وفق بنية Rust 2024:
//! - `oracles_elf64`: الأوراكل التفاضلية المستقلة لمحلّل `ELF64`.
//! - [`fuzz_elf64`]: التحليل التفاضلي المشترك ومخازن `HeaderParseScratch` وطفرات `ELF64` المهيكَلة.
//! - [`fuzz_vm`]: تعليمات آلة الشيفرة الوسيطة المهيكَلة وأهداف تشغيلها ([`VmInsn`]، [`fuzz_vm_structured`]، [`fuzz_run_vm`]).

mod elf64_builder;
pub mod fuzz_elf64;
pub mod fuzz_vm;
mod oracles_elf64;

pub use fuzz_elf64::{
    Elf64PhdrMutation, fuzz_differential_binary, fuzz_elf64_phdrs_structured, fuzz_parse_binary,
    fuzz_parse_elf64_program_headers_parity, fuzz_slice_checked_region,
};
pub use fuzz_vm::{
    VmInsn, encode_vm_program, fuzz_run_vm, fuzz_run_vm_with_params, fuzz_vm_structured,
};
