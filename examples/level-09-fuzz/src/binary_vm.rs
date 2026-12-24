//! أهداف الاختبار العشوائي التفاضلي والمهيكَل لمحلّلات الصيغ الثنائية (`ELF64` و`PE/COFF`)
//! وآلة البايت كود المحدودة الموارد (`level-09-crypto-pqc::binary_vm`).
//!
//! مقسَّمة إلى خمس وحدات فرعية متخصّصة وفق بنية Rust 2024:
//! - `oracles_elf64`: الأوراكل التفاضلية المستقلة لمحلّل `ELF64`.
//! - `oracles_pe`: الأوراكل التفاضلية المستقلة لمحلّل `PE/COFF`.
//! - [`fuzz_elf64`]: التحليل التفاضلي المشترك ومخازن `HeaderParseScratch` وطفرات `ELF64` المهيكَلة.
//! - [`fuzz_pe`]: طفرات مقاطع `PE/COFF` المهيكَلة ([`PeSectionMutation`]، [`fuzz_pe_sections_structured`]).
//! - [`fuzz_vm`]: تعليمات آلة البايت كود المهيكَلة وأهداف تشغيلها ([`VmInsn`]، [`fuzz_vm_structured`]، [`fuzz_run_vm`]).

pub mod fuzz_elf64;
pub mod fuzz_pe;
pub mod fuzz_vm;
mod oracles_elf64;
mod oracles_pe;

pub use fuzz_elf64::{
    Elf64PhdrMutation, fuzz_differential_binary, fuzz_elf64_phdrs_structured, fuzz_parse_binary,
};
pub use fuzz_pe::{PeSectionMutation, fuzz_pe_sections_structured};
pub use fuzz_vm::{VmInsn, encode_vm_program, fuzz_run_vm, fuzz_vm_structured};
