//! الدرس 9.5: محلّلات الصيغ الثنائية المحصَّنة (`ELF64` و `PE`) وآلة بايت كود
//! محدودة الموارد (سقف الوقود `fuel`، سقف المكدس `MAX_STACK`، وحسابات `checked_*`)
//! تحت `#![forbid(unsafe_code)]` وبصفر تبعيات خارجية (`std` فقط).
//!
//! مقسَّمة إلى أربع وحدات فرعية متخصّصة وفق بنية Rust 2024:
//! - [`bounds`]: بدائيات التحقق من الحدود والقراءة الصفرية النسخ و[`BinaryParseError`].
//! - [`elf64`]: محلّل `ELF64` (`Elf64Header`، `Elf64ProgramHeader`، [`PhdrError`]).
//! - [`pe_coff`]: محلّل `PE/COFF` (`PeFormat`، `PeCoffHeader`، `parse_pe_signature`).
//! - [`vm`]: آلة البايت كود المحدودة الموارد ([`VerifiedProgram`]، [`VmOutput`]، `verify_jump_targets`، `run_vm`، [`VmError`]).

pub mod bounds;
pub mod elf64;
pub mod pe_coff;
pub mod vm;

pub use bounds::{BinaryParseError, HeaderParseScratch, slice_checked_region};
pub use elf64::{
    ELF64_HEADER_LEN, ELF64_PAGE_SIZE, ELF64_PHDR_MIN_SIZE, ELF64_SHDR_MIN_SIZE, Elf64Header,
    Elf64ProgramHeader, PF_R, PF_W, PF_X, PN_XNUM, PT_GNU_RELRO, PT_GNU_STACK, PT_LOAD, PhdrError,
    ResolvedElf64TableCounts, SHN_LORESERVE, SHN_XINDEX, parse_elf64_header,
    parse_elf64_program_headers, parse_elf64_program_headers_into,
};
pub use pe_coff::{
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, PE_COFF_HEADER_LEN,
    PE_DOS_HEADER_MIN_LEN, PE_MAX_SECTIONS, PE_SECTION_HEADER_LEN, PE32_OPTIONAL_HEADER_MIN_LEN,
    PE32_OPTIONAL_MAGIC, PE32_PLUS_OPTIONAL_HEADER_MIN_LEN, PE32_PLUS_OPTIONAL_MAGIC, PeCoffHeader,
    PeFormat, PeOptionalHeader, PeSectionError, PeSectionHeader, parse_pe_coff_header,
    parse_pe_section_headers, parse_pe_section_headers_into, parse_pe_signature,
};
pub use vm::{
    CAP_EMIT, MAX_CODE_LEN, MAX_EMIT, MAX_MEM, MAX_STACK, OP_ADD, OP_DIV, OP_HALT, OP_HOST_EMIT,
    OP_JMP, OP_JNZ, OP_JZ, OP_LOAD, OP_MUL, OP_PUSH_I64, OP_PUSH_U8, OP_STORE, OP_SUB,
    VerifiedProgram, VmError, VmOutput, run_vm, verify_jump_targets,
};
