//! الدرس 9.5: محلّل الصيغة الثنائية المحصَّن (`ELF64`) وآلة شيفرة وسيطة
//! محدودة الموارد (سقف الوقود `fuel`، سقف المكدس `MAX_STACK`، وحسابات `checked_*`)
//! تحت `#![forbid(unsafe_code)]` وبصفر تبعيات خارجية (`std` فقط).
//!
//! مقسَّمة إلى ثلاث وحدات فرعية متخصّصة وفق بنية Rust 2024:
//! - [`bounds`]: بدائيات التحقق من الحدود والقراءة الصفرية النسخ و[`BinaryParseError`].
//! - [`elf64`]: محلّل `ELF64` (`Elf64Header`، `Elf64ProgramHeader`، [`PhdrError`]).
//! - [`vm`]: آلة الشيفرة الوسيطة المحدودة الموارد ([`VerifiedProgram`]، [`VmOutput`]، `verify_jump_targets`، `run_vm`، [`VmError`]).

pub mod bounds;
pub mod elf64;
pub mod vm;

pub use bounds::{BinaryParseError, Endianness, HeaderParseScratch, slice_checked_region};
pub use elf64::{
    ELF64_HEADER_LEN, ELF64_PAGE_SIZE, ELF64_PHDR_MIN_SIZE, ELF64_SHDR_MIN_SIZE, Elf64Header,
    Elf64ProgramHeader, PF_R, PF_W, PF_X, PN_XNUM, PT_GNU_RELRO, PT_GNU_STACK, PT_LOAD, PhdrError,
    ResolvedElf64TableCounts, SHN_LORESERVE, SHN_XINDEX, parse_elf64_header,
    parse_elf64_program_headers, parse_elf64_program_headers_into,
};
pub use vm::{
    CAP_EMIT, MAX_CODE_LEN, MAX_EMIT, MAX_MEM, MAX_STACK, OP_ADD, OP_DIV, OP_HALT, OP_HOST_EMIT,
    OP_JMP, OP_JNZ, OP_JZ, OP_LOAD, OP_MUL, OP_PUSH_I64, OP_PUSH_U8, OP_STORE, OP_SUB,
    VerifiedProgram, VmError, VmOutput, run_vm, verify_jump_targets,
};
