//! عقود `DrillContract` والفحوص الذاتية السلبية لملفات `src/framing.rs` و`src/fuzzing.rs` و`src/binary_vm.rs`.

use ex_guard_kit::{DrillContract, FnBody, ParsedSource, reachable_local_helper_bodies};

const ROOT_FORBIDDEN_PANIC_MACROS: &[&str] = &[
    "panic",
    "unreachable",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "unimplemented",
];

const HELPER_FORBIDDEN_PANIC_MACROS: &[&str] = &[
    "panic",
    "unreachable",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "unimplemented",
    "todo",
];

fn check_single_body_panic_free_and_checked(
    parsed: &ParsedSource,
    body: &FnBody<'_>,
    label: &str,
    owner: &str,
    forbid_todo: bool,
) -> Result<(), String> {
    let forbidden_macros = if forbid_todo {
        HELPER_FORBIDDEN_PANIC_MACROS
    } else {
        ROOT_FORBIDDEN_PANIC_MACROS
    };
    if body.contains_any_macro_call(forbidden_macros) {
        return Err(format!(
            "انتهاك انعدام الانهيارات في `{label}`: يُمنع استدعاء ماكروز الانهيار (`panic!`/`unreachable!`/`assert*!`/`debug_assert*!`/`unimplemented!`) داخل `{owner}`."
        ));
    }
    if body.contains_call("split_at") || body.contains_call("copy_from_slice") {
        return Err(format!(
            "انتهاك انعدام الانهيارات في `{label}`: يُمنع استدعاء `split_at` أو `copy_from_slice` القابلتين للانهيار داخل `{owner}`؛ استخدم `split_at_checked(...)` أو `.get(...)` مع فحص الطول."
        ));
    }
    if body.has_index_expr() {
        return Err(format!(
            "انتهاك الفهرسة الآمنة في `{label}`: تُمنع الفهرسة المباشرة `[...]` القابلة للانهيار داخل `{owner}`؛ استخدم `.get(...)` أو `split_at_checked(...)`."
        ));
    }
    if body.has_as_cast_to_in_source(parsed, "usize") {
        return Err(format!(
            "انتهاك تحويل الإزاحات في `{label}`: يُمنع اقتطاع `as usize` (مباشرةً أو عبر مسار/اسم مستعار) داخل `{owner}`؛ استخدم `usize::try_from` أو `usize::from`."
        ));
    }
    if body.has_unchecked_arith_op() {
        return Err(format!(
            "انتهاك الحساب الآمن في `{label}`: يُمنع الحساب أو الإزاحة غير المفحوصة (`+`/`-`/`*`/`/`/`%`/`<<`/`>>`) داخل `{owner}`؛ استخدم `checked_*` أو `saturating_*`."
        ));
    }
    Ok(())
}

fn check_body_and_reachable_helpers(
    parsed: &ParsedSource,
    body: &FnBody<'_>,
    label: &str,
    owner: &str,
    exempt_helpers: &[&str],
) -> Result<(), String> {
    check_single_body_panic_free_and_checked(parsed, body, label, owner, false)?;
    for (helper_name, helper_body) in reachable_local_helper_bodies(parsed, body) {
        if exempt_helpers.contains(&helper_name.as_str()) {
            continue;
        }
        let helper_owner = format!("{owner} -> {helper_name}");
        check_single_body_panic_free_and_checked(parsed, &helper_body, label, &helper_owner, true)?;
    }
    Ok(())
}

pub(super) fn check_fn_panic_free_and_checked_excluding(
    parsed: &ParsedSource,
    label: &str,
    fn_names: &[&str],
    method_targets: &[(&str, &str)],
    exempt_helpers: &[&str],
) -> Result<(), String> {
    for &fn_name in fn_names {
        let body = parsed.unique_fn_body(label, fn_name)?;
        check_body_and_reachable_helpers(parsed, &body, label, fn_name, exempt_helpers)?;
    }
    for &(type_name, method_name) in method_targets {
        let body = parsed.unique_method_body(label, type_name, method_name)?;
        let owner = format!("{type_name}::{method_name}");
        check_body_and_reachable_helpers(parsed, &body, label, &owner, exempt_helpers)?;
    }
    Ok(())
}

fn check_fn_panic_free_and_checked(
    parsed: &ParsedSource,
    label: &str,
    fn_names: &[&str],
    method_targets: &[(&str, &str)],
) -> Result<(), String> {
    check_fn_panic_free_and_checked_excluding(parsed, label, fn_names, method_targets, &[])
}

pub(crate) fn framing_contract() -> DrillContract {
    DrillContract::new("src/framing.rs")
        .forbid_call("unwrap")
        .forbid_call("expect")
        .require_all_fields_private("FrameHeader", &["version", "flags", "payload_len"])
        .require_all_fields_private("BoundedFrame", &["header", "payload"])
        .custom(|parsed, _| {
            check_fn_panic_free_and_checked(
                parsed,
                "src/framing.rs",
                &[
                    "parse_bounded_frame",
                    "decode_quic_varint_raw",
                    "decode_quic_varint_canonical",
                    "parse_frame_stream",
                ],
                &[("BoundedFrame", "new")],
            )
        })
}

pub(crate) fn fuzzing_contract() -> DrillContract {
    DrillContract::new("src/fuzzing.rs")
        .forbid_call("unwrap")
        .forbid_call("expect")
        .custom(|parsed, _| {
            check_fn_panic_free_and_checked(
                parsed,
                "src/fuzzing.rs",
                &["fuzz_parse_tlv", "parse_crate_denylist"],
                &[
                    ("UnstructuredCursor", "take_u8"),
                    ("UnstructuredCursor", "take_u16_be"),
                    ("UnstructuredCursor", "take_bounded_bytes"),
                ],
            )
        })
}

pub(crate) fn binary_vm_contract() -> DrillContract {
    DrillContract::new("src/binary_vm.rs")
        .forbid_call("unwrap")
        .forbid_call("expect")
        .require_all_fields_private("CheckedProgram", &["0"])
        .custom(|parsed, _| parsed.assert_newtype_private("src/binary_vm.rs", "CheckedProgram"))
        .custom(|parsed, _| {
            check_fn_panic_free_and_checked(
                parsed,
                "src/binary_vm.rs",
                &[
                    "parse_elf64_magic_and_class",
                    "validate_elf64_program_headers",
                ],
                &[
                    ("CheckedProgram", "verify"),
                    ("Vm", "exec_bounded"),
                    ("Vm", "exec_verified"),
                ],
            )
        })
}

pub(super) fn assert_module_contract_self_checks() {
    assert_framing_self_checks();
    assert_framing_hardening_bypasses();
    assert_fuzzing_self_checks();
    assert_binary_vm_self_checks();
}

fn assert_framing_self_checks() {
    let contract = framing_contract();
    let valid = r#"
pub struct FrameHeader { version: u8, flags: u8, payload_len: u16 }
pub struct BoundedFrame<'a> { header: FrameHeader, payload: &'a [u8] }
impl<'a> BoundedFrame<'a> {
    pub const fn new(header: FrameHeader, payload: &'a [u8]) -> Result<Self, FrameError> {
        let _ = __ast_fragment_only;
        Ok(Self { header, payload })
    }
}
pub fn parse_bounded_frame<'a>(_i: &'a [u8]) -> Result<(BoundedFrame<'a>, &'a [u8]), FrameError> { let _ = __ast_fragment_only; todo!() }
pub fn decode_quic_varint_raw(_i: &[u8]) -> Result<(u64, &[u8]), QuicVarintError> { let _ = __ast_fragment_only; todo!() }
pub fn decode_quic_varint_canonical(_i: &[u8]) -> Result<(u64, &[u8]), QuicVarintError> { let _ = __ast_fragment_only; todo!() }
pub fn parse_frame_stream<'a>(_i: &'a [u8], _m: usize) -> Result<Vec<BoundedFrame<'a>>, FrameError> { let _ = __ast_fragment_only; todo!() }
"#;
    assert!(
        contract.verify(valid).is_ok(),
        "valid framing.rs AST fragment must satisfy framing_contract"
    );
    contract.assert_self_checks(&[
        (
            "unwrap in parse_bounded_frame",
            &valid.replace(
                "pub fn parse_bounded_frame<'a>(_i: &'a [u8]) -> Result<(BoundedFrame<'a>, &'a [u8]), FrameError> { let _ = __ast_fragment_only; todo!() }",
                "pub fn parse_bounded_frame<'a>(i: &'a [u8]) -> Result<(BoundedFrame<'a>, &'a [u8]), FrameError> { let _ = __ast_fragment_only; let _ = i.first().unwrap(); todo!() }",
            ),
        ),
        (
            "as usize cast in decode_quic_varint_raw",
            &valid.replace(
                "pub fn decode_quic_varint_raw(_i: &[u8]) -> Result<(u64, &[u8]), QuicVarintError> { let _ = __ast_fragment_only; todo!() }",
                "pub fn decode_quic_varint_raw(i: &[u8]) -> Result<(u64, &[u8]), QuicVarintError> { let _ = __ast_fragment_only; let _ = 1u64 as usize; todo!() }",
            ),
        ),
        (
            "panic! in parse_frame_stream",
            &valid.replace(
                "pub fn parse_frame_stream<'a>(_i: &'a [u8], _m: usize) -> Result<Vec<BoundedFrame<'a>>, FrameError> { let _ = __ast_fragment_only; todo!() }",
                "pub fn parse_frame_stream<'a>(_i: &'a [u8], _m: usize) -> Result<Vec<BoundedFrame<'a>>, FrameError> { let _ = __ast_fragment_only; panic!(\"flood\"); }",
            ),
        ),
        (
            "unchecked + in parse_frame_stream",
            &valid.replace(
                "pub fn parse_frame_stream<'a>(_i: &'a [u8], _m: usize) -> Result<Vec<BoundedFrame<'a>>, FrameError> { let _ = __ast_fragment_only; todo!() }",
                "pub fn parse_frame_stream<'a>(_i: &'a [u8], m: usize) -> Result<Vec<BoundedFrame<'a>>, FrameError> { let _ = __ast_fragment_only; let _ = m + 1; todo!() }",
            ),
        ),
        (
            "panic! hidden in private helper called by parse_frame_stream",
            &format!(
                "fn helper_boom() {{ panic!(\"hidden\"); }}\n{}",
                valid.replace(
                    "pub fn parse_frame_stream<'a>(_i: &'a [u8], _m: usize) -> Result<Vec<BoundedFrame<'a>>, FrameError> { let _ = __ast_fragment_only; todo!() }",
                    "pub fn parse_frame_stream<'a>(_i: &'a [u8], _m: usize) -> Result<Vec<BoundedFrame<'a>>, FrameError> { let _ = __ast_fragment_only; helper_boom(); todo!() }",
                )
            ),
        ),
        (
            "public field on FrameHeader",
            &valid.replace("version: u8,", "pub version: u8,"),
        ),
        (
            "as usize hidden in transitive private helper called by decode_quic_varint_raw",
            &format!(
                "fn h2(v: u64) -> usize {{ v as usize }}\nfn h1(v: u64) -> usize {{ h2(v) }}\n{}",
                valid.replace(
                    "pub fn decode_quic_varint_raw(_i: &[u8]) -> Result<(u64, &[u8]), QuicVarintError> { let _ = __ast_fragment_only; todo!() }",
                    "pub fn decode_quic_varint_raw(_i: &[u8]) -> Result<(u64, &[u8]), QuicVarintError> { let _ = __ast_fragment_only; let _ = h1(1); todo!() }",
                )
            ),
        ),
    ]);
}

fn assert_framing_hardening_bypasses() {
    let contract = framing_contract();
    let valid = r#"
pub struct FrameHeader { version: u8, flags: u8, payload_len: u16 }
pub struct BoundedFrame<'a> { header: FrameHeader, payload: &'a [u8] }
impl<'a> BoundedFrame<'a> {
    pub const fn new(header: FrameHeader, payload: &'a [u8]) -> Result<Self, FrameError> {
        let _ = __ast_fragment_only;
        Ok(Self { header, payload })
    }
}
pub fn parse_bounded_frame<'a>(_i: &'a [u8]) -> Result<(BoundedFrame<'a>, &'a [u8]), FrameError> { let _ = __ast_fragment_only; todo!() }
pub fn decode_quic_varint_raw(_i: &[u8]) -> Result<(u64, &[u8]), QuicVarintError> { let _ = __ast_fragment_only; todo!() }
pub fn decode_quic_varint_canonical(_i: &[u8]) -> Result<(u64, &[u8]), QuicVarintError> { let _ = __ast_fragment_only; todo!() }
pub fn parse_frame_stream<'a>(_i: &'a [u8], _m: usize) -> Result<Vec<BoundedFrame<'a>>, FrameError> { let _ = __ast_fragment_only; todo!() }
"#;
    let stream_sig = "pub fn parse_frame_stream<'a>(_i: &'a [u8], _m: usize) -> Result<Vec<BoundedFrame<'a>>, FrameError>";
    let stream_stub = format!("{stream_sig} {{ let _ = __ast_fragment_only; todo!() }}");
    let with_stream = |body: &str| {
        valid.replace(
            &stream_stub,
            &format!("{stream_sig} {{ let _ = __ast_fragment_only; {body} }}"),
        )
    };

    contract.assert_self_checks(&[
        ("unreachable! in parse_frame_stream", &with_stream("unreachable!();")),
        ("assert! in parse_frame_stream", &with_stream("assert!(_m < 10); todo!()")),
        ("assert_eq! in parse_frame_stream", &with_stream("assert_eq!(_m, 1); todo!()")),
        ("assert_ne! in parse_frame_stream", &with_stream("assert_ne!(_m, 0); todo!()")),
        ("debug_assert! in parse_frame_stream", &with_stream("debug_assert!(_m < 10); todo!()")),
        ("debug_assert_eq! in parse_frame_stream", &with_stream("debug_assert_eq!(_m, 1); todo!()")),
        ("debug_assert_ne! in parse_frame_stream", &with_stream("debug_assert_ne!(_m, 0); todo!()")),
        ("split_at in parse_frame_stream", &with_stream("let _ = _i.split_at(1); todo!()")),
        ("copy_from_slice in parse_frame_stream", &with_stream("let mut b = [0u8; 4]; b.copy_from_slice(_i); todo!()")),
        ("unchecked << in parse_frame_stream", &with_stream("let _ = _m << 1; todo!()")),
        ("unchecked >> in parse_frame_stream", &with_stream("let _ = _m >> 1; todo!()")),
        ("unchecked <<= in parse_frame_stream", &with_stream("let mut x = _m; x <<= 1; todo!()")),
        ("unchecked >>= in parse_frame_stream", &with_stream("let mut x = _m; x >>= 1; todo!()")),
        ("unimplemented! in parse_frame_stream", &with_stream("unimplemented!();")),
        ("slice indexing in parse_frame_stream", &with_stream("let _ = _i[0]; todo!()")),
        ("unchecked % in parse_frame_stream", &with_stream("let _ = _m % 2; todo!()")),
        ("unchecked %= in parse_frame_stream", &with_stream("let mut x = _m; x %= 2; todo!()")),
        ("core::primitive::usize cast", &with_stream("let _ = 1u64 as core::primitive::usize; todo!()")),
        (
            "use core::primitive::usize as U cast",
            &format!("use core::primitive::usize as U;\n{}", with_stream("let _ = 1u64 as U; todo!()")),
        ),
        (
            "local type alias Idx = usize cast",
            &format!("type Idx = usize;\n{}", with_stream("let _ = 1u64 as Idx; todo!()")),
        ),
        (
            "pub fn in private mod helper",
            &format!("mod helper {{ pub fn boom() {{ unreachable!(); }} }}\n{}", with_stream("helper::boom(); todo!()")),
        ),
        (
            "extra top-level pub fn helper",
            &format!("pub fn extra_pub_helper(v: u64) -> usize {{ v as usize }}\n{}", with_stream("let _ = extra_pub_helper(1); todo!()")),
        ),
        (
            "trait impl method helper",
            &format!(
                "trait DoWork {{ fn run(&self); }}\nstruct S;\nimpl DoWork for S {{ fn run(&self) {{ assert!(false); }} }}\n{}",
                with_stream("S.run(); todo!()")
            ),
        ),
        (
            "trait default method helper",
            &format!(
                "trait DefaultWork {{ fn run_default(&self) {{ panic!(\"default\"); }} }}\nstruct S;\nimpl DefaultWork for S {{}}\n{}",
                with_stream("S.run_default(); todo!()")
            ),
        ),
        (
            "nested fn inside body",
            &with_stream("fn nested_boom(a: usize) -> usize { a % 2 } let _ = nested_boom(_m); todo!()"),
        ),
        (
            "todo! hidden inside helper",
            &format!("fn helper_todo() {{ todo!() }}\n{}", with_stream("helper_todo(); todo!()")),
        ),
    ]);
}

fn assert_fuzzing_self_checks() {
    let contract = fuzzing_contract();
    let valid = r#"
pub fn fuzz_parse_tlv<'a>(_i: &'a [u8]) -> Result<Vec<TlvRecord<'a>>, TlvError> { let _ = __ast_fragment_only; todo!() }
pub fn parse_crate_denylist<'a>(_i: &'a str) -> Result<Vec<&'a str>, DenylistError> { let _ = __ast_fragment_only; todo!() }
pub struct UnstructuredCursor<'a> { data: &'a [u8] }
impl<'a> UnstructuredCursor<'a> {
    pub fn take_u8(&mut self) -> Option<u8> { let _ = __ast_fragment_only; todo!() }
    pub fn take_u16_be(&mut self) -> Option<u16> { let _ = __ast_fragment_only; todo!() }
    pub fn take_bounded_bytes(&mut self, _m: usize) -> Option<&'a [u8]> { let _ = __ast_fragment_only; todo!() }
}
"#;
    assert!(
        contract.verify(valid).is_ok(),
        "valid fuzzing.rs AST fragment must satisfy fuzzing_contract"
    );
    contract.assert_self_checks(&[
        (
            "expect in fuzz_parse_tlv",
            &valid.replace(
                "pub fn fuzz_parse_tlv<'a>(_i: &'a [u8]) -> Result<Vec<TlvRecord<'a>>, TlvError> { let _ = __ast_fragment_only; todo!() }",
                "pub fn fuzz_parse_tlv<'a>(i: &'a [u8]) -> Result<Vec<TlvRecord<'a>>, TlvError> { let _ = __ast_fragment_only; let _ = i.first().expect(\"hdr\"); todo!() }",
            ),
        ),
        (
            "as usize cast in UnstructuredCursor::take_bounded_bytes",
            &valid.replace(
                "pub fn take_bounded_bytes(&mut self, _m: usize) -> Option<&'a [u8]> { let _ = __ast_fragment_only; todo!() }",
                "pub fn take_bounded_bytes(&mut self, _m: usize) -> Option<&'a [u8]> { let _ = __ast_fragment_only; let _ = 1u64 as usize; todo!() }",
            ),
        ),
        (
            "unchecked + in fuzz_parse_tlv",
            &valid.replace(
                "pub fn fuzz_parse_tlv<'a>(_i: &'a [u8]) -> Result<Vec<TlvRecord<'a>>, TlvError> { let _ = __ast_fragment_only; todo!() }",
                "pub fn fuzz_parse_tlv<'a>(i: &'a [u8]) -> Result<Vec<TlvRecord<'a>>, TlvError> { let _ = __ast_fragment_only; let _ = i.len() + 3; todo!() }",
            ),
        ),
        (
            "unchecked += hidden in private helper called by fuzz_parse_tlv",
            &format!(
                "fn bump(mut n: usize) -> usize {{ n += 1; n }}\n{}",
                valid.replace(
                    "pub fn fuzz_parse_tlv<'a>(_i: &'a [u8]) -> Result<Vec<TlvRecord<'a>>, TlvError> { let _ = __ast_fragment_only; todo!() }",
                    "pub fn fuzz_parse_tlv<'a>(i: &'a [u8]) -> Result<Vec<TlvRecord<'a>>, TlvError> { let _ = __ast_fragment_only; let _ = bump(i.len()); todo!() }",
                )
            ),
        ),
    ]);
}

fn assert_binary_vm_self_checks() {
    let contract = binary_vm_contract();
    let valid = r#"
pub struct CheckedProgram<'a>(&'a [Op]);
impl<'a> CheckedProgram<'a> {
    pub fn verify(_ops: &'a [Op]) -> Result<Self, VmError> { let _ = __ast_fragment_only; todo!() }
}
pub fn parse_elf64_magic_and_class(_raw: &[u8]) -> Result<Elf64Summary, ElfError> { let _ = __ast_fragment_only; todo!() }
pub fn validate_elf64_program_headers(_raw: &[u8], _s: &Elf64Summary) -> Result<Vec<Elf64Phdr>, ElfError> { let _ = __ast_fragment_only; todo!() }
pub struct Vm;
impl Vm {
    pub fn exec_bounded(&mut self, _p: &[Op], _g: u64) -> Result<i64, VmError> { let _ = __ast_fragment_only; todo!() }
    pub fn exec_verified(&mut self, _p: &CheckedProgram<'_>, _g: u64) -> Result<i64, VmError> { let _ = __ast_fragment_only; todo!() }
}
"#;
    assert!(
        contract.verify(valid).is_ok(),
        "valid binary_vm.rs AST fragment must satisfy binary_vm_contract"
    );
    contract.assert_self_checks(&[
        (
            "u64 as usize truncation in parse_elf64_magic_and_class",
            &valid.replace(
                "pub fn parse_elf64_magic_and_class(_raw: &[u8]) -> Result<Elf64Summary, ElfError> { let _ = __ast_fragment_only; todo!() }",
                "pub fn parse_elf64_magic_and_class(_raw: &[u8]) -> Result<Elf64Summary, ElfError> { let _ = __ast_fragment_only; let off: u64 = 64; let _ = off as usize; todo!() }",
            ),
        ),
        (
            "unchecked * in validate_elf64_program_headers",
            &valid.replace(
                "pub fn validate_elf64_program_headers(_raw: &[u8], _s: &Elf64Summary) -> Result<Vec<Elf64Phdr>, ElfError> { let _ = __ast_fragment_only; todo!() }",
                "pub fn validate_elf64_program_headers(_raw: &[u8], s: &Elf64Summary) -> Result<Vec<Elf64Phdr>, ElfError> { let _ = __ast_fragment_only; let _ = s.phentsize * s.phnum; todo!() }",
            ),
        ),
        (
            "unchecked / in Vm::exec_bounded",
            &valid.replace(
                "pub fn exec_bounded(&mut self, _p: &[Op], _g: u64) -> Result<i64, VmError> { let _ = __ast_fragment_only; todo!() }",
                "pub fn exec_bounded(&mut self, _p: &[Op], _g: u64) -> Result<i64, VmError> { let _ = __ast_fragment_only; let _ = 10i64 / 2i64; todo!() }",
            ),
        ),
        (
            "unwrap in Vm::exec_bounded",
            &valid.replace(
                "pub fn exec_bounded(&mut self, _p: &[Op], _g: u64) -> Result<i64, VmError> { let _ = __ast_fragment_only; todo!() }",
                "pub fn exec_bounded(&mut self, p: &[Op], _g: u64) -> Result<i64, VmError> { let _ = __ast_fragment_only; let _ = p.first().unwrap(); todo!() }",
            ),
        ),
        (
            "panic! in CheckedProgram::verify",
            &valid.replace(
                "pub fn verify(_ops: &'a [Op]) -> Result<Self, VmError> { let _ = __ast_fragment_only; todo!() }",
                "pub fn verify(_ops: &'a [Op]) -> Result<Self, VmError> { let _ = __ast_fragment_only; panic!(\"bad jump\"); }",
            ),
        ),
        (
            "pub inner field on CheckedProgram",
            &valid.replace(
                "pub struct CheckedProgram<'a>(&'a [Op]);",
                "pub struct CheckedProgram<'a>(pub &'a [Op]);",
            ),
        ),
        (
            "unchecked * hidden in private method helper called by Vm::exec_bounded",
            &valid.replace(
                "pub fn exec_bounded(&mut self, _p: &[Op], _g: u64) -> Result<i64, VmError> { let _ = __ast_fragment_only; todo!() }",
                "fn helper_mul(a: usize, b: usize) -> usize { a * b }\n    pub fn exec_bounded(&mut self, _p: &[Op], _g: u64) -> Result<i64, VmError> { let _ = __ast_fragment_only; let _ = Self::helper_mul(2, 3); todo!() }",
            ),
        ),
    ]);
}
