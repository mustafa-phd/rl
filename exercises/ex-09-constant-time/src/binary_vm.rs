//! # درس 9.5: محلّلات الصيغ الثنائية المحصَّنة (`ELF64`) وآلة البايت كود المقاسة بالوقود (`Gas-Metered VM`)
//!
//! الهدف: تطبيق ركيزتين أمنيتين تحت `#[forbid(unsafe_code)]`:
//! 1. **`parse_elf64_magic_and_class`:** محلّل محصَّن لترويسة `ELF64` وجدول `Program Headers`
//!    يتحقق من الحدود باستخدام `checked_mul` و `checked_add` و `usize::try_from` و `slice.get`.
//! 2. **`Vm::exec_bounded`:** آلة مكدس (`Stack VM`) مقاسة بالوقود (`gas_limit`) وبسقف مكدس
//!    وحسابات `checked_add`/`checked_sub` تمنع الحلقات اللانهائية والفيضان دون `panic!`.
//!
//! ## شرح سريع لبنية Rust في هذا التمرين
//! - **`checked_mul` / `checked_add` / `checked_sub`:** تعيد `Option<T>` (`None` عند الفيضان
//!   أو النقصان)؛ نستخدم معها `.ok_or(ErrVariant)?` لتحويل الفيضان إلى خطأ مهيكَل فورًا.
//! - **`usize::try_from(v: u64)`:** تحوّل الإزاحة من `u64` إلى فهرس شريحة `usize` بأمان
//!   (بدل `as usize` الذي يقتطع القيم الكبيرة صمتًا على معماريات 32-bit!).

/// ترتيب البايتات المعلَن في ترويسة `ELF64` (`e_ident[5]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endianness {
    Little,
    Big,
}

/// ملخّص ترويسة `ELF64` المحلَّلة بأمان.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Summary {
    pub endianness: Endianness,
    pub e_type: u16,
    pub machine: u16,
    pub entry_point: u64,
    pub phoff: u64,
    pub phentsize: u16,
    pub phnum: u16,
}

/// أخطاء التحقق من ترويسة `ELF64`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    /// الملف أقصر من 64 بايت (حجم ترويسة ELF64).
    Truncated,
    /// البايتات `0..4` لا تطابق `\x7fELF`.
    BadMagic,
    /// حقل `EI_CLASS` (`hdr[4]`) ليس `2` (64-bit).
    UnsupportedClass(u8),
    /// حقل `EI_DATA` (`hdr[5]`) ليس `1` (LE) ولا `2` (BE).
    UnsupportedEndianness(u8),
    /// حقل `EI_VERSION` (`hdr[6]`) ليس `1`.
    UnsupportedVersion(u8),
    /// حقل `e_version` (`hdr[20..24]`) ليس `1` (`EV_CURRENT`).
    UnsupportedHeaderVersion(u32),
    /// حقل `e_ehsize` (`hdr[52..54]`) لا يساوي `64` (حجم ترويسة `ELF64`).
    InvalidHeaderSize(u16),
    /// جدول `Program Headers` يتداخل مع الترويسة (`phoff < 64`) أو يفيض حسابيًا أو يخرج عن حدود الملف أو `phentsize < 56`.
    InvalidProgramHeaderTable,
}

/// حلّل وتحقّق من ترويسة `ELF64` (64 بايت) وحدود جدول `Program Headers` دون `panic!`.
///
/// ## قواعد التحقق وأولوية الأخطاء:
/// 1. ملف أقصر من `64` بايت -> `Err(ElfError::Truncated)`.
/// 2. البايتات `0..4` لا تطابق `\x7fELF` -> `Err(ElfError::BadMagic)`.
/// 3. `EI_CLASS` (`[4]`) لا يساوي `2` -> `Err(ElfError::UnsupportedClass(_))`.
/// 4. `EI_DATA` (`[5]`) يجب أن يكون `1` (`Little`) أو `2` (`Big`) -> وإلا `Err(ElfError::UnsupportedEndianness(_))`.
/// 5. `EI_VERSION` (`[6]`) لا يساوي `1` -> `Err(ElfError::UnsupportedVersion(_))`.
/// 6. اقرأ `e_version` (`20..24`) و `e_ehsize` (`52..54`) بترتيب البايتات المعلَن:
///    - `e_version != 1` -> `Err(ElfError::UnsupportedHeaderVersion(_))`.
///    - `e_ehsize != 64` -> `Err(ElfError::InvalidHeaderSize(_))`.
/// 7. استخرج `e_type` (`16..18`)، `machine` (`18..20`)، `entry_point` (`24..32`)،
///    `phoff` (`32..40`)، `phentsize` (`54..56`)، و `phnum` (`56..58`) بترتيب البايتات المعلَن.
/// 8. عندما يكون `phnum > 0`: يجب ألا يتداخل جدول `Program Headers` مع الترويسة (`phoff >= 64`)،
///    وأن يكون `phentsize >= 56`، وأن يقع النطاق الكامل `[phoff .. phoff + phentsize * phnum]`
///    داخل حدود `raw` دون أي فيضان أو اقتطاع عددي؛ وإلا أعد `Err(ElfError::InvalidProgramHeaderTable)`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn parse_elf64_magic_and_class(raw: &[u8]) -> Result<Elf64Summary, ElfError> {
    todo!("نفّذ محلّل ترويسة ELF64 وفحص حدود Program Headers دون panic!")
}

/// السقف الأقصى لعمق مكدس آلة البايت كود (يمنع استنزاف الذاكرة).
pub const MAX_VM_STACK: usize = 16;

/// مجموعة تعليمات آلة المكدس المحصَّنة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// ادفع قيمة صحيحة إلى قمة المكدس.
    Push(i64),
    /// اجمع أعلى قيمتين على المكدس بـ `checked_add`.
    Add,
    /// اطرح القمة (`b`) من القيمة تحتها (`a`) أي `a - b` بـ `checked_sub`.
    Sub,
    /// انسخ قيمة قمة المكدس وادفعها مرة أخرى.
    Dup,
    /// أوقف التنفيذ وأعد قيمة قمة المكدس كنتيجة نهائية.
    Halt,
}

/// تصنيف أخطاء (`Trap Taxonomy`) آلة البايت كود (كلها مهيكلة بلا `panic!`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmError {
    /// نفد رصيد الوقود (`gas_limit`) قبل إكمال التنفيذ.
    OutOfGas,
    /// محاولة دفع قيمة تتجاوز [`MAX_VM_STACK`].
    StackOverflow,
    /// محاولة سحب قيمة أو قراءتها من مكدس لا يحتوي عناصر كافية.
    StackUnderflow,
    /// فيضان أو نقصان في `i64` أثناء `Add` أو `Sub`.
    ArithmeticOverflow,
    /// انتهى البرنامج دون تنفيذ تعليمة [`Op::Halt`].
    MissingHalt,
}

/// آلة بايت كود مكدسية مقاسة بالوقود ومحدودة المكدس.
#[derive(Debug, Default)]
pub struct Vm {
    stack: Vec<i64>,
}

impl Vm {
    /// أنشئ آلة بايت كود جديدة بمكدس فارغ.
    pub fn new() -> Self {
        Self { stack: Vec::new() }
    }

    /// أعد العمق الحالي للمكدس.
    pub fn stack_len(&self) -> usize {
        self.stack.len()
    }

    /// نفّذ برنامج بايت كود بسقف وقود (`gas_limit`) وسقف مكدس ([`MAX_VM_STACK`]) بلا `panic!`.
    ///
    /// ## الثوابت التشغيلية:
    /// - يبدأ كل تنفيذ بمكدس فارغ.
    /// - تستهلك كل تعليمة وحدة وقود واحدة قبل تنفيذها (`OutOfGas` عند النفاد).
    /// - `Op::Push` و `Op::Dup` يفرضان سقف [`MAX_VM_STACK`] (`StackOverflow`)؛ و `Op::Dup` يفشل بـ `StackUnderflow` على مكدس فارغ.
    /// - `Op::Add` و `Op::Sub` يسحبان `b` ثم `a` (`a + b` أو `a - b`) مع كشف نقصان المكدس (`StackUnderflow`)
    ///   وكشف فيضان `i64` بالاتجاهين (`ArithmeticOverflow`).
    /// - `Op::Halt` يسحب قمة المكدس ويعيدها (أو `StackUnderflow` إن كان المكدس فارغًا)؛
    ///   وإذا انتهت التعليمات بلا `Op::Halt` يُعاد `Err(VmError::MissingHalt)`.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn exec_bounded(&mut self, program: &[Op], gas_limit: u64) -> Result<i64, VmError> {
        todo!("نفّذ آلة المكدس المقاسة بالوقود وسقف المكدس والحسابات الآمنة دون panic!")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_elf64(
        is_le: bool,
        phoff: u64,
        phentsize: u16,
        phnum: u16,
        total_len: usize,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; total_len];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = if is_le { 1 } else { 2 };
        buf[6] = 1; // EI_VERSION

        let w16 = |b: &mut [u8], v: u16| {
            b.copy_from_slice(&if is_le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            });
        };
        let w32 = |b: &mut [u8], v: u32| {
            b.copy_from_slice(&if is_le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            });
        };
        let w64 = |b: &mut [u8], v: u64| {
            b.copy_from_slice(&if is_le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            });
        };

        w16(&mut buf[16..18], 3); // ET_DYN
        w16(&mut buf[18..20], 0x3E); // x86_64
        w32(&mut buf[20..24], 1); // e_version = EV_CURRENT (1)
        w64(&mut buf[24..32], 0x401000);
        w64(&mut buf[32..40], phoff);
        w16(&mut buf[52..54], 64); // e_ehsize = 64 (ELF64 header size)
        w16(&mut buf[54..56], phentsize);
        w16(&mut buf[56..58], phnum);
        buf
    }

    #[test]
    fn parse_elf64_accepts_valid_little_and_big_endian_headers() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("binary_vm.rs"))
            .expect("binary_vm.rs must parse cleanly");
        ast.assert_non_exhaustive("src/binary_vm.rs", &["ElfError", "VmError"])
            .expect("حارس #[non_exhaustive] على ElfError و VmError");

        let le_elf = sample_elf64(true, 64, 56, 2, 64 + 56 * 2);
        let summary = parse_elf64_magic_and_class(&le_elf).expect("valid LE ELF64");
        assert_eq!(
            summary,
            Elf64Summary {
                endianness: Endianness::Little,
                e_type: 3,
                machine: 0x3E,
                entry_point: 0x401000,
                phoff: 64,
                phentsize: 56,
                phnum: 2,
            }
        );

        let be_elf = sample_elf64(false, 64, 56, 2, 64 + 56 * 2);
        let be_summary = parse_elf64_magic_and_class(&be_elf).expect("valid BE ELF64");
        assert_eq!(
            be_summary,
            Elf64Summary {
                endianness: Endianness::Big,
                e_type: 3,
                machine: 0x3E,
                entry_point: 0x401000,
                phoff: 64,
                phentsize: 56,
                phnum: 2,
            }
        );

        // ملف ELF64 صالح بلا جدول Program Headers (phnum == 0 && phentsize == 0)
        let no_phdr_elf = sample_elf64(true, 0, 0, 0, 64);
        let no_phdr_summary =
            parse_elf64_magic_and_class(&no_phdr_elf).expect("valid ELF64 with phnum == 0");
        assert_eq!(
            no_phdr_summary,
            Elf64Summary {
                endianness: Endianness::Little,
                e_type: 3,
                machine: 0x3E,
                entry_point: 0x401000,
                phoff: 0,
                phentsize: 0,
                phnum: 0,
            }
        );

        // قبول phoff > 64 و phentsize > 56 الصالحَين (لمنع تمرير فحوصات المساواة الصارمة == 64 أو == 56)
        let shifted_phoff_elf = sample_elf64(true, 128, 56, 2, 128 + 56 * 2);
        assert_eq!(
            parse_elf64_magic_and_class(&shifted_phoff_elf),
            Ok(Elf64Summary {
                endianness: Endianness::Little,
                e_type: 3,
                machine: 0x3E,
                entry_point: 0x401000,
                phoff: 128,
                phentsize: 56,
                phnum: 2,
            })
        );

        let extended_phentsize_elf = sample_elf64(false, 64, 64, 2, 64 + 64 * 2);
        assert_eq!(
            parse_elf64_magic_and_class(&extended_phentsize_elf),
            Ok(Elf64Summary {
                endianness: Endianness::Big,
                e_type: 3,
                machine: 0x3E,
                entry_point: 0x401000,
                phoff: 64,
                phentsize: 64,
                phnum: 2,
            })
        );

        // قبول جدول Program Headers يتجاوز حجمه u16::MAX (64 * 1025 = 65_600 > 65_535) عند توفر البايتات كاملة
        let wide_phdr_elf = sample_elf64(true, 64, 64, 1025, 64 + 64 * 1025);
        assert_eq!(
            parse_elf64_magic_and_class(&wide_phdr_elf),
            Ok(Elf64Summary {
                endianness: Endianness::Little,
                e_type: 3,
                machine: 0x3E,
                entry_point: 0x401000,
                phoff: 64,
                phentsize: 64,
                phnum: 1025,
            })
        );
    }

    #[test]
    fn parse_elf64_rejects_malformed_headers_and_phdr_overflows() {
        assert_eq!(
            parse_elf64_magic_and_class(&[0u8; 63]),
            Err(ElfError::Truncated)
        );

        let mut bad_magic = sample_elf64(true, 0, 0, 0, 64);
        bad_magic[0] = 0x00;
        assert_eq!(
            parse_elf64_magic_and_class(&bad_magic),
            Err(ElfError::BadMagic)
        );

        let mut elf32 = sample_elf64(true, 0, 0, 0, 64);
        elf32[4] = 1;
        assert_eq!(
            parse_elf64_magic_and_class(&elf32),
            Err(ElfError::UnsupportedClass(1))
        );

        let mut bad_endian = sample_elf64(true, 0, 0, 0, 64);
        bad_endian[5] = 9;
        assert_eq!(
            parse_elf64_magic_and_class(&bad_endian),
            Err(ElfError::UnsupportedEndianness(9))
        );

        let mut bad_ver = sample_elf64(true, 0, 0, 0, 64);
        bad_ver[6] = 2;
        assert_eq!(
            parse_elf64_magic_and_class(&bad_ver),
            Err(ElfError::UnsupportedVersion(2))
        );

        let mut bad_e_version = sample_elf64(true, 0, 0, 0, 64);
        bad_e_version[20..24].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            parse_elf64_magic_and_class(&bad_e_version),
            Err(ElfError::UnsupportedHeaderVersion(0))
        );
        bad_e_version[20..24].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            parse_elf64_magic_and_class(&bad_e_version),
            Err(ElfError::UnsupportedHeaderVersion(2))
        );

        let mut bad_ehsize = sample_elf64(true, 0, 0, 0, 64);
        bad_ehsize[52..54].copy_from_slice(&52u16.to_le_bytes());
        assert_eq!(
            parse_elf64_magic_and_class(&bad_ehsize),
            Err(ElfError::InvalidHeaderSize(52))
        );

        // فيضان u64 في phoff + phentsize * phnum
        let overflow_phdr = sample_elf64(true, u64::MAX - 10, 56, 2, 128);
        assert_eq!(
            parse_elf64_magic_and_class(&overflow_phdr),
            Err(ElfError::InvalidProgramHeaderTable)
        );

        // phentsize أصغر من 56 بايت
        let small_phentsize = sample_elf64(true, 64, 32, 1, 128);
        assert_eq!(
            parse_elf64_magic_and_class(&small_phentsize),
            Err(ElfError::InvalidProgramHeaderTable)
        );

        // جدول Program Headers يمتد خارج حجم الملف
        let oob_phdr = sample_elf64(true, 64, 56, 2, 100);
        assert_eq!(
            parse_elf64_magic_and_class(&oob_phdr),
            Err(ElfError::InvalidProgramHeaderTable)
        );

        // جدول Program Headers يتداخل مع ترويسة ELF64 الثابتة (phoff < 64 مع phnum > 0)
        for bad_phoff in [0u64, 8, 63] {
            let overlapping_phdr = sample_elf64(true, bad_phoff, 56, 1, 128);
            assert_eq!(
                parse_elf64_magic_and_class(&overlapping_phdr),
                Err(ElfError::InvalidProgramHeaderTable)
            );
        }

        // مخزن مقطوع سيمرّ خطأً إذا التفّ ضرب phentsize * phnum داخل u16 (64u16.wrapping_mul(1025) == 64)
        let u16_wrap_truncated = sample_elf64(true, 64, 64, 1025, 64 + 64);
        assert_eq!(
            parse_elf64_magic_and_class(&u16_wrap_truncated),
            Err(ElfError::InvalidProgramHeaderTable)
        );
        let wide_off_by_one = sample_elf64(true, 64, 64, 1025, 64 + 64 * 1025 - 1);
        assert_eq!(
            parse_elf64_magic_and_class(&wide_off_by_one),
            Err(ElfError::InvalidProgramHeaderTable)
        );
    }

    #[test]
    fn vm_exec_bounded_evaluates_valid_stack_programs() {
        let mut vm = Vm::new();
        let prog = [Op::Push(10), Op::Push(32), Op::Add, Op::Halt];
        assert_eq!(vm.exec_bounded(&prog, 10), Ok(42));

        // (5 + 5) - 3 = 7
        let prog2 = [
            Op::Push(5),
            Op::Dup,
            Op::Add,
            Op::Push(3),
            Op::Sub,
            Op::Halt,
        ];
        assert_eq!(vm.exec_bounded(&prog2, 6), Ok(7));

        // بلوغ السقف الدقيق للمكدس (MAX_VM_STACK = 16) عبر Op::Push يجب أن ينجح
        let mut exact_push_prog: Vec<Op> = (1..=MAX_VM_STACK as i64).map(Op::Push).collect();
        exact_push_prog.push(Op::Halt);
        assert_eq!(
            vm.exec_bounded(&exact_push_prog, (MAX_VM_STACK + 1) as u64),
            Ok(MAX_VM_STACK as i64)
        );

        // بلوغ السقف الدقيق للمكدس (MAX_VM_STACK = 16) عبر Op::Dup يجب أن ينجح
        let mut exact_dup_prog: Vec<Op> = (1..MAX_VM_STACK as i64).map(Op::Push).collect();
        exact_dup_prog.push(Op::Dup);
        exact_dup_prog.push(Op::Halt);
        assert_eq!(
            vm.exec_bounded(&exact_dup_prog, (MAX_VM_STACK + 1) as u64),
            Ok((MAX_VM_STACK - 1) as i64)
        );
    }

    #[test]
    fn vm_exec_bounded_traps_gas_stack_overflow_underflow_and_arithmetic() {
        let mut vm = Vm::new();

        // نفاد الوقود
        let prog = [Op::Push(1), Op::Push(2), Op::Add, Op::Halt];
        assert_eq!(vm.exec_bounded(&prog, 3), Err(VmError::OutOfGas));
        assert_eq!(vm.exec_bounded(&[Op::Halt], 0), Err(VmError::OutOfGas));

        // تجاوز سقف المكدس (17 عملية Push بينما الحد 16، وكذلك Op::Dup عند الامتلاء)
        let mut overflow_prog = vec![Op::Push(1); MAX_VM_STACK + 1];
        overflow_prog.push(Op::Halt);
        assert_eq!(
            vm.exec_bounded(&overflow_prog, 64),
            Err(VmError::StackOverflow)
        );
        let mut dup_overflow_prog = vec![Op::Push(1); MAX_VM_STACK];
        dup_overflow_prog.push(Op::Dup);
        dup_overflow_prog.push(Op::Halt);
        assert_eq!(
            vm.exec_bounded(&dup_overflow_prog, 64),
            Err(VmError::StackOverflow)
        );

        // نقصان المكدس (بما في ذلك Op::Dup على مكدس فارغ)
        assert_eq!(
            vm.exec_bounded(&[Op::Dup, Op::Halt], 10),
            Err(VmError::StackUnderflow)
        );
        assert_eq!(
            vm.exec_bounded(&[Op::Add, Op::Halt], 10),
            Err(VmError::StackUnderflow)
        );
        assert_eq!(
            vm.exec_bounded(&[Op::Push(1), Op::Sub, Op::Halt], 10),
            Err(VmError::StackUnderflow)
        );
        assert_eq!(
            vm.exec_bounded(&[Op::Halt], 10),
            Err(VmError::StackUnderflow)
        );

        // فيضان حسابي في Add و Sub بالاتجاهين الموجب والسالب
        assert_eq!(
            vm.exec_bounded(&[Op::Push(i64::MAX), Op::Push(1), Op::Add, Op::Halt], 10),
            Err(VmError::ArithmeticOverflow)
        );
        assert_eq!(
            vm.exec_bounded(&[Op::Push(i64::MIN), Op::Push(-1), Op::Add, Op::Halt], 10),
            Err(VmError::ArithmeticOverflow)
        );
        assert_eq!(
            vm.exec_bounded(&[Op::Push(i64::MIN), Op::Push(1), Op::Sub, Op::Halt], 10),
            Err(VmError::ArithmeticOverflow)
        );
        assert_eq!(
            vm.exec_bounded(&[Op::Push(i64::MAX), Op::Push(-1), Op::Sub, Op::Halt], 10),
            Err(VmError::ArithmeticOverflow)
        );

        // غياب Halt (بما في ذلك استهلاك آخر وحدة وقود بالضبط على Op::Push(7) أو برنامج فارغ برصيد صفر)
        assert_eq!(
            vm.exec_bounded(&[Op::Push(7)], 10),
            Err(VmError::MissingHalt)
        );
        assert_eq!(
            vm.exec_bounded(&[Op::Push(7)], 1),
            Err(VmError::MissingHalt)
        );
        assert_eq!(vm.exec_bounded(&[], 0), Err(VmError::MissingHalt));
    }
}
