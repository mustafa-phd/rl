//! # درس 9.5: محلّلات الصيغ الثنائية المحصَّنة (`ELF64`) وآلة الشيفرة الوسيطة المقاسة بالوقود (`Gas-Metered VM`)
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
//!
//! > **عقد التحقق السكوني (`DrillContract`) لهذا الملف:**
//! > يحظر العقد البنيوي استخدام `.unwrap()` و`.expect()` و`panic!` واقتطاع `as usize`
//! > والحساب غير المفحوص (`+`, `-`, `*`, `/`, `+=`, `-=`, `*=`, `/=`) في الدوال والأساليب المطلوبة
//! > **وفي جميع الدوال المساعدة الخاصة القابلة للوصول منها أيضًا** — بما في ذلك عدّادات الحلقات
//! > ومؤشّر التعليمات ومؤشّر المكدس وعداد الوقود (استخدم `checked_*` أو `saturating_*` بدل `+= 1`/`-= 1`،
//! > و`usize::try_from`/`usize::from` بدل `as usize`).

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
    /// شريحة `PT_LOAD` تنتهك سياسة `W^X` بجمع الكتابة والتنفيذ (`PF_W | PF_X`).
    WritableExecutableSegment,
    /// شريحة `PT_GNU_STACK` تسمح بالتنفيذ (`PF_X`) منتهكة سياسة `NX`.
    ExecutableStack,
    /// شريحة `PT_LOAD` فيها `p_filesz > p_memsz`.
    SegmentFileszExceedsMemsz,
    /// نطاق الشريحة `[p_offset .. p_offset + p_filesz]` يفيض أو يتجاوز حدود الملف.
    SegmentOutOfBounds,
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

/// نوع الشريحة المحمّلة في الذاكرة (`PT_LOAD`).
pub const PT_LOAD: u32 = 1;
/// نوع شريحة صلاحيات المكدس (`PT_GNU_STACK`).
pub const PT_GNU_STACK: u32 = 0x6474_E551;
/// علم التنفيذ (`PF_X`).
pub const PF_X: u32 = 0x1;
/// علم الكتابة (`PF_W`).
pub const PF_W: u32 = 0x2;
/// علم القراءة (`PF_R`).
pub const PF_R: u32 = 0x4;

/// مدخل واحد في جدول `Program Headers` لملف `ELF64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
}

/// تحقّق من جميع شرائح `Program Headers` في ملف `ELF64` وافرض سياستَي `W^X` و`NX` وحدود الملف:
///
/// - لكل شريحة `PT_LOAD`:
///   - ارفض الجمع بين الكتابة والتنفيذ (`(p_flags & (PF_W | PF_X)) == (PF_W | PF_X)`) بـ `WritableExecutableSegment`.
///   - ارفض `p_filesz > p_memsz` بـ `SegmentFileszExceedsMemsz`.
///   - ارفض خروج `[p_offset .. p_offset + p_filesz]` عن `raw` أو فيضانه بـ `SegmentOutOfBounds`.
/// - لكل شريحة `PT_GNU_STACK`: ارفض وجود `PF_X` بـ `ExecutableStack`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn validate_elf64_program_headers(
    raw: &[u8],
    summary: &Elf64Summary,
) -> Result<Vec<Elf64Phdr>, ElfError> {
    todo!("نفّذ فحص شرائح ELF64 PT_LOAD (W^X وNX وحدود الملف) دون panic!")
}

/// السقف الأقصى لعمق مكدس آلة الشيفرة الوسيطة (يمنع استنزاف الذاكرة).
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
    /// اقسم القيمة تحت القمة (`a`) على القمة (`b`) بـ `checked_div` (مع فصل `b == 0` عن فيضان `i64::MIN / -1`).
    Div,
    /// انسخ قيمة قمة المكدس وادفعها مرة أخرى.
    Dup,
    /// اقفز بلا شرط إلى فهرس التعليمة الهدف.
    Jmp(usize),
    /// اسحب قمة المكدس واقفز إلى الهدف إذا كانت القيمة تساوي صفرًا.
    Jz(usize),
    /// أوقف التنفيذ وأعد قيمة قمة المكدس كنتيجة نهائية.
    Halt,
}

/// السقف الأقصى لعدد تعليمات برنامج الشيفرة الوسيطة قبل بدء التحقق السكوني (منع `Pre-Fuel DoS`).
pub const MAX_VM_PROGRAM_LEN: usize = 256;

/// برنامج شيفرة وسيطة محقَّق سكونيًا (حقل الشريحة خاص ولا يُنشأ إلا عبر [`CheckedProgram::verify`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckedProgram<'a>(&'a [Op]);

impl<'a> CheckedProgram<'a> {
    /// تحقّق سكونيًا من سقف طول البرنامج (`<= MAX_VM_PROGRAM_LEN`) ومن أن جميع أهداف القفز
    /// (`Op::Jmp(target)` و`Op::Jz(target)`) تقع ضمن حدود البرنامج (`target < ops.len()`).
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn verify(ops: &'a [Op]) -> Result<Self, VmError> {
        todo!("نفّذ التحقق السكوني لأهداف القفز وسقف طول البرنامج في CheckedProgram::verify")
    }

    /// يعيد شريحة التعليمات المحقَّقة للقراءة فقط.
    pub const fn ops(&self) -> &'a [Op] {
        self.0
    }
}

/// تصنيف أخطاء (`Trap Taxonomy`) آلة الشيفرة الوسيطة (كلها مهيكلة بلا `panic!`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmError {
    /// نفد رصيد الوقود (`gas_limit`) قبل إكمال التنفيذ.
    OutOfGas,
    /// محاولة دفع قيمة تتجاوز [`MAX_VM_STACK`].
    StackOverflow,
    /// محاولة سحب قيمة أو قراءتها من مكدس لا يحتوي عناصر كافية.
    StackUnderflow,
    /// فيضان أو نقصان في `i64` أثناء `Add` أو `Sub` أو `Div` (`i64::MIN / -1`).
    ArithmeticOverflow,
    /// محاولة القسمة على صفر في [`Op::Div`].
    DivisionByZero,
    /// هدف قفز خارج حدود البرنامج في `Op::Jmp` أو `Op::Jz`.
    InvalidJumpTarget(usize),
    /// تجاوز طول البرنامج السقف [`MAX_VM_PROGRAM_LEN`].
    ProgramTooLarge,
    /// انتهى البرنامج دون تنفيذ تعليمة [`Op::Halt`].
    MissingHalt,
}

/// آلة شيفرة وسيطة مكدسية مقاسة بالوقود ومحدودة المكدس (بصفر تخصيص كومة).
#[derive(Debug, Default)]
pub struct Vm {
    #[expect(dead_code, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    stack: [i64; MAX_VM_STACK],
    sp: usize,
}

impl Vm {
    /// أنشئ آلة شيفرة وسيطة جديدة بمكدس فارغ.
    pub const fn new() -> Self {
        Self {
            stack: [0; MAX_VM_STACK],
            sp: 0,
        }
    }

    /// أعد العمق الحالي للمكدس.
    pub const fn stack_len(&self) -> usize {
        self.sp
    }

    /// نفّذ برنامج شيفرة وسيطة بسقف وقود (`gas_limit`) وسقف مكدس ([`MAX_VM_STACK`]) بلا `panic!`.
    ///
    /// ## الثوابت التشغيلية:
    /// - يبدأ كل تنفيذ بمكدس فارغ.
    /// - تستهلك كل تعليمة وحدة وقود واحدة قبل تنفيذها (`OutOfGas` عند النفاد).
    /// - `Op::Push` و `Op::Dup` يفرضان سقف [`MAX_VM_STACK`] (`StackOverflow`)؛ و `Op::Dup` يفشل بـ `StackUnderflow` على مكدس فارغ.
    /// - `Op::Add` و `Op::Sub` و `Op::Div` تسحب `b` ثم `a` مع كشف نقصان المكدس (`StackUnderflow`)
    ///   وكشف القسمة على صفر (`DivisionByZero`) وفيضان `i64` (`ArithmeticOverflow`).
    /// - `Op::Jmp(t)` و `Op::Jz(t)` تتحقق من `t < program.len()` (`InvalidJumpTarget(t)`).
    /// - `Op::Halt` يسحب قمة المكدس ويعيدها (أو `StackUnderflow` إن كان المكدس فارغًا)؛
    ///   وإذا انتهت التعليمات بلا `Op::Halt` يُعاد `Err(VmError::MissingHalt)`.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn exec_bounded(&mut self, program: &[Op], gas_limit: u64) -> Result<i64, VmError> {
        todo!("نفّذ آلة المكدس المقاسة بالوقود وسقف المكدس والحسابات الآمنة دون panic!")
    }

    /// نفّذ برنامجًا محقَّقًا سكونيًا ([`CheckedProgram`]) بسقف وقود ومكدس ثابت بلا `panic!`.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn exec_verified(
        &mut self,
        program: &CheckedProgram<'_>,
        gas_limit: u64,
    ) -> Result<i64, VmError> {
        todo!("نفّذ البرنامج المحقّق سكونيًا عبر exec_bounded دون panic!")
    }
}

#[cfg(test)]
#[path = "binary_vm_tests.rs"]
mod tests;
