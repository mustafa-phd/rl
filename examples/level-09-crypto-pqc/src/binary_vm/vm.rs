//! آلة شيفرة وسيطة محصَّنة محدودة الموارد (سقف الوقود `fuel`، سقف المكدس `MAX_STACK`،
//! الذاكرة الخطية `MAX_MEM`، سقف مخرجات المضيف `MAX_EMIT`، صلاحيات `CAP_EMIT`،
//! وحسابات `checked_*`) مع فحص سكوني لأهداف القفز قبل التنفيذ.

use core::fmt;
use core::ops::Deref;

/// السقف الأقصى لعمق مكدس آلة الشيفرة الوسيطة لمنع استنزاف الذاكرة أو فيضان المكدس.
pub const MAX_STACK: usize = 64;

/// السقف الأقصى لخلايا الذاكرة الخطية داخل آلة الشيفرة الوسيطة (`[i64; MAX_MEM]`).
pub const MAX_MEM: usize = 16;

/// السقف الأقصى لعدد القيم التي يمكن إصدارها عبر `OP_HOST_EMIT` لمنع تضخم المخرجات.
pub const MAX_EMIT: usize = 16;

/// السقف الأقصى لطول برنامج الشيفرة الوسيطة بالبايت لمنع استنزاف الذاكرة أو المعالج قبل فحص الوقود.
pub const MAX_CODE_LEN: usize = 4096;

/// صلاحية استدعاء المضيف `HostEmit` (لا توجد سلطة محيطة افتراضيًا).
pub const CAP_EMIT: u32 = 1 << 0;

/// تعليمة إيقاف التنفيذ وإرجاع أعلى قيمة في المكدس.
pub const OP_HALT: u8 = 0;

/// تعليمة دفع قيمة فورية `u8` (تُوسَّع إلى `i64`) إلى المكدس.
pub const OP_PUSH_U8: u8 = 1;

/// تعليمة جمع أعلى قيمتين في المكدس بحساب محمي من الفيضان (`checked_add`).
pub const OP_ADD: u8 = 2;

/// تعليمة دفع قيمة فورية `i64` (8 بايت بترتيب Little-Endian) إلى المكدس.
pub const OP_PUSH_I64: u8 = 3;

/// تعليمة طرح أعلى قيمتين في المكدس بحساب محمي من الفيضان (`checked_sub`).
pub const OP_SUB: u8 = 4;

/// تعليمة ضرب أعلى قيمتين في المكدس بحساب محمي من الفيضان (`checked_mul`).
pub const OP_MUL: u8 = 5;

/// تعليمة قفز غير مشروط إلى فهرس بايت `u8` داخل برنامج الشيفرة الوسيطة.
pub const OP_JMP: u8 = 6;

/// تعليمة تخزين أعلى قيمة في المكدس داخل خلية الذاكرة الخطية `u8` (تخضع لسقف `MAX_MEM`).
pub const OP_STORE: u8 = 7;

/// تعليمة تحميل قيمة من خلية الذاكرة الخطية `u8` ودفعها إلى المكدس.
pub const OP_LOAD: u8 = 8;

/// تعليمة استدعاء مضيف لإصدار قيمة من المكدس (تتطلب صلاحية `CAP_EMIT` وتخضع لسقف `MAX_EMIT`).
pub const OP_HOST_EMIT: u8 = 9;

/// تعليمة قفز مشروط إلى فهرس بايت `u8` إذا كانت القيمة المسحوبة من المكدس تساوي صفرًا (`== 0`).
pub const OP_JZ: u8 = 10;

/// تعليمة قفز مشروط إلى فهرس بايت `u8` إذا كانت القيمة المسحوبة من المكدس لا تساوي صفرًا (`!= 0`).
pub const OP_JNZ: u8 = 11;

/// تعليمة قسمة صحيحة موقّعة (`a / b`) محمية من القسمة على صفر وفخ `i64::MIN / -1`.
pub const OP_DIV: u8 = 12;

/// أخطاء تنفيذ آلة الشيفرة الوسيطة المحصَّنة دون أي `panic!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VmError {
    #[error("bytecode VM program exceeded MAX_CODE_LEN ({MAX_CODE_LEN})")]
    CodeTooLarge,
    #[error("bytecode VM exhausted fuel budget")]
    OutOfFuel,
    #[error("bytecode VM stack exceeded MAX_STACK ({MAX_STACK})")]
    StackOverflow,
    #[error("bytecode VM stack underflow")]
    StackUnderflow,
    #[error("bytecode VM memory access exceeded MAX_MEM ({MAX_MEM})")]
    MemoryOutOfBounds,
    #[error("bytecode VM integer arithmetic overflow")]
    IntOverflow,
    #[error("bytecode VM division by zero")]
    DivisionByZero,
    #[error("bytecode VM hostcall denied (missing capability)")]
    CapabilityDenied,
    #[error("bytecode VM host output exceeded MAX_EMIT ({MAX_EMIT})")]
    OutputLimitExceeded,
    #[error("bytecode VM encountered invalid opcode or operand")]
    BadOpcode,
    #[error("bytecode VM jump target is out of bounds or not an instruction boundary")]
    InvalidJumpTarget,
    #[error("bytecode VM reached end of code without Halt")]
    MissingHalt,
}

/// مكدس داخلي ثابت السعة (`MAX_STACK`) على المكدس دون أي تخصيص على الكومة (`Heap`).
struct VmStack {
    slots: [i64; MAX_STACK],
    len: usize,
}

impl VmStack {
    const fn new() -> Self {
        Self {
            slots: [0; MAX_STACK],
            len: 0,
        }
    }

    const fn len(&self) -> usize {
        self.len
    }

    fn push(&mut self, value: i64) -> Result<(), VmError> {
        let slot = self.slots.get_mut(self.len).ok_or(VmError::StackOverflow)?;
        *slot = value;
        self.len += 1;
        Ok(())
    }

    fn pop(&mut self) -> Result<i64, VmError> {
        let idx = self.len.checked_sub(1).ok_or(VmError::StackUnderflow)?;
        let val = *self.slots.get(idx).ok_or(VmError::StackUnderflow)?;
        self.len = idx;
        Ok(val)
    }
}

/// مخزن مخرجات مضمَّن ثابت السعة (`MAX_EMIT`) يُرجع قيم `OP_HOST_EMIT` بصفر تخصيصات على الكومة.
#[derive(Clone, Copy, Eq)]
pub struct VmOutput {
    slots: [i64; MAX_EMIT],
    len: usize,
}

impl VmOutput {
    /// ينشئ مخزن مخرجات فارغًا مضمَّنًا على المكدس.
    pub const fn new() -> Self {
        Self {
            slots: [0; MAX_EMIT],
            len: 0,
        }
    }

    /// يعيد شريحة القيم الصادرة فعليًا (`0..=MAX_EMIT`).
    pub fn as_slice(&self) -> &[i64] {
        self.slots.get(..self.len).unwrap_or(&self.slots)
    }

    /// يعيد عدد القيم الصادرة فعليًا.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// يتحقق مما إذا لم تصدر أي قيمة عبر `OP_HOST_EMIT`.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn push(&mut self, value: i64) -> Result<(), VmError> {
        let slot = self
            .slots
            .get_mut(self.len)
            .ok_or(VmError::OutputLimitExceeded)?;
        *slot = value;
        self.len += 1;
        Ok(())
    }
}

impl Default for VmOutput {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for VmOutput {
    type Target = [i64];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[i64]> for VmOutput {
    fn as_ref(&self) -> &[i64] {
        self.as_slice()
    }
}

impl PartialEq for VmOutput {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl fmt::Debug for VmOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.as_slice()).finish()
    }
}

/// تعليمة مُفكَّكة من جدول تعليمات موحَّد يتشاركه المدقّق ([`VerifiedProgram::verify`])
/// والمنفّذ ([`VerifiedProgram::execute`]) حتى يستحيل تباين أطوال التعليمات أو رموزها بينهما.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodedInstr {
    Halt,
    PushU8(u8),
    Add,
    PushI64(i64),
    Sub,
    Mul,
    Jmp(u8),
    Store(u8),
    Load(u8),
    HostEmit,
    Jz(u8),
    Jnz(u8),
    Div,
}

/// يفكّ تعليمة واحدة عند `ip` ويعيد `(DecodedInstr, next_ip)` عبر جدول تعليمات وحيد
/// مشترك بين التحقق السكوني والتنفيذ.
fn decode_instruction(code: &[u8], ip: usize) -> Result<(DecodedInstr, usize), VmError> {
    let &op = code.get(ip).ok_or(VmError::BadOpcode)?;
    let read_u8 = || {
        let idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
        code.get(idx).copied().ok_or(VmError::BadOpcode)
    };
    let (instr, width) = match op {
        OP_HALT => (DecodedInstr::Halt, 1),
        OP_PUSH_U8 => (DecodedInstr::PushU8(read_u8()?), 2),
        OP_ADD => (DecodedInstr::Add, 1),
        OP_PUSH_I64 => {
            let start = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
            let end = ip.checked_add(9).ok_or(VmError::BadOpcode)?;
            let bytes: [u8; 8] = code
                .get(start..end)
                .ok_or(VmError::BadOpcode)?
                .try_into()
                .map_err(|_| VmError::BadOpcode)?;
            (DecodedInstr::PushI64(i64::from_le_bytes(bytes)), 9)
        }
        OP_SUB => (DecodedInstr::Sub, 1),
        OP_MUL => (DecodedInstr::Mul, 1),
        OP_JMP => (DecodedInstr::Jmp(read_u8()?), 2),
        OP_STORE => (DecodedInstr::Store(read_u8()?), 2),
        OP_LOAD => (DecodedInstr::Load(read_u8()?), 2),
        OP_HOST_EMIT => (DecodedInstr::HostEmit, 1),
        OP_JZ => (DecodedInstr::Jz(read_u8()?), 2),
        OP_JNZ => (DecodedInstr::Jnz(read_u8()?), 2),
        OP_DIV => (DecodedInstr::Div, 1),
        _ => return Err(VmError::BadOpcode),
    };
    let next = ip.checked_add(width).ok_or(VmError::BadOpcode)?;
    if next > code.len() {
        return Err(VmError::BadOpcode);
    }
    Ok((instr, next))
}

/// برنامج شيفرة وسيطة مُتحقَّق منه سكونيًا (نمط Typestate صفري النسخ).
///
/// لا يمكن إنشاء هذه القيمة إلا عبر [`VerifiedProgram::verify`]، مما يضمن وقت الترجمة
/// أن الشريحة المستعارة لا تتجاوز [`MAX_CODE_LEN`]، وأن جميع التعليمات مكتملة، وأن كل هدف
/// قفز (`OP_JMP`/`OP_JZ`/`OP_JNZ`) يقع داخل الحدود وعلى بداية تعليمة صالحة.
///
/// ```compile_fail,E0451
/// use level_09_crypto_pqc::binary_vm::VerifiedProgram;
///
/// // ❌ خطأ ترجمة E0451: الحقل `code` خاص، فلا يمكن بناء `VerifiedProgram` إلا عبر `verify`
/// let _forged = VerifiedProgram { code: &[0xFF] };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedProgram<'a> {
    code: &'a [u8],
}

impl<'a> VerifiedProgram<'a> {
    /// يتحقق سكونيًا قبل التنفيذ (وبصفر تخصيصات على الكومة `Heap`) باستخدام خريطتي بتّات
    /// `[u64; 4]` (64 بايت فقط) عبر المفكّك الموحَّد `decode_instruction` من أن طول البرنامج
    /// لا يتجاوز [`MAX_CODE_LEN`]، وأن جميع التعليمات مكتملة، وأن جميع أهداف القفز
    /// (`OP_JMP`، `OP_JZ`، `OP_JNZ`) تستهدف بداية تعليمة صالحة لا منتصف معامل فوري، وأن
    /// جميع معاملات الذاكرة في `OP_STORE` و `OP_LOAD` تقع ضمن حدود الذاكرة الخطية (`slot < MAX_MEM`).
    pub fn verify(code: &'a [u8]) -> Result<Self, VmError> {
        if code.len() > MAX_CODE_LEN {
            return Err(VmError::CodeTooLarge);
        }

        let mut valid_offsets = [0u64; 4];
        let mut jump_targets = [0u64; 4];
        let mut ip = 0usize;

        while ip < code.len() {
            if ip < 256
                && let Some(word) = valid_offsets.get_mut(ip >> 6)
            {
                *word |= 1u64 << (ip & 63);
            }
            let (instr, next) = decode_instruction(code, ip)?;
            match instr {
                DecodedInstr::Store(slot) | DecodedInstr::Load(slot) => {
                    if usize::from(slot) >= MAX_MEM {
                        return Err(VmError::MemoryOutOfBounds);
                    }
                }
                DecodedInstr::Jmp(target)
                | DecodedInstr::Jz(target)
                | DecodedInstr::Jnz(target) => {
                    let target = usize::from(target);
                    if let Some(word) = jump_targets.get_mut(target >> 6) {
                        *word |= 1u64 << (target & 63);
                    }
                }
                DecodedInstr::Halt
                | DecodedInstr::PushU8(_)
                | DecodedInstr::Add
                | DecodedInstr::PushI64(_)
                | DecodedInstr::Sub
                | DecodedInstr::Mul
                | DecodedInstr::Div
                | DecodedInstr::HostEmit => {}
            }
            ip = next;
        }

        for (jump, valid) in jump_targets.into_iter().zip(valid_offsets) {
            if (jump & !valid) != 0 {
                return Err(VmError::InvalidJumpTarget);
            }
        }
        Ok(Self { code })
    }

    /// يعيد شريحة الشيفرة الوسيطة الأصلية المستعارة دون نسخ.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.code
    }

    /// ينفّذ البرنامج المُتحقَّق منه عبر المفكّك الموحَّد `decode_instruction` بصفر تخصيصات على الكومة
    /// ودون إعادة التحقق السكوني، مع فرض سقف الوقود (`fuel`)، وسقف المكدس (`MAX_STACK`)، والذاكرة
    /// الخطية (`MAX_MEM`)، وسقف مخرجات المضيف (`MAX_EMIT`)، وصلاحيات المضيف (`caps`)، والحسابات المحمية (`checked_*`).
    ///
    /// يعيد `(top_of_stack, emitted_values)` داخل [`VmOutput`] المضمَّن عند الوصول إلى `OP_HALT`.
    pub fn execute(&self, mut fuel: u32, caps: u32) -> Result<(i64, VmOutput), VmError> {
        let code = self.code;
        let mut stack = VmStack::new();
        let mut mem = [0i64; MAX_MEM];
        let mut emitted = VmOutput::new();
        let mut ip: usize = 0;

        while ip < code.len() {
            fuel = fuel.checked_sub(1).ok_or(VmError::OutOfFuel)?;
            let (instr, next_ip) = decode_instruction(code, ip)?;
            match instr {
                DecodedInstr::Halt => return Ok((stack.pop()?, emitted)),
                DecodedInstr::PushU8(imm) => {
                    stack.push(i64::from(imm))?;
                    ip = next_ip;
                }
                DecodedInstr::Add => {
                    let rhs = stack.pop()?;
                    let lhs = stack.pop()?;
                    stack.push(lhs.checked_add(rhs).ok_or(VmError::IntOverflow)?)?;
                    ip = next_ip;
                }
                DecodedInstr::PushI64(imm) => {
                    stack.push(imm)?;
                    ip = next_ip;
                }
                DecodedInstr::Sub => {
                    let rhs = stack.pop()?;
                    let lhs = stack.pop()?;
                    stack.push(lhs.checked_sub(rhs).ok_or(VmError::IntOverflow)?)?;
                    ip = next_ip;
                }
                DecodedInstr::Mul => {
                    let rhs = stack.pop()?;
                    let lhs = stack.pop()?;
                    stack.push(lhs.checked_mul(rhs).ok_or(VmError::IntOverflow)?)?;
                    ip = next_ip;
                }
                DecodedInstr::Div => {
                    let rhs = stack.pop()?;
                    let lhs = stack.pop()?;
                    if rhs == 0 {
                        return Err(VmError::DivisionByZero);
                    }
                    // checked_div يلتقط فخ i64::MIN / -1 دون SIGFPE أو panic!
                    stack.push(lhs.checked_div(rhs).ok_or(VmError::IntOverflow)?)?;
                    ip = next_ip;
                }
                DecodedInstr::Jmp(target) => {
                    ip = usize::from(target);
                }
                DecodedInstr::Jz(target) => {
                    ip = if stack.pop()? == 0 {
                        usize::from(target)
                    } else {
                        next_ip
                    };
                }
                DecodedInstr::Jnz(target) => {
                    ip = if stack.pop()? != 0 {
                        usize::from(target)
                    } else {
                        next_ip
                    };
                }
                DecodedInstr::Store(slot) => {
                    let val = stack.pop()?;
                    *mem.get_mut(usize::from(slot))
                        .ok_or(VmError::MemoryOutOfBounds)? = val;
                    ip = next_ip;
                }
                DecodedInstr::Load(slot) => {
                    if stack.len() >= MAX_STACK {
                        return Err(VmError::StackOverflow);
                    }
                    let val = *mem
                        .get(usize::from(slot))
                        .ok_or(VmError::MemoryOutOfBounds)?;
                    stack.push(val)?;
                    ip = next_ip;
                }
                DecodedInstr::HostEmit => {
                    if (caps & CAP_EMIT) == 0 {
                        return Err(VmError::CapabilityDenied);
                    }
                    let val = stack.pop()?;
                    emitted.push(val)?;
                    ip = next_ip;
                }
            }
        }

        Err(VmError::MissingHalt)
    }
}

/// يتحقق سكونيًا قبل التنفيذ (وبصفر تخصيصات على الكومة `Heap`) من أن طول البرنامج لا يتجاوز
/// [`MAX_CODE_LEN`]، وأن جميع التعليمات مكتملة، وأن جميع أهداف القفز (`OP_JMP`، `OP_JZ`، `OP_JNZ`)
/// تقع داخل حدود الشيفرة الوسيطة وتستهدف بداية تعليمة صالحة لا منتصف معامل فوري.
///
/// غلاف توافق خفيف فوق [`VerifiedProgram::verify`].
pub fn verify_jump_targets(code: &[u8]) -> Result<(), VmError> {
    VerifiedProgram::verify(code).map(|_| ())
}

/// يشغّل برنامج شيفرة وسيطة داخل آلة محصَّنة تتحقق سكونيًا من صحة التعليمات وأهداف القفز
/// عبر [`VerifiedProgram::verify`] ثم تنفّذه عبر [`VerifiedProgram::execute`]، مع فرض سقف الوقود
/// (`fuel`)، وسقف المكدس (`MAX_STACK`)، والذاكرة الخطية المحدودة (`MAX_MEM`)، وسقف مخرجات المضيف
/// (`MAX_EMIT`)، واستدعاءات المضيف المقيَّدة بالصلاحيات (`caps`)، والحسابات المحمية (`checked_*`).
///
/// **ملاحظة معمارية (مدى القفز):** معامل القفز في `OP_JMP`/`OP_JZ`/`OP_JNZ` من النوع `u8`،
/// مما يقيّد أهداف القفز بأول `256` بايت فقط (`<= 255`)؛ للبرامج الأكبر يلزم استخدام معامل
/// أوسع مثل `u16` (عنوان مطلق) أو `i32` (إزاحة نسبية).
///
/// يعيد `(top_of_stack, emitted_values)` عند الوصول إلى `OP_HALT`.
pub fn run_vm(code: &[u8], fuel: u32, caps: u32) -> Result<(i64, VmOutput), VmError> {
    VerifiedProgram::verify(code)?.execute(fuel, caps)
}
