//! آلة بايت كود محصَّنة محدودة الموارد (سقف الوقود `fuel`، سقف المكدس `MAX_STACK`،
//! الذاكرة الخطية `MAX_MEM`، سقف مخرجات المضيف `MAX_EMIT`، صلاحيات `CAP_EMIT`،
//! وحسابات `checked_*`) مع فحص سكوني لأهداف القفز قبل التنفيذ.

use core::fmt;
use core::ops::Deref;

/// السقف الأقصى لعمق مكدس آلة البايت كود لمنع استنزاف الذاكرة أو فيضان المكدس.
pub const MAX_STACK: usize = 64;

/// السقف الأقصى لخلايا الذاكرة الخطية داخل آلة البايت كود (`[i64; MAX_MEM]`).
pub const MAX_MEM: usize = 16;

/// السقف الأقصى لعدد القيم التي يمكن إصدارها عبر `OP_HOST_EMIT` لمنع تضخم المخرجات.
pub const MAX_EMIT: usize = 16;

/// السقف الأقصى لطول برنامج البايت كود بالبايت لمنع استنزاف الذاكرة أو المعالج قبل فحص الوقود.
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

/// تعليمة قفز غير مشروط إلى فهرس بايت `u8` داخل برنامج البايت كود.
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

/// أخطاء تنفيذ آلة البايت كود المحصَّنة دون أي `panic!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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
        if self.len >= MAX_STACK {
            return Err(VmError::StackOverflow);
        }
        self.slots[self.len] = value;
        self.len += 1;
        Ok(())
    }

    fn pop(&mut self) -> Result<i64, VmError> {
        let idx = self.len.checked_sub(1).ok_or(VmError::StackUnderflow)?;
        self.len = idx;
        Ok(self.slots[idx])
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
        &self.slots[..self.len]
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
        if self.len >= MAX_EMIT {
            return Err(VmError::OutputLimitExceeded);
        }
        self.slots[self.len] = value;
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

/// برنامج بايت كود مُتحقَّق منه سكونيًا (نمط Typestate صفري النسخ).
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
    /// `[u64; 4]` (64 بايت فقط) من أن طول البرنامج لا يتجاوز [`MAX_CODE_LEN`]، وأن جميع
    /// التعليمات مكتملة، وأن جميع أهداف القفز (`OP_JMP`، `OP_JZ`، `OP_JNZ`) تستهدف بداية
    /// تعليمة صالحة لا منتصف معامل فوري، وأن جميع معاملات الذاكرة في `OP_STORE` و `OP_LOAD`
    /// تقع ضمن حدود الذاكرة الخطية (`slot < MAX_MEM`).
    pub fn verify(code: &'a [u8]) -> Result<Self, VmError> {
        if code.len() > MAX_CODE_LEN {
            return Err(VmError::CodeTooLarge);
        }

        let mut valid_offsets = [0u64; 4];
        let mut jump_targets = [0u64; 4];
        let mut ip = 0usize;

        while let Some(&op) = code.get(ip) {
            if ip < 256 {
                valid_offsets[ip >> 6] |= 1u64 << (ip & 63);
            }
            let width = match op {
                OP_HALT | OP_ADD | OP_SUB | OP_MUL | OP_DIV | OP_HOST_EMIT => 1,
                OP_PUSH_U8 => 2,
                OP_STORE | OP_LOAD => {
                    let slot_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                    let slot = usize::from(*code.get(slot_idx).ok_or(VmError::BadOpcode)?);
                    if slot >= MAX_MEM {
                        return Err(VmError::MemoryOutOfBounds);
                    }
                    2
                }
                OP_JMP | OP_JZ | OP_JNZ => {
                    let target_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                    let target = usize::from(*code.get(target_idx).ok_or(VmError::BadOpcode)?);
                    jump_targets[target >> 6] |= 1u64 << (target & 63);
                    2
                }
                OP_PUSH_I64 => 9,
                _ => return Err(VmError::BadOpcode),
            };
            let next = ip.checked_add(width).ok_or(VmError::BadOpcode)?;
            if next > code.len() {
                return Err(VmError::BadOpcode);
            }
            ip = next;
        }

        for w in 0..4 {
            if (jump_targets[w] & !valid_offsets[w]) != 0 {
                return Err(VmError::InvalidJumpTarget);
            }
        }
        Ok(Self { code })
    }

    /// يعيد شريحة البايت كود الأصلية المستعارة دون نسخ.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.code
    }

    /// ينفّذ البرنامج المُتحقَّق منه بصفر تخصيصات على الكومة ودون إعادة التحقق السكوني،
    /// مع فرض سقف الوقود (`fuel`)، وسقف المكدس (`MAX_STACK`)، والذاكرة الخطية (`MAX_MEM`)،
    /// وسقف مخرجات المضيف (`MAX_EMIT`)، وصلاحيات المضيف (`caps`)، والحسابات المحمية (`checked_*`).
    ///
    /// يعيد `(top_of_stack, emitted_values)` داخل [`VmOutput`] المضمَّن عند الوصول إلى `OP_HALT`.
    pub fn execute(&self, mut fuel: u32, caps: u32) -> Result<(i64, VmOutput), VmError> {
        let code = self.code;
        let mut stack = VmStack::new();
        let mut mem = [0i64; MAX_MEM];
        let mut emitted = VmOutput::new();
        let mut ip: usize = 0;

        while let Some(&op) = code.get(ip) {
            fuel = fuel.checked_sub(1).ok_or(VmError::OutOfFuel)?;
            match op {
                OP_HALT => return Ok((stack.pop()?, emitted)),
                OP_PUSH_U8 => {
                    let imm_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                    let imm = i64::from(*code.get(imm_idx).ok_or(VmError::BadOpcode)?);
                    stack.push(imm)?;
                    ip = ip.checked_add(2).ok_or(VmError::BadOpcode)?;
                }
                OP_ADD => {
                    let b = stack.pop()?;
                    let a = stack.pop()?;
                    stack.push(a.checked_add(b).ok_or(VmError::IntOverflow)?)?;
                    ip = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                }
                OP_PUSH_I64 => {
                    let start = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                    let end = ip.checked_add(9).ok_or(VmError::BadOpcode)?;
                    let bytes: [u8; 8] = code
                        .get(start..end)
                        .ok_or(VmError::BadOpcode)?
                        .try_into()
                        .map_err(|_| VmError::BadOpcode)?;
                    stack.push(i64::from_le_bytes(bytes))?;
                    ip = end;
                }
                OP_SUB => {
                    let b = stack.pop()?;
                    let a = stack.pop()?;
                    stack.push(a.checked_sub(b).ok_or(VmError::IntOverflow)?)?;
                    ip = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                }
                OP_MUL => {
                    let b = stack.pop()?;
                    let a = stack.pop()?;
                    stack.push(a.checked_mul(b).ok_or(VmError::IntOverflow)?)?;
                    ip = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                }
                OP_DIV => {
                    let b = stack.pop()?;
                    let a = stack.pop()?;
                    if b == 0 {
                        return Err(VmError::DivisionByZero);
                    }
                    // checked_div يلتقط فخ i64::MIN / -1 دون SIGFPE أو panic!
                    stack.push(a.checked_div(b).ok_or(VmError::IntOverflow)?)?;
                    ip = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                }
                OP_JMP => {
                    let target_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                    let target = usize::from(*code.get(target_idx).ok_or(VmError::BadOpcode)?);
                    ip = target;
                }
                OP_JZ | OP_JNZ => {
                    let target_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                    let target = usize::from(*code.get(target_idx).ok_or(VmError::BadOpcode)?);
                    let cond = stack.pop()?;
                    let take_jump = if op == OP_JZ { cond == 0 } else { cond != 0 };
                    ip = if take_jump {
                        target
                    } else {
                        ip.checked_add(2).ok_or(VmError::BadOpcode)?
                    };
                }
                OP_STORE => {
                    let slot_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                    let slot = usize::from(*code.get(slot_idx).ok_or(VmError::BadOpcode)?);
                    let val = stack.pop()?;
                    *mem.get_mut(slot).ok_or(VmError::MemoryOutOfBounds)? = val;
                    ip = ip.checked_add(2).ok_or(VmError::BadOpcode)?;
                }
                OP_LOAD => {
                    let slot_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                    let slot = usize::from(*code.get(slot_idx).ok_or(VmError::BadOpcode)?);
                    if stack.len() >= MAX_STACK {
                        return Err(VmError::StackOverflow);
                    }
                    let val = *mem.get(slot).ok_or(VmError::MemoryOutOfBounds)?;
                    stack.push(val)?;
                    ip = ip.checked_add(2).ok_or(VmError::BadOpcode)?;
                }
                OP_HOST_EMIT => {
                    if (caps & CAP_EMIT) == 0 {
                        return Err(VmError::CapabilityDenied);
                    }
                    let val = stack.pop()?;
                    emitted.push(val)?;
                    ip = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                }
                _ => return Err(VmError::BadOpcode),
            }
        }

        Err(VmError::MissingHalt)
    }
}

/// يتحقق سكونيًا قبل التنفيذ (وبصفر تخصيصات على الكومة `Heap`) من أن طول البرنامج لا يتجاوز
/// [`MAX_CODE_LEN`]، وأن جميع التعليمات مكتملة، وأن جميع أهداف القفز (`OP_JMP`، `OP_JZ`، `OP_JNZ`)
/// تقع داخل حدود البايت كود وتستهدف بداية تعليمة صالحة لا منتصف معامل فوري.
///
/// غلاف توافق خفيف فوق [`VerifiedProgram::verify`].
pub fn verify_jump_targets(code: &[u8]) -> Result<(), VmError> {
    VerifiedProgram::verify(code).map(|_| ())
}

/// يشغّل برنامج بايت كود داخل آلة محصَّنة تتحقق سكونيًا من صحة التعليمات وأهداف القفز
/// عبر [`VerifiedProgram::verify`] ثم تنفّذه عبر [`VerifiedProgram::execute`]، مع فرض سقف الوقود
/// (`fuel`)، وسقف المكدس (`MAX_STACK`)، والذاكرة الخطية المحدودة (`MAX_MEM`)، وسقف مخرجات المضيف
/// (`MAX_EMIT`)، واستدعاءات المضيف المقيَّدة بالصلاحيات (`caps`)، والحسابات المحمية (`checked_*`).
///
/// **ملاحظة معمارية (مدى القفز):** معامل القفز في `OP_JMP`/`OP_JZ`/`OP_JNZ` من النوع `u8`،
/// مما يقيّد أهداف القفز بأول `256` بايت فقط (`<= 255`)؛ للبرامج الأكبر يلزم استخدام معامل
/// أوسع مثل `u16` (عنوان مطلق) أو `i32` (إزاحة نسبية).
///
/// يعيد `(top_of_stack, emitted_values)` عند الوصول إلى `OP_HALT`.
pub fn run_vm(code: &[u8], fuel: u32, caps: u32) -> Result<(i64, Vec<i64>), VmError> {
    let program = VerifiedProgram::verify(code)?;
    let (top, emitted) = program.execute(fuel, caps)?;
    Ok((top, emitted.as_slice().to_vec()))
}
