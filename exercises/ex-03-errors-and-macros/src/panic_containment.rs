//! # التمرين 7 (درس 3.2ب): احتواء الذعر (`catch_unwind`) وعزل الحالة (`UnwindSafe`) واستخراج الحمولة
//!
//! الهدف: تطبيق حدود احتواء ذعر منضبطة بصفر تبعيات خارجية وبلا `unsafe`:
//! 1. **استخراج الحمولة المُنمَّطة (`extract_panic_payload`):** تمييز حمولة `&'static str`
//!    عن `String` عن أي نوع آخر معتم (`PanicPayload::Opaque`).
//! 2. **حدّ احتواء الذعر (`contain_panic_boundary`):** تغليف مهمة تحقق `panic::UnwindSafe`
//!    عبر `std::panic::catch_unwind` لتحويل الذعر الطارئ إلى `ContainmentError::Panicked`.
//! 3. **عزل الحالة وتسميمها (`IsolatedLedger`):** منع إعادة استخدام حالة قابلة للتعديل بعد
//!    ذعر مُلتقَط (حماية ثوابت `AssertUnwindSafe` المنطقية عبر وسم الحالة كـ `poisoned`).

use std::any::Any;
use std::fmt;
use std::panic::UnwindSafe;

/// حمولة الذعر المستخرَجة من `Box<dyn Any + Send>` دون فقدان نوع الرسالة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PanicPayload {
    /// رسالة ذعر نصية ساكنة (`&'static str`).
    StaticStr(&'static str),
    /// رسالة ذعر نصية مملوكة (`String`، مثل `panic!("id={}", n)`).
    OwnedString(String),
    /// حمولة ذعر من نوع غير نصي (مثل رقم أو بنية مخصّصة).
    Opaque,
}

impl fmt::Display for PanicPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaticStr(msg) => f.write_str(msg),
            Self::OwnedString(msg) => f.write_str(msg),
            Self::Opaque => f.write_str("opaque panic payload"),
        }
    }
}

/// خطأ حدود احتواء الذعر وعزل الحالة في الدرس 3.2ب.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainmentError {
    /// تم التقاط ذعر عند حدّ العزل وتحويله إلى حمولة مُنمَّطة.
    Panicked(PanicPayload),
    /// تعرّض السجل الداخلي لذعر سابق فأصبح مسمَّمًا ويرفض العمليات اللاحقة حتى إعادة بنائه.
    StatePoisoned,
}

impl fmt::Display for ContainmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Panicked(payload) => write!(f, "isolated boundary caught panic: {payload}"),
            Self::StatePoisoned => f.write_str("isolated ledger state is poisoned after a panic"),
        }
    }
}

impl std::error::Error for ContainmentError {}

/// يستخرج حمولة الذعر المُنمَّطة من كائن `Box<dyn Any + Send>` الناتج عن `catch_unwind`.
///
/// المواصفة السلوكية:
/// - إذا كانت الحمولة `&'static str`: أعد `PanicPayload::StaticStr(s)`.
/// - إذا كانت الحمولة `String`: أعد `PanicPayload::OwnedString(s)`.
/// - لأي نوع آخر (مثل `u32` أو بنية مخصّصة): أعد `PanicPayload::Opaque`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn extract_panic_payload(payload: Box<dyn Any + Send>) -> PanicPayload {
    todo!("استخرج حمولة الذعر المنمطة (&'static str أو String أو Opaque)")
}

/// ينفّذ المهمة `task` داخل حدّ عزل `std::panic::catch_unwind` ويحوّل أي ذعر إلى [`ContainmentError::Panicked`].
///
/// المواصفة السلوكية:
/// - يُشترط أن تكون `task: UnwindSafe` لحماية الثوابت المنطقية وقت الترجمة.
/// - عند اكتمال المهمة دون ذعر: أعد `Ok(value)`.
/// - عند حدوث ذعر: استخرج الحمولة عبر [`extract_panic_payload`] وأعد `Err(ContainmentError::Panicked(_))`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn contain_panic_boundary<F, T>(task: F) -> Result<T, ContainmentError>
where
    F: FnOnce() -> T + UnwindSafe,
{
    todo!("احتوِ الذعر عبر catch_unwind وحوّله إلى ContainmentError::Panicked")
}

/// سجل رصيد معزول يطبّق قاعدة التسميم عند احتواء الذعر (`Poison-on-Unwind`).
///
/// عند استخدام `AssertUnwindSafe` حول حالة قابلة للتعديل، قد يترك الذعر الحالة في وضع
/// وسيط مكسور؛ لذلك يسمّم السجل نفسه فور التقاط ذعر ويرفض أي عملية لاحقة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedLedger {
    balance: u64,
    poisoned: bool,
}

impl IsolatedLedger {
    /// ينشئ سجل رصيد جديدًا سليمًا بالرصيد الابتدائي `initial_balance`.
    pub const fn new(initial_balance: u64) -> Self {
        Self {
            balance: initial_balance,
            poisoned: false,
        }
    }

    /// يعيد الرصيد الحالي إن لم يكن السجل مسمَّمًا، وإلا `None`.
    pub const fn balance(&self) -> Option<u64> {
        if self.poisoned {
            None
        } else {
            Some(self.balance)
        }
    }

    /// يعيد `true` إذا تعرّض السجل لذعر سابق وأصبح مسمَّمًا.
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// يطبّق تعديلًا محكومًا عبر دالة ردّ نداء `updater` داخل حدّ `catch_unwind`.
    ///
    /// المواصفة السلوكية:
    /// - إذا كان السجل مسمَّمًا مسبقًا (`self.poisoned == true`): أعد `Err(ContainmentError::StatePoisoned)` فورًا دون استدعاء `updater`.
    /// - نفّذ `updater(&mut self.balance)` داخل `catch_unwind(AssertUnwindSafe(...))`.
    /// - عند النجاح: أعد `Ok(self.balance)`.
    /// - عند الذعر: اضبط `self.poisoned = true` وأعد `Err(ContainmentError::Panicked(_))`.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn apply_isolated<F>(&mut self, updater: F) -> Result<u64, ContainmentError>
    where
        F: FnOnce(&mut u64),
    {
        todo!("نفّذ apply_isolated مع تسميم السجل تلقائيًا عند التقاط أي ذعر")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic;

    #[test]
    fn contain_panic_boundary_catches_str_and_string_panics() {
        assert_eq!(contain_panic_boundary(|| 21u32 * 2), Ok(42));
        let static_err = contain_panic_boundary(|| -> u32 { panic!("static boom") });
        assert_eq!(
            static_err,
            Err(ContainmentError::Panicked(PanicPayload::StaticStr(
                "static boom"
            )))
        );
        let fmt_err = contain_panic_boundary(|| -> u32 { panic!("job #{}", 7) });
        assert_eq!(
            fmt_err,
            Err(ContainmentError::Panicked(PanicPayload::OwnedString(
                "job #7".to_string()
            )))
        );
    }

    #[test]
    fn extract_panic_payload_handles_opaque_non_string_payload() {
        let opaque_box: Box<dyn Any + Send> = Box::new(99_u32);
        assert_eq!(extract_panic_payload(opaque_box), PanicPayload::Opaque);

        let caught = panic::catch_unwind(|| {
            panic::panic_any(404_u16);
        })
        .unwrap_err();
        assert_eq!(extract_panic_payload(caught), PanicPayload::Opaque);
    }

    fn assert_panic_containment_guards() {
        let ast =
            ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("panic_containment.rs"));
        ast.assert_non_exhaustive("src/panic_containment.rs", &["ContainmentError"])
            .expect("حارس #[non_exhaustive] على ContainmentError");
        assert!(
            ast.struct_all_fields_private("IsolatedLedger", &["balance", "poisoned"]),
            "حارس التغليف في src/panic_containment.rs: يجب أن تبقى حقول IsolatedLedger (`balance`, `poisoned`) خاصة"
        );
    }

    #[test]
    fn isolated_ledger_poisons_state_after_caught_panic() {
        assert_panic_containment_guards();
        let mut ledger = IsolatedLedger::new(100);
        assert_eq!(ledger.apply_isolated(|bal| *bal += 25), Ok(125));
        assert_eq!(ledger.balance(), Some(125));

        let err = ledger.apply_isolated(|bal| {
            *bal = 0;
            panic!("mid-transfer failure");
        });
        assert_eq!(
            err,
            Err(ContainmentError::Panicked(PanicPayload::StaticStr(
                "mid-transfer failure"
            )))
        );
        assert!(ledger.is_poisoned());
        assert_eq!(ledger.balance(), None);
        assert_eq!(
            ledger.apply_isolated(|bal| *bal += 1),
            Err(ContainmentError::StatePoisoned)
        );
    }
}
