//! تدريب 02 — منع الانتقال غير الصالح وإعادة الاستخدام في `Sealed Typestate` (`E0599`).
//!
//! المهمة: يحاول `main` اعتماد معاملة في حالة `Draft` قبل توقيعها (`E0599`)، ثم يعيد استخدام
//! `draft` بعد نقله (وهو ما يرفضه فاحص الاستعارة بعد إصلاح الانتقال). أصلح تدفق الانتقالات الخطّية في `main` دون تعديل وحدة `tx`.

mod tx {
    use core::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait TxState: sealed::Sealed {}

    #[derive(Debug)]
    pub struct Draft(());
    #[derive(Debug)]
    pub struct Signed(());
    #[derive(Debug)]
    pub struct Committed(());

    impl sealed::Sealed for Draft {}
    impl sealed::Sealed for Signed {}
    impl sealed::Sealed for Committed {}
    impl TxState for Draft {}
    impl TxState for Signed {}
    impl TxState for Committed {}

    #[derive(Debug)]
    pub struct SealedTx<S: TxState> {
        id: u64,
        amount: u64,
        _state: PhantomData<fn() -> S>,
    }

    impl SealedTx<Draft> {
        pub const fn new_draft(id: u64, amount: u64) -> Self {
            Self {
                id,
                amount,
                _state: PhantomData,
            }
        }

        pub fn sign(self, valid: bool) -> Result<SealedTx<Signed>, Self> {
            if valid {
                Ok(SealedTx {
                    id: self.id,
                    amount: self.amount,
                    _state: PhantomData,
                })
            } else {
                Err(self)
            }
        }
    }

    impl SealedTx<Signed> {
        pub fn commit(self) -> SealedTx<Committed> {
            SealedTx {
                id: self.id,
                amount: self.amount,
                _state: PhantomData,
            }
        }
    }

    impl SealedTx<Committed> {
        pub const fn receipt(&self) -> (u64, u64) {
            (self.id, self.amount)
        }
    }
}

fn main() {
    let draft = tx::SealedTx::new_draft(42, 900);

    // خطأ مقصود (E0599): لا يمكن استدعاء `commit` على `SealedTx<Draft>` قبل `sign`.
    let committed = draft.commit();
    // خطأ مقصود (E0382): استهلك الانتقال الخطّي `draft` ولا يمكن إعادة توقيعه.
    let _again = draft.sign(true);

    assert_eq!(committed.receipt(), (42, 900));
}
