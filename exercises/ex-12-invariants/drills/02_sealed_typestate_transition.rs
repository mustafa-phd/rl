//! تدريب 02 — منع الانتقال غير الصالح وإعادة الاستخدام في `Sealed Typestate` (`E0599`).
//!
//! المهمة: يحاول `main` ترقية إصدار في حالة `Staged` قبل اعتماده (`E0599`)، ثم يعيد استخدام
//! `staged` بعد نقله (وهو ما يرفضه فاحص الاستعارة بعد إصلاح الانتقال).
//! أصلح تدفق الانتقالات الخطّية في `main` دون تعديل وحدة `deploy`.

#![forbid(unsafe_code)]

mod deploy {
    use core::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait DeployStage: sealed::Sealed {}

    #[derive(Debug)]
    pub struct Staged(());
    #[derive(Debug)]
    pub struct Approved(());
    #[derive(Debug)]
    pub struct Released(());

    impl sealed::Sealed for Staged {}
    impl sealed::Sealed for Approved {}
    impl sealed::Sealed for Released {}
    impl DeployStage for Staged {}
    impl DeployStage for Approved {}
    impl DeployStage for Released {}

    #[derive(Debug)]
    pub struct ReleasePipeline<S: DeployStage> {
        service: &'static str,
        version: u16,
        _stage: PhantomData<fn() -> S>,
    }

    impl ReleasePipeline<Staged> {
        pub const fn stage(service: &'static str, version: u16) -> Self {
            Self {
                service,
                version,
                _stage: PhantomData,
            }
        }

        pub fn approve(self, reviewer_ok: bool) -> Result<ReleasePipeline<Approved>, Self> {
            if reviewer_ok {
                Ok(ReleasePipeline {
                    service: self.service,
                    version: self.version,
                    _stage: PhantomData,
                })
            } else {
                Err(self)
            }
        }
    }

    impl ReleasePipeline<Approved> {
        pub fn promote(self) -> ReleasePipeline<Released> {
            ReleasePipeline {
                service: self.service,
                version: self.version,
                _stage: PhantomData,
            }
        }
    }

    impl ReleasePipeline<Released> {
        pub const fn summary(&self) -> (&'static str, u16) {
            (self.service, self.version)
        }
    }
}

fn main() {
    let staged = deploy::ReleasePipeline::stage("api-gateway", 14);

    // خطأ مقصود (E0599): لا يمكن استدعاء `promote` على `ReleasePipeline<Staged>` قبل `approve`.
    let released = staged.promote();
    // خطأ مقصود (E0382): استهلك الانتقال الخطّي `staged` ولا يمكن إعادة اعتماده.
    let _again = staged.approve(true);

    assert_eq!(released.summary(), ("api-gateway", 14));
}
