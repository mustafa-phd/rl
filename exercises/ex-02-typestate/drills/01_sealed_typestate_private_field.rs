//! تدريب 01 — حدود الرؤية وتزوير `Typestate` بحقول خاصة (`E0451`).
//!
//! المهمة: تمنع الحقول الخاصة وعلامات الحالة المختومة داخل `mod auth` أي كود خارجي
//! من بناء `Session<Authenticated>` مباشرةً؛ أصلح `main` لاستخدام المسار الشرعي
//! (`Session::new` ثم `authenticate`) دون إضعاف رؤية الحقول داخل `mod auth`.

mod auth {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait SessionState: sealed::Sealed {}

    pub struct Unauthenticated(());
    pub struct Authenticated(());

    impl sealed::Sealed for Unauthenticated {}
    impl sealed::Sealed for Authenticated {}
    impl SessionState for Unauthenticated {}
    impl SessionState for Authenticated {}

    pub struct Session<S: SessionState> {
        user: String,
        _state: PhantomData<fn() -> S>,
    }

    impl Session<Unauthenticated> {
        pub fn new(user: &str) -> Self {
            Self {
                user: user.to_owned(),
                _state: PhantomData,
            }
        }

        pub fn authenticate(self, token: &str) -> Result<Session<Authenticated>, &'static str> {
            if token == "tok_valid" {
                Ok(Session {
                    user: self.user,
                    _state: PhantomData,
                })
            } else {
                Err("invalid token")
            }
        }
    }

    impl Session<Authenticated> {
        pub fn user(&self) -> &str {
            &self.user
        }
    }
}

fn main() {
    let authed = auth::Session::<auth::Authenticated> {
        user: String::from("alice"),
        _state: std::marker::PhantomData,
    };
    assert_eq!(authed.user(), "alice");
    assert_eq!(std::mem::size_of::<auth::Authenticated>(), 0);
}
