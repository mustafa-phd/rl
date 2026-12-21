//! # مختبر المستوى 2: نمط `Typestate` والأنواع الجبرية (`ADTs`)
//!
//! الهدف: فرض ثوابت المجال وقت الترجمة والتشغيل:
//! 1. منع منفذ صفري (`Port(0)`) عبر نمط `Newtype`.
//! 2. نقل جلسة `Connection<State>` عبر الحالات:
//!    `Disconnected -> Connected -> Authenticated -> Disconnected`
//!    بحيث لا يمكن استدعاء `send_command` إلا بعد المصادقة.
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-02-typestate
//! ```

#![forbid(unsafe_code)]

use std::marker::PhantomData;

/// أخطاء التحقق في آلة حالة الاتصال.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnError {
    InvalidPort,
    EmptyHost,
    InvalidToken,
    EmptyCommand,
}

/// نوع مغلّف (`Newtype`) يضمن أن رقم المنفذ غير صفري (`1..=65535`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Port(u16);

impl Port {
    /// أنشئ منفذًا صالحًا، وارفض القيمة `0` بإرجاع `Err(ConnError::InvalidPort)`.
    pub fn new(value: u16) -> Result<Self, ConnError> {
        // ثابت مكسور عمدًا: يقبل القيمة 0 دون تحقق. أصلحه!
        Ok(Self(value))
    }

    /// أعد رقم المنفذ الداخلي.
    pub fn get(self) -> u16 {
        self.0
    }
}

/// علامات الحالات صفرية الحجم (`Zero-Sized Types`).
#[derive(Debug)]
pub struct Disconnected;
#[derive(Debug)]
pub struct Connected;
#[derive(Debug)]
pub struct Authenticated;

/// آلة حالة اتصال محروسة بالأنواع (`Typestate FSM`).
#[derive(Debug)]
pub struct Connection<State> {
    host: String,
    port: Port,
    _state: PhantomData<State>,
}

impl<State> Connection<State> {
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> Port {
        self.port
    }
}

impl Connection<Disconnected> {
    /// أنشئ اتصالًا جديدًا في حالة `Disconnected`.
    pub fn new(host: impl Into<String>, port: Port) -> Self {
        Self {
            host: host.into(),
            port,
            _state: PhantomData,
        }
    }

    /// انتقل من `Disconnected` إلى `Connected`.
    ///
    /// - ارفض المضيف الفارغ (أو المسافات فقط) بـ `Err(ConnError::EmptyHost)`.
    /// - استهلك `self` وأعد `Ok(Connection<Connected>)`.
    pub fn connect(self) -> Result<Connection<Connected>, ConnError> {
        todo!("تحقق من أن host غير فارغ ثم أعد Connection<Connected>")
    }
}

impl Connection<Connected> {
    /// انتقل من `Connected` إلى `Authenticated`.
    ///
    /// - يجب أن يبدأ `token` بالبادئة `"tok_"` وألا يكون فارغًا بعدها (`token.len() > 4`).
    /// - وإلا أعد `Err(ConnError::InvalidToken)`.
    #[allow(unused_variables)]
    pub fn authenticate(self, token: &str) -> Result<Connection<Authenticated>, ConnError> {
        todo!("تحقق من صلاحية token ثم أعد Connection<Authenticated>")
    }
}

impl Connection<Authenticated> {
    /// أرسل أمرًا على اتصال مصادَق عليه فقط.
    ///
    /// - ارفض الأمر الفارغ (بعد `trim()`) بـ `Err(ConnError::EmptyCommand)`.
    /// - أعد `Ok(format!("{}:{}> {}", self.host, self.port.get(), cmd.trim()))`.
    #[allow(unused_variables)]
    pub fn send_command(&self, cmd: &str) -> Result<String, ConnError> {
        todo!("تحقق من الأمر وأعد الصيغة المطلوبة")
    }

    /// أعد الاتصال إلى حالة `Disconnected`.
    pub fn disconnect(self) -> Connection<Disconnected> {
        todo!("أعد Connection<Disconnected> بنفس host و port")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_rejects_zero_and_accepts_valid_values() {
        assert_eq!(Port::new(0), Err(ConnError::InvalidPort));
        let port = Port::new(8443).expect("المنفذ 8443 صالح");
        assert_eq!(port.get(), 8443);
    }

    #[test]
    fn phantom_state_is_zero_sized() {
        assert_eq!(std::mem::size_of::<PhantomData<Connected>>(), 0);
        assert_eq!(
            std::mem::size_of::<Connection<Disconnected>>(),
            std::mem::size_of::<Connection<Authenticated>>()
        );
    }

    #[test]
    fn valid_typestate_lifecycle_succeeds() {
        let port = Port::new(443).unwrap();
        let conn = Connection::new("api.internal", port);
        assert_eq!(conn.host(), "api.internal");
        assert_eq!(conn.port().get(), 443);

        let conn = conn.connect().expect("يجب أن ينجح الاتصال");
        let conn = conn
            .authenticate("tok_secret_42")
            .expect("يجب أن تنجح المصادقة");
        let resp = conn
            .send_command("  PING  ")
            .expect("يجب أن ينجح إرسال الأمر");
        assert_eq!(resp, "api.internal:443> PING");

        let disconnected = conn.disconnect();
        assert_eq!(disconnected.host(), "api.internal");
    }

    #[test]
    fn invalid_inputs_are_rejected_at_each_stage() {
        let port = Port::new(8080).unwrap();

        let empty_host = Connection::new("   ", port);
        assert_eq!(empty_host.connect().unwrap_err(), ConnError::EmptyHost);

        let connected = Connection::new("db.local", port).connect().unwrap();
        assert_eq!(
            connected.authenticate("bad_token").unwrap_err(),
            ConnError::InvalidToken
        );

        let connected = Connection::new("db.local", port).connect().unwrap();
        assert_eq!(
            connected.authenticate("tok_").unwrap_err(),
            ConnError::InvalidToken
        );

        let authed = Connection::new("db.local", port)
            .connect()
            .unwrap()
            .authenticate("tok_ok")
            .unwrap();
        assert_eq!(
            authed.send_command("   ").unwrap_err(),
            ConnError::EmptyCommand
        );
    }
}
