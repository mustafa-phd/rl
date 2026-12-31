//! سجلّ الهويات الموثوق (`AuthStore`) والتحقق ثابت الزمن دون تفريع مبكر.

use crate::domain::{AuthError, Role, UserId, normalize_label};
use secret_primitives::{Choice, SecretString, constant_time_eq_choice};
use std::collections::HashMap;
use std::collections::hash_map::Entry;

#[derive(Debug)]
struct StoredIdentity {
    username: String,
    role: Role,
    token_verifier: SecretString,
}

/// السقف الافتراضي لعدد الهويات المسجَّلة في [`AuthStore`] لمنع استنزاف الذاكرة (`OOM DoS`).
pub const DEFAULT_MAX_IDENTITIES: usize = 10_000;

/// سجلّ هويات موثوق (`IdentityRegistry` / `AuthStore`) يحفظ الصلاحية المرجعية (`Role`)
/// ومحقّق الرمز السري (`SecretString` بـ `ZeroizeOnDrop`) بسقف سعة صارم، ويُعدّ المصدر الوحيد للثقة عند المصادقة.
#[derive(Debug)]
pub struct AuthStore {
    identities: HashMap<UserId, StoredIdentity>,
    max_identities: usize,
    dummy_identity: StoredIdentity,
}

impl Default for AuthStore {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_IDENTITIES)
    }
}

impl AuthStore {
    /// ينشئ سجلّ هويات فارغًا بالسعة الافتراضية ([`DEFAULT_MAX_IDENTITIES`]) مع هوية وهمية ثابتة
    /// لمنع التسريب الزمني عند غياب `user_id`.
    pub fn new() -> Self {
        Self::default()
    }

    /// ينشئ سجلّ هويات فارغًا بسقف سعة صريح (`max_identities`) يرفض التسجيل الزائد بفشل مغلق
    /// دون تخصيص مسبق مفرط.
    pub fn with_capacity(max_identities: usize) -> Self {
        Self {
            identities: HashMap::new(),
            max_identities,
            dummy_identity: StoredIdentity {
                username: String::from("dummy-user-placeholder"),
                role: Role::Viewer,
                token_verifier: SecretString::new("dummy-token-verifier-placeholder"),
            },
        }
    }

    /// يعيد عدد الهويات المسجَّلة حاليًا.
    pub fn len(&self) -> usize {
        self.identities.len()
    }

    /// يعيد `true` إذا كان السجلّ خاليًا من الهويات.
    pub fn is_empty(&self) -> bool {
        self.identities.is_empty()
    }

    /// يعيد السقف الأقصى لعدد الهويات المسموح بتسجيلها في هذا السجلّ.
    pub const fn max_identities(&self) -> usize {
        self.max_identities
    }

    /// يسجّل هوية مستخدم موثوقة مع صلاحيته المرجعية ورمزه السري، ويفشل مغلقًا بـ [`AuthError::CapacityExceeded`]
    /// قبل الإدراج عند بلوغ السقف الأقصى.
    pub fn register(
        &mut self,
        user_id: UserId,
        raw_username: &str,
        role: Role,
        secret_token: &str,
    ) -> Result<(), AuthError> {
        let normalized = normalize_label(raw_username);
        if normalized.is_empty() {
            return Err(AuthError::EmptyInput("username"));
        }
        if secret_token.trim().is_empty() {
            return Err(AuthError::EmptyInput("token"));
        }
        let is_full = self.identities.len() >= self.max_identities;
        match self.identities.entry(user_id) {
            Entry::Occupied(_) => Err(AuthError::DuplicateUser(user_id)),
            Entry::Vacant(vacant) => {
                if is_full {
                    return Err(AuthError::CapacityExceeded {
                        max: self.max_identities,
                    });
                }
                vacant.insert(StoredIdentity {
                    username: normalized.into_owned(),
                    role,
                    token_verifier: SecretString::new(secret_token),
                });
                Ok(())
            }
        }
    }

    /// يتحقّق من الهوية والرمز بزمن ثابت ودون تفريع مبكر على غياب `user_id`،
    /// ويعيد الصلاحية المرجعية من السجلّ فقط.
    pub(crate) fn verify(
        &self,
        user_id: UserId,
        normalized_username: &str,
        presented_token: &str,
    ) -> Result<Role, AuthError> {
        let token_non_empty = Choice::from(u8::from(!presented_token.trim().is_empty()));
        let (identity, user_present) = match self.identities.get(&user_id) {
            Some(found) => (found, Choice::from(1u8)),
            None => (&self.dummy_identity, Choice::from(0u8)),
        };
        let token_ok = constant_time_eq_choice(
            presented_token.as_bytes(),
            identity.token_verifier.as_bytes(),
        );
        let user_ok =
            constant_time_eq_choice(normalized_username.as_bytes(), identity.username.as_bytes());
        let authorized = token_non_empty & user_present & token_ok & user_ok;
        if bool::from(authorized) {
            Ok(identity.role)
        } else {
            Err(AuthError::InvalidCredentials)
        }
    }
}
