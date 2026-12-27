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

/// سجلّ هويات موثوق (`IdentityRegistry` / `AuthStore`) يحفظ الصلاحية المرجعية (`Role`)
/// ومحقّق الرمز السري (`SecretString` بـ `ZeroizeOnDrop`)، ويُعدّ المصدر الوحيد للثقة عند المصادقة.
#[derive(Debug)]
pub struct AuthStore {
    identities: HashMap<UserId, StoredIdentity>,
    dummy_identity: StoredIdentity,
}

impl Default for AuthStore {
    fn default() -> Self {
        Self {
            identities: HashMap::new(),
            dummy_identity: StoredIdentity {
                username: String::from("dummy-user-placeholder"),
                role: Role::Viewer,
                token_verifier: SecretString::new("dummy-token-verifier-placeholder"),
            },
        }
    }
}

impl AuthStore {
    /// ينشئ سجلّ هويات فارغًا مع هوية وهمية ثابتة لمنع التسريب الزمني عند غياب `user_id`.
    pub fn new() -> Self {
        Self::default()
    }

    /// يسجّل هوية مستخدم موثوقة مع صلاحيته المرجعية ورمزه السري.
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
        match self.identities.entry(user_id) {
            Entry::Occupied(_) => Err(AuthError::DuplicateUser(user_id)),
            Entry::Vacant(vacant) => {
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
