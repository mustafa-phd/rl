//! تحليل عودي للأنواع لاكتشاف الأسرار الخام عبر المصنّف الموحّد في `ex_ast_core::security::secret`.

use std::collections::HashMap;

use ex_ast_core::ast::ParsedSource;
use ex_ast_core::security::secret::SecretTypeClassifier;
use ex_ast_core::shared::LocalTypeResolver;
use syn::Type;

pub(super) struct RawSecretTypeIndex<'a> {
    resolver: &'a LocalTypeResolver<'static>,
}

impl<'a> RawSecretTypeIndex<'a> {
    pub(super) fn from_parsed(parsed: &'a ParsedSource) -> Self {
        Self {
            resolver: parsed.local_type_resolver(),
        }
    }

    pub(super) fn type_contains_raw_secret(
        &self,
        ty: &Type,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
    ) -> bool {
        SecretTypeClassifier::new(self.resolver).type_contains_raw_secret(ty, aliases, mod_path)
    }
}
