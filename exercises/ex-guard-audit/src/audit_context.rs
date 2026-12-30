//! سياق التدقيق الموحّد (`AuditContext`) وسمة القواعد (`AuditRule`) وسياسة تخطي `#[cfg(test)]`.
//!
//! تستبدل هذه الوحدة جميع أزواج الأغلفة المكرّرة `audit_*` / `audit_*_with_cfg`
//! بنقطة دخول مطبّعة واحدة تمرّر الشجرة المحلَّلة وسياسة الاختبارات وسياق الحزمة الاختياري.

#[cfg(feature = "cli")]
use ex_ast_core::ParsedSource;

#[cfg(feature = "cli")]
use crate::security_audit::{CrateStringAliasContext, SecurityAuditFinding};
#[cfg(feature = "cli")]
use crate::typestate_audit::CrateTypestateContext;

/// سياسة التعامل مع العناصر المعلَّمة بـ `#[cfg(test)]` أثناء التدقيق.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CfgTestPolicy {
    /// فحص عناصر `#[cfg(test)]` جنبًا إلى جنب مع شيفرة الإنتاج (`skip_cfg_test = false`).
    #[default]
    IncludeTests,
    /// تخطي عناصر `#[cfg(test)]` وفحص شيفرة الإنتاج فقط (`skip_cfg_test = true`).
    SkipTests,
}

impl CfgTestPolicy {
    /// يحوّل العلم المنطقي `skip_cfg_test` إلى قيمة [`CfgTestPolicy`] صريحة.
    #[must_use]
    pub const fn from_skip_cfg_test(skip_cfg_test: bool) -> Self {
        if skip_cfg_test {
            Self::SkipTests
        } else {
            Self::IncludeTests
        }
    }

    /// يعيد `true` إذا كانت السياسة تتخطى عناصر `#[cfg(test)]`.
    #[must_use]
    pub const fn skip_cfg_test(self) -> bool {
        matches!(self, Self::SkipTests)
    }
}

/// سياق اختياري على مستوى الحزمة (عبر الملفات الشقيقة) لقواعد التدقيق الحساسة للحزمة.
#[cfg(feature = "cli")]
#[derive(Clone, Copy, Default)]
pub struct CrateAuditContext<'a> {
    pub typestate: Option<&'a CrateTypestateContext>,
    pub string_aliases: Option<&'a CrateStringAliasContext<'a>>,
}

/// سياق التدقيق الموحّد المُمرَّر إلى جميع قواعد [`AuditRule`].
#[cfg(feature = "cli")]
#[derive(Clone, Copy)]
pub struct AuditContext<'a> {
    pub parsed: &'a ParsedSource,
    pub cfg_policy: CfgTestPolicy,
    pub crate_ctx: Option<CrateAuditContext<'a>>,
    pub raw_src: Option<&'a str>,
    pub require_inline_mod: bool,
    pub check_sealed_unit_markers: bool,
}

#[cfg(feature = "cli")]
impl<'a> AuditContext<'a> {
    /// ينشئ سياق تدقيق افتراضيًا يشمل عناصر `#[cfg(test)]` (`CfgTestPolicy::IncludeTests`).
    #[must_use]
    pub const fn new(parsed: &'a ParsedSource) -> Self {
        Self {
            parsed,
            cfg_policy: CfgTestPolicy::IncludeTests,
            crate_ctx: None,
            raw_src: None,
            require_inline_mod: false,
            check_sealed_unit_markers: false,
        }
    }

    /// ينشئ سياق تدقيق بسياسة `#[cfg(test)]` صريحة.
    #[must_use]
    pub const fn with_cfg(parsed: &'a ParsedSource, cfg_policy: CfgTestPolicy) -> Self {
        Self {
            parsed,
            cfg_policy,
            crate_ctx: None,
            raw_src: None,
            require_inline_mod: false,
            check_sealed_unit_markers: false,
        }
    }

    /// يضبط سياسة تخطي `#[cfg(test)]` عبر [`CfgTestPolicy`].
    #[must_use]
    pub const fn with_cfg_policy(mut self, cfg_policy: CfgTestPolicy) -> Self {
        self.cfg_policy = cfg_policy;
        self
    }

    /// يضبط سياسة تخطي `#[cfg(test)]` من علم منطقي.
    #[must_use]
    pub const fn with_skip_cfg_test(mut self, skip_cfg_test: bool) -> Self {
        self.cfg_policy = CfgTestPolicy::from_skip_cfg_test(skip_cfg_test);
        self
    }

    /// يربط سياق الحزمة الاختياري.
    #[must_use]
    pub const fn with_crate_ctx(mut self, crate_ctx: CrateAuditContext<'a>) -> Self {
        self.crate_ctx = Some(crate_ctx);
        self
    }

    /// يربط سياق الأسماء المستعارة النصية عبر الملفات الشقيقة.
    #[must_use]
    pub const fn with_string_aliases(
        mut self,
        string_aliases: &'a CrateStringAliasContext<'a>,
    ) -> Self {
        let typestate = match self.crate_ctx {
            Some(existing) => existing.typestate,
            None => None,
        };
        self.crate_ctx = Some(CrateAuditContext {
            typestate,
            string_aliases: Some(string_aliases),
        });
        self
    }

    /// يربط سياق حالات الأنواع عبر الملفات الشقيقة.
    #[must_use]
    pub const fn with_typestate_ctx(mut self, typestate: &'a CrateTypestateContext) -> Self {
        let string_aliases = match self.crate_ctx {
            Some(existing) => existing.string_aliases,
            None => None,
        };
        self.crate_ctx = Some(CrateAuditContext {
            typestate: Some(typestate),
            string_aliases,
        });
        self
    }

    /// يربط النص المصدري الخام لقواعد التدقيق المعجمي/التعليقي مثل `// SAFETY:`.
    #[must_use]
    pub const fn with_raw_src(mut self, raw_src: &'a str) -> Self {
        self.raw_src = Some(raw_src);
        self
    }

    /// يضبط خيارات مدقّق حالات الأنواع (`require_inline_mod` و`check_sealed_unit_markers`).
    #[must_use]
    pub const fn with_typestate_options(
        mut self,
        require_inline_mod: bool,
        check_sealed_unit_markers: bool,
    ) -> Self {
        self.require_inline_mod = require_inline_mod;
        self.check_sealed_unit_markers = check_sealed_unit_markers;
        self
    }

    /// يعيد `true` إذا كان السياق يطلب تخطي عناصر `#[cfg(test)]`.
    #[must_use]
    pub const fn skip_cfg_test(&self) -> bool {
        self.cfg_policy.skip_cfg_test()
    }

    /// يعيد سياق الأسماء المستعارة النصية على مستوى الحزمة إن وُجد.
    #[must_use]
    pub const fn string_aliases(&self) -> Option<&'a CrateStringAliasContext<'a>> {
        match self.crate_ctx {
            Some(ctx) => ctx.string_aliases,
            None => None,
        }
    }

    /// يعيد سياق حالات الأنواع على مستوى الحزمة إن وُجد.
    #[must_use]
    pub const fn typestate_ctx(&self) -> Option<&'a CrateTypestateContext> {
        match self.crate_ctx {
            Some(ctx) => ctx.typestate,
            None => None,
        }
    }
}

/// الواجهة الموحّدة لجميع قواعد التدقيق في `ex-guard-audit`.
#[cfg(feature = "cli")]
pub trait AuditRule: Sync {
    /// ينفّذ القاعدة على السياق الموحّد ويعيد قائمة المخالفات.
    fn run(&self, ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding>;
}

/// غلاف صفري الكلفة يمكّن تسجيل دالة تدقيق عادية بوصفها `&'static dyn AuditRule` في جداول `const`.
#[cfg(feature = "cli")]
#[derive(Clone, Copy)]
pub struct FnAuditRule(pub fn(&AuditContext<'_>) -> Vec<SecurityAuditFinding>);

#[cfg(feature = "cli")]
impl AuditRule for FnAuditRule {
    fn run(&self, ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
        (self.0)(ctx)
    }
}

#[cfg(feature = "cli")]
impl AuditRule for fn(&AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    fn run(&self, ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
        self(ctx)
    }
}
