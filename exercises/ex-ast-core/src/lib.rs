//! نواة تحليل شجرة الصياغة المجردة (`syn` 2 AST) والفهرسة والتجوال المشتركة لمساحة عمل المختبرات (`exercises/`).
//!
//! توفّر هذه الحزمة نواة `syn` 2 خالصة ومطبّعة (خالية من `#[doc(hidden)]` ومن وحدات التدقيق المستودعية) تتشاركها:
//! - `ex-guard-kit` (مشغّل تدريبات المتعلّم وبوابات العقود)
//! - `ex-guard-audit` (أداة وقواعد التدقيق البنيوي والأمني على مستوى المستودع)

#![forbid(unsafe_code)]

pub mod ast;
pub mod index;
pub mod shared;

pub use ast::{FilteredAstView, FnBody, ImplQuery, ParsedBlock, ParsedSource};
pub use index::{ExpandedFileIndex, UnresolvedInclude, UseAliasTable};
