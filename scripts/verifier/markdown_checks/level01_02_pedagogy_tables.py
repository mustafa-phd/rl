"""Submodule `level01_02_pedagogy_tables` for `verifier.markdown_checks`."""

from __future__ import annotations

import re
from typing import Dict

from verifier.concept_manifest import QUESTION_MARK_OP_RE, USE_IMPORT_STMT_RE
from verifier.core.shared_patterns import HOW_TO_RUN_H2_RE, TRAIT_KEYWORD_RE

from .bincode_ban_markdown import (
    DEFAULT_LESSON_01_MAX_FIRST_BLOCK_LINES, DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    _LESSON_01_TARGET_REL, _LESSON_02_TARGET_REL, _LESSON_03_TARGET_REL, _LESSON_04_TARGET_REL,
    _LESSON_05_TARGET_REL, _LESSON_06_TARGET_REL, _LESSON_07_TARGET_REL, _LESSON_08_TARGET_REL,
    _LEVEL_01_LATER_LESSON_FORBIDDEN_CODE, _LEVEL_01_README_REL, _LessonPedagogySpec,
    _PEDAGOGICAL_COMPOUND_ASSIGN_RE, _PEDAGOGICAL_L1_1_ASSERT_RE, _PEDAGOGICAL_L1_1_AS_CAST_RE,
    _PEDAGOGICAL_L1_1_FN_MAIN_RE, _PEDAGOGICAL_L1_1_FORBIDDEN_CODE_RE,
    _PEDAGOGICAL_L1_1_FORBIDDEN_PROSE_RE, _PEDAGOGICAL_L1_1_NUMERIC_SUFFIX_RE,
    _PEDAGOGICAL_L1_1_OPTION_RESULT_RE, _PEDAGOGICAL_L1_1_PREMATURE_CODE_TYPE_RE,
    _PEDAGOGICAL_L1_1_PREMATURE_CONST_STATIC_RE, _PEDAGOGICAL_L1_1_PREMATURE_PROSE_TYPE_RE,
    _PEDAGOGICAL_L1_1_PREMATURE_TURBOFISH_RE, _PEDAGOGICAL_L1_1_STALE_POINTER_RE,
    _PEDAGOGICAL_L1_1_VISUAL_UNDERSCORE_RE,
    _PEDAGOGICAL_L1_2_CLOSURE_RE, _PEDAGOGICAL_L1_2_FORBIDDEN_CODE_RE,
    _PEDAGOGICAL_L1_2_FOR_REF_RE, _PEDAGOGICAL_L1_2_MATCH_RE, _PEDAGOGICAL_L1_2_MUT_REF_RE,
    _PEDAGOGICAL_L1_2_OPTION_RESULT_RE, _PEDAGOGICAL_L1_2_STATIC_LIFETIME_RE,
    _PEDAGOGICAL_L1_2_UNARY_DEREF_RE, _PEDAGOGICAL_LEVEL_01_README_CHEAT_SHEET_RE,
    _PEDAGOGICAL_LEVEL_01_README_DEFERRED_CONSTRUCT_RE,
    _PedagogyConstructRule, _PedagogyGatedRule, _PedagogySectionOrderRule,
)


_PEDAGOGICAL_L1_1_PREMATURE_STACK_RE = re.compile(r"(?:\bStack\b|المكد[ّ]?س)")
_PEDAGOGICAL_L1_1_PREMATURE_HEADER_INTERNALS_RE = re.compile(
    r"(?:`?ptr`?\s*[,،]\s*`?len`?\s*[,،]\s*`?cap`?|24\s*بايت(?:ًا|ا)?)"
)


_PEDAGOGICAL_L1_2_LOOP_RE = re.compile(r"\bloop\b")

_PEDAGOGICAL_L1_2_STR_SLICE_RE = re.compile(r"&\s*(?:'[a-zA-Z_]\w*\s+)?str\b")

_PEDAGOGICAL_L1_2_TRY_OP_RE = QUESTION_MARK_OP_RE

_PEDAGOGICAL_L1_3_OPTION_REF_RE = re.compile(r"\bOption\s*<\s*&")

_PEDAGOGICAL_L1_3_BORROW_ADAPTER_RE = re.compile(r"\.(?:as_str|copied)\s*\(")

_PEDAGOGICAL_L1_3_USE_IMPORT_RE = USE_IMPORT_STMT_RE

OPENING_FN_MAIN_MAX_LINES = 0

_PEDAGOGICAL_L1_8_FORBIDDEN_NON_DROPCK_RE = re.compile(
    r"(?:\benum\s+\w+|\btrait\s+\w+|\bdyn\s+\w+|#\[\s*derive\b"
    r"|\bUnsafeCell\b|\bPhantomData\b|\bPhantomPinned\b"
    r"|\*(?:const|mut)\s+\w+|&raw\s+(?:const|mut)\b"
    r"|\bBox(?:\s*::|\s*<)|\bRefCell\b|\bCell(?:\s*::|\s*<)"
    r"|\bFn(?:Mut|Once)?\s*\(|\bwhere\b)"
)

_PEDAGOGICAL_L1_8_STRUCT_IMPL_RE = re.compile(r"(?:\bstruct\s+\w+|\bimpl\b)")


LEVEL_01_PEDAGOGY_TABLE: Dict[str, _LessonPedagogySpec] = {
    _LEVEL_01_README_REL: _LessonPedagogySpec(
        headings={},
        forbidden_prose=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_LEVEL_01_README_CHEAT_SHEET_RE,
                "Level 1 README must not reference upfront syntax cheat sheets (`{match}`)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_LEVEL_01_README_DEFERRED_CONSTRUCT_RE,
                "Level 1 README must not promise deferred Level 2/3 construct {match} in Level 1 topic summaries",
            ),
        ),
    ),
    _LESSON_01_TARGET_REL: _LessonPedagogySpec(
        headings={
            "types": re.compile(
                r"^##\s+.*(?:الأنواع الأساسية|الأنواع البدائية|Primitive)", re.I
            ),
            "suffix": re.compile(
                r"^#{2,3}\s+.*(?:اللواحق النوعية|اللاحقة النوعية|Type Suffix)", re.I
            ),
            "const_static": re.compile(r"^##\s+.*(?:const|static|الثوابت)", re.I),
            "arrays": re.compile(r"^#{2,3}\s+.*(?:المصفوفات|Arrays)", re.I),
            "tuples": re.compile(r"^#{2,3}\s+.*(?:الصفوف|الصفّ|Tuples)", re.I),
            "memory_model": re.compile(r"^##\s+.*(?:\bStack\b|المكد[ّ]?س)", re.I),
            "memory_appendix": re.compile(
                r"^##\s+قسم متقدم يمكن تخطيه:.*(?:تفاصيل الذاكرة|size_of|Turbofish)", re.I
            ),
            "turbofish": re.compile(r"^##\s+.*(?:Turbofish|::<)", re.I),
            "cargo_run": HOW_TO_RUN_H2_RE,
        },
        section_orders=(
            _PedagogySectionOrderRule(
                "const_static",
                "arrays",
                "Arrays section must appear AFTER the const/static section in Lesson 1.1",
            ),
            _PedagogySectionOrderRule(
                "const_static",
                "tuples",
                "Tuples section must appear AFTER the const/static section in Lesson 1.1",
            ),
            _PedagogySectionOrderRule(
                "arrays",
                "tuples",
                "Tuples section must appear AFTER the Arrays section in Lesson 1.1",
            ),
            _PedagogySectionOrderRule(
                "tuples",
                "cargo_run",
                "Cargo run section must appear AFTER the Tuples section in Lesson 1.1",
            ),
        ),
        forbidden_code=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_COMPOUND_ASSIGN_RE,
                "compound assignment `{match}` used in Lesson 1.1 before operators are taught in Lesson 1.2",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_1_FORBIDDEN_CODE_RE,
                "forbidden Level 2+ or later-Level-1 construct `{match}` used in Lesson 1.1",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_1_OPTION_RESULT_RE,
                "unintroduced Lesson 1.2 construct `{match}` used in Lesson 1.1 code",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_1_ASSERT_RE,
                "`{match}` must not be used in Level 1; use `println!` with `// ...` output comments (assertions are introduced in Level 3 Lesson 3.3)",
            ),
        ),
        forbidden_prose=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_1_FORBIDDEN_PROSE_RE,
                "Lesson 1.1 prose must not dump advanced/later-level construct `{match}`",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_1_OPTION_RESULT_RE,
                "Lesson 1.1 prose must not reference unintroduced Level 2 construct `{match}`",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_1_STALE_POINTER_RE,
                "Lesson 1.1 prose must not point checked-operation/`Option`/`Result` coverage to Lesson 1.2 (point to Lesson 2.1 instead)",
            ),
        ),
        gated_rules=(
            _PedagogyGatedRule(
                "types",
                _PEDAGOGICAL_L1_1_PREMATURE_PROSE_TYPE_RE,
                "prose mentions unintroduced type {match} before the Primitive Types section",
                check_code=False,
                check_prose=True,
            ),
            _PedagogyGatedRule(
                "types",
                _PEDAGOGICAL_L1_1_PREMATURE_CODE_TYPE_RE,
                "explicit type syntax `{match}` used before the Primitive Types section",
                check_code=True,
                check_prose=False,
            ),
            _PedagogyGatedRule(
                "suffix",
                _PEDAGOGICAL_L1_1_NUMERIC_SUFFIX_RE,
                "numeric literal type suffix `{match}` used before the Suffixes section",
                check_code=True,
                check_prose=True,
            ),
            _PedagogyGatedRule(
                "suffix",
                _PEDAGOGICAL_L1_1_VISUAL_UNDERSCORE_RE,
                "visual digit separator `{match}` used before the Suffixes section",
                check_code=True,
                check_prose=True,
            ),
            _PedagogyGatedRule(
                "const_static",
                _PEDAGOGICAL_L1_1_PREMATURE_CONST_STATIC_RE,
                "`{match}` used before the const/static section",
                check_code=True,
                check_prose=False,
            ),
            _PedagogyGatedRule(
                "memory_model",
                _PEDAGOGICAL_L1_1_PREMATURE_STACK_RE,
                "prose mentions `{match}` before Section 7 introduces Stack vs Heap",
                check_code=False,
                check_prose=True,
            ),
            _PedagogyGatedRule(
                "memory_appendix",
                _PEDAGOGICAL_L1_1_PREMATURE_HEADER_INTERNALS_RE,
                "prose exposes premature 24-byte `(ptr, len, cap)` header internals (`{match}`) before the optional memory-layout appendix",
                check_code=False,
                check_prose=True,
            ),
            _PedagogyGatedRule(
                "turbofish",
                _PEDAGOGICAL_L1_1_PREMATURE_TURBOFISH_RE,
                "`{match}` used before the Turbofish section",
                check_code=True,
                check_prose=False,
            ),
            _PedagogyGatedRule(
                "cargo_run",
                _PEDAGOGICAL_L1_1_FN_MAIN_RE,
                "Lesson 1.1 mid-lesson concept snippet wraps code in `fn main()` before the closing Cargo run section; omit `fn main()` boilerplate and rely on background auto-wrapping",
                check_code=True,
                check_prose=False,
            ),
        ),
        max_first_block_lines=DEFAULT_LESSON_01_MAX_FIRST_BLOCK_LINES,
        first_block_forbidden=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_1_AS_CAST_RE,
                "first Lesson 1.1 Rust block uses `as` casting before type conversion is taught",
            ),
        ),
        require_println_prose_before_code=True,
        require_println_output_comments=True,
        ban_cheat_sheet_headings=True,
    ),
    _LESSON_02_TARGET_REL: _LessonPedagogySpec(
        headings={
            "operators": re.compile(
                r"^##\s+.*(?:العوامل|الإسناد المركّب|Operators)", re.I
            ),
            "loop": re.compile(
                r"^#{2,3}\s+.*(?:\bloop\b|الحلقة اللانهائية|الحلقة المفتوحة)", re.I
            ),
            "match": re.compile(r"^##\s+.*(?:\bmatch\b|مطابقة الأنماط)", re.I),
            "named_blocks": re.compile(
                r"^##\s+.*(?:الحلقات المُسمّاة|الكتل المُسمّاة)", re.I
            ),
            "turbofish": re.compile(r"^#{2,3}\s+.*(?:Turbofish|::<)", re.I),
        },
        section_orders=(
            _PedagogySectionOrderRule(
                "operators",
                "match",
                "`match` section must appear AFTER the Operators section in Lesson 1.2",
            ),
            _PedagogySectionOrderRule(
                "match",
                "named_blocks",
                "Named blocks section must appear AFTER the `match` section in Lesson 1.2",
            ),
        ),
        forbidden_code=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_FORBIDDEN_CODE_RE,
                "forbidden Level 2+ or Lesson 1.3 construct `{match}` used in Lesson 1.2",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_OPTION_RESULT_RE,
                "unintroduced `Option`/`Result` construct `{match}` used in Lesson 1.2 before Enums (2.1)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_STR_SLICE_RE,
                "unintroduced string slice `{match}` used in Lesson 1.2 before Borrowing & Slices (1.4)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_TRY_OP_RE,
                "unintroduced `?` operator `{match}` used in Lesson 1.2 before Enums & `Result` (2.1)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_STATIC_LIFETIME_RE,
                "unintroduced lifetime `{match}` used in Lesson 1.2 before Lifetimes (1.5)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_MUT_REF_RE,
                "unintroduced mutable reference `{match}` used in Lesson 1.2 before Borrowing (1.4)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_FOR_REF_RE,
                "unintroduced reference loop `{match}` used in Lesson 1.2 before Borrowing (1.4)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_UNARY_DEREF_RE,
                "unintroduced unary dereference `{match}` used in Lesson 1.2 before Borrowing (1.4)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_CLOSURE_RE,
                "closure syntax `{match}` must not be used in Lesson 1.2 before Closures (2.5)",
            ),
        ),
        gated_rules=(
            _PedagogyGatedRule(
                "operators",
                _PEDAGOGICAL_COMPOUND_ASSIGN_RE,
                "compound assignment `{match}` used before the Operators section",
                check_code=True,
                check_prose=False,
            ),
            _PedagogyGatedRule(
                "loop",
                _PEDAGOGICAL_L1_2_LOOP_RE,
                "`{match}` used before the `loop` section in Lesson 1.2",
                check_code=True,
                check_prose=False,
            ),
            _PedagogyGatedRule(
                "match",
                _PEDAGOGICAL_L1_2_MATCH_RE,
                "`{match}` used before the `match` section in Lesson 1.2",
                check_code=True,
                check_prose=False,
            ),
            _PedagogyGatedRule(
                "turbofish",
                _PEDAGOGICAL_L1_1_PREMATURE_TURBOFISH_RE,
                "`{match}` used in Lesson 1.2 before a main-body Turbofish explanation heading",
                check_code=True,
                check_prose=False,
            ),
        ),
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
    _LESSON_03_TARGET_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            *_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE,
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_MUT_REF_RE,
                "unintroduced mutable reference `{match}` used in Lesson 1.3 before Borrowing (1.4)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_3_OPTION_REF_RE,
                "unintroduced borrowed option `{match}` used in Lesson 1.3 before Borrowing (1.4)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_FOR_REF_RE,
                "unintroduced reference loop `{match}` used in Lesson 1.3 before Borrowing (1.4)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_UNARY_DEREF_RE,
                "unintroduced unary dereference `{match}` used in Lesson 1.3 before Borrowing (1.4)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_3_BORROW_ADAPTER_RE,
                "unintroduced borrow adapter `{match}` used in Lesson 1.3 before Borrowing (1.4)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_3_USE_IMPORT_RE,
                "unintroduced `use` import `{match}` used in Lesson 1.3 before Modules/Collections",
            ),
        ),
        forbidden_prose=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_MUT_REF_RE,
                "Lesson 1.3 prose must not reference unintroduced mutable reference `{match}` before Borrowing (1.4)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_3_OPTION_REF_RE,
                "Lesson 1.3 prose must not reference unintroduced borrowed option `{match}` before Borrowing (1.4)",
            ),
        ),
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
    _LESSON_04_TARGET_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE,
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
    _LESSON_05_TARGET_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE,
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
    _LESSON_06_TARGET_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE,
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
    _LESSON_07_TARGET_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE,
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
    _LESSON_08_TARGET_REL: _LessonPedagogySpec(
        headings={
            "dropck": re.compile(r"^##\s+.*(?:dropck|فحص الإسقاط)", re.I),
        },
        forbidden_code=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_8_FORBIDDEN_NON_DROPCK_RE,
                "premature Level 2/7 construct `{match}` must not be used in Level 1 code; use Level 1 primitives/functions/references and cross-link to Level 2 or 7",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_CLOSURE_RE,
                "closure syntax `{match}` must not be used in Level 1 before Closures (2.5)",
            ),
        ),
        gated_rules=(
            _PedagogyGatedRule(
                "dropck",
                _PEDAGOGICAL_L1_8_STRUCT_IMPL_RE,
                "premature Level 2 construct `{match}` must not be used in Lesson 1.8 before the optional `dropck` appendix",
                check_code=True,
                check_prose=False,
            ),
        ),
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
}


DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES = 15


_L2_01_REL = "level-02-domain-and-abstractions/01-structs-enums-and-adts.md"


_L2_02_REL = "level-02-domain-and-abstractions/02-generics-and-trait-bounds.md"


_L2_03_REL = "level-02-domain-and-abstractions/03-associated-types-and-trait-objects.md"


_L2_04_REL = "level-02-domain-and-abstractions/04-smart-pointers-and-interior-mutability.md"


_L2_05_REL = "level-02-domain-and-abstractions/05-iterators-and-closures.md"


_L2_06_REL = "level-02-domain-and-abstractions/06-typestate-and-invariants.md"


_L2_06B_REL = (
    "level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md"
)


_L2_07_REL = "level-02-domain-and-abstractions/07-collections-complexity-and-hashing.md"


_PEDAGOGICAL_L2_TRAIT_RE = TRAIT_KEYWORD_RE


_PEDAGOGICAL_L2_IMPL_FROM_RE = re.compile(r"\bimpl\s+(?:std::convert::)?From\b")


_PEDAGOGICAL_L2_DERIVE_RE = re.compile(r"#\[\s*derive\b")


_PEDAGOGICAL_L2_DYN_RE = re.compile(r"\bdyn\s+")


_PEDAGOGICAL_L2_ASSOC_ERROR_RE = re.compile(r"\btype\s+Error\b")


_PEDAGOGICAL_L2_SMART_PTR_RE = re.compile(r"\b(?:Box|Rc|RefCell)\b")


_PEDAGOGICAL_L2_PHANTOM_RE = re.compile(r"\bPhantomData\b")


_L2_FORBID_SMART_PTR = _PedagogyConstructRule(
    _PEDAGOGICAL_L2_SMART_PTR_RE,
    "smart pointer `{match}` used before Lesson 2.4 (Smart Pointers & Interior Mutability)",
)


_L2_FORBID_PHANTOM = _PedagogyConstructRule(
    _PEDAGOGICAL_L2_PHANTOM_RE,
    "`{match}` used before Lesson 2.6 (Typestate & Invariants)",
)


_L2_FORBID_DYN = _PedagogyConstructRule(
    _PEDAGOGICAL_L2_DYN_RE,
    "trait object `{match}` used before Lesson 2.3 (Associated Types & Trait Objects)",
)


LEVEL_02_PEDAGOGY_TABLE: Dict[str, _LessonPedagogySpec] = {
    _L2_01_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_L2_TRAIT_RE,
                "`{match}` used in Lesson 2.1 before Traits are taught in Lesson 2.2",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L2_IMPL_FROM_RE,
                "`{match}` used in Lesson 2.1 before `From`/`Into` are taught in Lesson 2.2",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L2_DERIVE_RE,
                "`{match}` used in Lesson 2.1 before `#[derive]` is taught in Lesson 2.2",
            ),
            _L2_FORBID_DYN,
            _L2_FORBID_SMART_PTR,
            _L2_FORBID_PHANTOM,
        ),
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_02_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _L2_FORBID_DYN,
            _PedagogyConstructRule(
                _PEDAGOGICAL_L2_ASSOC_ERROR_RE,
                "associated type `{match}` used in Lesson 2.2 before Associated Types are taught in Lesson 2.3",
            ),
            _L2_FORBID_SMART_PTR,
            _L2_FORBID_PHANTOM,
        ),
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_03_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _L2_FORBID_SMART_PTR,
            _L2_FORBID_PHANTOM,
        ),
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_04_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(_L2_FORBID_PHANTOM,),
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_05_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(_L2_FORBID_PHANTOM,),
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_06_REL: _LessonPedagogySpec(
        headings={},
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_06B_REL: _LessonPedagogySpec(
        headings={},
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_07_REL: _LessonPedagogySpec(
        headings={},
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
}


from .level03_04_pedagogy_tables import (
    LEVEL_03_PEDAGOGY_TABLE,
    LEVEL_04_PEDAGOGY_TABLE,
)


PEDAGOGY_TABLES: Dict[str, _LessonPedagogySpec] = {
    **LEVEL_01_PEDAGOGY_TABLE,
    **LEVEL_02_PEDAGOGY_TABLE,
    **LEVEL_03_PEDAGOGY_TABLE,
    **LEVEL_04_PEDAGOGY_TABLE,
}


def _has_trailing_output_comment(raw_body: str) -> bool:
    """Return True if the last non-empty line is a non-error `// ...` output comment."""
    non_empty = [ln.strip() for ln in raw_body.splitlines() if ln.strip()]
    if not non_empty:
        return False
    last = non_empty[-1]
    if not last.startswith("//"):
        return False
    comment_text = last[2:].strip()
    return bool(comment_text) and not comment_text.startswith("❌")
