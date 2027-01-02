"""Single-source Arabic terminology, acronym glossing, and calque registry."""

from __future__ import annotations

import json
import pathlib
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Mapping, Sequence, Tuple

from ..snapshot import (
    get_parsed_markdown_doc, is_course_lesson_path, snapshot_is_file,
    snapshot_read_text, snapshot_rel_posix, snapshot_resolve,
)


CalqueRuleScope = Literal[
    "markdown_prose",
    "markdown_and_fenced_blocks",
    "markdown_and_rust_comments",
]
SCOPE_MARKDOWN_PROSE: CalqueRuleScope = "markdown_prose"
SCOPE_MARKDOWN_AND_FENCED_BLOCKS: CalqueRuleScope = "markdown_and_fenced_blocks"
SCOPE_MARKDOWN_AND_RUST_COMMENTS: CalqueRuleScope = "markdown_and_rust_comments"


_ARABIC_DIACRITICS_RE = re.compile(r"[\u064B-\u065F\u0670]")


def normalize_arabic_diacritics(text: str) -> str:
    """Strip Arabic diacritical marks (harakat/shadda/tanwin) before terminology regex matching."""
    return _ARABIC_DIACRITICS_RE.sub("", text)


@dataclass(frozen=True)
class GlossaryTermSpec:
    """Specification for a tracked English technical acronym requiring first-use Arabic glossing."""

    term: str
    pattern: re.Pattern[str]
    canonical_gloss: str
    gloss_stems: Tuple[str, ...]
    exclude_context: re.Pattern[str] | None = None


@dataclass(frozen=True)
class ContextAwareCalqueRule:
    """A banned Arabic calque or loanword pattern with optional safe-context allowlist."""

    name: str
    pattern: re.Pattern[str]
    guidance: str
    allow_context: re.Pattern[str] | None = None
    scope: CalqueRuleScope = SCOPE_MARKDOWN_PROSE
    match_raw_inline_code: bool = False
    exclude_path_prefixes: Tuple[str, ...] = ()


# Explicit linguistic advisory markers where quoting a banned term is acceptable.
# Excludes generic `// ❌` and `# ❌` code-demo markers so anti-pattern comments cannot leak
# transliterated loanwords like `كاش` or `كوكي`.
ARABIC_TERM_QUOTE_ALLOW_RE = re.compile(
    r"(?:بدلا?\s+من|ممنوع\s+استخدام|لا\s+تقل|لا\s+تكتب)"
)

# Word-bounded transliterated loanwords (preserves valid roots like `كاشف`/`الكاشفة`/`بلوغ`).
CACHE_LOANWORD_RE = re.compile(
    r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?كاش(?:ه|ها|ات)?(?=$|[^\u0621-\u064A])"
)
COOKIE_LOANWORD_RE = re.compile(
    r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?كوكي(?:ز|ه|ها|ات)?(?=$|[^\u0621-\u064A])"
)
BYTECODE_LOANWORD_RE = re.compile(
    r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?بايت\s*كود(?:ه|ها|ات)?(?=$|[^\u0621-\u064A])"
)
CRATE_LOANWORD_RE = re.compile(
    r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?كريت(?:ه|ها|ات)?(?=$|[^\u0621-\u064A])"
)
PROXY_LOANWORD_RE = re.compile(
    r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?بروكسي(?:ه|ها|ات)?(?=$|[^\u0621-\u064A])"
)
TOKEN_LOANWORD_RE = re.compile(
    r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?توكن(?:ز|ه|ها|ات)?(?=$|[^\u0621-\u064A])"
)

# Word-bounded literal HTTP cookie calques (`كعكة`/`كعكات` and morphological variants).
COOKIE_CALQUE_RE = re.compile(
    r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?كعك(?:ة|ات|ت(?:ك|ه|ها|ين|ان)?)?(?=$|[^\u0621-\u064A])"
)


# Context-aware calque rules for loanwords, cookie calques, poisoning, threads, wrappers, and compiler drift.
CONTEXT_AWARE_CALQUE_RULES: Tuple[ContextAwareCalqueRule, ...] = (
    ContextAwareCalqueRule(
        name="cache-loanword",
        pattern=CACHE_LOANWORD_RE,
        guidance=(
            "transliterated loanword `كاش`; use natural Arabic "
            "`ذاكرة التخزين المؤقت` / `الذاكرة المخبئية` (`Cache`)"
        ),
        allow_context=ARABIC_TERM_QUOTE_ALLOW_RE,
        scope=SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
    ),
    ContextAwareCalqueRule(
        name="cookie-loanword",
        pattern=COOKIE_LOANWORD_RE,
        guidance=(
            "transliterated loanword `كوكي`/`كوكيز`; use natural Arabic "
            "`ملف تعريف الارتباط` / `ملفات تعريف الارتباط` (`Cookie`)"
        ),
        allow_context=ARABIC_TERM_QUOTE_ALLOW_RE,
        scope=SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
    ),
    ContextAwareCalqueRule(
        name="bytecode-loanword",
        pattern=BYTECODE_LOANWORD_RE,
        guidance=(
            "transliterated loanword `بايت كود`/`بايتكود`; use natural Arabic "
            "`الشيفرة الوسيطة` / `شيفرة وسيطة` (`Bytecode`)"
        ),
        allow_context=ARABIC_TERM_QUOTE_ALLOW_RE,
        scope=SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
    ),
    ContextAwareCalqueRule(
        name="crate-loanword",
        pattern=CRATE_LOANWORD_RE,
        guidance=(
            "transliterated loanword `كريت`; use natural Arabic "
            "`حزمة` / `حزمة مصغّرة` (`Crate`)"
        ),
        allow_context=ARABIC_TERM_QUOTE_ALLOW_RE,
        scope=SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
    ),
    ContextAwareCalqueRule(
        name="proxy-loanword",
        pattern=PROXY_LOANWORD_RE,
        guidance=(
            "transliterated loanword `بروكسي`; use natural Arabic "
            "`الوكيل الوسيط` / `وكيل عكسي` (`Proxy`)"
        ),
        allow_context=ARABIC_TERM_QUOTE_ALLOW_RE,
        scope=SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
    ),
    ContextAwareCalqueRule(
        name="token-loanword",
        pattern=TOKEN_LOANWORD_RE,
        guidance=(
            "transliterated loanword `توكن`; use natural Arabic "
            "`رمز` / `رمز التحقق` (`Token`)"
        ),
        allow_context=ARABIC_TERM_QUOTE_ALLOW_RE,
        scope=SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
    ),
    ContextAwareCalqueRule(
        name="shell-calque",
        pattern=re.compile(r"(?:صدفة\s+النظام|قشرة\s+(?:ال)?أوامر)"),
        guidance=(
            "literal shell calque `صدفة النظام`/`قشرة أوامر`; use natural Arabic "
            "`مُفسّر الأوامر` (`Shell`)"
        ),
        allow_context=ARABIC_TERM_QUOTE_ALLOW_RE,
        scope=SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
    ),
    ContextAwareCalqueRule(
        name="poisoned-adj-calque",
        pattern=re.compile(
            r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?مسمم(?:ة|ين|ون)?(?=$|[^\u0621-\u064A])"
        ),
        guidance=(
            "awkward calque `مسممة` outside security-attack or ASan redzone contexts; "
            "use `حالة طرفية معطّلة` / `مُغلقة بأمان` / `متضرّرة` (`Poisoned`) instead"
        ),
        allow_context=re.compile(
            rf"(?:{ARABIC_TERM_QUOTE_ALLOW_RE.pattern}|التخزين\s+المؤقت|الذاكرة\s+المخبأ|Cache\s+Poisoning|"
            r"X-Forwarded-Host|ترويس|مناطق\s+حمراء|Redzones|ASan|AddressSanitizer|خريطة\s+الظل|"
            r"تبعيات|LLM03|CDN|هجوم|ثغر|مهاجم|أمن)"
        ),
        scope=SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
    ),
    ContextAwareCalqueRule(
        name="cookie-calque",
        pattern=COOKIE_CALQUE_RE,
        guidance=(
            "literal cookie calque `كعكة`/`كعكات`; use natural Arabic "
            "`ملف تعريف الارتباط` / `ملفات تعريف الارتباط` (`Cookie`)"
        ),
        allow_context=re.compile(
            rf"(?:{ARABIC_TERM_QUOTE_ALLOW_RE.pattern}|قوالب\s+الكعك|قالب\s+(?:ال)?كعك)"
        ),
        scope=SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
    ),
    ContextAwareCalqueRule(
        name="syn-cookie-file-calque",
        pattern=re.compile(r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?ملف(?:ات)?\s*(?:\*{1,2})?`?\s*SYN[\s-]+Cookies?`?", re.IGNORECASE),
        guidance="misleading HTTP-cookie file calque `ملف`/`ملفات` before `SYN Cookie(s)`; use stateless token wording `رمز` / `رموز` (`SYN Cookies`)",
        allow_context=ARABIC_TERM_QUOTE_ALLOW_RE,
        scope=SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
        match_raw_inline_code=True,
    ),
    ContextAwareCalqueRule(
        name="poisoning-calque",
        pattern=re.compile(r"تسميم"),
        guidance=(
            "awkward calque `تسميم` outside established security-attack contexts; "
            "use `تلف القفل` / `حالة غير متسقة` / `إفساد الحالة` instead"
        ),
        allow_context=re.compile(
            r"(?:التخزين\s+المؤقت|Cache\s+Poisoning|Host|X-Forwarded-Host|ترويس|البريد|"
            r"الأدوات|Tool\s+Poisoning|بيانات\s+التدريب|Data\s*&\s*Model\s+Poisoning|"
            r"Memory\s*&\s*Context\s+Poisoning|الذاكرة\s+والسياق|DNS|ARP|النافذة|"
            r"الحالة|Smuggling|تهريب|TOTP|التصيّد|هجوم|ثغر|مهاجم|أمن)"
        ),
        scope=SCOPE_MARKDOWN_PROSE,
    ),
    ContextAwareCalqueRule(
        name="thread-wire-calque",
        pattern=re.compile(
            r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?"
            r"(?:سلك|أسلاك|اسلاك)\s+(?:التنفيذ|تنفيذ|العمل|عمل|المعالج|معالجة|مستقل|متعددة|واحد|رئيسي|فرعي)"
        ),
        guidance=(
            "awkward calque `سلك`/`أسلاك` for execution threads; "
            "use `خيط` / `خيوط` (`Thread`/`Threads`)"
        ),
        allow_context=re.compile(r"(?:SPI|I2C|GPIO|MMIO|كهربا|نحاس|دبوس|عتاد|هاتف)"),
        scope=SCOPE_MARKDOWN_PROSE,
    ),
    ContextAwareCalqueRule(
        name="wrapper-calque",
        pattern=re.compile(
            r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?"
            r"(?:غلاف|مغلف|مغلّف)\s+(?:برمجي|آمن|غير\s+آمن|إرسال|استدعاء|الدالة|النوع)"
        ),
        guidance=(
            "awkward calque `غلاف`/`مغلف` for software wrappers; "
            "use `طبقة تغليف` / `واجهة تغليف` / `نوع مُغلِّف` (`Wrapper`)"
        ),
        allow_context=re.compile(
            r"(?:الطرد|بريد|مفتاح\s+تشغيل|Imperative\s+Shell|التنفيذي|التشفير\s+المغل)"
        ),
        scope=SCOPE_MARKDOWN_PROSE,
    ),
    ContextAwareCalqueRule(
        name="compiler-calque",
        pattern=re.compile(
            r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?مُ?صَ?رّ?ِ?ف(?=$|[^\u0621-\u064A])"
        ),
        guidance=(
            "inconsistent compiler/sink calque `مصرف`; use `المترجم` / `المُجمّع` (`Compiler`) "
            "or `وجهة إخراج` / `مصبّ تدقيق` / `مُجمِّع أحداث` (`Sink`) instead"
        ),
        allow_context=re.compile(
            rf"(?:{ARABIC_TERM_QUOTE_ALLOW_RE.pattern}|مفتوح\s+المصرف|Open-Drain|بنك|مالي|حساب\s+مصرفي)"
        ),
        scope=SCOPE_MARKDOWN_PROSE,
    ),
    ContextAwareCalqueRule(
        name="volatile-register-calque",
        pattern=re.compile(
            r"(?:(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?متطاير(?:ة|ا|ين|ون|ان|ت(?:ين|ان))?(?=$|[^\u0621-\u064A])"
            r".*(?:\bMMIO\b|\bUART\b|\bHwReg\b|\bVolatileReg\b|\bread_volatile\b|\bwrite_volatile\b|\bzeroize\w*\b|\bZeroize\w*\b|\bRMW\b|"
            r"سجل|سجلات|قراءة|كتابة|وصول|تصفير|مؤشر|مؤشرات|الذري))"
            r"|(?:(?:\bMMIO\b|\bUART\b|\bHwReg\b|\bVolatileReg\b|\bread_volatile\b|\bwrite_volatile\b|\bzeroize\w*\b|\bZeroize\w*\b|\bRMW\b|"
            r"سجل|سجلات|قراءة|كتابة|وصول|تصفير|مؤشر|مؤشرات|الذري)"
            r".*(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?متطاير(?:ة|ا|ين|ون|ان|ت(?:ين|ان))?(?=$|[^\u0621-\u064A]))"
        ),
        guidance=(
            "misleading literal calque `متطاير`/`متطايرة` for non-elidable hardware/zeroize access; "
            "use natural Arabic `قراءة/كتابة عتادية لا يحذفها المترجم` / `وصول عتادي صريح` / "
            "`تصفير لا يحذفه المترجم` (`volatile`) instead"
        ),
        allow_context=re.compile(
            rf"(?:{ARABIC_TERM_QUOTE_ALLOW_RE.pattern}|"
            r"(?:ال)?ذاكرة\s+(?:ال)?متطايرة|(?:ال)?حالة\s+(?:ال)?متطايرة|RAM\s+متطايرة|انقطع\s+التيار)"
        ),
        scope=SCOPE_MARKDOWN_PROSE,
        match_raw_inline_code=True,
    ),
    ContextAwareCalqueRule(
        name="mutex-calque",
        pattern=re.compile(
            r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?قفل\s+(?:ال)?متبادل(?=$|[^\u0621-\u064A])"
        ),
        guidance=(
            "inaccurate mutex calque `قفل متبادل`; use `قفل استبعاد متبادل` (`Mutex`) instead"
        ),
        allow_context=ARABIC_TERM_QUOTE_ALLOW_RE,
        scope=SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
    ),
    ContextAwareCalqueRule(
        name="sanitizer-medical-calque",
        pattern=re.compile(
            r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?(?:معقم|مطهر)(?:ة|ات|ين|ون)?(?=$|[^\u0621-\u064A])"
        ),
        guidance=(
            "awkward medical sanitizer calque `معقّم`/`مُطهّر`; use natural Arabic "
            "`فاحصات الذاكرة والخيوط` / `فاحص العناوين` (`Sanitizers`) instead"
        ),
        allow_context=re.compile(
            rf"(?:{ARABIC_TERM_QUOTE_ALLOW_RE.pattern}|HTML|ammonia|Markdown|XSS|"
            r"رسالة\s+العميل|رسالة\s+عامة\s+معقمة|القيمة\s+المعقمة|بيانات\s+معقمة|المدخلات|تهريب|السطر\s+الملوث)"
        ),
        scope=SCOPE_MARKDOWN_PROSE,
    ),
    ContextAwareCalqueRule(
        name="closure-shutdown-calque",
        pattern=re.compile(
            r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?[إا]غلاق(?:ات|ين)(?=$|[^\u0621-\u064A])"
            r"|(?:(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?[إا]غلاقا?(?=$|[^\u0621-\u064A])"
            r".*(?:\bClosure\b|\bFn(?:Mut|Once)?\b|\bHRTB\b|يلتقط|تلتقط|التقاط|بيئته|بيئتها|مجهول|دالة\s+مجهولة))"
            r"|(?:(?:\bClosure\b|\bFn(?:Mut|Once)?\b|\bHRTB\b|يلتقط|تلتقط|التقاط)"
            r".*(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?[إا]غلاقا?(?=$|[^\u0621-\u064A]))"
        ),
        guidance=(
            "ambiguous closure-as-shutdown calque `إغلاق`/`إغلاقات` for Rust closures; "
            "use `الدالة المغلقة` / `الدوال المغلقة` (`Closure`) instead"
        ),
        allow_context=re.compile(
            rf"(?:{ARABIC_TERM_QUOTE_ALLOW_RE.pattern}|"
            r"[إا]غلاق\s+(?:آمن|امن|منظم|هادئ|نظيف|تدريجي|نهائي|المقبس|الملف|الاتصال|القناة|الواصف|الجلسة|السمات|الحقول|الحالات|بنود)|"
            r"ال[إا]غلاق\s+(?:الآمن|الامن|المنظم|الهادئ|النظيف|التدريجي)|"
            r"Graceful\s+Shutdown|Shutdown|تفشل\s+مغلقة|Fail-Closed|OwnedFd|StreamPermit|FrameDecoder|mod\s+sealed)"
        ),
        scope=SCOPE_MARKDOWN_PROSE,
        match_raw_inline_code=True,
    ),
    ContextAwareCalqueRule(
        name="pepper-seasoning-calque",
        pattern=re.compile(
            r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?تتبيل(?:ة|ات)?(?=$|[^\u0621-\u064A])"
        ),
        guidance=(
            "literal cryptographic pepper calque `تتبيلة`; use `مفتاح سري على الخادم` (`Pepper`) instead"
        ),
        allow_context=ARABIC_TERM_QUOTE_ALLOW_RE,
        scope=SCOPE_MARKDOWN_PROSE,
    ),
    ContextAwareCalqueRule(
        name="vlan-peeling-calque",
        pattern=re.compile(
            r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?تقشير(?:ه|ها)?(?=$|[^\u0621-\u064A])"
        ),
        guidance=(
            "literal VLAN stripping calque `تقشير`; use `تجريد وسوم VLAN/QinQ` (`VLAN Tag Stripping`) instead"
        ),
        allow_context=ARABIC_TERM_QUOTE_ALLOW_RE,
        scope=SCOPE_MARKDOWN_PROSE,
    ),
    ContextAwareCalqueRule(
        name="tenant-bleed-calque",
        pattern=re.compile(
            r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?نزيف\s+(?:ال)?مست[أا]جر(?:ين)?(?=$|[^\u0621-\u064A])"
        ),
        guidance=(
            "literal tenant-bleed calque `نزيف المستأجر`; use natural Arabic "
            "`تسرّب بيانات المستأجر` / `تسرّب بين المستأجرين` instead"
        ),
        allow_context=ARABIC_TERM_QUOTE_ALLOW_RE,
        scope=SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
    ),
    ContextAwareCalqueRule(
        name="tatweel-backtick-hybrid",
        pattern=re.compile(
            r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل)ـ+\s*(?:\*{1,2})?(?:`[^`]*[A-Za-z0-9][^`]*`|[A-Za-z0-9][A-Za-z0-9_./:-]*)"
        ),
        guidance=(
            "awkward tatweel hybrid `الـ`/`للـ` before a backticked, emphasis-wrapped, "
            "unbackticked English, numeric, or fenced-comment token; rewrite into natural "
            "Arabic phrasing (e.g. `ذاكرة المكدس (`Stack`)` or `الدروس الستة`)"
        ),
        allow_context=ARABIC_TERM_QUOTE_ALLOW_RE,
        scope=SCOPE_MARKDOWN_AND_FENCED_BLOCKS,
        match_raw_inline_code=True,
        exclude_path_prefixes=("capstones/", "exercises/"),
    ),
)


_REGEX_META_CHARS = frozenset(".^$*+?{}[]|()")


class _SpanMatch:
    __slots__ = ("_text", "_start", "_end")
    def __init__(self, text: str, start: int, end: int) -> None: self._text, self._start, self._end = text, start, end
    def start(self, _g: int = 0) -> int: return self._start
    def end(self, _g: int = 0) -> int: return self._end
    def span(self, _g: int = 0) -> Tuple[int, int]: return self._start, self._end
    def group(self, _g: int = 0) -> str: return self._text[self._start : self._end]


class _LiteralTermPattern:
    __slots__ = ("_literal", "pattern")
    def __init__(self, literal: str, raw_pattern: str) -> None:
        self._literal, self.pattern = literal, rf"(?<![A-Za-z0-9_-])(?:{raw_pattern})(?![A-Za-z0-9_-])"
    def finditer(self, text: str):
        lit, n, tlen, start = self._literal, len(self._literal), len(text), 0
        while (pos := text.find(lit, start)) != -1:
            end = pos + n
            if (pos == 0 or not (text[pos - 1].isascii() and (text[pos - 1].isalnum() or text[pos - 1] in "_-"))) and (
                end == tlen or not (text[end].isascii() and (text[end].isalnum() or text[end] in "_-"))
            ):
                yield _SpanMatch(text, pos, end); start = end
            else: start = pos + 1
    def search(self, text: str) -> _SpanMatch | None: return next(self.finditer(text), None)
    def fullmatch(self, text: str) -> _SpanMatch | None: return _SpanMatch(text, 0, len(text)) if text == self._literal else None


def _term_re(pattern: str) -> Any:
    out: list[str] = []
    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= n or (pattern[i + 1].isascii() and pattern[i + 1].isalnum()):
                return re.compile(rf"(?<![A-Za-z0-9_-])(?:{pattern})(?![A-Za-z0-9_-])")
            out.append(pattern[i + 1]); i += 2
        elif ch in _REGEX_META_CHARS: return re.compile(rf"(?<![A-Za-z0-9_-])(?:{pattern})(?![A-Za-z0-9_-])")
        else: out.append(ch); i += 1
    return _LiteralTermPattern("".join(out), pattern)


_DEFAULT_GLOSSARY_MANIFEST_PATH = snapshot_resolve(pathlib.Path(__file__)).parents[3] / "glossary.json"

# Strictly bounded allowlist of ubiquitous non-glossary uppercase tokens permitted in prose
# without a glossary.json entry, grouped with a short rationale per category.
PROSE_ACRONYM_EXEMPTIONS: frozenset[str] = frozenset(
    {
        # Ubiquitous web, transport, and data-format protocols taught as baseline vocabulary
        "HTTP", "HTTPS", "DNS", "IP", "URL", "API", "REST", "HTML",
        "XML", "JSON", "SQL", "YAML", "TOML", "JPEG", "PDF", "VPN",
        # Universal standards, bodies, conferences, reference books, and hardware/OS brands
        "RFC", "UTF-8", "BSD", "GNU", "IEEE", "NIST", "MIT", "CMU",
        "TLPI", "WHATWG", "EUROCRYPT", "EPYC", "SP",
        # Baseline computing, hardware, tooling, HTTP verbs, log levels, and shorthand tokens
        "CPU", "RAM", "OS", "CLI", "CI", "AMD", "ARM", "AWS",
        "OK", "AND", "OR", "ID", "DB", "JS", "KB", "PR", "QR",
        "UI", "LF", "CL", "KC", "GF", "POST", "CONNECT", "INFO", "ERROR",
        # Binary file-format chunk markers
        "EOI", "SOS",
        # Existing slash-joined acronyms in single-file course prose (e.g. CI/CD, SPA/SSR, ROP/JOP/COP)
        "CD", "DSSE", "EDR", "IDS", "IO", "JOP", "LL", "SPA", "SSR",
    }
)

# Strictly bounded allowlist of non-glossary mixed-case tokens permitted in prose
# without a glossary.json entry, grouped with a short rationale per category.
PROSE_MIXED_CASE_EXEMPTIONS: frozenset[str] = frozenset(
    {
        # Course pedagogical section label & standard IEC binary size units
        "Near-Miss", "KiB", "MiB", "GiB",
        # Proper-noun platforms, databases, tools, certifications, and identity standards
        "PostgreSQL", "OpenID", "GitHub", "RustSec", "RustCrypto",
        "PortSwigger", "libFuzzer", "CompTIA",
        # English acronym-expansion fragments whose acronyms are tracked in glossary.json
        "Cross-Site", "Server-Side", "First-Out", "Last-In", "No-Execute",
        "Pre-Authentication", "Row-Level", "Type-Length-Value", "Work-Stealing",
    }
)

# Generic single-word Arabic stems banned from `glossary.json` `tracked_terms[*].gloss_stems`
# because they match ordinary surrounding Arabic prose and false-pass bare English terms.
BANNED_GENERIC_GLOSS_STEMS: frozenset[str] = frozenset(
    {"ذاكر", "بايت", "واجه", "نظام", "مسار", "ملف"}
)

# Strictly bounded allowlist of standalone capitalized single-word English tokens permitted
# in prose without a glossary.json entry, grouped with a short rationale per category.
PROSE_SINGLE_WORD_EXEMPTIONS: frozenset[str] = frozenset(
    {
        # Programming languages, operating systems, hardware/browser vendors, and file formats
        "Rust", "Linux", "Unix", "Windows", "Python", "Intel",
        "Chromium", "Unicode", "Markdown", "Ethernet",
        # Core Rust ecosystem tools, runtimes, web/db crates, and formal verification provers
        "Cargo", "Clippy", "Tokio", "Axum", "Turso", "Verus",
        "Creusot", "Prusti", "Ghidra", "Rustlings",
        "Protobuf", "Docker", "Kubernetes", "Prometheus", "Ubuntu",
        "Google", "Vimeo", "Excel", "Harvard", "Bluetooth", "Shor", "Grover", "Merkle",
        # Course navigation, edition, and locked-README structural labels
        "Edition", "Principal", "Workspace", "Profiles", "Async", "Heap", "Stack",
        "Cache", "Debug", "Noise", "Safety", "Validity", "Borrows", "Provenance",
        "Turbofish", "Typestate", "Syscall", "Syscalls", "Mock", "Mocking", "Fixtures",
        "Oracle", "Roundtrip", "Idempotence", "Profiling", "Sanitizers", "Webhooks",
        "Stateless", "Graphemes", "Blocking", "Generics", "Affine", "Bidi", "Corpus",
        "Deadlocks", "Elision", "Endianness", "Executors", "Ghost", "Guide",
        "Migrations", "Shrinking", "Spinlock", "Statements",
    }
)


def load_glossary_manifest(manifest_path: pathlib.Path | None = None) -> Dict[str, Any]:
    """Load the single-source `glossary.json` manifest."""
    return json.loads(snapshot_read_text(manifest_path or _DEFAULT_GLOSSARY_MANIFEST_PATH))


def render_glossary_markdown(manifest: Mapping[str, Any]) -> str:
    """Deterministically render `GLOSSARY.md` from a parsed `glossary.json` manifest."""
    out: list[str] = [manifest["title"], "", manifest["subtitle"], "", manifest["usage_note"], "", "---", ""]
    for section in manifest["sections"]:
        out.extend((section["heading"], "", "| المصطلح الإنجليزي | المعنى العملي بالعربية | المستوى |", "| --- | --- | --- |"))
        out.extend(f"| {row['display']} | {row['definition_ar']} | {row['level_link']} |" for row in section["rows"])
        out.extend(("", "---", ""))
    out.extend(("## التنقّل", "", *manifest["footer_links"]))
    return "\n".join(out) + "\n"


def load_tracked_glossary_terms(
    manifest_path: pathlib.Path | None = None,
) -> Tuple[GlossaryTermSpec, ...]:
    """Build `TRACKED_GLOSSARY_TERMS` directly from `glossary.json`."""
    manifest = load_glossary_manifest(manifest_path)
    specs: list[GlossaryTermSpec] = []
    for entry in manifest["tracked_terms"]:
        exclude_raw = entry.get("exclude_context")
        exclude_re: re.Pattern[str] | None = None
        if exclude_raw:
            flags = re.IGNORECASE if entry.get("exclude_context_ignorecase") else 0
            exclude_re = re.compile(exclude_raw, flags)
        specs.append(
            GlossaryTermSpec(
                term=entry["term"],
                pattern=_term_re(entry.get("pattern") or re.escape(entry["term"])),
                canonical_gloss=str(entry.get("canonical_gloss", "")),
                gloss_stems=tuple(entry.get("gloss_stems", ())),
                exclude_context=exclude_re,
            )
        )
    return tuple(specs)


# Single-source registry of technical acronyms loaded directly from `glossary.json`.
TRACKED_GLOSSARY_TERMS: Tuple[GlossaryTermSpec, ...] = load_tracked_glossary_terms()

# Level 9 domain-specific terms requiring inline Arabic glossing on first prose use.
LEVEL09_GLOSSARY_TERMS: Tuple[GlossaryTermSpec, ...] = (
    GlossaryTermSpec("QUIC", _term_re("QUIC"), "بروتوكول نقل سريع فوق UDP", ("نقل", "UDP", "سريع", "اتصالات")),
    GlossaryTermSpec("Noise", _term_re("Noise"), "إطار بروتوكول مصافحة وتشفير", ("مصافحة", "تشفير", "بروتوكول", "ضوضاء")),
    GlossaryTermSpec("EOF", _term_re("EOF"), "نهاية الملف أو الدفق", ("نهاية", "ملف", "دفق")),
    GlossaryTermSpec("Nonce", _term_re("Nonce"), "رقم يُستخدم مرة واحدة", ("مرة", "واحدة", "رقم")),
    GlossaryTermSpec("AES-NI", _term_re(r"AES-NI"), "تعليمات عتادية لتسريع AES", ("تعليمات", "عتاد", "معالج", "تسريع")),
    GlossaryTermSpec("ARMv8", _term_re("ARMv8"), "معمارية معالجات ARM الحديثة", ("معمارية", "معالج", "عتاد", "تعليمات")),
    GlossaryTermSpec("X-Wing", _term_re(r"X-Wing"), "تركيب هجين قياسي بين X25519 وML-KEM-768", ("هجين", "تركيب", "تغليف", "ML-KEM")),
    GlossaryTermSpec("KMAC256", _term_re("KMAC256"), "دالة مصادقة مشتقة من Keccak", ("مصادقة", "تجزئة", "اشتقاق", "مفتاح", "Keccak")),
)

PROSE_ACRONYM_RE = re.compile(r"\b[A-Z]{2,}(?:-[A-Z0-9]+)?\b")
MD_LINK_TARGET_RE = re.compile(r"\]\([^)]+\)")
FILE_PATH_RE = re.compile(r"(?:\.?/|\b[a-zA-Z0-9_-]+/)[a-zA-Z0-9_./-]+")
SLASH_ACRONYM_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*(?:/[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*)+$")
SOURCES_LINE_RE = re.compile(r"^\s*\*\*المصادر:\*\*")


def verify_glossary_acronym_completeness(
    repo_root: pathlib.Path,
    lesson_files: Sequence[pathlib.Path],
    errors: List[str],
    *,
    manifest_path: pathlib.Path | None = None,
) -> None:
    """Reject specialized uppercase acronyms in lesson prose that are missing from `glossary.json`."""
    from verifier.core import HTTP_URL_STRIP_RE, INLINE_BACKTICK_SPAN_RE
    mpath = manifest_path or (repo_root / "glossary.json")
    terms = load_tracked_glossary_terms(mpath) if snapshot_is_file(mpath) else TRACKED_GLOSSARY_TERMS
    known = {spec.term for spec in terms} | PROSE_ACRONYM_EXEMPTIONS
    missing: Dict[str, List[str]] = {}
    for md_file in lesson_files:
        rel = pathlib.PurePosixPath(snapshot_rel_posix(md_file, repo_root))
        if not is_course_lesson_path(rel):
            continue
        seen: set[str] = set()
        for line_no, raw_line in get_parsed_markdown_doc(md_file).non_fenced_lines:
            stripped = raw_line.lstrip()
            if stripped.startswith("# ") or SOURCES_LINE_RE.match(stripped):
                continue
            prose = HTTP_URL_STRIP_RE.sub(" ", INLINE_BACKTICK_SPAN_RE.sub(" ", MD_LINK_TARGET_RE.sub("]", raw_line)))
            prose = FILE_PATH_RE.sub(lambda m: m.group(0).replace("/", " ") if SLASH_ACRONYM_RE.fullmatch(m.group(0)) else " ", prose)
            for tok in PROSE_ACRONYM_RE.findall(prose):
                if tok not in known and tok not in seen:
                    seen.add(tok)
                    missing.setdefault(tok, []).append(f"{rel.as_posix()}:{line_no}")
    for tok, locs in sorted(missing.items()):
        errors.append(
            f"glossary.json: glossary-completeness lint: specialized uppercase acronym `{tok}` "
            f"(used at {', '.join(locs[:3])}) is missing from `glossary.json`"
        )
