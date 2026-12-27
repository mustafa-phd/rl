"""Single-source Arabic terminology, acronym glossing, and calque registry."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal, Tuple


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
            "inconsistent compiler term `مصرف`; use `المترجم` or `المُجمّع` (`Compiler`) consistently"
        ),
        allow_context=re.compile(
            r"(?:مفتوح\s+المصرف|Open-Drain|بنك|مالي|حساب\s+مصرفي|[A-Za-z0-9_]*Sink\b)"
        ),
        scope=SCOPE_MARKDOWN_PROSE,
    ),
)


def _term_re(pattern: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![A-Za-z0-9_-])(?:{pattern})(?![A-Za-z0-9_-])")


# Single-source registry of technical acronyms requiring an inline Arabic gloss on first prose use.
TRACKED_GLOSSARY_TERMS: Tuple[GlossaryTermSpec, ...] = (
    GlossaryTermSpec(
        term="LLVM",
        pattern=_term_re(r"LLVM"),
        canonical_gloss="بنية التحسين وتوليد الشيفرة الخلفية (`LLVM`)",
        gloss_stems=("مُجمّع", "مجمّع", "مترجم", "محسّن", "مُحسِّن", "محسِّن", "محرّك التحسين", "توليد الشيفرة", "خلفية الترجمة", "بنية الترجمة"),
    ),
    GlossaryTermSpec(
        term="Miri",
        pattern=_term_re(r"Miri"),
        canonical_gloss="مُفسّر Rust الرسمي لكشف السلوك غير المعرّف (`Miri`)",
        gloss_stems=("مفسّر", "مُفسّر", "مفسر", "أداة فحص", "فاحص", "بالتفسير", "التنفيذ التفسيري", "محاكي", "مُحاكي"),
    ),
    GlossaryTermSpec(
        term="Ed25519",
        pattern=_term_re(r"Ed25519"),
        canonical_gloss="خوارزمية التوقيع الرقمي بالمنحنى الإهليلجي (`Ed25519`)",
        gloss_stems=("توقيع", "تواقيع", "منحن", "إهليلج", "خوارزمية التوقيع", "المفتاح العام"),
    ),
    GlossaryTermSpec(
        term="OAuth",
        pattern=_term_re(r"OAuth(?:\s*2(?:\.0)?)?"),
        canonical_gloss="بروتوكول التفويض القياسي (`OAuth 2.0`)",
        gloss_stems=("تفويض", "التفويض", "مزوّد هوية", "مزوّدي التفويض", "مصادقة"),
    ),
    GlossaryTermSpec(
        term="WebAuthn",
        pattern=_term_re(r"WebAuthn"),
        canonical_gloss="معيار مصادقة الويب المقاوم للتصيّد (`WebAuthn`)",
        gloss_stems=("مصادقة الويب", "المقاومة للتصيّد", "مقاوم للتصيّد", "مفاتيح المرور", "معيار المصادقة", "مصادقة عتادية"),
    ),
    GlossaryTermSpec(
        term="FFI",
        pattern=_term_re(r"FFI"),
        canonical_gloss="واجهة استدعاء الدوال الأجنبية (`FFI`)",
        gloss_stems=("واجهة استدعاء", "الدوال الأجنبية", "دوال أجنبية", "اللغات الأجنبية", "الاستدعاء الثنائي", "الاستدعاء الخارجي", "حدود C", "ربط Rust", "مكتبات C", "التخاطب مع C"),
    ),
    GlossaryTermSpec(
        term="gRPC",
        pattern=_term_re(r"gRPC"),
        canonical_gloss="بروتوكول استدعاء الإجراء البعيد الثنائي (`gRPC`)",
        gloss_stems=("استدعاء الإجراء البعيد", "الاستدعاء البعيد", "الإجراءات البعيدة", "بروتوكول استدعاء", "استدعاء بعيد", "إجراء بعيد"),
    ),
    GlossaryTermSpec(
        term="CSPRNG",
        pattern=_term_re(r"CSPRNG"),
        canonical_gloss="مولّد أرقام عشوائية آمن تشفيريًا (`CSPRNG`)",
        gloss_stems=("مولّد أرقام عشوائية", "مولّد عشوائي", "عشوائي تشفيري", "عشوائية آمنة", "توليد عشوائي"),
    ),
    GlossaryTermSpec(
        term="HMAC",
        pattern=_term_re(r"HMAC(?:-[A-Za-z0-9]+)?"),
        canonical_gloss="رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`)",
        gloss_stems=("مصادقة الرسالة", "مصادقة الرسائل", "وسم المصادقة", "وسم مصادقة", "رمز المصادقة", "توقيع متماثل", "التوقيع المتماثل"),
    ),
    GlossaryTermSpec(
        term="JWS",
        pattern=_term_re(r"JWS"),
        canonical_gloss="صيغة توقيع الويب المعتمد على JSON (`JWS`)",
        gloss_stems=("توقيع", "موقّع", "الموقّعة", "التوقيع الرقمي", "رموز JSON الموق"),
    ),
    GlossaryTermSpec(
        term="JWE",
        pattern=_term_re(r"JWE"),
        canonical_gloss="صيغة تشفير الويب المعتمد على JSON (`JWE`)",
        gloss_stems=("تشفير", "مشفّر", "المشفّرة", "رموز JSON المشف"),
    ),
    GlossaryTermSpec(
        term="PASETO",
        pattern=_term_re(r"PASETO"),
        canonical_gloss="رموز أمنية مستقلة عن المنصة (`PASETO`)",
        gloss_stems=("رموز أمنية", "الرموز الأمنية", "رموز آمنة", "مستقلة عن المنصة", "صيغة رموز", "رمز موق", "رموز منصة", "بديل آمن"),
    ),
    GlossaryTermSpec(
        term="HKDF",
        pattern=_term_re(r"HKDF"),
        canonical_gloss="دالة اشتقاق المفاتيح المعتمدة على HMAC (`HKDF`)",
        gloss_stems=("اشتقاق المفاتيح", "اشتقاق مفتاح", "دالة اشتقاق"),
    ),
    GlossaryTermSpec(
        term="TPM",
        pattern=_term_re(r"TPM(?:\s*2\.0)?"),
        canonical_gloss="وحدة المنصة الموثوقة العتادية (`TPM`)",
        gloss_stems=("وحدة النظام الأساسي الموثوق", "وحدة المنصة الموثوقة", "شريحة الأمان", "شريحة الثقة", "الوحدة الموثوقة", "شريحة عتادية"),
    ),
    GlossaryTermSpec(
        term="AAD",
        pattern=_term_re(r"AAD"),
        canonical_gloss="البيانات المرتبطة المصادَقة دون تشفير (`AAD`)",
        gloss_stems=("بيانات مرتبطة", "البيانات المرتبطة", "بيانات مصادَقة", "بيانات إضافية", "سياق مصادَق"),
    ),
    GlossaryTermSpec(
        term="DEK",
        pattern=_term_re(r"DEK"),
        canonical_gloss="مفتاح تشفير البيانات (`DEK`)",
        gloss_stems=("مفتاح تشفير البيانات", "مفتاح بيانات", "مفتاح البيانات"),
    ),
    GlossaryTermSpec(
        term="KMS",
        pattern=_term_re(r"KMS"),
        canonical_gloss="نظام إدارة المفاتيح (`KMS`)",
        gloss_stems=("إدارة المفاتيح", "خدمة المفاتيح", "خادم المفاتيح"),
    ),
    GlossaryTermSpec(
        term="ML-DSA",
        pattern=_term_re(r"ML-DSA(?:-\d+)?"),
        canonical_gloss="خوارزمية التوقيع الرقمي الشبكي ما بعد الكمّي (`ML-DSA`)",
        gloss_stems=("التوقيع الرقمي الشبكي", "توقيع رقمي", "توقيع شبكي", "توقيعات ما بعد الكم", "توقيعات", "خوارزمية توقيع"),
    ),
    GlossaryTermSpec(
        term="SLH-DSA",
        pattern=_term_re(r"SLH-DSA(?:-[A-Za-z0-9]+)?"),
        canonical_gloss="خوارزمية التوقيع بالتجزئة عديم الحالة (`SLH-DSA`)",
        gloss_stems=("التوقيع بالتجزئة", "توقيع بالتجزئة", "توقيع عديم الحالة", "توقيعات التجزئة"),
    ),
    GlossaryTermSpec(
        term="FIPS",
        pattern=_term_re(r"FIPS(?:\s+\d+)?"),
        canonical_gloss="معيار المعالجة الفيدرالي للمعايير (`NIST FIPS`)",
        gloss_stems=("معيار", "معايير", "المعايير الفيدرالية", "المعهد الوطني"),
    ),
    GlossaryTermSpec(
        term="ML-KEM",
        pattern=_term_re(r"ML-KEM(?:-\d+)?"),
        canonical_gloss="آلية تغليف وتبادل المفاتيح الشبكية (`ML-KEM`)",
        gloss_stems=("تغليف المفاتيح", "تبادل المفاتيح", "آلية تغليف", "تبادل مفاتيح"),
    ),
    GlossaryTermSpec(
        term="JWT",
        pattern=_term_re(r"JWT"),
        canonical_gloss="رمز الويب بصيغة JSON (`JWT`)",
        gloss_stems=("رمز ويب", "رموز الويب", "رمز JSON", "رموز JSON", "رمز موق", "رموز المصادقة", "رمز مصادقة", "الرموز الموق"),
    ),
    GlossaryTermSpec(
        term="ECDSA",
        pattern=_term_re(r"ECDSA"),
        canonical_gloss="خوارزمية التوقيع بالمنحنى الإهليلجي (`ECDSA`)",
        gloss_stems=("توقيع المنحنى الإهليلجي", "التوقيع الإهليلجي", "منحنيات إهليلجية", "توقيعات", "التوقيعات", "توقيع رقمي"),
    ),
    GlossaryTermSpec(
        term="Argon2id",
        pattern=_term_re(r"Argon2id"),
        canonical_gloss="خوارزمية تجزئة كلمات المرور مكثّفة الذاكرة (`Argon2id`)",
        gloss_stems=("تجزئة كلمات المرور", "اشتقاق مفاتيح كلمات المرور", "اشتقاق كلمات المرور", "خوارزمية تجزئة", "تجزئة بطيئة", "مكثّفة الذاكرة"),
    ),
    GlossaryTermSpec(
        term="SSRF",
        pattern=_term_re(r"SSRF"),
        canonical_gloss="تزوير الطلبات من جهة الخادم (`SSRF`)",
        gloss_stems=("تزوير الطلبات", "تزوير الطلب", "تزوير طلبات", "إجبار الخادم", "جهة الخادم"),
    ),
    GlossaryTermSpec(
        term="CSRF",
        pattern=_term_re(r"CSRF"),
        canonical_gloss="تزوير الطلبات عبر المواقع (`CSRF`)",
        gloss_stems=("تزوير الطلبات", "عبر المواقع", "تزوير طلبات"),
    ),
    GlossaryTermSpec(
        term="XSS",
        pattern=_term_re(r"XSS"),
        canonical_gloss="البرمجة النصية عبر المواقع (`XSS`)",
        gloss_stems=(
            "البرمجة النصية",
            "حقن السكربت",
            "حقن الشيفرات النصية",
            "عبر المواقع",
            "حقن HTML",
            "حقن جافاسكربت",
            "حقن سكريبت",
        ),
    ),
    GlossaryTermSpec(
        term="CORS",
        pattern=_term_re(r"CORS"),
        canonical_gloss="مشاركة الموارد عبر الأصول (`CORS`)",
        gloss_stems=(
            "مشاركة الموارد",
            "عبر الأصول",
            "أصول CORS",
            "سياسة `CORS`",
            "ترويسات `CORS`",
            "سياسة الأصول",
            "الأصول المتقاطعة",
        ),
    ),
    GlossaryTermSpec(
        term="CSP",
        pattern=_term_re(r"CSP"),
        canonical_gloss="سياسة أمان المحتوى (`CSP`)",
        gloss_stems=("سياسة أمان المحتوى", "أمان المحتوى", "سياسة أمن المحتوى", "أمن المحتوى"),
    ),
    GlossaryTermSpec(
        term="IDOR",
        pattern=_term_re(r"IDOR"),
        canonical_gloss="المرجع المباشر غير الآمن للكائنات (`IDOR`)",
        gloss_stems=("المرجع المباشر", "مرجع مباشر", "كائنات", "تفويض", "معرّف", "ملكية"),
    ),
    GlossaryTermSpec(
        term="BOLA",
        pattern=_term_re(r"BOLA"),
        canonical_gloss="كسر التفويض على مستوى الكائن (`BOLA`)",
        gloss_stems=(
            "مستوى الكائن",
            "تفويض الكائن",
            "كسر التفويض",
            "ملكية الكائن",
            "تعداد المعرّفات",
            "تفويض",
        ),
    ),
    GlossaryTermSpec(
        term="SQLi",
        pattern=_term_re(r"SQLi"),
        canonical_gloss="حقن استعلامات SQL (`SQLi`)",
        gloss_stems=("حقن SQL", "حقن الاستعلام", "حقن قواعد البيانات", "حقن", "استعلام"),
    ),
    GlossaryTermSpec(
        term="OIDC",
        pattern=_term_re(r"OIDC"),
        canonical_gloss="بروتوكول الهوية المفتوحة فوق OAuth (`OIDC`)",
        gloss_stems=(
            "الهوية",
            "مزوّد الهوية",
            "توثيق الهوية",
            "هوية مفتوحة",
            "بصمات `OIDC`",
            "يحمل المطالبات",
            "مصادقة",
        ),
    ),
    GlossaryTermSpec(
        term="PKCE",
        pattern=_term_re(r"PKCE"),
        canonical_gloss="مفتاح إثبات تبادل الرمز (`PKCE`)",
        gloss_stems=(
            "إثبات تبادل الرمز",
            "مفتاح إثبات",
            "تبادل الرمز",
            "إثبات المفتاح",
            "ربط المفتاح",
            "رمز التحقق",
        ),
    ),
    GlossaryTermSpec(
        term="SAML",
        pattern=_term_re(r"SAML"),
        canonical_gloss="لغة ترميز تأكيد الأمان (`SAML`)",
        gloss_stems=(
            "تأكيد الأمان",
            "تأكيد ترميز",
            "تسجيل الدخول الموحّد",
            "دخول موحّد",
            "توكيد الأمان",
            "الهوية المؤسسية",
            "تأكيدات",
        ),
    ),
    GlossaryTermSpec(
        term="TOTP",
        pattern=_term_re(r"TOTP"),
        canonical_gloss="كلمة المرور المؤقتة المستندة للوقت (`TOTP`)",
        gloss_stems=(
            "المؤقتة",
            "كلمة مرور لمرة واحدة",
            "كلمة المرور لمرة واحدة",
            "رمز مؤقت",
            "المستندة للوقت",
            "المبنية على الوقت",
            "المصادقة الثنائية",
        ),
    ),
    GlossaryTermSpec(
        term="MFA",
        pattern=_term_re(r"MFA"),
        canonical_gloss="المصادقة متعددة العوامل (`MFA`)",
        gloss_stems=(
            "متعددة العوامل",
            "متعدد العوامل",
            "المصادقة الثنائية",
            "العامل الثاني",
            "عوامل المصادقة",
        ),
    ),
    GlossaryTermSpec(
        term="ATO",
        pattern=_term_re(r"ATO"),
        canonical_gloss="الاستيلاء على الحسابات (`ATO`)",
        gloss_stems=(
            "الاستيلاء على",
            "الاستيلاء الكامل على",
            "استيلاء على الحساب",
            "اختطاف الحساب",
        ),
    ),
    GlossaryTermSpec(
        term="OWASP",
        pattern=_term_re(r"OWASP"),
        canonical_gloss="مشروع أمان تطبيقات الويب المفتوح (`OWASP`)",
        gloss_stems=(
            "مشروع أمان",
            "أمان تطبيقات الويب",
            "أمن تطبيقات الويب",
            "أمن التطبيقات",
            "مصفوفة",
            "قائمة المخاطر",
            "فهرس `OWASP`",
            "وفق `OWASP`",
            "المعايير الأمنية",
            "معيار",
        ),
    ),
)

from .arabic_glossary_terms_extra import EXTRA_TRACKED_GLOSSARY_TERMS  # noqa: E402

TRACKED_GLOSSARY_TERMS = TRACKED_GLOSSARY_TERMS + EXTRA_TRACKED_GLOSSARY_TERMS
