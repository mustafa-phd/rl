# 8.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد (`cargo-audit`/`cargo-deny`/`cargo-vet`)

حتى الكود الآمن 100% من أخطاء الذاكرة (`Safe Rust`) قد يحتوي على **انهيارات (`panic!`)** أو **حلقات لا نهائية** أمام مدخلات شبكة خبيثة أو **تبعية مصابة بثغرة أمنية أو شيفرة مخترَقة**؛ لذلك يجمع مهندس الأمن بين **الاختبار العشوائي الموجَّه بالتغطية (`cargo-fuzz`)** — سواء على بايتات خام `&[u8]` أو بنى مُنمَّطة بـ **`Arbitrary`** — لكشف حالات الانهيار، و**تحصين سلسلة التوريد والبناء القابل لإعادة الإنتاج** (`Cargo.lock`, `cargo-audit`, `cargo-deny`, **`cargo-vet`**, **Reproducible Builds**, و `#![forbid(unsafe_code)]`).

## مثال عملي: محلّل محصَّن بـ `#![forbid(unsafe_code)]` قابل للـ Fuzzing بلا `panic!`

```rust
#![forbid(unsafe_code)] // يمنع أي كتلة unsafe داخل الحزمة كلها وقت الترجمة

// دالة تحليل مصمَّمة لتحمّل ملايين المدخلات العشوائية من cargo-fuzz دون أي panic!
fn parse_tlv(input: &[u8]) -> Option<(u8, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len_byte, body) = rest.split_first()?;
    let len = len_byte as usize;
    let (value, _) = body.split_at_checked(len)?;
    Some((tag, value))
}

fn main() {
    // محاكاة عينات حدودية (Corpus) مشابهة لما يولّده libFuzzer
    for sample in [&[][..], &[1], &[1, 255, 0], &[0x0A, 2, 0xCA, 0xFE]] {
        let _ = parse_tlv(sample); // لا ينهار أبدًا!
    }
    assert_eq!(parse_tlv(&[0x0A, 2, 0xCA, 0xFE]), Some((0x0A, &[0xCA, 0xFE][..])));
    println!("fuzz-ready parser verified");
}
```

### هدفا Fuzzing حقيقيان (`&[u8]` خام مقابل `Arbitrary` مُهيكل) + أوامر `cargo-fuzz` وسلسلة التوريد

```rust
// [أداة: يتطلب cargo-fuzz (libFuzzer) على nightly — هدف بايتات خام &[u8]]
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // يضخ libFuzzer ملايين البايتات الموجَّهة بالتغطية لاختبار محلّل الصيغة نفسه
    // أي panic! أو OOM أو timeout يُحفظ فورًا تحت fuzz/artifacts/ كملف Crash قابل لإعادة الإنتاج
    let _ = my_crate::parse_tlv(data);
});
```

```rust
// [أداة: يتطلب cargo-fuzz و arbitrary مع ميزة derive على nightly — اختبار واعٍ بالبنية]
#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Opcode { Ping, Data, Close }

#[derive(Arbitrary, Debug)]
struct ProtocolMsg {
    op: Opcode,
    seq: u16,
    payload: Vec<u8>,
}

fuzz_target!(|msg: ProtocolMsg| {
    // يحوّل Arbitrary بايتات libFuzzer تلقائيًا إلى رسالة بروتوكول صالحة البنية
    // فيصل الفاحص فورًا لمنطق الحالات العميقة بدل التوقف عند رفض الترويسات العشوائية!
    let _ = my_crate::handle_protocol_msg(msg);
});
```

```bash
# 1) دورة عمل cargo-fuzz الكاملة (تثبيت، تهيئة، إضافة هدف، تشغيل، إعادة إنتاج العطل، وتقليص الـ Corpus):
cargo install cargo-fuzz
cargo +nightly fuzz init                             # ينشئ مجلد fuzz/ وحزمة الأهداف تلقائيًا
cargo +nightly fuzz add parse_tlv                    # يضيف هدفًا جديدًا في fuzz/fuzz_targets/parse_tlv.rs
cargo +nightly fuzz run parse_tlv                    # يشغّل libFuzzer ويحفظ العينات في fuzz/corpus/parse_tlv/
cargo +nightly fuzz run parse_tlv fuzz/artifacts/parse_tlv/crash-<hash>  # إعادة إنتاج عطل محفوظ بدقة
cargo +nightly fuzz cmin parse_tlv                   # يقلّص الـ Corpus إلى أصغر مجموعة تحافظ على نفس التغطية

# 2) تدقيق الثغرات (RustSec) + السياسات والتراخيص + سلسلة المراجعة البشرية (cargo-vet):
cargo audit                  # يفحص Cargo.lock مقابل RustSec Advisory Database
cargo deny check advisories bans licenses sources
cargo vet                    # يثبت أن كل تبعية (أو فرق التحديث) دُقّقت بشريًا من فريقك أو جهة موثوقة (Mozilla/Google)

# 3) بناء قابل لإعادة الإنتاج (Reproducible Build): يتطلب تثبيت نفس نسخة rustc والهدف (target) بالضبط
# ملاحظة: rustc يتجاهل SOURCE_DATE_EPOCH؛ وللتطابق البتّي (SHA-256) أعد تعيين $CARGO_HOME أيضًا إذا كان خارج $HOME:
RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" \
cargo +1.85.0 build --release --locked --target x86_64-unknown-linux-gnu
sha256sum target/x86_64-unknown-linux-gnu/release/my_app
```

> **تطبيق عملي قابل للتشغيل على Rust المستقر:** استعرض أهداف الاختبار العشوائي الخام (`&[u8]`) والواعية بالبنية (`#[derive(Arbitrary)]`) مع اختبارات تراجع Corpus الحتمية تحت `#![forbid(unsafe_code)]` في [`src/fuzz_targets.rs`](../examples/level-08-crypto-pqc/src/fuzz_targets.rs) ضمن حزمة [`level-08-crypto-pqc`](../examples/level-08-crypto-pqc/) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-08-crypto-pqc`

### خطأ قريب (Near-Miss)

```rust
#![forbid(unsafe_code)]

// ❌ محاولة تجاوز #![forbid(unsafe_code)] عبر #[allow(unsafe_code)]
#[allow(unsafe_code)] // خطأ ترجمة E0453: allow(unsafe_code) incompatible with previous forbid
fn main() {
    let x = 42;
    let p = &x as *const i32;
    let _v = unsafe { *p };
}
```

**لماذا يفشل؟** السمة **`#![forbid(unsafe_code)]`** أقوى من `#[deny]`؛ فهي تمنع حتى كتابة `#[allow(unsafe_code)]` لتجاوزها، مما يضمن في المراجعة الأمنية أن الحزمة بأكملها خالية من `unsafe`.

## مقارنة: الاختبار الخام (`&[u8]`) مقابل الواعي بالبنية (`Arbitrary`)

| المعيار | بايتات خام (`\|data: &[u8]\|`) | واعٍ بالبنية (`#[derive(Arbitrary)]`) |
| --- | --- | --- |
| **الميزة الفارقة** | يختبر كل بت وبايت في **التحليل وفك التشفير** مباشرة دون افتراض بنية | يحوّل البايتات تلقائيًا إلى **أنواع Rust صالحة** (`struct`/`enum`) ليختبر منطق البروتوكول |
| **متى يعمل بكفاءة؟** | مع محلّلات الصيغ الثنائية والشبكية (TLV، ELF/PE، حزم خام) | مع آلات الحالة، الأوامر المتسلسلة، ورسائل البروتوكول متعددة الحقول |
| **متى يتوقف عن النفع؟** | يتعثر عند البروتوكولات المعقّدة (مثل قيد Checksum أو ترويسات متداخلة) فيضيع الوقت في الرفض المبكر | يتجاوز مرحلة التحليل الخام؛ فلا يكشف أخطاء فك ترميز البايتات أو حدود الإطارات في المحلّل نفسه |

## مقارنة أدوات الاختبار العشوائي وتحصين سلسلة التوريد

| الأداة / الضابط | ماذا تحمي منه؟ | متى تُشغَّل؟ |
| --- | --- | --- |
| **`cargo-fuzz` (libFuzzer)** | انهيارات (`panic!`)، DoS، واستنزاف الذاكرة في محلّلات الشبكة والملفات | باستمرار في CI/Nightly مع حفظ **Corpus** الحالات المكتشفة وتقليصه بـ `cmin` |
| **`cargo-audit` (RustSec)** | ثغرات CVE وتبعيات مسحوبة (Yanked) أو غير مصانة | في كل PR وجدولة يومية عبر `Cargo.lock` |
| **`cargo-deny`** | تبعيات مكررة، تراخيص محظورة، ومصادر غير موثوقة (`git` عشوائي) | بوابة إلزامية في CI قبل الدمج |
| **`cargo-vet`** | هجمات حقن تبعيات خبيثة (Malicious Crate Updates) غير مسجَّلة بعد في CVE | في كل إضافة أو ترقية تبعية (مراجعة الفروق `cargo vet diff`) |
| **Reproducible Builds** | تلاعب الخادم الباني بالثنائي التنفيذي (Compromised CI/Build Server) | عند إصدار النسخ: `--locked` + `--remap-path-prefix` + مطابقة SHA-256 |
| **`overflow-checks = true` في `release`** | فيضان الأعداد الصامت (Silent Wrap-around) في الإنتاج | في الأنظمة الأمنية والمالية بتكلفة أداء ضئيلة جدًا (~1–2%) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينجح Coverage-Guided Fuzzing أينما تفشل الاختبارات اليدوية؟** لأنه يراقب مسارات الفروع (`branches`) التي لم تُزَر بعد في الكود التنفيذي، ويُحوّر المدخلات تلقائيًا لاختراق شروط عميقة مثل `if hdr[0] == 0xDE && hdr[1] == 0xAD` خلال ثوانٍ!
- **متى تدمج `&[u8]` مع `Arbitrary`؟** استخدم `&[u8]` لاختبار حدود المحلّل الخام (`parse_tlv`)، واستخدم `Arbitrary` لاختبار منطق البروتوكول العميق بعد التحليل؛ كلاهما يكمّل الآخر ولا يُغني أحدهما عن الثاني.
- **تذكر حدود `#![forbid(unsafe_code)]`:** هذه السمة تحمي حزمتك أنت فقط؛ تبعياتك الخارجية في `Cargo.toml` قد تحتوي على `unsafe` — لذلك راقبها بأدوات مثل **`cargo-geiger`** وقلّل شجرة التبعيات.

## خطأ شائع

> **الخطأ:** تشغيل `cargo-fuzz` مرة واحدة لـ 5 ثوانٍ ثم حذف مجلد `corpus/` وملفات `fuzz/artifacts/crash-*` دون تحويلها لاختبارات تراجع، أو نسيان وضع `Cargo.lock` في Git لتطبيق إنتاجي.
> **التصحيح:** قلّص الـ Corpus بـ `cargo +nightly fuzz cmin` واحتفظ به، وحوّل كل ملف عطل من `fuzz/artifacts/` فورًا إلى اختبار تراجع دائم (`#[test]` أو فحص ثابت في الكود) بعد إعادة إنتاجه؛ واحفظ `Cargo.lock` في مستودع التطبيق لتضمن أن ما فحصه `cargo-audit` هو بالضبط ما يُبنى في الإنتاج.

## توقّع النتيجة

ماذا يحدث لو استبدلنا `body.split_at_checked(len)?` بـ `&body[..len]` في `parse_tlv` وأرسل المهاجم البايتات `[0x01, 200, 0xAA]`؟

```rust
fn safe_slice(body: &[u8], len: usize) -> Option<&[u8]> {
    body.get(..len) // آمن تمامًا بدل &body[..len]
}

fn main() {
    println!("{:?}", safe_slice(&[0xAA], 200));
}
```

<details>
<summary>تحقق من توقعك</summary>

مع `&body[..len]` سينهار البرنامج فورًا بـ **`panic! (index out of bounds)`** (ثغرة DoS فورية يكتشفها `cargo-fuzz` في أول ملي ثانية ويحفظها في `fuzz/artifacts/`)؛ أما مع `body.get(..len)` أو `split_at_checked(len)` فسيطبع **`None`** بأمان تام.

</details>

## تحدي

اكتب دالة `parse_frame_safe(raw: &[u8]) -> Option<(u16, &[u8])>` محصّنة بـ `#![forbid(unsafe_code)]` تقرأ أول بايتين كطول Big-Endian (`u16`) ثم تقتطع حمولة بهذا الطول بأمان دون `panic!` وتعيد `(len, payload)` (وترفض أي حمولة تتجاوز سقف 1024 بايت لمنع DoS). ثم حوّل عينتي عطل محفوظتين من `fuzz/artifacts/` — الأولى مقطوعة `[0x00, 0x05, 1, 2]` والثانية تتجاوز السقف `[0x04, 0x01, 0xFF]` (طول 1025) — إلى دالة اختبار تراجع دائمة (`regression_from_fuzz_artifacts`) إلى جانب حالة فارغة وحالة صحيحة.

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]

fn parse_frame_safe(raw: &[u8]) -> Option<(u16, &[u8])> {
    let (hdr, rest) = raw.split_at_checked(2)?;
    let len = u16::from_be_bytes([hdr[0], hdr[1]]);
    if len > 1024 { return None; } // سقف أمان ضد DoS
    let (payload, _) = rest.split_at_checked(len as usize)?;
    Some((len, payload))
}

// تحويل عينات العطل المحفوظة من fuzz/artifacts/ إلى اختبار تراجع دائم
fn regression_from_fuzz_artifacts() {
    const CRASH_TRUNCATED: &[u8] = &[0x00, 0x05, 1, 2];   // طول 5 لكن الحمولة بايتان فقط
    const CRASH_OVERSIZED: &[u8] = &[0x04, 0x01, 0xFF];   // طول 1025 يتجاوز سقف 1024
    assert_eq!(parse_frame_safe(CRASH_TRUNCATED), None);
    assert_eq!(parse_frame_safe(CRASH_OVERSIZED), None);
}

fn main() {
    regression_from_fuzz_artifacts();
    assert_eq!(parse_frame_safe(&[]), None);
    assert_eq!(parse_frame_safe(&[0x00, 0x02, 0xAA, 0xBB]), Some((2, &[0xAA, 0xBB][..])));
    println!("hardened frame parser + fuzz regressions ok");
}
```

</details>

---

- شغّل دورة **`cargo-fuzz`** (`init` → `add` → `+nightly fuzz run` → إعادة إنتاج `artifacts/` → `cmin`) على كل محلّل يستقبل بايتات غير موثوقة، وحوّل كل عطل إلى اختبار تراجع دائم.
- اختر **`&[u8]`** لاختبار محلّلات البايتات الخام، و**`#[derive(Arbitrary)]`** لاختبار منطق البروتوكول وآلات الحالة العميقة دون التعثر عند الترويسات العشوائية.
- حصّن سلسلة التوريد بـ `Cargo.lock` + **`cargo-audit`** + **`cargo-deny`** + **`cargo-vet`**، وأنتج **بناءات قابلة لإعادة الإنتاج** (`--locked` و `--remap-path-prefix`)، واضبط **`overflow-checks = true`** في `release`.
- استخدم **`#![forbid(unsafe_code)]`** في حزم النواة الآمنة وتجنب الفهرسة المباشرة `slice[i]` لصالح `.get()` و `split_at_checked()`.

**المصادر:** The Rust Fuzz Book، High Assurance Rust، RustSec Advisory Database، توثيق `cargo-deny` و `cargo-vet` و Reproducible Builds | **التالي:** [8.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF`/`PE`) وآلات البايت كود الآمنة](05-hardened-binary-parsers-and-bytecode-vms.md)
