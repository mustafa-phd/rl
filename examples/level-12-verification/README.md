# المستوى 12: حزمة التحقق الصوري ونظام التخرج (`level-12-verification`)

تجمع هذه الحزمة طبقات التحقق الصوري في هندسة الأنظمة والأمن بلغة Rust ضمن `#![forbid(unsafe_code)]`، وتعتمد فقط على `tokio` (تبعية تشغيل) و `proptest` (تبعية تطوير في `dev-dependencies`)، بينما تُعامل أدوات البرهان الخارجية (**Kani** و **Verus** و **Creusot**) بوصفها مدقّقات اختيارية:

| المسار | الطبقة / الأداة | ما الذي يتحقق منه؟ |
| --- | --- | --- |
| `src/lib.rs` | `cargo test` + `proptest` + `#[cfg(kani)]` | `safe_midpoint`، `clamp_u32`، `saturating_discount`، `rle_encode`/`rle_decode`، `RingBuffer<T, N>`، وآلة الحالة المختومة `VerifiedTx<State>` (`mod sealed` + `PhantomData<fn() -> State>`) |
| `src/protocol.rs` | `proptest` + `#[cfg(kani)]` | محلّل إطارات ثنائية Big-Endian + `Fletcher-16` بصفر مسارات `panic!` |
| `src/queue.rs` | `proptest` + `#[cfg(kani)]` | الطابور الحلقي `RingQueue<T, N>` بثوابت الالتفاف والضغط العكسي وترتيب FIFO |
| `src/service.rs` & `src/fuzz.rs` | `Tokio` + محرك Fuzzing حتمي | خدمة غير متزامنة بضغط عكسي وإغلاق منظّم + حزمة Fuzzing حتمية قابلة لإعادة الإنتاج |
| `examples/capstone_system.rs` | مثال تنفيذي متكامل | تشغيل `protocol -> RingQueue -> CapstoneService -> Fuzz` من البداية للنهاية |
| `formal/verus_ring_buffer.rs` | **Verus** (`Z3`) | برهان استنتاجي كامل لطابور حلقي محدود (`well_formed`، `View`/`Seq`، `Ghost<T>`، `Tracked<WritePermit>`، و `allocate_seq` دون فيضان) |
| `formal/creusot_bounded_counter.rs` | **Creusot** (`Why3`/Pearlite) | برهان استنتاجي لعدّاد حصة محدود (`BoundedCounter`) وتحويل رصيد عبر `&mut` بنبوءة `^x` و `@` |

---

## التشغيل السريع عبر `./verify_formal.sh` (Quick Start)

شغّل جميع طبقات التحقق المتوفرة على جهازك بأمر واحد من جذر المستودع أو من داخل هذا المجلد:

```bash
# من جذر المستودع (works out-of-the-box locally):
./examples/level-12-verification/verify_formal.sh

# لفرض فشل السكربت إذا غابت إحدى أدوات التحقق الصوري:
./examples/level-12-verification/verify_formal.sh --strict

# لتشغيل مدقّق واحد بصرامة (كما في مهام CI المتوازية):
./examples/level-12-verification/verify_formal.sh --only kani --strict
./examples/level-12-verification/verify_formal.sh --only verus --strict
./examples/level-12-verification/verify_formal.sh --only creusot --strict
```

ينفّذ السكربت تلقائيًا (أو المدقّق المحدّد بـ `--only`):
1. اختبارات الوحدة و `proptest` عبر `cargo test --locked --manifest-path examples/Cargo.toml -p level-12-verification`.
2. مثال نظام التخرج عبر `cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification --example capstone_system`.
3. فحص **Kani** (`cargo kani -Z function-contracts`) إن كان مثبّتًا، وإلا يطبع أوامر التثبيت والتشغيل المعزول.
4. فحص **Verus** (`verus formal/verus_ring_buffer.rs`) إن كان مثبّتًا، وإلا يطبع أوامر التشغيل.
5. فحص **Creusot** (`cargo creusot && cargo creusot prove` بإصدار مثبّت لـ `creusot-contracts` على `formal/creusot_bounded_counter.rs`) إن كان مثبّتًا، وإلا يطبع أوامر التشغيل.

---

## تشغيل أدوات التحقق الصوري محليًا أو داخل حاوية (Local / Container Commands)

### 1. Rust + `proptest` + Clippy (بدون أدوات إضافية)

```bash
cargo test --locked --manifest-path examples/Cargo.toml -p level-12-verification
cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification --example capstone_system
cargo clippy --locked --manifest-path examples/Cargo.toml -p level-12-verification --all-targets --all-features -- -D warnings
```

### 2. **Kani** (`Bounded Model Checking` + `Function Contracts`)

```bash
cargo install --locked kani-verifier --version 0.59.0
cargo kani setup
cargo kani -Z function-contracts --manifest-path examples/Cargo.toml -p level-12-verification
```

أو داخل حاوية معزولة:

```bash
docker run --rm -v "$PWD:/work" -w /work rust:1.85-bookworm bash -lc \
  "cargo install --locked kani-verifier --version 0.59.0 && cargo kani setup && cargo kani -Z function-contracts --manifest-path examples/Cargo.toml -p level-12-verification"
```

### 3. **Verus** (`Deductive Verification` — `formal/verus_ring_buffer.rs`)

نزّل إصدار Verus المثبّت لنظامك من [Verus Releases](https://github.com/verus-lang/verus/releases)، ثم شغّل:

```bash
verus examples/level-12-verification/formal/verus_ring_buffer.rs
# لتحليل استهلاك Z3 ومُحفّزات المكمّمات:
verus --profile examples/level-12-verification/formal/verus_ring_buffer.rs
```

### 4. **Creusot** (`Deductive Verification` — `formal/creusot_bounded_counter.rs`)

بعد تثبيت `cargo-creusot` و `Why3` ومحركات SMT (مثل `Z3` أو `Alt-Ergo`) وفق [وثائق Creusot](https://github.com/creusot-rs/creusot)، ثبّت `creusot-contracts = "=0.2.0"` (أو مرّر `CREUSOT_CONTRACTS_VERSION` للسكربت) وشغّل الترجمة وإثبات التزامات Why3 معًا:

```bash
# الطريقة الموحّدة بإصدار مثبّت (تُشغّل cargo creusot ثم cargo creusot prove):
./examples/level-12-verification/verify_formal.sh --only creusot --strict

# أو يدويًا داخل مشروع مؤقت:
cargo creusot new /tmp/creusot-l12
cp examples/level-12-verification/formal/creusot_bounded_counter.rs /tmp/creusot-l12/src/lib.rs
(cd /tmp/creusot-l12 && cargo creusot && cargo creusot prove)
```
