# المستوى 12: حزمة التحقق الصوري ونظام التخرج (`level-12-verification`)

> **حزمة مرجعية للمقارنة بعد الحل:** يُوصى بإكمال مختبر البداية وتحدي الإنجاز غير المحلول [`ex-12-invariants`](../../exercises/ex-12-invariants/) أولًا، ثم الرجوع إلى هذه الحزمة المرجعية للمقارنة وتجربة أدوات التحقق الصوري (`proptest` / `Kani` / `Verus` / `Creusot`).

تجمع هذه الحزمة طبقات التحقق الصوري في هندسة الأنظمة والأمن بلغة Rust، وتفرض `#![deny(unsafe_code)]` على جذر الحزمة مع تطبيق `#[forbid(unsafe_code)]` على كل وحدة باستثناء `src/slot_pool.rs` (التي تحصر `#[allow(unsafe_code)]` في عمليات `SlabStorage` الموثّقة).

تعتمد الحزمة في `[dependencies]` على `rl-test-utils` و`secret-primitives` و`stack-buf-primitives` و`thiserror` و`tokio` و`zeroize` (مع `rl-snippet-harness` في `[build-dependencies]`)، وفي `[dev-dependencies]` على `hmac` و`proptest` و`rl-alloc-counter` و`rl-snippet-harness` و`rl-test-utils` و`sha2`، بينما تُعامل أدوات البرهان الخارجية (**Kani** و**Verus** و**Creusot**) بوصفها مدقّقات اختيارية:

| المسار | الطبقة / الأداة | ما الذي يتحقق منه؟ |
| --- | --- | --- |
| `src/lib.rs` | جذر الحزمة (`#![deny(unsafe_code)]`) | تعريف الوحدات وتطبيق `#[forbid(unsafe_code)]` عليها (عدا `slot_pool`)، وإعادة تصدير واجهات `math_rle` و`tx` و`handshake` و`RingQueue<T, N>` |
| `src/math_rle.rs` | `cargo test` + `proptest` | الدوال الحسابية وضغط RLE (`safe_midpoint`، `clamp_u32`، `saturating_discount`، `encode_u32`/`decode_u32`، `normalize_spaces`، `rle_encode`/`rle_decode` و`RleDecodeError`) |
| `src/tx.rs` | `cargo test` + `proptest` | آلة الحالة المختومة `VerifiedTx<State>` (`mod sealed` + `PhantomData<fn() -> State>`) ومدقّق التوقيع `KeyedTxVerifier` |
| `src/handshake.rs` | `cargo test` + `proptest` | آلة حالة المصافحة المختومة `Session<Phase>` (`Disconnected` -> `Handshaking` -> `Authenticated`) ومدقّق `HandshakeVerifier` عبر رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC-SHA256`) |
| `src/kani_proofs.rs` | `#[cfg(kani)]` | حزم البرهان الصوري لـ Kani وعقود الدوال (`function-contracts` و`stubbing`) للتحقق من الثوابت وحدود النطاق |
| `src/protocol.rs` | `proptest` + `#[cfg(kani)]` | محلّل إطارات ثنائية Big-Endian + `Fletcher-16` بتجميع `u32` مؤجّل الطيّ بصفر مسارات `panic!` |
| `src/queue.rs` | `proptest` + `#[cfg(kani)]` | الطابور الحلقي `RingQueue<T, N>` (بما فيها `try_push_with` الكسولة) بثوابت الالتفاف والضغط العكسي وترتيب FIFO |
| `src/slot_pool.rs` & `src/service.rs` & `src/fuzz.rs` | `Tokio` + محرك Fuzzing صفري التخصيص | حوض شريحة كومة متصلة واحدة (`SlabStorage` + `SlotIndex` بحجم 4 بايتات)، ونسخ حمولة خارج أقفال القائمة والطابور مع حارس ذعر، ومقبض `FrameLease` ملموس (`<= 32` بايتًا بلا `dyn`) لتحرير الموارد تلقائيًا بعمر الكائن (`RAII`)، وانتظار خالٍ من الاستئجار عبر `.await` + محرك Fuzzing صفري التخصيص |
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
3. فحص **Kani** (`cargo kani -Z function-contracts -Z stubbing`) إن كان مثبّتًا، وإلا يطبع أوامر التثبيت والتشغيل المعزول.
4. فحص **Verus** (`verus formal/verus_ring_buffer.rs`) إن كان مثبّتًا، وإلا يطبع أوامر التشغيل.
5. فحص **Creusot** (`cargo creusot` بإصدار مثبّت لـ `creusot-std` على `formal/creusot_bounded_counter.rs`) إن كان مثبّتًا، وإلا يطبع أوامر التشغيل.

---

## تشغيل أدوات التحقق الصوري محليًا أو داخل حاوية (Local / Container Commands)

### 1. Rust + `proptest` + Clippy (بدون أدوات إضافية)

```bash
cargo test --locked --manifest-path examples/Cargo.toml -p level-12-verification
cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification --example capstone_system
cargo clippy --locked --manifest-path examples/Cargo.toml -p level-12-verification --all-targets -- -D warnings
```

### 2. **Kani** (`Bounded Model Checking` + `Function Contracts`)

```bash
cargo install --locked kani-verifier --version 0.68.0
cargo kani setup
cargo kani -Z function-contracts -Z stubbing --manifest-path examples/Cargo.toml -p level-12-verification
```

أو داخل حاوية معزولة:

```bash
docker run --rm -v "$PWD:/work" -w /work rust:1.100-bookworm bash -lc \
  "cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup && cargo kani -Z function-contracts -Z stubbing --manifest-path examples/Cargo.toml -p level-12-verification"
```

### 3. **Verus** (`Deductive Verification` — `formal/verus_ring_buffer.rs`)

نزّل إصدار Verus المثبّت لنظامك من [Verus Releases](https://github.com/verus-lang/verus/releases)، ثم شغّل:

```bash
verus examples/level-12-verification/formal/verus_ring_buffer.rs
# لتحليل استهلاك Z3 ومُحفّزات المكمّمات:
verus --profile examples/level-12-verification/formal/verus_ring_buffer.rs
```

### 4. **Creusot** (`Deductive Verification` — `formal/creusot_bounded_counter.rs`)

ثبّت `cargo-creusot` و `Why3` ومحلّلات النظريات المنطقية (`SMT`) من مستودع [creusot-rs/creusot](https://github.com/creusot-rs/creusot) عند الوسم `v0.16.0` (عبر `opam` والسكربت `./INSTALL`)، ثم ثبّت `creusot-std = "=0.16.0"` (أو مرّر `CREUSOT_STD_VERSION` للسكربت) وشغّل الترجمة وإثبات التزامات Why3 معًا:

```bash
# تثبيت Creusot v0.16.0 من المصدر:
git clone --depth 1 --branch v0.16.0 https://github.com/creusot-rs/creusot.git /tmp/creusot
(cd /tmp/creusot && ./INSTALL)

# الطريقة الموحّدة بإصدار مثبّت (تنشئ مشروعًا مؤقتًا عبر cargo creusot new وتثبّت creusot-std = "=0.16.0" ثم تشغّل cargo creusot):
./examples/level-12-verification/verify_formal.sh --only creusot --strict

# أو يدويًا داخل مشروع مؤقت:
(cd /tmp && cargo creusot new creusot-l12)
cp examples/level-12-verification/formal/creusot_bounded_counter.rs /tmp/creusot-l12/src/lib.rs
(cd /tmp/creusot-l12 && cargo creusot)
```
