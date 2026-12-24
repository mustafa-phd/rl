//! التمرين 7 (درس 5.1): أنماط REST الإنتاجية بصفر تبعيات خارجية:
//! - مخزن `Idempotency-Key` معزول بالمستأجر (`tenant_id`) مع كشف اختلاف الحمولة، تعارض الطلب الجاري،
//!   وتقليم `TTL` وسقف السعة (`max_entries`).
//! - الطلبات الشرطية بـ `ETag` وفق RFC 9110 (`If-None-Match` -> `304` و`If-Match` -> `412`).
//! - ترقيم الصفحات بالمؤشر (`Keyset Cursor`) الثابت تحت الإدراجات المتزامنة مع حدود حجم الصفحة.

#![forbid(unsafe_code)]

use std::borrow::Borrow;
use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

/// أخطاء عمليات REST الإنتاجية (`Idempotency-Key` و`ETag` وترقيم المؤشر).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestPatternError {
    /// معرّف المستأجر فارغ أو مسافات فقط.
    EmptyTenantId,
    /// مفتاح التكافؤ فارغ أو مسافات فقط.
    EmptyIdempotencyKey,
    /// نفس المفتاح ونفس الحمولة قيد التنفيذ حاليًا (`409 Conflict`).
    InFlightConflict,
    /// أُعيد استخدام المفتاح نفسه مع طريقة أو مسار أو حمولة مختلفة (`409`/`422`).
    PayloadMismatch,
    /// بلغ المخزن الحد الأقصى للسعة حتى بعد تقليم السجلات المنتهية (`503`/`429`).
    CapacityExceeded,
    /// محاولة إكمال مفتاح غير محجوز في المخزن.
    UnknownIdempotencyKey,
    /// تذكرة الملكية منتهية الجيل أو مكتملة مسبقًا أو لم تعد في حالة `InFlight`.
    StaleLease,
    /// فشل الشرط المسبق في `If-Match` (`412 Precondition Failed`).
    PreconditionFailed,
    /// قيمة `ETag` تحوي بايتات مخالفة لقواعد `etagc` في RFC 9110 §8.8.3.
    InvalidEntityTag,
    /// صيغة مؤشر الترقيم غير صالحة.
    InvalidCursor,
}

/// سمة بحث مستعارة تتيح الاستعلام في `HashMap<ScopedIdempotencyKey, _>` عبر `(&str, &str)`
/// دون أي تخصيص على الكومة قبل قرار الإدراج.
trait ScopedKeyLookup {
    fn as_pair(&self) -> (&str, &str);
}

/// مفتاح تكافؤ مركّب غير قابل للتعديل `(tenant_id, key)` مخزَّن في تخصيص `Arc<str>` واحد
/// تتشاركه خريطة `entries` وتذكرة `IdempotencyLease`.
#[derive(Clone)]
struct ScopedIdempotencyKey {
    joined: Arc<str>,
    tenant_len: usize,
}

impl ScopedIdempotencyKey {
    fn new(tenant: &str, key: &str) -> Self {
        let mut buf = String::with_capacity(tenant.len() + key.len());
        buf.push_str(tenant);
        buf.push_str(key);
        Self {
            joined: Arc::from(buf),
            tenant_len: tenant.len(),
        }
    }

    fn as_pair(&self) -> (&str, &str) {
        (
            &self.joined[..self.tenant_len],
            &self.joined[self.tenant_len..],
        )
    }
}

impl fmt::Debug for ScopedIdempotencyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (tenant, key) = self.as_pair();
        f.debug_tuple("ScopedIdempotencyKey")
            .field(&tenant)
            .field(&key)
            .finish()
    }
}

impl PartialEq for ScopedIdempotencyKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_pair() == other.as_pair()
    }
}

impl Eq for ScopedIdempotencyKey {}

impl Hash for ScopedIdempotencyKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_pair().hash(state);
    }
}

impl ScopedKeyLookup for ScopedIdempotencyKey {
    fn as_pair(&self) -> (&str, &str) {
        self.as_pair()
    }
}

impl ScopedKeyLookup for (&str, &str) {
    fn as_pair(&self) -> (&str, &str) {
        *self
    }
}

impl PartialEq for dyn ScopedKeyLookup + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.as_pair() == other.as_pair()
    }
}

impl Eq for dyn ScopedKeyLookup + '_ {}

impl Hash for dyn ScopedKeyLookup + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_pair().hash(state);
    }
}

impl<'a> Borrow<dyn ScopedKeyLookup + 'a> for ScopedIdempotencyKey {
    fn borrow(&self) -> &(dyn ScopedKeyLookup + 'a) {
        self
    }
}

/// دالة تجزئة `SHA-256` متدفقة نقية بـ `std` فقط (بصفر تخصيصات كومة وبصفر تبعيات خارجية)
/// لحساب بصمة طلب ثابتة الطول (`[u8; 32]`) دون نسخ جسم الطلب إلى `Vec<u8>`.
struct StreamingSha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl StreamingSha256 {
    const H0: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    fn new() -> Self {
        Self {
            state: Self::H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (&k, &word) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                Self::compress(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn update_length_prefixed(&mut self, part: &[u8]) {
        self.update(&(part.len() as u64).to_be_bytes());
        self.update(part);
    }

    fn finalize(mut self) -> [u8; 32] {
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            Self::compress(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress(&mut self.state, &self.buf);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// تذكرة ملكية معتمة وأحادية النقل (`Move-Only`) تُعاد من `begin` وتُستهلك في `complete` أو `abort`
/// لمنع العامل المتعثر بعد انتهاء `TTL` من الكتابة فوق سجل أحدث أو حذفه.
///
/// ```compile_fail,E0382
/// use ex_05_web_db::rest_patterns::{CachedResponse, IdempotencyDecision, IdempotencyStore};
///
/// let mut store = IdempotencyStore::new(60, 16);
/// let IdempotencyDecision::Proceed(lease) =
///     store.begin("t1", "k1", "POST", "/pay", b"{}", 100).unwrap()
/// else {
///     unreachable!();
/// };
/// let _ = store.complete(lease, CachedResponse { status: 200, body: Vec::new() });
/// // ❌ خطأ ترجمة E0382: تذكرة الملكية أحادية الاستهلاك (`!Copy`/`!Clone`) ولا يجوز إعادة استخدامها
/// let _ = store.abort(lease);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct IdempotencyLease {
    scoped_key: ScopedIdempotencyKey,
    generation: u64,
}

/// استجابة HTTP مخزّنة لإعادتها عند تكرار نفس `Idempotency-Key` لنفس المستأجر والحمولة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// قرار فحص `Idempotency-Key` قبل تنفيذ عملية غير متكافئة.
#[derive(Debug, PartialEq, Eq)]
pub enum IdempotencyDecision {
    /// حُجز المفتاح ذرّيًا: نفّذ العملية ثم استهلك التذكرة في `complete` (أو `abort` عند فشل عابر).
    Proceed(IdempotencyLease),
    /// وُجدت استجابة مكتملة لنفس المستأجر والمفتاح والحمولة: أعدها فورًا دون إعادة التنفيذ.
    Replay(CachedResponse),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryState {
    InFlight,
    Completed(CachedResponse),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IdempotencyRecord {
    request_fingerprint: [u8; 32],
    expires_at_unix: u64,
    generation: u64,
    state: EntryState,
}

/// مخزن `Idempotency-Key` معزول بالمستأجر (`(tenant_id, key)`) ومسيّج بتذكرة ملكية (`IdempotencyLease`)
/// بمهلة انتهاء `TTL` وسقف سعة.
#[derive(Debug)]
pub struct IdempotencyStore {
    ttl_secs: u64,
    max_entries: usize,
    entries: HashMap<ScopedIdempotencyKey, IdempotencyRecord>,
    next_generation: u64,
}

impl IdempotencyStore {
    /// ينشئ مخزن تكافؤ بمدة صلاحية `ttl_secs` وسقف أقصى `max_entries`.
    pub fn new(ttl_secs: u64, max_entries: usize) -> Self {
        Self {
            ttl_secs,
            max_entries,
            entries: HashMap::new(),
            next_generation: 0,
        }
    }

    /// عدد السجلات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// يحسب بصمة طلب متدفقة ثابتة الطول (`[u8; 32]`) عبر `SHA-256` مسبوق بالطول (`u64` بترتيب `Big-Endian`)
    /// فوق `[method, path, body]` دون أي تخصيص لـ `Vec<u8>` بحجم الجسم.
    pub fn request_fingerprint(method: &str, path: &str, body: &[u8]) -> [u8; 32] {
        let mut hasher = StreamingSha256::new();
        hasher.update_length_prefixed(method.as_bytes());
        hasher.update_length_prefixed(path.as_bytes());
        hasher.update_length_prefixed(body);
        hasher.finalize()
    }

    /// يحجز `Idempotency-Key` معزولًا بـ `tenant_id` أو يعيد الاستجابة المخزّنة:
    ///
    /// 1. ارفض `tenant_id` الفارغ أو المسافات فقط بـ `EmptyTenantId`، ومفتاح التكافؤ الفارغ بـ `EmptyIdempotencyKey`.
    /// 2. قلّم جميع السجلات المنتهية (`expires_at_unix <= now_unix`) قبل البحث أو فحص السعة.
    /// 3. ابحث بالمفتاح المركّب المستعار `(&tenant, &key)` عبر `ScopedKeyLookup` دون تخصيص:
    ///    - إن وُجد سجل واختلفت بصمة الطلب (`request_fingerprint`) -> `PayloadMismatch`.
    ///    - إن كانت حالته `InFlight` -> `InFlightConflict`.
    ///    - إن كانت حالته `Completed` -> أعد الاستجابة المخزّنة داخل `IdempotencyDecision::Replay`.
    /// 4. إن لم يوجد سجل وبلغ المخزن السقف الأقصى -> `CapacityExceeded`.
    /// 5. أنشئ مفتاحًا واحدًا مشتركًا `ScopedIdempotencyKey::new(tenant, key)` واحجز سجلًا جديدًا بحالة `InFlight`
    ///    وجيل فريد متزايد ووقت انتهاء `now_unix + ttl_secs` بحساب مشبَع، وأعد تذكرة الملكية داخل `IdempotencyDecision::Proceed`.
    pub fn begin(
        &mut self,
        _tenant_id: &str,
        _key: &str,
        _method: &str,
        _path: &str,
        _body: &[u8],
        _now_unix: u64,
    ) -> Result<IdempotencyDecision, RestPatternError> {
        let lookup_pair = (_tenant_id, _key);
        let lookup: &dyn ScopedKeyLookup = &lookup_pair;
        let _ = (
            self.ttl_secs,
            self.max_entries,
            self.next_generation,
            self.entries.get(lookup),
            ScopedIdempotencyKey::new,
        );
        let _ = self.entries.values().next().map(|rec| {
            (
                rec.request_fingerprint,
                rec.expires_at_unix,
                rec.generation,
                &rec.state,
            )
        });
        let _ = (
            EntryState::InFlight,
            EntryState::Completed(CachedResponse {
                status: 200,
                body: Vec::new(),
            }),
        );
        todo!("implement IdempotencyStore::begin")
    }

    /// يحفظ الاستجابة النهائية لسجل محجوز فقط إذا وُجد السجل لـ `lease.scoped_key` وطابق `lease.generation`
    /// وكانت حالته `EntryState::InFlight`؛ وإلا يعيد `Err(RestPatternError::StaleLease)` دون تعديل أي سجل أحدث.
    pub fn complete(
        &mut self,
        _lease: IdempotencyLease,
        _response: CachedResponse,
    ) -> Result<(), RestPatternError> {
        let _ = (&_lease.scoped_key, _lease.generation);
        todo!("implement IdempotencyStore::complete")
    }

    /// يحرّر الحجز عند فشل عابر قبل تنفيذ الأثر الجانبي فقط إذا وُجد السجل لـ `lease.scoped_key`
    /// وطابق `lease.generation` وكانت حالته `EntryState::InFlight`؛ وإلا يعيد `Err(RestPatternError::StaleLease)`.
    pub fn abort(&mut self, _lease: IdempotencyLease) -> Result<(), RestPatternError> {
        let _ = (&_lease.scoped_key, _lease.generation);
        todo!("implement IdempotencyStore::abort")
    }
}

/// يتحقق من مطابقة البايت لقواعد `etagc` في RFC 9110 §8.8.3 (`0x21`, `0x23..=0x7E`, `0x80..=0xFF`).
fn is_valid_etagc(byte: u8) -> bool {
    byte == 0x21 || (0x23..=0x7E).contains(&byte) || byte >= 0x80
}

/// وسم كيان HTTP (`ETag`) وفق RFC 9110 §8.8.3: قوي (`"v1"`) أو ضعيف (`W/"v1"`).
///
/// الحقول خاصة لمنع تجاوز التحقق من بايتات `etagc`:
///
/// ```compile_fail,E0451
/// use ex_05_web_db::rest_patterns::EntityTag;
///
/// // ❌ خطأ ترجمة E0451: حقول EntityTag خاصة ولا يمكن بناؤها مباشرة
/// let _forged = EntityTag {
///     weak: false,
///     tag: "v1\"\r\nX-Injected: 1".to_string(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityTag {
    weak: bool,
    tag: String,
}

impl EntityTag {
    /// ينشئ `ETag` بعد التحقق من مطابقة كل بايت لقواعد `etagc` في RFC 9110 §8.8.3.
    pub fn try_new(weak: bool, tag: impl Into<String>) -> Result<Self, RestPatternError> {
        let tag = tag.into();
        if !tag.bytes().all(is_valid_etagc) {
            return Err(RestPatternError::InvalidEntityTag);
        }
        Ok(Self { weak, tag })
    }

    /// ينشئ `ETag` قويًا مناسبًا لـ `If-Match` والتحكم بالتزامن التفاؤلي بعد التحقق من `etagc`.
    pub fn try_strong(tag: impl Into<String>) -> Result<Self, RestPatternError> {
        Self::try_new(false, tag)
    }

    /// ينشئ `ETag` ضعيفًا مناسبًا لـ `If-None-Match` والتكافؤ الدلالي بعد التحقق من `etagc`.
    pub fn try_weak(tag: impl Into<String>) -> Result<Self, RestPatternError> {
        Self::try_new(true, tag)
    }

    /// يعيد `true` إذا كان الوسم ضعيفًا (`W/"..."`).
    pub const fn is_weak(&self) -> bool {
        self.weak
    }

    /// يعيد قيمة الوسم المحقَّقة دون علامتَي الاقتباس.
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// يطبع قيمة ترويسة `ETag` القياسية (`"..."` أو `W/"..."`).
    pub fn to_header_value(&self) -> String {
        if self.weak {
            format!("W/\"{}\"", self.tag)
        } else {
            format!("\"{}\"", self.tag)
        }
    }

    /// يحلّل قيمة `ETag` قياسية (`"abc"` أو `W/"abc"`) بعد قصّ المسافات، وفق RFC 9110 §8.8.3:
    ///
    /// 1. البادئة الضعيفة حساسة لحالة الأحرف (`"W/"` فقط؛ تُرفض `"w/"`).
    /// 2. يجب أن يكون الوسم محاطًا بعلامتَي اقتباس مزدوجتَين (`"..."`).
    /// 3. تحقّق من كل بايت داخل الاقتباس وفق قواعد `etagc` (`0x21`، أو `0x23..=0x7E`، أو `0x80..=0xFF`)
    ///    لرفض علامات الاقتباس الداخلية (`0x22`) والمسافات (`0x20`) ومحارف التحكم (`0x00..=0x1F` و`0x7F`).
    pub fn parse(_raw: &str) -> Option<Self> {
        todo!("implement EntityTag::parse")
    }

    /// المقارنة القوية وفق RFC 9110 §8.8.3.2: كلا الوسمين قويان ومتطابقان حرفيًا.
    pub fn strong_eq(&self, _other: &Self) -> bool {
        todo!("implement EntityTag::strong_eq")
    }

    /// المقارنة الضعيفة وفق RFC 9110 §8.8.3.2: تتطابق قيمة `tag` بغض النظر عن علم `weak`.
    pub fn weak_eq(&self, _other: &Self) -> bool {
        todo!("implement EntityTag::weak_eq")
    }
}

/// يقيّم ترويسة `If-None-Match` (المقارنة الضعيفة): يعيد `true` لإرجاع `304 Not Modified`.
///
/// - القيمة `"*"` تطابق دائمًا.
/// - وإلا قسّم قائمة الوسوم بوعي علامات الاقتباس (قسّم على `','` **خارج** `"..."` فقط حتى لا تُفسَد
///   الوسوم المحتوية على فواصل مثل `"v1,a", W/"v2,b"`) وتحقّق من وجود أي تطابق بالمقارنة الضعيفة.
pub fn is_not_modified(_if_none_match: &str, _current: &EntityTag) -> bool {
    todo!("implement is_not_modified")
}

/// يقيّم ترويسة `If-Match` (المقارنة القوية) للتزامن التفاؤلي:
///
/// - القيمة `"*"` تنجح بـ `Ok(())`.
/// - وإلا قسّم القائمة بوعي علامات الاقتباس وتحقّق من تطابق أحد الوسوم بالمقارنة القوية
///   (يرفض الوسوم الضعيفة `W/"..."`)؛ وإلا أعد `Err(RestPatternError::PreconditionFailed)` (`412`).
pub fn enforce_if_match(_if_match: &str, _current: &EntityTag) -> Result<(), RestPatternError> {
    todo!("implement enforce_if_match")
}

/// مؤشر ترقيم صفحات بالمفتاح (`Keyset Cursor`) بصيغة نصية حتمية `"<created_at_unix>:<id>"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeysetCursor {
    pub created_at_unix: u64,
    pub id: u64,
}

impl KeysetCursor {
    /// يرمّز المؤشر إلى الصيغة `"<created_at_unix>:<id>"`.
    pub fn encode(&self) -> String {
        format!("{}:{}", self.created_at_unix, self.id)
    }

    /// يفك ترميز المؤشر من الصيغة `"<created_at_unix>:<id>"` ويرفض أي صيغة فاسدة بـ `InvalidCursor`.
    pub fn decode(_token: &str) -> Result<Self, RestPatternError> {
        todo!("implement KeysetCursor::decode")
    }
}

/// سجل زمني مرتّب تنازليًا بـ `(created_at_unix, id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineEvent {
    pub id: u64,
    pub created_at_unix: u64,
    pub title: String,
}

/// صفحة نتائج مع مؤشر الصفحة التالية الاختياري.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// ينفّذ ترقيم الصفحات بالمؤشر (`Keyset Pagination`) مع فرض حدود حجم الصفحة (من `1` حتى الحد الأقصى `max_limit` بحد أدنى `1`):
///
/// - قصّ `limit` داخل النطاق الصالح لحجم الصفحة.
/// - إذا وُجد `after_cursor` ففكّ ترميزه عبر `KeysetCursor::decode` وصفِّ العناصر الأصغر صرامةً
///   وفق الترتيب الزوجي `(created_at_unix, id)`.
/// - التقط عنصرًا إضافيًا فوق حجم الصفحة لمعرفة هل توجد صفحة تالية، ثم اقتطع النتائج إلى حجم الصفحة فقط.
/// - اضبط `next_cursor` من آخر عنصر في الصفحة فقط عند وجود عناصر إضافية تالية.
pub fn paginate_keyset(
    _sorted_desc: &[TimelineEvent],
    _after_cursor: Option<&str>,
    _limit: usize,
    _max_limit: usize,
) -> Result<CursorPage<TimelineEvent>, RestPatternError> {
    todo!("implement paginate_keyset")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expect_proceed(decision: Result<IdempotencyDecision, RestPatternError>) -> IdempotencyLease {
        match decision {
            Ok(IdempotencyDecision::Proceed(lease)) => lease,
            other => panic!("expected Ok(IdempotencyDecision::Proceed(_)), got {other:?}"),
        }
    }

    fn cached_resp(status: u16, body: &[u8]) -> CachedResponse {
        CachedResponse {
            status,
            body: body.to_vec(),
        }
    }

    fn complete_201(store: &mut IdempotencyStore, lease: IdempotencyLease, body: &[u8]) {
        assert_eq!(store.complete(lease, cached_resp(201, body)), Ok(()));
    }

    fn assert_replay_201(decision: Result<IdempotencyDecision, RestPatternError>, body: &[u8]) {
        assert_eq!(
            decision,
            Ok(IdempotencyDecision::Replay(cached_resp(201, body)))
        );
    }

    #[test]
    fn idempotency_store_scopes_by_tenant_replays_detects_conflicts_and_prunes_ttl_and_capacity() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("rest_patterns.rs"))
            .expect("rest_patterns.rs must parse cleanly");
        ast.assert_non_exhaustive("src/rest_patterns.rs", &["RestPatternError"])
            .expect("حارس #[non_exhaustive] على RestPatternError");

        // 0) بصمة الطلب المتدفقة (SHA-256) حتمية، حساسة لتغيير الحمولة، ومحمية من التباس الحدود
        let mut sha = StreamingSha256::new();
        sha.update(b"abc");
        assert_eq!(
            sha.finalize(),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );

        let fp1 = IdempotencyStore::request_fingerprint("POST", "/payments", br#"{"amount":500}"#);
        let fp2 = IdempotencyStore::request_fingerprint("POST", "/payments", br#"{"amount":500}"#);
        let fp_diff =
            IdempotencyStore::request_fingerprint("POST", "/payments", br#"{"amount":501}"#);
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp_diff);
        assert_ne!(
            IdempotencyStore::request_fingerprint("PO", "ST/a", b"b"),
            IdempotencyStore::request_fingerprint("POST", "/a", b"b")
        );

        let mut store = IdempotencyStore::new(600, 2);
        let body = br#"{"amount":500,"currency":"USD"}"#;

        // 1) رفض المستأجر أو المفتاح الفارغ
        assert_eq!(
            store.begin("   ", "idem-1", "POST", "/payments", body, 1_000),
            Err(RestPatternError::EmptyTenantId)
        );
        assert_eq!(
            store.begin("tenant-a", " ", "POST", "/payments", body, 1_000),
            Err(RestPatternError::EmptyIdempotencyKey)
        );

        // 2) الحجز الأول ينجح ويعيد تذكرة ملكية، والمتزامن يعيد InFlightConflict، واختلاف الحمولة يعيد PayloadMismatch
        let lease_a =
            expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1_000));
        assert_eq!(
            store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1_001),
            Err(RestPatternError::InFlightConflict)
        );
        assert_eq!(
            store.begin(
                "tenant-a",
                "idem-1",
                "POST",
                "/payments",
                br#"{"amount":999,"currency":"USD"}"#,
                1_001,
            ),
            Err(RestPatternError::PayloadMismatch)
        );

        // 3) عزل المستأجرين: نفس المفتاح لمستأجر آخر يُعامل كحجز مستقل تمامًا
        let lease_b =
            expect_proceed(store.begin("tenant-b", "idem-1", "POST", "/payments", body, 1_002));
        assert_eq!(store.len(), 2);

        // 4) بلوغ السعة القصوى (max_entries = 2) يرفض مفتاحًا جديدًا قبل انتهاء TTL
        assert_eq!(
            store.begin("tenant-c", "idem-2", "POST", "/payments", body, 1_003),
            Err(RestPatternError::CapacityExceeded)
        );

        // 5) بعد الاكتمال: الإعادة تعيد الاستجابة المخزّنة لنفس المستأجر فقط
        let resp_body = br#"{"payment_id":"pay_42"}"#;
        complete_201(&mut store, lease_a, resp_body);
        assert_replay_201(
            store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1_005),
            resp_body,
        );

        // 6) تحرير حجز عبر abort يفتح مكانًا في السعة
        assert_eq!(store.abort(lease_b), Ok(()));
        assert_eq!(store.len(), 1);

        // 7) بعد انتهاء TTL (1000 + 600 = 1600): يُقلَّم السجل القديم ويسمح بحجز جديد
        let _lease_a2 =
            expect_proceed(store.begin("tenant-a", "idem-1", "POST", "/payments", body, 1_600));
    }

    #[test]
    fn idempotency_store_rejects_stale_complete_and_stale_abort_after_takeover() {
        let mut store = IdempotencyStore::new(600, 4);
        let body = br#"{"amount":250}"#;

        // العامل A يحجز pay-1 ويتعثر إلى ما بعد انتهاء TTL
        let lease_a1 =
            expect_proceed(store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1_000));
        // العامل B يستولي على pay-1 ويكمله
        let lease_b1 =
            expect_proceed(store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1_601));
        let resp_body_b1 = br#"{"payment_id":"pay_b1"}"#;
        complete_201(&mut store, lease_b1, resp_body_b1);

        // complete المتأخر من العامل A يُرفض بـ StaleLease ولا يبدّل استجابة B
        assert_eq!(
            store.complete(lease_a1, cached_resp(500, b"stale")),
            Err(RestPatternError::StaleLease)
        );
        assert_replay_201(
            store.begin("tenant-a", "pay-1", "POST", "/payments", body, 1_602),
            resp_body_b1,
        );

        // العامل A يحجز pay-2 ويتعثر، ثم يستولي العامل B عليه؛ abort من A يُرفض دون حذف حجز B
        let lease_a2 =
            expect_proceed(store.begin("tenant-a", "pay-2", "POST", "/payments", body, 2_000));
        let lease_b2 =
            expect_proceed(store.begin("tenant-a", "pay-2", "POST", "/payments", body, 2_601));
        assert_eq!(store.abort(lease_a2), Err(RestPatternError::StaleLease));
        assert_eq!(
            store.begin("tenant-a", "pay-2", "POST", "/payments", body, 2_602),
            Err(RestPatternError::InFlightConflict)
        );
        let resp_body_b2 = br#"{"payment_id":"pay_b2"}"#;
        complete_201(&mut store, lease_b2, resp_body_b2);
        assert_replay_201(
            store.begin("tenant-a", "pay-2", "POST", "/payments", body, 2_603),
            resp_body_b2,
        );
    }

    #[test]
    fn idempotency_store_rejects_double_complete_and_evicts_after_backward_clock_step() {
        let mut store = IdempotencyStore::new(600, 2);
        let body = br#"{"amount":100}"#;

        // 1) الإكمال المكرر بنفس الجيل يُرفض بـ StaleLease ويُبقي الاستجابة الأولى
        let lease_k1 =
            expect_proceed(store.begin("tenant-a", "k1", "POST", "/payments", body, 2_000));
        let duplicate_lease_k1 = IdempotencyLease {
            scoped_key: ScopedIdempotencyKey::new("tenant-a", "k1"),
            generation: lease_k1.generation,
        };
        complete_201(&mut store, lease_k1, b"resp-k1");
        assert_eq!(
            store.complete(duplicate_lease_k1, cached_resp(201, b"overwrite")),
            Err(RestPatternError::StaleLease)
        );

        // 2) تراجع ساعة النظام إلى t=1500 (k2 ينتهي عند 2100 قبل k1 الذي ينتهي عند 2600)
        let _lease_k2 =
            expect_proceed(store.begin("tenant-a", "k2", "POST", "/payments", body, 1_500));

        // عند t=2200 يُقلم k2 المنتهي وتُفتح خانة لـ k3 مع بقاء k1 حيًّا
        let lease_k3 =
            expect_proceed(store.begin("tenant-a", "k3", "POST", "/payments", body, 2_200));
        assert_replay_201(
            store.begin("tenant-a", "k1", "POST", "/payments", body, 2_200),
            b"resp-k1",
        );
        assert_eq!(store.abort(lease_k3), Ok(()));
    }

    #[test]
    fn etag_if_none_match_304_and_if_match_412_follow_rfc_9110() {
        let strong = EntityTag::try_strong("v42").unwrap();
        let weak = EntityTag::try_weak("v42").unwrap();
        assert!(!strong.is_weak());
        assert_eq!(strong.tag(), "v42");
        assert!(weak.is_weak());
        assert_eq!(weak.tag(), "v42");
        assert_eq!(
            EntityTag::try_strong("bad\"\r\ntag"),
            Err(RestPatternError::InvalidEntityTag)
        );

        assert_eq!(
            EntityTag::parse(r#""v42""#),
            Some(EntityTag::try_strong("v42").unwrap())
        );
        assert_eq!(
            EntityTag::parse(r#"W/"v42""#),
            Some(EntityTag::try_weak("v42").unwrap())
        );
        assert_eq!(EntityTag::parse("v42"), None);

        // If-None-Match (304): مقارنة ضعيفة
        assert!(is_not_modified(&weak.to_header_value(), &strong));
        assert!(is_not_modified(r#""v1", "v42""#, &strong));
        assert!(is_not_modified("*", &strong));
        assert!(!is_not_modified(r#""v41""#, &strong));

        // If-Match (412): مقارنة قوية ترفض الوسوم الضعيفة W/
        assert_eq!(enforce_if_match(&strong.to_header_value(), &strong), Ok(()));
        assert_eq!(enforce_if_match("*", &strong), Ok(()));
        assert_eq!(
            enforce_if_match(&weak.to_header_value(), &strong),
            Err(RestPatternError::PreconditionFailed)
        );
        assert_eq!(
            enforce_if_match(r#""v41""#, &strong),
            Err(RestPatternError::PreconditionFailed)
        );

        // تقسيم واعٍ للاقتباس يحفظ الفواصل داخل الوسوم ("v1,a", W/"v2,b")
        let comma_tag = EntityTag::try_strong("v1,a").unwrap();
        let weak_comma_tag = EntityTag::try_weak("v2,b").unwrap();
        let header_list = r#""v1,a", W/"v2,b""#;
        assert!(is_not_modified(header_list, &comma_tag));
        assert!(is_not_modified(header_list, &weak_comma_tag));
        assert!(!is_not_modified(
            header_list,
            &EntityTag::try_strong("v1").unwrap()
        ));
        assert_eq!(enforce_if_match(header_list, &comma_tag), Ok(()));
        assert_eq!(
            enforce_if_match(header_list, &EntityTag::try_strong("v2,b").unwrap()),
            Err(RestPatternError::PreconditionFailed)
        );

        // قبول بايتات RFC 9110 etagc الصالحة (0x21، 0x23..=0x7E، 0x80..=0xFF)
        assert_eq!(
            EntityTag::parse(r#""!v1,a~""#),
            Some(EntityTag::try_strong("!v1,a~").unwrap())
        );
        assert_eq!(
            EntityTag::parse("\"v1,\u{00E9}\""),
            Some(EntityTag::try_strong("v1,\u{00E9}").unwrap())
        );

        // رفض علامات الاقتباس الداخلية ومحارف التحكم والمسافات والبادئة غير القياسية w/
        for malformed in [
            r#""v1"a""#,
            "\"v1\x00a\"",
            "\"v1\ra\"",
            "\"v1\na\"",
            "\"v1\x7fa\"",
            "\"v1 a\"",
            r#"w/"v1""#,
            r#""unterminated"#,
        ] {
            assert_eq!(
                EntityTag::parse(malformed),
                None,
                "malformed ETag {malformed:?} must be rejected"
            );
        }
    }

    #[test]
    fn keyset_cursor_pagination_enforces_bounds_and_stays_stable_under_inserts() {
        let mut events = vec![
            TimelineEvent {
                id: 5,
                created_at_unix: 500,
                title: "e5".into(),
            },
            TimelineEvent {
                id: 4,
                created_at_unix: 400,
                title: "e4".into(),
            },
            TimelineEvent {
                id: 3,
                created_at_unix: 300,
                title: "e3".into(),
            },
            TimelineEvent {
                id: 2,
                created_at_unix: 200,
                title: "e2".into(),
            },
        ];

        // قصّ limit: الصفر يُرفع إلى 1، وما يتجاوز max_limit يُقَصّ إلى max_limit
        let clamped_min = paginate_keyset(&events, None, 0, 2).unwrap();
        assert_eq!(clamped_min.items.len(), 1);
        let page1 = paginate_keyset(&events, None, 50, 2).unwrap();
        assert_eq!(page1.items.iter().map(|e| e.id).collect::<Vec<_>>(), [5, 4]);
        let cursor = page1.next_cursor.as_deref().unwrap();

        // إدراج صف جديد في المقدمة لا يسبّب تكرارًا أو تخطّيًا
        events.insert(
            0,
            TimelineEvent {
                id: 6,
                created_at_unix: 600,
                title: "e6-new".into(),
            },
        );

        let page2 = paginate_keyset(&events, Some(cursor), 2, 10).unwrap();
        assert_eq!(page2.items.iter().map(|e| e.id).collect::<Vec<_>>(), [3, 2]);
        assert!(page2.next_cursor.is_none());

        // رفض المؤشرات الفاسدة
        assert_eq!(
            paginate_keyset(&events, Some("not-a-cursor"), 2, 10),
            Err(RestPatternError::InvalidCursor)
        );
        assert_eq!(
            paginate_keyset(&events, Some("100:2:extra"), 2, 10),
            Err(RestPatternError::InvalidCursor)
        );
    }
}
