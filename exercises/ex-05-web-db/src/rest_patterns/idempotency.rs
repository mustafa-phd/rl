use super::RestPatternError;
use std::borrow::Borrow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

/// سمة بحث مستعارة تتيح الاستعلام في `HashMap<ScopedIdempotencyKey, _>` عبر `(&str, &str)`
/// دون أي تخصيص على الكومة قبل قرار الإدراج.
trait ScopedKeyLookup {
    fn as_pair(&self) -> (&str, &str);
}

/// مفتاح تكافؤ مركّب غير قابل للتعديل `(tenant_id, key)` مخزَّن في تخصيص `Arc<str>` واحد
/// تتشاركه خريطة `entries` وتذكرة `IdempotencyLease`.
#[derive(Clone)]
pub(super) struct ScopedIdempotencyKey {
    joined: Arc<str>,
    tenant_len: usize,
}

impl ScopedIdempotencyKey {
    pub(super) fn new(tenant: &str, key: &str) -> Self {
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
pub(crate) struct StreamingSha256 {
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

    pub(crate) fn new() -> Self {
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

    pub(crate) fn update(&mut self, mut data: &[u8]) {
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

    pub(crate) fn finalize(mut self) -> [u8; 32] {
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

/// تذكرة ملكية `RAII` معتمة وأحادية النقل (`!Copy` و`!Clone`) تُعاد من [`IdempotencyStore::begin`]
/// وتُستهلك في [`Self::complete`] أو [`Self::abort`] لمنع العامل المتعثر بعد انتهاء `TTL`
/// من الكتابة فوق سجل أحدث أو حذفه.
///
/// إذا أُسقطت التذكرة دون تسويتها (`!settled`) بسبب عودة مبكرة بـ `?` أو ذعر (`panic`)،
/// فإن [`Drop`] يحرّر سجل `EntryState::InFlight` المطابق لنفس المفتاح والجيل تلقائيًا دون أي `panic!`.
///
/// ```compile_fail,E0382
/// use ex_05_web_db::rest_patterns::{CachedResponse, IdempotencyDecision, IdempotencyStore};
///
/// let store = IdempotencyStore::new(60, 16);
/// let IdempotencyDecision::Proceed(lease) =
///     store.begin("t1", "k1", "POST", "/pay", b"{}", 100).unwrap()
/// else {
///     unreachable!();
/// };
/// let _ = lease.complete(CachedResponse { status: 200, body: Vec::new() });
/// // ❌ خطأ ترجمة E0382: تذكرة الملكية أحادية الاستهلاك (`!Copy`/`!Clone`) ولا يجوز إعادة استخدامها
/// let _ = lease.abort();
/// ```
pub struct IdempotencyLease<'a> {
    pub(super) store: &'a IdempotencyStore,
    pub(super) scoped_key: ScopedIdempotencyKey,
    pub(super) generation: u64,
    pub(super) settled: bool,
}

impl fmt::Debug for IdempotencyLease<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdempotencyLease")
            .field("scoped_key", &self.scoped_key)
            .field("generation", &self.generation)
            .field("settled", &self.settled)
            .finish()
    }
}

impl PartialEq for IdempotencyLease<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.store, other.store)
            && self.scoped_key == other.scoped_key
            && self.generation == other.generation
    }
}

impl Eq for IdempotencyLease<'_> {}

impl IdempotencyLease<'_> {
    /// يعيد رقم الجيل الفريد المرتبط بهذا الحجز داخل المخزن.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// يحفظ الاستجابة النهائية لسجل محجوز فقط إذا وُجد السجل لـ `self.scoped_key` وطابق `self.generation`
    /// وكانت حالته `EntryState::InFlight`، ويعلّم التذكرة كمستقرّة (`self.settled = true`) حتى لا يتراجع `Drop`؛
    /// وإلا يعيد `Err(RestPatternError::StaleLease)` دون تعديل أي سجل أحدث.
    pub fn complete(mut self, _response: CachedResponse) -> Result<(), RestPatternError> {
        self.settled = true;
        let _ = (self.store, &self.scoped_key, self.generation, _response);
        todo!("أكمل الحجز في IdempotencyLease::complete إذا طابق الجيل وكان جاريًا")
    }

    /// يحرّر الحجز صراحةً عند فشل عابر قبل تنفيذ الأثر الجانبي فقط إذا وُجد السجل لـ `self.scoped_key`
    /// وطابق `self.generation` وكانت حالته `EntryState::InFlight`؛ وإلا يعيد `Err(RestPatternError::StaleLease)`.
    pub fn abort(mut self) -> Result<(), RestPatternError> {
        self.settled = true;
        let _ = (self.store, &self.scoped_key, self.generation);
        todo!("حرّر الحجز في IdempotencyLease::abort إذا طابق الجيل وكان جاريًا")
    }
}

impl Drop for IdempotencyLease<'_> {
    /// عند إسقاط تذكرة غير مستقرّة (`!self.settled`)، يُحرّر حجز `EntryState::InFlight`
    /// المطابق لنفس المفتاح والجيل تلقائيًا عبر `try_borrow_mut()` دون أي `panic!`.
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        if let Ok(mut state) = self.store.state.try_borrow_mut() {
            let matches_in_flight = state.entries.get(&self.scoped_key).is_some_and(|rec| {
                rec.generation == self.generation && matches!(rec.state, EntryState::InFlight)
            });
            if matches_in_flight {
                let _ = state.entries.remove(&self.scoped_key);
            }
        }
    }
}

/// استجابة HTTP مخزّنة لإعادتها عند تكرار نفس `Idempotency-Key` لنفس المستأجر والحمولة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// قرار فحص `Idempotency-Key` قبل تنفيذ عملية غير متكافئة.
#[derive(Debug, PartialEq, Eq)]
pub enum IdempotencyDecision<'a> {
    /// حُجز المفتاح ذرّيًا: نفّذ العملية ثم استهلك التذكرة في `complete` (أو دع `Drop` يتراجع تلقائيًا عند الفشل).
    Proceed(IdempotencyLease<'a>),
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

#[derive(Debug)]
struct IdempotencyState {
    entries: HashMap<ScopedIdempotencyKey, IdempotencyRecord>,
    next_generation: u64,
}

/// مخزن `Idempotency-Key` معزول بالمستأجر (`(tenant_id, key)`) ومسيّج بتذكرة ملكية `RAII`
/// ([`IdempotencyLease`]) بمهلة انتهاء `TTL` وسقف سعة وتعديل داخلي آمن عبر `RefCell`.
#[derive(Debug)]
pub struct IdempotencyStore {
    ttl_secs: u64,
    max_entries: usize,
    state: RefCell<IdempotencyState>,
}

impl IdempotencyStore {
    /// ينشئ مخزن تكافؤ بمدة صلاحية `ttl_secs` وسقف أقصى `max_entries`.
    pub fn new(ttl_secs: u64, max_entries: usize) -> Self {
        Self {
            ttl_secs,
            max_entries,
            state: RefCell::new(IdempotencyState {
                entries: HashMap::new(),
                next_generation: 0,
            }),
        }
    }

    /// عدد السجلات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.state.borrow().entries.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.state.borrow().entries.is_empty()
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

    /// يحجز `Idempotency-Key` معزولًا بـ `tenant_id` أو يعيد الاستجابة المخزّنة.
    ///
    /// **العقد والثوابت:**
    /// - يرفض `tenant_id` أو `key` الفارغ/المسافات فقط (`EmptyTenantId` ثم `EmptyIdempotencyKey`).
    /// - تُقلَّم السجلات المنتهية (`expires_at_unix <= now_unix`) قبل التحقق من التكرار أو السعة.
    /// - لكل زوج `(tenant_id, key)` نشط: اختلاف بصمة الطلب (`method`/`path`/`body`) يُرفَض بـ `PayloadMismatch`،
    ///   والطلب الجاري يُرفَض بـ `InFlightConflict`، والطلب المكتمل يُعاد عبر `IdempotencyDecision::Replay`.
    /// - عند غياب السجل: بلوغ السعة `max_entries` يُرفَض بـ `CapacityExceeded`، وإلا يُحجَز سجل جديد
    ///   بجيل فريد وتنتهي صلاحيته عند `now_unix + ttl_secs` (بحساب مشبَع) وتُعاد تذكرة `RAII` أحادية النقل عبر `Proceed`.
    pub fn begin(
        &self,
        _tenant_id: &str,
        _key: &str,
        _method: &str,
        _path: &str,
        _body: &[u8],
        _now_unix: u64,
    ) -> Result<IdempotencyDecision<'_>, RestPatternError> {
        let lookup_pair = (_tenant_id, _key);
        let lookup: &dyn ScopedKeyLookup = &lookup_pair;
        let state = self.state.borrow();
        let _ = (
            self.ttl_secs,
            self.max_entries,
            state.next_generation,
            state.entries.get(lookup),
            ScopedIdempotencyKey::new,
        );
        let _ = state.entries.values().next().map(|rec| {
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
        drop(state);
        todo!("نفّذ IdempotencyStore::begin بعزل المستأجر وكشف التعارض والتقليم الدوري")
    }
}
