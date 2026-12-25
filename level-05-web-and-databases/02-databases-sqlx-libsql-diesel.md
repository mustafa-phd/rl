# 5.2 قواعد البيانات و `ORM` والتخزين المدمج: `sqlx`, `libsql` (Turso), `Diesel`, `redb`

الوصول الآمن لقواعد البيانات في Rust يرتكز على **الاستعلامات المعلَّمة (Parameterized Queries)** لمنع **SQL Injection**، والضمانات الصارمة وقت الترجمة عبر **شواهد `PhantomData`** في `redb::TableDefinition` و **القيود عالية الرتبة `for<'r>` (HRTBs)** و **`cargo sqlx prepare`** في `sqlx`.

يغطي الدرس هندسة التزامن الإنتاجية بـ **`WAL` mode** و **`BEGIN IMMEDIATE`** ومزامنة **Turso Embedded Replicas** وترحيلات بلا توقف بنمط **`Expand-and-Contract`** عبر أربع فئات: **`sqlx`**، **`Diesel`**، **`libsql` / [Turso](https://github.com/tursodatabase/turso)**، و **`redb`** / **`sled`** (Rust نقي بلا تبعيات C).

**خريطة الدرس:** نبدأ بفكرة فصل قالب `SQL` الثابت عن قيم المستخدم عبر `&'static str`، ثم نبني مثال الاستعلام المعلَّم الآمن ضد `SQL Injection`، ثم نشرح التوقيعات وميكانيكا قواعد البيانات الإنتاجية (تجمّع الاتصالات والمعاملات)، ونقارن `sqlx` و`libsql` و`Diesel` و`redb` ونموذج المسؤولية المشتركة.

## لماذا تفصل الاستعلامات المعلَّمة قالب `SQL` عن القيم؟

تنشأ ثغرة **`SQL Injection`** عندما يُدمَج مدخل المستخدم نصيًا داخل أمر `SQL` قبل تحليله، فيقرأ محرّك قاعدة البيانات البياناتَ كأوامر تنفيذية. الحل الجذري هو **فصل القالب الثابت (`&'static str`) عن القيم المربوطة (`Bound Parameters`)** في قناتين مستقلتين؛ حينها لا يستطيع أي نص قادم من المستخدم تغيير بنية الاستعلام أبدًا:

```rust
fn bind_query(template: &'static str, user_handle: &str) -> (&'static str, String) {
    (template, user_handle.to_string())
}

let (sql, param) = bind_query("SELECT id FROM accounts WHERE handle = $1", "' OR '1'='1");
assert_eq!(param, "' OR '1'='1"); // يُمرَّر كقيمة بيانات خام لا كشرط SQL
println!("template={sql}");
// template=SELECT id FROM accounts WHERE handle = $1
```

الآن نوسّع هذا المبدأ إلى هيكل `BoundStmt` يتحقّق من تطابق عدد المعاملات مع العناصر النائبة (`$1`, `$2`):

## مثال عملي: نمذجة استعلام معلَّم آمن ضد SQL Injection

يفصل الاستعلام المعلَّم بين قالب SQL الثابت وقيم المعاملات المرتبطة به، فيستحيل تحويل أي مدخل نصي إلى شيفرة SQL تنفيذية:

```rust
#[derive(Debug, PartialEq, Eq)]
enum BindValue { Str(String), I64(i64) }

// فصل قالب SQL الثابت (&'static str) عن معاملات المستخدم مع التحقق من عدد العناصر النائبة
struct BoundStmt { template: &'static str, expected: usize, args: Vec<BindValue> }
impl BoundStmt {
    fn new(template: &'static str, expected: usize) -> Self {
        Self { template, expected, args: Vec::new() }
    }
    fn with_str(mut self, v: &str) -> Self {
        self.args.push(BindValue::Str(v.into()));
        self
    }
    fn with_i64(mut self, v: i64) -> Self {
        self.args.push(BindValue::I64(v));
        self
    }
    fn is_ready(&self) -> bool { self.args.len() == self.expected }
}

let stmt = BoundStmt::new("SELECT id FROM accounts WHERE handle = $1 AND tier >= $2", 2)
    .with_str("' OR '1'='1") // يُعامل كقيمة نصية بحتة وليس كأمر SQL!
    .with_i64(2);
assert!(stmt.is_ready());
assert_eq!(stmt.args[0], BindValue::Str("' OR '1'='1".into()));
println!("safe sql={} | args={}", stmt.template, stmt.args.len());
// safe sql=SELECT id FROM accounts WHERE handle = $1 AND tier >= $2 | args=2
```

### الاستخدام الفعلي في `sqlx` و `libsql` (Turso Embedded Replicas) و `Diesel` و `redb`

تطبّق مكتبات قواعد البيانات الإنتاجية في Rust مبدأ الربط المعلَّم نفسه عبر أربع فئات معمارية متمايزة؛ لكل فئة حالة استخدام واضحة وضمان مختلف وقت الترجمة أو التشغيل.

#### 1. `sqlx`: استعلامات SQL صريحة بفحص وقت الترجمة (`async`)

تمنحك **`sqlx`** تحكّمًا كاملًا في استعلامات SQL الصريحة دون طبقة ORM وسيطة، مع الإبقاء على أمان الأنواع والمخطط وقت الترجمة:
- **متى تختارها؟** عند بناء خدمات خادم-عميل غير متزامنة فوق **PostgreSQL** أو **MySQL** تحتاج SQL مخصّصًا وأداءً متوقعًا.
- **الضمان الأساسي:** يتحقّق الماكرو `sqlx::query!` من أسماء الأعمدة والأنواع وقابلية الفراغ ضد قاعدة حيّة أو ملفات `.sqlx/` المولَّدة بـ `cargo sqlx prepare` قبل تشغيل السطر الأول.

```rust
// [خارجي: يتطلب sqlx]
async fn fetch_sqlx(pool: &sqlx::PgPool, uid: i64) -> Result<String, sqlx::Error> {
    // يُفحص وقت الترجمة ضد قاعدة حيّة أو ملفات .sqlx/ المولَّدة بـ cargo sqlx prepare
    let row = sqlx::query!("SELECT name FROM users WHERE id = $1", uid)
        .fetch_one(pool)
        .await?;
    Ok(row.name)
}
```

#### 2. `libsql` و **Turso Embedded Replicas**: قراءة محلية فائقة السرعة ومزامنة طرفية

تجمع **`libsql` / Turso** بين بساطة SQLite المحلي وزمن استجابة القراءة بالميكروثانية مع المزامنة السحابية والطرفية عبر واجهة `async`:
- **متى تختارها؟** عندما تحتاج قاعدة SQL مدمجة محليًا، أو **نسخًا مضمَّنة (`Embedded Replicas`)** تقرأ محليًا وتتزامن دوريًا مع خادم Turso الأساسي بينما توجّه الكتابات للأصل.
- **الضمان الأساسي:** يفصل `libsql::params!` القيم عن قالب SQL، وتعيد صيغة **`RETURNING`** الصف المدرَج في استعلام واحد ذرّي بلا `SELECT` لاحق ولا تداخل `last_insert_rowid()`.

```rust
// [خارجي: يتطلب libsql]
async fn open_turso_embedded_replica(url: String, token: String) -> libsql::Result<libsql::Database> {
    // نسخة مضمَّنة محلية لقراءة فائقة السرعة مع مزامنة دورية وتوجيه الكتابات للأصل
    let db = libsql::Builder::new_remote_replica("local_replica.db", url, token)
        .sync_interval(std::time::Duration::from_secs(30))
        .build()
        .await?;
    db.sync().await?; // سحب الإطارات المحدَّثة من الخادم الأساسي
    Ok(db)
}

async fn fetch_libsql(conn: &libsql::Connection, uid: i64) -> libsql::Result<Option<String>> {
    let mut rows = conn
        .query("SELECT name FROM users WHERE id = ?1", libsql::params![uid])
        .await?;
    match rows.next().await? {
        Some(row) => Ok(Some(row.get(0)?)),
        None => Ok(None),
    }
}

async fn insert_item_libsql(
    conn: &libsql::Connection,
    name: &str,
    role: &str,
) -> libsql::Result<(i64, String, String)> {
    // استعلام واحد ذرّي: RETURNING يعيد الصف الكامل بلا SELECT لاحق ولا تداخل last_insert_rowid()
    let mut rows = conn
        .query(
            "INSERT INTO items (name, role) VALUES (?1, ?2) RETURNING id, name, role",
            libsql::params![name, role],
        )
        .await?;
    let row = rows.next().await?.ok_or(libsql::Error::QueryReturnedNoRows)?;
    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
}
```

#### 3. `Diesel`: باني استعلامات و `ORM` مقيَّد بمخطط `schema.rs`

تحوّل **`Diesel`** جداول قاعدة البيانات إلى أنواع Rust صريحة عبر ماكرو `diesel::table!` لتبني الاستعلامات بتركيب دوالٍ آمن بدل السلاسل النصية:
- **متى تختارها؟** في الأنظمة ذات النماذج العلائقية المتشعبة التي تحتاج إعادة استخدام شروط `filter` و `select` برمجيًا دون تكرار نصوص SQL.
- **الضمان الأساسي:** يتحقّق المترجم من توافق الأعمدة والأنواع محليًا ضد `schema.rs` دون الحاجة لاتصال شبكي حيّ أثناء البناء.

```rust
// [خارجي: يتطلب diesel]
diesel::table! {
    users (id) {
        id -> BigInt,
        name -> Text,
    }
}

fn fetch_diesel(conn: &mut diesel::PgConnection, uid: i64) -> diesel::QueryResult<String> {
    use diesel::prelude::*;
    users::table
        .filter(users::id.eq(uid))
        .select(users::name)
        .first(conn)
}
```

#### 4. `redb`: مخزن مفتاح-قيمة `ACID` بـ Rust نقي وصفر تبعيات C

توفّر **`redb`** مخزن **مفتاح-قيمة (`KV`)** مدمجًا ومقاومًا للانهيار داخل ملف واحد بـ Rust نقي بالكامل:
- **متى تختارها؟** عندما لا تحتاج لغة SQL أصلًا، وتريد تخزينًا محليًا سريعًا بملف واحد وترجمة متقاطعة نظيفة بلا أي مكتبة C.
- **الضمان الأساسي:** يربط `TableDefinition<K, V>` اسم الجدول بنوعي المفتاح والقيمة وقت الترجمة، وتُعتمد التعديلات ذرّيًا عبر `tx.commit()` مع تراجع تلقائي عند الإسقاط.

```rust
// [خارجي: يتطلب redb]
const USERS_KV: redb::TableDefinition<u64, &str> = redb::TableDefinition::new("users");

fn put_redb(db: &redb::Database, uid: u64, name: &str) -> Result<(), redb::Error> {
    let tx = db.begin_write()?;
    {
        tx.open_table(USERS_KV)?.insert(uid, name)?;
    }
    tx.commit()?;
    Ok(())
}
```

- **حزمة عملية (`libsql` + `redb`):**
  - استعلامات **`libsql`** المعلَّمة بوضع **`WAL`** (`synchronous = NORMAL` و `busy_timeout = 5000` و `PRAGMA foreign_keys = ON`) و **`BEGIN IMMEDIATE`** مع عزل كل عملية على اتصال مستقل للملفات وتسلسل الوصول بـ **`tokio::sync::Mutex`** لـ `:memory:` في [`libsql_store.rs`](../examples/level-05-web-db/src/libsql_store.rs).
  - معاملات `redb` ACID في [`kv_store.rs`](../examples/level-05-web-db/src/kv_store.rs).
- **مختبر بداية عملي (`Starter Lab`):**
  - طبّق `PreparedQuery` و `build_where_filter` و `Pool` (`acquire`/`release`) في [`ex-05-web-db/src/sql_pool.rs`](../exercises/ex-05-web-db/src/sql_pool.rs).
  - طبّق ربط معاملات `libsql` (`?1`/`?2`) وترتيب `PRAGMA busy_timeout` قبل `WAL` و `BEGIN IMMEDIATE` مقابل `BEGIN DEFERRED` (`LockCoordinator`) وسجل `ACID` بالتراجع التلقائي عند `Drop` (`AcidKvLog`/`AcidWriteTx`) في [`db_tx.rs`](../exercises/ex-05-web-db/src/db_tx.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db db_tx`.

### خطأ قريب (Near-Miss)

قد يبدو بناء استعلام SQL ديناميكي عبر `format!` اختصارًا مريحًا، لكن اشتراط `&'static str` لقالب الاستعلام يصدّ هذه المحاولة وقت الترجمة بخطأ مدة صلاحية (`E0597`):

```rust
fn prepare(sql: &'static str) -> &'static str { sql }

// ❌ تمرير استعلام مبني بـ format! (String ديناميكي) لدالة تشترط قالبًا ثابتًا &'static str
fn find_user(email: &str) {
    let dynamic_sql = format!("SELECT * FROM users WHERE email = '{email}'");
    let _ = prepare(&dynamic_sql); // E0597: `dynamic_sql` does not live long enough (مطلوب &'static str!)
}

find_user("a@b.com");
```

**لماذا يفشل؟** اشتراط `&'static str` لقالب SQL يمنع تمرير سلاسل مجمّعة بـ `format!` وقت الترجمة، فيُجبر المطور على تمرير مدخلات المستخدم كمعاملات مربوطة (**Bound Parameters**) فقط.

> **تحذير أمني مهم (القيم مقابل المُعرِّفات):** الاستعلامات المعلَّمة تحمي **القيم (`Values`)** فقط، **لا المُعرِّفات (`Identifiers`)** مثل أسماء الأعمدة أو الجداول أو اتجاه الفرز (`ORDER BY ASC/DESC`). إذا احتجت اختيار عمود أو اتجاه فرز ديناميكيًا، قيّده حصرًا بقائمة سماح صريحة (**`allowlist`** عبر `match` على `enum` ثابت) ولا تُقحِم مدخل المستخدم في نص SQL أبدًا.

---

## تشريح التوقيعات في قواعد بيانات Rust من المبادئ الأولى (Rust Signature Anatomy)

### 1. شواهد الأنواع `PhantomData` في `redb::TableDefinition<'a, K, V>`

في [`examples/level-05-web-db/src/kv_store.rs`](../examples/level-05-web-db/src/kv_store.rs) نكتب:
`pub const AUDIT_TABLE: TableDefinition<u64, &str> = TableDefinition::new("audit_log");`

كيف يحفظ `TableDefinition` اسم الجدول فقط (`&'a str`) ومع ذلك يمنع المترجم إدراج مفتاح `&str` بدل `u64` في `audit_log`؟ الجواب هو **`PhantomData<fn() -> (K, V)>`** — علامة نوع صفرية الحجم (**ZST**) وغير مالِكة (بلا `Drop Check` ولا تسرّب `!Send`/`!Sync`؛ وقراءة اختيارية في [الدرس 2.6](../level-02-domain-and-abstractions/06-typestate-and-invariants.md)) تشهد للمترجم بنوعي المفتاح والقيمة المرتبطَين بالجدول:

```rust
use std::marker::PhantomData;
use std::mem::size_of;

// محاكاة redb::TableDefinition<'a, K, V>: تحفظ اسم الجدول فقط وقت التشغيل وتشهد بالأنواع وقت الترجمة
struct TableDef<'a, K, V> {
    name: &'a str,
    _types: PhantomData<fn() -> (K, V)>,
}

impl<'a, K, V> TableDef<'a, K, V> {
    const fn new(name: &'a str) -> Self { Self { name, _types: PhantomData } }
}

struct FakeTx;
impl FakeTx {
    fn insert<K, V>(&self, table: TableDef<'_, K, V>, _key: K, _val: V) -> &'static str {
        let _ = table.name;
        "inserted"
    }
}

const AUDIT_TABLE: TableDef<'static, u64, &str> = TableDef::new("audit_log");

// صفر كلفة وقت التشغيل: حجم TableDef يساوي حجم &'a str بالضبط
assert_eq!(size_of::<TableDef<'static, u64, &str>>(), size_of::<&str>());
let tx = FakeTx;
assert_eq!(tx.insert(AUDIT_TABLE, 1u64, "user.created"), "inserted");
```

#### خطأ قريب: خرق شاهد `PhantomData` في `TableDefinition`

عندما تحاول إدراج مفتاح نصي `&str` داخل جدول معرَّف بشاهد الأنواع `TableDef<'static, u64, &str>`، يتدخّل المترجم قبل التشغيل ويمنع هذا التبديل بخطأ نوع (`E0308`):

```rust
use std::marker::PhantomData;
struct TableDef<'a, K, V>(&'a str, PhantomData<fn() -> (K, V)>);
fn insert<K, V>(_t: TableDef<'_, K, V>, _k: K, _v: V) {}

const AUDIT_TABLE: TableDef<'static, u64, &str> = TableDef("audit_log", PhantomData);

// ❌ إدراج مفتاح نصي (&str) في جدول معرَّف بـ TableDefinition<u64, &str>
insert(AUDIT_TABLE, "wrong_key", "event"); // E0308: expected `u64`, found `&str`
```

**لماذا يفشل؟** `PhantomData<fn() -> (u64, &str)>` يربط الثابت `AUDIT_TABLE` بنوع المفتاح `u64` وقت الترجمة (`E0308`) دون ادّعاء ملكية، فتستحيل أخطاء تبديل أنواع الجداول قبل تشغيل السطر الأول.

### 2. القيود عالية الرتبة `for<'r>` (`HRTBs`) في `sqlx`

عند كتابة دالة عامة في `sqlx` تجلب صفًا وتفكّه إلى أي نوع `T` (مثل `T: for<'r> sqlx::FromRow<'r, PgRow>` أو `for<'r> sqlx::Decode<'r, Postgres>`), لماذا لا نكتب ببساطة `fn fetch<'a, T: FromRow<'a>>`؟

- عند كتابة **`fn fetch<'a, T: FromRow<'a>>`**: المتصل **خارج الدالة** هو من يختار مدة الصلاحية `'a` (وقد تكون أطول من الدالة نفسها)، بينما بايتات الصف المستلَمة من الشبكة تعيش في مخزن **محلي داخل الدالة** يُحرَّر قبل العودة!
- عند كتابة **`where T: for<'r> FromRow<'r>`** (**Higher-Ranked Trait Bound**): نُخبر المترجم أن `T` يستطيع فك الصف **لأي مدة صلاحية `'r` مهما قصرت** يختارها تنفيذ الدالة الداخلي لكل صف يُجلب من الشبكة.

```rust
// محاكاة القيد عالي الرتبة for<'r>: يفكّ ترويسة مؤقتة بعمر 'r يُخلق داخل الدالة
trait DecodeHeader<'r>: Sized {
    fn decode(raw: &'r str) -> Option<Self>;
}

#[derive(Debug, PartialEq, Eq)]
struct HeaderName { value: String }

impl<'r> DecodeHeader<'r> for HeaderName {
    fn decode(raw: &'r str) -> Option<Self> {
        raw.strip_prefix("x-tenant:").map(|v| Self { value: v.to_string() })
    }
}

// ✅ القيد عالي الرتبة for<'r> يسمح باستعارة المخزن المحلي local_buf داخل الدالة
fn decode_header<T>(wire_bytes: &[u8]) -> Option<T>
where
    T: for<'r> DecodeHeader<'r>,
{
    let local_buf = String::from_utf8(wire_bytes.to_vec()).ok()?;
    T::decode(&local_buf)
}

let h: Option<HeaderName> = decode_header(b"x-tenant:acme");
assert_eq!(h, Some(HeaderName { value: "acme".into() }));
```

#### خطأ قريب: استبدال `for<'r>` بمدة صلاحية `'a` يختارها المتصل

إذا استبدلت القيد عالي الرتبة `for<'r>` بمدة صلاحية `'a` يحدّدها المستدعي خارج الدالة، فلن يسمح المترجم باستعارة المخزن المؤقت `local_buf` الذي يُسقط عند نهاية الدالة (`E0597`):

```rust
trait DecodeHeader<'r>: Sized { fn decode(raw: &'r str) -> Option<Self>; }
struct HeaderEntry;
impl<'r> DecodeHeader<'r> for HeaderEntry {
    fn decode(_: &'r str) -> Option<Self> {
        Some(HeaderEntry)
    }
}

// ❌ 'a يختارها المتصل خارج الدالة -> لا يمكن استعارة local_buf الذي يُسقَط بنهاية الدالة
fn bad_decode<'a, T: DecodeHeader<'a>>(wire_bytes: &[u8]) -> Option<T> {
    let local_buf = String::from_utf8(wire_bytes.to_vec()).ok()?;
    T::decode(&local_buf) // E0597: `local_buf` does not live long enough
}

let _ = bad_decode::<HeaderEntry>(b"x");
```

**لماذا يفشل؟** المترجم يرفض ربط متغير محلي (`local_buf`) بمدة صلاحية `'a` محددة من الخارج (`E0597`)؛ القيد **`for<'r>`** وحده يعبّر بدقة عن أن فك الترميز يعمل على أي مخزن مؤقت يُولد داخل الدالة.

---

## ميكانيكا قواعد البيانات الإنتاجية (Production Database Mechanics)

### 1. التحقق من SQL دون اتصال عبر `cargo sqlx prepare` (`SQLX_OFFLINE=true`)

ماكرو `sqlx::query!` يتصل بقاعدة البيانات وقت الترجمة للتحقق من أسماء الأعمدة والأنواع وقابلية الفراغ (`Option<T>`). لكن في بناء **Docker** أو خطوط **CI** المعزولة لا تتوفّر قاعدة بيانات حيّة.
- الحل الإنتاجي: تشغيل **`cargo sqlx prepare`** (أو `cargo sqlx prepare --workspace`) لتوليد مجلد **`.sqlx/`** يحتوي ملفات JSON ببيانات وصفية لكل استعلام، وإدخاله في Git.
- أثناء البناء في CI/Docker نضبط **`SQLX_OFFLINE=true`**؛ فيتحقق `sqlx::query!` من المخطط والأنواع دون اتصال شبكي.
- **انضباط CI:** أضف فحص **`cargo sqlx prepare --check`** في خط الاختبار لضمان عدم انحراف ملفات `.sqlx/` عن آخر ترحيلات المخطط.

### 2. وضع `WAL` في SQLite / `libsql` ومنع اختناق `BEGIN IMMEDIATE`

**القاعدة الذهبية عند فتح أي اتصال SQLite / `libsql`:** نفّذ **`PRAGMA busy_timeout = 5000`** أولًا قبل **`PRAGMA journal_mode = WAL`** وقبل أي أوامر DDL (مثل `CREATE TABLE IF NOT EXISTS`). السبب: كل اتصال جديد يبدأ افتراضيًا بمهلة `busy_timeout = 0`، فإذا حاول تفعيل `WAL` أو إنشاء الجداول بينما يمسك كاتب آخر قفل كتابة، يفشل فورًا بـ **`SQLITE_BUSY`** بدل الانتظار.

طبّق الأوامر الأربعة بهذا الترتيب المنضبط، مع التمييز الحاسم بين إعدادات **خاصة بكل اتصال** وإعداد **دائم على مستوى ملف القاعدة**:
1. **`PRAGMA busy_timeout = 5000;` (لكل اتصال):** يجب أن يأتي أولًا؛ يضبط مهلة الانتظار في ذاكرة الاتصال حتى 5 ثوانٍ عند تزاحم الأقفال، فيحمي أوامر التهيئة اللاحقة (`WAL` وDDL) والمعاملات من الفشل الفوري بـ `SQLITE_BUSY`.
2. **`PRAGMA foreign_keys = ON;` (لكل اتصال):** إلزامي على **كل اتصال جديد** لأن SQLite يعطّل فحص المفاتيح الأجنبية افتراضيًا لكل اتصال منفصل.
3. **`PRAGMA synchronous = NORMAL;` (لكل اتصال):** يُخزَّن في ذاكرة الاتصال دون طلب قفل كتابة؛ ومع `WAL` يقلّل نداءات `fsync` لكل معاملة ويحافظ على سلامة القاعدة عند انهيار التطبيق مع مضاعفة الإنتاجية.
4. **`PRAGMA journal_mode = WAL;` (دائم على مستوى القاعدة):** يُحفَظ في ترويسة ملف قاعدة البيانات فلا يحتاج إعادة التفعيل إلا عند التهيئة، لكن تنفيذه يطلب قفلًا على القاعدة؛ لذلك لا يُنفَّذ إلا بعد `busy_timeout`. تُكتب التعديلات تتابعيًا في ملف `-wal` مستقل مع فهرس `-shm`، ما يسمح بـ **قارئين متعددين متزامنين مع كاتب واحد** دون أن يحجب القارئ الكاتب أو العكس.

- **خطأ شائع:** تشغيل `PRAGMA journal_mode = WAL` كأول سطر على اتصال جديد يترك `busy_timeout = 0`، فتنهار عملية الفتح فورًا بـ `SQLITE_BUSY` إذا تزامنت مع معاملة كتابة نشطة (مثل `BEGIN IMMEDIATE`).
- **الإدراج وإرجاع الصف في استعلام واحد (`RETURNING id, name, role`):** استخدم `INSERT INTO items (name, role) VALUES (?1, ?2) RETURNING id, name, role` بدل `insert` متبوعًا بـ `SELECT` أو `last_insert_rowid()` لتوفير رحلة قاعدة بيانات كاملة وتفادي تداخل المعرّف؛ لكن انتبه: **`RETURNING` وحده لا يعزل المعاملات المتزامنة** على اتصال مشترك.
- **حدّ مهم في WAL:** المعاملات القارئة الطويلة تُمسك لقطة قديمة وتمنع الـ **Checkpoint** من تفريغ ملف `-wal`، فيتضخم حجمه على القرص؛ اجعل معاملات القراءة قصيرة دائمًا.

#### متانة الملفات المقاومة للانهيار في POSIX (`sync_data` مقابل `sync_all` ومزامنة المجلد الأب)

عودة دالة `write_all()` أو `flush()` بنجاح في Rust تعني فقط أن البايتات انتقلت إلى **ذاكرة التخزين المؤقت للنواة (`OS Page Cache`)** ولم تصل بالضرورة إلى القرص الفعلي بعد؛ إذا انقطعت الكهرباء فجأة قبل تفريغ القرص، قد يضيع الملف الجديد أو يظهر فارغًا (`0` بايت) أو تالفًا في منتصفه.

لتحقيق متانة حقيقية ضد انقطاع الطاقة على أنظمة POSIX، توفّر `std::fs::File` مستويَين مختلفَين من المزامنة:

| الدالة في Rust | نداء النظام (POSIX) | ما الذي تضمن وصوله للقرص؟ | متى تختارها؟ |
| --- | --- | --- | --- |
| **`File::sync_data()`** | `fdatasync` | بيانات الملف والبيانات الوصفية الضرورية لقراءتها فقط (مثل حجم الملف عند توسّعه) | تحديث سجل كتابة تتابعي (مثل WAL أو ملف مُخصَّص الحجم مسبقًا) لتقليل كلفة I/O |
| **`File::sync_all()`** | `fsync` | بيانات الملف **وكامل** البيانات الوصفية (الأذونات، الطوابع الزمنية، والحجم) | إنشاء ملف جديد أو استبدال ملف إعدادات/حالة عبر بروتوكول الكتابة الذرّية |

**بروتوكول التحديث الذرّي المقاوم للانهيار في 4 خطوات (`Crash-Safe Atomic Replace`):** لا تكتب فوق الملف الحيّ مباشرةً؛ بل طبّق التسلسل التالي دائمًا:

```text
1. write(tmp)       ──► كتابة المحتوى كاملًا في ملف مؤقت داخل المجلد نفسه
2. tmp.sync_all()   ──► fsync للملف المؤقت (تثبيت البايتات قبل ظهوره بالاسم النهائي)
3. rename(tmp, dst) ──► استبدال ذرّي في فهرس المجلد (لا يرى القارئ ملفًا ناقصًا أبدًا)
4. dir.sync_all()   ──► fsync للمجلد الأب (تثبيت مدخل الـ rename على القرص!)
```

**لماذا الخطوة 4 (`fsync` للمجلد الأب) إلزامية؟** لأن `rename` يعدّل **مدخل الدليل (Directory Entry)** لا محتوى الملف؛ فبدون `File::open(parent)?.sync_all()?` قد ينجو محتوى الملف المؤقت بعد انقطاع الكهرباء بينما يضيع ارتباط الاسم الجديد `dst` في فهرس المجلد!

```rust
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

fn write_file_atomic(dst: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dst.with_extension("tmp");

    let mut file = File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?; // 1-2) fsync للملف المؤقت قبل الاستبدال

    fs::rename(&tmp, dst)?; // 3) استبدال ذرّي داخل نفس نظام الملفات
    File::open(parent)?.sync_all()?; // 4) fsync للمجلد الأب لتثبيت مدخل rename
    Ok(())
}

let dst = std::env::temp_dir().join("rl_l05_atomic_demo.cfg");
write_file_atomic(&dst, b"synchronous=FULL\n").expect("atomic write succeeds");
assert_eq!(fs::read_to_string(&dst).expect("read back"), "synchronous=FULL\n");
let _ = fs::remove_file(&dst);
```

**كيف يرتبط هذا بـ `PRAGMA synchronous = NORMAL` في SQLite / `libsql`؟**
- في وضع **`WAL` + `synchronous = NORMAL`**، لا يستدعي SQLite نداء `fsync`/`fdatasync` بعد كل `COMMIT` منفرد، بل يؤجّله إلى لحظة **الـ Checkpoint**؛ هذا يحمي القاعدة تمامًا من **انهيار التطبيق** (لأن البيانات في Page Cache النواة) ويضاعف الإنتاجية، لكن عند **انقطاع كهربائي مفاجئ** قد تتراجع آخر المعاملات المقرّة قبل الـ Checkpoint (مع بقاء القاعدة متسقة غير تالفة).
- أما إن كان نظامك يشترط **عدم فقدان أي معاملة مُقرّة حتى عند انقطاع الطاقة** (مثل سجلات الدفع والقيود المالية)، فاضبط **`PRAGMA synchronous = FULL;`** لفرض `fsync` حتمي عند كل `COMMIT`.

#### لماذا تفشل مشاركة `libsql::Connection` واحد بلا قفل عبر مهام `async`؟

**السبب الجذري:** كائن `libsql::Connection` (حتى عند استنساخه) يغلّف مقبضًا خامًا واحدًا **`*mut ffi::sqlite3`** بلا قفل للمعاملات. تطبيق `Send + Sync` فيه يعتمد على `SQLITE_THREADSAFE=1` الذي يحمي استدعاءات C المتزامنة من تلف الذاكرة فقط، **لا من تداخل المعاملات عبر نقاط `.await`**.

عند مشاركة اتصال واحد غير مقفول خلف `Arc<AppState>` أو خدمة `gRPC` متزامنة، تقع ثلاثة أعطال حتمية:
1. **أخطاء المعاملات المتداخلة (`cannot start a transaction within a transaction`):** تبدأ المهمة `T1` بـ `BEGIN` ثم تتوقف عند `.await`، فتبدأ `T2` أمر `BEGIN` آخر على المقبض نفسه قبل انتهاء `T1`.
2. **القراءات الوسخة (`Dirty Reads`):** أي `SELECT` من مهمة أخرى على نفس `sqlite3` يقرأ صفوف `T1` غير المعتمدة بعد، لأنها تنتمي للمعاملة المفتوحة نفسها.
3. **فقدان كتابات مُقرَّة عند التراجع (`Rollback Loss`):** إذا نجح `INSERT ... RETURNING id, name, role` من مهمة `T2` أثناء معاملة `T1` المفتوحة، ثم فشلت `T1` وأسقطت `Transaction` (فنفّذت `ROLLBACK` على المقبض المشترك)، تُمحى كتابة `T2` رغم إرجاع `Ok(item)` للمتصل! لذلك لا يكفي `RETURNING` وحده لحماية التزامن.

**الحل الجذري في [`LibsqlStore`](../examples/level-05-web-db/src/libsql_store.rs):** فصل الواجهة الخلفية داخليًا إلى مسارين صريحين بدل تخزين اتصال مشترك واحد:

| النمط | الآلية | سلوك التزامن والعزل |
| --- | --- | --- |
| **اتصال مشترك بلا قفل (خاطئ)** | حقل `conn: Connection` واحد خلف `Arc` | تداخل `BEGIN`، قراءات وسخة، ومحو كتابات مُقرَّة عند أي `ROLLBACK` |
| **قاعدة ملف (`StoreBackend::File(FilePool)`)** | مجمّع محدود (`8` اتصالات عبر `Semaphore` وحارس RAII `PooledConnection`) يطبّق `PRAGMA` مرة واحدة لكل اتصال جديد ويعيد الاتصالات السليمة | عزل `WAL` حقيقي: قراءات على لقطات معتمدة، و`BEGIN IMMEDIATE` ينتظر بنظام، وإسقاط أي اتصال ملوّث أو ذي معاملة مفتوحة |
| **قاعدة ذاكرة (`InMemory(tokio::sync::Mutex<Connection>)`)** | قفل `tokio::sync::Mutex` طوال عمر كل استعلام أو كتابة أو معاملة | تسلسل حتمي عبر نقاط `.await` بلا تداخل؛ ويُرفَض `open_connection()` بخطأ صريح لأن كل `connect()` جديد على `:memory:` يفتح قاعدة فارغة منفصلة بلا جدول `items` |

#### لماذا **`BEGIN IMMEDIATE`** يمنع اختناق الترقية (`Write-Upgrade Deadlock`)؟

في SQLite/`libsql`، المعاملة الافتراضية **`BEGIN DEFERRED`** تبدأ كقفل قراءة (`SHARED`) ولا تطلب قفل الكتابة (`RESERVED`) إلا عند أول `INSERT`/`UPDATE`. إذا بدأت معاملتان `T1` و`T2` بـ `BEGIN DEFERRED`، وقرأتا صفًا ثم حاولتا الترقية للكتابة معًا، يدخل المحرّك في **Deadlock حتمي** فيُفشل إحداهما فورًا بـ **`SQLITE_BUSY` متجاهلًا `busy_timeout` بالكامل!**

```text
BEGIN DEFERRED (اختناق ترقية حتمي):
  T1: BEGIN ──► [SHARED] ──► SELECT ──► INSERT (يرتقي إلى RESERVED) ──► COMMIT
  T2: BEGIN ──► [SHARED] ──► SELECT ──► INSERT ──X SQLITE_BUSY فوري (يتجاهل busy_timeout!)

BEGIN IMMEDIATE (تسلسل كتابة منضبط مع WAL):
  T1: BEGIN IMMEDIATE ──► [RESERVED فورًا] ──► SELECT/INSERT ──► COMMIT (يحرّر القفل)
  T2: BEGIN IMMEDIATE ──► (ينتظر FIFO ضمن busy_timeout=5000ms) ──► [RESERVED] ──► COMMIT
  R1: SELECT (قارئ متزامن) ──► يقرأ لقطة WAL المعتمدة بلا حجب للكاتب
```

أما **`BEGIN IMMEDIATE`** فيحجز قفل الكتابة (`RESERVED`) **منذ السطر الأول للمعاملة**؛ فتنتظر `T2` بانتظام ضمن `busy_timeout` حتى تُكمل `T1` وتعتمد (`COMMIT`) — راجع التنفيذ والاختبارات العملية على ملف مؤقت (`tempfile`) في [`examples/level-05-web-db/src/libsql_store.rs`](../examples/level-05-web-db/src/libsql_store.rs) (`open_file` و`insert_batch_immediate`):

```rust
#[derive(Debug, PartialEq, Eq)]
enum LockOutcome { DeadlockBusyImmediate, WaitedThenCommitted }

#[derive(Clone, Copy)]
enum TxMode { Deferred, Immediate }

fn simulate_two_writers(mode: TxMode) -> LockOutcome {
    match mode {
        // كلا المعاملتين أمسكتا SHARED ثم طلبتا RESERVED معًا -> SQLITE_BUSY فوري بلا انتظار!
        TxMode::Deferred => LockOutcome::DeadlockBusyImmediate,
        // T1 تحجز RESERVED فورًا وT2 تنتظر ضمن busy_timeout حتى تنتهي T1 ثم تكتب بنجاح
        TxMode::Immediate => LockOutcome::WaitedThenCommitted,
    }
}

assert_eq!(simulate_two_writers(TxMode::Deferred), LockOutcome::DeadlockBusyImmediate);
assert_eq!(simulate_two_writers(TxMode::Immediate), LockOutcome::WaitedThenCommitted);
```

### 2ب. تمهيد ذاتي: دلالات `Drop` للتراجع التلقائي في المعاملات (`RAII Rollback`)

في Rust تضمن سمة **`Drop`** تنفيذ دالة `drop(&mut self)` تلقائيًا لحظة خروج مقبض المعاملة من النطاق — سواء بانتهاء الدالة طبيعيًا، أو بخروج مبكر عبر معامل **`?`** عند أول خطأ، أو حتى أثناء التفاف المكدس (`Unwinding`). هكذا تضمن معاملات `sqlx` و `libsql` و `redb` وتمرين `AcidWriteTx` (`db_tx.rs`) عدم ترك معاملة مفتوحة أو بيانات جزئية أبدًا.

- **استهلاك الملكية في `commit(self)`:** تأخذ `commit` القيمة **`self` بالملكية** لا بالاستعارة، فتعتمد الكتابات وتضبط `self.committed = true` قبل انتهاء عمر المقبض؛ وبذلك يصبح استدعاء أي عملية أخرى على المعاملة بعد `commit()` خطأ ترجمة (`E0382`).
- **مسار التراجع التلقائي في `Drop`:** إذا خرج المقبض دون استدعاء `commit(self)` (مثل فشل `insert_unique` عبر `?`)، يجد `drop(&mut self)` أن `!self.committed` فيفرّغ الكتابات المجهّزة (`staged`) ويسجّل التراجع تلقائيًا.
- **قاعدة ذهبية (لا `panic!` داخل `Drop` أبدًا):** إذا وقع `panic!` ثانٍ داخل `Drop` أثناء التفاف المكدس من `panic!` أول، يُجهض البرنامج فورًا (`abort`)؛ لذلك يجب أن يكون كود `Drop` خاليًا تمامًا من `unwrap()` و `panic!`.

```rust
struct MiniLog { committed: Vec<&'static str>, rollbacks: usize }

struct WriteGuard<'a> {
    log: &'a mut MiniLog,
    staged: Vec<&'static str>,
    committed: bool,
}

impl WriteGuard<'_> {
    fn stage(&mut self, item: &'static str) -> Result<(), &'static str> {
        if item.is_empty() { return Err("empty item"); }
        self.staged.push(item);
        Ok(())
    }

    fn commit(mut self) {
        self.log.committed.append(&mut self.staged);
        self.committed = true;
    }
}

impl Drop for WriteGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.staged.clear();
            self.log.rollbacks += 1;
        }
    }
}

fn try_batch(log: &mut MiniLog, items: &[&'static str]) -> Result<(), &'static str> {
    let mut tx = WriteGuard { log, staged: Vec::new(), committed: false };
    for &item in items { tx.stage(item)?; } // خروج مبكر عبر `?` يُسقط tx ويُفعّل Drop!
    tx.commit();
    Ok(())
}

let mut log = MiniLog { committed: Vec::new(), rollbacks: 0 };
assert!(try_batch(&mut log, &["ok", ""]).is_err());
assert!(log.committed.is_empty() && log.rollbacks == 1);
assert!(try_batch(&mut log, &["a", "b"]).is_ok());
assert_eq!(log.committed, vec!["a", "b"]);
```

- اجعل `commit(self)` يستهلك مقبض المعاملة بالملكية ليكون التراجع التلقائي عبر `Drop` هو السلوك الافتراضي الآمن.
- لا تستدعِ `panic!` أو `unwrap()` داخل `Drop` أبدًا لتفادي إجهاض العملية عند `Double-Panic`.

### 3. دورة حياة مزامنة **Turso Embedded Replicas** (`libsql`)

في نمط **Embedded Replicas** مع `libsql` / Turso، تحتفظ كل حاوية تطبيق بملف SQLite/libSQL محلي وتقترن بخادم Turso الأساسي:
1. **القراءة المحلية (`Local Read`):** كل `SELECT` يُنفَّذ مباشرةً من الملف المحلي بزمن استجابة بالميكروثانية وصفر رحلات شبكية.
2. **توجيه الكتابة (`Write Forwarding`):** أي `INSERT`/`UPDATE`/`DELETE` يُرسَل عبر الشبكة إلى العقدة الأساسية (Primary) لضمان تسلسل كتابة وحيد.
3. **المزامنة (`db.sync().await` أو `sync_interval`):** تسحب النسخة المحلية الإطارات الجديدة (`WAL frames`) من الأصل وتطبّقها تزايديًا على الملف المحلي.
4. **اتساق القراءة بعد الكتابة (`Read-Your-Writes`):** بعد كتابة عبر نفس الاتصال تكون نتيجتها مرئية محليًا، بينما قد ترى العُقد الأخرى نافذة تقادم محدودة (**Bounded Staleness**) حتى دورة `sync()` التالية — لذلك لا تعتمد على القراءة المتأخرة في قرارات مالية تتطلب اتساقًا خطيًا صارمًا دون استدعاء `sync()` أو القراءة من الأصل.

### 4. الترحيلات بلا توقف بنمط **`Expand-and-Contract`** (Zero-Downtime Migrations)

أثناء النشر المتدحرج (**Rolling Deployment**)، تعمل النسخة القديمة (`v1`) والنسخة الجديدة (`v2`) من تطبيق Rust **معًا في الوقت نفسه** ضد قاعدة البيانات نفسها. أي ترحيل مباشر مثل `ALTER TABLE users RENAME COLUMN name TO full_name` أو `DROP COLUMN` يُسقط النسخة `v1` فورًا!

يحل نمط **`Expand-and-Contract`** المشكلة على ثلاث مراحل متتالية منفصلة النشر:

| المرحلة | التغيير على المخطط (Migration) | سلوك التطبيق المنشور | سبب الأمان في Rolling Deploy |
| --- | --- | --- | --- |
| **1. التوسيع (`Expand`)** | إضافة العمود الجديد `full_name TEXT NULL` (قابل للفراغ أو بقيمة افتراضية) دون حذف `name` | `v1` تستمر طبيعيًا؛ ثم تُنشر `v2` التي تكتب في العمودين معًا (**Dual-Write**) وتقرأ من `full_name` مع تراجع لـ `name` | كلتا النسختين `v1` و`v2` تعملان بلا أخطاء |
| **2. الملء والتحويل (`Backfill & Switch`)** | تعبئة الصفوف القديمة على دفعات صغيرة (`UPDATE ... LIMIT`) لتجنّب قفل الجدول، ثم فرض `NOT NULL` دون حجب الكتابات (في PostgreSQL 12–17: `CHECK (full_name IS NOT NULL) NOT VALID` ثم `VALIDATE CONSTRAINT` ثم `SET NOT NULL`؛ وفي PostgreSQL 18+: `NOT NULL ... NOT VALID` مباشرةً) | نشر `v3` التي تقرأ وتكتب في `full_name` فقط ولا تلمس `name` | لا يوجد أي استعلام متبقٍ يعتمد على `name` |
| **3. التقليص (`Contract`)** | إزالة العمود القديم `ALTER TABLE users DROP COLUMN name` في ترحيل لاحق مستقل | `v3` لا تشير للعمود المحذوف أصلًا | إغلاق نظيف بلا ثانية توقف واحدة |

> **دقة إصدارات PostgreSQL:** صيغة `NOT NULL ... NOT VALID` المباشرة متاحة بدءًا من **PostgreSQL 18** فقط؛ أما في **PostgreSQL 12–17** (السائدة في الإنتاج)، فيُنفَّذ القيد بلا قفل طويل عبر ثلاث خطوات: `ADD CONSTRAINT ... CHECK (full_name IS NOT NULL) NOT VALID` ← `VALIDATE CONSTRAINT` ← `ALTER COLUMN full_name SET NOT NULL` (فيستفيد المخطّط من القيد الموثَّق دون مسح كامل تحت `ACCESS EXCLUSIVE`).

---

## مقارنة حزم قواعد البيانات في Rust

| الحزمة | الأسلوب | التزامن | متى تختارها؟ |
| --- | --- | --- | --- |
| **`sqlx`** | SQL صريح مع فحص الأعمدة والأنواع وقت الترجمة (`query!` + `cargo sqlx prepare`) | `async` (`tokio`) | خادم-عميل SQL (PostgreSQL/MySQL) بأمان وقت الترجمة |
| **`Diesel`** | ORM + باني استعلامات مقيّد بمخطط `schema.rs` | متزامن (`diesel-async`) | خادم-عميل SQL بنماذج علائقية معقدة وتكوين استعلامات |
| **`libsql` / Turso** | محرّك **SQLite/libSQL** حديث بواجهة `async` يدعم الوضع المحلي (`WAL`) والنسخ المضمَّنة (**Embedded Replicas**) ومزامنة [Turso](https://github.com/tursodatabase/turso) | `async` (`tokio`) | تخزين SQL مدمج محليًا أو قراءة فائقة السرعة محليًا مع مزامنة سحابية/طرفية عبر Turso |
| **`redb`** / `sled` | مخزن **KV/ACID** (B-Tree) بـ **Rust نقي** وصفر تبعيات C مع `TableDefinition` (`PhantomData`) | متزامن ACID (MVCC) | تطبيقات محلية/موزعة تحتاج ملفًا واحدًا مقاومًا للأعطال بلا SQL ولا مترجم C (`redb` مستقر؛ `sled` تجريبي) |

## نموذج المسؤولية المشتركة وقواعد البيانات المُدارة والطرفية

اختيار قاعدة البيانات السحابية يحدّد حدود **المسؤولية المشتركة (Shared Responsibility)**: المزوّد السحابي يدير العتاد والتشفير التحتي والنسخ، بينما يظل مهندس Rust مسؤولًا دائمًا عن المخطط، الاستعلامات المعلَّمة، أدوار أقل صلاحية، ومجمّع الاتصالات.

| النموذج | الديمومة والنسخ (Replication) | التشفير (`At-Rest` / `In-Transit`) | المسؤولية المشتركة (المزوّد مقابل مهندس Rust) |
| --- | --- | --- | --- |
| **مدمج محليًا (`redb`)** | ملف ACID محلي (`MVCC`) بلا نسخ شبكي تلقائي | يعتمد على تشفير القرص/التطبيق | **مهندس Rust يدير كل شيء:** القرص، النسخ الاحتياطي، التشفير، وتحديث الحزمة |
| **Postgres مُدار (`sqlx`)** | نسخ متماثل Multi-AZ ونسخ احتياطي تلقائي مُدار | TLS أثناء النقل + تشفير KMS أثناء السكون | **المزوّد:** العتاد والترقيعات والتوافر؛ **مهندس Rust:** المخطط (`Expand-and-Contract`)، الاستعلامات المعلَّمة، أدوار أقل صلاحية، `Pool` والنسخ الاحتياطي المنطقي |
| **طرفي متزامن (`libsql` / Turso)** | قراءة محلية فائقة السرعة (**Embedded Replicas**) مع مزامنة سحابية/طرفية | TLS للمزامنة + تشفير سحابي/محلي | **Turso:** المزامنة والبنية الطرفية؛ **مهندس Rust:** الاستعلامات المعلَّمة، `WAL`/`BEGIN IMMEDIATE`، توكنات بأقل صلاحية، وسياسة المزامنة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **متى تختار `redb` مقابل `libsql` (Turso) مقابل `sqlx`/`Diesel`؟**
  - **`redb`:** لتخزين KV/مفاتيح مرتّبة بملف واحد و **صفر تبعيات C** (ممتاز للترجمة المتقاطعة والأمان ضد ثغرات الذاكرة في C؛ وتنبّه أن **`redb::Database::create`** يفرض **قفل عملية واحدة — كاتب واحد / قارئون متعددون** داخل نفس العملية فلا يُشارك الملف بين عدة عمليات متزامنة).
  - **`libsql` (Turso):** عند حاجتك لاستعلامات SQL محلية غير متزامنة (`WAL` + `BEGIN IMMEDIATE`) أو **نسخ مضمَّنة متزامنة** مع **Turso** بزمن استجابة محلي.
  - **`sqlx`/`Diesel`:** لقواعد بيانات خادم-عميل تقليدية متعددة العقد مع **Connection Pool** و **`Expand-and-Contract` Migrations**.
- **متى تتوقف مزايا `WAL`؟** ملف `-wal` يعتمد على ذاكرة مشتركة محلية (`-shm`)؛ لا تضع قاعدة بيانات SQLite/`libsql` في وضع `WAL` على نظام ملفات شبكي مثل **NFS** حيث لا تعمل أقفال الذاكرة المشتركة بأمان، وإلا تعرّضت لتلف البيانات.
- **الترقيم بالمفتاح (`Keyset / Cursor Pagination`) بدل `OFFSET`:** تجنّب `OFFSET` في الجداول الكبيرة لأنه يمسح الصفوف المتجاهَلة بتعقيد خطي وينجرف عند الإدراج المتزامن؛ استخدم الترقيم بالمؤشر (`WHERE id > $1 ORDER BY id LIMIT $2`) لزمن ثابت عبر الفهرس.
- **ضبط مهل `sqlx` (`acquire_timeout` و`statement_timeout`):** اضبط **`acquire_timeout`** على `PgPoolOptions` لمنع تعليق الطلبات عند امتلاء المجمّع، وفعّل **`statement_timeout`** لكل اتصال (عبر `after_connect` أو خيارات الاتصال) لقطع الاستعلامات البطيئة قبل استنزاف المجمّع بأكمله.

## خطأ شائع

- **الخطأ:** استخدام `format!("... WHERE name = '{}'", user)` بحجة أن المدخل "موثوق"، أو تمرير أعمدة/اتجاه `ORDER BY` دون `allowlist`، أو تنفيذ `INSERT` ثم `SELECT` لاحق لجلب الصف المدرَج، أو مشاركة `libsql::Connection` واحد بلا قفل عبر مهام `async` والظن أن `WAL` أو `RETURNING` يعزلان معاملاته، أو فتح معاملة كتابة بـ `BEGIN DEFERRED` بدل `BEGIN IMMEDIATE`، أو تشغيل `ALTER TABLE DROP/RENAME COLUMN` أثناء Rolling Deploy.
- **التصحيح:** استخدم المعاملات المربوطة (`$1` / `?1`) للقيم و **`allowlist`** صارمة للمُعرِّفات، استعمل `INSERT ... RETURNING id, name, role` في استعلام واحد مع **اتصال معزول لكل عملية** على الملفات (أو `tokio::sync::Mutex<Connection>` لـ `:memory:`)، فعّل `WAL` و`PRAGMA foreign_keys = ON` و`BEGIN IMMEDIATE`، طبّق `Expand-and-Contract` في الترحيلات، والتزم بـ `cargo sqlx prepare --check` في CI.

## توقّع النتيجة

لماذا تمنع دالة `try_checkout` استنزاف اتصالات قاعدة البيانات عند ضغط عالٍ؟

```rust
struct ConnQuota { in_use: usize, limit: usize }
impl ConnQuota {
    fn try_checkout(&mut self) -> Result<usize, &'static str> {
        if self.in_use >= self.limit { return Err("pool exhausted"); }
        self.in_use += 1;
        Ok(self.in_use)
    }
}
let mut q = ConnQuota { in_use: 0, limit: 2 };
println!("{:?} {:?} {:?}", q.try_checkout(), q.try_checkout(), q.try_checkout());
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Ok(1) Ok(2) Err("pool exhausted")`**؛ سقف الاتصالات يمنع إغراق قاعدة البيانات ويجبر الخادم على الانتظار بـ Timeout أو إرجاع `503`.
</details>

## تحدي

اكتب `build_filter(min_age: Option<i64>, role: Option<&str>) -> (String, Vec<String>)` تبني عبارة `WHERE` معلَّمة بأرقام متسلسلة (`$1`, `$2`) دون حقن للقيم في النص، وتحقّق من حالتَي تمرير القيمتَين معًا وتمرير قيمة واحدة فقط.

<details><summary>الحل المقترح</summary>

```rust
fn build_filter(min_age: Option<i64>, role: Option<&str>) -> (String, Vec<String>) {
    let (mut clauses, mut params) = (Vec::new(), Vec::new());
    if let Some(a) = min_age {
        params.push(a.to_string());
        clauses.push(format!("age >= ${}", params.len()));
    }
    if let Some(r) = role {
        params.push(r.to_string());
        clauses.push(format!("role = ${}", params.len()));
    }
    (clauses.join(" AND "), params)
}
assert_eq!(build_filter(Some(21), Some("admin")), ("age >= $1 AND role = $2".into(), vec!["21".into(), "admin".into()]));
assert_eq!(build_filter(None, Some("user")), ("role = $1".into(), vec!["user".into()]));
println!("parameterized builder ok");
// parameterized builder ok
```

</details>

---

- **`PhantomData`** في `redb::TableDefinition` يفرض سلامة أنواع الجداول بصفر كلفة تشغيلية، و **`for<'r>` (HRTBs)** في `sqlx` يمكّن فك الصفوف المستعارة محليًا داخل دوال الجلب العامة.
- استخدم **`cargo sqlx prepare`** مع `SQLX_OFFLINE=true` في CI/Docker للحفاظ على فحص SQL وقت الترجمة دون قاعدة حيّة.
- في SQLite / `libsql` اعزل كل عملية ملف على `Connection` مستقل (وسلسِل `:memory:` بـ `tokio::sync::Mutex`)، فعّل **`WAL`** وابدأ معاملات الكتابة بـ **`BEGIN IMMEDIATE`** لمنع `SQLITE_BUSY` الفوري، وافهم دورة **`db.sync()`** في **Turso Embedded Replicas**.
- نفّذ تغييرات المخطط الإنتاجية بنمط **`Expand-and-Contract`** على ثلاث مراحل لضمان صفر توقف أثناء Rolling Deployments.

**المصادر:** [`docs.rs/sqlx`](https://docs.rs/sqlx)، [`docs.rs/libsql`](https://docs.rs/libsql)، [Turso](https://github.com/tursodatabase/turso)، [`diesel.rs`](https://diesel.rs)، [`docs.rs/redb`](https://docs.rs/redb)، [SQLite WAL Docs](https://www.sqlite.org/wal.html) | **السابق:** [5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)](01c-graphql-in-rust-and-security.md) | **التالي:** [5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`](03-auth-oauth2-oidc-jwt-paseto.md) | **الدليل:** [دليل المستوى](./README.md)
