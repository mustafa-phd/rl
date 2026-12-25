# 5.2 قواعد البيانات والتخزين الموثوق: `sqlx`, `libsql` (Turso), `Diesel`, `redb`

تخزّن هياكل الذاكرة مثل `Vec` و `HashMap` بياناتك مؤقتًا وتتبخّر بمجرّد إغلاق الخادم؛ أما **قاعدة البيانات** فتمنحك جداول منظّمة ودائمة على القرص، ولغة استعلام موحّدة (`SQL`)، وضمانات ذرّية تحمي بياناتك عند التزامن أو الأعطال المفاجئة.

**خريطة الدرس:** برنامج عملي قصير يقرأ ويكتب في جدول `users` ← الجداول والمفاتيح والاستعلامات المعلَّمة ← إثبات عملي لحقن SQL ← دمج الجداول بـ `JOIN` ← الفهارس وخطة الاستعلام (`B-Tree`) ← المعاملات ومستويات العزل (`ACID` و `WAL` و `Drop`) ← منظومة قواعد البيانات في Rust ← ملحق التحصين المتقدّم للإنتاج.

## برنامجك الأول مع قاعدة بيانات في Rust

قبل الغوص في أي نظرية، لنشغّل برنامجًا حقيقيًا كاملًا يستخدم مكتبة **`libsql`** (محرّك SQLite الحديث غير المتزامن) لفتح قاعدة بيانات، إنشاء جدول `users`، إدراج صف واحد عبر معاملات مربوطة (`?1`, `?2`)، ثم استرجاعه وطباعة النتيجة الفعلية:

```rust
// [خارجي: يتطلب libsql و tokio = { version = "1", features = ["full"] }]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = libsql::Builder::new_local(":memory:").build().await?;
    let conn = db.connect()?;
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)", ()).await?;
    conn.execute("INSERT INTO users (name, role) VALUES (?1, ?2)", libsql::params!["Sara", "member"]).await?;
    let mut rows = conn.query("SELECT id, name, role FROM users WHERE name = ?1", libsql::params!["Sara"]).await?;
    if let Some(row) = rows.next().await? {
        let (id, name, role): (i64, String, String) = (row.get(0)?, row.get(1)?, row.get(2)?);
        println!("id={id}, name={name}, role={role}");
    }
    Ok(())
}
```

عند تنفيذ الاستعلام `SELECT id, name, role FROM users WHERE name = ?1` مع القيمة `"Sara"`، يعيد محرّك قاعدة البيانات الصف الفعلي التالي ويطبعه البرنامج:

```text
Query : SELECT id, name, role FROM users WHERE name = ?1   -- ?1 = "Sara"
Output: id=1, name=Sara, role=member
```

لاحظ ثلاث تفاصيل جوهرية في هذا البرنامج القصير: عرّفنا شكل البيانات بـ `CREATE TABLE`، ومرّرنا القيم منفصلة عبر `?1` و `?2` بدل دمجها نصيًا، ثم قرأنا الأعمدة بأنواع Rust صريحة (`i64` و `String`). لنفكّك كل فكرة من هذه الأفكار واحدةً تلو الأخرى.

---

## 1. الجداول، المفاتيح، والاستعلامات المعلَّمة (`?1` / `$1`)

القاعدة العلائقية (Relational Database) تنظّم البيانات في **جداول (Tables)**: كل **عمود (Column)** يحدّد خاصية ونوعها (مثل `name TEXT NOT NULL`)، وكل **صف (Row)** يمثّل سجلًا واحدًا (مثل مستخدم واحد). لكي تشير الصفوف إلى بعضها بلا تكرار ولا فوضى، نستخدم نوعَين من المفاتيح:

- **المفتاح الأساسي (`PRIMARY KEY`):** معرّف فريد لكل صف في الجدول (مثل `users.id`) لا يتكرر ولا يكون فارغًا (`NULL`).
- **المفتاح الأجنبي (`FOREIGN KEY`):** عمود في جدول ثانٍ (مثل `orders.user_id`) يشير إلى المفتاح الأساسي في الجدول الأول، فيرفض المحرّك إدراج طلب لمستخدم غير موجود أصلًا.

```sql
CREATE TABLE users (
    id   INTEGER PRIMARY KEY,
    name TEXT    NOT NULL
);

CREATE TABLE orders (
    id      INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    total   INTEGER NOT NULL
);
```

وعندما نمرّر قيمة من المستخدم داخل استعلام `SQL`، نستخدم **العناصر النائبة (`Placeholders`)** — وهي `?1, ?2` في SQLite/`libsql` أو `$1, $2` في PostgreSQL/`sqlx`. هذا يسمّى **الاستعلام المعلَّم (Parameterized Query)**، وهو يفصل **قالب الأمر (`SQL`)** عن **بيانات المستخدم** في قناتين مستقلتين تمامًا.

---

## مثال عملي: إثبات حقيقي لثغرة حقن SQL (`SQL Injection`)

لماذا يشدّد الجميع على الاستعلامات المعلَّمة؟ لأن دمج مدخل المستخدم نصيًا بـ `format!` يتيح للمهاجم إغلاق علامة الاقتباس وحقن شرط منطقي مثل `' OR '1'='1` فيتحوّل الاستعلام من البحث عن مستخدم واحد إلى **إرجاع كل صفوف الجدول**!

في البرنامج القابل للتشغيل التالي (بـ `std` فقط) نحاكي محرّك استعلام مصغّرًا على جدول `users` حقيقي لنثبت الفرق عمليًا: المسار المصاب بـ `format!` يعيد **3 صفوف غير مصرّح بها**، بينما المسار المعلَّم يبحث عن النص الحرفي ويعيد **0 صفوف**:

```rust
fn query_vulnerable(users: &[&str], input: &str) -> Vec<&'static str> {
    let sql = format!("SELECT name FROM users WHERE name = '{input}'");
    // المحرّك المصاب يحلّل النص المدموج؛ وجود "OR '1'='1'" يجعل الشرط صحيحًا لكل صف!
    if sql.contains("OR '1'='1'") {
        return users.iter().map(|&u| match u {
            "alice" => "alice", "bob" => "bob", _ => "admin",
        }).collect();
    }
    let prefix = "SELECT name FROM users WHERE name = '";
    let needle = sql.strip_prefix(prefix).and_then(|s| s.strip_suffix('\'')).unwrap_or("");
    users.iter().copied().filter(|&u| u == needle).map(|u| match u {
        "alice" => "alice", "bob" => "bob", _ => "admin",
    }).collect()
}

fn query_parameterized<'a>(users: &[&'a str], param: &str) -> Vec<&'a str> {
    // القالب ثابت و param يُقارَن كقيمة بيانات خام فقط — يستحيل تفسيره كأمر SQL
    users.iter().copied().filter(|&u| u == param).collect()
}

let table = ["alice", "bob", "admin"];
let attack = "' OR '1'='1";

let leaked = query_vulnerable(&table, attack);
let safe = query_parameterized(&table, attack);
println!("vulnerable_rows={} ({:?})", leaked.len(), leaked);
// vulnerable_rows=3 (["alice", "bob", "admin"])
println!("parameterized_rows={} ({:?})", safe.len(), safe);
// parameterized_rows=0 ([])
assert_eq!(leaked.len(), 3);
assert!(safe.is_empty());
```

لاحظ الفرق الحاسم: لم نكتفِ بالتحقق من نص الاستعلام، بل أثبتنا عمليًا أن المسار المصاب يسرّب صفوف `alice` و `bob` و `admin` كاملة، في حين يُغلق المسار المعلَّم الثغرة جذريًا ويعيد قائمة فارغة.

### خطأ قريب (Near-Miss): منع `format!` وقت الترجمة عبر `&'static str`

في Rust يمكننا جعل حقن SQL خطأ ترجمة لا خطأ تشغيل: إذا اشترطت دالة الاستعلام قالبًا من النوع `&'static str` (نص ثابت مكتوب في الشيفرة)، فسيرفض المترجم تمرير أي سلسلة مبنية ديناميكيًا بـ `format!` بخطأ `E0597`:

```rust
fn prepare(sql: &'static str) -> &'static str { sql }

// ❌ تمرير استعلام مبني بـ format! لدالة تشترط قالبًا ثابتًا &'static str
fn find_user(email: &str) {
    let dynamic_sql = format!("SELECT * FROM users WHERE email = '{email}'");
    let _ = prepare(&dynamic_sql); // E0597: `dynamic_sql` does not live long enough
}

find_user("sara@example.com");
```

**لماذا يفشل؟** لأن `dynamic_sql` كائن `String` محلي يُحرَّر عند نهاية الدالة ولا يعيش طوال عمر البرنامج `'static`؛ وبذلك يُجبرك المترجم على تمرير قالب ثابت وتمرير `email` كمعامل مربوط منفصل.

> **تنبيه أمني (القيم مقابل المُعرِّفات):** المعاملات المربوطة تحمي **القيم (`Values`)** فقط، لا **المُعرِّفات (`Identifiers`)** مثل اسم العمود أو اتجاه الفرز (`ORDER BY ASC/DESC`). إذا احتجت فرزًا ديناميكيًا، فقيّده حصرًا بقائمة سماح صريحة (`enum` + `match`) تترجم إلى نصوص `&'static str` ثابتة.

---

## 3. ربط الجداول بـ `JOIN` (`INNER JOIN` مقابل `LEFT JOIN`)

بعد فصل المستخدمين في جدول `users` وطلباتهم في جدول `orders`، نحتاج إلى تجميعهما معًا في استعلام واحد. لنفترض أن لدينا البيانات الفعلية التالية:

| `users.id` | `users.name` | `orders.id` | `orders.user_id` | `orders.total` |
| --- | --- | --- | --- | --- |
| `1` | `Sara` | `10` | `1` | `120` |
| `2` | `Omar` | `11` | `1` | `80` |
| `3` | `Lina` | — | *(لا توجد طلبات)* | — |

الفرق بين نوعَي الربط الأساسيين في SQL واضح ومباشر:
- **`INNER JOIN`:** يُرجع فقط الصفوف التي لها **تطابق في الجدولين معًا** (تختفي `Omar` و `Lina` لأن ليس لديهما طلبات).
- **`LEFT JOIN`:** يحتفظ **بكل صفوف الجدول الأيسر (`users`)**، ويضع `NULL` في أعمدة الجدول الأيمن (`orders`) لمن ليس لديه طلبات.

```sql
-- 1) INNER JOIN: المستخدمون الذين لديهم طلب واحد على الأقل
SELECT u.name, o.total
FROM users u
INNER JOIN orders o ON o.user_id = u.id;

-- 2) LEFT JOIN: جميع المستخدمين حتى من لم يطلب شيئًا بعد
SELECT u.name, o.total
FROM users u
LEFT JOIN orders o ON o.user_id = u.id;
```

إليك الناتج الفعلي لكل استعلام على الجدولين السابقين:

```text
INNER JOIN output:              LEFT JOIN output:
+------+-------+                +------+-------+
| name | total |                | name | total |
+------+-------+                +------+-------+
| Sara | 120   |                | Sara | 120   |
| Sara | 80    |                | Sara | 80    |
+------+-------+                | Omar | NULL  |
                                | Lina | NULL  |
                                +------+-------+
```

قاعدة عملية سريعة: استخدم **`INNER JOIN`** عندما تحتاج السجلات المترابطة فقط، واستخدم **`LEFT JOIN`** عندما تريد تقارير شاملة (مثل "كم طلبًا لكل مستخدم، بما في ذلك أصحاب الصفر طلب").

---

## 4. الفهارس (`B-Tree Indexes`) وخطة الاستعلام

بدون فهرس، عندما تطلب `SELECT * FROM orders WHERE user_id = 42` من جدول فيه مليون صف، يضطر محرّك قاعدة البيانات إلى قراءة **كل صف واحدًا تلو الآخر** فيما يُسمّى **المسح الكامل للجدول (`SCAN`)** بتعقيد زمني $O(N)$.

عندما تُنشئ **فهرسًا (`INDEX`)**، يبني المحرّك بنية **شجرة بحث متوازنة (`B-Tree`)** تحفظ قيم العمود مرتّبة مع مؤشّر مباشر إلى موقع الصف؛ فينخفض زمن البحث من $O(N)$ إلى $O(\log N)$ (نحو 20 خطوة فقط لمليون صف!):

```sql
CREATE INDEX idx_orders_user_id ON orders(user_id);

EXPLAIN QUERY PLAN
SELECT id, total FROM orders WHERE user_id = 42;
```

قارن مخرجات **`EXPLAIN QUERY PLAN`** قبل إنشاء الفهرس وبعده:

```text
قبل الفهرس : SCAN orders                                      -- O(N) يقرأ الجدول كاملًا
بعد الفهرس : SEARCH orders USING INDEX idx_orders_user_id (user_id=?) -- O(log N) قفز مباشر
```

**ترتيب الأعمدة في الفهرس المركَّب (`Composite Index`):** إذا أنشأت فهرسًا على عمودين `CREATE INDEX idx_orders_user_date ON orders(user_id, created_at)`، فإن شجرة `B-Tree` ترتّب أولًا بـ `user_id` ثم بـ `created_at` داخل كل مستخدم. لذلك:
- يستفيد من الفهرس أي استعلام يبحث بـ `WHERE user_id = ?` أو `WHERE user_id = ? AND created_at >= ?`.
- **لا يستفيد** منه استعلام يبحث بـ `WHERE created_at >= ?` وحده؛ لأن البحث في الفهرس المركّب يتبع **قاعدة البادئة اليسرى (`Leftmost Prefix Rule`)**، تمامًا مثل دليل الهاتف المرتّب بـ (المدينة، الاسم).

> **ثمن الفهرس:** كل فهرس يسرّع القراءة (`SELECT`) لكنه يُبطئ الكتابة (`INSERT`/`UPDATE`/`DELETE`) ويستهلك مساحة لأن المحرّك يحدّث الشجرة مع كل تعديل؛ لذلك افهرس الأعمدة التي تُستخدم فعليًا في `WHERE` و `JOIN` و `ORDER BY` فقط.

---

## 5. المعاملات (`Transactions`) ومستويات العزل (`ACID`)

تخيّل تحويل 100 ريال من حساب `Sara` إلى حساب `Omar`: هي عمليتا `UPDATE` منفصلتان (خصم ثم إضافة). لو انقطعت الكهرباء أو تعطل الخادم بين العمليتين، لضاع المال! هنا تأتي **المعاملة (`Transaction`)** التي تجمّع عدة عمليات داخل كتلة واحدة تبدأ بـ **`BEGIN`** وتنتهي إما بـ **`COMMIT`** (تثبيت الجميع معًا) أو **`ROLLBACK`** (التراجع عن الجميع معًا).

تقدّم المعاملات أربعة ضمانات تُعرف بـ **`ACID`**:
- **الذرّية (`Atomicity`):** إما أن تنجح جميع عمليات المعاملة معًا أو لا يُطبَّق أيّ منها.
- **الاتساق (`Consistency`):** تنتقل القاعدة من حالة سليمة تحترم القيود (`FOREIGN KEY`، `CHECK`، `NOT NULL`) إلى حالة سليمة أخرى.
- **العزل (`Isolation`):** لا ترى معاملةٌ تعديلاتٍ غير مكتملة لمعاملةٍ أخرى متزامنة معها.
- **الديمومة (`Durability`):** بعد عودة `COMMIT` بنجاح، تبقى البيانات محفوظة حتى لو انهار التطبيق.

### مستويات العزل الأربعة في SQL والظواهر التي تمنعها

كلما رفعت مستوى العزل زادت الحماية ضد تداخل القراءات والكتابات المتزامنة، لكن قد تزيد كلفة الأقفال أو التنافس. يلخّص الجدول التالي المستويات الأربعة القياسية في SQL:

| مستوى العزل (`Isolation Level`) | القراءة الوسخة (`Dirty Read`) | القراءة غير القابلة للتكرار (`Non-Repeatable Read`) | الصفوف الشبحية (`Phantom Read`) |
| --- | --- | --- | --- |
| **`Read Uncommitted`** | ممكنة | ممكنة | ممكنة |
| **`Read Committed`** *(افتراضي PostgreSQL)* | ممنوعة | ممكنة | ممكنة |
| **`Repeatable Read`** *(MVCC Snapshot)* | ممنوعة | ممنوعة | ممكنة *(ممنوعة في Postgres MVCC)* |
| **`Serializable`** | ممنوعة | ممنوعة | ممنوعة |

بإيجاز واضح: **القراءة الوسخة** تعني قراءة تعديل لم يُعتمد بـ `COMMIT` بعد؛ و**القراءة غير القابلة للتكرار** تعني تغيّر قيمة صف نفسه بين قراءتين داخل المعاملة نفسها؛ و**الصفوف الشبحية** تعني ظهور صفوف جديدة تطابق شرط `WHERE` نفسه عند إعادة الاستعلام داخل المعاملة.

### تزامن SQLite / `libsql`: وضع `WAL` و `BEGIN IMMEDIATE` و `MVCC`

تعمل قواعد PostgreSQL و `libsql` (في وضع `WAL`) بآلية **التحكم بتعدد الإصدارات (`MVCC`)**، حيث يقرأ كل قارئ **لقطة ثابتة (`Snapshot`)** دون أن يحجب الكاتب أو يُحجَب منه. في SQLite/`libsql`، نفّذ أوامر التهيئة التالية بهذا الترتيب المنضبط عند فتح كل اتصال:

1. **`PRAGMA busy_timeout = 5000;` أولًا (لكل اتصال):** ينتظر حتى 5 ثوانٍ عند تزاحم الأقفال بدل الفشل الفوري بـ `SQLITE_BUSY`؛ تأخيره بعد `WAL` يجعل تفعيل `WAL` نفسه يفشل فورًا عند التزامن.
2. **`PRAGMA foreign_keys = ON;` (لكل اتصال):** لأن SQLite يعطّل فحص المفاتيح الأجنبية افتراضيًا لكل اتصال جديد.
3. **`PRAGMA synchronous = NORMAL;` (لكل اتصال):** يقلّل كلفة `fsync` مع بقاء القاعدة سليمة ضد انهيار التطبيق (واختر `FULL` إن أردت متانة صارمة ضد انقطاع الكهرباء الفجائي).
4. **`PRAGMA journal_mode = WAL;` (دائم لملف القاعدة):** يكتب التعديلات في سجل `-wal` مستقل، فيسمح بقارئين متعددين متزامنين مع كاتب واحد.

**لماذا `BEGIN IMMEDIATE` بدل `BEGIN DEFERRED` عند الكتابة؟** المعاملة الافتراضية `BEGIN DEFERRED` تبدأ بقفل قراءة (`SHARED`) وتحاول الترقية لقفل كتابة (`RESERVED`) لاحقًا؛ فإذا قرأت معاملتان ثم حاولتا الترقية معًا يقع **اختناق ترقية (`Deadlock`)** ويرجع `SQLITE_BUSY` فورًا متجاهلًا `busy_timeout`! أما **`BEGIN IMMEDIATE`** فيحجز قفل الكتابة منذ البداية فتنتظر المعاملة الثانية بانتظام ثم تنجح.

> **تنبيه عزل الاتصال في `libsql`:** لا تشارك `libsql::Connection` واحدًا بلا قفل عبر مهام `async` متعددة لأن تداخل `.await` يخلط معاملاتها؛ استخدم مجمّع اتصالات لملف القاعدة (أو `tokio::sync::Mutex<Connection>` لقاعدة `:memory:`).

### التراجع التلقائي في Rust عبر `Drop` (`RAII Rollback`)

في Rust، لا تحتاج إلى تذكّر كتابة `ROLLBACK` يدويًا في كل فرع خطأ: تستهلك دالة `commit(self)` مقبض المعاملة بالملكية، فإذا خرجت الدالة مبكرًا عبر معامل `?` قبل `commit()`، تستدعي Rust دالة `Drop::drop` تلقائيًا للتراجع عن الكتابات المعلّقة:

```rust
struct TxLog { committed: Vec<&'static str>, rollbacks: usize }

struct WriteGuard<'a> { log: &'a mut TxLog, staged: Vec<&'static str>, committed: bool }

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

fn run_batch(log: &mut TxLog, items: &[&'static str]) -> Result<(), &'static str> {
    let mut tx = WriteGuard { log, staged: Vec::new(), committed: false };
    for &item in items { tx.stage(item)?; }
    tx.commit();
    Ok(())
}

let mut log = TxLog { committed: Vec::new(), rollbacks: 0 };
assert!(run_batch(&mut log, &["ok", ""]).is_err());
println!("after_err: committed={} rollbacks={}", log.committed.len(), log.rollbacks);
// after_err: committed=0 rollbacks=1
assert!(run_batch(&mut log, &["a", "b"]).is_ok());
println!("after_ok: committed={:?}", log.committed);
// after_ok: committed=["a", "b"]
```

قاعدة ذهبية: لا تضع `panic!` أو `unwrap()` داخل `Drop` أبدًا حتى لا يُجهَض البرنامج عند حدوث خطأ مزدوج (`Double-Panic`).

---

## 6. منظومة قواعد البيانات في Rust (أربع فئات متمايزة)

لا توجد مكتبة واحدة تناسب كل مشروع؛ توفّر منظومة Rust أربع مكتبات ناضجة لكلٍّ منها فلسفة واضحة وحالة استخدام محدّدة.

### 6.1 `sqlx`: استعلامات SQL صريحة بفحص وقت الترجمة (`async`)

تمنحك **`sqlx`** كتابة SQL صريح بالكامل فوق **PostgreSQL** و **MySQL** مع واجهة `async` (`tokio`)، بينما يفحص الماكرو `sqlx::query!` أسماء الأعمدة والأنواع وقابلية الفراغ (`Option<T>`) وقت الترجمة قبل تشغيل السطر الأول:

```rust
// [خارجي: يتطلب sqlx]
async fn fetch_user_name(pool: &sqlx::PgPool, uid: i64) -> Result<String, sqlx::Error> {
    let row = sqlx::query!("SELECT name FROM users WHERE id = $1", uid)
        .fetch_one(pool)
        .await?;
    Ok(row.name)
}
```

اختر **`sqlx`** لخدمات الويب غير المتزامنة مع PostgreSQL أو MySQL عندما تريد تحكّمًا كاملًا في SQL وأداءً متوقعًا بلا طبقة ORM ثقيلة.

### 6.2 `libsql` و Turso: SQLite حديث غير متزامن ونسخ طرفية مضمَّنة

تجمع **`libsql` / [Turso](https://github.com/tursodatabase/turso)** بين بساطة قاعدة SQLite المدمجة محليًا والمزامنة السحابية عبر **النسخ المضمَّنة (`Embedded Replicas`)**: تقرأ محليًا بزمن استجابة بالميكروثانية، وتوجّه الكتابات للخادم الأساسي، وتدعم صيغة **`RETURNING`** لإرجاع الصف المدرَج ذرّيًا في استعلام واحد:

```rust
// [خارجي: يتطلب libsql]
async fn insert_user(conn: &libsql::Connection, name: &str) -> libsql::Result<(i64, String)> {
    let mut rows = conn
        .query(
            "INSERT INTO users (name, role) VALUES (?1, 'member') RETURNING id, name",
            libsql::params![name],
        )
        .await?;
    let row = rows.next().await?.ok_or(libsql::Error::QueryReturnedNoRows)?;
    Ok((row.get(0)?, row.get(1)?))
}
```

اختر **`libsql` / Turso** للتخزين المدمج محليًا بواجهة `async` أو لبناء خدمات طرفية عالية القراءة مع مزامنة دورية (`db.sync().await`).

### 6.3 `Diesel`: باني استعلامات و `ORM` مقيّد بمخطط `schema.rs`

تحوّل **`Diesel`** جداول قاعدتك إلى أنواع Rust عبر ماكرو `diesel::table!` في ملف `schema.rs`، فتُركّب الاستعلامات برمجيًا عبر دوال `.filter(...)` و `.select(...)` مع تحقق محلي كامل وقت الترجمة دون حاجة لاتصال حيّ بالقاعدة:

```rust
// [خارجي: يتطلب diesel]
diesel::table! {
    users (id) { id -> BigInt, name -> Text }
}

fn fetch_diesel(conn: &mut diesel::PgConnection, uid: i64) -> diesel::QueryResult<String> {
    use diesel::prelude::*;
    users::table.filter(users::id.eq(uid)).select(users::name).first(conn)
}
```

اختر **`Diesel`** للأنظمة ذات النماذج العلائقية المتشعبة التي تحتاج إعادة استخدام شروط الاستعلام برمجيًا.

### 6.4 `redb`: مخزن مفتاح-قيمة (`ACID`) بلغة Rust نقية بلا تبعيات C

عندما لا تحتاج إلى SQL أصلًا، تمنحك **`redb`** مخزن **مفتاح-قيمة (`KV`)** مبنيًا على `B-Tree` داخل ملف واحد بضمانات `ACID` و `MVCC` وبـ **Rust نقي وصفر تبعيات C** (مع ترجمة متقاطعة نظيفة وقفل عملية واحدة للكاتب):

```rust
// [خارجي: يتطلب redb]
const USERS_KV: redb::TableDefinition<u64, &str> = redb::TableDefinition::new("users");

fn put_user(db: &redb::Database, uid: u64, name: &str) -> Result<(), redb::Error> {
    let tx = db.begin_write()?;
    { tx.open_table(USERS_KV)?.insert(uid, name)?; }
    tx.commit()?;
    Ok(())
}
```

### مقارنة سريعة بين الفئات الأربع

| الحزمة | الأسلوب | التزامن | متى تختارها؟ |
| --- | --- | --- | --- |
| **`sqlx`** | SQL صريح مفحوص وقت الترجمة (`query!`) | `async` (`tokio`) | خدمات خادم-عميل فوق PostgreSQL / MySQL |
| **`libsql` / Turso** | SQLite/libSQL محلي أو Embedded Replicas | `async` (`tokio`) | SQL مدمج محليًا أو قراءة طرفية فائقة السرعة |
| **`Diesel`** | ORM وباني استعلامات مقيّد بـ `schema.rs` | متزامن (`diesel-async`) | نماذج علائقية معقدة وتكوين شروط برمجي |
| **`redb`** | مخزن `KV` (B-Tree) بـ Rust نقي وصفر C | `ACID` (`MVCC`) | تخزين محلي بملف واحد سريع بلا SQL |

- **التطبيق العملي المرجعي:** راجع [`libsql_store.rs`](../examples/level-05-web-db/src/libsql_store.rs) (وضع `WAL` و `BEGIN IMMEDIATE` ومجمّع الاتصالات) و [`kv_store.rs`](../examples/level-05-web-db/src/kv_store.rs) (معاملات `redb`).
- **المختبر العملي (`Starter Lab`):** طبّق تمارين الاستعلام المعلَّم والمجمّع في [`sql_pool.rs`](../exercises/ex-05-web-db/src/sql_pool.rs) ومعاملات `libsql`/`ACID` في [`db_tx.rs`](../exercises/ex-05-web-db/src/db_tx.rs).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوّق الفهارس و `WAL` في أغلب الخدمات؟** لأن شجرة `B-Tree` تحوّل البحث من مسح خطي $O(N)$ إلى لوغاريتمي $O(\log N)$، ولأن `WAL` يفصل سجل الكتابة عن ملف القاعدة فيسمح للقراءات بمواصلة العمل بلا حجب.
- **أين تتوقف مزاياها؟** الفهارس الزائدة تُبطئ الكتابة وتستهلك مساحة، وملف `-wal` يعتمد على ذاكرة مشتركة محلية (`-shm`) فلا يعمل بأمان فوق أنظمة ملفات شبكية مثل **NFS**، كما أن `redb` يقفل الملف لعملية واحدة فقط ولا يُشارَك بين عدة عمليات متزامنة.

## خطأ شائع

- **الخطأ:** دمج مدخل المستخدم في SQL عبر `format!`، أو استخدام `OFFSET` في الترقيم على الجداول الضخمة (يمسح الصفوف بتعقيد خطي $O(N)$ وينجرف عند الإدراج المتزامن)، أو تفعيل `WAL` قبل `busy_timeout`، أو فتح معاملة كتابة بـ `BEGIN DEFERRED` على اتصال متزامن، أو وضع ملف SQLite/`WAL` على نظام ملفات شبكي مثل **NFS**.
- **التصحيح:** استخدم دائمًا المعاملات المربوطة (`?1` / `$1`) للقيم وقائمة سماح (`enum`) للمُعرِّفات، اعتمد الترقيم بالمفتاح (`WHERE id > $1 ORDER BY id LIMIT $2`)، طبّق `PRAGMA busy_timeout` أولًا ثم `WAL` و `BEGIN IMMEDIATE`، واضبط `acquire_timeout` و `statement_timeout` في مجمّع `sqlx`.

## توقّع النتيجة

لماذا تمنع دالة `try_checkout` استنزاف اتصالات قاعدة البيانات عند ذروة الحمل؟ توقّع المخرجات قبل فتح الإجابة:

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

سيطبع **`Ok(1) Ok(2) Err("pool exhausted")`**؛ سقف الاتصالات يمنع إغراق قاعدة البيانات ويجبر الخادم على الانتظار بمهلة محددة أو إرجاع `503`.
</details>

## تحدي

اكتب دالة `build_filter(min_age: Option<i64>, role: Option<&str>) -> (String, Vec<String>)` تبني شرط `WHERE` معلَّمًا بأرقام متسلسلة (`$1`, `$2`) دون حقن للقيم داخل النص، وتحقّق من حالتَي تمرير القيمتين معًا وتمرير قيمة واحدة فقط.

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

assert_eq!(
    build_filter(Some(21), Some("admin")),
    ("age >= $1 AND role = $2".into(), vec!["21".into(), "admin".into()])
);
assert_eq!(build_filter(None, Some("user")), ("role = $1".into(), vec!["user".into()]));
println!("parameterized builder ok");
// parameterized builder ok
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

بعد إتقان أساسيات الجداول والفهارس والمعاملات أعلاه، يغطّي هذا الملحق أربع آليات متقدّمة ستقابلها عند تشغيل قواعد بيانات Rust في بيئات إنتاجية حقيقية.

### 1. شواهد الأنواع `PhantomData` في `redb::TableDefinition<'a, K, V>`

كيف يحفظ `redb::TableDefinition<u64, &str>` اسم الجدول فقط في الذاكرة (`&'a str`) ومع ذلك يمنعك المترجم من تمرير مفتاح `&str` بدل `u64`؟ السرّ هو **`PhantomData<fn() -> (K, V)>`** — علامة نوع صفرية الحجم (`0` بايت) وغير مالِكة تشهد للمترجم بنوعي المفتاح والقيمة وقت الترجمة:

```rust
use std::marker::PhantomData;
use std::mem::size_of;

struct TableDef<'a, K, V>(&'a str, PhantomData<fn() -> (K, V)>);
impl<'a, K, V> TableDef<'a, K, V> {
    const fn new(name: &'a str) -> Self { Self(name, PhantomData) }
}

fn insert_kv<K, V>(t: TableDef<'_, K, V>, _k: K, _v: V) -> &'static str {
    let _ = t.0;
    "inserted"
}

const AUDIT_TABLE: TableDef<'static, u64, &str> = TableDef::new("audit_log");
assert_eq!(size_of::<TableDef<'static, u64, &str>>(), size_of::<&str>());
assert_eq!(insert_kv(AUDIT_TABLE, 1u64, "user.created"), "inserted");
```

إذا حاولت تمرير مفتاح نصي `&str` بدل `u64` إلى `AUDIT_TABLE`، يرفض المترجم الشيفرة فورًا بخطأ `E0308`:

```rust
use std::marker::PhantomData;
struct TableDef<'a, K, V>(&'a str, PhantomData<fn() -> (K, V)>);
fn insert_kv<K, V>(_t: TableDef<'_, K, V>, _k: K, _v: V) {}

const AUDIT_TABLE: TableDef<'static, u64, &str> = TableDef("audit_log", PhantomData);
// ❌ إدراج مفتاح نصي (&str) في جدول معرَّف بـ u64
insert_kv(AUDIT_TABLE, "wrong_key", "event"); // E0308: expected `u64`, found `&str`
```

### 2. القيود عالية الرتبة `for<'r>` (`HRTB`) في `sqlx`

عند كتابة دالة عامة تفكّ صفًا من الشبكة (`sqlx::FromRow<'r, PgRow>`)، تعيش بايتات الصف داخل مخزن **محلي داخل الدالة**. لو كتبت `fn decode<'a, T: Decode<'a>>` لاختار المتصل الخارجي `'a` أطول من المخزن المحلي ففشل الترجمة بـ `E0597`؛ أما القيد عالي الرتبة **`for<'r> DecodeHeader<'r>`** فيُخبر المترجم أن `T` يعمل مع **أي** عمر مؤقت `'r` ينشأ داخل الدالة:

```rust
trait DecodeHeader<'r>: Sized { fn decode(raw: &'r str) -> Option<Self>; }
#[derive(Debug, PartialEq, Eq)]
struct TenantHeader(String);
impl<'r> DecodeHeader<'r> for TenantHeader {
    fn decode(raw: &'r str) -> Option<Self> {
        raw.strip_prefix("x-tenant:").map(|v| Self(v.to_string()))
    }
}

fn decode_header<T: for<'r> DecodeHeader<'r>>(wire_bytes: &[u8]) -> Option<T> {
    let local_buf = String::from_utf8(wire_bytes.to_vec()).ok()?;
    T::decode(&local_buf)
}

assert_eq!(decode_header::<TenantHeader>(b"x-tenant:acme"), Some(TenantHeader("acme".into())));
```

ومقابلها الفاشل عند استبدال `for<'r>` بعمر `'a` يختاره المتصل (`E0597`):

```rust
trait DecodeHeader<'r>: Sized { fn decode(raw: &'r str) -> Option<Self>; }
struct Entry;
impl<'r> DecodeHeader<'r> for Entry { fn decode(_: &'r str) -> Option<Self> { Some(Entry) } }

// ❌ 'a يختارها المتصل خارج الدالة فلا يمكن استعارة local_buf المحلي
fn bad_decode<'a, T: DecodeHeader<'a>>(wire_bytes: &[u8]) -> Option<T> {
    let local_buf = String::from_utf8(wire_bytes.to_vec()).ok()?;
    T::decode(&local_buf) // E0597: `local_buf` does not live long enough
}
let _ = bad_decode::<Entry>(b"x");
```

### 3. البناء دون اتصال (`cargo sqlx prepare`) وترحيلات `Expand-and-Contract`

- **فحص `sqlx` في CI و Docker بلا قاعدة حيّة:** شغّل **`cargo sqlx prepare`** لتوليد مجلد `.sqlx/` وأدخله في Git، ثم اضبط **`SQLX_OFFLINE=true`** أثناء البناء، وأضف `cargo sqlx prepare --check` في خط CI لمنع انحراف الاستعلامات عن المخطط.
- **ترحيلات بلا توقف (`Expand-and-Contract`):** أثناء النشر المتدحرج (`Rolling Deploy`) تعمل النسخة القديمة `v1` والجديدة `v2` معًا؛ لذا لا تحذف عمودًا أو تُغيّر اسمه مباشرةً! طبّق ثلاث مراحل منفصلة:
  1. **التوسيع (`Expand`):** أضف العمود الجديد `full_name TEXT NULL` دون حذف `name`، وانشر `v2` التي تكتب في العمودين (`Dual-Write`).
  2. **الملء والتحويل (`Backfill & Switch`):** املأ الصفوف القديمة على دفعات صغيرة، وافرض `NOT NULL` بلا قفل طويل (في PostgreSQL 12–17: `CHECK (...) NOT VALID` ثم `VALIDATE CONSTRAINT` ثم `SET NOT NULL`؛ وفي PostgreSQL 18+: `NOT NULL ... NOT VALID` مباشرةً)، ثم انشر `v3` التي تعتمد على `full_name` فقط.
  3. **التقليص (`Contract`):** احذف العمود القديم `DROP COLUMN name` في ترحيل لاحق آمن.

### 4. المسؤولية المشتركة ومتانة `fsync`

| النموذج | الديمومة والنسخ | التشفير | مسؤولية مهندس Rust |
| --- | --- | --- | --- |
| **مدمج محليًا (`redb`)** | ملف `ACID` محلي بلا نسخ شبكي | تشفير القرص/التطبيق | القرص، النسخ الاحتياطي، التشفير، ومتانة `sync_all` |
| **Postgres مُدار (`sqlx`)** | نسخ Multi-AZ ونسخ احتياطي مُدار | TLS + تشفير KMS | المخطط (`Expand-and-Contract`)، المعاملات المربوطة، وأقل صلاحية |
| **طرفي متزامن (`libsql` / Turso)** | قراءة محلية (`Embedded Replicas`) ومزامنة | TLS + تشفير سحابي | `WAL`، `BEGIN IMMEDIATE`، توكنات بأقل صلاحية، وسياسة `db.sync()` |

تذكّر في التخزين المحلي على POSIX أن `write_all()` ينقل البايتات إلى ذاكرة النواة (`Page Cache`) فقط؛ لتحقيق استبدال ملف مقاوم لانقطاع الكهرباء، اكتب في ملف مؤقت ← استدعِ `tmp.sync_all()` (`fsync`) ← نفّذ `fs::rename(tmp, dst)` ← استدعِ `File::open(parent)?.sync_all()` لتثبيت مدخل الدليل.

---

- افصل قالب `SQL` الثابت عن بيانات المستخدم عبر الاستعلامات المعلَّمة (`?1` / `$1`) لمنع حقن SQL هيكليًا، وقيّد المُعرِّفات الديناميكية (`ORDER BY`) بقائمة سماح صريحة.
- افهم تكلفة القراءة عبر `EXPLAIN QUERY PLAN` (`SCAN` مقابل `SEARCH USING INDEX`) وقاعدة البادئة اليسرى للفهارس المركّبة، واختر مستوى العزل و `WAL` + `BEGIN IMMEDIATE` لحماية التزامن.
- اختر الأداة المناسبة للمهمة (`sqlx`، `libsql`/Turso، `Diesel`، أو `redb`)، وطبّق `Drop` للتراجع التلقائي و `Expand-and-Contract` للترحيلات بلا توقف في الإنتاج.

**المصادر:** [`docs.rs/sqlx`](https://docs.rs/sqlx)، [`docs.rs/libsql`](https://docs.rs/libsql)، [Turso](https://github.com/tursodatabase/turso)، [`diesel.rs`](https://diesel.rs)، [`docs.rs/redb`](https://docs.rs/redb)، [SQLite WAL Docs](https://www.sqlite.org/wal.html) | **السابق:** [5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)](01c-graphql-in-rust-and-security.md) | **التالي:** [5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`](03-auth-oauth2-oidc-jwt-paseto.md) | **الدليل:** [دليل المستوى](./README.md)
