# 5.2 قواعد البيانات والتخزين الموثوق: `sqlx`, `libsql` (Turso), `Diesel`, `redb`

هياكل الذاكرة مثل `Vec` و `HashMap` سريعة وبسيطة، لكنها **مؤقتة**: بمجرّد إغلاق الخادم أو انقطاع الكهرباء تتبخّر بياناتك بالكامل، وعندما يحاول عدة مستخدمين تعديلها معًا تقع في تضارب البيانات.

**قاعدة البيانات** تحلّ هاتين المشكلتين معًا: تحفظ بياناتك في جداول دائمة على القرص، وتمنحك لغة استعلام موحّدة (**`SQL`** — *Structured Query Language*)، وتفرض ضمانات ذرّية تحمي التعديلات المتزامنة من التلف.

**خريطة الدرس:** برنامج أول يقرأ ويكتب في جدول `users` ← الجداول والمفاتيح (`PRIMARY KEY` و `FOREIGN KEY`) ← الاستعلامات المعلَّمة ومنع حقن `SQL` ← دمج الجداول بـ `JOIN` ← الفهارس (`B-Tree`) وخطة الاستعلام ← المعاملات والعزل (`ACID` و `MVCC` و `WAL` و `Drop`) ← مكتبات Rust الأربع ← ملحق التحصين الإنتاجي.

## برنامجك الأول مع قاعدة بيانات في Rust

**المشكلة:** كيف يفتح تطبيق Rust قاعدة بيانات حقيقية وينشئ جدولًا ويُدرج صفًا ويسترجعه بأمان دون دمج نصوص عرضة للحقن؟

**التشبيه:** التعامل مع **`libsql`** (محرّك SQLite الحديث غير المتزامن) يشبه **ملف أرشيف رقمي منظّم**: تُنشئ الدرج أولًا (`CREATE TABLE`)، ثم تسلّم البيانات في استمارة منفصلة (`?1` و `?2`)، ثم تسترجع السجل بالأنواع الدقيقة؛ ويتوقف التشبيه لأن قاعدة `:memory:` هنا مؤقتة للتجربة، بينما تحفظ القاعدة الملفية بياناتك على القرص.

```rust
// [خارجي: يتطلب libsql و tokio = { version = "1", features = ["full"] }]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let conn = libsql::Builder::new_local(":memory:").build().await?.connect()?;
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)", ()).await?;
    let ins = "INSERT INTO users (name, role) VALUES (?1, ?2)";
    conn.execute(ins, libsql::params!["Sara", "member"]).await?;
    let q = "SELECT id, name, role FROM users WHERE name = ?1";
    if let Some(r) = conn.query(q, libsql::params!["Sara"]).await?.next().await? {
        let (id, name, role): (i64, String, String) = (r.get(0)?, r.get(1)?, r.get(2)?);
        println!("id={id}, name={name}, role={role}");
        // id=1, name=Sara, role=member
    }
    Ok(())
}
```

عند تنفيذ الاستعلام `SELECT id, name, role FROM users WHERE name = ?1` مع القيمة `"Sara"`، يعيد محرّك قاعدة البيانات الصف الفعلي التالي ويطبعه البرنامج:

```text
Query : SELECT id, name, role FROM users WHERE name = ?1   -- ?1 = "Sara"
Output: id=1, name=Sara, role=member
```

**ما يحدث خطوة خطوة:**
1. يفتح `libsql::Builder::new_local(":memory:")` قاعدة بيانات سريعة في الذاكرة ويُنشئ جدول `users` عبر `CREATE TABLE`.
2. تُرسل `INSERT` و `SELECT` قيم المستخدم منفصلةً عبر المعاملات المربوطة (`?1` و `?2`) بدل دمجها داخل نص `SQL`.
3. تقرأ `r.get(0)?` إلى `r.get(2)?` الأعمدة بأنواع Rust صريحة (`i64` و `String`) وتطبع `id=1, name=Sara, role=member`.

الآن سنبني الفهم العميق لكل فكرة من هذه الأفكار واحدةً تلو الأخرى.

---

## 1. الجداول والمفاتيح (`PRIMARY KEY` و `FOREIGN KEY`)

**المشكلة:** تدوين مبيعات متجرك في جدول واحد ضخم يكرّر اسم العميل وبريده في كل سطر طلب؛ فإذا غيّرت سارة اسمها في 500 سطر ونَسيت سطرًا واحدًا، أصبحت بياناتك متناقضة (**شذوذ التحديث `Update Anomaly`**).

**التشبيه:** **القاعدة العلائقية (`Relational Database`)** تشبه **دفترين منفصلين مربوطين برقم ملف**: دفتر للمستخدمين (`users`) ودفتر للطلبات (`orders`) يحمل كل سطر فيه رقم المستخدم فقط (`user_id`)؛ ويتوقف التشبيه لأن المحرّك يرفض آليًا تسجيل أي طلب برقم مستخدم غير موجود (**السلامة المرجعية**).

ولربط الجدولين بلا تكرار ولا أخطاء، نعتمد على مفتاحين:

- **المفتاح الأساسي (`PRIMARY KEY`):** هوية فريدة لا تتكرر ولا تقبل الفراغ (`NULL`) لكل صف في الجدول، مثل `users.id`.
- **المفتاح الأجنبي (`FOREIGN KEY`):** عمود في جدول ثانٍ (مثل `orders.user_id`) يشير إلى المفتاح الأساسي في الجدول الأول؛ فيرفض المحرّك تلقائيًا أي طلب يحمل `user_id` لمستخدم غير موجود أصلًا (ما يُعرف بـ **السلامة المرجعية**).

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

بهذا المخطط البسيط، يُحفظ اسم `Sara` في مكان واحد فقط داخل `users`، وتشير جميع طلباتها في `orders` إلى رقمها `user_id = 1`؛ فإذا تغيّر اسمها يتحدّث فورًا لكل طلباتها دون تكرار.

---

## مثال عملي: الاستعلامات المعلَّمة (`?1` / `$1`) وإثبات حقن SQL

**المشكلة:** دمج مدخل المستخدم داخل جملة `SQL` عبر `format!` يسمح لمهاجم بإدخال `' OR '1'='1` لإغلاق النص وتغيير منطق الاستعلام وتسريب كل صفوف الجدول.

**التشبيه:** **الاستعلام المعلَّم (`Parameterized Query`)** يشبه **استمارة تحويل بنكي مطبوعة بخانات مغلقة** لا يكتب العميل فيها إلا الاسم داخل الخانة المخصّصة، مقارنةً بورقة فارغة يكتب فيها العقد بنفسه فيضيف شرطًا لصالحه؛ ويتوقف التشبيه عند أسماء الأعمدة واتجاه الفرز (`ORDER BY`)، فهناك لا تعمل العناصر النائبة ونستخدم قائمة سماح صريحة (`enum`).

هناك طريقتان متناقضتان تمامًا لتمرير مدخل المستخدم إلى قاعدة البيانات:

1. **الدمج النصي الخطر (`format!`):** تبني جملة SQL كسلسلة نصية واحدة مثل `format!("SELECT name FROM users WHERE name = '{input}'")`.
2. **الاستعلام المعلَّم (`Parameterized Query`):** ترسل **قالب SQL الثابت** أولًا مع **عناصر نائبة (`Placeholders`)** — وهي `?1, ?2` في SQLite/`libsql` أو `$1, $2` في PostgreSQL/`sqlx` — ثم ترسل قيم المستخدم منفصلةً ليربطها المحرّك كبيانات خام فقط.

لماذا ينهار الدمج النصي فورًا أمام مهاجم؟ انظر إلى الجملة الناتجة عندما يُدخل المهاجم النص `' OR '1'='1` داخل `format!`:

```text
المدخل الخبيث  : ' OR '1'='1
الجملة المدموجة: SELECT name FROM users WHERE name = '' OR '1'='1'
                                                      ^^  ^^^^^^^^^
                                      يُغلق النص مبكرًا    شرط دائم الصواب (TRUE)!
```

أغلقت علامة الاقتباس الأولى نص البحث مبكرًا (`name = ''`)، ثم أضاف المهاجم شرطًا منطقيًا جديدًا (`OR '1'='1'`) يتحقّق لكل صف في الجدول!

أما في **الاستعلام المعلَّم** (`WHERE name = ?1`)، فإن المحرّك يحلّل بنية الاستعلام أولًا ويرى مقارنة مساواة واحدة، ثم يبحث عن مستخدم اسمه الحرفي هو `' OR '1'='1` — فلا يجد شيئًا.

أولًا، لنرَ بـ `std` كيف يسرّب المسار المصاب بـ `format!` **جميع الصفوف الثلاثة** عند إدخال `' OR '1'='1`:

```rust
fn query_vulnerable<'a>(users: &[&'a str], input: &str) -> Vec<&'a str> {
    let sql = format!("SELECT name FROM users WHERE name = '{input}'");
    if sql.contains("OR '1'='1'") {
        return users.to_vec(); // شرط WHERE يصبح صائبًا لكل صف!
    }
    users.iter().copied().filter(|&u| u == input).collect()
}

let table = ["alice", "bob", "admin"];
let leaked = query_vulnerable(&table, "' OR '1'='1");
println!("vulnerable_rows={} ({:?})", leaked.len(), leaked);
// vulnerable_rows=3 (["alice", "bob", "admin"])
```

ثانيًا، في **المسار المعلَّم** يُقارن المحرّك المدخل كقيمة بيانات خام فقط فيعيد **`0` صفوف**:

```rust
fn query_parameterized<'a>(users: &[&'a str], param: &str) -> Vec<&'a str> {
    // القالب ثابت و param يُقارَن كقيمة خام فقط — يستحيل تفسيره كأمر SQL
    users.iter().copied().filter(|&u| u == param).collect()
}

let table = ["alice", "bob", "admin"];
let safe = query_parameterized(&table, "' OR '1'='1");
println!("parameterized_rows={} ({:?})", safe.len(), safe);
// parameterized_rows=0 ([])
```

**ما يحدث خطوة خطوة:**
1. في `query_vulnerable`، يدمج `format!` المدخل داخل نص `sql` فتغلق علامة الاقتباس نص البحث ويصبح شرط `OR '1'='1'` صائبًا لكل الصفوف فتُسرَّب الصفوف الثلاثة.
2. في `query_parameterized`، يبقى القالب ثابتًا وتُقارن الدالة `u == param` كقيمة بيانات خام دون تفسيرها كأمر `SQL`.
3. يعيد المسار المعلَّم `parameterized_rows=0 ([])` لأن لا مستخدم اسمه الحرفي `' OR '1'='1`.

### خطأ قريب (Near-Miss): منع `format!` وقت الترجمة عبر `&'static str`

في Rust يمكنك تحويل هذا الفحص الأمني إلى خطأ ترجمة مستحيل التجاوز: إذا اشترطت دالة تحضير الاستعلام قالبًا من النوع `&'static str` (نص ثابت مكتوب في الشيفرة)، فسيرفض المترجم تمرير أي سلسلة مبنية ديناميكيًا بـ `format!` بخطأ `E0597`:

```rust
fn prepare(sql: &'static str) -> &'static str { sql }

// ❌ تمرير استعلام مبني بـ format! لدالة تشترط قالبًا ثابتًا &'static str
fn find_user(email: &str) {
    let dynamic_sql = format!("SELECT * FROM users WHERE email = '{email}'");
    let _ = prepare(&dynamic_sql); // E0597: `dynamic_sql` does not live long enough
}

find_user("sara@example.com");
```

**لماذا يفشل؟** لأن `dynamic_sql` كائن `String` محلي يُحرَّر عند نهاية الدالة ولا يعيش طوال عمر البرنامج `'static`؛ وبذلك يُجبرك المترجم على فصل القالب الثابت عن قيم المستخدم.

> **تنبيه أمني (القيم مقابل المُعرِّفات):** المعاملات المربوطة تحمي **القيم (`Values`)** فقط، ولا تعمل لأسماء الأعمدة أو اتجاه الفرز (`ORDER BY ASC/DESC`) المسماة **مُعرِّفات (`Identifiers`)**. إذا احتجت فرزًا ديناميكيًا، فقيّده حصرًا بقائمة سماح صريحة (`enum` + `match`) تترجم إلى نصوص `&'static str` ثابتة.

---

## 2. ربط الجداول بـ `JOIN` (`INNER JOIN` مقابل `LEFT JOIN`)

**المشكلة:** بعد فصل المستخدمين في جدول `users` وطلباتهم في جدول `orders`، كيف نعرض اسم كل مستخدم بجانب طلباته مع التحكم الدقيق في مصير المستخدمين الذين لم يطلبوا شيئًا بعد؟

**التشبيه:** **`INNER JOIN`** يشبه **قائمة الحضور الذين وقّعوا في دفترَي الاستلام والتسليم معًا**، بينما **`LEFT JOIN`** يشبه **قائمة جميع المدعوين مع ترك خانة «الهدية» فارغة (`NULL`) لمن لم يحضر**؛ ويتوقف التشبيه إذا كان للمستخدم عدة طلبات، حيث يتكرر اسمه في النتيجة بعدد طلباته.

لننظر إلى الجدولين منفصلين بوضوح:

```text
جدول users:                 جدول orders:
+----+------+               +----+---------+-------+
| id | name |               | id | user_id | total |
+----+------+               +----+---------+-------+
| 1  | Sara |               | 10 | 1       | 120   |
| 2  | Omar |               | 11 | 1       | 80    |
| 3  | Lina |               +----+---------+-------+
+----+------+
```

لاحظ أن `Sara` (`id = 1`) لديها طلبان (`120` و `80`)، بينما `Omar` (`id = 2`) و `Lina` (`id = 3`) لم يطلبا شيئًا بعد. السؤال الجوهري هو: **ماذا نفعل بـ `Omar` و `Lina` اللذين ليس لهما تطابق في `orders`؟**

- **`INNER JOIN` (التقاطع فقط):** يُبقي فقط الصفوف التي وُجد لها تطابق في **الجدولين معًا**. لذلك تظهر `Sara` مرتين (صف لكل طلب)، بينما يختفي `Omar` و `Lina` تمامًا.
- **`LEFT JOIN` (الاحتفاظ بالجدول الأيسر كاملًا):** يُبقي **كل صفوف `users`** حتى لو لم يكن لها طلبات، ويملأ أعمدة `orders` المفقودة بالقيمة **`NULL`** ("لا توجد قيمة").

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

قاعدة عملية سريعة: استخدم **`INNER JOIN`** عندما تحتاج السجلات المترابطة فقط (مثل طباعة الفواتير)، واستخدم **`LEFT JOIN`** عندما تبني تقارير شاملة (مثل "كم طلبًا لكل مستخدم، بمن فيهم أصحاب الصفر طلب" أو "المستخدمون الذين لم يشتروا أبدًا" عبر `WHERE o.id IS NULL`).

---

## 3. الفهارس (`B-Tree Indexes`) وخطة الاستعلام

**المشكلة:** البحث عن طلبات مستخدم واحد داخل جدول من مليون صف دون فهرس يجبر المحرّك على **المسح الكامل للجدول (`SCAN`)** بتعقيد خطي $O(N)$، مما يُبطئ الخادم بشدة.

**التشبيه:** **الفهرس (`INDEX`)** المبني على **شجرة بحث متوازنة (`B-Tree`)** يشبه **فهرسًا أبجديًا في نهاية كتاب من مليون سطر** يقفز بك مباشرةً إلى الصفحة المطلوبة في $O(\log N)$ (نحو 3–4 قراءات لصفحات القرص)؛ ويتوقف التشبيه لأن كل فهرس إضافي يُبطئ عمليات الكتابة (`INSERT`/`UPDATE`/`DELETE`) لأن الشجرة تتحدّث مع كل تعديل.

للتأكد من أن المحرّك يستخدم الفهرس فعلًا بدل التخمين، نستخدم أمر **`EXPLAIN QUERY PLAN`** كعدسة فحص:

```sql
CREATE INDEX idx_orders_user_id ON orders(user_id);

EXPLAIN QUERY PLAN
SELECT id, total FROM orders WHERE user_id = 42;
```

قارن مخرجات **`EXPLAIN QUERY PLAN`** قبل إنشاء الفهرس وبعده:

```text
قبل الفهرس : SCAN orders                                             -- O(N) يقرأ الجدول كاملًا
بعد الفهرس : SEARCH orders USING INDEX idx_orders_user_id (user_id=?) -- O(log N) قفز مباشر
```

### ترتيب الأعمدة في الفهرس المركَّب (`Composite Index`)

إذا كانت استعلاماتك تبحث غالبًا عن طلبات مستخدم محدد خلال فترة زمنية، فقد تُنشئ فهرسًا مركَّبًا على عمودين: `CREATE INDEX idx_orders_user_date ON orders(user_id, created_at)`. تُرتّب شجرة `B-Tree` هنا أولًا بـ `user_id` ثم بـ `created_at` داخل كل مستخدم — تمامًا مثل دليل هاتف مرتّب بـ `(المدينة، الاسم)`.

- يستفيد من الفهرس الاستعلام `WHERE user_id = ?` وكذلك `WHERE user_id = ? AND created_at >= ?`.
- **لا يستفيد** منه استعلام `WHERE created_at >= ?` وحده؛ لأن البحث في الفهرس المركّب يتبع **قاعدة البادئة اليسرى (`Leftmost Prefix Rule`)** (لا يمكنك استخدام دليل المدينة للبحث بالاسم وحده دون معرفة المدينة).
- **حدّ التشبيه:** بعكس الدليل الورقي الثابت، إذا استخدمت شرط نطاق (`>` أو `<`) على العمود الأول تتوقف الاستفادة من العمود الثاني في البحث، كما أن **كل فهرس يُبطئ الكتابة** (`INSERT`/`UPDATE`/`DELETE`) لأن المحرّك يحدّث الشجرة مع كل تعديل؛ لذا افهرس الأعمدة المستخدمة فعليًا في `WHERE` و `JOIN` و `ORDER BY` فقط.

---

## 4. المعاملات (`Transactions`) ومستويات العزل (`ACID`)

**المشكلة:** تحويل 100 ريال من حساب `Sara` إلى حساب `Omar` يتطلب عمليتَي `UPDATE` منفصلتين؛ فإذا انهار الخادم بعد الخصم وقبل الإضافة اختفى المال من النظام.

**التشبيه:** **المعاملة (`Transaction`)** بين **`BEGIN`** و **`COMMIT`** تشبه **مظروفًا مختومًا يحتوي على قيدَي التحويل معًا**: إما أن يُعتمد المظروف بالكامل أو يُلغى بالكامل عبر **`ROLLBACK`**؛ ويتوقف التشبيه عند تزامن عشرات التحويلات في اللحظة نفسها، وهناك نحتاج مستويات العزل (`Isolation Levels`) و `MVCC`.

إليك صيغة المعاملة الذرّية في `SQL`:

```sql
BEGIN;
UPDATE accounts SET balance = balance - 100 WHERE name = 'Sara';
UPDATE accounts SET balance = balance + 100 WHERE name = 'Omar';
COMMIT; -- لو حدث خطأ قبل هذا السطر ننفّذ ROLLBACK فيعود الرصيدان كما كانا
```

توفّر المعاملات أربعة ضمانات متكاملة تُعرف اختصارًا بـ **`ACID`**:
- **الذرّية (`Atomicity`):** الكل أو لا شيء؛ إما أن تُطبَّق جميع عمليات المعاملة معًا أو تُلغى كلها.
- **الاتساق (`Consistency`):** تنتقل القاعدة من حالة سليمة تحترم القيود (`FOREIGN KEY`، `CHECK`، `NOT NULL`) إلى حالة سليمة أخرى.
- **العزل (`Isolation`):** لا ترى معاملةٌ نتائجَ وسيطة غير مكتملة لمعاملةٍ أخرى تعمل في اللحظة نفسها.
- **الديمومة (`Durability`):** بمجرّد نجاح `COMMIT`، تصبح البيانات مكتوبة بأمان ولا تضيع إذا انهار التطبيق.

### الظواهر التزامنية الثلاث ومستويات العزل الأربعة في SQL

عندما تعمل عدة معاملات في الوقت نفسه، قد تظهر ثلاث مشاكل تزامن دقيقة يجب فهمها قبل اختيار مستوى العزل:
1. **قراءة البيانات غير المثبّتة (`Dirty Read`):** معاملة `B` تقرأ تعديلًا كتبته معاملة `A` ولم تُثبّته بـ `COMMIT` بعد؛ ثم تتراجع `A` بـ `ROLLBACK` فتكون `B` قد بَنَت قرارها على بيانات لم توجد أصلًا!
2. **القراءة غير القابلة للتكرار (`Non-Repeatable Read`):** معاملة `B` تقرأ رصيد `Sara` مرتين داخل المعاملة نفسها، وبين القراءتين تعدّله معاملة `A` وتُثبّته، فتجد `B` رقمين مختلفين للصف نفسه.
3. **الصفوف الشبحية (`Phantom Read`):** معاملة `B` تعدّ الطلبات التي تتجاوز 100 ريال مرتين، وبين المرتين تُدرج معاملة `A` طلبًا جديدًا وتُثبّته، فيظهر صف "شبحي" جديد لم يكن موجودًا في القراءة الأولى.

كلما رفعت **مستوى العزل (`Isolation Level`)** زادت الحماية ضد هذه الظواهر مقابل كلفة أعلى للأقفال أو إعادة المحاولة:

| مستوى العزل (`Isolation Level`) | قراءة البيانات غير المثبّتة (`Dirty Read`) | القراءة غير القابلة للتكرار (`Non-Repeatable Read`) | الصفوف الشبحية (`Phantom Read`) |
| --- | --- | --- | --- |
| **`Read Uncommitted`** | ممكنة | ممكنة | ممكنة |
| **`Read Committed`** *(افتراضي PostgreSQL)* | ممنوعة | ممكنة | ممكنة |
| **`Repeatable Read`** *(MVCC Snapshot)* | ممنوعة | ممنوعة | ممكنة *(ممنوعة في Postgres MVCC)* |
| **`Serializable`** | ممنوعة | ممنوعة | ممنوعة |

### كيف تعمل القواعد الحديثة بلا حجب؟ (`MVCC` و `WAL` و `BEGIN IMMEDIATE`)

لو كانت كل عملية كتابة توقف جميع القراءات، لانهار أداء أي موقع مزدحم. لذلك تستخدم قواعد PostgreSQL و `libsql` آلية **التحكم بتعدد الإصدارات (`MVCC` — Multi-Version Concurrency Control)**: يكتب الكاتب نسخة جديدة من الصف مع رقم إصدار دون مسح القديمة.

بذلك يقرأ كل قارئ **لقطة ثابتة (`Snapshot`)** من لحظة بداية معاملته، فلا القارئ يحجب الكاتب ولا الكاتب يحجب القارئ.

في SQLite/`libsql` يتحقق ذلك عبر وضع **سجل الكتابة المسبقة (`WAL` — Write-Ahead Logging)**: بدل الكتابة المباشرة فوق ملف `.db` الرئيسي، يُلحق الكاتب الصفحات المعدَّلة تتابعيًا في ملف `-wal` مستقل (وتُدمج دوريًا بعملية `Checkpoint`). عند فتح كل اتصال جديد في `libsql`، نفّذ أوامر التهيئة بهذا الترتيب المنضبط:

1. **`PRAGMA busy_timeout = 5000;` أولًا (لكل اتصال):** يجعل الاتصال ينتظر حتى 5 ثوانٍ عند تزاحم الأقفال بدل الفشل الفوري بـ `SQLITE_BUSY`؛ تأخيره بعد `WAL` يجعل تفعيل `WAL` نفسه يفشل فورًا عند التزامن.
2. **`PRAGMA foreign_keys = ON;` (لكل اتصال):** لأن SQLite يعطّل فحص المفاتيح الأجنبية افتراضيًا لكل اتصال جديد.
3. **`PRAGMA synchronous = NORMAL;` (لكل اتصال):** يقلّل كلفة `fsync` مع بقاء القاعدة سليمة ضد انهيار التطبيق (واختر `FULL` لحماية صارمة ضد انقطاع الكهرباء الفجائي).
4. **`PRAGMA journal_mode = WAL;` (دائم لملف القاعدة):** يفعّل القراءة المتزامنة مع كاتب واحد عبر سجل `-wal`.

**لماذا `BEGIN IMMEDIATE` بدل `BEGIN DEFERRED` عند الكتابة؟** تأمّل هذا السيناريو الزمني بين معاملتين متزامنتين (`Tx1` و `Tx2`):

```text
مع BEGIN DEFERRED (الافتراضي):                  مع BEGIN IMMEDIATE:
Tx1: BEGIN -> تقرأ (قفل SHARED)                 Tx1: BEGIN IMMEDIATE (تحجز قفل الكتابة فورًا)
Tx2: BEGIN -> تقرأ (قفل SHARED)                 Tx2: BEGIN IMMEDIATE (تنتظر بانتظام عبر busy_timeout)
Tx1: UPDATE -> تطلب الترقية لكتابة (تنتظر Tx2)   Tx1: UPDATE -> COMMIT (تُفرج عن القفل)
Tx2: UPDATE -> تطلب الترقية لكتابة -> Deadlock!  Tx2: تحصل على القفل -> UPDATE -> COMMIT (تنجح!)
     (يفشل المحرّك فورًا بـ SQLITE_BUSY!)
```

في `BEGIN DEFERRED` تبدأ المعاملتان بقفل قراءة ثم تتصادمان عند الترقية لقفل كتابة، فيُجهض المحرّك إحداهما فورًا متجاهلًا `busy_timeout`! أما **`BEGIN IMMEDIATE`** فيحجز نية الكتابة منذ السطر الأول فينظّم الطابور دون اختناق.

> **تنبيه عزل الاتصال في `libsql`:** لا تشارك `libsql::Connection` واحدًا بلا قفل عبر مهام `async` متعددة لأن تداخل `.await` يخلط معاملاتها؛ استخدم مجمّع اتصالات لملف القاعدة (أو `tokio::sync::Mutex<Connection>` لقاعدة `:memory:`).

### التراجع التلقائي في Rust عبر `Drop` (`RAII Rollback` — تحرير الموارد بربطها بعمر الكائن)

تخيّل **قفل أمان تلقائيًا على خزنة بنكية** يلغي التحويل تلقائيًا إذا غادر الموظّف الغرفة قبل الضغط على زر «تأكيد». في Rust، نستغل دالة **`Drop::drop`** لتحقيق ذلك تلقائيًا عند خروج المتغير من النطاق.

أولًا، نعرّف حارس المعاملة `TxGuard` الذي يسجّل تراجعًا (`ROLLBACK`) تلقائيًا في `Drop` إذا سقط قبل استدعاء `commit(self)`:

```rust
struct TxGuard<'a> { rollbacks: &'a mut usize, committed: bool }

impl Drop for TxGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            *self.rollbacks += 1; // تراجع تلقائي عند الخروج المبكر
        }
    }
}

let mut rollbacks = 0;
{ let _tx = TxGuard { rollbacks: &mut rollbacks, committed: false }; }
println!("after_early_exit: rollbacks={rollbacks}");
// after_early_exit: rollbacks=1
```

ثانيًا، عند استدعاء `commit(mut self)` بالملكية، يُثبَّت التغيير وتُضبَط الراية `committed = true` فلا ينفّذ `Drop` أي تراجع:

```rust
struct TxGuard<'a> { committed_count: &'a mut usize, done: bool }
impl TxGuard<'_> {
    fn commit(mut self) {
        *self.committed_count += 1;
        self.done = true;
    }
}
impl Drop for TxGuard<'_> {
    fn drop(&mut self) { assert!(self.done, "uncommitted tx would rollback"); }
}
let mut committed = 0;
let tx = TxGuard { committed_count: &mut committed, done: false };
tx.commit();
println!("after_commit: committed={committed}");
// after_commit: committed=1
```

**ما يحدث خطوة خطوة:**
1. في الشريحة الأولى، خرج `_tx` من النطاق `{ ... }` بينما `committed == false`، فاستدعى المترجم `Drop::drop` تلقائيًا وزاد عدّاد `rollbacks` إلى `1`.
2. في الشريحة الثانية، استهلكت `tx.commit()` الحارس بالملكية (`mut self`) وزادت `committed_count` وضبطت `self.done = true`.
3. عند انتهاء `commit`، يستدعي `Drop::drop` التحقق `assert!(self.done)` فينجح بلا تراجع، وتمنع الملكية إعادة استخدام `tx` بعد تثبيته.

قاعدة ذهبية: لا تضع `panic!` أو `unwrap()` داخل `Drop` أبدًا؛ لأن حدوث `panic` ثانٍ أثناء التراجع عن `panic` أول يُجهض البرنامج فورًا (`Double-Panic`).

---

## 5. منظومة قواعد البيانات في Rust (أربع فئات متمايزة)

**المشكلة:** لا يوجد محرّك أو مكتبة واحدة تناسب كل التطبيقات؛ فاختيار خادم `PostgreSQL` لتطبيق سطر أوامر محلي يضيف عبء تشغيل بلا مبرر، بينما اختيار مخزن مفتاح-قيمة لتقارير علائقية معقدة يعيد اختراع `JOIN` يدويًا.

**التشبيه:** اختيار مكتبة قاعدة البيانات في Rust يشبه **اختيار أداة التخزين المناسبة للمطبخ**: **`sqlx`** (استعلامات SQL صريحة) و **`Diesel`** (**مُخطِّط الكائنات العلائقي `ORM` — Object-Relational Mapping**) لخوادم مركزية كبيرة، و **`libsql`** لملف مدمج أو نسخ طرفية، و **`redb`** لخريطة مفتاح-قيمة (**`KV`**) فائقة السرعة؛ ويتوقف التشبيه لأنك قد تستخدم أكثر من فئة في النظام نفسه (مثل `PostgreSQL` للبيانات الأساسية و `redb` لكاش محلي).

### 5.1 `sqlx`: استعلامات SQL صريحة بفحص وقت الترجمة (`async`)

تسمح لك **`sqlx`** بكتابة SQL حقيقي صريح دون طبقة `ORM` تخفي الاستعلامات خلف الكواليس، مع واجهة `async` أصلية فوق `tokio`.

ميزتها الفريدة هي الماكرو **`sqlx::query!`** الذي يتصل بقاعدة التطوير (أو ملف `.sqlx/`) أثناء الترجمة ليتحقق من صحة صياغة `SQL` وأسماء الأعمدة وأنواعها وقابلية الفراغ (`Option<T>`) قبل تشغيل السطر الأول:

```rust
// [خارجي: يتطلب sqlx]
async fn fetch_user_name(pool: &sqlx::PgPool, uid: i64) -> Result<String, sqlx::Error> {
    let row = sqlx::query!("SELECT name FROM users WHERE id = $1", uid)
        .fetch_one(pool)
        .await?;
    Ok(row.name)
}
```

**ما يحدث خطوة خطوة:**
1. يتحقق الماكرو `sqlx::query!` وقت الترجمة من صياغة `SELECT name FROM users WHERE id = $1` ومن توافق نوع `uid: i64` مع العمود `id`.
2. تنفّذ `.fetch_one(pool).await?` الاستعلام غير المتزامن على حوض الاتصالات `PgPool` وتُعيد صفًا مجهّز الأنواع (`row.name: String`).
3. **متى تختارها؟** لخدمات الويب غير المتزامنة فوق **PostgreSQL** أو **MySQL** عندما تريد تحكّمًا كاملًا في SQL واكتشاف أخطاء المخطط قبل النشر.

### 5.2 `libsql` و Turso: SQLite حديث غير متزامن ونسخ طرفية مضمَّنة

تبني **`libsql` / [Turso](https://github.com/tursodatabase/turso)** على بساطة SQLite المدمجة داخل تطبيقك، لكنها تضيف واجهة `async` حديثة وميزة **النسخ المضمَّنة (`Embedded Replicas`)**: يحتفظ تطبيقك بنسخة محلية على القرص للقراءة بزمن استجابة بالميكروثانية، ويوجّه الكتابات إلى الخادم السحابي الأساسي مع مزامنة دورية (`db.sync().await`). كما تدعم **`RETURNING`** لإرجاع الصف المدرَج ذرّيًا في استعلام واحد:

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

**ما يحدث خطوة خطوة:**
1. تنفّذ `insert_user` استعلام `INSERT ... RETURNING id, name` مع ربط `name` عبر `libsql::params![name]` في رحلة واحدة ذرّية.
2. تستدعي `rows.next().await?` وتستخدم `.ok_or(libsql::Error::QueryReturnedNoRows)?` للتعامل الآمن مع غياب الصف، ثم تقرأ العمودين عبر `row.get(0)?` و`row.get(1)?`.
3. **متى تختارها؟** للتخزين المدمج محليًا بواجهة `async` أو لبناء خدمات طرفية عالية القراءة تحتاج استجابة فورية دون إدارة خادم Postgres منفصل.

### 5.3 `Diesel`: باني استعلامات و `ORM` مقيّد بمخطط `schema.rs`

تتبع **`Diesel`** فلسفة مختلفة: بدل فحص نصوص SQL أمام قاعدة حيّة، تولّد أداة `diesel_cli` ملف `schema.rs` يمثّل جداولك وأعمدتك كأنواع Rust عبر ماكرو `diesel::table!`. بذلك تبني استعلاماتك بتركيب دوال مثل `.filter(...)` و `.select(...)` مع فحص محلي صارم وقت الترجمة، وتستطيع إعادة استخدام أجزاء الشروط برمجيًا:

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

**ما يحدث خطوة خطوة:**
1. يولّد ماكرو `diesel::table!` وحدة `users` بأنواع Rust صريحة للأعمدة (`id -> BigInt` و`name -> Text`) تُفحص محليًا وقت الترجمة.
2. تركّب `fetch_diesel` الاستعلام برمجيًا عبر `.filter(users::id.eq(uid)).select(users::name)` ثم تنفّذه بـ `.first(conn)` لإرجاع `QueryResult<String>`.
3. **متى تختارها؟** للأنظمة ذات النماذج العلائقية المتشعبة التي تبني فلاتر ديناميكية متكررة وتفضّل فحص الأنواع محليًا دون الحاجة لقاعدة حيّة أثناء الترجمة.

### 5.4 `redb`: مخزن مفتاح-قيمة (`ACID`) بلغة Rust نقية بلا تبعيات C

أحيانًا لا تحتاج إلى `JOIN` ولا محلّل SQL أصلًا، بل تريد مجرد خريطة دائمة وسريعة على القرص (`Key -> Value`) مضمونة ضد الأعطال. تمنحك **`redb`** مخزن مفتاح-قيمة مبنيًا على شجرة **`B-Tree`** داخل ملف واحد بضمانات **`ACID`** و **`MVCC`**، ومكتوبًا بـ **Rust نقي وصفر تبعيات C** (ما يجعل الترجمة المتقاطعة نظيفة وسهلة، مع قفل عملية واحدة للكاتب):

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

**ما يحدث خطوة خطوة:**
1. يثبّت الثابت `USERS_KV` اسم الجدول `"users"` ونوعَي المفتاح (`u64`) والقيمة (`&str`) وقت الترجمة.
2. تفتح `db.begin_write()?` معاملة كتابة ذرّية، وتُدرج الزوج `(uid, name)` عبر `open_table(USERS_KV)?.insert(...)` داخل نطاق فرعي `{ ... }`.
3. يُغلق مقبض الجدول تلقائيًا عند نهاية النطاق الفرعي قبل استدعاء `tx.commit()?` لتثبيت الكتابة بضمانات `ACID`.

### مقارنة سريعة بين الفئات الأربع

يُلخّص الجدول التالي الفروق الأساسية بين المكتبات الأربع من حيث أسلوب الاستعلام ونموذج التزامن والسيناريو الأنسب لكل منها:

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

- **لماذا تتفوّق الفهارس و `WAL` في أغلب الخدمات؟** لأن شجرة `B-Tree` تحوّل البحث من مسح خطي $O(N)$ إلى لوغاريتمي $O(\log N)$، ولأن `WAL` و `MVCC` يفصلان سجل الكتابة عن القراءة فتواصل القراءات عملها بلا حجب.
- **أين تتوقف مزاياها؟** الفهارس الزائدة تُبطئ الكتابة وتستهلك مساحة، وملف `-wal` يعتمد على ذاكرة مشتركة محلية (`-shm`) فلا يعمل بأمان فوق أنظمة ملفات شبكية مثل **نظام الملفات الشبكي (`NFS` — Network File System)**، كما أن `redb` يقفل الملف لعملية واحدة فقط ولا يُشارَك بين عدة عمليات متزامنة.

## خطأ شائع

- **الخطأ:** دمج مدخل المستخدم في SQL عبر `format!`، أو استخدام `OFFSET` في الترقيم على الجداول الضخمة (يمسح الصفوف بتعقيد خطي $O(N)$ وينجرف عند الإدراج المتزامن)، أو تفعيل `WAL` قبل `busy_timeout`، أو فتح معاملة كتابة بـ `BEGIN DEFERRED` على اتصال متزامن، أو وضع ملف SQLite/`WAL` على نظام ملفات شبكي مثل **NFS**.
- **التصحيح:** استخدم دائمًا المعاملات المربوطة (`?1` / `$1`) للقيم وقائمة سماح (`enum`) للمُعرِّفات، اعتمد الترقيم بالمفتاح (`WHERE id > $1 ORDER BY id LIMIT $2`)، طبّق `PRAGMA busy_timeout` أولًا ثم `WAL` و `BEGIN IMMEDIATE`، واضبط `acquire_timeout` و `statement_timeout` في مجمّع `sqlx`.

## توقّع النتيجة

لماذا تمنع دالة `try_checkout` استنزاف اتصالات قاعدة البيانات عند ذروة الحمل؟ توقّع المخرجات قبل فتح الإجابة:

```rust
struct ConnQuota { in_use: usize, limit: usize }
impl ConnQuota {
    fn try_checkout(&mut self) -> Result<usize, &'static str> {
        if self.in_use >= self.limit {
            return Err("pool exhausted");
        }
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
    let mut clauses = Vec::new();
    let mut params = Vec::new();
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
let (q, p) = build_filter(Some(21), Some("u"));
assert_eq!((q.as_str(), p), ("age >= $1 AND role = $2", vec!["21".into(), "u".into()]));
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

بعد إتقان أساسيات الجداول والفهارس والمعاملات أعلاه، يغطّي هذا الملحق أربع آليات متقدّمة ستقابلها عند تشغيل قواعد بيانات Rust في بيئات إنتاجية حقيقية.

### 1. شواهد الأنواع `PhantomData` في `redb::TableDefinition<'a, K, V>`

كيف يحفظ `redb::TableDefinition<u64, &str>` اسم الجدول فقط في الذاكرة (`&'a str`) ومع ذلك يمنعك المترجم من تمرير مفتاح `&str` بدل `u64`؟ السرّ هو **`PhantomData<fn() -> (K, V)>`** — علامة نوع صفرية الحجم (`0` بايت) وغير مالِكة تشهد للمترجم بنوعي المفتاح والقيمة وقت الترجمة دون أن تحتل بايتًا واحدًا وقت التشغيل:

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

**شرح خطوةً بخطوة:**
1. يحمل `TableDef<'a, K, V>` اسم الجدول `&'a str` وعلامة `PhantomData<fn() -> (K, V)>` صفرية الحجم، فيتطابق حجمه تمامًا مع `&str` وقت التشغيل.
2. تُنشئ `const fn new` تعريف الجدول `AUDIT_TABLE` وقت الترجمة وتقيّد دالة `insert_kv` بنوعي المفتاح `u64` والقيمة `&str`.
3. يثبت الاختباران أن الصيغة صفرية الكلفة وأن الإدراج بالنوع المطابق ينجح فورًا.

إذا حاولت تمرير مفتاح نصي `&str` بدل `u64` إلى `AUDIT_TABLE`، يرفض المترجم الشيفرة فورًا بخطأ `E0308`:

```rust
use std::marker::PhantomData;
struct TableDef<'a, K, V>(&'a str, PhantomData<fn() -> (K, V)>);
fn insert_kv<K, V>(_t: TableDef<'_, K, V>, _k: K, _v: V) {}

const AUDIT_TABLE: TableDef<'static, u64, &str> = TableDef("audit_log", PhantomData);
// ❌ إدراج مفتاح نصي (&str) في جدول معرَّف بـ u64
insert_kv(AUDIT_TABLE, "wrong_key", "event"); // E0308: expected `u64`, found `&str`
```

**شرح خطوةً بخطوة:**
1. يُثبّت الثابت `AUDIT_TABLE` نوعَي الجدول عند `K = u64` و `V = &str` عبر علامة `PhantomData` صفرية الحجم.
2. عند استدعاء `insert_kv(AUDIT_TABLE, "wrong_key", "event")`، يستنتج المترجم أن المفتاح يجب أن يكون `u64` بينما القيمة الممرَّرة `&str`.
3. يرفض المترجم الشيفرة فورًا بخطأ عدم تطابق الأنواع `E0308` قبل تشغيل أي استعلام على القرص.

### 2. القيود عالية الرتبة `for<'r>` (`HRTB` — Higher-Ranked Trait Bounds) في `sqlx`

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

**شرح خطوةً بخطوة:**
1. يفرض القيد عالي الرتبة `T: for<'r> DecodeHeader<'r>` أن يقبل النوع `T` أي عمر مؤقت `'r` ينشأ داخل الدالة لا عمرًا يختاره المستدعي.
2. يُنشئ `decode_header` النص المحلي `local_buf` من البايتات الواردة ثم يمرّر مرجعًا له إلى `T::decode(&local_buf)` بأمان.
3. تفصل `TenantHeader::decode` البادئة `"x-tenant:"` وتُعيد القيمة المملوكة `"acme"` بعد انتهاء عمر المخزن المحلي.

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

**شرح خطوةً بخطوة:**
1. يُعلِن توقيع `bad_decode<'a, T: DecodeHeader<'a>>` أن المستدعي الخارجي هو من يختار العمر `'a`، ما يعني أن `'a` يمتدّ لما بعد انتهاء جسم الدالة.
2. يُنشأ المخزن المحلي `local_buf` داخل الدالة ويُسقَط فور عودتها، فلا يمكن استعارته بمرجع `&local_buf` بعمر `'a` الأطول منه.
3. يرفض مدقّق الاستعارة السطر `T::decode(&local_buf)` بالخطأ `E0597`، وهو ما يحلّه القيد عالي الرتبة `for<'r> DecodeHeader<'r>`.

### 3. البناء دون اتصال (`cargo sqlx prepare`) وترحيلات `Expand-and-Contract`

- **فحص `sqlx` في CI و Docker بلا قاعدة حيّة:** شغّل **`cargo sqlx prepare`** لتوليد مجلد `.sqlx/` وأدخله في Git، ثم اضبط **`SQLX_OFFLINE=true`** أثناء البناء، وأضف `cargo sqlx prepare --check` في خط CI لمنع انحراف الاستعلامات عن المخطط.
- **ترحيلات بلا توقف (`Expand-and-Contract`):** أثناء النشر المتدحرج (`Rolling Deploy`) تعمل النسخة القديمة `v1` والجديدة `v2` معًا؛ لذا لا تحذف عمودًا أو تُغيّر اسمه مباشرةً! طبّق ثلاث مراحل منفصلة:
  1. **التوسيع (`Expand`):** أضف العمود الجديد `full_name TEXT NULL` دون حذف `name`، وانشر `v2` التي تكتب في العمودين (`Dual-Write`).
  2. **الملء والتحويل (`Backfill & Switch`):** املأ الصفوف القديمة على دفعات صغيرة، وافرض `NOT NULL` بلا قفل طويل (في PostgreSQL 12–17: `CHECK (...) NOT VALID` ثم `VALIDATE CONSTRAINT` ثم `SET NOT NULL`؛ وفي PostgreSQL 18+: `NOT NULL ... NOT VALID` مباشرةً)، ثم انشر `v3` التي تعتمد على `full_name` فقط.
  3. **التقليص (`Contract`):** احذف العمود القديم `DROP COLUMN name` في ترحيل لاحق آمن.

### 4. المسؤولية المشتركة ومتانة `fsync`

يوضّح الجدول التالي توزيع مسؤوليات الديمومة والتشفير بينك وبين مزوّد الخدمة حسب نموذج النشر الذي تختاره (حيث **`KMS`** هي خدمة إدارة المفاتيح — *Key Management Service*):

| النموذج | الديمومة والنسخ | التشفير | مسؤولية مهندس Rust |
| --- | --- | --- | --- |
| **مدمج محليًا (`redb`)** | ملف `ACID` محلي بلا نسخ شبكي | تشفير القرص/التطبيق | القرص، النسخ الاحتياطي، التشفير، ومتانة `sync_all` |
| **Postgres مُدار (`sqlx`)** | نسخ Multi-AZ ونسخ احتياطي مُدار | تشفير النقل (`TLS`) + `KMS` | المخطط (`Expand-and-Contract`)، المعاملات المربوطة، وأقل صلاحية |
| **طرفي متزامن (`libsql` / Turso)** | قراءة محلية (`Embedded Replicas`) ومزامنة | TLS + تشفير سحابي | `WAL`، `BEGIN IMMEDIATE`، رموز وصول بأقل صلاحية، وسياسة `db.sync()` |

تذكّر في التخزين المحلي على أنظمة **واجهة نظام التشغيل المحمولة (`POSIX`)** أن `write_all()` ينقل البايتات إلى ذاكرة النواة (`Page Cache`) فقط؛ لتحقيق استبدال ملف مقاوم لانقطاع الكهرباء، اكتب في ملف مؤقت ← استدعِ `tmp.sync_all()` (`fsync`) ← نفّذ `fs::rename(tmp, dst)` ← استدعِ `File::open(parent)?.sync_all()` لتثبيت مدخل الدليل.

---

- افصل قالب `SQL` الثابت عن بيانات المستخدم عبر الاستعلامات المعلَّمة (`?1` / `$1`) لمنع حقن SQL هيكليًا، وقيّد المُعرِّفات الديناميكية (`ORDER BY`) بقائمة سماح صريحة.
- افهم تكلفة القراءة عبر `EXPLAIN QUERY PLAN` (`SCAN` مقابل `SEARCH USING INDEX`) وقاعدة البادئة اليسرى للفهارس المركّبة، واختر مستوى العزل و `WAL` + `BEGIN IMMEDIATE` لحماية التزامن.
- اختر الأداة المناسبة للمهمة (`sqlx`، `libsql`/Turso، `Diesel`، أو `redb`)، وطبّق `Drop` للتراجع التلقائي و `Expand-and-Contract` للترحيلات بلا توقف في الإنتاج.

**المصادر:** [`docs.rs/sqlx`](https://docs.rs/sqlx)، [`docs.rs/libsql`](https://docs.rs/libsql)، [Turso](https://github.com/tursodatabase/turso)، [`diesel.rs`](https://diesel.rs)، [`docs.rs/redb`](https://docs.rs/redb)، [SQLite WAL Docs](https://www.sqlite.org/wal.html) | **السابق:** [5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)](01c-graphql-in-rust-and-security.md) | **التالي:** [5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`](03-auth-oauth2-oidc-jwt-paseto.md) | **الدليل:** [دليل المستوى](./README.md)
