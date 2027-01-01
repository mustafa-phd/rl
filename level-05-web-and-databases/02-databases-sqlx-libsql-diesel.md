# 5.2 قواعد البيانات والتخزين الموثوق: `sqlx`, `libsql` (Turso), `Diesel`, `redb`

هياكل الذاكرة مثل `Vec` و `HashMap` سريعة وبسيطة، لكنها **مؤقتة**: بمجرّد إغلاق الخادم أو انقطاع الكهرباء تتبخّر بياناتك بالكامل، وعندما يحاول عدة مستخدمين تعديلها معًا تقع في تضارب البيانات.

**قاعدة البيانات** تحلّ هاتين المشكلتين معًا: تحفظ بياناتك في جداول دائمة على القرص، وتمنحك لغة استعلام موحّدة (**`SQL`** — *Structured Query Language*)، وتفرض ضمانات ذرّية تحمي التعديلات المتزامنة من التلف.

**خريطة الدرس:** برنامج أول يقرأ ويكتب في جدول `users` ← الجداول والمفاتيح (`PRIMARY KEY` و `FOREIGN KEY`) ← الاستعلامات المعلَّمة ومنع حقن `SQL` ← دمج الجداول بـ `JOIN` ← الفهارس (`B-Tree`) وخطة الاستعلام ← المعاملات وضمانات `ACID` ← الظواهر التزامنية ومستويات العزل ← القراءة بلا حجب (التزامن متعدد النسخ وسجل الكتابة المسبقة و`BEGIN IMMEDIATE`) ← حراس دورة الحياة والرجوع التلقائي بـ `Drop` ← مكتبات Rust الأربع ← ملحق التحصين الإنتاجي.

## برنامجك الأول مع قاعدة بيانات في Rust

**المشكلة:** كيف يفتح تطبيق Rust قاعدة بيانات حقيقية وينشئ جدولًا ويُدرج صفًا ويسترجعه بأمان دون دمج نصوص عرضة للحقن؟

**التشبيه:** التعامل مع **`libsql`** (محرّك SQLite الحديث غير المتزامن) يشبه **ملف أرشيف رقمي منظّم**: تُنشئ الدرج أولًا (`CREATE TABLE`)، ثم تسلّم البيانات في استمارة منفصلة (`?1` و `?2`)، ثم تسترجع السجل بالأنواع الدقيقة؛ ويتوقف التشبيه لأن قاعدة `:memory:` هنا مؤقتة للتجربة، بينما تحفظ القاعدة الملفية بياناتك على القرص.

```rust
// [خارجي: يتطلب libsql و tokio = { version = "1", features = ["full"] }]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let conn = libsql::Builder::new_local(":memory:").build().await?.connect()?;
    conn.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)",
        (),
    )
    .await?;

    let insert_sql = "INSERT INTO users (name, role) VALUES (?1, ?2)";
    conn.execute(insert_sql, libsql::params!["Sara", "member"]).await?;

    let select_sql = "SELECT id, name, role FROM users WHERE name = ?1";
    if let Some(row) = conn.query(select_sql, libsql::params!["Sara"]).await?.next().await? {
        let id: i64 = row.get(0)?;
        let name: String = row.get(1)?;
        let role: String = row.get(2)?;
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

فصل قالب `SQL` الثابت عن قيم المستخدم عبر `?1` و`?2` يمنع المحرّك من تفسير أي مدخل كأمر `SQL`، بينما تحقّق قراءة الأعمدة بأنواع صريحة (`i64` و`String`) تطابق المخطط مبكرًا.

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
    users.iter().copied().filter(|&user| user == input).collect()
}

let table = ["alice", "bob", "admin"];
let leaked = query_vulnerable(&table, "' OR '1'='1");
println!("vulnerable_rows={} ({:?})", leaked.len(), leaked);
// vulnerable_rows=3 (["alice", "bob", "admin"])
```

دمج المدخل في جملة `SQL` عبر `format!` يسمح لـ `' OR '1'='1` بكسر حدود النص وتحويل شرط `WHERE` إلى صائب دائمًا، فتتسرّب جميع الصفوف الثلاثة بدلًا من رفض البحث.

ثانيًا، في **المسار المعلَّم** يُقارن المحرّك المدخل كقيمة بيانات خام فقط فيعيد **`0` صفوف**:

```rust
fn query_parameterized<'a>(users: &[&'a str], param: &str) -> Vec<&'a str> {
    // القالب ثابت و param يُقارَن كقيمة خام فقط — يستحيل تفسيره كأمر SQL
    users.iter().copied().filter(|&user| user == param).collect()
}

let table = ["alice", "bob", "admin"];
let safe = query_parameterized(&table, "' OR '1'='1");
println!("parameterized_rows={} ({:?})", safe.len(), safe);
// parameterized_rows=0 ([])
```

في المسار المعلَّم يبقى القالب ثابتًا وتُقارَن `param` كبيانات خام فقط، فيبحث المحرّك عن مستخدم اسمه الحرفي `' OR '1'='1` ويعيد `0` صفوف.

### خطأ قريب (Near-Miss): منع `format!` وقت الترجمة عبر `&'static str`

في Rust يمكنك تحويل هذا الفحص الأمني إلى خطأ ترجمة مستحيل التجاوز: إذا اشترطت دالة تحضير الاستعلام قالبًا من النوع `&'static str` (نص ثابت مكتوب في الشيفرة)، فسيرفض المترجم تمرير أي سلسلة مبنية ديناميكيًا بـ `format!` بخطأ `E0597`:

```rust
// ❌ تمرير استعلام مبني بـ format! لدالة تشترط قالبًا ثابتًا &'static str
fn prepare(sql: &'static str) -> &'static str {
    sql
}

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

## 4. المعاملات (`Transactions`) وضمانات `ACID`

**المشكلة:** تحويل 100 ريال من حساب `Sara` إلى حساب `Omar` يتطلب عمليتَي `UPDATE` منفصلتين؛ فإذا انهار الخادم بعد الخصم وقبل الإضافة اختفى المال من النظام.

**التشبيه:** **المعاملة (`Transaction`)** بين **`BEGIN`** و **`COMMIT`** تشبه **مظروفًا مختومًا يحتوي على قيدَي التحويل معًا**: إما أن يُعتمد المظروف بالكامل أو يُلغى بالكامل عبر **`ROLLBACK`**؛ ويتوقف التشبيه عند تزامن عشرات التحويلات في اللحظة نفسها، وهناك نحتاج مستويات العزل (`Isolation Levels`) و**التحكّم بالتزامن متعدد النسخ (`MVCC`)**.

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

تضمن `ACID` سلامة المعاملة الواحدة، لكن عند تشغيل معاملات كثيرة في اللحظة نفسها تبرز ظواهر تزامنية دقيقة تحدّد مستوى العزل الذي نختاره.

---

## 5. الظواهر التزامنية ومستويات العزل في `SQL`

**المشكلة:** عندما تعمل عدة معاملات معًا على الجداول نفسها، كيف نمنع معاملةً من قراءة بيانات غير مثبّتة أو رؤية أرقام متناقضة بين استعلامَين داخل المعاملة الواحدة؟

**التشبيه:** **مستوى العزل (`Isolation Level`)** يشبه **درجة الخصوصية في غرفة اجتماعات**: في المستوى الأدنى يسمع كل موظف مسوّدات غير معتمدة، وفي الأعلى يعمل كل موظف على نسخة مجمّدة من الملفات ثم يتفق الجميع على ترتيب نهائي واحد؛ ويتوقف التشبيه لأن رفع العزل يزيد كلفة الأقفال أو إعادة المحاولة عند التنازع.

تظهر ثلاث مشاكل تزامن دقيقة يجب فهمها قبل اختيار مستوى العزل:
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

والسؤال العملي التالي هو: كيف تنفّذ قواعد البيانات الحديثة هذا العزل دون أن تُوقف كل كتابةٍ جميعَ القراءات؟

---

## 6. القراءة بلا حجب: التحكّم بالتزامن متعدد النسخ (`MVCC`) وسجل الكتابة المسبقة (`WAL`) و`BEGIN IMMEDIATE`

**المشكلة:** لو كانت كل عملية كتابة توقف جميع القراءات، لانهار أداء أي موقع مزدحم؛ كما أن فتح معاملة كتابة بـ `BEGIN DEFERRED` في SQLite/`libsql` تحت التزامن يسبّب فشلًا فوريًا بـ `SQLITE_BUSY` متجاهلًا `busy_timeout`.

**التشبيه:** **التحكم بتعدد الإصدارات (`MVCC` — Multi-Version Concurrency Control)** و**سجل الكتابة المسبقة (`WAL` — Write-Ahead Logging)** يشبهان **لوحَي إعلانات**: يقرأ الزوار لقطة ثابتة من اللوح الأول بينما يكتب المحرّر تعديلاته في دفتر إلحاق مستقل (`-wal`) دون إغلاق القراءة؛ ويتوقف التشبيه عند تزامن كاتبَين في SQLite حيث يُسمح بكاتب واحد فقط في اللحظة الواحدة.

تكتب قواعد PostgreSQL و `libsql` عبر **`MVCC`** نسخة جديدة من الصف مع رقم إصدار دون مسح القديمة، فيقرأ كل قارئ **لقطة ثابتة (`Snapshot`)** من لحظة بداية معاملته، فلا القارئ يحجب الكاتب ولا الكاتب يحجب القارئ.

في SQLite/`libsql` يتحقق ذلك عبر وضع **`WAL`**: بدل الكتابة المباشرة فوق ملف `.db` الرئيسي، يُلحق الكاتب الصفحات المعدَّلة تتابعيًا في ملف `-wal` مستقل (وتُدمج دوريًا بعملية `Checkpoint`). عند فتح كل اتصال جديد في `libsql`، نفّذ أوامر التهيئة بهذا الترتيب المنضبط:

1. **`PRAGMA busy_timeout = 5000;` أولًا (لكل اتصال):** يجعل الاتصال ينتظر حتى 5 ثوانٍ عند تزاحم الأقفال بدل الفشل الفوري بـ `SQLITE_BUSY`؛ تأخيره بعد `WAL` يجعل تفعيل `WAL` نفسه يفشل فورًا عند التزامن.
2. **`PRAGMA foreign_keys = ON;` (لكل اتصال):** لأن SQLite يعطّل فحص المفاتيح الأجنبية افتراضيًا لكل اتصال جديد.
3. **`PRAGMA synchronous = NORMAL;` (لكل اتصال):** يقلّل كلفة `fsync` مع بقاء القاعدة سليمة ضد انهيار التطبيق (واختر `FULL` لحماية صارمة ضد انقطاع الكهرباء الفجائي).
4. **`PRAGMA journal_mode = WAL;` (دائم لملف القاعدة):** يفعّل القراءة المتزامنة مع كاتب واحد عبر سجل `-wal`.

**لماذا `BEGIN IMMEDIATE` بدل `BEGIN DEFERRED` عند الكتابة في وضع `WAL`؟** تأمّل هذا السيناريو الزمني الدقيق بين معاملتين متزامنتين (`Tx1` و `Tx2`) في وضع `WAL` (حيث القراء لا يحجبون الكاتب):

```text
في وضع WAL مع BEGIN DEFERRED (الافتراضي):       في وضع WAL مع BEGIN IMMEDIATE:
Tx1: BEGIN -> تقرأ (لقطة v1)                    Tx1: BEGIN IMMEDIATE (تحجز قفل الكتابة فورًا)
Tx2: BEGIN -> تقرأ (لقطة v1 نفسها)              Tx2: BEGIN IMMEDIATE (تنتظر عبر busy_timeout)
Tx1: UPDATE -> COMMIT (تُثبّت فورًا إلى v2!)    Tx1: UPDATE -> COMMIT (تُفرج عن القفل)
Tx2: UPDATE -> تعارض لقطة قديمة!                Tx2: تحصل على القفل بلقطة v2 -> UPDATE -> COMMIT!
     (تفشل فورًا بـ SQLITE_BUSY بلا انتظار!)
```

لاحظ الفرق الدقيق في وضع **`WAL`**: لا تنتظر `Tx1` المعاملة `Tx2` أبدًا لأن القراء لا يحجبون الكاتب؛ بل تُثبّت `Tx1` تعديلها فورًا وتنتقل القاعدة إلى الإصدار `v2`. عندما تحاول `Tx2` لاحقًا الترقية للكتابة انطلاقًا من لقطتها القديمة `v1`، يُجهضها المحرّك فورًا بـ **`SQLITE_BUSY`** متجاهلًا `busy_timeout`! أما **`BEGIN IMMEDIATE`** فيحجز قفل الكتابة منذ البداية فينتظر `Tx2` دوره بهدوء عبر `busy_timeout` ثم يقرأ أحدث لقطة ويكتب بنجاح.

> **تنبيه عزل الاتصال في `libsql`:** لا تشارك `libsql::Connection` واحدًا بلا قفل عبر مهام `async` متعددة لأن تداخل `.await` يخلط معاملاتها؛ استخدم مجمّع اتصالات لملف القاعدة (أو `tokio::sync::Mutex<Connection>` لقاعدة `:memory:`).

بعد ضبط تزامن القاعدة نفسها، نحتاج على جانب تطبيق Rust إلى ضمان عدم تسرّب المعاملات أو الأقفال أو فتحات الاتصال عند الخروج المبكر بـ `?`.

---

## 7. حراس دورة الحياة في Rust عبر `Drop` وتخصيص الموارد المرتبط بعمر الكائن (`RAII`)

**المشكلة:** في قواعد البيانات لا تقتصر الموارد المعرَّضة للتسرّب عند الخروج المبكر (`?`) أو الذعر (`panic`) على التراجع عن المعاملة فقط؛ بل تشمل ثلاثة موارد مترابطة: **المعاملة غير المعتمدة**، و**قفل الكتابة المحجوز (`BEGIN IMMEDIATE`)**، و**فتحة الاتصال المستعارة من المجمّع (`Pool`)**. نسيان تحرير أي واحد منها يترك قاعدة `libsql` معلّقة أو يستنزف المجمّع بالكامل.

**التشبيه (`RAII` — تحرير الموارد بربطها بعمر الكائن):** تخيّل ثلاث بطاقات وصول مغناطيسية في خزنة بنكية لا تُنسَخ (`!Copy` و`!Clone`) وتُعاد تلقائيًا عند مغادرة الغرفة:
1. **`AcidWriteTx` (حارس المعاملة):** يجمع التعديلات في منطقة تجهيز مؤقتة ويستهلك نفسه بالملكية عند الاعتماد النهائي؛ فإذا خرجت الدالة مبكرًا عبر `?` قبل الاعتماد، يُفرّغ `Drop::drop` التعديلات غير المعتمدة تلقائيًا (`ROLLBACK`).
2. **`LockGuard` (حارس قفل المعاملة):** يمسك قفل `SHARED` أو `RESERVED` لمعاملة `BEGIN DEFERRED`/`BEGIN IMMEDIATE` في `libsql`، وعند خروجه من النطاق يحرّر القفل ويرقّي الكاتب التالي في طابور الانتظار (`FIFO`) تلقائيًا دون أي `panic!`.
3. **`PoolGuard` (حارس فتحة المجمّع):** يحجز فتحة اتصال من مجمّع محدود السعة، وعند إسقاطه يُعيد الفتحة فورًا عبر طرح مشبَع (`saturating_sub(1)`) حتى لا تتسرب الاتصالات أبدًا.

**حدّ التشبيه:** تعمل دالة `Drop::drop` بشكل متزامن ولا تستطيع استدعاء `.await` مباشرةً، كما يُحظَر وضع `panic!` أو `unwrap()` داخلها (لأن ذعرًا ثانيًا أثناء تفكيك المكدس يُجهض العملية فورًا بـ `Double-Panic`).

إليك أولًا دورة حياة حارسي فتحة الاتصال وقفل الكتابة (`PoolGuard` و`LockGuard`) عند الخروج المبكر من النطاق:

```rust
use std::cell::Cell;

struct PoolGuard<'a> {
    active_slots: &'a Cell<usize>,
}

impl Drop for PoolGuard<'_> {
    fn drop(&mut self) {
        self.active_slots.set(self.active_slots.get().saturating_sub(1));
    }
}

struct LockGuard<'a> {
    writer_busy: &'a Cell<bool>,
}

impl Drop for LockGuard<'_> {
    fn drop(&mut self) {
        self.writer_busy.set(false);
    }
}

let active_slots = Cell::new(0usize);
let writer_busy = Cell::new(false);
{
    active_slots.set(1);
    let _pool_guard = PoolGuard { active_slots: &active_slots };
    writer_busy.set(true);
    let _lock_guard = LockGuard { writer_busy: &writer_busy };
    assert_eq!(active_slots.get(), 1);
    assert!(writer_busy.get());
}
println!("released: slots={}, writer_busy={}", active_slots.get(), writer_busy.get());
// released: slots=0, writer_busy=false
```

أما على مستوى المعاملة، فيربط حارس المعاملة الأفيني (`AcidWriteTx`) منطقة التجهيز المؤقتة بدالة تثبيت تستهلك الحارس بالملكية (`mut self`)، مع ترك تنفيذ `Drop` الفعلي للتمرين:

```rust
struct AcidWriteTx<'a> {
    committed_rows: &'a mut Vec<String>,
    staged: Vec<String>,
    committed: bool,
}

impl AcidWriteTx<'_> {
    fn stage_row(&mut self, row: &str) {
        self.staged.push(row.to_string());
    }

    fn finalize_commit(mut self) {
        self.committed_rows.append(&mut self.staged);
        self.committed = true;
    }

    fn rollback_uncommitted(&mut self) {
        if !self.committed {
            self.staged.clear();
        }
    }
}

let mut committed_rows = Vec::new();
{
    let mut aborted = AcidWriteTx {
        committed_rows: &mut committed_rows,
        staged: Vec::new(),
        committed: false,
    };
    aborted.stage_row("draft-uncommitted");
    aborted.rollback_uncommitted();
}
{
    let mut committed = AcidWriteTx {
        committed_rows: &mut committed_rows,
        staged: Vec::new(),
        committed: false,
    };
    committed.stage_row("order-101");
    committed.finalize_commit();
}
assert_eq!(committed_rows, vec!["order-101".to_string()]);
```

لاحظ كيف تتكامل الحراس الثلاثة بملكية Rust وحدها: أخذ `mut self` في `finalize_commit` يمنع استخدام `AcidWriteTx` بعد تثبيته، بينما يعيد `LockGuard::drop` و`PoolGuard::drop` قفل الكتابة وفتحة الاتصال تلقائيًا عند أي خروج مبكر بـ `?` *(وتجد سقوف السعة الإنتاجية المغلقة للذاكرة والطوابير في الملحق أدناه)*.

> **مختبر بداية عملي:** طبّق تنفيذ `Drop` وسقوف السعة المغلقة لكل من `LockCoordinator` و`LockGuard` و`AcidWriteTx` و`AcidKvLog` في [`exercises/ex-05-web-db/src/db_tx.rs`](../exercises/ex-05-web-db/src/db_tx.rs) وحارس `PoolGuard` في [`exercises/ex-05-web-db/src/sql_pool.rs`](../exercises/ex-05-web-db/src/sql_pool.rs).

---

## 8. منظومة قواعد البيانات في Rust (أربع فئات متمايزة)

**المشكلة:** لا يوجد محرّك أو مكتبة واحدة تناسب كل التطبيقات؛ فاختيار خادم `PostgreSQL` لتطبيق سطر أوامر محلي يضيف عبء تشغيل بلا مبرر، بينما اختيار مخزن مفتاح-قيمة لتقارير علائقية معقدة يعيد اختراع `JOIN` يدويًا.

**التشبيه:** اختيار مكتبة قاعدة البيانات في Rust يشبه **اختيار أداة التخزين المناسبة للمطبخ**: **`sqlx`** (استعلامات SQL صريحة) و **`Diesel`** (**مُخطِّط الكائنات العلائقي `ORM` — Object-Relational Mapping**) لخوادم مركزية كبيرة، و **`libsql`** لملف مدمج أو نسخ طرفية، و **`redb`** لخريطة مفتاح-قيمة (**`KV`**) فائقة السرعة؛ ويتوقف التشبيه لأنك قد تستخدم أكثر من فئة في النظام نفسه (مثل `PostgreSQL` للبيانات الأساسية و `redb` لتخزين مؤقت محلي).

### 8.1 `sqlx`: استعلامات SQL صريحة بفحص وقت الترجمة (`async`)

**التشبيه:** `sqlx::query!` يشبه **مدقّقًا لغويًا يراجع أوامر الطبخ أمام مخزن المطبخ الفعلي قبل فتح المطعم**، فيكتشف أي عمود مفقود أو نوع غير متطابق وقت الترجمة — وحدود التشبيه أنه يتطلب قاعدة تطوير حيّة أو ملف بيانات وصفية `.sqlx/` في بيئة البناء.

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

يكتشف `sqlx::query!` أخطاء صياغة `SQL` وتعارض أنواع الأعمدة (مثل توافق `uid: i64` مع `id`) وقت الترجمة لا وقت التشغيل؛ اختر `sqlx` لخدمات الويب غير المتزامنة فوق قواعد البيانات العلائقية (**PostgreSQL** أو **MySQL**) عندما تريد تحكّمًا كاملًا في `SQL` الصريح.

### 8.2 `libsql` و Turso: SQLite حديث غير متزامن ونسخ طرفية مضمَّنة

**التشبيه:** النسخة المضمَّنة في `libsql` تشبه **فرعًا محليًا للمكتبة يحتفظ بنسخة قراءة فورية على مكتبك بينما تُرسل التعديلات إلى الأرشيف المركزي وتُزامَن دوريًا** — وحدود التشبيه أن القراءات المحلية قد تسبق آخر كتابة بعيدة بلحظات حتى اكتمال `db.sync().await`.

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

يجمع `INSERT ... RETURNING id, name` الإدراج وقراءة المعرّف المولَّد في رحلة واحدة ذرّية، وتحوّل `.ok_or(libsql::Error::QueryReturnedNoRows)?` غياب الصف إلى خطأ صريح؛ اختر `libsql` للتخزين المدمج غير المتزامن أو القراءات الطرفية فائقة السرعة دون خادم PostgreSQL منفصل.

### 8.3 `Diesel`: باني استعلامات و `ORM` مقيّد بمخطط `schema.rs`

**التشبيه:** `Diesel` يشبه **مكعبات تركيب مرقّمة لا تسمح بوصل قطعتين غير متوافقتين أصلًا**، لأن ملف `schema.rs` يحوّل كل جدول وعمود إلى نوع Rust صارم — وحدود التشبيه أن الاستعلامات المتقدمة جدًا قد تتطلب كتابة SQL صريح خارج باني `Diesel`.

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

يحوّل `diesel::table!` المخطط إلى أنواع Rust محلية فلا يحتاج فحص الاستعلام إلى قاعدة حيّة وقت الترجمة؛ اختر `Diesel` للنماذج العلائقية المتشعبة التي تركّب شروط تصفية ديناميكية برمجيًا.

### 8.4 `redb`: مخزن مفتاح-قيمة (`ACID`) بلغة Rust نقية بأشجار `B-Tree` بنمط النسخ عند الكتابة

**التشبيه:** `redb` يشبه **دفتر فهرس مرتّب يُكتب في صفحات جديدة عند كل تعديل ثم يُبدّل المؤشر الرئيسي ذرّيًا**، فيقرأ القراء النسخة المستقرة بلا حجب — وحدود التشبيه أنه مخزن مفتاح-قيمة بلا استعلامات SQL أو عمليات `JOIN` علائقية.

أحيانًا لا تحتاج إلى `JOIN` ولا محلّل SQL أصلًا، بل تريد مجرد خريطة دائمة وسريعة على القرص (`Key -> Value`) مضمونة ضد الأعطال.

تمنحك **`redb`** قاعدة بيانات مفتاح-قيمة مدمجة مكتوبة بلغة **Rust نقية وصفر تبعيات C** داخل ملف واحد، تعتمد على **أشجار `B-Tree` بنمط النسخ عند الكتابة (`Copy-on-Write B-Trees`)**، وتوفّر **قراءات صفرية النسخ (`Zero-Copy Reads`)** بضمانات **`ACID`** ونموذج تزامن **كاتب واحد مع قراء متعددين (`Single-Writer / Multi-Reader MVCC`)**:

```rust
// [خارجي: يتطلب redb]
const USERS_KV: redb::TableDefinition<u64, &str> = redb::TableDefinition::new("users");

fn put_user(db: &redb::Database, uid: u64, name: &str) -> Result<(), redb::Error> {
    let tx = db.begin_write()?;
    {
        tx.open_table(USERS_KV)?.insert(uid, name)?;
    }
    tx.commit()?;
    Ok(())
}
```

يثبّت `USERS_KV` نوعَي المفتاح والقيمة وقت الترجمة، ويكفل النطاق الفرعي `{ ... }` إسقاط مقبض الجدول قبل `tx.commit()?` لتجنّب تعارض الاستعارة الحصرية مع `tx` وضمان تثبيت `ACID`.

### مقارنة سريعة بين الفئات الأربع

يُلخّص الجدول التالي الفروق الأساسية بين المكتبات الأربع من حيث أسلوب الاستعلام ونموذج التزامن والسيناريو الأنسب لكل منها:

| الحزمة | الأسلوب | التزامن | متى تختارها؟ |
| --- | --- | --- | --- |
| **`sqlx`** | SQL صريح مفحوص وقت الترجمة (`query!`) | `async` (`tokio`) | خدمات خادم-عميل فوق PostgreSQL / MySQL |
| **`libsql` / Turso** | SQLite/libSQL محلي أو Embedded Replicas | `async` (`tokio`) | SQL مدمج محليًا أو قراءة طرفية فائقة السرعة |
| **`Diesel`** | ORM وباني استعلامات مقيّد بـ `schema.rs` | متزامن (`diesel-async`) | نماذج علائقية معقدة وتكوين شروط برمجي |
| **`redb`** | مخزن `KV` بأشجار `Copy-on-Write B-Tree` وقراءات صفرية النسخ (Rust نقي) | `ACID` (كاتب واحد / قراء متعددون `MVCC`) | تخزين محلي مدمج بملف واحد سريع بلا SQL |

- **التطبيق العملي المرجعي:** راجع [`libsql_store.rs`](../examples/level-05-web-db/src/libsql_store.rs) (`LibsqlStore` مع وضع `WAL` و`BEGIN IMMEDIATE` ومجمّع الاتصالات) و[`kv_store.rs`](../examples/level-05-web-db/src/kv_store.rs) (`RedbAuditStore` وجدول `AUDIT_TABLE` ومعاملات `redb`).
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
#[derive(Debug, PartialEq, Eq)]
enum PoolCheckoutError {
    PoolExhausted,
}

struct ConnQuota {
    in_use: usize,
    limit: usize,
}
impl ConnQuota {
    fn try_checkout(&mut self) -> Result<usize, PoolCheckoutError> {
        if self.in_use >= self.limit {
            return Err(PoolCheckoutError::PoolExhausted);
        }
        self.in_use += 1;
        Ok(self.in_use)
    }
}
let mut quota = ConnQuota { in_use: 0, limit: 2 };
println!("{:?} {:?} {:?}", quota.try_checkout(), quota.try_checkout(), quota.try_checkout());
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Ok(1) Ok(2) Err(PoolExhausted)`**؛ سقف الاتصالات يمنع إغراق قاعدة البيانات ويجبر الخادم على الانتظار بمهلة محددة أو إرجاع `503`.
</details>

## تحدي

اكتب دالة `build_filter(min_age: Option<i64>, role: Option<&str>) -> (String, Vec<String>)` تبني شرط `WHERE` معلَّمًا بأرقام متسلسلة (`$1`, `$2`) دون حقن للقيم داخل النص، وتحقّق من حالتَي تمرير القيمتين معًا وتمرير قيمة واحدة فقط.

<details><summary>الحل المقترح</summary>

```rust
fn build_filter(min_age: Option<i64>, role: Option<&str>) -> (String, Vec<String>) {
    let mut clauses = Vec::new();
    let mut params = Vec::new();
    if let Some(age) = min_age {
        params.push(age.to_string());
        clauses.push(format!("age >= ${}", params.len()));
    }
    if let Some(role_name) = role {
        params.push(role_name.to_string());
        clauses.push(format!("role = ${}", params.len()));
    }
    (clauses.join(" AND "), params)
}

let (both_sql, both_params) = build_filter(Some(21), Some("member"));
assert_eq!(both_sql, "age >= $1 AND role = $2");
assert_eq!(both_params, vec!["21".to_string(), "member".to_string()]);

let (role_only_sql, role_only_params) = build_filter(None, Some("admin"));
assert_eq!(role_only_sql, "role = $1");
assert_eq!(role_only_params, vec!["admin".to_string()]);
```

ربط رقم العنصر النائب بـ `params.len()` يضمن تسلسلًا صحيحًا (`$1` ثم `$2` عند وجود الشرطين، أو `$1` فقط عند وجود `role` وحده) دون أن يدخل أي مدخل مستخدم إلى نص `SQL` نفسه.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

لا يكفي تحرير الموارد عند الإسقاط إذا كانت الجداول الداخلية لمنسّق الأقفال أو مخزن المفاتيح تقبل نموًا بلا سقف تحت الضغط، لذلك نفرض سقوف سعة مغلقة (`Fail-Closed Capacity Ceilings`):
- **سقوف منسّق الأقفال:** نفرض سقفًا للمعاملات النشطة (`max_active_txs`) وسقفًا لطابور الكُتّاب المنتظرين (`max_waiting_writers`) **قبل** حجز أي قفل أو إدراج في طابور `FIFO`، فيرتدّ الضغط العكسي فورًا بدل تضخم الجداول الداخلية.
- **سقف مخزن المفاتيح الذرّي:** نفرض سقفًا لعدد المفاتيح المخزّنة (`max_entries`)؛ فعند اعتماد دفعة كتابات نحسب صافي المفاتيح **الجديدة** فقط (تحديث مفتاح قائم لا يزيد الحجم)، وإذا تجاوز `entries.len() + net_new_keys > max_entries` تُرفض الدفعة بأكملها قبل تعديل أي مفتاح، فتحافظ المعاملة على ذرّية **الكل أو لا شيء**.

كما نُقلت بقية تفاصيل التحصين العميقة لقواعد البيانات في Rust إلى الدليل الموحّد: [**ملحق التحصين المتقدّم للإنتاج للمستوى 5**](./advanced-hardening.md).

يغطي ذلك القسم أربع ركائز إنتاجية مع أمثلة قابلة للتشغيل:
- **شواهد الأنواع `PhantomData` في `redb::TableDefinition`:** كيف يمنع المترجم خلط أنواع المفاتيح بصفر بايتات إضافية وقت التشغيل (`E0308`).
- **القيود عالية الرتبة `for<'r>` (`HRTB`) في `sqlx`:** فكّ صفوف الشبكة من مخازن محلية دون أخطاء عمر `E0597`.
- **البناء دون اتصال (`cargo sqlx prepare`) وترحيلات `Expand-and-Contract`:** النشر المتدحرج بلا توقف عبر مراحل التوسيع والملء والتقليص.
- **المسؤولية المشتركة ومتانة `fsync`:** استبدال الملفات المحلي المقاوم لانقطاع الكهرباء (`tmp.sync_all()` ← `fs::rename` ← `parent.sync_all()`).
- **نماذج صفوف `libsql`:** راجع [`examples/level-05-web-db/src/libsql_store/pool.rs`](../examples/level-05-web-db/src/libsql_store/pool.rs) (`Item` و`UserRow` و`UserOrderRow` و`LibsqlError`).

---

- افصل قالب `SQL` الثابت عن بيانات المستخدم عبر الاستعلامات المعلَّمة (`?1` / `$1`) لمنع حقن SQL هيكليًا، وقيّد المُعرِّفات الديناميكية (`ORDER BY`) بقائمة سماح صريحة.
- افهم تكلفة القراءة عبر `EXPLAIN QUERY PLAN` (`SCAN` مقابل `SEARCH USING INDEX`) وقاعدة البادئة اليسرى للفهارس المركّبة، واختر مستوى العزل و `WAL` + `BEGIN IMMEDIATE` لحماية التزامن.
- اختر الأداة المناسبة للمهمة (`sqlx`، `libsql`/Turso، `Diesel`، أو `redb` بأشجار Copy-on-Write B-Tree)، وراجع [دليل التحصين المتقدّم](./advanced-hardening.md) للترحيلات بلا توقف ومتانة `fsync`.

**المصادر:** [`docs.rs/sqlx`](https://docs.rs/sqlx)، [`docs.rs/libsql`](https://docs.rs/libsql)، [Turso](https://github.com/tursodatabase/turso)، [`diesel.rs`](https://diesel.rs)، [`docs.rs/redb`](https://docs.rs/redb)، [SQLite WAL Docs](https://www.sqlite.org/wal.html) | **السابق:** [5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)](01c-graphql-in-rust-and-security.md) | **التالي:** [5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`](03-auth-oauth2-oidc-jwt-paseto.md) | **الدليل:** [دليل المستوى](./README.md)
