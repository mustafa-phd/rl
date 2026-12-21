# 11.2 قواعد البيانات و `ORM` والتخزين المدمج: `sqlx`, `rusqlite`, `Diesel`, `redb`

الوصول الآمن لقواعد البيانات في Rust يرتكز على **الاستعلامات المعلَّمة (Parameterized Queries)** لمنع **SQL Injection**، ومجمّع الاتصالات (**Connection Pool**)، والترحيلات (**Migrations**) عبر أربع فئات: **`sqlx`** (SQL مفحوص وقت الترجمة)، **`Diesel`** (ORM صارم الأنواع)، **`rusqlite`** (SQLite/SQL مدمجة)، و**`redb`** / **`sled`** (قواعد KV/ACID مدمجة بـ **Rust نقي** بلا تبعيات C).

## مثال عملي: نمذجة استعلام معلَّم آمن ضد SQL Injection

```rust
#[derive(Debug, PartialEq, Eq)]
enum SqlParam { Text(String), Int(i64) }

// فصل قالب SQL الثابت (&'static str) عن معاملات المستخدم يمنع SQL Injection وقت الترجمة!
struct PreparedQuery { sql: &'static str, params: Vec<SqlParam> }
impl PreparedQuery {
    fn new(sql: &'static str) -> Self { Self { sql, params: Vec::new() } }
    fn bind_text(mut self, v: &str) -> Self { self.params.push(SqlParam::Text(v.into())); self }
    fn bind_int(mut self, v: i64) -> Self { self.params.push(SqlParam::Int(v)); self }
}

fn main() {
    let q = PreparedQuery::new("SELECT id FROM users WHERE email = $1 AND active = $2")
        .bind_text("' OR '1'='1") // يُعامل كقيمة نصية بحتة وليس كأمر SQL!
        .bind_int(1);
    assert_eq!(q.params[0], SqlParam::Text("' OR '1'='1".into()));
    println!("safe sql={} | params={}", q.sql, q.params.len());
}
```

### الاستخدام الفعلي في `sqlx` و `rusqlite` و `Diesel` و `redb`

```rust
// [خارجي: يتطلب sqlx / rusqlite / diesel / redb حسب اختيار المشروع]
async fn fetch_sqlx(pool: &sqlx::PgPool, uid: i64) -> Result<String, sqlx::Error> {
    let row = sqlx::query!("SELECT name FROM users WHERE id = $1", uid).fetch_one(pool).await?;
    Ok(row.name)
}

fn fetch_sqlite(conn: &rusqlite::Connection, uid: i64) -> rusqlite::Result<String> {
    conn.query_row("SELECT name FROM users WHERE id = ?1", rusqlite::params![uid], |r| r.get(0))
}

fn fetch_diesel(conn: &mut diesel::PgConnection, uid: i64) -> diesel::QueryResult<String> {
    use diesel::prelude::*;
    users::table.filter(users::id.eq(uid)).select(users::name).first(conn)
}

const USERS_KV: redb::TableDefinition<u64, &str> = redb::TableDefinition::new("users");
fn put_redb(db: &redb::Database, uid: u64, name: &str) -> Result<(), redb::Error> {
    let tx = db.begin_write()?;
    { tx.open_table(USERS_KV)?.insert(uid, name)?; }
    tx.commit()?;
    Ok(())
}
```

> **حزمة عملية:** جرّب استعلامات `rusqlite` المعلَّمة ومعاملات `redb` ACID في [`examples/level-11-web-db`](../examples/level-11-web-db).

### خطأ قريب (Near-Miss)

```rust
fn prepare(sql: &'static str) -> &'static str { sql }
// ❌ تمرير استعلام مبني بـ format! (String ديناميكي) لدالة تشترط قالبًا ثابتًا &'static str
fn find_user(email: &str) {
    let dynamic_sql = format!("SELECT * FROM users WHERE email = '{email}'");
    let _ = prepare(&dynamic_sql); // E0597: `dynamic_sql` does not live long enough (مطلوب &'static str!)
}
fn main() { find_user("a@b.com"); }
```

**لماذا يفشل؟** اشتراط `&'static str` لقالب SQL يمنع تمرير سلاسل مجمّعة بـ `format!` وقت الترجمة، فيُجبر المطور على تمرير مدخلات المستخدم كمعاملات مربوطة (**Bound Parameters**) فقط.

## مقارنة حزم قواعد البيانات في Rust

| الحزمة | الأسلوب | التزامن | متى تختارها؟ |
| --- | --- | --- | --- |
| **`sqlx`** | SQL صريح مع فحص الأعمدة والأنواع وقت الترجمة (`query!`) | `async` (`tokio`) | خادم-عميل SQL (PostgreSQL/MySQL) بأمان وقت الترجمة |
| **`Diesel`** | ORM + باني استعلامات مقيّد بمخطط `schema.rs` | متزامن (`diesel-async`) | خادم-عميل SQL بنماذج علائقية معقدة وتكوين استعلامات |
| **`rusqlite`** | تغليف آمن لـ SQLite المدمجة (يرتبط بـ `libsqlite3` بلغة C) | متزامن سريع | تخزين محلي يحتاج **SQL كامل** و `JOIN` وفهارس علائقية |
| **`redb`** / `sled` | مخزن **KV/ACID** (B-Tree) بـ **Rust نقي** وصفر تبعيات C | متزامن ACID (MVCC) | تطبيقات محلية/موزعة تحتاج ملفًا واحدًا مقاومًا للأعطال بلا SQL ولا مترجم C (`redb` مستقر؛ `sled` تجريبي) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **متى تختار `redb` مقابل `rusqlite` مقابل `sqlx`/`Diesel`؟** اختر **`redb`** لتخزين KV/مفاتيح مرتّبة بملف واحد و**صفر تبعيات C** (ممتاز للترجمة المتقاطعة والأمان ضد ثغرات الذاكرة في C)، و**`rusqlite`** عند حاجتك لاستعلامات SQL محلية، و**`sqlx`/`Diesel`** لقواعد بيانات خادم-عميل متعددة العقد مع **Connection Pool** و **Migrations**.

## خطأ شائع

> **الخطأ:** استخدام `format!("... WHERE name = '{}'", user)` بحجة أن المدخل "موثوق"، أو فتح اتصال جديد لكل طلب.
> **التصحيح:** استخدم المعاملات المربوطة (`$1` / `?1`) **دائمًا بلا استثناء**، وشارك مجمّع اتصالات واحدًا (`Pool`).

## توقّع النتيجة

لماذا تمنع دالة `acquire` استنزاف اتصالات قاعدة البيانات عند ضغط عالٍ؟

```rust
struct Pool { active: usize, max: usize }
impl Pool {
    fn acquire(&mut self) -> Result<usize, &'static str> {
        if self.active >= self.max { return Err("pool exhausted"); }
        self.active += 1; Ok(self.active)
    }
}
fn main() { let mut p = Pool { active: 0, max: 2 }; println!("{:?} {:?} {:?}", p.acquire(), p.acquire(), p.acquire()); }
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Ok(1) Ok(2) Err("pool exhausted")`**؛ سقف الاتصالات يمنع إغراق قاعدة البيانات ويجبر الخادم على الانتظار بـ Timeout أو إرجاع `503`.
</details>

## تحدي

اكتب `build_filter(min_age: Option<i64>, role: Option<&str>) -> (String, Vec<String>)` تبني عبارة `WHERE` معلَّمة بأرقام متسلسلة (`$1`, `$2`) دون حقن للقيم في النص، واختبرها في `main`.

<details><summary>الحل المقترح</summary>

```rust
fn build_filter(min_age: Option<i64>, role: Option<&str>) -> (String, Vec<String>) {
    let (mut clauses, mut params) = (Vec::new(), Vec::new());
    if let Some(a) = min_age { params.push(a.to_string()); clauses.push(format!("age >= ${}", params.len())); }
    if let Some(r) = role { params.push(r.to_string()); clauses.push(format!("role = ${}", params.len())); }
    (clauses.join(" AND "), params)
}
fn main() {
    assert_eq!(build_filter(Some(21), Some("admin")), ("age >= $1 AND role = $2".into(), vec!["21".into(), "admin".into()]));
    assert_eq!(build_filter(None, Some("user")), ("role = $1".into(), vec!["user".into()]));
    println!("parameterized builder ok");
}
```

</details>

---

- اختر **`redb`** لـ KV/ACID بـ Rust نقي وصفر تبعيات C، و**`rusqlite`** لـ SQLite/SQL مدمج، و**`sqlx`/`Diesel`** لـ SQL خادم-عميل.
- افصل قالب SQL عن المدخلات عبر المعاملات المربوطة (`$1`/`?1`) دائمًا لمنع **SQL Injection**.
- شارك **Connection Pool** بسقف محدد وأدر تغييرات المخطط عبر **Migrations** منضبطة.

**المصادر:** `sqlx`, `rusqlite`, `diesel.rs`, `docs.rs/redb` | **السابق:** [11.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower`)](01b-grpc-tonic-and-tower-middleware.md) | **التالي:** [11.3 واجهات سطح المكتب: `Tauri`, `gtk-rs`, `relm`](03-desktop-gui-tauri-gtk-relm.md)
