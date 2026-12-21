# 11.2 قواعد البيانات و `ORM`: `sqlx` و `rusqlite` و `Diesel`

الوصول الآمن لقواعد البيانات في Rust يرتكز على **الاستعلامات المعلَّمة (Parameterized Queries)** لمنع **SQL Injection** جذريًا، و**مجمّع الاتصالات (Connection Pool)** والترحيلات (**Migrations**)، مع ثلاثة خيارات رئيسية: **`sqlx`** (SQL مفحوص وقت الترجمة)، و**`rusqlite`** (SQLite مدمجة)، و**`Diesel`** (باني استعلامات و ORM صارم الأنواع).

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

### الاستخدام الفعلي في `sqlx` و `rusqlite` و `Diesel`

```rust
// [خارجي: يتطلب sqlx / rusqlite / diesel حسب اختيار المشروع]
// 1) sqlx (async + فحص SQL وقت الترجمة + Migrations):
//    sqlx::migrate!("./migrations").run(&pool).await?;
//    let row = sqlx::query!("SELECT id, name FROM users WHERE id = $1", uid).fetch_one(&pool).await?;
// 2) rusqlite (SQLite مدمجة بـ params![]):
//    conn.query_row("SELECT name FROM users WHERE id = ?1", rusqlite::params![uid], |r| r.get::<_, String>(0))?;
// 3) Diesel (ORM وباني استعلامات مقيّد بمخطط schema.rs):
//    users::table.filter(users::id.eq(uid)).select(users::name).first::<String>(&mut conn)?;
```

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
| **`sqlx`** | SQL صريح مع فحص الأعمدة والأنواع وقت الترجمة (`query!`) | `async` (`tokio`) | خدمات ويب حديثة تريد قوة SQL الكاملة مع أمان وقت الترجمة |
| **`rusqlite`** | تغليف آمن ومباشر لـ SQLite المدمجة | متزامن سريع | تطبيقات سطح المكتب، أدوات CLI، والتخزين المحلي |
| **`Diesel`** | ORM + باني استعلامات مقيّد بمخطط `schema.rs` | متزامن (`diesel-async`) | نماذج بيانات معقدة وتكوين استعلامات ديناميكية بأمان أنواع |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا Connection Pool (`PgPool` / `r2d2`) إلزامي؟** فتح اتصال TCP+TLS لكل طلب بطيء ويُنهك القاعدة؛ المجمّع يعيد استخدام الاتصالات ويفرض سقفًا (`max_connections`) كـ Backpressure.
- **الترحيلات (Migrations):** أدر تغييرات المخطط بملفات SQL مرقّمة (`sqlx migrate` / `diesel migration`) لضمان تطابق التطوير والإنتاج.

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

- اختر **`sqlx`** لـ SQL المفحوص وقت الترجمة مع `async`، و**`rusqlite`** لـ SQLite المدمجة، و**`Diesel`** لـ ORM صارم الأنواع.
- افصل قالب SQL عن المدخلات عبر المعاملات المربوطة (`$1`/`?1`) دائمًا لمنع **SQL Injection**.
- شارك **Connection Pool** بسقف محدد وأدر تغييرات الجداول عبر **Migrations** منضبطة.

**المصادر:** `sqlx` Docs, `rusqlite` Docs, Diesel Guide (`diesel.rs`) | **السابق:** [11.1 واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](01-web-apis-axum-hyper-reqwest.md) | **التالي:** [11.3 واجهات سطح المكتب: `Tauri`, `gtk-rs`, `relm`](03-desktop-gui-tauri-gtk-relm.md)
