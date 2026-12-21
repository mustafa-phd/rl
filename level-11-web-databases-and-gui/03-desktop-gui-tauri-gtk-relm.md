# 11.3 واجهات سطح المكتب: `Tauri` و `gtk-rs` و `relm`

بناء تطبيقات سطح مكتب أصلية بلغة Rust يتبع معماريتين رئيسيتين: **عزل الواجهة عن نواة Rust عبر حدود أوامر `IPC` مقيّدة بالأنواع** كما في **`Tauri`** (مع WebView أصلي للنظام)، أو **شجرة عناصر أصلية (`GTK4`)** مباشرة عبر **`gtk-rs`** أو بأسلوب **تفاعلي أحادي الاتجاه (`Model -> Update -> View`)** كما في **`relm` (`relm4`)**.

## مثال عملي: نمط `Model -> Msg -> Update` (`relm`) + حدود أوامر `IPC` (`Tauri`)

```rust
#[derive(Debug, Default)]
struct AppModel { count: i32, status: &'static str }
enum Msg { Increment, Reset, SaveRequested } // الواجهة لا تلمس الحالة الداخلية مباشرة أبدًا!

fn update(m: &mut AppModel, msg: Msg) -> &'static str {
    match msg {
        Msg::Increment => { m.count += 1; m.status = "dirty"; "ok" }
        Msg::Reset => { m.count = 0; m.status = "clean"; "ok" }
        Msg::SaveRequested => { m.status = "saved"; "persisted" }
    }
}
// بوابة IPC (نمط Tauri #[tauri::command]): قائمة بيضاء للأوامر فقط!
fn dispatch_ipc(m: &mut AppModel, cmd: &str) -> Result<&'static str, &'static str> {
    match cmd {
        "inc" => Ok(update(m, Msg::Increment)),
        "reset" => Ok(update(m, Msg::Reset)),
        "save" => Ok(update(m, Msg::SaveRequested)),
        _ => Err("E_UNKNOWN_CMD"),
    }
}
fn main() {
    let mut app = AppModel::default();
    assert_eq!((dispatch_ipc(&mut app, "inc"), dispatch_ipc(&mut app, "save")), (Ok("ok"), Ok("persisted")));
    assert!(dispatch_ipc(&mut app, "shell_exec").is_err());
    println!("count={} | status={}", app.count, app.status);
}
```

### مقتطف حقيقي: أمر `Tauri` وواجهة `gtk-rs` (`gtk4`) ومكوّن `relm4`

```rust
// [خارجي: يتطلب tauri = "2" أو gtk4 = "0.9" و relm4 = "0.9"]
use gtk4::prelude::*;
use relm4::prelude::*;

#[tauri::command]
fn read_metric(st: tauri::State<'_, std::sync::Mutex<i32>>) -> Result<i32, String> {
    Ok(*st.lock().map_err(|_| "poisoned")?)
}

fn build_gtk_window(app: &gtk4::Application) {
    let btn = gtk4::Button::with_label("حفظ");
    btn.connect_clicked(|_| println!("saved"));
    gtk4::ApplicationWindow::builder().application(app).title("App").child(&btn).build().present();
}

struct Counter { value: i32 }
#[derive(Debug)]
enum CounterMsg { Inc }
impl SimpleComponent for Counter {
    type Init = i32;
    type Input = CounterMsg;
    type Output = ();
    type Root = gtk4::Window;
    type Widgets = gtk4::Button;
    fn init_root() -> Self::Root { gtk4::Window::default() }
    fn init(init: i32, _root: Self::Root, _sender: ComponentSender<Self>) -> ComponentParts<Self> {
        ComponentParts { model: Self { value: init }, widgets: gtk4::Button::with_label("+1") }
    }
    fn update(&mut self, msg: CounterMsg, _sender: ComponentSender<Self>) {
        match msg { CounterMsg::Inc => self.value += 1 }
    }
}
```

### خطأ قريب (Near-Miss)

```rust
use std::rc::Rc;
struct GtkWidget(Rc<String>); // عناصر gtk-rs ليست Send لأن GTK يعمل على خيط الواجهة الرئيسي فقط!
// ❌ محاولة نقل كائن واجهة (!Send) إلى خيط خلفي مباشرة
fn main() { let btn = GtkWidget(Rc::new("Save".into())); std::thread::spawn(move || println!("{}", btn.0)); } // E0277
```

**لماذا يفشل؟** أدوات سطح المكتب (`GTK4`) تشترط تعديل العناصر على **خيط الواجهة الرئيسي** فقط؛ يمنع نظام أنواع Rust (`!Send`) نقل الـ Widget لخيط خلفي! نفّذ العمل الثقيل في خيط خلفي وأرسل **رسالة (`Msg`)** عبر قناة إلى خيط الواجهة.

## مقارنة أطر سطح المكتب في Rust

| الإطار | طبقة العرض | المعمارية والأنسب له |
| --- | --- | --- |
| **`Tauri`** | WebView أصلي للنظام (ثنائي صغير الحجم) | فصل واضح: واجهة أمامية + خلفية Rust آمنة عبر أوامر `IPC` وصلاحيات (Capabilities) |
| **`gtk-rs`** | عناصر **GTK4** أصلية بالكامل (ربط مباشر بـ GLib/GTK) | تطبيقات Linux/GNOME الأصلية مع تحكم كامل بشجرة العناصر |
| **`relm` (`relm4`)** | مبني فوق **`gtk-rs`** بنمط Elm (`Model -> Update -> View`) | تطبيقات GTK4 متوسطة وكبيرة لتجنب فوضى الإشارات و `Rc<RefCell<...>>` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **صلاحيات `IPC` في `Tauri v2`:** تقييد الأوامر المسموحة لكل نافذة (Capabilities / Least Privilege) يمنع استغلال نظام الملفات أو العمليات لو عُرض محتوى غير موثوق.
- **لا تحجب خيط الواجهة أبدًا:** أي عملية قرص أو شبكة متزامنة داخل `update` تجمّد النافذة؛ انقلها لمهمة غير متزامنة وأعد النتيجة كـ `Msg`.

## خطأ شائع

> **الخطأ:** تكديس `Rc<RefCell<State>>` داخل عشرات Callbacks في `gtk-rs` مما يسبّب ذعر استعارة مزدوجة (`BorrowMutError`) وقت التشغيل.
> **التصحيح:** استخدم تدفق رسائل أحادي الاتجاه (**`relm4`** أو قناة `mpsc`) بحيث تملك دالة `update` واحدة فقط حق تعديل الحالة (`&mut Model`).

## توقّع النتيجة

ماذا يطبع الكود بعد تنفيذ تسلسل رسائل `relm` التالي؟

```rust
enum Msg { Add(i32), Clamp(i32) }
fn update(v: &mut i32, msg: Msg) { match msg { Msg::Add(n) => *v += n, Msg::Clamp(m) => *v = (*v).min(m) } }
fn main() { let mut v = 5; for m in [Msg::Add(10), Msg::Clamp(12), Msg::Add(-2)] { update(&mut v, m); } println!("v={v}"); }
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`v=10`** (`5 -> 15 -> 12 -> 10`)؛ كل تغيّر في الحالة حتمي وسهل الاختبار بالوحدة دون تشغيل أي نافذة رسومية!
</details>

## تحدي

أضف إلى `AppModel` رسالة `Undo` تُرجع `count` لقيمته السابقة (`prev: Option<i32>`)، واختبر تسلسل `Increment -> Increment -> Undo` في `main`.

<details><summary>الحل المقترح</summary>

```rust
#[derive(Default)]
struct AppModel { count: i32, prev: Option<i32> }
enum Msg { Increment, Undo }
fn update(m: &mut AppModel, msg: Msg) {
    match msg {
        Msg::Increment => { m.prev = Some(m.count); m.count += 1; }
        Msg::Undo => if let Some(p) = m.prev.take() { m.count = p; },
    }
}
fn main() {
    let mut m = AppModel::default();
    for msg in [Msg::Increment, Msg::Increment, Msg::Undo] { update(&mut m, msg); }
    assert_eq!(m.count, 1);
    println!("count={}", m.count);
}
```

</details>

---

- اختر **`Tauri`** لحدود `IPC` آمنة وحجم ثنائي صغير، و**`gtk-rs`** لعناصر GTK4 الأصلية، و**`relm4`** لإدارة الحالة بنمط Elm.
- عناصر الواجهة (`!Send`) تبقى على خيط الواجهة الرئيسي؛ أرسل نتائج الخيوط الخلفية عبر رسائل (`Msg`).
- طبّق مبدأ أقل صلاحية (Allowlist) على أوامر `IPC` وافصل منطق `update` ليصبح قابلًا للاختبار بلا نوافذ.

**المصادر:** Tauri v2 Docs (`v2.tauri.app`), `gtk-rs` Book (`gtk-rs.org`), Relm4 Book (`relm4.org`) | **السابق:** [11.2 قواعد البيانات و ORM: `sqlx`, `rusqlite`, `Diesel`](02-databases-sqlx-rusqlite-diesel.md) | **التالي:** [خريطة الدورة الكاملة](../README.md)
