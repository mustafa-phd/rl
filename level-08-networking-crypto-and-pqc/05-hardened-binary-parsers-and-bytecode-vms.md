# 8.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF`/`PE`) وآلات البايت كود الآمنة (`Bytecode VMs`)

تحليل ملفات تنفيذية غير موثوقة (**ELF** على Linux أو **PE** على Windows) أو تنفيذ بايت كود خارجي هو من أخطر أسطح الهجوم؛ في Rust نحصّن المحلّلات بالتحليل **الصفري النسخ (`&'a [u8]`)** مع `checked_add`/`split_at_checked`، ونحصّن **آلة البايت كود (VM)** بثلاثة سدود إجبارية: **سقف وقود (`fuel`)** ضد الحلقات اللانهائية، **سقف مكدس (`MAX_STACK`)** ضد فيضان المكدس، وحسابات **`checked_*`** ضد فيضان الأعداد.

## مثال عملي: محلّل ترويسة `ELF64` صفري النسخ + آلة بايت كود محصَّنة

```rust
#![forbid(unsafe_code)]

// 1) محلّل صفري النسخ لترويسة ELF64 (64 بايت) — يتحقق من Magic وClass (64-bit) وEndianness والحدود دون أي نسخ أو panic
#[derive(Debug, PartialEq, Eq)]
struct Elf64Header {
    is_little_endian: bool,
    machine: u16,
    entry_point: u64,
}

fn parse_elf64_header(raw: &[u8]) -> Option<Elf64Header> {
    let hdr = raw.get(..64)?;                          // ELF64 header = 64 بايت بالضبط
    if &hdr[0..4] != b"\x7fELF" { return None; }       // فحص البايتات السحرية (Magic)
    if hdr[4] != 2 { return None; }                    // Class 2 = 64-bit فقط
    let is_le = match hdr[5] { 1 => true, 2 => false, _ => return None };
    let read_u16 = |b: [u8; 2]| if is_le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) };
    let read_u64 = |b: [u8; 8]| if is_le { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) };
    let machine = read_u16(hdr[18..20].try_into().ok()?);
    let entry_point = read_u64(hdr[24..32].try_into().ok()?);
    Some(Elf64Header { is_little_endian: is_le, machine, entry_point })
}

// 2) آلة بايت كود محصَّنة: PushU8 = 1, Add = 2, Halt = 0
#[derive(Debug, PartialEq, Eq)]
enum VmErr { OutOfFuel, StackOverflow, StackUnderflow, IntOverflow, BadOpcode }

fn run_vm(code: &[u8], mut fuel: u32) -> Result<i64, VmErr> {
    const MAX_STACK: usize = 64;
    let mut stack: Vec<i64> = Vec::new();
    let mut ip = 0usize;
    while ip < code.len() {
        fuel = fuel.checked_sub(1).ok_or(VmErr::OutOfFuel)?; // سدّ ضد DoS بالحلقات اللانهائية
        match code[ip] {
            0 => return stack.pop().ok_or(VmErr::StackUnderflow),
            1 => {
                let imm = *code.get(ip + 1).ok_or(VmErr::BadOpcode)? as i64;
                if stack.len() >= MAX_STACK { return Err(VmErr::StackOverflow); }
                stack.push(imm);
                ip += 2;
            }
            2 => {
                let b = stack.pop().ok_or(VmErr::StackUnderflow)?;
                let a = stack.pop().ok_or(VmErr::StackUnderflow)?;
                stack.push(a.checked_add(b).ok_or(VmErr::IntOverflow)?); // سدّ ضد فيضان الأعداد
                ip += 1;
            }
            _ => return Err(VmErr::BadOpcode),
        }
    }
    Err(VmErr::BadOpcode)
}

fn main() {
    let mut elf = [0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; elf[5] = 1; // 64-bit Little-Endian
    elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // x86_64
    elf[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
    let parsed = parse_elf64_header(&elf).unwrap();

    // برنامج: Push 10, Push 32, Add, Halt => 42
    let res = run_vm(&[1, 10, 1, 32, 2, 0], 100);
    println!("ELF={parsed:?} | VM={res:?}");
}
```

> **تطبيق عملي قابل للتشغيل:** استعرض محلّلات `ELF64`/`PE` الصفرية النسخ وآلة البايت كود المحصَّنة وأهداف التراجع العشوائي تحت `#![forbid(unsafe_code)]` في [`src/binary_vm.rs`](../examples/level-08-crypto-pqc/src/binary_vm.rs) ضمن حزمة [`level-08-crypto-pqc`](../examples/level-08-crypto-pqc/) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-08-crypto-pqc`

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة فهرسة شريحة &[u8] مباشرةً بإزاحة u64 مقروءة من ترويسة ELF/PE
fn read_section(file: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let end = offset + size;
    file.get(offset..end) // خطأ ترجمة E0277: فهارس الشرائح يجب أن تكون usize وليست u64!
}

fn main() {}
```

**لماذا يفشل؟** تحويل `u64` إلى `usize` بـ `as usize` خطير على الأنظمة 32-bit لأنه يقتطع البتات العليا (**Integer Truncation**)؛ الصواب هو التحويل الآمن **`usize::try_from(offset).ok()?`** ثم **`start.checked_add(len)?`** قبل `file.get(start..end)`.

## مقارنة هياكل الصيغ التنفيذية ودفاعات الـ VM

| المكوّن | التوقيع السحري (Magic) والخطر الأكبر | التحصين الإجباري في Rust |
| --- | --- | --- |
| **ELF (Linux/Unix)** | `\x7FELF`؛ جداول المقاطع (`e_shoff + e_shentsize * e_shnum`) عرضة لفيضان `u64` | `checked_mul` + `checked_add` + `usize::try_from` + `slice.get()` |
| **PE (Windows)** | `MZ` ثم مؤشر `e_lfanew` إلى `PE\0\0`؛ إزاحة `e_lfanew` قد تشير خارج الملف | فحص `e_lfanew` بـ `checked_add(4)` ثم `get(off..end)` دون أي فهرسة مباشرة |
| **آلة البايت كود (VM)** | حلقات لا نهائية، تعمّق المكدس، قفزات لعناوين خاطئة، وفيضان حسابي | **`fuel` (عداد خطوات)** + **`MAX_STACK`** + `checked_add/sub/mul` + `code.get(ip)` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نرفض `unsafe` وتحويل المؤشرات (`*(ptr as *const ElfHeader)`) في المحلّلات الأمنية؟** لأن الملف الخارجي غير محاذٍ في الذاكرة وقد يحوي قيمًا غير صالحة لـ `enum`/`bool` (UB فوري!)؛ القراءة الصريحة بـ `from_le_bytes` سريعة جدًا (يُحسّنها LLVM لتعليمة حمل واحدة) وآمنة 100% بـ `#![forbid(unsafe_code)]`.
- **متى تحتاج مكتبة جاهزة؟** لتحليل ELF/PE/Mach-O كامل في الإنتاج استخدم حزمًا مدقَّقة ومفحوصة بـ Fuzzing مثل **`object`** أو **`goblin`**، مع تفعيل حدود الحجم قبل تمرير البايتات.

## خطأ شائع

> **الخطأ:** حساب `let end = offset as usize + size as usize;` عند قراءة مقطع من ملف ELF أو PE.
> **التصحيح:** التحويل بـ `as` يقتطع الأرقام الكبيرة صمتًا، والجمع العادي يفيض في `release`؛ اكتب دائمًا `let start = usize::try_from(offset).ok()?; let len = usize::try_from(size).ok()?; let end = start.checked_add(len)?;`.

## توقّع النتيجة

ما نتيجة تشغيل `run_vm` على البرنامج `[1, 255, 1, 1, 2, 0]` إذا كان الوقود `fuel = 2` فقط؟

```rust
fn check_fuel(steps_needed: u32, fuel: u32) -> Result<u32, &'static str> {
    fuel.checked_sub(steps_needed).ok_or("OutOfFuel")
}

fn main() {
    println!("fuel=2 -> {:?} | fuel=4 -> {:?}", check_fuel(4, 2), check_fuel(4, 4));
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`fuel=2 -> Err("OutOfFuel") | fuel=4 -> Ok(0)`**.
البرنامج يحتاج 4 تعليمات (`Push`, `Push`, `Add`, `Halt`)؛ لذا يوقفه سدّ الوقود (`fuel=2`) فورًا عند التعليمة الثالثة قبل استنزاف المعالج.

</details>

## تحدي

اكتب دالة `parse_pe_signature(raw: &[u8]) -> Option<usize>` تتحقق من ملف PE محصَّن بـ `#![forbid(unsafe_code)]`: تفحص وجود `b"MZ"` في البايتين `0..2`، تقرأ `e_lfanew` (`u32` Little-Endian) من البايتات `60..64`، ثم تتحقق بأمان (`usize::try_from` + `checked_add` + `get`) أن البايتات الأربعة عند `e_lfanew` هي `b"PE\0\0"` وتعيد الإزاحة. اختبرها في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]

fn parse_pe_signature(raw: &[u8]) -> Option<usize> {
    if raw.get(0..2)? != b"MZ" { return None; }
    let off_bytes: [u8; 4] = raw.get(60..64)?.try_into().ok()?;
    let pe_off = usize::try_from(u32::from_le_bytes(off_bytes)).ok()?;
    let pe_end = pe_off.checked_add(4)?;
    if raw.get(pe_off..pe_end)? == b"PE\0\0" {
        Some(pe_off)
    } else {
        None
    }
}

fn main() {
    let mut pe = vec![0u8; 128];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60..64].copy_from_slice(&80u32.to_le_bytes());
    pe[80..84].copy_from_slice(b"PE\0\0");
    assert_eq!(parse_pe_signature(&pe), Some(80));
    assert_eq!(parse_pe_signature(&pe[..64]), None); // إزاحة خارج الملف -> None بلا panic
    println!("PE signature verified at {:?}", parse_pe_signature(&pe));
}
```

</details>

---

- حصّن محلّلات **ELF/PE** بـ `#![forbid(unsafe_code)]`، `usize::try_from`، `checked_add`/`checked_mul`، و`slice.get()` بلا أي تحويل مؤشرات خام.
- حصّن كل **آلة بايت كود (VM)** بـ 3 سدود: **سقف وقود (`fuel`)**، **سقف مكدس (`MAX_STACK`)**، وحسابات **`checked_*`**.
- اربط محلّلات الملفات والـ VMs دائمًا باختبارات **`cargo-fuzz`** لكشف أي مسار انهيار قبل الإنتاج.

**المصادر:** مواصفات ELF64 و Microsoft PE/COFF، High Assurance Rust، حزمتا `object` و `goblin` | **التالي:** [9.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](../level-09-os-nostd-and-ebpf/01-no-std-and-alloc.md)
