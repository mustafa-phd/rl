//! اختبارات مدقّق مدد الصلاحية غير المقيدة (`audit_unbounded_unsafe_lifetimes`).

use ex_guard_kit::{
    ParsedSource, audit_unbounded_unsafe_lifetimes, check_unbounded_unsafe_lifetimes,
};

fn test_rejects_unbounded_unsafe_fn_signatures() {
    let synthetic_bad = r#"
pub enum FfiError { NullPointer, LengthOverflow }

pub unsafe fn safe_slice_from_ffi<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], FfiError> {
    let _ = (ptr, len);
    todo!()
}

pub struct TaggedPtr<T>(core::ptr::NonNull<T>);

impl<T> TaggedPtr<T> {
    pub unsafe fn as_ref<'a>(self) -> &'a T {
        todo!()
    }
}

pub unsafe fn raw_to_ref<'a, T>(ptr: *const T) -> &'a T {
    let _ = ptr;
    todo!()
}

pub unsafe fn split_pair<'a, T>(ptr: *mut T, len: usize) -> (&'a mut [T], &'a mut [T]) {
    let _ = (ptr, len);
    todo!()
}

pub unsafe fn hrtb_shadow_bypass<'a, R>(
    ptr: *const u8,
    f: impl for<'a> FnOnce(&'a [u8]) -> R,
) -> &'a [u8] {
    let _ = (ptr, f);
    todo!()
}
"#;

    let parsed = ParsedSource::parse(synthetic_bad).expect("valid Rust source");
    let findings = audit_unbounded_unsafe_lifetimes(&parsed);
    let flagged_names: Vec<&str> = findings.iter().map(|f| f.item_name.as_str()).collect();
    assert_eq!(
        flagged_names,
        vec![
            "safe_slice_from_ffi",
            "TaggedPtr::as_ref",
            "raw_to_ref",
            "split_pair",
            "hrtb_shadow_bypass",
        ],
        "expected all synthetic unbounded-lifetime pub unsafe fns to be flagged, got {findings:?}"
    );
    assert!(
        findings.iter().all(|f| f.lifetime == "'a"),
        "all flagged lifetimes must be `'a`: {findings:?}"
    );
    assert!(
        check_unbounded_unsafe_lifetimes(synthetic_bad).is_err(),
        "check_unbounded_unsafe_lifetimes must return Err on unbounded signatures"
    );
}

fn test_accepts_hrtb_and_input_tethered_signatures() {
    let sound_src = r#"
pub enum FfiError { NullPointer, LengthOverflow }

pub unsafe fn with_ffi_bytes<R>(
    ptr: *const u8,
    len: usize,
    f: impl for<'a> FnOnce(&'a [u8]) -> R,
) -> Result<R, FfiError> {
    let _ = (ptr, len, f);
    todo!()
}

pub struct TaggedPtr<T>(core::ptr::NonNull<T>);

impl<T> TaggedPtr<T> {
    pub unsafe fn with_ref<R>(self, f: impl for<'a> FnOnce(&'a T) -> R) -> R {
        let _ = f;
        todo!()
    }
}

pub struct TaggedRef<'a, T>(core::ptr::NonNull<T>, core::marker::PhantomData<&'a T>);

impl<'a, T> TaggedRef<'a, T> {
    pub unsafe fn get(self) -> &'a T {
        todo!()
    }
}

pub struct Owner(Vec<u8>);

impl Owner {
    pub unsafe fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

pub unsafe fn tethered_slice<'a>(owner: &'a Owner) -> &'a [u8] {
    &owner.0
}

pub unsafe fn narrowed_lifetime<'a, 'b>(owner: &'a Owner) -> &'b [u8]
where
    'a: 'b,
{
    &owner.0
}

pub unsafe fn static_err_only(ptr: *const u8) -> Result<usize, &'static str> {
    let _ = ptr;
    Ok(0)
}

// Private unsafe fn and safe pub fn are not flagged by the pub-unsafe-fn rule.
unsafe fn private_helper<'a>(ptr: *const u8) -> &'a [u8] {
    let _ = ptr;
    &[]
}
"#;

    let parsed = ParsedSource::parse(sound_src).expect("valid Rust source");
    let findings = audit_unbounded_unsafe_lifetimes(&parsed);
    assert!(
        findings.is_empty(),
        "HRTB and input-tethered signatures must be accepted, got {findings:?}"
    );
    assert!(
        check_unbounded_unsafe_lifetimes(sound_src).is_ok(),
        "check_unbounded_unsafe_lifetimes must return Ok for sound signatures"
    );
}

fn test_rejects_and_accepts_trait_impl_and_default_methods() {
    let bad_trait_and_impl = r#"
pub trait RawDeref {
    unsafe fn default_unbounded<'a>(ptr: *const u8) -> &'a [u8] {
        let _ = ptr;
        todo!()
    }
}

pub struct RawBox(*const u8);

impl RawDeref for RawBox {
    unsafe fn default_unbounded<'a>(ptr: *const u8) -> &'a [u8] {
        let _ = ptr;
        todo!()
    }
}

pub trait IntoRef<'a> {
    unsafe fn as_ref(&self) -> &'a [u8];
}

impl<'a> IntoRef<'a> for RawBox {
    unsafe fn as_ref(&self) -> &'a [u8] {
        todo!()
    }
}
"#;
    let parsed = ParsedSource::parse(bad_trait_and_impl).expect("valid Rust source");
    let findings = audit_unbounded_unsafe_lifetimes(&parsed);
    let names: Vec<&str> = findings.iter().map(|f| f.item_name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "RawDeref::default_unbounded",
            "RawBox::default_unbounded",
            "RawBox::as_ref",
        ],
        "expected trait default method and trait impl methods with unbounded lifetimes to be flagged, got {findings:?}"
    );

    let sound_trait_and_impl = r#"
pub trait SafeDeref<'a> {
    unsafe fn default_tethered(&'a self) -> &'a [u8] {
        todo!()
    }

    unsafe fn default_narrowed<'b>(&'a self) -> &'b [u8]
    where
        'a: 'b,
    {
        todo!()
    }

    // Declaration without default body (no body, no forged impl yet)
    unsafe fn decl_only<'b>(&self, ptr: *const u8) -> &'b [u8]
    where
        'a: 'b;
}

pub struct Borrowed<'a>(&'a [u8]);

impl<'a> SafeDeref<'a> for Borrowed<'a> {
    unsafe fn default_tethered(&'a self) -> &'a [u8] {
        self.0
    }

    unsafe fn decl_only<'b>(&self, ptr: *const u8) -> &'b [u8]
    where
        'a: 'b,
    {
        let _ = ptr;
        self.0
    }
}
"#;
    let parsed_ok = ParsedSource::parse(sound_trait_and_impl).expect("valid Rust source");
    let ok_findings = audit_unbounded_unsafe_lifetimes(&parsed_ok);
    assert!(
        ok_findings.is_empty(),
        "input-tethered trait default methods and trait impls must be accepted, got {ok_findings:?}"
    );
}

pub fn run() {
    test_rejects_unbounded_unsafe_fn_signatures();
    test_accepts_hrtb_and_input_tethered_signatures();
    test_rejects_and_accepts_trait_impl_and_default_methods();
}
