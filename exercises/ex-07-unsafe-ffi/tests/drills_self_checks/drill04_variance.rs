//! الاختبارات الذاتية للتغاير وعلامات `PhantomData` في التدريب 04 (`ex-07-unsafe-ffi`).

use super::super::drill_contract;

pub(super) fn assert_rejects_static_return_and_mut_marker_bypasses() {
    let contract = drill_contract("04_phantom_variance_lifetime.rs");

    let static_return_bypass = concat!(
        "use std::marker::PhantomData;\n",
        "use std::ptr::NonNull;\n",
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T { // SAFETY: test\n let _ = unsafe { self.ptr.as_ref() }; todo!() }\n",
        "}\n",
        "pub fn shrink_slot(_slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'static str> { todo!() }\n",
    );
    assert!(
        contract.verify(static_return_bypass).is_err(),
        "يجب رفض التحايل بتغيير نوع إرجاع `shrink_slot` إلى `ReadOnlySlot<&'static str>` في التدريب 04"
    );

    let mut_marker_bypass = concat!(
        "use std::marker::PhantomData;\n",
        "use std::ptr::NonNull;\n",
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T { // SAFETY: test\n let _ = unsafe { self.ptr.as_ref() }; todo!() }\n",
        "}\n",
        "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { let _ = slot; todo!() }\n",
    );
    assert!(
        contract.verify(mut_marker_bypass).is_err(),
        "يجب رفض إبقاء `PhantomData<*mut T>` في `ReadOnlySlot::_marker` في التدريب 04"
    );

    let block_comment_in_str_bypass = concat!(
        "const FAKE: &str = \"/*\";\n",
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'a>(_slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { todo!() }\n",
    );
    let err = contract.verify(block_comment_in_str_bypass).expect_err(
        "يجب رفض `PhantomData<*mut T>` حتى عند وجود `/*` داخل نص قبل `struct ReadOnlySlot`",
    );
    assert!(err.contains("*mut"), "unexpected error: {err}");

    let line_comment_in_str_bypass = concat!(
        "const FAKE: &str = \"//\";\n",
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'a>(_slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { todo!() }\n",
    );
    let err = contract.verify(line_comment_in_str_bypass).expect_err(
        "يجب رفض `PhantomData<*mut T>` حتى عند وجود `//` داخل نص قبل `struct ReadOnlySlot`",
    );
    assert!(err.contains("*mut"), "unexpected error: {err}");

    let nested_tuple_mut_bypass = concat!(
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<(*mut T,)> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'a>(_slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { todo!() }\n",
    );
    let err = contract
        .verify(nested_tuple_mut_bypass)
        .expect_err("يجب رفض `*mut T` المتداخل داخل `PhantomData<(*mut T,)>` في التدريب 04");
    assert!(err.contains("*mut"), "unexpected error: {err}");

    let nested_fn_mut_bypass = concat!(
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<fn() -> *mut T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'a>(_slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { todo!() }\n",
    );
    let err = contract
        .verify(nested_fn_mut_bypass)
        .expect_err("يجب رفض `*mut T` المتداخل داخل `PhantomData<fn() -> *mut T>` في التدريب 04");
    assert!(err.contains("*mut"), "unexpected error: {err}");
}

pub(super) fn assert_accepts_covariant_phantom_markers() {
    let contract = drill_contract("04_phantom_variance_lifetime.rs");

    let covariant_const_ptr_fragment = concat!(
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*const T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { let _ = slot; todo!() }\n",
    );
    assert_eq!(
        contract.verify(covariant_const_ptr_fragment),
        Ok(()),
        "يجب قبول العلامة المتغايرة `PhantomData<*const T>` في التدريب 04"
    );

    let covariant_t_custom_lt_fragment = concat!(
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'lt>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'lt str> { let _ = slot; todo!() }\n",
    );
    assert_eq!(
        contract.verify(covariant_t_custom_lt_fragment),
        Ok(()),
        "يجب قبول العلامة المتغايرة `PhantomData<T>` مع أي اسم عمر عام مثل `'lt` في التدريب 04"
    );

    // رفض وضع NonNull كمعرّف تمويهي خارج حقول ReadOnlySlot
    let decoy_nonnull_bypass = concat!(
        "pub struct ReadOnlySlot<T> { ptr: *const T, _marker: PhantomData<*const T> }\n",
        "fn _decoy() { let _ = NonNull::<u8>::dangling(); }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T { // SAFETY: stub\n let _ = unsafe { self.ptr.as_ref() }; todo!() }\n",
        "}\n",
        "pub fn shrink_slot<'a>(_slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { todo!() }\n",
    );
    assert!(
        contract.verify(decoy_nonnull_bypass).is_err(),
        "يجب رفض غياب NonNull من حقول ReadOnlySlot حتى عند ذكره في دالة تمويهية"
    );

    // قبول العلامة المتغايرة حتى عند وجود نص تمويهي يحتوي على PhantomData<*mut T>
    let decoy_str_with_covariant = concat!(
        "const DOC_HINT: &str = \"struct ReadOnlySlot<T> { _marker: PhantomData<*mut T> }\";\n",
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*const T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { let _ = slot; todo!() }\n",
    );
    assert_eq!(
        contract.verify(decoy_str_with_covariant),
        Ok(()),
        "يجب عدم الرفض الكاذب بسبب وجود `PhantomData<*mut T>` داخل سلسلة نصية مع علامة متغايرة صالحة"
    );
}
