//! ماكرو تفويض تصريحي نظيف (`delegate_monotonic_ttl_store!`) لأغلفة
//! [`crate::keyed::MonotonicKeyedTtlStore`] لتوليد دوال التهيئة والفحص والتقليم القياسية
//! (`try_with_capacity`، `watermark`، `prune_expired`، `len`، `is_empty`) دون تكرارها يدويًا
//! عبر مخازن المصادقة والجلسات مع إبقاء أنواع أخطاء المجال منفصلة وصارمة الفشل.

/// يفوّض دوال التهيئة والفحص والتقليم القياسية داخل كتلة `impl` لغلاف يضم حقلًا أو أكثر
/// من [`crate::keyed::MonotonicKeyedTtlStore`].
///
/// يحافظ هذا الماكرو على:
/// - **التهيئة القابلة للفشل فقط** (`try_with_capacity -> Result<Self, DomainError>`) دون `new()` قابل للذعر.
/// - **استقلال تعدادات أخطاء المجال** (`TotpError`، `RememberMeError`، `OAuthMixUpError`، `RecoveryError`، ...).
/// - **الوضوح التام عند نقطة الاستدعاء** بذكر سياسة الامتلاء (`OverflowPolicy`) وأفق التقليم صراحةً.
///
/// # مثال
///
/// ```
/// use ttl_store::OverflowPolicy;
/// use ttl_store::keyed::MonotonicKeyedTtlStore;
/// use zeroize::{ZeroizeOnDrop, Zeroizing};
///
/// ttl_store::define_key_domains! {
///     DocDelegatedDomain => b"ttl_store.doc.delegated.v1",
/// }
///
/// #[derive(Debug, PartialEq, Eq)]
/// enum StoreError {
///     RngUnavailable,
/// }
///
/// #[derive(ZeroizeOnDrop)]
/// struct Guard {
///     entries: MonotonicKeyedTtlStore<DocDelegatedDomain, Zeroizing<u64>>,
/// }
///
/// impl Guard {
///     ttl_store::delegate_monotonic_ttl_store! {
///         try_with_capacity(
///             fields: [entries],
///             policy: OverflowPolicy::RejectOnFull,
///             error: StoreError,
///             rng_err: StoreError::RngUnavailable,
///         );
///         watermark(self.entries);
///         prune_expired(self.entries, horizon: 60);
///         len(self.entries);
///         is_empty(self.entries);
///     }
/// }
///
/// let mut guard = Guard::try_with_capacity(4).unwrap();
/// assert!(guard.is_empty());
/// assert_eq!(guard.len(), 0);
/// assert_eq!(guard.watermark(), None);
/// assert_eq!(guard.prune_expired(1_000), 0);
/// assert_eq!(guard.watermark(), Some(1_000));
/// ```
///
/// يرفض الماكرو وقت الترجمة أي تفويض لـ `prune_expired` دون تحديد `horizon:` صراحةً لمنع تسميم العلامة المائية:
///
/// verify: uncoded-compile-fail
/// ```compile_fail
/// use ttl_store::keyed::MonotonicKeyedTtlStore;
/// use zeroize::{ZeroizeOnDrop, Zeroizing};
///
/// ttl_store::define_key_domains! {
///     DocMissingHorizonDomain => b"ttl_store.doc.missing_horizon.v1",
/// }
///
/// #[derive(ZeroizeOnDrop)]
/// struct Guard {
///     entries: MonotonicKeyedTtlStore<DocMissingHorizonDomain, Zeroizing<u64>>,
/// }
///
/// impl Guard {
///     ttl_store::delegate_monotonic_ttl_store! {
///         prune_expired(self.entries);
///     }
/// }
/// ```
#[macro_export]
macro_rules! delegate_monotonic_ttl_store {
    () => {};

    (
        try_with_capacity(
            fields: [$($field:ident),+ $(,)?],
            extra: { $($extra_field:ident : $extra_expr:expr),+ $(,)? },
            policy: $policy:expr,
            error: $err_ty:ty,
            rng_err: $rng_err:expr $(,)?
        );
        $($rest:tt)*
    ) => {
        /// ينشئ مثيلًا فارغًا بسقف سعة صريح (فشل مغلق عند الامتلاء أو تعذّر مولّد العشوائية) دون `panic!`.
        pub fn try_with_capacity(max_entries: usize) -> ::core::result::Result<Self, $err_ty> {
            let policy = $policy;
            ::core::result::Result::Ok(Self {
                $(
                    $field: $crate::keyed::MonotonicKeyedTtlStore::try_new(max_entries, policy)
                        .map_err(|_| $rng_err)?,
                )+
                $(
                    $extra_field: $extra_expr,
                )+
            })
        }

        $crate::delegate_monotonic_ttl_store! { $($rest)* }
    };

    (
        try_with_capacity(
            fields: [$($field:ident),+ $(,)?],
            policy: $policy:expr,
            error: $err_ty:ty,
            rng_err: $rng_err:expr $(,)?
        );
        $($rest:tt)*
    ) => {
        /// ينشئ مثيلًا فارغًا بسقف سعة صريح (فشل مغلق عند الامتلاء أو تعذّر مولّد العشوائية) دون `panic!`.
        pub fn try_with_capacity(max_entries: usize) -> ::core::result::Result<Self, $err_ty> {
            let policy = $policy;
            ::core::result::Result::Ok(Self {
                $(
                    $field: $crate::keyed::MonotonicKeyedTtlStore::try_new(max_entries, policy)
                        .map_err(|_| $rng_err)?,
                )+
            })
        }

        $crate::delegate_monotonic_ttl_store! { $($rest)* }
    };

    (
        watermark(self.$field:ident as $fn_name:ident);
        $($rest:tt)*
    ) => {
        /// يعيد آخر علامة مائية رتيبة مرصودة، أو `None` إذا لم يُرصد أي طابع زمني بعد.
        #[inline]
        pub fn $fn_name(&self) -> ::core::option::Option<u64> {
            self.$field.watermark()
        }

        $crate::delegate_monotonic_ttl_store! { $($rest)* }
    };

    (
        watermark(self.$field:ident);
        $($rest:tt)*
    ) => {
        $crate::delegate_monotonic_ttl_store! {
            watermark(self.$field as watermark);
            $($rest)*
        }
    };

    (
        prune_expired(self.$field:ident as $fn_name:ident, horizon: $horizon:expr);
        $($rest:tt)*
    ) => {
        /// يقلّم السجلات المنتهية صلاحيتها عند `now_unix` مع حراسة أفق الصلاحية، ويعيد عدد السجلات المُزالة.
        pub fn $fn_name(&mut self, now_unix: u64) -> usize {
            self.$field.prune_expired_with_horizon(now_unix, $horizon)
        }

        $crate::delegate_monotonic_ttl_store! { $($rest)* }
    };

    (
        prune_expired(self.$field:ident, horizon: $horizon:expr);
        $($rest:tt)*
    ) => {
        $crate::delegate_monotonic_ttl_store! {
            prune_expired(self.$field as prune_expired, horizon: $horizon);
            $($rest)*
        }
    };

    (
        len(self.$field:ident as $fn_name:ident);
        $($rest:tt)*
    ) => {
        /// يعيد عدد السجلات المخزّنة حاليًا.
        pub fn $fn_name(&self) -> usize {
            self.$field.len()
        }

        $crate::delegate_monotonic_ttl_store! { $($rest)* }
    };

    (
        len(self.$field:ident);
        $($rest:tt)*
    ) => {
        $crate::delegate_monotonic_ttl_store! {
            len(self.$field as len);
            $($rest)*
        }
    };

    (
        is_empty(self.$field:ident as $fn_name:ident);
        $($rest:tt)*
    ) => {
        /// يعيد `true` إذا كان المخزن فارغًا.
        pub fn $fn_name(&self) -> bool {
            self.$field.is_empty()
        }

        $crate::delegate_monotonic_ttl_store! { $($rest)* }
    };

    (
        is_empty(self.$field:ident);
        $($rest:tt)*
    ) => {
        $crate::delegate_monotonic_ttl_store! {
            is_empty(self.$field as is_empty);
            $($rest)*
        }
    };
}

#[cfg(test)]
mod tests {
    use crate::OverflowPolicy;
    use crate::keyed::MonotonicKeyedTtlStore;
    use zeroize::{ZeroizeOnDrop, Zeroizing};

    crate::define_key_domains! {
        UnitDelegatePrimary => b"ttl_store.unit.delegate.primary.v1",
        UnitDelegateSecondary => b"ttl_store.unit.delegate.secondary.v1",
    }

    #[derive(Debug, PartialEq, Eq)]
    enum SampleErr {
        RngUnavailable,
    }

    #[derive(ZeroizeOnDrop)]
    struct MultiStoreWrapper {
        primary: MonotonicKeyedTtlStore<UnitDelegatePrimary, Zeroizing<u64>>,
        secondary: MonotonicKeyedTtlStore<UnitDelegateSecondary, Zeroizing<u64>>,
        #[zeroize(skip)]
        tag: u8,
    }

    impl MultiStoreWrapper {
        crate::delegate_monotonic_ttl_store! {
            try_with_capacity(
                fields: [primary, secondary],
                extra: { tag: 7 },
                policy: OverflowPolicy::RejectOnFull,
                error: SampleErr,
                rng_err: SampleErr::RngUnavailable,
            );
            watermark(self.primary);
            prune_expired(self.primary, horizon: 30);
            prune_expired(self.secondary as prune_secondary, horizon: 30);
            len(self.primary);
            len(self.secondary as secondary_len);
            is_empty(self.primary);
        }
    }

    #[test]
    fn delegate_macro_forwards_capacity_watermark_prune_len_and_is_empty() {
        let mut wrapper = MultiStoreWrapper::try_with_capacity(4).unwrap();
        assert_eq!(wrapper.tag, 7);
        assert!(wrapper.is_empty());
        assert_eq!(wrapper.len(), 0);
        assert_eq!(wrapper.secondary_len(), 0);
        assert_eq!(wrapper.watermark(), None);

        wrapper
            .primary
            .insert("k1", Zeroizing::new(1), 1_010, 1_000)
            .unwrap();
        wrapper
            .secondary
            .insert("k2", Zeroizing::new(2), 1_005, 1_000)
            .unwrap();
        assert!(!wrapper.is_empty());
        assert_eq!(wrapper.len(), 1);
        assert_eq!(wrapper.secondary_len(), 1);
        assert_eq!(wrapper.watermark(), Some(1_000));

        // Horizon overflow must fail closed without advancing watermark
        assert_eq!(wrapper.prune_expired(u64::MAX - 5), 0);
        assert_eq!(wrapper.watermark(), Some(1_000));
        assert_eq!(wrapper.len(), 1);
        assert_eq!(wrapper.prune_secondary(u64::MAX - 5), 0);
        assert_eq!(wrapper.secondary_len(), 1);

        // Normal expiry pruning removes expired entries and advances watermark
        assert_eq!(wrapper.prune_expired(1_010), 1);
        assert!(wrapper.is_empty());
        assert_eq!(wrapper.watermark(), Some(1_010));
        assert_eq!(wrapper.prune_secondary(1_005), 1);
        assert_eq!(wrapper.secondary_len(), 0);
    }
}
