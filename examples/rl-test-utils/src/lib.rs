#![no_std]
#![forbid(unsafe_code)]

//! أدوات تحقق وقت الترجمة المشتركة للاختبارات (`dev-dependencies` فقط)
//! عبر مساحة عمل الدورة.
//!
//! تُستخدم هذه الحزمة حصرًا في `[dev-dependencies]` لتوحيد تأكيدات السمات السكونية دون
//! إقحام أي اعتماديات إضافية في وقت التشغيل، مع بوابة ميزة اختيارية:
//! - `zeroize`: للتحقق من [`zeroize::ZeroizeOnDrop`] في الحزم التشفيرية فقط.

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `Send + Sync`.
pub const fn assert_send_sync<T: Send + Sync>() {}

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `Send + Sync + 'static`.
pub const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `zeroize::ZeroizeOnDrop`.
#[cfg(feature = "zeroize")]
pub const fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
