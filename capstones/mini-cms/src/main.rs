#![forbid(unsafe_code)]

//! الملف التنفيذي للخادم في مشروع Mini-CMS (قالب البدء للمرحلة 5).
//!
//! تأتي تهيئة التتبّع وإعدادات الخادم وربط المستمع من [`mini_cms_core::server`]؛
//! أكمل [`shutdown_signal_with`] هنا في المرحلة 5.

use std::sync::Arc;

use mini_cms::db::CmsStore;
use mini_cms::hooks::HookRegistry;
use mini_cms::{CmsAppState, build_service};
use mini_cms_core::server::{run_cms_server, unix_terminate_signal};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    run_cms_server(
        |cfg| async move {
            let store = if cfg.db_path() == ":memory:" {
                CmsStore::open_in_memory().await?
            } else {
                CmsStore::open_file(cfg.db_path()).await?
            };
            let state =
                CmsAppState::try_new(Arc::new(store), cfg.media_dir(), HookRegistry::new())?;
            Ok(build_service(state))
        },
        shutdown_signal(),
    )
    .await
}

async fn shutdown_signal() {
    shutdown_signal_with(tokio::signal::ctrl_c(), unix_terminate_signal()).await;
}

async fn shutdown_signal_with<F1, F2>(ctrl_c_fut: F1, terminate: F2)
where
    F1: std::future::Future<Output = std::io::Result<()>>,
    F2: std::future::Future<Output = ()>,
{
    let _ = (ctrl_c_fut, terminate);
    todo!("المرحلة 5: انتظر إشارة `SIGINT` أو `SIGTERM` دون إنهاء الخادم إذا فشل تسجيل `SIGINT`")
}

#[cfg(test)]
mod tests {
    use super::shutdown_signal_with;

    #[tokio::test]
    async fn ctrl_c_registration_error_stays_alive_until_terminate() {
        mini_cms_core::server::assert_ctrl_c_error_waits_for_terminate(|ctrl_c, rx| async move {
            shutdown_signal_with(ctrl_c, async move {
                let _ = rx.await;
            })
            .await;
        })
        .await;
    }
}
