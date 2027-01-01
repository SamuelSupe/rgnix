use async_trait::async_trait;
use std::sync::Arc;

pub type ShutdownWatch = tokio::sync::watch::Receiver<bool>;

/// Lifecycle context delivered to [`BackgroundService::start_with_context`].
///
/// Gives supervised background tasks access to both the graceful shutdown channel and
/// the active runtime [`crate::runtime::Shared`] handle (when running inside `serve`,
/// `gateway`, or `ingress`).
#[derive(Clone)]
pub struct BackgroundContext {
    pub shutdown: ShutdownWatch,
    pub shared: Option<Arc<crate::runtime::Shared>>,
}

#[async_trait]
pub trait BackgroundService: Send + Sync {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let _ = shutdown.changed().await;
    }

    async fn start_with_context(&self, ctx: BackgroundContext) {
        self.start(ctx.shutdown).await;
    }
}

pub(crate) struct Service {
    pub name: String,
    pub threads: Option<usize>,
    pub use_io_uring: bool,
    pub task: Box<dyn BackgroundService>,
}
pub(crate) fn background_service(name: &str, task: impl BackgroundService + 'static) -> Service {
    Service {
        name: format!("BG {name}"),
        threads: Some(1),
        use_io_uring: false,
        task: Box::new(task),
    }
}
