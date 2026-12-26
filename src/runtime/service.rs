use async_trait::async_trait;

pub type ShutdownWatch = tokio::sync::watch::Receiver<bool>;

#[async_trait]
pub trait BackgroundService: Send + Sync {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let _ = shutdown.changed().await;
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
