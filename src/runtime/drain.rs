use crate::runtime::{BackgroundService, ShutdownWatch};
use crate::telemetry::Telemetry;
use async_trait::async_trait;
use std::{path::PathBuf, sync::Arc, time::Duration};

pub(super) struct Drain {
    pub marker: Option<PathBuf>,
    pub telemetry: Arc<Telemetry>,
}
#[async_trait]
impl BackgroundService for Drain {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let Some(marker) = self.marker.clone() else {
            let _ = shutdown.changed().await;
            self.telemetry.draining.set(1);
            return;
        };
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.changed() => { self.telemetry.draining.set(1); break; }
                _ = tick.tick() => {
                    let path = marker.clone();
                    let exists = tokio::task::spawn_blocking(move || path.exists())
                        .await
                        .unwrap_or(false);
                    if exists {
                        self.telemetry.draining.set(1);
                    }
                }
            }
        }
    }
}
