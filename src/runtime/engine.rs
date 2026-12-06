use anyhow::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Engine {
    Hyper,
}
impl Engine {
    pub fn name(self) -> &'static str {
        "hyper"
    }
}

#[derive(Clone, Default, clap::Args)]
pub struct EngineOptions {
    /// Compatibility selector; Hyper is the only HTTP engine.
    #[arg(long, env = "RGNIX_ENGINE")]
    pub engine: Option<Engine>,
}
impl EngineOptions {
    pub fn resolve(&self) -> Result<Engine> {
        Ok(self.engine.unwrap_or(Engine::Hyper))
    }
}
