pub mod local;
pub mod redis;

use crate::protocol::CoreCommand;

pub enum MessageBus {
    Local(local::LocalBus),
    Redis(redis::RedisBus),
}

impl MessageBus {
    /// Broadcasts a command to all connected Minecraft servers
    pub async fn broadcast(&self, cmd: CoreCommand) -> Result<(), String> {
        match self {
            MessageBus::Local(bus) => bus.broadcast(cmd).await,
            MessageBus::Redis(bus) => bus.broadcast(cmd).await,
        }
    }
}
