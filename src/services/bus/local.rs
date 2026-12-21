use crate::protocol::{ClientMap, CoreCommand};

pub struct LocalBus {
    clients: ClientMap,
}

impl LocalBus {
    pub fn new(clients: ClientMap) -> Self {
        Self { clients }
    }

    pub async fn broadcast(&self, cmd: CoreCommand) -> Result<(), String> {
        let clients_guard = self.clients.read().await;
        for entry in clients_guard.values() {
            // We ignore errors here since if a client disconnected,
            // the streaming layer handles removing it.
            let _ = entry.sender.send(cmd.clone()).await;
        }
        Ok(())
    }
}
