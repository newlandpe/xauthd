use crate::protocol::{ClientSender, CoreCommand};
use fred::prelude::*;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

pub struct RedisBus {
    client: Client,
}

impl RedisBus {
    pub async fn new(
        url: &str,
        clients: Arc<RwLock<HashMap<String, ClientSender>>>,
    ) -> Result<Self, String> {
        let config = Config::from_url(url).map_err(|e| e.to_string())?;
        let client = Client::new(config, None, None, None);
        let _task = client.connect();
        client.wait_for_connect().await.map_err(|e| e.to_string())?;

        let sub_client = client.clone();
        let clients_clone = clients.clone();

        tokio::spawn(async move {
            let _ = sub_client.subscribe("xauthd:commands").await;
            let mut pubsub_stream = sub_client.message_rx();

            while let Ok(msg) = pubsub_stream.recv().await {
                if let Some(bytes) = msg.value.as_bytes() {
                    if let Ok(cmd) = serde_json::from_slice::<CoreCommand>(bytes) {
                        let clients_guard = clients_clone.read().await;
                        for tx in clients_guard.values() {
                            let _ = tx.send(cmd.clone()).await;
                        }
                    }
                }
            }
        });

        Ok(Self { client })
    }

    pub async fn broadcast(&self, cmd: CoreCommand) -> Result<(), String> {
        let buf = serde_json::to_vec(&cmd).map_err(|e| e.to_string())?;
        self.client
            .publish::<(), _, _>("xauthd:commands", buf)
            .await
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}
