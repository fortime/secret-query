use anyhow::{Context, Result};
use iced::futures::StreamExt;
use serde::Deserialize;
use std::collections::HashMap;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Type, Value};
use zbus::{Connection, Proxy};

use crate::crypto::Secret;

#[derive(Debug)]
pub struct SecretServiceSession {
    connection: Connection,
    session_path: OwnedObjectPath,
}

#[derive(Debug, Deserialize, Type)]
struct FdoSecret {
    #[allow(unused)]
    session: OwnedObjectPath,
    parameters: Vec<u8>,
    value: Vec<u8>,
    #[allow(unused)]
    content_type: String,
}

impl SecretServiceSession {
    pub async fn connect() -> Result<Self> {
        let connection = Connection::session()
            .await
            .context("failed to connect to session bus")?;
        let session_path = {
            let proxy = service_proxy(&connection).await?;
            let input = Value::from("");
            let (_output, session_path): (OwnedValue, OwnedObjectPath) = proxy
                .call("OpenSession", &("plain", input))
                .await
                .context("failed to open Secret Service plain session")?;
            session_path
        };

        Ok(Self {
            connection,
            session_path,
        })
    }

    pub async fn lookup(&self, attributes: &[(String, String)]) -> Result<Option<Secret>> {
        let proxy = service_proxy(&self.connection).await?;
        let attrs: HashMap<&str, &str> = attributes
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();

        let (unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = proxy
            .call("SearchItems", &(attrs))
            .await
            .context("failed to search Secret Service items")?;

        let mut items = unlocked;
        if !locked.is_empty() {
            let (newly_unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = proxy
                .call("Unlock", &(locked))
                .await
                .context("failed to unlock Secret Service items")?;
            items.extend(newly_unlocked);
            if prompt.as_str() != "/" {
                items.extend(self.run_prompt(prompt).await?);
            }
        }

        let Some(first) = items.first().cloned() else {
            return Ok(None);
        };

        let mut secrets: HashMap<OwnedObjectPath, FdoSecret> = proxy
            .call(
                "GetSecrets",
                &(vec![first.clone()], self.session_path.clone()),
            )
            .await
            .context("failed to retrieve Secret Service secret")?;
        let Some(secret) = secrets.remove(&first) else {
            return Ok(None);
        };

        if !secret.parameters.is_empty() {
            anyhow::bail!("Secret Service returned unexpected parameters for a plain session");
        }

        Ok(Some(secret.value.into()))
    }

    async fn run_prompt(&self, prompt: OwnedObjectPath) -> Result<Vec<OwnedObjectPath>> {
        let prompt_proxy = Proxy::new(
            &self.connection,
            "org.freedesktop.secrets",
            prompt,
            "org.freedesktop.Secret.Prompt",
        )
        .await
        .context("failed to create Secret Service prompt proxy")?;
        let mut completed = prompt_proxy
            .receive_signal("Completed")
            .await
            .context("failed to subscribe to Secret Service prompt completion")?;

        prompt_proxy
            .call_noreply("Prompt", &(""))
            .await
            .context("failed to show Secret Service prompt")?;

        let message = completed
            .next()
            .await
            .context("Secret Service prompt ended without a Completed signal")?;
        let (dismissed, result): (bool, OwnedValue) = message
            .body()
            .deserialize()
            .context("failed to decode Secret Service prompt result")?;

        if dismissed {
            anyhow::bail!("Secret Service prompt was dismissed");
        }

        result
            .try_into()
            .context("Secret Service prompt returned an invalid unlock result")
    }
}

async fn service_proxy(connection: &Connection) -> Result<Proxy<'_>> {
    Proxy::new(
        connection,
        "org.freedesktop.secrets",
        "/org/freedesktop/secrets",
        "org.freedesktop.Secret.Service",
    )
    .await
    .context("failed to create Secret Service proxy")
}
