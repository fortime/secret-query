use anyhow::{Error, Result};
use chrono::{Local, SecondsFormat};

use crate::{
    crypto::{self, KeyPair, Secret},
    keyring::{self, CachedSession},
    protocol::{
        self,
        server::{
            ClientHelloRequest, ErrorCode, PlainRequest, PlainResponse, Request, RequestBody,
            Response, ResponseBody,
        },
    },
    socket,
};

const SESSION_NOT_FOUND_MSG: &str = "SessionNotFound";

#[derive(Debug, Default, Clone, Copy)]
pub struct Client;

impl Client {
    pub fn new() -> Self {
        Self
    }

    pub fn cached_session(&self) -> Result<Option<CachedSession>> {
        keyring::load_session()
    }

    pub async fn open_session(&self, name: String) -> Result<CachedSession> {
        keyring::join_anonymous_session_keyring()?;

        let key_pair = KeyPair::generate();
        let mut stream = socket::connect().await?;
        protocol::write_frame(
            &mut stream,
            &Request::new(RequestBody::OpenSession {
                hello: ClientHelloRequest {
                    public_key: *key_pair.public_bytes(),
                    name,
                },
            }),
        )
        .await?;

        let fingerprint = key_pair.public_key_fingerprint();
        println!("Opening a new session:\nclient: {fingerprint}\n");

        let response: Response = protocol::read_frame(&mut stream).await?;
        let session = match response.body()? {
            ResponseBody::OpenSession(session) => session,
            other => anyhow::bail!("unexpected daemon response to OpenSession: {other:?}"),
        };

        println!(
            "New session opened:\nid: {}\nclient: {}\nserver: {}\n",
            session.session_id,
            key_pair.public_key_fingerprint(),
            crypto::public_key_fingerprint(&session.server_public_key)
        );

        keyring::save_session(session.session_id, &key_pair, &session.server_public_key)?;
        Ok(CachedSession::new(
            session.session_id,
            key_pair,
            session.server_public_key,
        ))
    }

    pub async fn lookup(&self, attributes: Vec<(String, String)>) -> Result<Secret> {
        if let Some(session) = self.cached_session()? {
            match self.lookup_with_session(&session, attributes.clone()).await {
                Ok(secret) => return Ok(secret),
                Err(err) if is_stale_session(&err) => {
                    keyring::clear_session()?;
                }
                Err(err) => return Err(err),
            }
        }

        // open a transient session
        let session = self
            .open_session(format!(
                "Lookup-{}",
                Local::now()
                    .to_utc()
                    .to_rfc3339_opts(SecondsFormat::Secs, true)
            ))
            .await?;
        let res = self.lookup_with_session(&session, attributes).await;
        if let Err(err) = self.close_cached_session().await {
            tracing::error!(
                "failed to close the transient session: {}, error: {err:?}",
                session.session_id()
            );
        }
        res
    }

    pub async fn keep_alive(&self, session: &CachedSession) -> Result<()> {
        let mut stream = socket::connect().await?;
        let (req, shared_key) = session.new_request(&PlainRequest::Ping)?;
        protocol::write_frame(&mut stream, &req).await?;

        let response: Response = protocol::read_frame(&mut stream).await?;
        match response.body()? {
            ResponseBody::Encrypted(message) => match shared_key.decrypt(&message)? {
                PlainResponse::Pong => Ok(()),
                other => anyhow::bail!("unexpected daemon response to KeepAlive: {other:?}"),
            },
            other => anyhow::bail!("unexpected daemon response to KeepAlive: {other:?}"),
        }
    }

    pub async fn close_cached_session(&self) -> Result<()> {
        'out: {
            if let Some(session) = self.cached_session()? {
                let mut stream = socket::connect().await?;
                let (req, shared_key) = session.new_request(&PlainRequest::CloseSession)?;
                protocol::write_frame(&mut stream, &req).await?;

                let response: Response = protocol::read_frame(&mut stream).await?;
                if let Some(ErrorCode::SessionNotFound) = response.error_code() {
                    break 'out;
                }
                match response.body()? {
                    ResponseBody::Encrypted(message) => match shared_key.decrypt(&message)? {
                        PlainResponse::CloseSession => {}
                        other => {
                            anyhow::bail!("unexpected daemon response to CloseSession: {other:?}")
                        }
                    },
                    other => anyhow::bail!("unexpected daemon response to CloseSession: {other:?}"),
                }
            }
        }

        keyring::clear_session()
    }

    async fn lookup_with_session(
        &self,
        session: &CachedSession,
        attributes: Vec<(String, String)>,
    ) -> Result<Secret> {
        let mut stream = socket::connect().await?;
        let (req, shared_key) = session.new_request(&PlainRequest::Lookup { attributes })?;
        protocol::write_frame(&mut stream, &req).await?;

        let response: Response = protocol::read_frame(&mut stream).await?;
        if let Some(ErrorCode::SessionNotFound) = response.error_code() {
            anyhow::bail!(SESSION_NOT_FOUND_MSG)
        }
        match response.body()? {
            ResponseBody::Encrypted(message) => match shared_key.decrypt(&message)? {
                PlainResponse::Lookup { secret } => Ok(secret),
                other => anyhow::bail!("unexpected daemon response to Lookup: {other:?}"),
            },
            other => anyhow::bail!("unexpected daemon response to Lookup: {other:?}"),
        }
    }
}

fn is_stale_session(err: &Error) -> bool {
    err.to_string() == SESSION_NOT_FOUND_MSG
}
