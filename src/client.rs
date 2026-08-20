use anyhow::{Error, Result};

use crate::{
    crypto::{self, KeyPair, Secret},
    keyring::{self, CachedSession},
    protocol::{
        ClientHelloRequest, ErrorCode, PlainRequest, PlainResponse, Request, RequestBody, Response,
        ResponseBody,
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

    pub fn open_session(&self) -> Result<CachedSession> {
        keyring::join_anonymous_session_keyring()?;

        let key_pair = KeyPair::generate();
        let mut stream = socket::connect()?;
        socket::write_frame(
            &mut stream,
            &Request::new(RequestBody::OpenSession {
                hello: ClientHelloRequest {
                    public_key: *key_pair.public_bytes(),
                },
            }),
        )?;

        let response: Response = socket::read_frame(&mut stream)?;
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

    pub fn lookup(&self, attributes: Vec<(String, String)>) -> Result<Secret> {
        if let Some(session) = self.cached_session()? {
            match self.lookup_with_session(&session, attributes.clone()) {
                Ok(secret) => return Ok(secret),
                Err(err) if is_stale_session(&err) => {
                    keyring::clear_session()?;
                }
                Err(err) => return Err(err),
            }
        }

        // open a transient session
        let session = self.open_session()?;
        let res = self.lookup_with_session(&session, attributes);
        if let Err(err) = self.close_cached_session() {
            tracing::error!(
                "failed to close the transient session: {}, error: {err:?}",
                session.session_id()
            );
        }
        res
    }

    pub fn keep_alive(&self, session: &CachedSession) -> Result<()> {
        let mut stream = socket::connect()?;
        let (req, shared_key) = session.new_request(&PlainRequest::Ping)?;
        socket::write_frame(&mut stream, &req)?;

        let response: Response = socket::read_frame(&mut stream)?;
        match response.body()? {
            ResponseBody::Encrypted(message) => match shared_key.decrypt(&message)? {
                PlainResponse::Pong => Ok(()),
                other => anyhow::bail!("unexpected daemon response to KeepAlive: {other:?}"),
            },
            other => anyhow::bail!("unexpected daemon response to KeepAlive: {other:?}"),
        }
    }

    pub fn close_cached_session(&self) -> Result<()> {
        'out: {
            if let Some(session) = self.cached_session()? {
                let mut stream = socket::connect()?;
                let (req, shared_key) = session.new_request(&PlainRequest::CloseSession)?;
                socket::write_frame(&mut stream, &req)?;

                let response: Response = socket::read_frame(&mut stream)?;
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

    fn lookup_with_session(
        &self,
        session: &CachedSession,
        attributes: Vec<(String, String)>,
    ) -> Result<Secret> {
        let mut stream = socket::connect()?;
        let (req, shared_key) = session.new_request(&PlainRequest::Lookup { attributes })?;
        socket::write_frame(&mut stream, &req)?;

        let response: Response = socket::read_frame(&mut stream)?;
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
