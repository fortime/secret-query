use anyhow::{Context, Result, bail};
use std::{
    collections::HashMap,
    os::unix::net::{UnixListener, UnixStream},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

use crate::{
    crypto::{self, KeyPair, SharedKey},
    protocol::{
        ErrorCode, OpenSessionResponse, PROTOCOL_VERSION, PlainRequest, PlainResponse, Request,
        RequestBody, Response, ResponseBody, SessionId,
    },
    secret_service::SecretServiceSession,
    socket,
};

#[derive(Debug, Clone, Copy)]
pub struct ServerConfig {
    pub session_ttl: Duration,
}

#[derive(Debug, Clone)]
pub struct Server {
    config: ServerConfig,
    sessions: Arc<Mutex<HashMap<SessionId, Session>>>,
}

#[derive(Debug)]
struct Session {
    shared_key: SharedKey,
    secret_service: Arc<SecretServiceSession>,
    last_used: Instant,
}

impl Server {
    pub fn new(config: ServerConfig) -> Self {
        Self {
            config,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn run(&self) -> Result<()> {
        let path = socket::prepare_socket_path()?;
        let listener = UnixListener::bind(&path)
            .with_context(|| format!("failed to bind socket {}", path.display()))?;
        tracing::info!(socket = %path.display(), "secret-query daemon listening");

        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let server = self.clone();
                    thread::spawn(move || {
                        if let Err(err) = server.handle_client(stream) {
                            tracing::error!(error = %err, "client handling failed");
                        }
                    });
                }
                Err(err) => tracing::error!(error = %err, "failed to accept client connection"),
            }
        }

        Ok(())
    }

    fn handle_client(&self, mut stream: UnixStream) -> Result<()> {
        while let Ok(request) = socket::read_frame::<Request>(&mut stream) {
            let response = self.handle_request(request);
            socket::write_frame(&mut stream, &response)?;
        }

        Ok(())
    }

    fn handle_request(&self, request: Request) -> Response {
        match self.try_handle_request(request) {
            Ok(response) => response,
            Err(err) => Response::Error {
                code: ErrorCode::Internal,
                message: err.to_string(),
            },
        }
    }

    fn try_handle_request(&self, request: Request) -> Result<Response> {
        self.expire_sessions()?;

        ensure_version(request.version())?;

        match request.body() {
            RequestBody::OpenSession { hello } => {
                let key_pair = KeyPair::generate();
                let shared_key = key_pair.shared_key(&hello.public_key)?;
                let secret_service = SecretServiceSession::connect()?;
                let session_id = Uuid::new_v4();

                let session = OpenSessionResponse {
                    session_id,
                    server_public_key: *key_pair.public_bytes(),
                };

                tracing::info!(
                    session_id = %session.session_id,
                    client = %crypto::public_key_fingerprint(&hello.public_key),
                    server = %key_pair.public_key_fingerprint(),
                    "established secret-query session"
                );

                self.sessions.lock().unwrap().insert(
                    session_id,
                    Session {
                        shared_key,
                        secret_service: Arc::new(secret_service),
                        last_used: Instant::now(),
                    },
                );

                Ok(Response::new(ResponseBody::OpenSession(session)))
            }
            RequestBody::Encrypted {
                session_id,
                message,
            } => {
                let mut sessions = self.sessions.lock().unwrap();
                let Some(session) = sessions.get_mut(&session_id) else {
                    return Ok(Response::Error {
                        code: ErrorCode::SessionNotFound,
                        message: "session not found".to_string(),
                    });
                };

                let plain_request: PlainRequest = match session.shared_key.decrypt(&message) {
                    Ok(r) => r,
                    Err(err) => {
                        return Ok(Response::Error {
                            code: ErrorCode::Crypto,
                            message: err.to_string(),
                        });
                    }
                };

                // update last_used if the request can be decrypted
                session.last_used = Instant::now();

                // release session in case of blocking other threads
                let shared_key = session.shared_key.clone();
                let secret_service = session.secret_service.clone();
                drop(sessions);

                let plain_response = match plain_request {
                    PlainRequest::Lookup { attributes } => {
                        let secret = match secret_service.lookup(&attributes) {
                            Ok(Some(secret)) => secret,
                            Ok(None) => {
                                return Ok(Response::Error {
                                    code: ErrorCode::SecretNotFound,
                                    message: "secret not found".to_string(),
                                });
                            }
                            Err(err) => {
                                tracing::error!("failed to lookup: {err:?}");
                                return Ok(Response::Error {
                                    code: ErrorCode::SecretService,
                                    message: err.to_string(),
                                });
                            }
                        };
                        PlainResponse::Lookup { secret }
                    }
                    PlainRequest::Ping => PlainResponse::Pong,
                    PlainRequest::CloseSession => {
                        self.sessions.lock().unwrap().remove(&session_id);
                        PlainResponse::CloseSession
                    }
                };

                Ok(Response::new(ResponseBody::Encrypted(
                    shared_key.encrypt(&plain_response)?,
                )))
            }
        }
    }

    fn expire_sessions(&self) -> Result<()> {
        let ttl = self.config.session_ttl;
        let now = Instant::now();
        self.sessions
            .lock()
            .unwrap()
            .retain(|_, session| now.duration_since(session.last_used) < ttl);
        Ok(())
    }
}

fn ensure_version(version: u16) -> Result<()> {
    if version != PROTOCOL_VERSION {
        bail!("unsupported protocol version {version}");
    }
    Ok(())
}
