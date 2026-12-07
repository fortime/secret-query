use anyhow::{Context, Result, bail};
use chrono::{DateTime, Local, Utc};
use std::{
    collections::{HashMap, HashSet},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime},
};
use tokio::{
    fs,
    io::AsyncBufReadExt,
    net::{UnixListener, UnixStream},
    sync::{
        mpsc::{self, UnboundedReceiver},
        oneshot::{self, Receiver, Sender},
    },
    time,
};
use uuid::Uuid;
use zbus::{Connection, object_server::InterfaceRef};

use crate::{
    crypto::{self, KeyPair, SharedKey},
    dbus::{
        entity::SessionEvent,
        server::{ServerControllerService, ServerControllerServiceSignals as _},
    },
    protocol::{
        self,
        server::{
            ErrorCode, OpenSessionResponse, PROTOCOL_VERSION, PlainRequest, PlainResponse, Request,
            RequestBody, Response, ResponseBody, SessionId,
        },
        server_controller::{
            Request as ControllerRequest, RequestBody as ControllerRequestBody,
            Response as ControllerResponse, ResponseBody as ControllerResponseBody, SessionInfo,
            SessionQuery,
        },
    },
    secret_service::SecretServiceSession,
    socket,
};

#[derive(Debug, Clone, Copy)]
pub struct ServerConfig {
    pub session_ttl: Duration,
}

#[derive(Debug)]
struct Session {
    shared_key: SharedKey,
    secret_service: Arc<SecretServiceSession>,
    last_used: Instant,
    name: String,
    created_at: DateTime<Utc>,
    queries: Vec<SessionQuery>,
}

struct SessionRefMut<'a> {
    session_id: SessionId,
    session: &'a mut Session,
    sorted_session_ids: &'a mut Vec<(Instant, SessionId)>,
}

impl<'a> SessionRefMut<'a> {
    fn update_last_used(&mut self, last_used: Instant) {
        let item = (self.session.last_used, self.session_id);
        while let Ok(pos) = self.sorted_session_ids.binary_search(&item) {
            self.sorted_session_ids.remove(pos);
        }
        let new_item = (last_used, self.session_id);
        if let Err(pos) = self.sorted_session_ids.binary_search(&new_item) {
            self.sorted_session_ids.insert(pos, new_item);
        }
        self.session.last_used = last_used;
    }
}

impl<'a> AsRef<Session> for SessionRefMut<'a> {
    fn as_ref(&self) -> &Session {
        self.session
    }
}

#[derive(Default)]
struct SessionManager {
    sessions: HashMap<SessionId, Session>,
    sorted_session_ids: Vec<(Instant, SessionId)>,
    pending_open_session_request: HashMap<String, Sender<bool>>,
}

impl SessionManager {
    fn get_mut(&mut self, session_id: SessionId) -> Option<SessionRefMut<'_>> {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            Some(SessionRefMut {
                session_id,
                session,
                sorted_session_ids: &mut self.sorted_session_ids,
            })
        } else {
            None
        }
    }

    fn add(&mut self, session_id: SessionId, session: Session) {
        let last_used = session.last_used;
        if let Some(old_session) = self.sessions.insert(session_id, session) {
            // remove session_id from sorted_session_ids
            self.remove_session_id(old_session.last_used, session_id);
        }
        let new_item = (last_used, session_id);
        if let Err(pos) = self.sorted_session_ids.binary_search(&new_item) {
            self.sorted_session_ids.insert(pos, new_item);
        }
    }

    fn remove_session_id(&mut self, last_used: Instant, session_id: SessionId) {
        let item = (last_used, session_id);
        while let Ok(pos) = self.sorted_session_ids.binary_search(&item) {
            self.sorted_session_ids.remove(pos);
        }
    }

    fn remove(&mut self, session_id: SessionId) -> Option<Session> {
        if let Some(session) = self.sessions.remove(&session_id) {
            // remove session_id from sorted_session_ids
            self.remove_session_id(session.last_used, session_id);
            Some(session)
        } else {
            None
        }
    }

    fn record_query(&mut self, session_id: SessionId, query: SessionQuery) {
        let Some(session) = self.sessions.get_mut(&session_id) else {
            return;
        };

        session.queries.push(query);
    }

    fn session_ids_before(&self, ttl: Duration) -> Vec<SessionId> {
        let now = Instant::now();
        let mut res = vec![];
        for (last_used, session_id) in &self.sorted_session_ids {
            if now.duration_since(*last_used) < ttl {
                break;
            }
            res.push(*session_id);
        }
        res
    }

    fn new_open_session_request(&mut self) -> (String, Receiver<bool>) {
        let request_id = Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        self.pending_open_session_request
            .insert(request_id.clone(), tx);
        (request_id, rx)
    }

    fn remove_open_session_request(&mut self, request_id: &str) -> Option<Sender<bool>> {
        self.pending_open_session_request.remove(request_id)
    }
}

type ServerControllerRequest = (
    protocol::server_controller::Request,
    Sender<protocol::server_controller::Response>,
);

pub struct Server {
    config: ServerConfig,
    session_manager: Arc<Mutex<SessionManager>>,
    server_controller_request_rx: Option<UnboundedReceiver<ServerControllerRequest>>,
    server_controller_service_ref: Arc<InterfaceRef<ServerControllerService>>,
}

impl Server {
    pub async fn new(config: ServerConfig) -> Result<Self> {
        let conn = Connection::session()
            .await
            .context("failed to connect to the session bus")?;

        let (tx, rx) = mpsc::unbounded_channel();
        let server_controller_service_ref =
            ServerControllerService::new(tx, read_executable_whitelist().await?)
                .start(&conn)
                .await?;
        Ok(Self {
            config,
            session_manager: Arc::new(Mutex::new(Default::default())),
            server_controller_request_rx: Some(rx),
            server_controller_service_ref: Arc::new(server_controller_service_ref),
        })
    }

    fn internal_clone(&self) -> Self {
        Self {
            config: self.config,
            session_manager: self.session_manager.clone(),
            server_controller_request_rx: None,
            server_controller_service_ref: self.server_controller_service_ref.clone(),
        }
    }

    pub async fn run(mut self) -> Result<()> {
        let Some(mut rx) = self.server_controller_request_rx.take() else {
            anyhow::bail!("server_controller_request_rx is empty");
        };
        let path = socket::prepare_socket_path()?;
        let listener = UnixListener::bind(&path)
            .with_context(|| format!("failed to bind socket {}", path.display()))?;
        tracing::info!(socket = %path.display(), "secret-query server listening");

        loop {
            tokio::select! {
                request = rx.recv() => match request {
                    Some((request, response_tx)) => {
                        let server = self.internal_clone();
                        tokio::spawn(async move {
                            if response_tx.send(server.handle_controller_request(request).await).is_err() {
                                tracing::error!("response_tx is closed");
                            }
                        });
                    }
                    None => {
                        anyhow::bail!("server_controller_request_rx is closed");
                    }
                },
                client = listener.accept() => match client {
                    Ok(stream) => {
                        let server = self.internal_clone();
                        tokio::spawn(async move {
                            if let Err(e) = server.handle_client(stream.0).await {
                                tracing::error!("client handling failed: {e:?}");
                            }
                        });
                    }
                    Err(e) => tracing::error!("failed to accept client connection: {e:?}"),
                }
            }
        }
    }

    fn session_manager(&self) -> Result<MutexGuard<'_, SessionManager>> {
        self.session_manager
            .lock()
            .map_err(|_| anyhow::anyhow!("session_manager state is unavailable"))
    }

    async fn handle_controller_request(&self, request: ControllerRequest) -> ControllerResponse {
        self.try_handle_controller_request(request)
            .await
            .unwrap_or_else(|e| {
                tracing::error!("try_handle_controller_request error: {e:?}");
                ControllerResponse::internal_error("Internal error 3")
            })
    }

    async fn try_handle_controller_request(
        &self,
        request: ControllerRequest,
    ) -> Result<ControllerResponse> {
        let body = match request.body {
            ControllerRequestBody::ConfirmOpenSession {
                request_id,
                approved,
            } => {
                if let Some(tx) = self
                    .session_manager()?
                    .pending_open_session_request
                    .remove(&request_id)
                    && tx.send(approved).is_err()
                {
                    tracing::warn!("unable to send approved[{approved}] for request[{request_id}]");
                }
                ControllerResponseBody::ConfirmOpenSession
            }
            ControllerRequestBody::QuerySessions { page, size, desc } => {
                fn query<'a, I>(
                    i: I,
                    sessions: &HashMap<SessionId, Session>,
                    page: usize,
                    size: usize,
                    session_ttl: Duration,
                ) -> Vec<SessionInfo>
                where
                    I: Iterator<Item = &'a (Instant, Uuid)>,
                {
                    i.skip((page - 1) * size)
                        .take(size)
                        .map(|(last_used, session_id)| {
                            let session = sessions.get(session_id);
                            SessionInfo {
                                id: *session_id,
                                expired_at: SystemTime::now()
                                    .checked_add(session_ttl)
                                    .and_then(|t| t.checked_sub(last_used.elapsed()))
                                    .unwrap_or(SystemTime::UNIX_EPOCH),
                                name: session
                                    .map(|s| s.name.clone())
                                    .unwrap_or_else(|| "Not Found".to_string()),
                                created_at: session
                                    .map(|s| s.created_at)
                                    .unwrap_or_else(|| Local::now().to_utc()),
                                latest_query: session.and_then(|s| s.queries.last().cloned()),
                            }
                        })
                        .collect()
                }

                let session_manager = self.session_manager()?;
                let sessions = if desc {
                    query(
                        session_manager.sorted_session_ids.iter().rev(),
                        &session_manager.sessions,
                        page,
                        size,
                        self.config.session_ttl,
                    )
                } else {
                    query(
                        session_manager.sorted_session_ids.iter(),
                        &session_manager.sessions,
                        page,
                        size,
                        self.config.session_ttl,
                    )
                };

                ControllerResponseBody::QuerySessions {
                    total: session_manager.sorted_session_ids.len(),
                    sessions,
                }
            }
            ControllerRequestBody::CloseSession { session_id } => {
                self.remove_session(session_id).await?;
                ControllerResponseBody::CloseSession
            }
            ControllerRequestBody::QuerySessionQueries {
                session_id,
                page,
                size,
                desc,
            } => {
                let session_manager = self.session_manager()?;
                let Some(session) = session_manager.sessions.get(&session_id) else {
                    return Ok(ControllerResponse::new(
                        ControllerResponseBody::QuerySessionQueries {
                            total: 0,
                            queries: vec![],
                        },
                    ));
                };

                let queries = if desc {
                    session
                        .queries
                        .iter()
                        .rev()
                        .skip(page.saturating_sub(1) * size)
                        .take(size)
                        .cloned()
                        .collect()
                } else {
                    session
                        .queries
                        .iter()
                        .skip(page.saturating_sub(1) * size)
                        .take(size)
                        .cloned()
                        .collect()
                };
                ControllerResponseBody::QuerySessionQueries {
                    total: session.queries.len(),
                    queries,
                }
            }
        };
        Ok(ControllerResponse::new(body))
    }

    async fn handle_client(&self, mut stream: UnixStream) -> Result<()> {
        while let Ok(request) = protocol::read_frame::<Request>(&mut stream).await {
            let response = self.handle_client_request(request).await;
            protocol::write_frame(&mut stream, &response).await?;
        }

        Ok(())
    }

    async fn handle_client_request(&self, request: Request) -> Response {
        match self.try_handle_client_request(request).await {
            Ok(response) => response,
            Err(err) => Response::Error {
                code: ErrorCode::Internal,
                message: err.to_string(),
            },
        }
    }

    async fn try_handle_client_request(&self, request: Request) -> Result<Response> {
        self.expire_sessions().await?;

        ensure_version(request.version())?;

        match request.body() {
            RequestBody::OpenSession { hello } => {
                let fingerprint = crypto::public_key_fingerprint(&hello.public_key);
                if !self.request_open_session_confirmation(&fingerprint).await? {
                    tracing::warn!(client = %fingerprint, "open session request was denied");
                    return Ok(Response::Error {
                        code: ErrorCode::ApprovalDenied,
                        message: "open session request was denied".to_string(),
                    });
                }

                let key_pair = KeyPair::generate();
                let shared_key = key_pair.shared_key(&hello.public_key)?;
                let secret_service = SecretServiceSession::connect().await?;
                let session_id = Uuid::new_v4();

                let session = OpenSessionResponse {
                    session_id,
                    server_public_key: *key_pair.public_bytes(),
                };

                tracing::info!(
                    session_id = %session.session_id,
                    client = %fingerprint,
                    server = %key_pair.public_key_fingerprint(),
                    "established secret-query session"
                );

                self.add_session(session_id, shared_key, secret_service, hello.name)
                    .await?;

                Ok(Response::new(ResponseBody::OpenSession(session)))
            }
            RequestBody::Encrypted {
                session_id,
                message,
            } => {
                let (plain_request, shared_key, secret_service) = {
                    let mut session_manager = self.session_manager()?;
                    let Some(mut session) = session_manager.get_mut(session_id) else {
                        return Ok(Response::Error {
                            code: ErrorCode::SessionNotFound,
                            message: "session not found".to_string(),
                        });
                    };

                    let plain_request: PlainRequest =
                        match session.as_ref().shared_key.decrypt(&message) {
                            Ok(r) => r,
                            Err(err) => {
                                return Ok(Response::Error {
                                    code: ErrorCode::Crypto,
                                    message: err.to_string(),
                                });
                            }
                        };

                    // update last_used if the request can be decrypted
                    session.update_last_used(Instant::now());

                    (
                        plain_request,
                        session.as_ref().shared_key.clone(),
                        session.as_ref().secret_service.clone(),
                    )
                };

                let query_start_time = Utc::now();
                let query_attributes = match &plain_request {
                    PlainRequest::Lookup { attributes } => Some(attributes.clone()),
                    _ => None,
                };

                let plain_response = match plain_request {
                    PlainRequest::Lookup { attributes } => {
                        let secret = match secret_service.lookup(&attributes).await {
                            Ok(Some(secret)) => secret,
                            Ok(None) => {
                                let message = "secret not found".to_string();
                                self.record_session_query(
                                    session_id,
                                    query_attributes.expect("lookup has attributes"),
                                    query_start_time,
                                    false,
                                    message.clone(),
                                )
                                .await?;
                                return Ok(Response::Error {
                                    code: ErrorCode::SecretNotFound,
                                    message,
                                });
                            }
                            Err(err) => {
                                tracing::error!("failed to lookup: {err:?}");
                                let message = err.to_string();
                                self.record_session_query(
                                    session_id,
                                    query_attributes.expect("lookup has attributes"),
                                    query_start_time,
                                    false,
                                    message.clone(),
                                )
                                .await?;
                                return Ok(Response::Error {
                                    code: ErrorCode::SecretService,
                                    message,
                                });
                            }
                        };
                        self.record_session_query(
                            session_id,
                            query_attributes.expect("lookup has attributes"),
                            query_start_time,
                            true,
                            "secret found".to_string(),
                        )
                        .await?;
                        PlainResponse::Lookup { secret }
                    }
                    PlainRequest::Ping => PlainResponse::Pong,
                    PlainRequest::CloseSession => {
                        self.remove_session(session_id).await?;
                        PlainResponse::CloseSession
                    }
                };

                Ok(Response::new(ResponseBody::Encrypted(
                    shared_key.encrypt(&plain_response)?,
                )))
            }
        }
    }

    async fn add_session(
        &self,
        session_id: SessionId,
        shared_key: SharedKey,
        secret_service: SecretServiceSession,
        name: String,
    ) -> Result<()> {
        self.session_manager()?.add(
            session_id,
            Session {
                shared_key,
                secret_service: Arc::new(secret_service),
                last_used: Instant::now(),
                name,
                created_at: Local::now().to_utc(),
                queries: Vec::new(),
            },
        );
        self.server_controller_service_ref
            .signal_emitter()
            .session_changed(SessionEvent::Added { session_id })
            .await?;
        Ok(())
    }

    async fn remove_session(&self, session_id: SessionId) -> Result<()> {
        if self.session_manager()?.remove(session_id).is_some() {
            self.server_controller_service_ref
                .signal_emitter()
                .session_changed(SessionEvent::Removed { session_id })
                .await?;
        }
        Ok(())
    }

    async fn record_session_query(
        &self,
        session_id: SessionId,
        attributes: Vec<(String, String)>,
        start_time: DateTime<Utc>,
        success: bool,
        message: String,
    ) -> Result<()> {
        self.session_manager()?.record_query(
            session_id,
            SessionQuery {
                attributes,
                start_time,
                end_time: Utc::now(),
                success,
                message,
            },
        );
        if let Err(err) = self
            .server_controller_service_ref
            .signal_emitter()
            .session_changed(SessionEvent::Updated { session_id })
            .await
        {
            tracing::warn!(%session_id, "Unable to emit query update: {err:?}");
        }
        Ok(())
    }

    async fn expire_sessions(&self) -> Result<()> {
        let ttl = self.config.session_ttl;
        let session_ids = self.session_manager()?.session_ids_before(ttl);
        for session_id in session_ids {
            self.remove_session(session_id).await?;
        }
        Ok(())
    }

    async fn request_open_session_confirmation(&self, fingerprint: &str) -> Result<bool> {
        let (request_id, receiver) = self.session_manager()?.new_open_session_request();
        tracing::info!(request_id = %request_id);

        if let Err(e) = self
            .server_controller_service_ref
            .signal_emitter()
            .open_session_requested(&request_id, fingerprint)
            .await
        {
            self.session_manager()?
                .remove_open_session_request(&request_id);
            tracing::warn!("Refusing session because emiting OpenSessionRequested failed: {e:?}");
            return Ok(false);
        }

        let res = tokio::select! {
            _ = time::sleep(Duration::from_secs(300)) => {
                tracing::warn!("Open session approval timed out");
                Err(anyhow::anyhow!("Open session approval timed out"))
            }
            res = receiver => match res {
                Ok(approval) => Ok(approval),
                Err(_) => {
                    tracing::warn!("open session approval the other endpoint is closed");
                    Err(anyhow::anyhow!("Internal error"))
                },
            },
        };
        self.session_manager()?
            .remove_open_session_request(&request_id);

        if let Err(e) = self
            .server_controller_service_ref
            .signal_emitter()
            .open_session_request_done(&request_id)
            .await
        {
            tracing::warn!("emiting OpenSessionRequestDone failed: {e:?}");
        }
        res
    }
}

async fn read_executable_whitelist() -> Result<HashSet<PathBuf>> {
    #[cfg(debug_assertions)]
    let (check_root, base_path) = {
        use std::env;

        (
            false,
            env::var("SECRET_QUERYD_ALLOW_CLIENT_BASE_PATH")
                .unwrap_or_else(|_| "/etc/secret-query/allow-client.d".to_string()),
        )
    };

    #[cfg(not(debug_assertions))]
    let (check_root, base_path) = (true, "/etc/secret-query/allow-client.d".to_string());

    let mut s = HashSet::new();
    if !fs::try_exists(&base_path).await? {
        tracing::warn!("{base_path} doesn't exist");
        return Ok(s);
    }
    let mut entries = fs::read_dir(&base_path).await?;
    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        let metadata = entry.metadata().await?;
        if !metadata.is_file() {
            tracing::warn!("{path:?} is not a file, skip");
            continue;
        }
        if check_root && metadata.uid() != 0 {
            tracing::warn!("{path:?} is not owned by root, skip");
            continue;
        }
        if !metadata.permissions().readonly() {
            tracing::warn!("{path:?} is not readonly, skip");
            continue;
        }

        let file = fs::read(&path).await?;
        let mut lines = file.lines();
        let mut buf = vec![];
        loop {
            match lines.next_line().await {
                Ok(Some(line)) => {
                    if !line.trim().starts_with("#") {
                        buf.push(line);
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    buf.clear();
                    tracing::error!("Failed to read {path:?}: {e:?}");
                    break;
                }
            }
        }
        for line in buf {
            let line = line.trim();
            tracing::debug!("Add {line} to whitelist");
            s.insert(PathBuf::from(line));
        }
    }
    Ok(s)
}

fn ensure_version(version: u16) -> Result<()> {
    if version != PROTOCOL_VERSION {
        bail!("unsupported protocol version {version}");
    }
    Ok(())
}
