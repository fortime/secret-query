use std::{
    collections::HashMap,
    future,
    hash::{Hash, Hasher},
    mem,
    os::fd::OwnedFd,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result};
use chrono::SecondsFormat;
use iced::{
    Alignment, Element, Length, Size, Subscription, Task, Theme,
    futures::{SinkExt, StreamExt, channel::mpsc::Sender, stream::BoxStream},
    stream, system,
    theme::Mode as ThemeMode,
    widget,
    window::{
        self, Id as WindowId, Level as WindowLevel, Position as WindowPosition,
        Settings as WindowSettings,
    },
};
use ksni::{MenuItem, ToolTip, Tray, TrayMethods as _, menu::StandardItem};
use secret_query::{
    dbus::{SERVER_CONTROLLER_BUS_NAME, client::ServerControllerServiceProxy},
    protocol::{
        self,
        server::SessionId,
        server_controller::{
            Request, RequestBody, Response, ResponseBody, SessionInfo, SessionQuery,
        },
    },
};
use tokio::{net::UnixStream, sync::Mutex};
use zbus::{Connection, fdo::DBusProxy, names::BusName};

#[derive(Debug, Clone)]
struct OpenSessionRequest {
    request_id: String,
    fingerprint: String,
}

#[derive(Debug, Clone)]
enum Message {
    OpenSessionRequested(OpenSessionRequest),
    OpenSessionRequestDone(String),
    OpenSessionApproval(String, bool),
    ToggleMainWindow,
    NextSessionPage(usize, usize),
    PrevSessionPage(usize, usize),
    RefreshSessionPage(usize, usize),
    CloseSessionRequested(SessionId, String),
    CloseSessionApproval(WindowId, SessionId, bool),
    OpenSessionQueries(SessionId, String),
    QuerySessionPage(WindowId, usize, usize),
    NewSessionQueryPage(WindowId, usize, usize, usize, Vec<SessionQuery>),
    SessionClosed,
    SessionChanged,
    RefreshSessionExpiration,
    AutoRefreshSessionPage,
    NewSessionPage(usize, usize, usize, Vec<SessionInfo>),
    WindowClosed(WindowId),
    ThemeChanged(ThemeMode),
    ServerChanged(Option<Server>),
    Fatal(String),
    Exit,
    Nothing,
}

#[derive(Debug, Clone)]
struct Server {
    proxy: SubscriptionData<ServerControllerServiceProxy<'static>>,
    stream: Arc<Mutex<UnixStream>>,
}

impl Server {
    pub fn confirm_open_session(&self, request_id: String, approved: bool) -> Task<Message> {
        #[tracing::instrument(level = "debug", skip(server), err, ret)]
        async fn _confirm_open_session(
            server: &Server,
            request_id: &str,
            approved: bool,
        ) -> Result<()> {
            let mut stream = server.stream.lock().await;
            protocol::write_frame(
                &mut stream,
                &Request::new(RequestBody::ConfirmOpenSession {
                    request_id: request_id.to_string(),
                    approved,
                }),
            )
            .await?;
            match protocol::read_frame::<Response>(&mut stream).await? {
                Response::Ok {
                    body: ResponseBody::ConfirmOpenSession,
                } => {}
                Response::Error { code, message } => {
                    anyhow::bail!("Error[Code: {code:?}, message: {message}]")
                }
                r => {
                    anyhow::bail!("Inconsist response, expect ConfirmOpenSession, but {r:?}")
                }
            }
            Ok(())
        }

        let server = self.clone();
        Task::future(async move {
            if let Err(e) = _confirm_open_session(&server, &request_id, approved).await {
                tracing::error!("Calling ConfirmOpenSession error: {e:?}");
            }
            Message::Nothing
        })
    }

    pub fn query_sessions(&self, page: usize, size: usize) -> Task<Message> {
        #[tracing::instrument(level = "debug", skip(server), err, ret)]
        async fn _query_sessions(
            server: &Server,
            page: usize,
            size: usize,
        ) -> Result<(usize, Vec<SessionInfo>)> {
            let mut stream = server.stream.lock().await;
            protocol::write_frame(
                &mut stream,
                &Request::new(RequestBody::QuerySessions {
                    page,
                    size,
                    desc: true,
                }),
            )
            .await?;
            match protocol::read_frame::<Response>(&mut stream).await? {
                Response::Ok {
                    body: ResponseBody::QuerySessions { total, sessions },
                } => Ok((total, sessions)),
                Response::Error { code, message } => {
                    anyhow::bail!("Error[Code: {code:?}, message: {message}]")
                }
                r => {
                    anyhow::bail!("Inconsist response, expect QuerySessions, but {r:?}")
                }
            }
        }

        let server = self.clone();
        Task::future(async move {
            match _query_sessions(&server, page, size).await {
                Ok((total, sessions)) => Message::NewSessionPage(page, size, total, sessions),
                Err(e) => {
                    tracing::error!("Calling QuerySessions error: {e:?}");
                    Message::Nothing
                }
            }
        })
    }

    pub fn close_session(&self, session_id: SessionId) -> Task<Message> {
        #[tracing::instrument(level = "debug", skip(server), err, ret)]
        async fn _close_session(server: &Server, session_id: SessionId) -> Result<()> {
            let mut stream = server.stream.lock().await;
            protocol::write_frame(
                &mut stream,
                &Request::new(RequestBody::CloseSession { session_id }),
            )
            .await?;
            match protocol::read_frame::<Response>(&mut stream).await? {
                Response::Ok {
                    body: ResponseBody::CloseSession,
                } => Ok(()),
                Response::Error { code, message } => {
                    anyhow::bail!("Error[Code: {code:?}, message: {message}]")
                }
                r => {
                    anyhow::bail!("Inconsist response, expect CloseSession, but {r:?}")
                }
            }
        }

        let server = self.clone();
        Task::future(async move {
            match _close_session(&server, session_id).await {
                Ok(()) => Message::SessionClosed,
                Err(e) => {
                    tracing::error!("Calling CloseSession error: {e:?}");
                    Message::SessionClosed
                }
            }
        })
    }

    pub fn query_session_queries(
        &self,
        window_id: WindowId,
        session_id: SessionId,
        page: usize,
        size: usize,
    ) -> Task<Message> {
        #[tracing::instrument(level = "debug", skip(server), err, ret)]
        async fn _query_session_queries(
            server: &Server,
            session_id: SessionId,
            page: usize,
            size: usize,
        ) -> Result<(usize, Vec<SessionQuery>)> {
            let mut stream = server.stream.lock().await;
            protocol::write_frame(
                &mut stream,
                &Request::new(RequestBody::QuerySessionQueries {
                    session_id,
                    page,
                    size,
                    desc: true,
                }),
            )
            .await?;
            match protocol::read_frame::<Response>(&mut stream).await? {
                Response::Ok {
                    body: ResponseBody::QuerySessionQueries { total, queries },
                } => Ok((total, queries)),
                Response::Error { code, message } => {
                    anyhow::bail!("Error[Code: {code:?}, message: {message}]")
                }
                r => {
                    anyhow::bail!("Inconsist response, expect QuerySessionQueries, but {r:?}")
                }
            }
        }

        let server = self.clone();
        Task::future(async move {
            match _query_session_queries(&server, session_id, page, size).await {
                Ok((total, queries)) => {
                    Message::NewSessionQueryPage(window_id, page, size, total, queries)
                }
                Err(e) => {
                    tracing::error!("Calling QuerySessionQueries error: {e:?}");
                    Message::NewSessionQueryPage(window_id, page, size, 0, vec![])
                }
            }
        })
    }
}

static ID_GENERATOR: AtomicU64 = AtomicU64::new(0);
const SESSION_PAGE_SIZE: usize = 5;
const SESSION_QUERY_PAGE_SIZE: usize = 5;

#[derive(Debug, Clone)]
struct SubscriptionData<T> {
    id: u64,
    name: String,
    data: T,
}

impl<T> SubscriptionData<T> {
    pub fn new(name: &str, data: T) -> Self {
        Self {
            id: ID_GENERATOR.fetch_add(1, Ordering::SeqCst),
            name: name.to_string(),
            data,
        }
    }
}

impl<T> Hash for SubscriptionData<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
        self.name.hash(state);
    }
}

struct MainWindowState {
    #[allow(unused)]
    id: WindowId,
    querying: bool,
    closing_session: bool,
    pending_session_refresh: bool,
    page: usize,
    size: usize,
    total: usize,
    sessions: Vec<SessionInfo>,
}

impl MainWindowState {
    pub fn new(id: WindowId) -> Self {
        Self {
            id,
            querying: false,
            closing_session: false,
            pending_session_refresh: false,
            page: 1,
            size: SESSION_PAGE_SIZE,
            total: 0,
            sessions: vec![],
        }
    }
}

struct SessionQueriesWindowState {
    id: WindowId,
    session_id: SessionId,
    session_name: String,
    querying: bool,
    queries: Vec<SessionQuery>,
    page: usize,
    size: usize,
    total: usize,
}

enum Window {
    OpenSessionRequest {
        id: WindowId,
        request: OpenSessionRequest,
    },
    CloseSessionConfirmation {
        id: WindowId,
        session_id: SessionId,
        session_name: String,
    },
    SessionQueries(SessionQueriesWindowState),
    Main(MainWindowState),
}

impl Window {
    pub fn view(&self) -> Element<'_, Message> {
        match self {
            Window::OpenSessionRequest { id, request } => {
                Self::open_session_request_view(id, request)
            }
            Window::CloseSessionConfirmation {
                id,
                session_id,
                session_name,
            } => Self::close_session_confirmation_view(*id, *session_id, session_name),
            Window::SessionQueries(state) => Self::session_queries_view(state),
            Window::Main(state) => Self::main_window_view(state),
        }
    }

    fn open_session_request_view<'a>(
        _window_id: &'a WindowId,
        request: &'a OpenSessionRequest,
    ) -> Element<'a, Message> {
        let fingerprint_row = widget::container(
            widget::row![
                widget::text("🔑").size(30),
                widget::column![
                    widget::text("Client public-key fingerprint").size(17),
                    widget::text(&request.fingerprint)
                        .size(16)
                        .width(Length::Fill),
                ]
                .spacing(6)
                .width(Length::Fill),
            ]
            .spacing(14)
            .align_y(Alignment::Center),
        )
        .padding(14)
        .width(Length::Fill)
        .style(widget::container::bordered_box);

        let content = widget::column![
            widget::text("Secret Query — Access Request").size(24),
            widget::text("A client is requesting access to Secret Service secrets:"),
            fingerprint_row,
            widget::row![
                widget::text("Review the fingerprint before allowing access.").size(14),
                widget::space().width(Length::Fill),
                widget::button("Deny")
                    .on_press(Message::OpenSessionApproval(
                        request.request_id.clone(),
                        false
                    ))
                    .padding([8, 18]),
                widget::button("Allow")
                    .on_press(Message::OpenSessionApproval(
                        request.request_id.clone(),
                        true
                    ))
                    .padding([8, 18])
                    .style(widget::button::primary),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(18)
        .width(Length::Fill);

        widget::container(content)
            .padding(20)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn close_session_confirmation_view(
        window_id: WindowId,
        session_id: SessionId,
        session_name: &String,
    ) -> Element<'_, Message> {
        let content = widget::column![
            widget::text(format!("Close session[{session_name}]?")).size(24),
            widget::text("The client will lose access to Secret Query immediately."),
            widget::container(widget::text(session_id.to_string()).size(16))
                .padding(12)
                .width(Length::Fill)
                .style(widget::container::bordered_box),
            widget::space().height(Length::Fill),
            widget::row![
                widget::space().width(Length::Fill),
                widget::button(widget::text("Cancel").width(Length::Fill).center())
                    .on_press(Message::CloseSessionApproval(window_id, session_id, false))
                    .padding([8, 18])
                    .width(Length::Fixed(150.0)),
                widget::button(widget::text("Close session").width(Length::Fill).center())
                    .on_press(Message::CloseSessionApproval(window_id, session_id, true))
                    .padding([8, 18])
                    .width(Length::Fixed(150.0))
                    .style(widget::button::danger),
            ]
            .height(Length::Fixed(40.0))
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(18)
        .width(Length::Fill)
        .height(Length::Fill);

        widget::container(content)
            .padding(20)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn session_queries_view<'a>(state: &'a SessionQueriesWindowState) -> Element<'a, Message> {
        let page_count = state.total.div_ceil(state.size).max(1);
        let page = state.page.clamp(1, page_count);
        let mut query_items = widget::column![].spacing(10).width(Length::Fill);

        if state.querying && state.queries.is_empty() {
            query_items = query_items.push(widget::text("Loading queries…"));
        } else if state.queries.is_empty() {
            query_items = query_items.push(widget::text("No queries recorded for this session."));
        } else {
            for query in &state.queries {
                query_items = query_items.push(
                    widget::container(Self::query_view(query))
                        .padding(12)
                        .width(Length::Fill)
                        .style(widget::container::bordered_box),
                );
            }
        }

        let mut previous = widget::button("Previous").padding([8, 14]);
        if page > 1 && !state.querying {
            previous = previous.on_press(Message::QuerySessionPage(state.id, page - 1, state.size));
        }
        let mut next = widget::button("Next").padding([8, 14]);
        if page < page_count && !state.querying {
            next = next.on_press(Message::QuerySessionPage(state.id, page + 1, state.size));
        }

        let content = widget::column![
            widget::text(format!("Session[{}] query history", state.session_name)).size(24),
            widget::text(state.session_id.to_string()).size(14),
            widget::scrollable(query_items)
                .height(Length::Fill)
                .width(Length::Fill),
            widget::row![
                widget::text(format!(
                    "Page {page} of {page_count} ({} queries)",
                    state.total
                ))
                .size(14),
                widget::space().width(Length::Fill),
                previous,
                next,
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(14)
        .width(Length::Fill)
        .height(Length::Fill);

        widget::container(content)
            .padding(20)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn main_window_view<'a>(state: &'a MainWindowState) -> Element<'a, Message> {
        let is_busy = state.querying || state.closing_session;
        let first_session = if state.sessions.is_empty() {
            0
        } else {
            (state.page.saturating_sub(1) * state.size) + 1
        };
        let last_session = if first_session == 0 {
            0
        } else {
            (first_session + state.sessions.len() - 1).min(state.total)
        };

        let mut session_cards = widget::column![].spacing(10).width(Length::Fill);
        if state.querying && state.sessions.is_empty() {
            session_cards = session_cards.push(
                widget::container(widget::text("Loading sessions…").size(16))
                    .padding(20)
                    .width(Length::Fill)
                    .style(widget::container::bordered_box),
            );
        } else if state.sessions.is_empty() {
            session_cards = session_cards.push(
                widget::container(
                    widget::column![
                        widget::text("No active sessions").size(18),
                        widget::text("Sessions will appear here when clients connect.").size(14),
                    ]
                    .spacing(5),
                )
                .padding(20)
                .width(Length::Fill)
                .style(widget::container::bordered_box),
            );
        } else {
            for session in &state.sessions {
                let mut close = widget::button(widget::text("Close").width(Length::Fill).center());
                if !is_busy {
                    close = close.on_press(Message::CloseSessionRequested(
                        session.id,
                        session.name.clone(),
                    ));
                }
                let mut query_history =
                    widget::button(widget::text("Query history").width(Length::Fill).center());
                if session.latest_query.is_some() {
                    query_history = query_history.on_press(Message::OpenSessionQueries(
                        session.id,
                        session.name.clone(),
                    ));
                }
                session_cards = session_cards.push(
                    widget::container(
                        widget::row![
                            widget::column![
                                widget::text(format!("Session[{}]", session.name)).size(14),
                                widget::text(session.id.to_string()).size(17),
                                widget::text(format!(
                                    "Created at {}, {}",
                                    session
                                        .created_at
                                        .to_rfc3339_opts(SecondsFormat::Secs, true),
                                    Self::session_expiration_label(session.expired_at)
                                ))
                                .size(14),
                                Self::latest_query_view(session.latest_query.as_ref()),
                            ]
                            .spacing(5)
                            .width(Length::Fill),
                            widget::space().width(Length::Fill),
                            widget::column![
                                query_history.padding([6, 12]).width(Length::Fill),
                                close.padding([6, 12]).width(Length::Fill),
                            ]
                            .width(Length::Fixed(130.0))
                            .spacing(5),
                        ]
                        .align_y(Alignment::Center),
                    )
                    .padding(14)
                    .width(Length::Fill)
                    .style(widget::container::bordered_box),
                );
            }
        }

        let can_go_back = state.page > 1 && !is_busy;
        let can_go_forward = !state.sessions.is_empty() && last_session < state.total && !is_busy;
        let mut previous = widget::button("Previous").padding([8, 14]);
        if can_go_back {
            previous = previous.on_press(Message::PrevSessionPage(state.page - 1, state.size));
        }
        let mut next = widget::button("Next").padding([8, 14]);
        if can_go_forward {
            next = next.on_press(Message::NextSessionPage(state.page + 1, state.size));
        }
        let mut refresh = widget::button("Refresh").padding([8, 14]);
        if !is_busy {
            refresh = refresh.on_press(Message::RefreshSessionPage(state.page, state.size));
        }

        let status = if state.sessions.is_empty() {
            if state.total == 0 {
                "No sessions".to_owned()
            } else {
                format!("No sessions on this page ({} total)", state.total)
            }
        } else {
            format!(
                "Showing {first_session}–{last_session} of {} sessions",
                state.total
            )
        };

        let content = widget::column![
            widget::row![
                widget::column![
                    widget::text("Active sessions").size(24),
                    widget::text("Clients currently connected to Secret Query.").size(14),
                ]
                .spacing(4),
                widget::space().width(Length::Fill),
                refresh,
            ]
            .align_y(Alignment::Center),
            widget::scrollable(session_cards)
                .height(Length::Fill)
                .width(Length::Fill),
            widget::row![
                widget::text(status).size(14),
                widget::space().width(Length::Fill),
                previous,
                widget::text(format!("Page {}", state.page)).size(14),
                next,
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(18)
        .width(Length::Fill)
        .height(Length::Fill);

        widget::container(content)
            .padding(20)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn session_expiration_label(expired_at: SystemTime) -> String {
        let now = SystemTime::now();
        match expired_at.duration_since(now) {
            Ok(remaining) => format!("Expires in {}", Self::format_duration(remaining)),
            Err(_) => format!(
                "Expired {} ago",
                Self::format_duration(now.duration_since(expired_at).unwrap_or_default())
            ),
        }
    }

    fn latest_query_view(query: Option<&SessionQuery>) -> Element<'_, Message> {
        let Some(query) = query else {
            return widget::text("No queries yet").size(14).into();
        };

        widget::column![
            widget::text("Latest query").size(14),
            Self::query_view(query),
        ]
        .spacing(4)
        .into()
    }

    fn query_view(query: &SessionQuery) -> Element<'_, Message> {
        let attributes = query
            .attributes
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(", ");
        let status = if query.success { "Succeeded" } else { "Failed" };
        widget::column![
            widget::text(format!("Lookup: {attributes}")).size(14),
            widget::text(format!(
                "{status} — {} to {} — {}",
                query.start_time.to_rfc3339_opts(SecondsFormat::Secs, true),
                query.end_time.to_rfc3339_opts(SecondsFormat::Secs, true),
                query.message,
            ))
            .size(13),
        ]
        .spacing(2)
        .into()
    }

    fn format_duration(duration: Duration) -> String {
        let seconds = duration.as_secs();
        if seconds >= 3_600 {
            format!("{}h {}m", seconds / 3_600, (seconds % 3_600) / 60)
        } else if seconds >= 60 {
            format!("{}m {}s", seconds / 60, seconds % 60)
        } else {
            format!("{seconds}s")
        }
    }
}

struct Gui {
    windows: HashMap<WindowId, Window>,
    main_window_id: Option<WindowId>,
    request_windows: HashMap<String, WindowId>,
    theme: Theme,
    server: Option<Server>,
}

impl Gui {
    // Expiration labels are computed locally, so they can be kept precise without
    // repeatedly asking the daemon for the same records.
    const EXPIRATION_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
    const SESSION_PAGE_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

    fn new() -> Self {
        Self {
            windows: HashMap::new(),
            main_window_id: None,
            request_windows: HashMap::new(),
            theme: Theme::TokyoNightLight,
            server: None,
        }
    }

    fn main_window_state_mut(&mut self) -> Option<&mut MainWindowState> {
        self.main_window_id.and_then(|window_id| {
            if let Some(Window::Main(state)) = self.windows.get_mut(&window_id) {
                Some(state)
            } else {
                None
            }
        })
    }

    fn main_window_state_mut_and_server(&mut self) -> Option<(&mut MainWindowState, &Server)> {
        self.main_window_id.and_then(|window_id| {
            if let Some(Window::Main(state)) = self.windows.get_mut(&window_id)
                && let Some(server) = &self.server
            {
                Some((state, server))
            } else {
                None
            }
        })
    }

    fn refresh_current_session_page(&mut self) -> Task<Message> {
        if let Some((state, server)) = self.main_window_state_mut_and_server() {
            if state.querying || state.closing_session {
                state.pending_session_refresh = true;
                Task::none()
            } else {
                state.querying = true;
                server.query_sessions(state.page, state.size)
            }
        } else {
            Task::none()
        }
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Nothing => {}
            Message::Fatal(msg) => {
                eprintln!("Fatal Error: {msg}");
                return iced::exit();
            }
            Message::OpenSessionRequested(request) => {
                let (window_id, task) = window::open(popup_settings());
                self.request_windows
                    .insert(request.request_id.clone(), window_id);
                self.windows.insert(
                    window_id,
                    Window::OpenSessionRequest {
                        id: window_id,
                        request,
                    },
                );
                return task.map(|_| Message::Nothing);
            }
            Message::OpenSessionRequestDone(request_id) => {
                if let Some(window_id) = self.request_windows.remove(&request_id) {
                    self.windows.remove(&window_id);
                    return window::close(window_id);
                }
            }
            Message::OpenSessionApproval(request_id, approved) => {
                if let Some(window_id) = self.request_windows.remove(&request_id) {
                    let mut task = window::close(window_id);
                    if let Some(Window::OpenSessionRequest { request, .. }) =
                        self.windows.remove(&window_id)
                        && let Some(server) = &self.server
                    {
                        self.request_windows.remove(&request.request_id);
                        task =
                            task.chain(server.confirm_open_session(request.request_id, approved));
                    }
                    return task;
                }
            }
            Message::NextSessionPage(page, size) => {
                if let Some((state, server)) = self.main_window_state_mut_and_server() {
                    state.querying = true;
                    return server.query_sessions(page, size);
                }
            }
            Message::PrevSessionPage(page, size) => {
                if let Some((state, server)) = self.main_window_state_mut_and_server() {
                    state.querying = true;
                    return server.query_sessions(page, size);
                }
            }
            Message::RefreshSessionPage(page, size) => {
                if let Some((state, server)) = self.main_window_state_mut_and_server() {
                    state.querying = true;
                    return server.query_sessions(page, size);
                }
            }
            Message::CloseSessionRequested(session_id, session_name) => {
                let Some(state) = self.main_window_state_mut() else {
                    return Task::none();
                };
                if state.querying || state.closing_session {
                    return Task::none();
                }

                state.closing_session = true;
                let (window_id, task) = window::open(close_session_confirmation_settings());
                self.windows.insert(
                    window_id,
                    Window::CloseSessionConfirmation {
                        id: window_id,
                        session_id,
                        session_name,
                    },
                );
                return task.map(|_| Message::Nothing);
            }
            Message::CloseSessionApproval(window_id, session_id, approved) => {
                let is_confirmation = matches!(
                    self.windows.get(&window_id),
                    Some(Window::CloseSessionConfirmation { .. })
                );
                if !is_confirmation {
                    return Task::none();
                }

                self.windows.remove(&window_id);

                if let Some(server) = &self.server {
                    let task = window::close(window_id);
                    if approved {
                        return task.chain(server.close_session(session_id));
                    }

                    if let Some(state) = self.main_window_state_mut() {
                        state.closing_session = false;
                    }
                    return task;
                }
            }
            Message::OpenSessionQueries(session_id, session_name) => {
                if let Some(server) = &self.server {
                    let (window_id, task) = window::open(session_queries_settings());
                    self.windows.insert(
                        window_id,
                        Window::SessionQueries(SessionQueriesWindowState {
                            id: window_id,
                            session_id,
                            session_name,
                            querying: true,
                            queries: vec![],
                            page: 1,
                            size: SESSION_QUERY_PAGE_SIZE,
                            total: 0,
                        }),
                    );
                    return task
                        .map(|_| Message::Nothing)
                        .chain(server.query_session_queries(
                            window_id,
                            session_id,
                            1,
                            SESSION_QUERY_PAGE_SIZE,
                        ));
                }
            }
            Message::QuerySessionPage(window_id, page, size) => {
                if let Some(Window::SessionQueries(state)) = self.windows.get_mut(&window_id)
                    && let Some(server) = &self.server
                    && !state.querying
                {
                    state.querying = true;
                    state.queries.clear();
                    return server.query_session_queries(window_id, state.session_id, page, size);
                }
            }
            Message::NewSessionQueryPage(window_id, page, size, total, queries) => {
                if let Some(Window::SessionQueries(state)) = self.windows.get_mut(&window_id) {
                    state.querying = false;
                    state.page = page;
                    state.size = size;
                    state.total = total;
                    state.queries = queries;
                }
            }
            Message::SessionClosed => {
                let should_refresh = if let Some(state) = self.main_window_state_mut() {
                    state.closing_session = false;
                    mem::take(&mut state.pending_session_refresh)
                } else {
                    false
                };
                if should_refresh {
                    return self.refresh_current_session_page();
                }
            }
            Message::SessionChanged => {
                return self.refresh_current_session_page();
            }
            Message::RefreshSessionExpiration => {
                // The expiration text is derived from `SystemTime::now()` in the
                // view. Handling this subscription message is enough to redraw it.
            }
            Message::AutoRefreshSessionPage => {
                return self.refresh_current_session_page();
            }
            Message::NewSessionPage(new_page, new_size, new_total, new_sessions) => {
                let Some(state) = self.main_window_state_mut() else {
                    return Task::none();
                };

                state.querying = false;
                state.page = new_page;
                state.size = new_size;
                state.total = new_total;
                state.sessions = new_sessions;
                if state.pending_session_refresh && !state.closing_session {
                    state.pending_session_refresh = false;
                    return self.refresh_current_session_page();
                }
            }
            Message::WindowClosed(window_id) => {
                tracing::debug!("Window[{window_id}] is closed");
                self.main_window_id.take_if(|id| *id == window_id);

                match self.windows.remove(&window_id) {
                    Some(Window::CloseSessionConfirmation { .. }) => {
                        if let Some(state) = self.main_window_state_mut() {
                            state.closing_session = false;
                        }
                    }
                    Some(Window::OpenSessionRequest { request, .. }) => {
                        self.request_windows.remove(&request.request_id);
                        if let Some(server) = &self.server {
                            return server.confirm_open_session(request.request_id, false);
                        }
                    }
                    _ => {}
                }
            }
            Message::ThemeChanged(mode) => {
                self.theme = match mode {
                    ThemeMode::None => Theme::TokyoNightLight,
                    ThemeMode::Light => Theme::TokyoNightLight,
                    ThemeMode::Dark => Theme::TokyoNight,
                }
            }
            Message::ServerChanged(server) => match server {
                Some(server) => {
                    tracing::debug!("server is on");
                    self.server = Some(server);
                }
                None => {
                    tracing::debug!("server is gone");
                    self.server.take();
                    let mut task: Option<Task<Message>> = None;
                    // Close all windows except Main
                    for (id, window) in &self.windows {
                        if !matches!(window, &Window::Main(..)) {
                            if let Some(t) = task {
                                task = Some(t.chain(window::close(*id)));
                            } else {
                                task = Some(window::close(*id));
                            }
                        }
                    }
                    if let Some(task) = task {
                        return task;
                    }
                }
            },
            Message::ToggleMainWindow => {
                tracing::debug!("ToggleMainWindow");
                match self.main_window_id.take() {
                    Some(window_id) => {
                        self.windows.remove(&window_id);
                        return window::close(window_id);
                    }
                    None => {
                        let (window_id, task) = window::open(main_window_settings());
                        self.main_window_id = Some(window_id);
                        let state = MainWindowState::new(window_id);
                        let page = state.page;
                        let size = state.size;
                        self.windows.insert(window_id, Window::Main(state));
                        return task.map(move |_| Message::RefreshSessionPage(page, size));
                    }
                }
            }
            Message::Exit => {
                // destroy server first, otherwise, it will failed to drop after iced handles exit
                // event
                let _ = self.server.take();
                return iced::exit();
            }
        }
        Task::none()
    }

    fn subscription(&self) -> Subscription<Message> {
        let mut subscriptions = Vec::with_capacity(4);
        subscriptions.push(system::theme_changes().map(Message::ThemeChanged));
        subscriptions.push(window::close_events().map(Message::WindowClosed));
        subscriptions.push(Subscription::run_with(
            "discover_server_subscription",
            discover_server_subscription,
        ));
        subscriptions.push(Subscription::run_with(
            "tray_subscription",
            tray_subscription,
        ));

        if self.main_window_id.is_some() {
            subscriptions.push(
                iced::time::every(Self::EXPIRATION_REFRESH_INTERVAL)
                    .map(|_| Message::RefreshSessionExpiration),
            );
            subscriptions.push(
                iced::time::every(Self::SESSION_PAGE_REFRESH_INTERVAL)
                    .map(|_| Message::AutoRefreshSessionPage),
            );
        }

        if let Some(server) = &self.server {
            subscriptions.push(Subscription::run_with(
                server.proxy.clone(),
                server_controller_proxy_subscription,
            ));
        }
        Subscription::batch(subscriptions)
    }

    fn theme(&self, _window_id: WindowId) -> Theme {
        self.theme.clone()
    }

    fn view(&self, window_id: WindowId) -> Element<'_, Message> {
        if self.server.is_none() {
            widget::container(widget::text("secret-queryd is gone").size(24))
                .padding(20)
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        } else if let Some(window) = self.windows.get(&window_id) {
            window.view()
        } else {
            widget::container(widget::column![widget::text(format!(
                "Unknown window id[{window_id}]"
            ))])
            .padding(20)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
        }
    }
}

struct GuiTray {
    tx: Sender<Message>,
}

impl Tray for GuiTray {
    fn id(&self) -> String {
        env!("CARGO_BIN_NAME").to_string()
    }

    fn title(&self) -> String {
        env!("CARGO_BIN_NAME").to_string()
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            icon_name: "view-certificate-export-secret".to_string(),
            icon_pixmap: vec![],
            title: env!("CARGO_BIN_NAME").to_string(),
            description: "Manage query sessions".to_string(),
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let mut tx = self.tx.clone();
        tokio::spawn(async move {
            let _ = tx.send(Message::ToggleMainWindow).await;
        });
    }

    fn icon_name(&self) -> String {
        "view-certificate-export-secret".to_string()
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let tx = self.tx.clone();

        vec![
            StandardItem {
                label: "Exit".into(),
                icon_name: "application-exit".into(),
                activate: Box::new(move |_| {
                    let mut tx = tx.clone();
                    tokio::spawn(async move {
                        let _ = tx.send(Message::Exit).await;
                    });
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

fn discover_server_subscription(_data: &&str) -> BoxStream<'static, Message> {
    stream::channel(32, async |mut sender| {
        match discover_server(&mut sender).await {
            Ok(()) => {
                let _ = sender
                    .send(Message::Fatal("discover_server ends".to_string()))
                    .await;
            }
            Err(e) => {
                let _ = sender.send(Message::Fatal(e.to_string())).await;
            }
        }
    })
    .boxed()
}

async fn discover_server(sender: &mut Sender<Message>) -> Result<()> {
    let conn = Connection::session().await?;
    let dbus_proxy = DBusProxy::new(&conn).await?;
    let mut stream = dbus_proxy
        .receive_name_owner_changed_with_args(&[(0, SERVER_CONTROLLER_BUS_NAME)])
        .await?;

    if dbus_proxy
        .name_has_owner(BusName::from_static_str(SERVER_CONTROLLER_BUS_NAME)?)
        .await?
    {
        match init_server(ServerControllerServiceProxy::new(&conn).await?).await {
            Ok(m) => {
                sender.send(m).await?;
            }
            Err(e) => {
                tracing::error!("Unable to open connection to server: {e:?}");
            }
        }
    }

    while let Some(changed) = stream.next().await {
        let mut changed_args = changed.args()?;
        tracing::debug!(
            "the owner of dbus service[{SERVER_CONTROLLER_BUS_NAME}] is changed: {:?}",
            changed_args
        );
        match changed_args.new_owner.take().map(|o| o.into_owned()) {
            Some(addr) => {
                match init_server(
                    ServerControllerServiceProxy::builder(&conn)
                        .destination(addr)?
                        .build()
                        .await?,
                )
                .await
                {
                    Ok(m) => {
                        sender.send(m).await?;
                    }
                    Err(e) => {
                        tracing::error!("Unable to open connection to server: {e:?}");
                    }
                }
            }
            None => sender.send(Message::ServerChanged(None)).await?,
        }
    }
    Ok(())
}

async fn init_server(proxy: ServerControllerServiceProxy<'static>) -> Result<Message> {
    tracing::debug!("Trying to open a connection to the server");
    let fd = proxy.open_connection().await?;
    let std_stream = std::os::unix::net::UnixStream::from(OwnedFd::from(fd));
    std_stream.set_nonblocking(true).context(format!(
        "Unable to set nonblocking on socket[{std_stream:?}]"
    ))?;
    let stream = UnixStream::from_std(std_stream)
        .context("Unable to convert a std stream to a tokio one")?;
    let server = Server {
        proxy: SubscriptionData::new("server_controller_proxy", proxy),
        stream: Arc::new(Mutex::new(stream)),
    };
    Ok(Message::ServerChanged(Some(server)))
}

fn server_controller_proxy_subscription(
    data: &SubscriptionData<ServerControllerServiceProxy<'static>>,
) -> BoxStream<'static, Message> {
    let proxy = data.data.clone();
    stream::channel(32, async move |mut sender| {
        let proxy = proxy;
        match monitor_server_controller(proxy, &mut sender).await {
            Ok(()) => {
                tracing::warn!("monitor_server_controller exits");
                let _ = sender.send(Message::ServerChanged(None)).await;
            }
            Err(e) => {
                tracing::warn!("monitor_server_controller exits with error: {e:?}");
                let _ = sender.send(Message::ServerChanged(None)).await;
            }
        }
    })
    .boxed()
}

async fn monitor_server_controller(
    proxy: ServerControllerServiceProxy<'static>,
    sender: &mut Sender<Message>,
) -> Result<()> {
    let mut open_session_requested_stream = proxy.receive_open_session_requested().await?;

    let mut open_session_request_done_stream = proxy.receive_open_session_request_done().await?;

    let mut session_changed_stream = proxy.receive_session_changed().await?;

    loop {
        tokio::select! {
            Some(signal) = open_session_requested_stream.next() => {
                let args = signal.args()?;
                sender
                    .send(Message::OpenSessionRequested(OpenSessionRequest {
                        request_id: args.request_id.to_string(),
                        fingerprint: args.fingerprint.to_string(),
                    }))
                    .await?;
            }
            Some(signal) = open_session_request_done_stream.next() => {
                let args = signal.args()?;
                sender
                    .send(Message::OpenSessionRequestDone(
                        args.request_id.to_string(),
                    ))
                    .await?;
            }
            Some(signal) = session_changed_stream.next() => {
                // Reading the arguments validates the signal payload, even though
                // the page refresh is the same for additions and removals.
                let _ = signal.args()?;
                sender.send(Message::SessionChanged).await?;
            }
            else => {
                // any stream ends
                return Ok(());
            }
        }
    }
}

fn tray_subscription(_data: &&str) -> BoxStream<'static, Message> {
    stream::channel(32, async |sender| {
        let tray = GuiTray { tx: sender };
        match tray.spawn().await {
            Ok(_h) => {
                future::pending::<()>().await;
            }
            Err(e) => {
                tracing::error!("Unable to open tray: {e:#?}");
            }
        }
    })
    .boxed()
}

fn main_window_settings() -> WindowSettings {
    WindowSettings::default()
}

fn popup_settings() -> WindowSettings {
    WindowSettings {
        size: Size::new(760.0, 280.0),
        position: WindowPosition::Centered,
        resizable: true,
        closeable: false,
        level: WindowLevel::AlwaysOnTop,
        exit_on_close_request: false,
        ..WindowSettings::default()
    }
}

fn close_session_confirmation_settings() -> WindowSettings {
    WindowSettings {
        size: Size::new(600.0, 240.0),
        position: WindowPosition::Centered,
        resizable: false,
        closeable: true,
        level: WindowLevel::AlwaysOnTop,
        exit_on_close_request: true,
        ..WindowSettings::default()
    }
}

fn session_queries_settings() -> WindowSettings {
    WindowSettings {
        size: Size::new(760.0, 520.0),
        position: WindowPosition::Centered,
        resizable: true,
        closeable: true,
        exit_on_close_request: true,
        ..WindowSettings::default()
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    iced::daemon(|| (Gui::new(), Task::none()), Gui::update, Gui::view)
        .title("Secret Query Session Management")
        .subscription(Gui::subscription)
        .theme(Gui::theme)
        .run()
        .context("secret-queryd GUI failed")?;
    Ok(())
}
