use std::{
    collections::HashSet,
    os::fd::{FromRawFd as _, IntoRawFd, OwnedFd},
    path::PathBuf,
};

use anyhow::Result;
use tokio::{
    fs,
    net::UnixStream,
    sync::{
        mpsc::UnboundedSender,
        oneshot::{self, Sender},
    },
};
use zbus::{
    Connection, Error as ZbusError,
    fdo::{DBusProxy, Error as FdoError},
    message::Header,
    object_server::{InterfaceRef, SignalEmitter},
};
use zvariant::OwnedFd as ZbusOwnedFd;

use crate::{
    dbus::{SERVER_CONTROLLER_BUS_NAME, SERVER_CONTROLLER_OBJECT_PATH, entity::SessionEvent},
    protocol::{
        self,
        server_controller::{Request, Response},
    },
};

#[derive(Debug)]
pub struct ServerControllerService {
    tx: UnboundedSender<(Request, Sender<Response>)>,
    executable_whitelist: HashSet<PathBuf>,
}

impl ServerControllerService {
    pub fn new(
        tx: UnboundedSender<(Request, Sender<Response>)>,
        executable_whitelist: HashSet<PathBuf>,
    ) -> Self {
        Self {
            tx,
            executable_whitelist,
        }
    }

    pub async fn start(self, conn: &Connection) -> Result<InterfaceRef<ServerControllerService>> {
        conn.object_server()
            .at(SERVER_CONTROLLER_OBJECT_PATH, self)
            .await?;
        conn.request_name(SERVER_CONTROLLER_BUS_NAME).await?;

        let service_ref = conn
            .object_server()
            .interface(SERVER_CONTROLLER_OBJECT_PATH)
            .await?;
        Ok(service_ref)
    }

    async fn handle_request(&mut self, request: Request) -> Response {
        let (tx, rx) = oneshot::channel();
        if let Err(e) = self.tx.send((request, tx)) {
            tracing::error!("failed to send request to main thread: {e:?}");
            return Response::internal_error("Internal error 1");
        }
        rx.await.ok().unwrap_or_else(|| {
            tracing::error!("unable to get response from the other endpoint");
            Response::internal_error("Internal error 2")
        })
    }
}

#[zbus::interface(name = "fyi.fortime.SecretQuery.Server.Controller")]
impl ServerControllerService {
    #[tracing::instrument(level = "debug", skip_all, fields(request_id, fingerprint), err, ret)]
    #[zbus(signal)]
    async fn open_session_requested(
        signal_emitter: &SignalEmitter<'_>,
        request_id: &str,
        fingerprint: &str,
    ) -> Result<(), ZbusError>;

    #[tracing::instrument(level = "debug", skip_all, fields(request_id), err, ret)]
    #[zbus(signal)]
    async fn open_session_request_done(
        signal_emitter: &SignalEmitter<'_>,
        request_id: &str,
    ) -> Result<(), ZbusError>;

    /// Open a connection to communicate with the server controller
    #[tracing::instrument(level = "debug", skip_all, err, ret)]
    async fn open_connection(
        &mut self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<ZbusOwnedFd, FdoError> {
        let dbus_proxy = DBusProxy::new(conn).await?;
        let Some(sender) = header.sender() else {
            return Err(FdoError::Failed(
                "Unable to get the sender of this request".to_string(),
            ));
        };
        tracing::debug!(sender = %sender, "Opening a connection");
        let pid = dbus_proxy
            .get_connection_unix_process_id(sender.clone().into())
            .await?;

        let exe = fs::read_link(format!("/proc/{pid}/exe"))
            .await
            .map_err(|e| {
                tracing::debug!("Unable to get the executable of {pid}: {e:?}");
                FdoError::Failed(format!("Unable to get the executable of {pid}"))
            })?;
        if !self.executable_whitelist.contains(&exe) {
            tracing::debug!("{exe:?} isn't allowed");
            return Err(FdoError::AccessDenied(
                "Your executable isn't allowed to access".to_string(),
            ));
        }
        let (client, server) = UnixStream::pair().map_err(|e| {
            tracing::debug!("Unable to create a unix socket pair: {e:?}");
            FdoError::Failed("Unable to create a unix socket pair".to_string())
        })?;
        let conn = conn.clone();
        tokio::spawn(async move {
            // it will wait for the lock of the object
            let service_ref = match conn
                .object_server()
                .interface(SERVER_CONTROLLER_OBJECT_PATH)
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!("can't get a service refernce: {e:?}");
                    return;
                }
            };
            if let Err(e) = handle_client(service_ref, server).await {
                tracing::error!("client handling failed: {e:?}");
            }
        });
        let client = client.into_std().map_err(|e| {
            tracing::debug!("Unable to convert to client unix stream into a std one: {e:?}");
            FdoError::Failed("Unable to convert to client unix stream into a std one".to_string())
        })?;
        let owned_fd = unsafe {
            // Safety, convert right after creation
            OwnedFd::from_raw_fd(client.into_raw_fd())
        };
        Ok(owned_fd.into())
    }

    #[tracing::instrument(level = "debug", skip_all, fields(session_id, event), err, ret)]
    #[zbus(signal)]
    async fn session_changed(
        signal_emitter: &SignalEmitter<'_>,
        event: SessionEvent,
    ) -> Result<(), ZbusError>;
}

async fn handle_client(
    service_ref: InterfaceRef<ServerControllerService>,
    mut stream: UnixStream,
) -> Result<()> {
    while let Ok(request) = protocol::read_frame::<Request>(&mut stream).await {
        let response = service_ref.get_mut().await.handle_request(request).await;
        protocol::write_frame(&mut stream, &response).await?;
    }

    Ok(())
}
