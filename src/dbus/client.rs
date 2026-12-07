use zbus::Error as ZbusError;
use zvariant::OwnedFd;

use crate::dbus::entity::SessionEvent;

#[zbus::proxy(
    default_service = "fyi.fortime.SecretQuery.Server.Controller",
    default_path = "/fyi/fortime/SecretQuery/Server/Controller",
    interface = "fyi.fortime.SecretQuery.Server.Controller"
)]
pub trait ServerControllerService {
    #[zbus(signal)]
    fn open_session_requested(&self, request_id: &str, fingerprint: &str);

    #[zbus(signal)]
    fn open_session_request_done(&self, request_id: &str);

    #[zbus(signal)]
    fn session_changed(&self, event: SessionEvent);

    #[tracing::instrument(level = "debug", skip(self), err, ret)]
    fn open_connection(&self) -> Result<OwnedFd, ZbusError>;
}
