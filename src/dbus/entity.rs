use serde::{Deserialize, Serialize};
use zvariant::Type;

use crate::protocol::server::SessionId;

#[derive(Debug, Serialize, Deserialize, Type)]
pub enum SessionEvent {
    Added { session_id: SessionId },
    Removed { session_id: SessionId },
    Updated { session_id: SessionId },
}
