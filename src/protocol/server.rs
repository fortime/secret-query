use anyhow::Result;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::Secret;

pub const PROTOCOL_VERSION: u16 = 1;

pub type SessionId = Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientHelloRequest {
    #[serde(with = "crate::serde::base64_bytes_32")]
    pub public_key: [u8; 32],
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenSessionResponse {
    pub session_id: SessionId,
    #[serde(with = "crate::serde::base64_bytes_32")]
    pub server_public_key: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedMessage {
    #[serde(with = "crate::serde::base64_bytes_12")]
    pub nonce: [u8; 12],
    #[serde(with = "crate::serde::base64_bytes")]
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    version: u16,
    body: RequestBody,
}

impl Request {
    pub fn new<T: Into<RequestBody>>(body: T) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            body: body.into(),
        }
    }

    pub fn version(&self) -> u16 {
        self.version
    }

    pub fn body(self) -> RequestBody {
        self.body
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum RequestBody {
    OpenSession {
        hello: ClientHelloRequest,
    },
    Encrypted {
        session_id: SessionId,
        message: EncryptedMessage,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Response {
    Ok { body: ResponseBody },
    Error { code: ErrorCode, message: String },
}

impl Response {
    pub fn new(body: ResponseBody) -> Self {
        Response::Ok { body }
    }

    pub fn body(self) -> Result<ResponseBody> {
        match self {
            Response::Ok { body } => Ok(body),
            Response::Error { code, message } => {
                Err(anyhow::anyhow!("daemon returned {code:?}: {message}"))
            }
        }
    }

    pub fn error_code(&self) -> Option<ErrorCode> {
        if let Response::Error { code, .. } = self {
            Some(*code)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ResponseBody {
    OpenSession(OpenSessionResponse),
    Encrypted(EncryptedMessage),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ErrorCode {
    Protocol,
    ApprovalDenied,
    SessionNotFound,
    Crypto,
    SecretNotFound,
    SecretService,
    Internal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum PlainRequest {
    Lookup { attributes: Vec<(String, String)> },
    Ping,
    CloseSession,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum PlainResponse {
    Lookup { secret: Secret },
    Pong,
    CloseSession,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_fields_use_base64_json_strings() -> Result<()> {
        let request = Request::new(RequestBody::OpenSession {
            hello: ClientHelloRequest {
                public_key: [7_u8; 32],
                name: "Test".to_string(),
            },
        });
        let json = serde_json::to_string(&request)?;

        assert!(json.contains("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="));
        assert!(!json.contains("[7,7,7"));
        assert_eq!(serde_json::from_str::<Request>(&json)?.version(), 1);
        Ok(())
    }
}
