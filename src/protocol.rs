use anyhow::Result;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::Secret;

pub const PROTOCOL_VERSION: u16 = 1;

pub type SessionId = Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientHelloRequest {
    pub public_key: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenSessionResponse {
    pub session_id: SessionId,
    pub server_public_key: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedMessage {
    pub nonce: [u8; 12],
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
