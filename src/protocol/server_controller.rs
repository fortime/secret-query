use std::time::SystemTime;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::protocol::server::SessionId;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub body: RequestBody,
}

impl Request {
    pub fn new(body: RequestBody) -> Self {
        Request { body }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum RequestBody {
    ConfirmOpenSession {
        request_id: String,
        approved: bool,
    },
    QuerySessions {
        page: usize,
        size: usize,
        desc: bool,
    },
    QuerySessionQueries {
        session_id: SessionId,
        page: usize,
        size: usize,
        desc: bool,
    },
    CloseSession {
        session_id: SessionId,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ErrorCode {
    Internal,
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

    pub fn internal_error<M: Into<String>>(message: M) -> Self {
        Self::Error {
            code: ErrorCode::Internal,
            message: message.into(),
        }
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
pub struct SessionQuery {
    pub attributes: Vec<(String, String)>,
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: SessionId,
    pub expired_at: SystemTime,
    pub name: String,
    pub created_at: DateTime<Utc>,
    /// The newest query, if this session has performed a lookup.
    pub latest_query: Option<SessionQuery>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ResponseBody {
    ConfirmOpenSession,
    QuerySessions {
        total: usize,
        sessions: Vec<SessionInfo>,
    },
    QuerySessionQueries {
        total: usize,
        queries: Vec<SessionQuery>,
    },
    CloseSession,
}
