use anyhow::{Context, Result, bail};
use libc::{c_long, c_void};
use serde::{Deserialize, Serialize};
use std::{ffi::CString, io::Error as IoError, ptr};

use crate::{
    crypto::{KeyPair, SharedKey},
    protocol::server::{PlainRequest, Request, RequestBody, SessionId},
};

const KEY_TYPE_USER: &str = "user";
const KEY_SESSION_ID: &str = "secret-query:session-id";
const KEY_PRIVATE_KEY: &str = "secret-query:private-key";
const KEY_SERVER_PUBLIC_KEY: &str = "secret-query:server-public-key";

#[derive(Clone)]
pub struct CachedSession {
    session_id: SessionId,
    key_pair: KeyPair,
    server_public_key: [u8; 32],
}

impl CachedSession {
    pub fn new(session_id: SessionId, key_pair: KeyPair, server_public_key: [u8; 32]) -> Self {
        Self {
            session_id,
            key_pair,
            server_public_key,
        }
    }

    pub fn new_request(&self, req: &PlainRequest) -> Result<(Request, SharedKey)> {
        let shared_key = self
            .key_pair
            .shared_key(&self.server_public_key)
            .context("failed to derive session key")?;
        let message = shared_key.encrypt(req)?;
        Ok((
            Request::new(RequestBody::Encrypted {
                session_id: self.session_id,
                message,
            }),
            shared_key,
        ))
    }

    pub fn session_id(&self) -> SessionId {
        self.session_id
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PrivateKeyRecord {
    private_key: [u8; 32],
}

pub fn load_session() -> Result<Option<CachedSession>> {
    let Some(session_bytes) = read_user_key(KEY_SESSION_ID)? else {
        return Ok(None);
    };
    let Some(private_bytes) = read_user_key(KEY_PRIVATE_KEY)? else {
        return Ok(None);
    };
    let Some(server_public_bytes) = read_user_key(KEY_SERVER_PUBLIC_KEY)? else {
        return Ok(None);
    };

    let session_id = String::from_utf8(session_bytes)
        .context("cached session id is not utf-8")?
        .parse()
        .context("cached session id is invalid")?;
    let private: PrivateKeyRecord =
        serde_json::from_slice(&private_bytes).context("cached private key is invalid")?;
    let server_public_key: [u8; 32] = server_public_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("cached server public key has invalid length"))?;

    Ok(Some(CachedSession {
        session_id,
        key_pair: KeyPair::from_private_bytes(private.private_key),
        server_public_key,
    }))
}

pub fn save_session(
    session_id: SessionId,
    key_pair: &KeyPair,
    server_public_key: &[u8; 32],
) -> Result<()> {
    write_user_key(KEY_SESSION_ID, session_id.to_string().as_bytes())?;
    let private = PrivateKeyRecord {
        private_key: *key_pair.private_bytes(),
    };
    write_user_key(
        KEY_PRIVATE_KEY,
        &serde_json::to_vec(&private).context("failed to serialize private key")?,
    )?;
    write_user_key(KEY_SERVER_PUBLIC_KEY, server_public_key)?;
    Ok(())
}

pub fn clear_session() -> Result<()> {
    delete_user_key(KEY_SESSION_ID)?;
    delete_user_key(KEY_PRIVATE_KEY)?;
    delete_user_key(KEY_SERVER_PUBLIC_KEY)?;
    Ok(())
}

pub fn join_anonymous_session_keyring() -> Result<()> {
    let result = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            libc::KEYCTL_JOIN_SESSION_KEYRING,
            ptr::null::<libc::c_char>(),
            0,
            0,
            0,
        )
    };

    if result == -1 {
        return Err(IoError::last_os_error()).context("failed to join a new session keyring");
    }

    Ok(())
}

fn read_user_key(description: &str) -> Result<Option<Vec<u8>>> {
    let serial = search_user_key(description)?;
    let Some(serial) = serial else {
        return Ok(None);
    };

    let len = keyctl_read(serial, ptr::null_mut(), 0)?;
    if len < 0 {
        bail!("invalid negative key payload length");
    }

    let mut buf = vec![0_u8; len as usize];
    let read = keyctl_read(serial, buf.as_mut_ptr().cast(), buf.len())?;
    buf.truncate(read as usize);
    Ok(Some(buf))
}

fn write_user_key(description: &str, payload: &[u8]) -> Result<()> {
    let key_type = CString::new(KEY_TYPE_USER).context("key type contained nul byte")?;
    let description = CString::new(description).context("key description contained nul byte")?;
    let serial = unsafe {
        libc::syscall(
            libc::SYS_add_key,
            key_type.as_ptr(),
            description.as_ptr(),
            payload.as_ptr().cast::<c_void>(),
            payload.len(),
            libc::KEY_SPEC_SESSION_KEYRING,
        )
    };

    if serial == -1 {
        return Err(IoError::last_os_error()).context("failed to add key to kernel keyring");
    }

    Ok(())
}

fn delete_user_key(description: &str) -> Result<()> {
    if let Some(serial) = search_user_key(description)? {
        keyctl_unlink(serial, libc::KEY_SPEC_SESSION_KEYRING)?;
    }
    Ok(())
}

fn search_user_key(description: &str) -> Result<Option<i32>> {
    let key_type = CString::new(KEY_TYPE_USER).context("key type contained nul byte")?;
    let description = CString::new(description).context("key description contained nul byte")?;
    let serial = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            libc::KEYCTL_SEARCH,
            libc::KEY_SPEC_SESSION_KEYRING,
            key_type.as_ptr(),
            description.as_ptr(),
            0,
        )
    };

    if serial == -1 {
        let err = IoError::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOKEY) | Some(libc::EKEYEXPIRED)
        ) {
            return Ok(None);
        }
        return Err(err).context("failed to search kernel keyring");
    }

    Ok(Some(serial as i32))
}

fn keyctl_read(serial: i32, buffer: *mut c_void, buflen: usize) -> Result<c_long> {
    let result = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            libc::KEYCTL_READ,
            serial,
            buffer,
            buflen,
            0,
        )
    };

    if result == -1 {
        return Err(IoError::last_os_error()).context("failed to read key from kernel keyring");
    }

    Ok(result)
}

fn keyctl_unlink(serial: i32, keyring: i32) -> Result<()> {
    let result =
        unsafe { libc::syscall(libc::SYS_keyctl, libc::KEYCTL_UNLINK, serial, keyring, 0, 0) };

    if result == -1 {
        let err = IoError::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ENOKEY)) {
            return Ok(());
        }
        return Err(err).context("failed to unlink key from kernel keyring");
    }

    Ok(())
}
