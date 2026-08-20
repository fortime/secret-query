use anyhow::{Context, Result, bail};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    env, fs,
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
};

const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

pub fn socket_path() -> PathBuf {
    if let Ok(path) = env::var("SECRET_QUERY_SOCK") {
        return PathBuf::from(path);
    }

    if let Ok(runtime_dir) = env::var("XDG_RUNTIME_DIR") {
        return PathBuf::from(runtime_dir).join("secret-query.sock");
    }

    PathBuf::from(format!("/tmp/secret-query-{}.sock", uid()))
}

pub fn prepare_socket_path() -> Result<PathBuf> {
    let path = socket_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create socket directory {}", parent.display()))?;
    }
    if path.exists() {
        fs::remove_file(&path)
            .with_context(|| format!("failed to remove stale socket {}", path.display()))?;
    }
    Ok(path)
}

pub fn connect() -> Result<UnixStream> {
    let path = socket_path();
    UnixStream::connect(&path).with_context(|| {
        format!(
            "failed to connect to {}; is secret-queryd running?",
            path.display()
        )
    })
}

pub fn read_frame<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
    let mut len = [0_u8; 4];
    stream
        .read_exact(&mut len)
        .context("failed to read frame length")?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME_LEN {
        bail!("frame length {len} exceeds maximum {MAX_FRAME_LEN}");
    }

    let mut buf = vec![0_u8; len];
    stream
        .read_exact(&mut buf)
        .context("failed to read frame")?;

    tracing::trace!("read from socket: {}", String::from_utf8_lossy(&buf));

    serde_json::from_slice(&buf).context("failed to decode frame")
}

pub fn write_frame<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<()> {
    let buf = serde_json::to_string(value).context("failed to encode frame")?;
    if buf.len() > MAX_FRAME_LEN {
        bail!("frame length {} exceeds maximum {MAX_FRAME_LEN}", buf.len());
    }

    tracing::trace!("write to socket: {buf}");

    stream
        .write_all(&(buf.len() as u32).to_be_bytes())
        .context("failed to write frame length")?;
    stream
        .write_all(buf.as_bytes())
        .context("failed to write frame")?;
    stream.flush().context("failed to flush frame")?;
    Ok(())
}

fn uid() -> u32 {
    unsafe { libc::geteuid() }
}
