use anyhow::{Context, Result, bail};
use serde::{Serialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::UnixStream,
};

pub mod server;
pub mod server_controller;

const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

pub async fn read_frame<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
    let mut len = [0_u8; 4];
    stream
        .read_exact(&mut len)
        .await
        .context("failed to read frame length")?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME_LEN {
        bail!("frame length {len} exceeds maximum {MAX_FRAME_LEN}");
    }

    let mut buf = vec![0_u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .context("failed to read frame")?;

    tracing::trace!("read from socket: {}", String::from_utf8_lossy(&buf));

    serde_json::from_slice(&buf).context("failed to decode frame")
}

pub async fn write_frame<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<()> {
    let buf = serde_json::to_string(value).context("failed to encode frame")?;
    if buf.len() > MAX_FRAME_LEN {
        bail!("frame length {} exceeds maximum {MAX_FRAME_LEN}", buf.len());
    }

    tracing::trace!("write to socket: {buf}");

    stream
        .write_all(&(buf.len() as u32).to_be_bytes())
        .await
        .context("failed to write frame length")?;
    stream
        .write_all(buf.as_bytes())
        .await
        .context("failed to write frame")?;
    stream.flush().await.context("failed to flush frame")?;
    Ok(())
}
