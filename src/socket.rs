use anyhow::{Context, Result};
use std::{env, fs, path::PathBuf};
use tokio::net::UnixStream;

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

pub async fn connect() -> Result<UnixStream> {
    let path = socket_path();
    UnixStream::connect(&path).await.with_context(|| {
        format!(
            "failed to connect to {}; is secret-queryd running?",
            path.display()
        )
    })
}

fn uid() -> u32 {
    unsafe { libc::geteuid() }
}
